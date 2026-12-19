use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::authlog::{parse_auth_line, AuthSourceStatus, AuthTail, BruteForce};
use crate::collect::Snapshot;
use crate::integrity::{Integrity, IntegrityStatus};
use crate::ports::PortBaseline;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Detection {
    pub rule: String,
    pub key: String,
    pub severity: String,
    pub message: String,
    pub ip: Option<String>,
    pub at: u64,
}

impl Detection {
    pub fn new(rule: &str, key: &str, severity: &str, message: String, ip: Option<String>, at: u64) -> Self {
        Self { rule: rule.into(), key: key.chars().take(200).collect(), severity: severity.into(), message: message.chars().take(600).collect(), ip, at }
    }
}

pub const MINERS: &[&str] = &[
    "xmrig", "xmr-stak", "xmrig-notls", "minerd", "cpuminer", "cpuminer-multi", "kdevtmpfsi", "kinsing", "ethminer", "nbminer",
    "t-rex", "lolminer", "phoenixminer", "nanominer", "cgminer", "bfgminer", "ccminer", "teamredminer", "gminer", "srbminer",
    "srbminer-multi", "xmr-node-proxy", "kthreaddi", "sysupdate", "networkservice",
];

const SUSPECT_DIRS: &[&str] = &["/tmp/", "/dev/shm/", "/var/tmp/", "/run/shm/"];

const DEFAULT_CPU_ALLOW: &[&str] = &[
    "cargo", "rustc", "cc1", "cc1plus", "ld", "ld.lld", "lld", "clang", "gcc", "g++", "make", "ninja", "ffmpeg", "kswapd0",
    "symbiote", "btop", "htop", "top",
];

pub struct ProcWatch {
    hot_secs: u64,
    allow: HashSet<String>,
    hot: HashMap<u32, (u64, u64)>,
}

impl ProcWatch {
    pub fn new(hot_secs: u64, extra_allow: &[String]) -> Self {
        let mut allow: HashSet<String> = DEFAULT_CPU_ALLOW.iter().map(|s| s.to_string()).collect();
        allow.extend(extra_allow.iter().map(|s| s.trim().to_lowercase()).filter(|s| !s.is_empty()));
        Self { hot_secs: hot_secs.max(10), allow, hot: HashMap::new() }
    }

    pub fn scan(&mut self, snap: &Snapshot, now: u64) -> Vec<Detection> {
        let mut out = Vec::new();
        let mut alive = HashSet::new();
        let own = std::process::id();
        for p in &snap.processes {
            alive.insert(p.pid);
            if p.pid == own {
                continue;
            }
            let name = p.name.to_lowercase();
            let exe = p.exe.clone().unwrap_or_default();
            let exe_base = exe.rsplit('/').next().unwrap_or("").to_lowercase();
            if MINERS.contains(&name.as_str()) || MINERS.contains(&exe_base.as_str()) || p.cmd.contains("stratum+tcp://") || p.cmd.contains("stratum+ssl://") {
                out.push(Detection::new("host.miner", &format!("{}:{}", name, exe), "critical", format!("Possible cryptominer {} (pid {}, user {})", p.name, p.pid, p.user.as_deref().unwrap_or("?")), None, now));
            }
            if SUSPECT_DIRS.iter().any(|d| exe.starts_with(d)) {
                out.push(Detection::new("host.suspicious_process", &exe, "high", format!("{} (pid {}) runs from a world-writable temp dir: {}", p.name, p.pid, exe), None, now));
            }
            if p.deleted {
                out.push(Detection::new("host.deleted_binary", &exe, "medium", format!("{} (pid {}) runs from a binary that was deleted from disk: {} (normal right after a package upgrade, suspicious otherwise)", p.name, p.pid, exe), None, now));
            }
            if p.cpu >= 90.0 && !self.allow.contains(&name) {
                let entry = self.hot.entry(p.pid).or_insert((now, p.start));
                if entry.1 != p.start {
                    *entry = (now, p.start);
                }
                if now.saturating_sub(entry.0) >= self.hot_secs {
                    let minutes = now.saturating_sub(entry.0) / 60;
                    out.push(Detection::new("host.cpu_hog", &name, "medium", format!("{} (pid {}) has used over 90% CPU for {} min", p.name, p.pid, minutes.max(1)), None, now));
                }
            } else {
                self.hot.remove(&p.pid);
            }
        }
        self.hot.retain(|pid, _| alive.contains(pid));
        out
    }
}

pub fn resource_detections(snap: &Snapshot, low_streak: &mut u32, now: u64) -> Vec<Detection> {
    let mut out = Vec::new();
    for d in &snap.disks {
        if d.total == 0 || matches!(d.fs.as_str(), "squashfs" | "iso9660" | "udf" | "erofs") || d.mount.starts_with("/snap/") {
            continue;
        }
        let pct = d.used as f64 / d.total as f64;
        if pct >= 0.90 {
            out.push(Detection::new("host.disk_full", &d.mount, if pct >= 0.97 { "critical" } else { "high" }, format!("Disk {} is {:.0}% full ({} free)", d.mount, pct * 100.0, human(d.total.saturating_sub(d.used))), None, now));
        }
    }
    let m = &snap.mem;
    if m.total > 0 {
        let avail = m.available as f64 / m.total as f64;
        let swap = if m.swap_total > 0 { m.swap_used as f64 / m.swap_total as f64 } else { 0.0 };
        if avail < 0.05 || (avail < 0.15 && swap > 0.9) {
            *low_streak += 1;
        } else {
            *low_streak = 0;
        }
        if *low_streak == 3 {
            out.push(Detection::new("host.memory_pressure", "memory", "high", format!("Memory pressure: {:.1}% available, swap {:.0}% used", avail * 100.0, swap * 100.0), None, now));
        }
    }
    out
}

pub fn human(bytes: u64) -> String {
    let units = ["B", "KiB", "MiB", "GiB", "TiB", "PiB"];
    let mut value = bytes as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < units.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 { format!("{bytes} B") } else { format!("{value:.1} {}", units[unit]) }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct WatchStatus {
    pub auth: AuthSourceStatus,
    pub learning_ports: bool,
    pub learn_remaining_secs: u64,
    pub known_ports: usize,
    pub integrity_watched: usize,
    pub integrity_unreadable: Vec<String>,
    pub failed_logins: Vec<(String, usize)>,
    pub fail_threshold: usize,
    pub fail_window_secs: u64,
}

pub struct HostWatch {
    pub auth: AuthTail,
    pub brute: BruteForce,
    pub ports: PortBaseline,
    pub integrity: Integrity,
    pub procs: ProcWatch,
    low_streak: u32,
}

fn env_u64(name: &str, default: u64) -> u64 {
    std::env::var(name).ok().and_then(|v| v.trim().parse().ok()).unwrap_or(default)
}

fn env_list(name: &str) -> Vec<String> {
    std::env::var(name).map(|v| v.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()).unwrap_or_default()
}

impl HostWatch {
    pub fn from_env(now: u64) -> Self {
        Self {
            auth: AuthTail::from_env(),
            brute: BruteForce::new(env_u64("SYMBIOTE_SSH_FAIL_WINDOW_SECS", 600), env_u64("SYMBIOTE_SSH_FAIL_THRESHOLD", 8) as usize),
            ports: PortBaseline::new(now, env_u64("SYMBIOTE_HOST_LEARN_SECS", 120)),
            integrity: Integrity::new(env_list("SYMBIOTE_HOST_WATCH").into_iter().map(PathBuf::from).collect()),
            procs: ProcWatch::new(env_u64("SYMBIOTE_HOST_HOT_SECS", 300), &env_list("SYMBIOTE_HOST_CPU_ALLOW")),
            low_streak: 0,
        }
    }

    pub fn seed_integrity(&mut self, baseline: BTreeMap<String, String>) {
        self.integrity.seed(baseline);
    }

    pub fn scan_snapshot(&mut self, snap: &Snapshot, now: u64) -> Vec<Detection> {
        let mut out = Vec::new();
        for port in self.ports.observe(&snap.ports, now) {
            let owner = match (&port.process, port.pid) {
                (Some(name), Some(pid)) => format!("{name} (pid {pid})"),
                (_, Some(pid)) => format!("pid {pid}"),
                _ => "an unknown process".into(),
            };
            let severity = if port.exposed() { "high" } else { "medium" };
            out.push(Detection::new("host.new_port", &port.key(), severity, format!("New listening port {}/{} on {} opened by {owner}", port.proto, port.port, port.addr), None, now));
        }
        out.extend(self.procs.scan(snap, now));
        out.extend(resource_detections(snap, &mut self.low_streak, now));
        out
    }

    pub fn scan_auth(&mut self, now: u64) -> Vec<Detection> {
        self.scan_auth_lines(now).0
    }

    pub fn scan_auth_lines(&mut self, now: u64) -> (Vec<Detection>, Vec<String>) {
        let mut out = Vec::new();
        let lines = self.auth.poll();
        for line in &lines {
            if let Some(event) = parse_auth_line(line) {
                if let Some(hit) = self.brute.observe(&event, now) {
                    out.push(hit);
                }
            }
        }
        (out, lines)
    }

    pub fn scan_integrity(&mut self, now: u64) -> Vec<Detection> {
        self.integrity.check(now)
    }

    pub fn integrity_status(&self) -> IntegrityStatus {
        self.integrity.status()
    }

    pub fn status(&self, now: u64) -> WatchStatus {
        let integrity = self.integrity.status();
        WatchStatus {
            auth: self.auth.status(),
            learning_ports: self.ports.learning(now),
            learn_remaining_secs: self.ports.learn_remaining(now),
            known_ports: self.ports.known(),
            integrity_watched: integrity.watched,
            integrity_unreadable: integrity.unreadable,
            failed_logins: self.brute.top(now, 10),
            fail_threshold: self.brute.threshold(),
            fail_window_secs: self.brute.window_secs(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::collect::{DiskInfo, MemInfo, ProcInfo};

    fn proc_(pid: u32, name: &str, exe: &str, cpu: f32) -> ProcInfo {
        ProcInfo { pid, ppid: None, name: name.into(), user: Some("www".into()), cpu, mem: 1, cmd: name.into(), start: 10, exe: Some(exe.into()), status: "Run".into(), deleted: false }
    }

    #[test]
    fn flags_miners_temp_binaries_and_cpu_hogs() {
        let mut snap = Snapshot::default();
        snap.processes = vec![
            proc_(1, "xmrig", "/opt/x/xmrig", 10.0),
            proc_(2, "payload", "/dev/shm/.x/payload", 1.0),
            proc_(3, "spin", "/usr/bin/spin", 99.0),
            proc_(4, "cargo", "/usr/bin/cargo", 99.0),
        ];
        let mut watch = ProcWatch::new(300, &[]);
        let first = watch.scan(&snap, 1000);
        assert!(first.iter().any(|d| d.rule == "host.miner"));
        assert!(first.iter().any(|d| d.rule == "host.suspicious_process" && d.key == "/dev/shm/.x/payload"));
        assert!(!first.iter().any(|d| d.rule == "host.cpu_hog"));
        let later = watch.scan(&snap, 1301);
        let hogs: Vec<_> = later.iter().filter(|d| d.rule == "host.cpu_hog").collect();
        assert_eq!(hogs.len(), 1);
        assert_eq!(hogs[0].key, "spin");
        snap.processes[2].cpu = 5.0;
        watch.scan(&snap, 1302);
        snap.processes[2].cpu = 99.0;
        assert!(!watch.scan(&snap, 1310).iter().any(|d| d.rule == "host.cpu_hog"));
    }

    #[test]
    fn disk_and_memory_thresholds() {
        let mut snap = Snapshot::default();
        snap.disks = vec![
            DiskInfo { name: "sda1".into(), mount: "/".into(), fs: "ext4".into(), total: 100, used: 95, read_bps: 0.0, write_bps: 0.0 },
            DiskInfo { name: "loop0".into(), mount: "/snap/core/1".into(), fs: "squashfs".into(), total: 100, used: 100, read_bps: 0.0, write_bps: 0.0 },
        ];
        snap.mem = MemInfo { total: 1000, used: 980, available: 20, swap_total: 0, swap_used: 0 };
        let mut streak = 0;
        let a = resource_detections(&snap, &mut streak, 1);
        assert_eq!(a.iter().filter(|d| d.rule == "host.disk_full").count(), 1);
        assert!(!a.iter().any(|d| d.rule == "host.memory_pressure"));
        resource_detections(&snap, &mut streak, 2);
        let c = resource_detections(&snap, &mut streak, 3);
        assert!(c.iter().any(|d| d.rule == "host.memory_pressure"));
    }
}
