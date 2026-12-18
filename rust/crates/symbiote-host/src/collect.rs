use std::collections::HashMap;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};
use sysinfo::{Components, CpuRefreshKind, Disks, MemoryRefreshKind, Networks, ProcessRefreshKind, ProcessesToUpdate, System, ThreadKind, UpdateKind, Users};

use crate::ports::{listening_ports, ListenPort};
use crate::redact::{redact_command, truncate};

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HostInfo {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub arch: String,
    pub cpu_brand: String,
    pub uptime: u64,
    pub load: [f64; 3],
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CoreInfo {
    pub usage: f32,
    pub freq: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct CpuInfo {
    pub total: f32,
    pub cores: Vec<CoreInfo>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct MemInfo {
    pub total: u64,
    pub used: u64,
    pub available: u64,
    pub swap_total: u64,
    pub swap_used: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct DiskInfo {
    pub name: String,
    pub mount: String,
    pub fs: String,
    pub total: u64,
    pub used: u64,
    pub read_bps: f64,
    pub write_bps: f64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct NetInfo {
    pub iface: String,
    pub rx_bps: f64,
    pub tx_bps: f64,
    pub rx_total: u64,
    pub tx_total: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct TempInfo {
    pub label: String,
    pub celsius: f32,
    pub critical: Option<f32>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct ProcInfo {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub name: String,
    pub user: Option<String>,
    pub cpu: f32,
    pub mem: u64,
    pub cmd: String,
    pub start: u64,
    pub exe: Option<String>,
    pub status: String,
    pub deleted: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Snapshot {
    pub host: HostInfo,
    pub taken_at: u64,
    pub cpu: CpuInfo,
    pub mem: MemInfo,
    pub disks: Vec<DiskInfo>,
    pub net: Vec<NetInfo>,
    pub temps: Vec<TempInfo>,
    pub processes: Vec<ProcInfo>,
    pub process_count: usize,
    pub ports: Vec<ListenPort>,
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct HistoryPoint {
    pub t: u64,
    pub cpu: f32,
    pub cores: Vec<f32>,
    pub mem: f32,
    pub swap: f32,
    pub rx: f64,
    pub tx: f64,
    pub read: f64,
    pub write: f64,
}

fn pct(used: u64, total: u64) -> f32 {
    if total == 0 { 0.0 } else { (used as f64 / total as f64 * 100.0) as f32 }
}

impl Snapshot {
    pub fn point(&self) -> HistoryPoint {
        HistoryPoint {
            t: self.taken_at,
            cpu: self.cpu.total,
            cores: self.cpu.cores.iter().map(|c| c.usage).collect(),
            mem: pct(self.mem.used, self.mem.total),
            swap: pct(self.mem.swap_used, self.mem.swap_total),
            rx: self.net.iter().map(|n| n.rx_bps).sum(),
            tx: self.net.iter().map(|n| n.tx_bps).sum(),
            read: self.disks.iter().map(|d| d.read_bps).sum(),
            write: self.disks.iter().map(|d| d.write_bps).sum(),
        }
    }

    pub fn sort_processes(&mut self, by: &str) {
        match by {
            "mem" => self.processes.sort_by(|a, b| b.mem.cmp(&a.mem)),
            "pid" => self.processes.sort_by_key(|p| p.pid),
            "name" => self.processes.sort_by(|a, b| a.name.to_lowercase().cmp(&b.name.to_lowercase())),
            _ => self.processes.sort_by(|a, b| b.cpu.partial_cmp(&a.cpu).unwrap_or(std::cmp::Ordering::Equal).then(b.mem.cmp(&a.mem))),
        }
    }

    pub fn trimmed(&self, processes: usize) -> Snapshot {
        let mut out = self.clone();
        out.sort_processes("cpu");
        out.processes.truncate(processes);
        out
    }
}

pub fn now_ms() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_millis() as u64).unwrap_or(0)
}

#[cfg(target_os = "linux")]
fn exe_deleted(pid: u32) -> bool {
    std::fs::read_link(format!("/proc/{pid}/exe")).map(|p| p.to_string_lossy().ends_with(" (deleted)")).unwrap_or(false)
}

#[cfg(not(target_os = "linux"))]
fn exe_deleted(_pid: u32) -> bool {
    false
}

pub struct Collector {
    sys: System,
    networks: Networks,
    disks: Disks,
    components: Components,
    users: Users,
    last: Instant,
    users_at: Instant,
    components_at: Instant,
    ports_at: Option<Instant>,
    ports: Vec<ListenPort>,
    cmd_cache: HashMap<(u32, u64), (String, bool)>,
    static_info: HostInfo,
}

impl Default for Collector {
    fn default() -> Self {
        Self::new()
    }
}

impl Collector {
    pub fn new() -> Self {
        sysinfo::set_open_files_limit(0);
        let mut sys = System::new();
        sys.refresh_cpu_specifics(CpuRefreshKind::nothing().with_cpu_usage().with_frequency());
        sys.refresh_memory_specifics(MemoryRefreshKind::everything());
        sys.refresh_processes_specifics(ProcessesToUpdate::All, true, Self::proc_kind());
        let brand = sys.cpus().first().map(|c| c.brand().trim().to_string()).unwrap_or_default();
        let static_info = HostInfo {
            hostname: System::host_name().unwrap_or_else(|| "unknown".into()),
            os: System::long_os_version().or_else(System::name).unwrap_or_else(|| std::env::consts::OS.into()),
            kernel: System::kernel_version().unwrap_or_default(),
            arch: std::env::consts::ARCH.into(),
            cpu_brand: brand,
            uptime: 0,
            load: [0.0; 3],
        };
        let now = Instant::now();
        Self {
            sys,
            networks: Networks::new_with_refreshed_list(),
            disks: Disks::new_with_refreshed_list(),
            components: Components::new_with_refreshed_list(),
            users: Users::new_with_refreshed_list(),
            last: now,
            users_at: now,
            components_at: now,
            ports_at: None,
            ports: Vec::new(),
            cmd_cache: HashMap::new(),
            static_info,
        }
    }

    fn proc_kind() -> ProcessRefreshKind {
        ProcessRefreshKind::nothing()
            .with_cpu()
            .with_memory()
            .with_exe(UpdateKind::OnlyIfNotSet)
            .with_cmd(UpdateKind::OnlyIfNotSet)
            .with_user(UpdateKind::OnlyIfNotSet)
            .without_tasks()
    }

    pub fn hostname(&self) -> &str {
        &self.static_info.hostname
    }

    pub fn sample(&mut self, ports_every: std::time::Duration) -> Snapshot {
        let now = Instant::now();
        let elapsed = now.duration_since(self.last).as_secs_f64().max(0.001);
        self.last = now;
        self.sys.refresh_cpu_specifics(CpuRefreshKind::nothing().with_cpu_usage().with_frequency());
        self.sys.refresh_memory_specifics(MemoryRefreshKind::everything());
        self.sys.refresh_processes_specifics(ProcessesToUpdate::All, true, Self::proc_kind());
        self.networks.refresh(true);
        self.disks.refresh(true);
        if now.duration_since(self.users_at).as_secs() >= 60 {
            self.users.refresh();
            self.users_at = now;
        }
        if now.duration_since(self.components_at).as_secs() >= 5 {
            self.components.refresh(true);
            self.components_at = now;
        }
        if self.ports_at.is_none_or(|at| now.duration_since(at) >= ports_every) {
            self.ports = listening_ports();
            self.ports_at = Some(now);
        }

        let mut info = self.static_info.clone();
        let load = System::load_average();
        info.uptime = System::uptime();
        info.load = [load.one, load.five, load.fifteen];

        let cpu = CpuInfo {
            total: self.sys.global_cpu_usage(),
            cores: self.sys.cpus().iter().map(|c| CoreInfo { usage: c.cpu_usage(), freq: c.frequency() }).collect(),
        };
        let mem = MemInfo {
            total: self.sys.total_memory(),
            used: self.sys.used_memory(),
            available: self.sys.available_memory(),
            swap_total: self.sys.total_swap(),
            swap_used: self.sys.used_swap(),
        };
        let mut disks: Vec<DiskInfo> = self
            .disks
            .list()
            .iter()
            .map(|d| {
                let usage = d.usage();
                DiskInfo {
                    name: d.name().to_string_lossy().into_owned(),
                    mount: d.mount_point().to_string_lossy().into_owned(),
                    fs: d.file_system().to_string_lossy().into_owned(),
                    total: d.total_space(),
                    used: d.total_space().saturating_sub(d.available_space()),
                    read_bps: usage.read_bytes as f64 / elapsed,
                    write_bps: usage.written_bytes as f64 / elapsed,
                }
            })
            .filter(|d| d.total > 0 && !d.mount.starts_with("/snap/") && d.fs != "squashfs")
            .collect();
        disks.sort_by(|a, b| a.mount.cmp(&b.mount));
        let mut net: Vec<NetInfo> = self
            .networks
            .iter()
            .map(|(name, data)| NetInfo {
                iface: name.clone(),
                rx_bps: data.received() as f64 / elapsed,
                tx_bps: data.transmitted() as f64 / elapsed,
                rx_total: data.total_received(),
                tx_total: data.total_transmitted(),
            })
            .collect();
        net.sort_by(|a, b| a.iface.cmp(&b.iface));
        let temps: Vec<TempInfo> = self
            .components
            .iter()
            .filter_map(|c| c.temperature().filter(|t| t.is_finite() && *t > 0.0).map(|t| TempInfo { label: c.label().to_string(), celsius: t, critical: c.critical() }))
            .take(32)
            .collect();

        let mut alive = std::collections::HashSet::new();
        let mut processes = Vec::with_capacity(self.sys.processes().len());
        for (pid, p) in self.sys.processes() {
            if p.thread_kind() == Some(ThreadKind::Userland) {
                continue;
            }
            let pid = pid.as_u32();
            let start = p.start_time();
            alive.insert((pid, start));
            let (cmd, deleted) = self
                .cmd_cache
                .entry((pid, start))
                .or_insert_with(|| {
                    let args: Vec<String> = p.cmd().iter().map(|a| a.to_string_lossy().into_owned()).collect();
                    (redact_command(&args, 300), exe_deleted(pid))
                })
                .clone();
            processes.push(ProcInfo {
                pid,
                ppid: p.parent().map(|pp| pp.as_u32()),
                name: truncate(&p.name().to_string_lossy(), 64),
                user: p.user_id().and_then(|uid| self.users.get_user_by_id(uid)).map(|u| u.name().to_string()).or_else(|| p.user_id().map(|u| u.to_string())),
                cpu: p.cpu_usage(),
                mem: p.memory(),
                cmd,
                start,
                exe: p.exe().map(|e| truncate(&e.to_string_lossy().replace(" (deleted)", ""), 200)),
                status: p.status().to_string(),
                deleted,
            });
        }
        self.cmd_cache.retain(|k, _| alive.contains(k));
        let names: HashMap<u32, String> = processes.iter().map(|p| (p.pid, p.name.clone())).collect();
        let mut ports = self.ports.clone();
        for port in &mut ports {
            if port.process.is_none() {
                if let Some(name) = port.pid.and_then(|pid| names.get(&pid)) {
                    port.process = Some(name.clone());
                }
            }
        }
        let process_count = processes.len();
        let mut snap = Snapshot { host: info, taken_at: now_ms(), cpu, mem, disks, net, temps, processes, process_count, ports };
        snap.sort_processes("cpu");
        snap
    }
}
