use std::collections::HashSet;
use std::net::{Ipv4Addr, Ipv6Addr};

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenPort {
    pub proto: String,
    pub addr: String,
    pub port: u16,
    pub pid: Option<u32>,
    pub process: Option<String>,
}

impl ListenPort {
    pub fn key(&self) -> String {
        format!("{}/{}", self.proto, self.port)
    }

    pub fn exposed(&self) -> bool {
        !(self.addr.starts_with("127.") || self.addr == "::1")
    }
}

fn decode_addr(hex: &str) -> Option<String> {
    match hex.len() {
        8 => {
            let raw = u32::from_str_radix(hex, 16).ok()?;
            Some(Ipv4Addr::from(raw.to_ne_bytes()).to_string())
        }
        32 => {
            let mut bytes = [0u8; 16];
            for i in 0..4 {
                let word = u32::from_str_radix(&hex[i * 8..i * 8 + 8], 16).ok()?;
                bytes[i * 4..i * 4 + 4].copy_from_slice(&word.to_ne_bytes());
            }
            let v6 = Ipv6Addr::from(bytes);
            Some(match v6.to_ipv4_mapped() {
                Some(v4) => v4.to_string(),
                None => v6.to_string(),
            })
        }
        _ => None,
    }
}

pub fn parse_proc_net(text: &str, proto: &str) -> Vec<(ListenPort, u64)> {
    let want = if proto == "tcp" { "0A" } else { "07" };
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 10 || cols[3] != want {
            continue;
        }
        let Some((addr_hex, port_hex)) = cols[1].split_once(':') else { continue };
        let Some(addr) = decode_addr(addr_hex) else { continue };
        let Ok(port) = u16::from_str_radix(port_hex, 16) else { continue };
        if proto == "udp" {
            let remote_port = cols[2].split_once(':').map(|(_, p)| p).unwrap_or("0000");
            if remote_port != "0000" {
                continue;
            }
        }
        let inode = cols[9].parse::<u64>().unwrap_or(0);
        out.push((ListenPort { proto: proto.into(), addr, port, pid: None, process: None }, inode));
    }
    out
}

pub fn parse_lsof(text: &str) -> Vec<ListenPort> {
    let mut out = Vec::new();
    for line in text.lines().skip(1) {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 9 {
            continue;
        }
        let proto = match cols[7] {
            "TCP" => "tcp",
            "UDP" => "udp",
            _ => continue,
        };
        if proto == "tcp" && !line.contains("(LISTEN)") {
            continue;
        }
        let name = cols[8];
        if name.contains("->") {
            continue;
        }
        let Some((addr, port)) = name.rsplit_once(':') else { continue };
        let Ok(port) = port.parse::<u16>() else { continue };
        let addr = addr.trim_start_matches('[').trim_end_matches(']');
        let addr = if addr == "*" { "0.0.0.0".to_string() } else { addr.to_string() };
        out.push(ListenPort { proto: proto.into(), addr, port, pid: cols[1].parse().ok(), process: Some(cols[0].replace("\\x20", " ")) });
    }
    out
}

pub fn parse_netstat(text: &str) -> Vec<ListenPort> {
    let mut out = Vec::new();
    for line in text.lines() {
        let cols: Vec<&str> = line.split_whitespace().collect();
        if cols.len() < 4 {
            continue;
        }
        let proto = match cols[0].to_ascii_uppercase().as_str() {
            "TCP" if cols.len() >= 5 && cols[3] == "LISTENING" => "tcp",
            "UDP" if cols[2] == "*:*" => "udp",
            _ => continue,
        };
        let Some((addr, port)) = cols[1].rsplit_once(':') else { continue };
        let Ok(port) = port.parse::<u16>() else { continue };
        let pid = cols.last().and_then(|p| p.parse().ok());
        let addr = addr.trim_start_matches('[').trim_end_matches(']').to_string();
        out.push(ListenPort { proto: proto.into(), addr, port, pid, process: None });
    }
    out
}

#[cfg(target_os = "linux")]
fn socket_owners() -> std::collections::HashMap<u64, (u32, String)> {
    let mut owners = std::collections::HashMap::new();
    let Ok(entries) = std::fs::read_dir("/proc") else { return owners };
    for entry in entries.flatten() {
        let Some(pid) = entry.file_name().to_str().and_then(|s| s.parse::<u32>().ok()) else { continue };
        let Ok(fds) = std::fs::read_dir(entry.path().join("fd")) else { continue };
        let mut name: Option<String> = None;
        for fd in fds.flatten() {
            let Ok(target) = std::fs::read_link(fd.path()) else { continue };
            let target = target.to_string_lossy();
            let Some(inode) = target.strip_prefix("socket:[").and_then(|s| s.strip_suffix(']')).and_then(|s| s.parse::<u64>().ok()) else { continue };
            let comm = name.get_or_insert_with(|| std::fs::read_to_string(entry.path().join("comm")).map(|s| s.trim().to_string()).unwrap_or_default());
            owners.entry(inode).or_insert((pid, comm.clone()));
        }
    }
    owners
}

#[cfg(target_os = "linux")]
pub fn listening_ports() -> Vec<ListenPort> {
    let mut found = Vec::new();
    for (file, proto) in [("/proc/net/tcp", "tcp"), ("/proc/net/tcp6", "tcp"), ("/proc/net/udp", "udp"), ("/proc/net/udp6", "udp")] {
        if let Ok(text) = std::fs::read_to_string(file) {
            found.extend(parse_proc_net(&text, proto));
        }
    }
    let owners = socket_owners();
    let mut out: Vec<ListenPort> = found
        .into_iter()
        .map(|(mut port, inode)| {
            if let Some((pid, name)) = owners.get(&inode) {
                port.pid = Some(*pid);
                port.process = Some(name.clone());
            }
            port
        })
        .collect();
    dedupe(&mut out);
    out
}

#[cfg(target_os = "macos")]
pub fn listening_ports() -> Vec<ListenPort> {
    let output = std::process::Command::new("lsof").args(["-nP", "-iTCP", "-sTCP:LISTEN", "-iUDP"]).output();
    let mut out = output.map(|o| parse_lsof(&String::from_utf8_lossy(&o.stdout))).unwrap_or_default();
    dedupe(&mut out);
    out
}

#[cfg(target_os = "windows")]
pub fn listening_ports() -> Vec<ListenPort> {
    let output = std::process::Command::new("netstat").args(["-ano"]).output();
    let mut out = output.map(|o| parse_netstat(&String::from_utf8_lossy(&o.stdout))).unwrap_or_default();
    dedupe(&mut out);
    out
}

#[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
pub fn listening_ports() -> Vec<ListenPort> {
    Vec::new()
}

pub fn dedupe(ports: &mut Vec<ListenPort>) {
    let mut seen = HashSet::new();
    ports.retain(|p| seen.insert((p.proto.clone(), p.addr.clone(), p.port)));
    ports.sort_by(|a, b| a.proto.cmp(&b.proto).then(a.port.cmp(&b.port)).then(a.addr.cmp(&b.addr)));
}

pub struct PortBaseline {
    learn_until: u64,
    known: HashSet<String>,
}

impl PortBaseline {
    pub fn new(now: u64, learn_secs: u64) -> Self {
        Self { learn_until: now + learn_secs, known: HashSet::new() }
    }

    pub fn learning(&self, now: u64) -> bool {
        now < self.learn_until
    }

    pub fn learn_remaining(&self, now: u64) -> u64 {
        self.learn_until.saturating_sub(now)
    }

    pub fn known(&self) -> usize {
        self.known.len()
    }

    pub fn observe(&mut self, ports: &[ListenPort], now: u64) -> Vec<ListenPort> {
        let learning = self.learning(now);
        let mut fresh = Vec::new();
        for port in ports {
            if port.proto == "udp" && port.port >= 1024 {
                continue;
            }
            if self.known.insert(port.key()) && !learning {
                fresh.push(port.clone());
            }
        }
        fresh
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TCP: &str = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:1F90 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 41234 1 0000000000000000 100 0 0 10 0
   1: 00000000:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 1111 1 0000000000000000 100 0 0 10 0
   2: 0100007F:1F90 0100007F:D431 01 00000000:00000000 00:00000000 00000000  1000        0 5555 1 0000000000000000 20 4 30 10 -1";

    const TCP6: &str = "  sl  local_address                         remote_address                        st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 00000000000000000000000001000000:0050 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 2222 1 0000000000000000 100 0 0 10 0
   1: 0000000000000000FFFF00000100007F:1A0B 00000000000000000000000000000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 3333 1 0000000000000000 100 0 0 10 0";

    #[test]
    fn parses_proc_net_listeners() {
        let v4 = parse_proc_net(TCP, "tcp");
        assert_eq!(v4.len(), 2);
        assert_eq!(v4[0].0.addr, "127.0.0.1");
        assert_eq!(v4[0].0.port, 8080);
        assert_eq!(v4[0].1, 41234);
        assert_eq!(v4[1].0.addr, "0.0.0.0");
        assert_eq!(v4[1].0.port, 22);
        let v6 = parse_proc_net(TCP6, "tcp");
        assert_eq!(v6[0].0.addr, "::1");
        assert_eq!(v6[0].0.port, 80);
        assert_eq!(v6[1].0.addr, "127.0.0.1");
        assert_eq!(v6[1].0.port, 6667);
    }

    #[test]
    fn parses_lsof_and_netstat() {
        let lsof = "COMMAND   PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\nnginx     812 root    6u  IPv4 0x1      0t0  TCP *:80 (LISTEN)\nmDNSResp  90 root    7u  IPv6 0x2      0t0  UDP [::1]:5353\ncurl     99 me    5u  IPv4 0x3      0t0  TCP 10.0.0.2:5000->1.1.1.1:443 (ESTABLISHED)";
        let ports = parse_lsof(lsof);
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0].port, 80);
        assert_eq!(ports[0].pid, Some(812));
        assert_eq!(ports[1].addr, "::1");
        let netstat = "  Proto  Local Address          Foreign Address        State           PID\n  TCP    0.0.0.0:135            0.0.0.0:0              LISTENING       1032\n  TCP    10.0.0.5:5000          1.1.1.1:443            ESTABLISHED     44\n  UDP    0.0.0.0:123            *:*                                    2200";
        let ports = parse_netstat(netstat);
        assert_eq!(ports.len(), 2);
        assert_eq!(ports[0].port, 135);
        assert_eq!(ports[0].pid, Some(1032));
        assert_eq!(ports[1].proto, "udp");
    }

    fn port(proto: &str, port: u16) -> ListenPort {
        ListenPort { proto: proto.into(), addr: "0.0.0.0".into(), port, pid: None, process: None }
    }

    #[test]
    fn baseline_learns_then_flags_new_ports() {
        let mut base = PortBaseline::new(1000, 120);
        assert!(base.observe(&[port("tcp", 22), port("tcp", 80)], 1000).is_empty());
        assert!(base.observe(&[port("tcp", 22), port("tcp", 443)], 1100).is_empty());
        assert!(!base.learning(1120));
        let fresh = base.observe(&[port("tcp", 22), port("tcp", 80), port("tcp", 443), port("tcp", 4444)], 1130);
        assert_eq!(fresh.len(), 1);
        assert_eq!(fresh[0].port, 4444);
        assert!(base.observe(&[port("tcp", 4444)], 1140).is_empty());
        assert!(base.observe(&[port("udp", 50000)], 1150).is_empty());
        assert_eq!(base.observe(&[port("udp", 53)], 1150).len(), 1);
    }
}
