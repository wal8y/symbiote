use std::collections::{HashMap, VecDeque};
use std::fs::File;
use std::io::{Read, Seek, SeekFrom};
use std::net::IpAddr;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::detect::Detection;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuthKind {
    Failure,
    InvalidUser,
    Success,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthEvent {
    pub kind: AuthKind,
    pub user: Option<String>,
    pub ip: String,
    pub method: Option<String>,
    pub counted: bool,
}

fn clean_ip(token: &str) -> Option<String> {
    let token = token.trim().trim_start_matches('[').trim_end_matches([']', ',', ';']);
    let token = token.strip_prefix("::ffff:").unwrap_or(token);
    token.parse::<IpAddr>().ok().map(|ip| ip.to_string())
}

fn after<'a>(text: &'a str, marker: &str) -> Option<&'a str> {
    text.find(marker).map(|i| &text[i + marker.len()..])
}

fn first_word(text: &str) -> Option<&str> {
    text.split_whitespace().next()
}

fn kv(text: &str, key: &str) -> Option<String> {
    let mut search = text;
    while let Some(idx) = search.find(key) {
        let boundary = idx == 0 || search.as_bytes()[idx - 1] == b' ';
        let rest = &search[idx + key.len()..];
        if boundary {
            let value = rest.split_whitespace().next().unwrap_or("");
            if rest.starts_with(' ') || value.is_empty() {
                return None;
            }
            return Some(value.to_string());
        }
        search = rest;
    }
    None
}

pub fn parse_auth_line(line: &str) -> Option<AuthEvent> {
    if let Some(rest) = after(line, "Failed ") {
        let method = first_word(rest)?.to_string();
        let mut tail = after(rest, " for ")?;
        let invalid = tail.starts_with("invalid user ");
        if invalid {
            tail = &tail["invalid user ".len()..];
        }
        let from = tail.rfind(" from ")?;
        let user = tail[..from].trim();
        let ip = clean_ip(first_word(&tail[from + 6..])?)?;
        return Some(AuthEvent {
            kind: AuthKind::Failure,
            user: (!user.is_empty()).then(|| user.to_string()),
            ip,
            method: Some(method),
            counted: !invalid,
        });
    }
    if let Some(rest) = after(line, "Accepted ") {
        let method = first_word(rest)?.to_string();
        let tail = after(rest, " for ")?;
        let from = tail.rfind(" from ")?;
        let user = tail[..from].trim();
        let ip = clean_ip(first_word(&tail[from + 6..])?)?;
        return Some(AuthEvent {
            kind: AuthKind::Success,
            user: (!user.is_empty()).then(|| user.to_string()),
            ip,
            method: Some(method),
            counted: false,
        });
    }
    if let Some(rest) = after(line, "Invalid user ") {
        let from = rest.rfind(" from ")?;
        let user = rest[..from].trim();
        let ip = clean_ip(first_word(&rest[from + 6..])?)?;
        return Some(AuthEvent {
            kind: AuthKind::InvalidUser,
            user: (!user.is_empty()).then(|| user.to_string()),
            ip,
            method: None,
            counted: true,
        });
    }
    if line.contains("authentication failure;") {
        let ip = clean_ip(&kv(line, "rhost=")?)?;
        let from_sshd = line.contains("(sshd:") || line.contains("sshd[");
        return Some(AuthEvent {
            kind: AuthKind::Failure,
            user: kv(line, "user="),
            ip,
            method: Some("pam".into()),
            counted: !from_sshd,
        });
    }
    None
}

pub struct BruteForce {
    window_secs: u64,
    threshold: usize,
    failures: HashMap<String, VecDeque<u64>>,
    alerted: HashMap<String, u64>,
}

impl BruteForce {
    pub fn new(window_secs: u64, threshold: usize) -> Self {
        Self { window_secs: window_secs.max(10), threshold: threshold.max(2), failures: HashMap::new(), alerted: HashMap::new() }
    }

    pub fn threshold(&self) -> usize {
        self.threshold
    }

    pub fn window_secs(&self) -> u64 {
        self.window_secs
    }

    fn prune(&mut self, now: u64) {
        let cutoff = now.saturating_sub(self.window_secs);
        self.failures.retain(|_, times| {
            while times.front().is_some_and(|t| *t < cutoff) {
                times.pop_front();
            }
            !times.is_empty()
        });
        self.alerted.retain(|_, at| *at >= cutoff);
        if self.failures.len() > 20_000 {
            let mut keys: Vec<(String, u64)> = self.failures.iter().map(|(k, v)| (k.clone(), *v.back().unwrap_or(&0))).collect();
            keys.sort_by_key(|(_, last)| *last);
            for (key, _) in keys.into_iter().take(5_000) {
                self.failures.remove(&key);
            }
        }
    }

    pub fn failures(&self, ip: &str, now: u64) -> usize {
        let cutoff = now.saturating_sub(self.window_secs);
        self.failures.get(ip).map(|t| t.iter().filter(|at| **at >= cutoff).count()).unwrap_or(0)
    }

    pub fn top(&self, now: u64, limit: usize) -> Vec<(String, usize)> {
        let mut out: Vec<(String, usize)> = self.failures.keys().map(|ip| (ip.clone(), self.failures(ip, now))).filter(|(_, n)| *n > 0).collect();
        out.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));
        out.truncate(limit);
        out
    }

    pub fn observe(&mut self, event: &AuthEvent, now: u64) -> Option<Detection> {
        self.prune(now);
        match event.kind {
            AuthKind::Failure | AuthKind::InvalidUser if event.counted => {
                let times = self.failures.entry(event.ip.clone()).or_default();
                times.push_back(now);
                if times.len() > 10_000 {
                    times.pop_front();
                }
                let count = times.len();
                if count >= self.threshold && !self.alerted.contains_key(&event.ip) {
                    self.alerted.insert(event.ip.clone(), now);
                    let minutes = (self.window_secs / 60).max(1);
                    return Some(Detection::new(
                        "host.ssh_bruteforce",
                        &event.ip,
                        if count >= self.threshold * 5 { "critical" } else { "high" },
                        format!("{count} failed logins from {} within {minutes} min", event.ip),
                        Some(event.ip.clone()),
                        now,
                    ));
                }
                None
            }
            AuthKind::Success => {
                let count = self.failures(&event.ip, now);
                if count >= (self.threshold / 2).max(3) {
                    let user = event.user.clone().unwrap_or_else(|| "unknown".into());
                    return Some(Detection::new(
                        "host.ssh_compromise",
                        &format!("{}:{user}", event.ip),
                        "critical",
                        format!("Successful login as {user} from {} after {count} failed attempts", event.ip),
                        Some(event.ip.clone()),
                        now,
                    ));
                }
                None
            }
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct AuthSourceStatus {
    pub source: String,
    pub state: String,
    pub detail: String,
    pub lines: u64,
}

enum Source {
    File(PathBuf),
    Journal,
    Nothing,
}

pub struct AuthTail {
    source: Source,
    offset: u64,
    ino: u64,
    started: bool,
    partial: String,
    cursor: Option<String>,
    status: AuthSourceStatus,
}

#[cfg(unix)]
fn inode(meta: &std::fs::Metadata) -> u64 {
    use std::os::unix::fs::MetadataExt;
    meta.ino()
}

#[cfg(not(unix))]
fn inode(_meta: &std::fs::Metadata) -> u64 {
    0
}

fn journal_available() -> bool {
    cfg!(target_os = "linux")
        && std::env::var_os("PATH")
            .map(|paths| std::env::split_paths(&paths).any(|dir| dir.join("journalctl").is_file()))
            .unwrap_or(false)
}

impl AuthTail {
    pub fn from_env() -> Self {
        let configured = std::env::var("SYMBIOTE_AUTH_LOG").ok().filter(|v| !v.trim().is_empty());
        let source = match configured {
            Some(path) if path == "journald" => Source::Journal,
            Some(path) if path == "off" => Source::Nothing,
            Some(path) => Source::File(PathBuf::from(path)),
            None => ["/var/log/auth.log", "/var/log/secure"]
                .iter()
                .map(PathBuf::from)
                .find(|p| p.exists())
                .map(Source::File)
                .unwrap_or_else(|| if journal_available() { Source::Journal } else { Source::Nothing }),
        };
        Self::with_source(source)
    }

    pub fn file(path: PathBuf) -> Self {
        Self::with_source(Source::File(path))
    }

    fn with_source(source: Source) -> Self {
        let name = match &source {
            Source::File(path) => path.display().to_string(),
            Source::Journal => "journald".into(),
            Source::Nothing => "none".into(),
        };
        Self {
            source,
            offset: 0,
            ino: 0,
            started: false,
            partial: String::new(),
            cursor: None,
            status: AuthSourceStatus { source: name, state: "starting".into(), detail: String::new(), lines: 0 },
        }
    }

    pub fn status(&self) -> AuthSourceStatus {
        self.status.clone()
    }

    pub fn poll(&mut self) -> Vec<String> {
        let lines = match &self.source {
            Source::File(path) => {
                let path = path.clone();
                self.poll_file(&path)
            }
            Source::Journal => self.poll_journal(),
            Source::Nothing => {
                self.status.state = "unavailable".into();
                self.status.detail = "no auth log found (set SYMBIOTE_AUTH_LOG to a file path or journald)".into();
                Vec::new()
            }
        };
        self.status.lines += lines.len() as u64;
        lines
    }

    fn poll_file(&mut self, path: &PathBuf) -> Vec<String> {
        let mut file = match File::open(path) {
            Ok(file) => file,
            Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => {
                self.status.state = "needs_permission".into();
                self.status.detail = format!("cannot read {}: add the Symbiote user to the adm group (Debian/Ubuntu) or grant read access", path.display());
                self.started = true;
                self.offset = 0;
                return Vec::new();
            }
            Err(_) => {
                self.status.state = "unavailable".into();
                self.status.detail = format!("{} does not exist yet", path.display());
                self.started = true;
                self.offset = 0;
                self.ino = 0;
                return Vec::new();
            }
        };
        let Ok(meta) = file.metadata() else { return Vec::new() };
        let len = meta.len();
        let ino = inode(&meta);
        self.status.state = "ok".into();
        self.status.detail = format!("tailing {}", path.display());
        if !self.started {
            self.started = true;
            self.offset = len;
            self.ino = ino;
            return Vec::new();
        }
        if ino != self.ino || len < self.offset {
            self.offset = 0;
            self.ino = ino;
            self.partial.clear();
        }
        if len == self.offset {
            return Vec::new();
        }
        if file.seek(SeekFrom::Start(self.offset)).is_err() {
            return Vec::new();
        }
        let mut buf = Vec::new();
        let max = 4 * 1024 * 1024u64;
        let read = file.take(max).read_to_end(&mut buf).unwrap_or(0);
        self.offset += read as u64;
        self.split(&String::from_utf8_lossy(&buf))
    }

    fn split(&mut self, chunk: &str) -> Vec<String> {
        let mut text = std::mem::take(&mut self.partial);
        text.push_str(chunk);
        let mut lines: Vec<String> = text.split('\n').map(|l| l.trim_end_matches('\r').to_string()).collect();
        self.partial = lines.pop().unwrap_or_default();
        if self.partial.len() > 64 * 1024 {
            self.partial.clear();
        }
        lines.retain(|l| !l.is_empty());
        lines
    }

    fn poll_journal(&mut self) -> Vec<String> {
        let mut cmd = std::process::Command::new("journalctl");
        cmd.args(["-u", "ssh", "-u", "sshd", "-o", "cat", "--no-pager", "--show-cursor", "-q"]);
        match &self.cursor {
            Some(cursor) => {
                cmd.arg(format!("--after-cursor={cursor}"));
            }
            None => {
                cmd.args(["-n", "0"]);
            }
        }
        let output = match cmd.stdin(std::process::Stdio::null()).output() {
            Ok(output) => output,
            Err(err) => {
                self.status.state = "unavailable".into();
                self.status.detail = format!("journalctl failed: {err}");
                return Vec::new();
            }
        };
        let stderr = String::from_utf8_lossy(&output.stderr).to_lowercase();
        if stderr.contains("insufficient permissions") || stderr.contains("not seeing messages") || stderr.contains("permission denied") {
            self.status.state = "needs_permission".into();
            self.status.detail = "journald hides system logs from this user: add it to the systemd-journal or adm group".into();
        } else {
            self.status.state = "ok".into();
            self.status.detail = "reading sshd from journald".into();
        }
        let text = String::from_utf8_lossy(&output.stdout);
        let mut lines = Vec::new();
        for line in text.lines() {
            if let Some(cursor) = line.strip_prefix("-- cursor: ") {
                self.cursor = Some(cursor.trim().to_string());
            } else if !line.trim().is_empty() {
                lines.push(line.to_string());
            }
        }
        if self.cursor.is_none() && self.status.state == "ok" {
            self.status.detail = "journald has no sshd entries yet".into();
        }
        lines
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_openssh_failures_and_successes() {
        let fail = parse_auth_line("Dec 16 10:00:01 vps sshd[811]: Failed password for root from 203.0.113.7 port 51122 ssh2").unwrap();
        assert_eq!(fail.kind, AuthKind::Failure);
        assert_eq!(fail.user.as_deref(), Some("root"));
        assert_eq!(fail.ip, "203.0.113.7");
        assert_eq!(fail.method.as_deref(), Some("password"));
        assert!(fail.counted);

        let iso = parse_auth_line("2026-12-16T10:00:01.123456+00:00 vps sshd[811]: Failed publickey for deploy from 2001:db8::5 port 40000 ssh2: ED25519 SHA256:abc").unwrap();
        assert_eq!(iso.ip, "2001:db8::5");
        assert_eq!(iso.method.as_deref(), Some("publickey"));

        let ok = parse_auth_line("Dec 16 10:00:09 vps sshd[812]: Accepted publickey for alice from 198.51.100.4 port 2222 ssh2: RSA SHA256:xyz").unwrap();
        assert_eq!(ok.kind, AuthKind::Success);
        assert_eq!(ok.user.as_deref(), Some("alice"));
        assert_eq!(ok.ip, "198.51.100.4");

        let journal = parse_auth_line("Failed password for admin from 192.0.2.9 port 1 ssh2").unwrap();
        assert_eq!(journal.ip, "192.0.2.9");
    }

    #[test]
    fn parses_invalid_user_lines() {
        let invalid = parse_auth_line("Dec 16 10:00:02 vps sshd[900]: Invalid user oracle from 203.0.113.8 port 4444").unwrap();
        assert_eq!(invalid.kind, AuthKind::InvalidUser);
        assert_eq!(invalid.user.as_deref(), Some("oracle"));
        assert!(invalid.counted);

        let empty = parse_auth_line("sshd[900]: Invalid user  from 203.0.113.8 port 4444").unwrap();
        assert_eq!(empty.user, None);

        let failed = parse_auth_line("sshd[900]: Failed password for invalid user oracle from 203.0.113.8 port 4444 ssh2").unwrap();
        assert_eq!(failed.kind, AuthKind::Failure);
        assert_eq!(failed.user.as_deref(), Some("oracle"));
        assert!(!failed.counted);
    }

    #[test]
    fn parses_pam_failures() {
        let pam = parse_auth_line("Dec 16 10:00:03 vps sshd[901]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.9  user=root").unwrap();
        assert_eq!(pam.kind, AuthKind::Failure);
        assert_eq!(pam.ip, "203.0.113.9");
        assert_eq!(pam.user.as_deref(), Some("root"));
        assert!(!pam.counted);

        let other = parse_auth_line("Dec 16 10:00:03 vps vsftpd: pam_unix(vsftpd:auth): authentication failure; logname= uid=0 euid=0 tty=ftp ruser=bob rhost=::ffff:203.0.113.10").unwrap();
        assert_eq!(other.ip, "203.0.113.10");
        assert!(other.counted);

        assert!(parse_auth_line("pam_unix(sudo:auth): authentication failure; logname=bob uid=1000 euid=0 tty=/dev/pts/0 ruser=bob rhost=  user=bob").is_none());
        assert!(parse_auth_line("Dec 16 10:00:03 vps CRON[1]: pam_unix(cron:session): session opened for user root").is_none());
    }

    fn failure(ip: &str) -> AuthEvent {
        AuthEvent { kind: AuthKind::Failure, user: Some("root".into()), ip: ip.into(), method: Some("password".into()), counted: true }
    }

    #[test]
    fn brute_force_window() {
        let mut bf = BruteForce::new(600, 5);
        for i in 0..4 {
            assert!(bf.observe(&failure("203.0.113.7"), 1000 + i).is_none());
        }
        let hit = bf.observe(&failure("203.0.113.7"), 1004).expect("threshold reached");
        assert_eq!(hit.rule, "host.ssh_bruteforce");
        assert_eq!(hit.key, "203.0.113.7");
        assert!(bf.observe(&failure("203.0.113.7"), 1005).is_none());

        let mut slow = BruteForce::new(600, 5);
        for i in 0..10 {
            assert!(slow.observe(&failure("198.51.100.1"), 1000 + i * 700).is_none());
        }
        assert_eq!(slow.failures("198.51.100.1", 1000 + 9 * 700), 1);
    }

    #[test]
    fn success_after_failures_is_flagged() {
        let mut bf = BruteForce::new(600, 10);
        for i in 0..6 {
            bf.observe(&failure("203.0.113.7"), 100 + i);
        }
        let ok = AuthEvent { kind: AuthKind::Success, user: Some("root".into()), ip: "203.0.113.7".into(), method: Some("password".into()), counted: false };
        let hit = bf.observe(&ok, 120).expect("compromise");
        assert_eq!(hit.rule, "host.ssh_compromise");
        assert_eq!(hit.severity, "critical");
        let clean = AuthEvent { ip: "198.51.100.2".into(), ..ok };
        assert!(bf.observe(&clean, 121).is_none());
    }

    #[test]
    fn uncounted_events_do_not_add_up() {
        let mut bf = BruteForce::new(600, 3);
        let pam = AuthEvent { counted: false, ..failure("203.0.113.1") };
        for i in 0..10 {
            assert!(bf.observe(&pam, i).is_none());
        }
        assert_eq!(bf.failures("203.0.113.1", 10), 0);
    }

    #[test]
    fn tail_follows_appends_and_rotation() {
        let dir = std::env::temp_dir().join(format!("symbiote-tail-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("auth.log");
        std::fs::write(&path, "old line\n").unwrap();
        let mut tail = AuthTail::file(path.clone());
        assert!(tail.poll().is_empty());
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new().append(true).open(&path).unwrap();
        writeln!(f, "first").unwrap();
        write!(f, "sec").unwrap();
        f.flush().unwrap();
        assert_eq!(tail.poll(), vec!["first".to_string()]);
        writeln!(f, "ond").unwrap();
        f.flush().unwrap();
        assert_eq!(tail.poll(), vec!["second".to_string()]);
        std::fs::remove_file(&path).unwrap();
        std::fs::write(&path, "after rotate\n").unwrap();
        assert_eq!(tail.poll(), vec!["after rotate".to_string()]);
        assert_eq!(tail.status().state, "ok");
        std::fs::remove_dir_all(&dir).ok();
    }
}
