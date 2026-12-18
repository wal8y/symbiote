use std::collections::{BTreeMap, HashMap, HashSet};
use std::path::{Path, PathBuf};

use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::detect::Detection;
use crate::redact::truncate;

const MAX_BYTES: u64 = 512 * 1024;
const MAX_FILES: usize = 2_000;

#[derive(Clone)]
struct Entry {
    hash: String,
    lines: Option<Vec<String>>,
}

#[derive(Debug, Clone, Serialize, Default)]
pub struct IntegrityStatus {
    pub watched: usize,
    pub unreadable: Vec<String>,
    pub last_check: Option<u64>,
}

pub struct Integrity {
    extra: Vec<PathBuf>,
    files: HashMap<PathBuf, Entry>,
    seeded: HashMap<PathBuf, String>,
    unreadable: HashSet<PathBuf>,
    initialized: bool,
    last_check: Option<u64>,
}

fn secret(path: &Path) -> bool {
    matches!(path.file_name().and_then(|n| n.to_str()), Some("shadow" | "gshadow" | "shadow-" | "gshadow-" | "master.passwd"))
}

fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn home_dirs() -> Vec<PathBuf> {
    let mut out = vec![PathBuf::from("/root")];
    for base in ["/home", "/Users"] {
        if let Ok(entries) = std::fs::read_dir(base) {
            out.extend(entries.flatten().map(|e| e.path()).filter(|p| p.is_dir()));
        }
    }
    out
}

fn children(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else { return };
    for entry in entries.flatten() {
        if out.len() >= MAX_FILES {
            return;
        }
        let path = entry.path();
        let Ok(kind) = entry.file_type() else { continue };
        if kind.is_dir() {
            if depth > 0 {
                children(&path, depth - 1, out);
            }
        } else {
            out.push(path);
        }
    }
}

pub fn watch_targets(extra: &[PathBuf]) -> Vec<PathBuf> {
    let mut out: Vec<PathBuf> = [
        "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/gshadow", "/etc/sudoers", "/etc/crontab", "/etc/ssh/sshd_config",
        "/etc/ld.so.preload", "/etc/hosts", "/etc/master.passwd",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();
    for home in home_dirs() {
        out.push(home.join(".ssh/authorized_keys"));
        out.push(home.join(".ssh/authorized_keys2"));
        children(&home.join(".config/systemd/user"), 1, &mut out);
    }
    for dir in [
        "/etc/sudoers.d", "/etc/cron.d", "/etc/cron.hourly", "/etc/cron.daily", "/etc/cron.weekly", "/etc/cron.monthly",
        "/var/spool/cron", "/etc/systemd/system", "/Library/LaunchDaemons", "/Library/LaunchAgents",
    ] {
        children(Path::new(dir), 2, &mut out);
    }
    for path in extra {
        if path.is_dir() {
            children(path, 1, &mut out);
        } else {
            out.push(path.clone());
        }
    }
    let mut seen = HashSet::new();
    out.retain(|p| seen.insert(p.clone()));
    out.truncate(MAX_FILES);
    out
}

enum Read {
    Absent,
    Unreadable,
    Present(Entry),
}

fn read_entry(path: &Path) -> Read {
    let Ok(meta) = std::fs::symlink_metadata(path) else { return Read::Absent };
    if meta.file_type().is_symlink() {
        return match std::fs::read_link(path) {
            Ok(target) => {
                let text = format!("-> {}", target.display());
                Read::Present(Entry { hash: sha(text.as_bytes()), lines: Some(vec![text]) })
            }
            Err(_) => Read::Unreadable,
        };
    }
    if meta.len() > MAX_BYTES {
        return Read::Present(Entry { hash: format!("size:{}:{}", meta.len(), modified(&meta)), lines: None });
    }
    match std::fs::read(path) {
        Ok(bytes) => {
            let hash = sha(&bytes);
            let lines = if secret(path) {
                None
            } else {
                Some(String::from_utf8_lossy(&bytes).lines().map(str::to_string).collect())
            };
            Read::Present(Entry { hash, lines })
        }
        Err(err) if err.kind() == std::io::ErrorKind::PermissionDenied => Read::Unreadable,
        Err(_) => Read::Absent,
    }
}

fn modified(meta: &std::fs::Metadata) -> u64 {
    meta.modified().ok().and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok()).map(|d| d.as_secs()).unwrap_or(0)
}

fn show_line(path: &Path, line: &str) -> String {
    let is_keys = path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("authorized_keys"));
    if is_keys {
        let parts: Vec<&str> = line.split_whitespace().collect();
        if let Some(pos) = parts.iter().position(|p| p.starts_with("ssh-") || p.starts_with("ecdsa-") || p.starts_with("sk-")) {
            let comment = parts.get(pos + 2..).map(|c| c.join(" ")).unwrap_or_default();
            let key = parts.get(pos + 1).map(|k| if k.len() > 12 { format!("…{}", &k[k.len() - 12..]) } else { k.to_string() }).unwrap_or_default();
            return truncate(&format!("{} {key} {comment}", parts[pos]).trim().to_string(), 120);
        }
    }
    truncate(&crate::redact::redact_arg(line.trim()), 120)
}

pub fn diff_summary(path: &Path, before: Option<&[String]>, after: Option<&[String]>) -> String {
    if secret(path) {
        return "content changed (not shown)".into();
    }
    let (Some(before), Some(after)) = (before, after) else { return "content changed".into() };
    let old: HashSet<&String> = before.iter().collect();
    let new: HashSet<&String> = after.iter().collect();
    let added: Vec<&String> = after.iter().filter(|l| !old.contains(l) && !l.trim().is_empty()).collect();
    let removed: Vec<&String> = before.iter().filter(|l| !new.contains(l) && !l.trim().is_empty()).collect();
    if added.is_empty() && removed.is_empty() {
        return "lines reordered or whitespace changed".into();
    }
    let mut parts = vec![format!("+{} -{}", added.len(), removed.len())];
    for line in added.iter().take(3) {
        parts.push(format!("+ {}", show_line(path, line)));
    }
    for line in removed.iter().take(2) {
        parts.push(format!("- {}", show_line(path, line)));
    }
    parts.join(" | ")
}

impl Integrity {
    pub fn new(extra: Vec<PathBuf>) -> Self {
        Self { extra, files: HashMap::new(), seeded: HashMap::new(), unreadable: HashSet::new(), initialized: false, last_check: None }
    }

    pub fn seed(&mut self, baseline: BTreeMap<String, String>) {
        self.seeded = baseline.into_iter().map(|(k, v)| (PathBuf::from(k), v)).collect();
    }

    pub fn baseline(&self) -> BTreeMap<String, String> {
        self.files.iter().map(|(p, e)| (p.display().to_string(), e.hash.clone())).collect()
    }

    pub fn status(&self) -> IntegrityStatus {
        let mut unreadable: Vec<String> = self.unreadable.iter().map(|p| p.display().to_string()).collect();
        unreadable.sort();
        unreadable.truncate(50);
        IntegrityStatus { watched: self.files.len(), unreadable, last_check: self.last_check }
    }

    pub fn check(&mut self, now: u64) -> Vec<Detection> {
        let mut found = Vec::new();
        let targets = watch_targets(&self.extra);
        let mut current: HashSet<PathBuf> = HashSet::new();
        for path in targets {
            match read_entry(&path) {
                Read::Absent => {}
                Read::Unreadable => {
                    self.unreadable.insert(path.clone());
                }
                Read::Present(entry) => {
                    self.unreadable.remove(&path);
                    current.insert(path.clone());
                    let previous = self.files.get(&path).cloned();
                    match previous {
                        Some(prev) if prev.hash != entry.hash => {
                            let summary = diff_summary(&path, prev.lines.as_deref(), entry.lines.as_deref());
                            found.push(changed(&path, &summary, now));
                        }
                        None if self.initialized => {
                            found.push(Detection::new("host.file_changed", &path.display().to_string(), severity(&path), format!("New file {}: {}", path.display(), diff_summary(&path, Some(&[]), entry.lines.as_deref())), None, now));
                        }
                        None => {
                            if let Some(old) = self.seeded.get(&path) {
                                if *old != entry.hash {
                                    found.push(changed(&path, "changed while Symbiote was not running", now));
                                }
                            }
                        }
                        _ => {}
                    }
                    self.files.insert(path, entry);
                }
            }
        }
        let gone: Vec<PathBuf> = self.files.keys().filter(|p| !current.contains(*p) && !self.unreadable.contains(*p)).cloned().collect();
        for path in gone {
            self.files.remove(&path);
            found.push(Detection::new("host.file_changed", &path.display().to_string(), severity(&path), format!("{} was removed", path.display()), None, now));
        }
        self.initialized = true;
        self.seeded.clear();
        self.last_check = Some(now);
        found
    }
}

fn severity(path: &Path) -> &'static str {
    let text = path.display().to_string();
    if text.contains("authorized_keys") || text.contains("shadow") || text.contains("sudoers") || text.ends_with("ld.so.preload") || text == "/etc/passwd" {
        "critical"
    } else {
        "high"
    }
}

fn changed(path: &Path, summary: &str, now: u64) -> Detection {
    Detection::new("host.file_changed", &path.display().to_string(), severity(path), format!("{} changed: {summary}", path.display()), None, now)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn detects_changes_with_diff_and_hides_shadow() {
        let dir = std::env::temp_dir().join(format!("symbiote-integrity-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let keys = dir.join("authorized_keys");
        std::fs::write(&keys, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOLDKEYOLDKEYOLDKEY alice@laptop\n").unwrap();
        let shadow = dir.join("shadow");
        std::fs::write(&shadow, "root:$6$abc:1::::::\n").unwrap();
        let mut watch = Integrity::new(vec![keys.clone(), shadow.clone()]);
        let first = watch.check(1);
        assert!(first.iter().all(|d| !d.key.starts_with(dir.to_str().unwrap())));
        std::fs::write(&keys, "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOLDKEYOLDKEYOLDKEY alice@laptop\nssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABAQCattackerkey evil@box\n").unwrap();
        std::fs::write(&shadow, "root:$6$def:1::::::\n").unwrap();
        let second = watch.check(2);
        let k = second.iter().find(|d| d.key == keys.display().to_string()).expect("keys change");
        assert!(k.message.contains("+1 -0"), "{}", k.message);
        assert!(k.message.contains("evil@box"));
        assert!(!k.message.contains("AAAAB3NzaC1yc2EAAAADAQABAAABAQCattackerkey"));
        assert_eq!(k.severity, "critical");
        let s = second.iter().find(|d| d.key == shadow.display().to_string()).expect("shadow change");
        assert!(s.message.contains("not shown"));
        assert!(!s.message.contains("$6$"));
        std::fs::remove_file(&keys).unwrap();
        let third = watch.check(3);
        assert!(third.iter().any(|d| d.message.contains("was removed")));
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn seeded_baseline_reports_offline_changes() {
        let dir = std::env::temp_dir().join(format!("symbiote-integrity-seed-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("crontab");
        std::fs::write(&file, "* * * * * root /tmp/x\n").unwrap();
        let mut watch = Integrity::new(vec![file.clone()]);
        let mut seed = BTreeMap::new();
        seed.insert(file.display().to_string(), "deadbeef".to_string());
        watch.seed(seed);
        let found = watch.check(1);
        assert!(found.iter().any(|d| d.key == file.display().to_string() && d.message.contains("not running")));
        std::fs::remove_dir_all(&dir).ok();
    }
}
