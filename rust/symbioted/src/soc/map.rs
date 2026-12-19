use std::net::IpAddr;
use std::sync::LazyLock;

use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use symbiote_store::SocAlert;

pub const SEVERITIES: [&str; 5] = ["info", "low", "medium", "high", "critical"];
pub const ALERT_STATUSES: [&str; 6] = ["new", "acknowledged", "investigating", "escalated", "resolved", "false_positive"];
pub const OPEN_STATUSES: [&str; 4] = ["new", "acknowledged", "investigating", "escalated"];
pub const INCIDENT_STATUSES: [&str; 5] = ["open", "investigating", "contained", "resolved", "closed"];
pub const INCIDENT_SEVERITIES: [&str; 4] = ["low", "medium", "high", "critical"];

pub const TACTICS: [(&str, &str); 13] = [
    ("TA0043", "Reconnaissance"),
    ("TA0001", "Initial Access"),
    ("TA0002", "Execution"),
    ("TA0003", "Persistence"),
    ("TA0004", "Privilege Escalation"),
    ("TA0005", "Defense Evasion"),
    ("TA0006", "Credential Access"),
    ("TA0007", "Discovery"),
    ("TA0008", "Lateral Movement"),
    ("TA0009", "Collection"),
    ("TA0010", "Exfiltration"),
    ("TA0011", "Command and Control"),
    ("TA0040", "Impact"),
];

pub fn tactic_label(id: &str) -> &str {
    TACTICS.iter().find(|(t, _)| *t == id).map(|(_, l)| *l).unwrap_or(id)
}

pub fn rank(severity: &str) -> u8 {
    match severity {
        "critical" => 4,
        "high" => 3,
        "medium" => 2,
        "low" => 1,
        _ => 0,
    }
}

pub fn risk_for(severity: &str) -> i64 {
    match severity {
        "critical" => 95,
        "high" => 75,
        "medium" => 50,
        "low" => 25,
        _ => 10,
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct RuleInfo {
    pub title: String,
    pub category: &'static str,
    pub tactics: Vec<&'static str>,
    pub techniques: Vec<&'static str>,
}

type Entry = (&'static str, &'static str, &'static str, &'static [&'static str], &'static [&'static str]);

const RULES: &[Entry] = &[
    ("arcade_trap", "Arcade honeypot player", "deception", &["TA0043", "TA0006"], &["T1595", "T1552"]),
    ("honeypot", "Honeypot trap touched", "deception", &["TA0043", "TA0007"], &["T1595", "T1083"]),
    ("honeytoken", "Honeytoken credential used", "deception", &["TA0006", "TA0001"], &["T1552", "T1078"]),
    ("host.ssh_bruteforce", "SSH brute force", "host", &["TA0006"], &["T1110"]),
    ("host.ssh_compromise", "Successful SSH login after failed attempts", "host", &["TA0006", "TA0001"], &["T1110", "T1078"]),
    ("host.new_port", "New listening port", "host", &["TA0011", "TA0005"], &["T1571", "T1205"]),
    ("host.file_changed", "Protected file changed", "host", &["TA0003"], &["T1098"]),
    ("host.miner", "Crypto miner process", "host", &["TA0040"], &["T1496"]),
    ("host.suspicious_process", "Suspicious process", "host", &["TA0002"], &["T1059"]),
    ("host.deleted_binary", "Process running from a deleted binary", "host", &["TA0005"], &["T1070.004"]),
    ("host.cpu_hog", "Sustained CPU hog", "host", &["TA0040"], &["T1496"]),
    ("host.memory_pressure", "Memory pressure", "host", &["TA0040"], &["T1499"]),
    ("host.disk_full", "Disk almost full", "host", &["TA0040"], &["T1499"]),
    ("crs_sqli", "SQL injection blocked (CRS)", "waf", &["TA0001"], &["T1190"]),
    ("crs_xss", "Cross-site scripting blocked (CRS)", "waf", &["TA0001", "TA0002"], &["T1189", "T1059.007"]),
    ("crs_rce", "Remote code execution blocked (CRS)", "waf", &["TA0001", "TA0002"], &["T1190", "T1059"]),
    ("crs_lfi", "Local file inclusion blocked (CRS)", "waf", &["TA0001"], &["T1190"]),
    ("crs_rfi", "Remote file inclusion blocked (CRS)", "waf", &["TA0001"], &["T1190"]),
    ("crs_scanner", "Vulnerability scanner detected (CRS)", "waf", &["TA0043"], &["T1595.002"]),
    ("crs_session_fixation", "Session fixation blocked (CRS)", "waf", &["TA0006"], &["T1539"]),
    ("crs_protocol", "HTTP protocol attack blocked (CRS)", "waf", &["TA0001"], &["T1190"]),
    ("crs_php", "PHP injection blocked (CRS)", "waf", &["TA0001"], &["T1190"]),
    ("crs_java", "Java attack blocked (CRS)", "waf", &["TA0001"], &["T1190"]),
    ("crs_generic", "Generic attack blocked (CRS)", "waf", &["TA0001"], &["T1190"]),
    ("crs_other", "Attack blocked (CRS)", "waf", &["TA0001"], &["T1190"]),
    ("db_union_injection", "UNION injection against database", "database", &["TA0001"], &["T1190"]),
    ("db_time_based_injection", "Time-based injection against database", "database", &["TA0001"], &["T1190"]),
    ("db_tautology", "Tautology injection against database", "database", &["TA0001"], &["T1190"]),
    ("db_privilege_escalation", "Database privilege escalation", "database", &["TA0004"], &["T1068"]),
    ("db_file_access", "Database file access", "database", &["TA0009"], &["T1005"]),
    ("db_command_exec", "Command execution through database", "database", &["TA0002"], &["T1059"]),
    ("db_vulnerability", "Database vulnerability", "database", &["TA0001"], &["T1190"]),
    ("db_user", "Suspicious database user", "database", &["TA0003"], &["T1136"]),
    ("secret_leak", "Secret committed to git", "code", &["TA0006"], &["T1552.001"]),
    ("self_scan", "Self-scan finding", "code", &["TA0001"], &["T1190"]),
    ("new_commit", "New commit deployed", "code", &[], &[]),
    ("new_surface", "New attack surface in commit", "code", &["TA0001"], &["T1190"]),
    ("denied_ip", "Denied address blocked", "network", &["TA0001"], &["T1190"]),
    ("crowdsec_ban", "CrowdSec-banned address blocked", "network", &["TA0043"], &["T1595"]),
    ("tor_exit", "Tor exit node blocked", "network", &["TA0011"], &["T1090.003"]),
    ("spamhaus_drop", "Spamhaus DROP address blocked", "network", &["TA0011"], &["T1583"]),
    ("datacenter_ip", "Datacenter address blocked", "network", &["TA0043"], &["T1595"]),
    ("upstream_failure", "Upstream failure", "availability", &["TA0040"], &["T1499"]),
    ("risk", "High-risk request", "waf", &["TA0001"], &["T1190"]),
];

const ANOMALIES: &[(&str, &[&str], &[&str])] = &[
    ("sql_injection", &["TA0001"], &["T1190"]),
    ("sql_timebased", &["TA0001"], &["T1190"]),
    ("sql_ddl", &["TA0040"], &["T1485"]),
    ("sql_comment", &["TA0001"], &["T1190"]),
    ("xss_attempt", &["TA0001"], &["T1189", "T1059"]),
    ("path_traversal", &["TA0001"], &["T1190"]),
    ("lfi_attempt", &["TA0001"], &["T1190"]),
    ("code_exec", &["TA0002"], &["T1059"]),
    ("template_injection", &["TA0001"], &["T1190"]),
    ("ssrf_hint", &["TA0001"], &["T1190"]),
    ("brute_force", &["TA0006"], &["T1110"]),
    ("velocity_burst", &["TA0040"], &["T1499"]),
    ("off_hours", &["TA0003"], &["T1078"]),
    ("new_ip", &["TA0003"], &["T1078"]),
    ("new_location", &["TA0003"], &["T1078"]),
    ("new_device", &["TA0003"], &["T1078"]),
    ("new_endpoint", &["TA0007"], &["T1083"]),
    ("sensitive_endpoint", &["TA0007"], &["T1083"]),
    ("ua_anomaly", &["TA0005"], &["T1036"]),
    ("behavior_anomaly", &["TA0003"], &["T1078"]),
    ("access_anomaly", &["TA0007"], &["T1083"]),
];

const BEHAVIORS: &[(&str, &str, &[&str], &[&str])] = &[
    ("brute_force", "Brute force against login", &["TA0006"], &["T1110"]),
    ("repeated_failures", "Repeated authentication failures", &["TA0006"], &["T1110"]),
    ("credential_stuffing", "Credential stuffing", &["TA0006"], &["T1110.004"]),
    ("security_scanner", "Security scanner", &["TA0043"], &["T1595.002"]),
    ("file_probe", "Sensitive file probe", &["TA0043", "TA0007"], &["T1595.003", "T1083"]),
    ("debug_access", "Debug endpoint access", &["TA0007"], &["T1083"]),
    ("internal_api", "Internal API probing", &["TA0007"], &["T1046", "T1083"]),
    ("admin_access", "Admin area access", &["TA0001", "TA0004"], &["T1078"]),
    ("headless_browser", "Headless browser", &["TA0043"], &["T1595"]),
    ("automated_access", "Automated client", &["TA0043"], &["T1595"]),
    ("fingerprint_rotation", "Fingerprint rotation", &["TA0005"], &["T1036"]),
    ("missing_user_agent", "Missing user agent", &["TA0005"], &["T1036"]),
];

const ORIGIN_BLOCKS: [&str; 5] = ["denied_ip", "crowdsec_ban", "tor_exit", "spamhaus_drop", "datacenter_ip"];

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static pattern")
}

static FILE_TECHNIQUES: LazyLock<Vec<(Regex, &'static [&'static str], &'static [&'static str])>> = LazyLock::new(|| {
    vec![
        (re(r"authorized_keys"), &["TA0003"][..], &["T1098.004"][..]),
        (re(r"cron|crontab|anacron"), &["TA0003", "TA0002"][..], &["T1053.003"][..]),
        (re(r"systemd|\.service$|init\.d|rc\.local"), &["TA0003"][..], &["T1543.002"][..]),
        (re(r"sudoers"), &["TA0004"][..], &["T1548.003"][..]),
        (re(r"/etc/(passwd|shadow|group|gshadow)"), &["TA0003"][..], &["T1136.001", "T1098"][..]),
        (re(r"ld\.so\.preload"), &["TA0003", "TA0005"][..], &["T1574.006"][..]),
        (re(r"pam\.d|sshd_config"), &["TA0006", "TA0003"][..], &["T1556"][..]),
        (re(r"\.bashrc|\.profile|bash_profile|profile\.d"), &["TA0003"][..], &["T1546.004"][..]),
        (re(r"/etc/hosts$"), &["TA0040"][..], &["T1565.001"][..]),
    ]
});

static FROM_IP: LazyLock<Regex> = LazyLock::new(|| re(r"(?i)from ([0-9a-f.:]+[0-9a-f])"));
static IPV4: LazyLock<Regex> = LazyLock::new(|| re(r"\b(?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3}\b"));
static A_WHO: LazyLock<Regex> = LazyLock::new(|| re(r"game \(([^)]*)\)\."));
static A_GAMES: LazyLock<Regex> = LazyLock::new(|| re(r"Games: ([^.]*)\."));
static A_SCORE: LazyLock<Regex> = LazyLock::new(|| re(r"Last score: (-?\d+) at stage (\d+)"));
static A_MOVES: LazyLock<Regex> = LazyLock::new(|| re(r"Moves: (\d+)"));
static A_WASTED: LazyLock<Regex> = LazyLock::new(|| re(r"Time wasted: ([^.]*)\."));
static A_LOADS: LazyLock<Regex> = LazyLock::new(|| re(r"Page loads: (\d+)"));
static A_CALLS: LazyLock<Regex> = LazyLock::new(|| re(r"API calls: (\d+)"));
static A_CLAIMS: LazyLock<Regex> = LazyLock::new(|| re(r"claims: (\d+)"));
static A_REASONS: LazyLock<Regex> = LazyLock::new(|| re(r"Reasons: (.*?)\. UA:"));
static A_UA: LazyLock<Regex> = LazyLock::new(|| re(r"UA: (.*)$"));

pub fn norm_severity(value: &str) -> &'static str {
    let v = value.trim().to_ascii_lowercase();
    if let Some(found) = SEVERITIES.iter().find(|s| **s == v) {
        return found;
    }
    match v.as_str() {
        "warning" | "warn" => "medium",
        "error" => "high",
        _ => "medium",
    }
}

pub fn humanize(rule: &str) -> String {
    let base = if rule.is_empty() { "alert" } else { rule };
    let base = base.strip_prefix("host.").unwrap_or(base);
    let text: String = base.chars().map(|c| if c == '_' || c == '.' { ' ' } else { c }).collect();
    let text = text
        .split_whitespace()
        .map(|word| match word.to_ascii_lowercase().as_str() {
            "sql" | "sqli" | "xss" | "rce" | "lfi" | "rfi" | "ssrf" | "xxe" | "csrf" | "ssh" | "ip" | "api" | "crs" | "cve" | "ua" | "dns" | "url" | "php" | "aws" | "db" | "jwt" | "ldap" | "smtp" | "tls" => word.to_ascii_uppercase(),
            _ => word.to_string(),
        })
        .collect::<Vec<_>>()
        .join(" ");
    let mut chars = text.chars();
    match chars.next() {
        Some(first) => first.to_uppercase().collect::<String>() + chars.as_str(),
        None => String::new(),
    }
}

fn is_ip(text: &str) -> bool {
    text.parse::<IpAddr>().is_ok()
}

pub fn extract_ip(rule: &str, path: Option<&str>, message: &str) -> Option<String> {
    let path = path.unwrap_or("");
    if rule == "arcade_trap" {
        if let Some(ip) = path.strip_prefix("arcade/") {
            return is_ip(ip).then(|| ip.to_string());
        }
    }
    if rule == "host.ssh_bruteforce" && is_ip(path) {
        return Some(path.to_string());
    }
    if rule == "host.ssh_compromise" {
        if let Some(at) = path.rfind(':') {
            let head = &path[..at];
            if is_ip(head) {
                return Some(head.to_string());
            }
        }
    }
    if rule == "host.new_port" {
        return None;
    }
    if let Some(cap) = FROM_IP.captures(message) {
        if is_ip(&cap[1]) {
            return Some(cap[1].to_string());
        }
    }
    if let Some(found) = IPV4.find(message) {
        let ip = found.as_str();
        if ip != "0.0.0.0" && !ip.starts_with("127.") {
            return Some(ip.to_string());
        }
    }
    None
}

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Arcade {
    pub verdict: String,
    pub who: String,
    pub games: Vec<String>,
    pub moves: u64,
    pub time_wasted: String,
    pub score: i64,
    pub stage: u64,
    pub page_loads: u64,
    pub api_calls: u64,
    pub claims: u64,
    pub denied: bool,
    pub reasons: Option<String>,
    pub user_agent: Option<String>,
}

fn pick(pattern: &Regex, text: &str) -> Option<String> {
    pattern.captures(text).map(|c| c[1].trim().to_string())
}

fn number(pattern: &Regex, text: &str) -> u64 {
    pick(pattern, text).and_then(|v| v.parse().ok()).unwrap_or(0)
}

pub fn verdict_title(verdict: &str) -> &'static str {
    match verdict {
        "agent" => "AI agent",
        "likely_agent" => "Likely AI agent",
        "likely_human" => "Human",
        _ => "Unknown client",
    }
}

pub fn parse_arcade(message: &str) -> Arcade {
    let who = pick(&A_WHO, message);
    let verdict = match who.as_deref() {
        Some("AI agent / automation") => "agent",
        Some("likely AI agent / automation") => "likely_agent",
        Some("likely human") => "likely_human",
        _ => "unknown",
    };
    let games = pick(&A_GAMES, message)
        .filter(|g| g != "none yet")
        .map(|g| g.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect())
        .unwrap_or_default();
    let (score, stage) = A_SCORE
        .captures(message)
        .map(|c| (c[1].parse().unwrap_or(0), c[2].parse().unwrap_or(0)))
        .unwrap_or((0, 0));
    Arcade {
        verdict: verdict.to_string(),
        who: who.unwrap_or_else(|| "unknown client".into()),
        games,
        moves: number(&A_MOVES, message),
        time_wasted: pick(&A_WASTED, message).unwrap_or_else(|| "0s".into()),
        score,
        stage,
        page_loads: number(&A_LOADS, message),
        api_calls: number(&A_CALLS, message),
        claims: number(&A_CLAIMS, message),
        denied: message.contains("Address denied"),
        reasons: pick(&A_REASONS, message),
        user_agent: pick(&A_UA, message),
    }
}

fn entry(rule: &str) -> Option<RuleInfo> {
    RULES.iter().find(|e| e.0 == rule).map(|e| RuleInfo { title: e.1.into(), category: e.2, tactics: e.3.to_vec(), techniques: e.4.to_vec() })
}

pub fn catalog() -> Vec<(String, &'static str, Vec<&'static str>, Vec<&'static str>)> {
    let mut out: Vec<(String, &'static str, Vec<&'static str>, Vec<&'static str>)> =
        RULES.iter().map(|e| (e.1.to_string(), e.2, e.3.to_vec(), e.4.to_vec())).collect();
    out.extend(ANOMALIES.iter().map(|a| (humanize(a.0), "waf", a.1.to_vec(), a.2.to_vec())));
    out.extend(BEHAVIORS.iter().map(|b| (format!("{} (behavior)", b.1), "behavior", b.2.to_vec(), b.3.to_vec())));
    out.extend(FILE_TECHNIQUES.iter().map(|f| ("Protected file changed".to_string(), "host", f.1.to_vec(), f.2.to_vec())));
    out
}

pub fn rule_info(rule: &str, path: Option<&str>, message: &str) -> RuleInfo {
    let lower = rule.to_ascii_lowercase();
    let mut info = entry(rule)
        .or_else(|| rule.starts_with("crs_").then(|| entry("crs_other")).flatten())
        .or_else(|| {
            lower.starts_with("cve").then(|| RuleInfo {
                title: "Known vulnerability (CVE)".into(),
                category: "vulnerability",
                tactics: vec!["TA0001"],
                techniques: vec!["T1190"],
            })
        })
        .or_else(|| rule.starts_with("db_").then(|| RuleInfo { title: humanize(rule), category: "database", tactics: vec!["TA0001"], techniques: vec!["T1190"] }))
        .or_else(|| {
            let kind = rule.strip_prefix("behavior.")?;
            Some(match BEHAVIORS.iter().find(|b| b.0 == kind) {
                Some(b) => RuleInfo { title: format!("{} (behavior)", b.1), category: "behavior", tactics: b.2.to_vec(), techniques: b.3.to_vec() },
                None => RuleInfo { title: format!("{} (behavior)", humanize(kind)), category: "behavior", tactics: vec!["TA0043"], techniques: vec!["T1595"] },
            })
        })
        .or_else(|| rule.starts_with("host.").then(|| RuleInfo { title: humanize(rule), category: "host", tactics: vec!["TA0002"], techniques: vec!["T1059"] }))
        .or_else(|| {
            ANOMALIES
                .iter()
                .find(|a| a.0 == rule)
                .map(|a| RuleInfo { title: humanize(rule), category: "waf", tactics: a.1.to_vec(), techniques: a.2.to_vec() })
        })
        .unwrap_or_else(|| RuleInfo { title: humanize(rule), category: "core", tactics: vec![], techniques: vec![] });
    if rule == "host.file_changed" {
        let target = path.filter(|p| !p.is_empty()).unwrap_or(message);
        if let Some((_, tactics, techniques)) = FILE_TECHNIQUES.iter().find(|(pattern, _, _)| pattern.is_match(target)) {
            info.tactics = tactics.to_vec();
            info.techniques = techniques.to_vec();
        }
    }
    info
}

pub fn host_label(service: &str) -> Option<&str> {
    service.strip_prefix("host:").or_else(|| service.strip_prefix("node:"))
}

#[derive(Debug, Clone, PartialEq)]
pub struct Mapped {
    pub title: String,
    pub description: String,
    pub severity: &'static str,
    pub category: &'static str,
    pub ip: Option<String>,
    pub tactics: Vec<String>,
    pub techniques: Vec<String>,
    pub risk: i64,
    pub tags: Vec<String>,
    pub host: Option<String>,
    pub arcade: Option<Arcade>,
}

fn clip(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

pub fn map_alert(rule: &str, service: &str, path: Option<&str>, severity: &str, message: &str, fallback_ip: Option<&str>) -> Mapped {
    if let Some(mapped) = crate::detections::map_external(rule, service, path, severity, message, fallback_ip) {
        return mapped;
    }
    let info = rule_info(rule, path, message);
    let severity = norm_severity(severity);
    let ip = extract_ip(rule, path, message).or_else(|| fallback_ip.map(str::to_string));
    let host = host_label(service).map(str::to_string);
    let path_text = path.filter(|p| !p.is_empty());
    let mut arcade = None;
    let title = if rule == "arcade_trap" {
        let parsed = parse_arcade(message);
        let title = format!("{} trapped in arcade honeypot ({})", verdict_title(&parsed.verdict), ip.as_deref().unwrap_or("unknown"));
        arcade = Some(parsed);
        title
    } else if let Some(host) = &host {
        format!("{} on {host}", info.title)
    } else if (rule == "honeytoken" || rule == "honeypot") && ip.is_some() {
        let ip = ip.as_deref().unwrap_or_default();
        match path_text {
            Some(p) => format!("{} by {ip} on {p}", info.title),
            None => format!("{} by {ip}", info.title),
        }
    } else if let (Some(p), false, false) = (path_text, service.starts_with("db:"), service == "git") {
        format!("{} on {p}", info.title)
    } else if let Some(db) = service.strip_prefix("db:") {
        format!("{} ({db})", info.title)
    } else {
        info.title.clone()
    };
    let mut tags = vec!["symbiote-core".to_string(), info.category.to_string()];
    for tactic in info.tactics.iter().take(2) {
        let label = tactic_label(tactic).to_string();
        if !tags.contains(&label) {
            tags.push(label);
        }
    }
    Mapped {
        title: clip(&title, 500),
        description: clip(message, 4000),
        severity,
        category: info.category,
        ip,
        tactics: info.tactics.iter().map(|s| s.to_string()).collect(),
        techniques: info.techniques.iter().map(|s| s.to_string()).collect(),
        risk: risk_for(severity),
        tags,
        host,
        arcade,
    }
}

pub fn details_for(alert: &SocAlert, mapped: &Mapped) -> Value {
    let mut details = json!({
        "origin": "symbiote_core",
        "source": "Symbiote core",
        "coreAlertId": alert.id,
        "rule": alert.rule,
        "category": mapped.category,
        "service": alert.service,
        "path": alert.path,
        "ip": mapped.ip,
        "host": mapped.host,
        "message": alert.message,
        "coreStatus": alert.status,
        "coreCreatedAt": alert.created_at,
        "coreUpdatedAt": alert.updated_at,
        "repoPath": alert.repo_path,
        "commitSha": alert.commit_sha,
    });
    if let Some(arcade) = &mapped.arcade {
        details["arcade"] = json!(arcade);
    }
    details
}

pub fn to_native(status: &str) -> Option<&'static str> {
    match status {
        "new" => Some("open"),
        "acknowledged" | "investigating" => Some("acknowledged"),
        "resolved" | "false_positive" => Some("resolved"),
        _ => None,
    }
}

pub fn from_native(native: &str, current: &str) -> Option<&'static str> {
    let closed = matches!(current, "resolved" | "false_positive");
    match native {
        "resolved" if !closed => Some("resolved"),
        "acknowledged" if current == "new" => Some("acknowledged"),
        "open" if closed => Some("new"),
        _ => None,
    }
}

pub fn initial_status(native: &str) -> &'static str {
    match native {
        "resolved" => "resolved",
        "acknowledged" => "acknowledged",
        _ => "new",
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Plan {
    pub key: String,
    pub kind: &'static str,
    pub title: String,
    pub summary: String,
    pub severity: &'static str,
    pub priority: i64,
}

fn incident_severity(severity: &'static str) -> &'static str {
    if severity == "info" {
        "low"
    } else {
        severity
    }
}

pub fn arcade_summary(ip: &str, a: &Arcade) -> String {
    let games = if a.games.is_empty() { "none yet".to_string() } else { a.games.join(", ") };
    format!(
        "{} at {ip} fell for the fake \"win to unlock admin\" arcade. Verdict: {}. Games: {games}. Moves: {}. Time wasted: {}. Last score {} at stage {}; {} API calls, {} page loads, {} token claims.{} The game never ends and grants no privilege.",
        verdict_title(&a.verdict),
        a.who,
        a.moves,
        a.time_wasted,
        a.score,
        a.stage,
        a.api_calls,
        a.page_loads,
        a.claims,
        if a.denied { " Address denied." } else { "" },
    )
}

pub fn incident_plan(alert: &SocAlert, mapped: &Mapped) -> Option<Plan> {
    let ip = mapped.ip.as_deref();
    let fallback = || ip.map(str::to_string).unwrap_or_else(|| alert.id.clone());
    let severity = incident_severity(mapped.severity);
    match alert.rule.as_str() {
        "arcade_trap" => {
            let a = mapped.arcade.clone().unwrap_or_else(|| parse_arcade(&alert.message));
            Some(Plan {
                key: format!("arcade:{}", fallback()),
                kind: "arcade",
                title: format!("{} trapped in arcade honeypot ({})", verdict_title(&a.verdict), ip.unwrap_or("unknown")),
                summary: arcade_summary(ip.unwrap_or("unknown"), &a),
                severity: if a.verdict == "agent" || a.verdict == "likely_agent" { "critical" } else { severity },
                priority: 1,
            })
        }
        "honeytoken" => Some(Plan {
            key: format!("honeytoken:{}", fallback()),
            kind: "honeytoken",
            title: match ip {
                Some(ip) => format!("Honeytoken credential used ({ip})"),
                None => "Honeytoken credential used".into(),
            },
            summary: format!(
                "A planted bait credential was presented to the proxy{}. Whoever holds it read a decoy file or trap. Latest: {}",
                ip.map(|ip| format!(" by {ip}")).unwrap_or_default(),
                alert.message
            ),
            severity: "critical",
            priority: 1,
        }),
        "honeypot" => Some(Plan {
            key: format!("honeypot:{}", fallback()),
            kind: "honeypot",
            title: match ip {
                Some(ip) => format!("Honeypot traps touched by {ip}"),
                None => "Honeypot traps touched".into(),
            },
            summary: format!("{} requested decoy paths that no legitimate user visits. Latest: {}", ip.unwrap_or("A client"), alert.message),
            severity: if severity == "critical" { "critical" } else { "high" },
            priority: 2,
        }),
        "host.ssh_compromise" => Some(Plan {
            key: format!("ssh_compromise:{}:{}", alert.service, fallback()),
            kind: "ssh_compromise",
            title: format!(
                "Successful login after failed attempts{}{}",
                ip.map(|ip| format!(" from {ip}")).unwrap_or_default(),
                mapped.host.as_deref().map(|h| format!(" on {h}")).unwrap_or_default()
            ),
            summary: format!("{}. Treat the account as compromised until verified.", alert.message),
            severity: "critical",
            priority: 1,
        }),
        rule if mapped.severity == "critical" && !ORIGIN_BLOCKS.contains(&rule) => Some(Plan {
            key: format!("critical:{}", alert.id),
            kind: "critical",
            title: mapped.title.clone(),
            summary: alert.message.clone(),
            severity: "critical",
            priority: 1,
        }),
        _ => None,
    }
}

pub fn arcade_note(prev: Option<&Arcade>, next: &Arcade) -> Option<String> {
    let prev = prev?;
    let mut notes = Vec::new();
    if prev.verdict != next.verdict {
        notes.push(format!("Verdict changed: {} → {}", verdict_title(&prev.verdict), verdict_title(&next.verdict)));
    }
    let fresh: Vec<&str> = next.games.iter().filter(|g| !prev.games.contains(g)).map(String::as_str).collect();
    if !fresh.is_empty() {
        notes.push(format!("Started playing {}", fresh.join(", ")));
    }
    if !prev.denied && next.denied {
        notes.push("Address denied at the proxy".into());
    }
    if next.moves / 100 > prev.moves / 100 {
        notes.push(format!("Passed {} moves ({} wasted)", next.moves / 100 * 100, next.time_wasted));
    }
    (!notes.is_empty()).then(|| notes.join("; "))
}

pub fn suppressed(rows: &[symbiote_store::SuppressionRow], service: &str, path: &str, rule: &str) -> bool {
    let target = if path.is_empty() { "/" } else { path };
    rows.iter().any(|row| {
        if !row.service.is_empty() && row.service != "*" && row.service != service {
            return false;
        }
        if !row.rule.is_empty() && row.rule != "*" && row.rule != rule {
            return false;
        }
        if row.path.is_empty() || row.path == "*" {
            return true;
        }
        let prefix = if row.path.ends_with('/') { row.path.clone() } else { format!("{}/", row.path) };
        target == row.path || target.starts_with(&prefix)
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const ARCADE: &str = "Arcade trap: 203.0.113.9 fell for the fake admin-unlock game (AI agent / automation). Games: Hexworm, Neon Volley. Moves: 240. Time wasted: 3m 2s. Last score: 17 at stage 3. Page loads: 2, API calls: 250, claims: 4. Address denied after the configured time limit. Reasons: no pointer events; steady cadence. UA: python-requests/2.31";

    fn alert(rule: &str, service: &str, path: Option<&str>, severity: &str, message: &str) -> SocAlert {
        SocAlert {
            id: "a1".into(),
            rule: rule.into(),
            service: service.into(),
            path: path.map(str::to_string),
            severity: severity.into(),
            message: message.into(),
            status: "open".into(),
            ..SocAlert::default()
        }
    }

    #[test]
    fn parses_arcade_messages() {
        let a = parse_arcade(ARCADE);
        assert_eq!(a.verdict, "agent");
        assert_eq!(a.games, vec!["Hexworm", "Neon Volley"]);
        assert_eq!((a.moves, a.score, a.stage, a.page_loads, a.api_calls, a.claims), (240, 17, 3, 2, 250, 4));
        assert_eq!(a.time_wasted, "3m 2s");
        assert!(a.denied);
        assert_eq!(a.reasons.as_deref(), Some("no pointer events; steady cadence"));
        assert_eq!(a.user_agent.as_deref(), Some("python-requests/2.31"));
        let none = parse_arcade("Arcade trap: 1.2.3.4 fell for the fake admin-unlock game (likely human). Games: none yet. Moves: 0.");
        assert_eq!(none.verdict, "likely_human");
        assert!(none.games.is_empty());
    }

    #[test]
    fn maps_rules_titles_and_mitre() {
        let m = map_alert("arcade_trap", "demo", Some("arcade/203.0.113.9"), "critical", ARCADE, None);
        assert_eq!(m.title, "AI agent trapped in arcade honeypot (203.0.113.9)");
        assert_eq!(m.ip.as_deref(), Some("203.0.113.9"));
        assert_eq!(m.tactics, vec!["TA0043", "TA0006"]);
        assert_eq!(m.category, "deception");
        assert_eq!(m.risk, 95);
        assert_eq!(m.tags, vec!["symbiote-core", "deception", "Reconnaissance", "Credential Access"]);

        let crs = map_alert("crs_sqli", "demo", Some("/search"), "high", "blocked crs_sqli on /search", None);
        assert_eq!(crs.title, "SQL injection blocked (CRS) on /search");
        assert_eq!(crs.techniques, vec!["T1190"]);
        let other = map_alert("crs_weird", "demo", None, "warning", "x", None);
        assert_eq!(other.title, "Attack blocked (CRS)");
        assert_eq!(other.severity, "medium");

        let host = map_alert("host.ssh_bruteforce", "host:web1", Some("198.51.100.4"), "high", "12 failed logins", None);
        assert_eq!(host.title, "SSH brute force on web1");
        assert_eq!(host.ip.as_deref(), Some("198.51.100.4"));

        let file = map_alert("host.file_changed", "host:web1", Some("/root/.ssh/authorized_keys"), "high", "changed", None);
        assert_eq!(file.techniques, vec!["T1098.004"]);

        let db = map_alert("db_union_injection", "db:shop", Some("k1"), "critical", "union", None);
        assert_eq!(db.title, "UNION injection against database (shop)");
        let cve = map_alert("CVE-2024-1", "demo", None, "high", "cve", None);
        assert_eq!(cve.category, "vulnerability");
        let anomaly = map_alert("sql_injection", "demo", None, "high", "x", None);
        assert_eq!((anomaly.title.as_str(), anomaly.category), ("SQL injection", "waf"));
        let unknown = map_alert("brand_new_rule", "demo", None, "error", "x", None);
        assert_eq!((unknown.title.as_str(), unknown.category, unknown.severity), ("Brand new rule", "core", "high"));

        let honey = map_alert("honeypot", "demo", Some("/.env"), "high", "trap /.env hit from 192.0.2.7", None);
        assert_eq!(honey.title, "Honeypot trap touched by 192.0.2.7 on /.env");
        let fallback = map_alert("risk", "demo", Some("/x"), "high", "risk 80 on /x", Some("192.0.2.8"));
        assert_eq!(fallback.ip.as_deref(), Some("192.0.2.8"));
        let local = map_alert("risk", "demo", None, "high", "seen 127.0.0.1 only", None);
        assert_eq!(local.ip, None);
        assert_eq!(extract_ip("host.ssh_compromise", Some("10.0.0.5:root"), ""), Some("10.0.0.5".into()));
        assert_eq!(extract_ip("host.new_port", None, "port opened from 1.2.3.4"), None);
    }

    #[test]
    fn maps_behavior_rules() {
        let b = map_alert("behavior.brute_force", "demo", Some("/login"), "high", "brute force from 198.51.100.3", None);
        assert_eq!(b.title, "Brute force against login (behavior) on /login");
        assert_eq!((b.category, b.techniques.clone(), b.ip.as_deref()), ("behavior", vec!["T1110".to_string()], Some("198.51.100.3")));
        let scan = map_alert("behavior.security_scanner", "demo", None, "high", "x", None);
        assert_eq!(scan.tactics, vec!["TA0043"]);
        let other = map_alert("behavior.new_thing", "demo", None, "low", "x", None);
        assert_eq!(other.title, "New thing (behavior)");
    }

    #[test]
    fn status_mapping_round_trips() {
        assert_eq!(to_native("investigating"), Some("acknowledged"));
        assert_eq!(to_native("false_positive"), Some("resolved"));
        assert_eq!(to_native("escalated"), None);
        assert_eq!(from_native("resolved", "new"), Some("resolved"));
        assert_eq!(from_native("resolved", "false_positive"), None);
        assert_eq!(from_native("acknowledged", "escalated"), None);
        assert_eq!(from_native("open", "resolved"), Some("new"));
        assert_eq!(from_native("open", "new"), None);
    }

    #[test]
    fn plans_incidents_per_rule() {
        let a = alert("arcade_trap", "demo", Some("arcade/203.0.113.9"), "critical", ARCADE);
        let m = map_alert(&a.rule, &a.service, a.path.as_deref(), &a.severity, &a.message, None);
        let plan = incident_plan(&a, &m).unwrap();
        assert_eq!(plan.key, "arcade:203.0.113.9");
        assert_eq!(plan.severity, "critical");
        assert!(plan.summary.contains("Moves: 240"));

        let h = alert("honeypot", "demo", Some("/.env"), "medium", "trap hit from 192.0.2.7");
        let m = map_alert(&h.rule, &h.service, h.path.as_deref(), &h.severity, &h.message, None);
        let plan = incident_plan(&h, &m).unwrap();
        assert_eq!((plan.key.as_str(), plan.severity, plan.priority), ("honeypot:192.0.2.7", "high", 2));

        let s = alert("host.ssh_compromise", "host:web1", Some("10.0.0.5:root"), "critical", "root logged in from 10.0.0.5");
        let m = map_alert(&s.rule, &s.service, s.path.as_deref(), &s.severity, &s.message, None);
        assert_eq!(incident_plan(&s, &m).unwrap().key, "ssh_compromise:host:web1:10.0.0.5");

        let tor = alert("tor_exit", "demo", Some("/"), "critical", "tor");
        let m = map_alert(&tor.rule, &tor.service, tor.path.as_deref(), &tor.severity, &tor.message, None);
        assert!(incident_plan(&tor, &m).is_none());
        let crit = alert("upstream_failure", "demo", Some("/"), "critical", "boom");
        let m = map_alert(&crit.rule, &crit.service, crit.path.as_deref(), &crit.severity, &crit.message, None);
        assert_eq!(incident_plan(&crit, &m).unwrap().key, "critical:a1");
        let high = alert("crs_sqli", "demo", Some("/"), "high", "x");
        let m = map_alert(&high.rule, &high.service, high.path.as_deref(), &high.severity, &high.message, None);
        assert!(incident_plan(&high, &m).is_none());
    }

    #[test]
    fn arcade_notes_describe_progress() {
        let prev = parse_arcade("game (likely human). Games: Hexworm. Moves: 90. Time wasted: 40s.");
        let next = parse_arcade("game (AI agent / automation). Games: Hexworm, Stackfall. Moves: 210. Time wasted: 2m 1s. Address denied");
        let note = arcade_note(Some(&prev), &next).unwrap();
        assert!(note.contains("Verdict changed: Human → AI agent"));
        assert!(note.contains("Started playing Stackfall"));
        assert!(note.contains("Address denied at the proxy"));
        assert!(note.contains("Passed 200 moves (2m 1s wasted)"));
        assert_eq!(arcade_note(Some(&next), &next), None);
        assert_eq!(arcade_note(None, &next), None);
    }

    #[test]
    fn suppressions_match_prefixes() {
        let rows = vec![symbiote_store::SuppressionRow { service: "demo".into(), path: "/api".into(), rule: "*".into(), ..Default::default() }];
        assert!(suppressed(&rows, "demo", "/api/users", "crs_sqli"));
        assert!(suppressed(&rows, "demo", "/api", "x"));
        assert!(!suppressed(&rows, "demo", "/apix", "x"));
        assert!(!suppressed(&rows, "other", "/api", "x"));
    }
}
