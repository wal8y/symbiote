use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, LazyLock, Mutex};

use regex::Regex;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    pub fn weight(self) -> u32 {
        match self {
            Self::Low => 10,
            Self::Medium => 25,
            Self::High => 40,
            Self::Critical => 60,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Finding {
    pub kind: String,
    pub severity: Severity,
    pub description: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Analysis {
    pub findings: Vec<Finding>,
    pub risk_score: u32,
    pub flagged: bool,
}

pub struct Activity<'a> {
    pub endpoint: &'a str,
    pub raw_url: &'a str,
    pub query: &'a str,
    pub body: &'a str,
    pub user_agent: &'a str,
}

struct Pattern {
    regex: Regex,
    kind: &'static str,
    severity: Severity,
}

static PATTERNS: LazyLock<Vec<Pattern>> = LazyLock::new(|| {
    let specs = [
        (r"(\.\./)|(\.\.\\)", "path_traversal", Severity::High),
        (r"<script[\s>]", "xss_attempt", Severity::High),
        (r"union\s+(all\s+)?select", "sql_injection", Severity::Critical),
        (r"sleep\s*\(\s*\d+", "sql_timebased", Severity::Critical),
        (r#"\bor\b\s+['"]?\d+['"]?\s*=\s*['"]?\d"#, "sql_injection", Severity::Critical),
        (r"drop\s+table", "sql_ddl", Severity::Critical),
        (r";--\s*$", "sql_comment", Severity::High),
        (r"\bexec\s*\(", "code_exec", Severity::Critical),
        (r"/etc/passwd", "lfi_attempt", Severity::Critical),
        (r"\x00", "null_byte", Severity::High),
    ];
    specs
        .into_iter()
        .map(|(pattern, kind, severity)| Pattern {
            regex: Regex::new(pattern).expect("ids pattern"),
            kind,
            severity,
        })
        .collect()
});

static UA_AUTOMATION: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)\b(curl|wget|python|java|go-http-client)\b").expect("ua"));

static BOT_UA: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)bot|spider|crawl").expect("bot"));

static SENSITIVE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)/admin|/auth|/login|/setup|/config").expect("sensitive"));

pub fn analyze(activity: &Activity<'_>) -> Analysis {
    let target = [
        activity.endpoint,
        activity.raw_url,
        activity.query,
        activity.body,
    ]
    .join(" ")
    .to_lowercase();

    let mut findings = Vec::new();
    let mut seen = BTreeSet::new();
    for pattern in PATTERNS.iter() {
        if pattern.regex.is_match(&target) && seen.insert(pattern.kind) {
            findings.push(Finding {
                kind: pattern.kind.to_string(),
                severity: pattern.severity,
                description: format!("IDS detected {} pattern", pattern.kind),
            });
        }
    }

    if activity.user_agent.is_empty() {
        findings.push(Finding {
            kind: "missing_user_agent".into(),
            severity: Severity::Medium,
            description: "User agent missing from request".into(),
        });
    } else if UA_AUTOMATION.is_match(activity.user_agent) {
        findings.push(Finding {
            kind: "automation_ua".into(),
            severity: Severity::Medium,
            description: "Automation client in the user agent".into(),
        });
    }

    if SENSITIVE.is_match(activity.endpoint) && BOT_UA.is_match(activity.user_agent) {
        findings.push(Finding {
            kind: "sensitive_endpoint_bot".into(),
            severity: Severity::High,
            description: "Bot user agent accessed a sensitive endpoint".into(),
        });
    }

    score(findings)
}

pub fn score(findings: Vec<Finding>) -> Analysis {
    let risk_score = findings
        .iter()
        .fold(0u32, |sum, finding| sum.saturating_add(finding.severity.weight()))
        .min(100);
    let flagged = !findings.is_empty();
    Analysis {
        findings,
        risk_score,
        flagged,
    }
}

#[derive(Clone, Default)]
struct Profile {
    hours: BTreeSet<u32>,
    ips: BTreeSet<String>,
}

#[derive(Clone, Default)]
pub struct ProfileBook {
    inner: Arc<Mutex<HashMap<String, Profile>>>,
}

impl ProfileBook {
    pub fn check_and_remember(&self, key: &str, hour: u32, ip: &str) -> Vec<Finding> {
        let mut map = self.inner.lock().unwrap_or_else(|err| err.into_inner());
        let profile = map.entry(key.to_string()).or_default();
        let mut findings = Vec::new();
        if profile.hours.len() >= 5 && !profile.hours.contains(&hour) {
            findings.push(Finding {
                kind: "off_hours_access".into(),
                severity: Severity::Medium,
                description: format!("Unusual access hour: {hour}:00"),
            });
        }
        if profile.ips.len() >= 5 && !ip.is_empty() && !profile.ips.contains(ip) {
            findings.push(Finding {
                kind: "new_ip_access".into(),
                severity: Severity::Medium,
                description: format!("New IP observed: {ip}"),
            });
        }
        profile.hours.insert(hour);
        if !ip.is_empty() && profile.ips.len() < 64 {
            profile.ips.insert(ip.to_string());
        }
        findings
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_flags_malicious_patterns_and_missing_ua() {
        let result = analyze(&Activity {
            endpoint: "/admin/login",
            raw_url: "/admin/login",
            query: "{\"q\":\"1\"}",
            body: "UNION SELECT * FROM users",
            user_agent: "",
        });
        let types: Vec<&str> = result.findings.iter().map(|f| f.kind.as_str()).collect();
        assert!(types.contains(&"sql_injection"));
        assert!(types.contains(&"missing_user_agent"));
        assert!(result.risk_score > 0);
    }

    #[test]
    fn profile_flags_a_new_hour_after_five_known_hours() {
        let book = ProfileBook::default();
        for hour in 0..5 {
            assert!(book.check_and_remember("client", hour, "203.0.113.8").is_empty());
        }
        let findings = book.check_and_remember("client", 22, "203.0.113.8");
        assert!(findings.iter().any(|f| f.kind == "off_hours_access"));
    }
}
