use std::collections::HashSet;
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;
use serde_json::json;

use crate::profile::{Activity, Profile};
use crate::signal::{Level, Signal};

#[derive(Debug, Clone)]
pub struct Settings {
    pub sigma: f64,
    pub decay: f64,
    pub max_failed: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self { sigma: 2.5, decay: 0.95, max_failed: 5 }
    }
}

impl Settings {
    pub fn from_env() -> Self {
        let num = |name: &str| std::env::var(name).ok().and_then(|v| v.trim().parse::<f64>().ok()).filter(|v| v.is_finite());
        let base = Self::default();
        Self {
            sigma: num("SIGMA_THRESHOLD").filter(|v| *v > 0.0).unwrap_or(base.sigma),
            decay: num("RISK_DECAY").filter(|v| (0.0..=1.0).contains(v)).unwrap_or(base.decay),
            max_failed: num("MAX_FAILED_ATTEMPTS").filter(|v| *v >= 1.0).map(|v| v as u32).unwrap_or(base.max_failed),
        }
    }
}

pub trait Detector: Send + Sync {
    fn name(&self) -> &'static str;
    fn version(&self) -> &'static str;
    fn description(&self) -> &'static str;
    fn detect(&self, activity: &Activity, profile: &Profile) -> Vec<Signal>;
}

#[derive(Debug, Clone, Serialize)]
pub struct PluginInfo {
    pub name: &'static str,
    pub version: &'static str,
    pub description: &'static str,
}

struct Rule {
    regex: Regex,
    kind: &'static str,
    severity: Level,
}

fn rules(specs: &[(&str, &'static str, Level)]) -> Vec<Rule> {
    specs
        .iter()
        .filter_map(|(pattern, kind, severity)| Regex::new(pattern).ok().map(|regex| Rule { regex, kind, severity: *severity }))
        .collect()
}

static SENSITIVE: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    rules(&[
        (r"(?i)/(admin|administrator|wp-admin|manage|superuser)", "admin_access", Level::High),
        (r"(?i)/(debug|trace|env|config|settings\.json|\.env)", "debug_access", Level::High),
        (r"(?i)/(backup|dump|export|import)/", "data_export", Level::High),
        (r"(?i)/(api/internal|internal/api)", "internal_api", Level::Medium),
        (r"(?i)/\.git|/\.ssh|/\.bash", "file_probe", Level::Critical),
        (r"(?i)/(passwd|shadow|hosts)\b", "system_file", Level::Critical),
    ])
});

static HEADLESS: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"(?i)headlesschrome|phantomjs|puppeteer|playwright|selenium|webdriver").ok());
static SCANNER: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)sqlmap|nikto|nmap|masscan|nuclei|dirbuster|burpsuite|nessus|openvas|acunetix|zgrab|gobuster|ffuf|wpscan").ok());

pub struct SensitiveEndpoint;

impl Detector for SensitiveEndpoint {
    fn name(&self) -> &'static str {
        "sensitive-endpoint"
    }
    fn version(&self) -> &'static str {
        "1.0.0"
    }
    fn description(&self) -> &'static str {
        "Flags access to admin, debug, and sensitive system paths"
    }
    fn detect(&self, activity: &Activity, _profile: &Profile) -> Vec<Signal> {
        if activity.trusted {
            return Vec::new();
        }
        let endpoint = activity.path().to_ascii_lowercase();
        if endpoint.is_empty() {
            return Vec::new();
        }
        let shown: String = endpoint.chars().take(100).collect();
        SENSITIVE
            .iter()
            .filter(|rule| rule.regex.is_match(&endpoint))
            .map(|rule| {
                Signal::new(
                    rule.kind,
                    rule.severity,
                    format!("Access to sensitive endpoint: {shown}"),
                    json!({ "endpoint": shown }),
                    if rule.severity == Level::Critical { 1.0 } else { 0.8 },
                )
            })
            .collect()
    }
}

pub struct UaAnomaly;

impl Detector for UaAnomaly {
    fn name(&self) -> &'static str {
        "ua-anomaly"
    }
    fn version(&self) -> &'static str {
        "1.0.0"
    }
    fn description(&self) -> &'static str {
        "Detects suspicious or headless browser user agents"
    }
    fn detect(&self, activity: &Activity, _profile: &Profile) -> Vec<Signal> {
        let ua = activity.user_agent.as_deref().unwrap_or("").trim();
        if ua.is_empty() || activity.trusted {
            return Vec::new();
        }
        let shown: String = ua.chars().take(80).collect();
        let mut out = Vec::new();
        if HEADLESS.as_ref().is_some_and(|re| re.is_match(ua)) {
            out.push(Signal::new("headless_browser", Level::High, format!("Headless or automated browser detected: {shown}"), json!({ "userAgent": shown }), 0.92));
        }
        if SCANNER.as_ref().is_some_and(|re| re.is_match(ua)) {
            out.push(Signal::new("security_scanner", Level::Critical, format!("Known security scanner user agent: {shown}"), json!({ "userAgent": shown }), 1.0));
        }
        if ua.chars().count() < 10 {
            out.push(Signal::new("missing_ua", Level::Medium, "Missing or minimal user agent string suggests automated tool", json!({ "userAgent": shown }), 0.65));
        }
        out
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct Assessment {
    pub anomalies: Vec<Signal>,
    pub risk_delta: u32,
}

pub struct Engine {
    pub settings: Settings,
    plugins: Vec<Box<dyn Detector>>,
}

impl Default for Engine {
    fn default() -> Self {
        Self::new(Settings::default())
    }
}

impl Engine {
    pub fn new(settings: Settings) -> Self {
        Self { settings, plugins: vec![Box::new(SensitiveEndpoint), Box::new(UaAnomaly)] }
    }

    pub fn register(&mut self, plugin: Box<dyn Detector>) {
        self.plugins.retain(|p| p.name() != plugin.name());
        self.plugins.push(plugin);
    }

    pub fn plugins(&self) -> Vec<PluginInfo> {
        self.plugins.iter().map(|p| PluginInfo { name: p.name(), version: p.version(), description: p.description() }).collect()
    }

    pub fn analyze(&self, activity: &Activity, profile: &Profile, extra: Vec<Signal>) -> Assessment {
        let mut all = Vec::new();
        all.extend(self.signatures(activity));
        all.extend(self.statistical(activity, profile));
        all.extend(self.novelty(activity, profile));
        all.extend(self.temporal(activity, profile));
        all.extend(self.velocity(activity, profile));
        all.extend(self.credential(activity, profile));
        for plugin in &self.plugins {
            all.extend(plugin.detect(activity, profile));
        }
        all.extend(extra);
        let mut seen = HashSet::new();
        let mut anomalies: Vec<Signal> = all.into_iter().filter(|s| seen.insert(s.kind.clone())).collect();
        if anomalies.len() >= 3 {
            let count = anomalies.len();
            anomalies.push(Signal::new("compound_anomaly", Level::Critical, format!("{count} simultaneous anomaly signals detected"), json!({ "count": count }), 1.0));
        }
        let risk_delta = anomalies.iter().map(|a| a.severity.weight()).sum();
        Assessment { anomalies, risk_delta }
    }

    fn signatures(&self, activity: &Activity) -> Vec<Signal> {
        if let Some(given) = &activity.signatures {
            return given.clone();
        }
        let endpoint = activity.endpoint.as_deref().unwrap_or("");
        let result = symbiote_core::analyze(&symbiote_core::Activity {
            endpoint: activity.path(),
            raw_url: endpoint,
            query: &activity.query,
            body: &activity.body,
            user_agent: activity.user_agent.as_deref().unwrap_or(""),
        });
        result
            .findings
            .iter()
            .filter(|f| !(activity.trusted && matches!(f.kind.as_str(), "missing_user_agent" | "automation_ua")))
            .map(Signal::from_finding)
            .collect()
    }

    fn statistical(&self, activity: &Activity, profile: &Profile) -> Vec<Signal> {
        let mut out = Vec::new();
        let sigma = self.settings.sigma;
        let observed = activity.trusted || matches!(activity.source.as_str(), "proxy" | "console");
        if let Some(rt) = activity.response_time.filter(|_| !observed) {
            let stats = &profile.stats.response_time;
            if stats.is_anomaly(rt, sigma) && rt > stats.mean() {
                let z = stats.zscore(rt);
                out.push(Signal::new(
                    "response_time_spike",
                    Level::Medium,
                    format!("Response time {rt:.0}ms deviates {z:.1}σ from baseline (μ={:.0}ms)", stats.mean()),
                    json!({ "value": rt, "zscore": z, "mean": stats.mean() }),
                    z / 10.0,
                ));
            }
        }
        if activity.trusted || activity.asset {
            return out;
        }
        if let Some(last) = profile.last_request_ms {
            let gap = (activity.at_ms - last).max(0) as f64;
            let stats = &profile.stats.inter_arrival;
            if stats.is_anomaly(gap, sigma + 0.5) && gap < stats.mean() {
                let z = stats.zscore(gap);
                out.push(Signal::new(
                    "request_burst",
                    Level::Medium,
                    format!("Unusually rapid requests: {gap:.0}ms gap ({z:.1}σ below baseline)"),
                    json!({ "interArrivalMs": gap, "zscore": z }),
                    (z / 10.0).min(1.0),
                ));
            }
        }
        out
    }

    fn novelty(&self, activity: &Activity, profile: &Profile) -> Vec<Signal> {
        let mut out = Vec::new();
        if let Some(ip) = activity.ip.as_deref().filter(|ip| !ip.is_empty()) {
            if profile.request_count > 10 && !profile.known_ips.is_empty() && !profile.known_ips.contains(ip) {
                out.push(Signal::new("new_ip", Level::Medium, format!("Access from previously unseen IP: {ip}"), json!({ "ip": ip, "knownIps": profile.known_ips.len() }), 0.7));
            }
        }
        if let Some(place) = activity.location.as_ref().filter(|p| !p.private && p.country.is_some()) {
            let key = place.key();
            if profile.request_count > 5 && !profile.known_locations.is_empty() && !profile.known_locations.contains(&key) {
                out.push(Signal::new("new_location", Level::Medium, format!("Access from new location: {key}"), json!({ "location": key }), 0.75));
            }
        }
        if let Some(device) = activity.device_id.as_deref().filter(|d| !d.is_empty()) {
            if profile.request_count > 5 && !profile.known_devices.is_empty() && !profile.known_devices.contains(device) {
                let label = activity.device_type.as_deref().unwrap_or(device);
                out.push(Signal::new("new_device", Level::High, format!("Access from unrecognized device: {label}"), json!({ "device": device }), 0.85));
            }
        }
        out
    }

    fn temporal(&self, activity: &Activity, profile: &Profile) -> Vec<Signal> {
        let hour = activity.hour % 24;
        if profile.known_hours.len() >= 5 && !profile.known_hours.contains(&hour) {
            let typical: Vec<String> = profile.known_hours.iter().take(5).map(|h| h.to_string()).collect();
            return vec![Signal::new(
                "off_hours_access",
                Level::Low,
                format!("Access at unusual hour: {hour}:00 (typical: {}...)", typical.join(", ")),
                json!({ "hour": hour, "knownHours": profile.known_hours }),
                0.5,
            )];
        }
        Vec::new()
    }

    fn velocity(&self, activity: &Activity, profile: &Profile) -> Vec<Signal> {
        if activity.trusted || activity.asset {
            return Vec::new();
        }
        let gaps = &profile.stats.recent_gaps;
        let mean = gaps.mean();
        if gaps.count() >= 8 && mean < 1000.0 && gaps.stddev() <= (mean * 0.3).max(5.0) {
            return vec![Signal::new(
                "automated_access",
                Level::High,
                format!("Highly uniform rapid access pattern suggests automation (avg {mean:.0}ms/req)"),
                json!({ "meanInterArrival": mean, "stddev": gaps.stddev() }),
                0.9,
            )];
        }
        Vec::new()
    }

    fn credential(&self, activity: &Activity, profile: &Profile) -> Vec<Signal> {
        if activity.activity_type != "failed_login" {
            return Vec::new();
        }
        let fails = profile.effective_failures(activity.at_ms) + 1;
        let threshold = self.settings.max_failed;
        if fails >= threshold {
            vec![Signal::new("brute_force", Level::Critical, format!("{fails} failed login attempts detected"), json!({ "failedAttempts": fails, "threshold": threshold }), 1.0)]
        } else if fails >= 3 {
            vec![Signal::new("repeated_failures", Level::High, format!("{fails} consecutive failed logins"), json!({ "failedAttempts": fails }), 0.7)]
        } else {
            Vec::new()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn activity(path: &str, ua: &str) -> Activity {
        let mut a = Activity::now();
        a.endpoint = Some(path.into());
        a.user_agent = Some(ua.into());
        a.ip = Some("203.0.113.9".into());
        a
    }

    const BROWSER: &str = "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/120 Safari/537.36";

    #[test]
    fn signatures_reuse_the_core_ids() {
        let engine = Engine::default();
        let mut a = activity("/search", BROWSER);
        a.body = "UNION SELECT * FROM users".into();
        let out = engine.analyze(&a, &Profile::new("k", 0), Vec::new());
        assert!(out.anomalies.iter().any(|s| s.kind == "sql_injection" && s.severity == Level::Critical));
        assert!(out.risk_delta >= 50);
    }

    #[test]
    fn plugins_flag_sensitive_paths_and_scanner_agents() {
        let engine = Engine::default();
        let out = engine.analyze(&activity("/.git/config", "sqlmap"), &Profile::new("k", 0), Vec::new());
        let kinds: Vec<&str> = out.anomalies.iter().map(|s| s.kind.as_str()).collect();
        assert!(kinds.contains(&"file_probe"));
        assert!(kinds.contains(&"security_scanner"));
        assert!(kinds.contains(&"missing_ua"));
        assert!(kinds.contains(&"compound_anomaly"));
        assert_eq!(out.risk_delta, out.anomalies.iter().map(|a| a.severity.weight()).sum::<u32>());
    }

    #[test]
    fn trusted_sessions_skip_path_and_velocity_checks() {
        let engine = Engine::default();
        let mut profile = Profile::new("k", 0);
        for i in 0..12 {
            let mut a = activity("/api/ai/configs", BROWSER);
            a.at_ms = i * 100;
            a.trusted = true;
            profile.observe(&a);
        }
        let mut a = activity("/api/ai/configs", BROWSER);
        a.at_ms = 1200;
        a.trusted = true;
        assert!(engine.analyze(&a, &profile, Vec::new()).anomalies.is_empty());
        a.user_agent = Some("Mozilla/5.0 HeadlessChrome/120".into());
        a.response_time = Some(90_000.0);
        assert!(engine.analyze(&a, &profile, Vec::new()).anomalies.is_empty());
        a.user_agent = Some(BROWSER.into());
        a.trusted = false;
        let kinds: Vec<String> = engine.analyze(&a, &profile, Vec::new()).anomalies.into_iter().map(|s| s.kind).collect();
        assert!(kinds.contains(&"automated_access".to_string()));
        assert!(kinds.contains(&"debug_access".to_string()));
    }

    #[test]
    fn irregular_browsing_is_not_automation() {
        let engine = Engine::default();
        let mut profile = Profile::new("k", 0);
        let mut at = 0;
        for gap in [3, 900, 15, 2, 400, 60, 1, 700, 30, 5] {
            at += gap;
            let mut a = activity("/page", BROWSER);
            a.at_ms = at;
            profile.observe(&a);
        }
        let mut a = activity("/page", BROWSER);
        a.at_ms = at + 50;
        assert!(!engine.analyze(&a, &profile, Vec::new()).anomalies.iter().any(|s| s.kind == "automated_access"));
    }

    #[test]
    fn repeated_failed_logins_escalate_to_brute_force() {
        let engine = Engine::default();
        let mut profile = Profile::new("k", 0);
        let mut kinds = Vec::new();
        for i in 0..5 {
            let mut a = activity("/login", BROWSER);
            a.activity_type = "failed_login".into();
            a.at_ms = i * 5000;
            let out = engine.analyze(&a, &profile, Vec::new());
            kinds.push(out.anomalies.iter().map(|s| s.kind.clone()).collect::<Vec<_>>());
            profile.observe(&a);
        }
        assert!(kinds[1].is_empty());
        assert!(kinds[2].contains(&"repeated_failures".to_string()));
        assert!(kinds[4].contains(&"brute_force".to_string()));
    }

    #[test]
    fn novelty_and_off_hours_use_the_baseline() {
        let engine = Engine::default();
        let mut profile = Profile::new("acct::u", 0);
        for i in 0..12 {
            let mut a = activity("/home", BROWSER);
            a.at_ms = i * 60_000;
            a.hour = (i % 6) as u32;
            a.device_id = Some("dev-a".into());
            profile.observe(&a);
        }
        let mut a = activity("/home", BROWSER);
        a.ip = Some("198.51.100.77".into());
        a.device_id = Some("dev-b".into());
        a.hour = 20;
        a.at_ms = 13 * 60_000;
        let kinds: Vec<String> = engine.analyze(&a, &profile, Vec::new()).anomalies.into_iter().map(|s| s.kind).collect();
        assert!(kinds.contains(&"new_ip".to_string()));
        assert!(kinds.contains(&"new_device".to_string()));
        assert!(kinds.contains(&"off_hours_access".to_string()));
        assert!(kinds.contains(&"compound_anomaly".to_string()));
    }

    #[test]
    fn duplicate_signal_types_are_merged() {
        let engine = Engine::default();
        let extra = vec![Signal::new("security_scanner", Level::Low, "dup", json!({}), 0.1)];
        let out = engine.analyze(&activity("/x", "nikto scanner agent"), &Profile::new("k", 0), extra);
        assert_eq!(out.anomalies.iter().filter(|s| s.kind == "security_scanner").count(), 1);
        assert_eq!(out.anomalies[0].severity, Level::Critical);
    }
}
