mod engine;
mod feeds;
mod routes;
mod rules;
mod sigmahq;
#[cfg(test)]
mod tests;

use std::collections::{HashMap, VecDeque};
use std::sync::{Arc, LazyLock, Mutex, RwLock};
use std::time::Instant;

use serde::Serialize;
use symbiote_intel::ioc::IocIndex;
use symbiote_sigma::{Record, RuleSet};

use crate::state::AppState;

pub use engine::{check_request, check_response, ioc_matches_ip, raise, Seen, Verdict};
pub use routes::routes;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Action {
    Alert,
    Block,
    Log,
}

impl Action {
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "alert" => Some(Action::Alert),
            "block" => Some(Action::Block),
            "log" => Some(Action::Log),
            _ => None,
        }
    }
}

#[derive(Debug, Clone)]
pub struct RuleCtx {
    pub id: String,
    pub rule: String,
    pub title: String,
    pub severity: &'static str,
    pub action: Action,
}

#[derive(Debug, Clone)]
pub struct ExternalRule {
    pub title: String,
    pub category: &'static str,
    pub tactics: Vec<String>,
    pub techniques: Vec<String>,
}

static EXTERNAL: LazyLock<RwLock<HashMap<String, ExternalRule>>> = LazyLock::new(|| RwLock::new(HashMap::new()));

const INTEL_RULES: [(&str, &str, &[&str], &[&str]); 6] = [
    ("intel.ioc_ip", "Threat intel: known malicious client IP", &["TA0011", "TA0001"], &["T1071", "T1190"]),
    ("intel.ioc_domain", "Threat intel: known malicious domain", &["TA0011"], &["T1071.001", "T1583.001"]),
    ("intel.ioc_url", "Threat intel: known malicious URL", &["TA0001", "TA0002"], &["T1189", "T1204.001"]),
    ("intel.ioc_hash", "Threat intel: known malicious file uploaded", &["TA0002", "TA0003"], &["T1204.002", "T1505.003"]),
    ("intel.ioc_email", "Threat intel: known malicious email address", &["TA0001"], &["T1566"]),
    ("intel.ioc_ja3", "Threat intel: known malicious TLS fingerprint", &["TA0011"], &["T1071"]),
];

pub fn external_rule(rule: &str) -> Option<ExternalRule> {
    if let Some((_, title, tactics, techniques)) = INTEL_RULES.iter().find(|r| r.0 == rule) {
        return Some(ExternalRule { title: title.to_string(), category: "threat_intel", tactics: tactics.iter().map(|s| s.to_string()).collect(), techniques: techniques.iter().map(|s| s.to_string()).collect() });
    }
    if rule.starts_with("sigma.") {
        let found = EXTERNAL.read().ok().and_then(|map| map.get(rule).cloned());
        return Some(found.unwrap_or_else(|| ExternalRule { title: format!("Sigma rule {}", &rule[6..]), category: "sigma", tactics: Vec::new(), techniques: Vec::new() }));
    }
    None
}

pub fn map_external(rule: &str, service: &str, path: Option<&str>, severity: &str, message: &str, fallback_ip: Option<&str>) -> Option<crate::soc::map::Mapped> {
    let ext = external_rule(rule)?;
    let severity = crate::soc::map::norm_severity(severity);
    let ip = crate::soc::map::extract_ip(rule, path, message).or_else(|| fallback_ip.map(str::to_string));
    let title = match path.filter(|p| !p.is_empty() && !service.starts_with("host:") && !service.starts_with("node:")) {
        Some(p) => format!("{} on {p}", ext.title),
        None => ext.title.clone(),
    };
    let mut tags = vec!["symbiote-core".to_string(), ext.category.to_string()];
    for tactic in ext.tactics.iter().take(2) {
        let label = crate::soc::map::tactic_label(tactic).to_string();
        if !tags.contains(&label) {
            tags.push(label);
        }
    }
    Some(crate::soc::map::Mapped {
        title: title.chars().take(500).collect(),
        description: message.chars().take(4000).collect(),
        severity,
        category: ext.category,
        ip,
        tactics: ext.tactics,
        techniques: ext.techniques,
        risk: crate::soc::map::risk_for(severity),
        tags,
        host: crate::soc::map::host_label(service).map(str::to_string),
        arcade: None,
    })
}

pub(crate) fn set_external(map: HashMap<String, ExternalRule>) {
    if let Ok(mut guard) = EXTERNAL.write() {
        *guard = map;
    }
}

#[derive(Default)]
pub struct Latency {
    samples: VecDeque<u32>,
    pub evaluated: u64,
}

impl Latency {
    fn push(&mut self, nanos: u128) {
        if self.samples.len() >= 4096 {
            self.samples.pop_front();
        }
        self.samples.push_back(nanos.min(u128::from(u32::MAX)) as u32);
        self.evaluated += 1;
    }

    pub fn percentiles(&self) -> (f64, f64, usize) {
        let mut sorted: Vec<u32> = self.samples.iter().copied().collect();
        if sorted.is_empty() {
            return (0.0, 0.0, 0);
        }
        sorted.sort_unstable();
        let at = |q: f64| sorted[((sorted.len() as f64 - 1.0) * q).round() as usize] as f64 / 1000.0;
        (at(0.5), at(0.99), sorted.len())
    }
}

pub struct Hub {
    pub rules: RwLock<Arc<RuleSet<RuleCtx>>>,
    pub iocs: RwLock<Arc<IocIndex>>,
    pub latency: Mutex<Latency>,
    pub throttle: Mutex<HashMap<String, Instant>>,
    pub auth_lines: Mutex<VecDeque<Record>>,
    pub running: Mutex<std::collections::HashSet<String>>,
    pub version: Mutex<String>,
    pub sigmahq: Mutex<sigmahq::ImportStatus>,
    pub ioc_loaded_at: Mutex<Option<String>>,
}

impl Default for Hub {
    fn default() -> Self {
        Hub {
            rules: RwLock::new(Arc::new(RuleSet::default())),
            iocs: RwLock::new(Arc::new(IocIndex::default())),
            latency: Mutex::new(Latency::default()),
            throttle: Mutex::new(HashMap::new()),
            auth_lines: Mutex::new(VecDeque::new()),
            running: Mutex::new(Default::default()),
            version: Mutex::new(String::new()),
            sigmahq: Mutex::new(sigmahq::ImportStatus::default()),
            ioc_loaded_at: Mutex::new(None),
        }
    }
}

pub fn hub(state: &AppState) -> Arc<Hub> {
    state.ext.get::<Hub>()
}

pub fn rules_now(state: &AppState) -> Arc<RuleSet<RuleCtx>> {
    hub(state).rules.read().map(|g| g.clone()).unwrap_or_default()
}

pub fn iocs_now(state: &AppState) -> Arc<IocIndex> {
    hub(state).iocs.read().map(|g| g.clone()).unwrap_or_default()
}

pub fn spawn(state: &AppState) {
    let boot = state.clone();
    crate::jobs::spawn(state, "detections-boot", async move {
        if let Err(err) = rules::seed_builtin(&boot).await {
            tracing::warn!("detections: seed built-in Sigma rules: {err}");
        }
        rules::reload(&boot).await;
        feeds::reload_iocs(&boot).await;
        if let Ok(Some(v)) = boot.store.setting(symbiote_mcp::detections::VERSION_SETTING).await {
            if let Ok(mut guard) = hub(&boot).version.lock() {
                *guard = v;
            }
        }
    });
    engine::spawn_listeners(state);
    feeds::spawn_scheduler(state);
    crate::jobs::every(state, "detections-sync", std::time::Duration::from_secs(5), std::time::Duration::from_secs(5), |state| async move {
        let current = state.store.setting(symbiote_mcp::detections::VERSION_SETTING).await.ok().flatten().unwrap_or_default();
        let changed = {
            let h = hub(&state);
            let mut guard = h.version.lock().map_err(|_| anyhow::anyhow!("lock"))?;
            if *guard != current {
                *guard = current;
                true
            } else {
                false
            }
        };
        if changed {
            rules::reload(&state).await;
            feeds::reload_iocs(&state).await;
        }
        Ok(())
    });
}

pub async fn changed(state: &AppState) {
    symbiote_mcp::detections::bump_version(&state.store).await;
    let current = state.store.setting(symbiote_mcp::detections::VERSION_SETTING).await.ok().flatten().unwrap_or_default();
    if let Ok(mut guard) = hub(state).version.lock() {
        *guard = current;
    }
}

pub fn auth_lines(state: &AppState, lines: Vec<String>) {
    engine::auth_lines(state, lines);
}
