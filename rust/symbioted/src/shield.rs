use std::collections::HashMap;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::{Arc, RwLock};
use std::time::Duration;

use serde::Serialize;
use sha2::{Digest, Sha256};
use symbiote_core::{CrsReport, CrsRuleset, HoneypotConfig};
use symbiote_intel::ranges::{parse_cidr, to_u128};
use symbiote_store::Store;
use tracing::{info, warn};

const CRS_VERSION: &str = "4.31.0";
const CRS_SHA256: &str = "70e8c32ea5b57962a9081c74b738a498dcd299b1fc32099de6444b8ca5cdd8f5";
use symbiote_mcp::HONEYPOT_SETTING as HONEYPOT_KEY;

#[derive(Debug, Clone, Default, Serialize)]
pub struct CrsStatus {
    pub enabled: bool,
    pub state: String,
    pub source: Option<String>,
    pub error: Option<String>,
    #[serde(flatten)]
    pub report: Option<CrsReport>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct CrowdsecStatus {
    pub enabled: bool,
    pub url: Option<String>,
    pub decisions: usize,
    pub last_sync: Option<String>,
    pub error: Option<String>,
}

#[derive(Default)]
struct Bans {
    exact: HashMap<u128, String>,
    ranges: Vec<(u128, u128, String)>,
}

pub struct Shield {
    crs: RwLock<Option<Arc<CrsRuleset>>>,
    crs_status: RwLock<CrsStatus>,
    honeypot: RwLock<Arc<HoneypotConfig>>,
    bans: RwLock<Bans>,
    crowdsec_status: RwLock<CrowdsecStatus>,
}

pub use symbiote_core::random_hex;

impl Shield {
    pub async fn open(store: &Store) -> Arc<Self> {
        let honeypot = match store.setting(HONEYPOT_KEY).await.ok().flatten().and_then(|raw| serde_json::from_str::<HoneypotConfig>(&raw).ok()) {
            Some(config) if config.token.len() >= 16 => config,
            _ => {
                let config = HoneypotConfig::with_token(random_hex(16));
                if let Ok(json) = serde_json::to_string(&config) {
                    if let Err(err) = store.set_setting(HONEYPOT_KEY, &json).await {
                        warn!(%err, "save honeypot config");
                    }
                }
                config
            }
        };
        Arc::new(Self {
            crs: RwLock::new(None),
            crs_status: RwLock::new(CrsStatus { enabled: crs_enabled(), state: "loading".into(), ..CrsStatus::default() }),
            honeypot: RwLock::new(Arc::new(honeypot)),
            bans: RwLock::new(Bans::default()),
            crowdsec_status: RwLock::new(CrowdsecStatus { enabled: crowdsec_config().is_some(), url: crowdsec_config().map(|c| c.0), ..CrowdsecStatus::default() }),
        })
    }

    pub fn crs(&self) -> Option<Arc<CrsRuleset>> {
        self.crs.read().ok().and_then(|guard| guard.clone())
    }

    pub fn crs_status(&self) -> CrsStatus {
        self.crs_status.read().map(|s| s.clone()).unwrap_or_default()
    }

    pub fn honeypot(&self) -> Arc<HoneypotConfig> {
        self.honeypot.read().map(|guard| guard.clone()).unwrap_or_else(|_| Arc::new(HoneypotConfig::with_token(String::new())))
    }

    pub async fn reload_honeypot(&self, store: &Store) {
        if let Ok(Some(config)) = symbiote_mcp::load_honeypot(store).await {
            if config.token.len() >= 16 && *self.honeypot() != config {
                if let Ok(mut guard) = self.honeypot.write() {
                    *guard = Arc::new(config);
                }
            }
        }
    }

    pub fn crowdsec_ban(&self, ip: IpAddr) -> Option<String> {
        let x = to_u128(ip);
        let bans = self.bans.read().ok()?;
        if let Some(reason) = bans.exact.get(&x) {
            return Some(reason.clone());
        }
        bans.ranges.iter().find(|(start, end, _)| (*start..=*end).contains(&x)).map(|(_, _, reason)| reason.clone())
    }

    pub fn crowdsec_status(&self) -> CrowdsecStatus {
        self.crowdsec_status.read().map(|s| s.clone()).unwrap_or_default()
    }

    pub fn spawn(self: &Arc<Self>, data_dir: PathBuf, http: reqwest::Client, store: Store) {
        let watcher = self.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(5)).await;
                watcher.reload_honeypot(&store).await;
            }
        });
        if crs_enabled() {
            let shield = self.clone();
            let client = http.clone();
            tokio::spawn(async move { shield.load_crs(&data_dir, &client).await });
        } else if let Ok(mut status) = self.crs_status.write() {
            status.state = "disabled".into();
        }
        if let Some((url, key)) = crowdsec_config() {
            let shield = self.clone();
            tokio::spawn(async move { shield.crowdsec_loop(url, key, http).await });
        }
    }

    async fn load_crs(&self, data_dir: &Path, http: &reqwest::Client) {
        let paranoia = std::env::var("SYMBIOTE_CRS_PARANOIA").ok().and_then(|v| v.parse().ok()).filter(|p| (1..=4).contains(p)).unwrap_or(1);
        let configured = std::env::var("SYMBIOTE_CRS_DIR").ok().filter(|v| !v.trim().is_empty()).map(PathBuf::from);
        let dir = configured.clone().unwrap_or_else(|| data_dir.join("crs").join(CRS_VERSION));
        let source = if configured.is_some() {
            format!("local rules at {}", dir.display())
        } else {
            format!("OWASP CRS {CRS_VERSION} release, sha256 {}", &CRS_SHA256[..12])
        };
        if configured.is_none() && !dir.join("REQUEST-942-APPLICATION-ATTACK-SQLI.conf").is_file() {
            self.set_crs_state("downloading", Some(source.clone()), None, None);
            if let Err(err) = fetch_crs(http, &dir).await {
                warn!(%err, "download OWASP CRS");
                self.set_crs_state("error", Some(source), Some(err), None);
                return;
            }
        }
        let load_dir = dir.clone();
        let excluded: Vec<u32> = std::env::var("SYMBIOTE_CRS_EXCLUDE")
            .unwrap_or_else(|_| "920350".into())
            .split(|c: char| c == ',' || c.is_whitespace())
            .filter_map(|id| id.trim().parse().ok())
            .collect();
        let loaded = tokio::task::spawn_blocking(move || {
            CrsRuleset::load_dir(&load_dir, paranoia).map(|mut set| {
                set.exclude(&excluded);
                set
            })
        })
        .await;
        match loaded {
            Ok(Ok(set)) if set.report.loaded > 0 => {
                let report = set.report.clone();
                info!(rules = report.loaded, skipped = report.skipped, paranoia, "OWASP CRS loaded");
                if let Ok(mut guard) = self.crs.write() {
                    *guard = Some(Arc::new(set));
                }
                self.set_crs_state("active", Some(source), None, Some(report));
            }
            Ok(Ok(_)) => self.set_crs_state("error", Some(source), Some(format!("no rules found in {}", dir.display())), None),
            Ok(Err(err)) => self.set_crs_state("error", Some(source), Some(err.to_string()), None),
            Err(err) => self.set_crs_state("error", Some(source), Some(err.to_string()), None),
        }
    }

    fn set_crs_state(&self, state: &str, source: Option<String>, error: Option<String>, report: Option<CrsReport>) {
        if let Ok(mut status) = self.crs_status.write() {
            *status = CrsStatus { enabled: true, state: state.into(), source, error, report };
        }
    }

    async fn crowdsec_loop(&self, url: String, key: String, http: reqwest::Client) {
        let every = Duration::from_secs(std::env::var("SYMBIOTE_CROWDSEC_POLL_SECS").ok().and_then(|v| v.parse().ok()).filter(|v| *v >= 5).unwrap_or(30));
        let mut startup = true;
        let mut live: HashMap<String, String> = HashMap::new();
        loop {
            let endpoint = format!("{}/v1/decisions/stream?startup={startup}", url.trim_end_matches('/'));
            let result = async {
                let response = http.get(&endpoint).header("X-Api-Key", &key).header("User-Agent", "symbiote-bouncer/1").timeout(Duration::from_secs(20)).send().await.map_err(|e| e.to_string())?;
                if !response.status().is_success() {
                    return Err(format!("CrowdSec LAPI answered {}", response.status()));
                }
                response.json::<serde_json::Value>().await.map_err(|e| e.to_string())
            }
            .await;
            match result {
                Ok(stream) => {
                    if startup {
                        live.clear();
                    }
                    apply_stream(&mut live, &stream);
                    let bans = build_bans(&live);
                    if let Ok(mut guard) = self.bans.write() {
                        *guard = bans;
                    }
                    if let Ok(mut status) = self.crowdsec_status.write() {
                        status.decisions = live.len();
                        status.last_sync = Some(chrono::Utc::now().to_rfc3339());
                        status.error = None;
                    }
                    startup = false;
                }
                Err(err) => {
                    warn!(%err, "CrowdSec sync");
                    if let Ok(mut status) = self.crowdsec_status.write() {
                        status.error = Some(err);
                    }
                    startup = true;
                }
            }
            tokio::time::sleep(every).await;
        }
    }
}

fn crs_enabled() -> bool {
    !matches!(std::env::var("SYMBIOTE_CRS").unwrap_or_default().trim().to_ascii_lowercase().as_str(), "off" | "0" | "false" | "no")
}

fn crowdsec_config() -> Option<(String, String)> {
    let url = std::env::var("SYMBIOTE_CROWDSEC_URL").ok().filter(|v| !v.trim().is_empty())?;
    let key = std::env::var("SYMBIOTE_CROWDSEC_KEY").ok().filter(|v| !v.trim().is_empty())?;
    Some((url.trim().to_string(), key.trim().to_string()))
}

fn apply_stream(live: &mut HashMap<String, String>, stream: &serde_json::Value) {
    let entries = |field: &str| stream.get(field).and_then(|v| v.as_array()).cloned().unwrap_or_default();
    for decision in entries("deleted") {
        if let Some(value) = decision.get("value").and_then(|v| v.as_str()) {
            live.remove(value);
        }
    }
    for decision in entries("new") {
        let kind = decision.get("type").and_then(|v| v.as_str()).unwrap_or("ban");
        let scope = decision.get("scope").and_then(|v| v.as_str()).unwrap_or("Ip").to_ascii_lowercase();
        if kind != "ban" || !(scope == "ip" || scope == "range") {
            continue;
        }
        if let Some(value) = decision.get("value").and_then(|v| v.as_str()) {
            let scenario = decision.get("scenario").and_then(|v| v.as_str()).unwrap_or("crowdsec");
            let origin = decision.get("origin").and_then(|v| v.as_str()).unwrap_or("crowdsec");
            live.insert(value.to_string(), format!("{origin}: {scenario}"));
        }
    }
}

fn build_bans(live: &HashMap<String, String>) -> Bans {
    let mut bans = Bans::default();
    for (value, reason) in live {
        if let Ok(ip) = value.parse::<IpAddr>() {
            bans.exact.insert(to_u128(ip), reason.clone());
        } else if let Some((start, end)) = parse_cidr(value) {
            bans.ranges.push((start, end, reason.clone()));
        }
    }
    bans
}

async fn fetch_crs(http: &reqwest::Client, dir: &Path) -> Result<(), String> {
    let url = format!("https://github.com/coreruleset/coreruleset/releases/download/v{CRS_VERSION}/coreruleset-{CRS_VERSION}-minimal.tar.gz");
    let response = http.get(&url).timeout(Duration::from_secs(120)).send().await.map_err(|e| e.to_string())?;
    if !response.status().is_success() {
        return Err(format!("{url} answered {}", response.status()));
    }
    let bytes = response.bytes().await.map_err(|e| e.to_string())?;
    if bytes.len() > 20 * 1024 * 1024 {
        return Err("CRS archive is unexpectedly large".into());
    }
    let digest = hex::encode(Sha256::digest(&bytes));
    if digest != CRS_SHA256 {
        return Err(format!("CRS archive checksum mismatch: got {digest}"));
    }
    let files = untar_rules(&bytes)?;
    if files.is_empty() {
        return Err("CRS archive contained no rules".into());
    }
    let staging = dir.with_extension("partial");
    let _ = std::fs::remove_dir_all(&staging);
    std::fs::create_dir_all(&staging).map_err(|e| e.to_string())?;
    for (name, content) in files {
        std::fs::write(staging.join(name), content).map_err(|e| e.to_string())?;
    }
    let _ = std::fs::remove_dir_all(dir);
    std::fs::rename(&staging, dir).map_err(|e| e.to_string())?;
    Ok(())
}

fn untar_rules(gz: &[u8]) -> Result<Vec<(String, Vec<u8>)>, String> {
    let mut tar = Vec::new();
    flate2::read::GzDecoder::new(gz).take(64 * 1024 * 1024).read_to_end(&mut tar).map_err(|e| e.to_string())?;
    let mut out = Vec::new();
    let mut offset = 0;
    while offset + 512 <= tar.len() {
        let header = &tar[offset..offset + 512];
        if header.iter().all(|b| *b == 0) {
            break;
        }
        let field = |range: std::ops::Range<usize>| String::from_utf8_lossy(&header[range]).trim_end_matches('\0').trim().to_string();
        let name = field(0..100);
        let prefix = field(345..500);
        let size = usize::from_str_radix(&field(124..136), 8).map_err(|_| "corrupt tar header".to_string())?;
        let kind = header[156];
        let path = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
        let start = offset + 512;
        let end = start.checked_add(size).filter(|end| *end <= tar.len()).ok_or("truncated tar entry")?;
        if kind == b'0' || kind == 0 {
            let mut segments = path.rsplit('/');
            let base = segments.next().unwrap_or_default();
            let parent = segments.next().unwrap_or_default();
            let safe = !base.is_empty() && base.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.')) && !base.starts_with('.');
            if parent == "rules" && safe && (base.ends_with(".conf") || base.ends_with(".data")) {
                out.push((base.to_string(), tar[start..end].to_vec()));
            }
        }
        offset = start + size.div_ceil(512) * 512;
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crowdsec_stream_adds_and_removes_bans() {
        let mut live = HashMap::new();
        apply_stream(
            &mut live,
            &serde_json::json!({"new": [
                {"value": "203.0.113.5", "type": "ban", "scope": "Ip", "scenario": "crowdsecurity/http-probing", "origin": "CAPI"},
                {"value": "198.51.100.0/24", "type": "ban", "scope": "Range", "scenario": "lists:firehol", "origin": "lists"},
                {"value": "192.0.2.1", "type": "captcha", "scope": "Ip"}
            ], "deleted": null}),
        );
        let shield_bans = build_bans(&live);
        assert_eq!(shield_bans.exact.len(), 1);
        assert_eq!(shield_bans.ranges.len(), 1);
        apply_stream(&mut live, &serde_json::json!({"new": [], "deleted": [{"value": "203.0.113.5"}]}));
        assert_eq!(live.len(), 1);
    }

    #[test]
    fn untar_keeps_only_rule_files() {
        fn entry(name: &str, body: &[u8]) -> Vec<u8> {
            let mut header = [0u8; 512];
            header[..name.len()].copy_from_slice(name.as_bytes());
            let size = format!("{:011o}\0", body.len());
            header[124..136].copy_from_slice(size.as_bytes());
            header[156] = b'0';
            let mut out = header.to_vec();
            out.extend_from_slice(body);
            out.resize(512 + body.len().div_ceil(512) * 512, 0);
            out
        }
        let mut tar = Vec::new();
        tar.extend(entry("crs/rules/REQUEST-942-X.conf", b"SecRule"));
        tar.extend(entry("crs/rules/../../evil.conf", b"x"));
        tar.extend(entry("crs/README.md", b"x"));
        tar.extend(entry("crs/rules/unix-shell.data", b"bash"));
        tar.extend([0u8; 1024]);
        let mut gz = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::fast());
        std::io::Write::write_all(&mut gz, &tar).unwrap();
        let files = untar_rules(&gz.finish().unwrap()).unwrap();
        let names: Vec<_> = files.iter().map(|(n, _)| n.as_str()).collect();
        assert_eq!(names, vec!["REQUEST-942-X.conf", "unix-shell.data"]);
    }
}
