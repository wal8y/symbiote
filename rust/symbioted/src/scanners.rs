use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::Serialize;
use symbiote_store::{NewScanFinding, Store};
use tokio::process::Command;
use tracing::{info, warn};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Tool {
    Gitleaks,
    Nuclei,
}

impl Tool {
    pub fn name(self) -> &'static str {
        match self {
            Self::Gitleaks => "gitleaks",
            Self::Nuclei => "nuclei",
        }
    }

    fn env(self) -> &'static str {
        match self {
            Self::Gitleaks => "SYMBIOTE_GITLEAKS",
            Self::Nuclei => "SYMBIOTE_NUCLEI",
        }
    }

    fn install_hint(self) -> &'static str {
        match self {
            Self::Gitleaks => "Install from https://github.com/gitleaks/gitleaks/releases or `brew install gitleaks`, or set SYMBIOTE_GITLEAKS to its path.",
            Self::Nuclei => "Install from https://github.com/projectdiscovery/nuclei/releases or `brew install nuclei`, or set SYMBIOTE_NUCLEI to its path.",
        }
    }
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct ToolStatus {
    pub installed: bool,
    pub path: Option<String>,
    pub hint: Option<String>,
    pub running: bool,
    pub last_run: Option<String>,
    pub last_target: Option<String>,
    pub last_found: Option<usize>,
    pub last_new: Option<usize>,
    pub last_error: Option<String>,
}

pub struct Scanners {
    gitleaks: Mutex<ToolStatus>,
    nuclei: Mutex<ToolStatus>,
    gitleaks_lock: tokio::sync::Mutex<()>,
    nuclei_lock: tokio::sync::Mutex<()>,
    work_dir: PathBuf,
}

pub struct ScanOutcome {
    pub found: usize,
    pub fresh: Vec<symbiote_store::ScanFindingRow>,
}

impl Scanners {
    pub fn new(data_dir: &Path) -> Arc<Self> {
        Arc::new(Self {
            gitleaks: Mutex::new(ToolStatus::default()),
            nuclei: Mutex::new(ToolStatus::default()),
            gitleaks_lock: tokio::sync::Mutex::new(()),
            nuclei_lock: tokio::sync::Mutex::new(()),
            work_dir: data_dir.join("scans"),
        })
    }

    fn slot(&self, tool: Tool) -> &Mutex<ToolStatus> {
        match tool {
            Tool::Gitleaks => &self.gitleaks,
            Tool::Nuclei => &self.nuclei,
        }
    }

    pub fn status(&self, tool: Tool) -> ToolStatus {
        let mut status = self.slot(tool).lock().map(|s| s.clone()).unwrap_or_default();
        let path = locate(tool);
        status.installed = path.is_some();
        status.path = path.map(|p| p.display().to_string());
        status.hint = (!status.installed).then(|| tool.install_hint().to_string());
        status
    }

    fn update(&self, tool: Tool, change: impl FnOnce(&mut ToolStatus)) {
        if let Ok(mut status) = self.slot(tool).lock() {
            change(&mut status);
        }
    }

    pub async fn gitleaks(&self, store: &Store, repo: &str, commit: Option<&str>) -> Result<ScanOutcome, String> {
        let binary = locate(Tool::Gitleaks).ok_or_else(|| Tool::Gitleaks.install_hint().to_string())?;
        let _guard = self.gitleaks_lock.try_lock().map_err(|_| "a gitleaks scan is already running".to_string())?;
        self.update(Tool::Gitleaks, |s| {
            s.running = true;
            s.last_target = Some(repo.to_string());
        });
        let result = self.run_gitleaks(&binary, store, repo, commit).await;
        self.finish(Tool::Gitleaks, &result);
        result
    }

    async fn run_gitleaks(&self, binary: &Path, store: &Store, repo: &str, commit: Option<&str>) -> Result<ScanOutcome, String> {
        std::fs::create_dir_all(&self.work_dir).map_err(|e| e.to_string())?;
        let report = self.work_dir.join(format!("gitleaks-{}.json", crate::shield::random_hex(6)));
        let log_opts = match commit {
            Some(sha) if sha.chars().all(|c| c.is_ascii_hexdigit()) && sha.len() >= 7 => format!("-1 {sha}"),
            Some(_) => return Err("commit must be a hex sha".into()),
            None => "--all".into(),
        };
        let mut args: Vec<String> = vec!["git".into(), repo.into()];
        let common = ["--report-format", "json", "--redact", "--no-banner", "--exit-code", "0", "--log-level", "error"];
        args.extend(common.iter().map(|s| s.to_string()));
        args.extend(["--report-path".into(), report.display().to_string(), format!("--log-opts={log_opts}")]);
        let mut outcome = run(binary, &args, Duration::from_secs(600)).await?;
        if !outcome.0 && outcome.1.contains("unknown command") {
            let mut legacy: Vec<String> = vec!["detect".into(), "--source".into(), repo.into()];
            legacy.extend(common.iter().map(|s| s.to_string()));
            legacy.extend(["--report-path".into(), report.display().to_string(), format!("--log-opts={log_opts}")]);
            outcome = run(binary, &legacy, Duration::from_secs(600)).await?;
        }
        if !outcome.0 {
            let _ = std::fs::remove_file(&report);
            return Err(clip(&outcome.1));
        }
        let raw = std::fs::read_to_string(&report).unwrap_or_else(|_| "[]".into());
        let _ = std::fs::remove_file(&report);
        let leaks: Vec<serde_json::Value> = serde_json::from_str(&raw).map_err(|e| format!("gitleaks report: {e}"))?;
        let found: Vec<NewScanFinding> = leaks
            .iter()
            .map(|leak| {
                let text = |key: &str| leak.get(key).and_then(|v| v.as_str()).unwrap_or_default().to_string();
                let rule = text("RuleID");
                let file = text("File");
                let line = leak.get("StartLine").and_then(|v| v.as_i64()).unwrap_or(0);
                let commit = text("Commit");
                let fingerprint = Some(text("Fingerprint")).filter(|f| !f.is_empty()).unwrap_or_else(|| format!("{commit}:{file}:{rule}:{line}"));
                NewScanFinding {
                    key: fingerprint,
                    severity: "high".into(),
                    title: format!("{rule} in {file}:{line}"),
                    detail: serde_json::json!({
                        "rule": rule,
                        "description": text("Description"),
                        "file": file,
                        "line": line,
                        "commit": commit,
                        "author": text("Author"),
                        "date": text("Date"),
                        "match": text("Match"),
                        "entropy": leak.get("Entropy"),
                    }),
                }
            })
            .collect();
        let fresh = store.sync_scan_findings("gitleaks", repo, &found, commit.is_none()).await.map_err(|e| e.to_string())?;
        for item in &fresh {
            let file = item.detail.get("file").and_then(|v| v.as_str()).unwrap_or_default();
            let sha = item.detail.get("commit").and_then(|v| v.as_str()).unwrap_or_default();
            let short = &sha[..sha.len().min(7)];
            let location = format!("{}/{}", repo.trim_end_matches('/'), file);
            if let Err(err) = store.open_alert("git", Some(&location), "secret_leak", "high", &format!("Secret committed in {short}: {}", item.title), Some(repo), None).await {
                warn!(%err, "secret leak alert");
            }
        }
        Ok(ScanOutcome { found: found.len(), fresh })
    }

    pub async fn nuclei(&self, store: &Store, target: &str, service: &str) -> Result<ScanOutcome, String> {
        let binary = locate(Tool::Nuclei).ok_or_else(|| Tool::Nuclei.install_hint().to_string())?;
        let url = reqwest::Url::parse(target).map_err(|_| "target must be an http(s) URL".to_string())?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err("target must be an http(s) URL".into());
        }
        let _guard = self.nuclei_lock.try_lock().map_err(|_| "a nuclei scan is already running".to_string())?;
        self.update(Tool::Nuclei, |s| {
            s.running = true;
            s.last_target = Some(target.to_string());
        });
        let result = self.run_nuclei(&binary, store, target, service).await;
        self.finish(Tool::Nuclei, &result);
        result
    }

    async fn run_nuclei(&self, binary: &Path, store: &Store, target: &str, service: &str) -> Result<ScanOutcome, String> {
        std::fs::create_dir_all(&self.work_dir).map_err(|e| e.to_string())?;
        let report = self.work_dir.join(format!("nuclei-{}.jsonl", crate::shield::random_hex(6)));
        let severity = std::env::var("SYMBIOTE_NUCLEI_SEVERITY").ok().filter(|v| !v.trim().is_empty()).unwrap_or_else(|| "low,medium,high,critical".into());
        let rate = std::env::var("SYMBIOTE_NUCLEI_RATE").ok().and_then(|v| v.parse::<u32>().ok()).unwrap_or(100).clamp(1, 500);
        let args: Vec<String> = vec![
            "-target".into(),
            target.into(),
            "-jsonl".into(),
            "-silent".into(),
            "-no-color".into(),
            "-disable-update-check".into(),
            "-severity".into(),
            severity,
            "-exclude-tags".into(),
            "dos,fuzz,intrusive".into(),
            "-rate-limit".into(),
            rate.to_string(),
            "-output".into(),
            report.display().to_string(),
        ];
        let mut outcome = run(binary, &args, Duration::from_secs(60 * 60)).await?;
        if !outcome.0 && outcome.1.contains("no templates") {
            info!("downloading nuclei templates");
            let update = run(binary, &["-update-templates".into(), "-silent".into(), "-no-color".into()], Duration::from_secs(15 * 60)).await?;
            if !update.0 {
                return Err(clip(&update.1));
            }
            outcome = run(binary, &args, Duration::from_secs(60 * 60)).await?;
        }
        let raw = std::fs::read_to_string(&report).unwrap_or_default();
        let _ = std::fs::remove_file(&report);
        if !outcome.0 && raw.is_empty() {
            return Err(clip(&outcome.1));
        }
        let found: Vec<NewScanFinding> = raw
            .lines()
            .filter_map(|line| serde_json::from_str::<serde_json::Value>(line).ok())
            .map(|hit| {
                let text = |path: &[&str]| path.iter().fold(Some(&hit), |v, k| v.and_then(|v| v.get(*k))).and_then(|v| v.as_str()).unwrap_or_default().to_string();
                let template = text(&["template-id"]);
                let matched = text(&["matched-at"]);
                let matcher = text(&["matcher-name"]);
                let severity = match text(&["info", "severity"]).as_str() {
                    "critical" => "critical",
                    "high" => "high",
                    "medium" => "medium",
                    "low" => "low",
                    _ => "info",
                };
                NewScanFinding {
                    key: format!("{template}|{matched}|{matcher}"),
                    severity: severity.into(),
                    title: format!("{} at {}", text(&["info", "name"]), matched),
                    detail: serde_json::json!({
                        "template": template,
                        "name": text(&["info", "name"]),
                        "description": text(&["info", "description"]),
                        "matched_at": matched,
                        "matcher": matcher,
                        "type": text(&["type"]),
                        "tags": hit.get("info").and_then(|i| i.get("tags")),
                        "reference": hit.get("info").and_then(|i| i.get("reference")),
                        "remediation": text(&["info", "remediation"]),
                        "extracted": hit.get("extracted-results"),
                        "curl": text(&["curl-command"]),
                    }),
                }
            })
            .collect();
        let fresh = store.sync_scan_findings("nuclei", service, &found, true).await.map_err(|e| e.to_string())?;
        for item in fresh.iter().filter(|f| matches!(f.severity.as_str(), "critical" | "high" | "medium")) {
            let path = item.detail.get("matched_at").and_then(|v| v.as_str());
            if let Err(err) = store.open_alert(service, path, "self_scan", &item.severity, &format!("Self-scan: {}", item.title), None, None).await {
                warn!(%err, "self-scan alert");
            }
        }
        Ok(ScanOutcome { found: found.len(), fresh })
    }

    fn finish(&self, tool: Tool, result: &Result<ScanOutcome, String>) {
        self.update(tool, |s| {
            s.running = false;
            s.last_run = Some(chrono::Utc::now().to_rfc3339());
            match result {
                Ok(outcome) => {
                    s.last_found = Some(outcome.found);
                    s.last_new = Some(outcome.fresh.len());
                    s.last_error = None;
                }
                Err(err) => s.last_error = Some(err.clone()),
            }
        });
        match result {
            Ok(outcome) => info!(tool = tool.name(), found = outcome.found, new = outcome.fresh.len(), "scan finished"),
            Err(err) => warn!(tool = tool.name(), %err, "scan failed"),
        }
    }
}

pub fn locate(tool: Tool) -> Option<PathBuf> {
    if let Some(path) = std::env::var_os(tool.env()).map(PathBuf::from).filter(|p| !p.as_os_str().is_empty()) {
        return path.is_file().then_some(path);
    }
    let exe = if cfg!(windows) { format!("{}.exe", tool.name()) } else { tool.name().to_string() };
    let mut dirs: Vec<PathBuf> = std::env::var_os("PATH").map(|p| std::env::split_paths(&p).collect()).unwrap_or_default();
    if let Some(home) = std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")).map(PathBuf::from) {
        dirs.push(home.join("go").join("bin"));
        dirs.push(home.join(".local").join("bin"));
        dirs.push(home.join(".symbiote").join("bin"));
    }
    dirs.into_iter().map(|dir| dir.join(&exe)).find(|candidate| candidate.is_file())
}

async fn run(binary: &Path, args: &[String], limit: Duration) -> Result<(bool, String), String> {
    let child = Command::new(binary)
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .map_err(|e| format!("start {}: {e}", binary.display()))?;
    match tokio::time::timeout(limit, child.wait_with_output()).await {
        Ok(Ok(output)) => {
            let mut text = String::from_utf8_lossy(&output.stderr).into_owned();
            text.push_str(&String::from_utf8_lossy(&output.stdout));
            Ok((output.status.success(), text))
        }
        Ok(Err(err)) => Err(err.to_string()),
        Err(_) => Err(format!("{} timed out", binary.display())),
    }
}

fn clip(text: &str) -> String {
    let trimmed = text.trim();
    let mut out: String = trimmed.chars().take(600).collect();
    if out.len() < trimmed.len() {
        out.push('…');
    }
    if out.is_empty() {
        out = "scanner exited with an error".into();
    }
    out
}
