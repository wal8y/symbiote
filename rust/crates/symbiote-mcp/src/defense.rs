use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use symbiote_core::{human_duration, random_hex, ArcadeGame, ArcadeLure, ArcadeVisitor, HoneypotConfig, Trap, TrapKind};
use symbiote_store::{require, Capability, ScanFindingRow, Store, User};

use crate::actions::ActionError;

pub const HONEYPOT_SETTING: &str = "honeypot";
pub const ARCADE_SETTING: &str = "arcade_sessions";

#[derive(Debug, Clone, Default, Deserialize)]
pub struct ArcadeChange {
    pub enabled: Option<bool>,
    pub games: Option<Vec<ArcadeGame>>,
    pub deny_after_minutes: Option<u32>,
}

#[derive(Debug, Serialize)]
pub struct ArcadeOut {
    pub enabled: bool,
    pub games: Vec<ArcadeGame>,
    pub deny_after_minutes: u32,
    pub lure: Option<String>,
    pub api: Option<String>,
    pub available: Vec<Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ArcadeSessionOut {
    pub ip: String,
    pub user_agent: String,
    pub verdict: String,
    pub verdict_reasons: Vec<String>,
    pub games: Vec<ArcadeGame>,
    pub last_game: Option<ArcadeGame>,
    pub moves: u64,
    pub page_loads: u64,
    pub api_calls: u64,
    pub claims: u64,
    pub last_score: u64,
    pub stage: u32,
    pub time_wasted_secs: u64,
    pub time_wasted: String,
    pub first_seen: String,
    pub last_seen: String,
    pub denied: bool,
    pub alert_id: Option<String>,
    #[serde(default)]
    pub alert_status: Option<String>,
    #[serde(default)]
    pub incident: Option<String>,
}

fn iso(ms: u64) -> String {
    chrono::DateTime::from_timestamp_millis(ms as i64).map(|t| t.to_rfc3339()).unwrap_or_default()
}

pub fn arcade_session_out(v: &ArcadeVisitor) -> ArcadeSessionOut {
    let verdict = v.verdict();
    ArcadeSessionOut {
        ip: v.ip.clone(),
        user_agent: v.user_agent.clone(),
        verdict: verdict.label.to_string(),
        verdict_reasons: verdict.reasons,
        games: v.games.clone(),
        last_game: v.last_game,
        moves: v.moves,
        page_loads: v.page_loads,
        api_calls: v.api_calls,
        claims: v.claims,
        last_score: v.last_score,
        stage: v.stage,
        time_wasted_secs: v.wasted_ms() / 1000,
        time_wasted: human_duration(v.wasted_ms()),
        first_seen: iso(v.first_seen_ms),
        last_seen: iso(v.last_seen_ms),
        denied: v.denied,
        alert_id: v.alert_id.clone(),
        alert_status: None,
        incident: None,
    }
}

pub async fn list_arcade_sessions(store: &Store, caller: &User, live: Option<Vec<ArcadeVisitor>>, limit: usize) -> Result<Vec<ArcadeSessionOut>, ActionError> {
    require(caller, Capability::ReadMonitor)?;
    let mut sessions: Vec<ArcadeSessionOut> = match live {
        Some(visitors) => visitors.iter().map(arcade_session_out).collect(),
        None => store
            .setting(ARCADE_SETTING)
            .await?
            .and_then(|raw| serde_json::from_str::<Vec<ArcadeVisitor>>(&raw).ok())
            .unwrap_or_default()
            .iter()
            .map(arcade_session_out)
            .collect(),
    };
    sessions.sort_by(|a, b| b.last_seen.cmp(&a.last_seen));
    sessions.truncate(limit.clamp(1, 500));
    for session in &mut sessions {
        if let Some(id) = &session.alert_id {
            if let Ok(alert) = store.get_alert(id).await {
                session.alert_status = Some(alert.status);
                session.incident = Some(alert.message);
            }
        }
    }
    Ok(sessions)
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct HoneypotChange {
    pub enabled: Option<bool>,
    pub auto_deny: Option<bool>,
    pub traps: Option<Vec<Trap>>,
    #[serde(default)]
    pub rotate_token: bool,
    pub arcade: Option<ArcadeChange>,
}

#[derive(Debug, Serialize)]
pub struct HoneypotOut {
    pub enabled: bool,
    pub auto_deny: bool,
    pub traps: Vec<Trap>,
    pub bait_hint: String,
    pub kinds: Vec<Value>,
    pub arcade: ArcadeOut,
}

pub async fn load_honeypot(store: &Store) -> Result<Option<HoneypotConfig>, ActionError> {
    Ok(store.setting(HONEYPOT_SETTING).await?.and_then(|raw| serde_json::from_str(&raw).ok()))
}

fn present(config: &HoneypotConfig) -> HoneypotOut {
    let hint = if config.token.len() >= 16 { format!("{}…", &config.token[..6]) } else { "not generated yet".into() };
    HoneypotOut {
        enabled: config.enabled,
        auto_deny: config.auto_deny,
        traps: config.traps.clone(),
        bait_hint: hint,
        kinds: TrapKind::ALL.iter().map(|kind| json!({"kind": kind, "label": kind.label()})).collect(),
        arcade: {
            let lure: Option<ArcadeLure> = config.arcade_lure();
            ArcadeOut {
                enabled: config.arcade.enabled,
                games: config.arcade.games.clone(),
                deny_after_minutes: config.arcade.deny_after_minutes,
                lure: lure.as_ref().map(|l| l.page.clone()),
                api: lure.map(|l| l.api),
                available: ArcadeGame::ALL.iter().map(|g| json!({"game": g, "label": g.label(), "about": g.blurb()})).collect(),
            }
        },
    }
}

pub async fn honeypot_settings(store: &Store, caller: &User) -> Result<HoneypotOut, ActionError> {
    require(caller, Capability::ReadMonitor)?;
    let config = load_honeypot(store).await?.unwrap_or_else(|| HoneypotConfig::with_token(String::new()));
    Ok(present(&config))
}

pub async fn change_honeypot(store: &Store, caller: &User, change: HoneypotChange) -> Result<HoneypotOut, ActionError> {
    require(caller, Capability::AttachService)?;
    let mut config = match load_honeypot(store).await? {
        Some(config) => config,
        None => HoneypotConfig::with_token(random_hex(16)),
    };
    if let Some(enabled) = change.enabled {
        config.enabled = enabled;
    }
    if let Some(auto_deny) = change.auto_deny {
        config.auto_deny = auto_deny;
    }
    if let Some(traps) = change.traps {
        config.traps = traps.into_iter().map(|mut trap| {
            trap.path = trap.path.trim().to_string();
            trap
        }).collect();
    }
    if let Some(arcade) = change.arcade {
        if let Some(enabled) = arcade.enabled {
            config.arcade.enabled = enabled;
        }
        if let Some(mut games) = arcade.games {
            games.dedup();
            config.arcade.games = ArcadeGame::ALL.iter().copied().filter(|g| games.contains(g)).collect();
        }
        if let Some(minutes) = arcade.deny_after_minutes {
            config.arcade.deny_after_minutes = minutes;
        }
    }
    if change.rotate_token || config.token.len() < 16 {
        config.token = random_hex(16);
    }
    config.validate().map_err(ActionError::BadRequest)?;
    let json = serde_json::to_string(&config).map_err(|err| ActionError::Failed(err.to_string()))?;
    store.set_setting(HONEYPOT_SETTING, &json).await?;
    Ok(present(&config))
}

pub async fn scan_findings(store: &Store, caller: &User, source: Option<&str>, include_resolved: bool, limit: i64) -> Result<Vec<ScanFindingRow>, ActionError> {
    require(caller, Capability::ReadMonitor)?;
    if let Some(source) = source {
        if !matches!(source, "gitleaks" | "nuclei") {
            return Err(ActionError::BadRequest("source must be gitleaks or nuclei".into()));
        }
    }
    Ok(store.list_scan_findings(source, include_resolved, limit).await?)
}

pub async fn set_scan_finding(store: &Store, caller: &User, id: &str, status: &str) -> Result<Value, ActionError> {
    require(caller, Capability::Investigate)?;
    store.set_scan_finding_status(id, status).await?;
    Ok(json!({"id": id, "status": status}))
}
