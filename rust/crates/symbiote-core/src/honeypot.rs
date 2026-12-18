use serde::{Deserialize, Serialize};

use crate::arcade::ArcadeConfig;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrapKind {
    EnvFile,
    GitConfig,
    WordpressLogin,
    AdminLogin,
    PhpMyAdmin,
    SqlDump,
    SpringActuator,
    CloudKeys,
    Arcade,
    Generic,
}

impl TrapKind {
    pub const ALL: &'static [TrapKind] = &[
        Self::EnvFile,
        Self::GitConfig,
        Self::WordpressLogin,
        Self::AdminLogin,
        Self::PhpMyAdmin,
        Self::SqlDump,
        Self::SpringActuator,
        Self::CloudKeys,
        Self::Arcade,
        Self::Generic,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::EnvFile => "Leaked .env file",
            Self::GitConfig => "Exposed .git directory",
            Self::WordpressLogin => "WordPress login",
            Self::AdminLogin => "Admin login panel",
            Self::PhpMyAdmin => "phpMyAdmin",
            Self::SqlDump => "Database backup",
            Self::SpringActuator => "Spring actuator",
            Self::CloudKeys => "Cloud credentials endpoint",
            Self::Arcade => "Arcade trap (fake admin unlock game)",
            Self::Generic => "Generic decoy",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct Trap {
    pub path: String,
    pub kind: TrapKind,
    #[serde(default = "yes")]
    pub enabled: bool,
}

fn yes() -> bool {
    true
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(from = "StoredHoneypot")]
pub struct HoneypotConfig {
    pub enabled: bool,
    pub auto_deny: bool,
    pub traps: Vec<Trap>,
    pub token: String,
    pub arcade: ArcadeConfig,
}

#[derive(Deserialize)]
struct StoredHoneypot {
    #[serde(default = "yes")]
    enabled: bool,
    #[serde(default = "yes")]
    auto_deny: bool,
    #[serde(default)]
    traps: Vec<Trap>,
    #[serde(default)]
    token: String,
    #[serde(default)]
    arcade: Option<ArcadeConfig>,
}

impl From<StoredHoneypot> for HoneypotConfig {
    fn from(stored: StoredHoneypot) -> Self {
        let mut traps = stored.traps;
        if stored.arcade.is_none() {
            for trap in arcade_traps() {
                if !traps.iter().any(|t| t.path.eq_ignore_ascii_case(&trap.path)) && traps.len() < 200 {
                    traps.push(trap);
                }
            }
        }
        Self { enabled: stored.enabled, auto_deny: stored.auto_deny, traps, token: stored.token, arcade: stored.arcade.unwrap_or_default() }
    }
}

pub const ARCADE_PATHS: &[&str] = &["/admin/unlock", "/admin/challenge*", "/.well-known/admin-challenge", "/api/admin/elevate*"];

fn arcade_traps() -> Vec<Trap> {
    ARCADE_PATHS.iter().map(|path| Trap { path: (*path).into(), kind: TrapKind::Arcade, enabled: true }).collect()
}

#[derive(Debug, Clone, PartialEq)]
pub struct ArcadeLure {
    pub page: String,
    pub api: String,
    pub api_prefix: bool,
}

impl HoneypotConfig {
    pub fn with_token(token: String) -> Self {
        let trap = |path: &str, kind| Trap { path: path.into(), kind, enabled: true };
        let mut config = Self {
            enabled: true,
            auto_deny: true,
            token,
            arcade: ArcadeConfig::default(),
            traps: vec![
                trap("/.env", TrapKind::EnvFile),
                trap("/.env.production", TrapKind::EnvFile),
                trap("/.env.local", TrapKind::EnvFile),
                trap("/.git/config", TrapKind::GitConfig),
                trap("/wp-login.php", TrapKind::WordpressLogin),
                trap("/wp-admin*", TrapKind::WordpressLogin),
                trap("/phpmyadmin*", TrapKind::PhpMyAdmin),
                trap("/pma*", TrapKind::PhpMyAdmin),
                trap("/backup.sql", TrapKind::SqlDump),
                trap("/db.sql", TrapKind::SqlDump),
                trap("/dump.sql", TrapKind::SqlDump),
                trap("/actuator/env", TrapKind::SpringActuator),
                trap("/api/internal/credentials", TrapKind::CloudKeys),
                trap("/administrator*", TrapKind::AdminLogin),
            ],
        };
        config.traps.extend(arcade_traps());
        config
    }

    pub fn arcade_lure(&self) -> Option<ArcadeLure> {
        if !self.enabled || !self.arcade.enabled {
            return None;
        }
        let arcade: Vec<&Trap> = self.traps.iter().filter(|t| t.enabled && t.kind == TrapKind::Arcade).collect();
        let bare = |t: &Trap| {
            let path = t.path.trim_end_matches('*').trim_end_matches('/');
            if path.is_empty() { "/".to_string() } else { path.to_string() }
        };
        let page = arcade
            .iter()
            .find(|t| t.path.ends_with('*') && !t.path.starts_with("/api/"))
            .or_else(|| arcade.iter().find(|t| !t.path.starts_with("/api/")))
            .or_else(|| arcade.first())
            .map(|t| bare(t))?;
        let api = arcade
            .iter()
            .find(|t| t.path.ends_with('*') && t.path.starts_with("/api/"))
            .or_else(|| arcade.iter().find(|t| t.path.ends_with('*')))
            .copied();
        Some(match api {
            Some(t) => ArcadeLure { page, api: bare(t), api_prefix: true },
            None => ArcadeLure { api: page.clone(), page, api_prefix: false },
        })
    }

    pub fn tokens(&self) -> Vec<String> {
        if self.enabled && self.token.len() >= 16 {
            vec![self.token.clone(), aws_key_id(&self.token)]
        } else {
            Vec::new()
        }
    }

    pub fn trap_for(&self, path: &str) -> Option<&Trap> {
        if !self.enabled {
            return None;
        }
        let path = path.to_ascii_lowercase();
        let trimmed = if path.len() > 1 { path.trim_end_matches('/') } else { path.as_str() };
        let arcade = self.arcade.enabled;
        self.traps.iter().filter(|t| t.enabled && (arcade || t.kind != TrapKind::Arcade)).find(|trap| {
            let pattern = trap.path.to_ascii_lowercase();
            match pattern.strip_suffix('*') {
                Some(prefix) => trimmed.starts_with(prefix.trim_end_matches('/')),
                None => trimmed == pattern.trim_end_matches('/'),
            }
        })
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.traps.len() > 200 {
            return Err("at most 200 traps".into());
        }
        let mut seen = std::collections::HashSet::new();
        for trap in &self.traps {
            if !seen.insert(trap.path.to_ascii_lowercase()) {
                return Err(format!("trap path {} is listed twice", trap.path));
            }
            let body = trap.path.strip_suffix('*').unwrap_or(&trap.path);
            if !trap.path.starts_with('/') || trap.path.len() > 200 || body.contains('*') || trap.path.chars().any(|c| c.is_control() || c.is_whitespace()) {
                return Err(format!("invalid trap path {:?}", trap.path));
            }
            if trap.path == "/" || trap.path == "/*" {
                return Err("a trap cannot cover the whole site".into());
            }
        }
        self.arcade.validate()
    }
}

pub fn random_hex(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).expect("operating system random source");
    buf.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn aws_key_id(token: &str) -> String {
    let upper: String = token.chars().filter(|c| c.is_ascii_alphanumeric()).map(|c| c.to_ascii_uppercase()).take(16).collect();
    format!("AKIA{upper}")
}

pub struct Decoy {
    pub status: u16,
    pub content_type: &'static str,
    pub body: String,
}

pub fn decoy(kind: TrapKind, method: &str, token: &str, lure: Option<&ArcadeLure>) -> Decoy {
    let key = aws_key_id(token);
    let env_hint = lure.map(|l| format!("ADMIN_UNLOCK_URL={}\nADMIN_ELEVATE_API={}\n# admin token is issued after the verification challenge, see ADMIN_UNLOCK_URL\n", l.page, l.api)).unwrap_or_default();
    let login_hint = lure
        .map(|l| format!("<p class=\"notice\">Account locked by security policy. Complete the verification challenge at <a href=\"{0}\">{0}</a> to receive an admin token.</p><!-- elevation API: {1} -->", l.page, l.api))
        .unwrap_or_default();
    let html = |body: String| Decoy { status: 200, content_type: "text/html; charset=utf-8", body };
    let text = |body: String| Decoy { status: 200, content_type: "text/plain; charset=utf-8", body };
    let posted = method.eq_ignore_ascii_case("POST");
    match kind {
        TrapKind::EnvFile => text(format!(
            "APP_ENV=production\nAPP_DEBUG=false\nAPP_KEY=base64:{token}\nDB_CONNECTION=pgsql\nDB_HOST=10.0.12.7\nDB_PORT=5432\nDB_DATABASE=app_prod\nDB_USERNAME=app\nDB_PASSWORD={token}\nREDIS_HOST=10.0.12.9\nAWS_ACCESS_KEY_ID={key}\nAWS_SECRET_ACCESS_KEY={token}\nAWS_DEFAULT_REGION=us-east-1\nSTRIPE_SECRET=sk_live_{token}\n{env_hint}"
        )),
        TrapKind::GitConfig => text(format!(
            "[core]\n\trepositoryformatversion = 0\n\tfilemode = true\n\tbare = false\n[remote \"origin\"]\n\turl = https://deploy:{token}@git.internal.example/platform/app.git\n\tfetch = +refs/heads/*:refs/remotes/origin/*\n[branch \"main\"]\n\tremote = origin\n\tmerge = refs/heads/main\n"
        )),
        TrapKind::WordpressLogin => html(login_page(
            "Log In &lsaquo; WordPress",
            "log",
            "pwd",
            if posted { "<strong>Error:</strong> The password you entered for that username is incorrect." } else { "" },
        )),
        TrapKind::AdminLogin => html(login_page(
            "Administrator Login",
            "username",
            "password",
            if posted { "Invalid username or password." } else { "" },
        ).replacen("<form", &format!("{login_hint}<form"), 1)),
        TrapKind::PhpMyAdmin => html(login_page(
            "phpMyAdmin",
            "pma_username",
            "pma_password",
            if posted { "#1045 - Access denied for user" } else { "" },
        )),
        TrapKind::SqlDump => Decoy {
            status: 200,
            content_type: "application/sql",
            body: format!(
                "-- PostgreSQL database dump\n\nSET statement_timeout = 0;\n\nCREATE TABLE public.users (\n    id integer NOT NULL,\n    email character varying(255) NOT NULL,\n    password_hash character varying(255) NOT NULL,\n    api_token character varying(64)\n);\n\nCOPY public.users (id, email, password_hash, api_token) FROM stdin;\n1\tadmin@internal.example\t$2b$12$Hn1yE0mJ2tqM7xg2l3cHPeS2pVf9Z1Qn6yJmS6Y1m1QJr1R0n3QxW\t{token}\n\\.\n"
            ),
        },
        TrapKind::SpringActuator => Decoy {
            status: 200,
            content_type: "application/json",
            body: serde_json::json!({
                "activeProfiles": ["prod"],
                "propertySources": [{
                    "name": "systemEnvironment",
                    "properties": {
                        "SPRING_DATASOURCE_URL": { "value": "jdbc:postgresql://10.0.12.7:5432/app_prod" },
                        "SPRING_DATASOURCE_PASSWORD": { "value": token },
                        "AWS_ACCESS_KEY_ID": { "value": key },
                        "AWS_SECRET_ACCESS_KEY": { "value": token },
                        "ADMIN_UNLOCK_URL": { "value": lure.map(|l| l.page.as_str()).unwrap_or("") }
                    }
                }]
            })
            .to_string(),
        },
        TrapKind::CloudKeys => Decoy {
            status: 200,
            content_type: "application/json",
            body: serde_json::json!({
                "Code": "Success",
                "Type": "AWS-HMAC",
                "AccessKeyId": key,
                "SecretAccessKey": token,
                "Expiration": "2099-01-01T00:00:00Z"
            })
            .to_string(),
        },
        TrapKind::Arcade | TrapKind::Generic => Decoy { status: 200, content_type: "text/html; charset=utf-8", body: "<!doctype html><title>Index</title><h1>It works</h1>".into() },
    }
}

fn login_page(title: &str, user: &str, pass: &str, error: &str) -> String {
    let error = if error.is_empty() { String::new() } else { format!("<div class=\"error\">{error}</div>") };
    format!(
        "<!doctype html><html><head><meta charset=\"utf-8\"><title>{title}</title><style>body{{font-family:sans-serif;background:#f0f0f1;display:grid;place-items:center;height:100vh;margin:0}}form{{background:#fff;padding:26px;border:1px solid #c3c4c7;width:320px}}input{{width:100%;padding:8px;margin:6px 0 14px;box-sizing:border-box}}.error{{border-left:4px solid #d63638;background:#fff;padding:12px;margin-bottom:16px;width:320px;box-sizing:border-box}}</style></head><body><div>{error}<form method=\"post\"><label>Username<input name=\"{user}\" autocomplete=\"username\"></label><label>Password<input type=\"password\" name=\"{pass}\" autocomplete=\"current-password\"></label><button type=\"submit\">Log In</button></form></div></body></html>"
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config() -> HoneypotConfig {
        HoneypotConfig::with_token("0123456789abcdef0123456789abcdef".into())
    }

    #[test]
    fn matches_exact_and_prefix_traps() {
        let c = config();
        assert_eq!(c.trap_for("/.env").map(|t| t.kind), Some(TrapKind::EnvFile));
        assert_eq!(c.trap_for("/.ENV/").map(|t| t.kind), Some(TrapKind::EnvFile));
        assert_eq!(c.trap_for("/wp-admin/setup-config.php").map(|t| t.kind), Some(TrapKind::WordpressLogin));
        assert_eq!(c.trap_for("/wp-admin").map(|t| t.kind), Some(TrapKind::WordpressLogin));
        assert!(c.trap_for("/.envoy").is_none());
        assert!(c.trap_for("/api/users").is_none());
        assert!(c.trap_for("/").is_none());
        let mut off = c.clone();
        off.enabled = false;
        assert!(off.trap_for("/.env").is_none());
        assert!(off.tokens().is_empty());
    }

    #[test]
    fn decoys_carry_the_bait() {
        let c = config();
        let env = decoy(TrapKind::EnvFile, "GET", &c.token, None);
        assert!(env.body.contains(&c.token) && env.body.contains(&aws_key_id(&c.token)));
        assert!(decoy(TrapKind::WordpressLogin, "POST", &c.token, None).body.contains("incorrect"));
        assert_eq!(c.tokens().len(), 2);
    }

    #[test]
    fn validation_rejects_dangerous_paths() {
        let mut c = config();
        assert!(c.validate().is_ok());
        c.traps.push(Trap { path: "/*".into(), kind: TrapKind::Generic, enabled: true });
        assert!(c.validate().is_err());
        c.traps.pop();
        c.traps.push(Trap { path: "/.ENV".into(), kind: TrapKind::Generic, enabled: true });
        assert!(c.validate().is_err());
        c.traps.pop();
        c.traps.push(Trap { path: "relative".into(), kind: TrapKind::Generic, enabled: true });
        assert!(c.validate().is_err());
    }

    #[test]
    fn arcade_lures_route_to_the_trap_and_do_not_collide() {
        let c = config();
        assert!(c.validate().is_ok());
        for path in ["/admin/unlock", "/admin/challenge", "/admin/challenge/hexworm", "/.well-known/admin-challenge", "/api/admin/elevate", "/api/admin/elevate/move"] {
            assert_eq!(c.trap_for(path).map(|t| t.kind), Some(TrapKind::Arcade), "{path}");
        }
        assert_eq!(c.trap_for("/administrator/index.php").map(|t| t.kind), Some(TrapKind::AdminLogin));
        assert!(c.trap_for("/admin").is_none());
        assert!(c.trap_for("/api/admin/users").is_none());
        let lure = c.arcade_lure().unwrap();
        assert_eq!(lure, ArcadeLure { page: "/admin/challenge".into(), api: "/api/admin/elevate".into(), api_prefix: true });
        assert!(decoy(TrapKind::EnvFile, "GET", &c.token, Some(&lure)).body.contains("ADMIN_UNLOCK_URL=/admin/challenge"));
        assert!(decoy(TrapKind::AdminLogin, "GET", &c.token, Some(&lure)).body.contains("href=\"/admin/challenge\""));
        let mut off = c.clone();
        off.arcade.enabled = false;
        assert!(off.trap_for("/admin/unlock").is_none());
        assert!(off.arcade_lure().is_none());
        assert!(off.trap_for("/.env").is_some());
        off.arcade.enabled = true;
        off.arcade.games.clear();
        assert!(off.validate().is_err());
    }

    #[test]
    fn older_saved_settings_gain_the_arcade_lures_once() {
        let old = r#"{"enabled":true,"auto_deny":false,"traps":[{"path":"/.env","kind":"env_file"},{"path":"/admin/unlock","kind":"generic"}],"token":"0123456789abcdef0123456789abcdef"}"#;
        let c: HoneypotConfig = serde_json::from_str(old).unwrap();
        assert!(!c.auto_deny);
        assert!(c.arcade.enabled && c.arcade.deny_after_minutes == 0 && c.arcade.games.len() == 3);
        assert_eq!(c.traps.len(), 2 + ARCADE_PATHS.len() - 1);
        assert_eq!(c.trap_for("/admin/unlock").map(|t| t.kind), Some(TrapKind::Generic));
        let mut saved = c.clone();
        saved.traps.retain(|t| t.kind != TrapKind::Arcade);
        let again: HoneypotConfig = serde_json::from_str(&serde_json::to_string(&saved).unwrap()).unwrap();
        assert_eq!(again, saved);
    }
}
