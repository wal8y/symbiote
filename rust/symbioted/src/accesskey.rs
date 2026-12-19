use std::fs::{self, OpenOptions};
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::request::Parts;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use base64::Engine;
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};

use crate::guard::{Verdict, WindowLimiter};
use crate::state::AppState;

pub const ROUTE: &str = "/symbioticdashboard";
pub const DEFAULT_TTL_MINUTES: i64 = 15;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct Record {
    v: u32,
    hash: String,
    email: String,
    created_at: String,
    expires_at: String,
}

#[derive(Debug)]
pub struct Issued {
    pub key: String,
    pub expires_at: String,
}

pub fn key_file(data_dir: &str) -> PathBuf {
    std::env::var("SYMBIOTE_ACCESS_KEY_FILE")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .map(PathBuf::from)
        .unwrap_or_else(|| Path::new(data_dir).join(".access-key.json"))
}

fn hash_key(key: &str) -> String {
    hex::encode(Sha256::digest(key.as_bytes()))
}

fn valid_key(key: &str) -> bool {
    key.len() == 43 && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}

fn write_private(file: &Path, text: &str) -> std::io::Result<()> {
    if let Some(parent) = file.parent() {
        fs::create_dir_all(parent)?;
    }
    let tmp = file.with_extension(format!("{}.tmp", crate::shield::random_hex(6)));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    options.mode(0o600);
    let mut handle = options.open(&tmp)?;
    handle.write_all(text.as_bytes())?;
    handle.sync_all()?;
    fs::rename(&tmp, file)
}

pub fn issue(file: &Path, email: &str, ttl_minutes: i64) -> anyhow::Result<Issued> {
    let bytes = hex::decode(crate::shield::random_hex(32))?;
    let key = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
    let now = chrono::Utc::now();
    let expires = now + chrono::Duration::minutes(ttl_minutes.clamp(1, 1440));
    let record = Record {
        v: 1,
        hash: hash_key(&key),
        email: email.trim().to_lowercase(),
        created_at: now.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
        expires_at: expires.to_rfc3339_opts(chrono::SecondsFormat::Millis, true),
    };
    write_private(file, &format!("{}\n", serde_json::to_string(&record)?))?;
    Ok(Issued { key, expires_at: record.expires_at })
}

fn read_record(file: &Path) -> Option<Record> {
    let text = fs::read_to_string(file).ok()?;
    let record: Record = serde_json::from_str(&text).ok()?;
    (record.hash.len() == 64 && record.hash.bytes().all(|b| b.is_ascii_hexdigit())).then_some(record)
}

pub fn consume(file: &Path, candidate: &str) -> Option<String> {
    let record = read_record(file);
    let supplied = if valid_key(candidate) { candidate.to_string() } else { crate::shield::random_hex(32) };
    let expected = record.as_ref().map(|r| r.hash.clone()).unwrap_or_else(|| hash_key("missing"));
    let matches = crate::auth::constant_eq(expected.as_bytes(), hash_key(&supplied).as_bytes());
    let record = record?;
    if !valid_key(candidate) || !matches {
        return None;
    }
    let live = chrono::DateTime::parse_from_rfc3339(&record.expires_at).is_ok_and(|at| at > chrono::Utc::now());
    if !live {
        let _ = fs::remove_file(file);
        return None;
    }
    let claim = file.with_extension(format!("{}.used", crate::shield::random_hex(6)));
    fs::rename(file, &claim).ok()?;
    let claimed = read_record(&claim);
    let _ = fs::remove_file(&claim);
    let claimed = claimed?;
    (claimed.hash == record.hash).then_some(claimed.email)
}

pub struct KeyLimiter(pub WindowLimiter);

impl Default for KeyLimiter {
    fn default() -> Self {
        let max = std::env::var("ACCESS_KEY_RATE_LIMIT_MAX").ok().and_then(|value| value.trim().parse().ok()).unwrap_or(10);
        Self(WindowLimiter::new(max, Duration::from_secs(15 * 60)))
    }
}

pub fn routes() -> Router<AppState> {
    Router::new().route(ROUTE, get(redeem).fallback(|| async { deny() }))
}

#[derive(Deserialize)]
struct KeyQuery {
    key: Option<String>,
}

fn private_headers(mut response: Response) -> Response {
    let headers = response.headers_mut();
    headers.insert(header::REFERRER_POLICY, HeaderValue::from_static("no-referrer"));
    headers.insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store, max-age=0"));
    headers.insert(header::PRAGMA, HeaderValue::from_static("no-cache"));
    headers.insert("x-robots-tag", HeaderValue::from_static("noindex, nofollow"));
    response
}

fn deny() -> Response {
    private_headers((StatusCode::NOT_FOUND, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], "Not found").into_response())
}

async fn redeem(State(state): State<AppState>, parts: Parts, Query(q): Query<KeyQuery>) -> Response {
    let ip = crate::auth::client_ip(&state, &parts);
    let limiter = state.ext.get::<KeyLimiter>();
    if let Verdict::Deny { .. } = limiter.0.check(ip.as_deref().unwrap_or("local")) {
        return private_headers((StatusCode::TOO_MANY_REQUESTS, [(header::CONTENT_TYPE, "text/plain; charset=utf-8")], "Too many requests").into_response());
    }
    let file = key_file(&state.config.data_dir);
    let supplied = q.key.unwrap_or_default();
    let Some(email) = tokio::task::spawn_blocking(move || consume(&file, &supplied)).await.ok().flatten() else {
        return deny();
    };
    let user = match state.store.active_admin_by_email(&email).await {
        Ok(Some(user)) => user,
        _ => return deny(),
    };
    crate::audit::record(&state, crate::audit::Actor::user(&user, ip.clone()), "user.access_key", Some(("user", &user.id)), json!({})).await;
    let mut response = (StatusCode::SEE_OTHER, [(header::LOCATION, "/")]).into_response();
    if let Err(err) = crate::auth::start_session(&state, &parts.headers, &user, ip.as_deref(), &mut response).await {
        return err.into_response();
    }
    private_headers(response)
}

pub async fn run_cli(args: &[String]) -> anyhow::Result<()> {
    let ttl = flag(args, "--ttl").map(|value| value.parse::<i64>()).transpose()?.unwrap_or(DEFAULT_TTL_MINUTES);
    if !(1..=1440).contains(&ttl) {
        anyhow::bail!("--ttl must be between 1 and 1440 minutes");
    }
    let config = symbiote_core::load_config()?;
    let store = symbiote_store::Store::open(Path::new(&config.data_dir)).await?;
    let admin = match flag(args, "--email") {
        Some(email) => store.active_admin_by_email(&email).await?.ok_or_else(|| anyhow::anyhow!("{email} is not an active admin"))?,
        None => store.first_admin().await?.ok_or_else(|| anyhow::anyhow!("No administrator yet. Start `symbiote run` and open the dashboard to create one."))?,
    };
    let issued = issue(&key_file(&config.data_dir), &admin.email, ttl)?;
    let host = flag(args, "--host").unwrap_or_else(|| {
        let bind = config.console_host.clone();
        if bind == "0.0.0.0" || bind == "::" { "127.0.0.1".into() } else { bind }
    });
    let base = std::env::var("SYMBIOTE_PUBLIC_URL")
        .ok()
        .filter(|value| !value.trim().is_empty())
        .map(|value| value.trim().trim_end_matches('/').to_string())
        .unwrap_or_else(|| {
            let host = if host.contains(':') && !host.starts_with('[') { format!("[{host}]") } else { host };
            format!("http://{host}:{}", config.console_port)
        });
    println!("One-time dashboard link for {} (single use, expires {}):", admin.email, issued.expires_at);
    println!("  {base}{ROUTE}?key={}", issued.key);
    println!("Any earlier link no longer works.");
    Ok(())
}

fn flag(args: &[String], name: &str) -> Option<String> {
    args.iter().enumerate().find_map(|(index, arg)| {
        if arg == name {
            args.get(index + 1).cloned()
        } else {
            arg.strip_prefix(&format!("{name}=")).map(str::to_string)
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_key_works_once_and_only_when_exact() {
        let dir = std::env::temp_dir().join(format!("symbiote-key-{}", crate::shield::random_hex(6)));
        let file = dir.join(".access-key.json");
        let issued = issue(&file, "Admin@Example.com", 15).unwrap();
        assert!(valid_key(&issued.key));
        let mut wrong = issued.key.clone();
        wrong.replace_range(0..1, if wrong.starts_with('A') { "B" } else { "A" });
        assert_eq!(consume(&file, &wrong), None);
        assert_eq!(consume(&file, "short"), None);
        assert_eq!(consume(&file, &issued.key).as_deref(), Some("admin@example.com"));
        assert_eq!(consume(&file, &issued.key), None);
        let first = issue(&file, "a@b.co", 15).unwrap();
        let second = issue(&file, "a@b.co", 15).unwrap();
        assert_eq!(consume(&file, &first.key), None);
        assert_eq!(consume(&file, &second.key).as_deref(), Some("a@b.co"));
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn the_key_is_stored_only_as_a_hash_in_a_private_file() {
        let dir = std::env::temp_dir().join(format!("symbiote-key-{}", crate::shield::random_hex(6)));
        let file = dir.join(".access-key.json");
        let issued = issue(&file, "admin@example.com", 15).unwrap();
        let text = fs::read_to_string(&file).unwrap();
        assert!(!text.contains(&issued.key));
        assert!(text.contains(&hash_key(&issued.key)));
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            assert_eq!(fs::metadata(&file).unwrap().permissions().mode() & 0o777, 0o600);
        }
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        let _ = fs::remove_dir_all(dir);
    }

    #[test]
    fn an_expired_key_is_refused_and_removed() {
        let dir = std::env::temp_dir().join(format!("symbiote-key-{}", crate::shield::random_hex(6)));
        let file = dir.join(".access-key.json");
        let issued = issue(&file, "admin@example.com", 15).unwrap();
        let mut record: Record = serde_json::from_str(&fs::read_to_string(&file).unwrap()).unwrap();
        record.expires_at = (chrono::Utc::now() - chrono::Duration::minutes(1)).to_rfc3339();
        fs::write(&file, serde_json::to_string(&record).unwrap()).unwrap();
        assert_eq!(consume(&file, &issued.key), None);
        assert!(!file.exists());
        let _ = fs::remove_dir_all(dir);
    }

    async fn get(app: &Router, uri: &str) -> (StatusCode, Option<String>, Vec<String>, String) {
        use http_body_util::BodyExt;
        use tower::ServiceExt;
        let request = axum::http::Request::builder().uri(uri).header("host", "localhost:7801").body(axum::body::Body::empty()).unwrap();
        let response = app.clone().oneshot(request).await.unwrap();
        let status = response.status();
        let location = response.headers().get(header::LOCATION).and_then(|v| v.to_str().ok()).map(str::to_string);
        let cookies = response.headers().get_all(header::SET_COOKIE).iter().filter_map(|v| v.to_str().ok()).map(str::to_string).collect();
        let body = String::from_utf8_lossy(&response.into_body().collect().await.unwrap().to_bytes()).into_owned();
        (status, location, cookies, body)
    }

    #[tokio::test]
    async fn the_dashboard_link_signs_an_admin_in_once_and_fails_generically() {
        let root = std::env::temp_dir().join(format!("symbiote-keyweb-{}", crate::shield::random_hex(6)));
        let mut config = symbiote_core::Config::default();
        config.data_dir = root.join("data").display().to_string();
        let state = AppState::from_config(config).await.unwrap();
        let app = crate::console_router(state.clone());
        state.store.bootstrap("admin@example.com", "Admin", "password-123").await.unwrap();
        state.store.create_user("viewer@example.com", "Viewer", "password-123", &symbiote_store::preset("viewer").unwrap()).await.unwrap();
        let file = key_file(&state.config.data_dir);

        let issued = issue(&file, "admin@example.com", 15).unwrap();
        let (status, location, cookies, _) = get(&app, &format!("{ROUTE}?key={}", issued.key)).await;
        assert_eq!(status, StatusCode::SEE_OTHER);
        assert_eq!(location.as_deref(), Some("/"));
        assert!(cookies.iter().any(|c| c.starts_with("auth_token=") && c.len() > "auth_token=".len() + 8));

        let generic = get(&app, &format!("{ROUTE}?key={}", issued.key)).await;
        assert_eq!(generic.0, StatusCode::NOT_FOUND);
        assert!(generic.2.is_empty());
        let fresh = issue(&file, "admin@example.com", 15).unwrap();
        let mut wrong = fresh.key.clone();
        wrong.replace_range(0..1, if wrong.starts_with('A') { "B" } else { "A" });
        for uri in [format!("{ROUTE}?key={wrong}"), ROUTE.to_string(), format!("{ROUTE}?key=short")] {
            let reply = get(&app, &uri).await;
            assert_eq!((reply.0, reply.3.as_str()), (generic.0, generic.3.as_str()), "{uri}");
        }
        let (status, _, _, _) = get(&app, &format!("{ROUTE}?key={}", fresh.key)).await;
        assert_eq!(status, StatusCode::SEE_OTHER);

        let viewer = issue(&file, "viewer@example.com", 15).unwrap();
        let reply = get(&app, &format!("{ROUTE}?key={}", viewer.key)).await;
        assert_eq!(reply.0, StatusCode::NOT_FOUND);
        assert!(reply.2.is_empty());

        let mut last = StatusCode::OK;
        for _ in 0..12 {
            last = get(&app, &format!("{ROUTE}?key={wrong}")).await.0;
        }
        assert_eq!(last, StatusCode::TOO_MANY_REQUESTS);
        let _ = fs::remove_dir_all(root);
    }
}
