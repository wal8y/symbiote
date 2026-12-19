use axum::body::Body;
use axum::http::{Request, StatusCode};
use http_body_util::BodyExt;
use serde_json::{json, Value};
use symbiote_core::Config;
use symbioted::{console_router, AppState};
use tower::ServiceExt;

const HOST: &str = "localhost:7811";
const ORIGIN: &str = "http://localhost:7811";

struct Reply {
    status: StatusCode,
    body: Value,
    cookies: Vec<String>,
    headers: axum::http::HeaderMap,
    text: String,
}

#[derive(Default, Clone)]
struct Jar {
    session: Option<String>,
    csrf: Option<String>,
}

impl Jar {
    fn from(cookies: &[String]) -> Self {
        let mut jar = Jar::default();
        for cookie in cookies {
            if let Some(v) = cookie.strip_prefix("auth_token=") {
                jar.session = Some(v.to_string());
            }
            if let Some(v) = cookie.strip_prefix("symbiote_csrf=") {
                jar.csrf = Some(v.to_string());
            }
        }
        jar
    }
}

async fn call(app: &axum::Router, method: &str, uri: &str, jar: Option<&Jar>, extra: &[(&str, &str)], body: Option<Value>) -> Reply {
    let mut builder = Request::builder().method(method).uri(uri).header("host", HOST).header("user-agent", "Mozilla/5.0 (X11; Linux x86_64) soc-test");
    if let Some(jar) = jar {
        let mut parts = Vec::new();
        if let Some(s) = &jar.session {
            parts.push(format!("auth_token={s}"));
        }
        if let Some(c) = &jar.csrf {
            parts.push(format!("symbiote_csrf={c}"));
            if method != "GET" {
                builder = builder.header("x-csrf-token", c).header("origin", ORIGIN);
            }
        }
        builder = builder.header("cookie", parts.join("; "));
    }
    for (name, value) in extra {
        builder = builder.header(*name, *value);
    }
    let request = match body {
        Some(body) => builder.header("content-type", "application/json").body(Body::from(body.to_string())).unwrap(),
        None => builder.body(Body::empty()).unwrap(),
    };
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let cookies = headers
        .get_all("set-cookie")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .map(|v| v.split(';').next().unwrap_or(v).to_string())
        .collect();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    let text = String::from_utf8_lossy(&bytes).to_string();
    Reply { status, body: serde_json::from_slice(&bytes).unwrap_or(Value::Null), cookies, headers, text }
}

fn arcade_message(ip: &str, who: &str, games: &str, moves: u64) -> String {
    format!(
        "Arcade trap: {ip} fell for the fake admin-unlock game ({who}). Games: {games}. Moves: {moves}. Time wasted: 1m 5s. Last score: 4 at stage 2. Page loads: 1, API calls: {moves}, claims: 0. Reasons: steady cadence. UA: curl/8"
    )
}

async fn setup() -> (AppState, axum::Router, Jar, Jar) {
    let root = std::env::temp_dir().join(format!("symbiote-soc-{}", symbiote_store::random_secret(6)));
    let mut config = Config::default();
    config.data_dir = root.join("data").display().to_string();
    let state = AppState::from_config(config).await.unwrap();
    let app = console_router(state.clone());
    let made = call(&app, "POST", "/api/auth/setup", None, &[("origin", ORIGIN)], Some(json!({"email": "admin@example.com", "password": "password-123"}))).await;
    assert_eq!(made.status, StatusCode::OK, "{}", made.body);
    let admin = Jar::from(&made.cookies);
    let viewer = call(&app, "POST", "/api/auth/users", Some(&admin), &[], Some(json!({"email": "v@example.com", "password": "viewer-123", "role": "viewer"}))).await;
    assert_eq!(viewer.status, StatusCode::CREATED, "{}", viewer.body);
    let login = call(&app, "POST", "/api/auth/login", None, &[("origin", ORIGIN)], Some(json!({"email": "v@example.com", "password": "viewer-123"}))).await;
    assert_eq!(login.status, StatusCode::OK, "{}", login.body);
    (state.clone(), app, admin, Jar::from(&login.cookies))
}

async fn incidents(app: &axum::Router, jar: &Jar) -> Vec<Value> {
    let list = call(app, "GET", "/api/incidents", Some(jar), &[], None).await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.body);
    list.body["items"].as_array().cloned().unwrap_or_default()
}

#[tokio::test]
async fn arcade_incidents_dedupe_update_resolve_and_reopen() {
    let (state, app, admin, _) = setup().await;
    let store = &state.store;
    let first = store
        .open_alert("demo", Some("arcade/203.0.113.9"), "arcade_trap", "high", &arcade_message("203.0.113.9", "likely human", "Hexworm", 12), None, None)
        .await
        .unwrap();

    let list = call(&app, "GET", "/api/alerts?limit=10", Some(&admin), &[], None).await;
    assert_eq!(list.status, StatusCode::OK, "{}", list.body);
    assert_eq!(list.body["success"], true);
    assert_eq!(list.body["total"], 1);
    let item = &list.body["items"][0];
    assert_eq!(item["title"], "Human trapped in arcade honeypot (203.0.113.9)");
    assert_eq!(item["ipAddress"], "203.0.113.9");
    assert_eq!(item["mitreTactics"], json!(["TA0043", "TA0006"]));
    assert_eq!(item["status"], "escalated");
    assert_eq!(item["rawActivity"]["arcade"]["verdict"], "likely_human");

    let found = incidents(&app, &admin).await;
    assert_eq!(found.len(), 1);
    let incident_id = found[0]["id"].as_str().unwrap().to_string();
    assert_eq!(found[0]["title"], "Human trapped in arcade honeypot (203.0.113.9)");
    assert_eq!(found[0]["core"]["ip"], "203.0.113.9");
    assert_eq!(found[0]["core"]["arcade"]["games"], json!(["Hexworm"]));
    assert_eq!(found[0]["alertCount"], 1);

    store
        .open_alert("demo", Some("arcade/203.0.113.9"), "arcade_trap", "critical", &arcade_message("203.0.113.9", "AI agent / automation", "Hexworm, Stackfall", 230), None, None)
        .await
        .unwrap();
    let found = incidents(&app, &admin).await;
    assert_eq!(found.len(), 1, "same player keeps one incident");
    assert_eq!(found[0]["severity"], "critical");
    assert_eq!(found[0]["title"], "AI agent trapped in arcade honeypot (203.0.113.9)");
    assert!(found[0]["summary"].as_str().unwrap().contains("Moves: 230"));
    let detail = call(&app, "GET", &format!("/api/incidents/{incident_id}"), Some(&admin), &[], None).await;
    let notes: Vec<String> = detail.body["data"]["timeline"].as_array().unwrap().iter().map(|t| t["message"].as_str().unwrap_or("").to_string()).collect();
    assert!(notes.iter().any(|n| n.contains("Verdict changed: Human → AI agent") && n.contains("Started playing Stackfall") && n.contains("Passed 200 moves")), "{notes:?}");
    assert_eq!(detail.body["data"]["alerts"].as_array().unwrap().len(), 1);

    let resolved = call(&app, "PATCH", &format!("/api/incidents/{incident_id}"), Some(&admin), &[], Some(json!({"status": "resolved"}))).await;
    assert_eq!(resolved.status, StatusCode::OK, "{}", resolved.body);
    assert_eq!(resolved.body["data"]["status"], "resolved");
    let alert = call(&app, "GET", &format!("/api/alerts/{}", first.id), Some(&admin), &[], None).await;
    assert_eq!(alert.body["data"]["status"], "resolved");
    assert_eq!(alert.body["data"]["resolutionNotes"], "Incident resolved");
    assert_eq!(store.get_alert(&first.id).await.unwrap().status, "resolved");

    let again = store
        .open_alert("demo", Some("arcade/203.0.113.9"), "arcade_trap", "critical", &arcade_message("203.0.113.9", "AI agent / automation", "Hexworm, Stackfall", 260), None, None)
        .await
        .unwrap();
    assert_ne!(again.id, first.id);
    let found = incidents(&app, &admin).await;
    assert_eq!(found.len(), 1);
    assert_eq!(found[0]["status"], "open", "new activity reopens the incident");
    assert_eq!(found[0]["alertCount"], 2);
    let detail = call(&app, "GET", &format!("/api/incidents/{incident_id}"), Some(&admin), &[], None).await;
    assert!(detail.body["data"]["timeline"].as_array().unwrap().iter().any(|t| t["type"] == "reopened"));

    store.open_alert("demo", Some("arcade/198.51.100.7"), "arcade_trap", "high", &arcade_message("198.51.100.7", "likely human", "none yet", 1), None, None).await.unwrap();
    assert_eq!(incidents(&app, &admin).await.len(), 2, "one incident per player address");
}

#[tokio::test]
async fn alert_status_flows_roles_and_native_compat() {
    let (state, app, admin, viewer) = setup().await;
    let store = &state.store;
    let a = store.open_alert("demo", Some("/search"), "crs_sqli", "high", "blocked crs_sqli on /search from 192.0.2.10", None, None).await.unwrap();

    let ack_denied = call(&app, "POST", &format!("/api/alerts/{}/acknowledge", a.id), Some(&viewer), &[], None).await;
    assert_eq!(ack_denied.status, StatusCode::FORBIDDEN);
    let viewer_list = call(&app, "GET", "/api/alerts", Some(&viewer), &[], None).await;
    assert_eq!(viewer_list.body["items"][0]["title"], "SQL injection blocked (CRS) on /search");
    assert_eq!(viewer_list.body["items"][0]["status"], "new");
    assert!(incidents(&app, &admin).await.is_empty(), "high WAF alerts do not open incidents");

    let ack = call(&app, "POST", &format!("/api/alerts/{}/acknowledge", a.id), Some(&admin), &[], None).await;
    assert_eq!(ack.status, StatusCode::OK, "{}", ack.body);
    assert_eq!(ack.body["data"]["status"], "acknowledged");
    assert!(ack.body["data"]["acknowledgedAt"].is_string());
    assert_eq!(store.get_alert(&a.id).await.unwrap().status, "acknowledged");

    let investigating = call(&app, "PATCH", &format!("/api/alerts/{}", a.id), Some(&admin), &[], Some(json!({"status": "investigating", "assignedTo": "analyst@example.com"}))).await;
    assert_eq!(investigating.body["data"]["status"], "investigating");
    assert_eq!(investigating.body["data"]["assignedTo"], "analyst@example.com");
    let bad = call(&app, "PATCH", &format!("/api/alerts/{}", a.id), Some(&admin), &[], Some(json!({"status": "nope"}))).await;
    assert_eq!(bad.status, StatusCode::BAD_REQUEST);

    let resolved = call(&app, "POST", &format!("/api/alerts/{}/resolve", a.id), Some(&admin), &[], Some(json!({"notes": "patched"}))).await;
    assert_eq!(resolved.body["data"]["status"], "resolved");
    assert_eq!(resolved.body["data"]["resolutionNotes"], "patched");
    assert_eq!(store.get_alert(&a.id).await.unwrap().status, "resolved");
    let missing = call(&app, "POST", "/api/alerts/does-not-exist/acknowledge", Some(&admin), &[], None).await;
    assert_eq!(missing.status, StatusCode::NOT_FOUND);

    let b = store.open_alert("demo", Some("/api/users"), "crs_xss", "high", "blocked crs_xss on /api/users", None, None).await.unwrap();
    let fp = call(&app, "POST", &format!("/api/alerts/{}/resolve", b.id), Some(&admin), &[], Some(json!({"notes": "test traffic", "falsePositive": true}))).await;
    assert_eq!(fp.body["data"]["status"], "false_positive");
    let sup = call(&app, "GET", "/api/suppressions", Some(&admin), &[], None).await;
    assert_eq!(sup.body["total"], 1);
    let c = store.open_alert("demo", Some("/api/users"), "crs_xss", "high", "blocked crs_xss on /api/users again", None, None).await.unwrap();
    let suppressed = call(&app, "GET", &format!("/api/alerts/{}", c.id), Some(&admin), &[], None).await;
    assert_eq!(suppressed.body["data"]["status"], "false_positive");

    let d = store.open_alert("demo", Some("/x"), "risk", "high", "risk 80 on /x", None, None).await.unwrap();
    let native = call(&app, "POST", &format!("/api/alerts/{}/status", d.id), Some(&admin), &[], Some(json!({"status": "resolved"}))).await;
    assert_eq!(native.status, StatusCode::OK, "{}", native.body);
    assert_eq!(native.body["status"], "resolved");
    let synced = call(&app, "GET", &format!("/api/alerts/{}", d.id), Some(&admin), &[], None).await;
    assert_eq!(synced.body["data"]["status"], "resolved");

    let token = state.sign(&store.get_user_by_email("admin@example.com").await.unwrap().id).unwrap();
    let auth = format!("Bearer {token}");
    let raw = call(&app, "GET", "/api/alerts", None, &[("authorization", &auth)], None).await;
    assert!(raw.body.is_array(), "bearer callers keep the raw array: {}", raw.body);
    assert!(raw.body[0]["rule"].is_string());
    let soc_view = call(&app, "GET", "/api/alerts?view=soc&status=resolved", None, &[("authorization", &auth)], None).await;
    assert_eq!(soc_view.body["success"], true);
    assert_eq!(soc_view.body["total"], 2);
    let filtered = call(&app, "GET", "/api/alerts?q=users", Some(&admin), &[], None).await;
    assert_eq!(filtered.body["total"], 2);
    let anon = call(&app, "GET", "/api/alerts", None, &[], None).await;
    assert_eq!(anon.status, StatusCode::UNAUTHORIZED);

    let audit = call(&app, "GET", "/api/audit?limit=100", Some(&viewer), &[], None).await;
    let actions: Vec<&str> = audit.body["items"].as_array().unwrap().iter().filter_map(|i| i["action"].as_str()).collect();
    for wanted in ["alert.created", "alert.acknowledged", "alert.investigating", "alert.resolved", "alert.false_positive"] {
        assert!(actions.contains(&wanted), "{wanted} in {actions:?}");
    }
}

#[tokio::test]
async fn incident_rules_for_honeypots_ssh_and_criticals() {
    let (state, app, admin, viewer) = setup().await;
    let store = &state.store;
    store.open_alert("demo", Some("/.env"), "honeypot", "high", "honeypot /.env hit from 192.0.2.7", None, None).await.unwrap();
    store.open_alert("demo", Some("/wp-admin"), "honeypot", "high", "honeypot /wp-admin hit from 192.0.2.7", None, None).await.unwrap();
    store.open_alert("demo", Some("/"), "honeytoken", "critical", "honeytoken used from 192.0.2.8", None, None).await.unwrap();
    store.open_alert("host:web1", Some("10.0.0.5:root"), "host.ssh_compromise", "critical", "root logged in from 10.0.0.5", None, None).await.unwrap();
    store.open_alert("demo", Some("/"), "tor_exit", "critical", "tor exit 192.0.2.99 blocked", None, None).await.unwrap();
    store.open_alert("demo", Some("/"), "upstream_failure", "critical", "failure 502 on /", None, None).await.unwrap();
    let list = incidents(&app, &admin).await;
    let mut kinds: Vec<&str> = list.iter().filter_map(|i| i["kind"].as_str()).collect();
    kinds.sort();
    assert_eq!(kinds, vec!["critical", "honeypot", "honeytoken", "ssh_compromise"]);
    let honeypot = list.iter().find(|i| i["kind"] == "honeypot").unwrap();
    assert_eq!(honeypot["alertCount"], 2);
    assert_eq!(honeypot["title"], "Honeypot traps touched by 192.0.2.7");

    let made = call(&app, "POST", "/api/incidents", Some(&admin), &[], Some(json!({"title": "Manual case", "severity": "medium"}))).await;
    assert_eq!(made.status, StatusCode::CREATED, "{}", made.body);
    let denied = call(&app, "POST", "/api/incidents", Some(&viewer), &[], Some(json!({"title": "x"}))).await;
    assert_eq!(denied.status, StatusCode::FORBIDDEN);
    let untitled = call(&app, "POST", "/api/incidents", Some(&admin), &[], Some(json!({"severity": "high"}))).await;
    assert_eq!(untitled.status, StatusCode::BAD_REQUEST);
    let open = call(&app, "GET", "/api/incidents?status=open", Some(&admin), &[], None).await;
    assert_eq!(open.body["total"], 5);
    let stats = call(&app, "GET", "/api/incidents/stats", Some(&admin), &[], None).await;
    assert_eq!(stats.body["data"]["total"], 5);

    let cc = call(&app, "GET", "/api/soc/command-center", Some(&viewer), &[], None).await;
    assert_eq!(cc.status, StatusCode::OK);
    let data = &cc.body["data"];
    assert_eq!(data["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(data["kpis"]["openAlerts"], 6, "escalated alerts count as open");
    assert_eq!(data["kpis"]["openIncidents"], 5);
    assert_eq!(data["mitreCoverage"]["TA0006"]["label"], "Credential Access");
    assert_eq!(data["volume"].as_array().unwrap().len(), 168);
    let ov = call(&app, "GET", "/api/soc/overview?minutes=30", Some(&viewer), &[], None).await;
    assert_eq!(ov.status, StatusCode::OK);
    assert_eq!(ov.body["data"]["minutes"], 30);
    assert_eq!(ov.body["data"]["core"]["ok"], true);
    assert!(ov.body["data"]["posture"]["score"].as_i64().unwrap() > 0);
    assert_eq!(ov.body["data"]["recentIncidents"].as_array().unwrap().len(), 5);

    let hunt = call(&app, "POST", "/api/hunt/query", Some(&admin), &[], Some(json!({"mitreTechnique": "T1552", "ip": "192.0.2.8"}))).await;
    assert_eq!(hunt.status, StatusCode::OK, "{}", hunt.body);
    assert_eq!(hunt.body["count"], 1);
    let iocs = call(&app, "GET", "/api/hunt/iocs", Some(&viewer), &[], None).await;
    assert_eq!(iocs.body["data"]["topIps"][0], json!(["192.0.2.7", 2]));
    let policies = call(&app, "GET", "/api/policies", Some(&admin), &[], None).await;
    assert_eq!(policies.body["data"].as_array().unwrap().len(), 3);
    let viewer_policies = call(&app, "GET", "/api/policies", Some(&viewer), &[], None).await;
    assert_eq!(viewer_policies.status, StatusCode::FORBIDDEN);
}

#[tokio::test]
async fn layout_prefs_version_and_arcade_play() {
    let (_state, app, admin, viewer) = setup().await;
    let empty = call(&app, "GET", "/api/prefs/layout", Some(&admin), &[], None).await;
    assert_eq!(empty.status, StatusCode::OK);
    assert_eq!(empty.body["data"]["layout"], Value::Null);
    assert!(empty.body["data"]["owner"].is_string());
    assert_eq!(empty.headers.get("cache-control").and_then(|v| v.to_str().ok()), Some("no-store"));

    let good = json!({"v": 1, "nav": {"groups": [{"id": "operations", "label": "Operations", "items": [{"id": "nav-alerts", "label": "  My   alerts ", "icon": "bell"}]}]},
                      "pages": {"dashboard": {"order": ["h:risk"], "wide": ["h:risk"]}}});
    let put = call(&app, "PUT", "/api/prefs/layout", Some(&admin), &[], Some(json!({"layout": good}))).await;
    assert_eq!(put.status, StatusCode::OK, "{}", put.body);
    assert_eq!(put.body["data"]["layout"]["nav"]["groups"][0]["items"][0]["label"], "My alerts");
    let got = call(&app, "GET", "/api/prefs/layout", Some(&admin), &[], None).await;
    assert_eq!(got.body["data"]["layout"]["pages"]["dashboard"]["wide"][0], "h:risk");
    let other = call(&app, "GET", "/api/prefs/layout", Some(&viewer), &[], None).await;
    assert_eq!(other.body["data"]["layout"], Value::Null);
    let cleared = call(&app, "PUT", "/api/prefs/layout", Some(&admin), &[], Some(json!({"layout": null}))).await;
    assert_eq!(cleared.status, StatusCode::OK);
    let after = call(&app, "GET", "/api/prefs/layout", Some(&admin), &[], None).await;
    assert_eq!(after.body["data"]["layout"], Value::Null);
    let invalid = call(&app, "PUT", "/api/prefs/layout", Some(&viewer), &[], Some(json!({"layout": {"v": 1, "nav": {"groups": "x"}}}))).await;
    assert_eq!(invalid.status, StatusCode::BAD_REQUEST);
    assert_eq!(invalid.body["success"], false);
    let missing = call(&app, "PUT", "/api/prefs/layout", Some(&viewer), &[], Some(json!({}))).await;
    assert_eq!(missing.status, StatusCode::BAD_REQUEST);
    let anon = call(&app, "GET", "/api/prefs/layout", None, &[], None).await;
    assert_eq!(anon.status, StatusCode::UNAUTHORIZED);

    let version = call(&app, "GET", "/api/version", Some(&viewer), &[], None).await;
    assert_eq!(version.body["data"]["version"], env!("CARGO_PKG_VERSION"));
    assert_eq!(version.body["data"]["games"], json!(["hexworm", "volley", "stackfall"]));
    let page = call(&app, "GET", "/arcade-play/volley", Some(&viewer), &[], None).await;
    assert_eq!(page.status, StatusCode::OK);
    let csp = page.headers.get("content-security-policy").and_then(|v| v.to_str().ok()).unwrap_or_default().to_string();
    assert!(csp.contains("script-src 'nonce-"), "{csp}");
    assert!(page.text.contains("Neon Volley") && page.text.contains("\"play\":true") && !page.text.contains("{{"));
    let nonce = csp.split("'nonce-").nth(1).and_then(|s| s.split('\'').next()).unwrap_or_default();
    assert!(page.text.contains(&format!("nonce=\"{nonce}\"")));
    let unknown = call(&app, "GET", "/arcade-play/doom", Some(&viewer), &[], None).await;
    assert_eq!(unknown.status, StatusCode::NOT_FOUND);
    let anon_page = call(&app, "GET", "/arcade-play/volley", None, &[], None).await;
    assert_eq!(anon_page.status, StatusCode::UNAUTHORIZED);
    let mcp = call(&app, "GET", "/api/mcp/info", Some(&admin), &[], None).await;
    assert_eq!(mcp.body["data"]["args"], json!(["mcp"]));
    assert!(mcp.body["data"]["binary"].is_string());
    let mcp_viewer = call(&app, "GET", "/api/mcp/info", Some(&viewer), &[], None).await;
    assert_eq!(mcp_viewer.status, StatusCode::FORBIDDEN);
}
