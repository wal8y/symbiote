use base64::Engine;
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256};

pub const USER_AGENT: &str = "symbiote-soc";

#[derive(Debug, Clone, Default)]
pub struct Hook {
    pub kind: String,
    pub url: String,
    pub secret: Option<String>,
    pub config: Map<String, Value>,
}

#[derive(Debug, Clone)]
pub struct Delivery {
    pub url: String,
    pub headers: Vec<(String, String)>,
    pub body: Value,
}

#[cfg(test)]
impl Delivery {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

fn text<'a>(alert: &'a Value, key: &str) -> Option<&'a str> {
    alert.get(key).and_then(Value::as_str).filter(|s| !s.is_empty())
}

pub fn line(alert: &Value) -> String {
    let sev = text(alert, "severity").unwrap_or("medium").to_uppercase();
    let title = text(alert, "title").unwrap_or("Symbiote alert");
    let ip = text(alert, "ipAddress").map(|ip| format!(" {ip}")).unwrap_or_default();
    let service = text(alert, "service").map(|s| format!(" [{s}]")).unwrap_or_default();
    format!("{sev}{service} {title}{ip}")
}

fn clip(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

pub fn join_url(base: &str, suffix: &str) -> String {
    let trimmed = base.trim_end_matches('/');
    if trimmed.is_empty() {
        return suffix.to_string();
    }
    let head = suffix.trim_start_matches('/').split('/').next().unwrap_or("");
    if trimmed.contains(head) && trimmed.contains('/') {
        if (suffix.starts_with("/rest/") && trimmed.contains("/rest/"))
            || (suffix.starts_with("/api/now/") && trimmed.contains("/api/now/"))
            || (suffix.starts_with("/api/v1/") && trimmed.contains("/api/"))
            || (suffix.contains("collector") && trimmed.contains("collector"))
        {
            return trimmed.to_string();
        }
    }
    format!("{trimmed}{suffix}")
}

fn basic(user: &str, pass: &str) -> String {
    format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}")))
}

fn hive_severity(sev: &str) -> i64 {
    match sev {
        "critical" => 4,
        "high" => 3,
        "low" | "info" => 1,
        _ => 2,
    }
}

fn pager_priority(sev: &str) -> &'static str {
    match sev {
        "critical" => "P1",
        "high" => "P2",
        "low" => "P4",
        "info" => "P5",
        _ => "P3",
    }
}

fn merged(base: Value, alert: &Value) -> Value {
    let mut out = match base {
        Value::Object(map) => map,
        _ => Map::new(),
    };
    if let Value::Object(fields) = alert {
        for (k, v) in fields {
            out.entry(k.clone()).or_insert_with(|| v.clone());
        }
    }
    Value::Object(out)
}

pub fn build_delivery(hook: &Hook, event: &str, alert: &Value, now: &str) -> Delivery {
    let spec = crate::notify::kinds::get(&hook.kind);
    let default_url = spec.as_ref().and_then(|s| s.default_url).unwrap_or("");
    let url = if hook.url.is_empty() { default_url.to_string() } else { hook.url.clone() };
    let secret = hook.secret.clone().unwrap_or_default();
    let severity = text(alert, "severity").unwrap_or("medium");
    let description = text(alert, "description").map(str::to_string);
    let summary = line(alert);
    let cfg = |key: &str| hook.config.get(key).and_then(Value::as_str).unwrap_or("").to_string();
    let mut headers = vec![("content-type".to_string(), "application/json".to_string()), ("user-agent".to_string(), USER_AGENT.to_string())];
    let mut auth = |value: String| headers.push(("authorization".to_string(), value));
    let body = match hook.kind.as_str() {
        "slack" => json!({"text": summary}),
        "teams" => json!({
            "@type": "MessageCard",
            "@context": "https://schema.org/extensions",
            "summary": summary,
            "themeColor": if severity == "critical" || severity == "high" { "C62828" } else { "15803D" },
            "title": summary,
            "text": description.clone().unwrap_or_else(|| event.to_string()),
        }),
        "discord" => json!({"content": clip(&summary, 1800)}),
        "pagerduty" => json!({
            "routing_key": secret,
            "event_action": "trigger",
            "dedup_key": clip(text(alert, "id").unwrap_or(&summary), 255),
            "payload": {
                "summary": clip(&summary, 1024),
                "source": text(alert, "service").unwrap_or("symbiote"),
                "severity": if severity == "critical" || severity == "high" { severity } else { "warning" },
                "custom_details": {"ip": alert.get("ipAddress"), "path": alert.get("path"), "event": event},
            },
        }),
        "opsgenie" => {
            auth(format!("GenieKey {secret}"));
            json!({
                "message": clip(&summary, 130),
                "description": description.clone().unwrap_or_else(|| event.to_string()),
                "priority": pager_priority(severity),
                "source": "Symbiote",
            })
        }
        "jira" => {
            auth(basic(&cfg("email"), &secret));
            let project = cfg("project");
            json!({"fields": {
                "project": {"key": if project.is_empty() { "SEC".to_string() } else { project }},
                "summary": clip(&summary, 255),
                "description": description.clone().unwrap_or_else(|| summary.clone()),
                "issuetype": {"name": "Task"},
            }})
        }
        "servicenow" => {
            auth(basic(&cfg("username"), &secret));
            json!({
                "short_description": clip(&summary, 160),
                "description": description.clone().unwrap_or_else(|| event.to_string()),
                "urgency": if severity == "critical" { "1" } else { "2" },
                "category": "Security",
            })
        }
        "thehive" => {
            auth(format!("Bearer {secret}"));
            json!({
                "type": "symbiote",
                "source": text(alert, "service").unwrap_or("symbiote"),
                "sourceRef": text(alert, "id").map(str::to_string).unwrap_or_else(|| now.to_string()),
                "title": clip(&summary, 255),
                "description": description.clone().unwrap_or_else(|| event.to_string()),
                "severity": hive_severity(severity),
            })
        }
        "splunk" => {
            auth(format!("Splunk {secret}"));
            json!({"sourcetype": "symbiote:alert", "event": merged(json!({"event": event}), alert)})
        }
        "elastic" => {
            if !secret.is_empty() {
                auth(if secret.starts_with("ApiKey ") || secret.starts_with("Basic ") { secret.clone() } else { format!("ApiKey {secret}") });
            }
            merged(json!({"@timestamp": now, "event": event}), alert)
        }
        _ => {
            if !secret.is_empty() {
                auth(if secret.starts_with("Bearer ") { secret.clone() } else { format!("Bearer {secret}") });
            }
            json!({"event": event, "sentAt": now, "data": alert})
        }
    };
    let url = match hook.kind.as_str() {
        "jira" => join_url(&url, "/rest/api/2/issue"),
        "servicenow" => join_url(&url, "/api/now/table/incident"),
        "thehive" => join_url(&url, "/api/v1/alert"),
        "splunk" => join_url(&url, "/services/collector/event"),
        _ => url,
    };
    if hook.kind == "webhook" || spec.is_none() {
        headers.push(("x-symbiote-event".to_string(), event.to_string()));
    }
    Delivery { url, headers, body }
}

pub fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(block.iter().map(|b| b ^ 0x36).collect::<Vec<u8>>());
    inner.update(message);
    let inner = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(block.iter().map(|b| b ^ 0x5c).collect::<Vec<u8>>());
    outer.update(inner);
    outer.finalize().into()
}

pub fn signature(key: &str, timestamp: i64, body: &str) -> String {
    format!("sha256={}", hex::encode(hmac_sha256(key.as_bytes(), format!("{timestamp}.{body}").as_bytes())))
}

pub struct Lookup {
    pub url: String,
    pub headers: Vec<(String, String)>,
}

pub fn enrich_request(kind: &str, secret: &str, ip: &str) -> Option<Lookup> {
    let ip: String = url::form_urlencoded::byte_serialize(ip.as_bytes()).collect();
    match kind {
        "virustotal" => Some(Lookup {
            url: format!("https://www.virustotal.com/api/v3/ip_addresses/{ip}"),
            headers: vec![("x-apikey".into(), secret.into()), ("user-agent".into(), USER_AGENT.into())],
        }),
        "abuseipdb" => Some(Lookup {
            url: format!("https://api.abuseipdb.com/api/v2/check?ipAddress={ip}&maxAgeInDays=90"),
            headers: vec![("Key".into(), secret.into()), ("Accept".into(), "application/json".into()), ("user-agent".into(), USER_AGENT.into())],
        }),
        _ => None,
    }
}

pub fn summarize_enrich(kind: &str, payload: &Value) -> Value {
    match kind {
        "virustotal" => {
            let stats = &payload["data"]["attributes"]["last_analysis_stats"];
            json!({
                "kind": kind,
                "malicious": stats["malicious"].as_i64().unwrap_or(0),
                "suspicious": stats["suspicious"].as_i64().unwrap_or(0),
                "harmless": stats["harmless"].as_i64().unwrap_or(0),
            })
        }
        "abuseipdb" => {
            let data = &payload["data"];
            json!({
                "kind": kind,
                "confidence": data["abuseConfidenceScore"],
                "reports": data["totalReports"],
                "country": data["countryCode"].as_str(),
            })
        }
        _ => json!({"kind": kind}),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn alert() -> Value {
        json!({"id": "a1", "title": "sql in query", "severity": "high", "service": "billing", "ipAddress": "203.0.113.8", "description": "union select"})
    }

    fn hook(kind: &str, url: &str, secret: Option<&str>, config: Value) -> Hook {
        Hook { kind: kind.into(), url: url.into(), secret: secret.map(str::to_string), config: config.as_object().cloned().unwrap_or_default() }
    }

    const NOW: &str = "2026-01-01T00:00:00Z";

    #[test]
    fn slack_is_a_single_text_message() {
        let out = build_delivery(&hook("slack", "https://hooks.slack.com/services/T/B/x", None, json!({})), "alert.created", &alert(), NOW);
        let text = out.body["text"].as_str().unwrap_or("");
        assert!(text.contains("HIGH"));
        assert!(text.contains("203.0.113.8"));
        assert!(out.header("authorization").is_none());
    }

    #[test]
    fn pagerduty_uses_the_routing_key_and_the_events_api_when_no_url_is_set() {
        let out = build_delivery(&hook("pagerduty", "", Some("rk-1"), json!({})), "alert.created", &alert(), NOW);
        assert_eq!(out.url, "https://events.pagerduty.com/v2/enqueue");
        assert_eq!(out.body["routing_key"], "rk-1");
        assert_eq!(out.body["payload"]["severity"], "high");
        assert_eq!(out.body["dedup_key"], "a1");
    }

    #[test]
    fn jira_posts_an_issue_with_basic_auth_and_does_not_put_the_token_in_the_body() {
        let out = build_delivery(&hook("jira", "https://acme.atlassian.net", Some("token"), json!({"email": "soc@acme.test", "project": "SEC"})), "alert.created", &alert(), NOW);
        assert_eq!(out.url, "https://acme.atlassian.net/rest/api/2/issue");
        assert_eq!(out.body["fields"]["project"]["key"], "SEC");
        assert!(!out.body.to_string().contains("token"));
        assert!(out.header("authorization").is_some_and(|a| a.starts_with("Basic ")));
    }

    #[test]
    fn splunk_sets_the_hec_token_as_a_header() {
        let out = build_delivery(&hook("splunk", "https://splunk.example:8088", Some("hec"), json!({})), "alert.created", &alert(), NOW);
        assert_eq!(out.url, "https://splunk.example:8088/services/collector/event");
        assert_eq!(out.header("authorization"), Some("Splunk hec"));
        assert_eq!(out.body["sourcetype"], "symbiote:alert");
        assert_eq!(out.body["event"]["ipAddress"], "203.0.113.8");
    }

    #[test]
    fn enrichment_requests_stay_on_the_vendor_host() {
        let vt = enrich_request("virustotal", "k", "203.0.113.8").map(|l| l.url).unwrap_or_default();
        assert_eq!(url::Url::parse(&vt).ok().and_then(|u| u.host_str().map(str::to_string)).as_deref(), Some("www.virustotal.com"));
        let abuse = enrich_request("abuseipdb", "k", "203.0.113.8/../x").map(|l| l.url).unwrap_or_default();
        assert_eq!(url::Url::parse(&abuse).ok().and_then(|u| u.host_str().map(str::to_string)).as_deref(), Some("api.abuseipdb.com"));
        let summary = summarize_enrich("abuseipdb", &json!({"data": {"abuseConfidenceScore": 12, "totalReports": 3, "countryCode": "US"}}));
        assert_eq!(summary["confidence"], 12);
    }

    #[test]
    fn generic_webhook_wraps_the_alert_and_names_the_event() {
        let out = build_delivery(&hook("webhook", "https://soar.example/hook", Some("tok"), json!({})), "alert.created", &alert(), NOW);
        assert_eq!(out.body["event"], "alert.created");
        assert_eq!(out.body["data"]["id"], "a1");
        assert_eq!(out.header("authorization"), Some("Bearer tok"));
        assert_eq!(out.header("x-symbiote-event"), Some("alert.created"));
    }

    #[test]
    fn hmac_matches_rfc_4231() {
        let key = [0x0bu8; 20];
        assert_eq!(hex::encode(hmac_sha256(&key, b"Hi There")), "b0344c61d8db38535ca8afceaf0bf12b881dc200c9833da726e9376c2e32cff7");
        assert_eq!(hex::encode(hmac_sha256(b"Jefe", b"what do ya want for nothing?")), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843");
        let long = [0xaau8; 131];
        assert_eq!(
            hex::encode(hmac_sha256(&long, b"Test Using Larger Than Block-Size Key - Hash Key First")),
            "60e431591ee0b67f0d8a26aacbf5b77f8e0bc6213728c5140546040f0ee37f54"
        );
        assert!(signature("k", 1, "{}").starts_with("sha256="));
    }

    #[test]
    fn join_url_keeps_full_paths() {
        assert_eq!(join_url("https://x.atlassian.net/rest/api/2/issue", "/rest/api/2/issue"), "https://x.atlassian.net/rest/api/2/issue");
        assert_eq!(join_url("https://splunk:8088/", "/services/collector/event"), "https://splunk:8088/services/collector/event");
    }
}
