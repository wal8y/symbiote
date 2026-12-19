use std::net::{IpAddr, SocketAddr};
use std::time::Duration;

use axum::extract::State;
use axum::http::{HeaderMap, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::post;
use axum::{Json, Router};
use serde_json::{json, Value};

use crate::api::{ok, ApiError, ApiResult};
use crate::audit::{self, Actor};
use crate::auth::{constant_eq, RequireAdmin};
use crate::destinations::{enrich_request, summarize_enrich};
use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/integrations/enrich", post(enrich))
        .route("/api/integrations/ingest", post(ingest))
}

pub fn blocked_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || o[0] == 0
                || (o[0] == 100 && (o[1] & 0xc0) == 64)
                || (o[0] == 192 && o[1] == 0 && o[2] == 0)
                || (o[0] == 198 && (o[1] & 0xfe) == 18)
                || o[0] >= 240
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return blocked_ip(IpAddr::V4(v4));
            }
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00
                || (s[0] & 0xffc0) == 0xfe80
                || (s[0] & 0xffc0) == 0xfec0
                || (s[0] == 0x64 && s[1] == 0xff9b && blocked_ip(IpAddr::V4(std::net::Ipv4Addr::new((s[6] >> 8) as u8, s[6] as u8, (s[7] >> 8) as u8, s[7] as u8))))
        }
    }
}

pub fn parse_target(raw: &str) -> Result<url::Url, ApiError> {
    let parsed = url::Url::parse(raw.trim()).map_err(|_| ApiError::bad("URL is not valid"))?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(ApiError::bad("URL must use http or https"));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(ApiError::bad("URL needs a host"));
    }
    Ok(parsed)
}

pub async fn resolve_target(url: &url::Url, allow_private: bool) -> Result<Option<SocketAddr>, String> {
    let host = url.host_str().ok_or("URL needs a host")?.trim_start_matches('[').trim_end_matches(']').to_string();
    let port = url.port_or_known_default().unwrap_or(443);
    let addrs: Vec<SocketAddr> = match host.parse::<IpAddr>() {
        Ok(ip) => vec![SocketAddr::new(ip, port)],
        Err(_) => tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host((host.as_str(), port)))
            .await
            .map_err(|_| format!("could not resolve {host}"))?
            .map_err(|_| format!("could not resolve {host}"))?
            .take(16)
            .collect(),
    };
    if addrs.is_empty() {
        return Err(format!("could not resolve {host}"));
    }
    if !allow_private {
        if let Some(bad) = addrs.iter().find(|a| blocked_ip(a.ip())) {
            return Err(format!("blocked: {host} resolves to {} (private, loopback, link-local or metadata address). Turn on \"Allow private network\" for internal receivers.", bad.ip()));
        }
    }
    Ok(addrs.first().copied())
}

fn intel_json(state: &AppState, ip: IpAddr) -> Value {
    let info = state.intel.lookup(ip);
    json!({
        "kind": "intel",
        "ip": info.ip,
        "private": info.private,
        "country": info.country,
        "countryName": info.country_name,
        "city": info.city,
        "asn": info.asn,
        "org": info.org,
        "datacenter": info.datacenter,
        "tor": info.tor,
        "listed": info.listed,
        "verdict": info.verdict,
    })
}

fn valid_domain(text: &str) -> bool {
    text.len() <= 253 && text.contains('.') && text.split('.').all(|l| !l.is_empty() && l.len() <= 63 && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-') && !l.starts_with('-'))
}

async fn enrich(State(state): State<AppState>, RequireAdmin(_): RequireAdmin, body: Option<Json<Value>>) -> ApiResult {
    let body = body.map(|Json(b)| b).unwrap_or(Value::Null);
    let target = body["ip"].as_str().or_else(|| body["domain"].as_str()).or_else(|| body["target"].as_str()).unwrap_or("").trim().to_ascii_lowercase();
    let mut ips: Vec<IpAddr> = Vec::new();
    let mut domain = None;
    if let Ok(ip) = target.parse::<IpAddr>() {
        ips.push(ip);
    } else if valid_domain(&target) {
        domain = Some(target.clone());
        if let Ok(Ok(found)) = tokio::time::timeout(Duration::from_secs(3), tokio::net::lookup_host((target.as_str(), 443))).await {
            for addr in found.take(8) {
                if !ips.contains(&addr.ip()) {
                    ips.push(addr.ip());
                }
            }
        }
        if ips.is_empty() {
            return Err(ApiError::bad(format!("{target} did not resolve")));
        }
    } else {
        return Err(ApiError::bad("A public IP address or domain is required"));
    }
    let mut results: Vec<Value> = ips.iter().map(|ip| {
        let mut v = intel_json(&state, *ip);
        if let Some(d) = &domain {
            v["domain"] = json!(d);
        }
        v
    }).collect();
    let public_ip = ips.iter().copied().find(|ip| !blocked_ip(*ip));
    let hooks = state.store.list_destinations().await?;
    for hook in hooks.iter().filter(|h| h.enabled && h.secret.is_some() && crate::notify::kinds::get(&h.kind).is_some_and(|k| k.enrich)) {
        let Some(ip) = public_ip else {
            results.push(json!({"kind": hook.kind, "error": "Only public addresses are sent to vendors"}));
            continue;
        };
        let Some(lookup) = enrich_request(&hook.kind, hook.secret.as_deref().unwrap_or(""), &ip.to_string()) else { continue };
        let mut request = state.http.get(&lookup.url).timeout(Duration::from_secs(5));
        for (name, value) in &lookup.headers {
            request = request.header(name.as_str(), value.as_str());
        }
        match request.send().await {
            Ok(response) if response.status().is_success() => {
                let payload: Value = response.json().await.unwrap_or(Value::Null);
                results.push(summarize_enrich(&hook.kind, &payload));
            }
            Ok(response) => results.push(json!({"kind": hook.kind, "error": format!("HTTP {}", response.status().as_u16())})),
            Err(err) => results.push(json!({"kind": hook.kind, "error": if err.is_timeout() { "timed out" } else { "request failed" }})),
        }
    }
    Ok(ok(results))
}

fn ingest_key_ok(state: &AppState, headers: &HeaderMap) -> bool {
    let presented = headers.get("x-symbiote-key").and_then(|v| v.to_str().ok());
    match (state.config.ingest_key.as_deref(), presented) {
        (Some(expected), Some(got)) => constant_eq(expected.as_bytes(), got.as_bytes()),
        _ => false,
    }
}

async fn ingest(State(state): State<AppState>, parts: axum::http::request::Parts, body: Option<Json<Value>>) -> Result<Response, ApiError> {
    let headers = &parts.headers;
    let ip = crate::auth::client_ip(&state, &parts);
    let user = crate::auth::resolve(&state, headers, ip).await?;
    let actor = match user {
        Some(u) => {
            u.require(crate::auth::Role::Admin)?;
            Actor::from(&u)
        }
        None if ingest_key_ok(&state, headers) => Actor::named("ingest-key", None),
        None => return Err(ApiError::unauthorized()),
    };
    let body = body.map(|Json(b)| b).unwrap_or(Value::Null);
    let text = |key: &str, max: usize| body[key].as_str().map(str::trim).filter(|s| !s.is_empty()).map(|s| s.chars().take(max).collect::<String>());
    let severity = match text("severity", 16).as_deref().map(str::to_ascii_lowercase).as_deref() {
        Some("critical") => "critical",
        Some("high") => "high",
        Some("low") | Some("info") => "low",
        _ => "medium",
    };
    let title = text("title", 200);
    let description = text("description", 2000);
    if title.is_none() && description.is_none() {
        return Err(ApiError::bad("title or description is required"));
    }
    let ip = text("ip", 64).filter(|ip| ip.parse::<IpAddr>().is_ok());
    let service = text("service", 64).unwrap_or_else(|| "external".into());
    let path = text("path", 512).unwrap_or_else(|| "/ingest".into());
    let mut message = [title.clone(), description.clone()].into_iter().flatten().collect::<Vec<_>>().join(": ");
    if let Some(ip) = &ip {
        message = format!("{message} (ip {ip})");
    }
    let message = crate::redact::redact_str(&message);
    let alert = state.store.open_alert(&service, Some(&path), "external_alert", severity, &message, None, None).await?;
    audit::record(&state, actor, "integration.ingest", Some(("alert", &alert.id)), json!({"severity": severity, "service": service})).await;
    Ok((StatusCode::CREATED, ok(json!({
        "id": alert.id,
        "title": title.unwrap_or_else(|| message.clone()),
        "description": description,
        "severity": severity,
        "service": alert.service,
        "ipAddress": ip,
        "status": alert.status,
        "detectedAt": alert.created_at,
    }))).into_response())
}

pub fn spawn(state: &AppState) {
    crate::notify::spawn(state);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocks_private_and_metadata_addresses() {
        for bad in ["127.0.0.1", "10.1.2.3", "172.16.0.1", "192.168.1.1", "169.254.169.254", "100.64.0.1", "0.0.0.0", "::1", "fd00:ec2::254", "fe80::1", "::ffff:127.0.0.1", "64:ff9b::a9fe:a9fe"] {
            assert!(blocked_ip(bad.parse().unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))), "{bad} should be blocked");
        }
        for good in ["8.8.8.8", "203.0.113.10", "2606:4700:4700::1111"] {
            assert!(!blocked_ip(good.parse().unwrap_or(IpAddr::V4(std::net::Ipv4Addr::LOCALHOST))), "{good} should be allowed");
        }
    }

    #[tokio::test]
    async fn resolve_target_blocks_loopback_unless_allowed() {
        let url = url::Url::parse("http://127.0.0.1:9/hook").unwrap_or_else(|_| unreachable!());
        assert!(resolve_target(&url, false).await.is_err());
        assert!(resolve_target(&url, true).await.is_ok());
        let named = url::Url::parse("http://localhost:9/hook").unwrap_or_else(|_| unreachable!());
        assert!(resolve_target(&named, false).await.is_err());
    }
}
