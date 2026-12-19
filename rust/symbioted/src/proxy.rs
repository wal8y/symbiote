use std::net::{IpAddr, SocketAddr};

use axum::body::Body;
use axum::extract::{ConnectInfo, State};
use axum::http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use chrono::Timelike;
use http_body_util::{BodyExt, Limited};
use sha2::{Digest, Sha256};
use std::sync::LazyLock;

use symbiote_core::{decoy, dissect, TrapKind, inspect, DissectInput, Dissection, Hit, InspectInput, Location, RateDecision, Severity};
use symbiote_intel::{ranges::parse_cidr, ranges::to_u128, IpInfo};
use symbiote_store::{IpPolicy, NewEvent};
use tracing::warn;

use crate::state::AppState;

#[derive(Clone, Copy, PartialEq, Eq)]
enum Capture {
    All,
    Flagged,
    Off,
}

static CAPTURE: LazyLock<Capture> = LazyLock::new(|| {
    match std::env::var("SYMBIOTE_REQUEST_CAPTURE").unwrap_or_default().trim().to_ascii_lowercase().as_str() {
        "off" | "none" | "0" | "false" => Capture::Off,
        "flagged" => Capture::Flagged,
        _ => Capture::All,
    }
});

pub fn proxy_router(state: AppState) -> Router {
    Router::new()
        .route("/health", get(health))
        .fallback(proxy_request)
        .layer(axum::middleware::from_fn_with_state(state.clone(), crate::behavior::proxy_observe))
        .with_state(state)
}

pub async fn spawn_proxy(state: AppState) -> anyhow::Result<SocketAddr> {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
    let addr = listener.local_addr()?;
    tokio::spawn(async move {
        let _ = axum::serve(
            listener,
            proxy_router(state).into_make_service_with_connect_info::<SocketAddr>(),
        )
        .await;
    });
    Ok(addr)
}

async fn health(State(state): State<AppState>) -> impl IntoResponse {
    let upstream = state
        .store
        .proxied_service()
        .await
        .ok()
        .flatten()
        .map(|service| service.name);
    axum::Json(serde_json::json!({
        "status": "OK",
        "service": "symbiote-proxy",
        "upstream": upstream,
    }))
}

async fn proxy_request(
    State(state): State<AppState>,
    ConnectInfo(addr): ConnectInfo<SocketAddr>,
    req: axum::extract::Request,
) -> Response {
    let production = state.config.production;
    let method = req.method().clone();
    let path = req.uri().path().to_string();
    let query = req.uri().query().unwrap_or("").to_string();
    if path.starts_with("//") || path.contains('\\') {
        return with_security(json_status(StatusCode::BAD_REQUEST, "path rejected"), production);
    }
    let headers = req.headers().clone();
    let ip = client_ip(&headers, addr, state.config.trust_proxy);
    let user_agent = header_str(&headers, "user-agent").unwrap_or_default();
    let limit = state.config.body_limit_bytes;
    if content_length(&headers).is_some_and(|len| len > limit) {
        return with_security(json_status(StatusCode::PAYLOAD_TOO_LARGE, "body too large"), production);
    }
    let body = match Limited::new(req.into_body(), limit).collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(_) => {
            return with_security(json_status(StatusCode::PAYLOAD_TOO_LARGE, "body too large"), production);
        }
    };

    match state.limiter.check(&ip) {
        RateDecision::Allow => {}
        RateDecision::Deny { retry_after_secs } => {
            record(
                &state,
                &method,
                &path,
                &query,
                &ip,
                &user_agent,
                &body,
                Some(429),
                Some("rate_limit"),
                100,
                true,
                false,
                "block",
                None,
            )
            .await;
            let mut response = json_status(StatusCode::TOO_MANY_REQUESTS, "rate limit exceeded");
            if let Ok(value) = HeaderValue::from_str(&retry_after_secs.to_string()) {
                response.headers_mut().insert("retry-after", value);
            }
            return with_security(response, state.config.production);
        }
    }

    if let Ok(addr_ip) = ip.parse::<IpAddr>() {
        let info = state.intel.lookup(addr_ip);
        let service_name = state.store.proxied_service().await.ok().flatten().map(|s| s.name);
        let policy = state.store.ip_policy(service_name.as_deref().unwrap_or("*")).await.unwrap_or_default();
        let banned = state.shield.crowdsec_ban(addr_ip).is_some();
        if let Some(rule) = origin_block(&policy, &info, addr_ip, banned) {
            record(&state, &method, &path, &query, &ip, &user_agent, &body, Some(403), Some(rule), 100, true, false, "block", None).await;
            let mut response = json_status(StatusCode::FORBIDDEN, &format!("blocked by {rule}"));
            response.headers_mut().insert("x-symbiote", HeaderValue::from_static("blocked"));
            return with_security(response, production);
        }
    }

    let multipart = header_str(&headers, "content-type").is_some_and(|value| value.trim_start().to_ascii_lowercase().starts_with("multipart/"));
    let head = &body[..body.len().min(65_536)];
    let sample = match std::str::from_utf8(head) {
        _ if multipart => String::new(),
        Ok(text) => text.to_string(),
        Err(err) if err.error_len().is_none() => String::from_utf8_lossy(&head[..err.valid_up_to()]).into_owned(),
        Err(_) => String::new(),
    };
    let mut outcome = inspect(&InspectInput {
        path: &path,
        query: &query,
        body: &sample,
        user_agent: &user_agent,
        ai_prefixes: &state.config.ai_route_prefixes,
        block_threshold: state.config.block_threshold,
    });
    let header_pairs: Vec<(String, String)> = headers
        .iter()
        .map(|(name, value)| (name.as_str().to_string(), String::from_utf8_lossy(value.as_bytes()).into_owned()))
        .collect();
    let honeypot = state.shield.honeypot();
    let honey_tokens = honeypot.tokens();
    let crs = state.shield.crs();
    let mut dissection = dissect(&DissectInput {
        method: method.as_str(),
        path: &path,
        query: &query,
        headers: &header_pairs,
        body: &body,
        crs: crs.as_deref(),
        honey_tokens: &honey_tokens,
    });
    let trap = honeypot.trap_for(&path).cloned();
    let arcade = trap.as_ref().is_some_and(|t| t.kind == TrapKind::Arcade);
    if let Some(trap) = &trap {
        let rule = if arcade { crate::arcade::RULE } else { "honeypot" };
        if let Some(part) = dissection.parts.iter_mut().find(|part| part.location == Location::Path) {
            part.hits.push(Hit {
                rule: rule.into(),
                severity: if arcade { Severity::High } else { Severity::Critical },
                title: if arcade { "Played the fake admin-unlock arcade".to_string() } else { format!("Touched a honeypot trap: {}", trap.kind.label()) },
                matched: trap.path.clone(),
                in_name: false,
            });
        }
        dissection.hit_count += 1;
        if !dissection.rules.iter().any(|r| r == rule) {
            dissection.rules.insert(0, rule.into());
        }
    }
    let bait_used = dissection.rules.iter().any(|rule| rule == "honeytoken");
    let mut analysis = dissection.merge_into(&outcome.analysis);
    let hour = chrono::Utc::now().hour();
    let extra = state.profiles.check_and_remember(&ip, hour, &ip);
    if !extra.is_empty() {
        let mut findings = analysis.findings;
        findings.extend(extra);
        analysis = symbiote_core::score(findings);
    }
    outcome.blocked = analysis.risk_score >= state.config.block_threshold && analysis.flagged;
    outcome.rule = analysis
        .findings
        .iter()
        .max_by_key(|finding| finding.severity.weight())
        .map(|finding| finding.kind.clone());
    outcome.analysis = analysis;
    let detail = Some(&dissection);

    if ((trap.is_some() && !arcade) || bait_used) && honeypot.auto_deny && !protected_ip(&ip) && !allowlisted(&state, &ip).await {
        match state.store.deny_ip(&ip).await {
            Ok(true) => warn!(%ip, rule = if bait_used { "honeytoken" } else { "honeypot" }, "attacker denied"),
            Ok(false) => {}
            Err(err) => warn!(%err, "deny attacker ip"),
        }
    }

    if arcade {
        let visit = crate::arcade::Visit { method: &method, path: &path, query: &query, headers: &headers, body: &body, ip: &ip, user_agent: &user_agent, detail };
        let (response, nonce) = crate::arcade::serve(&state, &honeypot, visit).await;
        let mut response = with_security(response, production);
        if let Some(value) = nonce.as_deref().and_then(crate::arcade::csp) {
            response.headers_mut().insert("content-security-policy", value);
        }
        return response;
    }

    if let Some(trap) = &trap {
        let lure = honeypot.arcade_lure();
        let fake = decoy(trap.kind, method.as_str(), &honeypot.token, lure.as_ref());
        record(&state, &method, &path, &query, &ip, &user_agent, &body, Some(fake.status as i64), Some("honeypot"), 100, true, false, "block", detail).await;
        let mut response = Response::builder()
            .status(fake.status)
            .header("content-type", fake.content_type)
            .body(Body::from(fake.body))
            .unwrap_or_else(|_| json_status(StatusCode::NOT_FOUND, "not found"));
        response.headers_mut().insert("server", HeaderValue::from_static("nginx"));
        return with_security(response, production);
    }

    let forwarded: Vec<String> = if state.config.trust_proxy {
        header_str(&headers, "x-forwarded-for").map(|v| v.split(',').map(|p| p.trim().to_string()).filter(|p| !p.is_empty() && *p != ip).take(8).collect()).unwrap_or_default()
    } else {
        Vec::new()
    };
    let body_text = if multipart { String::from_utf8_lossy(head).into_owned() } else { sample.clone() };
    let mut checked = crate::detections::check_request(
        &state,
        &crate::detections::Seen { ip: &ip, forwarded, method: method.as_str(), path: &path, query: &query, headers: &header_pairs, body: &body, text: &body_text, service: None },
    );
    if let Some(verdict) = checked.block.take() {
        return detection_block(&state, &method, &path, &query, &ip, &user_agent, &body, detail, &verdict).await;
    }

    if outcome.blocked {
        record(
            &state,
            &method,
            &path,
            &query,
            &ip,
            &user_agent,
            &body,
            Some(403),
            outcome.rule.as_deref(),
            outcome.analysis.risk_score as i64,
            true,
            false,
            "block",
            detail,
        )
        .await;
        let mut response = json_status(
            StatusCode::FORBIDDEN,
            &format!("blocked by {}", outcome.rule.unwrap_or_else(|| "policy".into())),
        );
        response.headers_mut().insert(
            "x-symbiote",
            HeaderValue::from_static("blocked"),
        );
        return with_security(response, production);
    }

    let service = match state.store.proxied_service().await {
        Ok(Some(service)) => service,
        _ => {
            return with_security(
                json_status(StatusCode::SERVICE_UNAVAILABLE, "no upstream attached"),
                production,
            );
        }
    };

    let upstream = join_upstream(&service.upstream, &path, &query);
    let mut builder = state.http.request(method.clone(), &upstream);
    builder = forward_headers(builder, &headers);
    builder = builder.header("x-forwarded-for", &ip);
    if method != Method::GET && method != Method::HEAD {
        builder = builder.body(body.to_vec());
    }
    match builder.send().await {
        Ok(upstream_response) => {
            let status = upstream_response.status();
            let failure = status.as_u16() >= 500;
            let mut response_headers = HeaderMap::new();
            for (name, value) in upstream_response.headers() {
                if hop(name.as_str()) || name.as_str() == "content-length" {
                    continue;
                }
                response_headers.insert(name.clone(), value.clone());
            }
            let bytes = match upstream_response.bytes().await {
                Ok(bytes) if bytes.len() <= 16 * 1024 * 1024 => bytes,
                Ok(_) => {
                    return with_security(
                        json_status(StatusCode::BAD_GATEWAY, "upstream response too large"),
                        production,
                    );
                }
                Err(err) => {
                    warn!(%err, "upstream body");
                    record(&state, &method, &path, &query, &ip, &user_agent, &body, Some(502), Some("upstream_failure"), 60, false, true, "failure", detail).await;
                    return with_security(
                        json_status(StatusCode::BAD_GATEWAY, "upstream backend unavailable"),
                        production,
                    );
                }
            };
            if let Some(verdict) = crate::detections::check_response(&state, checked.record.take(), &ip, &path, None, status.as_u16()) {
                return detection_block(&state, &method, &path, &query, &ip, &user_agent, &body, detail, &verdict).await;
            }
            record(
                &state,
                &method,
                &path,
                &query,
                &ip,
                &user_agent,
                &body,
                Some(status.as_u16() as i64),
                outcome.rule.as_deref(),
                outcome.analysis.risk_score as i64,
                false,
                failure,
                if failure { "failure" } else { "ok" },
                detail,
            )
            .await;
            let mut response = Response::builder()
                .status(status)
                .body(Body::from(bytes))
                .unwrap_or_else(|_| json_status(StatusCode::BAD_GATEWAY, "upstream backend unavailable"));
            for (name, value) in response_headers.iter() {
                response.headers_mut().insert(name, value.clone());
            }
            with_security(response, state.config.production)
        }
        Err(err) => {
            warn!(%err, "upstream connect");
            record(
                &state,
                &method,
                &path,
                &query,
                &ip,
                &user_agent,
                &body,
                Some(502),
                Some("upstream_failure"),
                60,
                false,
                true,
                "failure",
                detail,
            )
            .await;
            with_security(
                json_status(StatusCode::BAD_GATEWAY, "upstream backend unavailable"),
                production,
            )
        }
    }
}

async fn detection_block(
    state: &AppState,
    method: &Method,
    path: &str,
    query: &str,
    ip: &str,
    user_agent: &str,
    body: &[u8],
    detail: Option<&Dissection>,
    verdict: &crate::detections::Verdict,
) -> Response {
    record(state, method, path, query, ip, user_agent, body, Some(403), Some(&verdict.rule), 100, true, false, "block", detail).await;
    let service = state.store.proxied_service().await.ok().flatten().map(|s| s.name).unwrap_or_else(|| "proxy".into());
    crate::detections::raise(state, &service, verdict).await;
    let mut response = json_status(StatusCode::FORBIDDEN, &format!("blocked by {}", verdict.rule));
    response.headers_mut().insert("x-symbiote", HeaderValue::from_static("blocked"));
    with_security(response, state.config.production)
}

fn forward_headers(mut builder: reqwest::RequestBuilder, headers: &HeaderMap) -> reqwest::RequestBuilder {
    for (name, value) in headers {
        let key = name.as_str();
        if hop(key) || key == "host" || key == "content-length" || key == "cookie" || key == "x-symbiote" {
            continue;
        }
        if let Ok(text) = value.to_str() {
            builder = builder.header(key, text);
        }
    }
    if let Some(cookie) = headers
        .get("cookie")
        .and_then(|value| value.to_str().ok())
        .and_then(strip_auth_cookie)
    {
        builder = builder.header("cookie", cookie);
    }
    builder
}

pub(crate) async fn record(
    state: &AppState,
    method: &Method,
    path: &str,
    query: &str,
    ip: &str,
    user_agent: &str,
    body: &[u8],
    status: Option<i64>,
    rule: Option<&str>,
    risk: i64,
    blocked: bool,
    failure: bool,
    mark: &str,
    detail: Option<&Dissection>,
) {
    let body_hash = if body.is_empty() {
        None
    } else {
        Some(body_hash(body))
    };
    let recorded = state
        .store
        .record_event(
            NewEvent {
                service: state
                    .store
                    .proxied_service()
                    .await
                    .ok()
                    .flatten()
                    .map(|service| service.name)
                    .unwrap_or_else(|| "proxy".into()),
                method: method.to_string(),
                path: path.to_string(),
                query: if query.is_empty() { None } else { Some(query.to_string()) },
                status,
                src_ip: Some(ip.to_string()),
                user_agent: Some(user_agent.to_string()),
                body_hash,
                rule: rule.map(str::to_string),
                risk_score: risk,
                blocked,
                failure,
                mark: mark.to_string(),
                occurred_at: None,
            },
            state.config.alert_threshold as i64,
        )
        .await;
    match recorded {
        Ok(row) => {
            let flagged = blocked || risk > 0;
            let keep = match *CAPTURE {
                Capture::All => true,
                Capture::Flagged => flagged,
                Capture::Off => false,
            };
            if let (true, Some(detail)) = (keep, detail) {
                match serde_json::to_string(detail) {
                    Ok(json) => {
                        if let Err(err) = state.store.save_request_detail(&row.id, flagged, &json).await {
                            warn!(%err, "save request detail");
                        }
                    }
                    Err(err) => warn!(%err, "serialize request detail"),
                }
            }
        }
        Err(err) => warn!(%err, "record event"),
    }
}

fn body_hash(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    format!("sha256:{}", hex::encode(hasher.finalize()))
}

fn join_upstream(base: &str, path: &str, query: &str) -> String {
    let base = base.trim_end_matches('/');
    if query.is_empty() {
        format!("{base}{path}")
    } else {
        format!("{base}{path}?{query}")
    }
}

pub(crate) async fn allowlisted(state: &AppState, ip: &str) -> bool {
    let Ok(addr) = ip.parse::<IpAddr>() else { return true };
    let x = to_u128(addr);
    let Ok(policy) = state.store.ip_policy("*").await else { return true };
    policy.allow.iter().filter_map(|c| parse_cidr(c)).any(|(start, end)| (start..=end).contains(&x))
}

pub(crate) fn protected_ip(ip: &str) -> bool {
    ip.parse::<IpAddr>().map(|ip| ip.is_loopback() || ip.is_unspecified()).unwrap_or(true)
}

pub(crate) fn origin_block(policy: &IpPolicy, info: &IpInfo, ip: IpAddr, banned: bool) -> Option<&'static str> {
    let x = to_u128(ip);
    if policy.deny.iter().filter_map(|c| parse_cidr(c)).any(|(start, end)| (start..=end).contains(&x)) {
        return Some("denied_ip");
    }
    if policy.allow.iter().filter_map(|c| parse_cidr(c)).any(|(start, end)| (start..=end).contains(&x)) {
        return None;
    }
    if banned {
        return Some("crowdsec_ban");
    }
    if policy.block_tor && info.tor {
        Some("tor_exit")
    } else if policy.block_listed && info.listed {
        Some("spamhaus_drop")
    } else if policy.block_datacenter && info.datacenter.is_some() {
        Some("datacenter_ip")
    } else {
        None
    }
}

fn client_ip(headers: &HeaderMap, addr: SocketAddr, trust: bool) -> String {
    if trust {
        if let Some(value) = header_str(headers, "x-forwarded-for") {
            if let Some(first) = value.split(',').next() {
                let first = first.trim();
                if !first.is_empty() {
                    return first.to_string();
                }
            }
        }
    }
    addr.ip().to_string()
}

fn header_str<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers.get(name).and_then(|value| value.to_str().ok())
}

fn content_length(headers: &HeaderMap) -> Option<usize> {
    header_str(headers, "content-length")?.parse().ok()
}

fn hop(name: &str) -> bool {
    matches!(
        name,
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailers"
            | "transfer-encoding"
            | "upgrade"
    )
}

fn strip_auth_cookie(value: &str) -> Option<String> {
    let kept: Vec<&str> = value
        .split(';')
        .map(str::trim)
        .filter(|part| !part.is_empty() && !part.starts_with("auth_token="))
        .collect();
    if kept.is_empty() {
        None
    } else {
        Some(kept.join("; "))
    }
}

fn json_status(status: StatusCode, error: &str) -> Response {
    (
        status,
        [("content-type", "application/json")],
        serde_json::json!({"error": error}).to_string(),
    )
        .into_response()
}

fn with_security(mut response: Response, production: bool) -> Response {
    for (name, value) in symbiote_core::security_headers(production) {
        if let (Ok(name), Ok(value)) = (
            HeaderName::try_from(name),
            HeaderValue::from_str(&value),
        ) {
            response.headers_mut().insert(name, value);
        }
    }
    response
}

#[cfg(test)]
mod origin_tests {
    use super::*;

    #[test]
    fn blocks_by_kind_and_respects_the_allowlist() {
        let ip: IpAddr = "3.4.5.6".parse().unwrap();
        let dc = IpInfo { datacenter: Some("AWS".into()), ..IpInfo::default() };
        let mut policy = IpPolicy { block_datacenter: true, ..IpPolicy::default() };
        assert_eq!(origin_block(&policy, &dc, ip, false), Some("datacenter_ip"));
        policy.allow = vec!["3.4.0.0/16".into()];
        assert_eq!(origin_block(&policy, &dc, ip, false), None);
        let tor = IpInfo { tor: true, ..IpInfo::default() };
        let denied = IpPolicy { deny: vec!["203.0.113.0/24".into()], allow: vec!["203.0.113.7".into()], ..IpPolicy::default() };
        assert_eq!(origin_block(&denied, &IpInfo::default(), "203.0.113.9".parse().unwrap(), false), Some("denied_ip"));
        assert_eq!(origin_block(&denied, &IpInfo::default(), "203.0.113.7".parse().unwrap(), false), Some("denied_ip"));
        assert_eq!(origin_block(&denied, &IpInfo::default(), "198.51.100.1".parse().unwrap(), false), None);
        let p2 = IpPolicy { block_tor: true, ..IpPolicy::default() };
        assert_eq!(origin_block(&p2, &tor, ip, false), Some("tor_exit"));
        assert_eq!(origin_block(&IpPolicy::default(), &tor, ip, false), None);
    }
}
