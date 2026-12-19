use std::collections::HashMap;
use std::io::Read;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use symbiote_intel::feeds::{self as parse, feed_kind, CsvSpec, Parsed};
use symbiote_intel::ioc::{IocEntry, IocIndex};
use symbiote_store::{FeedRow, FeedRun, NewIoc};

use super::hub;
use crate::state::AppState;

const DEFAULT_MAX_BYTES: usize = 32 * 1024 * 1024;
const HARD_MAX_BYTES: usize = 128 * 1024 * 1024;
const MAX_INDEX: i64 = 1_500_000;
const MAX_PAGES: usize = 50;

pub async fn reload_iocs(state: &AppState) {
    let feeds = state.store.list_feeds().await.unwrap_or_default();
    let block: HashMap<String, bool> = feeds.iter().map(|f| (f.id.clone(), f.action == "block")).collect();
    let rows = match state.store.active_iocs(MAX_INDEX).await {
        Ok(rows) => rows,
        Err(err) => {
            tracing::warn!("detections: load indicators: {err}");
            return;
        }
    };
    let entries: Vec<IocEntry> = rows
        .into_iter()
        .map(|r| IocEntry { block: block.get(&r.feed_id).copied().unwrap_or(false), id: r.id, kind: r.kind, value: r.value, feed_id: r.feed_id, source: r.source, confidence: r.confidence, tags: r.tags })
        .collect();
    let count = entries.len();
    let index = IocIndex::build(entries);
    let h = hub(state);
    if let Ok(mut guard) = h.iocs.write() {
        *guard = Arc::new(index);
    }
    if let Ok(mut at) = h.ioc_loaded_at.lock() {
        *at = Some(chrono::Utc::now().to_rfc3339());
    }
    tracing::info!("detections: {count} indicators loaded");
}

pub struct Fetched {
    pub status: u16,
    pub body: Vec<u8>,
    pub etag: Option<String>,
    pub last_modified: Option<String>,
    pub headers: reqwest::header::HeaderMap,
}

pub struct Request<'a> {
    pub url: String,
    pub post: Option<Value>,
    pub headers: Vec<(String, String)>,
    pub conditional: bool,
    pub feed: &'a FeedRow,
}

fn max_bytes(feed: &FeedRow) -> usize {
    feed.config.get("maxBytes").and_then(Value::as_u64).map(|n| n as usize).unwrap_or(DEFAULT_MAX_BYTES).clamp(1024, HARD_MAX_BYTES)
}

pub async fn fetch(req: Request<'_>) -> Result<Fetched, String> {
    let mut url = url::Url::parse(req.url.trim()).map_err(|_| "feed URL is not valid".to_string())?;
    let cap = max_bytes(req.feed);
    for _ in 0..4 {
        if !matches!(url.scheme(), "http" | "https") {
            return Err("feed URL must use http or https".into());
        }
        let pinned = crate::integrations::resolve_target(&url, req.feed.allow_private).await?;
        let mut builder = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(90))
            .connect_timeout(Duration::from_secs(8))
            .user_agent(concat!("symbiote-intel/", env!("CARGO_PKG_VERSION")));
        if let (Some(addr), Some(host)) = (pinned, url.host_str()) {
            if host.parse::<IpAddr>().is_err() {
                builder = builder.resolve(host, addr);
            }
        }
        let client = builder.build().map_err(|e| e.to_string())?;
        let mut request = match &req.post {
            Some(body) => client.post(url.clone()).json(body),
            None => client.get(url.clone()),
        };
        for (k, v) in &req.headers {
            request = request.header(k.as_str(), v.as_str());
        }
        if req.conditional {
            if let Some(etag) = &req.feed.etag {
                request = request.header("if-none-match", etag.as_str());
            }
            if let Some(lm) = &req.feed.last_modified {
                request = request.header("if-modified-since", lm.as_str());
            }
        }
        let mut response = request.send().await.map_err(|e| if e.is_timeout() { "request timed out".to_string() } else if e.is_connect() { "connection failed".to_string() } else { "request failed".to_string() })?;
        let status = response.status();
        if status.is_redirection() && status.as_u16() != 304 {
            let location = response.headers().get("location").and_then(|v| v.to_str().ok()).ok_or("redirect without a location")?;
            url = url.join(location).map_err(|_| "bad redirect location".to_string())?;
            continue;
        }
        if response.content_length().is_some_and(|n| n as usize > cap) {
            return Err(format!("feed is larger than the {} MiB cap", cap / (1024 * 1024)));
        }
        let headers = response.headers().clone();
        let header = |name: &str| headers.get(name).and_then(|v| v.to_str().ok()).map(str::to_string);
        let (etag, last_modified) = (header("etag"), header("last-modified"));
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(|_| "download interrupted".to_string())? {
            body.extend_from_slice(&chunk);
            if body.len() > cap {
                return Err(format!("feed is larger than the {} MiB cap", cap / (1024 * 1024)));
            }
        }
        if body.starts_with(&[0x1f, 0x8b]) {
            let mut out = Vec::new();
            flate2::read::GzDecoder::new(&body[..]).take(cap as u64 + 1).read_to_end(&mut out).map_err(|_| "could not decompress gzip feed".to_string())?;
            if out.len() > cap {
                return Err("decompressed feed exceeds the size cap".into());
            }
            body = out;
        }
        return Ok(Fetched { status: status.as_u16(), body, etag, last_modified, headers });
    }
    Err("too many redirects".into())
}

async fn verify_sha(feed: &FeedRow, body: &[u8]) -> Result<(), String> {
    let got = hex::encode(Sha256::digest(body));
    let expected = if let Some(pinned) = feed.config.get("sha256").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        Some(pinned.trim().to_ascii_lowercase())
    } else if let Some(url) = feed.config.get("sha256Url").and_then(Value::as_str).filter(|s| !s.is_empty()) {
        let digest = fetch(Request { url: url.to_string(), post: None, headers: Vec::new(), conditional: false, feed }).await?;
        let text = String::from_utf8_lossy(&digest.body).to_string();
        text.split_whitespace().find(|t| t.len() == 64 && t.bytes().all(|b| b.is_ascii_hexdigit())).map(str::to_ascii_lowercase)
    } else {
        None
    };
    match expected {
        Some(e) if e != got => Err(format!("sha256 mismatch: expected {e}, got {got}")),
        _ => Ok(()),
    }
}

fn auth_headers(feed: &FeedRow, secret: Option<&str>) -> Vec<(String, String)> {
    let Some(secret) = secret.filter(|s| !s.is_empty()) else { return Vec::new() };
    match feed.kind.as_str() {
        "threatfox" => vec![("Auth-Key".into(), secret.into())],
        "otx" => vec![("X-OTX-API-KEY".into(), secret.into())],
        "misp" => vec![("Authorization".into(), secret.into())],
        _ => {
            if let Some((user, pass)) = secret.split_once(':').filter(|_| feed.kind == "taxii") {
                use base64::Engine as _;
                vec![("Authorization".into(), format!("Basic {}", base64::engine::general_purpose::STANDARD.encode(format!("{user}:{pass}"))))]
            } else {
                vec![("Authorization".into(), format!("Bearer {secret}"))]
            }
        }
    }
}

fn to_store(p: Parsed, source: &str, default_expiry_days: Option<i64>) -> Vec<NewIoc> {
    let fallback = default_expiry_days.map(|d| (chrono::Utc::now() + chrono::Duration::days(d)).to_rfc3339());
    p.iocs
        .into_iter()
        .map(|i| NewIoc { kind: i.kind, value: i.value, source: source.to_string(), confidence: i.confidence, tags: i.tags, description: i.description, first_seen: i.first_seen, expires_at: i.expires_at.or_else(|| fallback.clone()) })
        .collect()
}

fn json_body(f: &Fetched) -> Result<Value, String> {
    serde_json::from_slice(&f.body).map_err(|_| format!("expected JSON but got {} bytes of something else (HTTP {})", f.body.len(), f.status))
}

fn check_status(f: &Fetched) -> Result<(), String> {
    match f.status {
        200..=299 => Ok(()),
        401 | 403 => Err(format!("HTTP {}: the feed rejected the credentials", f.status)),
        s => Err(format!("HTTP {s}")),
    }
}

pub struct RunOutcome {
    pub status: String,
    pub added: usize,
    pub rejected: usize,
    pub pages: usize,
    pub not_modified: bool,
}

pub async fn run_feed(state: &AppState, id: &str) -> Result<RunOutcome, String> {
    let feed = state.store.get_feed(id).await.map_err(|e| e.to_string())?.ok_or("feed not found")?;
    if feed.kind == "manual" {
        return Err("the manual feed has nothing to download".into());
    }
    {
        let h = hub(state);
        let mut running = h.running.lock().map_err(|_| "lock")?;
        if !running.insert(id.to_string()) {
            return Err("this feed is already refreshing".into());
        }
    }
    let _ = state.store.set_feed_status(id, "running").await;
    let started = chrono::Utc::now();
    let result = run_inner(state, &feed, started).await;
    if let Ok(mut running) = hub(state).running.lock() {
        running.remove(id);
    }
    let run = match &result {
        Ok((outcome, run)) => FeedRun { status: outcome.status.clone(), ok: true, error: None, ..run.clone() },
        Err(err) => FeedRun { status: "error".into(), ok: false, error: Some(err.clone()), ..FeedRun::default() },
    };
    let _ = state.store.finish_feed_run(id, &run).await;
    match result {
        Ok((outcome, _)) => {
            if outcome.added > 0 || !outcome.not_modified {
                reload_iocs(state).await;
                super::changed(state).await;
            }
            Ok(outcome)
        }
        Err(err) => {
            tracing::warn!("intel feed {}: {err}", feed.name);
            Err(err)
        }
    }
}

async fn run_inner(state: &AppState, feed: &FeedRow, started: chrono::DateTime<chrono::Utc>) -> Result<(RunOutcome, FeedRun), String> {
    let secret = state.store.feed_secret(feed);
    let kind = feed_kind(&feed.kind).ok_or("unknown feed type")?;
    if kind.needs_key && secret.as_deref().is_none_or(str::is_empty) {
        return Err(format!("{} needs an API key ({})", kind.label, kind.key_label));
    }
    let url = if feed.url.trim().is_empty() { kind.default_url.to_string() } else { feed.url.trim().to_string() };
    if url.is_empty() {
        return Err("feed URL is required".into());
    }
    let headers = auth_headers(feed, secret.as_deref());
    let source = feed.name.clone();
    let stamp = started.to_rfc3339();
    let mut run = FeedRun::default();
    let mut outcome = RunOutcome { status: "ok".into(), added: 0, rejected: 0, pages: 1, not_modified: false };
    let retain = feed.config.get("retainDays").and_then(Value::as_i64).filter(|d| *d > 0).map(|d| d.min(3650));
    match feed.kind.as_str() {
        "feodo" | "urlhaus" | "csv" | "txt" => {
            let f = fetch(Request { url, post: None, headers, conditional: true, feed }).await?;
            run.fetched_bytes = f.body.len() as i64;
            if f.status == 304 {
                outcome.status = "not_modified".into();
                outcome.not_modified = true;
                run.etag = feed.etag.clone();
                run.last_modified = feed.last_modified.clone();
                return Ok((outcome, run));
            }
            check_status(&f)?;
            verify_sha(feed, &f.body).await?;
            let text = String::from_utf8_lossy(&f.body);
            let parsed = match feed.kind.as_str() {
                "feodo" => parse::parse_lines(&text, "ip", "feodo", 90),
                "urlhaus" => parse::parse_urlhaus(&text),
                "csv" => parse::parse_csv(&text, &CsvSpec::from_config(&feed.config), &feed.name),
                _ => {
                    let k = feed.config.get("iocKind").and_then(Value::as_str).unwrap_or("auto");
                    let conf = feed.config.get("confidence").and_then(Value::as_i64).unwrap_or(70);
                    parse::parse_lines(&text, k, &feed.name, conf)
                }
            };
            if parsed.iocs.is_empty() && !text.trim().is_empty() && parsed.rejected > 0 {
                return Err(format!("no indicators recognised ({} lines rejected); check the feed type and column settings", parsed.rejected));
            }
            outcome.rejected = parsed.rejected;
            let iocs = to_store(parsed, &source, retain);
            outcome.added = iocs.len();
            state.store.upsert_iocs(&feed.id, &iocs, Some(&stamp)).await.map_err(|e| e.to_string())?;
            run.etag = f.etag;
            run.last_modified = f.last_modified;
        }
        "threatfox" => {
            let days = feed.config.get("days").and_then(Value::as_i64).unwrap_or(1).clamp(1, 7);
            let f = fetch(Request { url, post: Some(json!({"query": "get_iocs", "days": days})), headers, conditional: false, feed }).await?;
            run.fetched_bytes = f.body.len() as i64;
            check_status(&f)?;
            let parsed = parse::parse_threatfox(&json_body(&f)?)?;
            outcome.rejected = parsed.rejected;
            let iocs = to_store(parsed, &source, Some(retain.unwrap_or(30)));
            outcome.added = iocs.len();
            state.store.upsert_iocs(&feed.id, &iocs, None).await.map_err(|e| e.to_string())?;
        }
        "otx" => {
            let since = feed.cursor.clone().unwrap_or_else(|| (started - chrono::Duration::days(feed.config.get("initialDays").and_then(Value::as_i64).unwrap_or(30).clamp(1, 365))).to_rfc3339());
            let mut next = Some(format!("{url}{}modified_since={}&limit=50", if url.contains('?') { "&" } else { "?" }, urlencode(&since)));
            outcome.pages = 0;
            while let Some(page) = next.take() {
                outcome.pages += 1;
                let f = fetch(Request { url: page, post: None, headers: headers.clone(), conditional: false, feed }).await?;
                run.fetched_bytes += f.body.len() as i64;
                check_status(&f)?;
                let parsed = parse::parse_otx(&json_body(&f)?);
                next = parsed.next.clone().filter(|_| outcome.pages < MAX_PAGES);
                outcome.rejected += parsed.rejected;
                let iocs = to_store(parsed, &source, Some(retain.unwrap_or(90)));
                outcome.added += iocs.len();
                state.store.upsert_iocs(&feed.id, &iocs, None).await.map_err(|e| e.to_string())?;
            }
            run.cursor = Some(stamp.clone());
        }
        "misp" => {
            let endpoint = if url.trim_end_matches('/').ends_with("/attributes/restSearch") { url.clone() } else { format!("{}/attributes/restSearch", url.trim_end_matches('/')) };
            let since = feed.cursor.clone().and_then(|c| c.parse::<i64>().ok()).unwrap_or_else(|| (started - chrono::Duration::days(feed.config.get("initialDays").and_then(Value::as_i64).unwrap_or(30).clamp(1, 365))).timestamp());
            let limit = 5000;
            let mut headers = headers.clone();
            headers.push(("Accept".into(), "application/json".into()));
            outcome.pages = 0;
            for page in 1..=MAX_PAGES {
                outcome.pages = page;
                let body = json!({"returnFormat": "json", "to_ids": true, "timestamp": since, "limit": limit, "page": page, "includeEventTags": false});
                let f = fetch(Request { url: endpoint.clone(), post: Some(body), headers: headers.clone(), conditional: false, feed }).await?;
                run.fetched_bytes += f.body.len() as i64;
                check_status(&f)?;
                let value = json_body(&f)?;
                let raw_count = value.pointer("/response/Attribute").and_then(Value::as_array).map(Vec::len).unwrap_or(0);
                let parsed = parse::parse_misp(&value);
                outcome.rejected += parsed.rejected;
                let iocs = to_store(parsed, &source, Some(retain.unwrap_or(90)));
                outcome.added += iocs.len();
                state.store.upsert_iocs(&feed.id, &iocs, None).await.map_err(|e| e.to_string())?;
                if raw_count < limit {
                    break;
                }
            }
            run.cursor = Some(started.timestamp().to_string());
        }
        "taxii" => {
            let collection = feed.config.get("collection").and_then(Value::as_str).filter(|c| !c.trim().is_empty()).ok_or("choose a TAXII collection")?;
            let base = format!("{}/collections/{}/objects/", url.trim_end_matches('/'), urlencode(collection.trim()));
            let mut headers = headers.clone();
            headers.push(("Accept".into(), "application/taxii+json;version=2.1".into()));
            let added_after = feed.cursor.clone();
            let mut next: Option<String> = None;
            let mut last_added = None;
            outcome.pages = 0;
            loop {
                outcome.pages += 1;
                let mut q = vec![format!("limit={}", feed.config.get("pageSize").and_then(Value::as_u64).unwrap_or(500).clamp(1, 10_000))];
                if let Some(a) = &added_after {
                    q.push(format!("added_after={}", urlencode(a)));
                }
                if let Some(n) = &next {
                    q.push(format!("next={}", urlencode(n)));
                }
                let f = fetch(Request { url: format!("{base}?{}", q.join("&")), post: None, headers: headers.clone(), conditional: false, feed }).await?;
                run.fetched_bytes += f.body.len() as i64;
                if f.status == 204 {
                    break;
                }
                check_status(&f)?;
                if let Some(h) = f.headers.get("x-taxii-date-added-last").and_then(|v| v.to_str().ok()) {
                    last_added = Some(h.to_string());
                }
                let parsed = parse::parse_taxii_envelope(&json_body(&f)?, &feed.name);
                let more = parsed.next.clone();
                outcome.rejected += parsed.rejected;
                let iocs = to_store(parsed, &source, Some(retain.unwrap_or(90)));
                outcome.added += iocs.len();
                state.store.upsert_iocs(&feed.id, &iocs, None).await.map_err(|e| e.to_string())?;
                match more {
                    Some(n) if outcome.pages < MAX_PAGES => next = Some(n),
                    _ => break,
                }
            }
            run.cursor = last_added.or_else(|| feed.cursor.clone());
        }
        other => return Err(format!("unsupported feed type {other}")),
    }
    Ok((outcome, run))
}

pub fn urlencode(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.~".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

pub async fn taxii_collections(url: &str, secret: Option<&str>, allow_private: bool) -> Result<Value, String> {
    let feed = FeedRow {
        id: String::new(),
        kind: "taxii".into(),
        name: "probe".into(),
        url: url.into(),
        enabled: true,
        action: "alert".into(),
        interval_secs: 0,
        config: json!({"maxBytes": 4 * 1024 * 1024}),
        secret: None,
        has_secret: false,
        allow_private,
        etag: None,
        last_modified: None,
        cursor: None,
        status: String::new(),
        last_run_at: None,
        last_ok_at: None,
        last_error: None,
        ioc_count: 0,
        fetched_bytes: 0,
        created_at: String::new(),
        updated_at: String::new(),
    };
    let mut headers = auth_headers(&feed, secret);
    headers.push(("Accept".into(), "application/taxii+json;version=2.1".into()));
    let f = fetch(Request { url: format!("{}/collections/", url.trim_end_matches('/')), post: None, headers, conditional: false, feed: &feed }).await?;
    check_status(&f)?;
    let body = json_body(&f)?;
    let list: Vec<Value> = body
        .get("collections")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .map(|c| json!({"id": c.get("id"), "title": c.get("title"), "description": c.get("description"), "canRead": c.get("can_read")}))
        .collect();
    Ok(json!(list))
}

pub fn spawn_scheduler(state: &AppState) {
    crate::jobs::every(state, "intel-feeds", Duration::from_secs(30), Duration::from_secs(20), |state| async move {
        let feeds = state.store.list_feeds().await?;
        let now = chrono::Utc::now();
        for feed in feeds.into_iter().filter(|f| f.enabled && f.kind != "manual" && f.interval_secs > 0) {
            let due = match feed.last_run_at.as_deref().and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok()) {
                Some(last) => (now - last.with_timezone(&chrono::Utc)).num_seconds() >= feed.interval_secs.max(60),
                None => true,
            };
            if due {
                let worker = state.clone();
                let id = feed.id.clone();
                tokio::spawn(async move {
                    let _ = run_feed(&worker, &id).await;
                });
            }
        }
        let hour = now.format("%Y%m%d%H").to_string();
        let key = "detections.purged";
        if state.store.setting(key).await.ok().flatten().as_deref() != Some(hour.as_str()) {
            let _ = state.store.set_setting(key, &hour).await;
            let cutoff = (now - chrono::Duration::days(7)).to_rfc3339();
            if let Ok(n) = state.store.purge_expired_iocs(&cutoff).await {
                if n > 0 {
                    reload_iocs(&state).await;
                }
            }
        }
        Ok(())
    });
}
