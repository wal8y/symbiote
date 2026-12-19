use axum::extract::{Path, Query, State};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::Deserialize;
use serde_json::{json, Value};
use symbiote_intel::feeds::FEED_KINDS;
use symbiote_sigma::Source;
use symbiote_store::{FeedSave, IocQuery, SigmaRuleRow};

use super::{feeds, hub, iocs_now, rules, rules_now, sigmahq, Action};
use crate::api::{ok, ok_items, ok_with, ApiError, ApiResult};
use crate::audit::{self, Actor};
use crate::auth::{CurrentUser, RequireAdmin, RequireAnalyst};
use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/detections/summary", get(summary))
        .route("/api/detections/sigma/rules", get(list_rules).post(create_rule))
        .route("/api/detections/sigma/rules/{id}", get(get_rule).put(update_rule).delete(delete_rule))
        .route("/api/detections/sigma/validate", post(validate))
        .route("/api/detections/sigma/test", post(test_rule))
        .route("/api/detections/sigma/fields", get(fields))
        .route("/api/detections/sigma/sigmahq", get(sigmahq_status).post(sigmahq_import).delete(sigmahq_remove))
        .route("/api/detections/intel/feeds", get(list_feeds).post(create_feed))
        .route("/api/detections/intel/feeds/{id}", axum::routing::put(update_feed).delete(delete_feed))
        .route("/api/detections/intel/feeds/{id}/refresh", post(refresh_feed))
        .route("/api/detections/intel/taxii/collections", post(taxii_collections))
        .route("/api/detections/intel/iocs", get(search_iocs).post(add_ioc))
        .route("/api/detections/intel/iocs/{id}/expire", post(expire_ioc))
        .route("/api/detections/intel/lookup", get(lookup))
}

fn rule_view(row: &SigmaRuleRow, with_yaml: bool) -> Value {
    let mut v = json!({
        "id": row.id, "rule": format!("sigma.{}", row.id), "sigmaId": row.sigma_id, "title": row.title, "level": row.level, "status": row.status,
        "origin": row.origin, "logsource": row.logsource, "enabled": row.enabled, "action": row.action, "tags": row.tags, "problem": row.problem,
        "hits": row.hits, "lastHitAt": row.last_hit_at, "updatedAt": row.updated_at,
    });
    if let Some(ext) = super::external_rule(&format!("sigma.{}", row.id)) {
        v["techniques"] = json!(ext.techniques);
        v["tactics"] = json!(ext.tactics);
    }
    if with_yaml {
        v["yaml"] = json!(row.yaml);
    }
    v
}

async fn summary(State(state): State<AppState>, _user: CurrentUser) -> ApiResult {
    let rows = state.store.list_sigma_rules().await?;
    let active = rules_now(&state);
    let index = iocs_now(&state);
    let h = hub(&state);
    let (p50, p99, samples, evaluated) = h.latency.lock().map(|l| {
        let (a, b, n) = l.percentiles();
        (a, b, n, l.evaluated)
    }).unwrap_or_default();
    let by_origin = |o: &str| rows.iter().filter(|r| r.origin == o).count();
    let feeds = state.store.list_feeds().await?;
    Ok(ok(json!({
        "rules": {"total": rows.len(), "active": active.len(), "builtin": by_origin("builtin"), "custom": by_origin("custom"), "sigmahq": by_origin("sigmahq"),
                  "problems": rows.iter().filter(|r| r.problem.is_some()).count(), "hits": rows.iter().map(|r| r.hits).sum::<i64>()},
        "intel": {"indicators": index.len(), "feeds": feeds.len(), "failing": feeds.iter().filter(|f| f.status == "error").count(),
                  "loadedAt": h.ioc_loaded_at.lock().ok().and_then(|g| g.clone())},
        "latency": {"p50Micros": p50, "p99Micros": p99, "samples": samples, "evaluated": evaluated},
        "sigmahq": sigmahq::status(&state),
    })))
}

#[derive(Deserialize)]
struct RuleQuery {
    q: Option<String>,
    origin: Option<String>,
    level: Option<String>,
    enabled: Option<String>,
}

async fn list_rules(State(state): State<AppState>, _user: CurrentUser, Query(q): Query<RuleQuery>) -> ApiResult {
    let needle = q.q.unwrap_or_default().trim().to_lowercase();
    let rows = state.store.list_sigma_rules().await?;
    let items: Vec<Value> = rows
        .iter()
        .filter(|r| q.origin.as_deref().is_none_or(|o| o.is_empty() || o == r.origin))
        .filter(|r| q.level.as_deref().is_none_or(|l| l.is_empty() || l == r.level))
        .filter(|r| match q.enabled.as_deref() {
            Some("true") => r.enabled,
            Some("false") => !r.enabled,
            _ => true,
        })
        .filter(|r| needle.is_empty() || r.title.to_lowercase().contains(&needle) || r.id.to_lowercase().contains(&needle) || r.tags.iter().any(|t| t.to_lowercase().contains(&needle)) || r.logsource.contains(&needle))
        .map(|r| rule_view(r, false))
        .collect();
    let total = items.len() as i64;
    Ok(ok_items(items, total))
}

async fn get_rule(State(state): State<AppState>, _user: CurrentUser, Path(id): Path<String>) -> ApiResult {
    let row = state.store.get_sigma_rule(&id).await?.ok_or_else(|| ApiError::not_found("Rule not found"))?;
    Ok(ok(rule_view(&row, true)))
}

#[derive(Deserialize)]
struct RuleBody {
    yaml: Option<String>,
    enabled: Option<bool>,
    action: Option<String>,
}

fn action_of(text: Option<&str>) -> Result<Option<&str>, ApiError> {
    match text {
        None => Ok(None),
        Some(a) if Action::parse(a).is_some() => Ok(Some(a)),
        Some(_) => Err(ApiError::bad("action must be alert, block or log")),
    }
}

async fn create_rule(State(state): State<AppState>, RequireAnalyst(user): RequireAnalyst, Json(body): Json<RuleBody>) -> ApiResult {
    let yaml = body.yaml.unwrap_or_default();
    let action = action_of(body.action.as_deref())?.unwrap_or("alert");
    let saved = rules::save_custom(&state, &yaml, body.enabled.unwrap_or(true), action, None).await?;
    for row in &saved {
        audit::record(&state, Actor::from(&user), "sigma.rule_create", Some(("sigma_rule", &row.id)), json!({"title": row.title, "action": row.action})).await;
    }
    rules::reload(&state).await;
    super::changed(&state).await;
    Ok(ok(saved.iter().map(|r| rule_view(r, true)).collect::<Vec<_>>()))
}

async fn update_rule(State(state): State<AppState>, RequireAnalyst(user): RequireAnalyst, Path(id): Path<String>, Json(body): Json<RuleBody>) -> ApiResult {
    let row = state.store.get_sigma_rule(&id).await?.ok_or_else(|| ApiError::not_found("Rule not found"))?;
    let action = action_of(body.action.as_deref())?;
    let saved = match body.yaml.as_deref().filter(|y| y.trim() != row.yaml.trim()) {
        Some(yaml) => {
            if row.origin != "custom" {
                return Err(ApiError::bad("Built-in and SigmaHQ rules are read-only. Duplicate the rule to customise it.").with_code("read_only"));
            }
            let mut list = rules::save_custom(&state, yaml, body.enabled.unwrap_or(row.enabled), action.unwrap_or(&row.action), Some(&row)).await?;
            list.remove(0)
        }
        None => state.store.set_sigma_rule_state(&id, body.enabled, action).await?,
    };
    audit::record(&state, Actor::from(&user), "sigma.rule_update", Some(("sigma_rule", &id)), json!({"enabled": saved.enabled, "action": saved.action, "yamlChanged": body.yaml.is_some()})).await;
    rules::reload(&state).await;
    super::changed(&state).await;
    Ok(ok(rule_view(&saved, true)))
}

async fn delete_rule(State(state): State<AppState>, RequireAnalyst(user): RequireAnalyst, Path(id): Path<String>) -> ApiResult {
    let row = state.store.get_sigma_rule(&id).await?.ok_or_else(|| ApiError::not_found("Rule not found"))?;
    if row.origin == "builtin" {
        return Err(ApiError::bad("Built-in rules cannot be deleted; disable them instead"));
    }
    state.store.delete_sigma_rule(&id).await?;
    audit::record(&state, Actor::from(&user), "sigma.rule_delete", Some(("sigma_rule", &id)), json!({"title": row.title})).await;
    rules::reload(&state).await;
    super::changed(&state).await;
    Ok(crate::api::done())
}

#[derive(Deserialize)]
struct YamlBody {
    yaml: Option<String>,
    id: Option<String>,
    hours: Option<i64>,
}

async fn validate(_user: CurrentUser, Json(body): Json<YamlBody>) -> ApiResult {
    Ok(ok(rules::validate(body.yaml.as_deref().unwrap_or(""))))
}

async fn test_rule(State(state): State<AppState>, _user: CurrentUser, Json(body): Json<YamlBody>) -> ApiResult {
    let yaml = match (body.yaml.as_deref().filter(|y| !y.trim().is_empty()), body.id.as_deref()) {
        (Some(y), _) => y.to_string(),
        (None, Some(id)) => state.store.get_sigma_rule(id).await?.ok_or_else(|| ApiError::not_found("Rule not found"))?.yaml,
        _ => return Err(ApiError::bad("Pass yaml or id")),
    };
    let extra: Vec<symbiote_sigma::Record> = hub(&state).auth_lines.lock().map(|r| r.iter().cloned().collect()).unwrap_or_default();
    let out = symbiote_mcp::detections::test_rules(&state.store, &yaml, body.hours.unwrap_or(24), 20_000, extra).await?;
    Ok(ok(out))
}

async fn fields(_user: CurrentUser) -> ApiResult {
    let list: Vec<Value> = Source::ALL
        .iter()
        .map(|s| {
            let logsource = match s {
                Source::Web => "category: webserver (or product: apache / nginx)",
                Source::LinuxAuth => "product: linux, service: auth or sshd",
                Source::Symbiote => "product: symbiote",
            };
            json!({"source": s, "label": s.label(), "logsource": logsource, "fields": s.fields()})
        })
        .collect();
    Ok(ok(list))
}

async fn sigmahq_status(State(state): State<AppState>, _user: CurrentUser) -> ApiResult {
    sigmahq::load_saved(&state).await;
    Ok(ok_with(json!({"data": sigmahq::status(&state), "version": sigmahq::VERSION, "archive": sigmahq::ARCHIVE, "sha256": sigmahq::SHA256, "license": sigmahq::LICENSE})))
}

#[derive(Deserialize)]
struct ImportBody {
    accept_license: Option<bool>,
    #[serde(rename = "acceptLicense")]
    accept_license_camel: Option<bool>,
}

async fn sigmahq_import(State(state): State<AppState>, RequireAdmin(user): RequireAdmin, Json(body): Json<ImportBody>) -> ApiResult {
    if !(body.accept_license.unwrap_or(false) || body.accept_license_camel.unwrap_or(false)) {
        return Err(ApiError::bad("Accept the Detection Rule License (DRL) 1.1 attribution terms to import SigmaHQ rules").with_code("license_required"));
    }
    if sigmahq::status(&state).state == "running" {
        return Err(ApiError::conflict("An import is already running"));
    }
    audit::record(&state, Actor::from(&user), "sigma.sigmahq_import", None, json!({"version": sigmahq::VERSION})).await;
    let worker = state.clone();
    tokio::spawn(sigmahq::run_import(worker));
    Ok(ok(json!({"state": "running", "version": sigmahq::VERSION})))
}

async fn sigmahq_remove(State(state): State<AppState>, RequireAdmin(user): RequireAdmin) -> ApiResult {
    let removed = state.store.delete_sigma_origin("sigmahq").await?;
    let _ = state.store.delete_setting("detections.sigmahq").await;
    if let Ok(mut s) = hub(&state).sigmahq.lock() {
        *s = sigmahq::ImportStatus::default();
    }
    audit::record(&state, Actor::from(&user), "sigma.sigmahq_remove", None, json!({"removed": removed})).await;
    rules::reload(&state).await;
    super::changed(&state).await;
    Ok(ok(json!({"removed": removed})))
}

async fn list_feeds(State(state): State<AppState>, _user: CurrentUser) -> ApiResult {
    let feeds = state.store.list_feeds().await?;
    let counts = state.store.ioc_counts().await?;
    let running = hub(&state).running.lock().map(|r| r.clone()).unwrap_or_default();
    let items: Vec<Value> = feeds
        .iter()
        .map(|f| {
            let mut v = json!(f);
            let by_kind: serde_json::Map<String, Value> = counts.iter().filter(|(id, _, _)| *id == f.id).map(|(_, k, n)| (k.clone(), json!(n))).collect();
            v["counts"] = Value::Object(by_kind);
            v["active"] = json!(counts.iter().filter(|(id, _, _)| *id == f.id).map(|(_, _, n)| n).sum::<i64>());
            v["running"] = json!(running.contains(&f.id));
            v["license"] = json!(symbiote_intel::feeds::feed_kind(&f.kind).map(|k| k.license).unwrap_or("Manual entries"));
            v
        })
        .collect();
    let kinds: Vec<Value> = FEED_KINDS
        .iter()
        .map(|k| json!({"id": k.id, "label": k.label, "defaultUrl": k.default_url, "needsKey": k.needs_key, "keyLabel": k.key_label, "license": k.license, "interval": k.interval_secs, "fullSnapshot": k.full_snapshot}))
        .collect();
    Ok(ok_with(json!({"data": items, "kinds": kinds})))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct FeedBody {
    kind: Option<String>,
    name: Option<String>,
    url: Option<String>,
    enabled: Option<bool>,
    action: Option<String>,
    interval: Option<i64>,
    config: Option<Value>,
    key: Option<String>,
    clear_key: Option<bool>,
    allow_private: Option<bool>,
}

fn feed_save(id: &str, body: FeedBody, existing: Option<&symbiote_store::FeedRow>) -> Result<FeedSave, ApiError> {
    let kind = body.kind.or_else(|| existing.map(|e| e.kind.clone())).unwrap_or_default();
    let spec = symbiote_intel::feeds::feed_kind(&kind).ok_or_else(|| ApiError::bad("Unknown feed type"))?;
    let url = body.url.or_else(|| existing.map(|e| e.url.clone())).unwrap_or_default().trim().to_string();
    let effective = if url.is_empty() { spec.default_url } else { url.as_str() };
    if effective.is_empty() {
        return Err(ApiError::bad("Feed URL is required for this type"));
    }
    let parsed = url::Url::parse(effective).map_err(|_| ApiError::bad("Feed URL is not valid"))?;
    if !matches!(parsed.scheme(), "http" | "https") || parsed.host_str().is_none_or(str::is_empty) {
        return Err(ApiError::bad("Feed URL must be http or https with a host"));
    }
    let action = body.action.or_else(|| existing.map(|e| e.action.clone())).unwrap_or_else(|| "alert".into());
    if action != "alert" && action != "block" {
        return Err(ApiError::bad("action must be alert or block"));
    }
    let config = body.config.or_else(|| existing.map(|e| e.config.clone())).unwrap_or_else(|| json!({}));
    if !config.is_object() || config.to_string().len() > 4096 {
        return Err(ApiError::bad("config must be a small JSON object"));
    }
    if kind == "taxii" && config.get("collection").and_then(Value::as_str).is_none_or(|c| c.trim().is_empty()) {
        return Err(ApiError::bad("Choose a TAXII collection"));
    }
    let name = body.name.or_else(|| existing.map(|e| e.name.clone())).unwrap_or_else(|| spec.label.to_string()).trim().to_string();
    if name.is_empty() {
        return Err(ApiError::bad("Name is required"));
    }
    let secret = if body.clear_key.unwrap_or(false) {
        Some(None)
    } else {
        body.key.filter(|k| !k.trim().is_empty()).map(|k| Some(k.trim().to_string()))
    };
    if spec.needs_key && secret.is_none() && existing.is_none_or(|e| !e.has_secret) {
        return Err(ApiError::bad(format!("{} needs {}", spec.label, spec.key_label)).with_code("key_required"));
    }
    Ok(FeedSave {
        id: id.to_string(),
        kind,
        name,
        url,
        enabled: body.enabled.or_else(|| existing.map(|e| e.enabled)).unwrap_or(true),
        action,
        interval_secs: body.interval.or_else(|| existing.map(|e| e.interval_secs)).unwrap_or(spec.interval_secs).clamp(60, 7 * 86_400),
        config,
        secret,
        allow_private: body.allow_private.or_else(|| existing.map(|e| e.allow_private)).unwrap_or(false),
    })
}

async fn create_feed(State(state): State<AppState>, RequireAdmin(user): RequireAdmin, Json(body): Json<FeedBody>) -> ApiResult {
    let id = format!("feed-{}", &uuid::Uuid::new_v4().to_string()[..8]);
    let save = feed_save(&id, body, None)?;
    let row = state.store.save_feed(&save).await?;
    audit::record(&state, Actor::from(&user), "intel.feed_create", Some(("ioc_feed", &id)), json!({"kind": row.kind, "name": row.name, "url": crate::redact::redact_str(&row.url), "action": row.action})).await;
    feeds::reload_iocs(&state).await;
    Ok(ok(row))
}

async fn update_feed(State(state): State<AppState>, RequireAdmin(user): RequireAdmin, Path(id): Path<String>, Json(body): Json<FeedBody>) -> ApiResult {
    let existing = state.store.get_feed(&id).await?.ok_or_else(|| ApiError::not_found("Feed not found"))?;
    let save = if existing.kind == "manual" {
        let action = body.action.unwrap_or(existing.action.clone());
        if action != "alert" && action != "block" {
            return Err(ApiError::bad("action must be alert or block"));
        }
        FeedSave { id: id.clone(), kind: "manual".into(), name: existing.name.clone(), url: String::new(), enabled: body.enabled.unwrap_or(existing.enabled), action, interval_secs: 0, config: json!({}), secret: None, allow_private: false }
    } else {
        feed_save(&id, body, Some(&existing))?
    };
    let row = state.store.save_feed(&save).await?;
    audit::record(&state, Actor::from(&user), "intel.feed_update", Some(("ioc_feed", &id)), json!({"enabled": row.enabled, "action": row.action})).await;
    feeds::reload_iocs(&state).await;
    super::changed(&state).await;
    Ok(ok(row))
}

async fn delete_feed(State(state): State<AppState>, RequireAdmin(user): RequireAdmin, Path(id): Path<String>) -> ApiResult {
    if !state.store.delete_feed(&id).await? {
        return Err(ApiError::not_found("Feed not found"));
    }
    audit::record(&state, Actor::from(&user), "intel.feed_delete", Some(("ioc_feed", &id)), json!({})).await;
    feeds::reload_iocs(&state).await;
    super::changed(&state).await;
    Ok(crate::api::done())
}

async fn refresh_feed(State(state): State<AppState>, RequireAnalyst(user): RequireAnalyst, Path(id): Path<String>) -> ApiResult {
    audit::record(&state, Actor::from(&user), "intel.feed_refresh", Some(("ioc_feed", &id)), json!({})).await;
    let outcome = tokio::time::timeout(std::time::Duration::from_secs(240), feeds::run_feed(&state, &id)).await.map_err(|_| ApiError::unavailable("The feed is still downloading; check its status shortly"))?;
    match outcome {
        Ok(o) => Ok(ok(json!({"status": o.status, "added": o.added, "rejected": o.rejected, "pages": o.pages, "notModified": o.not_modified}))),
        Err(err) => Err(ApiError::bad(err).with_code("feed_failed")),
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct TaxiiProbe {
    url: String,
    key: Option<String>,
    allow_private: Option<bool>,
}

async fn taxii_collections(RequireAdmin(_user): RequireAdmin, Json(body): Json<TaxiiProbe>) -> ApiResult {
    let list = feeds::taxii_collections(&body.url, body.key.as_deref(), body.allow_private.unwrap_or(false)).await.map_err(ApiError::bad)?;
    Ok(ok(list))
}

#[derive(Deserialize)]
struct IocParams {
    q: Option<String>,
    kind: Option<String>,
    feed: Option<String>,
    expired: Option<bool>,
    limit: Option<i64>,
    offset: Option<i64>,
}

async fn search_iocs(State(state): State<AppState>, _user: CurrentUser, Query(p): Query<IocParams>) -> ApiResult {
    let query = IocQuery {
        q: p.q,
        kind: p.kind.filter(|k| !k.is_empty()),
        feed_id: p.feed.filter(|f| !f.is_empty()),
        include_expired: p.expired.unwrap_or(false),
        limit: p.limit.unwrap_or(50),
        offset: p.offset.unwrap_or(0),
    };
    let (rows, total) = state.store.search_iocs(&query).await?;
    Ok(ok_items(rows, total))
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct IocBody {
    value: String,
    kind: Option<String>,
    confidence: Option<i64>,
    tags: Option<String>,
    description: Option<String>,
    expires_in_days: Option<i64>,
}

async fn add_ioc(State(state): State<AppState>, RequireAnalyst(user): RequireAnalyst, Json(body): Json<IocBody>) -> ApiResult {
    let out = symbiote_mcp::detections::add_manual_ioc(
        &state.store,
        &symbiote_mcp::detections::ManualIoc {
            value: &body.value,
            kind: body.kind.as_deref().unwrap_or(""),
            confidence: body.confidence.unwrap_or(80),
            tags: body.tags.as_deref().unwrap_or(""),
            description: body.description.as_deref(),
            expires_days: body.expires_in_days,
        },
    )
    .await?;
    audit::record(&state, Actor::from(&user), "intel.ioc_add", None, out.clone()).await;
    feeds::reload_iocs(&state).await;
    super::changed(&state).await;
    Ok(ok(out))
}

async fn expire_ioc(State(state): State<AppState>, RequireAnalyst(user): RequireAnalyst, Path(id): Path<i64>) -> ApiResult {
    if !state.store.expire_ioc(id).await? {
        return Err(ApiError::not_found("Indicator not found"));
    }
    audit::record(&state, Actor::from(&user), "intel.ioc_expire", Some(("ioc", &id.to_string())), json!({})).await;
    feeds::reload_iocs(&state).await;
    super::changed(&state).await;
    Ok(crate::api::done())
}

#[derive(Deserialize)]
struct LookupParams {
    value: String,
}

async fn lookup(State(state): State<AppState>, _user: CurrentUser, Query(p): Query<LookupParams>) -> ApiResult {
    let live: Vec<Value> = iocs_now(&state).lookup(&p.value).into_iter().map(|e| json!(e)).collect();
    let stored = symbiote_mcp::detections::lookup_rows(&state.store, &p.value).await?;
    Ok(ok(json!({"query": p.value, "matches": live, "stored": stored})))
}
