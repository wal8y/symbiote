use std::collections::HashSet;
use std::sync::LazyLock;

use axum::body::Bytes;
use axum::extract::State;
use axum::http::{header, HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::routing::get;
use axum::Router;
use regex::Regex;
use serde_json::{json, Map, Value};

use crate::api::{ok, ApiError};
use crate::auth::CurrentUser;
use crate::state::AppState;

pub const MAX_BYTES: usize = 64 * 1024;
const MAX_LABEL: usize = 40;
const MAX_GROUPS: usize = 30;
const MAX_ITEMS: usize = 120;
const MAX_PAGES: usize = 80;
const MAX_KEYS: usize = 120;
const LAYOUT_KEY: &str = "layout";
const ICONS_JS: &str = include_str!("../../../../public/icons.js");

fn re(pattern: &str) -> Regex {
    Regex::new(pattern).expect("static pattern")
}

static GROUP_ID: LazyLock<Regex> = LazyLock::new(|| re(r"^[a-z0-9][a-z0-9-]{0,39}$"));
static ITEM_ID: LazyLock<Regex> = LazyLock::new(|| re(r"^nav-[a-z0-9][a-z0-9-]{0,39}$"));
static PAGE_ID: LazyLock<Regex> = LazyLock::new(|| re(r"^[a-z0-9][a-z0-9-]{0,39}$"));
static PANEL_KEY: LazyLock<Regex> = LazyLock::new(|| re(r"^[A-Za-z0-9][A-Za-z0-9:_~.-]{0,79}$"));
static ICONS: LazyLock<HashSet<String>> = LazyLock::new(|| parse_icons(ICONS_JS));

pub fn parse_icons(src: &str) -> HashSet<String> {
    let mut names = HashSet::new();
    let Some(start) = src.find("const ICONS = {") else { return names };
    let Some(len) = src[start..].find("\n  };") else { return names };
    let block = &src[start..start + len];
    let pattern = re(r"(?m)^\s{4}(?:'([a-z0-9-]+)'|([a-z0-9]+)):\s*'");
    for cap in pattern.captures_iter(block) {
        if let Some(name) = cap.get(1).or_else(|| cap.get(2)) {
            names.insert(name.as_str().to_string());
        }
    }
    names
}

pub fn known_icon(name: &str) -> bool {
    ICONS.contains(name)
}

#[derive(Debug, PartialEq)]
pub struct LayoutError {
    pub status: StatusCode,
    pub message: String,
}

fn fail<T>(message: impl Into<String>) -> Result<T, LayoutError> {
    Err(LayoutError { status: StatusCode::BAD_REQUEST, message: message.into() })
}

fn only_keys<'a>(value: &'a Value, allowed: &[&str], at: &str) -> Result<&'a Map<String, Value>, LayoutError> {
    let Some(obj) = value.as_object() else { return fail(format!("{at} must be an object")) };
    for key in obj.keys() {
        if !allowed.contains(&key.as_str()) {
            return fail(format!("{at} has an unknown field: {}", key.chars().take(40).collect::<String>()));
        }
    }
    Ok(obj)
}

fn is_control(c: char) -> bool {
    matches!(c as u32, 0x00..=0x1f | 0x7f..=0x9f | 0x2028 | 0x2029 | 0x202a..=0x202e | 0x2066..=0x2069)
}

fn label(value: Option<&Value>, at: &str, required: bool) -> Result<Option<String>, LayoutError> {
    let value = match value {
        None | Some(Value::Null) => return if required { fail(format!("{at} is required")) } else { Ok(None) },
        Some(v) => v,
    };
    let Some(text) = value.as_str() else { return fail(format!("{at} must be text")) };
    let text = text.split(|c: char| c.is_whitespace() || c == '\u{feff}').filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ");
    if text.chars().any(is_control) {
        return fail(format!("{at} contains control characters"));
    }
    if text.chars().count() > MAX_LABEL {
        return fail(format!("{at} is longer than {MAX_LABEL} characters"));
    }
    if text.is_empty() {
        return if required { fail(format!("{at} is required")) } else { Ok(None) };
    }
    Ok(Some(text))
}

fn key_list(value: Option<&Value>, at: &str) -> Result<Vec<String>, LayoutError> {
    let Some(value) = value else { return Ok(Vec::new()) };
    let Some(list) = value.as_array() else { return fail(format!("{at} must be a list")) };
    if list.len() > MAX_KEYS {
        return fail(format!("{at} has too many entries"));
    }
    let mut out: Vec<String> = Vec::new();
    for key in list {
        let Some(key) = key.as_str().filter(|k| PANEL_KEY.is_match(k)) else { return fail(format!("{at} has an invalid panel key")) };
        if !out.iter().any(|k| k == key) {
            out.push(key.to_string());
        }
    }
    Ok(out)
}

fn validate_nav(nav: Option<&Value>) -> Result<Value, LayoutError> {
    let nav = match nav {
        None | Some(Value::Null) => return Ok(Value::Null),
        Some(v) => v,
    };
    let obj = only_keys(nav, &["groups"], "nav")?;
    let Some(groups) = obj.get("groups").and_then(Value::as_array) else { return fail("nav.groups must be a list") };
    if groups.len() > MAX_GROUPS {
        return fail("nav has too many groups");
    }
    let mut group_ids = HashSet::new();
    let mut item_ids = HashSet::new();
    let mut out = Vec::new();
    for (gi, group) in groups.iter().enumerate() {
        let at = format!("nav.groups[{gi}]");
        let g = only_keys(group, &["id", "label", "items"], &at)?;
        let Some(id) = g.get("id").and_then(Value::as_str).filter(|id| GROUP_ID.is_match(id)) else { return fail(format!("{at}.id is invalid")) };
        if !group_ids.insert(id.to_string()) {
            return fail(format!("{at}.id is duplicated"));
        }
        let name = label(g.get("label"), &format!("{at}.label"), true)?;
        let Some(items) = g.get("items").and_then(Value::as_array) else { return fail(format!("{at}.items must be a list")) };
        let mut entries = Vec::new();
        for (ii, item) in items.iter().enumerate() {
            let item_at = format!("{at}.items[{ii}]");
            let it = only_keys(item, &["id", "label", "icon", "hidden"], &item_at)?;
            let Some(item_id) = it.get("id").and_then(Value::as_str).filter(|id| ITEM_ID.is_match(id)) else {
                return fail(format!("{item_at}.id is invalid"));
            };
            if !item_ids.insert(item_id.to_string()) {
                return fail(format!("{item_at}.id is duplicated"));
            }
            if item_ids.len() > MAX_ITEMS {
                return fail("nav has too many items");
            }
            let mut entry = Map::new();
            entry.insert("id".into(), json!(item_id));
            if let Some(text) = label(it.get("label"), &format!("{item_at}.label"), false)? {
                entry.insert("label".into(), json!(text));
            }
            if let Some(icon) = it.get("icon") {
                match icon.as_str() {
                    Some(name) if known_icon(name) => {
                        entry.insert("icon".into(), json!(name));
                    }
                    _ => return fail(format!("{item_at}.icon is not a known icon")),
                }
            }
            if let Some(hidden) = it.get("hidden") {
                match hidden.as_bool() {
                    Some(true) => {
                        entry.insert("hidden".into(), json!(true));
                    }
                    Some(false) => {}
                    None => return fail(format!("{item_at}.hidden must be true or false")),
                }
            }
            entries.push(Value::Object(entry));
        }
        out.push(json!({"id": id, "label": name, "items": entries}));
    }
    Ok(json!({"groups": out}))
}

fn validate_pages(pages: Option<&Value>) -> Result<Value, LayoutError> {
    let pages = match pages {
        None | Some(Value::Null) => return Ok(json!({})),
        Some(v) => v,
    };
    let Some(obj) = pages.as_object() else { return fail("pages must be an object") };
    if obj.len() > MAX_PAGES {
        return fail("pages has too many entries");
    }
    let mut out = Map::new();
    for (id, page) in obj {
        if !PAGE_ID.is_match(id) {
            return fail("pages has an invalid page id");
        }
        let at = format!("pages.{id}");
        let p = only_keys(page, &["order", "hidden", "wide"], &at)?;
        let order = key_list(p.get("order"), &format!("{at}.order"))?;
        let hidden = key_list(p.get("hidden"), &format!("{at}.hidden"))?;
        let wide = key_list(p.get("wide"), &format!("{at}.wide"))?;
        if !order.is_empty() || !hidden.is_empty() || !wide.is_empty() {
            out.insert(id.clone(), json!({"order": order, "hidden": hidden, "wide": wide}));
        }
    }
    Ok(Value::Object(out))
}

pub fn validate_layout(input: Option<&Value>) -> Result<Value, LayoutError> {
    let size = input.map(|v| v.to_string().len()).unwrap_or(0);
    if size > MAX_BYTES {
        return Err(LayoutError { status: StatusCode::PAYLOAD_TOO_LARGE, message: "layout is larger than 64 KB".into() });
    }
    let Some(input) = input else { return fail("layout must be an object") };
    let obj = only_keys(input, &["v", "nav", "pages"], "layout")?;
    if obj.get("v").and_then(Value::as_f64) != Some(1.0) {
        return fail("layout.v must be 1");
    }
    Ok(json!({"v": 1, "nav": validate_nav(obj.get("nav"))?, "pages": validate_pages(obj.get("pages"))?}))
}

pub fn routes() -> Router<AppState> {
    Router::new().route("/api/prefs/layout", get(read_layout).put(write_layout))
}

fn owner(user: &CurrentUser) -> String {
    user.id().chars().take(128).collect()
}

fn no_store(mut response: Response) -> Response {
    response.headers_mut().insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    response
}

async fn read_layout(State(state): State<AppState>, user: CurrentUser) -> Result<Response, ApiError> {
    let id = owner(&user);
    let stored = state.store.user_pref(&id, LAYOUT_KEY).await?;
    let (layout, at) = match stored {
        Some((layout, at)) => (layout, Value::String(at)),
        None => (Value::Null, Value::Null),
    };
    Ok(no_store(ok(json!({"owner": id, "layout": layout, "updatedAt": at})).into_response()))
}

async fn write_layout(State(state): State<AppState>, user: CurrentUser, body: Bytes) -> Result<Response, ApiError> {
    if body.len() > MAX_BYTES + 64 {
        return Err(ApiError::new(StatusCode::PAYLOAD_TOO_LARGE, "layout is larger than 64 KB"));
    }
    let parsed: Value = serde_json::from_slice(&body).map_err(|_| ApiError::bad("Body must be JSON"))?;
    let layout = match parsed.get("layout") {
        Some(Value::Null) => None,
        other => Some(validate_layout(other).map_err(|e| ApiError::new(e.status, e.message))?),
    };
    let id = owner(&user);
    let at = state.store.set_user_pref(&id, LAYOUT_KEY, layout.as_ref()).await?;
    Ok(no_store(ok(json!({"owner": id, "layout": layout, "updatedAt": at})).into_response()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn good() -> Value {
        json!({
            "v": 1,
            "nav": {"groups": [
                {"id": "operations", "label": "Operations", "items": [{"id": "nav-alerts", "label": "  My   alerts ", "icon": "bell"}, {"id": "nav-hunt", "hidden": true}]},
                {"id": "c-k3x9", "label": "Favourites", "items": [{"id": "nav-globe"}]}
            ]},
            "pages": {"dashboard": {"order": ["h:risk", "dnaDisplay"], "hidden": ["volumeHeat"], "wide": ["h:risk"]}}
        })
    }

    fn err(input: Value) -> LayoutError {
        validate_layout(Some(&input)).unwrap_err()
    }

    #[test]
    fn icons_are_read_from_the_icon_set() {
        assert!(known_icon("shield-virus"));
        assert!(known_icon("bars"));
        assert!(!known_icon("not-an-icon"));
    }

    #[test]
    fn a_valid_layout_is_normalized() {
        let out = validate_layout(Some(&good())).unwrap();
        assert_eq!(out["nav"]["groups"][0]["items"][0]["label"], "My alerts");
        assert_eq!(out["nav"]["groups"][0]["items"][1]["hidden"], true);
        assert_eq!(out["pages"]["dashboard"]["hidden"], json!(["volumeHeat"]));
    }

    #[test]
    fn unknown_fields_icons_and_bad_ids_are_rejected() {
        let mut extra = good();
        extra["extra"] = json!(1);
        assert!(err(extra).message.contains("unknown field"));
        assert!(err(json!({"v": 2})).message.contains("v must be 1"));
        let mut bad_icon = good();
        bad_icon["nav"]["groups"][0]["items"][0]["icon"] = json!("skull\"><script>");
        assert!(err(bad_icon).message.contains("known icon"));
        let mut bad_item = good();
        bad_item["nav"]["groups"][0]["items"][0]["id"] = json!("alerts");
        assert!(err(bad_item).message.contains("id is invalid"));
        let proto: Value = serde_json::from_str(r#"{"v":1,"pages":{"dashboard":{"order":[],"__proto__":{"x":1}}}}"#).unwrap();
        assert!(err(proto).message.contains("unknown field"));
        let mut bad_key = good();
        bad_key["pages"]["dashboard"]["order"] = json!(["<img src=x>"]);
        assert!(err(bad_key).message.contains("invalid panel key"));
    }

    #[test]
    fn labels_must_be_short_plain_text() {
        let mut long = good();
        long["nav"]["groups"][1]["label"] = json!("x".repeat(41));
        assert!(err(long).message.contains("longer than 40"));
        let mut ctrl = good();
        ctrl["nav"]["groups"][1]["label"] = json!("a\u{7}b");
        assert!(err(ctrl).message.contains("control characters"));
        let mut empty = good();
        empty["nav"]["groups"][1]["label"] = json!("   ");
        assert!(err(empty).message.contains("required"));
        let mut dup = good();
        if let Some(items) = dup["nav"]["groups"][1]["items"].as_array_mut() {
            items.push(json!({"id": "nav-alerts"}));
        }
        assert!(err(dup).message.contains("duplicated"));
    }

    #[test]
    fn layouts_over_64_kb_are_rejected() {
        let mut pages = Map::new();
        for i in 0..70 {
            let order: Vec<String> = (0..110).map(|j| format!("k{i}-{j}-{}", "x".repeat(60))).collect();
            pages.insert(format!("p{i}"), json!({"order": order}));
        }
        let big = json!({"v": 1, "pages": pages});
        assert_eq!(err(big).status, StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[test]
    fn missing_or_mistyped_parts_fail() {
        assert!(validate_layout(None).unwrap_err().message.contains("must be an object"));
        assert!(err(json!({"v": 1, "nav": {"groups": "x"}})).message.contains("nav.groups must be a list"));
        assert!(err(json!({"v": 1, "pages": {"a": {"order": null}}})).message.contains("must be a list"));
        let mut hidden = good();
        hidden["nav"]["groups"][0]["items"][1]["hidden"] = json!("yes");
        assert!(err(hidden).message.contains("true or false"));
        let clean = validate_layout(Some(&json!({"v": 1, "pages": {"a": {"order": ["x", "x"]}, "b": {}}}))).unwrap();
        assert_eq!(clean["pages"], json!({"a": {"order": ["x"], "hidden": [], "wide": []}}));
        assert_eq!(clean["nav"], Value::Null);
    }
}
