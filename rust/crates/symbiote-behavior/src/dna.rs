use std::net::IpAddr;
use std::sync::LazyLock;

use chrono::{DateTime, Datelike, Timelike, Utc};
use regex::Regex;
use serde::Serialize;
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Default)]
pub struct ClientHeaders {
    pub user_agent: String,
    pub accept: String,
    pub accept_language: String,
    pub accept_encoding: String,
    pub dnt: String,
    pub sec_ch_ua: String,
    pub sec_ch_ua_mobile: String,
    pub sec_ch_ua_platform: String,
    pub screen: String,
    pub timezone: String,
}

impl ClientHeaders {
    pub fn from_lookup<'a>(get: impl Fn(&str) -> Option<&'a str>) -> Self {
        let read = |name: &str| get(name).map(|v| v.chars().take(512).collect::<String>()).unwrap_or_default();
        Self {
            user_agent: read("user-agent"),
            accept: read("accept"),
            accept_language: read("accept-language"),
            accept_encoding: read("accept-encoding"),
            dnt: read("dnt"),
            sec_ch_ua: read("sec-ch-ua"),
            sec_ch_ua_mobile: read("sec-ch-ua-mobile"),
            sec_ch_ua_platform: read("sec-ch-ua-platform"),
            screen: read("x-client-screen"),
            timezone: read("x-client-tz"),
        }
    }
}

#[derive(Debug, Clone, Default)]
pub struct GeoHint {
    pub private: bool,
    pub country: Option<String>,
    pub region: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Features {
    pub browser: String,
    pub os: String,
    pub device_class: String,
    pub lang: String,
    pub screen_bucket: String,
    pub tz_bucket: String,
    pub ip_class: String,
    pub hour_bucket: String,
    pub day_bucket: u32,
    pub time_bucket: String,
    pub geo_bucket: String,
    pub path_shape: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Dna {
    pub id: String,
    pub device_id: String,
    pub features: Features,
}

static UUID: LazyLock<Option<Regex>> =
    LazyLock::new(|| Regex::new(r"(?i)[0-9a-f]{8}-[0-9a-f]{4}-[1-5][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}").ok());
static NUMBER: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"\b\d+\b").ok());
static SCREEN: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"(?i)(\d+)x(\d+)").ok());
static TZ: LazyLock<Option<Regex>> = LazyLock::new(|| Regex::new(r"(?i)^utc([+-]?\d+)").ok());

fn norm(text: &str) -> String {
    text.trim().to_lowercase()
}

pub fn browser(ua: &str, sec_ch_ua: &str) -> &'static str {
    let ua = ua.to_lowercase();
    let hints = sec_ch_ua.to_lowercase();
    if ua.contains("edg/") || ua.contains("edge/") || hints.contains("microsoft edge") {
        "edge"
    } else if ua.contains("opr/") || ua.contains("opera") {
        "opera"
    } else if ua.contains("firefox") || ua.contains("fxios") {
        "firefox"
    } else if ua.contains("chrome") || ua.contains("chromium") || ua.contains("crios") || hints.contains("chrom") {
        "chrome"
    } else if ua.contains("safari") {
        "safari"
    } else {
        "other"
    }
}

pub fn os(ua: &str, platform: &str) -> &'static str {
    let ua = ua.to_lowercase();
    let platform = platform.to_lowercase();
    if ua.contains("android") || platform.contains("android") {
        "android"
    } else if ua.contains("iphone") || ua.contains("ipad") || ua.contains("ios") {
        "ios"
    } else if ua.contains("windows") || platform.contains("windows") {
        "windows"
    } else if ua.contains("mac os") || ua.contains("macos") || ua.contains("darwin") || platform.contains("macos") {
        "macos"
    } else if ua.contains("linux") || platform.contains("linux") {
        "linux"
    } else {
        "other"
    }
}

pub fn device_class(ua: &str, mobile_hint: &str) -> &'static str {
    let ua = ua.to_lowercase();
    if ua.contains("ipad") || ua.contains("tablet") {
        "tablet"
    } else if ua.contains("mobile") || mobile_hint.trim() == "?1" {
        "mobile"
    } else {
        "desktop"
    }
}

pub fn ip_class(ip: &str) -> &'static str {
    match ip.trim().parse::<IpAddr>() {
        Ok(addr) if addr.is_loopback() => "loopback",
        Ok(IpAddr::V4(v4)) if v4.is_private() || v4.is_link_local() => "private",
        Ok(IpAddr::V6(v6)) if v6.to_ipv4_mapped().is_some_and(|v4| v4.is_loopback()) => "loopback",
        Ok(IpAddr::V6(v6)) if v6.to_ipv4_mapped().is_some_and(|v4| v4.is_private()) => "private",
        Ok(IpAddr::V6(v6)) if (v6.segments()[0] & 0xfe00) == 0xfc00 || (v6.segments()[0] & 0xffc0) == 0xfe80 => "private",
        Ok(_) => "public",
        Err(_) => "unknown",
    }
}

fn screen_bucket(screen: &str) -> String {
    let width = SCREEN
        .as_ref()
        .and_then(|re| re.captures(screen))
        .and_then(|caps| caps.get(1))
        .and_then(|m| m.as_str().parse::<u32>().ok());
    match width {
        Some(w) if w >= 1800 => "xl".into(),
        Some(w) if w >= 1400 => "lg".into(),
        Some(w) if w >= 1000 => "md".into(),
        Some(_) => "sm".into(),
        None => "unknown".into(),
    }
}

fn tz_bucket(tz: &str) -> String {
    let offset = TZ
        .as_ref()
        .and_then(|re| re.captures(tz.trim()))
        .and_then(|caps| caps.get(1))
        .and_then(|m| m.as_str().parse::<i32>().ok());
    match offset {
        Some(off) if off >= 6 => "east".into(),
        Some(off) if off <= -6 => "west".into(),
        Some(_) => "central".into(),
        None => "unknown".into(),
    }
}

pub fn path_shape(path: &str) -> String {
    let path = path.split('?').next().unwrap_or("/");
    let path: String = path.chars().take(512).collect();
    let step = UUID.as_ref().map(|re| re.replace_all(&path, ":uuid").into_owned()).unwrap_or(path);
    NUMBER.as_ref().map(|re| re.replace_all(&step, ":num").into_owned()).unwrap_or(step).to_lowercase()
}

pub fn features(headers: &ClientHeaders, ip: &str, path: &str, geo: Option<&GeoHint>, now: DateTime<Utc>) -> Features {
    let hour = now.hour();
    let hour_bucket = if hour < 6 {
        "night"
    } else if hour < 12 {
        "morning"
    } else if hour < 18 {
        "afternoon"
    } else {
        "evening"
    };
    let day = now.weekday().num_days_from_sunday();
    let class = ip_class(ip);
    let geo_bucket = match geo {
        Some(g) if g.private => "private".to_string(),
        Some(g) => format!("{}:{}", g.country.as_deref().unwrap_or("??"), g.region.as_deref().unwrap_or("?")),
        None if class == "private" || class == "loopback" => "private".to_string(),
        None => "??:?".to_string(),
    };
    Features {
        browser: browser(&headers.user_agent, &headers.sec_ch_ua).into(),
        os: os(&headers.user_agent, &headers.sec_ch_ua_platform).into(),
        device_class: device_class(&headers.user_agent, &headers.sec_ch_ua_mobile).into(),
        lang: norm(&headers.accept_language).split(',').next().unwrap_or("").chars().take(32).collect(),
        screen_bucket: screen_bucket(&headers.screen),
        tz_bucket: tz_bucket(&headers.timezone),
        ip_class: class.into(),
        hour_bucket: hour_bucket.into(),
        day_bucket: day,
        time_bucket: format!("{day}:{hour_bucket}"),
        geo_bucket,
        path_shape: path_shape(path),
    }
}

fn digest(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for part in parts {
        hasher.update(part.as_bytes());
        hasher.update([0x1f]);
    }
    hex::encode(hasher.finalize())
}

pub fn device_id(headers: &ClientHeaders) -> String {
    let fields = [
        norm(&headers.user_agent),
        norm(&headers.accept_language),
        norm(&headers.accept_encoding),
        norm(&headers.sec_ch_ua),
        norm(&headers.sec_ch_ua_mobile),
        norm(&headers.sec_ch_ua_platform),
        norm(&headers.screen),
        norm(&headers.timezone),
    ];
    let refs: Vec<&str> = fields.iter().map(String::as_str).collect();
    digest(&refs)[..32].to_string()
}

pub fn fingerprint(headers: &ClientHeaders, ip: &str) -> String {
    digest(&[&device_id(headers), &norm(ip)])
}

pub fn compute(headers: &ClientHeaders, ip: &str, path: &str, geo: Option<&GeoHint>, now: DateTime<Utc>) -> Dna {
    Dna { id: fingerprint(headers, ip), device_id: device_id(headers), features: features(headers, ip, path, geo, now) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(ua: &str) -> ClientHeaders {
        ClientHeaders { user_agent: ua.into(), accept_language: "en-US,en;q=0.9".into(), ..ClientHeaders::default() }
    }

    const CHROME: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36";

    #[test]
    fn patterns_include_geo_time_and_ua_buckets() {
        let f = features(&headers(CHROME), "203.0.113.5", "/api/test", None, Utc::now());
        assert!(!f.geo_bucket.is_empty());
        assert!(f.time_bucket.contains(':'));
        assert!(!f.hour_bucket.is_empty());
        assert_eq!(f.ip_class, "public");
        assert_eq!(f.browser, "chrome");
        assert_eq!(f.os, "windows");
        assert_eq!(f.device_class, "desktop");
        assert_eq!(f.lang, "en-us");
    }

    #[test]
    fn private_networks_get_a_private_geo_bucket() {
        let f = features(&headers(CHROME), "192.168.1.20", "/", None, Utc::now());
        assert_eq!(f.geo_bucket, "private");
        assert_eq!(f.ip_class, "private");
        assert_eq!(ip_class("172.20.1.1"), "private");
        assert_eq!(ip_class("127.0.0.1"), "loopback");
        assert_eq!(ip_class("::1"), "loopback");
        assert_eq!(ip_class("fd00::1"), "private");
        assert_eq!(ip_class(""), "unknown");
        let g = GeoHint { private: false, country: Some("DE".into()), region: Some("Berlin".into()) };
        assert_eq!(features(&headers(CHROME), "198.51.100.1", "/", Some(&g), Utc::now()).geo_bucket, "DE:Berlin");
    }

    #[test]
    fn browsers_are_told_apart() {
        assert_eq!(browser("Mozilla/5.0 Chrome/120 Safari/537.36 Edg/120", ""), "edge");
        assert_eq!(browser("Mozilla/5.0 Chrome/120 Safari/537.36 OPR/99", ""), "opera");
        assert_eq!(browser("Mozilla/5.0 (Macintosh) AppleWebKit Version/17 Safari/605", ""), "safari");
        assert_eq!(browser("Mozilla/5.0 Gecko/20100101 Firefox/121.0", ""), "firefox");
        assert_eq!(os("Mozilla/5.0 (Linux; Android 14) Mobile", ""), "android");
        assert_eq!(device_class("Mozilla/5.0 (iPhone) Mobile", ""), "mobile");
    }

    #[test]
    fn fingerprint_is_stable_and_tied_to_ip_and_headers() {
        let h = headers(CHROME);
        assert_eq!(fingerprint(&h, "203.0.113.5"), fingerprint(&h, "203.0.113.5"));
        assert_ne!(fingerprint(&h, "203.0.113.5"), fingerprint(&h, "203.0.113.6"));
        assert_ne!(device_id(&h), device_id(&headers("curl/8.0")));
        assert_eq!(device_id(&h).len(), 32);
        assert_eq!(fingerprint(&h, "x").len(), 64);
    }

    #[test]
    fn path_shapes_and_client_hints_are_bucketed() {
        assert_eq!(path_shape("/users/42/orders/550e8400-e29b-41d4-a716-446655440000?x=1"), "/users/:num/orders/:uuid");
        let mut h = headers(CHROME);
        h.screen = "1920x1080@2".into();
        h.timezone = "UTC+3".into();
        let f = features(&h, "203.0.113.5", "/", None, Utc::now());
        assert_eq!(f.screen_bucket, "xl");
        assert_eq!(f.tz_bucket, "central");
        h.timezone = "UTC-8".into();
        assert_eq!(features(&h, "203.0.113.5", "/", None, Utc::now()).tz_bucket, "west");
    }
}
