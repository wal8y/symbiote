use std::collections::VecDeque;
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::Value;

use super::schema::{severity_rank, Record, Stream};

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct QuietHours {
    pub enabled: bool,
    pub start: String,
    pub end: String,
    pub utc_offset_minutes: i32,
    pub bypass_severity: String,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct Routing {
    pub min_severity: String,
    pub include_rules: Vec<String>,
    pub exclude_rules: Vec<String>,
    pub include_categories: Vec<String>,
    pub exclude_categories: Vec<String>,
    pub requests_flagged_only: bool,
    pub send_resolved: bool,
    pub send_updates: bool,
    pub digest_seconds: u64,
    pub rate_per_minute: u32,
    pub batch_size: usize,
    pub flush_seconds: u64,
    pub quiet_hours: QuietHours,
}

impl Default for Routing {
    fn default() -> Self {
        Routing {
            min_severity: "info".into(),
            include_rules: Vec::new(),
            exclude_rules: Vec::new(),
            include_categories: Vec::new(),
            exclude_categories: Vec::new(),
            requests_flagged_only: true,
            send_resolved: true,
            send_updates: false,
            digest_seconds: 0,
            rate_per_minute: 0,
            batch_size: 100,
            flush_seconds: 5,
            quiet_hours: QuietHours::default(),
        }
    }
}

fn list(value: &Value, max: usize) -> Vec<String> {
    let items: Vec<String> = match value {
        Value::Array(a) => a.iter().filter_map(Value::as_str).map(str::to_string).collect(),
        Value::String(s) => s.split([',', '\n']).map(str::to_string).collect(),
        _ => Vec::new(),
    };
    items.into_iter().map(|s| s.trim().chars().take(96).collect::<String>()).filter(|s| !s.is_empty()).take(max).collect()
}

fn hhmm(text: &str) -> Option<u32> {
    let (h, m) = text.trim().split_once(':')?;
    let h: u32 = h.parse().ok()?;
    let m: u32 = m.parse().ok()?;
    (h < 24 && m < 60).then_some(h * 60 + m)
}

impl Routing {
    pub fn from_json(value: &Value) -> Routing {
        let d = Routing::default();
        let sev = value["minSeverity"].as_str().map(super::schema::norm_severity).unwrap_or("info").to_string();
        let q = &value["quietHours"];
        let quiet = QuietHours {
            enabled: q["enabled"].as_bool().unwrap_or(false),
            start: q["start"].as_str().filter(|s| hhmm(s).is_some()).unwrap_or("22:00").to_string(),
            end: q["end"].as_str().filter(|s| hhmm(s).is_some()).unwrap_or("07:00").to_string(),
            utc_offset_minutes: q["utcOffsetMinutes"].as_i64().unwrap_or(0).clamp(-840, 840) as i32,
            bypass_severity: q["bypassSeverity"].as_str().map(super::schema::norm_severity).unwrap_or("critical").to_string(),
        };
        Routing {
            min_severity: sev,
            include_rules: list(&value["includeRules"], 64),
            exclude_rules: list(&value["excludeRules"], 64),
            include_categories: list(&value["includeCategories"], 32),
            exclude_categories: list(&value["excludeCategories"], 32),
            requests_flagged_only: value["requestsFlaggedOnly"].as_bool().unwrap_or(d.requests_flagged_only),
            send_resolved: value["sendResolved"].as_bool().unwrap_or(d.send_resolved),
            send_updates: value["sendUpdates"].as_bool().unwrap_or(d.send_updates),
            digest_seconds: value["digestSeconds"].as_u64().unwrap_or(0).min(86_400),
            rate_per_minute: value["ratePerMinute"].as_u64().unwrap_or(0).min(10_000) as u32,
            batch_size: value["batchSize"].as_u64().unwrap_or(d.batch_size as u64).clamp(1, 1000) as usize,
            flush_seconds: value["flushSeconds"].as_u64().unwrap_or(d.flush_seconds).clamp(1, 300),
            quiet_hours: quiet,
        }
    }

    pub fn to_json(&self) -> Value {
        serde_json::to_value(self).unwrap_or(Value::Null)
    }

    pub fn accepts(&self, streams: &[Stream], record: &Record) -> bool {
        if record.stream != Stream::Notice && !streams.contains(&record.stream) {
            return false;
        }
        if severity_rank(&record.severity) < severity_rank(&self.min_severity) && !(record.is_resolution() && self.send_resolved) {
            return false;
        }
        match record.action.as_str() {
            "resolved" if !self.send_resolved => return false,
            "updated" if !self.send_updates => return false,
            "observed" if self.requests_flagged_only => return false,
            _ => {}
        }
        let rule = record.rule.as_deref().unwrap_or("");
        let category = record.category.as_deref().unwrap_or("");
        if !self.include_rules.is_empty() && !self.include_rules.iter().any(|p| pattern(p, rule)) {
            return false;
        }
        if self.exclude_rules.iter().any(|p| pattern(p, rule)) {
            return false;
        }
        if !self.include_categories.is_empty() && !self.include_categories.iter().any(|c| c.eq_ignore_ascii_case(category)) {
            return false;
        }
        !self.exclude_categories.iter().any(|c| c.eq_ignore_ascii_case(category))
    }

    pub fn quiet_now(&self, utc_minutes: u32) -> bool {
        let q = &self.quiet_hours;
        if !q.enabled {
            return false;
        }
        let (Some(start), Some(end)) = (hhmm(&q.start), hhmm(&q.end)) else { return false };
        let local = (utc_minutes as i32 + q.utc_offset_minutes).rem_euclid(1440) as u32;
        if start == end {
            return false;
        }
        if start < end {
            local >= start && local < end
        } else {
            local >= start || local < end
        }
    }

    pub fn bypasses_quiet(&self, record: &Record) -> bool {
        severity_rank(&record.severity) >= severity_rank(&self.quiet_hours.bypass_severity)
    }
}

pub fn pattern(pat: &str, value: &str) -> bool {
    let pat = pat.trim();
    if let Some(prefix) = pat.strip_suffix('*') {
        value.to_ascii_lowercase().starts_with(&prefix.to_ascii_lowercase())
    } else {
        pat.eq_ignore_ascii_case(value)
    }
}

pub struct RateWindow {
    hits: VecDeque<Instant>,
}

impl Default for RateWindow {
    fn default() -> Self {
        RateWindow { hits: VecDeque::new() }
    }
}

impl RateWindow {
    pub fn allow(&mut self, limit: u32, now: Instant) -> bool {
        if limit == 0 {
            return true;
        }
        while self.hits.front().is_some_and(|t| now.duration_since(*t) >= Duration::from_secs(60)) {
            self.hits.pop_front();
        }
        if self.hits.len() >= limit as usize {
            return false;
        }
        self.hits.push_back(now);
        true
    }
}

pub const DIGEST_CAP: usize = 200;

#[derive(Default)]
pub struct Digest {
    pub items: Vec<Record>,
    pub dropped: usize,
    pub opened: Option<Instant>,
}

impl Digest {
    pub fn push(&mut self, record: Record, now: Instant) {
        if self.opened.is_none() {
            self.opened = Some(now);
        }
        if self.items.len() >= DIGEST_CAP {
            self.dropped += 1;
        } else {
            self.items.push(record);
        }
    }

    pub fn due(&self, window: Duration, now: Instant) -> bool {
        self.opened.is_some_and(|t| now.duration_since(t) >= window)
    }

    pub fn take(&mut self) -> (Vec<Record>, usize) {
        self.opened = None;
        (std::mem::take(&mut self.items), std::mem::replace(&mut self.dropped, 0))
    }

    pub fn len(&self) -> usize {
        self.items.len() + self.dropped
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "camelCase")]
pub enum BreakerState {
    Closed,
    Open,
    HalfOpen,
}

pub struct Breaker {
    pub failures: u32,
    pub threshold: u32,
    pub open_until: Option<Instant>,
    pub trips: u32,
}

impl Default for Breaker {
    fn default() -> Self {
        Breaker { failures: 0, threshold: 5, open_until: None, trips: 0 }
    }
}

impl Breaker {
    pub fn state(&self, now: Instant) -> BreakerState {
        match self.open_until {
            Some(t) if now < t => BreakerState::Open,
            Some(_) => BreakerState::HalfOpen,
            None => BreakerState::Closed,
        }
    }

    pub fn cooldown(&self) -> Duration {
        let secs = 30u64.saturating_mul(1u64 << self.trips.min(5));
        Duration::from_secs(secs.min(600))
    }

    pub fn success(&mut self) {
        self.failures = 0;
        self.open_until = None;
        self.trips = 0;
    }

    pub fn failure(&mut self, now: Instant) -> bool {
        self.failures += 1;
        let half_open = self.open_until.is_some();
        if half_open || self.failures >= self.threshold {
            self.open_until = Some(now + self.cooldown());
            self.trips = self.trips.saturating_add(1);
            return true;
        }
        false
    }

    pub fn reset(&mut self) {
        self.success();
    }
}

#[cfg(test)]
mod tests {
    use super::super::schema::from_alert;
    use super::*;
    use serde_json::json;

    fn rec(sev: &str, rule: &str, category: &str) -> Record {
        from_alert("created", &json!({"id": "x", "title": "t", "severity": sev, "rule": rule, "category": category})).unwrap_or_else(|| unreachable!())
    }

    #[test]
    fn filters_by_stream_severity_rule_and_category() {
        let r = Routing::from_json(&json!({"minSeverity": "high", "excludeRules": "scanner*, noisy", "includeCategories": ["waf", "auth"]}));
        let streams = [Stream::Alerts];
        assert!(r.accepts(&streams, &rec("critical", "sqli", "waf")));
        assert!(!r.accepts(&streams, &rec("medium", "sqli", "waf")));
        assert!(!r.accepts(&streams, &rec("high", "scanner_nikto", "waf")));
        assert!(!r.accepts(&streams, &rec("high", "noisy", "waf")));
        assert!(!r.accepts(&streams, &rec("high", "sqli", "behavior")));
        assert!(!r.accepts(&[Stream::Audit], &rec("critical", "sqli", "waf")));
        let mut host = rec("critical", "host.miner", "host");
        assert!(!r.accepts(&streams, &host));
        host.category = Some("waf".into());
        assert!(r.accepts(&[Stream::Host], &host));
    }

    #[test]
    fn resolved_and_updates_follow_their_toggles() {
        let r = Routing::from_json(&json!({"minSeverity": "critical"}));
        let mut resolved = rec("low", "sqli", "waf");
        resolved.action = "resolved".into();
        assert!(r.accepts(&[Stream::Alerts], &resolved));
        let off = Routing::from_json(&json!({"sendResolved": false}));
        assert!(!off.accepts(&[Stream::Alerts], &resolved));
        let mut updated = rec("high", "sqli", "waf");
        updated.action = "updated".into();
        assert!(!r.accepts(&[Stream::Alerts], &updated));
        assert!(Routing::from_json(&json!({"sendUpdates": true})).accepts(&[Stream::Alerts], &updated));
    }

    #[test]
    fn quiet_hours_wrap_midnight_with_offset_and_bypass() {
        let r = Routing::from_json(&json!({"quietHours": {"enabled": true, "start": "22:00", "end": "07:00", "utcOffsetMinutes": 120, "bypassSeverity": "critical"}}));
        assert!(r.quiet_now(21 * 60));
        assert!(r.quiet_now(3 * 60));
        assert!(!r.quiet_now(5 * 60));
        assert!(!r.quiet_now(12 * 60));
        assert!(r.bypasses_quiet(&rec("critical", "a", "b")));
        assert!(!r.bypasses_quiet(&rec("high", "a", "b")));
        assert!(!Routing::default().quiet_now(23 * 60));
    }

    #[test]
    fn rate_window_and_digest() {
        let mut w = RateWindow::default();
        let t0 = Instant::now();
        assert!(w.allow(2, t0));
        assert!(w.allow(2, t0));
        assert!(!w.allow(2, t0 + Duration::from_secs(30)));
        assert!(w.allow(2, t0 + Duration::from_secs(61)));
        assert!(w.allow(0, t0));
        let mut d = Digest::default();
        for _ in 0..(DIGEST_CAP + 3) {
            d.push(rec("low", "a", "b"), t0);
        }
        assert_eq!(d.len(), DIGEST_CAP + 3);
        assert!(!d.due(Duration::from_secs(60), t0 + Duration::from_secs(59)));
        assert!(d.due(Duration::from_secs(60), t0 + Duration::from_secs(60)));
        let (items, dropped) = d.take();
        assert_eq!((items.len(), dropped), (DIGEST_CAP, 3));
        assert_eq!(d.len(), 0);
        assert!(!d.due(Duration::from_secs(0), t0));
    }

    #[test]
    fn breaker_opens_after_threshold_and_backs_off() {
        let mut b = Breaker::default();
        let t0 = Instant::now();
        for _ in 0..4 {
            assert!(!b.failure(t0));
        }
        assert_eq!(b.state(t0), BreakerState::Closed);
        assert!(b.failure(t0));
        assert_eq!(b.state(t0), BreakerState::Open);
        assert_eq!(b.state(t0 + Duration::from_secs(31)), BreakerState::HalfOpen);
        assert!(b.failure(t0 + Duration::from_secs(31)));
        assert_eq!(b.state(t0 + Duration::from_secs(80)), BreakerState::Open);
        assert_eq!(b.cooldown(), Duration::from_secs(120));
        b.success();
        assert_eq!(b.state(t0), BreakerState::Closed);
        assert!(pattern("host.*", "HOST.miner"));
        assert!(!pattern("host", "host.miner"));
    }
}
