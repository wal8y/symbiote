use std::collections::{BTreeMap, BTreeSet, VecDeque};

use chrono::{DateTime, Local, TimeZone, Timelike, Utc};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

use crate::signal::{Level, Signal};
use crate::stats::RollingStats;

pub const STATS_WINDOW: usize = 120;
pub const GAP_WINDOW: usize = 20;
const PERSISTED_VALUES: usize = 30;
const MAX_IPS: usize = 64;
const MAX_ENDPOINTS: usize = 256;
const MAX_METHODS: usize = 16;
const MAX_LOCATIONS: usize = 32;
const MAX_DEVICES: usize = 32;
const MAX_SOURCES: usize = 8;
const MAX_HISTORY: usize = 50;
const FAILURE_RESET_MS: i64 = 15 * 60 * 1000;

#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Place {
    pub country: Option<String>,
    pub city: Option<String>,
    pub region: Option<String>,
    pub private: bool,
}

impl Place {
    pub fn key(&self) -> String {
        format!("{}:{}", self.country.as_deref().unwrap_or("?"), self.city.as_deref().unwrap_or("?"))
    }
}

#[derive(Debug, Clone, Default)]
pub struct Activity {
    pub account_id: Option<String>,
    pub user_id: Option<String>,
    pub user_label: Option<String>,
    pub activity_type: String,
    pub at_ms: i64,
    pub hour: u32,
    pub ip: Option<String>,
    pub user_agent: Option<String>,
    pub dna: Option<String>,
    pub device_id: Option<String>,
    pub device_type: Option<String>,
    pub location: Option<Place>,
    pub method: Option<String>,
    pub endpoint: Option<String>,
    pub query: String,
    pub body: String,
    pub status: Option<u16>,
    pub response_time: Option<f64>,
    pub request_size: Option<f64>,
    pub source: String,
    pub service: Option<String>,
    pub trusted: bool,
    pub asset: bool,
    pub blocked: bool,
    pub signatures: Option<Vec<Signal>>,
}

impl Activity {
    pub fn at(when: DateTime<Utc>) -> Self {
        Self {
            activity_type: "api_call".into(),
            at_ms: when.timestamp_millis(),
            hour: when.with_timezone(&Local).hour(),
            ..Self::default()
        }
    }

    pub fn now() -> Self {
        Self::at(Utc::now())
    }

    pub fn path(&self) -> &str {
        let endpoint = self.endpoint.as_deref().unwrap_or("");
        endpoint.split('?').next().unwrap_or("")
    }

    pub fn key(&self) -> String {
        if let Some(user) = self.user_id.as_deref().filter(|u| !u.is_empty()) {
            return format!("{}::{}", self.account_id.as_deref().filter(|a| !a.is_empty()).unwrap_or("default"), user);
        }
        [self.dna.as_deref(), self.device_id.as_deref(), self.ip.as_deref()]
            .into_iter()
            .flatten()
            .find(|v| !v.is_empty())
            .unwrap_or("unknown")
            .to_string()
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ThreatRecord {
    pub anomalies: Vec<String>,
    pub severity: Level,
    pub risk_score: u32,
    pub endpoint: Option<String>,
    pub ip: Option<String>,
    pub timestamp: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Stats {
    pub response_time: RollingStats,
    pub request_size: RollingStats,
    pub hour_of_day: RollingStats,
    pub inter_arrival: RollingStats,
    #[serde(default = "gaps")]
    pub recent_gaps: RollingStats,
}

fn gaps() -> RollingStats {
    RollingStats::new(GAP_WINDOW)
}

impl Default for Stats {
    fn default() -> Self {
        Self {
            response_time: RollingStats::new(STATS_WINDOW),
            request_size: RollingStats::new(STATS_WINDOW),
            hour_of_day: RollingStats::new(STATS_WINDOW),
            inter_arrival: RollingStats::new(STATS_WINDOW),
            recent_gaps: gaps(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Profile {
    pub key: String,
    pub created_ms: i64,
    pub last_seen_ms: i64,
    pub request_count: u64,
    pub risk_score: u32,
    pub threat_level: Level,
    pub stats: Stats,
    pub last_request_ms: Option<i64>,
    pub known_ips: BTreeSet<String>,
    pub known_endpoints: BTreeMap<String, u64>,
    pub known_methods: BTreeMap<String, u64>,
    pub known_locations: BTreeSet<String>,
    pub known_devices: BTreeSet<String>,
    pub known_hours: BTreeSet<u32>,
    pub failed_attempts: u32,
    pub last_failure_ms: Option<i64>,
    pub flagged_suspicious: bool,
    pub threat_count: u64,
    pub last_ip: Option<String>,
    pub last_user_agent: Option<String>,
    pub last_location: Option<Place>,
    pub dna: Option<String>,
    pub device_id: Option<String>,
    pub user_id: Option<String>,
    pub user_label: Option<String>,
    pub service: Option<String>,
    pub sources: BTreeSet<String>,
    pub threat_history: VecDeque<ThreatRecord>,
    pub last_explanation: Option<Value>,
    #[serde(skip)]
    pub dirty: bool,
}

fn bounded_insert<T: Ord>(set: &mut BTreeSet<T>, value: T, cap: usize) {
    if set.len() < cap || set.contains(&value) {
        set.insert(value);
    }
}

fn bounded_count(map: &mut BTreeMap<String, u64>, key: &str, cap: usize) {
    if let Some(count) = map.get_mut(key) {
        *count += 1;
    } else if map.len() < cap {
        map.insert(key.to_string(), 1);
    }
}

fn clip(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

fn iso(ms: i64) -> String {
    Utc.timestamp_millis_opt(ms).single().unwrap_or_else(Utc::now).to_rfc3339()
}

impl Profile {
    pub fn new(key: &str, at_ms: i64) -> Self {
        Self {
            key: key.to_string(),
            created_ms: at_ms,
            last_seen_ms: at_ms,
            request_count: 0,
            risk_score: 0,
            threat_level: Level::Low,
            stats: Stats::default(),
            last_request_ms: None,
            known_ips: BTreeSet::new(),
            known_endpoints: BTreeMap::new(),
            known_methods: BTreeMap::new(),
            known_locations: BTreeSet::new(),
            known_devices: BTreeSet::new(),
            known_hours: BTreeSet::new(),
            failed_attempts: 0,
            last_failure_ms: None,
            flagged_suspicious: false,
            threat_count: 0,
            last_ip: None,
            last_user_agent: None,
            last_location: None,
            dna: None,
            device_id: None,
            user_id: None,
            user_label: None,
            service: None,
            sources: BTreeSet::new(),
            threat_history: VecDeque::new(),
            last_explanation: None,
            dirty: true,
        }
    }

    pub fn effective_failures(&self, at_ms: i64) -> u32 {
        match self.last_failure_ms {
            Some(last) if at_ms - last > FAILURE_RESET_MS => 0,
            _ => self.failed_attempts,
        }
    }

    pub fn observe(&mut self, activity: &Activity) {
        let now = activity.at_ms;
        self.failed_attempts = self.effective_failures(now);
        self.last_seen_ms = self.last_seen_ms.max(now);
        self.request_count += 1;
        self.dirty = true;
        if !activity.asset {
            if let Some(last) = self.last_request_ms {
                let gap = (now - last).max(0) as f64;
                self.stats.inter_arrival.push(gap);
                self.stats.recent_gaps.push(gap);
            }
            self.last_request_ms = Some(now);
        }
        self.stats.hour_of_day.push(f64::from(activity.hour));
        self.known_hours.insert(activity.hour % 24);
        if let Some(rt) = activity.response_time {
            self.stats.response_time.push(rt);
        }
        if let Some(size) = activity.request_size {
            self.stats.request_size.push(size);
        }
        if let Some(ip) = activity.ip.as_deref().filter(|ip| !ip.is_empty()) {
            bounded_insert(&mut self.known_ips, clip(ip, 64), MAX_IPS);
            self.last_ip = Some(clip(ip, 64));
        }
        let path = activity.path();
        if !path.is_empty() {
            bounded_count(&mut self.known_endpoints, &clip(path, 200), MAX_ENDPOINTS);
        }
        if let Some(method) = activity.method.as_deref() {
            bounded_count(&mut self.known_methods, &clip(&method.to_ascii_uppercase(), 16), MAX_METHODS);
        }
        if let Some(place) = activity.location.as_ref().filter(|p| !p.private) {
            bounded_insert(&mut self.known_locations, place.key(), MAX_LOCATIONS);
            self.last_location = Some(place.clone());
        }
        if let Some(device) = activity.device_id.as_deref().filter(|d| !d.is_empty()) {
            bounded_insert(&mut self.known_devices, clip(device, 96), MAX_DEVICES);
            self.device_id = Some(clip(device, 96));
        }
        if let Some(dna) = activity.dna.as_deref() {
            self.dna = Some(clip(dna, 96));
        }
        if let Some(ua) = activity.user_agent.as_deref() {
            self.last_user_agent = Some(clip(ua, 300));
        }
        if let Some(user) = activity.user_id.as_deref() {
            self.user_id = Some(clip(user, 128));
        }
        if let Some(label) = activity.user_label.as_deref() {
            self.user_label = Some(clip(label, 128));
        }
        if let Some(service) = activity.service.as_deref() {
            self.service = Some(clip(service, 128));
        }
        if !activity.source.is_empty() {
            bounded_insert(&mut self.sources, clip(&activity.source, 32), MAX_SOURCES);
        }
        match activity.activity_type.as_str() {
            "failed_login" => {
                self.failed_attempts = self.failed_attempts.saturating_add(1);
                self.last_failure_ms = Some(now);
            }
            "login" if activity.status.is_some_and(|s| (200..400).contains(&s)) => {
                self.failed_attempts = 0;
                self.last_failure_ms = None;
            }
            _ => {}
        }
    }

    pub fn record_threat(&mut self, record: ThreatRecord) {
        self.threat_count += 1;
        self.threat_history.push_back(record);
        while self.threat_history.len() > MAX_HISTORY {
            self.threat_history.pop_front();
        }
        self.dirty = true;
    }

    pub fn apply_risk(&mut self, delta: u32, decay: f64, at_ms: i64, previous_seen_ms: i64) {
        let idle_hours = ((at_ms - previous_seen_ms).max(0) as f64) / 3_600_000.0;
        let mut risk = f64::from(self.risk_score) * 0.5f64.powf(idle_hours * 2.0);
        risk = (risk * decay).round();
        let mut score = (risk as u32).saturating_add(delta).min(100);
        if self.flagged_suspicious {
            score = score.max(Level::High.floor_risk());
        }
        self.risk_score = score;
        self.threat_level = Level::from_risk(score);
        self.dirty = true;
    }

    pub fn mark_suspicious(&mut self, level: Level) {
        self.flagged_suspicious = true;
        self.risk_score = self.risk_score.max(level.floor_risk());
        self.threat_level = Level::from_risk(self.risk_score);
        self.dirty = true;
    }

    pub fn clear_suspicious(&mut self) {
        self.flagged_suspicious = false;
        self.risk_score = self.risk_score.saturating_sub(30);
        self.threat_level = Level::from_risk(self.risk_score);
        self.dirty = true;
    }

    pub fn persisted(&self) -> Profile {
        let mut copy = self.clone();
        copy.stats = Stats {
            response_time: self.stats.response_time.trimmed(PERSISTED_VALUES),
            request_size: self.stats.request_size.trimmed(PERSISTED_VALUES),
            hour_of_day: self.stats.hour_of_day.trimmed(PERSISTED_VALUES),
            inter_arrival: self.stats.inter_arrival.trimmed(PERSISTED_VALUES),
            recent_gaps: self.stats.recent_gaps.clone(),
        };
        copy
    }

    pub fn restored(mut self) -> Profile {
        self.stats.response_time.resize(STATS_WINDOW);
        self.stats.request_size.resize(STATS_WINDOW);
        self.stats.hour_of_day.resize(STATS_WINDOW);
        self.stats.inter_arrival.resize(STATS_WINDOW);
        self.stats.recent_gaps.resize(GAP_WINDOW);
        self.dirty = false;
        self
    }

    pub fn last_seen(&self) -> String {
        iso(self.last_seen_ms)
    }

    pub fn summary(&self) -> Value {
        let mut endpoints: Vec<(&String, &u64)> = self.known_endpoints.iter().collect();
        endpoints.sort_by(|a, b| b.1.cmp(a.1));
        let top: Vec<Value> = endpoints.into_iter().take(5).map(|(path, count)| json!({"path": path, "count": count})).collect();
        let recent: Vec<&ThreatRecord> = self.threat_history.iter().rev().take(5).collect();
        json!({
            "key": self.key,
            "requestCount": self.request_count,
            "riskScore": self.risk_score,
            "threatLevel": self.threat_level,
            "failedAttempts": self.failed_attempts,
            "failedLoginCount": self.failed_attempts,
            "knownIpCount": self.known_ips.len(),
            "knownLocationCount": self.known_locations.len(),
            "knownDeviceCount": self.known_devices.len(),
            "knownEndpointCount": self.known_endpoints.len(),
            "knownHours": self.known_hours,
            "stats": {
                "responseTime": self.stats.response_time.summary(),
                "interArrival": self.stats.inter_arrival.summary(),
                "hourOfDay": self.stats.hour_of_day.summary(),
            },
            "lastSeen": iso(self.last_seen_ms),
            "createdAt": iso(self.created_ms),
            "recentThreats": recent,
            "threatCount": self.threat_count,
            "flaggedSuspicious": self.flagged_suspicious,
            "ip": self.last_ip,
            "knownIps": self.known_ips.iter().take(10).collect::<Vec<_>>(),
            "userAgent": self.last_user_agent,
            "location": self.last_location,
            "dna": self.dna,
            "deviceId": self.device_id,
            "userId": self.user_id,
            "user": self.user_label,
            "service": self.service,
            "sources": self.sources,
            "topEndpoints": top,
            "explanation": self.last_explanation,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn observe_tracks_identity_and_bounds_sets() {
        let mut profile = Profile::new("k", 0);
        for i in 0..100 {
            let mut a = Activity::at(Utc::now());
            a.at_ms = i * 1000;
            a.ip = Some(format!("10.0.0.{i}"));
            a.endpoint = Some(format!("/p/{i}?x=1"));
            a.method = Some("get".into());
            profile.observe(&a);
        }
        assert_eq!(profile.request_count, 100);
        assert_eq!(profile.known_ips.len(), MAX_IPS);
        assert!(profile.known_endpoints.contains_key("/p/1"));
        assert_eq!(profile.known_methods.get("GET"), Some(&100));
        assert_eq!(profile.stats.inter_arrival.count(), 99);
        let saved = profile.persisted();
        assert_eq!(saved.stats.inter_arrival.count(), PERSISTED_VALUES);
        let json = serde_json::to_string(&saved).unwrap();
        let back: Profile = serde_json::from_str::<Profile>(&json).unwrap().restored();
        assert_eq!(back.request_count, 100);
        assert!(!back.dirty);
    }

    #[test]
    fn failures_reset_after_success_and_idle_time() {
        let mut profile = Profile::new("k", 0);
        let mut a = Activity::at(Utc::now());
        a.at_ms = 1000;
        a.activity_type = "failed_login".into();
        profile.observe(&a);
        profile.observe(&a);
        assert_eq!(profile.failed_attempts, 2);
        assert_eq!(profile.effective_failures(1000 + FAILURE_RESET_MS + 1), 0);
        a.activity_type = "login".into();
        a.status = Some(200);
        profile.observe(&a);
        assert_eq!(profile.failed_attempts, 0);
    }

    #[test]
    fn risk_decays_and_maps_to_levels() {
        let mut profile = Profile::new("k", 0);
        profile.apply_risk(90, 0.95, 0, 0);
        assert_eq!(profile.risk_score, 90);
        assert_eq!(profile.threat_level, Level::Critical);
        profile.apply_risk(0, 0.95, 3_600_000, 0);
        assert!(profile.risk_score < 30);
        profile.mark_suspicious(Level::High);
        assert_eq!(profile.threat_level, Level::High);
        profile.clear_suspicious();
        assert_eq!(profile.risk_score, 40);
    }

    #[test]
    fn key_prefers_user_then_dna_then_ip() {
        let mut a = Activity::now();
        a.ip = Some("203.0.113.4".into());
        assert_eq!(a.key(), "203.0.113.4");
        a.dna = Some("abc".into());
        assert_eq!(a.key(), "abc");
        a.user_id = Some("u1".into());
        assert_eq!(a.key(), "default::u1");
        a.account_id = Some("acme".into());
        assert_eq!(a.key(), "acme::u1");
    }
}
