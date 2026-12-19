use std::collections::{BTreeMap, HashMap, VecDeque};

use serde::Serialize;
use serde_json::{json, Value};

use crate::engine::Engine;
use crate::profile::{Activity, Profile, ThreatRecord};
use crate::signal::{Level, Signal};

const TIMELINE: usize = 100;
const BREAKDOWN_KEYS: usize = 256;
const ROTATION_WINDOW_MS: i64 = 10 * 60 * 1000;
const ROTATION_THRESHOLD: usize = 5;
const ROTATION_IPS: usize = 4096;
const ROTATION_DEVICES: usize = 32;

#[derive(Debug, Clone, Default, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct GlobalStats {
    pub total_requests: u64,
    pub total_threats: u64,
    pub total_blocked: u64,
    pub anomaly_breakdown: BTreeMap<String, u64>,
    pub threat_timeline: VecDeque<Value>,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Outcome {
    pub is_threat: bool,
    pub anomalies: Vec<Signal>,
    pub risk_score: u32,
    pub threat_level: Level,
    pub profile_key: String,
    pub request_count: u64,
    #[serde(skip)]
    pub severity: Level,
    #[serde(skip)]
    pub new_profile: bool,
}

pub struct Book {
    profiles: HashMap<String, Profile>,
    cap: usize,
    pub global: GlobalStats,
    rotation: HashMap<String, VecDeque<(String, i64)>>,
}

impl Book {
    pub fn new(cap: usize) -> Self {
        Self { profiles: HashMap::new(), cap: cap.max(16), global: GlobalStats::default(), rotation: HashMap::new() }
    }

    pub fn len(&self) -> usize {
        self.profiles.len()
    }

    pub fn is_empty(&self) -> bool {
        self.profiles.is_empty()
    }

    pub fn get(&self, key: &str) -> Option<&Profile> {
        self.profiles.get(key)
    }

    pub fn get_mut(&mut self, key: &str) -> Option<&mut Profile> {
        self.profiles.get_mut(key)
    }

    pub fn get_or_create(&mut self, key: &str, at_ms: i64) -> &mut Profile {
        if !self.profiles.contains_key(key) {
            self.make_room();
        }
        self.profiles.entry(key.to_string()).or_insert_with(|| Profile::new(key, at_ms))
    }

    pub fn profiles(&self) -> impl Iterator<Item = &Profile> {
        self.profiles.values()
    }

    pub fn load(&mut self, profile: Profile) {
        if self.profiles.len() >= self.cap && !self.profiles.contains_key(&profile.key) {
            return;
        }
        self.profiles.insert(profile.key.clone(), profile.restored());
    }

    pub fn remove(&mut self, key: &str) -> Option<Profile> {
        self.profiles.remove(key)
    }

    pub fn take_dirty(&mut self) -> Vec<Profile> {
        self.profiles
            .values_mut()
            .filter(|p| p.dirty)
            .map(|p| {
                p.dirty = false;
                p.persisted()
            })
            .collect()
    }

    pub fn expire(&mut self, older_than_ms: i64) -> usize {
        let before = self.profiles.len();
        self.profiles.retain(|_, p| p.last_seen_ms >= older_than_ms);
        before - self.profiles.len()
    }

    fn make_room(&mut self) {
        if self.profiles.len() < self.cap {
            return;
        }
        let mut seen: Vec<(i64, String)> = self.profiles.values().map(|p| (p.last_seen_ms, p.key.clone())).collect();
        seen.sort_unstable();
        let drop = (self.cap / 10).max(1);
        for (_, key) in seen.into_iter().take(drop) {
            self.profiles.remove(&key);
        }
    }

    fn rotation_signal(&mut self, activity: &Activity) -> Option<Signal> {
        if activity.user_id.is_some() || activity.trusted {
            return None;
        }
        let ip = activity.ip.as_deref().filter(|ip| !ip.is_empty())?;
        let device = activity.device_id.as_deref().filter(|d| !d.is_empty())?;
        let now = activity.at_ms;
        if self.rotation.len() >= ROTATION_IPS && !self.rotation.contains_key(ip) {
            self.rotation.retain(|_, seen| seen.back().is_some_and(|(_, at)| now - at < ROTATION_WINDOW_MS));
            if self.rotation.len() >= ROTATION_IPS {
                self.rotation.clear();
            }
        }
        let seen = self.rotation.entry(ip.to_string()).or_default();
        while seen.front().is_some_and(|(_, at)| now - at >= ROTATION_WINDOW_MS) {
            seen.pop_front();
        }
        let fresh = !seen.iter().any(|(d, _)| d == device);
        if fresh {
            seen.push_back((device.to_string(), now));
            while seen.len() > ROTATION_DEVICES {
                seen.pop_front();
            }
        }
        let distinct = seen.len();
        (fresh && distinct >= ROTATION_THRESHOLD).then(|| {
            Signal::new(
                "fingerprint_rotation",
                Level::High,
                format!("{distinct} different client fingerprints from {ip} within 10 minutes"),
                json!({ "ip": ip, "fingerprints": distinct }),
                0.85,
            )
        })
    }

    pub fn observe(&mut self, engine: &Engine, activity: &Activity) -> Outcome {
        let key = activity.key();
        let extra: Vec<Signal> = self.rotation_signal(activity).into_iter().collect();
        let new_profile = !self.profiles.contains_key(&key);
        let profile = self.get_or_create(&key, activity.at_ms);
        let assessment = engine.analyze(activity, profile, extra);
        let previous = profile.last_seen_ms;
        profile.observe(activity);
        profile.apply_risk(assessment.risk_delta, engine.settings.decay, activity.at_ms, previous);
        let risk_score = profile.risk_score;
        let threat_level = profile.threat_level;
        let request_count = profile.request_count;
        let anomalies = assessment.anomalies;
        let severity = anomalies.iter().map(|a| a.severity).max().unwrap_or(Level::Info);
        if !anomalies.is_empty() {
            profile.record_threat(ThreatRecord {
                anomalies: anomalies.iter().map(|a| a.kind.clone()).collect(),
                severity,
                risk_score,
                endpoint: activity.endpoint.as_ref().map(|e| e.chars().take(200).collect()),
                ip: activity.ip.clone(),
                timestamp: chrono::Utc::now().to_rfc3339(),
            });
        }
        self.global.total_requests += 1;
        if activity.blocked {
            self.global.total_blocked += 1;
        }
        if let Some(top) = anomalies.iter().max_by_key(|a| a.severity) {
            self.global.total_threats += 1;
            for anomaly in &anomalies {
                let known = self.global.anomaly_breakdown.contains_key(&anomaly.kind);
                if known || self.global.anomaly_breakdown.len() < BREAKDOWN_KEYS {
                    *self.global.anomaly_breakdown.entry(anomaly.kind.clone()).or_insert(0) += 1;
                }
            }
            self.global.threat_timeline.push_back(json!({
                "type": top.kind,
                "severity": top.severity,
                "ip": activity.ip.clone().unwrap_or_else(|| key.clone()),
                "key": key,
                "riskScore": risk_score,
                "endpoint": activity.path(),
                "source": activity.source,
                "ts": activity.at_ms,
            }));
            while self.global.threat_timeline.len() > TIMELINE {
                self.global.threat_timeline.pop_front();
            }
        }
        Outcome {
            is_threat: !anomalies.is_empty() || risk_score >= 30,
            anomalies,
            risk_score,
            threat_level,
            profile_key: key,
            request_count,
            severity,
            new_profile,
        }
    }

    pub fn summary(&self) -> Value {
        let critical = self.profiles.values().filter(|p| p.threat_level == Level::Critical).count();
        let high = self.profiles.values().filter(|p| p.threat_level == Level::High).count();
        let medium = self.profiles.values().filter(|p| p.threat_level == Level::Medium).count();
        let timeline: Vec<&Value> = self.global.threat_timeline.iter().rev().take(20).rev().collect();
        json!({
            "totalProfiles": self.profiles.len(),
            "criticalProfiles": critical,
            "highProfiles": high,
            "mediumProfiles": medium,
            "globalStats": {
                "totalRequests": self.global.total_requests,
                "totalThreats": self.global.total_threats,
                "totalBlocked": self.global.total_blocked,
                "anomalyBreakdown": self.global.anomaly_breakdown,
                "threatTimeline": timeline,
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn visit(book: &mut Book, engine: &Engine, ip: &str, device: &str, at: i64) -> Outcome {
        let mut a = Activity::now();
        a.at_ms = at;
        a.ip = Some(ip.into());
        a.device_id = Some(device.into());
        a.dna = Some(format!("{device}-{ip}"));
        a.endpoint = Some("/".into());
        a.user_agent = Some("Mozilla/5.0 (X11; Linux x86_64) Firefox/121.0".into());
        book.observe(engine, &a)
    }

    #[test]
    fn evicts_least_recent_profiles_when_full() {
        let engine = Engine::default();
        let mut book = Book::new(20);
        for i in 0..50 {
            visit(&mut book, &engine, &format!("203.0.113.{i}"), "d", i * 1000);
        }
        assert!(book.len() <= 20);
        assert!(book.get("d-203.0.113.49").is_some());
        assert!(book.get("d-203.0.113.0").is_none());
        assert_eq!(book.global.total_requests, 50);
    }

    #[test]
    fn rotating_fingerprints_from_one_ip_are_flagged() {
        let engine = Engine::default();
        let mut book = Book::new(100);
        let mut flagged = Vec::new();
        for i in 0..6 {
            let out = visit(&mut book, &engine, "198.51.100.7", &format!("dev{i}"), i * 1000);
            flagged.push(out.anomalies.iter().any(|a| a.kind == "fingerprint_rotation"));
        }
        assert_eq!(flagged, vec![false, false, false, false, true, true]);
        assert!(book.global.total_threats >= 2);
        let later = visit(&mut book, &engine, "198.51.100.7", "dev9", 11 * 60 * 1000 + 6000);
        assert!(!later.anomalies.iter().any(|a| a.kind == "fingerprint_rotation"));
    }

    #[test]
    fn threats_accumulate_risk_and_history() {
        let engine = Engine::default();
        let mut book = Book::new(100);
        let mut a = Activity::now();
        a.ip = Some("203.0.113.50".into());
        a.endpoint = Some("/.env".into());
        a.user_agent = Some("nikto".into());
        let out = book.observe(&engine, &a);
        assert!(out.is_threat);
        assert!(out.new_profile);
        assert_eq!(out.risk_score, 100);
        assert_eq!(out.threat_level, Level::Critical);
        let profile = book.get(&out.profile_key).unwrap();
        assert_eq!(profile.threat_history.len(), 1);
        let summary = book.summary();
        assert_eq!(summary["criticalProfiles"], 1);
        assert_eq!(summary["globalStats"]["totalThreats"], 1);
        assert_eq!(book.take_dirty().len(), 1);
        assert!(book.take_dirty().is_empty());
    }
}
