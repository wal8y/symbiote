use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use chrono::{Datelike, NaiveDate, Utc};
use serde_json::{json, Value};
use symbiote_ai::limits::{Bucket, Snapshot};
use symbiote_store::{AiUsageBucket, Store, StoreError};

pub const KEEP_DAYS: i64 = 62;
const RPM_WINDOW: Duration = Duration::from_secs(60);
const MAX_TRACKED: usize = 10_000;

#[derive(Default)]
pub struct Recent {
    hits: Mutex<HashMap<String, VecDeque<Instant>>>,
}

impl Recent {
    pub fn hit(&self, config_id: &str) {
        let mut map = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        if map.len() > 512 {
            map.retain(|_, list| list.back().is_some_and(|t| now.duration_since(*t) < RPM_WINDOW));
        }
        let list = map.entry(config_id.to_string()).or_default();
        while list.front().is_some_and(|t| now.duration_since(*t) >= RPM_WINDOW) {
            list.pop_front();
        }
        if list.len() < MAX_TRACKED {
            list.push_back(now);
        }
    }

    pub fn count(&self, config_id: &str) -> u64 {
        let mut map = self.hits.lock().unwrap_or_else(|e| e.into_inner());
        let now = Instant::now();
        match map.get_mut(config_id) {
            Some(list) => {
                while list.front().is_some_and(|t| now.duration_since(*t) >= RPM_WINDOW) {
                    list.pop_front();
                }
                list.len() as u64
            }
            None => 0,
        }
    }

    pub fn forget(&self, config_id: &str) {
        self.hits.lock().unwrap_or_else(|e| e.into_inner()).remove(config_id);
    }
}

pub fn today() -> NaiveDate {
    Utc::now().date_naive()
}

pub fn day_string(day: NaiveDate) -> String {
    day.format("%Y-%m-%d").to_string()
}

fn from_store(b: &AiUsageBucket) -> Bucket {
    Bucket { input: b.input, output: b.output, requests: b.requests, errors: b.errors, cost: b.cost, estimated: b.estimated }
}

pub fn bucket_json(b: &Bucket) -> Value {
    json!({"input": b.input, "output": b.output, "requests": b.requests, "errors": b.errors, "cost": b.cost, "estimated": b.estimated})
}

pub struct Record<'a> {
    pub config_id: &'a str,
    pub user_id: Option<&'a str>,
    pub model: &'a str,
    pub provider: &'a str,
    pub input: u64,
    pub output: u64,
    pub estimated: bool,
    pub cost: f64,
    pub error: Option<&'a str>,
    pub ms: u64,
}

pub async fn record(store: &Store, rec: &Record<'_>) -> Result<(), StoreError> {
    let day = day_string(today());
    let ok = rec.error.is_none();
    let bucket = AiUsageBucket {
        input: rec.input,
        output: rec.output,
        requests: 1,
        errors: u64::from(!ok),
        cost: rec.cost.max(0.0),
        estimated: u64::from(rec.estimated),
    };
    store.add_ai_usage("config", rec.config_id, &day, &bucket).await?;
    let previous = store.ai_usage_last(rec.config_id).await?.unwrap_or(Value::Null);
    let at = Utc::now().to_rfc3339();
    let error: Option<String> = rec.error.map(|e| e.chars().take(300).collect());
    let last = json!({
        "at": at,
        "model": if rec.model.is_empty() { Value::Null } else { json!(rec.model) },
        "provider": rec.provider,
        "ok": ok,
        "error": error,
        "lastError": if ok { previous["lastError"].clone() } else { json!(error) },
        "lastErrorAt": if ok { previous["lastErrorAt"].clone() } else { json!(at) },
        "input": rec.input,
        "output": rec.output,
        "estimated": rec.estimated,
        "ms": rec.ms,
    });
    store.set_ai_usage_last(rec.config_id, &last).await?;
    if let Some(user) = rec.user_id.filter(|_| ok) {
        store.add_ai_usage("user", user, &day, &bucket).await?;
    }
    Ok(())
}

pub async fn snapshot(store: &Store, config_id: &str) -> Result<(Snapshot, Value), StoreError> {
    let now = today();
    let first = now.with_day(1).unwrap_or(now);
    let rows = store.ai_usage_since("config", config_id, &day_string(first)).await?;
    let today_key = day_string(now);
    let mut snap = Snapshot::default();
    for (day, bucket) in &rows {
        let b = from_store(bucket);
        snap.month.add(&b);
        if *day == today_key {
            snap.today = b;
        }
    }
    let last = store.ai_usage_last(config_id).await?.unwrap_or(Value::Null);
    Ok((snap, last))
}

pub async fn history(store: &Store, config_id: &str, days: i64) -> Result<Vec<Value>, StoreError> {
    let days = days.clamp(1, 60);
    let end = today();
    let start = end - chrono::Duration::days(days - 1);
    let rows: HashMap<String, Bucket> = store
        .ai_usage_since("config", config_id, &day_string(start))
        .await?
        .into_iter()
        .map(|(day, b)| (day, from_store(&b)))
        .collect();
    Ok((0..days)
        .map(|i| {
            let day = day_string(start + chrono::Duration::days(i));
            let b = rows.get(&day).copied().unwrap_or_default();
            let mut v = bucket_json(&b);
            v["day"] = json!(day);
            v
        })
        .collect())
}

pub async fn user_today(store: &Store, user_id: &str) -> Result<(u64, u64), StoreError> {
    let day = day_string(today());
    let rows = store.ai_usage_since("user", user_id, &day).await?;
    Ok(rows.iter().find(|(d, _)| *d == day).map(|(_, b)| (b.input + b.output, b.requests)).unwrap_or((0, 0)))
}

pub async fn prune(store: &Store) -> Result<u64, StoreError> {
    store.prune_ai_usage(&day_string(today() - chrono::Duration::days(KEEP_DAYS))).await
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn requests_per_minute_are_counted_per_config() {
        let recent = Recent::default();
        recent.hit("c");
        recent.hit("c");
        assert_eq!(recent.count("c"), 2);
        assert_eq!(recent.count("other"), 0);
        recent.forget("c");
        assert_eq!(recent.count("c"), 0);
    }
}
