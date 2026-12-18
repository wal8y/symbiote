use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RateDecision {
    Allow,
    Deny { retry_after_secs: u64 },
}

#[derive(Clone)]
pub struct RateLimiter {
    inner: Arc<Mutex<HashMap<String, Bucket>>>,
    capacity: f64,
    window: Duration,
    enabled: bool,
}

struct Bucket {
    tokens: f64,
    updated: Instant,
}

impl RateLimiter {
    pub fn new(capacity: u32, window: Duration) -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            capacity: capacity as f64,
            window,
            enabled: capacity > 0 && !window.is_zero(),
        }
    }

    pub fn check(&self, key: &str) -> RateDecision {
        self.check_at(key, Instant::now())
    }

    fn check_at(&self, key: &str, now: Instant) -> RateDecision {
        if !self.enabled {
            return RateDecision::Allow;
        }
        let mut map = self.inner.lock().unwrap_or_else(|err| err.into_inner());
        let bucket = map.entry(key.to_string()).or_insert(Bucket {
            tokens: self.capacity,
            updated: now,
        });
        let elapsed = now.saturating_duration_since(bucket.updated);
        let refill = elapsed.as_secs_f64() / self.window.as_secs_f64() * self.capacity;
        bucket.tokens = (bucket.tokens + refill).min(self.capacity);
        bucket.updated = now;
        if bucket.tokens >= 1.0 {
            bucket.tokens -= 1.0;
            RateDecision::Allow
        } else {
            let missing = 1.0 - bucket.tokens;
            let retry = (missing / self.capacity * self.window.as_secs_f64()).ceil() as u64;
            RateDecision::Deny {
                retry_after_secs: retry.max(1),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn third_hit_is_denied_when_capacity_is_two() {
        let limiter = RateLimiter::new(2, Duration::from_secs(60));
        assert_eq!(limiter.check("1.2.3.4"), RateDecision::Allow);
        assert_eq!(limiter.check("1.2.3.4"), RateDecision::Allow);
        match limiter.check("1.2.3.4") {
            RateDecision::Deny { retry_after_secs } => assert!(retry_after_secs >= 1),
            RateDecision::Allow => panic!("expected deny"),
        }
        assert_eq!(limiter.check("other"), RateDecision::Allow);
    }

    #[test]
    fn zero_capacity_disables_the_limiter() {
        let limiter = RateLimiter::new(0, Duration::from_secs(60));
        assert_eq!(limiter.check("a"), RateDecision::Allow);
        assert_eq!(limiter.check("a"), RateDecision::Allow);
    }
}
