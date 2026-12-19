use std::collections::VecDeque;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RollingStats {
    window: usize,
    values: VecDeque<f64>,
}

impl RollingStats {
    pub fn new(window: usize) -> Self {
        Self { window: window.max(2), values: VecDeque::new() }
    }

    pub fn push(&mut self, value: f64) {
        if !value.is_finite() {
            return;
        }
        self.values.push_back(value);
        while self.values.len() > self.window {
            self.values.pop_front();
        }
    }

    pub fn count(&self) -> usize {
        self.values.len()
    }

    pub fn mean(&self) -> f64 {
        if self.values.is_empty() {
            return 0.0;
        }
        self.values.iter().sum::<f64>() / self.values.len() as f64
    }

    pub fn variance(&self) -> f64 {
        if self.values.len() < 2 {
            return 0.0;
        }
        let mean = self.mean();
        let squares = self.values.iter().map(|v| v * v).sum::<f64>() / self.values.len() as f64;
        (squares - mean * mean).max(0.0)
    }

    pub fn stddev(&self) -> f64 {
        self.variance().sqrt()
    }

    pub fn zscore(&self, value: f64) -> f64 {
        let sd = self.stddev();
        if sd == 0.0 || self.values.len() < 3 {
            return 0.0;
        }
        (value - self.mean()).abs() / sd
    }

    pub fn is_anomaly(&self, value: f64, sigma: f64) -> bool {
        self.values.len() >= 5 && self.zscore(value) > sigma
    }

    pub fn trimmed(&self, keep: usize) -> Self {
        let skip = self.values.len().saturating_sub(keep);
        Self { window: self.window, values: self.values.iter().skip(skip).copied().collect() }
    }

    pub fn resize(&mut self, window: usize) {
        self.window = window.max(2);
        while self.values.len() > self.window {
            self.values.pop_front();
        }
    }

    pub fn summary(&self) -> Value {
        let last: Vec<f64> = self.values.iter().rev().take(5).rev().copied().collect();
        json!({
            "count": self.count(),
            "mean": round2(self.mean()),
            "stddev": round2(self.stddev()),
            "last": last,
        })
    }
}

fn round2(value: f64) -> f64 {
    (value * 100.0).round() / 100.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_a_bounded_window_and_scores_outliers() {
        let mut stats = RollingStats::new(5);
        for v in [10.0, 12.0, 11.0, 9.0, 10.0, 11.0, 10.0] {
            stats.push(v);
        }
        assert_eq!(stats.count(), 5);
        assert!((stats.mean() - 10.2).abs() < 1e-9);
        assert!(stats.is_anomaly(40.0, 2.5));
        assert!(!stats.is_anomaly(10.5, 2.5));
        stats.push(f64::NAN);
        assert_eq!(stats.count(), 5);
        assert_eq!(stats.trimmed(2).count(), 2);
    }
}
