use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

const MAX_MODELS: usize = 40;
const MAX_PRICES: usize = 60;

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Price {
    pub input: f64,
    pub output: f64,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Limits {
    pub enforce: bool,
    pub max_tokens_per_request: Option<u64>,
    pub requests_per_minute: Option<u64>,
    pub daily_tokens: Option<u64>,
    pub daily_input_tokens: Option<u64>,
    pub daily_output_tokens: Option<u64>,
    pub monthly_tokens: Option<u64>,
    pub monthly_input_tokens: Option<u64>,
    pub monthly_output_tokens: Option<u64>,
    pub daily_cost_usd: Option<f64>,
    pub allowed_models: Vec<String>,
    pub prices: BTreeMap<String, Price>,
}

impl Default for Limits {
    fn default() -> Self {
        normalize(&Value::Null)
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
pub struct Bucket {
    pub input: u64,
    pub output: u64,
    pub requests: u64,
    pub errors: u64,
    pub cost: f64,
    pub estimated: u64,
}

impl Bucket {
    pub fn add(&mut self, other: &Bucket) {
        self.input += other.input;
        self.output += other.output;
        self.requests += other.requests;
        self.errors += other.errors;
        self.cost += other.cost;
        self.estimated += other.estimated;
    }

    pub fn tokens(&self) -> u64 {
        self.input + self.output
    }
}

#[derive(Debug, Clone, Copy, Default)]
pub struct Snapshot {
    pub today: Bucket,
    pub month: Bucket,
}

#[derive(Debug, Clone, PartialEq)]
pub struct Verdict {
    pub ok: bool,
    pub reason: Option<String>,
    pub code: Option<&'static str>,
    pub max_tokens: Option<u64>,
}

pub fn positive_int(value: &Value) -> Option<u64> {
    let n = match value {
        Value::Number(n) => n.as_f64()?,
        Value::String(s) if !s.trim().is_empty() => s.trim().parse::<f64>().ok()?,
        _ => return None,
    };
    let n = n.floor();
    (n.is_finite() && n > 0.0).then(|| n.min(1e12) as u64)
}

pub fn positive_money(value: &Value) -> Option<f64> {
    let n = match value {
        Value::Number(n) => n.as_f64()?,
        Value::String(s) if !s.trim().is_empty() => s.trim().parse::<f64>().ok()?,
        _ => return None,
    };
    (n.is_finite() && n >= 0.0).then(|| (n * 1e6).round() / 1e6)
}

pub fn model_name(value: &str) -> Option<String> {
    let text = value.trim();
    let ok = !text.is_empty()
        && text.len() <= 128
        && text.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '.' | ':' | '/' | '@' | '*' | '+' | '-'));
    ok.then(|| text.to_string())
}

pub fn normalize(raw: &Value) -> Limits {
    let get = |key: &str| raw.get(key).map(positive_int).unwrap_or(None);
    let models: Vec<String> = match raw.get("allowedModels") {
        Some(Value::Array(items)) => items.iter().filter_map(Value::as_str).filter_map(model_name).collect(),
        Some(Value::String(text)) => text.split(|c: char| c.is_whitespace() || c == ',').filter_map(model_name).collect(),
        _ => Vec::new(),
    };
    let mut allowed: Vec<String> = Vec::new();
    for model in models {
        if !allowed.contains(&model) {
            allowed.push(model);
        }
    }
    allowed.truncate(MAX_MODELS);
    let mut prices = BTreeMap::new();
    if let Some(Value::Object(map)) = raw.get("prices") {
        for (model, price) in map.iter().take(MAX_PRICES) {
            let Some(name) = model_name(model) else { continue };
            if !price.is_object() {
                continue;
            }
            let input = price.get("input").and_then(positive_money);
            let output = price.get("output").and_then(positive_money);
            if input.is_none() && output.is_none() {
                continue;
            }
            prices.insert(name, Price { input: input.unwrap_or(0.0), output: output.unwrap_or(0.0) });
        }
    }
    Limits {
        enforce: raw.get("enforce") != Some(&Value::Bool(false)),
        max_tokens_per_request: get("maxTokensPerRequest"),
        requests_per_minute: get("requestsPerMinute"),
        daily_tokens: get("dailyTokens"),
        daily_input_tokens: get("dailyInputTokens"),
        daily_output_tokens: get("dailyOutputTokens"),
        monthly_tokens: get("monthlyTokens"),
        monthly_input_tokens: get("monthlyInputTokens"),
        monthly_output_tokens: get("monthlyOutputTokens"),
        daily_cost_usd: raw.get("dailyCostUsd").and_then(positive_money),
        allowed_models: allowed,
        prices,
    }
}

pub fn estimate_tokens(text: &str) -> u64 {
    (text.chars().count() as u64).div_ceil(4)
}

pub fn price_for<'a>(limits: &'a Limits, model: &str) -> Option<&'a Price> {
    limits.prices.get(model).or_else(|| limits.prices.get("*"))
}

pub fn cost_of(limits: &Limits, model: &str, input: u64, output: u64, reported: Option<f64>) -> f64 {
    if let Some(cost) = reported.filter(|c| c.is_finite()) {
        return cost;
    }
    match price_for(limits, model) {
        Some(price) => (input as f64 * price.input + output as f64 * price.output) / 1e6,
        None => 0.0,
    }
}

pub fn fmt_num(n: u64) -> String {
    let digits = n.to_string();
    let mut out = String::new();
    for (i, ch) in digits.chars().enumerate() {
        if i > 0 && (digits.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(ch);
    }
    out
}

pub fn evaluate(limits: &Limits, model: &str, snapshot: &Snapshot, max_tokens: Option<u64>, recent: u64) -> Verdict {
    let mut effective = max_tokens;
    if let Some(cap) = limits.max_tokens_per_request {
        if effective.is_none_or(|wanted| wanted > cap) {
            effective = Some(cap);
        }
    }
    let allow = Verdict { ok: true, reason: None, code: None, max_tokens: effective };
    if !limits.enforce {
        return allow;
    }
    let deny = |reason: String, code: &'static str| Verdict { ok: false, reason: Some(reason), code: Some(code), max_tokens: effective };
    if !limits.allowed_models.is_empty() && !limits.allowed_models.iter().any(|m| m == model) {
        let shown = if model.is_empty() { "(default)" } else { model };
        return deny(format!("model {shown} is not on the allowed list"), "model");
    }
    if let Some(rpm) = limits.requests_per_minute {
        if recent >= rpm {
            return deny(format!("rate limit of {rpm} requests per minute reached"), "rpm");
        }
    }
    let day = &snapshot.today;
    let month = &snapshot.month;
    let checks: [(Option<u64>, u64, &str, &'static str); 6] = [
        (limits.daily_tokens, day.tokens(), "daily token budget", "dailyTokens"),
        (limits.daily_input_tokens, day.input, "daily input token budget", "dailyInputTokens"),
        (limits.daily_output_tokens, day.output, "daily output token budget", "dailyOutputTokens"),
        (limits.monthly_tokens, month.tokens(), "monthly token budget", "monthlyTokens"),
        (limits.monthly_input_tokens, month.input, "monthly input token budget", "monthlyInputTokens"),
        (limits.monthly_output_tokens, month.output, "monthly output token budget", "monthlyOutputTokens"),
    ];
    for (cap, used, label, code) in checks {
        if let Some(cap) = cap {
            if used >= cap {
                return deny(format!("{label} used up ({} of {})", fmt_num(used), fmt_num(cap)), code);
            }
        }
    }
    if let Some(cap) = limits.daily_cost_usd {
        if day.cost >= cap {
            return deny(format!("daily cost cap of ${cap} reached (${:.4} spent)", day.cost), "cost");
        }
    }
    allow
}

pub fn remaining_cost(limits: &Limits, snapshot: &Snapshot) -> Option<f64> {
    if !limits.enforce {
        return None;
    }
    limits.daily_cost_usd.map(|cap| (cap - snapshot.today.cost).max(0.0))
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct UserLimits {
    pub user_daily_tokens: Option<u64>,
    pub user_daily_requests: Option<u64>,
}

pub fn evaluate_user(settings: &UserLimits, tokens_today: u64, requests_today: u64) -> Result<(), String> {
    if let Some(cap) = settings.user_daily_tokens.filter(|n| *n > 0) {
        if tokens_today >= cap {
            return Err(format!("your daily AI allowance of {} tokens is used up", fmt_num(cap)));
        }
    }
    if let Some(cap) = settings.user_daily_requests.filter(|n| *n > 0) {
        if requests_today >= cap {
            return Err(format!("your daily AI allowance of {} requests is used up", fmt_num(cap)));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn snap() -> Snapshot {
        Snapshot {
            today: Bucket { input: 600, output: 400, cost: 0.2, ..Bucket::default() },
            month: Bucket { input: 5000, output: 3000, ..Bucket::default() },
        }
    }

    fn code(raw: Value, model: &str, max: Option<u64>, recent: u64) -> Verdict {
        evaluate(&normalize(&raw), model, &snap(), max, recent)
    }

    #[test]
    fn limits_are_normalized_and_junk_is_dropped() {
        let l = normalize(&json!({
            "dailyTokens": "1000", "monthlyTokens": -5, "requestsPerMinute": "x", "allowedModels": "gpt-4o, bad!model, gpt-4o",
            "dailyCostUsd": "0.5", "prices": {"gpt-4o": {"input": 2.5, "output": 10}, "": {"input": 1}}
        }));
        assert_eq!(l.daily_tokens, Some(1000));
        assert_eq!(l.monthly_tokens, None);
        assert_eq!(l.requests_per_minute, None);
        assert_eq!(l.allowed_models, vec!["gpt-4o".to_string()]);
        assert_eq!(l.daily_cost_usd, Some(0.5));
        assert_eq!(l.prices.keys().cloned().collect::<Vec<_>>(), vec!["gpt-4o".to_string()]);
        assert!(l.enforce);
        let out = serde_json::to_value(&l).unwrap();
        assert_eq!(out["dailyTokens"], 1000);
        assert!(out["monthlyTokens"].is_null());
    }

    #[test]
    fn evaluate_enforces_models_rpm_budgets_and_cost() {
        assert_eq!(code(json!({"allowedModels": ["m2"]}), "m1", None, 0).code, Some("model"));
        assert_eq!(code(json!({"requestsPerMinute": 3}), "m1", None, 3).code, Some("rpm"));
        assert!(code(json!({"requestsPerMinute": 3}), "m1", None, 2).ok);
        assert_eq!(code(json!({"dailyTokens": 1000}), "m1", None, 0).code, Some("dailyTokens"));
        assert!(code(json!({"dailyTokens": 1001}), "m1", None, 0).ok);
        assert_eq!(code(json!({"dailyOutputTokens": 400}), "m1", None, 0).code, Some("dailyOutputTokens"));
        assert_eq!(code(json!({"monthlyInputTokens": 5000}), "m1", None, 0).code, Some("monthlyInputTokens"));
        assert!(code(json!({"monthlyTokens": 9000}), "m1", None, 0).ok);
        assert_eq!(code(json!({"dailyCostUsd": 0.2}), "m1", None, 0).code, Some("cost"));
        assert!(code(json!({"dailyTokens": 10, "enforce": false}), "m1", None, 0).ok);
        assert_eq!(code(json!({"maxTokensPerRequest": 256}), "m1", Some(2048), 0).max_tokens, Some(256));
        assert_eq!(code(json!({"maxTokensPerRequest": 256}), "m1", Some(100), 0).max_tokens, Some(100));
        let left = remaining_cost(&normalize(&json!({"dailyCostUsd": 0.5})), &snap()).unwrap();
        assert_eq!(format!("{left:.2}"), "0.30");
        let msg = code(json!({"dailyTokens": 1000}), "m1", None, 0).reason.unwrap();
        assert_eq!(msg, "daily token budget used up (1,000 of 1,000)");
    }

    #[test]
    fn cost_uses_the_reported_value_first_then_the_price_table() {
        let l = normalize(&json!({"prices": {"m1": {"input": 3, "output": 15}, "*": {"input": 1, "output": 1}}}));
        assert_eq!(cost_of(&l, "m1", 1_000_000, 1_000_000, None), 18.0);
        assert_eq!(cost_of(&l, "other", 1_000_000, 0, None), 1.0);
        assert_eq!(cost_of(&l, "m1", 1_000_000, 0, Some(0.01)), 0.01);
        assert_eq!(estimate_tokens("abcdefgh"), 2);
    }

    #[test]
    fn user_allowance() {
        let s = UserLimits { user_daily_tokens: None, user_daily_requests: Some(1) };
        assert!(evaluate_user(&s, 0, 0).is_ok());
        assert!(evaluate_user(&s, 0, 1).unwrap_err().contains("allowance"));
    }
}
