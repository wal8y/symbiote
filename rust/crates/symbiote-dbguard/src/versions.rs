use std::collections::HashMap;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use serde_json::Value;
use tokio::sync::Mutex;

use crate::Finding;

const TTL: Duration = Duration::from_secs(24 * 3600);

static CACHE: OnceLock<Mutex<HashMap<String, (Instant, Vec<Value>)>>> = OnceLock::new();

async fn cycles(product: &str) -> Result<Vec<Value>, String> {
    let cache = CACHE.get_or_init(|| Mutex::new(HashMap::new()));
    let mut guard = cache.lock().await;
    if let Some((at, data)) = guard.get(product) {
        if at.elapsed() < TTL {
            return Ok(data.clone());
        }
    }
    let client = reqwest::Client::builder()
        .timeout(Duration::from_secs(8))
        .user_agent("symbiote-dbguard")
        .build()
        .map_err(|err| err.to_string())?;
    let data: Vec<Value> = client
        .get(format!("https://endoflife.date/api/{product}.json"))
        .send()
        .await
        .map_err(|err| err.to_string())?
        .error_for_status()
        .map_err(|err| err.to_string())?
        .json()
        .await
        .map_err(|err| err.to_string())?;
    guard.insert(product.to_string(), (Instant::now(), data.clone()));
    Ok(data)
}

pub fn numbers(version: &str) -> Vec<u32> {
    version
        .split(|c: char| !c.is_ascii_digit() && c != '.')
        .find(|part| !part.is_empty())
        .unwrap_or("")
        .split('.')
        .filter_map(|n| n.parse().ok())
        .collect()
}

pub fn cycle_of(product: &str, version: &[u32]) -> String {
    match (product, version) {
        ("postgresql", [major, ..]) if *major >= 10 => major.to_string(),
        (_, [major, minor, ..]) => format!("{major}.{minor}"),
        (_, [major]) => major.to_string(),
        _ => String::new(),
    }
}

pub fn assess(product: &str, version: &str, data: &[Value], today: &str) -> Option<Finding> {
    let current = numbers(version);
    let cycle = cycle_of(product, &current);
    let entry = data.iter().find(|e| e.get("cycle").and_then(Value::as_str) == Some(cycle.as_str()))?;
    let latest = entry.get("latest").and_then(Value::as_str).unwrap_or("");
    let eol_date = entry.get("eol").and_then(Value::as_str);
    let eol_flag = entry.get("eol").and_then(Value::as_bool).unwrap_or(false);
    let ended = eol_flag || eol_date.is_some_and(|d| d <= today);
    let pretty = match product {
        "postgresql" => "PostgreSQL",
        "mariadb" => "MariaDB",
        _ => "MySQL",
    };
    let key = format!("{product}.version");
    if ended {
        let supported = data
            .iter()
            .filter(|e| match e.get("eol") {
                Some(Value::String(d)) => d.as_str() > today,
                Some(Value::Bool(b)) => !b,
                _ => false,
            })
            .filter_map(|e| e.get("cycle").and_then(Value::as_str))
            .collect::<Vec<_>>()
            .join(", ");
        return Some(Finding::new(
            key,
            "version",
            "critical",
            format!("{pretty} {cycle} is end of life"),
            format!(
                "Server runs {pretty} {version}. Release line {cycle} reached end of life{} and no longer receives security fixes. Upgrade to a supported line ({supported}).",
                eol_date.map(|d| format!(" on {d}")).unwrap_or_default()
            ),
        ));
    }
    let newest = numbers(latest);
    if !newest.is_empty() && current < newest {
        return Some(Finding::new(
            key,
            "version",
            "high",
            format!("{pretty} {version} is missing patch releases"),
            format!(
                "The latest {pretty} {cycle} release is {latest}. Patch releases include security fixes; upgrade the server binaries (minor upgrades need no data migration)."
            ),
        ));
    }
    None
}

pub async fn check(product: &str, version: &str) -> Result<Option<Finding>, String> {
    let data = cycles(product).await?;
    let today = chrono::Utc::now().format("%Y-%m-%d").to_string();
    Ok(assess(product, version, &data, &today))
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn data() -> Vec<Value> {
        vec![
            json!({"cycle": "17", "latest": "17.12", "eol": "2029-11-08"}),
            json!({"cycle": "16", "latest": "16.15", "eol": "2028-11-09"}),
            json!({"cycle": "12", "latest": "12.22", "eol": "2024-11-21"}),
        ]
    }

    #[test]
    fn flags_old_patch_levels_and_end_of_life() {
        assert!(assess("postgresql", "16.15", &data(), "2026-12-16").is_none());
        let behind = assess("postgresql", "16.4 (Debian 16.4-1.pgdg120+1)", &data(), "2026-12-16").unwrap();
        assert_eq!(behind.severity, "high");
        assert!(behind.detail.contains("16.15"));
        let eol = assess("postgresql", "12.22", &data(), "2026-12-16").unwrap();
        assert_eq!(eol.severity, "critical");
        assert!(eol.detail.contains("17, 16"));
    }

    #[test]
    fn derives_release_cycles() {
        assert_eq!(cycle_of("postgresql", &numbers("16.4")), "16");
        assert_eq!(cycle_of("mysql", &numbers("8.4.13")), "8.4");
        assert_eq!(cycle_of("mariadb", &numbers("10.11.6-MariaDB-log")), "10.11");
        assert_eq!(cycle_of("postgresql", &numbers("9.6.24")), "9.6");
    }
}
