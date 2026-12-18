use serde_json::{json, Value};

use crate::parse::PackageRef;
use crate::CveError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OsvHit {
    pub osv_id: String,
    pub severity: String,
    pub package: String,
    pub ecosystem: String,
    pub installed_version: String,
    pub fixed_version: Option<String>,
    pub lockfile: String,
}

pub async fn query_osv(client: &reqwest::Client, packages: &[PackageRef]) -> Result<Vec<OsvHit>, CveError> {
    let mut hits = Vec::new();
    for chunk in packages.chunks(100) {
        let body = json!({
            "queries": chunk.iter().map(|package| json!({
                "version": package.version,
                "package": {"name": package.name, "ecosystem": package.ecosystem}
            })).collect::<Vec<_>>()
        });
        let response = client
            .post("https://api.osv.dev/v1/querybatch")
            .json(&body)
            .send()
            .await?;
        let status = response.status();
        let text = response.text().await?;
        if !status.is_success() {
            return Err(CveError::Message(format!("osv status {}", status.as_u16())));
        }
        hits.extend(parse_osv_body(&text, chunk).map_err(CveError::Message)?);
    }
    Ok(hits)
}

pub fn parse_osv_body(text: &str, packages: &[PackageRef]) -> Result<Vec<OsvHit>, String> {
    let value: Value = serde_json::from_str(text).map_err(|err| err.to_string())?;
    let results = value
        .get("results")
        .and_then(|item| item.as_array())
        .ok_or_else(|| "osv response missing results".to_string())?;
    let mut hits = Vec::new();
    for (package, result) in packages.iter().zip(results.iter()) {
        let Some(vulns) = result.get("vulns").and_then(|item| item.as_array()) else {
            continue;
        };
        for vuln in vulns {
            let Some(id) = vuln.get("id").and_then(|item| item.as_str()) else {
                continue;
            };
            hits.push(OsvHit {
                osv_id: id.to_string(),
                severity: severity_of(vuln),
                package: package.name.clone(),
                ecosystem: package.ecosystem.clone(),
                installed_version: package.version.clone(),
                fixed_version: fixed_version(vuln, &package.name),
                lockfile: package.lockfile.clone(),
            });
        }
    }
    Ok(hits)
}

fn severity_of(vuln: &Value) -> String {
    if let Some(text) = vuln
        .pointer("/database_specific/severity")
        .and_then(|item| item.as_str())
    {
        return text.to_lowercase();
    }
    vuln.pointer("/severity/0/score")
        .and_then(|item| item.as_str())
        .unwrap_or("unknown")
        .to_lowercase()
}

fn fixed_version(vuln: &Value, package: &str) -> Option<String> {
    let affected = vuln.get("affected")?.as_array()?;
    for item in affected {
        let name = item.pointer("/package/name").and_then(|value| value.as_str());
        if name.is_some_and(|name| name != package) {
            continue;
        }
        let ranges = item.get("ranges").and_then(|value| value.as_array())?;
        for range in ranges {
            let events = range.get("events").and_then(|value| value.as_array())?;
            for event in events {
                if let Some(fixed) = event.get("fixed").and_then(|value| value.as_str()) {
                    return Some(fixed.to_string());
                }
            }
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_fixed_version_from_a_batch_result() {
        let packages = [PackageRef {
            name: "left-pad".into(),
            ecosystem: "npm".into(),
            version: "1.0.0".into(),
            lockfile: "package-lock.json".into(),
        }];
        let body = r#"{
          "results": [{
            "vulns": [{
              "id": "GHSA-test-1111",
              "database_specific": {"severity": "HIGH"},
              "affected": [{
                "package": {"name": "left-pad", "ecosystem": "npm"},
                "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.3.1"}]}]
              }]
            }]
          }]
        }"#;
        let hits = parse_osv_body(body, &packages).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].osv_id, "GHSA-test-1111");
        assert_eq!(hits[0].severity, "high");
        assert_eq!(hits[0].fixed_version.as_deref(), Some("1.3.1"));
    }
}
