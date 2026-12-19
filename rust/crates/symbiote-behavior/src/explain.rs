use serde_json::{json, Value};

use crate::profile::Profile;
use crate::signal::Signal;

pub struct Context<'a> {
    pub anomalies: &'a [Signal],
    pub risk_score: u32,
    pub threat_level: &'a str,
    pub endpoint: Option<&'a str>,
    pub ip: Option<&'a str>,
    pub profile: Option<&'a Profile>,
}

pub fn fallback(ctx: &Context<'_>) -> Value {
    let has = |kind: &str| ctx.anomalies.iter().any(|a| a.kind == kind);
    let severest = ctx.anomalies.iter().max_by_key(|a| a.severity);
    let (explanation, actions): (String, Vec<&str>) = if has("sql_injection") || has("sql_timebased") {
        (
            format!("SQL injection attempt on {}.", ctx.endpoint.unwrap_or("an endpoint")),
            vec!["Block source IP", "Review WAF rules", "Audit DB query logs", "Notify SOC lead"],
        )
    } else if has("brute_force") || has("repeated_failures") {
        (
            format!("Brute-force pattern from {}.", ctx.ip.unwrap_or("unknown IP")),
            vec!["Rate-limit IP", "Force MFA", "Reset credentials if compromised"],
        )
    } else if has("security_scanner") || has("file_probe") || has("fingerprint_rotation") {
        (
            format!("Reconnaissance from {}: {}.", ctx.ip.unwrap_or("unknown IP"), severest.map(|s| s.description.as_str()).unwrap_or("scanner activity")),
            vec!["Deny the source IP", "Check which probed paths returned 200", "Watch the profile for follow-up exploitation"],
        )
    } else if let Some(top) = severest {
        (
            format!("{}. Risk {}/100 ({}).", top.description, ctx.risk_score, ctx.threat_level),
            vec!["Investigate in Alert Queue", "Correlate with hunt queries", "Document in incident"],
        )
    } else {
        (format!("Behavioral anomaly detected. Risk score {}.", ctx.risk_score), vec!["Review alert details", "Monitor entity profile"])
    };
    json!({ "explanation": explanation, "actions": actions, "aiPowered": false, "provider": "rules" })
}

pub const SYSTEM: &str = "You are a SOC analyst assistant. Explain detections briefly and recommend concrete next steps. Reply with JSON only.";

pub fn prompt(ctx: &Context<'_>) -> String {
    let list: Vec<String> = ctx
        .anomalies
        .iter()
        .take(12)
        .map(|a| format!("- [{}] {}: {}", a.severity.as_str().to_uppercase(), a.kind, a.description.chars().take(200).collect::<String>()))
        .collect();
    let profile = match ctx.profile {
        Some(p) => format!(
            "\n- Request count: {}\n- Known IPs: {}\n- Known devices: {}\n- Failed logins: {}",
            p.request_count,
            p.known_ips.len(),
            p.known_devices.len(),
            p.failed_attempts
        ),
        None => "No prior profile".into(),
    };
    format!(
        "Analyze this threat detection for a SOC analyst.\n\nRisk: {}/100 ({})\nEndpoint: {}\nIP: {}\n\nANOMALIES:\n{}\n\nPROFILE: {}\n\nRespond in JSON only:\n{{\"explanation\":\"...\",\"actions\":[\"step1\",\"step2\",\"step3\"]}}",
        ctx.risk_score,
        ctx.threat_level,
        ctx.endpoint.map(|e| e.chars().take(300).collect::<String>()).unwrap_or_else(|| "unknown".into()),
        ctx.ip.unwrap_or("unknown"),
        if list.is_empty() { "- none".to_string() } else { list.join("\n") },
        profile
    )
}

pub fn parse_reply(text: &str, provider: &str, model: &str) -> Value {
    let parsed = match (text.find('{'), text.rfind('}')) {
        (Some(start), Some(end)) if end > start => serde_json::from_str::<Value>(&text[start..=end]).ok(),
        _ => None,
    };
    match parsed {
        Some(obj) if obj.is_object() => json!({
            "explanation": obj.get("explanation").and_then(Value::as_str).unwrap_or(""),
            "actions": obj.get("actions").and_then(Value::as_array).map(|a| a.iter().filter_map(Value::as_str).take(10).collect::<Vec<_>>()).unwrap_or_default(),
            "aiPowered": true,
            "provider": provider,
            "model": model,
        }),
        _ => json!({ "explanation": text.trim(), "actions": [], "aiPowered": true, "provider": provider, "model": model }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signal::Level;

    #[test]
    fn rules_explain_sql_injection_and_brute_force() {
        let sqli = [Signal::new("sql_injection", Level::Critical, "x", json!({}), 1.0)];
        let ctx = Context { anomalies: &sqli, risk_score: 90, threat_level: "critical", endpoint: Some("/search"), ip: Some("203.0.113.1"), profile: None };
        let out = fallback(&ctx);
        assert!(out["explanation"].as_str().unwrap().contains("/search"));
        assert_eq!(out["aiPowered"], false);
        let brute = [Signal::new("brute_force", Level::Critical, "x", json!({}), 1.0)];
        let ctx = Context { anomalies: &brute, risk_score: 50, threat_level: "medium", endpoint: None, ip: Some("203.0.113.1"), profile: None };
        assert!(fallback(&ctx)["explanation"].as_str().unwrap().contains("203.0.113.1"));
        assert!(prompt(&ctx).contains("brute_force"));
    }

    #[test]
    fn ai_replies_are_parsed_leniently() {
        let out = parse_reply("Sure: {\"explanation\":\"bad\",\"actions\":[\"a\",\"b\"]} done", "stub", "m");
        assert_eq!(out["explanation"], "bad");
        assert_eq!(out["actions"][1], "b");
        assert_eq!(parse_reply("plain text", "stub", "m")["explanation"], "plain text");
    }
}
