use serde_json::{json, Value};

use super::schema::{norm_severity, Record, Stream};

#[derive(Debug, Clone, Default)]
pub struct Message {
    pub title: String,
    pub text: String,
    pub severity: String,
    pub link: Option<String>,
    pub fields: Vec<(String, String)>,
    pub timestamp: String,
    pub dedup: Option<String>,
    pub resolve: bool,
    pub source: Option<String>,
}

pub fn clip(text: &str, max: usize) -> String {
    if text.chars().count() <= max {
        return text.to_string();
    }
    let mut out: String = text.chars().take(max.saturating_sub(1)).collect();
    out.push('…');
    out
}

pub fn color(sev: &str) -> &'static str {
    match norm_severity(sev) {
        "critical" => "#B91C1C",
        "high" => "#EA580C",
        "medium" => "#CA8A04",
        "low" => "#2563EB",
        _ => "#64748B",
    }
}

fn emoji(sev: &str, resolve: bool) -> &'static str {
    if resolve {
        return "✅";
    }
    match norm_severity(sev) {
        "critical" => "🟥",
        "high" => "🟧",
        "medium" => "🟨",
        "low" => "🟦",
        _ => "⬜",
    }
}

pub fn from_record(record: &Record) -> Message {
    let mut fields = vec![("Severity".to_string(), record.severity.clone())];
    if let Some(rule) = &record.rule {
        fields.push(("Rule".into(), rule.clone()));
    }
    if let Some(service) = &record.service {
        fields.push(("Service".into(), service.clone()));
    }
    if let Some(ip) = &record.ip {
        let geo = record.geo.as_ref().and_then(|g| g.country.clone()).map(|c| format!(" ({c})")).unwrap_or_default();
        fields.push(("Source IP".into(), format!("{ip}{geo}")));
    }
    if !record.techniques.is_empty() {
        fields.push(("MITRE".into(), record.techniques.join(", ")));
    }
    if let Some(req) = &record.request {
        let line = format!("{} {}{}", req.method.clone().unwrap_or_default(), req.path.clone().unwrap_or_default(), req.status.map(|s| format!(" → {s}")).unwrap_or_default());
        fields.push(("Request".into(), line.trim().to_string()));
    }
    if let Some(actor) = &record.actor {
        fields.push(("Actor".into(), actor.clone()));
    }
    if let Some(status) = &record.status {
        fields.push(("Status".into(), status.clone()));
    }
    let prefix = match (record.stream, record.action.as_str()) {
        (_, "resolved") => "Resolved: ",
        (Stream::Incidents, "created") => "New incident: ",
        (Stream::Incidents, _) => "Incident updated: ",
        (Stream::Alerts | Stream::Host, "updated") => "Updated: ",
        (Stream::Requests, "blocked") => "Blocked: ",
        _ => "",
    };
    Message {
        title: format!("{prefix}{}", record.title),
        text: record.message.clone(),
        severity: record.severity.clone(),
        link: record.link.clone(),
        fields,
        timestamp: record.timestamp.clone(),
        dedup: Some(record.id.clone()),
        resolve: record.is_resolution(),
        source: record.service.clone(),
    }
}

pub fn digest(records: &[Record], dropped: usize, link: Option<&str>) -> Message {
    let total = records.len() + dropped;
    let worst = records.iter().map(|r| r.severity.as_str()).max_by_key(|s| super::schema::severity_rank(s)).unwrap_or("info").to_string();
    let mut lines: Vec<String> = records
        .iter()
        .take(15)
        .map(|r| format!("{} [{}] {}{}", emoji(&r.severity, r.is_resolution()), r.severity.to_uppercase(), clip(&r.title, 140), r.ip.as_ref().map(|ip| format!(" · {ip}")).unwrap_or_default()))
        .collect();
    if total > lines.len() {
        lines.push(format!("…and {} more", total - lines.len()));
    }
    let mut by_sev: Vec<(String, String)> = Vec::new();
    for sev in ["critical", "high", "medium", "low", "info"] {
        let n = records.iter().filter(|r| r.severity == sev).count();
        if n > 0 {
            by_sev.push((sev.to_string(), n.to_string()));
        }
    }
    Message {
        title: format!("Symbiote digest: {total} event{}", if total == 1 { "" } else { "s" }),
        text: lines.join("\n"),
        severity: worst,
        link: link.map(str::to_string),
        fields: by_sev,
        timestamp: chrono::Utc::now().to_rfc3339(),
        dedup: None,
        resolve: false,
        source: None,
    }
}

pub fn slack(msg: &Message) -> Value {
    let head = format!("{} {}", emoji(&msg.severity, msg.resolve), msg.title);
    let mut blocks = vec![
        json!({"type": "header", "text": {"type": "plain_text", "text": clip(&head, 150), "emoji": true}}),
        json!({"type": "section", "text": {"type": "mrkdwn", "text": clip(&slack_escape(&msg.text), 2900)}}),
    ];
    if !msg.fields.is_empty() {
        let fields: Vec<Value> = msg.fields.iter().take(10).map(|(k, v)| json!({"type": "mrkdwn", "text": clip(&format!("*{}*\n{}", slack_escape(k), slack_escape(v)), 1990)})).collect();
        blocks.push(json!({"type": "section", "fields": fields}));
    }
    blocks.push(json!({"type": "context", "elements": [{"type": "mrkdwn", "text": format!("Symbiote · {}", msg.timestamp)}]}));
    if let Some(link) = &msg.link {
        blocks.push(json!({"type": "actions", "elements": [{"type": "button", "text": {"type": "plain_text", "text": "Open in Symbiote"}, "url": link}]}));
    }
    json!({
        "text": clip(&format!("[{}] {}", msg.severity.to_uppercase(), msg.title), 300),
        "blocks": blocks,
    })
}

pub fn slack_escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;")
}

pub fn teams(msg: &Message) -> Value {
    let style = match norm_severity(&msg.severity) {
        "critical" | "high" => "attention",
        "medium" => "warning",
        _ if msg.resolve => "good",
        _ => "accent",
    };
    let mut body = vec![
        json!({"type": "TextBlock", "text": clip(&msg.title, 300), "weight": "Bolder", "size": "Medium", "wrap": true, "color": style}),
        json!({"type": "TextBlock", "text": clip(&msg.text, 4000), "wrap": true}),
    ];
    if !msg.fields.is_empty() {
        body.push(json!({"type": "FactSet", "facts": msg.fields.iter().take(12).map(|(k, v)| json!({"title": k, "value": clip(v, 500)})).collect::<Vec<_>>()}));
    }
    body.push(json!({"type": "TextBlock", "text": format!("Symbiote · {}", msg.timestamp), "isSubtle": true, "size": "Small", "wrap": true}));
    let mut card = json!({
        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
        "type": "AdaptiveCard",
        "version": "1.4",
        "msteams": {"width": "Full"},
        "body": body,
    });
    if let Some(link) = &msg.link {
        card["actions"] = json!([{"type": "Action.OpenUrl", "title": "Open in Symbiote", "url": link}]);
    }
    json!({"type": "message", "attachments": [{"contentType": "application/vnd.microsoft.card.adaptive", "contentUrl": Value::Null, "content": card}]})
}

pub fn discord(msg: &Message) -> Value {
    let color = u32::from_str_radix(color(&msg.severity).trim_start_matches('#'), 16).unwrap_or(0x64748B);
    let mut embed = json!({
        "title": clip(&format!("{} {}", emoji(&msg.severity, msg.resolve), msg.title), 256),
        "description": clip(&msg.text, 4000),
        "color": if msg.resolve { 0x15803D } else { color },
        "fields": msg.fields.iter().take(25).map(|(k, v)| json!({"name": clip(k, 256), "value": clip(if v.is_empty() { "-" } else { v }, 1024), "inline": true})).collect::<Vec<_>>(),
        "footer": {"text": "Symbiote"},
    });
    if chrono::DateTime::parse_from_rfc3339(&msg.timestamp).is_ok() {
        embed["timestamp"] = json!(msg.timestamp);
    }
    if let Some(link) = &msg.link {
        embed["url"] = json!(link);
    }
    json!({"username": "Symbiote", "embeds": [embed], "allowed_mentions": {"parse": []}})
}

pub fn html_escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

pub fn telegram(msg: &Message, chat_id: &str) -> Value {
    let mut text = format!("{} <b>{}</b>\n{}", emoji(&msg.severity, msg.resolve), html_escape(&msg.title), html_escape(&msg.text));
    for (k, v) in msg.fields.iter().take(10) {
        text.push_str(&format!("\n<b>{}</b>: {}", html_escape(k), html_escape(v)));
    }
    if let Some(link) = &msg.link {
        text.push_str(&format!("\n<a href=\"{}\">Open in Symbiote</a>", html_escape(link)));
    }
    json!({"chat_id": chat_id, "text": clip(&text, 4000), "parse_mode": "HTML", "disable_web_page_preview": true})
}

pub fn pagerduty_severity(sev: &str) -> &'static str {
    match norm_severity(sev) {
        "critical" => "critical",
        "high" => "error",
        "medium" => "warning",
        _ => "info",
    }
}

pub fn pagerduty(msg: &Message, routing_key: &str) -> Value {
    let dedup = clip(msg.dedup.as_deref().unwrap_or(&msg.title), 255);
    if msg.resolve {
        return json!({"routing_key": routing_key, "event_action": "resolve", "dedup_key": dedup});
    }
    let details: serde_json::Map<String, Value> = msg.fields.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
    let mut out = json!({
        "routing_key": routing_key,
        "event_action": "trigger",
        "dedup_key": dedup,
        "payload": {
            "summary": clip(&msg.title, 1024),
            "source": msg.source.clone().unwrap_or_else(|| "symbiote".into()),
            "severity": pagerduty_severity(&msg.severity),
            "timestamp": msg.timestamp,
            "component": "symbiote",
            "custom_details": Value::Object(details),
        },
        "client": "Symbiote",
    });
    if let Some(link) = &msg.link {
        out["client_url"] = json!(link);
        out["links"] = json!([{"href": link, "text": "Open in Symbiote"}]);
    }
    out
}

pub fn opsgenie_priority(sev: &str) -> &'static str {
    match norm_severity(sev) {
        "critical" => "P1",
        "high" => "P2",
        "medium" => "P3",
        "low" => "P4",
        _ => "P5",
    }
}

pub fn opsgenie(msg: &Message) -> Value {
    if msg.resolve {
        return json!({"source": "Symbiote", "note": "Resolved in Symbiote"});
    }
    let details: serde_json::Map<String, Value> = msg.fields.iter().take(20).map(|(k, v)| (k.clone(), json!(clip(v, 500)))).collect();
    let mut out = json!({
        "message": clip(&msg.title, 130),
        "description": clip(&msg.text, 15000),
        "priority": opsgenie_priority(&msg.severity),
        "source": "Symbiote",
        "tags": ["symbiote", norm_severity(&msg.severity)],
        "details": Value::Object(details),
    });
    if let Some(alias) = &msg.dedup {
        out["alias"] = json!(clip(alias, 512));
    }
    out
}

pub fn email_html(msg: &Message) -> String {
    let rows: String = msg
        .fields
        .iter()
        .map(|(k, v)| format!("<tr><td style=\"padding:4px 12px 4px 0;color:#64748b\">{}</td><td style=\"padding:4px 0\">{}</td></tr>", html_escape(k), html_escape(v)))
        .collect();
    let link = msg.link.as_ref().map(|l| format!("<p><a href=\"{0}\" style=\"color:#2563eb\">Open in Symbiote</a></p>", html_escape(l))).unwrap_or_default();
    format!(
        "<!doctype html><html><body style=\"font-family:system-ui,sans-serif;color:#0f172a\"><div style=\"border-left:4px solid {};padding:8px 16px\"><h2 style=\"margin:0 0 8px\">{}</h2><p style=\"white-space:pre-wrap\">{}</p><table>{}</table>{}</div><p style=\"color:#94a3b8;font-size:12px\">Symbiote · {}</p></body></html>",
        color(&msg.severity),
        html_escape(&msg.title),
        html_escape(&msg.text),
        rows,
        link,
        html_escape(&msg.timestamp)
    )
}

pub fn email_text(msg: &Message) -> String {
    let mut out = format!("{}\n\n{}\n", msg.title, msg.text);
    for (k, v) in &msg.fields {
        out.push_str(&format!("\n{k}: {v}"));
    }
    if let Some(link) = &msg.link {
        out.push_str(&format!("\n\n{link}"));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::super::schema::from_alert;
    use super::*;

    fn msg(resolve: bool) -> Message {
        let mut r = from_alert(
            "created",
            &json!({"id": "a-9", "title": "Brute <force>", "description": "40 failed logins & counting", "severity": "high", "status": "new", "ipAddress": "198.51.100.4", "rule": "auth_bruteforce", "mitreTechniques": ["T1110"], "service": "app"}),
        )
        .unwrap_or_else(|| unreachable!());
        r.link = Some("https://soc.example/#alerts".into());
        if resolve {
            r.action = "resolved".into();
        }
        from_record(&r)
    }

    #[test]
    fn slack_block_kit_shape() {
        let body = slack(&msg(false));
        let blocks = body["blocks"].as_array().cloned().unwrap_or_default();
        assert_eq!(blocks[0]["type"], "header");
        assert_eq!(blocks[0]["text"]["type"], "plain_text");
        assert!(blocks[1]["text"]["text"].as_str().unwrap_or("").contains("&amp; counting"));
        assert_eq!(blocks[2]["fields"][0]["text"], "*Severity*\nhigh");
        assert_eq!(blocks.last().map(|b| b["elements"][0]["url"].clone()), Some(json!("https://soc.example/#alerts")));
        assert!(body["text"].as_str().unwrap_or("").starts_with("[HIGH]"));
    }

    #[test]
    fn teams_adaptive_card_shape() {
        let body = teams(&msg(false));
        assert_eq!(body["type"], "message");
        let att = &body["attachments"][0];
        assert_eq!(att["contentType"], "application/vnd.microsoft.card.adaptive");
        assert_eq!(att["content"]["type"], "AdaptiveCard");
        assert_eq!(att["content"]["version"], "1.4");
        assert_eq!(att["content"]["body"][0]["color"], "attention");
        assert_eq!(att["content"]["body"][2]["type"], "FactSet");
        assert_eq!(att["content"]["actions"][0]["type"], "Action.OpenUrl");
    }

    #[test]
    fn pagerduty_trigger_and_resolve_share_the_dedup_key() {
        let trigger = pagerduty(&msg(false), "rk");
        assert_eq!(trigger["event_action"], "trigger");
        assert_eq!(trigger["dedup_key"], "a-9");
        assert_eq!(trigger["payload"]["severity"], "error");
        assert_eq!(trigger["payload"]["source"], "app");
        assert_eq!(trigger["payload"]["custom_details"]["Rule"], "auth_bruteforce");
        let resolve = pagerduty(&msg(true), "rk");
        assert_eq!(resolve, json!({"routing_key": "rk", "event_action": "resolve", "dedup_key": "a-9"}));
    }

    #[test]
    fn discord_telegram_opsgenie_and_email() {
        let d = discord(&msg(false));
        assert_eq!(d["embeds"][0]["color"], 0xEA580C);
        assert_eq!(d["allowed_mentions"]["parse"], json!([]));
        let t = telegram(&msg(false), "-100");
        assert!(t["text"].as_str().unwrap_or("").contains("Brute &lt;force&gt;"));
        assert_eq!(t["parse_mode"], "HTML");
        let o = opsgenie(&msg(false));
        assert_eq!(o["alias"], "a-9");
        assert_eq!(o["priority"], "P2");
        let html = email_html(&msg(false));
        assert!(html.contains("Brute &lt;force&gt;"));
        assert!(email_text(&msg(false)).contains("Rule: auth_bruteforce"));
    }

    #[test]
    fn digest_summarizes_many_records() {
        let records: Vec<Record> = (0..20)
            .map(|i| from_alert("created", &json!({"id": format!("a{i}"), "title": format!("t{i}"), "severity": if i % 2 == 0 { "critical" } else { "low" }})).unwrap_or_else(|| unreachable!()))
            .collect();
        let m = digest(&records, 5, None);
        assert_eq!(m.title, "Symbiote digest: 25 events");
        assert_eq!(m.severity, "critical");
        assert!(m.text.ends_with("…and 10 more"));
        assert_eq!(m.fields[0], ("critical".to_string(), "10".to_string()));
        assert_eq!(clip("abcdef", 4), "abc…");
    }
}
