use serde_json::{json, Value};

pub struct Template {
    pub key: &'static str,
    pub name: &'static str,
    pub summary: &'static str,
    pub icon: &'static str,
}

pub const TEMPLATES: &[Template] = &[
    Template { key: "brute-force-block", name: "Block brute force sources for 24h", summary: "When someone hammers a login, deny their address at the proxy for a day and tell the team.", icon: "ban" },
    Template { key: "page-critical", name: "Page on critical alerts", summary: "Every critical alert goes straight to your on-call destination with the details.", icon: "bell" },
    Template { key: "arcade-agents", name: "Trap players: AI agents in the arcade", summary: "When an AI agent is caught playing the arcade trap, notify and keep it busy: no block, just watch.", icon: "gamepad" },
    Template { key: "honeytoken-response", name: "Honeytoken used: block, incident, AI summary", summary: "The bait credential was used. Block the source, open an incident and ask the AI for a summary.", icon: "key" },
    Template { key: "sigma-critical", name: "Sigma critical: incident and notify", summary: "A critical threat-intel or Sigma match opens an incident and notifies the team.", icon: "satellite-dish" },
    Template { key: "daily-digest", name: "Daily digest of open incidents", summary: "Every morning at 08:00 UTC, send a list of incidents that are still open.", icon: "calendar" },
];

pub fn get(key: &str) -> Option<&'static Template> {
    TEMPLATES.iter().find(|t| t.key == key)
}

pub fn definition(key: &str, destination: Option<&str>) -> Option<Value> {
    let dest = destination.unwrap_or("");
    let def = match key {
        "brute-force-block" => json!({
            "name": "Block brute force sources for 24h",
            "description": "Denies the source of a brute force or credential stuffing attack for 24 hours and notifies the team.",
            "trigger": {"type": "behavior", "events": ["created"], "filters": {"rules": "behavior.brute_force, behavior.credential_stuffing, behavior.repeated_failures, host.ssh_bruteforce"}},
            "conditions": {"match": "all", "rules": [{"field": "alert.ip", "op": "exists", "value": ""}]},
            "steps": [
                {"id": "enrich", "name": "Look up the source", "action": "enrich_ip", "params": {"ip": "{{alert.ip}}"}},
                {"id": "block", "name": "Block for 24 hours", "action": "block_ip", "params": {"ip": "{{alert.ip}}", "durationMinutes": 1440, "allowPrivate": false}},
                {"id": "tag", "name": "Tag the alert", "action": "tag_alert", "params": {"tags": "auto-blocked"}},
                {"id": "notify", "name": "Tell the team", "action": "notify", "continueOnError": true, "params": {
                    "destination": dest,
                    "subject": "Blocked {{alert.ip}} for 24h: {{alert.title}}",
                    "text": "{{alert.title}} from {{alert.ip}} ({{steps.enrich.countryName|default:\"unknown country\"}}, {{steps.enrich.org|default:\"unknown network\"}}).\nThe address is denied at the proxy until {{steps.block.expiresAt}}.",
                    "severity": "{{alert.severity}}"}}
            ],
            "settings": {"maxRunsPerHour": 120}
        }),
        "page-critical" => json!({
            "name": "Page on critical alerts",
            "description": "Sends every critical alert to the on-call destination.",
            "trigger": {"type": "alert", "events": ["created"], "filters": {"severities": ["critical"]}},
            "steps": [
                {"id": "page", "name": "Page on-call", "action": "notify", "params": {
                    "destination": dest,
                    "subject": "[CRITICAL] {{alert.title}}",
                    "text": "{{alert.description}}\nService: {{alert.service}}\nSource: {{alert.ip|default:\"unknown\"}}\nMITRE: {{alert.mitreTechniques|join:\", \"}}\n{{alert.link}}",
                    "severity": "critical"}},
                {"id": "ack", "name": "Mark as acknowledged", "action": "set_alert_status", "params": {"status": "acknowledged", "notes": "Paged by playbook"}}
            ],
            "settings": {"maxRunsPerHour": 30}
        }),
        "arcade-agents" => json!({
            "name": "Trap players: AI agents in the arcade",
            "description": "AI agents that play the arcade trap are left playing (they waste their own time) while the team is told.",
            "trigger": {"type": "arcade", "events": ["created", "updated"], "filters": {"rules": "arcade_trap", "verdicts": ["agent", "likely_agent"]}},
            "steps": [
                {"id": "enrich", "name": "Look up the player", "action": "enrich_ip", "params": {"ip": "{{alert.ip}}"}},
                {"id": "tag", "name": "Tag as AI agent", "action": "tag_alert", "params": {"tags": "ai-agent, keep-watching"}},
                {"id": "note", "name": "Leave a note", "action": "add_note", "params": {"target": "alert", "text": "AI agent in the arcade from {{alert.ip}} ({{steps.enrich.org|default:\"unknown network\"}}). Not blocked on purpose: keep watching."}},
                {"id": "notify", "name": "Tell the team", "action": "notify", "continueOnError": true, "params": {
                    "destination": dest,
                    "subject": "AI agent trapped in the arcade ({{alert.ip}})",
                    "text": "{{alert.title}}\n{{alert.description}}\nWe are letting it play. {{alert.link}}",
                    "severity": "high"}}
            ],
            "settings": {"maxRunsPerHour": 20}
        }),
        "honeytoken-response" => json!({
            "name": "Honeytoken used: block, incident, AI summary",
            "description": "The bait credential only exists in decoys, so anyone presenting it is hostile.",
            "trigger": {"type": "arcade", "events": ["created"], "filters": {"rules": "honeytoken"}},
            "steps": [
                {"id": "block", "name": "Block the source", "action": "block_ip", "params": {"ip": "{{alert.ip}}", "durationMinutes": 0}},
                {"id": "incident", "name": "Open an incident", "action": "create_incident", "params": {"title": "Honeytoken used from {{alert.ip}}", "severity": "critical", "summary": "{{alert.description}}", "mode": "reuse"}},
                {"id": "rotate", "name": "Rotate the bait", "action": "rotate_bait", "params": {}},
                {"id": "ai", "name": "AI summary", "action": "ai_investigate", "continueOnError": true, "timeoutSecs": 120, "params": {
                    "prompt": "A honeytoken (a fake credential that only exists in decoy files) was used.\nAlert: {{alert.title}}\nSource IP: {{alert.ip}}\nPath: {{alert.path}}\nDetails: {{alert.description}}\nSummarize what the attacker likely did before this and what to check next, in 5 bullet points.",
                    "saveTo": "incident"}}
            ],
            "settings": {"maxRunsPerHour": 60}
        }),
        "sigma-critical" => json!({
            "name": "Sigma critical: incident and notify",
            "description": "A critical Sigma or threat-intel match becomes an incident and the team is notified.",
            "trigger": {"type": "intel", "events": ["created"], "filters": {"minSeverity": "critical"}},
            "steps": [
                {"id": "incident", "name": "Open an incident", "action": "create_incident", "params": {"title": "{{alert.title}}", "severity": "critical", "summary": "{{alert.description}}", "mode": "reuse"}},
                {"id": "notify", "name": "Tell the team", "action": "notify", "params": {
                    "destination": dest,
                    "subject": "[CRITICAL] {{alert.title}}",
                    "text": "{{alert.description}}\nIncident: {{steps.incident.id}}\n{{alert.link}}",
                    "severity": "critical"}}
            ],
            "settings": {"maxRunsPerHour": 30}
        }),
        "daily-digest" => json!({
            "name": "Daily digest of open incidents",
            "description": "Sends the list of open incidents every morning.",
            "trigger": {"type": "schedule", "cron": "0 8 * * *"},
            "steps": [
                {"id": "open", "name": "Collect open incidents", "action": "find_incidents", "params": {"status": "active", "limit": 50}},
                {"id": "check", "name": "Anything open?", "action": "branch", "if": {"match": "all", "rules": [{"field": "steps.open.count", "op": "gt", "value": 0}]},
                 "then": [{"id": "send", "name": "Send the digest", "action": "notify", "params": {
                    "destination": dest,
                    "subject": "Symbiote digest: {{steps.open.count}} open incidents",
                    "text": "Open incidents on {{now}}:\n{{steps.open.text}}",
                    "severity": "low"}}],
                 "else": [{"id": "quiet", "name": "Nothing to send", "action": "stop", "params": {"status": "succeeded", "reason": "No open incidents"}}]}
            ],
            "settings": {"maxRunsPerHour": 10}
        }),
        _ => return None,
    };
    Some(def)
}

pub fn list() -> Value {
    Value::Array(
        TEMPLATES
            .iter()
            .map(|t| json!({"key": t.key, "name": t.name, "summary": t.summary, "icon": t.icon, "definition": definition(t.key, None)}))
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::playbooks::model::{parse, validate};

    #[test]
    fn every_template_is_valid_once_a_destination_is_picked() {
        for t in TEMPLATES {
            let def = parse(&definition(t.key, Some("dest-1")).unwrap()).unwrap();
            let report = validate(&def);
            assert!(report.ok(), "{}: {}", t.key, report.summary());
            assert_eq!(def.name, t.name);
        }
    }
}
