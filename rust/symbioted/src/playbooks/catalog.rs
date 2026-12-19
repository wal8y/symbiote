use serde_json::{json, Value};

pub struct Field {
    pub key: &'static str,
    pub label: &'static str,
    pub kind: &'static str,
    pub required: bool,
    pub default: Option<&'static str>,
    pub help: &'static str,
    pub options: Option<&'static [(&'static str, &'static str)]>,
}

pub struct ActionSpec {
    pub key: &'static str,
    pub label: &'static str,
    pub group: &'static str,
    pub icon: &'static str,
    pub help: &'static str,
    pub side_effect: bool,
    pub network: bool,
    pub needs_subject: bool,
    pub fields: &'static [Field],
}

const fn f(key: &'static str, label: &'static str, kind: &'static str, required: bool, default: Option<&'static str>, help: &'static str) -> Field {
    Field { key, label, kind, required, default, help, options: None }
}

const fn sel(key: &'static str, label: &'static str, default: Option<&'static str>, help: &'static str, options: &'static [(&'static str, &'static str)]) -> Field {
    Field { key, label, kind: "select", required: false, default, help, options: Some(options) }
}

const ALERT_STATUSES: &[(&str, &str)] = &[
    ("new", "New"),
    ("acknowledged", "Acknowledged"),
    ("investigating", "Investigating"),
    ("escalated", "Escalated"),
    ("resolved", "Resolved"),
    ("false_positive", "False positive"),
];
const INCIDENT_STATUSES: &[(&str, &str)] = &[("open", "Open"), ("investigating", "Investigating"), ("contained", "Contained"), ("resolved", "Resolved"), ("closed", "Closed")];
const SEVERITIES: &[(&str, &str)] = &[("low", "Low"), ("medium", "Medium"), ("high", "High"), ("critical", "Critical")];
const TARGETS: &[(&str, &str)] = &[("alert", "The alert"), ("incident", "The incident")];
const AI_TARGETS: &[(&str, &str)] = &[("alert", "Save on the alert"), ("incident", "Save on the incident"), ("none", "Do not save")];

pub const ACTIONS: &[ActionSpec] = &[
    ActionSpec {
        key: "block_ip",
        label: "Block IP address",
        group: "Contain",
        icon: "ban",
        help: "Deny an address at the proxy. Loopback and allowlisted addresses are never blocked; private addresses only when allowed below.",
        side_effect: true,
        network: false,
        needs_subject: false,
        fields: &[
            f("ip", "IP address", "text", true, Some("{{alert.ip}}"), "Usually the alert's source address"),
            f("durationMinutes", "Block for (minutes)", "number", false, Some("1440"), "0 blocks until someone lifts it"),
            f("allowPrivate", "Allow private addresses", "bool", false, Some("false"), "Lets the playbook block 10.x, 192.168.x and similar"),
        ],
    },
    ActionSpec {
        key: "unblock_ip",
        label: "Unblock IP address",
        group: "Contain",
        icon: "unlock",
        help: "Remove an address from the deny list.",
        side_effect: true,
        network: false,
        needs_subject: false,
        fields: &[f("ip", "IP address", "text", true, Some("{{alert.ip}}"), "")],
    },
    ActionSpec {
        key: "exempt_ip",
        label: "Exempt IP from auto-deny",
        group: "Contain",
        icon: "shield-halved",
        help: "Add an address to the allowlist so honeypots and playbooks never deny it.",
        side_effect: true,
        network: false,
        needs_subject: false,
        fields: &[f("ip", "IP address or CIDR", "text", true, None, "")],
    },
    ActionSpec {
        key: "rotate_bait",
        label: "Rotate honeypot bait",
        group: "Contain",
        icon: "rotate",
        help: "Issue a new bait credential for the honeypot decoys. The old one keeps working as a tripwire for nobody.",
        side_effect: true,
        network: false,
        needs_subject: false,
        fields: &[],
    },
    ActionSpec {
        key: "set_alert_status",
        label: "Set alert status",
        group: "Alert",
        icon: "bell",
        help: "Change the status of the alert that started the run.",
        side_effect: true,
        network: false,
        needs_subject: true,
        fields: &[
            Field { key: "status", label: "New status", kind: "select", required: true, default: Some("acknowledged"), help: "", options: Some(ALERT_STATUSES) },
            f("notes", "Notes", "textarea", false, None, "Kept as the resolution notes"),
        ],
    },
    ActionSpec {
        key: "assign_alert",
        label: "Assign alert",
        group: "Alert",
        icon: "user",
        help: "Assign the alert to a person.",
        side_effect: true,
        network: false,
        needs_subject: true,
        fields: &[f("assignee", "Assign to", "text", true, None, "Email or name")],
    },
    ActionSpec {
        key: "tag_alert",
        label: "Tag alert",
        group: "Alert",
        icon: "tag",
        help: "Add tags to the alert.",
        side_effect: true,
        network: false,
        needs_subject: true,
        fields: &[f("tags", "Tags", "text", true, None, "Separate with commas")],
    },
    ActionSpec {
        key: "add_note",
        label: "Add note",
        group: "Alert",
        icon: "note-sticky",
        help: "Write a note on the alert or the incident timeline.",
        side_effect: true,
        network: false,
        needs_subject: true,
        fields: &[sel("target", "Where", Some("alert"), "", TARGETS), f("text", "Note", "textarea", true, None, "")],
    },
    ActionSpec {
        key: "create_incident",
        label: "Create or update incident",
        group: "Incident",
        icon: "file-medical",
        help: "Open an incident for the alert. If the alert already belongs to one, that incident is updated instead (unless you choose Always new).",
        side_effect: true,
        network: false,
        needs_subject: false,
        fields: &[
            f("title", "Title", "text", true, Some("{{alert.title}}"), ""),
            Field { key: "severity", label: "Severity", kind: "select", required: false, default: Some("high"), help: "", options: Some(SEVERITIES) },
            f("summary", "Summary", "textarea", false, None, ""),
            sel("mode", "If the alert already has an incident", Some("reuse"), "", &[("reuse", "Update it"), ("new", "Always new")]),
        ],
    },
    ActionSpec {
        key: "set_incident_status",
        label: "Set incident status",
        group: "Incident",
        icon: "flag",
        help: "Change the status of the incident.",
        side_effect: true,
        network: false,
        needs_subject: true,
        fields: &[Field { key: "status", label: "New status", kind: "select", required: true, default: Some("investigating"), help: "", options: Some(INCIDENT_STATUSES) }, f("note", "Note", "text", false, None, "")],
    },
    ActionSpec {
        key: "escalate",
        label: "Escalate severity",
        group: "Incident",
        icon: "arrow-up",
        help: "Raise the incident severity (one level, or to the level you choose). For an alert, marks it escalated and raises its incident.",
        side_effect: true,
        network: false,
        needs_subject: true,
        fields: &[
            sel("target", "What", Some("incident"), "", TARGETS),
            sel("severity", "To", Some("raise"), "", &[("raise", "One level higher"), ("medium", "Medium"), ("high", "High"), ("critical", "Critical")]),
        ],
    },
    ActionSpec {
        key: "notify",
        label: "Send notification",
        group: "Notify",
        icon: "paper-plane",
        help: "Send a message through one of the destinations set up on the Integrations page.",
        side_effect: true,
        network: true,
        needs_subject: false,
        fields: &[
            f("destination", "Destination", "destination", true, None, ""),
            f("subject", "Subject", "text", true, Some("[{{alert.severity|upper}}] {{alert.title}}"), ""),
            f("text", "Message", "textarea", true, Some("{{alert.description}}\nSource: {{alert.ip|default:\"unknown\"}}"), ""),
            Field { key: "severity", label: "Severity", kind: "select", required: false, default: Some("{{alert.severity|default:\"medium\"}}"), help: "", options: Some(SEVERITIES) },
        ],
    },
    ActionSpec {
        key: "webhook",
        label: "Call a webhook",
        group: "Notify",
        icon: "plug",
        help: "Send JSON to a URL. Private, loopback and cloud metadata addresses are refused unless allowed. Redirects are not followed.",
        side_effect: true,
        network: true,
        needs_subject: false,
        fields: &[
            f("url", "URL", "text", true, None, "https://…"),
            sel("method", "Method", Some("POST"), "", &[("POST", "POST"), ("PUT", "PUT"), ("PATCH", "PATCH")]),
            f("body", "JSON body", "json", false, Some("{\"alert\": \"{{alert.id}}\", \"ip\": \"{{alert.ip}}\"}"), "Values may use {{variables}}"),
            f("authToken", "Bearer token", "secret", false, None, "Stored encrypted"),
            f("allowPrivate", "Allow private network", "bool", false, Some("false"), "For receivers inside your network"),
        ],
    },
    ActionSpec {
        key: "ai_investigate",
        label: "AI investigation",
        group: "Investigate",
        icon: "robot",
        help: "Ask the configured AI provider and save the answer.",
        side_effect: true,
        network: true,
        needs_subject: false,
        fields: &[
            f("prompt", "Question", "textarea", true, Some("Investigate this alert and say what to do next.\nTitle: {{alert.title}}\nSeverity: {{alert.severity}}\nSource IP: {{alert.ip}}\nDetails: {{alert.description}}"), ""),
            sel("saveTo", "Save the answer", Some("alert"), "", AI_TARGETS),
        ],
    },
    ActionSpec {
        key: "enrich_ip",
        label: "Look up IP",
        group: "Investigate",
        icon: "globe",
        help: "Country, network owner, datacenter, Tor and blocklist status from the built-in intelligence. Read only.",
        side_effect: false,
        network: false,
        needs_subject: false,
        fields: &[f("ip", "IP address", "text", true, Some("{{alert.ip}}"), "")],
    },
    ActionSpec {
        key: "find_incidents",
        label: "Find incidents",
        group: "Investigate",
        icon: "magnifying-glass",
        help: "List incidents, for digests and reports. Read only.",
        side_effect: false,
        network: false,
        needs_subject: false,
        fields: &[
            sel("status", "Status", Some("open"), "", &[("open", "Open"), ("investigating", "Investigating"), ("contained", "Contained"), ("active", "Any not closed"), ("all", "All")]),
            f("limit", "At most", "number", false, Some("50"), ""),
        ],
    },
    ActionSpec {
        key: "find_alerts",
        label: "Find alerts",
        group: "Investigate",
        icon: "magnifying-glass",
        help: "List recent alerts. Read only.",
        side_effect: false,
        network: false,
        needs_subject: false,
        fields: &[
            sel("status", "Status", Some("new"), "", &[("new", "New"), ("acknowledged", "Acknowledged"), ("investigating", "Investigating"), ("escalated", "Escalated"), ("any", "Any")]),
            sel("severity", "Severity", Some("any"), "", &[("any", "Any"), ("low", "Low"), ("medium", "Medium"), ("high", "High"), ("critical", "Critical")]),
            f("sinceHours", "From the last (hours)", "number", false, Some("24"), ""),
            f("limit", "At most", "number", false, Some("50"), ""),
        ],
    },
    ActionSpec {
        key: "approval",
        label: "Ask for approval",
        group: "Flow",
        icon: "user-check",
        help: "Pause until an analyst approves or rejects in the Approvals inbox.",
        side_effect: false,
        network: false,
        needs_subject: false,
        fields: &[
            f("message", "What to approve", "textarea", true, Some("Approve the response to {{alert.title}} from {{alert.ip}}?"), ""),
            f("timeoutMinutes", "Wait up to (minutes)", "number", false, Some("60"), ""),
            sel("onTimeout", "If nobody answers", Some("reject"), "", &[("reject", "Treat as rejected"), ("approve", "Treat as approved")]),
            sel("onReject", "If rejected", Some("stop"), "", &[("stop", "Stop the run"), ("continue", "Continue (check steps.<id>.approved)")]),
        ],
    },
    ActionSpec {
        key: "wait",
        label: "Wait",
        group: "Flow",
        icon: "hourglass",
        help: "Pause before the next step. Survives restarts.",
        side_effect: false,
        network: false,
        needs_subject: false,
        fields: &[f("seconds", "Seconds", "number", true, Some("60"), "Up to 7 days")],
    },
    ActionSpec {
        key: "stop",
        label: "Stop",
        group: "Flow",
        icon: "circle-stop",
        help: "End the run here.",
        side_effect: false,
        network: false,
        needs_subject: false,
        fields: &[sel("status", "Finish as", Some("succeeded"), "", &[("succeeded", "Succeeded"), ("failed", "Failed")]), f("reason", "Reason", "text", false, None, "")],
    },
];

pub fn action(key: &str) -> Option<&'static ActionSpec> {
    ACTIONS.iter().find(|a| a.key == key)
}

pub fn default_params(key: &str) -> serde_json::Map<String, Value> {
    let mut out = serde_json::Map::new();
    if let Some(spec) = action(key) {
        for field in spec.fields {
            if let Some(d) = field.default {
                let value = match field.kind {
                    "number" => d.parse::<f64>().ok().map(Value::from).unwrap_or(Value::String(d.into())),
                    "bool" => Value::Bool(d == "true"),
                    _ => Value::String(d.into()),
                };
                out.insert(field.key.into(), value);
            }
        }
    }
    out
}

const ALERT_VARS: &[(&str, &str)] = &[
    ("alert.id", "Alert id"),
    ("alert.title", "Title"),
    ("alert.description", "Description"),
    ("alert.severity", "Severity"),
    ("alert.status", "Status"),
    ("alert.ip", "Source IP"),
    ("alert.rule", "Rule"),
    ("alert.category", "Category"),
    ("alert.service", "Service"),
    ("alert.path", "Path"),
    ("alert.source", "Source"),
    ("alert.mitreTechniques", "MITRE techniques"),
    ("alert.mitreTactics", "MITRE tactics"),
    ("alert.riskScore", "Risk score"),
    ("alert.tags", "Tags"),
    ("alert.incidentId", "Incident id"),
    ("alert.verdict", "Arcade verdict (human / agent)"),
    ("alert.createdAt", "Detected at"),
    ("alert.link", "Link to the alert"),
];

const INCIDENT_VARS: &[(&str, &str)] = &[
    ("incident.id", "Incident id"),
    ("incident.title", "Title"),
    ("incident.severity", "Severity"),
    ("incident.status", "Status"),
    ("incident.previousStatus", "Status before the change"),
    ("incident.summary", "Summary"),
    ("incident.alertCount", "Alert count"),
    ("incident.link", "Link to the incident"),
];

const COMMON_VARS: &[(&str, &str)] = &[
    ("playbook.name", "Playbook name"),
    ("run.id", "Run id"),
    ("trigger.type", "Trigger"),
    ("trigger.event", "Event (created, updated…)"),
    ("now", "Current time (UTC)"),
];

pub fn triggers() -> Value {
    json!([
        {"type": "alert", "label": "An alert", "icon": "bell", "help": "Any alert from the proxy, WAF, behavior engine, honeypots, hosts or databases.", "events": ["created", "updated"]},
        {"type": "incident", "label": "An incident", "icon": "file-medical", "help": "An incident is opened, changed, or changes status.", "events": ["created", "updated", "status_changed"]},
        {"type": "behavior", "label": "A behavior detection", "icon": "fingerprint", "help": "Brute force, credential stuffing, scanners and other behavioral alerts.", "events": ["created", "updated"]},
        {"type": "arcade", "label": "Arcade or honeypot engagement", "icon": "gamepad", "help": "Someone touched a trap, used the bait credential, or played the arcade.", "events": ["created", "updated"]},
        {"type": "host", "label": "A host detection", "icon": "server", "help": "SSH brute force, new ports, suspicious processes, file changes on a machine.", "events": ["created", "updated"]},
        {"type": "intel", "label": "A threat-intel match", "icon": "satellite-dish", "help": "Sigma rules, IOC matches and blocklisted sources.", "events": ["created", "updated"]},
        {"type": "schedule", "label": "On a schedule", "icon": "clock", "help": "Runs at fixed times (cron, UTC).", "events": []},
        {"type": "manual", "label": "Only when started by hand", "icon": "hand-pointer", "help": "Run from this page with an alert or incident you pick.", "events": []}
    ])
}

pub fn variables(trigger: &str) -> Vec<Value> {
    let mut out = Vec::new();
    let mut push = |list: &[(&str, &str)], group: &str| {
        for (path, label) in list {
            out.push(json!({"path": path, "label": label, "group": group}));
        }
    };
    match trigger {
        "incident" => push(INCIDENT_VARS, "Incident"),
        "schedule" => {}
        _ => {
            push(ALERT_VARS, "Alert");
            push(INCIDENT_VARS, "Incident (when linked)");
        }
    }
    push(COMMON_VARS, "Run");
    out
}

pub fn outputs(action: &str) -> &'static [&'static str] {
    match action {
        "block_ip" => &["ip", "blocked", "already", "expiresAt"],
        "unblock_ip" | "exempt_ip" => &["ip", "changed"],
        "enrich_ip" => &["ip", "country", "countryName", "city", "asn", "org", "datacenter", "tor", "listed", "verdict", "private"],
        "create_incident" => &["id", "title", "created"],
        "notify" => &["ok", "status", "detail"],
        "webhook" => &["status", "body"],
        "ai_investigate" => &["text", "provider", "model"],
        "approval" => &["approved", "decision", "by", "comment"],
        "find_incidents" | "find_alerts" => &["count", "text", "items"],
        "escalate" => &["severity"],
        "set_alert_status" | "set_incident_status" => &["status"],
        _ => &[],
    }
}

pub fn catalog() -> Value {
    let actions: Vec<Value> = ACTIONS
        .iter()
        .map(|a| {
            json!({
                "key": a.key, "label": a.label, "group": a.group, "icon": a.icon, "help": a.help,
                "sideEffect": a.side_effect, "network": a.network, "needsSubject": a.needs_subject,
                "outputs": outputs(a.key),
                "fields": a.fields.iter().map(|f| json!({
                    "key": f.key, "label": f.label, "type": f.kind, "required": f.required, "default": f.default, "help": f.help,
                    "options": f.options.map(|o| o.iter().map(|(v, l)| json!({"value": v, "label": l})).collect::<Vec<_>>()),
                })).collect::<Vec<_>>(),
            })
        })
        .collect();
    let vars: serde_json::Map<String, Value> = super::model::TRIGGERS.iter().map(|t| (t.to_string(), Value::Array(variables(t)))).collect();
    json!({
        "triggers": triggers(),
        "actions": actions,
        "variables": vars,
        "filters": super::template::FILTERS.iter().map(|(k, h)| json!({"name": k, "help": h})).collect::<Vec<_>>(),
        "ops": [
            {"value": "eq", "label": "is"}, {"value": "neq", "label": "is not"}, {"value": "contains", "label": "contains"},
            {"value": "not_contains", "label": "does not contain"}, {"value": "starts_with", "label": "starts with"}, {"value": "ends_with", "label": "ends with"},
            {"value": "in", "label": "is one of"}, {"value": "not_in", "label": "is none of"}, {"value": "gt", "label": "is more than"},
            {"value": "gte", "label": "is at least"}, {"value": "lt", "label": "is less than"}, {"value": "lte", "label": "is at most"},
            {"value": "matches", "label": "matches pattern (* wildcard)"}, {"value": "exists", "label": "has a value"}, {"value": "not_exists", "label": "is empty"},
            {"value": "cidr", "label": "is inside network (CIDR)"}, {"value": "is_true", "label": "is yes"}, {"value": "is_false", "label": "is no"}
        ],
    })
}
