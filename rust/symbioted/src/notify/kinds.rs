use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Chat,
    Page,
    Event,
    Ticket,
    Siem,
    Email,
    Enrich,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Field {
    pub key: &'static str,
    pub label: &'static str,
    #[serde(rename = "type")]
    pub input: &'static str,
    #[serde(skip_serializing_if = "<[_]>::is_empty")]
    pub options: &'static [&'static str],
    #[serde(skip_serializing_if = "str::is_empty")]
    pub placeholder: &'static str,
    #[serde(skip_serializing_if = "str::is_empty")]
    pub default: &'static str,
    pub required: bool,
}

const fn text(key: &'static str, label: &'static str, placeholder: &'static str, required: bool) -> Field {
    Field { key, label, input: "text", options: &[], placeholder, default: "", required }
}

const fn select(key: &'static str, label: &'static str, options: &'static [&'static str], default: &'static str) -> Field {
    Field { key, label, input: "select", options, placeholder: "", default, required: true }
}

const fn number(key: &'static str, label: &'static str, default: &'static str) -> Field {
    Field { key, label, input: "number", options: &[], placeholder: default, default, required: false }
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Kind {
    pub kind: &'static str,
    pub group: &'static str,
    pub name: &'static str,
    pub code: &'static str,
    pub hint: &'static str,
    pub mode: Mode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub url_label: Option<&'static str>,
    pub url_required: bool,
    pub url_secret: bool,
    pub secret: bool,
    pub secret_required: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub secret_label: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub default_url: Option<&'static str>,
    pub fields: Vec<Field>,
    pub enrich: bool,
    pub signed: bool,
    pub resolves: bool,
    pub digest: bool,
    pub batches: bool,
    pub default_streams: &'static [&'static str],
}

pub const SYSLOG_TRANSPORTS: &[&str] = &["udp", "tcp", "tls"];
pub const SYSLOG_FORMATS: &[&str] = &["cef", "leef", "json"];
pub const FRAMINGS: &[&str] = &["octet", "lf"];
pub const SMTP_SECURITY: &[&str] = &["starttls", "tls", "opportunistic", "none"];
pub const GELF_TRANSPORTS: &[&str] = &["http", "udp", "tcp"];

const ALERTS: &[&str] = &["alerts"];
const SIEM: &[&str] = &["alerts", "incidents", "host"];

#[allow(clippy::too_many_arguments)]
fn kind(kind: &'static str, group: &'static str, name: &'static str, code: &'static str, mode: Mode, hint: &'static str, url_label: Option<&'static str>, secret_label: Option<&'static str>) -> Kind {
    let siem = mode == Mode::Siem;
    Kind {
        kind,
        group,
        name,
        code,
        hint,
        mode,
        url_label,
        url_required: url_label.is_some(),
        url_secret: false,
        secret: secret_label.is_some(),
        secret_required: secret_label.is_some(),
        secret_label,
        default_url: None,
        fields: Vec::new(),
        enrich: mode == Mode::Enrich,
        signed: false,
        resolves: false,
        digest: matches!(mode, Mode::Chat | Mode::Email),
        batches: siem,
        default_streams: if siem { SIEM } else { ALERTS },
    }
}

pub fn catalog() -> Vec<Kind> {
    use Mode::*;
    let mut items = vec![
        kind("slack", "Chat & paging", "Slack", "SLK", Chat, "Incoming webhook with Block Kit cards. Digest mode batches bursts into one message.", Some("Webhook URL"), None),
        kind("teams", "Chat & paging", "Microsoft Teams", "TMS", Chat, "Workflows (Power Automate) webhook that posts an Adaptive Card.", Some("Workflow URL"), None),
        kind("discord", "Chat & paging", "Discord", "DSC", Chat, "Channel webhook with a colored embed per alert.", Some("Webhook URL"), None),
        kind("telegram", "Chat & paging", "Telegram", "TG", Chat, "Bot API sendMessage to a chat or channel.", Some("API base"), Some("Bot token")),
        kind("email", "Chat & paging", "Email (SMTP)", "SMTP", Email, "HTML and text mail over STARTTLS or implicit TLS. Reports can attach files.", None, Some("SMTP password")),
        kind("pagerduty", "Chat & paging", "PagerDuty", "PD", Page, "Events API v2. Triggers with the alert id as dedup key and resolves when the alert is resolved.", Some("Events URL"), Some("Routing key")),
        kind("opsgenie", "Chat & paging", "Opsgenie", "OG", Page, "Creates an alert with the alert id as alias and closes it on resolve. Use the EU host for EU accounts.", Some("API URL"), Some("API key")),
        kind("webhook", "Chat & paging", "Generic webhook", "HOOK", Event, "Signed JSON POST (X-Symbiote-Signature, HMAC-SHA256) with the alert and its ECS record.", Some("URL"), Some("Bearer token (optional)")),
        kind("splunk", "SIEM", "Splunk HEC", "HEC", Siem, "HTTP Event Collector, batched. sourcetype symbiote:<stream>, ECS fields in the event.", Some("Collector URL"), Some("HEC token")),
        kind("elastic", "SIEM", "Elasticsearch / OpenSearch", "ES", Siem, "_bulk API with ECS documents. Works with data streams (create op).", Some("Cluster URL"), Some("ApiKey or user:password")),
        kind("syslog", "SIEM", "Syslog (CEF / LEEF)", "SYS", Siem, "RFC 5424 over UDP, TCP or TLS. CEF for ArcSight and most SIEMs, LEEF for QRadar.", None, None),
        kind("gelf", "SIEM", "Graylog GELF", "GELF", Siem, "GELF 1.1 over HTTP, UDP or TCP.", None, None),
        kind("sentinel", "SIEM", "Microsoft Sentinel", "SNTL", Siem, "Azure Monitor Logs Ingestion API (DCE + DCR) with OAuth client credentials.", Some("DCE endpoint"), Some("Client secret")),
        kind("jsonlines", "SIEM", "HTTP JSON lines", "NDJ", Siem, "Batched NDJSON of ECS records to any collector (Vector, Fluent Bit, Logstash http input, Cribl).", Some("URL"), Some("Bearer token (optional)")),
        kind("jira", "Ticketing", "Jira", "JIRA", Ticket, "Opens an issue in the project you name.", Some("Site URL"), Some("API token")),
        kind("servicenow", "Ticketing", "ServiceNow", "SNOW", Ticket, "Inserts an incident.", Some("Instance URL"), Some("Password")),
        kind("thehive", "Ticketing", "TheHive", "HIVE", Ticket, "Creates an alert in TheHive 4 or 5.", Some("Base URL"), Some("API key")),
        kind("virustotal", "Enrichment", "VirusTotal", "VT", Enrich, "IP reputation. Checked on demand, not on every alert.", None, Some("API key")),
        kind("abuseipdb", "Enrichment", "AbuseIPDB", "AIP", Enrich, "IP confidence score. Checked on demand.", None, Some("API key")),
    ];
    for item in &mut items {
        match item.kind {
            "slack" | "teams" | "discord" => item.url_secret = true,
            "telegram" => {
                item.url_required = false;
                item.default_url = Some("https://api.telegram.org");
                item.fields = vec![text("chatId", "Chat id", "-1001234567890 or @channel", true)];
            }
            "email" => {
                item.secret_required = false;
                item.fields = vec![
                    text("host", "SMTP host", "smtp.example.com", true),
                    number("port", "Port", "587"),
                    select("security", "Security", SMTP_SECURITY, "starttls"),
                    text("username", "User", "", false),
                    text("from", "From", "Symbiote <soc@example.com>", true),
                    text("to", "To (comma separated)", "soc@example.com", true),
                ];
            }
            "pagerduty" => {
                item.url_required = false;
                item.default_url = Some("https://events.pagerduty.com/v2/enqueue");
                item.resolves = true;
            }
            "opsgenie" => {
                item.url_required = false;
                item.default_url = Some("https://api.opsgenie.com/v2/alerts");
                item.resolves = true;
            }
            "webhook" => {
                item.signed = true;
                item.secret_required = false;
                item.resolves = true;
            }
            "splunk" => item.fields = vec![text("index", "Index", "main", false), text("sourcetype", "Sourcetype", "symbiote:<stream>", false)],
            "elastic" => item.fields = vec![text("index", "Index or data stream", "logs-symbiote-default", false)],
            "syslog" => {
                item.fields = vec![
                    text("host", "Host", "siem.internal", true),
                    number("port", "Port", "514"),
                    select("transport", "Transport", SYSLOG_TRANSPORTS, "udp"),
                    select("format", "Format", SYSLOG_FORMATS, "cef"),
                    select("framing", "TCP framing", FRAMINGS, "octet"),
                    number("facility", "Facility", "10"),
                ];
            }
            "gelf" => {
                item.url_label = Some("HTTP URL");
                item.fields = vec![select("transport", "Transport", GELF_TRANSPORTS, "http"), text("host", "Host (UDP/TCP)", "graylog.internal", false), number("port", "Port (UDP/TCP)", "12201")];
            }
            "sentinel" => {
                item.fields = vec![
                    text("tenantId", "Tenant id", "00000000-0000-0000-0000-000000000000", true),
                    text("clientId", "Client (app) id", "", true),
                    text("dcrId", "DCR immutable id", "dcr-…", true),
                    text("streamName", "Stream", "Custom-SymbioteEvents_CL", true),
                    text("authorityHost", "Authority host", "https://login.microsoftonline.com", false),
                ];
            }
            "jsonlines" => item.secret_required = false,
            "jira" => item.fields = vec![text("email", "Account email", "", true), text("project", "Project key", "SEC", true)],
            "servicenow" => item.fields = vec![text("username", "User", "", true)],
            _ => {}
        }
    }
    items
}

pub fn get(name: &str) -> Option<Kind> {
    catalog().into_iter().find(|k| k.kind == name)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_is_consistent() {
        let all = catalog();
        let mut names: Vec<&str> = all.iter().map(|k| k.kind).collect();
        names.sort_unstable();
        names.dedup();
        assert_eq!(names.len(), all.len());
        for k in &all {
            assert!(k.url_label.is_some() || !k.url_required, "{}", k.kind);
            assert!(k.default_url.is_none() || !k.url_required, "{}", k.kind);
            for f in &k.fields {
                assert!(f.input != "select" || f.options.contains(&f.default), "{}.{}", k.kind, f.key);
            }
        }
        assert!(get("pagerduty").is_some_and(|k| k.resolves));
        assert!(get("syslog").is_some_and(|k| k.batches && k.mode == Mode::Siem));
    }
}
