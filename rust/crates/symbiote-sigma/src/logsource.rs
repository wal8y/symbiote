use serde::Serialize;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Source {
    Web,
    LinuxAuth,
    Symbiote,
}

impl Source {
    pub const ALL: [Source; 3] = [Source::Web, Source::LinuxAuth, Source::Symbiote];

    pub fn label(self) -> &'static str {
        match self {
            Source::Web => "webserver",
            Source::LinuxAuth => "linux auth",
            Source::Symbiote => "symbiote",
        }
    }

    pub fn index(self) -> usize {
        match self {
            Source::Web => 0,
            Source::LinuxAuth => 1,
            Source::Symbiote => 2,
        }
    }

    pub fn fields(self) -> &'static [FieldDef] {
        match self {
            Source::Web => WEB_FIELDS,
            Source::LinuxAuth => AUTH_FIELDS,
            Source::Symbiote => SYMBIOTE_FIELDS,
        }
    }

    pub fn slot(self, name: &str) -> Option<(usize, &'static FieldDef)> {
        self.fields()
            .iter()
            .enumerate()
            .find(|(_, f)| f.name.eq_ignore_ascii_case(name) || f.aliases.iter().any(|a| a.eq_ignore_ascii_case(name)))
    }
}

#[derive(Debug, Serialize)]
pub struct FieldDef {
    pub name: &'static str,
    pub aliases: &'static [&'static str],
    pub doc: &'static str,
    pub response: bool,
}

const fn f(name: &'static str, aliases: &'static [&'static str], doc: &'static str) -> FieldDef {
    FieldDef { name, aliases, doc, response: false }
}

pub mod web {
    pub const CLIENT_IP: usize = 0;
    pub const METHOD: usize = 1;
    pub const URI: usize = 2;
    pub const STEM: usize = 3;
    pub const QUERY: usize = 4;
    pub const USER_AGENT: usize = 5;
    pub const REFERER: usize = 6;
    pub const STATUS: usize = 7;
    pub const HOST: usize = 8;
    pub const COOKIE: usize = 9;
    pub const BODY: usize = 10;
    pub const CONTENT_TYPE: usize = 11;
    pub const BYTES: usize = 12;
    pub const HEADERS: usize = 13;
    pub const SERVICE: usize = 14;
}

pub const WEB_FIELDS: &[FieldDef] = &[
    f("c-ip", &["src_ip", "client_ip", "ClientIP", "remote_addr"], "Client address (after trusted X-Forwarded-For)"),
    f("cs-method", &["method", "http_method", "request_method"], "HTTP method"),
    f("cs-uri-query", &["c-uri", "cs-uri", "uri", "url", "request_uri", "c-uri-path"], "Full request target: path plus ?query, as received (SigmaHQ convention)"),
    f("cs-uri-stem", &["c-uri-stem", "uri_path", "path"], "Request path without the query"),
    f("c-uri-query", &["query", "query_string", "uri_query"], "Raw query string without the leading ?"),
    f("cs-user-agent", &["c-useragent", "user_agent", "useragent", "http_user_agent"], "User-Agent header"),
    f("cs-referer", &["cs-referrer", "referer", "referrer", "http_referer"], "Referer header"),
    FieldDef { name: "sc-status", aliases: &["status", "status_code", "http_status"], doc: "Upstream response status. Rules using it run after the upstream answers and can still withhold the response", response: true },
    f("cs-host", &["host", "r-dns", "http_host"], "Host header"),
    f("cs-cookie", &["cookie", "http_cookie"], "Cookie header"),
    f("cs-body", &["request_body", "request-body", "body", "post_data"], "Request body as text (first 64 KiB; empty for multipart uploads)"),
    f("cs-content-type", &["content-type", "content_type"], "Content-Type header"),
    f("cs-bytes", &["request_bytes", "body_size"], "Request body size in bytes"),
    f("cs-headers", &["headers", "request_headers"], "All request headers as name: value lines"),
    f("s-sitename", &["service", "site"], "Name of the protected service"),
];

pub mod auth {
    pub const MESSAGE: usize = 0;
    pub const USER: usize = 1;
    pub const SRC_IP: usize = 2;
    pub const RESULT: usize = 3;
    pub const METHOD: usize = 4;
    pub const PROCESS: usize = 5;
    pub const HOST: usize = 6;
}

pub const AUTH_FIELDS: &[FieldDef] = &[
    f("message", &["msg", "line", "raw"], "The full log line"),
    f("user", &["username", "User", "TargetUserName"], "Account named in the line"),
    f("src_ip", &["ip", "c-ip", "SourceIp", "rhost"], "Remote address in the line"),
    f("auth_result", &["result", "outcome"], "failure, invalid_user or success"),
    f("auth_method", &["method"], "password, publickey, keyboard-interactive"),
    f("process", &["program", "Image", "service_name"], "Program that wrote the line (sshd, sudo, su, ...)"),
    f("host", &["hostname", "Computer"], "Host that wrote the line"),
];

pub mod sym {
    pub const EVENT_TYPE: usize = 0;
    pub const RULE: usize = 1;
    pub const SEVERITY: usize = 2;
    pub const SRC_IP: usize = 3;
    pub const PATH: usize = 4;
    pub const METHOD: usize = 5;
    pub const SERVICE: usize = 6;
    pub const MESSAGE: usize = 7;
    pub const USER_AGENT: usize = 8;
    pub const ANOMALY: usize = 9;
    pub const THREAT_LEVEL: usize = 10;
    pub const RISK_SCORE: usize = 11;
    pub const TITLE: usize = 12;
}

pub const SYMBIOTE_FIELDS: &[FieldDef] = &[
    f("event_type", &["type", "kind"], "honeypot, honeytoken, arcade, behavior, host or alert"),
    f("rule", &["rule_name"], "Symbiote rule that fired (honeypot, arcade_trap, behavior.brute_force, host.ssh_bruteforce, crs_sqli, ...)"),
    f("severity", &["level"], "info, low, medium, high or critical"),
    f("src_ip", &["ip", "c-ip"], "Attacker address when known"),
    f("path", &["cs-uri-stem", "endpoint", "key"], "Request path or detection key"),
    f("method", &["cs-method"], "HTTP method when known"),
    f("service", &["s-sitename"], "Service or host the event belongs to"),
    f("message", &["description", "msg"], "Event message"),
    f("user_agent", &["cs-user-agent"], "User agent when known"),
    f("anomaly", &["anomalies"], "Behavior anomaly types, comma separated"),
    f("threat_level", &["threatLevel"], "Behavior threat level"),
    f("risk_score", &["riskScore", "risk"], "Risk score 0-100"),
    f("title", &[], "Alert title"),
];

pub fn resolve(category: Option<&str>, product: Option<&str>, service: Option<&str>) -> Result<Source, String> {
    let lower = |v: Option<&str>| v.map(|s| s.trim().to_ascii_lowercase()).filter(|s| !s.is_empty());
    let (category, product, service) = (lower(category), lower(product), lower(service));
    match (category.as_deref(), product.as_deref(), service.as_deref()) {
        (_, Some("symbiote"), _) => Ok(Source::Symbiote),
        (Some("webserver"), _, None | Some("access")) => Ok(Source::Web),
        (None, Some("apache" | "nginx" | "tomcat" | "caddy" | "haproxy"), None | Some("access")) => Ok(Source::Web),
        (None, Some("linux"), Some("auth" | "sshd")) => Ok(Source::LinuxAuth),
        _ => {
            let parts: Vec<String> = [("category", &category), ("product", &product), ("service", &service)]
                .iter()
                .filter_map(|(k, v)| v.as_ref().map(|v| format!("{k}: {v}")))
                .collect();
            Err(format!(
                "logsource {{{}}} is not available in Symbiote (supported: category webserver, product apache/nginx, product linux with service auth or sshd, product symbiote)",
                parts.join(", ")
            ))
        }
    }
}
