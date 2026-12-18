use std::collections::BTreeMap;
use std::sync::LazyLock;

use regex::Regex;
use serde::Serialize;

use crate::crs::{CrsInput, CrsRuleset, Var as CrsVar};
use crate::ids::{score, Analysis, Finding, Severity};

const MAX_VALUE_CHARS: usize = 2048;
const MAX_PARTS: usize = 400;
const MAX_MATCH_CHARS: usize = 160;
const MAX_DEPTH: usize = 32;
const MAX_SCAN_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Location {
    Request,
    Path,
    Query,
    Header,
    Cookie,
    Body,
}

#[derive(Debug, Clone, Serialize)]
pub struct Hit {
    pub rule: String,
    pub severity: Severity,
    pub title: String,
    pub matched: String,
    #[serde(skip_serializing_if = "is_false")]
    pub in_name: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct Part {
    pub location: Location,
    pub name: String,
    pub value: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw: Option<String>,
    pub size: usize,
    #[serde(skip_serializing_if = "is_false")]
    pub truncated: bool,
    #[serde(skip_serializing_if = "is_false")]
    pub redacted: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub hits: Vec<Hit>,
    #[serde(skip)]
    secret: Option<String>,
    #[serde(skip)]
    crs: Option<CrsVar>,
    #[serde(skip)]
    filename: Option<String>,
}

#[derive(Debug, Clone, Serialize)]
pub struct Dissection {
    pub method: String,
    pub path: String,
    pub query: String,
    pub content_type: Option<String>,
    pub body_kind: &'static str,
    pub body_size: usize,
    pub rules: Vec<String>,
    pub hit_count: usize,
    pub omitted: usize,
    pub parts: Vec<Part>,
}

pub struct DissectInput<'a> {
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a [(String, String)],
    pub body: &'a [u8],
    pub crs: Option<&'a CrsRuleset>,
    pub honey_tokens: &'a [String],
}

fn is_false(value: &bool) -> bool {
    !*value
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Scope {
    Payload,
    Name,
    UserAgent,
    Path,
    Url,
}

struct Rule {
    kind: &'static str,
    severity: Severity,
    title: &'static str,
    scope: Scope,
    regex: Regex,
}

static RULES: LazyLock<Vec<Rule>> = LazyLock::new(|| {
    use Scope::*;
    use Severity::*;
    let specs: &[(&str, Severity, &str, Scope, &str)] = &[
        ("sql_injection", Critical, "UNION-based SQL injection", Payload, r"(?i)\bunion\b(?:\s+all|\s+distinct)?\s+select\b"),
        ("sql_injection", Critical, "Boolean SQL injection", Payload, r#"(?i)['"]\s*(?:or|and)\s+['"]?\w+['"]?\s*(?:=|like)\s*['"]?\w*"#),
        ("sql_injection", Critical, "Boolean SQL injection", Payload, r"(?i)\b(?:or|and)\s+\d+\s*=\s*\d+"),
        ("sql_injection", Critical, "Time-based SQL injection", Payload, r"(?i)\b(?:sleep|pg_sleep|benchmark)\s*\(\s*\d|\bwaitfor\s+delay\s+'"),
        ("sql_injection", Critical, "Stacked SQL query", Payload, r"(?i);\s*(?:drop|truncate|alter)\s+(?:table|database|schema)\b|;\s*(?:delete\s+from|insert\s+into|exec(?:ute)?\s|shutdown\b)"),
        ("sql_injection", High, "SQL comment truncation", Payload, r#"['"]\s*\)*\s*(?:--(?:\s|$)|#$|/\*)"#),
        ("sql_injection", High, "Database catalog probing", Payload, r"(?i)\binformation_schema\b|\bsysobjects\b|\bpg_catalog\b|\bsqlite_master\b|@@version\b"),
        ("sql_injection", Critical, "Error-based SQL extraction", Payload, r"(?i)\b(?:extractvalue|updatexml|load_file)\s*\(|\binto\s+(?:out|dump)file\b"),
        ("xss_attempt", High, "Script tag", Payload, r"(?i)<\s*script\b"),
        ("xss_attempt", High, "JavaScript URL", Payload, r"(?i)\bjavascript\s*:"),
        ("xss_attempt", High, "HTML event handler", Payload, r"(?i)<[a-z][^>]*?[\s/]on[a-z]{3,}\s*="),
        ("xss_attempt", High, "Embedded frame or object", Payload, r"(?i)<\s*(?:iframe|object|embed|base)\b|\bsrcdoc\s*=|\bdata:text/html"),
        ("xss_attempt", High, "DOM access", Payload, r"(?i)\bdocument\s*\.\s*(?:cookie|domain|write)\b|\bwindow\s*\.\s*location\s*="),
        ("path_traversal", High, "Directory traversal", Payload, r"\.\.[/\\]"),
        ("lfi_attempt", Critical, "Local file read", Payload, r"(?i)/etc/(?:passwd|shadow|hosts|group)\b|/proc/self/|\bc:\\windows\\|\bwin\.ini\b|\bboot\.ini\b"),
        ("lfi_attempt", Critical, "Stream wrapper", Payload, r"(?i)\bphp://(?:filter|input)|\b(?:expect|phar|zip)://|\bfile://"),
        ("command_injection", Critical, "Shell command injection", Payload, r"(?i)(?:;|\|\|?|&&|`|\$\()\s*(?:cat|ls|id|whoami|uname|wget|curl|nc|ncat|netcat|bash|sh|zsh|python[23]?|perl|ruby|php|powershell|pwsh|cmd(?:\.exe)?|ping|nslookup|dig|sleep|rm|chmod|base64|ifconfig|ipconfig|systeminfo)(?:\s+-{1,2}\w|\s+/|\s+\d|\s*$|\s*[;|&`)])"),
        ("command_injection", Critical, "Shell evasion or reverse shell", Payload, r"(?i)\$\{ifs\}|\$ifs\b|/bin/(?:ba|z|da)?sh\b|\b(?:nc|ncat|netcat)\s+-[ec]\b|\bbash\s+-i\s*>&\s*/dev/tcp/"),
        ("ssrf", High, "Cloud metadata endpoint", Payload, r"(?i)\b(?:169\.254\.169\.254|metadata\.google\.internal|100\.100\.100\.200|metadata\.azure\.com)\b|fd00:ec2::254"),
        ("ssrf", High, "Unusual URL scheme", Payload, r"(?i)\b(?:gopher|dict|ldap|tftp|jar)://"),
        ("ssrf", Medium, "URL pointing at an internal host", Url, r"(?i)^\s*(?:https?|ftp)://(?:localhost|127\.\d{1,3}\.\d{1,3}\.\d{1,3}|0\.0\.0\.0|0x7f\w*|2130706433|\[::1?\]|10\.\d{1,3}\.\d{1,3}\.\d{1,3}|192\.168\.\d{1,3}\.\d{1,3}|172\.(?:1[6-9]|2\d|3[01])\.\d{1,3}\.\d{1,3})(?:[:/?#]|$)"),
        ("log4shell", Critical, "JNDI lookup (Log4Shell)", Payload, r"(?i)\$\{\s*(?:jndi|\$\{|lower:|upper:|env:|sys:|::-|date:|base64:)"),
        ("template_injection", High, "Template expression", Payload, r"\{\{[^}]*?(?:\d+\s*\*\s*\d+|__class__|__globals__|__builtins__|config\.|self\.|cycler|joiner|lipsum|constructor\.constructor)[^}]*\}\}|\$\{\s*\d+\s*\*\s*\d+\s*\}|<%=?\s*\d+\s*\*\s*\d+|#\{\s*\d+\s*\*\s*\d+\s*\}"),
        ("template_injection", Critical, "Code execution call", Payload, r"(?i)__import__\s*\(|\bos\.(?:system|popen)\s*\(|\bruntime\.getruntime\(\)|\bprocessbuilder\s*\("),
        ("web_shell", Critical, "Web shell code", Payload, r"(?i)<\?php\b|\beval\s*\(\s*(?:base64_decode|gzinflate|str_rot13|\$_(?:post|get|request|cookie))|\bassert\s*\(\s*\$_|<%@\s*page\s+import"),
        ("xxe", Critical, "XML external entity", Payload, r"(?is)<!doctype[^>]*\[.*<!entity\s+[^>]*\b(?:system|public)\b|<!entity\s+%"),
        ("shellshock", Critical, "Shellshock function definition", Payload, r"\(\)\s*\{\s*:?\s*;?\s*\}\s*;"),
        ("deserialization", High, "Serialized object", Payload, r#"\brO0AB[A-Za-z0-9+/=]{8,}|\baced0005|\bO:\d+:"[A-Za-z_\\][\w\\]*":\d+:\{|(?i)!!python/(?:object|name)|\b__reduce__\b|\bobjectdataprovider\b"#),
        ("prototype_pollution", High, "Prototype pollution", Payload, r#"__proto__|constructor\s*\[\s*['"]?prototype|constructor\.prototype"#),
        ("prototype_pollution", High, "Prototype pollution", Name, r"__proto__|constructor\.prototype|\[constructor\]\[prototype\]"),
        ("nosql_injection", High, "NoSQL operator", Name, r"\$(?:ne|eq|gt|gte|lt|lte|in|nin|regex|where|exists|expr|or|and|not|elemMatch)\b"),
        ("nosql_injection", High, "NoSQL server-side JavaScript", Payload, r"(?i)\$where\b|\bthis\.\w+\s*==\s*['\w]"),
        ("oast_callback", High, "Out-of-band callback domain", Payload, r"(?i)\b(?:oast\.(?:pro|live|site|online|fun|me)|oastify\.com|interact\.sh|interactsh\.com|burpcollaborator\.net|dnslog\.cn|ceye\.io|requestbin\.net|canarytokens\.com)\b"),
        ("null_byte", High, "Null byte", Payload, r"\x00"),
        ("scanner", High, "Security scanner", UserAgent, r"(?i)\b(?:sqlmap|nikto|nmap|nuclei|acunetix|netsparker|wpscan|masscan|zgrab|gobuster|dirbuster|dirb|ffuf|feroxbuster|hydra|openvas|nessus|w3af|arachni|burp|owasp[ _-]?zap|jaeles|whatweb|wfuzz|commix|xsstrike|havij|appscan)\b"),
        ("sensitive_file", High, "Secret or source file probe", Path, r"(?i)/\.(?:env|git|svn|hg|aws|ssh|docker|kube|npmrc|htpasswd|htaccess|bash_history|ds_store)(?:/|$|\.)|/(?:id_rsa|id_dsa|wp-config\.php|web\.config|credentials\.json|secrets?\.ya?ml)(?:$|[/?])"),
        ("recon_probe", Low, "Admin or framework probe", Path, r"(?i)/(?:wp-admin|wp-login\.php|xmlrpc\.php|phpmyadmin|pma|adminer(?:\.php)?|server-status|server-info|jmx-console|manager/html|cgi-bin|vendor/phpunit|_profiler|telescope|elmah\.axd|trace\.axd)(?:/|$)"),
        ("recon_probe", Low, "Backup file probe", Path, r"(?i)\.(?:bak|backup|old|orig|save|swp|sql|sqlite)$|~$"),
    ];
    specs
        .iter()
        .map(|(kind, severity, title, scope, pattern)| Rule {
            kind,
            severity: *severity,
            title,
            scope: *scope,
            regex: Regex::new(pattern).unwrap_or_else(|err| panic!("rule {kind}: {err}")),
        })
        .collect()
});

static REDIRECT_PARAM: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)^(?:redirect(?:_?(?:uri|url|to))?|return(?:_?(?:url|to))?|returnurl|next|continue|dest(?:ination)?|goto|forward|redir)$").expect("redirect")
});
static OFFSITE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^\s*(?:https?:)?[/\\]{2}[^/\\]").expect("offsite"));
static DOUBLE_ENCODED: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"(?i)%25[0-9a-f]{2}").expect("double"));
static CRLF: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"[\r\n]+\s*[A-Za-z-]+\s*:").expect("crlf"));
static SQL_COMMENT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"/\*.*?\*/").expect("comment"));
static SECRET_NAME: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)(?:^|[._\-\[])(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|apikey|auth|session|sid|jwt|credentials?|private[_-]?key|card[_-]?number|cvv|cvc|pan|ssn|otp|pin)(?:$|[._\-\]])").expect("secret")
});
static DANGEROUS_UPLOAD: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(r"(?i)\.(?:php\d?|phtml|phar|jsp|jspx|asp|aspx|ashx|asmx|cer|cgi|pl|sh|exe|dll|bat|cmd|ps1|war|htaccess)$|\.(?:php|jsp|asp)\.[a-z0-9]+$").expect("upload")
});

const SECRET_HEADERS: &[&str] = &[
    "authorization",
    "proxy-authorization",
    "x-api-key",
    "api-key",
    "x-auth-token",
    "x-csrf-token",
    "x-xsrf-token",
    "x-amz-security-token",
];
const UNUSUAL_METHODS: &[&str] = &[
    "TRACE", "TRACK", "DEBUG", "CONNECT", "PROPFIND", "PROPPATCH", "MKCOL", "COPY", "MOVE", "LOCK", "UNLOCK",
];

pub fn dissect(input: &DissectInput<'_>) -> Dissection {
    let mut parts = Vec::new();
    let method = input.method.to_ascii_uppercase();

    let mut request = part(Location::Request, "method", &method, None);
    request.crs = Some(CrsVar::Method);
    if UNUSUAL_METHODS.contains(&method.as_str()) {
        request.hits.push(Hit {
            rule: "unusual_method".into(),
            severity: Severity::Medium,
            title: "Unusual HTTP method".into(),
            matched: method.clone(),
            in_name: false,
        });
    }
    parts.push(request);

    let decoded_path = decode(input.path, false);
    let mut path = part(Location::Path, "path", &decoded_path, Some(input.path));
    path.crs = Some(CrsVar::Filename);
    scan(&mut path, &[Scope::Payload, Scope::Path]);
    crlf(&mut path);
    parts.push(path);

    for (name, value) in pairs(input.query) {
        let mut query = part(Location::Query, &decode(&name, true), &decode(&value, true), Some(value.as_str()));
        query.crs = Some(CrsVar::ArgsGet);
        param_rules(&mut query);
        crlf(&mut query);
        parts.push(query);
    }

    let mut content_type = None;
    for (name, value) in input.headers {
        let lower = name.to_ascii_lowercase();
        if lower == "content-type" {
            content_type = Some(value.clone());
        }
        if lower == "cookie" {
            for cookie in value.split(';') {
                let (cookie_name, cookie_value) = cookie.trim().split_once('=').unwrap_or((cookie.trim(), ""));
                if cookie_name.is_empty() {
                    continue;
                }
                let mut entry = part(Location::Cookie, cookie_name, &decode(cookie_value, false), None);
                entry.crs = Some(CrsVar::Cookies);
                scan(&mut entry, &[Scope::Payload]);
                redact(&mut entry, None);
                parts.push(entry);
            }
            continue;
        }
        let mut header = part(Location::Header, &lower, value, None);
        header.crs = Some(CrsVar::Headers);
        scan(&mut header, &[Scope::Payload]);
        if lower == "user-agent" {
            scan(&mut header, &[Scope::UserAgent]);
        }
        if SECRET_HEADERS.contains(&lower.as_str()) {
            let scheme = value.split_whitespace().next().filter(|word| value.trim() != *word).map(str::to_string);
            redact(&mut header, scheme);
        }
        parts.push(header);
    }

    let body = &input.body[..input.body.len().min(MAX_SCAN_BYTES)];
    let mime = content_type
        .as_deref()
        .and_then(|value| value.split(';').next())
        .map(|value| value.trim().to_ascii_lowercase())
        .unwrap_or_default();
    let body_kind = if input.body.is_empty() {
        "none"
    } else if mime.contains("json") {
        body_json(body, &mut parts)
    } else if mime == "application/x-www-form-urlencoded" {
        body_form(body, &mut parts);
        "form"
    } else if mime.starts_with("multipart/") {
        body_multipart(body, content_type.as_deref().unwrap_or(""), &mut parts);
        "multipart"
    } else if let Ok(text) = std::str::from_utf8(body) {
        let kind = if mime.contains("xml") || text.trim_start().starts_with("<?xml") { "xml" } else { "text" };
        let mut raw = part(Location::Body, kind, text, None);
        raw.crs = Some(if kind == "xml" { CrsVar::Xml } else { CrsVar::Body });
        scan(&mut raw, &[Scope::Payload]);
        parts.push(raw);
        kind
    } else {
        let mut binary = part(Location::Body, "binary", "", None);
        binary.note = Some(format!("{} bytes of binary data", input.body.len()));
        parts.push(binary);
        "binary"
    };

    honey(&mut parts, input.honey_tokens);
    if let Some(set) = input.crs {
        crs_scan(&mut parts, set, input);
    }
    finish_redaction(&mut parts);

    let total = parts.len();
    if total > MAX_PARTS {
        parts = parts
            .into_iter()
            .enumerate()
            .filter(|(index, p)| *index < MAX_PARTS || !p.hits.is_empty())
            .map(|(_, p)| p)
            .collect();
    }
    let omitted = total - parts.len();

    let mut rules: BTreeMap<String, u32> = BTreeMap::new();
    let mut hit_count = 0;
    for p in &parts {
        for hit in &p.hits {
            hit_count += 1;
            let weight = rules.entry(hit.rule.clone()).or_insert(0);
            *weight = (*weight).max(hit.severity.weight());
        }
    }
    let mut ranked: Vec<(String, u32)> = rules.into_iter().collect();
    ranked.sort_by(|a, b| b.1.cmp(&a.1).then(a.0.cmp(&b.0)));

    Dissection {
        method,
        path: input.path.to_string(),
        query: input.query.to_string(),
        content_type,
        body_kind,
        body_size: input.body.len(),
        rules: ranked.into_iter().map(|(rule, _)| rule).collect(),
        hit_count,
        omitted,
        parts,
    }
}

impl Dissection {
    pub fn findings(&self) -> Vec<Finding> {
        let mut best: BTreeMap<String, (Severity, String)> = BTreeMap::new();
        for p in &self.parts {
            for hit in &p.hits {
                let description = format!("{} in {} {}", hit.title, location_label(p.location), p.name);
                let entry = best.entry(hit.rule.clone()).or_insert((hit.severity, description.clone()));
                if hit.severity.weight() > entry.0.weight() {
                    *entry = (hit.severity, description);
                }
            }
        }
        best.into_iter()
            .map(|(kind, (severity, description))| Finding {
                kind,
                severity,
                description,
            })
            .collect()
    }

    pub fn merge_into(&self, analysis: &Analysis) -> Analysis {
        let mut findings = analysis.findings.clone();
        for finding in self.findings() {
            if !findings.iter().any(|existing| existing.kind == finding.kind) {
                findings.push(finding);
            }
        }
        score(findings)
    }
}

fn location_label(location: Location) -> &'static str {
    match location {
        Location::Request => "request",
        Location::Path => "path",
        Location::Query => "query parameter",
        Location::Header => "header",
        Location::Cookie => "cookie",
        Location::Body => "body field",
    }
}

fn part(location: Location, name: &str, value: &str, raw: Option<&str>) -> Part {
    let size = value.len();
    let (value, truncated) = clip(value, MAX_VALUE_CHARS);
    let raw = raw
        .filter(|raw| *raw != value && raw.contains('%'))
        .map(|raw| clip(raw, MAX_VALUE_CHARS).0);
    Part {
        location,
        name: clip(name, 256).0,
        value,
        raw,
        size,
        truncated,
        redacted: false,
        note: None,
        hits: Vec::new(),
        secret: None,
        crs: None,
        filename: None,
    }
}

fn clip(value: &str, max: usize) -> (String, bool) {
    match value.char_indices().nth(max) {
        Some((index, _)) => (value[..index].to_string(), true),
        None => (value.to_string(), false),
    }
}

fn scan(part: &mut Part, scopes: &[Scope]) {
    scan_text(part, scopes, None);
}

fn scan_text(part: &mut Part, scopes: &[Scope], full: Option<&str>) {
    let value = full.map(str::to_string).unwrap_or_else(|| part.value.clone());
    let stripped = SQL_COMMENT.replace_all(&value, " ").into_owned();
    for rule in RULES.iter().filter(|rule| scopes.contains(&rule.scope)) {
        if part.hits.iter().any(|hit| hit.rule == rule.kind && hit.title == rule.title) {
            continue;
        }
        let found = rule
            .regex
            .find(&value)
            .map(|m| m.as_str().to_string())
            .or_else(|| (stripped != value).then(|| rule.regex.find(&stripped).map(|m| m.as_str().to_string())).flatten());
        if let Some(matched) = found {
            part.hits.push(Hit {
                rule: rule.kind.into(),
                severity: rule.severity,
                title: rule.title.into(),
                matched: clip(&matched, MAX_MATCH_CHARS).0,
                in_name: false,
            });
        }
    }
    if let Some(raw) = part.raw.clone() {
        if let Some(m) = DOUBLE_ENCODED.find(&raw) {
            if !part.hits.iter().any(|hit| hit.rule == "double_encoding") {
                part.hits.push(Hit {
                    rule: "double_encoding".into(),
                    severity: Severity::Medium,
                    title: "Double URL encoding".into(),
                    matched: m.as_str().to_string(),
                    in_name: false,
                });
            }
        }
    }
}

fn scan_name(part: &mut Part) {
    for rule in RULES.iter().filter(|rule| rule.scope == Scope::Name) {
        if let Some(m) = rule.regex.find(&part.name) {
            part.hits.push(Hit {
                rule: rule.kind.into(),
                severity: rule.severity,
                title: rule.title.into(),
                matched: clip(m.as_str(), MAX_MATCH_CHARS).0,
                in_name: true,
            });
        }
    }
}

fn param_rules(part: &mut Part) {
    scan(part, &[Scope::Payload, Scope::Url]);
    scan_name(part);
    let last = part.name.rsplit(['.', '[']).next().unwrap_or(&part.name).trim_end_matches(']').to_string();
    if REDIRECT_PARAM.is_match(&last) {
        if let Some(m) = OFFSITE.find(&part.value) {
            part.hits.push(Hit {
                rule: "open_redirect".into(),
                severity: Severity::Medium,
                title: "Redirect to another site".into(),
                matched: clip(m.as_str().trim(), MAX_MATCH_CHARS).0,
                in_name: false,
            });
        }
    }
    if SECRET_NAME.is_match(&part.name) {
        redact(part, None);
    }
}

fn crlf(part: &mut Part) {
    if let Some(m) = CRLF.find(&part.value) {
        part.hits.push(Hit {
            rule: "crlf_injection".into(),
            severity: Severity::High,
            title: "Header injection (CRLF)".into(),
            matched: clip(m.as_str(), MAX_MATCH_CHARS).0,
            in_name: false,
        });
    }
}

fn redact(part: &mut Part, keep_prefix: Option<String>) {
    part.secret = Some(keep_prefix.unwrap_or_default());
}

fn finish_redaction(parts: &mut [Part]) {
    for part in parts.iter_mut() {
        let Some(prefix) = part.secret.take() else { continue };
        if !part.hits.is_empty() || part.value.is_empty() {
            continue;
        }
        part.redacted = true;
        part.raw = None;
        part.value = prefix;
    }
}

fn honey(parts: &mut [Part], tokens: &[String]) {
    for part in parts.iter_mut() {
        let basic = (part.location == Location::Header && part.name == "authorization")
            .then(|| part.value.trim().strip_prefix("Basic ").or_else(|| part.value.trim().strip_prefix("basic ")).and_then(crate::crs::base64_decode))
            .flatten()
            .unwrap_or_default();
        for token in tokens.iter().filter(|t| t.len() >= 8) {
            let found = part.value.contains(token.as_str())
                || basic.contains(token.as_str())
                || part.raw.as_deref().is_some_and(|raw| raw.contains(token.as_str()))
                || part.name.contains(token.as_str());
            if found && !part.hits.iter().any(|h| h.rule == "honeytoken") {
                part.hits.push(Hit {
                    rule: "honeytoken".into(),
                    severity: Severity::Critical,
                    title: "Bait credential from a honeypot was used".into(),
                    matched: token.clone(),
                    in_name: false,
                });
            }
        }
    }
}

const MAX_CRS_HITS_PER_PART: usize = 4;

fn crs_scan(parts: &mut [Part], set: &CrsRuleset, input: &DissectInput<'_>) {
    let raw_uri = if input.query.is_empty() { input.path.to_string() } else { format!("{}?{}", input.path, input.query) };
    let line = format!("{} {} HTTP/1.1", input.method.to_ascii_uppercase(), raw_uri);
    let path_index = parts.iter().position(|p| p.location == Location::Path).unwrap_or(0);
    let basename = parts[path_index].value.rsplit('/').next().unwrap_or_default().to_string();
    let mut owners = Vec::new();
    let mut inputs = Vec::new();
    for (index, part) in parts.iter().enumerate() {
        let Some(var) = part.crs else { continue };
        let names = match var {
            CrsVar::ArgsGet => Some(CrsVar::ArgsGetNames),
            CrsVar::ArgsPost => Some(CrsVar::ArgsPostNames),
            CrsVar::Headers => Some(CrsVar::HeaderNames),
            CrsVar::Cookies => Some(CrsVar::CookieNames),
            CrsVar::Files => Some(CrsVar::FilesNames),
            _ => None,
        };
        let value = if var == CrsVar::Files { part.filename.as_deref().unwrap_or_default() } else { part.value.as_str() };
        inputs.push(CrsInput { var, name: &part.name, value });
        owners.push(index);
        if var == CrsVar::Xml {
            inputs.push(CrsInput { var: CrsVar::Body, name: "", value: &part.value });
            owners.push(index);
        }
        if let Some(names) = names {
            inputs.push(CrsInput { var: names, name: &part.name, value: &part.name });
            owners.push(index);
        }
    }
    for (var, value) in [(CrsVar::Uri, raw_uri.as_str()), (CrsVar::Line, line.as_str()), (CrsVar::QueryString, input.query), (CrsVar::Basename, basename.as_str())] {
        inputs.push(CrsInput { var, name: "", value });
        owners.push(path_index);
    }
    let matches = set.evaluate(&inputs);
    let mut pending: Vec<(usize, Hit)> = Vec::new();
    for m in matches {
        let owner = owners[m.input];
        let title = format!("CRS {}: {}", m.rule, m.message);
        if pending.iter().filter(|(o, _)| *o == owner).count() >= MAX_CRS_HITS_PER_PART
            || pending.iter().any(|(o, h)| *o == owner && h.title == title)
        {
            continue;
        }
        pending.push((
            owner,
            Hit {
                rule: m.group.into(),
                severity: m.severity,
                title,
                matched: clip(&m.matched, MAX_MATCH_CHARS).0,
                in_name: inputs[m.input].var.is_name() || inputs[m.input].var == CrsVar::Files,
            },
        ));
    }
    for (owner, hit) in pending {
        parts[owner].hits.push(hit);
    }
}

fn pairs(text: &str) -> Vec<(String, String)> {
    text.split('&')
        .filter(|pair| !pair.is_empty())
        .map(|pair| {
            let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
            (name.to_string(), value.to_string())
        })
        .collect()
}

fn body_form(body: &[u8], parts: &mut Vec<Part>) {
    let text = String::from_utf8_lossy(body);
    for (name, value) in pairs(&text) {
        let mut field = part(Location::Body, &decode(&name, true), &decode(&value, true), Some(value.as_str()));
        field.crs = Some(CrsVar::ArgsPost);
        param_rules(&mut field);
        parts.push(field);
    }
}

fn body_json(body: &[u8], parts: &mut Vec<Part>) -> &'static str {
    match serde_json::from_slice::<serde_json::Value>(body) {
        Ok(value) => {
            let mut leaves = Vec::new();
            flatten(&value, String::new(), 0, &mut leaves);
            for (name, value) in leaves {
                let mut field = part(Location::Body, if name.is_empty() { "$" } else { &name }, &value, None);
                field.crs = Some(CrsVar::ArgsPost);
                param_rules(&mut field);
                parts.push(field);
            }
            "json"
        }
        Err(_) => {
            let text = String::from_utf8_lossy(body);
            let mut raw = part(Location::Body, "text", &text, None);
            raw.crs = Some(CrsVar::Body);
            raw.note = Some("declared JSON but does not parse".into());
            scan(&mut raw, &[Scope::Payload]);
            parts.push(raw);
            "text"
        }
    }
}

fn flatten(value: &serde_json::Value, path: String, depth: usize, out: &mut Vec<(String, String)>) {
    if out.len() > MAX_PARTS {
        return;
    }
    if depth > MAX_DEPTH {
        out.push((path, "[nested too deep]".into()));
        return;
    }
    match value {
        serde_json::Value::Object(map) => {
            if map.is_empty() {
                out.push((path.clone(), "{}".into()));
            }
            for (key, child) in map {
                let next = if path.is_empty() { key.clone() } else { format!("{path}.{key}") };
                flatten(child, next, depth + 1, out);
            }
        }
        serde_json::Value::Array(items) => {
            if items.is_empty() {
                out.push((path.clone(), "[]".into()));
            }
            for (index, child) in items.iter().enumerate() {
                flatten(child, format!("{path}[{index}]"), depth + 1, out);
            }
        }
        serde_json::Value::String(text) => out.push((path, text.clone())),
        other => out.push((path, other.to_string())),
    }
}

fn body_multipart(body: &[u8], content_type: &str, parts: &mut Vec<Part>) {
    let boundary = content_type
        .split(';')
        .filter_map(|param| param.trim().split_once('='))
        .find(|(key, _)| key.trim().eq_ignore_ascii_case("boundary"))
        .map(|(_, value)| value.trim().trim_matches('"').to_string());
    let Some(boundary) = boundary.filter(|b| !b.is_empty()) else {
        let mut raw = part(Location::Body, "multipart", &String::from_utf8_lossy(body), None);
        raw.note = Some("multipart body without a boundary".into());
        scan(&mut raw, &[Scope::Payload]);
        parts.push(raw);
        return;
    };
    let delimiter = format!("--{boundary}");
    let text = String::from_utf8_lossy(body);
    for chunk in text.split(delimiter.as_str()).skip(1) {
        if chunk.starts_with("--") {
            break;
        }
        let chunk = chunk.trim_start_matches(['\r', '\n']);
        let (head, content) = chunk
            .split_once("\r\n\r\n")
            .or_else(|| chunk.split_once("\n\n"))
            .unwrap_or((chunk, ""));
        let content = content.strip_suffix("\r\n").or_else(|| content.strip_suffix('\n')).unwrap_or(content);
        let mut name = String::from("field");
        let mut filename = None;
        let mut mime = None;
        for line in head.lines() {
            let (key, value) = line.split_once(':').unwrap_or((line, ""));
            if key.trim().eq_ignore_ascii_case("content-disposition") {
                for param in value.split(';') {
                    if let Some((k, v)) = param.trim().split_once('=') {
                        let v = v.trim().trim_matches('"').to_string();
                        match k.trim().to_ascii_lowercase().as_str() {
                            "name" => name = v,
                            "filename" => filename = Some(v),
                            _ => {}
                        }
                    }
                }
            } else if key.trim().eq_ignore_ascii_case("content-type") {
                mime = Some(value.trim().to_string());
            }
        }
        let binary = content.contains('\u{FFFD}');
        let mut field = part(Location::Body, &name, if binary { "" } else { content }, None);
        field.size = content.len();
        field.crs = Some(if filename.is_some() { CrsVar::Files } else { CrsVar::ArgsPost });
        field.filename = filename.clone();
        if let Some(file) = &filename {
            field.note = Some(format!(
                "file {file}{} · {} bytes",
                mime.as_deref().map(|m| format!(" · {m}")).unwrap_or_default(),
                content.len()
            ));
            if DANGEROUS_UPLOAD.is_match(file) {
                field.hits.push(Hit {
                    rule: "dangerous_upload".into(),
                    severity: Severity::High,
                    title: "Executable or script upload".into(),
                    matched: clip(file, MAX_MATCH_CHARS).0,
                    in_name: true,
                });
            }
        }
        if !binary {
            scan_text(&mut field, &[Scope::Payload], Some(content));
            if filename.is_none() {
                scan_name(&mut field);
                if SECRET_NAME.is_match(&field.name) {
                    redact(&mut field, None);
                }
            }
        } else if field.note.is_none() {
            field.note = Some(format!("{} bytes of binary data", content.len()));
        }
        parts.push(field);
        if parts.len() > MAX_PARTS * 2 {
            break;
        }
    }
}

fn decode(value: &str, plus: bool) -> String {
    let value = if plus { value.replace('+', " ") } else { value.to_string() };
    let once = percent(&value);
    percent(&once)
}

fn percent(value: &str) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' && index + 2 < bytes.len() {
            if let (Some(hi), Some(lo)) = (hex(bytes[index + 1]), hex(bytes[index + 2])) {
                out.push((hi << 4) | lo);
                index += 3;
                continue;
            }
        }
        out.push(bytes[index]);
        index += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn hex(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(list: &[(&str, &str)]) -> Vec<(String, String)> {
        list.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect()
    }

    fn run(method: &str, path: &str, query: &str, h: &[(&str, &str)], body: &str) -> Dissection {
        let h = headers(h);
        dissect(&DissectInput { method, path, query, headers: &h, body: body.as_bytes(), crs: None, honey_tokens: &[] })
    }

    fn hit<'a>(d: &'a Dissection, rule: &str) -> Option<(&'a Part, &'a Hit)> {
        d.parts.iter().find_map(|p| p.hits.iter().find(|h| h.rule == rule).map(|h| (p, h)))
    }

    #[test]
    fn ordinary_browser_traffic_is_clean() {
        let d = run(
            "POST",
            "/api/comments",
            "page=2&sort=new&q=rock+%26+roll",
            &[
                ("user-agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/131.0 Safari/537.36"),
                ("accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
                ("content-type", "application/json"),
                ("referer", "https://shop.example.com/products/42?ref=home"),
                ("cookie", "theme=dark; sid=abc123def456"),
            ],
            r#"{"comment":"I like pizza; cat videos too. Isn't it -- honestly -- great?","email":"a@b.com","tags":["food","cats"],"rating":5,"next":"/account"}"#,
        );
        let hits: Vec<_> = d.parts.iter().flat_map(|p| p.hits.iter().map(move |h| (&p.name, h.rule.clone()))).collect();
        assert!(hits.is_empty(), "{hits:?}");
        assert_eq!(d.body_kind, "json");
        assert!(d.parts.iter().any(|p| p.name == "tags[1]" && p.value == "cats"));
        assert!(d.parts.iter().any(|p| p.name == "q" && p.value == "rock & roll"));
    }

    #[test]
    fn locates_payloads_in_each_part() {
        let d = run(
            "GET",
            "/products",
            "id=1%27%20UNION%20SELECT%20username,password%20FROM%20users--%20&next=//evil.example",
            &[("user-agent", "sqlmap/1.8"), ("x-api-version", "${jndi:ldap://x.oast.pro/a}")],
            "",
        );
        let (part, h) = hit(&d, "sql_injection").expect("sqli");
        assert_eq!((part.location, part.name.as_str()), (Location::Query, "id"));
        assert!(h.matched.to_lowercase().contains("union select"));
        assert!(part.raw.is_some());
        assert_eq!(hit(&d, "log4shell").unwrap().0.name, "x-api-version");
        assert_eq!(hit(&d, "oast_callback").unwrap().0.location, Location::Header);
        assert_eq!(hit(&d, "scanner").unwrap().0.name, "user-agent");
        assert_eq!(hit(&d, "open_redirect").unwrap().0.name, "next");
        assert_eq!(d.rules.first().map(String::as_str), Some("log4shell"));
    }

    #[test]
    fn json_body_keys_and_values() {
        let d = run(
            "POST",
            "/login",
            "",
            &[("content-type", "application/json; charset=utf-8")],
            r#"{"user":"admin","password":{"$ne":null},"profile":{"bio":"<img src=x onerror=alert(1)>","__proto__":{"admin":true}}}"#,
        );
        let (p, h) = hit(&d, "nosql_injection").unwrap();
        assert_eq!(p.name, "password.$ne");
        assert!(h.in_name);
        assert!(!p.redacted);
        assert_eq!(hit(&d, "xss_attempt").unwrap().0.name, "profile.bio");
        assert_eq!(hit(&d, "prototype_pollution").unwrap().0.name, "profile.__proto__.admin");
    }

    #[test]
    fn secrets_are_redacted_unless_they_carry_a_payload() {
        let d = run(
            "POST",
            "/session",
            "token=abcdef",
            &[
                ("authorization", "Bearer eyJhbGciOiJIUzI1NiJ9.e30.sig"),
                ("cookie", "session=s3cr3t; prefs=compact"),
                ("content-type", "application/x-www-form-urlencoded"),
            ],
            "username=bob&password=hunter2&password_confirm=%27+OR+%271%27%3D%271",
        );
        let get = |n: &str| d.parts.iter().find(|p| p.name == n).unwrap();
        assert_eq!(get("authorization").value, "Bearer");
        assert!(get("authorization").redacted);
        assert!(get("session").redacted && get("session").value.is_empty());
        assert!(get("prefs").redacted);
        assert!(get("password").redacted && get("password").value.is_empty());
        assert!(get("token").redacted);
        assert_eq!(get("username").value, "bob");
        let attack = get("password_confirm");
        assert!(!attack.redacted);
        assert_eq!(attack.value, "' OR '1'='1");
        assert!(attack.hits.iter().any(|h| h.rule == "sql_injection"));
    }

    #[test]
    fn multipart_upload_and_file_probes() {
        let body = "--XyZ\r\nContent-Disposition: form-data; name=\"title\"\r\n\r\nholiday\r\n--XyZ\r\nContent-Disposition: form-data; name=\"avatar\"; filename=\"shell.php.jpg\"\r\nContent-Type: image/jpeg\r\n\r\n<?php system($_GET['c']); ?>\r\n--XyZ--\r\n";
        let d = run("POST", "/upload", "", &[("content-type", "multipart/form-data; boundary=XyZ")], body);
        assert_eq!(d.body_kind, "multipart");
        let (p, h) = hit(&d, "dangerous_upload").unwrap();
        assert_eq!(p.name, "avatar");
        assert_eq!(h.matched, "shell.php.jpg");
        assert!(p.note.as_deref().unwrap().contains("image/jpeg"));
        assert!(hit(&d, "web_shell").is_some());
        assert!(d.parts.iter().any(|p| p.name == "title" && p.value == "holiday" && p.hits.is_empty()));

        let probe = run("GET", "/.git/config", "", &[], "");
        assert_eq!(hit(&probe, "sensitive_file").unwrap().0.location, Location::Path);
        let trace = run("TRACE", "/", "", &[], "");
        assert!(hit(&trace, "unusual_method").is_some());
    }

    #[test]
    fn evasions_and_injection_shapes() {
        let d = run("GET", "/r", "u=%250d%250aSet-Cookie:%20x=1&cmd=x%3B%20cat%20/etc/passwd&s=UNION/**/SELECT%201", &[], "");
        assert!(hit(&d, "crlf_injection").is_some());
        assert!(hit(&d, "double_encoding").is_some());
        assert_eq!(hit(&d, "command_injection").unwrap().0.name, "cmd");
        assert!(hit(&d, "lfi_attempt").is_some());
        assert_eq!(hit(&d, "sql_injection").unwrap().0.name, "s");

        let xml = "<?xml version=\"1.0\"?><!DOCTYPE r [<!ENTITY x SYSTEM \"file:///etc/passwd\">]><r>&x;</r>";
        let x = run("POST", "/import", "", &[("content-type", "application/xml")], xml);
        assert_eq!(x.body_kind, "xml");
        assert!(hit(&x, "xxe").is_some());

        let ssrf = run("POST", "/fetch", "", &[("content-type", "application/json")], r#"{"url":"http://169.254.169.254/latest/meta-data/"}"#);
        assert!(hit(&ssrf, "ssrf").is_some());
    }

    #[test]
    fn findings_merge_without_duplicate_kinds() {
        let d = run("GET", "/search", "q=%3Cscript%3Ealert(1)%3C/script%3E", &[], "");
        let base = crate::ids::analyze(&crate::ids::Activity {
            endpoint: "/search",
            raw_url: "/search",
            query: "q=<script>alert(1)</script>",
            body: "",
            user_agent: "Mozilla/5.0",
        });
        let merged = d.merge_into(&base);
        assert!(base.findings.iter().any(|f| f.kind == "xss_attempt"));
        assert_eq!(merged.findings.iter().filter(|f| f.kind == "xss_attempt").count(), 1);
        assert!(merged.risk_score >= base.risk_score);
    }
}
