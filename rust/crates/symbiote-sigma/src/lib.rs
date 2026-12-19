pub mod cond;
pub mod logsource;
pub mod mitre;
pub mod pattern;
pub mod record;
pub mod rule;
pub mod yaml;

use serde::Serialize;

pub use logsource::{resolve, FieldDef, Source};
pub use record::Record;
pub use rule::{compile, compile_doc, compile_many, Failure, LogSourceSpec, Meta, Problem, Rule};

pub const BUILTIN_RULES: &str = include_str!("../rules/builtin.yml");

#[derive(Debug, Clone, Serialize, PartialEq, Eq)]
pub struct Diag {
    pub line: usize,
    pub column: usize,
    pub message: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    Request,
    Response,
    All,
}

pub struct RuleSet<T> {
    entries: Vec<(Rule, T)>,
    by_source: [Vec<usize>; 3],
}

impl<T> Default for RuleSet<T> {
    fn default() -> Self {
        RuleSet { entries: Vec::new(), by_source: [Vec::new(), Vec::new(), Vec::new()] }
    }
}

impl<T> RuleSet<T> {
    pub fn new(entries: Vec<(Rule, T)>) -> Self {
        let mut by_source = [Vec::new(), Vec::new(), Vec::new()];
        for (i, (rule, _)) in entries.iter().enumerate() {
            by_source[rule.source.index()].push(i);
        }
        RuleSet { entries, by_source }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn has(&self, source: Source) -> bool {
        !self.by_source[source.index()].is_empty()
    }

    pub fn has_phase(&self, source: Source, phase: Phase) -> bool {
        self.by_source[source.index()].iter().any(|&i| wants(&self.entries[i].0, phase))
    }

    pub fn evaluate<'a>(&'a self, rec: &'a Record, phase: Phase) -> impl Iterator<Item = &'a (Rule, T)> + 'a {
        self.by_source[rec.source.index()]
            .iter()
            .map(move |&i| &self.entries[i])
            .filter(move |(rule, _)| wants(rule, phase) && rule.matches(rec))
    }
}

fn wants(rule: &Rule, phase: Phase) -> bool {
    match phase {
        Phase::All => true,
        Phase::Request => !rule.needs_response,
        Phase::Response => rule.needs_response,
    }
}

pub struct WebRequest<'a> {
    pub ip: &'a str,
    pub method: &'a str,
    pub path: &'a str,
    pub query: &'a str,
    pub headers: &'a [(String, String)],
    pub body: &'a str,
    pub body_len: usize,
    pub status: Option<u16>,
    pub service: Option<&'a str>,
}

pub fn web_record(req: &WebRequest<'_>) -> Record {
    use logsource::web::*;
    let mut rec = Record::new(Source::Web);
    let uri = if req.query.is_empty() { req.path.to_string() } else { format!("{}?{}", req.path, req.query) };
    let header = |name: &str| req.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str());
    rec.set(CLIENT_IP, req.ip);
    rec.set(METHOD, req.method);
    rec.set(URI, uri.clone());
    rec.set(STEM, req.path);
    rec.set(QUERY, req.query);
    rec.set_opt(USER_AGENT, header("user-agent"));
    rec.set_opt(REFERER, header("referer"));
    rec.set_opt(HOST, header("host"));
    rec.set_opt(COOKIE, header("cookie"));
    rec.set_opt(CONTENT_TYPE, header("content-type"));
    if !req.body.is_empty() {
        rec.set(BODY, req.body);
    }
    rec.set(BYTES, req.body_len.to_string());
    if let Some(status) = req.status {
        rec.set(STATUS, status.to_string());
    }
    rec.set_opt(SERVICE, req.service);
    let mut lines = String::new();
    for (k, v) in req.headers.iter().take(100) {
        lines.push_str(k);
        lines.push_str(": ");
        lines.push_str(v);
        lines.push('\n');
    }
    rec.set(HEADERS, lines);
    let status = req.status.map(|s| s.to_string()).unwrap_or_else(|| "-".into());
    rec.set_text(format!(
        "{} - - \"{} {} HTTP/1.1\" {} {} \"{}\" \"{}\"",
        req.ip,
        req.method,
        uri,
        status,
        req.body_len,
        header("referer").unwrap_or("-"),
        header("user-agent").unwrap_or("-")
    ));
    rec
}

pub struct AuthLine<'a> {
    pub line: &'a str,
    pub user: Option<&'a str>,
    pub ip: Option<&'a str>,
    pub result: Option<&'a str>,
    pub method: Option<&'a str>,
}

pub fn auth_record(input: &AuthLine<'_>) -> Record {
    use logsource::auth::*;
    let mut rec = Record::new(Source::LinuxAuth);
    rec.set(MESSAGE, input.line);
    rec.set_opt(USER, input.user);
    rec.set_opt(SRC_IP, input.ip);
    rec.set_opt(RESULT, input.result);
    rec.set_opt(METHOD, input.method);
    let (host, process) = syslog_head(input.line);
    rec.set_opt(HOST, host);
    rec.set_opt(PROCESS, process);
    rec.set_text(input.line);
    rec
}

fn syslog_head(line: &str) -> (Option<&str>, Option<&str>) {
    let words: Vec<&str> = line.split_whitespace().take(6).collect();
    for (i, w) in words.iter().enumerate() {
        if let Some(prog) = w.strip_suffix(':') {
            let name = prog.split('[').next().unwrap_or(prog);
            if !name.is_empty() && name.chars().all(|c| c.is_ascii_alphanumeric() || "-_.()/".contains(c)) && !name.chars().all(|c| c.is_ascii_digit()) {
                let host = i.checked_sub(1).and_then(|h| words.get(h)).copied();
                return (host, Some(name));
            }
        }
    }
    (None, None)
}

pub fn symbiote_record(fields: &[(&str, String)]) -> Record {
    let mut rec = Record::new(Source::Symbiote);
    let mut text = String::new();
    for (name, value) in fields {
        if value.is_empty() {
            continue;
        }
        if rec.set_named(name, value.clone()) {
            text.push_str(name);
            text.push('=');
            text.push_str(value);
            text.push(' ');
        }
    }
    rec.set_text(text);
    rec
}

#[cfg(test)]
mod tests;
