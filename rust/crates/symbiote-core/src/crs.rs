use std::collections::HashMap;
use std::path::Path;

use aho_corasick::{AhoCorasick, AhoCorasickBuilder, MatchKind};
use regex::{Regex, RegexBuilder};
use serde::Serialize;

use crate::ids::Severity;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Var {
    Args,
    ArgsNames,
    ArgsGet,
    ArgsGetNames,
    ArgsPost,
    ArgsPostNames,
    Cookies,
    CookieNames,
    Headers,
    HeaderNames,
    Filename,
    Basename,
    Uri,
    Line,
    Method,
    Protocol,
    QueryString,
    Body,
    Xml,
    Files,
    FilesNames,
}

impl Var {
    fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "ARGS" => Self::Args,
            "ARGS_NAMES" => Self::ArgsNames,
            "ARGS_GET" => Self::ArgsGet,
            "ARGS_GET_NAMES" => Self::ArgsGetNames,
            "ARGS_POST" => Self::ArgsPost,
            "ARGS_POST_NAMES" => Self::ArgsPostNames,
            "REQUEST_COOKIES" => Self::Cookies,
            "REQUEST_COOKIES_NAMES" => Self::CookieNames,
            "REQUEST_HEADERS" => Self::Headers,
            "REQUEST_HEADERS_NAMES" => Self::HeaderNames,
            "REQUEST_FILENAME" => Self::Filename,
            "REQUEST_BASENAME" => Self::Basename,
            "REQUEST_URI" | "REQUEST_URI_RAW" => Self::Uri,
            "REQUEST_LINE" => Self::Line,
            "REQUEST_METHOD" => Self::Method,
            "REQUEST_PROTOCOL" => Self::Protocol,
            "QUERY_STRING" => Self::QueryString,
            "REQUEST_BODY" => Self::Body,
            "XML" => Self::Xml,
            "FILES" => Self::Files,
            "FILES_NAMES" => Self::FilesNames,
            _ => return None,
        })
    }

    pub fn is_name(self) -> bool {
        matches!(
            self,
            Self::ArgsNames | Self::ArgsGetNames | Self::ArgsPostNames | Self::CookieNames | Self::HeaderNames | Self::FilesNames
        )
    }

    fn covers(self, other: Var) -> bool {
        self == other
            || matches!(
                (self, other),
                (Self::Args, Self::ArgsGet) | (Self::Args, Self::ArgsPost) | (Self::ArgsNames, Self::ArgsGetNames) | (Self::ArgsNames, Self::ArgsPostNames)
            )
    }
}

#[derive(Debug, Clone)]
enum Selector {
    All,
    Name(String),
    Pattern(Regex),
}

impl Selector {
    fn matches(&self, name: &str) -> bool {
        match self {
            Self::All => true,
            Self::Name(wanted) => wanted.eq_ignore_ascii_case(name),
            Self::Pattern(re) => re.is_match(name),
        }
    }
}

#[derive(Debug, Clone)]
struct Target {
    var: Var,
    selector: Selector,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum Transform {
    Lowercase,
    UrlDecode,
    UrlDecodeUni,
    HtmlEntityDecode,
    JsDecode,
    CssDecode,
    RemoveNulls,
    RemoveWhitespace,
    CompressWhitespace,
    ReplaceComments,
    RemoveCommentsChar,
    CmdLine,
    NormalizePath,
    NormalizePathWin,
    EscapeSeqDecode,
    Base64Decode,
}

impl Transform {
    fn parse(name: &str) -> Result<Option<Self>, ()> {
        Ok(Some(match name.to_ascii_lowercase().as_str() {
            "none" | "utf8tounicode" => return Ok(None),
            "lowercase" => Self::Lowercase,
            "urldecode" => Self::UrlDecode,
            "urldecodeuni" => Self::UrlDecodeUni,
            "htmlentitydecode" => Self::HtmlEntityDecode,
            "jsdecode" => Self::JsDecode,
            "cssdecode" => Self::CssDecode,
            "removenulls" => Self::RemoveNulls,
            "removewhitespace" => Self::RemoveWhitespace,
            "compresswhitespace" => Self::CompressWhitespace,
            "replacecomments" => Self::ReplaceComments,
            "removecommentschar" => Self::RemoveCommentsChar,
            "cmdline" => Self::CmdLine,
            "normalizepath" | "normalisepath" => Self::NormalizePath,
            "normalizepathwin" | "normalisepathwin" => Self::NormalizePathWin,
            "escapeseqdecode" => Self::EscapeSeqDecode,
            "base64decode" => Self::Base64Decode,
            _ => return Err(()),
        }))
    }
}

enum Operator {
    Rx(Regex),
    Phrases(AhoCorasick, Vec<String>),
    Equals(String),
    Contains(String),
    Begins(String),
    Ends(String),
}

impl std::fmt::Debug for Operator {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Rx(_) => "rx",
            Self::Phrases(..) => "pm",
            Self::Equals(_) => "streq",
            Self::Contains(_) => "contains",
            Self::Begins(_) => "beginsWith",
            Self::Ends(_) => "endsWith",
        })
    }
}

impl Operator {
    fn find(&self, value: &str) -> Option<String> {
        match self {
            Self::Rx(re) => re.find(value).map(|m| m.as_str().to_string()),
            Self::Phrases(ac, phrases) => ac.find(value).map(|m| phrases[m.pattern().as_usize()].clone()),
            Self::Equals(s) => (value == s).then(|| s.clone()),
            Self::Contains(s) => value.contains(s.as_str()).then(|| s.clone()),
            Self::Begins(s) => value.starts_with(s.as_str()).then(|| s.clone()),
            Self::Ends(s) => value.ends_with(s.as_str()).then(|| s.clone()),
        }
    }
}

#[derive(Debug)]
pub struct CrsRule {
    pub id: u32,
    pub message: String,
    pub severity: Severity,
    pub paranoia: u8,
    pub group: &'static str,
    targets: Vec<Target>,
    excludes: Vec<Target>,
    transforms: Vec<Transform>,
    chain: usize,
    operator: Operator,
}

#[derive(Debug, Default, Clone, Serialize)]
pub struct CrsReport {
    pub version: String,
    pub paranoia: u8,
    pub loaded: usize,
    pub skipped: usize,
    pub skipped_reasons: HashMap<String, usize>,
    pub excluded: Vec<u32>,
}

#[derive(Debug, Default)]
pub struct CrsRuleset {
    pub rules: Vec<CrsRule>,
    pub report: CrsReport,
    chains: Vec<Vec<Transform>>,
}

pub struct CrsInput<'a> {
    pub var: Var,
    pub name: &'a str,
    pub value: &'a str,
}

pub struct CrsMatch {
    pub rule: u32,
    pub input: usize,
    pub group: &'static str,
    pub severity: Severity,
    pub message: String,
    pub matched: String,
}

const SKIP_FILES: &[&str] = &["901", "905", "911", "949", "999"];

fn group_for(id: u32) -> &'static str {
    match id / 1000 {
        913 => "crs_scanner",
        920..=922 => "crs_protocol",
        930 => "crs_lfi",
        931 => "crs_rfi",
        932 => "crs_rce",
        933 => "crs_php",
        934 => "crs_generic",
        941 => "crs_xss",
        942 => "crs_sqli",
        943 => "crs_session_fixation",
        944 => "crs_java",
        _ => "crs_other",
    }
}

impl CrsRuleset {
    pub fn load_dir(dir: &Path, paranoia: u8) -> std::io::Result<Self> {
        let mut files = Vec::new();
        let mut data = HashMap::new();
        for entry in std::fs::read_dir(dir)? {
            let path = entry?.path();
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or_default().to_string();
            if name.ends_with(".data") {
                data.insert(name, std::fs::read_to_string(&path)?);
            } else if name.starts_with("REQUEST-9") && name.ends_with(".conf") {
                files.push((name, std::fs::read_to_string(&path)?));
            }
        }
        files.sort();
        let version = files
            .iter()
            .find_map(|(_, text)| text.split("ver:'OWASP_CRS/").nth(1).and_then(|rest| rest.split('\'').next()).map(str::to_string))
            .unwrap_or_default();
        let mut set = Self::parse(&files, &data, paranoia);
        set.report.version = version;
        Ok(set)
    }

    pub fn parse(files: &[(String, String)], data: &HashMap<String, String>, paranoia: u8) -> Self {
        let mut set = CrsRuleset::default();
        set.report.paranoia = paranoia;
        for (name, text) in files {
            if SKIP_FILES.iter().any(|code| name.contains(&format!("REQUEST-{code}-"))) {
                continue;
            }
            let mut in_chain = false;
            for line in logical_lines(text) {
                let Some(rest) = line.strip_prefix("SecRule ") else { continue };
                let chained = in_chain;
                let parsed = parse_rule(rest.trim(), data);
                in_chain = match &parsed {
                    Ok(Some((_, chain))) | Err((_, chain)) => *chain,
                    Ok(None) => false,
                };
                if chained {
                    continue;
                }
                match parsed {
                    Ok(Some((mut rule, chain))) => {
                        rule.chain = match set.chains.iter().position(|c| *c == rule.transforms) {
                            Some(index) => index,
                            None => {
                                set.chains.push(rule.transforms.clone());
                                set.chains.len() - 1
                            }
                        };
                        if chain {
                            set.skip("chained rule");
                        } else if rule.paranoia > paranoia {
                            continue;
                        } else {
                            set.rules.push(rule);
                        }
                    }
                    Ok(None) => {}
                    Err((reason, _)) => set.skip(&reason),
                }
            }
        }
        set.report.loaded = set.rules.len();
        set
    }

    pub fn exclude(&mut self, ids: &[u32]) {
        let before = self.rules.len();
        self.rules.retain(|rule| !ids.contains(&rule.id));
        let removed = before - self.rules.len();
        self.report.loaded = self.rules.len();
        self.report.excluded = ids.to_vec();
        if removed > 0 {
            self.report.skipped += removed;
            *self.report.skipped_reasons.entry("excluded by configuration".into()).or_insert(0) += removed;
        }
    }

    fn skip(&mut self, reason: &str) {
        self.report.skipped += 1;
        *self.report.skipped_reasons.entry(reason.to_string()).or_insert(0) += 1;
    }

    pub fn evaluate(&self, inputs: &[CrsInput<'_>]) -> Vec<CrsMatch> {
        let mut out = Vec::new();
        let mut cache: Vec<Vec<Option<String>>> = vec![vec![None; inputs.len()]; self.chains.len()];
        for rule in &self.rules {
            for (index, input) in inputs.iter().enumerate() {
                if !rule.targets.iter().any(|t| t.var.covers(input.var) && t.selector.matches(input.name)) {
                    continue;
                }
                if rule.excludes.iter().any(|t| t.var.covers(input.var) && t.selector.matches(input.name)) {
                    continue;
                }
                if input.value.is_empty() {
                    continue;
                }
                let value = cache[rule.chain][index]
                    .get_or_insert_with(|| rule.transforms.iter().fold(input.value.to_string(), |v, t| apply(*t, &v)));
                if let Some(matched) = rule.operator.find(value) {
                    out.push(CrsMatch {
                        rule: rule.id,
                        input: index,
                        group: rule.group,
                        severity: rule.severity,
                        message: rule.message.clone(),
                        matched,
                    });
                }
            }
        }
        out
    }
}

fn logical_lines(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    for raw in text.lines() {
        let line = raw.trim_end();
        if current.is_empty() && line.trim_start().starts_with('#') {
            continue;
        }
        if let Some(stripped) = line.strip_suffix('\\') {
            current.push_str(stripped.trim_start());
            continue;
        }
        current.push_str(line.trim_start());
        if !current.trim().is_empty() {
            out.push(std::mem::take(&mut current));
        }
        current.clear();
    }
    out
}

fn quoted(input: &str) -> Option<(String, &str)> {
    let input = input.trim_start();
    let mut chars = input.char_indices();
    if chars.next()?.1 != '"' {
        let end = input.find(char::is_whitespace).unwrap_or(input.len());
        return Some((input[..end].to_string(), &input[end..]));
    }
    let mut out = String::new();
    let mut escaped = false;
    for (index, c) in chars {
        if escaped {
            if c != '"' {
                out.push('\\');
            }
            out.push(c);
            escaped = false;
        } else if c == '\\' {
            escaped = true;
        } else if c == '"' {
            return Some((out, &input[index + 1..]));
        } else {
            out.push(c);
        }
    }
    None
}

fn split_actions(actions: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quote = false;
    for c in actions.chars() {
        match c {
            '\'' => {
                quote = !quote;
                current.push(c);
            }
            ',' if !quote => out.push(std::mem::take(&mut current)),
            _ => current.push(c),
        }
    }
    out.push(current);
    out.into_iter()
        .map(|item| {
            let item = item.trim();
            let (key, value) = item.split_once(':').unwrap_or((item, ""));
            (key.trim().to_string(), value.trim().trim_matches('\'').to_string())
        })
        .filter(|(key, _)| !key.is_empty())
        .collect()
}

type Parsed = Result<Option<(CrsRule, bool)>, (String, bool)>;

fn parse_rule(rest: &str, data: &HashMap<String, String>) -> Parsed {
    let (variables, rest) = quoted(rest).ok_or_else(|| ("unparsable rule".to_string(), false))?;
    let (operator, rest) = quoted(rest).ok_or_else(|| ("unparsable operator".to_string(), false))?;
    let (actions, _) = quoted(rest).unwrap_or_default();
    let actions = split_actions(&actions);
    let chain = actions.iter().any(|(k, _)| k == "chain");
    let get = |key: &str| actions.iter().find(|(k, _)| k == key).map(|(_, v)| v.as_str());
    let disruptive = actions.iter().any(|(k, _)| k == "block" || k == "deny");
    let id: u32 = get("id").and_then(|v| v.parse().ok()).unwrap_or(0);
    let Some(message) = get("msg").filter(|_| disruptive && id > 0) else {
        return if chain { Err(("chained rule".into(), true)) } else { Ok(None) };
    };
    let fail = |reason: &str| Err((reason.to_string(), chain));
    let paranoia = actions
        .iter()
        .filter(|(k, _)| k == "tag")
        .find_map(|(_, v)| v.strip_prefix("paranoia-level/").and_then(|n| n.parse().ok()))
        .unwrap_or(1);
    let severity = match get("severity").unwrap_or("CRITICAL").to_ascii_uppercase().as_str() {
        "CRITICAL" | "EMERGENCY" | "ALERT" => Severity::High,
        "ERROR" => Severity::Medium,
        _ => Severity::Low,
    };
    let mut transforms = Vec::new();
    for (key, value) in &actions {
        if key == "t" {
            match Transform::parse(value) {
                Ok(Some(t)) => transforms.push(t),
                Ok(None) => {}
                Err(()) => return fail(&format!("transform {value}")),
            }
        }
    }
    let mut targets = Vec::new();
    let mut excludes = Vec::new();
    for token in variables.split('|') {
        let token = token.trim();
        if token.starts_with('&') {
            return fail("counts a collection");
        }
        let (negate, token) = token.strip_prefix('!').map(|t| (true, t)).unwrap_or((false, token));
        let (name, selector) = token.split_once(':').unwrap_or((token, ""));
        if name == "XML" && selector.starts_with("//@") {
            continue;
        }
        let Some(var) = Var::parse(name) else {
            return fail(&format!("variable {name}"));
        };
        let selector = if selector.is_empty() || (var == Var::Xml && selector == "/*") {
            Selector::All
        } else if selector.len() > 1 && selector.starts_with('/') && selector.ends_with('/') {
            match RegexBuilder::new(&selector[1..selector.len() - 1]).case_insensitive(true).build() {
                Ok(re) => Selector::Pattern(re),
                Err(_) => return fail("selector regex"),
            }
        } else {
            Selector::Name(selector.trim_matches('\'').to_string())
        };
        let target = Target { var, selector };
        if negate {
            excludes.push(target);
        } else {
            targets.push(target);
        }
    }
    if targets.is_empty() {
        return fail("no supported variables");
    }
    let operator = operator.trim();
    if operator.starts_with('!') {
        return fail("negated operator");
    }
    let (op, arg) = match operator.strip_prefix('@') {
        Some(rest) => rest.split_once(' ').map(|(o, a)| (o, a.trim())).unwrap_or((rest, "")),
        None => ("rx", operator),
    };
    let operator = match op {
        "rx" => match RegexBuilder::new(arg).size_limit(64 << 20).dfa_size_limit(64 << 20).build() {
            Ok(re) => Operator::Rx(re),
            Err(_) => return fail("regex not supported by the Rust engine"),
        },
        "pm" | "pmf" | "pmFromFile" => {
            let phrases: Vec<String> = if op == "pm" {
                arg.split_whitespace().map(str::to_lowercase).collect()
            } else {
                let mut list = Vec::new();
                for file in arg.split_whitespace() {
                    match data.get(file) {
                        Some(text) => list.extend(
                            text.lines().map(str::trim).filter(|l| !l.is_empty() && !l.starts_with('#')).map(str::to_lowercase),
                        ),
                        None => return fail("missing data file"),
                    }
                }
                list
            };
            if phrases.is_empty() {
                return fail("empty phrase list");
            }
            match AhoCorasickBuilder::new().ascii_case_insensitive(true).match_kind(MatchKind::LeftmostFirst).build(&phrases) {
                Ok(ac) => Operator::Phrases(ac, phrases),
                Err(_) => return fail("phrase list"),
            }
        }
        "streq" => Operator::Equals(arg.to_string()),
        "contains" => Operator::Contains(arg.to_string()),
        "beginsWith" => Operator::Begins(arg.to_string()),
        "endsWith" => Operator::Ends(arg.to_string()),
        other => return fail(&format!("operator @{other}")),
    };
    Ok(Some((
        CrsRule {
            id,
            message: message.to_string(),
            severity,
            paranoia,
            group: group_for(id),
            targets,
            excludes,
            transforms,
            chain: 0,
            operator,
        },
        chain,
    )))
}

fn apply(transform: Transform, value: &str) -> String {
    match transform {
        Transform::Lowercase => value.to_lowercase(),
        Transform::UrlDecode | Transform::UrlDecodeUni => url_decode(value, transform == Transform::UrlDecodeUni),
        Transform::HtmlEntityDecode => html_decode(value),
        Transform::JsDecode | Transform::EscapeSeqDecode => escape_decode(value),
        Transform::CssDecode => css_decode(value),
        Transform::RemoveNulls => value.replace('\0', ""),
        Transform::RemoveWhitespace => value.chars().filter(|c| !c.is_whitespace()).collect(),
        Transform::CompressWhitespace => value.split_whitespace().collect::<Vec<_>>().join(" "),
        Transform::ReplaceComments => replace_comments(value),
        Transform::RemoveCommentsChar => value.replace("/*", "").replace("*/", "").replace("--", "").replace('#', ""),
        Transform::CmdLine => cmd_line(value),
        Transform::NormalizePath => normalize_path(value),
        Transform::NormalizePathWin => normalize_path(&value.replace('\\', "/")),
        Transform::Base64Decode => base64_decode(value).unwrap_or_else(|| value.to_string()),
    }
}

fn hex(b: u8) -> Option<u32> {
    (b as char).to_digit(16)
}

fn url_decode(value: &str, uni: bool) -> String {
    let bytes = value.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' if uni && i + 5 < bytes.len() && (bytes[i + 1] == b'u' || bytes[i + 1] == b'U') => {
                let code = (2..6).try_fold(0u32, |acc, k| hex(bytes[i + k]).map(|d| acc * 16 + d));
                match code.and_then(char::from_u32) {
                    Some(c) => {
                        let mut buf = [0u8; 4];
                        out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
                        i += 6;
                    }
                    None => {
                        out.push(b'%');
                        i += 1;
                    }
                }
            }
            b'%' if i + 2 < bytes.len() => match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                (Some(h), Some(l)) => {
                    out.push((h * 16 + l) as u8);
                    i += 3;
                }
                _ => {
                    out.push(b'%');
                    i += 1;
                }
            },
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn html_decode(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        rest = &rest[at..];
        let end = rest[1..].find(|c: char| !(c.is_ascii_alphanumeric() || c == '#')).map(|e| e + 1).unwrap_or(rest.len());
        let entity = &rest[1..end];
        let decoded = if let Some(num) = entity.strip_prefix("#x").or_else(|| entity.strip_prefix("#X")) {
            u32::from_str_radix(num, 16).ok().and_then(char::from_u32)
        } else if let Some(num) = entity.strip_prefix('#') {
            num.parse::<u32>().ok().and_then(char::from_u32)
        } else {
            match entity.to_ascii_lowercase().as_str() {
                "lt" => Some('<'),
                "gt" => Some('>'),
                "amp" => Some('&'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                "nbsp" => Some(' '),
                _ => None,
            }
        };
        match decoded {
            Some(c) if !entity.is_empty() => {
                out.push(c);
                rest = rest[end..].strip_prefix(';').unwrap_or(&rest[end..]);
            }
            _ => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

fn escape_decode(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    let mut out = String::with_capacity(value.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            let take_hex = |from: usize, len: usize| -> Option<char> {
                if from + len > chars.len() {
                    return None;
                }
                let text: String = chars[from..from + len].iter().collect();
                u32::from_str_radix(&text, 16).ok().and_then(char::from_u32)
            };
            match chars[i + 1] {
                'x' | 'X' => {
                    if let Some(c) = take_hex(i + 2, 2) {
                        out.push(c);
                        i += 4;
                        continue;
                    }
                }
                'u' | 'U' => {
                    if let Some(c) = take_hex(i + 2, 4) {
                        out.push(c);
                        i += 6;
                        continue;
                    }
                }
                'n' => {
                    out.push('\n');
                    i += 2;
                    continue;
                }
                't' => {
                    out.push('\t');
                    i += 2;
                    continue;
                }
                'r' => {
                    out.push('\r');
                    i += 2;
                    continue;
                }
                '0' => {
                    out.push('\0');
                    i += 2;
                    continue;
                }
                c => {
                    out.push(c);
                    i += 2;
                    continue;
                }
            }
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn css_decode(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    let mut out = String::with_capacity(value.len());
    let mut i = 0;
    while i < chars.len() {
        if chars[i] == '\\' && i + 1 < chars.len() {
            let mut j = i + 1;
            while j < chars.len() && j < i + 7 && chars[j].is_ascii_hexdigit() {
                j += 1;
            }
            if j > i + 1 {
                let text: String = chars[i + 1..j].iter().collect();
                if let Some(c) = u32::from_str_radix(&text, 16).ok().and_then(char::from_u32) {
                    out.push(c);
                }
                i = if j < chars.len() && chars[j] == ' ' { j + 1 } else { j };
                continue;
            }
            out.push(chars[i + 1]);
            i += 2;
            continue;
        }
        out.push(chars[i]);
        i += 1;
    }
    out
}

fn replace_comments(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut rest = value;
    while let Some(start) = rest.find("/*") {
        out.push_str(&rest[..start]);
        out.push(' ');
        match rest[start + 2..].find("*/") {
            Some(end) => rest = &rest[start + 2 + end + 2..],
            None => return out,
        }
    }
    out.push_str(rest);
    out
}

fn cmd_line(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' | '"' | '\'' | '^' => {}
            ',' | ';' => out.push(' '),
            c if c.is_whitespace() => out.push(' '),
            c => out.extend(c.to_lowercase()),
        }
    }
    let mut compact = out.split(' ').filter(|s| !s.is_empty()).collect::<Vec<_>>().join(" ");
    for pair in [(" /", "/"), (" (", "(")] {
        compact = compact.replace(pair.0, pair.1);
    }
    compact
}

fn normalize_path(value: &str) -> String {
    let absolute = value.starts_with('/');
    let mut stack: Vec<&str> = Vec::new();
    for segment in value.split('/') {
        match segment {
            "" | "." => {}
            ".." => {
                stack.pop();
            }
            s => stack.push(s),
        }
    }
    let mut out = stack.join("/");
    if absolute {
        out.insert(0, '/');
    }
    if value.ends_with('/') && !out.ends_with('/') {
        out.push('/');
    }
    out
}

pub(crate) fn base64_decode(value: &str) -> Option<String> {
    let mut buf = 0u32;
    let mut bits = 0;
    let mut out = Vec::new();
    for c in value.trim().bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            b'=' => break,
            _ => return None,
        };
        buf = (buf << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
            buf &= (1 << bits) - 1;
        }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    const CONF: &str = r#"
SecRule TX:DETECTION_PARANOIA_LEVEL "@lt 1" "id:942011,phase:1,pass,nolog,skipAfter:END"
SecRule REQUEST_COOKIES|!REQUEST_COOKIES:/__utm/|ARGS_NAMES|ARGS|XML:/* "@rx (?i)\bunion\b.{1,100}?\bselect\b" \
    "id:942190,\
    phase:2,\
    block,\
    t:none,t:urlDecodeUni,t:replaceComments,\
    msg:'Detects MSSQL code execution and information gathering attempts',\
    tag:'paranoia-level/1',\
    severity:'CRITICAL'"
SecRule ARGS "@pmFromFile unix-shell.data" \
    "id:932160,phase:2,block,t:none,t:cmdLine,t:normalizePath,msg:'Remote Command Execution: Unix Shell Code Found',tag:'paranoia-level/1',severity:'CRITICAL'"
SecRule REQUEST_HEADERS:User-Agent "@pm sqlmap nikto" \
    "id:913100,phase:1,block,t:none,t:lowercase,msg:'Found User-Agent associated with security scanner',tag:'paranoia-level/1',severity:'CRITICAL'"
SecRule ARGS "@rx (?<=a)b" "id:942999,phase:2,block,msg:'lookbehind',tag:'paranoia-level/1',severity:'CRITICAL'"
SecRule ARGS "@rx foo" "id:942998,phase:2,block,msg:'paranoid',tag:'paranoia-level/3',severity:'CRITICAL'"
SecRule ARGS "@rx x" "id:942997,phase:2,block,chain,msg:'chained',tag:'paranoia-level/1'"
    SecRule MATCHED_VARS "@rx y" "t:none"
"#;

    fn ruleset() -> CrsRuleset {
        let mut data = HashMap::new();
        data.insert("unix-shell.data".to_string(), "# comment\netc/passwd\nbin/bash\n".to_string());
        CrsRuleset::parse(&[("REQUEST-942-TEST.conf".into(), CONF.into())], &data, 1)
    }

    #[test]
    fn parses_supported_rules_and_reports_the_rest() {
        let set = ruleset();
        let ids: Vec<u32> = set.rules.iter().map(|r| r.id).collect();
        assert_eq!(ids, vec![942190, 932160, 913100]);
        assert_eq!(set.report.skipped_reasons.get("regex not supported by the Rust engine"), Some(&1));
        assert_eq!(set.report.skipped_reasons.get("chained rule"), Some(&1));
        assert_eq!(set.rules[0].group, "crs_sqli");
        assert_eq!(set.rules[1].transforms, vec![Transform::CmdLine, Transform::NormalizePath]);
    }

    #[test]
    fn evaluates_with_transforms_selectors_and_exclusions() {
        let set = ruleset();
        let inputs = [
            CrsInput { var: Var::ArgsGet, name: "id", value: "1 UNION/**/SELECT 1" },
            CrsInput { var: Var::Cookies, name: "__utma", value: "union select" },
            CrsInput { var: Var::ArgsPost, name: "cmd", value: "x;/bin/../bin/b\\a\"sh" },
            CrsInput { var: Var::Headers, name: "user-agent", value: "SQLMap/1.8" },
            CrsInput { var: Var::Headers, name: "referer", value: "sqlmap" },
            CrsInput { var: Var::ArgsPost, name: "comment", value: "I select the union of two sets" },
        ];
        let hits: Vec<(u32, usize)> = set.evaluate(&inputs).iter().map(|m| (m.rule, m.input)).collect();
        assert_eq!(hits, vec![(942190, 0), (932160, 2), (913100, 3)]);
    }

    #[test]
    fn transforms() {
        assert_eq!(apply(Transform::UrlDecodeUni, "%u003cscript%3e+x"), "<script> x");
        assert_eq!(apply(Transform::HtmlEntityDecode, "&lt;a&#x3e;&#60;&amp;b"), "<a><&b");
        assert_eq!(apply(Transform::JsDecode, "\\x3cscript\\u003e"), "<script>");
        assert_eq!(apply(Transform::CssDecode, "\\6a avascript"), "javascript");
        assert_eq!(apply(Transform::CmdLine, "C^at  /e\"tc/pa'ss;wd"), "cat/etc/pass wd");
        assert_eq!(apply(Transform::NormalizePath, "/a/./b/../../etc//passwd"), "/etc/passwd");
        assert_eq!(apply(Transform::Base64Decode, "PHNjcmlwdD4="), "<script>");
        assert_eq!(apply(Transform::ReplaceComments, "un/**/ion/* x"), "un ion ");
    }
}
