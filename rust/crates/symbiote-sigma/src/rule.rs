use regex::Regex;
use serde::Serialize;

use crate::cond::{self, Expr, Parser};
use crate::logsource::{self, Source};
use crate::pattern::{self, Kind, Pat, StrMatcher};
use crate::record::Record;
use crate::yaml::{self, Node, Value};
use crate::{mitre, Diag};

#[derive(Debug, Clone, Default, Serialize, PartialEq)]
pub struct LogSourceSpec {
    pub category: Option<String>,
    pub product: Option<String>,
    pub service: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Meta {
    pub id: Option<String>,
    pub title: String,
    pub status: Option<String>,
    pub level: String,
    pub description: Option<String>,
    pub author: Option<String>,
    pub date: Option<String>,
    pub modified: Option<String>,
    pub references: Vec<String>,
    pub tags: Vec<String>,
    pub falsepositives: Vec<String>,
    pub logsource: LogSourceSpec,
    pub tactics: Vec<String>,
    pub techniques: Vec<String>,
}

impl Meta {
    pub fn severity(&self) -> &'static str {
        match self.level.as_str() {
            "critical" => "critical",
            "high" => "high",
            "medium" => "medium",
            "low" => "low",
            _ => "info",
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Problem {
    Invalid { errors: Vec<Diag> },
    Unsupported { reason: String, line: usize },
}

impl Problem {
    pub fn summary(&self) -> String {
        match self {
            Problem::Invalid { errors } => errors.iter().map(|d| format!("line {}: {}", d.line, d.message)).collect::<Vec<_>>().join("; "),
            Problem::Unsupported { reason, line } => format!("line {line}: {reason}"),
        }
    }

    pub fn reason(&self) -> String {
        match self {
            Problem::Invalid { .. } => "invalid rule".into(),
            Problem::Unsupported { reason, .. } => {
                let cut = reason.find(" (").unwrap_or(reason.len());
                let base = &reason[..cut];
                if base.starts_with("field '") {
                    "field not available in Symbiote".into()
                } else if base.starts_with("logsource") {
                    "logsource not supported".into()
                } else {
                    base.to_string()
                }
            }
        }
    }
}

#[derive(Debug)]
pub struct Failure {
    pub meta: Option<Meta>,
    pub problem: Problem,
}

#[derive(Debug, Clone, Copy)]
enum Op {
    Lt,
    Lte,
    Gt,
    Gte,
}

#[derive(Debug)]
enum Check {
    Null,
    Exists(bool),
    Str(StrMatcher),
    Regex(Vec<Regex>, bool),
    Cidr(Vec<(u128, u128)>),
    Num(Vec<(Op, f64)>, bool),
    FieldRef(Vec<usize>, bool, bool),
}

#[derive(Debug)]
struct FieldCheck {
    slot: Option<usize>,
    checks: Vec<Check>,
}

#[derive(Debug)]
struct Selection {
    alternatives: Vec<Vec<FieldCheck>>,
}

#[derive(Debug)]
pub struct Rule {
    pub meta: Meta,
    pub source: Source,
    pub needs_response: bool,
    pub fields: Vec<&'static str>,
    names: Vec<String>,
    selections: Vec<Selection>,
    condition: Expr,
}

enum Fail {
    Bad(Diag),
    Unsupported(String, usize),
}

type R<T> = Result<T, Fail>;

fn bad(node: &Node, message: impl Into<String>) -> Fail {
    Fail::Bad(node.diag(message))
}

fn unsupported(node: &Node, message: impl Into<String>) -> Fail {
    Fail::Unsupported(message.into(), node.line)
}

const MODIFIERS: &[&str] = &[
    "contains", "startswith", "endswith", "all", "base64", "base64offset", "wide", "utf16le", "utf16be", "utf16", "windash", "re", "i", "m", "s", "cidr", "lt",
    "lte", "gt", "gte", "exists", "cased", "fieldref",
];

enum Val {
    Text(String),
    Bytes(Vec<u8>),
    Lit(String),
}

fn literal_text(node: &Node, text: &str) -> R<String> {
    let pieces = pattern::parse_wildcards(text);
    pieces
        .into_iter()
        .map(|p| match p {
            pattern::Piece::Lit(c) => Ok(c),
            _ => Err(bad(node, "wildcards cannot be combined with base64, wide or utf16 modifiers")),
        })
        .collect()
}

struct Compiler {
    source: Source,
    needs_response: bool,
    fields: Vec<&'static str>,
}

impl Compiler {
    fn slot(&mut self, key: &Node, name: &str) -> R<usize> {
        match self.source.slot(name) {
            Some((slot, def)) => {
                if def.response {
                    self.needs_response = true;
                }
                if !self.fields.contains(&def.name) {
                    self.fields.push(def.name);
                }
                Ok(slot)
            }
            None => Err(unsupported(key, format!("field '{name}' is not available for {} events (see the documented field list)", self.source.label()))),
        }
    }

    fn field(&mut self, key: &Node, value: &Node) -> R<FieldCheck> {
        let spec = key.as_str().unwrap_or("");
        let mut parts = spec.split('|');
        let name = parts.next().unwrap_or("").trim();
        let mods: Vec<String> = parts.map(|m| m.trim().to_ascii_lowercase()).collect();
        for m in &mods {
            if m == "expand" {
                return Err(unsupported(key, "the expand modifier (placeholders) is not supported"));
            }
            if !MODIFIERS.contains(&m.as_str()) {
                return Err(bad(key, format!("unknown modifier '{m}'")));
            }
        }
        let slot = if name.is_empty() { None } else { Some(self.slot(key, name)?) };
        let has = |m: &str| mods.iter().any(|x| x == m);
        let all = has("all");
        let values: Vec<&Node> = match &value.value {
            Value::Seq(items) => items.iter().collect(),
            Value::Map(_) => return Err(bad(value, "a field value must be a string, number, null or a list of them")),
            _ => vec![value],
        };
        if values.is_empty() {
            return Err(bad(value, "empty value list"));
        }
        for v in &values {
            if !v.is_scalar() {
                return Err(bad(v, "nested lists and maps are not allowed as field values"));
            }
        }
        let mut checks = Vec::new();
        let non_null: Vec<&Node> = values.iter().copied().filter(|v| v.value != Value::Null).collect();
        if non_null.len() < values.len() {
            if slot.is_none() {
                return Err(bad(value, "null keywords are not allowed"));
            }
            checks.push(Check::Null);
        }
        if non_null.is_empty() {
            return Ok(FieldCheck { slot, checks });
        }
        if has("exists") {
            let v = non_null[0];
            return match v.value {
                Value::Bool(b) if non_null.len() == 1 && slot.is_some() => Ok(FieldCheck { slot, checks: vec![Check::Exists(b)] }),
                _ => Err(bad(v, "exists needs a field and the value true or false")),
            };
        }
        if has("fieldref") {
            let mut refs = Vec::new();
            for v in &non_null {
                refs.push(self.slot(v, v.as_str().unwrap_or(""))?);
            }
            checks.push(Check::FieldRef(refs, has("cased"), all));
            return Ok(FieldCheck { slot, checks });
        }
        if has("cidr") {
            let mut ranges = Vec::new();
            for v in &non_null {
                ranges.push(pattern::parse_cidr(v.as_str().unwrap_or("")).ok_or_else(|| bad(v, format!("'{}' is not a CIDR range", v.text)))?);
            }
            checks.push(Check::Cidr(ranges));
            return Ok(FieldCheck { slot, checks });
        }
        let ops: Vec<Op> = mods
            .iter()
            .filter_map(|m| match m.as_str() {
                "lt" => Some(Op::Lt),
                "lte" => Some(Op::Lte),
                "gt" => Some(Op::Gt),
                "gte" => Some(Op::Gte),
                _ => None,
            })
            .collect();
        if let Some(op) = ops.first() {
            let mut nums = Vec::new();
            for v in &non_null {
                let n = v.as_str().and_then(|s| s.trim().parse::<f64>().ok()).ok_or_else(|| bad(v, format!("'{}' is not a number", v.text)))?;
                nums.push((*op, n));
            }
            checks.push(Check::Num(nums, all));
            return Ok(FieldCheck { slot, checks });
        }
        if has("re") {
            let mut res = Vec::new();
            for v in &non_null {
                let text = v.as_str().unwrap_or("");
                let re = pattern::compile_regex(text, has("i"), has("m"), has("s")).map_err(|e| if e.contains("not supported") || e.contains("too large") { unsupported(v, e) } else { bad(v, e) })?;
                res.push(re);
            }
            checks.push(Check::Regex(res, all));
            return Ok(FieldCheck { slot, checks });
        }
        let cased = has("cased");
        let mut kind = if has("contains") {
            Kind::Contains
        } else if has("startswith") {
            Kind::Starts
        } else if has("endswith") {
            Kind::Ends
        } else {
            Kind::Exact
        };
        if slot.is_none() && kind == Kind::Exact {
            kind = Kind::Contains;
        }
        if has("base64offset") && kind == Kind::Exact {
            kind = Kind::Contains;
        }
        let mut pats = Vec::new();
        for v in &non_null {
            let mut vals = vec![Val::Text(v.as_str().unwrap_or("").to_string())];
            for m in &mods {
                vals = match m.as_str() {
                    "windash" => vals
                        .into_iter()
                        .flat_map(|val| match val {
                            Val::Text(t) => pattern::windash(&t).into_iter().map(Val::Text).collect::<Vec<_>>(),
                            other => vec![other],
                        })
                        .collect(),
                    "wide" | "utf16le" | "utf16be" | "utf16" => {
                        let mut out = Vec::new();
                        for val in vals {
                            let text = match val {
                                Val::Text(t) => literal_text(v, &t)?,
                                Val::Lit(t) => t,
                                Val::Bytes(_) => return Err(bad(key, "encoding modifiers cannot be stacked")),
                            };
                            out.push(Val::Bytes(pattern::utf16(&text, m == "utf16be", m == "utf16")));
                        }
                        out
                    }
                    "base64" | "base64offset" => {
                        let mut out = Vec::new();
                        for val in vals {
                            let bytes = match val {
                                Val::Text(t) => literal_text(v, &t)?.into_bytes(),
                                Val::Bytes(b) => b,
                                Val::Lit(t) => t.into_bytes(),
                            };
                            if m == "base64" {
                                out.push(Val::Lit(pattern::base64_plain(&bytes)));
                            } else {
                                out.extend(pattern::base64_offsets(&bytes).into_iter().map(Val::Lit));
                            }
                        }
                        out
                    }
                    _ => vals,
                };
            }
            for val in vals {
                match val {
                    Val::Text(t) => pats.push(Pat::new(kind, &t, cased)),
                    Val::Lit(t) => pats.push(Pat::from_literal(kind, &t, cased)),
                    Val::Bytes(_) => return Err(bad(key, "wide/utf16 must be followed by base64 or base64offset")),
                }
            }
        }
        let matcher = StrMatcher::build(pats, cased, all).map_err(|e| bad(value, e))?;
        checks.push(Check::Str(matcher));
        Ok(FieldCheck { slot, checks })
    }

    fn selection(&mut self, node: &Node) -> R<Selection> {
        match &node.value {
            Value::Map(entries) => {
                if entries.is_empty() {
                    return Err(bad(node, "selection is empty"));
                }
                let mut and = Vec::new();
                for (k, v) in entries {
                    and.push(self.field(k, v)?);
                }
                Ok(Selection { alternatives: vec![and] })
            }
            Value::Seq(items) => {
                if items.is_empty() {
                    return Err(bad(node, "selection is empty"));
                }
                if items.iter().all(|i| i.is_scalar()) {
                    let key = Node { value: Value::Str(String::new()), text: String::new(), line: node.line, col: node.col };
                    return Ok(Selection { alternatives: vec![vec![self.field(&key, node)?]] });
                }
                let mut alternatives = Vec::new();
                for item in items {
                    match &item.value {
                        Value::Map(_) => alternatives.extend(self.selection(item)?.alternatives),
                        _ => {
                            let key = Node { value: Value::Str(String::new()), text: String::new(), line: item.line, col: item.col };
                            alternatives.push(vec![self.field(&key, item)?]);
                        }
                    }
                }
                Ok(Selection { alternatives })
            }
            _ if node.is_scalar() && node.value != Value::Null => {
                let key = Node { value: Value::Str(String::new()), text: String::new(), line: node.line, col: node.col };
                Ok(Selection { alternatives: vec![vec![self.field(&key, node)?]] })
            }
            _ => Err(bad(node, "a selection must be a map of fields or a list")),
        }
    }
}

fn opt_str(doc: &Node, key: &str, errors: &mut Vec<Diag>) -> Option<String> {
    let node = doc.get(key)?;
    match node.as_str() {
        Some(s) => Some(s.to_string()),
        None if node.value == Value::Null => None,
        None => {
            errors.push(node.diag(format!("'{key}' must be a string")));
            None
        }
    }
}

fn list(doc: &Node, key: &str, errors: &mut Vec<Diag>) -> Vec<String> {
    match doc.get(key) {
        None => Vec::new(),
        Some(node) => match &node.value {
            Value::Seq(items) => {
                if let Some(bad) = items.iter().find(|i| !i.is_scalar()) {
                    errors.push(bad.diag(format!("'{key}' entries must be strings")));
                }
                node.string_list()
            }
            Value::Null => Vec::new(),
            _ if node.is_scalar() => node.string_list(),
            _ => {
                errors.push(node.diag(format!("'{key}' must be a list")));
                Vec::new()
            }
        },
    }
}

const STATUSES: [&str; 5] = ["stable", "test", "experimental", "deprecated", "unsupported"];
const LEVELS: [&str; 5] = ["informational", "low", "medium", "high", "critical"];

fn meta(doc: &Node, errors: &mut Vec<Diag>) -> Meta {
    let mut m = Meta::default();
    match doc.get("title").and_then(|n| n.as_str()) {
        Some(t) if !t.trim().is_empty() => m.title = t.trim().chars().take(256).collect(),
        _ => errors.push(doc.get("title").unwrap_or(doc).diag("'title' is required")),
    }
    m.id = opt_str(doc, "id", errors).map(|s| s.trim().to_string()).filter(|s| !s.is_empty());
    if let Some(id) = &m.id {
        if id.len() > 128 || !id.chars().all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c)) {
            errors.push(doc.get("id").unwrap_or(doc).diag("'id' must be a UUID or a short identifier (letters, digits, - _ .)"));
        }
    }
    m.status = opt_str(doc, "status", errors);
    if let Some(s) = &m.status {
        if !STATUSES.contains(&s.as_str()) {
            errors.push(doc.get("status").unwrap_or(doc).diag(format!("status must be one of {}", STATUSES.join(", "))));
        }
    }
    m.level = opt_str(doc, "level", errors).unwrap_or_else(|| "medium".into()).to_ascii_lowercase();
    if !LEVELS.contains(&m.level.as_str()) {
        errors.push(doc.get("level").unwrap_or(doc).diag(format!("level must be one of {}", LEVELS.join(", "))));
    }
    m.description = opt_str(doc, "description", errors);
    m.author = opt_str(doc, "author", errors);
    m.date = opt_str(doc, "date", errors);
    m.modified = opt_str(doc, "modified", errors);
    m.references = list(doc, "references", errors);
    m.tags = list(doc, "tags", errors);
    m.falsepositives = list(doc, "falsepositives", errors);
    let (tactics, techniques) = mitre::from_tags(&m.tags);
    m.tactics = tactics;
    m.techniques = techniques;
    if let Some(ls) = doc.get("logsource") {
        if !matches!(ls.value, Value::Map(_)) {
            errors.push(ls.diag("'logsource' must be a map"));
        } else {
            m.logsource = LogSourceSpec {
                category: opt_str(ls, "category", errors),
                product: opt_str(ls, "product", errors),
                service: opt_str(ls, "service", errors),
            };
        }
    }
    m
}

pub fn compile_doc(doc: &Node) -> Result<Rule, Failure> {
    if !matches!(doc.value, Value::Map(_)) {
        return Err(Failure { meta: None, problem: Problem::Invalid { errors: vec![doc.diag("a Sigma rule must be a YAML map")] } });
    }
    let mut errors = Vec::new();
    let meta = meta(doc, &mut errors);
    let fail = |meta: Meta, problem| Err(Failure { meta: Some(meta), problem });
    if let Some(c) = doc.get("correlation") {
        return fail(meta, Problem::Unsupported { reason: "correlation rules are not supported".into(), line: c.line });
    }
    if let Some(f) = doc.get("filter").filter(|_| doc.get("detection").is_none()) {
        return fail(meta, Problem::Unsupported { reason: "filter (meta) rules are not supported".into(), line: f.line });
    }
    if let Some(a) = doc.get("action") {
        return fail(meta, Problem::Unsupported { reason: format!("multi-document 'action: {}' rules are not supported", a.text), line: a.line });
    }
    let Some(ls) = doc.get("logsource") else {
        errors.push(doc.diag("'logsource' is required"));
        return fail(meta, Problem::Invalid { errors });
    };
    let Some(det) = doc.get("detection") else {
        errors.push(doc.diag("'detection' is required"));
        return fail(meta, Problem::Invalid { errors });
    };
    let Value::Map(entries) = &det.value else {
        errors.push(det.diag("'detection' must be a map"));
        return fail(meta, Problem::Invalid { errors });
    };
    let source = match logsource::resolve(meta.logsource.category.as_deref(), meta.logsource.product.as_deref(), meta.logsource.service.as_deref()) {
        Ok(s) => s,
        Err(_) if !errors.is_empty() => return fail(meta, Problem::Invalid { errors }),
        Err(reason) => return fail(meta, Problem::Unsupported { reason, line: ls.line }),
    };
    let mut compiler = Compiler { source, needs_response: false, fields: Vec::new() };
    let mut names = Vec::new();
    let mut selections = Vec::new();
    let mut condition_node = None;
    let mut fault: Option<Fail> = None;
    for (k, v) in entries {
        match k.text.as_str() {
            "condition" => condition_node = Some(v),
            "timeframe" => {
                fault.get_or_insert(unsupported(k, "timeframe (aggregation window) is not supported"));
            }
            name => {
                if names.iter().any(|n: &String| n == name) {
                    errors.push(k.diag(format!("duplicate selection '{name}'")));
                    continue;
                }
                match compiler.selection(v) {
                    Ok(sel) => {
                        names.push(name.to_string());
                        selections.push(sel);
                    }
                    Err(Fail::Bad(d)) => {
                        errors.push(d);
                        names.push(name.to_string());
                        selections.push(Selection { alternatives: vec![] });
                    }
                    Err(f @ Fail::Unsupported(..)) => {
                        names.push(name.to_string());
                        selections.push(Selection { alternatives: vec![] });
                        fault.get_or_insert(f);
                    }
                }
            }
        }
    }
    let Some(cnode) = condition_node else {
        errors.push(det.diag("'condition' is required in detection"));
        return fail(meta, Problem::Invalid { errors });
    };
    let cond_texts: Vec<&Node> = match &cnode.value {
        Value::Seq(items) => items.iter().collect(),
        _ => vec![cnode],
    };
    let mut parts = Vec::new();
    for c in cond_texts {
        let Some(text) = c.as_str() else {
            errors.push(c.diag("condition must be a string"));
            continue;
        };
        match Parser::parse(text, &names) {
            Ok(e) => parts.push(e),
            Err(e) if e.contains("not supported") => {
                fault.get_or_insert(unsupported(c, e));
            }
            Err(e) => errors.push(c.diag(e)),
        }
    }
    if !errors.is_empty() {
        errors.sort_by_key(|d| (d.line, d.column));
        return fail(meta, Problem::Invalid { errors });
    }
    if let Some(Fail::Unsupported(reason, line)) = fault {
        return fail(meta, Problem::Unsupported { reason, line });
    }
    let condition = if parts.len() == 1 { parts.remove(0) } else { Expr::Or(parts) };
    Ok(Rule { meta, source, needs_response: compiler.needs_response, fields: compiler.fields, names, selections, condition })
}

pub fn compile(text: &str) -> Result<Rule, Failure> {
    let docs = yaml::parse_docs(text).map_err(|d| Failure { meta: None, problem: Problem::Invalid { errors: vec![d] } })?;
    match docs.len() {
        0 => Err(Failure { meta: None, problem: Problem::Invalid { errors: vec![Diag { line: 1, column: 1, message: "the document is empty".into() }] } }),
        1 => compile_doc(&docs[0]),
        _ => Err(Failure { meta: None, problem: Problem::Invalid { errors: vec![docs[1].diag("expected a single rule; split multiple rules into separate uploads or use compile_many")] } }),
    }
}

pub fn compile_many(text: &str) -> Result<Vec<Result<Rule, Failure>>, Diag> {
    Ok(yaml::parse_docs(text)?.iter().map(compile_doc).collect())
}

fn num(text: &str) -> Option<f64> {
    text.trim().parse::<f64>().ok()
}

impl Check {
    fn eval(&self, rec: &Record, slot: Option<usize>) -> bool {
        match self {
            Check::Null => slot.and_then(|s| rec.get(s)).is_none_or(str::is_empty),
            Check::Exists(want) => slot.and_then(|s| rec.get(s)).is_some_and(|v| !v.is_empty()) == *want,
            Check::Str(m) => {
                let text = match slot {
                    Some(s) => {
                        if m.cased {
                            rec.get(s)
                        } else {
                            rec.get_lower(s)
                        }
                    }
                    None => Some(if m.cased { rec.text() } else { rec.text_lower() }),
                };
                text.is_some_and(|t| m.is_match(t))
            }
            Check::Regex(res, all) => {
                let Some(text) = (match slot {
                    Some(s) => rec.get(s),
                    None => Some(rec.text()),
                }) else {
                    return false;
                };
                if *all {
                    res.iter().all(|r| r.is_match(text))
                } else {
                    res.iter().any(|r| r.is_match(text))
                }
            }
            Check::Cidr(ranges) => slot
                .and_then(|s| rec.get(s))
                .and_then(pattern::ip_value)
                .is_some_and(|ip| ranges.iter().any(|(a, b)| (*a..=*b).contains(&ip))),
            Check::Num(ops, all) => {
                let Some(v) = slot.and_then(|s| rec.get(s)).and_then(num) else { return false };
                let test = |(op, n): &(Op, f64)| match op {
                    Op::Lt => v < *n,
                    Op::Lte => v <= *n,
                    Op::Gt => v > *n,
                    Op::Gte => v >= *n,
                };
                if *all {
                    ops.iter().all(test)
                } else {
                    ops.iter().any(test)
                }
            }
            Check::FieldRef(refs, cased, all) => {
                let Some(s) = slot else { return false };
                let get = |i: usize| if *cased { rec.get(i) } else { rec.get_lower(i) };
                let Some(mine) = get(s) else { return false };
                let test = |r: &usize| get(*r).is_some_and(|other| other == mine);
                if *all {
                    refs.iter().all(test)
                } else {
                    refs.iter().any(test)
                }
            }
        }
    }
}

impl Rule {
    fn selection(&self, i: usize, rec: &Record) -> bool {
        self.selections[i].alternatives.iter().any(|and| and.iter().all(|fc| fc.checks.iter().any(|c| c.eval(rec, fc.slot))))
    }

    pub fn matches(&self, rec: &Record) -> bool {
        if rec.source != self.source {
            return false;
        }
        let n = self.selections.len();
        if n <= 64 {
            let mut memo = [2u8; 64];
            cond::eval(&self.condition, &mut |i| {
                if memo[i] == 2 {
                    memo[i] = u8::from(self.selection(i, rec));
                }
                memo[i] == 1
            })
        } else {
            let mut memo = vec![2u8; n];
            cond::eval(&self.condition, &mut |i| {
                if memo[i] == 2 {
                    memo[i] = u8::from(self.selection(i, rec));
                }
                memo[i] == 1
            })
        }
    }

    pub fn selection_names(&self) -> &[String] {
        &self.names
    }
}
