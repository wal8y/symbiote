use serde_json::Value;

const MAX_TEMPLATE: usize = 20_000;
const MAX_OUTPUT: usize = 64 * 1024;
const MAX_EXPRESSIONS: usize = 500;

pub const FILTERS: &[(&str, &str)] = &[
    ("upper", "UPPER CASE"),
    ("lower", "lower case"),
    ("trim", "Remove surrounding spaces"),
    ("default", "Fallback when empty, e.g. default:\"unknown\""),
    ("truncate", "Cut to N characters, e.g. truncate:80"),
    ("json", "Write the value as JSON"),
    ("length", "Number of items or characters"),
    ("join", "Join a list, e.g. join:\", \""),
    ("html", "Escape for HTML"),
    ("urlencode", "Encode for a URL"),
    ("first", "First item of a list"),
    ("last", "Last item of a list"),
];

#[derive(Debug, Clone, PartialEq)]
enum Primary {
    Path(Vec<String>),
    Text(String),
    Number(f64),
}

#[derive(Debug, Clone, PartialEq)]
struct Filter {
    name: String,
    arg: Option<Primary>,
}

#[derive(Debug, Clone, PartialEq)]
enum Segment {
    Literal(String),
    Expr { primary: Primary, filters: Vec<Filter> },
}

#[derive(Debug, Clone, PartialEq)]
pub struct Template {
    segments: Vec<Segment>,
}

#[derive(Debug, Clone, Default, PartialEq)]
pub struct Rendered {
    pub text: String,
    pub missing: Vec<String>,
}

pub fn parse(source: &str) -> Result<Template, String> {
    if source.len() > MAX_TEMPLATE {
        return Err(format!("template is longer than {MAX_TEMPLATE} characters"));
    }
    let mut segments = Vec::new();
    let mut literal = String::new();
    let mut rest = source;
    let mut count = 0;
    while !rest.is_empty() {
        if let Some(after) = rest.strip_prefix("\\{{") {
            literal.push_str("{{");
            rest = after;
            continue;
        }
        if let Some(after) = rest.strip_prefix("{{") {
            let end = find_close(after).ok_or_else(|| "a {{ is never closed with }}".to_string())?;
            let inner = &after[..end];
            count += 1;
            if count > MAX_EXPRESSIONS {
                return Err("too many {{ }} expressions".into());
            }
            if !literal.is_empty() {
                segments.push(Segment::Literal(std::mem::take(&mut literal)));
            }
            segments.push(parse_expr(inner)?);
            rest = &after[end + 2..];
            continue;
        }
        let mut chars = rest.chars();
        if let Some(ch) = chars.next() {
            literal.push(ch);
        }
        rest = chars.as_str();
    }
    if !literal.is_empty() {
        segments.push(Segment::Literal(literal));
    }
    Ok(Template { segments })
}

fn find_close(text: &str) -> Option<usize> {
    let bytes = text.as_bytes();
    let mut quote: Option<u8> = None;
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        match quote {
            Some(q) => {
                if b == b'\\' {
                    i += 1;
                } else if b == q {
                    quote = None;
                }
            }
            None => {
                if b == b'"' || b == b'\'' {
                    quote = Some(b);
                } else if b == b'}' && bytes.get(i + 1) == Some(&b'}') {
                    return Some(i);
                }
            }
        }
        i += 1;
    }
    None
}

fn split_pipes(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut quote: Option<char> = None;
    let mut start = 0;
    let mut escaped = false;
    for (i, ch) in text.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match quote {
            Some(q) => {
                if ch == '\\' {
                    escaped = true;
                } else if ch == q {
                    quote = None;
                }
            }
            None => {
                if ch == '"' || ch == '\'' {
                    quote = Some(ch);
                } else if ch == '|' {
                    parts.push(&text[start..i]);
                    start = i + 1;
                }
            }
        }
    }
    parts.push(&text[start..]);
    parts
}

fn parse_expr(inner: &str) -> Result<Segment, String> {
    let parts = split_pipes(inner);
    let head = parts.first().map(|p| p.trim()).unwrap_or_default();
    if head.is_empty() {
        return Err("empty {{ }} expression".into());
    }
    let primary = parse_primary(head)?;
    let mut filters = Vec::new();
    for part in parts.iter().skip(1) {
        let part = part.trim();
        let (name, arg) = match part.split_once(':') {
            Some((name, arg)) => (name.trim(), Some(parse_primary(arg.trim())?)),
            None => (part, None),
        };
        if !FILTERS.iter().any(|(known, _)| *known == name) {
            return Err(format!("unknown filter \"{name}\""));
        }
        filters.push(Filter { name: name.to_string(), arg });
    }
    Ok(Segment::Expr { primary, filters })
}

fn parse_primary(text: &str) -> Result<Primary, String> {
    let text = text.trim();
    if let Some(q) = text.chars().next().filter(|c| *c == '"' || *c == '\'') {
        if text.len() < 2 || !text.ends_with(q) {
            return Err(format!("unterminated text {text}"));
        }
        let body = &text[1..text.len() - 1];
        let mut out = String::new();
        let mut chars = body.chars();
        while let Some(ch) = chars.next() {
            if ch == '\\' {
                match chars.next() {
                    Some('n') => out.push('\n'),
                    Some(other) => out.push(other),
                    None => {}
                }
            } else {
                out.push(ch);
            }
        }
        return Ok(Primary::Text(out));
    }
    if let Ok(number) = text.parse::<f64>() {
        if number.is_finite() {
            return Ok(Primary::Number(number));
        }
    }
    let segments: Vec<String> = text.split('.').map(|s| s.trim().to_string()).collect();
    if segments.iter().any(|s| s.is_empty() || !s.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')) {
        return Err(format!("\"{text}\" is not a variable name (use letters, digits, _ and dots)"));
    }
    if segments.len() > 12 {
        return Err(format!("\"{text}\" is nested too deeply"));
    }
    Ok(Primary::Path(segments))
}

pub fn lookup<'a>(context: &'a Value, path: &[String]) -> Option<&'a Value> {
    let mut current = context;
    for segment in path {
        current = match current {
            Value::Object(map) => map.get(segment)?,
            Value::Array(items) => items.get(segment.parse::<usize>().ok()?)?,
            _ => return None,
        };
    }
    Some(current)
}

pub fn path_of(text: &str) -> Vec<String> {
    text.trim().trim_start_matches("{{").trim_end_matches("}}").trim().split('.').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect()
}

pub fn to_text(value: &Value) -> String {
    match value {
        Value::Null => String::new(),
        Value::String(text) => text.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        Value::Array(items) if items.iter().all(|v| !v.is_object() && !v.is_array()) => items.iter().map(to_text).collect::<Vec<_>>().join(", "),
        other => other.to_string(),
    }
}

fn empty(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::String(s) => s.trim().is_empty(),
        Value::Array(a) => a.is_empty(),
        Value::Object(o) => o.is_empty(),
        _ => false,
    }
}

fn primary_value(primary: &Primary, context: &Value, missing: &mut Vec<String>) -> Value {
    match primary {
        Primary::Text(text) => Value::String(text.clone()),
        Primary::Number(n) if n.fract() == 0.0 && n.abs() < 9.0e15 => Value::from(*n as i64),
        Primary::Number(n) => serde_json::Number::from_f64(*n).map(Value::Number).unwrap_or(Value::Null),
        Primary::Path(path) => match lookup(context, path) {
            Some(value) => value.clone(),
            None => {
                let name = path.join(".");
                if !missing.contains(&name) && missing.len() < 50 {
                    missing.push(name);
                }
                Value::Null
            }
        },
    }
}

fn html_escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            other => out.push(other),
        }
    }
    out
}

fn url_encode(text: &str) -> String {
    let mut out = String::new();
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn apply(filter: &Filter, value: Value, context: &Value, missing: &mut Vec<String>) -> Value {
    let arg = filter.arg.as_ref().map(|a| primary_value(a, context, missing));
    match filter.name.as_str() {
        "upper" => Value::String(to_text(&value).to_uppercase()),
        "lower" => Value::String(to_text(&value).to_lowercase()),
        "trim" => Value::String(to_text(&value).trim().to_string()),
        "default" => {
            if empty(&value) {
                arg.unwrap_or(Value::String(String::new()))
            } else {
                value
            }
        }
        "truncate" => {
            let limit = arg.as_ref().and_then(Value::as_f64).unwrap_or(80.0).clamp(1.0, 100_000.0) as usize;
            let text = to_text(&value);
            if text.chars().count() > limit {
                Value::String(format!("{}…", text.chars().take(limit).collect::<String>()))
            } else {
                Value::String(text)
            }
        }
        "json" => Value::String(value.to_string()),
        "length" => Value::from(match &value {
            Value::Array(a) => a.len(),
            Value::Object(o) => o.len(),
            Value::Null => 0,
            other => to_text(other).chars().count(),
        }),
        "join" => {
            let sep = arg.map(|a| to_text(&a)).unwrap_or_else(|| ", ".into());
            match &value {
                Value::Array(items) => Value::String(items.iter().map(to_text).collect::<Vec<_>>().join(&sep)),
                other => Value::String(to_text(other)),
            }
        }
        "html" => Value::String(html_escape(&to_text(&value))),
        "urlencode" => Value::String(url_encode(&to_text(&value))),
        "first" => match value {
            Value::Array(items) => items.into_iter().next().unwrap_or(Value::Null),
            other => other,
        },
        "last" => match value {
            Value::Array(items) => items.into_iter().last().unwrap_or(Value::Null),
            other => other,
        },
        _ => value,
    }
}

impl Template {
    pub fn render(&self, context: &Value) -> Rendered {
        let mut out = String::new();
        let mut missing = Vec::new();
        for segment in &self.segments {
            match segment {
                Segment::Literal(text) => out.push_str(text),
                Segment::Expr { primary, filters } => {
                    let mut value = primary_value(primary, context, &mut missing);
                    if matches!(primary, Primary::Path(_)) && !value.is_null() {
                        if let Primary::Path(path) = primary {
                            missing.retain(|m| m != &path.join("."));
                        }
                    }
                    for filter in filters {
                        value = apply(filter, value, context, &mut missing);
                    }
                    if filters.iter().any(|f| f.name == "default") {
                        if let Primary::Path(path) = primary {
                            missing.retain(|m| m != &path.join("."));
                        }
                    }
                    out.push_str(&to_text(&value));
                }
            }
            if out.len() > MAX_OUTPUT {
                let mut cut = MAX_OUTPUT;
                while !out.is_char_boundary(cut) {
                    cut -= 1;
                }
                out.truncate(cut);
                break;
            }
        }
        Rendered { text: out, missing }
    }

    pub fn variables(&self) -> Vec<String> {
        self.segments
            .iter()
            .filter_map(|s| match s {
                Segment::Expr { primary: Primary::Path(path), .. } => Some(path.join(".")),
                _ => None,
            })
            .collect()
    }
}

pub fn render(source: &str, context: &Value) -> Result<Rendered, String> {
    Ok(parse(source)?.render(context))
}

pub fn render_value(value: &Value, context: &Value, missing: &mut Vec<String>, depth: usize) -> Result<Value, String> {
    if depth > 8 {
        return Ok(value.clone());
    }
    Ok(match value {
        Value::String(text) if text.contains("{{") => {
            let rendered = render(text, context)?;
            for m in rendered.missing {
                if !missing.contains(&m) {
                    missing.push(m);
                }
            }
            Value::String(rendered.text)
        }
        Value::Array(items) => Value::Array(items.iter().map(|v| render_value(v, context, missing, depth + 1)).collect::<Result<_, _>>()?),
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            for (k, v) in map {
                out.insert(k.clone(), render_value(v, context, missing, depth + 1)?);
            }
            Value::Object(out)
        }
        other => other.clone(),
    })
}

pub fn check_value(value: &Value, found: &mut Vec<String>, depth: usize) -> Result<(), String> {
    if depth > 8 {
        return Ok(());
    }
    match value {
        Value::String(text) if text.contains("{{") => {
            for v in parse(text)?.variables() {
                if !found.contains(&v) {
                    found.push(v);
                }
            }
        }
        Value::Array(items) => {
            for v in items {
                check_value(v, found, depth + 1)?;
            }
        }
        Value::Object(map) => {
            for v in map.values() {
                check_value(v, found, depth + 1)?;
            }
        }
        _ => {}
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn ctx() -> Value {
        json!({
            "alert": {"ip": "203.0.113.7", "severity": "critical", "title": "<b>Brute</b> & co", "tags": ["a", "b"], "empty": ""},
            "steps": {"enrich": {"country": "DE", "list": [{"x": 1}]}}
        })
    }

    #[test]
    fn renders_paths_and_filters() {
        let out = render("Block {{alert.ip}} ({{ alert.severity | upper }}) from {{steps.enrich.country}}", &ctx()).unwrap();
        assert_eq!(out.text, "Block 203.0.113.7 (CRITICAL) from DE");
        assert!(out.missing.is_empty());
        assert_eq!(render("{{alert.tags|join:\" / \"}}", &ctx()).unwrap().text, "a / b");
        assert_eq!(render("{{alert.tags|length}} {{alert.tags.1}} {{steps.enrich.list.0.x}}", &ctx()).unwrap().text, "2 b 1");
        assert_eq!(render("{{alert.ip|truncate:3}}", &ctx()).unwrap().text, "203…");
        assert_eq!(render("{{'lit' | upper}} {{ 42 }}", &ctx()).unwrap().text, "LIT 42");
    }

    #[test]
    fn missing_variables_render_empty_and_are_reported() {
        let out = render("x={{alert.nope}} y={{incident.id}}", &ctx()).unwrap();
        assert_eq!(out.text, "x= y=");
        assert_eq!(out.missing, vec!["alert.nope".to_string(), "incident.id".to_string()]);
        let fallback = render("{{alert.nope|default:\"unknown\"}} {{alert.empty|default:'n/a'}}", &ctx()).unwrap();
        assert_eq!(fallback.text, "unknown n/a");
        assert!(fallback.missing.is_empty());
    }

    #[test]
    fn escapes_and_never_reevaluates_values() {
        assert_eq!(render("{{alert.title|html}}", &ctx()).unwrap().text, "&lt;b&gt;Brute&lt;/b&gt; &amp; co");
        let nasty = json!({"alert": {"title": "{{alert.secret}}"}, "secret": "x"});
        assert_eq!(render("{{alert.title}}", &nasty).unwrap().text, "{{alert.secret}}");
        assert_eq!(render("\\{{alert.ip}} {{ \"{{\" }}", &ctx()).unwrap().text, "{{alert.ip}} {{");
        assert_eq!(render("{{alert.ip|urlencode}}", &json!({"alert": {"ip": "a b&c"}})).unwrap().text, "a%20b%26c");
    }

    #[test]
    fn rejects_bad_templates() {
        assert!(parse("{{alert.ip").is_err());
        assert!(parse("{{ }}").is_err());
        assert!(parse("{{alert.ip|exec}}").is_err());
        assert!(parse("{{alert ip}}").is_err());
        assert!(parse("{{alert.ip; rm -rf}}").is_err());
        assert!(parse(&"a".repeat(MAX_TEMPLATE + 1)).is_err());
    }

    #[test]
    fn renders_nested_json_values() {
        let mut missing = Vec::new();
        let out = render_value(&json!({"ip": "{{alert.ip}}", "list": ["{{alert.severity}}", 3], "n": null}), &ctx(), &mut missing, 0).unwrap();
        assert_eq!(out, json!({"ip": "203.0.113.7", "list": ["critical", 3], "n": null}));
    }
}
