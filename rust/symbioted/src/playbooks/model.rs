use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};

use super::catalog;
use super::template;

pub const TRIGGERS: &[&str] = &["alert", "incident", "behavior", "arcade", "host", "intel", "schedule", "manual"];
pub const OPS: &[&str] = &[
    "eq", "neq", "contains", "not_contains", "starts_with", "ends_with", "in", "not_in", "gt", "gte", "lt", "lte", "matches", "exists", "not_exists", "cidr", "is_true", "is_false",
];
const MAX_OPS: usize = 100;
const MAX_DEPTH: usize = 4;

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Definition {
    pub name: String,
    pub description: String,
    pub trigger: Trigger,
    pub conditions: Conditions,
    pub steps: Vec<Step>,
    pub settings: Settings,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Trigger {
    #[serde(rename = "type")]
    pub kind: String,
    pub events: Vec<String>,
    pub filters: Filters,
    pub cron: Option<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Filters {
    pub severities: Vec<String>,
    pub min_severity: Option<String>,
    pub rules: String,
    pub categories: Vec<String>,
    pub techniques: String,
    pub sources: Vec<String>,
    pub ips: String,
    pub services: String,
    pub text: String,
    pub statuses: Vec<String>,
    pub verdicts: Vec<String>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Conditions {
    #[serde(rename = "match")]
    pub mode: String,
    pub rules: Vec<Rule>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Rule {
    pub field: String,
    pub op: String,
    pub value: Value,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Step {
    pub id: String,
    pub name: String,
    pub action: String,
    pub params: Map<String, Value>,
    pub continue_on_error: bool,
    pub timeout_secs: Option<u64>,
    pub retries: Option<u32>,
    #[serde(rename = "if", skip_serializing_if = "Option::is_none")]
    pub condition: Option<Conditions>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub then: Vec<Step>,
    #[serde(rename = "else", skip_serializing_if = "Vec::is_empty")]
    pub otherwise: Vec<Step>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(rename_all = "camelCase", default)]
pub struct Settings {
    pub max_runs_per_hour: u32,
    pub rerun_on_update: bool,
    pub step_timeout_secs: u64,
    pub max_retries: u32,
}

impl Default for Settings {
    fn default() -> Self {
        Self { max_runs_per_hour: 60, rerun_on_update: false, step_timeout_secs: 30, max_retries: 2 }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub enum Op {
    Act(Step),
    Branch { step: Step, cond: Conditions, otherwise: usize },
    Jump(usize),
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Problem {
    pub path: String,
    pub message: String,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Report {
    pub errors: Vec<Problem>,
    pub warnings: Vec<Problem>,
    pub variables: Vec<String>,
}

impl Report {
    fn error(&mut self, path: impl Into<String>, message: impl Into<String>) {
        if self.errors.len() < 100 {
            self.errors.push(Problem { path: path.into(), message: message.into() });
        }
    }

    fn warn(&mut self, path: impl Into<String>, message: impl Into<String>) {
        if self.warnings.len() < 100 {
            self.warnings.push(Problem { path: path.into(), message: message.into() });
        }
    }

    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }

    pub fn summary(&self) -> String {
        self.errors.iter().take(5).map(|p| if p.path.is_empty() { p.message.clone() } else { format!("{}: {}", p.path, p.message) }).collect::<Vec<_>>().join("; ")
    }
}

pub fn parse(value: &Value) -> Result<Definition, String> {
    serde_json::from_value::<Definition>(value.clone()).map_err(|err| format!("playbook is not valid: {err}"))
}

pub fn normalize_cron(text: &str) -> String {
    let fields = text.split_whitespace().count();
    if fields == 5 {
        format!("0 {}", text.trim())
    } else {
        text.trim().to_string()
    }
}

pub fn cron_schedule(text: &str) -> Result<cron::Schedule, String> {
    use std::str::FromStr;
    let normalized = normalize_cron(text);
    let fields = normalized.split_whitespace().count();
    if !(6..=7).contains(&fields) {
        return Err("cron needs 5 fields (minute hour day month weekday) or 6 with seconds".into());
    }
    cron::Schedule::from_str(&normalized).map_err(|err| format!("cron is not valid: {err}"))
}

fn known_root(var: &str, trigger: &str) -> bool {
    let root = var.split('.').next().unwrap_or_default();
    match root {
        "trigger" | "playbook" | "run" | "now" | "steps" | "input" | "incident" => true,
        "alert" => !matches!(trigger, "schedule" | "incident"),
        _ => false,
    }
}

fn check_conditions(cond: &Conditions, path: &str, report: &mut Report) {
    if !cond.mode.is_empty() && !matches!(cond.mode.as_str(), "all" | "any") {
        report.error(format!("{path}.match"), "match must be all or any");
    }
    if cond.rules.len() > 30 {
        report.error(path, "at most 30 condition rows");
    }
    for (i, rule) in cond.rules.iter().enumerate() {
        let here = format!("{path}.rules[{i}]");
        if rule.field.trim().is_empty() {
            report.error(&here, "pick a field to check");
        } else if let Err(err) = template::parse(&format!("{{{{{}}}}}", rule.field.trim().trim_start_matches("{{").trim_end_matches("}}"))) {
            report.error(&here, err);
        }
        if !OPS.contains(&rule.op.as_str()) {
            report.error(&here, format!("unknown comparison \"{}\"", rule.op));
        }
        if rule.op == "matches" {
            if let Some(pattern) = rule.value.as_str() {
                if pattern.len() > 500 {
                    report.error(&here, "pattern is too long");
                }
            }
        }
        if let Err(err) = template::check_value(&rule.value, &mut report.variables, 0) {
            report.error(&here, err);
        }
    }
}

fn check_steps(steps: &[Step], path: &str, depth: usize, ids: &mut Vec<String>, count: &mut usize, report: &mut Report, trigger: &str) {
    if depth > MAX_DEPTH {
        report.error(path, "branches are nested too deeply (4 levels maximum)");
        return;
    }
    for (i, step) in steps.iter().enumerate() {
        let here = format!("{path}[{i}]");
        *count += 1;
        let id = step.id.trim();
        if id.is_empty() || id.len() > 40 || !id.chars().all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-') {
            report.error(&here, "each step needs an id made of letters, digits, - or _ (40 max)");
        } else if ids.iter().any(|x| x == id) {
            report.error(&here, format!("step id \"{id}\" is used twice"));
        } else {
            ids.push(id.to_string());
        }
        if step.action == "branch" {
            match &step.condition {
                Some(cond) => check_conditions(cond, &format!("{here}.if"), report),
                None => report.error(&here, "an If block needs a condition"),
            }
            if step.then.is_empty() && step.otherwise.is_empty() {
                report.warn(&here, "this If block has no steps in either path");
            }
            check_steps(&step.then, &format!("{here}.then"), depth + 1, ids, count, report, trigger);
            check_steps(&step.otherwise, &format!("{here}.else"), depth + 1, ids, count, report, trigger);
            continue;
        }
        let Some(spec) = catalog::action(&step.action) else {
            report.error(&here, format!("unknown action \"{}\"", step.action));
            continue;
        };
        if !step.then.is_empty() || !step.otherwise.is_empty() {
            report.error(&here, "only If blocks can hold nested steps");
        }
        for field in spec.fields {
            let value = step.params.get(field.key);
            let blank = value.is_none_or(|v| v.is_null() || v.as_str().is_some_and(|s| s.trim().is_empty()));
            if field.required && blank && field.default.is_none() {
                report.error(format!("{here}.{}", field.key), format!("{} is required", field.label));
            }
            if let (Some(options), Some(Value::String(v))) = (field.options, value) {
                if !v.contains("{{") && !v.is_empty() && !options.iter().any(|(k, _)| k == v) {
                    report.error(format!("{here}.{}", field.key), format!("{} must be one of {}", field.label, options.iter().map(|(k, _)| *k).collect::<Vec<_>>().join(", ")));
                }
            }
        }
        for key in step.params.keys() {
            if !spec.fields.iter().any(|f| f.key == key) {
                report.warn(format!("{here}.{key}"), "unknown setting is ignored");
            }
        }
        if let Err(err) = template::check_value(&Value::Object(step.params.clone()), &mut report.variables, 0) {
            report.error(&here, err);
        }
        if spec.needs_subject && matches!(trigger, "schedule") && !step.params.contains_key("alertId") && !step.params.contains_key("incidentId") {
            report.warn(&here, "scheduled runs have no alert or incident; this step will fail unless an earlier step provides one");
        }
        if step.timeout_secs.is_some_and(|t| t == 0 || t > 600) {
            report.error(&here, "timeout must be between 1 and 600 seconds");
        }
        if step.retries.is_some_and(|r| r > 5) {
            report.error(&here, "at most 5 retries");
        }
    }
}

pub fn validate(def: &Definition) -> Report {
    let mut report = Report::default();
    if def.name.trim().is_empty() {
        report.error("name", "give the playbook a name");
    }
    if def.name.chars().count() > 120 {
        report.error("name", "name is longer than 120 characters");
    }
    if def.description.chars().count() > 2000 {
        report.error("description", "description is longer than 2000 characters");
    }
    let trigger = def.trigger.kind.as_str();
    if !TRIGGERS.contains(&trigger) {
        report.error("trigger.type", "choose what starts this playbook");
    }
    let allowed_events: &[&str] = match trigger {
        "incident" => &["created", "updated", "status_changed"],
        "alert" | "behavior" | "arcade" | "host" | "intel" => &["created", "updated"],
        _ => &[],
    };
    for event in &def.trigger.events {
        if !allowed_events.contains(&event.as_str()) {
            report.error("trigger.events", format!("\"{event}\" is not an event for this trigger"));
        }
    }
    let f = &def.trigger.filters;
    for sev in f.severities.iter().chain(f.min_severity.iter()) {
        if !["info", "low", "medium", "high", "critical"].contains(&sev.as_str()) {
            report.error("trigger.filters", format!("unknown severity \"{sev}\""));
        }
    }
    for entry in split_list(&f.ips) {
        if symbiote_intel::ranges::parse_cidr(entry).is_none() {
            report.error("trigger.filters.ips", format!("\"{entry}\" is not an IP or CIDR"));
        }
    }
    if trigger == "schedule" {
        match def.trigger.cron.as_deref().map(str::trim).filter(|c| !c.is_empty()) {
            Some(cron) => {
                if let Err(err) = cron_schedule(cron) {
                    report.error("trigger.cron", err);
                }
            }
            None => report.error("trigger.cron", "a schedule needs a cron expression, e.g. 0 8 * * * for 08:00 UTC every day"),
        }
    }
    check_conditions(&def.conditions, "conditions", &mut report);
    if def.steps.is_empty() {
        report.error("steps", "add at least one step");
    }
    let mut ids = Vec::new();
    let mut count = 0;
    check_steps(&def.steps, "steps", 0, &mut ids, &mut count, &mut report, trigger);
    if count > MAX_OPS {
        report.error("steps", format!("at most {MAX_OPS} steps"));
    }
    let s = &def.settings;
    if s.max_runs_per_hour > 10_000 {
        report.error("settings.maxRunsPerHour", "at most 10000 runs per hour");
    }
    if s.step_timeout_secs == 0 || s.step_timeout_secs > 600 {
        report.error("settings.stepTimeoutSecs", "step timeout must be between 1 and 600 seconds");
    }
    if s.max_retries > 5 {
        report.error("settings.maxRetries", "at most 5 retries");
    }
    report.variables.sort();
    report.variables.dedup();
    let unknown: Vec<String> = report.variables.iter().filter(|v| !known_root(v, trigger)).cloned().collect();
    for var in unknown {
        report.warn("variables", format!("{{{{{var}}}}} is not available for this trigger and will be empty"));
    }
    let step_refs: Vec<String> = report.variables.iter().filter_map(|v| v.strip_prefix("steps.")).filter_map(|v| v.split('.').next()).map(str::to_string).collect();
    for r in step_refs {
        if !ids.contains(&r) {
            report.warn("variables", format!("no step has the id \"{r}\""));
        }
    }
    report
}

pub fn split_list(text: &str) -> impl Iterator<Item = &str> {
    text.split([',', '\n']).map(str::trim).filter(|s| !s.is_empty())
}

fn emit(steps: &[Step], ops: &mut Vec<Op>) {
    for step in steps {
        if step.action == "branch" {
            let at = ops.len();
            let mut head = step.clone();
            head.then.clear();
            head.otherwise.clear();
            let cond = step.condition.clone().unwrap_or_default();
            ops.push(Op::Branch { step: head, cond, otherwise: 0 });
            emit(&step.then, ops);
            let jump_at = ops.len();
            ops.push(Op::Jump(0));
            let else_start = ops.len();
            emit(&step.otherwise, ops);
            let end = ops.len();
            if let Op::Branch { otherwise, .. } = &mut ops[at] {
                *otherwise = else_start;
            }
            ops[jump_at] = Op::Jump(end);
        } else {
            ops.push(Op::Act(step.clone()));
        }
    }
}

pub fn compile(def: &Definition) -> Vec<Op> {
    let mut ops = Vec::new();
    emit(&def.steps, &mut ops);
    ops
}

pub fn walk_steps_mut(steps: &mut [Step], f: &mut dyn FnMut(&mut Step)) {
    for step in steps {
        f(step);
        walk_steps_mut(&mut step.then, f);
        walk_steps_mut(&mut step.otherwise, f);
    }
}

pub fn to_value(def: &Definition) -> Value {
    serde_json::to_value(def).unwrap_or_else(|_| json!({}))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn def(steps: Value) -> Definition {
        parse(&json!({"name": "t", "trigger": {"type": "alert", "events": ["created"]}, "steps": steps})).unwrap()
    }

    #[test]
    fn compiles_branches_into_jumps() {
        let d = def(json!([
            {"id": "a", "action": "enrich_ip", "params": {"ip": "{{alert.ip}}"}},
            {"id": "b", "action": "branch", "if": {"match": "all", "rules": [{"field": "steps.a.country", "op": "eq", "value": "DE"}]},
             "then": [{"id": "c", "action": "stop", "params": {}}], "else": [{"id": "d", "action": "wait", "params": {"seconds": 1}}]},
            {"id": "e", "action": "stop", "params": {}}
        ]));
        assert!(validate(&d).ok(), "{:?}", validate(&d).errors);
        let ops = compile(&d);
        assert_eq!(ops.len(), 6);
        assert!(matches!(ops[1], Op::Branch { otherwise: 4, .. }));
        assert_eq!(ops[3], Op::Jump(5));
    }

    #[test]
    fn validation_finds_mistakes() {
        let d = def(json!([
            {"id": "a", "action": "nope"},
            {"id": "a", "action": "notify", "params": {"text": "{{alert.ip|bogus}}"}},
        ]));
        let report = validate(&d);
        let text = report.summary();
        assert!(text.contains("unknown action"), "{text}");
        assert!(report.errors.iter().any(|e| e.message.contains("used twice")));
        assert!(report.errors.iter().any(|e| e.message.contains("unknown filter")));
        assert!(report.errors.iter().any(|e| e.message.contains("required")));
        let mut bad_cron = def(json!([{"id": "s", "action": "stop"}]));
        bad_cron.trigger = Trigger { kind: "schedule".into(), cron: Some("every day".into()), ..Trigger::default() };
        assert!(validate(&bad_cron).errors.iter().any(|e| e.path == "trigger.cron"));
        bad_cron.trigger.cron = Some("*/5 * * * *".into());
        assert!(validate(&bad_cron).ok());
    }
}
