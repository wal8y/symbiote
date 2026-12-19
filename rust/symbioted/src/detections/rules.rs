use std::collections::HashMap;
use std::sync::Arc;

use serde_json::{json, Value};
use symbiote_sigma::{compile, compile_many, Meta, Problem, Rule, RuleSet, BUILTIN_RULES};
use symbiote_store::{SigmaRuleRow, SigmaRuleSave};

use super::{hub, set_external, Action, ExternalRule, RuleCtx};
use crate::api::ApiError;
use crate::state::AppState;

pub fn slug(text: &str) -> String {
    let mut out = String::new();
    for c in text.chars() {
        if c.is_ascii_alphanumeric() {
            out.push(c.to_ascii_lowercase());
        } else if !out.ends_with('-') && !out.is_empty() {
            out.push('-');
        }
        if out.len() >= 60 {
            break;
        }
    }
    out.trim_end_matches('-').to_string()
}

pub fn rule_id(meta: &Meta) -> String {
    meta.id.clone().filter(|id| !id.is_empty()).unwrap_or_else(|| {
        let s = slug(&meta.title);
        if s.is_empty() {
            uuid::Uuid::new_v4().to_string()
        } else {
            s
        }
    })
}

pub fn logsource_label(meta: &Meta) -> String {
    let ls = &meta.logsource;
    [ls.category.as_deref(), ls.product.as_deref(), ls.service.as_deref()].iter().flatten().cloned().collect::<Vec<_>>().join("/")
}

fn severity(level: &str) -> &'static str {
    match level {
        "critical" => "critical",
        "high" => "high",
        "medium" => "medium",
        "low" => "low",
        _ => "info",
    }
}

pub fn save_row(rule: &Rule, id: &str, origin: &str, yaml: &str, enabled: bool, action: &str) -> SigmaRuleSave {
    SigmaRuleSave {
        id: id.to_string(),
        sigma_id: rule.meta.id.clone(),
        title: rule.meta.title.clone(),
        level: rule.meta.level.clone(),
        status: rule.meta.status.clone(),
        origin: origin.to_string(),
        logsource: logsource_label(&rule.meta),
        yaml: yaml.to_string(),
        enabled,
        action: action.to_string(),
        tags: rule.meta.tags.clone(),
        problem: None,
    }
}

fn split_docs(text: &str) -> Vec<(usize, String)> {
    let mut docs = Vec::new();
    let mut cur = String::new();
    let mut start = 0usize;
    for (i, line) in text.lines().enumerate() {
        if line.trim_end() == "---" {
            if !cur.trim().is_empty() {
                docs.push((start, std::mem::take(&mut cur)));
            }
            cur.clear();
            start = i + 1;
            continue;
        }
        cur.push_str(line);
        cur.push('\n');
    }
    if !cur.trim().is_empty() {
        docs.push((start, cur));
    }
    docs
}

pub async fn seed_builtin(state: &AppState) -> Result<(), symbiote_store::StoreError> {
    for (_, doc) in split_docs(BUILTIN_RULES) {
        match compile(&doc) {
            Ok(rule) => {
                let id = rule_id(&rule.meta);
                let existing = state.store.get_sigma_rule(&id).await?;
                let (enabled, action) = existing.as_ref().map(|r| (r.enabled, r.action.clone())).unwrap_or((true, "alert".into()));
                state.store.save_sigma_rule(&save_row(&rule, &id, "builtin", &doc, enabled, &action), true).await?;
            }
            Err(fail) => tracing::warn!("built-in Sigma rule failed to compile: {}", fail.problem.summary()),
        }
    }
    Ok(())
}

pub async fn reload(state: &AppState) {
    let rows = match state.store.list_sigma_rules().await {
        Ok(rows) => rows,
        Err(err) => {
            tracing::warn!("detections: list Sigma rules: {err}");
            return;
        }
    };
    let mut entries = Vec::new();
    let mut external = HashMap::new();
    for row in rows {
        match compile(&row.yaml) {
            Ok(rule) => {
                let name = format!("sigma.{}", row.id);
                external.insert(name.clone(), ExternalRule { title: rule.meta.title.clone(), category: "sigma", tactics: rule.meta.tactics.clone(), techniques: rule.meta.techniques.clone() });
                if row.problem.is_some() {
                    let mut save = save_row(&rule, &row.id, &row.origin, &row.yaml, row.enabled, &row.action);
                    save.problem = None;
                    let _ = state.store.save_sigma_rule(&save, true).await;
                }
                if row.enabled {
                    let ctx = RuleCtx { id: row.id.clone(), rule: name, title: rule.meta.title.clone(), severity: severity(&rule.meta.level), action: Action::parse(&row.action).unwrap_or(Action::Alert) };
                    entries.push((rule, ctx));
                }
            }
            Err(fail) => {
                let summary = fail.problem.summary();
                if row.problem.as_deref() != Some(summary.as_str()) {
                    let save = SigmaRuleSave { problem: Some(summary), ..to_save(&row) };
                    let _ = state.store.save_sigma_rule(&save, true).await;
                }
            }
        }
    }
    let count = entries.len();
    set_external(external);
    if let Ok(mut guard) = hub(state).rules.write() {
        *guard = Arc::new(RuleSet::new(entries));
    }
    tracing::info!("detections: {count} Sigma rules active");
}

fn to_save(row: &SigmaRuleRow) -> SigmaRuleSave {
    SigmaRuleSave {
        id: row.id.clone(),
        sigma_id: row.sigma_id.clone(),
        title: row.title.clone(),
        level: row.level.clone(),
        status: row.status.clone(),
        origin: row.origin.clone(),
        logsource: row.logsource.clone(),
        yaml: row.yaml.clone(),
        enabled: row.enabled,
        action: row.action.clone(),
        tags: row.tags.clone(),
        problem: row.problem.clone(),
    }
}

pub fn problem_error(problem: &Problem, title: Option<&str>) -> ApiError {
    let errors = match problem {
        Problem::Invalid { errors } => json!(errors),
        Problem::Unsupported { reason, line } => json!([{"line": line, "column": 1, "message": format!("not supported: {reason}")}]),
    };
    let lead = match title {
        Some(t) => format!("Rule \"{t}\" is not valid: {}", problem.summary()),
        None => format!("Rule is not valid: {}", problem.summary()),
    };
    ApiError::bad(lead).with_code("invalid_rule").with("errors", errors)
}

pub fn validate(yaml: &str) -> Value {
    match compile_many(yaml) {
        Err(d) => json!({"valid": false, "rules": [], "errors": [d]}),
        Ok(list) => {
            let mut errors = Vec::new();
            let mut rules = Vec::new();
            for item in list {
                match item {
                    Ok(rule) => rules.push(json!({
                        "id": rule_id(&rule.meta), "title": rule.meta.title, "level": rule.meta.level, "logsource": logsource_label(&rule.meta),
                        "source": rule.source, "fields": rule.fields, "phase": if rule.needs_response { "response" } else { "request" },
                        "tactics": rule.meta.tactics, "techniques": rule.meta.techniques,
                    })),
                    Err(fail) => match fail.problem {
                        Problem::Invalid { errors: e } => errors.extend(e.into_iter().map(|d| json!(d))),
                        Problem::Unsupported { reason, line } => errors.push(json!({"line": line, "column": 1, "message": format!("not supported: {reason}")})),
                    },
                }
            }
            json!({"valid": errors.is_empty() && !rules.is_empty(), "rules": rules, "errors": errors})
        }
    }
}

pub async fn save_custom(state: &AppState, yaml: &str, enabled: bool, action: &str, replace: Option<&SigmaRuleRow>) -> Result<Vec<SigmaRuleRow>, ApiError> {
    if yaml.len() > 256 * 1024 {
        return Err(ApiError::bad("Rule text is larger than 256 KiB"));
    }
    let docs = split_docs(yaml);
    if docs.is_empty() {
        return Err(ApiError::bad("Paste a Sigma rule").with("errors", json!([{"line": 1, "column": 1, "message": "the document is empty"}])));
    }
    if replace.is_some() && docs.len() != 1 {
        return Err(ApiError::bad("Editing replaces one rule; paste exactly one document"));
    }
    let mut compiled = Vec::new();
    for (base, doc) in &docs {
        match compile(doc) {
            Ok(rule) => compiled.push((rule, doc.clone())),
            Err(mut fail) => {
                if let Problem::Invalid { errors } = &mut fail.problem {
                    for d in errors.iter_mut() {
                        d.line += base;
                    }
                }
                return Err(problem_error(&fail.problem, fail.meta.as_ref().map(|m| m.title.as_str())));
            }
        }
    }
    let mut saved = Vec::new();
    for (rule, doc) in compiled {
        let id = match replace {
            Some(row) => row.id.clone(),
            None => {
                let mut id = rule_id(&rule.meta);
                if let Some(existing) = state.store.get_sigma_rule(&id).await? {
                    if existing.origin != "custom" {
                        id = format!("custom-{}", slug(&rule.meta.title));
                        if id == "custom-" || state.store.get_sigma_rule(&id).await?.is_some() {
                            id = format!("custom-{}", &uuid::Uuid::new_v4().to_string()[..8]);
                        }
                    }
                }
                id
            }
        };
        let row = state.store.save_sigma_rule(&save_row(&rule, &id, "custom", &doc, enabled, action), false).await?;
        saved.push(row);
    }
    Ok(saved)
}
