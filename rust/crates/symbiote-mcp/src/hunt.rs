use serde::Serialize;
use serde_json::Value;
use symbiote_store::{require, Capability, EventRow, HuntFilter, IpPolicy, RequestSummary, Store, User};

use crate::actions::ActionError;

#[derive(Debug, Serialize)]
pub struct RuleCount {
    pub rule: String,
    pub count: i64,
}

#[derive(Debug, Serialize)]
pub struct HuntOut {
    pub items: Vec<RequestSummary>,
    pub rules: Vec<RuleCount>,
    pub denied: Vec<String>,
}

#[derive(Debug, Serialize)]
pub struct InspectOut {
    pub event: EventRow,
    pub detail: Option<Value>,
    pub ip_denied: bool,
}

pub async fn hunt_requests(store: &Store, caller: &User, filter: &HuntFilter) -> Result<HuntOut, ActionError> {
    require(caller, Capability::ReadMonitor)?;
    let mut filter = filter.clone();
    if filter.limit <= 0 {
        filter.limit = 100;
    }
    let since = (chrono::Utc::now() - chrono::Duration::hours(24)).to_rfc3339();
    let items = store.hunt_requests(&filter).await?;
    let rules = store
        .request_rule_counts(&since)
        .await?
        .into_iter()
        .map(|(rule, count)| RuleCount { rule, count })
        .collect();
    let denied = store.ip_policy("*").await?.deny;
    Ok(HuntOut { items, rules, denied })
}

pub async fn inspect_request(store: &Store, caller: &User, id: &str) -> Result<InspectOut, ActionError> {
    require(caller, Capability::ReadMonitor)?;
    let event = store
        .get_event(id)
        .await
        .map_err(|_| ActionError::NotFound(format!("no request {id}")))?;
    let detail = store.request_detail(id).await?;
    let policy = store.ip_policy(&event.service).await?;
    let ip_denied = event.src_ip.as_deref().is_some_and(|ip| policy.deny.iter().any(|entry| entry == ip));
    Ok(InspectOut { event, detail, ip_denied })
}

pub async fn set_ip_denied(store: &Store, caller: &User, ip: &str, denied: bool) -> Result<IpPolicy, ActionError> {
    require(caller, Capability::AttachService)?;
    let ip = ip.trim();
    if symbiote_intel::ranges::parse_cidr(ip).is_none() {
        return Err(ActionError::BadRequest("ip must be an IP address or CIDR".into()));
    }
    let mut policy = store.ip_policy("*").await?;
    policy.service = "*".into();
    policy.deny.retain(|entry| entry != ip);
    if denied {
        policy.deny.push(ip.to_string());
    }
    Ok(store.set_ip_policy(&policy).await?)
}
