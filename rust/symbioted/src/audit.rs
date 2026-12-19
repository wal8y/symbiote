use serde_json::Value;
use symbiote_store::{NewAudit, User};

use crate::auth::CurrentUser;
use crate::state::AppState;

#[derive(Debug, Clone)]
pub struct Actor {
    pub name: String,
    pub id: Option<String>,
    pub ip: Option<String>,
}

impl Actor {
    pub fn system() -> Self {
        Self { name: "system".into(), id: None, ip: None }
    }

    pub fn named(name: impl Into<String>, ip: Option<String>) -> Self {
        Self { name: name.into(), id: None, ip }
    }

    pub fn user(user: &User, ip: Option<String>) -> Self {
        Self { name: user.email.clone(), id: Some(user.id.clone()), ip }
    }
}

impl From<&CurrentUser> for Actor {
    fn from(current: &CurrentUser) -> Self {
        Self::user(&current.user, current.ip.clone())
    }
}

pub async fn record(state: &AppState, actor: Actor, action: &str, resource: Option<(&str, &str)>, metadata: Value) {
    let entry = NewAudit {
        action: action.to_string(),
        actor: actor.name,
        actor_id: actor.id,
        resource_type: resource.map(|(kind, _)| kind.to_string()),
        resource_id: resource.map(|(_, id)| id.to_string()),
        metadata,
        ip_address: actor.ip,
    };
    match state.store.record_audit(&entry).await {
        Ok(row) => state.bus.publish(crate::bus::topics::AUDIT, &row),
        Err(err) => tracing::warn!("audit {action} not recorded: {err}"),
    }
}
