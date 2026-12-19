pub mod chat;
pub mod deliver;
pub mod dispatch;
pub mod email;
pub mod formats;
pub mod kinds;
pub mod router;
mod routes;
pub mod schema;
pub mod transport;

use serde::Serialize;

use crate::api::ApiError;
use crate::state::AppState;

pub use routes::routes;

#[derive(Debug, Clone, Default, Serialize)]
pub struct Attachment {
    pub filename: String,
    pub content_type: String,
    #[serde(skip)]
    pub bytes: Vec<u8>,
}

#[derive(Debug, Clone, Default, Serialize)]
pub struct Notice {
    pub subject: String,
    pub text: String,
    pub html: Option<String>,
    pub severity: String,
    pub link: Option<String>,
    pub fields: Vec<(String, String)>,
    pub attachments: Vec<Attachment>,
}

#[derive(Debug, Clone, Serialize)]
pub struct DestinationSummary {
    pub id: String,
    pub name: String,
    pub kind: String,
    pub enabled: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct DeliveryOutcome {
    pub ok: bool,
    pub status: Option<u16>,
    pub detail: String,
}

pub async fn send(state: &AppState, destination_id: &str, notice: Notice) -> Result<DeliveryOutcome, ApiError> {
    let row = state.store.get_destination(destination_id).await?.ok_or_else(|| ApiError::not_found("Destination not found"))?;
    let dest = deliver::Dest::from_row(row).ok_or_else(|| ApiError::bad("Unknown destination kind"))?;
    if dest.spec.mode == kinds::Mode::Enrich {
        return Err(ApiError::bad("Enrichment keys cannot receive messages"));
    }
    if !dest.row.enabled {
        return Ok(DeliveryOutcome { ok: false, status: None, detail: format!("{} is disabled", dest.row.name) });
    }
    let out = dispatch::send_direct(state, &dest, deliver::Payload::Notice(&notice)).await;
    let mut detail = if out.ok { format!("delivered to {}", dest.row.name) } else { out.error.clone().unwrap_or_else(|| "delivery failed".into()) };
    if out.ok && !notice.attachments.is_empty() && dest.spec.mode != kinds::Mode::Email {
        detail.push_str(" (attachments are only sent by email destinations)");
    }
    Ok(DeliveryOutcome { ok: out.ok, status: out.status, detail })
}

pub async fn list_destinations(state: &AppState) -> Result<Vec<DestinationSummary>, ApiError> {
    let rows = state.store.list_destinations().await?;
    Ok(rows
        .into_iter()
        .filter(|r| kinds::get(&r.kind).is_some_and(|k| k.mode != kinds::Mode::Enrich))
        .map(|r| DestinationSummary { id: r.id, name: r.name, kind: r.kind, enabled: r.enabled })
        .collect())
}

pub fn spawn(state: &AppState) {
    dispatch::spawn(state);
}
