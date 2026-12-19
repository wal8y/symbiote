use axum::Router;

use crate::state::AppState;

pub fn routes() -> Router<AppState> {
    Router::new()
        .merge(crate::auth::routes())
        .merge(crate::sso::routes())
        .merge(crate::mfa::routes())
        .merge(crate::access::routes())
        .merge(crate::ai_engine::routes())
        .merge(crate::defense::routes())
        .merge(crate::host::routes())
        .merge(crate::bridge::routes())
        .merge(crate::overview::routes())
        .merge(crate::soc::routes())
        .merge(crate::threats::routes())
        .merge(crate::datasources::routes())
        .merge(crate::reqlog::routes())
        .merge(crate::integrations::routes())
        .merge(crate::detections::routes())
        .merge(crate::playbooks::routes())
        .merge(crate::notify::routes())
        .merge(crate::reports::routes())
}
