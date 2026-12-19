use axum::http::{HeaderValue, StatusCode};
use axum::response::{IntoResponse, Response};
use axum::Json;
use serde::Serialize;
use serde_json::{json, Map, Value};
use symbiote_mcp::ActionError;
use symbiote_store::{AuthzError, StoreError};

use crate::http::AppError;

pub type ApiResult<T = Json<Value>> = Result<T, ApiError>;

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub message: String,
    pub code: Option<&'static str>,
    pub extra: Option<Map<String, Value>>,
    pub retry_after: Option<u64>,
}

impl ApiError {
    pub fn new(status: StatusCode, message: impl Into<String>) -> Self {
        Self { status, message: message.into(), code: None, extra: None, retry_after: None }
    }

    pub fn bad(message: impl Into<String>) -> Self {
        Self::new(StatusCode::BAD_REQUEST, message)
    }

    pub fn unauthorized() -> Self {
        Self::new(StatusCode::UNAUTHORIZED, "Unauthorized")
    }

    pub fn forbidden(message: impl Into<String>) -> Self {
        Self::new(StatusCode::FORBIDDEN, message)
    }

    pub fn not_found(message: impl Into<String>) -> Self {
        Self::new(StatusCode::NOT_FOUND, message)
    }

    pub fn conflict(message: impl Into<String>) -> Self {
        Self::new(StatusCode::CONFLICT, message)
    }

    pub fn internal(message: impl Into<String>) -> Self {
        Self::new(StatusCode::INTERNAL_SERVER_ERROR, message)
    }

    pub fn unavailable(message: impl Into<String>) -> Self {
        Self::new(StatusCode::SERVICE_UNAVAILABLE, message)
    }

    pub fn too_many(retry_after: u64) -> Self {
        Self { retry_after: Some(retry_after), ..Self::new(StatusCode::TOO_MANY_REQUESTS, "Too many requests, please try again later.") }
    }

    pub fn with_code(mut self, code: &'static str) -> Self {
        self.code = Some(code);
        self
    }

    pub fn with(mut self, key: &str, value: Value) -> Self {
        self.extra.get_or_insert_with(Map::new).insert(key.to_string(), value);
        self
    }
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        let mut body = Map::new();
        body.insert("success".into(), Value::Bool(false));
        body.insert("error".into(), Value::String(self.message));
        if let Some(code) = self.code {
            body.insert("code".into(), Value::String(code.into()));
        }
        if let Some(extra) = self.extra {
            body.extend(extra);
        }
        let mut response = (self.status, Json(Value::Object(body))).into_response();
        if let Some(retry) = self.retry_after {
            if let Ok(value) = HeaderValue::from_str(&retry.to_string()) {
                response.headers_mut().insert("retry-after", value);
            }
        }
        response
    }
}

impl From<StoreError> for ApiError {
    fn from(err: StoreError) -> Self {
        match err {
            StoreError::InvalidCredentials => Self::new(StatusCode::UNAUTHORIZED, "Invalid email or password"),
            StoreError::NotFound => Self::not_found("Not found"),
            StoreError::AlreadySetup => Self::bad("Setup already completed"),
            StoreError::Bad(message) => Self::bad(message),
            StoreError::Db(err) => {
                tracing::warn!("storage error: {err}");
                Self::internal("Storage error")
            }
            StoreError::Io(err) => {
                tracing::warn!("storage io error: {err}");
                Self::internal("Storage error")
            }
        }
    }
}

impl From<ActionError> for ApiError {
    fn from(err: ActionError) -> Self {
        match err {
            ActionError::Unauthorized => Self::unauthorized(),
            ActionError::Forbidden => Self::forbidden("Insufficient permissions"),
            ActionError::Conflict(message) => Self::conflict(message),
            ActionError::BadRequest(message) => Self::bad(message),
            ActionError::NotFound(message) => Self::not_found(message),
            ActionError::Failed(message) => Self::new(StatusCode::BAD_GATEWAY, message),
        }
    }
}

impl From<AuthzError> for ApiError {
    fn from(_: AuthzError) -> Self {
        Self::forbidden("Insufficient permissions")
    }
}

impl From<AppError> for ApiError {
    fn from(err: AppError) -> Self {
        match err {
            AppError::Action(err) => err.into(),
            AppError::Store(err) => err.into(),
            AppError::Rate { retry } => Self::too_many(retry),
        }
    }
}

pub fn ok<T: Serialize>(data: T) -> Json<Value> {
    Json(json!({"success": true, "data": data}))
}

pub fn ok_with(fields: Value) -> Json<Value> {
    let mut body = Map::new();
    body.insert("success".into(), Value::Bool(true));
    if let Value::Object(map) = fields {
        body.extend(map);
    }
    Json(Value::Object(body))
}

pub fn ok_items<T: Serialize>(items: Vec<T>, total: i64) -> Json<Value> {
    Json(json!({"success": true, "items": items, "total": total}))
}

pub fn done() -> Json<Value> {
    Json(json!({"success": true}))
}
