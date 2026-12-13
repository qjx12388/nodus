use axum::{
    http::StatusCode,
    response::{IntoResponse, Response},
    Json,
};
use serde::Serialize;
use thiserror::Error;

pub type Result<T> = std::result::Result<T, ServerError>;

#[derive(Debug, Error)]
pub enum ServerError {
    #[error("bad request: {0}")]
    BadRequest(String),

    #[error("unauthorized: {0}")]
    Unauthorized(String),

    #[error("totp code required")]
    TotpRequired,

    #[error("forbidden: {0}")]
    Forbidden(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("conflict ({code}): {message}")]
    Conflict { code: &'static str, message: String },

    #[error("too many requests ({code}): {message}")]
    RateLimited { code: &'static str, message: String },

    #[error("database error: {0}")]
    Database(#[from] sqlx::Error),

    #[error("internal error: {0}")]
    Internal(String),
}

#[derive(Serialize)]
struct ErrorBody<'a> {
    error: &'a str,
    message: String,
}

impl IntoResponse for ServerError {
    fn into_response(self) -> Response {
        let (status, code, msg) = match self {
            ServerError::BadRequest(m) => (StatusCode::BAD_REQUEST, "BAD_REQUEST", m),
            ServerError::Unauthorized(m) => (StatusCode::UNAUTHORIZED, "UNAUTHORIZED", m),
            ServerError::TotpRequired => (
                StatusCode::UNAUTHORIZED,
                "TOTP_REQUIRED",
                "Two-factor authentication code is required".to_string(),
            ),
            ServerError::Forbidden(m) => (StatusCode::FORBIDDEN, "FORBIDDEN", m),
            ServerError::NotFound(m) => (StatusCode::NOT_FOUND, "NOT_FOUND", m),
            ServerError::Conflict { code, message } => (StatusCode::CONFLICT, code, message),
            ServerError::RateLimited { code, message } => {
                (StatusCode::TOO_MANY_REQUESTS, code, message)
            }
            ServerError::Database(e) => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "DATABASE_ERROR",
                e.to_string(),
            ),
            ServerError::Internal(m) => (StatusCode::INTERNAL_SERVER_ERROR, "INTERNAL_ERROR", m),
        };
        (
            status,
            Json(ErrorBody {
                error: code,
                message: msg,
            }),
        )
            .into_response()
    }
}
