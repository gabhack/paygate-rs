use laravel::prelude::*;
use serde_json::json;

use crate::domain::PaymentError;

pub fn status_from_u16(code: u16) -> StatusCode {
    StatusCode::from_u16(code).unwrap_or(StatusCode::INTERNAL_SERVER_ERROR)
}

pub fn error_response(err: &PaymentError) -> Response {
    let status = status_from_u16(err.http_status());
    let body = match err {
        PaymentError::AllProvidersFailed { attempts } => json!({
            "error": err.error_code(),
            "message": err.to_string(),
            "attempts": attempts,
        }),
        PaymentError::HardDecline {
            provider,
            code,
            message,
        } => json!({
            "error": err.error_code(),
            "provider": provider.as_str(),
            "decline_code": code,
            "message": message,
        }),
        PaymentError::Storage(_) => {
            tracing::error!(error = %err, "storage operation failed");
            json!({
                "error": err.error_code(),
                "message": "internal storage error",
            })
        }
        _ => json!({
            "error": err.error_code(),
            "message": err.to_string(),
        }),
    };

    Json(body).with_status(status)
}
