use laravel::http::{Next, middleware};
use laravel::prelude::*;
use serde_json::json;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::config::gateways::PaygateConfig;

/// Simple shared-secret guard for internal callers (like a Laravel PHP app).
/// Left open when PAYGATE_API_KEY is unset so local dev stays simple.
#[middleware]
pub async fn require_api_key(request: Request, next: Next) -> Response {
    let config = laravel::config();
    let expected = config.section::<PaygateConfig>().api_key();

    let Some(expected) = expected else {
        return next.run(request).await;
    };

    let provided = request
        .header("x-api-key")
        .or_else(|| request.bearer_token())
        .unwrap_or("");

    // hash both values to fixed 32 bytes so comparison doesn't leak key length
    let expected_digest = Sha256::digest(expected.as_bytes());
    let provided_digest = Sha256::digest(provided.as_bytes());

    if !bool::from(expected_digest.ct_eq(&provided_digest)) {
        return Json(json!({
            "error": "unauthorized",
            "message": "missing or invalid api key",
        }))
        .with_status(StatusCode::UNAUTHORIZED);
    }

    next.run(request).await
}
