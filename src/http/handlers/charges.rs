use chrono::Utc;
use laravel::prelude::*;
use serde_json::json;
use uuid::Uuid;

use crate::domain::{ChargeRecord, ChargeRequest, PaymentError, PaymentStatus, RefundRecord, RefundRequest};
use crate::gateways::crypto::sha256_hex;
use crate::http::response::{error_response, status_from_u16};
use crate::routing::PaymentRouter;
use crate::store;

fn new_id(prefix: &str) -> String {
    let raw = Uuid::new_v4().simple().to_string();
    format!("{prefix}_{}", &raw[..16])
}

/// Canonicalizes JSON so harmless whitespace differences don't trigger false 409 conflicts.
fn hash_charge_request(req: &ChargeRequest) -> Result<String, PaymentError> {
    let normalized = serde_json::to_vec(req).map_err(|e| PaymentError::InvalidPayload(e.to_string()))?;
    Ok(sha256_hex(&normalized))
}

pub async fn store(router: Inject<PaymentRouter>, request: Request) -> Response {
    let raw = match request.content() {
        Some(bytes) => bytes,
        None => return error_response(&PaymentError::InvalidPayload("expected json body".into())),
    };

    let payload: ChargeRequest = match serde_json::from_slice(raw.as_ref()) {
        Ok(p) => p,
        Err(e) => return error_response(&PaymentError::InvalidPayload(format!("malformed json: {e}"))),
    };

    if let Err(err) = payload.validate() {
        return error_response(&err);
    }

    let idempotency_key = request
        .header("idempotency-key")
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(ToOwned::to_owned);

    if let Some(ref key) = idempotency_key
        && key.len() > 128
    {
        return error_response(&PaymentError::Validation("Idempotency-Key must be <= 128 chars".into()));
    }

    let request_hash = match hash_charge_request(&payload) {
        Ok(h) => h,
        Err(err) => return error_response(&err),
    };

    if let Some(ref key) = idempotency_key {
        match store::get_idempotency(key).await {
            Ok(Some(cached)) => {
                if cached.request_hash != request_hash {
                    return error_response(&PaymentError::IdempotencyConflict(
                        "same Idempotency-Key reused with a different request payload".into(),
                    ));
                }

                let parsed: serde_json::Value =
                    serde_json::from_str(&cached.response_body).unwrap_or_else(|_| json!({}));

                return Json(parsed)
                    .with_status(status_from_u16(cached.response_status))
                    .with_header("x-idempotent-replayed", "true");
            }
            Ok(None) => {}
            Err(err) => return error_response(&err),
        }
    }

    let effective_key = idempotency_key
        .clone()
        .unwrap_or_else(|| format!("auto_{}", Uuid::new_v4().simple()));

    let outcome = match router.charge(&payload, &effective_key).await {
        Ok(o) => o,
        Err(err) => {
            tracing::warn!(
                reference = %payload.reference,
                error = %err,
                "charge failed"
            );
            return error_response(&err);
        }
    };

    let now = Utc::now();
    let record = ChargeRecord {
        id: new_id("chg"),
        provider: outcome.response.provider,
        provider_reference: outcome.response.provider_reference,
        status: outcome.response.status,
        amount_minor: outcome.response.amount_minor,
        refunded_minor: 0,
        currency: outcome.response.currency,
        reference: payload.reference,
        raw_status: outcome.response.raw_status,
        attempted_providers: outcome.attempted_providers,
        created_at: now,
        updated_at: now,
    };

    if let Err(err) = store::insert_charge(&record).await {
        return error_response(&err);
    }

    let status_code = StatusCode::CREATED;
    if let Some(ref key) = idempotency_key
        && let Ok(serialized) = serde_json::to_string(&record)
        && let Err(err) = store::save_idempotency(key, &request_hash, status_code.as_u16(), &serialized).await
    {
        tracing::error!(key = %key, error = %err, "failed to persist idempotency record");
    }

    Json(record)
        .with_status(status_code)
        .with_header("x-idempotent-replayed", "false")
}

pub async fn show(Params(id): Params<String>) -> Response {
    match store::find_charge(&id).await {
        Ok(Some(record)) => Json(record).into_response(),
        Ok(None) => error_response(&PaymentError::NotFound(format!("charge '{id}' not found"))),
        Err(err) => error_response(&err),
    }
}

pub async fn refund(Params(id): Params<String>, router: Inject<PaymentRouter>, request: Request) -> Response {
    let charge = match store::find_charge(&id).await {
        Ok(Some(c)) => c,
        Ok(None) => return error_response(&PaymentError::NotFound(format!("charge '{id}' not found"))),
        Err(err) => return error_response(&err),
    };

    if !matches!(
        charge.status,
        PaymentStatus::Captured | PaymentStatus::PartiallyRefunded
    ) {
        return error_response(&PaymentError::Validation(format!(
            "cannot refund a charge with status '{}'",
            charge.status.as_str()
        )));
    }

    let raw = request.content().map(|b| b.as_ref()).unwrap_or(&[]);
    let is_blank = raw.iter().all(|b| b.is_ascii_whitespace());
    let req: RefundRequest = if is_blank {
        RefundRequest {
            amount_minor: None,
            reason: None,
        }
    } else {
        match serde_json::from_slice(raw) {
            Ok(parsed) => parsed,
            Err(e) => return error_response(&PaymentError::InvalidPayload(format!("malformed json: {e}"))),
        }
    };

    let remaining = charge.amount_minor.saturating_sub(charge.refunded_minor);
    let refund_amount = req.amount_minor.unwrap_or(remaining);

    if refund_amount <= 0 || refund_amount > remaining {
        return error_response(&PaymentError::Validation(format!(
            "refund amount must be between 1 and remaining refundable balance ({remaining})"
        )));
    }

    let normalized_req = RefundRequest {
        amount_minor: Some(refund_amount),
        reason: req.reason.clone(),
    };

    let gw_refund = match router
        .refund(
            charge.provider,
            &charge.provider_reference,
            &normalized_req,
            charge.amount_minor,
        )
        .await
    {
        Ok(r) => r,
        Err(err) => return error_response(&err),
    };

    if gw_refund.status == PaymentStatus::Failed {
        return error_response(&PaymentError::Transient {
            provider: charge.provider,
            status: None,
            message: format!("provider reported failed refund ({})", gw_refund.raw_status),
        });
    }

    let Some(new_refunded_minor) = charge.refunded_minor.checked_add(gw_refund.amount_minor) else {
        return error_response(&PaymentError::Validation("refund amount overflow".into()));
    };
    let new_charge_status = if new_refunded_minor >= charge.amount_minor {
        PaymentStatus::Refunded
    } else {
        PaymentStatus::PartiallyRefunded
    };

    let record = RefundRecord {
        id: new_id("ref"),
        charge_id: charge.id.clone(),
        provider: charge.provider,
        provider_refund_id: gw_refund.provider_refund_id,
        amount_minor: gw_refund.amount_minor,
        status: if gw_refund.status == PaymentStatus::Pending {
            PaymentStatus::Pending
        } else {
            new_charge_status
        },
        reason: req.reason,
        created_at: Utc::now(),
    };

    if let Err(err) = store::record_refund(&record, new_charge_status).await {
        return error_response(&err);
    }

    Json(json!({
        "refund": record,
        "charge_status": new_charge_status,
        "refunded_minor": new_refunded_minor,
        "remaining_minor": charge.amount_minor.saturating_sub(new_refunded_minor),
    }))
    .with_status(StatusCode::CREATED)
}
