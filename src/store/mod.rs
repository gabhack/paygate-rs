use std::str::FromStr;

use chrono::{DateTime, Utc};
use laravel::db;

use crate::domain::{
    ChargeRecord, Currency, NormalizedWebhookEvent, PaymentError, PaymentStatus, Provider, RefundRecord,
    WebhookEventKind,
};

#[derive(Debug, Clone)]
pub struct CachedIdempotency {
    pub request_hash: String,
    pub response_status: u16,
    pub response_body: String,
}

fn db_err(e: impl std::fmt::Display) -> PaymentError {
    PaymentError::Storage(e.to_string())
}

fn parse_dt(raw: &str) -> Result<DateTime<Utc>, PaymentError> {
    DateTime::parse_from_rfc3339(raw)
        .map(|dt| dt.with_timezone(&Utc))
        .map_err(|e| PaymentError::Storage(format!("bad timestamp '{raw}': {e}")))
}

pub async fn insert_charge(record: &ChargeRecord) -> Result<(), PaymentError> {
    let id = &record.id;
    let provider = record.provider.as_str();
    let provider_reference = &record.provider_reference;
    let status = record.status.as_str();
    let amount_minor = record.amount_minor;
    let refunded_minor = record.refunded_minor;
    let currency = record.currency.as_str();
    let reference = &record.reference;
    let raw_status = &record.raw_status;
    let attempted_json = serde_json::to_string(&record.attempted_providers).map_err(db_err)?;
    let created_at = record.created_at.to_rfc3339();
    let updated_at = record.updated_at.to_rfc3339();

    db::query!(
        "INSERT INTO charges (
            id, provider, provider_reference, status, amount_minor, refunded_minor,
            currency, reference, raw_status, attempted_providers_json, created_at, updated_at
        ) VALUES (
            {id}, {provider}, {provider_reference}, {status}, {amount_minor}, {refunded_minor},
            {currency}, {reference}, {raw_status}, {attempted_json}, {created_at}, {updated_at}
        )"
    )
    .insert()
    .await
    .map_err(db_err)?;

    Ok(())
}

pub async fn find_charge(id: &str) -> Result<Option<ChargeRecord>, PaymentError> {
    let row = db::query!(
        "SELECT id, provider, provider_reference, status, amount_minor, refunded_minor,
                currency, reference, raw_status, attempted_providers_json, created_at, updated_at
         FROM charges
         WHERE id = {id}"
    )
    .select_one()
    .await
    .map_err(db_err)?;

    let Some(row) = row else {
        return Ok(None);
    };

    let id: String = row.try_get("id").map_err(db_err)?;
    let provider_raw: String = row.try_get("provider").map_err(db_err)?;
    let provider_reference: String = row.try_get("provider_reference").map_err(db_err)?;
    let status_raw: String = row.try_get("status").map_err(db_err)?;
    let amount_minor: i64 = row.try_get("amount_minor").map_err(db_err)?;
    let refunded_minor: i64 = row.try_get("refunded_minor").map_err(db_err)?;
    let currency_raw: String = row.try_get("currency").map_err(db_err)?;
    let reference: String = row.try_get("reference").map_err(db_err)?;
    let raw_status: String = row.try_get("raw_status").map_err(db_err)?;
    let attempted_json: String = row.try_get("attempted_providers_json").map_err(db_err)?;
    let created_raw: String = row.try_get("created_at").map_err(db_err)?;
    let updated_raw: String = row.try_get("updated_at").map_err(db_err)?;

    let attempted_providers: Vec<Provider> = serde_json::from_str(&attempted_json).map_err(db_err)?;

    Ok(Some(ChargeRecord {
        id,
        provider: Provider::from_str(&provider_raw)?,
        provider_reference,
        status: PaymentStatus::from_str(&status_raw)?,
        amount_minor,
        refunded_minor,
        currency: Currency::from_str(&currency_raw)?,
        reference,
        raw_status,
        attempted_providers,
        created_at: parse_dt(&created_raw)?,
        updated_at: parse_dt(&updated_raw)?,
    }))
}

pub async fn record_refund(refund: &RefundRecord, new_charge_status: PaymentStatus) -> Result<(), PaymentError> {
    let id = &refund.id;
    let charge_id = &refund.charge_id;
    let provider = refund.provider.as_str();
    let provider_refund_id = &refund.provider_refund_id;
    let amount_minor = refund.amount_minor;
    let status = refund.status.as_str();
    let reason = refund.reason.as_deref();
    let created_at = refund.created_at.to_rfc3339();
    let charge_status = new_charge_status.as_str();

    // guard balance inside SQL so two concurrent refunds can't over-refund the same charge
    let updated = db::query!(
        "UPDATE charges
         SET status = {charge_status},
             refunded_minor = refunded_minor + {amount_minor},
             updated_at = {created_at}
         WHERE id = {charge_id}
           AND refunded_minor + {amount_minor} <= amount_minor"
    )
    .update()
    .await
    .map_err(db_err)?;

    if updated == 0 {
        return Err(PaymentError::Validation(
            "refund exceeds remaining refundable balance".into(),
        ));
    }

    db::query!(
        "INSERT INTO refunds (
            id, charge_id, provider, provider_refund_id, amount_minor, status, reason, created_at
        ) VALUES (
            {id}, {charge_id}, {provider}, {provider_refund_id}, {amount_minor}, {status}, {reason}, {created_at}
        )"
    )
    .insert()
    .await
    .map_err(db_err)?;

    Ok(())
}

pub async fn get_idempotency(key: &str) -> Result<Option<CachedIdempotency>, PaymentError> {
    let row = db::query!(
        "SELECT request_hash, response_status, response_body
         FROM idempotency_keys
         WHERE key = {key}"
    )
    .select_one()
    .await
    .map_err(db_err)?;

    let Some(row) = row else {
        return Ok(None);
    };

    let request_hash: String = row.try_get("request_hash").map_err(db_err)?;
    let status_i32: i32 = row.try_get("response_status").map_err(db_err)?;
    let response_body: String = row.try_get("response_body").map_err(db_err)?;

    Ok(Some(CachedIdempotency {
        request_hash,
        response_status: u16::try_from(status_i32).unwrap_or(200),
        response_body,
    }))
}

pub async fn save_idempotency(
    key: &str,
    request_hash: &str,
    response_status: u16,
    response_body: &str,
) -> Result<(), PaymentError> {
    let status_i32 = i32::from(response_status);
    let created_at = Utc::now().to_rfc3339();

    db::query!(
        "INSERT OR IGNORE INTO idempotency_keys (key, request_hash, response_status, response_body, created_at)
         VALUES ({key}, {request_hash}, {status_i32}, {response_body}, {created_at})"
    )
    .insert()
    .await
    .map_err(db_err)?;

    Ok(())
}

/// Returns `true` if this event was newly recorded, `false` if it was already processed.
pub async fn record_webhook_if_new(event: &NormalizedWebhookEvent) -> Result<bool, PaymentError> {
    let provider = event.provider.as_str();
    let event_id = &event.event_id;

    let existing =
        db::query!("SELECT COUNT(*) FROM webhook_events WHERE provider = {provider} AND event_id = {event_id}")
            .scalar::<i64>()
            .await
            .map_err(db_err)?
            .unwrap_or(0);

    if existing > 0 {
        return Ok(false);
    }

    let kind = event.kind.as_str();
    let provider_reference = event.provider_reference.as_deref();
    let merchant_reference = event.merchant_reference.as_deref();
    let amount_minor = event.amount_minor;
    let currency = event.currency.as_deref();
    let raw_type = &event.raw_type;
    let payload_json = serde_json::to_string(&event.payload).map_err(db_err)?;
    let received_at = Utc::now().to_rfc3339();

    let insert_res = db::query!(
        "INSERT INTO webhook_events (
            provider, event_id, kind, provider_reference, merchant_reference,
            amount_minor, currency, raw_type, payload_json, received_at
        ) VALUES (
            {provider}, {event_id}, {kind}, {provider_reference}, {merchant_reference},
            {amount_minor}, {currency}, {raw_type}, {payload_json}, {received_at}
        )"
    )
    .insert()
    .await;

    match insert_res {
        Ok(_) => Ok(true),
        // two simultaneous retries can race past the SELECT above; treat unique violation as dedup
        Err(err) if err.to_string().to_ascii_lowercase().contains("unique") => Ok(false),
        Err(err) => Err(db_err(err)),
    }
}

/// Syncs our local charge record when a webhook reports a state transition.
pub async fn sync_charge_status_from_webhook(event: &NormalizedWebhookEvent) -> Result<bool, PaymentError> {
    let Some(provider_ref) = event.provider_reference.as_deref() else {
        return Ok(false);
    };

    let next_status = match event.kind {
        WebhookEventKind::PaymentSucceeded => PaymentStatus::Captured,
        WebhookEventKind::PaymentFailed => PaymentStatus::Failed,
        WebhookEventKind::PaymentPending => PaymentStatus::Pending,
        WebhookEventKind::PaymentRefunded => PaymentStatus::Refunded,
        WebhookEventKind::Unknown => return Ok(false),
    };

    let provider = event.provider.as_str();
    let status = next_status.as_str();
    let raw_status = &event.raw_type;
    let updated_at = Utc::now().to_rfc3339();

    // ignore out-of-order webhooks that would drag a terminal/captured charge backwards
    let rows = match next_status {
        PaymentStatus::Pending => db::query!(
            "UPDATE charges
             SET status = {status}, raw_status = {raw_status}, updated_at = {updated_at}
             WHERE provider = {provider} AND provider_reference = {provider_ref}
               AND status = 'pending'"
        )
        .update()
        .await
        .map_err(db_err)?,
        PaymentStatus::Captured | PaymentStatus::Failed => db::query!(
            "UPDATE charges
             SET status = {status}, raw_status = {raw_status}, updated_at = {updated_at}
             WHERE provider = {provider} AND provider_reference = {provider_ref}
               AND status IN ('pending', 'authorized')"
        )
        .update()
        .await
        .map_err(db_err)?,
        PaymentStatus::Refunded => db::query!(
            "UPDATE charges
             SET status = {status},
                 refunded_minor = amount_minor,
                 raw_status = {raw_status},
                 updated_at = {updated_at}
             WHERE provider = {provider} AND provider_reference = {provider_ref}
               AND status IN ('captured', 'partially_refunded')"
        )
        .update()
        .await
        .map_err(db_err)?,
        _ => 0,
    };

    Ok(rows > 0)
}
