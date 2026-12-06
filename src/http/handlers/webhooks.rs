use std::str::FromStr;

use chrono::Utc;
use laravel::http::client;
use laravel::prelude::*;
use serde_json::json;

use crate::config::gateways::PaygateConfig;
use crate::domain::{NormalizedWebhookEvent, PaymentError, Provider, WebhookHeaders};
use crate::gateways::crypto::sign_forwarded_webhook;
use crate::http::response::error_response;
use crate::routing::PaymentRouter;
use crate::store;

fn extract_headers(request: &Request) -> WebhookHeaders {
    let mut headers = WebhookHeaders::new();
    for (name, value) in request.headers() {
        if let Ok(val) = value.to_str() {
            headers.insert(name.as_str(), val);
        }
    }

    // mercadopago puts `data.id` in the query string and expects it in the hmac manifest
    if let Some(query) = request.uri().query() {
        for pair in query.split('&') {
            if let Some((k, v)) = pair.split_once('=')
                && (k.eq_ignore_ascii_case("data.id") || k.eq_ignore_ascii_case("data%2eid"))
                && !v.is_empty()
            {
                headers = headers.with_query_id(v);
                break;
            }
        }
    }

    headers
}

pub async fn ingest(Params(provider_raw): Params<String>, router: Inject<PaymentRouter>, request: Request) -> Response {
    let provider = match Provider::from_str(&provider_raw) {
        Ok(p) => p,
        Err(err) => return error_response(&err),
    };

    let adapter = match router.registry().get(provider) {
        Ok(a) => a,
        Err(err) => return error_response(&err),
    };

    // coming from php/laravel: always verify against exact raw bytes before decoding json,
    // otherwise whitespace or key ordering breaks the hmac
    let Some(raw_bytes) = request.content().map(|b| b.as_ref()) else {
        return error_response(&PaymentError::InvalidPayload("missing raw webhook body".into()));
    };
    let headers = extract_headers(&request);
    let now_unix = Utc::now().timestamp();

    if let Err(err) = adapter.verify_webhook(raw_bytes, &headers, now_unix) {
        tracing::warn!(provider = %provider, error = %err, "rejected webhook");
        return error_response(&err);
    }

    let event = match adapter.parse_webhook(raw_bytes) {
        Ok(ev) => ev,
        Err(err) => return error_response(&err),
    };

    let is_new = match store::record_webhook_if_new(&event).await {
        Ok(v) => v,
        Err(err) => return error_response(&err),
    };

    if !is_new {
        // return 200 on duplicates so gateways stop retrying
        return Json(json!({
            "accepted": true,
            "duplicate": true,
            "event_id": event.event_id,
            "provider": provider.as_str(),
            "kind": event.kind,
        }))
        .into_response();
    }

    let charge_updated = store::sync_charge_status_from_webhook(&event)
        .await
        .unwrap_or_else(|err| {
            tracing::error!(event_id = %event.event_id, error = %err, "failed to sync charge from webhook");
            false
        });

    let (forward_url, forward_secret) = {
        let config = laravel::config();
        let cfg = config.section::<PaygateConfig>();
        (cfg.webhook_forward_url(), cfg.webhook_forward_secret())
    };
    let forwarded = if let Some(ref url) = forward_url {
        forward_to_downstream(url, &forward_secret, &event).await
    } else {
        false
    };

    Json(json!({
        "accepted": true,
        "duplicate": false,
        "event_id": event.event_id,
        "provider": provider.as_str(),
        "kind": event.kind,
        "charge_updated": charge_updated,
        "forwarded": forwarded,
        "event": event,
    }))
    .into_response()
}

async fn forward_to_downstream(url: &str, secret: &str, event: &NormalizedWebhookEvent) -> bool {
    if secret.is_empty() {
        tracing::warn!(
            url = %url,
            event_id = %event.event_id,
            "skipping webhook forward because WEBHOOK_FORWARD_SECRET is not set"
        );
        return false;
    }

    let Ok(body) = serde_json::to_vec(event) else {
        return false;
    };
    let ts = Utc::now().timestamp();
    let signature = sign_forwarded_webhook(secret, ts, &body);

    // TODO: push failed forwards to a laravel-rust queue job with backoff instead of best-effort inline
    let res = client::post(url)
        .timeout(5.seconds())
        .header("x-paygate-signature", signature)
        .header("x-paygate-provider", event.provider.as_str())
        .header("x-paygate-event-id", &event.event_id)
        .body(body, "application/json")
        .await;

    match res {
        Ok(resp) if resp.successful() => true,
        Ok(resp) => {
            tracing::warn!(
                url = %url,
                status = resp.status().as_u16(),
                event_id = %event.event_id,
                "downstream webhook receiver returned non-2xx"
            );
            false
        }
        Err(err) => {
            tracing::warn!(
                url = %url,
                error = %err,
                event_id = %event.event_id,
                "failed forwarding webhook to downstream app"
            );
            false
        }
    }
}
