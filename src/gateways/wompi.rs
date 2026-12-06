use std::fmt;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use laravel::http::client;
use laravel::time::ToSpan;
use serde_json::{Value, json};
use uuid::Uuid;

use crate::domain::{
    ChargeRequest, GatewayChargeResponse, GatewayRefundResponse, NormalizedWebhookEvent, PaymentError, PaymentStatus,
    Provider, RefundRequest, WebhookEventKind, WebhookHeaders,
};
use crate::gateways::crypto::{check_replay_window, constant_time_eq_hex, sha256_hex};
use crate::gateways::{GatewayMode, PaymentGateway};

#[derive(Clone)]
pub struct WompiConfig {
    pub mode: GatewayMode,
    pub private_key: String,
    pub events_secret: String,
    pub api_base: String,
    pub webhook_tolerance_secs: i64,
}

impl fmt::Debug for WompiConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WompiConfig")
            .field("mode", &self.mode)
            .field("private_key", &"[redacted]")
            .field("events_secret", &"[redacted]")
            .field("api_base", &self.api_base)
            .field("webhook_tolerance_secs", &self.webhook_tolerance_secs)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct WompiAdapter {
    config: WompiConfig,
}

impl WompiAdapter {
    pub fn new(config: WompiConfig) -> Self {
        Self { config }
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}{}", self.config.api_base.trim_end_matches('/'), path)
    }

    fn require_private_key(&self) -> Result<&str, PaymentError> {
        let key = self.config.private_key.trim();
        if key.is_empty() {
            return Err(PaymentError::Validation("WOMPI_PRIVATE_KEY is not configured".into()));
        }
        Ok(key)
    }
}

fn short_id() -> String {
    let raw = Uuid::new_v4().simple().to_string();
    raw[..24].to_string()
}

fn resolve_refund_amount(req: &RefundRequest, original_amount_minor: i64) -> Result<i64, PaymentError> {
    let amount = req.amount_minor.unwrap_or(original_amount_minor);
    if amount <= 0 || amount > original_amount_minor {
        return Err(PaymentError::Validation(format!(
            "refund amount must be between 1 and {original_amount_minor}"
        )));
    }
    Ok(amount)
}

fn resolve_dotted<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    let mut current = root;
    for segment in path.split('.') {
        if segment.is_empty() {
            return None;
        }
        current = current.get(segment)?;
    }
    Some(current)
}

fn stringify_scalar(value: &Value) -> Option<String> {
    match value {
        Value::String(s) => Some(s.clone()),
        Value::Number(n) => Some(n.to_string()),
        Value::Bool(b) => Some(if *b { "true" } else { "false" }.to_string()),
        _ => None,
    }
}

fn extract_wompi_error(response: &client::Response) -> String {
    if let Ok(body) = response.json::<Value>() {
        if let Some(reason) = body.pointer("/error/reason").and_then(Value::as_str) {
            return reason.to_string();
        }
        if let Some(messages) = body.pointer("/error/messages")
            && !messages.is_null()
        {
            return messages.to_string();
        }
    }
    response.text().into_owned()
}

#[async_trait]
impl PaymentGateway for WompiAdapter {
    fn provider(&self) -> Provider {
        Provider::Wompi
    }

    fn mode(&self) -> GatewayMode {
        self.config.mode
    }

    async fn charge(&self, req: &ChargeRequest, idempotency_key: &str) -> Result<GatewayChargeResponse, PaymentError> {
        if !Provider::Wompi.supports(req.currency) {
            return Err(PaymentError::UnsupportedCurrency {
                provider: Provider::Wompi,
                currency: req.currency,
            });
        }

        if self.config.mode == GatewayMode::Sandbox {
            return match req.payment_method_token.as_str() {
                "tok_decline" | "tok_decline_wompi" => Err(PaymentError::HardDecline {
                    provider: Provider::Wompi,
                    code: "DECLINED".into(),
                    message: "Transaction declined by issuer.".into(),
                }),
                "tok_timeout_wompi" | "tok_timeout_all" => Err(PaymentError::Transient {
                    provider: Provider::Wompi,
                    status: Some(503),
                    message: "wompi gateway unavailable".into(),
                }),
                "tok_pending" => Ok(GatewayChargeResponse {
                    provider: Provider::Wompi,
                    provider_reference: format!("wmp_{}", short_id()),
                    status: PaymentStatus::Pending,
                    amount_minor: req.amount_minor,
                    currency: req.currency,
                    raw_status: "PENDING".into(),
                    message: None,
                }),
                _ => Ok(GatewayChargeResponse {
                    provider: Provider::Wompi,
                    provider_reference: format!("wmp_{}", short_id()),
                    status: PaymentStatus::Captured,
                    amount_minor: req.amount_minor,
                    currency: req.currency,
                    raw_status: "APPROVED".into(),
                    message: None,
                }),
            };
        }

        let private_key = self.require_private_key()?;
        // TODO: attach presigned acceptance_token and integrity signature when wired to a live merchant account
        let payload = json!({
            "amount_in_cents": req.amount_minor,
            "currency": req.currency.as_str(),
            "customer_email": req.customer_email.as_deref().unwrap_or("customer@example.test"),
            "reference": req.reference,
            "payment_method": {
                "type": "CARD",
                "installments": 1,
                "token": req.payment_method_token,
            },
        });

        let response = client::post(self.endpoint("/transactions"))
            .token(private_key)
            .header("Idempotency-Key", idempotency_key)
            .accept_json()
            .timeout(8.seconds())
            .json(payload)
            .await
            .map_err(|err| PaymentError::Transient {
                provider: Provider::Wompi,
                status: None,
                message: err.to_string(),
            })?;

        let status_code = response.status().as_u16();
        if status_code == 408 || status_code == 429 || status_code >= 500 {
            return Err(PaymentError::Transient {
                provider: Provider::Wompi,
                status: Some(status_code),
                message: extract_wompi_error(&response),
            });
        }
        if status_code == 402 {
            return Err(PaymentError::HardDecline {
                provider: Provider::Wompi,
                code: "DECLINED".into(),
                message: extract_wompi_error(&response),
            });
        }
        if !response.successful() {
            return Err(PaymentError::InvalidPayload(format!(
                "wompi rejected transaction ({status_code}): {}",
                extract_wompi_error(&response)
            )));
        }

        let body: Value = response.json().map_err(|err| PaymentError::Transient {
            provider: Provider::Wompi,
            status: Some(status_code),
            message: format!("failed to decode wompi response: {err}"),
        })?;
        let data = &body["data"];

        let provider_reference = data["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| PaymentError::Transient {
                provider: Provider::Wompi,
                status: Some(status_code),
                message: "wompi response missing transaction id".into(),
            })?
            .to_string();
        let raw_status = data["status"].as_str().unwrap_or("PENDING").to_string();

        // wompi returns 200/201 even for synchronous declines, reporting it inside data.status
        if raw_status.eq_ignore_ascii_case("DECLINED") {
            let message = data["status_message"]
                .as_str()
                .unwrap_or("Transaction declined by issuer.")
                .to_string();
            return Err(PaymentError::HardDecline {
                provider: Provider::Wompi,
                code: "DECLINED".into(),
                message,
            });
        }

        let status = match raw_status.to_ascii_uppercase().as_str() {
            "APPROVED" => PaymentStatus::Captured,
            "VOIDED" => PaymentStatus::Refunded,
            "ERROR" => PaymentStatus::Failed,
            _ => PaymentStatus::Pending,
        };

        Ok(GatewayChargeResponse {
            provider: Provider::Wompi,
            provider_reference,
            status,
            amount_minor: data["amount_in_cents"].as_i64().unwrap_or(req.amount_minor),
            currency: req.currency,
            raw_status,
            message: data["status_message"].as_str().map(str::to_string),
        })
    }

    async fn refund(
        &self,
        provider_charge_id: &str,
        req: &RefundRequest,
        original_amount_minor: i64,
    ) -> Result<GatewayRefundResponse, PaymentError> {
        let amount = resolve_refund_amount(req, original_amount_minor)?;
        let is_full = amount == original_amount_minor;
        let target_status = if is_full {
            PaymentStatus::Refunded
        } else {
            PaymentStatus::PartiallyRefunded
        };

        if self.config.mode == GatewayMode::Sandbox {
            return Ok(GatewayRefundResponse {
                provider: Provider::Wompi,
                provider_refund_id: format!("wmp_ref_{}", short_id()),
                provider_charge_id: provider_charge_id.to_string(),
                amount_minor: amount,
                status: target_status,
                raw_status: if is_full { "VOIDED" } else { "REFUNDED" }.into(),
            });
        }

        let private_key = self.require_private_key()?;
        let response = client::post(self.endpoint("/transactions/{id}/void"))
            .url_parameters([("id", provider_charge_id)])
            .token(private_key)
            .accept_json()
            .timeout(8.seconds())
            .json(json!({ "amount_in_cents": amount }))
            .await
            .map_err(|err| PaymentError::Transient {
                provider: Provider::Wompi,
                status: None,
                message: err.to_string(),
            })?;

        let status_code = response.status().as_u16();
        if status_code == 408 || status_code == 429 || status_code >= 500 {
            return Err(PaymentError::Transient {
                provider: Provider::Wompi,
                status: Some(status_code),
                message: extract_wompi_error(&response),
            });
        }
        if !response.successful() {
            return Err(PaymentError::InvalidPayload(format!(
                "wompi void failed ({status_code}): {}",
                extract_wompi_error(&response)
            )));
        }

        let body: Value = response.json().map_err(|err| PaymentError::Transient {
            provider: Provider::Wompi,
            status: Some(status_code),
            message: format!("failed to decode wompi void response: {err}"),
        })?;
        let data = &body["data"];
        let provider_refund_id = data["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .unwrap_or_else(|| format!("wmp_ref_{}", short_id()));
        let default_raw = if is_full { "VOIDED" } else { "REFUNDED" };
        let raw_status = data["status"].as_str().unwrap_or(default_raw).to_string();

        Ok(GatewayRefundResponse {
            provider: Provider::Wompi,
            provider_refund_id,
            provider_charge_id: provider_charge_id.to_string(),
            amount_minor: amount,
            status: target_status,
            raw_status,
        })
    }

    fn verify_webhook(&self, raw_body: &[u8], headers: &WebhookHeaders, now_unix: i64) -> Result<(), PaymentError> {
        if self.config.events_secret.is_empty() {
            return Err(PaymentError::InvalidSignature(
                "wompi events secret is not configured".into(),
            ));
        }

        // wompi hashes specific json paths + timestamp + events_secret, not raw body bytes like stripe
        let payload: Value = serde_json::from_slice(raw_body)
            .map_err(|err| PaymentError::InvalidPayload(format!("invalid wompi webhook json: {err}")))?;

        let timestamp = payload["timestamp"]
            .as_i64()
            .ok_or_else(|| PaymentError::InvalidSignature("missing wompi event timestamp".into()))?;
        check_replay_window(timestamp, now_unix, self.config.webhook_tolerance_secs)?;

        let properties = payload
            .pointer("/signature/properties")
            .and_then(Value::as_array)
            .filter(|props| !props.is_empty())
            .ok_or_else(|| PaymentError::InvalidSignature("missing wompi signature.properties".into()))?;

        // if the x-event-checksum header is present, require it directly instead of falling back to body
        let checksum = match headers.get("x-event-checksum") {
            Some(header_val) => header_val.trim(),
            None => payload
                .pointer("/signature/checksum")
                .and_then(Value::as_str)
                .map(str::trim)
                .unwrap_or(""),
        };
        if checksum.is_empty() {
            return Err(PaymentError::InvalidSignature("missing wompi event checksum".into()));
        }

        let data = &payload["data"];
        let mut concat = String::new();
        for prop in properties {
            let path = prop
                .as_str()
                .filter(|s| !s.is_empty())
                .ok_or_else(|| PaymentError::InvalidSignature("invalid entry in signature.properties".into()))?;
            let value = resolve_dotted(data, path)
                .ok_or_else(|| PaymentError::InvalidSignature(format!("missing signed property: {path}")))?;
            let text = stringify_scalar(value)
                .ok_or_else(|| PaymentError::InvalidSignature(format!("non-scalar signed property: {path}")))?;
            concat.push_str(&text);
        }
        concat.push_str(&timestamp.to_string());
        concat.push_str(&self.config.events_secret);

        let expected = sha256_hex(concat.as_bytes());
        if !constant_time_eq_hex(&expected, checksum) {
            return Err(PaymentError::InvalidSignature("wompi checksum mismatch".into()));
        }

        Ok(())
    }

    fn parse_webhook(&self, raw_body: &[u8]) -> Result<NormalizedWebhookEvent, PaymentError> {
        let payload: Value = serde_json::from_slice(raw_body)
            .map_err(|err| PaymentError::InvalidPayload(format!("invalid wompi webhook json: {err}")))?;

        let tx = payload
            .pointer("/data/transaction")
            .ok_or_else(|| PaymentError::InvalidPayload("missing wompi data.transaction".into()))?;
        let tx_id = tx["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| PaymentError::InvalidPayload("missing wompi data.transaction.id".into()))?;
        let status = tx["status"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| PaymentError::InvalidPayload("missing wompi data.transaction.status".into()))?;

        let timestamp = payload["timestamp"].as_i64().unwrap_or_else(|| Utc::now().timestamp());
        let raw_type = payload["event"]
            .as_str()
            .filter(|s| !s.is_empty())
            .unwrap_or("transaction.updated")
            .to_string();

        // wompi events don't ship a reliable top-level uuid, so derive a stable key from tx+status+timestamp
        // to dedup retries without swallowing a later status transition on the same transaction
        let event_id = format!("wompi_{tx_id}_{status}_{timestamp}");

        let kind = match status.to_ascii_uppercase().as_str() {
            "APPROVED" => WebhookEventKind::PaymentSucceeded,
            "DECLINED" | "ERROR" => WebhookEventKind::PaymentFailed,
            "PENDING" => WebhookEventKind::PaymentPending,
            "VOIDED" => WebhookEventKind::PaymentRefunded,
            _ => WebhookEventKind::Unknown,
        };

        let occurred_at = DateTime::from_timestamp(timestamp, 0).unwrap_or_else(Utc::now);

        Ok(NormalizedWebhookEvent {
            event_id,
            provider: Provider::Wompi,
            kind,
            provider_reference: Some(tx_id.to_string()),
            merchant_reference: tx["reference"].as_str().map(str::to_string),
            amount_minor: tx["amount_in_cents"].as_i64(),
            currency: tx["currency"].as_str().map(|c| c.to_ascii_uppercase()),
            raw_type,
            occurred_at,
            payload,
        })
    }
}
