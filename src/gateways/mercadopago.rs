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
use crate::gateways::crypto::{check_replay_window, constant_time_eq_hex, hmac_sha256_hex, parse_kv_signature};
use crate::gateways::{GatewayMode, PaymentGateway};

#[derive(Clone)]
pub struct MercadoPagoConfig {
    pub mode: GatewayMode,
    pub access_token: String,
    pub webhook_secret: String,
    pub api_base: String,
    pub webhook_tolerance_secs: i64,
}

impl fmt::Debug for MercadoPagoConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MercadoPagoConfig")
            .field("mode", &self.mode)
            .field("access_token", &"[redacted]")
            .field("webhook_secret", &"[redacted]")
            .field("api_base", &self.api_base)
            .field("webhook_tolerance_secs", &self.webhook_tolerance_secs)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct MercadoPagoAdapter {
    config: MercadoPagoConfig,
}

impl MercadoPagoAdapter {
    pub fn new(config: MercadoPagoConfig) -> Self {
        Self { config }
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}{}", self.config.api_base.trim_end_matches('/'), path)
    }

    fn require_access_token(&self) -> Result<&str, PaymentError> {
        let token = self.config.access_token.trim();
        if token.is_empty() {
            return Err(PaymentError::Validation(
                "MERCADOPAGO_ACCESS_TOKEN is not configured".into(),
            ));
        }
        Ok(token)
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

fn minor_to_major_json(amount_minor: i64) -> Result<Value, PaymentError> {
    // mercadopago takes major units (e.g. 19.99) instead of cents; build the decimal text via
    // integer math before parsing so we avoid binary float multiplication drift like * 0.01
    let sign = if amount_minor < 0 { "-" } else { "" };
    let abs = amount_minor.unsigned_abs();
    let decimal = format!("{sign}{}.{:02}", abs / 100, abs % 100);
    serde_json::from_str(&decimal).map_err(|err| PaymentError::Validation(format!("invalid transaction_amount: {err}")))
}

fn json_id_to_string(value: &Value) -> Option<String> {
    match value {
        Value::String(s) if !s.trim().is_empty() => Some(s.trim().to_string()),
        Value::Number(n) => Some(n.to_string()),
        _ => None,
    }
}

fn extract_mp_error(response: &client::Response) -> String {
    if let Ok(body) = response.json::<Value>()
        && let Some(msg) = body["message"].as_str()
    {
        return msg.to_string();
    }
    response.text().into_owned()
}

#[async_trait]
impl PaymentGateway for MercadoPagoAdapter {
    fn provider(&self) -> Provider {
        Provider::MercadoPago
    }

    fn mode(&self) -> GatewayMode {
        self.config.mode
    }

    async fn charge(&self, req: &ChargeRequest, idempotency_key: &str) -> Result<GatewayChargeResponse, PaymentError> {
        if !Provider::MercadoPago.supports(req.currency) {
            return Err(PaymentError::UnsupportedCurrency {
                provider: Provider::MercadoPago,
                currency: req.currency,
            });
        }

        if self.config.mode == GatewayMode::Sandbox {
            return match req.payment_method_token.as_str() {
                "tok_decline" | "tok_decline_mp" => Err(PaymentError::HardDecline {
                    provider: Provider::MercadoPago,
                    code: "cc_rejected_other_reason".into(),
                    message: "Payment rejected by MercadoPago.".into(),
                }),
                "tok_timeout_mp" | "tok_timeout_all" => Err(PaymentError::Transient {
                    provider: Provider::MercadoPago,
                    status: Some(502),
                    message: "mercadopago gateway error".into(),
                }),
                "tok_pending" => Ok(GatewayChargeResponse {
                    provider: Provider::MercadoPago,
                    provider_reference: format!("mp_{}", short_id()),
                    status: PaymentStatus::Pending,
                    amount_minor: req.amount_minor,
                    currency: req.currency,
                    raw_status: "in_process".into(),
                    message: None,
                }),
                _ => Ok(GatewayChargeResponse {
                    provider: Provider::MercadoPago,
                    provider_reference: format!("mp_{}", short_id()),
                    status: PaymentStatus::Captured,
                    amount_minor: req.amount_minor,
                    currency: req.currency,
                    raw_status: "approved".into(),
                    message: None,
                }),
            };
        }

        let access_token = self.require_access_token()?;
        let payload = json!({
            "transaction_amount": minor_to_major_json(req.amount_minor)?,
            "token": req.payment_method_token,
            "description": req.description.as_deref().unwrap_or(&req.reference),
            "installments": 1,
            "external_reference": req.reference,
            "payer": {
                "email": req.customer_email.as_deref().unwrap_or("customer@example.test"),
            },
        });

        let response = client::post(self.endpoint("/v1/payments"))
            .token(access_token)
            .header("X-Idempotency-Key", idempotency_key)
            .accept_json()
            .timeout(8.seconds())
            .json(payload)
            .await
            .map_err(|err| PaymentError::Transient {
                provider: Provider::MercadoPago,
                status: None,
                message: err.to_string(),
            })?;

        let status_code = response.status().as_u16();
        if status_code == 408 || status_code == 429 || status_code >= 500 {
            return Err(PaymentError::Transient {
                provider: Provider::MercadoPago,
                status: Some(status_code),
                message: extract_mp_error(&response),
            });
        }
        if status_code == 402 {
            return Err(PaymentError::HardDecline {
                provider: Provider::MercadoPago,
                code: "cc_rejected_other_reason".into(),
                message: extract_mp_error(&response),
            });
        }
        if !response.successful() {
            return Err(PaymentError::InvalidPayload(format!(
                "mercadopago rejected payment ({status_code}): {}",
                extract_mp_error(&response)
            )));
        }

        let body: Value = response.json().map_err(|err| PaymentError::Transient {
            provider: Provider::MercadoPago,
            status: Some(status_code),
            message: format!("failed to decode mercadopago response: {err}"),
        })?;

        // mp returns numeric payment ids on v1/payments, though sandbox proxies sometimes quote them
        let provider_reference = json_id_to_string(&body["id"]).ok_or_else(|| PaymentError::Transient {
            provider: Provider::MercadoPago,
            status: Some(status_code),
            message: "mercadopago response missing payment id".into(),
        })?;
        let raw_status = body["status"].as_str().unwrap_or("in_process").to_string();

        if raw_status.eq_ignore_ascii_case("rejected") {
            let code = body["status_detail"]
                .as_str()
                .unwrap_or("cc_rejected_other_reason")
                .to_string();
            return Err(PaymentError::HardDecline {
                provider: Provider::MercadoPago,
                code,
                message: "Payment rejected by MercadoPago.".into(),
            });
        }

        let status = match raw_status.to_ascii_lowercase().as_str() {
            "approved" => PaymentStatus::Captured,
            "authorized" => PaymentStatus::Authorized,
            "cancelled" => PaymentStatus::Failed,
            "refunded" | "charged_back" => PaymentStatus::Refunded,
            _ => PaymentStatus::Pending,
        };

        Ok(GatewayChargeResponse {
            provider: Provider::MercadoPago,
            provider_reference,
            status,
            amount_minor: req.amount_minor,
            currency: req.currency,
            raw_status,
            message: body["status_detail"].as_str().map(str::to_string),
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
                provider: Provider::MercadoPago,
                provider_refund_id: format!("mp_ref_{}", short_id()),
                provider_charge_id: provider_charge_id.to_string(),
                amount_minor: amount,
                status: target_status,
                raw_status: "approved".into(),
            });
        }

        let access_token = self.require_access_token()?;
        let body_payload = if is_full {
            json!({})
        } else {
            json!({ "amount": minor_to_major_json(amount)? })
        };

        let response = client::post(self.endpoint("/v1/payments/{id}/refunds"))
            .url_parameters([("id", provider_charge_id)])
            .token(access_token)
            .accept_json()
            .timeout(8.seconds())
            .json(body_payload)
            .await
            .map_err(|err| PaymentError::Transient {
                provider: Provider::MercadoPago,
                status: None,
                message: err.to_string(),
            })?;

        let status_code = response.status().as_u16();
        if status_code == 408 || status_code == 429 || status_code >= 500 {
            return Err(PaymentError::Transient {
                provider: Provider::MercadoPago,
                status: Some(status_code),
                message: extract_mp_error(&response),
            });
        }
        if !response.successful() {
            return Err(PaymentError::InvalidPayload(format!(
                "mercadopago refund failed ({status_code}): {}",
                extract_mp_error(&response)
            )));
        }

        let body: Value = response.json().map_err(|err| PaymentError::Transient {
            provider: Provider::MercadoPago,
            status: Some(status_code),
            message: format!("failed to decode mercadopago refund response: {err}"),
        })?;
        let provider_refund_id = json_id_to_string(&body["id"]).unwrap_or_else(|| format!("mp_ref_{}", short_id()));
        let raw_status = body["status"].as_str().unwrap_or("approved").to_string();

        Ok(GatewayRefundResponse {
            provider: Provider::MercadoPago,
            provider_refund_id,
            provider_charge_id: provider_charge_id.to_string(),
            amount_minor: amount,
            status: target_status,
            raw_status,
        })
    }

    fn verify_webhook(&self, raw_body: &[u8], headers: &WebhookHeaders, now_unix: i64) -> Result<(), PaymentError> {
        if self.config.webhook_secret.is_empty() {
            return Err(PaymentError::InvalidSignature(
                "mercadopago webhook secret is not configured".into(),
            ));
        }

        let header = headers
            .get("x-signature")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| PaymentError::InvalidSignature("missing x-signature header".into()))?;

        let mut ts: Option<i64> = None;
        let mut signatures: Vec<String> = Vec::new();

        for (k, v) in parse_kv_signature(header) {
            if k == "ts" {
                if ts.is_some() {
                    return Err(PaymentError::InvalidSignature("duplicate ts in x-signature".into()));
                }
                let parsed = v
                    .parse::<i64>()
                    .map_err(|_| PaymentError::InvalidSignature("invalid ts in x-signature".into()))?;
                ts = Some(parsed);
            } else if k == "v1" {
                signatures.push(v);
            }
        }

        let ts = ts.ok_or_else(|| PaymentError::InvalidSignature("missing ts in x-signature".into()))?;
        if signatures.is_empty() {
            return Err(PaymentError::InvalidSignature("missing v1 in x-signature".into()));
        }

        check_replay_window(ts, now_unix, self.config.webhook_tolerance_secs)?;

        let query_id = headers
            .query_id()
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string);
        let body_id = serde_json::from_slice::<Value>(raw_body)
            .ok()
            .and_then(|v| json_id_to_string(&v["data"]["id"]));

        // mp signs the query data.id rather than the body; reject mismatched ids so a valid
        // signature for payment A can't be paired with a body referencing payment B
        if let (Some(qid), Some(bid)) = (&query_id, &body_id)
            && !qid.eq_ignore_ascii_case(bid)
        {
            return Err(PaymentError::InvalidSignature(
                "query data.id does not match body data.id".into(),
            ));
        }

        let data_id = query_id.or(body_id);

        let request_id = headers.get("x-request-id").map(str::trim).filter(|s| !s.is_empty());

        // mp signs a semicolon-delimited manifest and omits absent optional fields entirely;
        // alphanumeric data.id values must be lowercased before hashing
        let mut manifest = String::new();
        if let Some(id) = data_id {
            manifest.push_str("id:");
            manifest.push_str(&id.to_ascii_lowercase());
            manifest.push(';');
        }
        if let Some(req_id) = request_id {
            manifest.push_str("request-id:");
            manifest.push_str(req_id);
            manifest.push(';');
        }
        manifest.push_str("ts:");
        manifest.push_str(&ts.to_string());
        manifest.push(';');

        let expected = hmac_sha256_hex(self.config.webhook_secret.as_bytes(), manifest.as_bytes());
        let mut matched = false;
        for candidate in &signatures {
            matched |= constant_time_eq_hex(&expected, candidate);
        }

        if !matched {
            return Err(PaymentError::InvalidSignature("mercadopago signature mismatch".into()));
        }

        Ok(())
    }

    fn parse_webhook(&self, raw_body: &[u8]) -> Result<NormalizedWebhookEvent, PaymentError> {
        let payload: Value = serde_json::from_slice(raw_body)
            .map_err(|err| PaymentError::InvalidPayload(format!("invalid mercadopago webhook json: {err}")))?;

        let raw_type = payload["action"]
            .as_str()
            .or_else(|| payload["type"].as_str())
            .filter(|s| !s.is_empty())
            .ok_or_else(|| PaymentError::InvalidPayload("missing mercadopago action/type".into()))?
            .to_string();

        let data = &payload["data"];
        let provider_reference = json_id_to_string(&data["id"]);

        let event_id = json_id_to_string(&payload["id"])
            .or_else(|| provider_reference.as_ref().map(|d| format!("mp_{d}_{raw_type}")))
            .ok_or_else(|| PaymentError::InvalidPayload("missing mercadopago event id".into()))?;

        let occurred_at = payload["date_created"]
            .as_str()
            .and_then(|s| DateTime::parse_from_rfc3339(s).ok())
            .map(|dt| dt.with_timezone(&Utc))
            .or_else(|| {
                payload["date_created"]
                    .as_i64()
                    .and_then(|ts| DateTime::from_timestamp(ts, 0))
            })
            .unwrap_or_else(Utc::now);

        let data_status = data["status"].as_str().map(|s| s.to_ascii_lowercase());
        let kind = match raw_type.as_str() {
            "payment.approved" => WebhookEventKind::PaymentSucceeded,
            "payment.rejected" => WebhookEventKind::PaymentFailed,
            "payment.refunded" => WebhookEventKind::PaymentRefunded,
            _ => match data_status.as_deref() {
                Some("approved") => WebhookEventKind::PaymentSucceeded,
                Some("rejected" | "cancelled") => WebhookEventKind::PaymentFailed,
                Some("refunded") => WebhookEventKind::PaymentRefunded,
                Some("pending") => WebhookEventKind::PaymentPending,
                _ if matches!(raw_type.as_str(), "payment.created" | "payment.updated") => {
                    WebhookEventKind::PaymentPending
                }
                _ => WebhookEventKind::Unknown,
            },
        };

        Ok(NormalizedWebhookEvent {
            event_id,
            provider: Provider::MercadoPago,
            kind,
            provider_reference,
            merchant_reference: data["external_reference"].as_str().map(str::to_string),
            amount_minor: data["transaction_amount_minor"].as_i64(),
            currency: data["currency_id"].as_str().map(|c| c.to_ascii_uppercase()),
            raw_type,
            occurred_at,
            payload,
        })
    }
}
