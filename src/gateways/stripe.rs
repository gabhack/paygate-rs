use std::fmt;

use async_trait::async_trait;
use chrono::{DateTime, Utc};
use laravel::http::client;
use laravel::time::ToSpan;
use serde_json::Value;
use uuid::Uuid;

use crate::domain::{
    ChargeRequest, GatewayChargeResponse, GatewayRefundResponse, NormalizedWebhookEvent, PaymentError, PaymentStatus,
    Provider, RefundRequest, WebhookEventKind, WebhookHeaders,
};
use crate::gateways::crypto::{check_replay_window, constant_time_eq_hex, hmac_sha256_hex, parse_kv_signature};
use crate::gateways::{GatewayMode, PaymentGateway};

#[derive(Clone)]
pub struct StripeConfig {
    pub mode: GatewayMode,
    pub secret_key: String,
    pub webhook_secret: String,
    pub api_base: String,
    pub webhook_tolerance_secs: i64,
}

impl fmt::Debug for StripeConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StripeConfig")
            .field("mode", &self.mode)
            .field("secret_key", &"[redacted]")
            .field("webhook_secret", &"[redacted]")
            .field("api_base", &self.api_base)
            .field("webhook_tolerance_secs", &self.webhook_tolerance_secs)
            .finish()
    }
}

#[derive(Debug, Clone)]
pub struct StripeAdapter {
    config: StripeConfig,
}

impl StripeAdapter {
    pub fn new(config: StripeConfig) -> Self {
        Self { config }
    }

    fn endpoint(&self, path: &str) -> String {
        format!("{}{}", self.config.api_base.trim_end_matches('/'), path)
    }

    fn require_secret_key(&self) -> Result<&str, PaymentError> {
        let key = self.config.secret_key.trim();
        if key.is_empty() {
            return Err(PaymentError::Validation("STRIPE_SECRET_KEY is not configured".into()));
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

fn map_intent_status(raw: &str) -> PaymentStatus {
    match raw {
        "succeeded" => PaymentStatus::Captured,
        "requires_capture" => PaymentStatus::Authorized,
        "canceled" => PaymentStatus::Failed,
        _ => PaymentStatus::Pending,
    }
}

fn extract_stripe_error(response: &client::Response) -> (String, String) {
    if let Ok(body) = response.json::<Value>() {
        let err = &body["error"];
        let code = err["decline_code"]
            .as_str()
            .or_else(|| err["code"].as_str())
            .unwrap_or("card_declined")
            .to_string();
        let msg = err["message"].as_str().unwrap_or("stripe request failed").to_string();
        return (code, msg);
    }
    ("stripe_error".into(), response.text().into_owned())
}

#[async_trait]
impl PaymentGateway for StripeAdapter {
    fn provider(&self) -> Provider {
        Provider::Stripe
    }

    fn mode(&self) -> GatewayMode {
        self.config.mode
    }

    async fn charge(&self, req: &ChargeRequest, idempotency_key: &str) -> Result<GatewayChargeResponse, PaymentError> {
        if !Provider::Stripe.supports(req.currency) {
            return Err(PaymentError::UnsupportedCurrency {
                provider: Provider::Stripe,
                currency: req.currency,
            });
        }

        if self.config.mode == GatewayMode::Sandbox {
            return match req.payment_method_token.as_str() {
                "tok_decline" | "tok_decline_stripe" => Err(PaymentError::HardDecline {
                    provider: Provider::Stripe,
                    code: "card_declined".into(),
                    message: "Your card was declined.".into(),
                }),
                "tok_insufficient" => Err(PaymentError::HardDecline {
                    provider: Provider::Stripe,
                    code: "insufficient_funds".into(),
                    message: "Your card has insufficient funds.".into(),
                }),
                "tok_timeout_stripe" | "tok_timeout_all" => Err(PaymentError::Transient {
                    provider: Provider::Stripe,
                    status: Some(504),
                    message: "gateway timed out".into(),
                }),
                "tok_pending" => Ok(GatewayChargeResponse {
                    provider: Provider::Stripe,
                    provider_reference: format!("pi_{}", short_id()),
                    status: PaymentStatus::Pending,
                    amount_minor: req.amount_minor,
                    currency: req.currency,
                    raw_status: "processing".into(),
                    message: None,
                }),
                _ => Ok(GatewayChargeResponse {
                    provider: Provider::Stripe,
                    provider_reference: format!("pi_{}", short_id()),
                    status: PaymentStatus::Captured,
                    amount_minor: req.amount_minor,
                    currency: req.currency,
                    raw_status: "succeeded".into(),
                    message: None,
                }),
            };
        }

        let secret_key = self.require_secret_key()?;
        let mut form = vec![
            ("amount", req.amount_minor.to_string()),
            ("currency", req.currency.as_str().to_ascii_lowercase()),
            ("payment_method", req.payment_method_token.clone()),
            ("confirm", "true".to_string()),
            ("metadata[reference]", req.reference.clone()),
        ];
        if let Some(desc) = &req.description {
            form.push(("description", desc.clone()));
        }
        if let Some(email) = &req.customer_email {
            form.push(("receipt_email", email.clone()));
        }

        let response = client::post(self.endpoint("/v1/payment_intents"))
            .token(secret_key)
            .header("Idempotency-Key", idempotency_key)
            .accept_json()
            .timeout(8.seconds())
            .form(form)
            .await
            .map_err(|err| PaymentError::Transient {
                provider: Provider::Stripe,
                status: None,
                message: err.to_string(),
            })?;

        let status_code = response.status().as_u16();
        if status_code == 402 {
            let (code, message) = extract_stripe_error(&response);
            return Err(PaymentError::HardDecline {
                provider: Provider::Stripe,
                code,
                message,
            });
        }
        if status_code == 408 || status_code == 429 || status_code >= 500 {
            let (_, message) = extract_stripe_error(&response);
            return Err(PaymentError::Transient {
                provider: Provider::Stripe,
                status: Some(status_code),
                message,
            });
        }
        if !response.successful() {
            let (_, message) = extract_stripe_error(&response);
            return Err(PaymentError::InvalidPayload(format!(
                "stripe rejected charge ({status_code}): {message}"
            )));
        }

        let body: Value = response.json().map_err(|err| PaymentError::Transient {
            provider: Provider::Stripe,
            status: Some(status_code),
            message: format!("failed to decode stripe response: {err}"),
        })?;

        let provider_reference = body["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| PaymentError::Transient {
                provider: Provider::Stripe,
                status: Some(status_code),
                message: "stripe response missing payment intent id".into(),
            })?
            .to_string();
        let raw_status = body["status"].as_str().unwrap_or("processing").to_string();

        Ok(GatewayChargeResponse {
            provider: Provider::Stripe,
            provider_reference,
            status: map_intent_status(&raw_status),
            amount_minor: body["amount"].as_i64().unwrap_or(req.amount_minor),
            currency: req.currency,
            raw_status,
            message: None,
        })
    }

    async fn refund(
        &self,
        provider_charge_id: &str,
        req: &RefundRequest,
        original_amount_minor: i64,
    ) -> Result<GatewayRefundResponse, PaymentError> {
        let amount = resolve_refund_amount(req, original_amount_minor)?;
        let target_status = if amount == original_amount_minor {
            PaymentStatus::Refunded
        } else {
            PaymentStatus::PartiallyRefunded
        };

        if self.config.mode == GatewayMode::Sandbox {
            return Ok(GatewayRefundResponse {
                provider: Provider::Stripe,
                provider_refund_id: format!("re_{}", short_id()),
                provider_charge_id: provider_charge_id.to_string(),
                amount_minor: amount,
                status: target_status,
                raw_status: "succeeded".into(),
            });
        }

        let secret_key = self.require_secret_key()?;
        let mut form = vec![
            ("payment_intent", provider_charge_id.to_string()),
            ("amount", amount.to_string()),
        ];
        if let Some(reason) = &req.reason {
            // stripe rejects free-form strings on `reason`, only these three enum values pass
            match reason.as_str() {
                "duplicate" | "fraudulent" | "requested_by_customer" => form.push(("reason", reason.clone())),
                _ => form.push(("metadata[reason]", reason.clone())),
            }
        }

        let response = client::post(self.endpoint("/v1/refunds"))
            .token(secret_key)
            .accept_json()
            .timeout(8.seconds())
            .form(form)
            .await
            .map_err(|err| PaymentError::Transient {
                provider: Provider::Stripe,
                status: None,
                message: err.to_string(),
            })?;

        let status_code = response.status().as_u16();
        if status_code == 408 || status_code == 429 || status_code >= 500 {
            let (_, message) = extract_stripe_error(&response);
            return Err(PaymentError::Transient {
                provider: Provider::Stripe,
                status: Some(status_code),
                message,
            });
        }
        if !response.successful() {
            let (_, message) = extract_stripe_error(&response);
            return Err(PaymentError::InvalidPayload(format!(
                "stripe refund failed ({status_code}): {message}"
            )));
        }

        let body: Value = response.json().map_err(|err| PaymentError::Transient {
            provider: Provider::Stripe,
            status: Some(status_code),
            message: format!("failed to decode stripe refund response: {err}"),
        })?;

        let provider_refund_id = body["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| PaymentError::Transient {
                provider: Provider::Stripe,
                status: Some(status_code),
                message: "stripe refund response missing id".into(),
            })?
            .to_string();
        let raw_status = body["status"].as_str().unwrap_or("succeeded").to_string();
        let status = match raw_status.as_str() {
            "pending" => PaymentStatus::Pending,
            "failed" | "canceled" => PaymentStatus::Failed,
            _ => target_status,
        };

        Ok(GatewayRefundResponse {
            provider: Provider::Stripe,
            provider_refund_id,
            provider_charge_id: provider_charge_id.to_string(),
            amount_minor: amount,
            status,
            raw_status,
        })
    }

    fn verify_webhook(&self, raw_body: &[u8], headers: &WebhookHeaders, now_unix: i64) -> Result<(), PaymentError> {
        if self.config.webhook_secret.is_empty() {
            return Err(PaymentError::InvalidSignature(
                "stripe webhook secret is not configured".into(),
            ));
        }

        let header = headers
            .get("stripe-signature")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .ok_or_else(|| PaymentError::InvalidSignature("missing stripe-signature header".into()))?;

        let mut timestamp: Option<i64> = None;
        let mut signatures: Vec<String> = Vec::new();

        for (k, v) in parse_kv_signature(header) {
            if k == "t" {
                if timestamp.is_some() {
                    return Err(PaymentError::InvalidSignature(
                        "duplicate timestamp in stripe-signature".into(),
                    ));
                }
                let parsed = v
                    .parse::<i64>()
                    .map_err(|_| PaymentError::InvalidSignature("invalid timestamp in stripe-signature".into()))?;
                timestamp = Some(parsed);
            } else if k == "v1" {
                signatures.push(v);
            }
        }

        let ts =
            timestamp.ok_or_else(|| PaymentError::InvalidSignature("missing timestamp in stripe-signature".into()))?;
        if signatures.is_empty() {
            return Err(PaymentError::InvalidSignature(
                "missing v1 signature in stripe-signature".into(),
            ));
        }

        check_replay_window(ts, now_unix, self.config.webhook_tolerance_secs)?;

        let prefix = format!("{ts}.");
        let mut signed = Vec::with_capacity(prefix.len() + raw_body.len());
        signed.extend_from_slice(prefix.as_bytes());
        signed.extend_from_slice(raw_body);

        let expected = hmac_sha256_hex(self.config.webhook_secret.as_bytes(), &signed);
        let mut matched = false;
        for candidate in &signatures {
            matched |= constant_time_eq_hex(&expected, candidate);
        }

        if !matched {
            return Err(PaymentError::InvalidSignature("stripe signature mismatch".into()));
        }

        Ok(())
    }

    fn parse_webhook(&self, raw_body: &[u8]) -> Result<NormalizedWebhookEvent, PaymentError> {
        let payload: Value = serde_json::from_slice(raw_body)
            .map_err(|err| PaymentError::InvalidPayload(format!("invalid stripe webhook json: {err}")))?;

        let event_id = payload["id"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| PaymentError::InvalidPayload("missing stripe event id".into()))?
            .to_string();
        let raw_type = payload["type"]
            .as_str()
            .filter(|s| !s.is_empty())
            .ok_or_else(|| PaymentError::InvalidPayload("missing stripe event type".into()))?
            .to_string();

        let occurred_at = payload["created"]
            .as_i64()
            .and_then(|ts| DateTime::from_timestamp(ts, 0))
            .unwrap_or_else(Utc::now);

        let obj = &payload["data"]["object"];
        let kind = match raw_type.as_str() {
            "payment_intent.succeeded" | "charge.succeeded" => WebhookEventKind::PaymentSucceeded,
            "payment_intent.payment_failed" | "charge.failed" => WebhookEventKind::PaymentFailed,
            "payment_intent.processing" => WebhookEventKind::PaymentPending,
            "charge.refunded" => WebhookEventKind::PaymentRefunded,
            _ => WebhookEventKind::Unknown,
        };

        // failed intents come with amount_received=0 while `amount` holds what was attempted
        let amount_minor = obj["amount_received"]
            .as_i64()
            .filter(|&v| v > 0)
            .or_else(|| obj["amount"].as_i64());

        Ok(NormalizedWebhookEvent {
            event_id,
            provider: Provider::Stripe,
            kind,
            provider_reference: obj["id"].as_str().map(str::to_string),
            merchant_reference: obj["metadata"]["reference"].as_str().map(str::to_string),
            amount_minor,
            currency: obj["currency"].as_str().map(|c| c.to_ascii_uppercase()),
            raw_type,
            occurred_at,
            payload,
        })
    }
}
