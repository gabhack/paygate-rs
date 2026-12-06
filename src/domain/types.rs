use std::collections::HashMap;
use std::fmt;
use std::str::FromStr;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::domain::error::PaymentError;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Provider {
    Stripe,
    Wompi,
    MercadoPago,
}

impl Provider {
    pub const ALL: [Provider; 3] = [Provider::Stripe, Provider::Wompi, Provider::MercadoPago];

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Stripe => "stripe",
            Self::Wompi => "wompi",
            Self::MercadoPago => "mercadopago",
        }
    }

    pub fn supported_currencies(&self) -> &'static [Currency] {
        match self {
            Self::Stripe => &[
                Currency::Usd,
                Currency::Eur,
                Currency::Cop,
                Currency::Mxn,
                Currency::Brl,
            ],
            // wompi operates mainly in COP (and USD via card in some accounts, keeping strict COP here)
            Self::Wompi => &[Currency::Cop],
            Self::MercadoPago => &[
                Currency::Cop,
                Currency::Mxn,
                Currency::Ars,
                Currency::Brl,
                Currency::Usd,
            ],
        }
    }

    pub fn supports(&self, currency: Currency) -> bool {
        self.supported_currencies().contains(&currency)
    }
}

impl fmt::Display for Provider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Provider {
    type Err = PaymentError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_lowercase().as_str() {
            "stripe" => Ok(Self::Stripe),
            "wompi" => Ok(Self::Wompi),
            "mercadopago" | "mercado_pago" | "mp" => Ok(Self::MercadoPago),
            other => Err(PaymentError::UnsupportedProvider(other.to_string())),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "UPPERCASE")]
pub enum Currency {
    Usd,
    Eur,
    Cop,
    Mxn,
    Ars,
    Brl,
}

impl Currency {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Usd => "USD",
            Self::Eur => "EUR",
            Self::Cop => "COP",
            Self::Mxn => "MXN",
            Self::Ars => "ARS",
            Self::Brl => "BRL",
        }
    }

    // default fallback order when the caller doesn't pin a specific provider
    pub fn default_chain(&self) -> &'static [Provider] {
        match self {
            Self::Cop => &[Provider::Wompi, Provider::MercadoPago, Provider::Stripe],
            Self::Usd => &[Provider::Stripe, Provider::MercadoPago],
            Self::Eur => &[Provider::Stripe],
            Self::Mxn | Self::Brl => &[Provider::MercadoPago, Provider::Stripe],
            Self::Ars => &[Provider::MercadoPago],
        }
    }
}

impl fmt::Display for Currency {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl FromStr for Currency {
    type Err = PaymentError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s.trim().to_ascii_uppercase().as_str() {
            "USD" => Ok(Self::Usd),
            "EUR" => Ok(Self::Eur),
            "COP" => Ok(Self::Cop),
            "MXN" => Ok(Self::Mxn),
            "ARS" => Ok(Self::Ars),
            "BRL" => Ok(Self::Brl),
            other => Err(PaymentError::Validation(format!("unsupported currency: {other}"))),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PaymentStatus {
    Pending,
    Authorized,
    Captured,
    Failed,
    Refunded,
    PartiallyRefunded,
}

impl PaymentStatus {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Authorized => "authorized",
            Self::Captured => "captured",
            Self::Failed => "failed",
            Self::Refunded => "refunded",
            Self::PartiallyRefunded => "partially_refunded",
        }
    }
}

impl FromStr for PaymentStatus {
    type Err = PaymentError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        match s {
            "pending" => Ok(Self::Pending),
            "authorized" => Ok(Self::Authorized),
            "captured" => Ok(Self::Captured),
            "failed" => Ok(Self::Failed),
            "refunded" => Ok(Self::Refunded),
            "partially_refunded" => Ok(Self::PartiallyRefunded),
            other => Err(PaymentError::Storage(format!("invalid payment status in db: {other}"))),
        }
    }
}

fn default_metadata() -> Value {
    Value::Object(serde_json::Map::new())
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChargeRequest {
    // always store/send money in minor units (cents/centavos), no floats anywhere near money
    pub amount_minor: i64,
    pub currency: Currency,
    pub reference: String,
    pub payment_method_token: String,
    #[serde(default)]
    pub customer_email: Option<String>,
    #[serde(default)]
    pub provider: Option<Provider>,
    #[serde(default)]
    pub allow_failover: Option<bool>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default = "default_metadata")]
    pub metadata: Value,
}

impl ChargeRequest {
    pub fn validate(&self) -> Result<(), PaymentError> {
        if self.amount_minor <= 0 {
            return Err(PaymentError::Validation(
                "amount_minor must be greater than zero".into(),
            ));
        }
        // rough sanity cap so nobody accidentally sends a timestamp as an amount
        if self.amount_minor > 100_000_000_000 {
            return Err(PaymentError::Validation("amount_minor exceeds safety limit".into()));
        }
        if self.reference.trim().is_empty() || self.reference.len() > 128 {
            return Err(PaymentError::Validation(
                "reference is required and must be <= 128 chars".into(),
            ));
        }
        if self.payment_method_token.trim().is_empty() || self.payment_method_token.len() > 255 {
            return Err(PaymentError::Validation("payment_method_token is required".into()));
        }
        if let Some(email) = &self.customer_email
            && (!email.contains('@') || email.len() > 254)
        {
            return Err(PaymentError::Validation("customer_email looks invalid".into()));
        }
        Ok(())
    }

    pub fn should_failover(&self) -> bool {
        match (self.provider, self.allow_failover) {
            (_, Some(explicit)) => explicit,
            // if caller explicitly pinned a gateway, respect it unless they opt into failover
            (Some(_), None) => false,
            (None, None) => true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayChargeResponse {
    pub provider: Provider,
    pub provider_reference: String,
    pub status: PaymentStatus,
    pub amount_minor: i64,
    pub currency: Currency,
    pub raw_status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub message: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ChargeRecord {
    pub id: String,
    pub provider: Provider,
    pub provider_reference: String,
    pub status: PaymentStatus,
    pub amount_minor: i64,
    pub refunded_minor: i64,
    pub currency: Currency,
    pub reference: String,
    pub raw_status: String,
    pub attempted_providers: Vec<Provider>,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefundRequest {
    pub amount_minor: Option<i64>,
    #[serde(default)]
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GatewayRefundResponse {
    pub provider: Provider,
    pub provider_refund_id: String,
    pub provider_charge_id: String,
    pub amount_minor: i64,
    pub status: PaymentStatus,
    pub raw_status: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RefundRecord {
    pub id: String,
    pub charge_id: String,
    pub provider: Provider,
    pub provider_refund_id: String,
    pub amount_minor: i64,
    pub status: PaymentStatus,
    pub reason: Option<String>,
    pub created_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum WebhookEventKind {
    #[serde(rename = "payment.succeeded")]
    PaymentSucceeded,
    #[serde(rename = "payment.failed")]
    PaymentFailed,
    #[serde(rename = "payment.pending")]
    PaymentPending,
    #[serde(rename = "payment.refunded")]
    PaymentRefunded,
    #[serde(rename = "payment.unknown")]
    Unknown,
}

impl WebhookEventKind {
    pub fn as_str(&self) -> &'static str {
        match self {
            Self::PaymentSucceeded => "payment.succeeded",
            Self::PaymentFailed => "payment.failed",
            Self::PaymentPending => "payment.pending",
            Self::PaymentRefunded => "payment.refunded",
            Self::Unknown => "payment.unknown",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NormalizedWebhookEvent {
    pub event_id: String,
    pub provider: Provider,
    pub kind: WebhookEventKind,
    pub provider_reference: Option<String>,
    pub merchant_reference: Option<String>,
    pub amount_minor: Option<i64>,
    pub currency: Option<String>,
    pub raw_type: String,
    pub occurred_at: DateTime<Utc>,
    pub payload: Value,
}

/// Lowercased HTTP headers passed into gateway webhook verifiers.
#[derive(Debug, Clone, Default)]
pub struct WebhookHeaders {
    inner: HashMap<String, String>,
    query_id: Option<String>,
}

impl WebhookHeaders {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, name: impl AsRef<str>, value: impl Into<String>) {
        self.inner.insert(name.as_ref().to_ascii_lowercase(), value.into());
    }

    pub fn with_header(mut self, name: impl AsRef<str>, value: impl Into<String>) -> Self {
        self.insert(name, value);
        self
    }

    pub fn with_query_id(mut self, id: impl Into<String>) -> Self {
        self.query_id = Some(id.into());
        self
    }

    pub fn get(&self, name: &str) -> Option<&str> {
        self.inner.get(&name.to_ascii_lowercase()).map(String::as_str)
    }

    pub fn query_id(&self) -> Option<&str> {
        self.query_id.as_deref()
    }
}
