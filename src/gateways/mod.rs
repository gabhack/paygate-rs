pub mod crypto;
pub mod mercadopago;
pub mod stripe;
pub mod wompi;

use std::collections::HashMap;
use std::sync::Arc;

use async_trait::async_trait;

use crate::domain::{
    ChargeRequest, GatewayChargeResponse, GatewayRefundResponse, NormalizedWebhookEvent, PaymentError, Provider,
    RefundRequest, WebhookHeaders,
};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GatewayMode {
    Sandbox,
    Live,
}

impl GatewayMode {
    pub fn from_env_str(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "live" | "production" | "prod" => Self::Live,
            _ => Self::Sandbox,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Self::Sandbox => "sandbox",
            Self::Live => "live",
        }
    }
}

/// Core adapter contract. Mirrors the classic Laravel Manager/Driver pattern,
/// except the compiler actually yells if an adapter forgets a case.
#[async_trait]
pub trait PaymentGateway: Send + Sync {
    fn provider(&self) -> Provider;

    fn mode(&self) -> GatewayMode;

    async fn charge(&self, req: &ChargeRequest, idempotency_key: &str) -> Result<GatewayChargeResponse, PaymentError>;

    async fn refund(
        &self,
        provider_charge_id: &str,
        req: &RefundRequest,
        original_amount_minor: i64,
    ) -> Result<GatewayRefundResponse, PaymentError>;

    /// Verify authenticity against raw request bytes before any json mutation.
    fn verify_webhook(&self, raw_body: &[u8], headers: &WebhookHeaders, now_unix: i64) -> Result<(), PaymentError>;

    /// Map a verified provider payload into our normalized event.
    fn parse_webhook(&self, raw_body: &[u8]) -> Result<NormalizedWebhookEvent, PaymentError>;
}

#[derive(Clone, Default)]
pub struct GatewayRegistry {
    adapters: HashMap<Provider, Arc<dyn PaymentGateway>>,
}

impl GatewayRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn register(&mut self, adapter: Arc<dyn PaymentGateway>) {
        self.adapters.insert(adapter.provider(), adapter);
    }

    pub fn get(&self, provider: Provider) -> Result<Arc<dyn PaymentGateway>, PaymentError> {
        self.adapters
            .get(&provider)
            .cloned()
            .ok_or_else(|| PaymentError::UnsupportedProvider(provider.as_str().to_string()))
    }

    pub fn list(&self) -> Vec<Arc<dyn PaymentGateway>> {
        Provider::ALL
            .iter()
            .filter_map(|p| self.adapters.get(p).cloned())
            .collect()
    }
}
