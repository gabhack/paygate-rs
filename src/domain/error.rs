use serde::{Deserialize, Serialize};
use thiserror::Error;

use crate::domain::types::{Currency, Provider};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct AttemptFailure {
    pub provider: Provider,
    pub reason: String,
    pub retryable: bool,
}

#[derive(Debug, Error)]
pub enum PaymentError {
    #[error("validation error: {0}")]
    Validation(String),

    #[error("invalid payload: {0}")]
    InvalidPayload(String),

    #[error("unknown provider: {0}")]
    UnsupportedProvider(String),

    #[error("{provider} does not support {currency}")]
    UnsupportedCurrency { provider: Provider, currency: Currency },

    // hard declines shouldn't trigger failover or we risk hammering other acquirers
    // with the same bad/stolen card
    #[error("{provider} declined charge ({code}): {message}")]
    HardDecline {
        provider: Provider,
        code: String,
        message: String,
    },

    #[error("{provider} transient failure: {message}")]
    Transient {
        provider: Provider,
        status: Option<u16>,
        message: String,
    },

    #[error("{0} circuit breaker is open")]
    CircuitOpen(Provider),

    #[error("all payment providers failed")]
    AllProvidersFailed { attempts: Vec<AttemptFailure> },

    #[error("invalid webhook signature: {0}")]
    InvalidSignature(String),

    #[error("webhook timestamp outside replay window ({age_secs}s > {max_secs}s)")]
    WebhookExpired { age_secs: i64, max_secs: i64 },

    #[error("idempotency conflict: {0}")]
    IdempotencyConflict(String),

    #[error("not found: {0}")]
    NotFound(String),

    #[error("storage error: {0}")]
    Storage(String),
}

impl PaymentError {
    pub fn is_retryable(&self) -> bool {
        matches!(self, Self::Transient { .. } | Self::CircuitOpen(_))
    }

    pub fn trips_breaker(&self) -> bool {
        matches!(self, Self::Transient { .. })
    }

    pub fn http_status(&self) -> u16 {
        match self {
            Self::Validation(_) => 422,
            Self::InvalidPayload(_) | Self::UnsupportedCurrency { .. } => 400,
            Self::InvalidSignature(_) | Self::WebhookExpired { .. } => 401,
            Self::HardDecline { .. } => 402,
            Self::UnsupportedProvider(_) | Self::NotFound(_) => 404,
            Self::IdempotencyConflict(_) => 409,
            Self::Transient { .. } | Self::AllProvidersFailed { .. } => 502,
            Self::CircuitOpen(_) => 503,
            Self::Storage(_) => 500,
        }
    }

    pub fn error_code(&self) -> &'static str {
        match self {
            Self::Validation(_) => "validation_error",
            Self::InvalidPayload(_) => "invalid_payload",
            Self::UnsupportedProvider(_) => "unsupported_provider",
            Self::UnsupportedCurrency { .. } => "unsupported_currency",
            Self::HardDecline { .. } => "card_declined",
            Self::Transient { .. } => "provider_unavailable",
            Self::CircuitOpen(_) => "circuit_open",
            Self::AllProvidersFailed { .. } => "all_providers_failed",
            Self::InvalidSignature(_) => "invalid_signature",
            Self::WebhookExpired { .. } => "webhook_expired",
            Self::IdempotencyConflict(_) => "idempotency_conflict",
            Self::NotFound(_) => "not_found",
            Self::Storage(_) => "storage_error",
        }
    }
}
