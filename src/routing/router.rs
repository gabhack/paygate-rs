use std::sync::Arc;

use serde::Serialize;

use crate::domain::{
    AttemptFailure, ChargeRequest, GatewayChargeResponse, GatewayRefundResponse, PaymentError, Provider, RefundRequest,
};
use crate::gateways::GatewayRegistry;
use crate::routing::circuit_breaker::CircuitBreaker;

#[derive(Debug, Clone, Serialize)]
pub struct RoutingOutcome {
    pub response: GatewayChargeResponse,
    pub attempted_providers: Vec<Provider>,
}

#[derive(Clone)]
pub struct PaymentRouter {
    registry: Arc<GatewayRegistry>,
    breaker: Arc<CircuitBreaker>,
}

impl PaymentRouter {
    pub fn new(registry: GatewayRegistry, breaker: CircuitBreaker) -> Self {
        Self {
            registry: Arc::new(registry),
            breaker: Arc::new(breaker),
        }
    }

    pub fn from_shared(registry: Arc<GatewayRegistry>, breaker: Arc<CircuitBreaker>) -> Self {
        Self { registry, breaker }
    }

    pub fn registry(&self) -> &GatewayRegistry {
        &self.registry
    }

    pub fn breaker(&self) -> &CircuitBreaker {
        &self.breaker
    }

    pub fn candidate_chain(&self, req: &ChargeRequest) -> Result<Vec<Provider>, PaymentError> {
        if let Some(pinned) = req.provider {
            if !pinned.supports(req.currency) {
                return Err(PaymentError::UnsupportedCurrency {
                    provider: pinned,
                    currency: req.currency,
                });
            }
            self.registry.get(pinned)?;

            if !req.should_failover() {
                return Ok(vec![pinned]);
            }

            let mut chain = vec![pinned];
            for &candidate in req.currency.default_chain() {
                if candidate != pinned && candidate.supports(req.currency) && self.registry.get(candidate).is_ok() {
                    chain.push(candidate);
                }
            }
            return Ok(chain);
        }

        let chain: Vec<Provider> = req
            .currency
            .default_chain()
            .iter()
            .copied()
            .filter(|&provider| provider.supports(req.currency) && self.registry.get(provider).is_ok())
            .collect();

        if chain.is_empty() {
            return Err(PaymentError::UnsupportedProvider(format!(
                "no registered provider supports {}",
                req.currency
            )));
        }

        if !req.should_failover() {
            return Ok(vec![chain[0]]);
        }

        Ok(chain)
    }

    pub async fn charge(&self, req: &ChargeRequest, idempotency_key: &str) -> Result<RoutingOutcome, PaymentError> {
        req.validate()?;
        let chain = self.candidate_chain(req)?;

        let mut attempted_providers = Vec::with_capacity(chain.len());
        let mut attempts = Vec::new();

        for &provider in &chain {
            if !self.breaker.allow_request(provider) {
                tracing::warn!(
                    provider = %provider,
                    reference = %req.reference,
                    "skipping provider with open circuit breaker"
                );
                if chain.len() == 1 {
                    return Err(PaymentError::CircuitOpen(provider));
                }
                attempts.push(AttemptFailure {
                    provider,
                    reason: "circuit breaker open".into(),
                    retryable: true,
                });
                continue;
            }

            let adapter = self.registry.get(provider)?;
            attempted_providers.push(provider);

            // scope the key per provider so failover attempts never collide across gateways
            // while retries of the same request stay deterministic
            let provider_key = format!("{idempotency_key}:{provider}");

            match adapter.charge(req, &provider_key).await {
                Ok(response) => {
                    self.breaker.record_success(provider);
                    return Ok(RoutingOutcome {
                        response,
                        attempted_providers,
                    });
                }
                Err(err) => {
                    if err.trips_breaker() {
                        self.breaker.record_failure(provider);
                    }
                    // hard declines and validation errors must stop right away; retrying another
                    // acquirer with the same bad card burns fees and triggers risk flags
                    if !err.is_retryable() {
                        return Err(err);
                    }

                    tracing::warn!(
                        provider = %provider,
                        reference = %req.reference,
                        error = %err,
                        "transient charge failure, evaluating failover"
                    );

                    if chain.len() == 1 {
                        return Err(err);
                    }

                    attempts.push(AttemptFailure {
                        provider,
                        reason: err.to_string(),
                        retryable: true,
                    });
                }
            }
        }

        Err(PaymentError::AllProvidersFailed { attempts })
    }

    // refunds always go straight to the gateway that captured the charge; failing over
    // to another acquirer would fail because it has no record of the transaction
    pub async fn refund(
        &self,
        provider: Provider,
        provider_charge_id: &str,
        req: &RefundRequest,
        original_amount_minor: i64,
    ) -> Result<GatewayRefundResponse, PaymentError> {
        let adapter = self.registry.get(provider)?;
        adapter.refund(provider_charge_id, req, original_amount_minor).await
    }
}
