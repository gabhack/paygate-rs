use std::collections::VecDeque;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use async_trait::async_trait;
use serde_json::json;

use app::domain::{
    ChargeRequest, Currency, GatewayChargeResponse, GatewayRefundResponse, NormalizedWebhookEvent, PaymentError,
    PaymentStatus, Provider, RefundRequest, WebhookHeaders,
};
use app::gateways::{GatewayMode, GatewayRegistry, PaymentGateway};
use app::routing::{BreakerConfig, BreakerState, CircuitBreaker, PaymentRouter};

#[derive(Clone)]
enum ChargeBehavior {
    Succeed,
    Transient { status: Option<u16>, message: &'static str },
    HardDecline { code: &'static str, message: &'static str },
}

#[derive(Clone)]
enum RefundBehavior {
    Succeed,
    Transient(&'static str),
}

struct FakeGateway {
    provider: Provider,
    charge_queue: Mutex<VecDeque<ChargeBehavior>>,
    default_charge: ChargeBehavior,
    refund_behavior: Mutex<RefundBehavior>,
    charge_calls: AtomicUsize,
    refund_calls: AtomicUsize,
    seen_idempotency_keys: Mutex<Vec<String>>,
    seen_refund_charge_ids: Mutex<Vec<String>>,
}

impl FakeGateway {
    fn succeeding(provider: Provider) -> Arc<Self> {
        Arc::new(Self {
            provider,
            charge_queue: Mutex::new(VecDeque::new()),
            default_charge: ChargeBehavior::Succeed,
            refund_behavior: Mutex::new(RefundBehavior::Succeed),
            charge_calls: AtomicUsize::new(0),
            refund_calls: AtomicUsize::new(0),
            seen_idempotency_keys: Mutex::new(Vec::new()),
            seen_refund_charge_ids: Mutex::new(Vec::new()),
        })
    }

    fn with_default_charge(provider: Provider, default_charge: ChargeBehavior) -> Arc<Self> {
        Arc::new(Self {
            provider,
            charge_queue: Mutex::new(VecDeque::new()),
            default_charge,
            refund_behavior: Mutex::new(RefundBehavior::Succeed),
            charge_calls: AtomicUsize::new(0),
            refund_calls: AtomicUsize::new(0),
            seen_idempotency_keys: Mutex::new(Vec::new()),
            seen_refund_charge_ids: Mutex::new(Vec::new()),
        })
    }

    fn enqueue_charge(&self, behavior: ChargeBehavior) {
        self.charge_queue.lock().unwrap().push_back(behavior);
    }

    fn set_refund_behavior(&self, behavior: RefundBehavior) {
        *self.refund_behavior.lock().unwrap() = behavior;
    }

    fn charge_calls(&self) -> usize {
        self.charge_calls.load(Ordering::SeqCst)
    }

    fn refund_calls(&self) -> usize {
        self.refund_calls.load(Ordering::SeqCst)
    }

    fn seen_idempotency_keys(&self) -> Vec<String> {
        self.seen_idempotency_keys.lock().unwrap().clone()
    }

    fn seen_refund_charge_ids(&self) -> Vec<String> {
        self.seen_refund_charge_ids.lock().unwrap().clone()
    }
}

#[async_trait]
impl PaymentGateway for FakeGateway {
    fn provider(&self) -> Provider {
        self.provider
    }

    fn mode(&self) -> GatewayMode {
        GatewayMode::Sandbox
    }

    async fn charge(&self, req: &ChargeRequest, idempotency_key: &str) -> Result<GatewayChargeResponse, PaymentError> {
        let call = self.charge_calls.fetch_add(1, Ordering::SeqCst) + 1;
        self.seen_idempotency_keys
            .lock()
            .unwrap()
            .push(idempotency_key.to_string());

        let behavior = self
            .charge_queue
            .lock()
            .unwrap()
            .pop_front()
            .unwrap_or_else(|| self.default_charge.clone());

        match behavior {
            ChargeBehavior::Succeed => Ok(GatewayChargeResponse {
                provider: self.provider,
                provider_reference: format!("{}_ch_{call}", self.provider),
                status: PaymentStatus::Captured,
                amount_minor: req.amount_minor,
                currency: req.currency,
                raw_status: "approved".into(),
                message: None,
            }),
            ChargeBehavior::Transient { status, message } => Err(PaymentError::Transient {
                provider: self.provider,
                status,
                message: message.into(),
            }),
            ChargeBehavior::HardDecline { code, message } => Err(PaymentError::HardDecline {
                provider: self.provider,
                code: code.into(),
                message: message.into(),
            }),
        }
    }

    async fn refund(
        &self,
        provider_charge_id: &str,
        req: &RefundRequest,
        original_amount_minor: i64,
    ) -> Result<GatewayRefundResponse, PaymentError> {
        let call = self.refund_calls.fetch_add(1, Ordering::SeqCst) + 1;
        self.seen_refund_charge_ids
            .lock()
            .unwrap()
            .push(provider_charge_id.to_string());

        let behavior = self.refund_behavior.lock().unwrap().clone();
        match behavior {
            RefundBehavior::Succeed => {
                let amount_minor = req.amount_minor.unwrap_or(original_amount_minor);
                let status = if amount_minor < original_amount_minor {
                    PaymentStatus::PartiallyRefunded
                } else {
                    PaymentStatus::Refunded
                };
                Ok(GatewayRefundResponse {
                    provider: self.provider,
                    provider_refund_id: format!("{}_re_{call}", self.provider),
                    provider_charge_id: provider_charge_id.to_string(),
                    amount_minor,
                    status,
                    raw_status: "refunded".into(),
                })
            }
            RefundBehavior::Transient(message) => Err(PaymentError::Transient {
                provider: self.provider,
                status: Some(503),
                message: message.into(),
            }),
        }
    }

    fn verify_webhook(&self, _raw_body: &[u8], _headers: &WebhookHeaders, _now_unix: i64) -> Result<(), PaymentError> {
        Ok(())
    }

    fn parse_webhook(&self, _raw_body: &[u8]) -> Result<NormalizedWebhookEvent, PaymentError> {
        Err(PaymentError::InvalidPayload("unused in router tests".into()))
    }
}

fn sample_request(currency: Currency) -> ChargeRequest {
    ChargeRequest {
        amount_minor: 50_000,
        currency,
        reference: "ord-test-001".into(),
        payment_method_token: "tok_test_visa_4242".into(),
        customer_email: Some("buyer@example.com".into()),
        provider: None,
        allow_failover: None,
        description: Some("test order".into()),
        metadata: json!({}),
    }
}

fn build_registry(gateways: &[Arc<FakeGateway>]) -> GatewayRegistry {
    let mut registry = GatewayRegistry::new();
    for gw in gateways {
        registry.register(Arc::clone(gw) as Arc<dyn PaymentGateway>);
    }
    registry
}

#[test]
fn default_chains_match_currency_priority() {
    let stripe = FakeGateway::succeeding(Provider::Stripe);
    let wompi = FakeGateway::succeeding(Provider::Wompi);
    let mp = FakeGateway::succeeding(Provider::MercadoPago);

    let router = PaymentRouter::new(
        build_registry(&[stripe, wompi, mp]),
        CircuitBreaker::new(BreakerConfig::default()),
    );

    let cop_chain = router.candidate_chain(&sample_request(Currency::Cop)).unwrap();
    assert_eq!(
        cop_chain,
        vec![Provider::Wompi, Provider::MercadoPago, Provider::Stripe]
    );

    let usd_chain = router.candidate_chain(&sample_request(Currency::Usd)).unwrap();
    assert_eq!(usd_chain, vec![Provider::Stripe, Provider::MercadoPago]);
}

#[test]
fn candidate_chain_filters_unregistered_adapters() {
    let stripe = FakeGateway::succeeding(Provider::Stripe);
    let wompi = FakeGateway::succeeding(Provider::Wompi);
    let router = PaymentRouter::new(
        build_registry(&[stripe, wompi]),
        CircuitBreaker::new(BreakerConfig::default()),
    );

    let cop_chain = router.candidate_chain(&sample_request(Currency::Cop)).unwrap();
    assert_eq!(cop_chain, vec![Provider::Wompi, Provider::Stripe]);
}

#[tokio::test]
async fn transient_failure_on_wompi_fails_over_to_mercadopago() {
    let wompi = FakeGateway::with_default_charge(
        Provider::Wompi,
        ChargeBehavior::Transient {
            status: Some(502),
            message: "upstream bad gateway",
        },
    );
    let mp = FakeGateway::succeeding(Provider::MercadoPago);
    let stripe = FakeGateway::succeeding(Provider::Stripe);

    let router = PaymentRouter::new(
        build_registry(&[Arc::clone(&wompi), Arc::clone(&mp), Arc::clone(&stripe)]),
        CircuitBreaker::new(BreakerConfig::default()),
    );

    let outcome = router.charge(&sample_request(Currency::Cop), "idem-42").await.unwrap();

    assert_eq!(outcome.response.provider, Provider::MercadoPago);
    assert_eq!(
        outcome.attempted_providers,
        vec![Provider::Wompi, Provider::MercadoPago]
    );
    assert_eq!(wompi.charge_calls(), 1);
    assert_eq!(mp.charge_calls(), 1);
    assert_eq!(stripe.charge_calls(), 0);
    assert_eq!(wompi.seen_idempotency_keys(), vec!["idem-42:wompi"]);
    assert_eq!(mp.seen_idempotency_keys(), vec!["idem-42:mercadopago"]);
    assert_eq!(router.breaker().snapshot(Provider::Wompi).consecutive_failures, 1);
    assert_eq!(router.breaker().snapshot(Provider::MercadoPago).consecutive_failures, 0);
}

#[tokio::test]
async fn hard_decline_stops_immediately_without_failover_or_tripping_breaker() {
    let wompi = FakeGateway::with_default_charge(
        Provider::Wompi,
        ChargeBehavior::HardDecline {
            code: "card_declined",
            message: "insufficient funds",
        },
    );
    let mp = FakeGateway::succeeding(Provider::MercadoPago);
    let stripe = FakeGateway::succeeding(Provider::Stripe);

    let router = PaymentRouter::new(
        build_registry(&[Arc::clone(&wompi), Arc::clone(&mp), Arc::clone(&stripe)]),
        CircuitBreaker::new(BreakerConfig {
            failure_threshold: 1,
            cooldown: Duration::from_secs(30),
        }),
    );

    let err = router
        .charge(&sample_request(Currency::Cop), "idem-decline")
        .await
        .unwrap_err();

    match err {
        PaymentError::HardDecline { provider, code, .. } => {
            assert_eq!(provider, Provider::Wompi);
            assert_eq!(code, "card_declined");
        }
        other => panic!("expected HardDecline, got {other:?}"),
    }

    assert_eq!(wompi.charge_calls(), 1);
    assert_eq!(mp.charge_calls(), 0);
    assert_eq!(stripe.charge_calls(), 0);

    let snap = router.breaker().snapshot(Provider::Wompi);
    assert_eq!(snap.state, BreakerState::Closed);
    assert_eq!(snap.consecutive_failures, 0);
}

#[tokio::test]
async fn pinned_provider_respects_failover_flag() {
    let wompi = FakeGateway::with_default_charge(
        Provider::Wompi,
        ChargeBehavior::Transient {
            status: None,
            message: "request timed out",
        },
    );
    let mp = FakeGateway::succeeding(Provider::MercadoPago);
    let stripe = FakeGateway::succeeding(Provider::Stripe);

    let router = PaymentRouter::new(
        build_registry(&[Arc::clone(&wompi), Arc::clone(&mp), Arc::clone(&stripe)]),
        CircuitBreaker::new(BreakerConfig {
            failure_threshold: 5,
            cooldown: Duration::from_secs(30),
        }),
    );

    // default for pinned provider is no failover
    let mut pinned = sample_request(Currency::Cop);
    pinned.provider = Some(Provider::Wompi);
    let err = router.charge(&pinned, "idem-pin-1").await.unwrap_err();
    assert!(matches!(
        err,
        PaymentError::Transient {
            provider: Provider::Wompi,
            ..
        }
    ));
    assert_eq!(wompi.charge_calls(), 1);
    assert_eq!(mp.charge_calls(), 0);

    // explicit opt-in allows falling back after the pinned gateway fails
    pinned.allow_failover = Some(true);
    let outcome = router.charge(&pinned, "idem-pin-2").await.unwrap();
    assert_eq!(outcome.response.provider, Provider::MercadoPago);
    assert_eq!(
        outcome.attempted_providers,
        vec![Provider::Wompi, Provider::MercadoPago]
    );
    assert_eq!(wompi.charge_calls(), 2);
    assert_eq!(mp.charge_calls(), 1);

    // explicit opt-out on unpinned request also stays on the primary only
    let mut unpinned_no_failover = sample_request(Currency::Cop);
    unpinned_no_failover.allow_failover = Some(false);
    let err = router.charge(&unpinned_no_failover, "idem-nopin").await.unwrap_err();
    assert!(matches!(
        err,
        PaymentError::Transient {
            provider: Provider::Wompi,
            ..
        }
    ));
    assert_eq!(mp.charge_calls(), 1);
}

#[tokio::test]
async fn pinned_provider_with_unsupported_currency_fails_fast() {
    let wompi = FakeGateway::succeeding(Provider::Wompi);
    let stripe = FakeGateway::succeeding(Provider::Stripe);

    let router = PaymentRouter::new(
        build_registry(&[Arc::clone(&wompi), Arc::clone(&stripe)]),
        CircuitBreaker::new(BreakerConfig::default()),
    );

    let mut req = sample_request(Currency::Usd);
    req.provider = Some(Provider::Wompi);

    let err = router.charge(&req, "idem-bad-cur").await.unwrap_err();
    assert!(matches!(
        err,
        PaymentError::UnsupportedCurrency {
            provider: Provider::Wompi,
            currency: Currency::Usd,
        }
    ));
    assert_eq!(wompi.charge_calls(), 0);
    assert_eq!(stripe.charge_calls(), 0);
}

#[test]
fn circuit_breaker_state_transitions_and_serialization() {
    assert_eq!(serde_json::to_string(&BreakerState::Closed).unwrap(), "\"closed\"");
    assert_eq!(serde_json::to_string(&BreakerState::Open).unwrap(), "\"open\"");
    assert_eq!(serde_json::to_string(&BreakerState::HalfOpen).unwrap(), "\"half_open\"");

    let breaker = CircuitBreaker::new(BreakerConfig {
        failure_threshold: 2,
        cooldown: Duration::from_secs(10),
    });
    let t0 = Instant::now();

    assert!(breaker.allow_request_at(Provider::Wompi, t0));
    breaker.record_failure_at(Provider::Wompi, t0);
    assert_eq!(breaker.snapshot_at(Provider::Wompi, t0).state, BreakerState::Closed);

    // second failure hits threshold and opens the breaker
    breaker.record_failure_at(Provider::Wompi, t0 + Duration::from_secs(1));
    let open_snap = breaker.snapshot_at(Provider::Wompi, t0 + Duration::from_secs(1));
    assert_eq!(open_snap.state, BreakerState::Open);
    assert_eq!(open_snap.consecutive_failures, 2);
    assert_eq!(open_snap.retry_after_secs, Some(10));
    assert!(!breaker.allow_request_at(Provider::Wompi, t0 + Duration::from_secs(5)));

    // once cooldown elapses, probe transitions open -> half_open
    let after_cooldown = t0 + Duration::from_secs(11);
    assert!(breaker.allow_request_at(Provider::Wompi, after_cooldown));
    assert_eq!(
        breaker.snapshot_at(Provider::Wompi, after_cooldown).state,
        BreakerState::HalfOpen
    );

    // failed probe immediately re-opens for another cooldown window
    breaker.record_failure_at(Provider::Wompi, after_cooldown);
    let reopened = breaker.snapshot_at(Provider::Wompi, after_cooldown);
    assert_eq!(reopened.state, BreakerState::Open);
    assert_eq!(reopened.consecutive_failures, 3);
    assert_eq!(reopened.retry_after_secs, Some(10));
    assert!(!breaker.allow_request_at(Provider::Wompi, after_cooldown + Duration::from_secs(9)));

    // successful probe after second cooldown closes and clears failure count
    let second_probe = after_cooldown + Duration::from_secs(10);
    assert!(breaker.allow_request_at(Provider::Wompi, second_probe));
    breaker.record_success(Provider::Wompi);
    let closed = breaker.snapshot_at(Provider::Wompi, second_probe);
    assert_eq!(closed.state, BreakerState::Closed);
    assert_eq!(closed.consecutive_failures, 0);
    assert_eq!(closed.retry_after_secs, None);

    // manual reset clears open state immediately
    breaker.record_failure_at(Provider::Stripe, second_probe);
    breaker.record_failure_at(Provider::Stripe, second_probe);
    assert_eq!(
        breaker.snapshot_at(Provider::Stripe, second_probe).state,
        BreakerState::Open
    );
    breaker.reset(Provider::Stripe);
    assert_eq!(
        breaker.snapshot_at(Provider::Stripe, second_probe).state,
        BreakerState::Closed
    );

    let all = breaker.all_snapshots();
    assert_eq!(all.len(), Provider::ALL.len());
    assert_eq!(
        all.iter().map(|s| s.provider).collect::<Vec<_>>(),
        Provider::ALL.to_vec()
    );
}

#[tokio::test]
async fn router_skips_open_provider_then_recovers_after_cooldown() {
    let wompi = FakeGateway::succeeding(Provider::Wompi);
    wompi.enqueue_charge(ChargeBehavior::Transient {
        status: Some(502),
        message: "bad gateway 1",
    });
    wompi.enqueue_charge(ChargeBehavior::Transient {
        status: Some(502),
        message: "bad gateway 2",
    });
    // third actual call (first half-open probe) fails to re-open the breaker
    wompi.enqueue_charge(ChargeBehavior::Transient {
        status: Some(504),
        message: "probe timeout",
    });
    // fourth actual call falls back to default Succeed and closes the breaker

    let mp = FakeGateway::succeeding(Provider::MercadoPago);
    let router = PaymentRouter::new(
        build_registry(&[Arc::clone(&wompi), Arc::clone(&mp)]),
        CircuitBreaker::new(BreakerConfig {
            failure_threshold: 2,
            cooldown: Duration::from_millis(30),
        }),
    );

    let req = sample_request(Currency::Cop);

    // two transient failures trip wompi's breaker while mercadopago catches both charges
    let o1 = router.charge(&req, "idem-cb-1").await.unwrap();
    assert_eq!(o1.attempted_providers, vec![Provider::Wompi, Provider::MercadoPago]);
    let o2 = router.charge(&req, "idem-cb-2").await.unwrap();
    assert_eq!(o2.attempted_providers, vec![Provider::Wompi, Provider::MercadoPago]);
    assert_eq!(wompi.charge_calls(), 2);
    assert_eq!(router.breaker().snapshot(Provider::Wompi).state, BreakerState::Open);

    // while open, wompi is skipped without making a network call
    let o3 = router.charge(&req, "idem-cb-3").await.unwrap();
    assert_eq!(o3.response.provider, Provider::MercadoPago);
    assert_eq!(o3.attempted_providers, vec![Provider::MercadoPago]);
    assert_eq!(wompi.charge_calls(), 2);

    // a pinned call to the open provider gets CircuitOpen directly
    let mut pinned = sample_request(Currency::Cop);
    pinned.provider = Some(Provider::Wompi);
    let pinned_err = router.charge(&pinned, "idem-cb-pin").await.unwrap_err();
    assert!(matches!(pinned_err, PaymentError::CircuitOpen(Provider::Wompi)));
    assert_eq!(wompi.charge_calls(), 2);

    // wait for cooldown -> half-open probe runs and fails -> breaker re-opens
    tokio::time::sleep(Duration::from_millis(40)).await;
    let o4 = router.charge(&req, "idem-cb-4").await.unwrap();
    assert_eq!(o4.attempted_providers, vec![Provider::Wompi, Provider::MercadoPago]);
    assert_eq!(wompi.charge_calls(), 3);
    assert_eq!(router.breaker().snapshot(Provider::Wompi).state, BreakerState::Open);

    // wait for second cooldown -> half-open probe succeeds -> breaker closes
    tokio::time::sleep(Duration::from_millis(40)).await;
    let o5 = router.charge(&req, "idem-cb-5").await.unwrap();
    assert_eq!(o5.response.provider, Provider::Wompi);
    assert_eq!(o5.attempted_providers, vec![Provider::Wompi]);
    assert_eq!(wompi.charge_calls(), 4);
    assert_eq!(router.breaker().snapshot(Provider::Wompi).state, BreakerState::Closed);
}

#[tokio::test]
async fn all_providers_failing_transiently_returns_every_attempt() {
    let wompi = FakeGateway::with_default_charge(
        Provider::Wompi,
        ChargeBehavior::Transient {
            status: Some(502),
            message: "wompi down",
        },
    );
    let mp = FakeGateway::with_default_charge(
        Provider::MercadoPago,
        ChargeBehavior::Transient {
            status: Some(503),
            message: "mp overloaded",
        },
    );
    let stripe = FakeGateway::with_default_charge(
        Provider::Stripe,
        ChargeBehavior::Transient {
            status: None,
            message: "stripe timeout",
        },
    );

    let router = PaymentRouter::from_shared(
        Arc::new(build_registry(&[
            Arc::clone(&wompi),
            Arc::clone(&mp),
            Arc::clone(&stripe),
        ])),
        Arc::new(CircuitBreaker::new(BreakerConfig {
            failure_threshold: 2,
            cooldown: Duration::from_secs(30),
        })),
    );

    let err = router
        .charge(&sample_request(Currency::Cop), "idem-all-fail")
        .await
        .unwrap_err();

    match err {
        PaymentError::AllProvidersFailed { attempts } => {
            assert_eq!(attempts.len(), 3);
            assert_eq!(
                attempts.iter().map(|a| a.provider).collect::<Vec<_>>(),
                vec![Provider::Wompi, Provider::MercadoPago, Provider::Stripe]
            );
            assert!(attempts.iter().all(|a| a.retryable));
            assert!(attempts[0].reason.contains("wompi down"));
            assert!(attempts[1].reason.contains("mp overloaded"));
            assert!(attempts[2].reason.contains("stripe timeout"));
        }
        other => panic!("expected AllProvidersFailed, got {other:?}"),
    }

    // open wompi explicitly and confirm the skipped reason is still captured in attempts
    router.breaker().record_failure(Provider::Wompi);
    let err = router
        .charge(&sample_request(Currency::Cop), "idem-all-fail-2")
        .await
        .unwrap_err();

    match err {
        PaymentError::AllProvidersFailed { attempts } => {
            assert_eq!(attempts.len(), 3);
            assert_eq!(attempts[0].provider, Provider::Wompi);
            assert_eq!(attempts[0].reason, "circuit breaker open");
            assert_eq!(wompi.charge_calls(), 1);
        }
        other => panic!("expected AllProvidersFailed, got {other:?}"),
    }
}

#[tokio::test]
async fn refund_always_targets_original_provider_without_failover() {
    let wompi = FakeGateway::succeeding(Provider::Wompi);
    let mp = FakeGateway::succeeding(Provider::MercadoPago);
    let stripe = FakeGateway::succeeding(Provider::Stripe);

    let router = PaymentRouter::new(
        build_registry(&[Arc::clone(&wompi), Arc::clone(&mp), Arc::clone(&stripe)]),
        CircuitBreaker::new(BreakerConfig::default()),
    );

    let req = RefundRequest {
        amount_minor: Some(20_000),
        reason: Some("customer requested partial refund".into()),
    };

    let resp = router
        .refund(Provider::MercadoPago, "mp_ch_99", &req, 50_000)
        .await
        .unwrap();
    assert_eq!(resp.provider, Provider::MercadoPago);
    assert_eq!(resp.provider_charge_id, "mp_ch_99");
    assert_eq!(resp.amount_minor, 20_000);
    assert_eq!(resp.status, PaymentStatus::PartiallyRefunded);
    assert_eq!(mp.seen_refund_charge_ids(), vec!["mp_ch_99"]);
    assert_eq!(wompi.refund_calls(), 0);
    assert_eq!(stripe.refund_calls(), 0);

    // even on a transient gateway error, refund must never hit another provider
    mp.set_refund_behavior(RefundBehavior::Transient("mp refund endpoint down"));
    let err = router
        .refund(Provider::MercadoPago, "mp_ch_100", &req, 50_000)
        .await
        .unwrap_err();
    assert!(matches!(
        err,
        PaymentError::Transient {
            provider: Provider::MercadoPago,
            ..
        }
    ));
    assert_eq!(mp.refund_calls(), 2);
    assert_eq!(wompi.refund_calls(), 0);
    assert_eq!(stripe.refund_calls(), 0);
}
