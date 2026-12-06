use app::domain::{
    ChargeRequest, Currency, PaymentError, PaymentStatus, Provider, RefundRequest, WebhookEventKind, WebhookHeaders,
};
use app::gateways::crypto::{
    check_replay_window, constant_time_eq_hex, hmac_sha256_hex, parse_kv_signature, sha256_hex, sign_forwarded_webhook,
};
use app::gateways::mercadopago::{MercadoPagoAdapter, MercadoPagoConfig};
use app::gateways::stripe::{StripeAdapter, StripeConfig};
use app::gateways::wompi::{WompiAdapter, WompiConfig};
use app::gateways::{GatewayMode, PaymentGateway};
use serde_json::{Value, json};

const NOW: i64 = 1_750_000_000;

fn stripe_sandbox() -> StripeAdapter {
    StripeAdapter::new(StripeConfig {
        mode: GatewayMode::Sandbox,
        secret_key: "sk_test_fake".into(),
        webhook_secret: "whsec_test_stripe_123".into(),
        api_base: "https://api.stripe.test".into(),
        webhook_tolerance_secs: 300,
    })
}

fn wompi_sandbox() -> WompiAdapter {
    WompiAdapter::new(WompiConfig {
        mode: GatewayMode::Sandbox,
        private_key: "prv_test_fake".into(),
        events_secret: "test_events_secret_456".into(),
        api_base: "https://sandbox.wompi.test/v1".into(),
        webhook_tolerance_secs: 300,
    })
}

fn mp_sandbox() -> MercadoPagoAdapter {
    MercadoPagoAdapter::new(MercadoPagoConfig {
        mode: GatewayMode::Sandbox,
        access_token: "mp_test_token".into(),
        webhook_secret: "mp_whsec_test_789".into(),
        api_base: "https://api.mercadopago.test".into(),
        webhook_tolerance_secs: 300,
    })
}

fn sample_charge(currency: Currency, token: &str) -> ChargeRequest {
    ChargeRequest {
        amount_minor: 50_000,
        currency,
        reference: "ord-1001".into(),
        payment_method_token: token.into(),
        customer_email: Some("buyer@example.test".into()),
        provider: None,
        allow_failover: None,
        description: Some("test order".into()),
        metadata: Value::Object(Default::default()),
    }
}

fn sign_stripe(secret: &str, ts: i64, body: &[u8]) -> String {
    let mut payload = format!("{ts}.").into_bytes();
    payload.extend_from_slice(body);
    hmac_sha256_hex(secret.as_bytes(), &payload)
}

fn wompi_event_payload(id: &str, status: &str, amount: i64, ts: i64, checksum: &str) -> Vec<u8> {
    serde_json::to_vec(&json!({
        "event": "transaction.updated",
        "timestamp": ts,
        "data": {
            "transaction": {
                "id": id,
                "status": status,
                "reference": "ord-cop-42",
                "amount_in_cents": amount,
                "currency": "COP"
            }
        },
        "signature": {
            "properties": [
                "transaction.id",
                "transaction.status",
                "transaction.amount_in_cents"
            ],
            "checksum": checksum
        }
    }))
    .unwrap()
}

// --- crypto helpers ---

#[test]
fn forwarded_webhook_signature_matches_expected_format() {
    let body = br#"{"event_id":"evt_1","kind":"payment.succeeded"}"#;
    let header = sign_forwarded_webhook("whsec_test_fwd", NOW, body);

    let pairs = parse_kv_signature(&header);
    assert_eq!(pairs.len(), 2);
    assert_eq!(pairs[0], ("t".into(), NOW.to_string()));
    assert_eq!(pairs[1].0, "v1");
    assert_eq!(pairs[1].1.len(), 64);

    let expected = sign_stripe("whsec_test_fwd", NOW, body);
    assert!(constant_time_eq_hex(&expected, &pairs[1].1));
    assert!(constant_time_eq_hex(&expected, &pairs[1].1.to_ascii_uppercase()));
    assert!(!constant_time_eq_hex(&expected, "not-valid-hex"));
    assert!(!constant_time_eq_hex(&expected, "abcd"));
}

#[test]
fn replay_window_handles_bounds_and_overflow() {
    assert!(check_replay_window(NOW - 300, NOW, 300).is_ok());
    assert!(check_replay_window(NOW + 300, NOW, 300).is_ok());
    assert!(matches!(
        check_replay_window(NOW - 301, NOW, 300),
        Err(PaymentError::WebhookExpired {
            age_secs: 301,
            max_secs: 300
        })
    ));
    assert!(matches!(
        check_replay_window(i64::MIN, NOW, 300),
        Err(PaymentError::WebhookExpired { .. })
    ));
}

// --- stripe webhooks ---

#[test]
fn stripe_webhook_accepts_valid_and_rotated_dual_v1() {
    let adapter = stripe_sandbox();
    let body = br#"{"id":"evt_1","type":"payment_intent.succeeded","created":1750000000}"#;
    let good = sign_stripe("whsec_test_stripe_123", NOW, body);
    let old = sign_stripe("whsec_test_old_secret", NOW, body);

    let headers = WebhookHeaders::new().with_header("Stripe-Signature", format!("t={NOW},v1={good}"));
    assert!(adapter.verify_webhook(body, &headers, NOW).is_ok());

    let rotated = WebhookHeaders::new().with_header("stripe-signature", format!("t={NOW},v1={old},v1={good}"));
    assert!(adapter.verify_webhook(body, &rotated, NOW).is_ok());
}

#[test]
fn stripe_webhook_rejects_tampered_expired_missing_and_duplicate_ts() {
    let adapter = stripe_sandbox();
    let body = br#"{"id":"evt_1","amount":5000}"#;
    let sig = sign_stripe("whsec_test_stripe_123", NOW, body);

    let tampered = WebhookHeaders::new().with_header("stripe-signature", format!("t={NOW},v1={sig}"));
    assert!(matches!(
        adapter.verify_webhook(br#"{"id":"evt_1","amount":9999}"#, &tampered, NOW),
        Err(PaymentError::InvalidSignature(_))
    ));

    let old_ts = NOW - 600;
    let old_sig = sign_stripe("whsec_test_stripe_123", old_ts, body);
    let expired = WebhookHeaders::new().with_header("stripe-signature", format!("t={old_ts},v1={old_sig}"));
    assert!(matches!(
        adapter.verify_webhook(body, &expired, NOW),
        Err(PaymentError::WebhookExpired { .. })
    ));

    assert!(matches!(
        adapter.verify_webhook(body, &WebhookHeaders::new(), NOW),
        Err(PaymentError::InvalidSignature(_))
    ));

    let dup_ts = WebhookHeaders::new().with_header("stripe-signature", format!("t={NOW},t={NOW},v1={sig}"));
    assert!(matches!(
        adapter.verify_webhook(body, &dup_ts, NOW),
        Err(PaymentError::InvalidSignature(_))
    ));
}

#[test]
fn stripe_webhook_parses_event_variants() {
    let adapter = stripe_sandbox();

    let ok_body = serde_json::to_vec(&json!({
        "id": "evt_ok_1",
        "type": "payment_intent.succeeded",
        "created": NOW,
        "data": {
            "object": {
                "id": "pi_abc123",
                "amount": 5000,
                "amount_received": 5000,
                "currency": "usd",
                "metadata": { "reference": "ord-99" }
            }
        }
    }))
    .unwrap();
    let evt = adapter.parse_webhook(&ok_body).unwrap();
    assert_eq!(evt.event_id, "evt_ok_1");
    assert_eq!(evt.provider, Provider::Stripe);
    assert_eq!(evt.kind, WebhookEventKind::PaymentSucceeded);
    assert_eq!(evt.provider_reference.as_deref(), Some("pi_abc123"));
    assert_eq!(evt.merchant_reference.as_deref(), Some("ord-99"));
    assert_eq!(evt.amount_minor, Some(5000));
    assert_eq!(evt.currency.as_deref(), Some("USD"));
    assert_eq!(evt.occurred_at.timestamp(), NOW);

    let failed_body = serde_json::to_vec(&json!({
        "id": "evt_fail_1",
        "type": "payment_intent.payment_failed",
        "created": NOW,
        "data": { "object": { "id": "pi_fail", "amount": 7500, "amount_received": 0, "currency": "eur" } }
    }))
    .unwrap();
    let failed = adapter.parse_webhook(&failed_body).unwrap();
    assert_eq!(failed.kind, WebhookEventKind::PaymentFailed);
    assert_eq!(failed.amount_minor, Some(7500));

    let pending_body =
        br#"{"id":"evt_p","type":"payment_intent.processing","created":1750000000,"data":{"object":{"id":"pi_p"}}}"#;
    assert_eq!(
        adapter.parse_webhook(pending_body).unwrap().kind,
        WebhookEventKind::PaymentPending
    );

    let refund_body =
        br#"{"id":"evt_r","type":"charge.refunded","created":1750000000,"data":{"object":{"id":"ch_r"}}}"#;
    assert_eq!(
        adapter.parse_webhook(refund_body).unwrap().kind,
        WebhookEventKind::PaymentRefunded
    );

    let unknown_body =
        br#"{"id":"evt_u","type":"customer.created","created":1750000000,"data":{"object":{"id":"cus_1"}}}"#;
    assert_eq!(
        adapter.parse_webhook(unknown_body).unwrap().kind,
        WebhookEventKind::Unknown
    );
}

// --- wompi webhooks ---

#[test]
fn wompi_webhook_verifies_header_and_body_checksum() {
    let adapter = wompi_sandbox();
    let checksum = sha256_hex(format!("tx-100APPROVED15000000{NOW}test_events_secret_456").as_bytes());
    let body = wompi_event_payload("tx-100", "APPROVED", 15_000_000, NOW, &checksum);

    // body fallback when header is absent
    assert!(adapter.verify_webhook(&body, &WebhookHeaders::new(), NOW).is_ok());

    // uppercase header checksum should also pass
    let headers = WebhookHeaders::new().with_header("x-event-checksum", checksum.to_ascii_uppercase());
    assert!(adapter.verify_webhook(&body, &headers, NOW).is_ok());

    // if header is sent with a bad value, do not fall back to a valid body checksum
    let bad_header = WebhookHeaders::new().with_header("x-event-checksum", "0".repeat(64));
    assert!(matches!(
        adapter.verify_webhook(&body, &bad_header, NOW),
        Err(PaymentError::InvalidSignature(_))
    ));
}

#[test]
fn wompi_webhook_rejects_tampered_amount_missing_property_and_expired() {
    let adapter = wompi_sandbox();
    let checksum = sha256_hex(format!("tx-100APPROVED15000000{NOW}test_events_secret_456").as_bytes());

    let tampered = wompi_event_payload("tx-100", "APPROVED", 100, NOW, &checksum);
    assert!(matches!(
        adapter.verify_webhook(&tampered, &WebhookHeaders::new(), NOW),
        Err(PaymentError::InvalidSignature(_))
    ));

    let missing_prop = serde_json::to_vec(&json!({
        "event": "transaction.updated",
        "timestamp": NOW,
        "data": { "transaction": { "id": "tx-100" } },
        "signature": {
            "properties": ["transaction.id", "transaction.does_not_exist"],
            "checksum": checksum
        }
    }))
    .unwrap();
    assert!(matches!(
        adapter.verify_webhook(&missing_prop, &WebhookHeaders::new(), NOW),
        Err(PaymentError::InvalidSignature(_))
    ));

    let old_ts = NOW - 400;
    let old_checksum = sha256_hex(format!("tx-100APPROVED15000000{old_ts}test_events_secret_456").as_bytes());
    let expired = wompi_event_payload("tx-100", "APPROVED", 15_000_000, old_ts, &old_checksum);
    assert!(matches!(
        adapter.verify_webhook(&expired, &WebhookHeaders::new(), NOW),
        Err(PaymentError::WebhookExpired { .. })
    ));
}

#[test]
fn wompi_webhook_parses_and_builds_stable_event_id() {
    let adapter = wompi_sandbox();
    let body = wompi_event_payload("12345-abc", "APPROVED", 2_500_000, NOW, "ignored");
    let first = adapter.parse_webhook(&body).unwrap();
    let second = adapter.parse_webhook(&body).unwrap();

    assert_eq!(first.event_id, format!("wompi_12345-abc_APPROVED_{NOW}"));
    assert_eq!(first.event_id, second.event_id);
    assert_eq!(first.kind, WebhookEventKind::PaymentSucceeded);
    assert_eq!(first.provider, Provider::Wompi);
    assert_eq!(first.provider_reference.as_deref(), Some("12345-abc"));
    assert_eq!(first.merchant_reference.as_deref(), Some("ord-cop-42"));
    assert_eq!(first.amount_minor, Some(2_500_000));
    assert_eq!(first.currency.as_deref(), Some("COP"));

    for (raw, expected) in [
        ("DECLINED", WebhookEventKind::PaymentFailed),
        ("ERROR", WebhookEventKind::PaymentFailed),
        ("PENDING", WebhookEventKind::PaymentPending),
        ("VOIDED", WebhookEventKind::PaymentRefunded),
    ] {
        let b = wompi_event_payload("tx-2", raw, 1000, NOW, "ignored");
        assert_eq!(adapter.parse_webhook(&b).unwrap().kind, expected);
    }
}

// --- mercadopago webhooks ---

#[test]
fn mercadopago_webhook_verifies_manifest_lowercasing_and_fallback() {
    let adapter = mp_sandbox();
    let body = br#"{"id":999,"action":"payment.updated","data":{"id":"PAY_ABC_123"}}"#;

    // query param in uppercase must be lowercased in manifest
    let manifest = format!("id:pay_abc_123;request-id:req-uuid-1;ts:{NOW};");
    let sig = hmac_sha256_hex(b"mp_whsec_test_789", manifest.as_bytes());
    let headers = WebhookHeaders::new()
        .with_query_id("PAY_ABC_123")
        .with_header("x-request-id", "req-uuid-1")
        .with_header("x-signature", format!("ts={NOW}, v1={sig}"));
    assert!(adapter.verify_webhook(body, &headers, NOW).is_ok());

    // fallback to numeric body data.id with omitted x-request-id
    let num_body = br#"{"id":1000,"action":"payment.created","data":{"id":778899}}"#;
    let minimal_manifest = format!("id:778899;ts:{NOW};");
    let minimal_sig = hmac_sha256_hex(b"mp_whsec_test_789", minimal_manifest.as_bytes());
    let minimal_headers = WebhookHeaders::new().with_header("x-signature", format!("ts={NOW},v1={minimal_sig}"));
    assert!(adapter.verify_webhook(num_body, &minimal_headers, NOW).is_ok());
}

#[test]
fn mercadopago_webhook_rejects_tampered_and_expired() {
    let adapter = mp_sandbox();
    let body = br#"{"id":1,"action":"payment.updated","data":{"id":"42"}}"#;
    let manifest = format!("id:42;request-id:req-1;ts:{NOW};");
    let sig = hmac_sha256_hex(b"mp_whsec_test_789", manifest.as_bytes());

    let wrong_req = WebhookHeaders::new()
        .with_query_id("42")
        .with_header("x-request-id", "req-tampered")
        .with_header("x-signature", format!("ts={NOW},v1={sig}"));
    assert!(matches!(
        adapter.verify_webhook(body, &wrong_req, NOW),
        Err(PaymentError::InvalidSignature(_))
    ));

    let old_ts = NOW - 500;
    let old_manifest = format!("id:42;ts:{old_ts};");
    let old_sig = hmac_sha256_hex(b"mp_whsec_test_789", old_manifest.as_bytes());
    let expired = WebhookHeaders::new()
        .with_query_id("42")
        .with_header("x-signature", format!("ts={old_ts},v1={old_sig}"));
    assert!(matches!(
        adapter.verify_webhook(body, &expired, NOW),
        Err(PaymentError::WebhookExpired { .. })
    ));

    assert!(matches!(
        adapter.verify_webhook(body, &WebhookHeaders::new(), NOW),
        Err(PaymentError::InvalidSignature(_))
    ));
}

#[test]
fn mercadopago_webhook_parses_events() {
    let adapter = mp_sandbox();

    let approved = serde_json::to_vec(&json!({
        "id": 555111,
        "action": "payment.updated",
        "date_created": "2026-12-05T12:00:00Z",
        "data": {
            "id": 987654,
            "status": "approved",
            "external_reference": "ord-mp-7",
            "transaction_amount_minor": 199_900,
            "currency_id": "mxn"
        }
    }))
    .unwrap();
    let evt = adapter.parse_webhook(&approved).unwrap();
    assert_eq!(evt.event_id, "555111");
    assert_eq!(evt.provider, Provider::MercadoPago);
    assert_eq!(evt.kind, WebhookEventKind::PaymentSucceeded);
    assert_eq!(evt.provider_reference.as_deref(), Some("987654"));
    assert_eq!(evt.merchant_reference.as_deref(), Some("ord-mp-7"));
    assert_eq!(evt.amount_minor, Some(199_900));
    assert_eq!(evt.currency.as_deref(), Some("MXN"));

    let cases = [
        (
            json!({"id":"1","action":"payment.approved","data":{"id":"a"}}),
            WebhookEventKind::PaymentSucceeded,
        ),
        (
            json!({"id":"2","action":"payment.rejected","data":{"id":"a"}}),
            WebhookEventKind::PaymentFailed,
        ),
        (
            json!({"id":"3","action":"payment.updated","data":{"id":"a","status":"cancelled"}}),
            WebhookEventKind::PaymentFailed,
        ),
        (
            json!({"id":"4","action":"payment.refunded","data":{"id":"a"}}),
            WebhookEventKind::PaymentRefunded,
        ),
        (
            json!({"id":"5","action":"payment.created","data":{"id":"a"}}),
            WebhookEventKind::PaymentPending,
        ),
        (
            json!({"id":"6","action":"payment.updated","data":{"id":"a","status":"pending"}}),
            WebhookEventKind::PaymentPending,
        ),
        (
            json!({"id":"7","type":"merchant_order","data":{"id":"a"}}),
            WebhookEventKind::Unknown,
        ),
    ];
    for (payload, expected) in cases {
        let bytes = serde_json::to_vec(&payload).unwrap();
        assert_eq!(adapter.parse_webhook(&bytes).unwrap().kind, expected);
    }
}

// --- sandbox charges & refunds across all 3 adapters ---

#[tokio::test]
async fn stripe_sandbox_charge_and_refund_flows() {
    let adapter = stripe_sandbox();

    let ok = adapter
        .charge(&sample_charge(Currency::Usd, "pm_card_visa"), "idem-1")
        .await
        .unwrap();
    assert_eq!(ok.status, PaymentStatus::Captured);
    assert_eq!(ok.raw_status, "succeeded");
    assert!(ok.provider_reference.starts_with("pi_"));

    let pending = adapter
        .charge(&sample_charge(Currency::Eur, "tok_pending"), "idem-2")
        .await
        .unwrap();
    assert_eq!(pending.status, PaymentStatus::Pending);
    assert_eq!(pending.raw_status, "processing");

    assert!(matches!(
        adapter.charge(&sample_charge(Currency::Usd, "tok_decline"), "idem-3").await,
        Err(PaymentError::HardDecline { provider: Provider::Stripe, ref code, .. }) if code == "card_declined"
    ));
    assert!(matches!(
        adapter.charge(&sample_charge(Currency::Usd, "tok_insufficient"), "idem-4").await,
        Err(PaymentError::HardDecline { provider: Provider::Stripe, ref code, .. }) if code == "insufficient_funds"
    ));
    assert!(matches!(
        adapter
            .charge(&sample_charge(Currency::Usd, "tok_timeout_stripe"), "idem-5")
            .await,
        Err(PaymentError::Transient {
            provider: Provider::Stripe,
            status: Some(504),
            ..
        })
    ));
    assert!(matches!(
        adapter.charge(&sample_charge(Currency::Ars, "tok_ok"), "idem-6").await,
        Err(PaymentError::UnsupportedCurrency {
            provider: Provider::Stripe,
            currency: Currency::Ars
        })
    ));

    let partial = adapter
        .refund(
            "pi_1",
            &RefundRequest {
                amount_minor: Some(20_000),
                reason: None,
            },
            50_000,
        )
        .await
        .unwrap();
    assert_eq!(partial.status, PaymentStatus::PartiallyRefunded);
    assert!(partial.provider_refund_id.starts_with("re_"));

    let full = adapter
        .refund(
            "pi_1",
            &RefundRequest {
                amount_minor: None,
                reason: Some("requested_by_customer".into()),
            },
            50_000,
        )
        .await
        .unwrap();
    assert_eq!(full.status, PaymentStatus::Refunded);
    assert_eq!(full.amount_minor, 50_000);

    assert!(matches!(
        adapter
            .refund(
                "pi_1",
                &RefundRequest {
                    amount_minor: Some(0),
                    reason: None
                },
                50_000
            )
            .await,
        Err(PaymentError::Validation(_))
    ));
    assert!(matches!(
        adapter
            .refund(
                "pi_1",
                &RefundRequest {
                    amount_minor: Some(50_001),
                    reason: None
                },
                50_000
            )
            .await,
        Err(PaymentError::Validation(_))
    ));
}

#[tokio::test]
async fn wompi_sandbox_charge_and_refund_flows() {
    let adapter = wompi_sandbox();

    let ok = adapter
        .charge(&sample_charge(Currency::Cop, "tok_ok"), "idem-w1")
        .await
        .unwrap();
    assert_eq!(ok.status, PaymentStatus::Captured);
    assert_eq!(ok.raw_status, "APPROVED");
    assert!(ok.provider_reference.starts_with("wmp_"));

    let pending = adapter
        .charge(&sample_charge(Currency::Cop, "tok_pending"), "idem-w2")
        .await
        .unwrap();
    assert_eq!(pending.status, PaymentStatus::Pending);
    assert_eq!(pending.raw_status, "PENDING");

    assert!(matches!(
        adapter.charge(&sample_charge(Currency::Cop, "tok_decline_wompi"), "idem-w3").await,
        Err(PaymentError::HardDecline { provider: Provider::Wompi, ref code, .. }) if code == "DECLINED"
    ));
    assert!(matches!(
        adapter
            .charge(&sample_charge(Currency::Cop, "tok_timeout_wompi"), "idem-w4")
            .await,
        Err(PaymentError::Transient {
            provider: Provider::Wompi,
            status: Some(503),
            ..
        })
    ));
    assert!(matches!(
        adapter.charge(&sample_charge(Currency::Usd, "tok_ok"), "idem-w5").await,
        Err(PaymentError::UnsupportedCurrency {
            provider: Provider::Wompi,
            currency: Currency::Usd
        })
    ));

    let partial = adapter
        .refund(
            "wmp_1",
            &RefundRequest {
                amount_minor: Some(10_000),
                reason: None,
            },
            50_000,
        )
        .await
        .unwrap();
    assert_eq!(partial.status, PaymentStatus::PartiallyRefunded);
    assert_eq!(partial.raw_status, "REFUNDED");
    assert!(partial.provider_refund_id.starts_with("wmp_ref_"));

    let full = adapter
        .refund(
            "wmp_1",
            &RefundRequest {
                amount_minor: None,
                reason: None,
            },
            50_000,
        )
        .await
        .unwrap();
    assert_eq!(full.status, PaymentStatus::Refunded);
    assert_eq!(full.raw_status, "VOIDED");

    assert!(matches!(
        adapter
            .refund(
                "wmp_1",
                &RefundRequest {
                    amount_minor: Some(60_000),
                    reason: None
                },
                50_000
            )
            .await,
        Err(PaymentError::Validation(_))
    ));
}

#[tokio::test]
async fn mercadopago_sandbox_charge_and_refund_flows() {
    let adapter = mp_sandbox();

    let ok = adapter
        .charge(&sample_charge(Currency::Mxn, "tok_ok"), "idem-m1")
        .await
        .unwrap();
    assert_eq!(ok.status, PaymentStatus::Captured);
    assert_eq!(ok.raw_status, "approved");
    assert!(ok.provider_reference.starts_with("mp_"));

    let pending = adapter
        .charge(&sample_charge(Currency::Ars, "tok_pending"), "idem-m2")
        .await
        .unwrap();
    assert_eq!(pending.status, PaymentStatus::Pending);
    assert_eq!(pending.raw_status, "in_process");

    assert!(matches!(
        adapter.charge(&sample_charge(Currency::Brl, "tok_decline_mp"), "idem-m3").await,
        Err(PaymentError::HardDecline { provider: Provider::MercadoPago, ref code, .. })
            if code == "cc_rejected_other_reason"
    ));
    assert!(matches!(
        adapter
            .charge(&sample_charge(Currency::Cop, "tok_timeout_all"), "idem-m4")
            .await,
        Err(PaymentError::Transient {
            provider: Provider::MercadoPago,
            status: Some(502),
            ..
        })
    ));
    assert!(matches!(
        adapter.charge(&sample_charge(Currency::Eur, "tok_ok"), "idem-m5").await,
        Err(PaymentError::UnsupportedCurrency {
            provider: Provider::MercadoPago,
            currency: Currency::Eur
        })
    ));

    let partial = adapter
        .refund(
            "mp_1",
            &RefundRequest {
                amount_minor: Some(25_000),
                reason: None,
            },
            50_000,
        )
        .await
        .unwrap();
    assert_eq!(partial.status, PaymentStatus::PartiallyRefunded);
    assert!(partial.provider_refund_id.starts_with("mp_ref_"));

    let full = adapter
        .refund(
            "mp_1",
            &RefundRequest {
                amount_minor: Some(50_000),
                reason: None,
            },
            50_000,
        )
        .await
        .unwrap();
    assert_eq!(full.status, PaymentStatus::Refunded);

    assert!(matches!(
        adapter
            .refund(
                "mp_1",
                &RefundRequest {
                    amount_minor: Some(-5),
                    reason: None
                },
                50_000
            )
            .await,
        Err(PaymentError::Validation(_))
    ));
    assert!(matches!(
        adapter
            .refund(
                "mp_1",
                &RefundRequest {
                    amount_minor: Some(50_001),
                    reason: None
                },
                50_000
            )
            .await,
        Err(PaymentError::Validation(_))
    ));
}
