use chrono::Utc;
use laravel::testing::prelude::*;

use app::gateways::crypto::{hmac_sha256_hex, sha256_hex};

#[laravel::test]
async fn health_and_providers_endpoints_work(app: Application) {
    app.get("/api/health")
        .await
        .assert_ok()
        .assert_json_path("status", "ok")
        .assert_json_path("service", "paygate-rs")
        .assert_json_path("mode", "sandbox");

    let providers_res = app.get("/api/providers").await;
    providers_res.assert_ok();
    let providers_body: serde_json::Value = providers_res.json();
    assert_eq!(providers_body["providers"].as_array().map(Vec::len), Some(3));
}

#[laravel::test]
async fn creates_charge_and_honors_idempotency_replay_and_conflict(app: Application) {
    let payload = json!({
        "amount_minor": 4500,
        "currency": "USD",
        "reference": "ord_1001",
        "payment_method_token": "tok_ok",
        "customer_email": "buyer@example.com"
    });

    let first = app
        .post("/api/charges")
        .header("idempotency-key", "idem_ord_1001")
        .json(payload.clone())
        .await;
    first.assert_created();

    let first_json: serde_json::Value = first.json();
    let charge_id = first_json["id"].as_str().expect("charge id present").to_string();
    assert_eq!(first_json["provider"], "stripe");
    assert_eq!(first_json["status"], "captured");
    first.assert_header("x-idempotent-replayed", "false");

    // same key + same body should replay the original response without hitting the gateway twice
    let replay = app
        .post("/api/charges")
        .header("idempotency-key", "idem_ord_1001")
        .json(payload)
        .await;
    replay.assert_created();

    replay.assert_header("x-idempotent-replayed", "true");
    let replay_json: serde_json::Value = replay.json();
    assert_eq!(replay_json["id"], charge_id);

    // same key + different amount must fail with 409
    app.post("/api/charges")
        .header("idempotency-key", "idem_ord_1001")
        .json(json!({
            "amount_minor": 9900,
            "currency": "USD",
            "reference": "ord_1001",
            "payment_method_token": "tok_ok",
            "customer_email": "buyer@example.com"
        }))
        .await
        .assert_status(409);

    app.get(format!("/api/charges/{charge_id}"))
        .await
        .assert_ok()
        .assert_json_path("id", charge_id)
        .assert_json_path("reference", "ord_1001");
}

#[laravel::test]
async fn cop_charge_fails_over_from_wompi_to_mercadopago_on_timeout(app: Application) {
    let res = app
        .post("/api/charges")
        .header("idempotency-key", "idem_cop_failover")
        .json(json!({
            "amount_minor": 15000000,
            "currency": "COP",
            "reference": "fac_9001",
            "payment_method_token": "tok_timeout_wompi",
            "customer_email": "buyer@example.com"
        }))
        .await;
    res.assert_created();

    let body: serde_json::Value = res.json();
    assert_eq!(body["provider"], "mercadopago");
    assert_eq!(body["attempted_providers"], json!(["wompi", "mercadopago"]));
}

#[laravel::test]
async fn hard_decline_returns_402_without_failover(app: Application) {
    app.post("/api/charges")
        .json(json!({
            "amount_minor": 5000000,
            "currency": "COP",
            "reference": "fac_decline",
            "payment_method_token": "tok_decline"
        }))
        .await
        .assert_status(402)
        .assert_json_path("provider", "wompi")
        .assert_json_path("error", "card_declined");
}

#[laravel::test]
async fn partial_and_full_refunds_update_charge_balance(app: Application) {
    let created: serde_json::Value = app
        .post("/api/charges")
        .json(json!({
            "amount_minor": 10000,
            "currency": "USD",
            "reference": "ord_refund_1",
            "payment_method_token": "tok_ok"
        }))
        .await
        .assert_created()
        .json();

    let id = created["id"].as_str().unwrap();

    app.post(format!("/api/charges/{id}/refund"))
        .json(json!({ "amount_minor": 4000, "reason": "partial adjustment" }))
        .await
        .assert_created()
        .assert_json_path("charge_status", "partially_refunded")
        .assert_json_path("refunded_minor", 4000)
        .assert_json_path("remaining_minor", 6000);

    // trying to refund more than the remaining balance
    app.post(format!("/api/charges/{id}/refund"))
        .json(json!({ "amount_minor": 7000 }))
        .await
        .assert_status(422);

    // omitting amount refunds the rest
    app.post(format!("/api/charges/{id}/refund"))
        .body("")
        .await
        .assert_created()
        .assert_json_path("charge_status", "refunded")
        .assert_json_path("remaining_minor", 0);
}

#[laravel::test]
async fn stripe_webhook_verifies_signature_dedups_and_syncs_pending_charge(app: Application) {
    let pending: serde_json::Value = app
        .post("/api/charges")
        .json(json!({
            "amount_minor": 2500,
            "currency": "USD",
            "reference": "ord_pending_1",
            "payment_method_token": "tok_pending"
        }))
        .await
        .assert_created()
        .json();

    let charge_id = pending["id"].as_str().unwrap();
    let provider_ref = pending["provider_reference"].as_str().unwrap();
    assert_eq!(pending["status"], "pending");

    let ts = Utc::now().timestamp();
    let raw_body = serde_json::to_string(&json!({
        "id": "evt_test_sync_01",
        "type": "payment_intent.succeeded",
        "created": ts,
        "data": {
            "object": {
                "id": provider_ref,
                "amount": 2500,
                "currency": "usd",
                "metadata": { "reference": "ord_pending_1" }
            }
        }
    }))
    .unwrap();

    let signed_payload = format!("{ts}.{raw_body}");
    let sig = hmac_sha256_hex(b"whsec_test_stripe_secret", signed_payload.as_bytes());
    let header = format!("t={ts},v1={sig}");

    app.post("/api/webhooks/stripe")
        .header("content-type", "application/json")
        .header("stripe-signature", &header)
        .body(raw_body.clone())
        .await
        .assert_ok()
        .assert_json_path("duplicate", false)
        .assert_json_path("charge_updated", true)
        .assert_json_path("kind", "payment.succeeded");

    // sending the exact same webhook twice must dedup cleanly
    app.post("/api/webhooks/stripe")
        .header("content-type", "application/json")
        .header("stripe-signature", &header)
        .body(raw_body.clone())
        .await
        .assert_ok()
        .assert_json_path("duplicate", true);

    app.get(format!("/api/charges/{charge_id}"))
        .await
        .assert_ok()
        .assert_json_path("status", "captured");

    // tampered signature gets 401
    app.post("/api/webhooks/stripe")
        .header("content-type", "application/json")
        .header("stripe-signature", format!("t={ts},v1=deadbeef"))
        .body(raw_body)
        .await
        .assert_status(401);
}

#[laravel::test]
async fn wompi_webhook_accepts_valid_checksum(app: Application) {
    let ts = Utc::now().timestamp();
    let tx_id = "12345-wompi-tx";
    let status = "APPROVED";
    let amount = 8900000_i64;
    let concat = format!("{tx_id}{status}{amount}{ts}test_events_wompi_secret");
    let checksum = sha256_hex(concat.as_bytes());

    let raw_body = serde_json::to_string(&json!({
        "event": "transaction.updated",
        "timestamp": ts,
        "data": {
            "transaction": {
                "id": tx_id,
                "status": status,
                "amount_in_cents": amount,
                "currency": "COP",
                "reference": "fac_wmp_42"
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
    .unwrap();

    app.post("/api/webhooks/wompi")
        .header("content-type", "application/json")
        .header("x-event-checksum", &checksum)
        .body(raw_body)
        .await
        .assert_ok()
        .assert_json_path("accepted", true)
        .assert_json_path("kind", "payment.succeeded");
}

fn app_with_api_key() -> Application {
    app::testing::configure()
        .with_env("PAYGATE_API_KEY", "secret_internal_token")
        .create()
}

#[laravel::test(app = app_with_api_key)]
async fn protects_internal_routes_when_api_key_is_set(app: Application) {
    app.get("/api/health").await.assert_ok();
    app.get("/api/providers").await.assert_status(401);

    app.get("/api/providers")
        .header("x-api-key", "wrong")
        .await
        .assert_status(401);

    app.get("/api/providers")
        .header("x-api-key", "secret_internal_token")
        .await
        .assert_ok();
}

#[laravel::test]
async fn pending_charge_cannot_be_refunded_and_mp_mismatched_id_is_rejected(app: Application) {
    let pending: serde_json::Value = app
        .post("/api/charges")
        .json(json!({
            "amount_minor": 3000,
            "currency": "USD",
            "reference": "ord_pending_norefund",
            "payment_method_token": "tok_pending"
        }))
        .await
        .assert_created()
        .json();

    let id = pending["id"].as_str().unwrap();
    app.post(format!("/api/charges/{id}/refund"))
        .body("")
        .await
        .assert_status(422);

    // valid signature for query data.id=111 paired with body data.id=222 must be rejected
    let ts = Utc::now().timestamp();
    let manifest = format!("id:111;request-id:req-1;ts:{ts};");
    let sig = hmac_sha256_hex(b"test_mp_webhook_secret", manifest.as_bytes());
    let body = serde_json::to_string(&json!({
        "id": 999,
        "action": "payment.approved",
        "type": "payment",
        "data": { "id": "222" }
    }))
    .unwrap();

    app.post("/api/webhooks/mercadopago?data.id=111")
        .header("content-type", "application/json")
        .header("x-request-id", "req-1")
        .header("x-signature", format!("ts={ts},v1={sig}"))
        .body(body)
        .await
        .assert_status(401);
}

fn app_in_live_mode_without_secrets() -> Application {
    app::testing::configure()
        .with_envs([
            ("PAYGATE_MODE", "live"),
            ("STRIPE_WEBHOOK_SECRET", ""),
            ("WOMPI_EVENTS_SECRET", ""),
            ("MERCADOPAGO_WEBHOOK_SECRET", ""),
        ])
        .create()
}

#[laravel::test(app = app_in_live_mode_without_secrets)]
async fn live_mode_fails_closed_when_webhook_secret_is_missing(app: Application) {
    let ts = Utc::now().timestamp();
    let raw_body = r#"{"id":"evt_live_1","type":"payment_intent.succeeded","data":{"object":{"id":"pi_1"}}}"#;
    let sig = hmac_sha256_hex(b"whsec_test_stripe_secret", format!("{ts}.{raw_body}").as_bytes());

    app.post("/api/webhooks/stripe")
        .header("content-type", "application/json")
        .header("stripe-signature", format!("t={ts},v1={sig}"))
        .body(raw_body)
        .await
        .assert_status(401);
}
