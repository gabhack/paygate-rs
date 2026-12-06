#!/usr/bin/env bash
set -euo pipefail

BASE_URL="${BASE_URL:-http://127.0.0.1:8000}"
BASE_URL="${BASE_URL%/}"

API_KEY="${PAYGATE_API_KEY:-}"
STRIPE_SECRET="${STRIPE_WEBHOOK_SECRET:-whsec_test_stripe_secret}"
WOMPI_SECRET="${WOMPI_EVENTS_SECRET:-test_events_wompi_secret}"
MP_SECRET="${MERCADOPAGO_WEBHOOK_SECRET:-test_mp_webhook_secret}"

RUN_ID="$(date +%s)-$$"
NOW="$(date +%s)"
ISO_NOW="$(date -u +%Y-%m-%dT%H:%M:%SZ)"

TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT

BODY_FILE="$TMP_DIR/body"
HDR_FILE="$TMP_DIR/headers"
LAST_STATUS=""

require_cmd() {
    command -v "$1" >/dev/null 2>&1 || {
        echo "missing required command: $1" >&2
        exit 1
    }
}

require_cmd curl
require_cmd python3

fail() {
    echo "[fail] $1" >&2
    if [[ -s "$BODY_FILE" ]]; then
        echo "  response ($LAST_STATUS): $(cat "$BODY_FILE")" >&2
    fi
    exit 1
}

pass() {
    echo "[ok]   $1"
}

req() {
    local method="$1"
    local path="$2"
    shift 2

    local -a curl_args=(
        -sS
        -X "$method"
        -D "$HDR_FILE"
        -o "$BODY_FILE"
        -w '%{http_code}'
    )

    if [[ -n "$API_KEY" ]]; then
        curl_args+=(-H "X-API-Key: $API_KEY")
    fi

    curl_args+=("$@" "${BASE_URL}${path}")
    LAST_STATUS="$(curl "${curl_args[@]}")"
}

expect_status() {
    local label="$1"
    shift
    local allowed
    for allowed in "$@"; do
        if [[ "$LAST_STATUS" == "$allowed" ]]; then
            return 0
        fi
    done
    fail "$label: expected HTTP $* but got $LAST_STATUS"
}

json_field() {
    local field="$1"
    python3 - "$BODY_FILE" "$field" <<'PY'
import json, sys

with open(sys.argv[1], "r", encoding="utf-8") as f:
    doc = json.load(f)

key = sys.argv[2]
val = doc.get(key)
if val is None and isinstance(doc.get("data"), dict):
    val = doc["data"].get(key)

if val is None:
    sys.exit(1)
if isinstance(val, bool):
    print("true" if val else "false")
else:
    print(val)
PY
}

echo "running smoke checks against $BASE_URL (run=$RUN_ID)"

# 1. health
req GET /api/health
expect_status "GET /api/health" 200
pass "GET /api/health -> $LAST_STATUS"

# 2. providers
req GET /api/providers
expect_status "GET /api/providers" 200
pass "GET /api/providers -> $LAST_STATUS"

# 3. create USD charge (should route to stripe)
USD_KEY="smoke-usd-${RUN_ID}"
USD_BODY="$(printf '{"amount_minor":2500,"currency":"USD","reference":"ord-usd-%s","payment_method_token":"tok_ok","customer_email":"buyer@example.com","description":"smoke usd"}' "$RUN_ID")"

req POST /api/charges \
    -H "Content-Type: application/json" \
    -H "Idempotency-Key: $USD_KEY" \
    --data-raw "$USD_BODY"
expect_status "POST /api/charges (USD)" 200 201

CHARGE_ID="$(json_field id)" || fail "POST /api/charges (USD): missing id in response"
USD_PROVIDER="$(json_field provider)" || fail "POST /api/charges (USD): missing provider in response"
[[ "$USD_PROVIDER" == "stripe" ]] || fail "POST /api/charges (USD): expected provider=stripe, got $USD_PROVIDER"
pass "POST /api/charges (USD) -> $LAST_STATUS (id=$CHARGE_ID, provider=$USD_PROVIDER)"

# 4. replay exact same idempotency key
req POST /api/charges \
    -H "Content-Type: application/json" \
    -H "Idempotency-Key: $USD_KEY" \
    --data-raw "$USD_BODY"
expect_status "POST /api/charges replay" 200 201

grep -iq '^x-idempotent-replayed:[[:space:]]*true' "$HDR_FILE" \
    || fail "POST /api/charges replay: missing X-Idempotent-Replayed: true header"
REPLAY_ID="$(json_field id)" || fail "POST /api/charges replay: missing id"
[[ "$REPLAY_ID" == "$CHARGE_ID" ]] || fail "POST /api/charges replay: id mismatch ($REPLAY_ID != $CHARGE_ID)"
pass "POST /api/charges replay -> $LAST_STATUS (X-Idempotent-Replayed: true)"

# 5. same idempotency key with different payload amount must conflict
USD_MODIFIED_BODY="$(printf '{"amount_minor":9999,"currency":"USD","reference":"ord-usd-%s","payment_method_token":"tok_ok","customer_email":"buyer@example.com","description":"smoke usd"}' "$RUN_ID")"

req POST /api/charges \
    -H "Content-Type: application/json" \
    -H "Idempotency-Key: $USD_KEY" \
    --data-raw "$USD_MODIFIED_BODY"
expect_status "POST /api/charges idempotency conflict" 409
pass "POST /api/charges conflict -> $LAST_STATUS"

# 6. COP charge with simulated wompi timeout should fail over to mercadopago
COP_KEY="smoke-cop-${RUN_ID}"
COP_BODY="$(printf '{"amount_minor":15000000,"currency":"COP","reference":"ord-cop-%s","payment_method_token":"tok_timeout_wompi","customer_email":"comprador@example.com","description":"smoke cop failover"}' "$RUN_ID")"

req POST /api/charges \
    -H "Content-Type: application/json" \
    -H "Idempotency-Key: $COP_KEY" \
    --data-raw "$COP_BODY"
expect_status "POST /api/charges (COP failover)" 200 201

COP_PROVIDER="$(json_field provider)" || fail "POST /api/charges (COP failover): missing provider"
[[ "$COP_PROVIDER" == "mercadopago" ]] \
    || fail "POST /api/charges (COP failover): expected failover to mercadopago, got $COP_PROVIDER"
pass "POST /api/charges (COP failover) -> $LAST_STATUS (wompi -> $COP_PROVIDER)"

# 7. fetch and partial refund the USD charge
req GET "/api/charges/${CHARGE_ID}"
expect_status "GET /api/charges/{id}" 200
pass "GET /api/charges/$CHARGE_ID -> $LAST_STATUS"

req POST "/api/charges/${CHARGE_ID}/refund" \
    -H "Content-Type: application/json" \
    --data-raw '{"amount_minor":1000,"reason":"smoke partial refund"}'
expect_status "POST /api/charges/{id}/refund" 200 201
pass "POST /api/charges/$CHARGE_ID/refund -> $LAST_STATUS"

# 8. signed stripe webhook (HMAC-SHA256 over "<timestamp>.<raw_body>")
STRIPE_BODY="$(printf '{"id":"evt_smoke_%s","type":"payment_intent.succeeded","created":%s,"data":{"object":{"id":"pi_smoke_%s","amount":2500,"amount_received":2500,"currency":"usd","metadata":{"reference":"ord-usd-%s"}}}}' "$RUN_ID" "$NOW" "$RUN_ID" "$RUN_ID")"
STRIPE_SIG="$(python3 - "$STRIPE_SECRET" "$NOW" "$STRIPE_BODY" <<'PY'
import hashlib, hmac, sys
secret, ts, body = sys.argv[1].encode(), sys.argv[2], sys.argv[3]
msg = f"{ts}.{body}".encode()
print(hmac.new(secret, msg, hashlib.sha256).hexdigest())
PY
)"

req POST /api/webhooks/stripe \
    -H "Content-Type: application/json" \
    -H "Stripe-Signature: t=${NOW},v1=${STRIPE_SIG}" \
    --data-raw "$STRIPE_BODY"
expect_status "POST /api/webhooks/stripe" 200 202
pass "POST /api/webhooks/stripe -> $LAST_STATUS"

# 9. duplicate stripe webhook should be deduplicated cleanly
req POST /api/webhooks/stripe \
    -H "Content-Type: application/json" \
    -H "Stripe-Signature: t=${NOW},v1=${STRIPE_SIG}" \
    --data-raw "$STRIPE_BODY"
expect_status "POST /api/webhooks/stripe (duplicate)" 200
python3 - "$BODY_FILE" <<'PY' || fail "POST /api/webhooks/stripe (duplicate): response did not signal dedup"
import json, sys
raw = open(sys.argv[1], "r", encoding="utf-8").read().lower()
try:
    doc = json.load(open(sys.argv[1], "r", encoding="utf-8"))
except Exception:
    sys.exit(1)
inner = doc.get("data") if isinstance(doc.get("data"), dict) else doc
flagged = (
    inner.get("duplicate") is True
    or inner.get("deduplicated") is True
    or doc.get("duplicate") is True
    or doc.get("deduplicated") is True
    or "duplicate" in raw
    or "dedup" in raw
    or "already" in raw
)
sys.exit(0 if flagged else 1)
PY
pass "POST /api/webhooks/stripe (duplicate) -> $LAST_STATUS (deduplicated)"

# 10. tampered stripe signature must fail with 401
BAD_SIG="0000000000000000000000000000000000000000000000000000000000000000"
req POST /api/webhooks/stripe \
    -H "Content-Type: application/json" \
    -H "Stripe-Signature: t=${NOW},v1=${BAD_SIG}" \
    --data-raw "$STRIPE_BODY"
expect_status "POST /api/webhooks/stripe (tampered)" 401
pass "POST /api/webhooks/stripe (tampered) -> $LAST_STATUS"

# 11. signed wompi webhook (SHA-256 of concatenated signature.properties values + timestamp + secret)
WOMPI_TX_ID="wmp-tx-${RUN_ID}"
WOMPI_STATUS="APPROVED"
WOMPI_AMOUNT="15000000"
WOMPI_CHECKSUM="$(python3 - "$WOMPI_TX_ID" "$WOMPI_STATUS" "$WOMPI_AMOUNT" "$NOW" "$WOMPI_SECRET" <<'PY'
import hashlib, sys
raw = "".join(sys.argv[1:]).encode()
print(hashlib.sha256(raw).hexdigest())
PY
)"
WOMPI_BODY="$(printf '{"event":"transaction.updated","data":{"transaction":{"id":"%s","status":"%s","amount_in_cents":%s,"currency":"COP","reference":"ord-cop-%s"}},"environment":"test","signature":{"properties":["transaction.id","transaction.status","transaction.amount_in_cents"],"checksum":"%s"},"timestamp":%s,"sent_at":"%s"}' \
    "$WOMPI_TX_ID" "$WOMPI_STATUS" "$WOMPI_AMOUNT" "$RUN_ID" "$WOMPI_CHECKSUM" "$NOW" "$ISO_NOW")"

req POST /api/webhooks/wompi \
    -H "Content-Type: application/json" \
    -H "X-Event-Checksum: $WOMPI_CHECKSUM" \
    --data-raw "$WOMPI_BODY"
expect_status "POST /api/webhooks/wompi" 200 202
pass "POST /api/webhooks/wompi -> $LAST_STATUS"

# 12. signed mercadopago webhook (HMAC-SHA256 over "id:<id>;request-id:<req_id>;ts:<ts>;")
MP_DATA_ID="99${NOW}"
MP_REQ_ID="req-smoke-${RUN_ID}"
MP_SIG="$(python3 - "$MP_SECRET" "$MP_DATA_ID" "$MP_REQ_ID" "$NOW" <<'PY'
import hashlib, hmac, sys
secret, data_id, req_id, ts = sys.argv[1].encode(), sys.argv[2].lower(), sys.argv[3], sys.argv[4]
manifest = f"id:{data_id};request-id:{req_id};ts:{ts};".encode()
print(hmac.new(secret, manifest, hashlib.sha256).hexdigest())
PY
)"
MP_BODY="$(printf '{"id":%s,"action":"payment.updated","type":"payment","date_created":"%s","data":{"id":"%s"}}' \
    "$MP_DATA_ID" "$ISO_NOW" "$MP_DATA_ID")"

req POST "/api/webhooks/mercadopago?data.id=${MP_DATA_ID}&type=payment" \
    -H "Content-Type: application/json" \
    -H "x-request-id: $MP_REQ_ID" \
    -H "x-signature: ts=${NOW},v1=${MP_SIG}" \
    --data-raw "$MP_BODY"
expect_status "POST /api/webhooks/mercadopago" 200 202
pass "POST /api/webhooks/mercadopago -> $LAST_STATUS"

echo "all smoke checks passed"
