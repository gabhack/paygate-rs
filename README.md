# paygate-rs

A small payment gateway adapter and webhook router built to kick the tires on the `laravel-rust` 0.2 beta.
After 15 years of writing Laravel apps, I wanted to test it on something closer to real backend work than a todo API: multi-provider charge routing, idempotency keys, circuit breaking, and raw-body webhook signature verification across Stripe, Wompi, and MercadoPago.
It also includes a small `php-bridge/` client so an existing Laravel monolith can call this as a sidecar instead of rewriting the whole app.

## Architecture

```text
  Laravel PHP app (php-bridge)          Stripe / Wompi / MercadoPago
               |                                      |
               v                                      v
      POST /api/charges                   POST /api/webhooks/{provider}
   (idempotency + router + breaker)      (signature check + replay window)
               \__________________  __________________/
                                  v
                       SQLite (charges, refunds,
                       idempotency, webhook dedup)
```

Amounts are always integers in minor units (cents/centavos). Hard card declines return `402` and do not trigger failover so we do not hammer another acquirer with the same bad card.

## Endpoints

| Method | Path | Purpose |
| --- | --- | --- |
| `GET` | `/api/health` | Basic liveness check |
| `GET` | `/api/providers` | Registered gateways, mode, currencies, and breaker state |
| `POST` | `/api/charges` | Create a charge (supports `Idempotency-Key` header) |
| `GET` | `/api/charges/{id}` | Fetch a stored charge record |
| `POST` | `/api/charges/{id}/refund` | Full or partial refund against the original provider |
| `POST` | `/api/webhooks/{provider}` | Verify, deduplicate, normalize, and optionally forward events |

If `PAYGATE_API_KEY` is set in `.env`, `/api/providers` and `/api/charges*` expect `X-API-Key` (or `Authorization: Bearer ...`). `/api/health` stays open for probes, and leaving the key empty disables auth for local dev.

## Quick start

```bash
cargo test
cp .env.example .env
cargo run -- key:generate
cargo run -- migrate
cargo run -- serve
```

In another terminal, run the end-to-end smoke script against `http://127.0.0.1:8000`:

```bash
./scripts/smoke.sh
```

`Makefile` shortcuts: `make run`, `make test`, `make check`, `make php-test`, `make smoke`, `make clean-db`.

## Default routing

When a charge omits `provider`, routing follows the currency chain below (stopping on success or hard decline, failing over on transient errors or an open breaker):

- `COP`: `wompi -> mercadopago -> stripe`
- `USD`: `stripe -> mercadopago`
- `EUR`: `stripe`
- `MXN`, `BRL`: `mercadopago -> stripe`
- `ARS`: `mercadopago`

Pinning `provider` disables failover by default unless the request passes `"allow_failover": true`.

## Sandbox test tokens

With `PAYGATE_MODE=sandbox` (the default), adapters stay offline and react to `payment_method_token`:

| Token | Behavior |
| --- | --- |
| `tok_ok` | Immediate capture |
| `tok_decline` | Hard decline (`402`, no failover) |
| `tok_timeout_wompi` | Simulated transient failure on Wompi only (useful to test COP failover) |
| `tok_timeout_all` | Transient failure on every provider (`502`, trips circuit breakers) |
| `tok_pending` | Leaves the charge in `pending` state awaiting a webhook |

## Webhook signatures

All three providers verify timestamps against `WEBHOOK_TOLERANCE_SECS` (default 300s) and compare digests in constant time:

- **Stripe**: HMAC-SHA256 of `<t>.<raw_body>` via `Stripe-Signature`.
- **Wompi**: SHA-256 of concatenated `signature.properties` values + `timestamp` + `WOMPI_EVENTS_SECRET` (not raw body bytes).
- **MercadoPago**: HMAC-SHA256 of `id:<data.id>;request-id:<x-request-id>;ts:<ts>;` via `x-signature`. Note: because MercadoPago signs the `data.id` manifest instead of the full JSON body, in `live` mode you should re-fetch `GET /v1/payments/{id}` before treating the event status as final.

When `WEBHOOK_FORWARD_URL` is configured, verified normalized events are signed (`X-Paygate-Signature: t=<ts>,v1=<hex>`) with `WEBHOOK_FORWARD_SECRET` and forwarded to your main app. Test webhook secrets only apply in `sandbox` mode; in `live` mode missing secrets fail closed.

## PHP bridge

`php-bridge/` (`gabhack/paygate-laravel`, PHP 8.2+) provides `Paygate\Bridge\PaygateClient`, a Laravel service provider, and `VerifyPaygateWebhook` middleware for forwarded events (`PAYGATE_URL`, `PAYGATE_API_KEY`, `PAYGATE_FORWARD_SECRET`).

```php
use Paygate\Bridge\PaygateClient;

$client = new PaygateClient('http://127.0.0.1:8000', apiKey: env('PAYGATE_API_KEY'));
$charge = $client->charge([
    'amount_minor' => 15000000,
    'currency' => 'COP',
    'reference' => 'order-42',
    'payment_method_token' => 'tok_ok',
], idempotencyKey: 'order-42-1');
```

Run its standalone checks with `make php-test`.

## Things not done yet

- Move circuit breaker state to Redis before running more than one instance.
- Add a Postgres config/migration option alongside SQLite for production deployments.
- Put webhook forwarding on a retry queue instead of fire-and-forget delivery.
- Add opt-in integration tests that hit real Stripe, Wompi, and MercadoPago sandbox APIs.

## License

MIT. See [LICENSE](LICENSE).
