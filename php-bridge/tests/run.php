#!/usr/bin/env php
<?php

declare(strict_types=1);

require_once __DIR__ . '/../src/PaygateException.php';
require_once __DIR__ . '/../src/PaygateClient.php';

use Paygate\Bridge\PaygateClient;
use Paygate\Bridge\PaygateException;

$passed = 0;
$failed = 0;

function assertSame(mixed $expected, mixed $actual, string $label = ''): void
{
    if ($expected !== $actual) {
        $exp = var_export($expected, true);
        $act = var_export($actual, true);
        $prefix = $label !== '' ? "{$label}: " : '';
        throw new RuntimeException("{$prefix}expected {$exp}, got {$act}");
    }
}

function assertTrue(bool $condition, string $label = 'expected true'): void
{
    if (!$condition) {
        throw new RuntimeException($label);
    }
}

function test(string $name, callable $fn): void
{
    global $passed, $failed;

    try {
        $fn();
        $passed++;
        echo "PASS  {$name}\n";
    } catch (Throwable $e) {
        $failed++;
        echo "FAIL  {$name}: {$e->getMessage()}\n";
    }
}

test('charge sends explicit Idempotency-Key, X-API-Key, and parses JSON string body', function (): void {
    $captured = [];

    $client = new PaygateClient(
        baseUrl: 'http://127.0.0.1:8000/',
        apiKey: 'sk_test_paygate_123',
        transport: function (string $method, string $url, array $headers, ?array $payload) use (&$captured): array {
            $captured = compact('method', 'url', 'headers', 'payload');

            return [
                'status' => 201,
                'body' => json_encode([
                    'id' => 'chg_01',
                    'provider' => 'wompi',
                    'status' => 'captured',
                    'amount_minor' => 15000000,
                    'currency' => 'COP',
                ], JSON_THROW_ON_ERROR),
            ];
        },
    );

    $request = [
        'amount_minor' => 15000000,
        'currency' => 'COP',
        'reference' => 'ord_1001',
        'payment_method_token' => 'tok_test_card',
    ];

    $res = $client->charge($request, 'idem_ord_1001');

    assertSame('POST', $captured['method']);
    assertSame('http://127.0.0.1:8000/api/charges', $captured['url']);
    assertSame('idem_ord_1001', $captured['headers']['Idempotency-Key'] ?? null);
    assertSame('sk_test_paygate_123', $captured['headers']['X-API-Key'] ?? null);
    assertSame('application/json', $captured['headers']['Accept'] ?? null);
    assertSame($request, $captured['payload']);
    assertSame('chg_01', $res['id']);
    assertSame('captured', $res['status']);
});

test('charge auto-generates UUIDv4 Idempotency-Key and omits X-API-Key when unset', function (): void {
    $seenKeys = [];
    $hasApiKey = false;

    $client = new PaygateClient(
        baseUrl: 'http://127.0.0.1:8000',
        transport: function (string $method, string $url, array $headers) use (&$seenKeys, &$hasApiKey): array {
            $seenKeys[] = $headers['Idempotency-Key'] ?? '';
            $hasApiKey = array_key_exists('X-API-Key', $headers);

            return ['status' => 200, 'body' => ['id' => 'chg_auto']];
        },
    );

    $client->charge(['amount_minor' => 500, 'currency' => 'USD']);
    $client->charge(['amount_minor' => 500, 'currency' => 'USD'], '');

    assertTrue(!$hasApiKey, 'X-API-Key should not be sent when apiKey is null');
    $uuidPattern = '/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/';
    assertTrue(preg_match($uuidPattern, $seenKeys[0]) === 1, "invalid uuidv4: {$seenKeys[0]}");
    assertTrue(preg_match($uuidPattern, $seenKeys[1]) === 1, "invalid uuidv4 for blank key: {$seenKeys[1]}");
    assertTrue($seenKeys[0] !== $seenKeys[1], 'auto-generated keys must differ');
});

test('charge surfaces PaygateException on 402, 409, and 502 with status and error_code', function (): void {
    $cases = [
        [402, 'card_declined', 'stripe declined charge: insufficient_funds'],
        [409, 'idempotency_conflict', 'idempotency key reused with different payload'],
        [502, 'all_providers_failed', 'all payment providers failed'],
    ];

    foreach ($cases as [$status, $code, $message]) {
        $client = new PaygateClient(
            transport: fn (): array => [
                'status' => $status,
                'body' => [
                    'error_code' => $code,
                    'message' => $message,
                    'attempts' => [['provider' => 'stripe', 'retryable' => false]],
                ],
            ],
        );

        $caught = null;
        try {
            $client->charge(['amount_minor' => 1000, 'currency' => 'USD'], 'idem_err');
        } catch (PaygateException $e) {
            $caught = $e;
        }

        assertTrue($caught instanceof PaygateException, "expected PaygateException for HTTP {$status}");
        assertSame($status, $caught->status, 'status mismatch');
        assertSame($status, $caught->getCode(), 'exception code mismatch');
        assertSame($code, $caught->errorCode, 'errorCode mismatch');
        assertSame($message, $caught->getMessage(), 'message mismatch');
        assertSame($code, $caught->body['error_code'] ?? null, 'body mismatch');
    }
});

test('getCharge and providers call expected paths with URL encoding', function (): void {
    $calls = [];

    $client = new PaygateClient(
        baseUrl: 'http://paygate.internal:8000',
        apiKey: 'sk_test_read',
        transport: function (string $method, string $url, array $headers) use (&$calls): array {
            $calls[] = [$method, $url, $headers['X-API-Key'] ?? null];

            return ['status' => 200, 'body' => ['ok' => true]];
        },
    );

    $client->getCharge('chg/123 45');
    $client->providers();

    assertSame(['GET', 'http://paygate.internal:8000/api/charges/chg%2F123%2045', 'sk_test_read'], $calls[0]);
    assertSame(['GET', 'http://paygate.internal:8000/api/providers', 'sk_test_read'], $calls[1]);
});

test('refund builds full and partial refund payloads', function (): void {
    $calls = [];

    $client = new PaygateClient(
        baseUrl: 'http://127.0.0.1:8000',
        apiKey: 'sk_test_refund',
        transport: function (string $method, string $url, array $headers, ?array $payload) use (&$calls): array {
            $calls[] = compact('method', 'url', 'headers', 'payload');

            return ['status' => 200, 'body' => ['status' => 'refunded']];
        },
    );

    // full refund without reason
    $client->refund('chg_full');
    // full refund with reason
    $client->refund('chg_full_reason', null, 'duplicate');
    // partial refund without reason
    $client->refund('chg_partial', 2500);
    // partial refund with reason
    $client->refund('chg_partial_reason', 2500, 'customer_request');

    assertSame('POST', $calls[0]['method']);
    assertSame('http://127.0.0.1:8000/api/charges/chg_full/refund', $calls[0]['url']);
    assertSame([], $calls[0]['payload']);
    assertSame('sk_test_refund', $calls[0]['headers']['X-API-Key'] ?? null);

    assertSame(['reason' => 'duplicate'], $calls[1]['payload']);
    assertSame(['amount_minor' => 2500], $calls[2]['payload']);
    assertSame(['amount_minor' => 2500, 'reason' => 'customer_request'], $calls[3]['payload']);
});

test('verifyForwardedSignature accepts valid signature within replay window', function (): void {
    $secret = 'whsec_test_forward_secret';
    $body = '{"event_id":"evt_1","kind":"payment.succeeded","amount_minor":4900}';
    $ts = 1765000000;

    $header = PaygateClient::signPayload($body, $ts, $secret);
    $expectedHex = hash_hmac('sha256', "{$ts}.{$body}", $secret);

    assertSame("t={$ts},v1={$expectedHex}", $header);
    assertTrue(PaygateClient::verifyForwardedSignature($body, $header, $secret, 300, $ts));
    assertTrue(PaygateClient::verifyForwardedSignature($body, $header, $secret, 300, $ts + 300));
    assertTrue(PaygateClient::verifyForwardedSignature($body, $header, $secret, 300, $ts - 120));
});

test('verifyForwardedSignature rejects tampered body and wrong or empty secret', function (): void {
    $secret = 'whsec_test_forward_secret';
    $body = '{"event_id":"evt_1","amount_minor":4900}';
    $ts = 1765000000;
    $header = PaygateClient::signPayload($body, $ts, $secret);

    $tampered = '{"event_id":"evt_1","amount_minor":9900}';
    assertTrue(!PaygateClient::verifyForwardedSignature($tampered, $header, $secret, 300, $ts));
    assertTrue(!PaygateClient::verifyForwardedSignature($body, $header, 'whsec_test_wrong', 300, $ts));
    assertTrue(!PaygateClient::verifyForwardedSignature($body, $header, '', 300, $ts));
});

test('verifyForwardedSignature rejects bad hex signatures', function (): void {
    $secret = 'whsec_test_forward_secret';
    $body = '{"event_id":"evt_1"}';
    $ts = 1765000000;
    $validHex = hash_hmac('sha256', "{$ts}.{$body}", $secret);
    $flipped = ($validHex[0] === 'a' ? 'b' : 'a') . substr($validHex, 1);

    assertTrue(!PaygateClient::verifyForwardedSignature($body, "t={$ts},v1=not-hex", $secret, 300, $ts));
    assertTrue(!PaygateClient::verifyForwardedSignature($body, "t={$ts},v1=" . str_repeat('z', 64), $secret, 300, $ts));
    assertTrue(!PaygateClient::verifyForwardedSignature($body, "t={$ts},v1=" . substr($validHex, 0, 62), $secret, 300, $ts));
    assertTrue(!PaygateClient::verifyForwardedSignature($body, "t={$ts},v1={$flipped}", $secret, 300, $ts));
});

test('verifyForwardedSignature rejects expired and far-future timestamps', function (): void {
    $secret = 'whsec_test_forward_secret';
    $body = '{"event_id":"evt_old"}';
    $ts = 1765000000;
    $header = PaygateClient::signPayload($body, $ts, $secret);

    assertTrue(!PaygateClient::verifyForwardedSignature($body, $header, $secret, 300, $ts + 301));
    assertTrue(!PaygateClient::verifyForwardedSignature($body, $header, $secret, 300, $ts - 301));
    assertTrue(!PaygateClient::verifyForwardedSignature($body, $header, $secret, -1, $ts));
});

test('verifyForwardedSignature rejects malformed headers', function (): void {
    $secret = 'whsec_test_forward_secret';
    $body = '{"event_id":"evt_bad"}';
    $ts = 1765000000;
    $hex = hash_hmac('sha256', "{$ts}.{$body}", $secret);

    $badHeaders = [
        '',
        '   ',
        'garbage',
        "t={$ts}",
        "v1={$hex}",
        "t=abc,v1={$hex}",
        "t=-{$ts},v1={$hex}",
        "t={$ts},t={$ts},v1={$hex}",
        "t={$ts},broken_segment,v1={$hex}",
    ];

    foreach ($badHeaders as $bad) {
        assertTrue(
            !PaygateClient::verifyForwardedSignature($body, $bad, $secret, 300, $ts),
            "should reject header: {$bad}"
        );
    }
});

test('verifyForwardedSignature handles whitespace, reordered keys, unknown versions, and rotation', function (): void {
    $secret = 'whsec_test_forward_secret';
    $body = '{"event_id":"evt_ws"}';
    $ts = 1765000000;
    $hex = hash_hmac('sha256', "{$ts}.{$body}", $secret);
    $oldHex = hash_hmac('sha256', "{$ts}.{$body}", 'whsec_test_previous_secret');

    $reordered = "  v1 = {$hex} ,  t = {$ts}  ";
    $uppercase = "v1=" . strtoupper($hex) . ", t={$ts}";
    $rotated = "v0=legacy, v1={$oldHex}, t={$ts}, v1={$hex},";

    assertTrue(PaygateClient::verifyForwardedSignature($body, $reordered, $secret, 300, $ts), 'reordered + whitespace');
    assertTrue(PaygateClient::verifyForwardedSignature($body, $uppercase, $secret, 300, $ts), 'uppercase hex');
    assertTrue(PaygateClient::verifyForwardedSignature($body, $rotated, $secret, 300, $ts), 'rotated v1 list');
});

echo "\nTotal: {$passed} passed, {$failed} failed\n";
exit($failed > 0 ? 1 : 0);
