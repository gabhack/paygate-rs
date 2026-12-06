<?php

declare(strict_types=1);

namespace Paygate\Bridge;

use Illuminate\Support\Facades\Http;
use InvalidArgumentException;
use JsonException;
use Throwable;

class PaygateClient
{
    private readonly string $baseUrl;

    /**
     * @var (callable(string, string, array<string, string>, ?array<string, mixed>): array{status: int, body: array<string, mixed>|string|null})|null
     */
    private $transport;

    public function __construct(
        string $baseUrl = 'http://127.0.0.1:8000',
        #[\SensitiveParameter] private readonly ?string $apiKey = null,
        private readonly int $timeout = 10,
        ?callable $transport = null,
    ) {
        $this->baseUrl = rtrim($baseUrl, '/');
        $this->transport = $transport;
    }

    /**
     * @param array<string, mixed> $payload
     * @return array<string, mixed>
     */
    public function charge(array $payload, ?string $idempotencyKey = null): array
    {
        $key = ($idempotencyKey === null || trim($idempotencyKey) === '')
            ? self::uuidV4()
            : $idempotencyKey;

        return $this->request('POST', '/api/charges', $payload, [
            'Idempotency-Key' => $key,
        ]);
    }

    /**
     * @return array<string, mixed>
     */
    public function getCharge(string $chargeId): array
    {
        return $this->request('GET', '/api/charges/' . rawurlencode($chargeId));
    }

    /**
     * @return array<string, mixed>
     */
    public function refund(string $chargeId, ?int $amountMinor = null, ?string $reason = null): array
    {
        $payload = [];

        if ($amountMinor !== null) {
            $payload['amount_minor'] = $amountMinor;
        }

        if ($reason !== null) {
            $payload['reason'] = $reason;
        }

        return $this->request('POST', '/api/charges/' . rawurlencode($chargeId) . '/refund', $payload);
    }

    /**
     * @return array<string, mixed>
     */
    public function providers(): array
    {
        return $this->request('GET', '/api/providers');
    }

    public static function signPayload(string $rawBody, int $timestamp, #[\SensitiveParameter] string $secret): string
    {
        $sig = hash_hmac('sha256', "{$timestamp}.{$rawBody}", $secret);

        return "t={$timestamp},v1={$sig}";
    }

    public static function verifyForwardedSignature(
        string $rawBody,
        string $header,
        #[\SensitiveParameter] string $secret,
        int $toleranceSeconds = 300,
        ?int $now = null,
    ): bool {
        if ($secret === '' || trim($header) === '' || $toleranceSeconds < 0) {
            return false;
        }

        $timestamp = null;
        $signatures = [];

        foreach (explode(',', $header) as $part) {
            $part = trim($part);
            if ($part === '') {
                continue;
            }

            if (!str_contains($part, '=')) {
                return false;
            }

            [$key, $value] = explode('=', $part, 2);
            $key = trim($key);
            $value = trim($value);

            if ($key === 't') {
                // reject duplicate or non-numeric timestamps so callers can't smuggle a second window
                if ($timestamp !== null || $value === '' || !ctype_digit($value)) {
                    return false;
                }
                $timestamp = (int) $value;
            } elseif ($key === 'v1') {
                if (strlen($value) !== 64 || !ctype_xdigit($value)) {
                    return false;
                }
                $signatures[] = strtolower($value);
            }
        }

        if ($timestamp === null || $signatures === []) {
            return false;
        }

        $current = $now ?? time();
        if (abs($current - $timestamp) > $toleranceSeconds) {
            return false;
        }

        $expected = hash_hmac('sha256', "{$timestamp}.{$rawBody}", $secret);
        $matched = false;

        foreach ($signatures as $candidate) {
            if (hash_equals($expected, $candidate)) {
                $matched = true;
            }
        }

        return $matched;
    }

    /**
     * @param array<string, mixed>|null $payload
     * @param array<string, string> $extraHeaders
     * @return array<string, mixed>
     */
    private function request(string $method, string $path, ?array $payload = null, array $extraHeaders = []): array
    {
        $url = $this->baseUrl . $path;
        $headers = array_merge(['Accept' => 'application/json'], $extraHeaders);

        if ($this->apiKey !== null && $this->apiKey !== '') {
            $headers['X-API-Key'] = $this->apiKey;
        }

        $rawResponse = $this->transport !== null
            ? ($this->transport)($method, $url, $headers, $payload)
            : $this->sendViaLaravel($method, $url, $headers, $payload);

        $status = (int) ($rawResponse['status'] ?? 0);
        $decoded = $this->decodeBody($rawResponse['body'] ?? null);

        if ($status < 200 || $status >= 300) {
            throw PaygateException::fromResponse($status, $decoded);
        }

        return $decoded;
    }

    /**
     * @param array<string, string> $headers
     * @param array<string, mixed>|null $payload
     * @return array{status: int, body: array<string, mixed>|string|null}
     */
    private function sendViaLaravel(string $method, string $url, array $headers, ?array $payload): array
    {
        if (!class_exists(Http::class)) {
            throw new PaygateException(
                'illuminate/http is not installed; inject a custom transport callable for standalone usage'
            );
        }

        try {
            $pending = Http::timeout($this->timeout)
                ->acceptJson()
                ->withHeaders($headers);

            if ($method === 'GET') {
                $response = $pending->get($url);
            } elseif ($method === 'POST') {
                // php encodes [] as a json array, serde expects an object for empty refund bodies
                $json = json_encode($payload === null || $payload === [] ? (object) [] : $payload, JSON_THROW_ON_ERROR);
                $response = $pending->withBody($json, 'application/json')->post($url);
            } else {
                throw new InvalidArgumentException("unsupported HTTP method: {$method}");
            }
        } catch (InvalidArgumentException $e) {
            throw $e;
        } catch (JsonException $e) {
            throw new PaygateException('failed to encode request payload: ' . $e->getMessage(), 0, 'encoding_error', [], $e);
        } catch (Throwable $e) {
            throw new PaygateException('paygate connection error: ' . $e->getMessage(), 0, 'connection_error', [], $e);
        }

        $json = $response->json();

        return [
            'status' => $response->status(),
            'body' => is_array($json) ? $json : $response->body(),
        ];
    }

    /**
     * @return array<string, mixed>
     */
    private function decodeBody(mixed $body): array
    {
        if (is_array($body)) {
            return $body;
        }

        if (!is_string($body) || trim($body) === '') {
            return [];
        }

        $decoded = json_decode($body, true);

        return is_array($decoded) ? $decoded : ['raw' => $body];
    }

    private static function uuidV4(): string
    {
        $bytes = random_bytes(16);
        $bytes[6] = chr((ord($bytes[6]) & 0x0f) | 0x40);
        $bytes[8] = chr((ord($bytes[8]) & 0x3f) | 0x80);

        return vsprintf('%s%s-%s-%s-%s-%s%s%s', str_split(bin2hex($bytes), 4));
    }
}
