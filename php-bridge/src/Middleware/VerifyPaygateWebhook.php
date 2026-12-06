<?php

declare(strict_types=1);

namespace Paygate\Bridge\Middleware;

use Closure;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Paygate\Bridge\PaygateClient;
use Symfony\Component\HttpFoundation\Response;

class VerifyPaygateWebhook
{
    public function __construct(
        #[\SensitiveParameter] private readonly ?string $secret = null,
        private readonly ?int $toleranceSeconds = null,
    ) {
    }

    public function handle(Request $request, Closure $next): Response
    {
        $secret = $this->secret ?? (string) config('paygate.webhook_secret', '');
        $tolerance = $this->toleranceSeconds ?? (int) config('paygate.webhook_tolerance_seconds', 300);
        $signature = $request->header('X-Paygate-Signature');

        if ($secret === '' || !is_string($signature) || trim($signature) === '') {
            return new JsonResponse([
                'error' => 'missing_signature',
                'message' => 'missing webhook signature or forward secret',
            ], 401);
        }

        // always verify against raw request bytes, never re-encoded $request->all()
        $rawBody = $request->getContent();

        if (!PaygateClient::verifyForwardedSignature($rawBody, $signature, $secret, $tolerance)) {
            return new JsonResponse([
                'error' => 'invalid_signature',
                'message' => 'invalid or expired paygate webhook signature',
            ], 401);
        }

        return $next($request);
    }
}
