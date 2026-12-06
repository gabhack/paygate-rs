<?php

declare(strict_types=1);

namespace Paygate\Bridge;

use RuntimeException;
use Throwable;

class PaygateException extends RuntimeException
{
    /**
     * @param array<string, mixed> $body
     */
    public function __construct(
        string $message,
        public readonly int $status = 0,
        public readonly ?string $errorCode = null,
        public readonly array $body = [],
        ?Throwable $previous = null,
    ) {
        parent::__construct($message, $status, $previous);
    }

    /**
     * @param array<string, mixed> $body
     */
    public static function fromResponse(int $status, array $body): self
    {
        $errorCode = null;
        if (isset($body['error_code']) && is_string($body['error_code']) && $body['error_code'] !== '') {
            $errorCode = $body['error_code'];
        } elseif (isset($body['error']) && is_string($body['error']) && $body['error'] !== '') {
            $errorCode = $body['error'];
        } elseif (isset($body['code']) && is_string($body['code']) && $body['code'] !== '') {
            $errorCode = $body['code'];
        }

        $message = "paygate request failed with HTTP {$status}";
        if (isset($body['message']) && is_string($body['message']) && $body['message'] !== '') {
            $message = $body['message'];
        } elseif (isset($body['error']) && is_string($body['error']) && $body['error'] !== '') {
            $message = $body['error'];
        }

        return new self($message, $status, $errorCode, $body);
    }
}
