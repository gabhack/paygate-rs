<?php

declare(strict_types=1);

return [
    'base_url' => env('PAYGATE_URL', 'http://127.0.0.1:8000'),
    'api_key' => env('PAYGATE_API_KEY'),
    'webhook_secret' => env('PAYGATE_FORWARD_SECRET'),
    'timeout' => (int) env('PAYGATE_TIMEOUT', 5),
    'webhook_tolerance_seconds' => (int) env('PAYGATE_WEBHOOK_TOLERANCE', 300),
];
