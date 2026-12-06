<?php

declare(strict_types=1);

namespace Paygate\Bridge;

use Illuminate\Support\ServiceProvider;

class PaygateServiceProvider extends ServiceProvider
{
    public function register(): void
    {
        $this->mergeConfigFrom(__DIR__ . '/../config/paygate.php', 'paygate');

        $this->app->singleton(PaygateClient::class, function ($app): PaygateClient {
            $cfg = $app['config']->get('paygate', []);

            return new PaygateClient(
                baseUrl: (string) ($cfg['base_url'] ?? 'http://127.0.0.1:8000'),
                apiKey: isset($cfg['api_key']) && $cfg['api_key'] !== '' ? (string) $cfg['api_key'] : null,
                timeout: (int) ($cfg['timeout'] ?? 5),
            );
        });
    }

    public function boot(): void
    {
        if ($this->app->runningInConsole()) {
            $this->publishes([
                __DIR__ . '/../config/paygate.php' => $this->app->configPath('paygate.php'),
            ], 'paygate-config');
        }
    }
}
