use laravel::Application;
use laravel::foundation::ApplicationBuilder;

pub fn create() -> Application {
    configure().create()
}

pub fn configure() -> ApplicationBuilder {
    crate::configure()
        .for_testing(env!("CARGO_MANIFEST_DIR"))
        .with_envs([
            ("APP_ENV", "testing"),
            ("APP_DEBUG", "true"),
            ("DB_CONNECTION", "sqlite"),
            ("DATABASE_URL", "sqlite::memory:"),
            ("CACHE_STORE", "memory"),
            ("QUEUE_CONNECTION", "sync"),
            ("SESSION_DRIVER", "memory"),
            ("BROADCAST_CONNECTION", "discard"),
            ("FEATURE_STORE", "memory"),
            ("MAIL_MAILER", "log"),
            ("SMS_SENDER", "log"),
            ("WORKFLOW_STORE", "memory"),
            ("OTEL_SDK_DISABLED", "true"),
            ("PAYGATE_MODE", "sandbox"),
            ("PAYGATE_API_KEY", ""),
            ("STRIPE_WEBHOOK_SECRET", "whsec_test_stripe_secret"),
            ("WOMPI_EVENTS_SECRET", "test_events_wompi_secret"),
            ("MERCADOPAGO_WEBHOOK_SECRET", "test_mp_webhook_secret"),
            ("WEBHOOK_TOLERANCE_SECS", "300"),
            ("WEBHOOK_FORWARD_URL", ""),
            ("WEBHOOK_FORWARD_SECRET", "dev_forward_secret"),
            ("BREAKER_FAILURE_THRESHOLD", "3"),
            ("BREAKER_COOLDOWN_SECS", "30"),
        ])
        .refresh_database()
}
