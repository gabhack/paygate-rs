use std::fmt;
use std::time::Duration;

use laravel::config::Section;

use crate::gateways::GatewayMode;
use crate::gateways::mercadopago::MercadoPagoConfig;
use crate::gateways::stripe::StripeConfig;
use crate::gateways::wompi::WompiConfig;
use crate::routing::BreakerConfig;

#[derive(Clone, Section)]
pub struct PaygateConfig {
    #[env("PAYGATE_MODE")]
    pub mode_raw: Option<String>,

    #[env("PAYGATE_API_KEY")]
    pub api_key_raw: Option<String>,

    #[env("WEBHOOK_TOLERANCE_SECS")]
    pub webhook_tolerance_secs: Option<i64>,

    #[env("WEBHOOK_FORWARD_URL")]
    pub webhook_forward_url_raw: Option<String>,

    #[env("WEBHOOK_FORWARD_SECRET")]
    pub webhook_forward_secret_raw: Option<String>,

    #[env("BREAKER_FAILURE_THRESHOLD")]
    pub breaker_failure_threshold: Option<u32>,

    #[env("BREAKER_COOLDOWN_SECS")]
    pub breaker_cooldown_secs: Option<u64>,

    #[env("STRIPE_SECRET_KEY")]
    pub stripe_secret_key: Option<String>,

    #[env("STRIPE_WEBHOOK_SECRET")]
    pub stripe_webhook_secret: Option<String>,

    #[env("STRIPE_API_BASE")]
    pub stripe_api_base: Option<String>,

    #[env("WOMPI_PRIVATE_KEY")]
    pub wompi_private_key: Option<String>,

    #[env("WOMPI_EVENTS_SECRET")]
    pub wompi_events_secret: Option<String>,

    #[env("WOMPI_API_BASE")]
    pub wompi_api_base: Option<String>,

    #[env("MERCADOPAGO_ACCESS_TOKEN")]
    pub mercadopago_access_token: Option<String>,

    #[env("MERCADOPAGO_WEBHOOK_SECRET")]
    pub mercadopago_webhook_secret: Option<String>,

    #[env("MERCADOPAGO_API_BASE")]
    pub mercadopago_api_base: Option<String>,
}

impl fmt::Debug for PaygateConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PaygateConfig")
            .field("mode", &self.mode())
            .field("api_key_set", &self.api_key().is_some())
            .field("webhook_tolerance_secs", &self.tolerance_secs())
            .field("webhook_forward_url", &self.webhook_forward_url())
            .field("breaker", &self.breaker())
            .finish_non_exhaustive()
    }
}

fn non_empty(val: &Option<String>) -> Option<String> {
    val.as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
}

impl PaygateConfig {
    pub fn mode(&self) -> GatewayMode {
        self.mode_raw
            .as_deref()
            .map(GatewayMode::from_env_str)
            .unwrap_or(GatewayMode::Sandbox)
    }

    pub fn api_key(&self) -> Option<String> {
        non_empty(&self.api_key_raw)
    }

    pub fn tolerance_secs(&self) -> i64 {
        self.webhook_tolerance_secs.unwrap_or(300)
    }

    pub fn webhook_forward_url(&self) -> Option<String> {
        non_empty(&self.webhook_forward_url_raw)
    }

    fn default_or_empty(&self, val: &Option<String>, sandbox_default: &str) -> String {
        if let Some(v) = non_empty(val) {
            return v;
        }
        // never fall back to public test secrets when running in live mode
        match self.mode() {
            GatewayMode::Sandbox => sandbox_default.to_string(),
            GatewayMode::Live => String::new(),
        }
    }

    pub fn webhook_forward_secret(&self) -> String {
        self.default_or_empty(&self.webhook_forward_secret_raw, "dev_forward_secret")
    }

    pub fn breaker(&self) -> BreakerConfig {
        BreakerConfig {
            failure_threshold: self.breaker_failure_threshold.unwrap_or(3).max(1),
            cooldown: Duration::from_secs(self.breaker_cooldown_secs.unwrap_or(30).max(1)),
        }
    }

    pub fn stripe(&self) -> StripeConfig {
        StripeConfig {
            mode: self.mode(),
            secret_key: non_empty(&self.stripe_secret_key).unwrap_or_default(),
            webhook_secret: self.default_or_empty(&self.stripe_webhook_secret, "whsec_test_stripe_secret"),
            api_base: non_empty(&self.stripe_api_base).unwrap_or_else(|| "https://api.stripe.com".to_string()),
            webhook_tolerance_secs: self.tolerance_secs(),
        }
    }

    pub fn wompi(&self) -> WompiConfig {
        WompiConfig {
            mode: self.mode(),
            private_key: non_empty(&self.wompi_private_key).unwrap_or_default(),
            events_secret: self.default_or_empty(&self.wompi_events_secret, "test_events_wompi_secret"),
            api_base: non_empty(&self.wompi_api_base).unwrap_or_else(|| "https://sandbox.wompi.co/v1".to_string()),
            webhook_tolerance_secs: self.tolerance_secs(),
        }
    }

    pub fn mercadopago(&self) -> MercadoPagoConfig {
        MercadoPagoConfig {
            mode: self.mode(),
            access_token: non_empty(&self.mercadopago_access_token).unwrap_or_default(),
            webhook_secret: self.default_or_empty(&self.mercadopago_webhook_secret, "test_mp_webhook_secret"),
            api_base: non_empty(&self.mercadopago_api_base)
                .unwrap_or_else(|| "https://api.mercadopago.com".to_string()),
            webhook_tolerance_secs: self.tolerance_secs(),
        }
    }
}
