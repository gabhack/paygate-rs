use std::sync::Arc;

use laravel::Application;
use laravel::foundation::ApplicationBuilder;

use crate::config::gateways::PaygateConfig;
use crate::gateways::GatewayRegistry;
use crate::gateways::mercadopago::MercadoPagoAdapter;
use crate::gateways::stripe::StripeAdapter;
use crate::gateways::wompi::WompiAdapter;
use crate::routes;
use crate::routing::{CircuitBreaker, PaymentRouter};

laravel::db::migrations!(fn migrations = "database/migrations");

pub fn build_router(cfg: &PaygateConfig) -> PaymentRouter {
    let mut registry = GatewayRegistry::new();
    registry.register(Arc::new(StripeAdapter::new(cfg.stripe())));
    registry.register(Arc::new(WompiAdapter::new(cfg.wompi())));
    registry.register(Arc::new(MercadoPagoAdapter::new(cfg.mercadopago())));

    PaymentRouter::new(registry, CircuitBreaker::new(cfg.breaker()))
}

pub fn configure() -> ApplicationBuilder {
    Application::configure()
        .with_migrations(migrations())
        .with_services(|app| {
            app.singleton(async |app| {
                let cfg = app.config().section::<PaygateConfig>();
                Ok(build_router(cfg))
            });
        })
        .with_routing(|routing, _| {
            routing.api(routes::api::routes).health("/up");
        })
}

pub fn create() -> Application {
    configure().create()
}
