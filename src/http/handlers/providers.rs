use laravel::prelude::*;
use serde_json::json;

use crate::domain::Currency;
use crate::routing::PaymentRouter;

pub async fn index(router: Inject<PaymentRouter>) -> Response {
    let providers: Vec<_> = router
        .registry()
        .list()
        .into_iter()
        .map(|adapter| {
            let p = adapter.provider();
            let breaker = router.breaker().snapshot(p);
            json!({
                "provider": p.as_str(),
                "mode": adapter.mode().as_str(),
                "currencies": p.supported_currencies(),
                "circuit_breaker": breaker,
            })
        })
        .collect();

    let routing_defaults = json!({
        "COP": Currency::Cop.default_chain(),
        "USD": Currency::Usd.default_chain(),
        "EUR": Currency::Eur.default_chain(),
        "MXN": Currency::Mxn.default_chain(),
        "ARS": Currency::Ars.default_chain(),
        "BRL": Currency::Brl.default_chain(),
    });

    Json(json!({
        "providers": providers,
        "routing_defaults": routing_defaults,
    }))
    .into_response()
}
