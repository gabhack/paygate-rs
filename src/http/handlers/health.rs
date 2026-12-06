use laravel::prelude::*;
use serde_json::json;

use crate::config::gateways::PaygateConfig;
use crate::routing::{BreakerState, PaymentRouter};

pub async fn show(router: Inject<PaymentRouter>) -> Response {
    let config = laravel::config();
    let mode = config.section::<PaygateConfig>().mode();
    let snapshots = router.breaker().all_snapshots();
    let degraded = snapshots.iter().any(|s| s.state == BreakerState::Open);

    Json(json!({
        "status": if degraded { "degraded" } else { "ok" },
        "service": "paygate-rs",
        "mode": mode.as_str(),
        "laravel_rust": laravel::VERSION,
        "breakers": snapshots,
    }))
    .into_response()
}
