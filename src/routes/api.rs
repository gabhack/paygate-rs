use laravel::prelude::*;

use crate::http::handlers::{charges, health, providers, webhooks};
use crate::http::middleware::require_api_key;

pub fn routes(route: &mut Router) {
    route.get("/health", health::show);

    // webhooks authenticate with each gateway's own signature, not our internal api key
    route.post("/webhooks/{provider}", webhooks::ingest);

    route.middleware(require_api_key).group(|route| {
        route.get("/providers", providers::index);
        route.post("/charges", charges::store);
        route.get("/charges/{id}", charges::show);
        route.post("/charges/{id}/refund", charges::refund);
    });
}
