use laravel::db::AnyTransaction;

pub async fn migrate(tx: &mut AnyTransaction<'_>) -> laravel::Result<()> {
    tx.schema()
        .create("charges", |table| {
            table.string("id").primary();
            table.string("provider").index();
            table.string("provider_reference").index();
            table.string("status").index();
            table.big_integer("amount_minor");
            table.big_integer("refunded_minor").default(0);
            table.string("currency").length(8);
            table.string("reference").index();
            table.string("raw_status");
            table.text("attempted_providers_json");
            table.string("created_at");
            table.string("updated_at");
        })
        .await?;

    tx.schema()
        .create("refunds", |table| {
            table.string("id").primary();
            table.string("charge_id").index();
            table.string("provider");
            table.string("provider_refund_id");
            table.big_integer("amount_minor");
            table.string("status");
            table.text("reason").nullable();
            table.string("created_at");
        })
        .await?;

    tx.schema()
        .create("idempotency_keys", |table| {
            table.string("key").primary();
            table.string("request_hash");
            table.integer("response_status");
            table.long_text("response_body");
            table.string("created_at");
        })
        .await?;

    tx.schema()
        .create("webhook_events", |table| {
            table.id();
            table.string("provider");
            table.string("event_id");
            table.string("kind");
            table.string("provider_reference").nullable().index();
            table.string("merchant_reference").nullable();
            table.big_integer("amount_minor").nullable();
            table.string("currency").length(8).nullable();
            table.string("raw_type");
            table.long_text("payload_json");
            table.string("received_at");

            table.unique(["provider", "event_id"]);
        })
        .await
}
