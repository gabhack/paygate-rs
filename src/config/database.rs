use laravel::config::database::{ConnectionConfig, Database};
use laravel::config::{self, Env};

#[config::section]
fn database(env: &Env) -> Database {
    let mut database = Database::from_env(env);

    // default to local sqlite file so cloning + running doesn't force spinning up postgres
    database
        .add_connection(
            "sqlite",
            ConnectionConfig::new("sqlite://storage/paygate.sqlite?mode=rwc"),
        )
        .apply_env(env);

    database
}
