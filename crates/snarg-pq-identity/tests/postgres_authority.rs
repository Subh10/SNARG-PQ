use snarg_pq_identity::broker::IdentityAuthority;
use snarg_pq_identity::postgres_authority::PostgresIdentityAuthority;
use std::str::FromStr;
use std::time::Duration;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use postgres_openssl::MakeTlsConnector;
use tokio_postgres::{Config, config::SslMode, error::SqlState};

#[tokio::test]
async fn async_adapter_uses_restricted_tls_broker_and_read_functions() {
    let Ok(database_url) = std::env::var("BROKER_DATABASE_URL") else {
        eprintln!("BROKER_DATABASE_URL is unset; skipping live PostgreSQL adapter test");
        return;
    };

    let mut config = Config::from_str(&database_url).expect("valid BROKER_DATABASE_URL");
    let authority = PostgresIdentityAuthority::connect_pool(&mut config, 2)
        .await
        .expect("connect with peer-verified TLS and assume broker capability role");

    let (principal, snapshot) = tokio::join!(
        authority.resolve_federated_principal(
            "https://unknown-issuer.integration.invalid",
            "unknown-subject-integration-test",
        ),
        authority.authorization_snapshot(
            "ffffffff-ffff-4fff-8fff-ffffffffffff",
            "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
        ),
    );
    assert!(
        principal
            .expect("restricted broker can call principal resolver")
            .is_none(),
        "unknown federated identity must not resolve"
    );
    assert!(
        snapshot
            .expect("restricted broker can call authorization snapshot")
            .is_none(),
        "unknown tenant/principal must not authorize"
    );
}


#[tokio::test]
async fn broker_session_server_statement_timeout_cancels_and_recovers() {
    let Ok(database_url) = std::env::var("BROKER_DATABASE_URL") else {
        eprintln!("BROKER_DATABASE_URL is unset; skipping live PostgreSQL timeout test");
        return;
    };

    let mut config = Config::from_str(&database_url).expect("valid BROKER_DATABASE_URL");
    config.ssl_mode(SslMode::Require);
    let mut builder = SslConnector::builder(SslMethod::tls_client())
        .expect("create TLS connector");
    builder
        .set_default_verify_paths()
        .expect("load system trust roots");
    builder.set_verify(SslVerifyMode::PEER);
    let tls = MakeTlsConnector::new(builder.build());
    let (client, connection) = config
        .connect(tls)
        .await
        .expect("connect to PostgreSQL with peer-verified TLS");
    let connection_task = tokio::spawn(async move {
        let _ = connection.await;
    });

    client
        .batch_execute("SET ROLE snarg_identity_broker")
        .await
        .expect("assume restricted broker capability role");
    client
        .query_one(
            "SELECT set_config('statement_timeout', $1, false)",
            &[&"4500ms"],
        )
        .await
        .expect("apply server-side statement timeout");

    let error = client
        .query_one("SELECT pg_sleep(6)", &[])
        .await
        .expect_err("PostgreSQL must cancel a statement exceeding 4.5 seconds");
    assert_eq!(
        error.code(),
        Some(&SqlState::QUERY_CANCELED),
        "expected PostgreSQL SQLSTATE 57014, not a client-side timeout"
    );

    let row = client
        .query_one("SELECT 1::INT4", &[])
        .await
        .expect("same broker connection remains usable after server cancellation");
    let value: i32 = row.get(0);
    assert_eq!(value, 1);

    connection_task.abort();
}
