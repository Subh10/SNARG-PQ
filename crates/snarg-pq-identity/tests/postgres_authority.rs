use snarg_pq_identity::broker::IdentityAuthority;
use snarg_pq_identity::postgres_authority::PostgresIdentityAuthority;
use openssl::ssl::{SslConnector, SslMethod, SslVerifyMode};
use postgres_openssl::MakeTlsConnector;
use std::str::FromStr;
use tokio_postgres::{config::SslMode, error::SqlState, Config};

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
async fn postgres_statement_timeout_cancels_server_query_and_connection_recovers() {
    let Ok(database_url) = std::env::var("BROKER_DATABASE_URL") else {
        eprintln!("BROKER_DATABASE_URL is unset; skipping PostgreSQL cancellation test");
        return;
    };

    let mut config = Config::from_str(&database_url).expect("valid BROKER_DATABASE_URL");
    config.ssl_mode(SslMode::Require);
    let mut builder =
        SslConnector::builder(SslMethod::tls_client()).expect("create TLS connector");
    builder
        .set_default_verify_paths()
        .expect("load system trust roots");
    builder.set_verify(SslVerifyMode::PEER);
    let tls = MakeTlsConnector::new(builder.build());
    let (client, connection) = config
        .connect(tls)
        .await
        .expect("connect using verified TLS");
    tokio::spawn(async move {
        let _ = connection.await;
    });
    client
        .batch_execute("SET ROLE snarg_identity_broker; SET statement_timeout = '4s'")
        .await
        .expect("assume broker role and set server-side statement deadline");

    let started = tokio::time::Instant::now();
    let error = tokio::time::timeout(
        std::time::Duration::from_secs(6),
        client.query_one("SELECT pg_sleep(10)", &[]),
    )
    .await
    .expect("server must cancel the statement before the client deadline")
    .expect_err("pg_sleep longer than statement_timeout must be cancelled");
    assert_eq!(
        error.code(),
        Some(&SqlState::QUERY_CANCELED),
        "PostgreSQL must report query_canceled, not a client-side timeout"
    );
    assert!(
        started.elapsed() < std::time::Duration::from_secs(6),
        "server-side statement timeout must fire before the outer test deadline"
    );

    let row = client
        .query_one("SELECT 1", &[])
        .await
        .expect("connection remains usable after server cancels the statement");
    let value: i32 = row.get(0);
    assert_eq!(value, 1);
}
