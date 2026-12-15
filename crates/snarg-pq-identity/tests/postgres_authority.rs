use snarg_pq_identity::broker::IdentityAuthority;
use snarg_pq_identity::postgres_authority::PostgresIdentityAuthority;
use std::str::FromStr;
use tokio_postgres::Config;

#[tokio::test]
async fn async_adapter_uses_restricted_tls_broker_and_read_functions() {
    let Ok(database_url) = std::env::var("BROKER_DATABASE_URL") else {
        eprintln!("BROKER_DATABASE_URL is unset; skipping live PostgreSQL adapter test");
        return;
    };

    let mut config = Config::from_str(&database_url).expect("valid BROKER_DATABASE_URL");
    let authority = PostgresIdentityAuthority::connect(&mut config)
        .await
        .expect("connect with peer-verified TLS and assume broker capability role");

    let principal = authority
        .resolve_federated_principal(
            "https://unknown-issuer.integration.invalid",
            "unknown-subject-integration-test",
        )
        .await
        .expect("restricted broker can call principal resolver");
    assert!(
        principal.is_none(),
        "unknown federated identity must not resolve"
    );

    let snapshot = authority
        .authorization_snapshot(
            "ffffffff-ffff-4fff-8fff-ffffffffffff",
            "eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee",
        )
        .await
        .expect("restricted broker can call authorization snapshot");
    assert!(
        snapshot.is_none(),
        "unknown tenant/principal must not authorize"
    );
}
