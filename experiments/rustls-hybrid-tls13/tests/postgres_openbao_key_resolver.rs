use std::str::FromStr;

use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use aegis_pq_rustls_hybrid_tls13_harness::postgres_openbao_key_resolver::resolve_active_openbao_key;

#[tokio::test]
#[ignore = "requires the disposable PostgreSQL tenant-identity contract fixture"]
async fn resolves_openbao_key_from_authenticated_postgres_login() {
    let database_url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must point to the PostgreSQL contract database");
    let options = PgConnectOptions::from_str(&database_url)
        .expect("DATABASE_URL must be a valid PostgreSQL connection URL");

    // The CI database owner is a superuser. Switch the authenticated session
    // identity before handing the connection to the resolver; SET LOCAL ROLE
    // inside the resolver must not change session_user.
    let pool = PgPoolOptions::new()
        .max_connections(1)
        .after_connect(|connection, _metadata| {
            Box::pin(async move {
                sqlx::query("SET SESSION AUTHORIZATION snarg_test_tenant_b")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect_with(options)
        .await
        .expect("could not connect to PostgreSQL contract database");

    let resolved = resolve_active_openbao_key(&pool, "snarg_test_tenant_b")
        .await
        .expect("Tenant B should resolve its own registered OpenBao key");

    assert_eq!(resolved.tenant_id, "tenant-b");
    assert_eq!(resolved.database_login, "snarg_test_tenant_b");
    assert_eq!(resolved.key_id.to_string(), "00000000-0000-4000-8000-000000000c11");
    assert_eq!(resolved.key_version, 1);
    assert_eq!(resolved.transit_mount, "transit");
    assert_eq!(resolved.key_name, "tenant_b_evidence");

    let mismatch = resolve_active_openbao_key(&pool, "snarg_test_tenant_a")
        .await
        .expect_err("resolver must reject a configured LOGIN that differs from session_user");
    assert!(mismatch.contains("does not match"));
    pool.close().await;
}
