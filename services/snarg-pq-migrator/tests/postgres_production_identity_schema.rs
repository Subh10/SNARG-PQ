use std::str::FromStr;

use sqlx::{Connection, PgConnection, postgres::PgConnectOptions};

const IDENTITY_MIGRATION: &str =
    include_str!("../migrations/0001_production_identity_trust_anchor_registry.sql");

#[tokio::test]
async fn production_identity_registry_is_owned_and_closed_to_public() {
    let Ok(database_url) = std::env::var("SNARG_PQ_MIGRATOR_TEST_DATABASE_URL") else {
        return;
    };
    let options = PgConnectOptions::from_str(&database_url).expect("valid PostgreSQL test URL");
    let mut connection = PgConnection::connect_with(&options)
        .await
        .expect("PostgreSQL test service must be available");

    sqlx::query("DROP SCHEMA IF EXISTS snarg_identity CASCADE")
        .execute(&mut connection)
        .await
        .expect("remove prior test schema");

    let mut transaction = connection
        .begin()
        .await
        .expect("begin migration transaction");
    sqlx::raw_sql(IDENTITY_MIGRATION)
        .execute(&mut *transaction)
        .await
        .expect("apply production identity migration under identity owner");
    transaction
        .commit()
        .await
        .expect("commit migration transaction");

    let schema_owner: String = sqlx::query_scalar(
        "SELECT r.rolname FROM pg_namespace n
         JOIN pg_roles r ON r.oid = n.nspowner
         WHERE n.nspname = 'snarg_identity'",
    )
    .fetch_one(&mut connection)
    .await
    .expect("read identity schema owner");
    assert_eq!(schema_owner, "snarg_identity_owner");

    let wrong_table_owners: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_class c
         JOIN pg_namespace n ON n.oid = c.relnamespace
         JOIN pg_roles r ON r.oid = c.relowner
         WHERE n.nspname = 'snarg_identity'
           AND c.relkind IN ('r', 'p', 'S')
           AND r.rolname <> 'snarg_identity_owner'",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect identity relation owners");
    assert_eq!(wrong_table_owners, 0);

    let public_schema_access: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1
             FROM pg_namespace n,
                  LATERAL aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) a
             WHERE n.nspname = 'snarg_identity'
               AND a.grantee = 0
               AND a.privilege_type IN ('USAGE', 'CREATE')
         )",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect PUBLIC schema ACL");
    assert!(!public_schema_access, "PUBLIC must have no schema access");

    let resolver_owner: String = sqlx::query_scalar(
        "SELECT r.rolname FROM pg_proc p
         JOIN pg_namespace n ON n.oid = p.pronamespace
         JOIN pg_roles r ON r.oid = p.proowner
         WHERE n.nspname = 'snarg_identity'
           AND p.proname = 'resolve_trusted_tenant_assertion_anchor'",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect resolver owner");
    assert_eq!(resolver_owner, "snarg_identity_owner");

    let public_can_resolve: bool = sqlx::query_scalar(
        "SELECT has_function_privilege(
             'public',
             'snarg_identity.resolve_trusted_tenant_assertion_anchor(text,text,text)',
             'EXECUTE'
         )",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect resolver PUBLIC execute privilege");
    assert!(!public_can_resolve, "PUBLIC must not execute the resolver");

    sqlx::query("DROP SCHEMA snarg_identity CASCADE")
        .execute(&mut connection)
        .await
        .expect("clean up identity schema");
    connection.close().await.expect("close test connection");
}
