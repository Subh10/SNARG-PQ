use std::str::FromStr;

use sqlx::{Connection, PgConnection, postgres::PgConnectOptions};

const OWNER: &str = "snarg_catalog_owner";
const RUNTIME: &str = "snarg_catalog_runtime";
const CONTROL_SCHEMA: &str = "snarg_catalog_control";

async fn admin_connection() -> Option<PgConnection> {
    let url = std::env::var("SNARG_PQ_MIGRATOR_TEST_DATABASE_URL").ok()?;
    let options = PgConnectOptions::from_str(&url).ok()?;
    Some(
        PgConnection::connect_with(&options)
            .await
            .expect("connect to configured PostgreSQL catalog test database"),
    )
}

async fn cleanup(admin: &mut PgConnection) {
    let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS {CONTROL_SCHEMA} CASCADE"))
        .execute(&mut *admin)
        .await;
    let _ = sqlx::query(&format!("DROP ROLE IF EXISTS {RUNTIME}"))
        .execute(&mut *admin)
        .await;
    let _ = sqlx::query(&format!("DROP ROLE IF EXISTS {OWNER}"))
        .execute(&mut *admin)
        .await;
}

#[tokio::test]
async fn catalog_contract_proves_owner_and_runtime_privilege_boundaries() {
    let Some(mut admin) = admin_connection().await else {
        return;
    };
    cleanup(&mut admin).await;

    for role in [OWNER, RUNTIME] {
        sqlx::query(&format!(
            "CREATE ROLE {role} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT"
        ))
        .execute(&mut admin)
        .await
        .expect("create isolated catalog test role");
    }

    sqlx::query(&format!(
        "CREATE SCHEMA {CONTROL_SCHEMA} AUTHORIZATION {OWNER}"
    ))
    .execute(&mut admin)
    .await
    .expect("create separately owned authority schema");

    sqlx::query(&format!("SET ROLE {OWNER}"))
        .execute(&mut admin)
        .await
        .expect("assume authority owner for fixture DDL");
    sqlx::query(&format!(
        "CREATE TABLE {CONTROL_SCHEMA}.authority_probe (id BIGINT PRIMARY KEY)"
    ))
    .execute(&mut admin)
    .await
    .expect("create authority-owned table");
    sqlx::query(&format!(
        "CREATE FUNCTION {CONTROL_SCHEMA}.authority_probe_fn() RETURNS integer LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog AS 'SELECT 1'"
    ))
    .execute(&mut admin)
    .await
    .expect("create fixed-search-path authority function");
    sqlx::query("RESET ROLE")
        .execute(&mut admin)
        .await
        .expect("restore admin role");

    sqlx::query(&format!(
        "REVOKE ALL ON SCHEMA {CONTROL_SCHEMA} FROM PUBLIC"
    ))
    .execute(&mut admin)
    .await
    .expect("revoke PUBLIC schema access");
    sqlx::query(&format!(
        "REVOKE ALL ON ALL TABLES IN SCHEMA {CONTROL_SCHEMA} FROM PUBLIC, {RUNTIME}"
    ))
    .execute(&mut admin)
    .await
    .expect("revoke PUBLIC and runtime table access");
    sqlx::query(&format!(
        "REVOKE ALL ON ALL FUNCTIONS IN SCHEMA {CONTROL_SCHEMA} FROM PUBLIC, {RUNTIME}"
    ))
    .execute(&mut admin)
    .await
    .expect("revoke PUBLIC and runtime function access");
    sqlx::query(&format!(
        "ALTER DEFAULT PRIVILEGES FOR ROLE {OWNER} IN SCHEMA {CONTROL_SCHEMA} REVOKE ALL ON TABLES FROM PUBLIC"
    ))
    .execute(&mut admin)
    .await
    .expect("revoke default PUBLIC table privileges");
    sqlx::query(&format!(
        "ALTER DEFAULT PRIVILEGES FOR ROLE {OWNER} IN SCHEMA {CONTROL_SCHEMA} REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC"
    ))
    .execute(&mut admin)
    .await
    .expect("revoke default PUBLIC function privileges");

    // Seed deliberately unsafe schema-specific defaults, then revoke them.
    // PostgreSQL combines per-schema defaults with global defaults; a per-schema
    // REVOKE cannot cancel the built-in global PUBLIC EXECUTE grant.
    sqlx::query(&format!(
        "ALTER DEFAULT PRIVILEGES FOR ROLE {OWNER} IN SCHEMA {CONTROL_SCHEMA} GRANT SELECT ON TABLES TO {RUNTIME}"
    ))
    .execute(&mut admin)
    .await
    .expect("seed unsafe runtime table default");
    sqlx::query(&format!(
        "ALTER DEFAULT PRIVILEGES FOR ROLE {OWNER} IN SCHEMA {CONTROL_SCHEMA} GRANT EXECUTE ON FUNCTIONS TO PUBLIC"
    ))
    .execute(&mut admin)
    .await
    .expect("seed unsafe PUBLIC function default");
    sqlx::query(&format!(
        "ALTER DEFAULT PRIVILEGES FOR ROLE {OWNER} IN SCHEMA {CONTROL_SCHEMA} REVOKE SELECT ON TABLES FROM {RUNTIME}"
    ))
    .execute(&mut admin)
    .await
    .expect("revoke runtime table default");
    sqlx::query(&format!(
        "ALTER DEFAULT PRIVILEGES FOR ROLE {OWNER} IN SCHEMA {CONTROL_SCHEMA} REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC"
    ))
    .execute(&mut admin)
    .await
    .expect("revoke PUBLIC function default after seed");
    sqlx::query(&format!(
        "ALTER DEFAULT PRIVILEGES FOR ROLE {OWNER} REVOKE EXECUTE ON FUNCTIONS FROM PUBLIC"
    ))
    .execute(&mut admin)
    .await
    .expect("revoke PostgreSQL global default PUBLIC function execution");

    sqlx::query(&format!("SET ROLE {OWNER}"))
        .execute(&mut admin)
        .await
        .expect("assume owner to create objects using default ACLs");
    sqlx::query(&format!(
        "CREATE TABLE {CONTROL_SCHEMA}.default_acl_probe (id BIGINT PRIMARY KEY)"
    ))
    .execute(&mut admin)
    .await
    .expect("create table under tested default ACLs");
    sqlx::query(&format!(
        "CREATE FUNCTION {CONTROL_SCHEMA}.default_acl_probe_fn() RETURNS integer LANGUAGE sql AS 'SELECT 1'"
    ))
    .execute(&mut admin)
    .await
    .expect("create function under tested default ACLs");
    sqlx::query("RESET ROLE")
        .execute(&mut admin)
        .await
        .expect("restore admin after default ACL fixtures");

    let schema_owner: String = sqlx::query_scalar(
        "SELECT r.rolname FROM pg_namespace n JOIN pg_roles r ON r.oid = n.nspowner WHERE n.nspname = $1",
    )
    .bind(CONTROL_SCHEMA)
    .fetch_one(&mut admin)
    .await
    .expect("read schema owner");
    assert_eq!(schema_owner, OWNER);

    let table_owner: String = sqlx::query_scalar(
        "SELECT r.rolname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_roles r ON r.oid = c.relowner WHERE n.nspname = $1 AND c.relname = 'authority_probe'",
    )
    .bind(CONTROL_SCHEMA)
    .fetch_one(&mut admin)
    .await
    .expect("read table owner");
    assert_eq!(table_owner, OWNER);

    let function_owner: String = sqlx::query_scalar(
        "SELECT r.rolname FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace JOIN pg_roles r ON r.oid = p.proowner WHERE n.nspname = $1 AND p.proname = 'authority_probe_fn'",
    )
    .bind(CONTROL_SCHEMA)
    .fetch_one(&mut admin)
    .await
    .expect("read function owner");
    assert_eq!(function_owner, OWNER);

    let function_search_path: Vec<String> = sqlx::query_scalar(
        "SELECT p.proconfig FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace WHERE n.nspname = $1 AND p.proname = 'authority_probe_fn'",
    )
    .bind(CONTROL_SCHEMA)
    .fetch_one(&mut admin)
    .await
    .expect("read function configuration");
    assert!(
        function_search_path
            .iter()
            .any(|setting| setting == "search_path=pg_catalog"),
        "SECURITY DEFINER function must pin search_path to pg_catalog"
    );

    let public_schema_usage: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_namespace n, LATERAL aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) a WHERE n.nspname = $1 AND a.grantee = 0 AND a.privilege_type = 'USAGE')",
    )
    .bind(CONTROL_SCHEMA)
    .fetch_one(&mut admin)
    .await
    .expect("inspect PUBLIC schema ACL");
    assert!(
        !public_schema_usage,
        "PUBLIC must not have authority schema USAGE"
    );

    let runtime_schema_usage: bool =
        sqlx::query_scalar("SELECT has_schema_privilege($1, $2, 'USAGE')")
            .bind(RUNTIME)
            .bind(CONTROL_SCHEMA)
            .fetch_one(&mut admin)
            .await
            .expect("check runtime schema usage");
    assert!(
        !runtime_schema_usage,
        "runtime must not have authority schema USAGE"
    );

    let runtime_table_select: bool =
        sqlx::query_scalar("SELECT has_table_privilege($1, $2, 'SELECT')")
            .bind(RUNTIME)
            .bind(format!("{CONTROL_SCHEMA}.authority_probe"))
            .fetch_one(&mut admin)
            .await
            .expect("check runtime table SELECT");
    assert!(
        !runtime_table_select,
        "runtime must not read authority tables"
    );

    let runtime_function_execute: bool =
        sqlx::query_scalar("SELECT has_function_privilege($1, $2, 'EXECUTE')")
            .bind(RUNTIME)
            .bind(format!("{CONTROL_SCHEMA}.authority_probe_fn()"))
            .fetch_one(&mut admin)
            .await
            .expect("check runtime function EXECUTE");
    assert!(
        !runtime_function_execute,
        "runtime must not execute ungranted authority functions"
    );

    let future_table_runtime_select: bool =
        sqlx::query_scalar("SELECT has_table_privilege($1, $2, 'SELECT')")
            .bind(RUNTIME)
            .bind(format!("{CONTROL_SCHEMA}.default_acl_probe"))
            .fetch_one(&mut admin)
            .await
            .expect("check runtime access inherited from table defaults");
    assert!(
        !future_table_runtime_select,
        "new authority tables must not inherit runtime SELECT"
    );

    let future_function_public_execute: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace, LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a WHERE n.nspname = $1 AND p.proname = 'default_acl_probe_fn' AND a.grantee = 0 AND a.privilege_type = 'EXECUTE')",
    )
    .bind(CONTROL_SCHEMA)
    .fetch_one(&mut admin)
    .await
    .expect("inspect PUBLIC access inherited from function defaults");
    assert!(
        !future_function_public_execute,
        "new authority functions must not inherit PUBLIC EXECUTE"
    );

    let public_function_execute: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace, LATERAL aclexplode(COALESCE(p.proacl, acldefault('f', p.proowner))) a WHERE n.nspname = $1 AND p.proname = 'authority_probe_fn' AND a.grantee = 0 AND a.privilege_type = 'EXECUTE')",
    )
    .bind(CONTROL_SCHEMA)
    .fetch_one(&mut admin)
    .await
    .expect("inspect PUBLIC function ACL");
    assert!(
        !public_function_execute,
        "PUBLIC must not execute authority functions"
    );

    cleanup(&mut admin).await;
    admin
        .close()
        .await
        .expect("close catalog contract test connection");
}
