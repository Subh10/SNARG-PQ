use std::str::FromStr;

use sqlx::{Connection, PgConnection, postgres::PgConnectOptions};

const MIGRATOR_ROLE: &str = "snarg_test_migrator";
const CONTROL_OWNER: &str = "snarg_test_control_owner";
const LEDGER_OWNER: &str = "snarg_test_ledger_owner";
const LEDGER_SCHEMA: &str = "snarg_test_ledger";
const CONTROL_SCHEMA: &str = "snarg_test_control";
const TEST_PASSWORD: &str = "snarg_test_only_password";

static MIGRATOR: sqlx::migrate::Migrator =
    sqlx::migrate!("./tests/fixtures/owner_split_migrations");

async fn admin_connection() -> Option<PgConnection> {
    let url = std::env::var("SNARG_PQ_MIGRATOR_TEST_DATABASE_URL").ok()?;
    let options = PgConnectOptions::from_str(&url).ok()?;
    PgConnection::connect_with(&options).await.ok()
}

async fn cleanup(admin: &mut PgConnection) {
    let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS {CONTROL_SCHEMA} CASCADE"))
        .execute(&mut *admin)
        .await;
    let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS {LEDGER_SCHEMA} CASCADE"))
        .execute(&mut *admin)
        .await;
    let _ = sqlx::query(&format!("DROP ROLE IF EXISTS {MIGRATOR_ROLE}"))
        .execute(&mut *admin)
        .await;
    let _ = sqlx::query(&format!("DROP ROLE IF EXISTS {CONTROL_OWNER}"))
        .execute(&mut *admin)
        .await;
    let _ = sqlx::query(&format!("DROP ROLE IF EXISTS {LEDGER_OWNER}"))
        .execute(&mut *admin)
        .await;
}

#[tokio::test]
async fn sqlx_ledger_and_schema_owners_are_separated() {
    let Some(mut admin) = admin_connection().await else {
        return;
    };

    cleanup(&mut admin).await;

    for role in [CONTROL_OWNER, LEDGER_OWNER] {
        sqlx::query(&format!(
            "CREATE ROLE {role} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT"
        ))
        .execute(&mut admin)
        .await
        .expect("create non-login owner role");
    }
    sqlx::query(&format!(
        "CREATE ROLE {MIGRATOR_ROLE} LOGIN PASSWORD '{TEST_PASSWORD}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT"
    ))
    .execute(&mut admin)
    .await
    .expect("create deployment migrator login");

    sqlx::query(&format!(
        "GRANT {CONTROL_OWNER} TO {MIGRATOR_ROLE} WITH INHERIT FALSE, SET TRUE"
    ))
    .execute(&mut admin)
    .await
    .expect("grant explicit SET ROLE capability");

    sqlx::query(&format!(
        "CREATE SCHEMA {LEDGER_SCHEMA} AUTHORIZATION {LEDGER_OWNER}"
    ))
    .execute(&mut admin)
    .await
    .expect("create separately owned ledger schema");
    sqlx::query(&format!(
        "CREATE SCHEMA {CONTROL_SCHEMA} AUTHORIZATION {CONTROL_OWNER}"
    ))
    .execute(&mut admin)
    .await
    .expect("create authority schema");

    // Pre-create the exact SQLx 0.8.6 ledger shape as its independent owner.
    // CREATE SCHEMA ... AUTHORIZATION does not change the current session role.
    sqlx::query(&format!("SET ROLE {LEDGER_OWNER}"))
        .execute(&mut admin)
        .await
        .expect("assume ledger owner for ledger table creation");
    sqlx::query(&format!(
        "CREATE TABLE {LEDGER_SCHEMA}._sqlx_migrations (
            version BIGINT PRIMARY KEY,
            description TEXT NOT NULL,
            installed_on TIMESTAMPTZ NOT NULL DEFAULT now(),
            success BOOLEAN NOT NULL,
            checksum BYTEA NOT NULL,
            execution_time BIGINT NOT NULL
        )"
    ))
    .execute(&mut admin)
    .await
    .expect("create SQLx-compatible ledger as ledger owner");
    sqlx::query("RESET ROLE")
        .execute(&mut admin)
        .await
        .expect("restore admin role after ledger setup");

    // SQLx issues CREATE TABLE IF NOT EXISTS even when the ledger exists.
    // PostgreSQL therefore requires CREATE on the isolated ledger schema.
    sqlx::query(&format!(
        "GRANT USAGE, CREATE ON SCHEMA {LEDGER_SCHEMA} TO {MIGRATOR_ROLE}"
    ))
    .execute(&mut admin)
    .await
    .expect("grant ledger schema usage and create");
    sqlx::query(&format!(
        "GRANT SELECT, INSERT, UPDATE, DELETE ON {LEDGER_SCHEMA}._sqlx_migrations TO {MIGRATOR_ROLE}"
    ))
    .execute(&mut admin)
    .await
    .expect("grant SQLx ledger DML");
    sqlx::query(&format!(
        "GRANT USAGE ON SCHEMA {CONTROL_SCHEMA} TO {MIGRATOR_ROLE}"
    ))
    .execute(&mut admin)
    .await
    .expect("grant authority schema usage");

    let url = std::env::var("SNARG_PQ_MIGRATOR_TEST_DATABASE_URL").unwrap();
    let options = PgConnectOptions::from_str(&url)
        .unwrap()
        .username(MIGRATOR_ROLE)
        .password(TEST_PASSWORD);
    let mut migrator = PgConnection::connect_with(&options)
        .await
        .expect("connect as distinct non-superuser migrator LOGIN");
    sqlx::query(&format!("SET search_path TO {LEDGER_SCHEMA}, public"))
        .execute(&mut migrator)
        .await
        .expect("select ledger schema");

    MIGRATOR
        .run(&mut migrator)
        .await
        .expect("SQLx migration should run with owner switch inside DDL transaction");

    let (ledger_owner, control_owner): (String, String) = sqlx::query_as(
        "SELECT
            (SELECT r.rolname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
             JOIN pg_roles r ON r.oid = c.relowner
             WHERE n.nspname = $1 AND c.relname = '_sqlx_migrations'),
            (SELECT r.rolname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
             JOIN pg_roles r ON r.oid = c.relowner
             WHERE n.nspname = $2 AND c.relname = 'snarg_control_owner_probe')",
    )
    .bind(LEDGER_SCHEMA)
    .bind(CONTROL_SCHEMA)
    .fetch_one(&mut admin)
    .await
    .expect("inspect actual PostgreSQL object owners");

    assert_eq!(
        ledger_owner, LEDGER_OWNER,
        "ledger ownership must remain separate"
    );

    let migrator_is_ledger_member: bool =
        sqlx::query_scalar("SELECT pg_has_role($1, $2, 'MEMBER')")
            .bind(MIGRATOR_ROLE)
            .bind(LEDGER_OWNER)
            .fetch_one(&mut admin)
            .await
            .expect("inspect ledger-owner role membership");
    assert!(
        !migrator_is_ledger_member,
        "migrator must not receive ledger-owner membership"
    );

    let has_required_ledger_dml: bool =
        sqlx::query_scalar("SELECT has_table_privilege($1, $2, 'SELECT,INSERT,UPDATE,DELETE')")
            .bind(MIGRATOR_ROLE)
            .bind(format!("{LEDGER_SCHEMA}._sqlx_migrations"))
            .fetch_one(&mut admin)
            .await
            .expect("inspect exact SQLx ledger DML privileges");
    assert!(
        has_required_ledger_dml,
        "migrator must have only the ledger DML path required by SQLx"
    );

    let cannot_alter_ledger = sqlx::query(&format!(
        "ALTER TABLE {LEDGER_SCHEMA}._sqlx_migrations ADD COLUMN forbidden_probe integer"
    ))
    .execute(&mut migrator)
    .await;
    assert!(
        cannot_alter_ledger.is_err(),
        "migrator must not own or alter the separately owned ledger"
    );
    sqlx::query("ROLLBACK")
        .execute(&mut migrator)
        .await
        .expect("clear expected permission-error transaction");
    let can_create_in_ledger: bool =
        sqlx::query_scalar("SELECT has_schema_privilege($1, $2, 'CREATE')")
            .bind(MIGRATOR_ROLE)
            .bind(LEDGER_SCHEMA)
            .fetch_one(&mut admin)
            .await
            .expect("inspect ledger schema capability");
    assert!(
        can_create_in_ledger,
        "SQLx's CREATE TABLE IF NOT EXISTS path requires CREATE on ledger schema"
    );
    assert_eq!(
        control_owner, CONTROL_OWNER,
        "authority DDL must execute as schema owner"
    );

    let public_has_control_privilege: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1
            FROM pg_namespace n
            CROSS JOIN LATERAL aclexplode(
                COALESCE(n.nspacl, acldefault('n', n.nspowner))
            ) acl
            WHERE n.nspname = $1
              AND acl.grantee = 0
              AND acl.privilege_type IN ('USAGE', 'CREATE')
        )",
    )
    .bind(CONTROL_SCHEMA)
    .fetch_one(&mut admin)
    .await
    .expect("inspect PUBLIC authority schema ACL");
    assert!(
        !public_has_control_privilege,
        "PUBLIC must have no USAGE or CREATE privilege on authority schema"
    );

    let ledger_rows: i64 = sqlx::query_scalar(&format!(
        "SELECT count(*) FROM {LEDGER_SCHEMA}._sqlx_migrations WHERE version = 1"
    ))
    .fetch_one(&mut admin)
    .await
    .expect("verify SQLx ledger row");
    assert_eq!(ledger_rows, 1, "SQLx must record success as migrator");

    // The migrator has SET ROLE capability but does not inherit owner privileges.
    let direct_ddl = sqlx::query(&format!(
        "CREATE TABLE {CONTROL_SCHEMA}.must_be_denied (id integer)"
    ))
    .execute(&mut migrator)
    .await;
    assert!(
        direct_ddl.is_err(),
        "migrator LOGIN must not own authority DDL by default"
    );
    let _ = sqlx::query("ROLLBACK").execute(&mut migrator).await;

    migrator.close().await.expect("close migrator connection");
    cleanup(&mut admin).await;
    admin.close().await.expect("close admin connection");
}
