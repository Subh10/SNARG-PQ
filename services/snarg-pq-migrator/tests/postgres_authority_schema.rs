use std::str::FromStr;

use sqlx::{Connection, PgConnection, postgres::PgConnectOptions};

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

async fn admin_connection() -> Option<PgConnection> {
    let url = std::env::var("SNARG_PQ_MIGRATOR_TEST_DATABASE_URL").ok()?;
    let options = PgConnectOptions::from_str(&url).ok()?;
    PgConnection::connect_with(&options).await.ok()
}

async fn reset_fixture(admin: &mut PgConnection, ledger_schema: &str) {
    let _ = sqlx::query("DROP SCHEMA IF EXISTS snarg_control CASCADE")
        .execute(&mut *admin)
        .await;
    let _ = sqlx::query("DROP OWNED BY snarg_control_owner")
        .execute(&mut *admin)
        .await;
    let _ = sqlx::query("DROP ROLE IF EXISTS snarg_control_owner")
        .execute(&mut *admin)
        .await;
    let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS \"{ledger_schema}\" CASCADE"))
        .execute(&mut *admin)
        .await;
}

#[tokio::test]
async fn canonical_authority_migration_enforces_ownership_lifecycle_and_audit_contract() {
    let Some(mut admin) = admin_connection().await else {
        return;
    };
    let ledger_schema = format!("snarg_authority_migration_{}", std::process::id());
    reset_fixture(&mut admin, &ledger_schema).await;

    sqlx::query(
        "CREATE ROLE snarg_control_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT",
    )
    .execute(&mut admin)
    .await
    .expect("create canonical schema owner");
    sqlx::query(&format!("CREATE SCHEMA \"{ledger_schema}\""))
        .execute(&mut admin)
        .await
        .expect("create isolated SQLx ledger schema");
    sqlx::query(&format!("SET search_path TO \"{ledger_schema}\""))
        .execute(&mut admin)
        .await
        .expect("isolate SQLx ledger");

    MIGRATOR.run(&mut admin).await.expect("apply canonical authority migration");
    MIGRATOR.run(&mut admin).await.expect("idempotent migration rerun");

    let schema_owner: String = sqlx::query_scalar(
        "SELECT r.rolname FROM pg_namespace n JOIN pg_roles r ON r.oid = n.nspowner WHERE n.nspname = 'snarg_control'",
    )
    .fetch_one(&mut admin)
    .await
    .expect("read authority schema owner");
    assert_eq!(schema_owner, "snarg_control_owner");

    let wrong_table_owners: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_roles r ON r.oid = c.relowner WHERE n.nspname = 'snarg_control' AND c.relkind IN ('r', 'p', 'S') AND r.rolname <> 'snarg_control_owner'",
    )
    .fetch_one(&mut admin)
    .await
    .expect("inspect authority object ownership");
    assert_eq!(wrong_table_owners, 0, "all authority tables and sequences belong to the owner");

    let public_schema_access: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_namespace n, LATERAL aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) a WHERE n.nspname = 'snarg_control' AND a.grantee = 0 AND a.privilege_type IN ('USAGE', 'CREATE'))",
    )
    .fetch_one(&mut admin)
    .await
    .expect("inspect PUBLIC schema ACL");
    assert!(!public_schema_access, "PUBLIC must have no authority schema privileges");

    sqlx::query(
        "INSERT INTO snarg_control.tenants (tenant_id, display_name, status) VALUES ('tenant-alpha', 'Tenant Alpha', 'active'), ('tenant-beta', 'Tenant Beta', 'active')",
    )
    .execute(&mut admin)
    .await
    .expect("insert test tenants");
    sqlx::query(
        "INSERT INTO snarg_control.principals (issuer, subject, principal_type, status) VALUES ('https://issuer.example', 'subject-1', 'human', 'active')",
    )
    .execute(&mut admin)
    .await
    .expect("insert immutable principal");
    let principal_id: i64 = sqlx::query_scalar(
        "SELECT principal_id FROM snarg_control.principals WHERE issuer = 'https://issuer.example' AND subject = 'subject-1'",
    )
    .fetch_one(&mut admin)
    .await
    .expect("resolve test principal");
    sqlx::query(
        "INSERT INTO snarg_control.memberships (tenant_id, principal_id, status) VALUES ('tenant-alpha', $1, 'active')",
    )
    .bind(principal_id)
    .execute(&mut admin)
    .await
    .expect("create tenant membership");
    let membership_id: i64 = sqlx::query_scalar(
        "SELECT membership_id FROM snarg_control.memberships WHERE tenant_id = 'tenant-alpha' AND principal_id = $1",
    )
    .bind(principal_id)
    .fetch_one(&mut admin)
    .await
    .expect("resolve membership");

    let epoch_before_revoke: i64 = sqlx::query_scalar(
        "SELECT authorization_epoch FROM snarg_control.tenant_authority_state WHERE tenant_id = 'tenant-alpha'",
    )
    .fetch_one(&mut admin)
    .await
    .expect("read tenant epoch");
    sqlx::query("UPDATE snarg_control.principals SET status = 'revoked' WHERE principal_id = $1")
        .bind(principal_id)
        .execute(&mut admin)
        .await
        .expect("revoke principal");
    let epoch_after_revoke: i64 = sqlx::query_scalar(
        "SELECT authorization_epoch FROM snarg_control.tenant_authority_state WHERE tenant_id = 'tenant-alpha'",
    )
    .fetch_one(&mut admin)
    .await
    .expect("read updated tenant epoch");
    assert!(epoch_after_revoke > epoch_before_revoke, "principal revocation must advance tenant epoch");

    let principal_reactivation = sqlx::query(
        "UPDATE snarg_control.principals SET status = 'active' WHERE principal_id = $1",
    )
    .bind(principal_id)
    .execute(&mut admin)
    .await;
    assert!(principal_reactivation.is_err(), "revoked principal must be terminal");
    let principal_delete = sqlx::query("DELETE FROM snarg_control.principals WHERE principal_id = $1")
        .bind(principal_id)
        .execute(&mut admin)
        .await;
    assert!(principal_delete.is_err(), "principal identity history must not be deleted");

    sqlx::query("UPDATE snarg_control.memberships SET status = 'revoked' WHERE membership_id = $1")
        .bind(membership_id)
        .execute(&mut admin)
        .await
        .expect("revoke membership");
    let membership_reactivation = sqlx::query(
        "UPDATE snarg_control.memberships SET status = 'active' WHERE membership_id = $1",
    )
    .bind(membership_id)
    .execute(&mut admin)
    .await;
    assert!(membership_reactivation.is_err(), "revoked membership must be terminal");
    let membership_delete = sqlx::query("DELETE FROM snarg_control.memberships WHERE membership_id = $1")
        .bind(membership_id)
        .execute(&mut admin)
        .await;
    assert!(membership_delete.is_err(), "membership episode history must not be deleted");

    sqlx::query("INSERT INTO snarg_control.roles (role_key, status) VALUES ('tenant.reader', 'active')")
        .execute(&mut admin)
        .await
        .expect("insert test role");
    let role_id: i64 = sqlx::query_scalar(
        "SELECT role_id FROM snarg_control.roles WHERE role_key = 'tenant.reader'",
    )
    .fetch_one(&mut admin)
    .await
    .expect("resolve role");
    let cross_tenant_grant = sqlx::query(
        "INSERT INTO snarg_control.membership_roles (tenant_id, membership_id, role_id) VALUES ('tenant-beta', $1, $2)",
    )
    .bind(membership_id)
    .bind(role_id)
    .execute(&mut admin)
    .await;
    assert!(cross_tenant_grant.is_err(), "composite membership FK must reject cross-tenant role grant");

    sqlx::query(
        "INSERT INTO snarg_control.authority_audit (tenant_id, actor_issuer, actor_subject, actor_type, event_type, target_type, target_id, decision, reason_code, correlation_id) VALUES ('tenant-alpha', 'https://issuer.example', 'operator-1', 'human', 'principal.revoked', 'principal', $1, 'change', 'operator_action', 'test-correlation')",
    )
    .bind(principal_id.to_string())
    .execute(&mut admin)
    .await
    .expect("append authority audit event");
    let outbox_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM snarg_control.authority_audit_outbox WHERE event_type = 'principal.revoked'",
    )
    .fetch_one(&mut admin)
    .await
    .expect("verify transactional audit outbox");
    assert_eq!(outbox_count, 1, "audit event and outbox row must be created together");

    let audit_mutation = sqlx::query(
        "UPDATE snarg_control.authority_audit SET reason_code = 'rewritten' WHERE event_type = 'principal.revoked'",
    )
    .execute(&mut admin)
    .await;
    assert!(audit_mutation.is_err(), "authority audit must reject UPDATE");

    let definer_owner_mismatch: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace JOIN pg_roles r ON r.oid = p.proowner WHERE n.nspname = 'snarg_control' AND p.prosecdef AND r.rolname <> 'snarg_control_owner'",
    )
    .fetch_one(&mut admin)
    .await
    .expect("inspect SECURITY DEFINER function owners");
    assert_eq!(definer_owner_mismatch, 0, "SECURITY DEFINER functions must have the dedicated owner");

    reset_fixture(&mut admin, &ledger_schema).await;
    admin.close().await.expect("close authority migration test connection");
}
