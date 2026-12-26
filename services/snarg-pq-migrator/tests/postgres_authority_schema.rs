use std::str::FromStr;

use sqlx::{Connection, PgConnection, postgres::PgConnectOptions};

const MIGRATOR_ROLE: &str = "snarg_control_migrator";
const OWNER_ROLE: &str = "snarg_control_owner";
const LEDGER_OWNER_ROLE: &str = "snarg_migration_ledger_owner";
const LEDGER_SCHEMA: &str = "snarg_authority_migration_ledger";
const TEST_PASSWORD: &str = "snarg_authority_test_only";

static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

async fn admin_connection() -> Option<PgConnection> {
    let url = std::env::var("SNARG_PQ_MIGRATOR_TEST_DATABASE_URL").ok()?;
    let options = PgConnectOptions::from_str(&url).ok()?;
    PgConnection::connect_with(&options).await.ok()
}

async fn cleanup(admin: &mut PgConnection) {
    let revoke_database_create: Result<String, sqlx::Error> = sqlx::query_scalar(
        "SELECT format('REVOKE CREATE ON DATABASE %I FROM snarg_control_owner', current_database())",
    )
    .fetch_one(&mut *admin)
    .await;
    if let Ok(statement) = revoke_database_create {
        let _ = sqlx::query(&statement).execute(&mut *admin).await;
    }
    let _ = sqlx::query("DROP SCHEMA IF EXISTS snarg_control CASCADE")
        .execute(&mut *admin)
        .await;
    let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS {LEDGER_SCHEMA} CASCADE"))
        .execute(&mut *admin)
        .await;
    let _ = sqlx::query("REVOKE snarg_control_owner FROM snarg_control_migrator")
        .execute(&mut *admin)
        .await;
    for role in [MIGRATOR_ROLE, OWNER_ROLE, LEDGER_OWNER_ROLE] {
        let _ = sqlx::query(&format!("DROP OWNED BY {role}"))
            .execute(&mut *admin)
            .await;
        let _ = sqlx::query(&format!("DROP ROLE IF EXISTS {role}"))
            .execute(&mut *admin)
            .await;
    }
}

#[tokio::test]
async fn canonical_authority_migration_enforces_ownership_lifecycle_and_audit_contract() {
    let Some(mut admin) = admin_connection().await else {
        return;
    };
    cleanup(&mut admin).await;

    sqlx::query(
        "CREATE ROLE snarg_control_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT",
    )
    .execute(&mut admin)
    .await
    .expect("create canonical schema owner");
    let grant_database_create: String = sqlx::query_scalar(
        "SELECT format('GRANT CREATE ON DATABASE %I TO snarg_control_owner', current_database())",
    )
    .fetch_one(&mut admin)
    .await
    .expect("build narrowly scoped database CREATE grant");
    sqlx::query(&grant_database_create)
        .execute(&mut admin)
        .await
        .expect("allow schema owner to create the canonical schema");
    sqlx::query(
        "CREATE ROLE snarg_migration_ledger_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT",
    )
    .execute(&mut admin)
    .await
    .expect("create isolated ledger owner");
    sqlx::query(
        "CREATE ROLE snarg_control_migrator LOGIN PASSWORD 'snarg_authority_test_only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT",
    )
    .execute(&mut admin)
    .await
    .expect("create separate non-superuser migration login");
    sqlx::query("GRANT snarg_control_owner TO snarg_control_migrator WITH INHERIT FALSE, SET TRUE")
        .execute(&mut admin)
        .await
        .expect("grant exact SET-only owner membership");

    sqlx::query(&format!(
        "CREATE SCHEMA {LEDGER_SCHEMA} AUTHORIZATION {LEDGER_OWNER_ROLE}"
    ))
    .execute(&mut admin)
    .await
    .expect("create separately owned SQLx ledger schema");
    sqlx::query(&format!("SET ROLE {LEDGER_OWNER_ROLE}"))
        .execute(&mut admin)
        .await
        .expect("assume ledger owner");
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
    .expect("create SQLx-compatible ledger as independent owner");
    sqlx::query("RESET ROLE")
        .execute(&mut admin)
        .await
        .expect("restore administrator role");
    sqlx::query(&format!(
        "GRANT USAGE, CREATE ON SCHEMA {LEDGER_SCHEMA} TO {MIGRATOR_ROLE}"
    ))
    .execute(&mut admin)
    .await
    .expect("grant SQLx ledger schema capability");
    sqlx::query(&format!(
        "GRANT SELECT, INSERT, UPDATE, DELETE ON {LEDGER_SCHEMA}._sqlx_migrations TO {MIGRATOR_ROLE}"
    ))
    .execute(&mut admin)
    .await
    .expect("grant SQLx ledger DML");

    let url = std::env::var("SNARG_PQ_MIGRATOR_TEST_DATABASE_URL").unwrap();
    let options = PgConnectOptions::from_str(&url)
        .unwrap()
        .username(MIGRATOR_ROLE)
        .password(TEST_PASSWORD);
    let mut migrator = PgConnection::connect_with(&options)
        .await
        .expect("connect as distinct non-superuser migrator");
    sqlx::query(&format!("SET search_path TO {LEDGER_SCHEMA}, public"))
        .execute(&mut migrator)
        .await
        .expect("select isolated SQLx ledger");

    MIGRATOR
        .run(&mut migrator)
        .await
        .expect("apply canonical authority migration as deployment migrator");
    MIGRATOR
        .run(&mut migrator)
        .await
        .expect("idempotent migration rerun");

    let byte_exact_columns: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_attribute a
         JOIN pg_class c ON c.oid = a.attrelid
         JOIN pg_namespace n ON n.oid = c.relnamespace
         JOIN pg_collation coll ON coll.oid = a.attcollation
         WHERE n.nspname = 'snarg_control' AND a.attnum > 0 AND NOT a.attisdropped
           AND ((c.relname = 'tenants' AND a.attname = 'tenant_id')
             OR (c.relname = 'principals' AND a.attname IN ('issuer', 'subject')))",
    )
    .fetch_one(&mut admin)
    .await
    .expect("inspect canonical identity column collations");
    assert_eq!(
        byte_exact_columns, 3,
        "tenant, issuer, and subject keys must use C collation"
    );

    let ledger_rows: i64 = sqlx::query_scalar(&format!(
        "SELECT count(*) FROM {LEDGER_SCHEMA}._sqlx_migrations WHERE version = 1 AND success"
    ))
    .fetch_one(&mut admin)
    .await
    .expect("verify SQLx ledger row");
    assert_eq!(ledger_rows, 1, "SQLx ledger must be written by migrator");

    let schema_owner: String = sqlx::query_scalar(
        "SELECT r.rolname FROM pg_namespace n JOIN pg_roles r ON r.oid = n.nspowner WHERE n.nspname = 'snarg_control'",
    )
    .fetch_one(&mut admin)
    .await
    .expect("read authority schema owner");
    assert_eq!(schema_owner, OWNER_ROLE);

    let wrong_table_owners: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_roles r ON r.oid = c.relowner WHERE n.nspname = 'snarg_control' AND c.relkind IN ('r', 'p', 'S') AND r.rolname <> $1",
    )
    .bind(OWNER_ROLE)
    .fetch_one(&mut admin)
    .await
    .expect("inspect authority object ownership");
    assert_eq!(
        wrong_table_owners, 0,
        "all authority tables and sequences belong to the owner"
    );

    let ledger_owner: String = sqlx::query_scalar(
        &format!("SELECT r.rolname FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_roles r ON r.oid = c.relowner WHERE n.nspname = '{LEDGER_SCHEMA}' AND c.relname = '_sqlx_migrations'"),
    )
    .fetch_one(&mut admin)
    .await
    .expect("inspect SQLx ledger owner");
    assert_eq!(ledger_owner, LEDGER_OWNER_ROLE);

    let public_schema_access: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_namespace n, LATERAL aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) a WHERE n.nspname = 'snarg_control' AND a.grantee = 0 AND a.privilege_type IN ('USAGE', 'CREATE'))",
    )
    .fetch_one(&mut admin)
    .await
    .expect("inspect PUBLIC schema ACL");
    assert!(
        !public_schema_access,
        "PUBLIC must have no authority schema privileges"
    );

    let direct_ddl =
        sqlx::query("CREATE TABLE snarg_control.migrator_must_not_own_ddl (id integer)")
            .execute(&mut migrator)
            .await;
    assert!(
        direct_ddl.is_err(),
        "migrator LOGIN must not own authority DDL by default"
    );
    let _ = sqlx::query("ROLLBACK").execute(&mut migrator).await;
    migrator.close().await.expect("close deployment migrator");

    sqlx::query(
        "INSERT INTO snarg_control.tenants (tenant_id, display_name, status) VALUES ('tenant-alpha', 'Tenant Alpha', 'active'), ('tenant-beta', 'Tenant Beta', 'active')",
    )
    .execute(&mut admin)
    .await
    .expect("insert test tenants");

    // Exact UTF-8 bytes define tenant identity: no case folding, Unicode
    // normalization, or whitespace trimming is permitted.
    let tenant_nfc = "\u{00e9}";
    let tenant_nfd = "e\u{0301}";
    for tenant_id in ["Tenant-A", "tenant-a", tenant_nfc, tenant_nfd, " Tenant-A"] {
        sqlx::query("INSERT INTO snarg_control.tenants (tenant_id, display_name, status) VALUES ($1, 'Exact-byte test', 'active')")
            .bind(tenant_id).execute(&mut admin).await
            .expect("distinct exact-byte tenant identifier must be accepted");
    }
    let exact_tenant_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM snarg_control.tenants WHERE tenant_id IN ($1, $2, $3, $4, $5)",
    )
    .bind("Tenant-A")
    .bind("tenant-a")
    .bind(tenant_nfc)
    .bind(tenant_nfd)
    .bind(" Tenant-A")
    .fetch_one(&mut admin)
    .await
    .expect("count exact-byte tenant identifiers");
    assert_eq!(exact_tenant_rows, 5);

    let max_tenant = "é".repeat(64);
    sqlx::query("INSERT INTO snarg_control.tenants (tenant_id, display_name, status) VALUES ($1, '128-byte tenant', 'active')")
        .bind(&max_tenant).execute(&mut admin).await
        .expect("accept tenant identifier at 128 UTF-8 octets");
    let overlong_tenant = "é".repeat(65);
    let rejected_tenant = sqlx::query("INSERT INTO snarg_control.tenants (tenant_id, display_name, status) VALUES ($1, 'overlong tenant', 'active')")
        .bind(&overlong_tenant).execute(&mut admin).await;
    assert!(
        rejected_tenant.is_err(),
        "reject tenant identifier over 128 octets"
    );

    // Principal identity uniqueness is exact-byte issuer + subject.
    for (issuer, subject) in [
        ("https://ISSUER.example", "subject-1"),
        ("https://issuer.example", "é"),
        ("https://issuer.example", "e\u{0301}"),
    ] {
        sqlx::query("INSERT INTO snarg_control.principals (issuer, subject, principal_type, status) VALUES ($1, $2, 'human', 'active')")
            .bind(issuer).bind(subject).execute(&mut admin).await
            .expect("distinct issuer/subject bytes must remain distinct");
    }
    let distinct_principal_pairs: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM snarg_control.principals WHERE (issuer, subject) IN (($1, $2), ($3, $4), ($5, $6))",
    ).bind("https://ISSUER.example").bind("subject-1")
     .bind("https://issuer.example").bind("é")
     .bind("https://issuer.example").bind("e\u{0301}")
     .fetch_one(&mut admin).await.expect("count exact-byte principal pairs");
    assert_eq!(distinct_principal_pairs, 3);

    let max_issuer = "é".repeat(64);
    let max_subject = "é".repeat(128);
    sqlx::query("INSERT INTO snarg_control.principals (issuer, subject, principal_type, status) VALUES ($1, $2, 'human', 'active')")
        .bind(&max_issuer).bind(&max_subject).execute(&mut admin).await
        .expect("accept issuer and subject at their UTF-8 octet limits");

    let overlong_issuer = "i".repeat(129);
    let rejected_issuer = sqlx::query("INSERT INTO snarg_control.principals (issuer, subject, principal_type, status) VALUES ($1, 'issuer-limit', 'human', 'active')")
        .bind(&overlong_issuer).execute(&mut admin).await;
    assert!(
        rejected_issuer.is_err(),
        "reject issuer over 128 UTF-8 octets"
    );
    let overlong_subject = "s".repeat(257);
    let rejected_subject = sqlx::query("INSERT INTO snarg_control.principals (issuer, subject, principal_type, status) VALUES ('https://subject-limit.example', $1, 'human', 'active')")
        .bind(&overlong_subject).execute(&mut admin).await;
    assert!(
        rejected_subject.is_err(),
        "reject subject over 256 UTF-8 octets"
    );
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
    assert!(
        epoch_after_revoke > epoch_before_revoke,
        "principal revocation must advance tenant epoch"
    );

    let principal_reactivation = sqlx::query(
        "UPDATE snarg_control.principals SET status = 'active' WHERE principal_id = $1",
    )
    .bind(principal_id)
    .execute(&mut admin)
    .await;
    assert!(
        principal_reactivation.is_err(),
        "revoked principal must be terminal"
    );
    let principal_delete =
        sqlx::query("DELETE FROM snarg_control.principals WHERE principal_id = $1")
            .bind(principal_id)
            .execute(&mut admin)
            .await;
    assert!(
        principal_delete.is_err(),
        "principal identity history must not be deleted"
    );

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
    assert!(
        membership_reactivation.is_err(),
        "revoked membership must be terminal"
    );
    let membership_delete =
        sqlx::query("DELETE FROM snarg_control.memberships WHERE membership_id = $1")
            .bind(membership_id)
            .execute(&mut admin)
            .await;
    assert!(
        membership_delete.is_err(),
        "membership episode history must not be deleted"
    );

    sqlx::query(
        "INSERT INTO snarg_control.roles (role_key, status) VALUES ('tenant.reader', 'active')",
    )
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
    assert!(
        cross_tenant_grant.is_err(),
        "composite membership FK must reject cross-tenant role grant"
    );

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
    assert_eq!(
        outbox_count, 1,
        "audit event and outbox row must be created together"
    );

    let audit_mutation = sqlx::query(
        "UPDATE snarg_control.authority_audit SET reason_code = 'rewritten' WHERE event_type = 'principal.revoked'",
    )
    .execute(&mut admin)
    .await;
    assert!(
        audit_mutation.is_err(),
        "authority audit must reject UPDATE"
    );

    let definer_owner_mismatch: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace JOIN pg_roles r ON r.oid = p.proowner WHERE n.nspname = 'snarg_control' AND p.prosecdef AND r.rolname <> $1",
    )
    .bind(OWNER_ROLE)
    .fetch_one(&mut admin)
    .await
    .expect("inspect SECURITY DEFINER function owners");
    assert_eq!(
        definer_owner_mismatch, 0,
        "SECURITY DEFINER functions must have the dedicated owner"
    );

    cleanup(&mut admin).await;
    admin
        .close()
        .await
        .expect("close authority migration test connection");
}
