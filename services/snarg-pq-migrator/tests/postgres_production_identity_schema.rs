use std::str::FromStr;

use sqlx::{Connection, PgConnection, postgres::PgConnectOptions};

const MIGRATOR_ROLE: &str = "snarg_identity_migrator";
const LEDGER_OWNER: &str = "snarg_identity_ledger_owner";
const LEDGER_SCHEMA: &str = "snarg_identity_migration_ledger";
const TEST_PASSWORD: &str = "snarg_identity_migrator_test_only";
const EXPORTER_TEST_PASSWORD: &str = "snarg_audit_exporter_test_only";
static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./migrations");

async fn bind_authority_test_identity(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    scope: &str,
    nonce_hex: &str,
    decision_hex: &str,
) {
    let _: Vec<u8> = sqlx::query_scalar(
        "SELECT public_key FROM snarg_identity.resolve_trusted_tenant_assertion_anchor(
             'https://issuer.example', 'key-v1', 'snarg-api'
         )",
    )
    .fetch_one(&mut **tx)
    .await
    .expect("lock registered trust anchor before authority challenge");
    let issue_sql = format!(
        "SELECT issued_challenge_id FROM snarg_identity.issue_tenant_assertion_challenge(
            decode(repeat('{nonce_hex}', 32), 'hex'),
            'https://issuer.example', 'snarg-api', $1
         )"
    );
    let issued: i64 = sqlx::query_scalar(&issue_sql)
        .bind(scope)
        .fetch_one(&mut **tx)
        .await
        .expect("issue transaction-bound authority challenge");
    let consume_sql = format!(
        "SELECT consumed_challenge_id FROM snarg_identity.consume_tenant_assertion_challenge(
            decode(repeat('{nonce_hex}', 32), 'hex'),
            'https://issuer.example', 'snarg-api', $1
         )"
    );
    let consumed: i64 = sqlx::query_scalar(&consume_sql)
        .bind(scope)
        .fetch_one(&mut **tx)
        .await
        .expect("consume transaction-bound authority challenge");
    assert_eq!(issued, consumed);
    let (pid, xid): (i32, String) =
        sqlx::query_as("SELECT pg_backend_pid(), pg_current_xact_id()::text")
            .fetch_one(&mut **tx)
            .await
            .expect("read exact backend and top-level xid8");
    let (anchor_id, anchor_version): (i64, i64) = sqlx::query_as(
        "SELECT trust_anchor_id, record_version
           FROM snarg_identity.resolve_trusted_tenant_assertion_anchor(
               'https://issuer.example', 'key-v1', 'snarg-api'
           )",
    )
    .fetch_one(&mut **tx)
    .await
    .expect("read trust-anchor identity and version");
    sqlx::query("SET LOCAL ROLE snarg_identity_owner")
        .execute(&mut **tx)
        .await
        .expect("assume verifier owner for test binding");
    let insert_sql = format!(
        "INSERT INTO snarg_identity.verified_tenant_assertion_bindings (
            backend_pid, transaction_id, consumed_challenge_id, tenant_id,
            subject_id, actor_type, issuer, audience, operation_scope,
            membership_version, trust_anchor_id, trust_anchor_record_version,
            assertion_decision_id, nonce_sha256, verified_at
         ) VALUES (
            $1, $2::xid8, $3, 'authority-test', 'actor-1', 1,
            'https://issuer.example', 'snarg-api', $4, '1', $5, $6,
            decode('{decision_hex}', 'hex'),
            decode(repeat('{nonce_hex}', 32), 'hex'), clock_timestamp()
         )"
    );
    sqlx::query(&insert_sql)
        .bind(pid)
        .bind(&xid)
        .bind(consumed)
        .bind(scope)
        .bind(anchor_id)
        .bind(anchor_version)
        .execute(&mut **tx)
        .await
        .expect("insert verifier-owned transaction-bound test evidence");
}

#[tokio::test]
async fn production_identity_registry_is_owned_and_closed_to_public() {
    let Ok(database_url) = std::env::var("SNARG_PQ_MIGRATOR_TEST_DATABASE_URL") else {
        return;
    };
    let options = PgConnectOptions::from_str(&database_url).expect("valid PostgreSQL test URL");
    let mut connection = PgConnection::connect_with(&options)
        .await
        .expect("PostgreSQL test service must be available");

    sqlx::query("DROP SCHEMA IF EXISTS snarg_provider CASCADE")
        .execute(&mut connection)
        .await
        .expect("remove prior provider test schema");
    sqlx::query("DROP SCHEMA IF EXISTS snarg_app CASCADE")
        .execute(&mut connection)
        .await
        .expect("remove prior application resource schema");
    sqlx::query("DROP SCHEMA IF EXISTS snarg_control CASCADE")
        .execute(&mut connection)
        .await
        .expect("remove prior authority schema");
    sqlx::query("DROP SCHEMA IF EXISTS snarg_identity CASCADE")
        .execute(&mut connection)
        .await
        .expect("remove prior identity schema");
    sqlx::query(&format!("DROP SCHEMA IF EXISTS {LEDGER_SCHEMA} CASCADE"))
        .execute(&mut connection)
        .await
        .expect("remove prior isolated ledger schema");
    for role in [
        MIGRATOR_ROLE,
        "snarg_identity_owner",
        "snarg_control_owner",
        "snarg_audit_exporter_fn_owner",
        "snarg_audit_exporter",
        LEDGER_OWNER,
    ] {
        sqlx::query(&format!("DROP ROLE IF EXISTS {role}"))
            .execute(&mut connection)
            .await
            .expect("remove prior identity migration role");
    }

    sqlx::query(
        "CREATE ROLE snarg_control_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT",
    )
    .execute(&mut connection)
    .await
    .expect("create separate control authority owner role");
    sqlx::query(
        "CREATE ROLE snarg_audit_exporter_fn_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT",
    )
    .execute(&mut connection)
    .await
    .expect("create dedicated audit exporter function owner role");
    sqlx::query(
        "CREATE ROLE snarg_identity_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT",
    )
    .execute(&mut connection)
    .await
    .expect("create isolated identity owner role");
    sqlx::query("CREATE SCHEMA snarg_provider AUTHORIZATION snarg_identity_owner")
        .execute(&mut connection)
        .await
        .expect("create isolated provider schema for SQL contract tests");
    sqlx::query("SET ROLE snarg_identity_owner")
        .execute(&mut connection)
        .await
        .expect("assume provider helper owner");
    sqlx::query(
        "CREATE FUNCTION snarg_provider.snarg_pq_tenant_assertion_v1_claims(bytea)
         RETURNS text[] LANGUAGE sql IMMUTABLE STRICT AS 'SELECT NULL::text[]'",
    )
    .execute(&mut connection)
    .await
    .expect("install parser contract stub");
    sqlx::query(
        "CREATE FUNCTION snarg_provider.snarg_pq_verify_tenant_assertion_v1(bytea, bytea, bytea)
         RETURNS boolean LANGUAGE sql IMMUTABLE STRICT AS 'SELECT false'",
    )
    .execute(&mut connection)
    .await
    .expect("install verifier contract stub");
    sqlx::query("RESET ROLE")
        .execute(&mut connection)
        .await
        .expect("restore test administrator");

    sqlx::query(
        "CREATE ROLE snarg_identity_ledger_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT",
    )
    .execute(&mut connection)
    .await
    .expect("create isolated migration-ledger owner role");
    sqlx::query(&format!(
        "CREATE ROLE {MIGRATOR_ROLE} LOGIN PASSWORD '{TEST_PASSWORD}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT"
    ))
    .execute(&mut connection)
    .await
    .expect("create restricted non-superuser migrator");
    sqlx::query(&format!(
        "GRANT snarg_identity_owner TO {MIGRATOR_ROLE} WITH INHERIT FALSE, SET TRUE"
    ))
    .execute(&mut connection)
    .await
    .expect("grant SET-only identity-owner capability");
    sqlx::query(&format!(
        "GRANT snarg_control_owner TO {MIGRATOR_ROLE} WITH INHERIT FALSE, SET TRUE"
    ))
    .execute(&mut connection)
    .await
    .expect("grant SET-only control-owner capability");
    sqlx::query(&format!(
        "GRANT snarg_audit_exporter_fn_owner TO {MIGRATOR_ROLE} WITH INHERIT FALSE, SET TRUE"
    ))
    .execute(&mut connection)
    .await
    .expect("grant SET-only audit exporter function-owner capability");

    sqlx::query(&format!(
        "CREATE SCHEMA {LEDGER_SCHEMA} AUTHORIZATION {LEDGER_OWNER}"
    ))
    .execute(&mut connection)
    .await
    .expect("create separately owned migration ledger schema");
    sqlx::query(&format!("SET ROLE {LEDGER_OWNER}"))
        .execute(&mut connection)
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
    .execute(&mut connection)
    .await
    .expect("create SQLx migration ledger under its owner");
    sqlx::query("RESET ROLE")
        .execute(&mut connection)
        .await
        .expect("restore test administrator");
    sqlx::query(&format!(
        "GRANT USAGE, CREATE ON SCHEMA {LEDGER_SCHEMA} TO {MIGRATOR_ROLE}"
    ))
    .execute(&mut connection)
    .await
    .expect("grant SQLx ledger schema privileges");
    sqlx::query(&format!(
        "GRANT SELECT, INSERT, UPDATE, DELETE ON {LEDGER_SCHEMA}._sqlx_migrations TO {MIGRATOR_ROLE}"
    ))
    .execute(&mut connection)
    .await
    .expect("grant SQLx ledger DML");
    for owner in ["snarg_identity_owner", "snarg_control_owner"] {
        let grant_create: String = sqlx::query_scalar(
            "SELECT format('GRANT CREATE ON DATABASE %I TO %I', current_database(), $1)",
        )
        .bind(owner)
        .fetch_one(&mut connection)
        .await
        .expect("build temporary database CREATE grant");
        sqlx::query(&grant_create)
            .execute(&mut connection)
            .await
            .expect("temporarily permit schema owner to create its schema");
    }

    let database_url = std::env::var("SNARG_PQ_MIGRATOR_TEST_DATABASE_URL")
        .expect("test database URL was checked above");
    let migrator_options = PgConnectOptions::from_str(&database_url)
        .expect("valid PostgreSQL test URL")
        .username(MIGRATOR_ROLE)
        .password(TEST_PASSWORD);
    let mut migrator = PgConnection::connect_with(&migrator_options)
        .await
        .expect("connect using restricted migration identity");
    sqlx::query(&format!("SET search_path TO {LEDGER_SCHEMA}, public"))
        .execute(&mut migrator)
        .await
        .expect("select isolated SQLx migration ledger");
    MIGRATOR
        .run(&mut migrator)
        .await
        .expect("run production identity migration as restricted migrator");
    migrator.close().await.expect("close restricted migrator");

    // A disposable protected resource owned by the authority role lets this
    // acceptance test prove the authorization decision and the protected write
    // share one top-level transaction. It is not a production application table.
    sqlx::query("SET ROLE snarg_control_owner")
        .execute(&mut connection)
        .await
        .expect("assume control owner for protected-operation fixture");
    sqlx::query(
        "CREATE TABLE snarg_control.protected_operation_acceptance (
            operation_id text PRIMARY KEY,
            tenant_id text NOT NULL,
            payload text NOT NULL
        )",
    )
    .execute(&mut connection)
    .await
    .expect("create disposable protected-operation fixture");
    sqlx::query("RESET ROLE")
        .execute(&mut connection)
        .await
        .expect("restore test administrator after fixture creation");

    for owner in ["snarg_identity_owner", "snarg_control_owner"] {
        let revoke_create: String = sqlx::query_scalar(
            "SELECT format('REVOKE CREATE ON DATABASE %I FROM %I', current_database(), $1)",
        )
        .bind(owner)
        .fetch_one(&mut connection)
        .await
        .expect("build temporary database CREATE revoke");
        sqlx::query(&revoke_create)
            .execute(&mut connection)
            .await
            .expect("remove temporary database CREATE privilege");
        let owner_retains_database_create: bool =
            sqlx::query_scalar("SELECT has_database_privilege($1, current_database(), 'CREATE')")
                .bind(owner)
                .fetch_one(&mut connection)
                .await
                .expect("inspect temporary database CREATE grant removal");
        assert!(
            !owner_retains_database_create,
            "schema owner must not retain database CREATE"
        );
    }

    let authority_schema_owner: String = sqlx::query_scalar(
        "SELECT r.rolname FROM pg_namespace n JOIN pg_roles r ON r.oid = n.nspowner WHERE n.nspname = 'snarg_control'",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect production authority schema owner");
    assert_eq!(authority_schema_owner, "snarg_control_owner");

    let authority_public_access: bool = sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM pg_namespace n, LATERAL aclexplode(COALESCE(n.nspacl, acldefault('n', n.nspowner))) a WHERE n.nspname = 'snarg_control' AND a.grantee = 0 AND a.privilege_type IN ('USAGE', 'CREATE'))",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect production authority schema PUBLIC ACL");
    assert!(
        !authority_public_access,
        "PUBLIC must not access authority schema"
    );

    sqlx::query(
        "INSERT INTO snarg_control.tenants (tenant_id, display_name, status) VALUES ('authority-test', 'Authority Test', 'active')",
    )
    .execute(&mut connection)
    .await
    .expect("create tenant and initialize authority epoch");
    let initialized_epoch: i64 = sqlx::query_scalar(
        "SELECT authorization_epoch FROM snarg_control.tenant_authority_state WHERE tenant_id = 'authority-test'",
    )
    .fetch_one(&mut connection)
    .await
    .expect("verify tenant authority state initialization");
    assert_eq!(initialized_epoch, 1);

    sqlx::query(
        "INSERT INTO snarg_control.principals (issuer, subject, principal_type, status) VALUES ('https://issuer.example', 'actor-1', 'human', 'active')",
    )
    .execute(&mut connection)
    .await
    .expect("create authority test principal");
    let principal_id: i64 = sqlx::query_scalar(
        "SELECT principal_id FROM snarg_control.principals WHERE issuer = 'https://issuer.example' AND subject = 'actor-1'",
    )
    .fetch_one(&mut connection)
    .await
    .expect("resolve authority test principal");
    sqlx::query(
        "INSERT INTO snarg_control.memberships (tenant_id, principal_id, status) VALUES ('authority-test', $1, 'active')",
    )
    .bind(principal_id)
    .execute(&mut connection)
    .await
    .expect("create authority test membership");
    let membership_id: i64 = sqlx::query_scalar(
        "SELECT membership_id FROM snarg_control.memberships WHERE tenant_id = 'authority-test' AND principal_id = $1",
    )
    .bind(principal_id)
    .fetch_one(&mut connection)
    .await
    .expect("resolve authority test membership");

    let role_id: i64 = sqlx::query_scalar(
        "INSERT INTO snarg_control.roles (role_key, status)
         VALUES ('telemetry_reader', 'active')
         RETURNING role_id",
    )
    .fetch_one(&mut connection)
    .await
    .expect("create active telemetry reader role");
    let target_role_id: i64 = sqlx::query_scalar(
        "INSERT INTO snarg_control.roles (role_key, status)
         VALUES ('telemetry_observer', 'active')
         RETURNING role_id",
    )
    .fetch_one(&mut connection)
    .await
    .expect("create distinct target role for delegated grant acceptance");
    let permission_id: i64 = sqlx::query_scalar(
        "INSERT INTO snarg_control.permissions (resource_key, action_key, status)
         VALUES ('telemetry.events', 'read', 'active'),
                ('security.assets', 'create', 'active'),
                ('security.assets', 'read', 'active')
         RETURNING permission_id",
    )
    .fetch_one(&mut connection)
    .await
    .expect("create exact telemetry read permission");
    sqlx::query(
        "INSERT INTO snarg_control.role_permissions (role_id, permission_id)
         VALUES ($1, $2)",
    )
    .bind(role_id)
    .bind(permission_id)
    .execute(&mut connection)
    .await
    .expect("bind exact permission to role");
    sqlx::query(
        "INSERT INTO snarg_control.role_permissions (role_id, permission_id)
         SELECT $1, permission_id FROM snarg_control.permissions
          WHERE resource_key = 'security.assets'
            AND action_key IN ('create', 'read')",
    )
    .bind(role_id)
    .execute(&mut connection)
    .await
    .expect("grant security asset create/read permissions to test actor role");
    sqlx::query(
        "INSERT INTO snarg_control.permissions (resource_key, action_key, status)
         VALUES ('tenant.memberships', 'provision', 'active')",
    )
    .execute(&mut connection)
    .await
    .expect("create delegated membership provisioning permission");
    sqlx::query(
        "INSERT INTO snarg_control.role_permissions (role_id, permission_id)
         SELECT $1, permission_id FROM snarg_control.permissions
          WHERE resource_key = 'tenant.memberships' AND action_key = 'provision'",
    )
    .bind(role_id)
    .execute(&mut connection)
    .await
    .expect("delegate membership provisioning to test actor role");

    sqlx::query(
        "INSERT INTO snarg_control.permissions (resource_key, action_key, status)
         VALUES ('tenant.membership_roles', 'grant', 'active'),
                ('tenant.membership_roles', 'revoke', 'active')",
    )
    .execute(&mut connection)
    .await
    .expect("create delegated membership-role administration permissions");
    sqlx::query(
        "INSERT INTO snarg_control.role_permissions (role_id, permission_id)
         SELECT $1, permission_id FROM snarg_control.permissions
          WHERE resource_key = 'tenant.membership_roles'
            AND action_key IN ('grant', 'revoke')",
    )
    .bind(role_id)
    .execute(&mut connection)
    .await
    .expect("delegate membership-role grant and revoke to test actor role");
    sqlx::query(
        "INSERT INTO snarg_control.principals (issuer, subject, principal_type, status)
         VALUES ('https://issuer.example', 'target-1', 'human', 'active')",
    )
    .execute(&mut connection)
    .await
    .expect("create pre-existing target principal for provisioning acceptance");
    sqlx::query(
        "INSERT INTO snarg_control.membership_roles (tenant_id, membership_id, role_id)
         VALUES ('authority-test', $1, $2)",
    )
    .bind(membership_id)
    .bind(role_id)
    .execute(&mut connection)
    .await
    .expect("grant telemetry reader role to membership");

    // Register the trust anchor before the first transaction-bound verifier
    // challenge; the helper intentionally fails closed for an unknown scope.
    sqlx::query("SET ROLE snarg_identity_owner")
        .execute(&mut connection)
        .await
        .expect("assume identity owner to register protected-operation test anchor");
    sqlx::query(
        "INSERT INTO snarg_identity.trust_anchor_scopes (issuer, key_id, audience)
         VALUES ('https://issuer.example', 'key-v1', 'snarg-api')",
    )
    .execute(&mut connection)
    .await
    .expect("register exact trust-anchor scope");
    sqlx::query(
        "INSERT INTO snarg_identity.trust_anchor_revisions
            (issuer, key_id, audience, signature_algorithm, public_key, valid_from, valid_until,
             created_by_issuer, created_by_subject)
         VALUES
            ('https://issuer.example', 'key-v1', 'snarg-api', 1, decode(repeat('11', 32), 'hex'),
             clock_timestamp() - interval '1 minute', clock_timestamp() + interval '1 hour',
             'https://operator.example', 'operator-1')",
    )
    .execute(&mut connection)
    .await
    .expect("register Ed25519 trust-anchor revision");
    sqlx::query("RESET ROLE")
        .execute(&mut connection)
        .await
        .expect("restore test administrator after trust-anchor registration");

    // Exercise the real protected security-asset SQL API with transaction-bound
    // verifier evidence. This proves the resource write/read and authority
    // decision path against live PostgreSQL, not merely a fixture table.
    let mut asset_create_tx = connection
        .begin()
        .await
        .expect("begin protected security asset create");
    bind_authority_test_identity(
        &mut asset_create_tx,
        "security.assets.create",
        "d1",
        "d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2d2",
    )
    .await;
    sqlx::query("SET LOCAL ROLE snarg_control_owner")
        .execute(&mut *asset_create_tx)
        .await
        .expect("assume protected application API owner for asset create");
    let (asset_allowed, asset_reason, asset_id, _asset_decision): (
        bool,
        String,
        Option<uuid::Uuid>,
        uuid::Uuid,
    ) = sqlx::query_as(
        "SELECT allowed, reason_code, asset_id, decision_uuid
           FROM snarg_app.create_security_asset_v1(
             'crypto.key', 'Acceptance key', 'acceptance-key-001',
             '{\"algorithm\":\"ML-KEM-768\"}'::jsonb,
             '22222222-2222-4222-8222-222222222222'::uuid, NULL
           )",
    )
    .fetch_one(&mut *asset_create_tx)
    .await
    .expect("execute protected security asset create API");
    assert!(
        asset_allowed,
        "authorized asset create should be allowed: {asset_reason}"
    );
    let asset_id = asset_id.expect("allowed create returns asset identifier");
    asset_create_tx
        .commit()
        .await
        .expect("commit protected asset and audit atomically");

    let mut asset_read_tx = connection
        .begin()
        .await
        .expect("begin protected security asset read");
    bind_authority_test_identity(
        &mut asset_read_tx,
        "security.assets.read",
        "d3",
        "d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4d4",
    )
    .await;
    sqlx::query("SET LOCAL ROLE snarg_control_owner")
        .execute(&mut *asset_read_tx)
        .await
        .expect("assume protected application API owner for asset read");
    let (read_allowed, read_reason, found, read_id, read_name): (
        bool,
        String,
        bool,
        Option<uuid::Uuid>,
        Option<String>,
    ) = sqlx::query_as(
        "SELECT allowed, reason_code, found, asset_id, asset_name
           FROM snarg_app.get_security_asset_v1(
             $1, '33333333-3333-4333-8333-333333333333'::uuid, NULL
           )",
    )
    .bind(asset_id)
    .fetch_one(&mut *asset_read_tx)
    .await
    .expect("execute protected security asset read API");
    assert!(
        read_allowed,
        "authorized asset read should be allowed: {read_reason}"
    );
    assert!(found);
    assert_eq!(read_id, Some(asset_id));
    assert_eq!(read_name.as_deref(), Some("Acceptance key"));
    asset_read_tx
        .commit()
        .await
        .expect("commit protected asset read and audit atomically");

    sqlx::query(
        "INSERT INTO snarg_control.authorization_decisions (
            backend_pid, transaction_id, consumed_challenge_id, assertion_decision_id,
            trust_anchor_id, trust_anchor_record_version, tenant_id, principal_id,
            membership_id, membership_version, actor_issuer, actor_subject, actor_type, resource_key,
            action_key, allowed, reason_code, authorization_epoch, catalogue_version,
            correlation_id
         ) VALUES (
            pg_backend_pid(), pg_current_xact_id(), 1, decode(repeat('ab', 16), 'hex'),
            1, 1, 'authority-test', $1, $2, 1, 'https://issuer.example', 'actor-1',
            'human', 'telemetry.events', 'read', true, 'policy_allow', 1, 1,
            '11111111-1111-4111-8111-111111111111'
         )",
    )
    .bind(principal_id)
    .bind(membership_id)
    .execute(&mut connection)
    .await
    .expect("insert authorization decision and atomically emit audit/outbox");
    let decision_audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM snarg_control.authority_audit WHERE event_type = 'authorization.decision' AND tenant_id = 'authority-test' AND correlation_id = '11111111-1111-4111-8111-111111111111'::uuid",
    )
    .fetch_one(&mut connection)
    .await
    .expect("verify authorization decision audit");
    let decision_outbox_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM snarg_control.authority_audit_outbox AS outbox
         JOIN snarg_control.authority_audit AS audit USING (event_id)
         WHERE outbox.event_type = 'authorization.decision'
           AND audit.correlation_id = '11111111-1111-4111-8111-111111111111'::uuid",
    )
    .fetch_one(&mut connection)
    .await
    .expect("verify authorization decision outbox");
    assert_eq!(decision_audit_count, 1);
    assert_eq!(decision_outbox_count, 1);

    let decision_mutation = sqlx::query(
        "UPDATE snarg_control.authorization_decisions SET allowed = false WHERE tenant_id = 'authority-test'",
    )
    .execute(&mut connection)
    .await;
    assert!(
        decision_mutation.is_err(),
        "authorization decisions must be append-only"
    );
    sqlx::query("ROLLBACK")
        .execute(&mut connection)
        .await
        .expect("clear expected append-only decision error");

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
    let raw_nonce_columns: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM information_schema.columns
         WHERE table_schema = 'snarg_identity'
           AND table_name = 'tenant_assertion_challenges'
           AND column_name IN ('nonce', 'nonce_bytes', 'raw_nonce')",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect challenge storage columns");
    assert_eq!(
        raw_nonce_columns, 0,
        "raw nonce bytes must never be persisted"
    );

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
    for signature in [
        "snarg_identity.issue_tenant_assertion_challenge(bytea,text,text,text)",
        "snarg_identity.consume_tenant_assertion_challenge(bytea,text,text,text)",
    ] {
        let public_can_execute: bool =
            sqlx::query_scalar("SELECT has_function_privilege('public', $1, 'EXECUTE')")
                .bind(signature)
                .fetch_one(&mut connection)
                .await
                .expect("inspect challenge function PUBLIC execute privilege");
        assert!(
            !public_can_execute,
            "PUBLIC must not execute protected challenge functions"
        );
    }

    let public_can_verify: bool = sqlx::query_scalar(
        "SELECT has_function_privilege(
             'public',
             'snarg_identity.verify_and_consume_tenant_assertion_v1(bytea,bytea,text,text,smallint,text,text,text)',
             'EXECUTE'
         )",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect verifier PUBLIC execute privilege");
    assert!(
        !public_can_verify,
        "PUBLIC must not execute the protected verifier"
    );
    let public_can_bind: bool = sqlx::query_scalar(
        "SELECT has_function_privilege(
             'public',
             'snarg_identity.verify_and_bind_tenant_assertion_v1(bytea,bytea,text,text,smallint,text,text,text)',
             'EXECUTE'
         )",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect verifier-owned binding wrapper PUBLIC execution");
    assert!(
        !public_can_bind,
        "PUBLIC must not execute the verifier-owned binding wrapper"
    );

    sqlx::query(
        "CREATE ROLE snarg_identity_runtime NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT",
    )
    .execute(&mut connection)
    .await
    .expect("create restricted runtime identity");

    let runtime_asset_table_privileges: (bool, bool, bool) = sqlx::query_as(
        "SELECT has_table_privilege('snarg_identity_runtime', 'snarg_app.security_assets', 'SELECT'),
                has_table_privilege('snarg_identity_runtime', 'snarg_app.security_assets', 'INSERT'),
                has_table_privilege('snarg_identity_runtime', 'snarg_app.security_assets', 'UPDATE')",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect runtime direct security asset table privileges");
    assert_eq!(
        runtime_asset_table_privileges,
        (false, false, false),
        "runtime must use protected API functions rather than direct table access"
    );

    let runtime_authority_schema_access: bool = sqlx::query_scalar(
        "SELECT has_schema_privilege('snarg_identity_runtime', 'snarg_control', 'USAGE')",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect runtime authority schema access");
    assert!(
        !runtime_authority_schema_access,
        "runtime must not access authority schema"
    );

    let authorization_function_owner: String = sqlx::query_scalar(
        "SELECT r.rolname FROM pg_proc p
         JOIN pg_namespace n ON n.oid = p.pronamespace
         JOIN pg_roles r ON r.oid = p.proowner
         WHERE n.nspname = 'snarg_control'
           AND p.proname = 'authorize_current_operation_v1'",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect transaction-bound authorization function owner");
    assert_eq!(authorization_function_owner, "snarg_control_owner");

    let authorization_function_is_definer: bool = sqlx::query_scalar(
        "SELECT p.prosecdef FROM pg_proc p
         JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname = 'snarg_control'
           AND p.proname = 'authorize_current_operation_v1'",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect authorization SECURITY DEFINER flag");
    assert!(authorization_function_is_definer);

    let authorization_function_search_path: Option<Vec<String>> = sqlx::query_scalar(
        "SELECT p.proconfig FROM pg_proc p
         JOIN pg_namespace n ON n.oid = p.pronamespace
         WHERE n.nspname = 'snarg_control'
           AND p.proname = 'authorize_current_operation_v1'",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect authorization function search_path");
    assert!(
        authorization_function_search_path
            .unwrap_or_default()
            .iter()
            .any(|setting| setting == "search_path=pg_catalog, snarg_control, snarg_identity"),
        "authorization SECURITY DEFINER function must pin its search_path"
    );

    let public_can_authorize: bool = sqlx::query_scalar(
        "SELECT has_function_privilege(
             'public',
             'snarg_control.authorize_current_operation_v1(text,text,uuid,text)',
             'EXECUTE'
         )",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect authorization API PUBLIC execution");
    assert!(
        !public_can_authorize,
        "PUBLIC must not execute authorization API"
    );

    let wrong_authority_owners: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_roles r ON r.oid = c.relowner WHERE n.nspname = 'snarg_control' AND c.relkind IN ('r', 'p', 'S') AND r.rolname <> 'snarg_control_owner'",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect production authority relation owners");
    assert_eq!(
        wrong_authority_owners, 0,
        "all authority relations must be owner-controlled"
    );

    let runtime_can_authorize: bool = sqlx::query_scalar(
        "SELECT has_function_privilege(
             'snarg_identity_runtime',
             'snarg_control.authorize_current_operation_v1(text,text,uuid,text)',
             'EXECUTE'
         )",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect runtime authorization API execution");
    assert!(
        !runtime_can_authorize,
        "runtime must not execute unaccepted authorization API"
    );

    let role_admin_owner: String = sqlx::query_scalar(
        "SELECT r.rolname FROM pg_proc p
         JOIN pg_namespace n ON n.oid=p.pronamespace
         JOIN pg_roles r ON r.oid=p.proowner
         WHERE n.nspname='snarg_control'
           AND p.proname='manage_current_membership_role_v1'",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect membership-role administration function owner");
    assert_eq!(role_admin_owner, "snarg_control_owner");

    let role_admin_is_definer: bool = sqlx::query_scalar(
        "SELECT p.prosecdef FROM pg_proc p
         JOIN pg_namespace n ON n.oid=p.pronamespace
         WHERE n.nspname='snarg_control'
           AND p.proname='manage_current_membership_role_v1'",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect membership-role SECURITY DEFINER flag");
    assert!(role_admin_is_definer);

    let role_admin_public_execute: bool = sqlx::query_scalar(
        "SELECT has_function_privilege(
            'public',
            'snarg_control.manage_current_membership_role_v1(text,text,text,text,uuid,text)',
            'EXECUTE'
        )",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect membership-role API PUBLIC execution");
    assert!(
        !role_admin_public_execute,
        "PUBLIC must not execute role administration"
    );

    let role_admin_runtime_execute: bool = sqlx::query_scalar(
        "SELECT has_function_privilege(
            'snarg_identity_runtime',
            'snarg_control.manage_current_membership_role_v1(text,text,text,text,uuid,text)',
            'EXECUTE'
        )",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect membership-role API runtime execution");
    assert!(
        !role_admin_runtime_execute,
        "runtime must not execute role administration"
    );

    let assignment_episode_shape: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM pg_attribute
             WHERE attrelid='snarg_control.membership_roles'::regclass
               AND attname='assignment_id' AND attidentity='a'
        ) AND EXISTS (
            SELECT 1 FROM pg_indexes
             WHERE schemaname='snarg_control'
               AND indexname='membership_roles_one_active_assignment_uq'
        )",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect retained role assignment episode model");
    assert!(assignment_episode_shape);
    let runtime_can_verify: bool = sqlx::query_scalar(
        "SELECT has_function_privilege(
             'snarg_identity_runtime',
             'snarg_identity.verify_and_consume_tenant_assertion_v1(bytea,bytea,text,text,smallint,text,text,text)',
             'EXECUTE'
         )",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect runtime protected verifier execution");
    assert!(
        !runtime_can_verify,
        "runtime must not execute the unapproved verifier"
    );

    let runtime_has_schema_usage: bool = sqlx::query_scalar(
        "SELECT has_schema_privilege('snarg_identity_runtime', 'snarg_identity', 'USAGE')",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect runtime schema usage");
    assert!(
        !runtime_has_schema_usage,
        "runtime must not access identity schema"
    );
    let runtime_has_table_access: bool = sqlx::query_scalar(
        "SELECT has_table_privilege('snarg_identity_runtime', 'snarg_identity.trust_anchor_revisions', 'SELECT')",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect runtime table access");
    assert!(
        !runtime_has_table_access,
        "runtime must not read trust-anchor rows"
    );

    let control_owner_can_read_binding: bool = sqlx::query_scalar(
        "SELECT has_table_privilege(
             'snarg_control_owner',
             'snarg_identity.verified_tenant_assertion_bindings',
             'SELECT'
         )",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect narrow authority-owner binding read");
    assert!(
        control_owner_can_read_binding,
        "control owner needs read-only access to verifier-created binding evidence"
    );
    for privilege in ["INSERT", "UPDATE", "DELETE"] {
        let can_write: bool = sqlx::query_scalar(
            "SELECT has_table_privilege(
                 'snarg_control_owner',
                 'snarg_identity.verified_tenant_assertion_bindings',
                 $1
             )",
        )
        .bind(privilege)
        .fetch_one(&mut connection)
        .await
        .expect("inspect authority-owner binding write privileges");
        assert!(
            !can_write,
            "control owner must not {privilege} identity bindings"
        );
    }
    let runtime_can_read_binding: bool = sqlx::query_scalar(
        "SELECT has_table_privilege(
             'snarg_identity_runtime',
             'snarg_identity.verified_tenant_assertion_bindings',
             'SELECT'
         )",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect runtime binding table access");
    assert!(
        !runtime_can_read_binding,
        "application runtime must not read verifier-owned bindings"
    );
    let runtime_can_resolve: bool = sqlx::query_scalar(
        "SELECT has_function_privilege('snarg_identity_runtime', 'snarg_identity.resolve_trusted_tenant_assertion_anchor(text,text,text)', 'EXECUTE')",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect runtime resolver execution");
    assert!(
        !runtime_can_resolve,
        "runtime must not execute raw key resolver"
    );
    let runtime_can_read_challenges: bool = sqlx::query_scalar(
        "SELECT has_table_privilege('snarg_identity_runtime', 'snarg_identity.tenant_assertion_challenges', 'SELECT')",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect runtime challenge table access");
    assert!(
        !runtime_can_read_challenges,
        "runtime must not read challenge digests or state"
    );
    for signature in [
        "snarg_identity.issue_tenant_assertion_challenge(bytea,text,text,text)",
        "snarg_identity.consume_tenant_assertion_challenge(bytea,text,text,text)",
    ] {
        let can_execute: bool = sqlx::query_scalar(
            "SELECT has_function_privilege('snarg_identity_runtime', $1, 'EXECUTE')",
        )
        .bind(signature)
        .fetch_one(&mut connection)
        .await
        .expect("inspect runtime challenge API execution");
        assert!(
            !can_execute,
            "runtime must not call unapproved challenge API"
        );
    }

    let resolved_key: Vec<u8> = sqlx::query_scalar(
        "SELECT public_key FROM snarg_identity.resolve_trusted_tenant_assertion_anchor(
             'https://issuer.example', 'key-v1', 'snarg-api'
         )",
    )
    .fetch_one(&mut connection)
    .await
    .expect("resolve active trust anchor");
    assert_eq!(resolved_key.len(), 32);

    sqlx::query("SET ROLE snarg_identity_owner")
        .execute(&mut connection)
        .await
        .expect("assume identity owner for registry behavior tests");
    let wrong_audience = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT public_key FROM snarg_identity.resolve_trusted_tenant_assertion_anchor(
             'https://issuer.example', 'key-v1', 'wrong-audience'
         )",
    )
    .fetch_optional(&mut connection)
    .await;
    assert!(
        wrong_audience.is_err(),
        "an unregistered audience must fail closed"
    );

    // Resolve and lock the trust anchor before touching the challenge row,
    // preserving the approved trust-anchor -> challenge -> authority lock order.
    let mut wrong_scope_tx = connection.begin().await.expect("begin scope-binding test");
    let _: Vec<u8> = sqlx::query_scalar(
        "SELECT public_key FROM snarg_identity.resolve_trusted_tenant_assertion_anchor(
             'https://issuer.example', 'key-v1', 'snarg-api'
         )",
    )
    .fetch_one(&mut *wrong_scope_tx)
    .await
    .expect("lock trusted anchor before challenge");
    let _: i64 = sqlx::query_scalar(
        "SELECT issued_challenge_id FROM snarg_identity.issue_tenant_assertion_challenge(
             decode(repeat('aa', 32), 'hex'),
             'https://issuer.example', 'snarg-api', 'telemetry.events.read'
         )",
    )
    .fetch_one(&mut *wrong_scope_tx)
    .await
    .expect("issue digest-only challenge");
    let wrong_operation = sqlx::query_scalar::<_, i64>(
        "SELECT consumed_challenge_id FROM snarg_identity.consume_tenant_assertion_challenge(
             decode(repeat('aa', 32), 'hex'),
             'https://issuer.example', 'snarg-api', 'telemetry.events.write'
         )",
    )
    .fetch_optional(&mut *wrong_scope_tx)
    .await;
    assert!(
        wrong_operation.is_err(),
        "challenge must be bound to its exact operation scope"
    );
    wrong_scope_tx
        .rollback()
        .await
        .expect("rollback wrong-scope attempt");

    // Exercise the production authorization API with a verifier-owned binding
    // in the same backend and top-level transaction. The provider stub cannot
    // authenticate bytes, so this test inserts the binding as its owner after
    // consuming a real database-issued challenge.
    let mut authority_tx = connection
        .begin()
        .await
        .expect("begin transaction-bound authority decision");
    let _: Vec<u8> = sqlx::query_scalar(
        "SELECT public_key FROM snarg_identity.resolve_trusted_tenant_assertion_anchor(
             'https://issuer.example', 'key-v1', 'snarg-api'
         )",
    )
    .fetch_one(&mut *authority_tx)
    .await
    .expect("lock registered trust anchor before authority challenge");
    let issued_challenge_id: i64 = sqlx::query_scalar(
        "SELECT issued_challenge_id
           FROM snarg_identity.issue_tenant_assertion_challenge(
               decode(repeat('dd', 32), 'hex'),
               'https://issuer.example', 'snarg-api', 'telemetry.events.read'
           )",
    )
    .fetch_one(&mut *authority_tx)
    .await
    .expect("issue database-bound authority challenge");
    let consumed_challenge_id: i64 = sqlx::query_scalar(
        "SELECT consumed_challenge_id
           FROM snarg_identity.consume_tenant_assertion_challenge(
               decode(repeat('dd', 32), 'hex'),
               'https://issuer.example', 'snarg-api', 'telemetry.events.read'
           )",
    )
    .fetch_one(&mut *authority_tx)
    .await
    .expect("consume database-issued authority challenge");
    assert_eq!(issued_challenge_id, consumed_challenge_id);
    let (backend_pid, transaction_id): (i32, String) =
        sqlx::query_as("SELECT pg_backend_pid(), pg_current_xact_id()::text")
            .fetch_one(&mut *authority_tx)
            .await
            .expect("read exact backend and top-level transaction");
    let (trust_anchor_id, trust_anchor_version): (i64, i64) = sqlx::query_as(
        "SELECT trust_anchor_id, record_version
           FROM snarg_identity.resolve_trusted_tenant_assertion_anchor(
               'https://issuer.example', 'key-v1', 'snarg-api'
           )",
    )
    .fetch_one(&mut *authority_tx)
    .await
    .expect("read trusted anchor identity and immutable version");
    sqlx::query("SET LOCAL ROLE snarg_identity_owner")
        .execute(&mut *authority_tx)
        .await
        .expect("assume verifier owner to create test binding");
    sqlx::query(
        "INSERT INTO snarg_identity.verified_tenant_assertion_bindings (
            backend_pid, transaction_id, consumed_challenge_id, tenant_id,
            subject_id, actor_type, issuer, audience, operation_scope,
            membership_version, trust_anchor_id, trust_anchor_record_version,
            assertion_decision_id, nonce_sha256, verified_at
         ) VALUES (
            $1, $2::xid8, $3, 'authority-test', 'actor-1', 1,
            'https://issuer.example', 'snarg-api', 'telemetry.events.read',
            '1', $4, $5, decode(repeat('ef', 16), 'hex'),
            decode(repeat('dd', 32), 'hex'), clock_timestamp()
         )",
    )
    .bind(backend_pid)
    .bind(&transaction_id)
    .bind(consumed_challenge_id)
    .bind(trust_anchor_id)
    .bind(trust_anchor_version)
    .execute(&mut *authority_tx)
    .await
    .expect("insert verifier-owned transaction-bound test evidence");
    sqlx::query("SET LOCAL ROLE snarg_control_owner")
        .execute(&mut *authority_tx)
        .await
        .expect("assume authority function owner for API acceptance");
    let (allowed, reason, decision_uuid): (bool, String, String) = sqlx::query_as(
        "SELECT allowed, reason_code, decision_uuid::text
           FROM snarg_control.authorize_current_operation_v1(
               'telemetry.events', 'read',
               '22222222-2222-4222-8222-222222222222'::uuid,
               'authority-acceptance-1'
           )",
    )
    .fetch_one(&mut *authority_tx)
    .await
    .expect("authorize exact scoped operation from verifier binding");
    assert!(
        allowed,
        "active membership with exact role permission should allow"
    );
    assert_eq!(reason, "policy_allow");
    // The protected write occurs only after an allow decision and before the
    // same transaction commits. A failure/rollback must discard both.
    sqlx::query(
        "INSERT INTO snarg_control.protected_operation_acceptance
            (operation_id, tenant_id, payload)
         VALUES ('authorized-operation-1', 'authority-test', 'committed')",
    )
    .execute(&mut *authority_tx)
    .await
    .expect("execute protected write in the authorized transaction");
    let protected_write_visible: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM snarg_control.protected_operation_acceptance
             WHERE operation_id = 'authorized-operation-1'
               AND tenant_id = 'authority-test'
         )",
    )
    .fetch_one(&mut *authority_tx)
    .await
    .expect("verify protected write is visible in authorizing transaction");
    assert!(protected_write_visible);
    let audited_decision: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM snarg_control.authorization_decisions d
             JOIN snarg_control.authority_audit a
               ON a.correlation_id = d.correlation_id
             JOIN snarg_control.authority_audit_outbox o
               ON o.event_id = a.event_id
             WHERE d.decision_uuid = $1::uuid
               AND d.allowed
               AND d.membership_version = 1
         )",
    )
    .bind(decision_uuid)
    .fetch_one(&mut *authority_tx)
    .await
    .expect("verify decision, audit and outbox atomic linkage");
    assert!(audited_decision);
    authority_tx
        .commit()
        .await
        .expect("commit authorized transaction and clear ephemeral binding");

    // The setup session previously assumed the identity owner role to seed
    // trust anchors. Restore the administrative test role before inspecting
    // both schemas and the committed protected-resource fixture.
    sqlx::query("RESET ROLE")
        .execute(&mut connection)
        .await
        .expect("restore test administrator after authority transaction");

    let stale_binding_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM snarg_identity.verified_tenant_assertion_bindings",
    )
    .fetch_one(&mut connection)
    .await
    .expect("verify deferred binding cleanup at commit");
    assert_eq!(stale_binding_count, 0, "binding must not survive commit");
    let committed_protected_write: bool = sqlx::query_scalar(
        "SELECT EXISTS (
            SELECT 1 FROM snarg_control.protected_operation_acceptance
             WHERE operation_id = 'authorized-operation-1'
         )",
    )
    .fetch_one(&mut connection)
    .await
    .expect("verify authorized protected operation committed");
    assert!(committed_protected_write);

    // Exercise a real application resource through its owner-controlled,
    // transaction-bound API. The resource insert, authorization decision,
    // authority audit, and outbox event must commit atomically.
    let mut asset_create_tx = connection
        .begin()
        .await
        .expect("begin protected security asset creation");
    bind_authority_test_identity(
        &mut asset_create_tx,
        "security.assets.create",
        "ab",
        "abababababababababababababababab",
    )
    .await;
    sqlx::query("SET LOCAL ROLE snarg_control_owner")
        .execute(&mut *asset_create_tx)
        .await
        .expect("assume application API owner");
    let (asset_allowed, asset_reason, asset_id, asset_decision): (
        bool,
        String,
        Option<String>,
        String,
    ) = sqlx::query_as(
        "SELECT allowed, reason_code, asset_id::text, decision_uuid::text
               FROM snarg_app.create_security_asset_v1(
                   'cloud.account', 'Acceptance account', 'cloud://account/acceptance-1',
                   '{\"provider\":\"test\",\"environment\":\"acceptance\"}'::jsonb,
                   'abababab-abab-4bab-8bab-abababababab'::uuid,
                   'protected-asset-create-1'
               )",
    )
    .fetch_one(&mut *asset_create_tx)
    .await
    .expect("create actual protected security asset");
    assert!(asset_allowed);
    assert_eq!(asset_reason, "policy_allow");
    let asset_id = asset_id.expect("allowed create returns asset ID");
    asset_create_tx
        .commit()
        .await
        .expect("commit protected asset and evidence");
    sqlx::query("RESET ROLE")
        .execute(&mut connection)
        .await
        .expect("restore test administrator after asset create");

    let asset_evidence: (bool, bool, bool) = sqlx::query_as(
        "SELECT
            EXISTS (SELECT 1 FROM snarg_app.security_assets
                     WHERE asset_id = $1::uuid AND tenant_id = 'authority-test'),
            EXISTS (SELECT 1 FROM snarg_control.authority_audit
                     WHERE event_type = 'security.asset.created'
                       AND target_id = $1),
            EXISTS (SELECT 1 FROM snarg_control.authority_audit_outbox
                     WHERE event_type = 'security.asset.created'
                       AND event_payload->>'target_id' = $1)",
    )
    .bind(&asset_id)
    .fetch_one(&mut connection)
    .await
    .expect("verify asset, independent audit event, and outbox row");
    assert_eq!(asset_evidence, (true, true, true));
    let _ = asset_decision;

    // The real protected read API re-authorizes and scopes the row to the
    // verified tenant binding; the caller never supplies tenant_id.
    let mut asset_read_tx = connection
        .begin()
        .await
        .expect("begin protected asset read");
    bind_authority_test_identity(
        &mut asset_read_tx,
        "security.assets.read",
        "ac",
        "acacacacacacacacacacacacacacacac",
    )
    .await;
    sqlx::query("SET LOCAL ROLE snarg_control_owner")
        .execute(&mut *asset_read_tx)
        .await
        .expect("assume application API owner for protected read");
    let (read_allowed, read_reason, found, read_name): (bool, String, bool, Option<String>) =
        sqlx::query_as(
            "SELECT allowed, reason_code, found, asset_name
               FROM snarg_app.get_security_asset_v1(
                   $1::uuid, 'adadadad-adad-4dad-8dad-adadadadadad'::uuid,
                   'protected-asset-read-1'
               )",
        )
        .bind(&asset_id)
        .fetch_one(&mut *asset_read_tx)
        .await
        .expect("read actual protected security asset");
    assert!(read_allowed && found);
    assert_eq!(read_reason, "policy_allow");
    assert_eq!(read_name.as_deref(), Some("Acceptance account"));
    asset_read_tx
        .commit()
        .await
        .expect("commit protected read audit");
    sqlx::query("RESET ROLE")
        .execute(&mut connection)
        .await
        .expect("restore test administrator after asset read");

    // The protected resource schema exposes no direct table or function
    // privileges to a fresh runtime login until a separate grant gate.
    sqlx::query(
        "CREATE ROLE snarg_asset_runtime_test LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT",
    )
    .execute(&mut connection)
    .await
    .expect("create disposable application runtime login");
    let asset_runtime_privileges: (bool, bool, bool) = sqlx::query_as(
        "SELECT has_schema_privilege('snarg_asset_runtime_test', 'snarg_app', 'USAGE'),
                has_table_privilege('snarg_asset_runtime_test', 'snarg_app.security_assets', 'SELECT'),
                has_function_privilege('snarg_asset_runtime_test',
                    'snarg_app.create_security_asset_v1(text,text,text,jsonb,uuid,text)', 'EXECUTE')",
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect application runtime ACLs");
    assert_eq!(asset_runtime_privileges, (false, false, false));
    sqlx::query("DROP ROLE snarg_asset_runtime_test")
        .execute(&mut connection)
        .await
        .expect("remove disposable application runtime login");

    // A second allowed decision followed by rollback must remove the protected
    // write, decision, audit event, outbox row, and deferred identity binding.
    let mut rollback_operation_tx = connection
        .begin()
        .await
        .expect("begin protected-operation rollback acceptance");
    bind_authority_test_identity(
        &mut rollback_operation_tx,
        "telemetry.events.read",
        "cd",
        "cececececececececececececececece",
    )
    .await;
    sqlx::query("SET LOCAL ROLE snarg_control_owner")
        .execute(&mut *rollback_operation_tx)
        .await
        .expect("assume authority owner for rollback operation");
    let (rollback_allowed, rollback_decision): (bool, String) = sqlx::query_as(
        "SELECT allowed, decision_uuid::text
           FROM snarg_control.authorize_current_operation_v1(
               'telemetry.events', 'read',
               '55555555-5555-4555-8555-555555555555'::uuid,
               'protected-operation-rollback'
           )",
    )
    .fetch_one(&mut *rollback_operation_tx)
    .await
    .expect("authorize protected operation before injected rollback");
    assert!(rollback_allowed);
    sqlx::query(
        "INSERT INTO snarg_control.protected_operation_acceptance
            (operation_id, tenant_id, payload)
         VALUES ('rolled-back-operation-1', 'authority-test', 'must-not-persist')",
    )
    .execute(&mut *rollback_operation_tx)
    .await
    .expect("perform protected write before rollback");
    rollback_operation_tx
        .rollback()
        .await
        .expect("rollback protected operation and its authority evidence");
    let rollback_artifacts: (bool, bool, bool, i64) = sqlx::query_as(
        "SELECT
            EXISTS (SELECT 1 FROM snarg_control.protected_operation_acceptance
                     WHERE operation_id = 'rolled-back-operation-1'),
            EXISTS (SELECT 1 FROM snarg_control.authorization_decisions
                     WHERE decision_uuid = $1::uuid),
            EXISTS (SELECT 1 FROM snarg_control.authority_audit
                     WHERE correlation_id = '55555555-5555-4555-8555-555555555555'::uuid),
            (SELECT count(*) FROM snarg_identity.verified_tenant_assertion_bindings)",
    )
    .bind(&rollback_decision)
    .fetch_one(&mut connection)
    .await
    .expect("verify rollback removed protected write and authorization evidence");
    assert_eq!(rollback_artifacts, (false, false, false, 0));

    // Provision a membership through the owner-controlled API. Identity,
    // tenant and actor are derived from the verifier binding; the target
    // principal already exists and the actor must hold the exact delegated
    // tenant.memberships.provision permission.
    let mut provision_tx = connection
        .begin()
        .await
        .expect("begin transaction-bound membership provisioning");
    let _: Vec<u8> = sqlx::query_scalar(
        "SELECT public_key FROM snarg_identity.resolve_trusted_tenant_assertion_anchor(
             'https://issuer.example', 'key-v1', 'snarg-api'
         )",
    )
    .fetch_one(&mut *provision_tx)
    .await
    .expect("lock trust anchor before provisioning challenge");
    let provision_challenge: i64 = sqlx::query_scalar(
        "SELECT issued_challenge_id FROM snarg_identity.issue_tenant_assertion_challenge(
             decode(repeat('ae', 32), 'hex'),
             'https://issuer.example', 'snarg-api', 'tenant.memberships.provision'
         )",
    )
    .fetch_one(&mut *provision_tx)
    .await
    .expect("issue provisioning challenge");
    let consumed_provision_challenge: i64 = sqlx::query_scalar(
        "SELECT consumed_challenge_id FROM snarg_identity.consume_tenant_assertion_challenge(
             decode(repeat('ae', 32), 'hex'),
             'https://issuer.example', 'snarg-api', 'tenant.memberships.provision'
         )",
    )
    .fetch_one(&mut *provision_tx)
    .await
    .expect("consume provisioning challenge");
    assert_eq!(provision_challenge, consumed_provision_challenge);
    let (provision_pid, provision_xid): (i32, String) =
        sqlx::query_as("SELECT pg_backend_pid(), pg_current_xact_id()::text")
            .fetch_one(&mut *provision_tx)
            .await
            .expect("read provisioning backend and xid8");
    let (provision_anchor_id, provision_anchor_version): (i64, i64) = sqlx::query_as(
        "SELECT trust_anchor_id, record_version
         FROM snarg_identity.resolve_trusted_tenant_assertion_anchor(
             'https://issuer.example', 'key-v1', 'snarg-api'
         )",
    )
    .fetch_one(&mut *provision_tx)
    .await
    .expect("read provisioning trust anchor evidence");
    sqlx::query("SET LOCAL ROLE snarg_identity_owner")
        .execute(&mut *provision_tx)
        .await
        .expect("assume verifier owner for provisioning test binding");
    sqlx::query(
        "INSERT INTO snarg_identity.verified_tenant_assertion_bindings (
            backend_pid, transaction_id, consumed_challenge_id, tenant_id,
            subject_id, actor_type, issuer, audience, operation_scope,
            membership_version, trust_anchor_id, trust_anchor_record_version,
            assertion_decision_id, nonce_sha256, verified_at
         ) VALUES (
            $1, $2::xid8, $3, 'authority-test', 'actor-1', 1,
            'https://issuer.example', 'snarg-api', 'tenant.memberships.provision',
            '1', $4, $5, decode(repeat('ad', 16), 'hex'),
            decode(repeat('ae', 32), 'hex'), clock_timestamp()
         )",
    )
    .bind(provision_pid)
    .bind(&provision_xid)
    .bind(consumed_provision_challenge)
    .bind(provision_anchor_id)
    .bind(provision_anchor_version)
    .execute(&mut *provision_tx)
    .await
    .expect("insert transaction-bound provisioning test evidence");
    sqlx::query("SET LOCAL ROLE snarg_control_owner")
        .execute(&mut *provision_tx)
        .await
        .expect("assume authority owner for provisioning API");
    let (provision_allowed, provision_reason, provision_membership_id, _provision_epoch): (
        bool,
        String,
        i64,
        i64,
    ) = sqlx::query_as(
        "SELECT allowed, reason_code, membership_id, authorization_epoch
         FROM snarg_control.provision_current_tenant_membership_v1(
             'https://issuer.example', 'target-1', 'human',
             clock_timestamp(), NULL,
             '44444444-4444-4444-8444-444444444444'::uuid,
             'membership-provision-acceptance'
         )",
    )
    .fetch_one(&mut *provision_tx)
    .await
    .expect("provision target membership under delegated authority");
    assert!(
        provision_allowed,
        "delegated membership provisioning should allow"
    );
    assert_eq!(provision_reason, "policy_allow");
    let target_membership_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM snarg_control.memberships
              WHERE membership_id = $1 AND tenant_id = 'authority-test'
                AND principal_id = (
                    SELECT principal_id FROM snarg_control.principals
                     WHERE issuer = 'https://issuer.example' AND subject = 'target-1'
                )
                AND status = 'active'
         )",
    )
    .bind(provision_membership_id)
    .fetch_one(&mut *provision_tx)
    .await
    .expect("verify provisioned membership is bound to target principal and tenant");
    assert!(target_membership_exists);
    let provision_evidence: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM snarg_control.authority_audit a
             JOIN snarg_control.authority_audit_outbox o ON o.event_id = a.event_id
             WHERE a.event_type = 'membership.provisioned'
               AND a.target_id = $1
               AND a.correlation_id = '44444444-4444-4444-8444-444444444444'::uuid
         )",
    )
    .bind(provision_membership_id.to_string())
    .fetch_one(&mut *provision_tx)
    .await
    .expect("verify membership provisioning audit and outbox");
    assert!(provision_evidence);
    provision_tx
        .commit()
        .await
        .expect("commit membership provisioning");

    // Grant, revoke, and re-grant a role. Each call has a fresh verifier
    // challenge and exact signed scope; revoked assignment episodes are retained.
    let mut role_grant_tx = connection.begin().await.expect("begin role grant");
    bind_authority_test_identity(
        &mut role_grant_tx,
        "tenant.membership_roles.grant",
        "b1",
        "b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2",
    )
    .await;
    sqlx::query("SET LOCAL ROLE snarg_control_owner")
        .execute(&mut *role_grant_tx)
        .await
        .expect("assume authority owner for role grant");
    let (grant_allowed, grant_reason, first_assignment_id, _grant_decision, grant_epoch): (
        bool,
        String,
        Option<i64>,
        String,
        i64,
    ) = sqlx::query_as(
        "SELECT allowed, reason_code, assignment_id, decision_uuid::text, authorization_epoch
           FROM snarg_control.manage_current_membership_role_v1(
             'https://issuer.example', 'target-1', 'telemetry_observer', 'grant',
             '55555555-5555-4555-8555-555555555555'::uuid, 'role-grant-acceptance'
           )",
    )
    .fetch_one(&mut *role_grant_tx)
    .await
    .expect("grant delegated role");
    assert!(
        grant_allowed,
        "delegated role grant should allow: {grant_reason}"
    );
    assert_eq!(grant_reason, "policy_allow");
    let first_assignment_id = first_assignment_id.expect("allowed grant returns assignment ID");
    role_grant_tx.commit().await.expect("commit role grant");

    let mut role_revoke_tx = connection.begin().await.expect("begin role revoke");
    bind_authority_test_identity(
        &mut role_revoke_tx,
        "tenant.membership_roles.revoke",
        "b3",
        "b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4b4",
    )
    .await;
    sqlx::query("SET LOCAL ROLE snarg_control_owner")
        .execute(&mut *role_revoke_tx)
        .await
        .expect("assume authority owner for role revoke");
    let (revoke_allowed, revoke_reason, revoked_assignment_id, _revoke_decision, revoke_epoch): (
        bool,
        String,
        Option<i64>,
        String,
        i64,
    ) = sqlx::query_as(
        "SELECT allowed, reason_code, assignment_id, decision_uuid::text, authorization_epoch
           FROM snarg_control.manage_current_membership_role_v1(
             'https://issuer.example', 'target-1', 'telemetry_observer', 'revoke',
             '66666666-6666-4666-8666-666666666666'::uuid, 'role-revoke-acceptance'
           )",
    )
    .fetch_one(&mut *role_revoke_tx)
    .await
    .expect("revoke delegated role");
    assert!(
        revoke_allowed,
        "delegated role revoke should allow: {revoke_reason}"
    );
    assert_eq!(revoke_reason, "policy_allow");
    assert_eq!(revoked_assignment_id, Some(first_assignment_id));
    role_revoke_tx.commit().await.expect("commit role revoke");

    let mut role_regrant_tx = connection.begin().await.expect("begin role re-grant");
    bind_authority_test_identity(
        &mut role_regrant_tx,
        "tenant.membership_roles.grant",
        "b5",
        "b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6b6",
    )
    .await;
    sqlx::query("SET LOCAL ROLE snarg_control_owner")
        .execute(&mut *role_regrant_tx)
        .await
        .expect("assume authority owner for role re-grant");
    let (regrant_allowed, regrant_reason, second_assignment_id, _regrant_decision, regrant_epoch): (
        bool,
        String,
        Option<i64>,
        String,
        i64,
    ) = sqlx::query_as(
        "SELECT allowed, reason_code, assignment_id, decision_uuid::text, authorization_epoch
           FROM snarg_control.manage_current_membership_role_v1(
             'https://issuer.example', 'target-1', 'telemetry_observer', 'grant',
             '77777777-7777-4777-8777-777777777777'::uuid, 'role-regrant-acceptance'
           )",
    )
    .fetch_one(&mut *role_regrant_tx)
    .await
    .expect("re-grant delegated role");
    assert!(
        regrant_allowed,
        "role re-grant should create a new episode: {regrant_reason}"
    );
    assert_eq!(regrant_reason, "policy_allow");
    let second_assignment_id =
        second_assignment_id.expect("allowed re-grant returns assignment ID");
    assert_ne!(second_assignment_id, first_assignment_id);
    let episode_counts: (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(*) FILTER (WHERE revoked_at IS NULL)
           FROM snarg_control.membership_roles
          WHERE tenant_id='authority-test' AND membership_id=$1 AND role_id=$2",
    )
    .bind(provision_membership_id)
    .bind(target_role_id)
    .fetch_one(&mut *role_regrant_tx)
    .await
    .expect("verify retained role episodes");
    assert_eq!(episode_counts, (2, 1));
    let role_audit_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM snarg_control.authority_audit
          WHERE event_type IN ('membership_role.grant','membership_role.revoke')
            AND correlation_id IN (
              '55555555-5555-4555-8555-555555555555'::uuid,
              '66666666-6666-4666-8666-666666666666'::uuid,
              '77777777-7777-4777-8777-777777777777'::uuid
            )",
    )
    .fetch_one(&mut *role_regrant_tx)
    .await
    .expect("verify role change audit evidence");
    assert_eq!(role_audit_count, 3);
    role_regrant_tx
        .commit()
        .await
        .expect("commit role re-grant");
    assert!(grant_epoch < revoke_epoch && revoke_epoch < regrant_epoch);

    let mut epoch_tx = connection
        .begin()
        .await
        .expect("begin authority epoch verification");
    sqlx::query("SET LOCAL ROLE snarg_control_owner")
        .execute(&mut *epoch_tx)
        .await
        .expect("assume authority owner to verify persisted epoch");
    let persisted_epoch: i64 = sqlx::query_scalar(
        "SELECT authorization_epoch FROM snarg_control.tenant_authority_state
          WHERE tenant_id = 'authority-test'",
    )
    .fetch_one(&mut *epoch_tx)
    .await
    .expect("read epoch after membership provisioning");
    epoch_tx
        .commit()
        .await
        .expect("finish authority epoch verification");
    assert_eq!(persisted_epoch, regrant_epoch);

    let mut stale_version_tx = connection
        .begin()
        .await
        .expect("begin stale membership-version denial test");
    let _: Vec<u8> = sqlx::query_scalar(
        "SELECT public_key FROM snarg_identity.resolve_trusted_tenant_assertion_anchor(
             'https://issuer.example', 'key-v1', 'snarg-api'
         )",
    )
    .fetch_one(&mut *stale_version_tx)
    .await
    .expect("lock trusted anchor before stale-version challenge");
    let _: i64 = sqlx::query_scalar(
        "SELECT issued_challenge_id
           FROM snarg_identity.issue_tenant_assertion_challenge(
               decode(repeat('ee', 32), 'hex'),
               'https://issuer.example', 'snarg-api', 'telemetry.events.read'
           )",
    )
    .fetch_one(&mut *stale_version_tx)
    .await
    .expect("issue stale-version challenge");
    let stale_challenge_id: i64 = sqlx::query_scalar(
        "SELECT consumed_challenge_id
           FROM snarg_identity.consume_tenant_assertion_challenge(
               decode(repeat('ee', 32), 'hex'),
               'https://issuer.example', 'snarg-api', 'telemetry.events.read'
           )",
    )
    .fetch_one(&mut *stale_version_tx)
    .await
    .expect("consume stale-version challenge");
    let (stale_pid, stale_xid): (i32, String) =
        sqlx::query_as("SELECT pg_backend_pid(), pg_current_xact_id()::text")
            .fetch_one(&mut *stale_version_tx)
            .await
            .expect("read stale-version transaction identity");
    let (stale_anchor_id, stale_anchor_version): (i64, i64) = sqlx::query_as(
        "SELECT trust_anchor_id, record_version
           FROM snarg_identity.resolve_trusted_tenant_assertion_anchor(
               'https://issuer.example', 'key-v1', 'snarg-api'
           )",
    )
    .fetch_one(&mut *stale_version_tx)
    .await
    .expect("read trust-anchor evidence for stale-version binding");
    sqlx::query("SET LOCAL ROLE snarg_identity_owner")
        .execute(&mut *stale_version_tx)
        .await
        .expect("assume identity owner for stale-version binding");
    sqlx::query(
        "INSERT INTO snarg_identity.verified_tenant_assertion_bindings (
            backend_pid, transaction_id, consumed_challenge_id, tenant_id,
            subject_id, actor_type, issuer, audience, operation_scope,
            membership_version, trust_anchor_id, trust_anchor_record_version,
            assertion_decision_id, nonce_sha256, verified_at
         ) VALUES (
            $1, $2::xid8, $3, 'authority-test', 'actor-1', 1,
            'https://issuer.example', 'snarg-api', 'telemetry.events.read',
            '2', $4, $5, decode(repeat('fa', 16), 'hex'),
            decode(repeat('ee', 32), 'hex'), clock_timestamp()
         )",
    )
    .bind(stale_pid)
    .bind(&stale_xid)
    .bind(stale_challenge_id)
    .bind(stale_anchor_id)
    .bind(stale_anchor_version)
    .execute(&mut *stale_version_tx)
    .await
    .expect("insert stale membership-version binding");
    sqlx::query("SET LOCAL ROLE snarg_control_owner")
        .execute(&mut *stale_version_tx)
        .await
        .expect("assume control owner for stale-version authorization");
    let (stale_allowed, stale_reason, stale_decision_uuid): (bool, String, String) =
        sqlx::query_as(
            "SELECT allowed, reason_code, decision_uuid::text
               FROM snarg_control.authorize_current_operation_v1(
                   'telemetry.events', 'read',
                   '33333333-3333-4333-8333-333333333333'::uuid,
                   'authority-acceptance-stale-version'
               )",
        )
        .fetch_one(&mut *stale_version_tx)
        .await
        .expect("record stale membership-version denial");
    assert!(!stale_allowed, "stale membership version must deny");
    assert_eq!(stale_reason, "membership_version_mismatch");
    let versions_recorded: (i64, i64) = sqlx::query_as(
        "SELECT membership_version, current_membership_version
           FROM snarg_control.authorization_decisions
          WHERE decision_uuid = $1::uuid",
    )
    .bind(&stale_decision_uuid)
    .fetch_one(&mut *stale_version_tx)
    .await
    .expect("verify asserted and observed versions are both retained");
    assert_eq!(versions_recorded, (2, 1));
    stale_version_tx
        .commit()
        .await
        .expect("commit stale-version denial evidence");

    // A rollback discards issuance. A fresh transaction gets a new challenge
    // and can consume it exactly once before commit.
    let mut rolled_back_tx = connection
        .begin()
        .await
        .expect("begin rollback challenge test");
    let _: Vec<u8> = sqlx::query_scalar(
        "SELECT public_key FROM snarg_identity.resolve_trusted_tenant_assertion_anchor(
             'https://issuer.example', 'key-v1', 'snarg-api'
         )",
    )
    .fetch_one(&mut *rolled_back_tx)
    .await
    .expect("lock trust anchor before rolled-back challenge");
    let rolled_back_id: i64 = sqlx::query_scalar(
        "SELECT issued_challenge_id FROM snarg_identity.issue_tenant_assertion_challenge(
             decode(repeat('bb', 32), 'hex'),
             'https://issuer.example', 'snarg-api', 'telemetry.events.read'
         )",
    )
    .fetch_one(&mut *rolled_back_tx)
    .await
    .expect("issue challenge that will be rolled back");
    rolled_back_tx
        .rollback()
        .await
        .expect("discard issued challenge");

    let mut retry_tx = connection
        .begin()
        .await
        .expect("begin fresh challenge retry");
    let _: Vec<u8> = sqlx::query_scalar(
        "SELECT public_key FROM snarg_identity.resolve_trusted_tenant_assertion_anchor(
             'https://issuer.example', 'key-v1', 'snarg-api'
         )",
    )
    .fetch_one(&mut *retry_tx)
    .await
    .expect("lock trust anchor before retry challenge");
    let (retry_id, issued_pid, issued_xid): (i64, i32, String) = sqlx::query_as(
        "SELECT issued_challenge_id, backend_pid, transaction_id
         FROM snarg_identity.issue_tenant_assertion_challenge(
             decode(repeat('bb', 32), 'hex'),
             'https://issuer.example', 'snarg-api', 'telemetry.events.read'
         )",
    )
    .fetch_one(&mut *retry_tx)
    .await
    .expect("issue fresh retry challenge");
    let (current_pid, current_xid): (i32, String) =
        sqlx::query_as("SELECT pg_backend_pid(), pg_current_xact_id()::text")
            .fetch_one(&mut *retry_tx)
            .await
            .expect("read live PostgreSQL transaction identity");
    assert_eq!(issued_pid, current_pid, "PID must be database-derived");
    assert_eq!(issued_xid, current_xid, "xid8 must be database-derived");
    assert_ne!(
        rolled_back_id, retry_id,
        "retry must allocate a fresh challenge"
    );
    let consumed_id: i64 = sqlx::query_scalar(
        "SELECT consumed_challenge_id FROM snarg_identity.consume_tenant_assertion_challenge(
             decode(repeat('bb', 32), 'hex'),
             'https://issuer.example', 'snarg-api', 'telemetry.events.read'
         )",
    )
    .fetch_one(&mut *retry_tx)
    .await
    .expect("consume challenge in issuing transaction");
    assert_eq!(retry_id, consumed_id);
    retry_tx.commit().await.expect("commit consumed challenge");

    let mut replay_tx = connection
        .begin()
        .await
        .expect("begin committed replay test");
    let replay = sqlx::query_scalar::<_, i64>(
        "SELECT consumed_challenge_id FROM snarg_identity.consume_tenant_assertion_challenge(
             decode(repeat('bb', 32), 'hex'),
             'https://issuer.example', 'snarg-api', 'telemetry.events.read'
         )",
    )
    .fetch_optional(&mut *replay_tx)
    .await;
    assert!(replay.is_err(), "committed challenge replay must fail");
    replay_tx.rollback().await.expect("rollback replay attempt");

    let mut pending_tx = connection
        .begin()
        .await
        .expect("begin pending-commit rejection test");
    let _: Vec<u8> = sqlx::query_scalar(
        "SELECT public_key FROM snarg_identity.resolve_trusted_tenant_assertion_anchor(
             'https://issuer.example', 'key-v1', 'snarg-api'
         )",
    )
    .fetch_one(&mut *pending_tx)
    .await
    .expect("lock trust anchor before pending challenge");
    let _: i64 = sqlx::query_scalar(
        "SELECT issued_challenge_id FROM snarg_identity.issue_tenant_assertion_challenge(
             decode(repeat('cc', 32), 'hex'),
             'https://issuer.example', 'snarg-api', 'telemetry.events.read'
         )",
    )
    .fetch_one(&mut *pending_tx)
    .await
    .expect("issue challenge that must not commit pending");
    assert!(
        pending_tx.commit().await.is_err(),
        "a transaction must not commit an unconsumed challenge"
    );

    let mut overlap_tx = connection
        .begin()
        .await
        .expect("begin overlap rejection test");
    let overlap = sqlx::query(
        "INSERT INTO snarg_identity.trust_anchor_revisions
            (issuer, key_id, audience, signature_algorithm, public_key, valid_from, valid_until,
             created_by_issuer, created_by_subject)
         VALUES
            ('https://issuer.example', 'key-v1', 'snarg-api', 1, decode(repeat('22', 32), 'hex'),
             clock_timestamp(), clock_timestamp() + interval '2 hours',
             'https://operator.example', 'operator-1')",
    )
    .execute(&mut *overlap_tx)
    .await;
    assert!(
        overlap.is_err(),
        "overlapping active revision must be rejected"
    );
    overlap_tx
        .rollback()
        .await
        .expect("rollback overlap attempt");

    let immutable_update = sqlx::query(
        "UPDATE snarg_identity.trust_anchor_revisions
         SET public_key = decode(repeat('33', 32), 'hex') WHERE key_id = 'key-v1'",
    )
    .execute(&mut connection)
    .await;
    assert!(
        immutable_update.is_err(),
        "public key material must be immutable"
    );
    sqlx::query("ROLLBACK")
        .execute(&mut connection)
        .await
        .expect("clear expected immutable-update error");

    sqlx::query(
        "UPDATE snarg_identity.trust_anchor_revisions
         SET lifecycle_state = 'revoked',
             lifecycle_changed_at = clock_timestamp(),
             lifecycle_changed_by_issuer = 'https://operator.example',
             lifecycle_changed_by_subject = 'operator-1',
             lifecycle_reason_code = 'key_compromise'
         WHERE key_id = 'key-v1'",
    )
    .execute(&mut connection)
    .await
    .expect("allow attributed terminal revocation");
    let revoked_resolution = sqlx::query_scalar::<_, Vec<u8>>(
        "SELECT public_key FROM snarg_identity.resolve_trusted_tenant_assertion_anchor(
             'https://issuer.example', 'key-v1', 'snarg-api'
         )",
    )
    .fetch_optional(&mut connection)
    .await;
    assert!(
        revoked_resolution.is_err(),
        "a revoked trust anchor must no longer resolve"
    );
    let reactivation = sqlx::query(
        "UPDATE snarg_identity.trust_anchor_revisions
         SET lifecycle_state = 'active',
             lifecycle_changed_at = NULL,
             lifecycle_changed_by_issuer = NULL,
             lifecycle_changed_by_subject = NULL,
             lifecycle_reason_code = NULL
         WHERE key_id = 'key-v1'",
    )
    .execute(&mut connection)
    .await;
    assert!(
        reactivation.is_err(),
        "revoked trust anchors must not reactivate"
    );
    sqlx::query("ROLLBACK")
        .execute(&mut connection)
        .await
        .expect("clear expected reactivation error");
    sqlx::query("RESET ROLE")
        .execute(&mut connection)
        .await
        .expect("restore test administrator role");

    // The exporter is a distinct PostgreSQL login. These grants exist only
    // in this disposable acceptance database; migration 0009 grants no runtime
    // EXECUTE or direct table privileges.
    sqlx::query(&format!(
        "CREATE ROLE snarg_audit_exporter LOGIN PASSWORD '{EXPORTER_TEST_PASSWORD}' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT"
    ))
    .execute(&mut connection)
    .await
    .expect("create disposable exporter login");
    sqlx::query("GRANT USAGE ON SCHEMA snarg_control TO snarg_audit_exporter")
        .execute(&mut connection)
        .await
        .expect("grant exporter schema usage in disposable test only");
    sqlx::query(
        "GRANT EXECUTE ON FUNCTION snarg_control.claim_authority_audit_outbox_v1(text, integer, integer), snarg_control.acknowledge_authority_audit_outbox_v1(bigint[], bigint[], uuid) TO snarg_audit_exporter"
    )
    .execute(&mut connection)
    .await
    .expect("grant only exporter API execution in disposable test");

    let exporter_url = std::env::var("SNARG_PQ_MIGRATOR_TEST_DATABASE_URL")
        .expect("test database URL is configured");
    let exporter_options = PgConnectOptions::from_str(&exporter_url)
        .expect("valid exporter test URL")
        .username("snarg_audit_exporter")
        .password(EXPORTER_TEST_PASSWORD);
    let mut exporter = PgConnection::connect_with(&exporter_options)
        .await
        .expect("connect as dedicated exporter login");

    let direct_read =
        sqlx::query("SELECT event_id FROM snarg_control.authority_audit_outbox LIMIT 1")
            .fetch_optional(&mut exporter)
            .await;
    assert!(
        direct_read.is_err(),
        "exporter must not read the outbox table directly"
    );
    let direct_audit_read =
        sqlx::query("SELECT event_id FROM snarg_control.authority_audit LIMIT 1")
            .fetch_optional(&mut exporter)
            .await;
    assert!(
        direct_audit_read.is_err(),
        "exporter must not read source audit rows"
    );
    let direct_payload_update =
        sqlx::query("UPDATE snarg_control.authority_audit_outbox SET event_payload = '{}'::jsonb")
            .execute(&mut exporter)
            .await;
    assert!(
        direct_payload_update.is_err(),
        "exporter must not mutate event payloads"
    );
    let assume_owner = sqlx::query("SET ROLE snarg_control_owner")
        .execute(&mut exporter)
        .await;
    assert!(
        assume_owner.is_err(),
        "exporter must not assume the schema owner role"
    );
    let assume_function_owner = sqlx::query("SET ROLE snarg_audit_exporter_fn_owner")
        .execute(&mut exporter)
        .await;
    assert!(
        assume_function_owner.is_err(),
        "exporter must not assume the function owner role"
    );

    let first_batch: Vec<(i64, String, i64, String, i64)> = sqlx::query_as(
        "SELECT event_id, event_uuid::text, stream_sequence, lease_token::text, lease_generation
           FROM snarg_control.claim_authority_audit_outbox_v1('authority-test', 2, 30)
          ORDER BY stream_sequence",
    )
    .fetch_all(&mut exporter)
    .await
    .expect("claim first ordered exporter batch");
    assert!(
        !first_batch.is_empty(),
        "test authority events should be exportable"
    );
    assert!(
        first_batch.len() <= 2,
        "claim must honor the bounded batch size"
    );
    for pair in first_batch.windows(2) {
        assert_eq!(
            pair[1].2,
            pair[0].2 + 1,
            "claimed stream sequences must be contiguous"
        );
    }
    assert!(first_batch.iter().all(|row| row.3 == first_batch[0].3));

    let exporter_two_options = PgConnectOptions::from_str(&exporter_url)
        .expect("valid second exporter URL")
        .username("snarg_audit_exporter")
        .password(EXPORTER_TEST_PASSWORD);
    let mut exporter_two = PgConnection::connect_with(&exporter_two_options)
        .await
        .expect("connect second exporter session");
    let competing_batch: Vec<(i64,)> = sqlx::query_as(
        "SELECT event_id
           FROM snarg_control.claim_authority_audit_outbox_v1('authority-test', 2, 30)",
    )
    .fetch_all(&mut exporter_two)
    .await
    .expect("second exporter claim should fail closed without skipping the live lease");
    assert!(
        competing_batch.is_empty(),
        "concurrent exporter must not claim a live batch"
    );

    let first_ids: Vec<i64> = first_batch.iter().map(|row| row.0).collect();
    let first_generations: Vec<i64> = first_batch.iter().map(|row| row.4).collect();
    let first_token = first_batch[0].3.clone();
    if first_ids.len() > 1 {
        let mut reversed_ids = first_ids.clone();
        let mut reversed_generations = first_generations.clone();
        reversed_ids.reverse();
        reversed_generations.reverse();
        let out_of_order_ack = sqlx::query(
            "SELECT * FROM snarg_control.acknowledge_authority_audit_outbox_v1($1, $2, $3::uuid)",
        )
        .bind(&reversed_ids)
        .bind(&reversed_generations)
        .bind(&first_token)
        .fetch_one(&mut exporter)
        .await;
        assert!(
            out_of_order_ack.is_err(),
            "out-of-order batch acknowledgement must fail"
        );
    }
    let acknowledged: i32 = sqlx::query_scalar(
        "SELECT acknowledged_count
           FROM snarg_control.acknowledge_authority_audit_outbox_v1($1, $2, $3::uuid)",
    )
    .bind(&first_ids)
    .bind(&first_generations)
    .bind(&first_token)
    .fetch_one(&mut exporter)
    .await
    .expect("acknowledge exact archived batch");
    assert_eq!(acknowledged as usize, first_batch.len());

    let leased_once: Vec<(i64, String, i64, String, i64)> = sqlx::query_as(
        "SELECT event_id, event_uuid::text, stream_sequence, lease_token::text, lease_generation
           FROM snarg_control.claim_authority_audit_outbox_v1('authority-test', 1, 1)",
    )
    .fetch_all(&mut exporter)
    .await
    .expect("claim next event with short lease");
    assert_eq!(leased_once.len(), 1);
    tokio::time::sleep(std::time::Duration::from_millis(1100)).await;
    let reclaimed: Vec<(i64, String, i64, String, i64)> = sqlx::query_as(
        "SELECT event_id, event_uuid::text, stream_sequence, lease_token::text, lease_generation
           FROM snarg_control.claim_authority_audit_outbox_v1('authority-test', 1, 30)",
    )
    .fetch_all(&mut exporter_two)
    .await
    .expect("reclaim expired lease with a new fencing generation");
    assert_eq!(reclaimed.len(), 1);
    assert_eq!(reclaimed[0].0, leased_once[0].0);
    assert!(reclaimed[0].4 > leased_once[0].4);
    assert_ne!(reclaimed[0].3, leased_once[0].3);

    let stale_ack = sqlx::query(
        "SELECT * FROM snarg_control.acknowledge_authority_audit_outbox_v1($1, $2, $3::uuid)",
    )
    .bind(vec![leased_once[0].0])
    .bind(vec![leased_once[0].4])
    .bind(&leased_once[0].3)
    .fetch_one(&mut exporter)
    .await;
    assert!(
        stale_ack.is_err(),
        "stale lease token/generation must not acknowledge"
    );

    let reclaimed_ack: i32 = sqlx::query_scalar(
        "SELECT acknowledged_count
           FROM snarg_control.acknowledge_authority_audit_outbox_v1($1, $2, $3::uuid)",
    )
    .bind(vec![reclaimed[0].0])
    .bind(vec![reclaimed[0].4])
    .bind(&reclaimed[0].3)
    .fetch_one(&mut exporter_two)
    .await
    .expect("acknowledge reclaimed event with current fencing generation");
    assert_eq!(reclaimed_ack, 1);
    exporter_two
        .close()
        .await
        .expect("close second exporter connection");
    exporter.close().await.expect("close exporter connection");

    let exporter_table_privileges: (bool, bool) = sqlx::query_as(
        "SELECT has_table_privilege('snarg_audit_exporter', 'snarg_control.authority_audit_outbox', 'SELECT'),
                has_table_privilege('snarg_audit_exporter', 'snarg_control.authority_audit_outbox', 'UPDATE')"
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect exporter direct table privileges");
    assert_eq!(exporter_table_privileges, (false, false));
    let function_owner_privileges: (bool, bool, bool) = sqlx::query_as(
        "SELECT has_column_privilege('snarg_audit_exporter_fn_owner', 'snarg_control.authority_audit_outbox', 'event_payload', 'UPDATE'),
                has_column_privilege('snarg_audit_exporter_fn_owner', 'snarg_control.authority_audit_outbox', 'lease_token', 'UPDATE'),
                has_table_privilege('snarg_audit_exporter_fn_owner', 'snarg_control.authority_audit', 'SELECT')"
    )
    .fetch_one(&mut connection)
    .await
    .expect("inspect dedicated function-owner column privileges");
    assert_eq!(function_owner_privileges, (false, true, false));

    sqlx::query("SET ROLE snarg_audit_exporter_fn_owner")
        .execute(&mut connection)
        .await
        .expect("assume function owner for wrong-session-identity test");
    let wrong_identity_claim = sqlx::query(
        "SELECT * FROM snarg_control.claim_authority_audit_outbox_v1('authority-test', 1, 30)",
    )
    .fetch_all(&mut connection)
    .await;
    assert!(
        wrong_identity_claim.is_err(),
        "function owner role must not bypass authenticated session_user check"
    );
    sqlx::query("RESET ROLE")
        .execute(&mut connection)
        .await
        .expect("restore test administrator after identity denial");

    sqlx::query("DROP OWNED BY snarg_audit_exporter")
        .execute(&mut connection)
        .await
        .expect("remove disposable exporter API grants");
    sqlx::query("DROP ROLE snarg_audit_exporter")
        .execute(&mut connection)
        .await
        .expect("clean up disposable exporter login");
    sqlx::query("DROP ROLE snarg_identity_runtime")
        .execute(&mut connection)
        .await
        .expect("clean up restricted runtime role");
    sqlx::query("DROP SCHEMA snarg_control CASCADE")
        .execute(&mut connection)
        .await
        .expect("clean up production authority schema");
    sqlx::query("DROP SCHEMA snarg_provider CASCADE")
        .execute(&mut connection)
        .await
        .expect("clean up provider contract schema");
    sqlx::query("DROP SCHEMA snarg_identity CASCADE")
        .execute(&mut connection)
        .await
        .expect("clean up identity schema");
    sqlx::query(&format!("DROP SCHEMA {LEDGER_SCHEMA} CASCADE"))
        .execute(&mut connection)
        .await
        .expect("clean up migration ledger schema");
    sqlx::query(&format!("DROP ROLE {MIGRATOR_ROLE}"))
        .execute(&mut connection)
        .await
        .expect("clean up restricted migrator role");
    sqlx::query(&format!("DROP ROLE {LEDGER_OWNER}"))
        .execute(&mut connection)
        .await
        .expect("clean up migration-ledger owner role");
    sqlx::query("DROP ROLE snarg_identity_owner")
        .execute(&mut connection)
        .await
        .expect("clean up identity owner role");
    sqlx::query("DROP OWNED BY snarg_audit_exporter_fn_owner")
        .execute(&mut connection)
        .await
        .expect("remove exporter function-owner grants");
    sqlx::query("DROP ROLE snarg_audit_exporter_fn_owner")
        .execute(&mut connection)
        .await
        .expect("clean up exporter function owner role");
    sqlx::query("DROP OWNED BY snarg_control_owner")
        .execute(&mut connection)
        .await
        .expect("remove authority-owner default privileges and residual grants");
    sqlx::query("DROP ROLE snarg_control_owner")
        .execute(&mut connection)
        .await
        .expect("clean up authority owner role");
    connection.close().await.expect("close test connection");
}
