//! Real PostgreSQL acceptance for the production Tenant Assertion runtime API.
//!
//! The bootstrap script installs the native provider and applies migrations
//! 0001-0004 before invoking this test. Every assertion is signed dynamically
//! from the challenge returned by the live PostgreSQL transaction.

use std::env;

use aws_lc_rs::{
    rand::SystemRandom,
    signature::{Ed25519KeyPair, KeyPair},
};
use sha2::{Digest, Sha256};
use snarg_pq_core::tenant_assertion_v1::{DOMAIN, TenantAssertionV1};
use snarg_pq_runtime::tenant_assertion::{
    ExpectedTenantAssertion, IssuedTenantAssertionChallenge,
    issue_tenant_assertion_challenge, verify_and_consume_tenant_assertion_v1,
};
use sqlx::{Connection, PgConnection};

const ISSUER: &str = "https://production-test-issuer.example";
const AUDIENCE: &str = "snarg-pq-postgresql";
const KEY_ID: &str = "provider-acceptance-key";
const TENANT: &str = "tenant-provider-acceptance";
const SUBJECT: &str = "subject-provider-acceptance";
const SCOPE: &str = "telemetry.events.read";

fn signed_payload(
    key_pair: &Ed25519KeyPair,
    challenge: &IssuedTenantAssertionChallenge,
) -> (Vec<u8>, Vec<u8>) {
    let assertion = TenantAssertionV1 {
        tenant_id: TENANT.into(),
        subject_id: SUBJECT.into(),
        actor_type: 1,
        issuer: ISSUER.into(),
        audience: AUDIENCE.into(),
        key_id: KEY_ID.into(),
        operation_scope: SCOPE.into(),
        issued_at: 1,
        expires_at: 2,
        backend_pid: 1,
        transaction_id: 1,
        nonce: [0; 32],
        membership_version: 7,
        decision_id: [0x42; 16],
    };
    let mut assertion = assertion;
    challenge
        .bind_assertion(&mut assertion)
        .expect("bind DB-issued nonce and transaction context");
    let payload = assertion.encode().expect("encode valid Tenant Assertion v1");
    let mut message = Vec::with_capacity(DOMAIN.len() + payload.len());
    message.extend_from_slice(DOMAIN);
    message.extend_from_slice(&payload);
    (payload, key_pair.sign(&message).as_ref().to_vec())
}

async fn rejected_call(
    tx: &mut sqlx::Transaction<'_, sqlx::Postgres>,
    payload: &[u8],
    signature: &[u8],
    expected: &ExpectedTenantAssertion<'_>,
) {
    sqlx::query("SAVEPOINT rejected_verification")
        .execute(&mut **tx)
        .await
        .expect("create verification savepoint");
    let result = verify_and_consume_tenant_assertion_v1(tx, payload, signature, expected).await;
    assert!(result.is_err(), "invalid assertion unexpectedly verified");
    sqlx::query("ROLLBACK TO SAVEPOINT rejected_verification")
        .execute(&mut **tx)
        .await
        .expect("restore transaction after expected verification denial");
    sqlx::query("RELEASE SAVEPOINT rejected_verification")
        .execute(&mut **tx)
        .await
        .expect("release verification savepoint");
}

#[tokio::test]
async fn production_runtime_api_authenticates_dynamic_challenges_and_enforces_database_boundary() {
    let Ok(url) = env::var("SNARG_PQ_PRODUCTION_PROVIDER_TEST_DATABASE_URL") else {
        eprintln!("skipping provider acceptance: disposable PostgreSQL URL is not configured");
        return;
    };
    let mut connection = PgConnection::connect(&url)
        .await
        .expect("connect to operator-bootstrapped PostgreSQL");

    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate ephemeral Ed25519 key");
    let key_pair =
        Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("decode generated Ed25519 key");
    let public_key = key_pair.public_key().as_ref().to_vec();

    // Enroll a unique, short-lived test anchor through its owner role.
    let mut enrollment = connection.begin().await.expect("begin test anchor enrollment");
    sqlx::query("SET LOCAL ROLE snarg_identity_owner")
        .execute(&mut *enrollment)
        .await
        .expect("assume identity owner for test enrollment");
    sqlx::query(
        "INSERT INTO snarg_identity.trust_anchor_scopes (issuer, key_id, audience) \
         VALUES ($1, $2, $3)",
    )
    .bind(ISSUER)
    .bind(KEY_ID)
    .bind(AUDIENCE)
    .execute(&mut *enrollment)
    .await
    .expect("register exact trust-anchor scope");
    sqlx::query(
        "INSERT INTO snarg_identity.trust_anchor_revisions \
         (issuer, key_id, audience, signature_algorithm, public_key, valid_from, valid_until, \
          created_by_issuer, created_by_subject) \
         VALUES ($1, $2, $3, 1, $4, clock_timestamp() - interval '1 minute', \
                 clock_timestamp() + interval '10 minutes', $5, $6)",
    )
    .bind(ISSUER)
    .bind(KEY_ID)
    .bind(AUDIENCE)
    .bind(&public_key)
    .bind("https://operator.example")
    .bind("provider-acceptance-test")
    .execute(&mut *enrollment)
    .await
    .expect("register generated public key");
    enrollment.commit().await.expect("commit test anchor enrollment");

    // These grants exist only in this disposable acceptance database. The
    // candidate production migrations intentionally grant no runtime rights.
    sqlx::query("GRANT USAGE ON SCHEMA snarg_identity TO snarg_identity_runtime")
        .execute(&mut connection)
        .await
        .expect("grant runtime schema usage");
    sqlx::query(
        "GRANT EXECUTE ON FUNCTION \
         snarg_identity.issue_tenant_assertion_challenge(bytea,text,text,text), \
         snarg_identity.verify_and_bind_tenant_assertion_v1(bytea,bytea,text,text,smallint,text,text,text) \
         TO snarg_identity_runtime",
    )
    .execute(&mut connection)
    .await
    .expect("grant test runtime only the challenge issue and protected verify APIs");

    let expected = ExpectedTenantAssertion {
        tenant_id: TENANT,
        subject_id: SUBJECT,
        actor_type: 1,
        issuer: ISSUER,
        audience: AUDIENCE,
        operation_scope: SCOPE,
    };

    // Issue, sign, and verify on one explicit transaction and one pinned
    // backend. The runtime adapter never reacquires a pool connection.
    let mut tx = connection.begin().await.expect("begin pinned assertion transaction");
    sqlx::query("SET LOCAL ROLE snarg_identity_runtime")
        .execute(&mut *tx)
        .await
        .expect("assume restricted runtime role");
    let challenge = issue_tenant_assertion_challenge(&mut tx, &expected)
        .await
        .expect("runtime API issues digest-only challenge in current transaction");
    let context = challenge.context();
    let live_context: (i32, String) =
        sqlx::query_as("SELECT pg_backend_pid(), pg_current_xact_id()::text")
            .fetch_one(&mut *tx)
            .await
            .expect("read live transaction identity");
    assert_eq!(context.backend_pid as i32, live_context.0);
    assert_eq!(context.transaction_id.to_string(), live_context.1);

    let digest = Sha256::digest(challenge.nonce_bytes()).to_vec();
    let (payload, signature) = signed_payload(&key_pair, &challenge);

    let mut invalid_signature = signature.clone();
    invalid_signature[0] ^= 1;
    rejected_call(&mut tx, &payload, &invalid_signature, &expected).await;

    let mut tampered_payload = payload.clone();
    let last_byte = tampered_payload.len() - 1;
    tampered_payload[last_byte] ^= 1;
    rejected_call(&mut tx, &tampered_payload, &signature, &expected).await;

    let wrong_tenant = ExpectedTenantAssertion {
        tenant_id: "wrong-tenant",
        ..expected
    };
    rejected_call(&mut tx, &payload, &signature, &wrong_tenant).await;
    let wrong_subject = ExpectedTenantAssertion {
        subject_id: "wrong-subject",
        ..expected
    };
    rejected_call(&mut tx, &payload, &signature, &wrong_subject).await;
    let wrong_issuer = ExpectedTenantAssertion {
        issuer: "https://wrong-issuer.example",
        ..expected
    };
    rejected_call(&mut tx, &payload, &signature, &wrong_issuer).await;
    let wrong_audience = ExpectedTenantAssertion {
        audience: "wrong-audience",
        ..expected
    };
    rejected_call(&mut tx, &payload, &signature, &wrong_audience).await;
    let wrong_scope = ExpectedTenantAssertion {
        operation_scope: "wrong.scope",
        ..expected
    };
    rejected_call(&mut tx, &payload, &signature, &wrong_scope).await;

    let verified = verify_and_consume_tenant_assertion_v1(
        &mut tx,
        &payload,
        &signature,
        &expected,
    )
    .await
    .expect("runtime API verifies exact bytes and consumes the live challenge");
    assert!(verified.consumed_challenge_id > 0);
    assert!(verified.trust_anchor_id > 0);
    assert!(verified.trust_anchor_record_version > 0);
    assert_eq!(verified.tenant_id, TENANT);
    assert_eq!(verified.subject_id, SUBJECT);
    assert_eq!(verified.actor_type, 1);
    assert_eq!(verified.membership_version, 7);
    assert_eq!(verified.decision_id, vec![0x42; 16]);
    assert_eq!(verified.nonce_sha256, digest);
    assert!(!verified.verified_at.is_empty());
    // VerifiedTenantAssertion deliberately has no public-key or raw-nonce field.

    let runtime_can_read_binding: bool = sqlx::query_scalar(
        "SELECT has_table_privilege(
             current_user,
             'snarg_identity.verified_tenant_assertion_bindings',
             'SELECT'
         )",
    )
    .fetch_one(&mut *tx)
    .await
    .expect("inspect runtime binding-table privilege");
    assert!(
        !runtime_can_read_binding,
        "runtime must not directly read verifier-owned identity bindings"
    );

    sqlx::query("SET LOCAL ROLE snarg_control_owner")
        .execute(&mut *tx)
        .await
        .expect("assume authority owner to inspect transaction binding");
    let binding: (String, String, i16, String, String) = sqlx::query_as(
        "SELECT tenant_id, subject_id, actor_type, issuer, operation_scope
         FROM snarg_identity.verified_tenant_assertion_bindings
         WHERE backend_pid = pg_backend_pid()
           AND transaction_id = pg_current_xact_id()",
    )
    .fetch_one(&mut *tx)
    .await
    .expect("authority owner reads binding only in the verifying transaction");
    assert_eq!(binding.0, TENANT);
    assert_eq!(binding.1, SUBJECT);
    assert_eq!(binding.2, 1);
    assert_eq!(binding.3, ISSUER);
    assert_eq!(binding.4, SCOPE);
    sqlx::query("SET LOCAL ROLE snarg_identity_runtime")
        .execute(&mut *tx)
        .await
        .expect("restore restricted application runtime role");

    // A second backend cannot race the still-locked challenge. Its bounded
    // statement timeout must fire while the first transaction retains the
    // challenge row lock; after commit, replay is rejected below.
    let mut concurrent_connection = PgConnection::connect(&url)
        .await
        .expect("open second backend for concurrent replay test");
    let mut concurrent = concurrent_connection
        .begin()
        .await
        .expect("begin concurrent replay transaction");
    sqlx::query("SET LOCAL ROLE snarg_identity_runtime")
        .execute(&mut *concurrent)
        .await
        .expect("assume runtime on second backend");
    sqlx::query("SET LOCAL statement_timeout = '300ms'")
        .execute(&mut *concurrent)
        .await
        .expect("bound concurrent challenge lock wait");
    let concurrent_result = verify_and_consume_tenant_assertion_v1(
        &mut concurrent,
        &payload,
        &signature,
        &expected,
    )
    .await;
    assert!(concurrent_result.is_err(), "concurrent replay bypassed challenge row lock");
    concurrent.rollback().await.expect("rollback timed-out concurrent replay");
    concurrent_connection.close().await.expect("close second backend");

    tx.commit().await.expect("commit verified assertion and consumed challenge");

    // Deferred cleanup removes the ephemeral identity binding at commit.
    let mut cleanup_check = connection
        .begin()
        .await
        .expect("begin post-commit binding cleanup check");
    sqlx::query("SET LOCAL ROLE snarg_control_owner")
        .execute(&mut *cleanup_check)
        .await
        .expect("assume authority owner for binding cleanup check");
    let stale_binding_exists: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1
             FROM snarg_identity.verified_tenant_assertion_bindings
             WHERE backend_pid = $1 AND transaction_id = $2::xid8
         )",
    )
    .bind(live_context.0)
    .bind(&live_context.1)
    .fetch_one(&mut *cleanup_check)
    .await
    .expect("inspect committed transaction binding cleanup");
    assert!(
        !stale_binding_exists,
        "verified identity binding must not survive its top-level transaction"
    );
    cleanup_check
        .commit()
        .await
        .expect("commit binding cleanup inspection");

    // A committed assertion cannot be replayed in a later transaction.
    let mut replay = connection.begin().await.expect("begin replay transaction");
    sqlx::query("SET LOCAL ROLE snarg_identity_runtime")
        .execute(&mut *replay)
        .await
        .expect("assume runtime role for replay");
    let replay_result = verify_and_consume_tenant_assertion_v1(
        &mut replay,
        &payload,
        &signature,
        &expected,
    )
    .await;
    assert!(replay_result.is_err(), "committed challenge replay unexpectedly succeeded");
    replay.rollback().await.expect("rollback replay attempt");

    // Runtime may issue through the dedicated issue API, but it cannot read
    // challenge rows, consume challenges directly, resolve keys, or call raw
    // provider/parser functions.
    let mut denied = connection.begin().await.expect("begin direct-access denial checks");
    sqlx::query("SET LOCAL ROLE snarg_identity_runtime")
        .execute(&mut *denied)
        .await
        .expect("assume runtime for direct-access checks");
    for statement in [
        "SELECT * FROM snarg_identity.tenant_assertion_challenges",
        "SELECT * FROM snarg_identity.consume_tenant_assertion_challenge(decode(repeat('00',32),'hex'), 'https://production-test-issuer.example', 'snarg-pq-postgresql', 'telemetry.events.read')",
        "SELECT * FROM snarg_identity.resolve_trusted_tenant_assertion_anchor('https://production-test-issuer.example', 'provider-acceptance-key', 'snarg-pq-postgresql')",
        "SELECT snarg_provider.snarg_pq_verify_tenant_assertion_v1(decode('00','hex'), decode('00','hex'), decode('00','hex'))",
        "SELECT snarg_provider.snarg_pq_tenant_assertion_v1_claims(decode('00','hex'))",
    ] {
        sqlx::query("SAVEPOINT direct_access_denial")
            .execute(&mut *denied)
            .await
            .expect("create direct-access denial savepoint");
        assert!(
            sqlx::query(statement).fetch_optional(&mut *denied).await.is_err(),
            "runtime unexpectedly executed direct identity/provider access: {statement}"
        );
        sqlx::query("ROLLBACK TO SAVEPOINT direct_access_denial")
            .execute(&mut *denied)
            .await
            .expect("restore transaction after denied direct access");
        sqlx::query("RELEASE SAVEPOINT direct_access_denial")
            .execute(&mut *denied)
            .await
            .expect("release direct-access denial savepoint");
    }
    denied.rollback().await.expect("rollback direct-access checks");

    // A successful verification followed by transaction rollback must
    // discard both challenge issuance and consumption. Old signed material
    // must fail in a fresh transaction.
    let mut rollback_tx = connection
        .begin()
        .await
        .expect("begin rollback acceptance transaction");
    sqlx::query("SET LOCAL ROLE snarg_identity_runtime")
        .execute(&mut *rollback_tx)
        .await
        .expect("assume runtime for rollback challenge");
    let rollback_challenge = issue_tenant_assertion_challenge(&mut rollback_tx, &expected)
        .await
        .expect("issue rollback challenge through runtime API");
    let rollback_context = rollback_challenge.context();
    let (rollback_payload, rollback_signature) =
        signed_payload(&key_pair, &rollback_challenge);
    verify_and_consume_tenant_assertion_v1(
        &mut rollback_tx,
        &rollback_payload,
        &rollback_signature,
        &expected,
    )
    .await
    .expect("verify rollback challenge before rolling transaction back");
    rollback_tx.rollback().await.expect("rollback verified challenge transaction");

    let mut old_assertion = connection
        .begin()
        .await
        .expect("begin old-assertion retry");
    sqlx::query("SET LOCAL ROLE snarg_identity_runtime")
        .execute(&mut *old_assertion)
        .await
        .expect("assume runtime for rolled-back assertion retry");
    let old_result = verify_and_consume_tenant_assertion_v1(
        &mut old_assertion,
        &rollback_payload,
        &rollback_signature,
        &expected,
    )
    .await;
    assert!(old_result.is_err(), "rolled-back assertion unexpectedly survived");
    old_assertion.rollback().await.expect("rollback old-assertion retry");

    connection.close().await.expect("close acceptance connection");
}
