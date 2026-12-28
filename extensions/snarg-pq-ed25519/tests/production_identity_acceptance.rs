//! Real PostgreSQL acceptance for the production protected Tenant Assertion API.
//!
//! The bootstrap script installs the native provider and applies migrations
//! 0001-0003 before invoking this test. Every signed assertion is generated
//! dynamically from the challenge returned by the live PostgreSQL transaction.

use std::env;

use aws_lc_rs::{
    rand::{SecureRandom, SystemRandom},
    signature::{Ed25519KeyPair, KeyPair},
};
use sha2::{Digest, Sha256};
use snarg_pq_core::tenant_assertion_v1::{DOMAIN, TenantAssertionV1};
use sqlx::{Column, Connection, PgConnection, Row};

const ISSUER: &str = "https://production-test-issuer.example";
const AUDIENCE: &str = "snarg-pq-postgresql";
const KEY_ID: &str = "provider-acceptance-key";
const TENANT: &str = "tenant-provider-acceptance";
const SUBJECT: &str = "subject-provider-acceptance";
const SCOPE: &str = "telemetry.events.read";

fn signed_payload(
    key_pair: &Ed25519KeyPair,
    nonce: [u8; 32],
    issued_at: &str,
    expires_at: &str,
    backend_pid: i32,
    transaction_id: &str,
) -> (Vec<u8>, Vec<u8>) {
    let assertion = TenantAssertionV1 {
        tenant_id: TENANT.into(),
        subject_id: SUBJECT.into(),
        actor_type: 1,
        issuer: ISSUER.into(),
        audience: AUDIENCE.into(),
        key_id: KEY_ID.into(),
        operation_scope: SCOPE.into(),
        issued_at: issued_at.parse().expect("canonical issued_at"),
        expires_at: expires_at.parse().expect("canonical expires_at"),
        backend_pid: u32::try_from(backend_pid).expect("positive PostgreSQL PID"),
        transaction_id: transaction_id.parse().expect("canonical xid8"),
        nonce,
        membership_version: 7,
        decision_id: [0x42; 16],
    };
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
    tenant: &str,
    subject: &str,
    issuer: &str,
    audience: &str,
    scope: &str,
) {
    sqlx::query("SAVEPOINT rejected_verification")
        .execute(&mut **tx)
        .await
        .expect("create verification savepoint");
    let result = sqlx::query(
        "SELECT * FROM snarg_identity.verify_and_consume_tenant_assertion_v1(             $1, $2, $3, $4, 1::smallint, $5, $6, $7)",
    )
    .bind(payload)
    .bind(signature)
    .bind(tenant)
    .bind(subject)
    .bind(issuer)
    .bind(audience)
    .bind(scope)
    .fetch_one(&mut **tx)
    .await;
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
async fn production_verifier_authenticates_dynamic_challenge_and_enforces_runtime_boundary() {
    let Ok(url) = env::var("SNARG_PQ_PRODUCTION_PROVIDER_TEST_DATABASE_URL") else {
        eprintln!("skipping provider acceptance: disposable PostgreSQL URL is not configured");
        return;
    };
    let mut connection = PgConnection::connect(&url)
        .await
        .expect("connect to operator-bootstrapped PostgreSQL");

    let rng = SystemRandom::new();
    let pkcs8 = Ed25519KeyPair::generate_pkcs8(&rng).expect("generate ephemeral Ed25519 key");
    let key_pair = Ed25519KeyPair::from_pkcs8(pkcs8.as_ref()).expect("decode generated Ed25519 key");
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

    // The test runtime receives only schema usage and the protected wrapper.
    sqlx::query("GRANT USAGE ON SCHEMA snarg_identity TO snarg_identity_runtime")
        .execute(&mut connection)
        .await
        .expect("grant runtime schema usage");
    sqlx::query(
        "GRANT EXECUTE ON FUNCTION \
         snarg_identity.verify_and_consume_tenant_assertion_v1(bytea,bytea,text,text,smallint,text,text,text) \
         TO snarg_identity_runtime",
    )
    .execute(&mut connection)
    .await
    .expect("grant runtime protected verifier only");

    let mut tx = connection.begin().await.expect("begin pinned assertion transaction");
    sqlx::query("SET LOCAL ROLE snarg_identity_owner")
        .execute(&mut *tx)
        .await
        .expect("assume identity owner to issue challenge");

    let mut nonce = [0u8; 32];
    rng.fill(&mut nonce).expect("generate challenge nonce");
    let digest = Sha256::digest(nonce).to_vec();
    let (issued_at, expires_at, backend_pid, transaction_id): (String, String, i32, String) =
        sqlx::query_as(
            "SELECT floor(extract(epoch FROM issued_at))::numeric::text, \
                    floor(extract(epoch FROM expires_at))::numeric::text, \
                    backend_pid, transaction_id \
             FROM snarg_identity.issue_tenant_assertion_challenge($1, $2, $3, $4)",
        )
        .bind(&digest)
        .bind(ISSUER)
        .bind(AUDIENCE)
        .bind(SCOPE)
        .fetch_one(&mut *tx)
        .await
        .expect("issue digest-only challenge in the open transaction");

    let live_context: (i32, String) =
        sqlx::query_as("SELECT pg_backend_pid(), pg_current_xact_id()::text")
            .fetch_one(&mut *tx)
            .await
            .expect("read live transaction identity");
    assert_eq!(backend_pid, live_context.0);
    assert_eq!(transaction_id, live_context.1);

    let (payload, signature) = signed_payload(
        &key_pair,
        nonce,
        &issued_at,
        &expires_at,
        backend_pid,
        &transaction_id,
    );

    // Change only the database role; keep the same physical connection and
    // top-level transaction from issuance through protected verification.
    sqlx::query("SET LOCAL ROLE snarg_identity_runtime")
        .execute(&mut *tx)
        .await
        .expect("assume restricted runtime role");

    let mut invalid_signature = signature.clone();
    invalid_signature[0] ^= 1;
    rejected_call(&mut tx, &payload, &invalid_signature, TENANT, SUBJECT, ISSUER, AUDIENCE, SCOPE).await;
    let mut tampered_payload = payload.clone();
    let last_byte = tampered_payload.len() - 1;
    tampered_payload[last_byte] ^= 1;
    rejected_call(&mut tx, &tampered_payload, &signature, TENANT, SUBJECT, ISSUER, AUDIENCE, SCOPE).await;
    rejected_call(&mut tx, &payload, &signature, "wrong-tenant", SUBJECT, ISSUER, AUDIENCE, SCOPE).await;
    rejected_call(&mut tx, &payload, &signature, TENANT, "wrong-subject", ISSUER, AUDIENCE, SCOPE).await;
    rejected_call(&mut tx, &payload, &signature, TENANT, SUBJECT, "https://wrong-issuer.example", AUDIENCE, SCOPE).await;
    rejected_call(&mut tx, &payload, &signature, TENANT, SUBJECT, ISSUER, "wrong-audience", SCOPE).await;
    rejected_call(&mut tx, &payload, &signature, TENANT, SUBJECT, ISSUER, AUDIENCE, "wrong.scope").await;

    let verified = sqlx::query(
        "SELECT * FROM snarg_identity.verify_and_consume_tenant_assertion_v1(             $1, $2, $3, $4, 1, $5, $6, $7)",
    )
    .bind(&payload)
    .bind(&signature)
    .bind(TENANT)
    .bind(SUBJECT)
    .bind(ISSUER)
    .bind(AUDIENCE)
    .bind(SCOPE)
    .fetch_one(&mut *tx)
    .await
    .expect("verify exact signed bytes against registered key and live challenge");

    let returned_columns: Vec<&str> = verified.columns().iter().map(|column| column.name()).collect();
    assert!(!returned_columns.contains(&"public_key"));
    assert!(!returned_columns.contains(&"nonce"));
    assert_eq!(verified.try_get::<String, _>("tenant_id").unwrap(), TENANT);
    assert_eq!(verified.try_get::<String, _>("subject_id").unwrap(), SUBJECT);
    assert_eq!(verified.try_get::<i16, _>("actor_type").unwrap(), 1);
    assert_eq!(
        verified.try_get::<String, _>("membership_version").unwrap(),
        "7"
    );
    assert_eq!(
        verified.try_get::<Vec<u8>, _>("decision_id").unwrap(),
        vec![0x42; 16]
    );
    assert_eq!(
        verified.try_get::<Vec<u8>, _>("nonce_sha256").unwrap(),
        digest
    );
    assert_eq!(
        verified.try_get::<i64, _>("consumed_challenge_id").unwrap(),
        sqlx::query_scalar::<_, i64>(
            "SELECT challenge_id FROM snarg_identity.tenant_assertion_challenges \
             WHERE nonce_sha256 = $1",
        )
        .bind(Sha256::digest(nonce).to_vec())
        .fetch_one(&mut *tx)
        .await
        .expect("read consumed challenge identifier")
    );

    // A second backend cannot race the still-locked challenge. Its bounded
    // statement timeout must fire while the first transaction retains the
    // challenge row lock; after commit, the replay path is rejected below.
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
    let concurrent_result = sqlx::query(
        "SELECT * FROM snarg_identity.verify_and_consume_tenant_assertion_v1(             $1, $2, $3, $4, 1::smallint, $5, $6, $7)",
    )
    .bind(&payload)
    .bind(&signature)
    .bind(TENANT)
    .bind(SUBJECT)
    .bind(ISSUER)
    .bind(AUDIENCE)
    .bind(SCOPE)
    .fetch_one(&mut *concurrent)
    .await;
    assert!(concurrent_result.is_err(), "concurrent replay bypassed challenge row lock");
    concurrent.rollback().await.expect("rollback timed-out concurrent replay");
    concurrent_connection.close().await.expect("close second backend");

    tx.commit().await.expect("commit verified assertion and consumed challenge");

    // The committed assertion cannot be replayed in a later transaction.
    let mut replay = connection.begin().await.expect("begin replay transaction");
    sqlx::query("SET LOCAL ROLE snarg_identity_runtime")
        .execute(&mut *replay)
        .await
        .expect("assume restricted runtime role for replay");
    let replay_result = sqlx::query(
        "SELECT * FROM snarg_identity.verify_and_consume_tenant_assertion_v1(             $1, $2, $3, $4, 1, $5, $6, $7)",
    )
    .bind(&payload)
    .bind(&signature)
    .bind(TENANT)
    .bind(SUBJECT)
    .bind(ISSUER)
    .bind(AUDIENCE)
    .bind(SCOPE)
    .fetch_one(&mut *replay)
    .await;
    assert!(replay_result.is_err(), "committed challenge replay unexpectedly succeeded");
    replay.rollback().await.expect("rollback replay attempt");

    // Runtime must not read challenge rows or invoke provider/parser/resolver
    // primitives directly; only the protected wrapper is executable.
    let mut denied = connection.begin().await.expect("begin direct-access denial checks");
    sqlx::query("SET LOCAL ROLE snarg_identity_runtime")
        .execute(&mut *denied)
        .await
        .expect("assume restricted runtime role for direct-access checks");
    for statement in [
        "SELECT * FROM snarg_identity.tenant_assertion_challenges",
        "SELECT * FROM snarg_identity.issue_tenant_assertion_challenge(decode(repeat('00',32),'hex'), 'https://production-test-issuer.example', 'snarg-pq-postgresql', 'telemetry.events.read')",
        "SELECT * FROM snarg_identity.consume_tenant_assertion_challenge(decode(repeat('00',32),'hex'), 'https://production-test-issuer.example', 'snarg-pq-postgresql', 'telemetry.events.read')",
        "SELECT * FROM snarg_identity.resolve_trusted_tenant_assertion_anchor(\
             'https://production-test-issuer.example', 'provider-acceptance-key', 'snarg-pq-postgresql')",
        "SELECT snarg_provider.snarg_pq_verify_tenant_assertion_v1(\
             decode('00','hex'), decode('00','hex'), decode('00','hex'))",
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
    // discard both challenge issuance and consumption. The old signed
    // assertion must then fail in a fresh transaction.
    let mut rollback_tx = connection.begin().await.expect("begin rollback acceptance transaction");
    sqlx::query("SET LOCAL ROLE snarg_identity_owner")
        .execute(&mut *rollback_tx)
        .await
        .expect("assume identity owner to issue rollback challenge");
    let mut rollback_nonce = [0u8; 32];
    rng.fill(&mut rollback_nonce).expect("generate rollback challenge nonce");
    let rollback_digest = Sha256::digest(rollback_nonce).to_vec();
    let (rollback_issued, rollback_expires, rollback_pid, rollback_xid): (String, String, i32, String) =
        sqlx::query_as(
            "SELECT floor(extract(epoch FROM issued_at))::numeric::text, \
                    floor(extract(epoch FROM expires_at))::numeric::text, \
                    backend_pid, transaction_id \
             FROM snarg_identity.issue_tenant_assertion_challenge($1, $2, $3, $4)",
        )
        .bind(&rollback_digest)
        .bind(ISSUER)
        .bind(AUDIENCE)
        .bind(SCOPE)
        .fetch_one(&mut *rollback_tx)
        .await
        .expect("issue rollback challenge");
    let (rollback_payload, rollback_signature) = signed_payload(
        &key_pair,
        rollback_nonce,
        &rollback_issued,
        &rollback_expires,
        rollback_pid,
        &rollback_xid,
    );
    sqlx::query("SET LOCAL ROLE snarg_identity_runtime")
        .execute(&mut *rollback_tx)
        .await
        .expect("assume runtime for rollback verification");
    sqlx::query(
        "SELECT * FROM snarg_identity.verify_and_consume_tenant_assertion_v1(             $1, $2, $3, $4, 1, $5, $6, $7)",
    )
    .bind(&rollback_payload)
    .bind(&rollback_signature)
    .bind(TENANT)
    .bind(SUBJECT)
    .bind(ISSUER)
    .bind(AUDIENCE)
    .bind(SCOPE)
    .fetch_one(&mut *rollback_tx)
    .await
    .expect("verify rollback challenge before rolling transaction back");
    rollback_tx.rollback().await.expect("rollback verified challenge transaction");

    let mut old_assertion = connection.begin().await.expect("begin old-assertion retry");
    sqlx::query("SET LOCAL ROLE snarg_identity_runtime")
        .execute(&mut *old_assertion)
        .await
        .expect("assume runtime for rolled-back assertion retry");
    let old_result = sqlx::query(
        "SELECT * FROM snarg_identity.verify_and_consume_tenant_assertion_v1(             $1, $2, $3, $4, 1, $5, $6, $7)",
    )
    .bind(&rollback_payload)
    .bind(&rollback_signature)
    .bind(TENANT)
    .bind(SUBJECT)
    .bind(ISSUER)
    .bind(AUDIENCE)
    .bind(SCOPE)
    .fetch_one(&mut *old_assertion)
    .await;
    assert!(old_result.is_err(), "rolled-back assertion unexpectedly survived");
    old_assertion.rollback().await.expect("rollback old-assertion retry");

    connection.close().await.expect("close acceptance connection");
}
