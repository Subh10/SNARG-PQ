//! Deterministic PostgreSQL concurrency tests for durable execution authority.
//!
//! These tests call the production repository methods against the PostgreSQL
//! service configured by DATABASE_URL. They use two independent transactions
//! and observe PostgreSQL lock waits; they do not use timing sleeps as the
//! synchronization mechanism.

use crate::postgres_execution_repository::{
    ClaimedExecution, PostgresExecutionRepository, VerifiedExecutionPrincipal,
};
use sqlx::{PgPool, postgres::PgPoolOptions};
use uuid::Uuid;

async fn test_pool() -> Option<PgPool> {
    let url = std::env::var("DATABASE_URL").ok()?;
    Some(
        PgPoolOptions::new()
            .max_connections(8)
            .connect(&url)
            .await
            .expect("connect disposable PostgreSQL test database"),
    )
}

async fn set_tenant(pool: &PgPool, tenant: &str) {
    let mut tx = pool.begin().await.expect("begin tenant context");
    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(tenant)
        .execute(&mut *tx)
        .await
        .expect("set tenant context");
    tx.commit().await.expect("commit tenant context");
}

struct Fixture {
    tenant: String,
    agent: String,
    binding: String,
    grant: String,
    execution: Uuid,
    principal: VerifiedExecutionPrincipal,
    claim: ClaimedExecution,
}

async fn fixture(pool: &PgPool) -> Fixture {
    let suffix = Uuid::new_v4().to_string();
    let tenant = format!("lease-race-{suffix}");
    let agent = format!("agent-{suffix}");
    let binding = format!("binding-{suffix}");
    let grant = format!("grant-{suffix}");
    let execution = Uuid::new_v4();
    let subject = format!("worker-{suffix}");
    let principal = VerifiedExecutionPrincipal::from_verified_context(
        tenant.clone(),
        "service".to_owned(),
        subject.clone(),
    )
    .expect("verified service principal");

    let mut tx = pool.begin().await.expect("begin race fixture");
    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(&tenant)
        .execute(&mut *tx)
        .await
        .expect("set fixture tenant");
    sqlx::query(
        "INSERT INTO aegis_authority.agents
         (tenant_id,agent_id,display_name,purpose,owner_subject_id,agent_type,
          environment,status,model_policy_id)
         VALUES ($1,$2,'Lease race test','Concurrency fixture','test-owner',
                 'service','test','active','model-policy:test')",
    )
    .bind(&tenant)
    .bind(&agent)
    .execute(&mut *tx)
    .await
    .expect("insert fixture agent");
    sqlx::query(
        "INSERT INTO aegis_authority.agent_invocation_bindings
         (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,
          not_before,expires_at,created_by)
         VALUES ($1,$2,$3,'service',$4,'test',
                 clock_timestamp()-interval '1 minute',
                 clock_timestamp()+interval '1 hour','test')",
    )
    .bind(&tenant)
    .bind(&agent)
    .bind(&binding)
    .bind(&subject)
    .execute(&mut *tx)
    .await
    .expect("insert invocation binding");
    sqlx::query(
        "INSERT INTO aegis_authority.tool_grants
         (tenant_id,agent_id,grant_id,grant_version,tool_id,operation_id,
          schema_version,side_effect_class,resource_scope,constraints,
          not_before,expires_at,created_by)
         VALUES ($1,$2,$3,1,'inventory.read','list',1,'read',
                 '{\"ids\":[\"resource:test\"]}'::jsonb,'{}'::jsonb,
                 clock_timestamp()-interval '1 minute',
                 clock_timestamp()+interval '1 hour','test')",
    )
    .bind(&tenant)
    .bind(&agent)
    .bind(&grant)
    .execute(&mut *tx)
    .await
    .expect("insert tool grant");
    sqlx::query(
        "INSERT INTO aegis_authority.tool_execution_intents
         (tenant_id,execution_id,agent_id,grant_id,grant_version,principal_type,
          principal_subject_id,operation_id,idempotency_key,request_digest,intent,status)
         VALUES ($1,$2,$3,$4,1,'service',$5,'list',$6,$7,
                 '{\"resource\":\"resource:test\"}'::jsonb,'pending')",
    )
    .bind(&tenant)
    .bind(execution)
    .bind(&agent)
    .bind(&grant)
    .bind(&subject)
    .bind(format!("lease-race-idempotency-{suffix}"))
    .bind(vec![7u8; 32])
    .execute(&mut *tx)
    .await
    .expect("insert execution intent");
    tx.commit().await.expect("commit race fixture");

    let repository = PostgresExecutionRepository::new(pool.clone());
    let claim = repository
        .claim_one(&principal, 60)
        .await
        .expect("claim fixture intent")
        .expect("fixture intent should be claimable");

    Fixture { tenant, agent, binding, grant, execution, principal, claim }
}

async fn cleanup(pool: &PgPool, fixture: &Fixture) {
    let mut tx = pool.begin().await.expect("begin fixture cleanup");
    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(&fixture.tenant)
        .execute(&mut *tx)
        .await
        .expect("set cleanup tenant");
    sqlx::query("DELETE FROM aegis_authority.tool_execution_lease_events WHERE tenant_id=$1 AND execution_id=$2")
        .bind(&fixture.tenant).bind(fixture.execution)
        .execute(&mut *tx).await.expect("delete lease events");
    sqlx::query("DELETE FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND execution_id=$2")
        .bind(&fixture.tenant).bind(fixture.execution)
        .execute(&mut *tx).await.expect("delete execution intent");
    sqlx::query("DELETE FROM aegis_authority.tool_grants WHERE tenant_id=$1 AND agent_id=$2 AND grant_id=$3")
        .bind(&fixture.tenant).bind(&fixture.agent).bind(&fixture.grant)
        .execute(&mut *tx).await.expect("delete grant");
    sqlx::query("DELETE FROM aegis_authority.agent_invocation_bindings WHERE tenant_id=$1 AND agent_id=$2 AND binding_id=$3")
        .bind(&fixture.tenant).bind(&fixture.agent).bind(&fixture.binding)
        .execute(&mut *tx).await.expect("delete invocation binding");
    sqlx::query("DELETE FROM aegis_authority.agents WHERE tenant_id=$1 AND agent_id=$2")
        .bind(&fixture.tenant).bind(&fixture.agent)
        .execute(&mut *tx).await.expect("delete agent");
    tx.commit().await.expect("commit fixture cleanup");
}

#[tokio::test]
async fn lease_renewal_is_denied_when_binding_revocation_commits_first() {
    let Some(pool) = test_pool().await else { return };
    let fixture = fixture(&pool).await;

    // Transaction A stages revocation and holds the binding row lock.
    let mut revoke = pool.begin().await.expect("begin binding revocation");
    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(&fixture.tenant)
        .execute(&mut *revoke)
        .await
        .expect("set revocation tenant");
    sqlx::query(
        "UPDATE aegis_authority.agent_invocation_bindings
         SET revoked_at=clock_timestamp()
         WHERE tenant_id=$1 AND agent_id=$2 AND binding_id=$3 AND revoked_at IS NULL",
    )
    .bind(&fixture.tenant)
    .bind(&fixture.agent)
    .bind(&fixture.binding)
    .execute(&mut *revoke)
    .await
    .expect("stage binding revocation");

    // Transaction B calls the actual repository renewal method and must block
    // on the binding's FOR SHARE lock before rechecking revoked_at.
    let repository = PostgresExecutionRepository::new(pool.clone());
    let principal = fixture.principal.clone();
    let claim = fixture.claim.clone();
    let renew = tokio::spawn(async move {
        repository.renew_lease(&principal, &claim, 60).await
    });

    let observed_wait = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                       SELECT 1 FROM pg_stat_activity
                       WHERE wait_event_type='Lock'
                         AND query LIKE '%agent_invocation_bindings%'
                         AND query LIKE '%FOR SHARE%'
                     )",
                )
                .fetch_one(&pool)
                .await
                .expect("inspect PostgreSQL lock wait");
                if waiting {
                    break;
                }
                tokio::task::yield_now().await;
            }
        },
    )
    .await;
    assert!(observed_wait.is_ok(), "renewal did not reach the binding row lock");

    // The revocation commits before renewal can acquire its shared lock.
    revoke.commit().await.expect("commit binding revocation");
    let renewed = tokio::time::timeout(std::time::Duration::from_secs(5), renew)
        .await
        .expect("renewal must finish after revocation commits")
        .expect("join renewal task")
        .expect("renewal SQL should complete");
    assert!(!renewed, "revoked invocation binding must deny lease renewal");

    let mut verify = pool.begin().await.expect("begin persisted-state verification");
    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(&fixture.tenant)
        .execute(&mut *verify)
        .await
        .expect("set verification tenant");
    let (status, token, renewed_events): (String, i64, i64) = sqlx::query_as(
        "SELECT i.status,i.fencing_token,
                (SELECT count(*) FROM aegis_authority.tool_execution_lease_events e
                 WHERE e.tenant_id=i.tenant_id AND e.execution_id=i.execution_id
                   AND e.event_type='renewed')
         FROM aegis_authority.tool_execution_intents i
         WHERE i.tenant_id=$1 AND i.execution_id=$2",
    )
    .bind(&fixture.tenant)
    .bind(fixture.execution)
    .fetch_one(&mut *verify)
    .await
    .expect("read persisted lease state");
    verify.commit().await.expect("commit verification read");
    assert_eq!(status, "leased");
    assert_eq!(token, fixture.claim.fencing_token);
    assert_eq!(renewed_events, 0, "denied renewal must not append a renewed event");

    cleanup(&pool, &fixture).await;
    pool.close().await;
}
