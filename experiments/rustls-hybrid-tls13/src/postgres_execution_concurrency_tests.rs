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

    // The test database is disposable; retain append-only lease events and
    // the associated fixture rows rather than violating the audit contract.
    pool.close().await;
}


#[tokio::test]
async fn lease_renewal_is_denied_when_agent_suspension_commits_first() {
    let Some(pool) = test_pool().await else { return };
    let fixture = fixture(&pool).await;

    // Transaction A stages agent suspension and holds the agent row lock.
    let mut suspend = pool.begin().await.expect("begin agent suspension");
    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(&fixture.tenant)
        .execute(&mut *suspend)
        .await
        .expect("set suspension tenant");
    sqlx::query(
        "UPDATE aegis_authority.agents
         SET status='suspended', row_version=row_version+1,
             updated_at=clock_timestamp()
         WHERE tenant_id=$1 AND agent_id=$2 AND status='active'",
    )
    .bind(&fixture.tenant)
    .bind(&fixture.agent)
    .execute(&mut *suspend)
    .await
    .expect("stage agent suspension");

    // Renewal must wait for the active-agent FOR SHARE lock, then re-read
    // the committed status and refuse to extend the lease.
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
                         AND query LIKE '%aegis_authority.agents%'
                         AND query LIKE '%FOR SHARE%'
                     )",
                )
                .fetch_one(&pool)
                .await
                .expect("inspect PostgreSQL agent lock wait");
                if waiting {
                    break;
                }
                tokio::task::yield_now().await;
            }
        },
    )
    .await;
    assert!(observed_wait.is_ok(), "renewal did not reach the active-agent row lock");

    suspend.commit().await.expect("commit agent suspension");
    let renewed = tokio::time::timeout(std::time::Duration::from_secs(5), renew)
        .await
        .expect("renewal must finish after suspension commits")
        .expect("join renewal task")
        .expect("renewal SQL should complete");
    assert!(!renewed, "suspended agent must deny lease renewal");

    let mut verify = pool.begin().await.expect("begin persisted-state verification");
    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(&fixture.tenant)
        .execute(&mut *verify)
        .await
        .expect("set verification tenant");
    let (agent_status, execution_status, token, renewed_events): (String, String, i64, i64) =
        sqlx::query_as(
            "SELECT a.status,i.status,i.fencing_token,
                    (SELECT count(*) FROM aegis_authority.tool_execution_lease_events e
                     WHERE e.tenant_id=i.tenant_id AND e.execution_id=i.execution_id
                       AND e.event_type='renewed')
             FROM aegis_authority.agents a
             JOIN aegis_authority.tool_execution_intents i
               ON i.tenant_id=a.tenant_id AND i.agent_id=a.agent_id
             WHERE a.tenant_id=$1 AND a.agent_id=$2 AND i.execution_id=$3",
        )
        .bind(&fixture.tenant)
        .bind(&fixture.agent)
        .bind(fixture.execution)
        .fetch_one(&mut *verify)
        .await
        .expect("read persisted agent and lease state");
    verify.commit().await.expect("commit verification read");

    assert_eq!(agent_status, "suspended");
    assert_eq!(execution_status, "leased");
    assert_eq!(token, fixture.claim.fencing_token);
    assert_eq!(renewed_events, 0, "denied renewal must not append a renewed event");

    // This is a disposable CI database; preserve append-only audit evidence.
    pool.close().await;
}


#[tokio::test]
async fn reclaimed_lease_fences_out_the_previous_worker_token() {
    let Some(pool) = test_pool().await else { return };
    let fixture = fixture(&pool).await;

    // Expire the first lease, then let the production claim path reclaim it.
    let mut expire = pool.begin().await.expect("begin lease expiry");
    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(&fixture.tenant)
        .execute(&mut *expire)
        .await
        .expect("set expiry tenant");
    sqlx::query(
        "UPDATE aegis_authority.tool_execution_intents
         SET lease_expires_at=clock_timestamp()-interval '1 second',
             updated_at=clock_timestamp()
         WHERE tenant_id=$1 AND execution_id=$2 AND status='leased'",
    )
    .bind(&fixture.tenant)
    .bind(fixture.execution)
    .execute(&mut *expire)
    .await
    .expect("expire first lease");
    expire.commit().await.expect("commit lease expiry");

    let repository = PostgresExecutionRepository::new(pool.clone());
    let replacement = repository
        .claim_one(&fixture.principal, 60)
        .await
        .expect("reclaim expired lease")
        .expect("expired lease should be reclaimable");
    assert_eq!(replacement.execution_id, fixture.execution);
    assert_eq!(replacement.lease_owner, fixture.claim.lease_owner);
    assert_eq!(replacement.fencing_token, fixture.claim.fencing_token + 1);

    assert!(
        !repository
            .renew_lease(&fixture.principal, &fixture.claim, 60)
            .await
            .expect("old fencing token must be rejected"),
        "a reclaimed lease must fence out the previous token"
    );
    assert!(
        repository
            .renew_lease(&fixture.principal, &replacement, 60)
            .await
            .expect("current fencing token should renew"),
        "the current lease owner and fencing token remain valid"
    );

    let mut verify = pool.begin().await.expect("begin fencing verification");
    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(&fixture.tenant)
        .execute(&mut *verify)
        .await
        .expect("set verification tenant");
    let (status, token, acquired_events, renewed_events): (String, i64, i64, i64) =
        sqlx::query_as(
            "SELECT i.status,i.fencing_token,
                    (SELECT count(*) FROM aegis_authority.tool_execution_lease_events e
                     WHERE e.tenant_id=i.tenant_id AND e.execution_id=i.execution_id
                       AND e.event_type='acquired'),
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
        .expect("read fencing state");
    verify.commit().await.expect("commit fencing verification");

    assert_eq!(status, "leased");
    assert_eq!(token, replacement.fencing_token);
    assert_eq!(acquired_events, 2, "initial claim and reclaim must both be recorded");
    assert_eq!(renewed_events, 1, "only the current fencing token may renew");

    // Preserve append-only lease history in the disposable CI database.
    pool.close().await;
}


#[tokio::test]
async fn competing_workers_cannot_claim_the_same_execution_twice() {
    let Some(pool) = test_pool().await else { return };
    let fixture = fixture(&pool).await;
    let second_subject = format!("worker-contender-{}", Uuid::new_v4());
    let second_binding = format!("binding-contender-{}", Uuid::new_v4());
    let second_principal = VerifiedExecutionPrincipal::from_verified_context(
        fixture.tenant.clone(),
        "service".to_owned(),
        second_subject.clone(),
    )
    .expect("verified second service principal");

    // Give a second, independently authenticated worker authority over the
    // same agent/environment and therefore the same pending execution queue.
    let mut grant_binding = pool.begin().await.expect("begin second worker binding");
    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(&fixture.tenant)
        .execute(&mut *grant_binding)
        .await
        .expect("set second binding tenant");
    sqlx::query(
        "INSERT INTO aegis_authority.agent_invocation_bindings
         (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,
          not_before,expires_at,created_by)
         VALUES ($1,$2,$3,'service',$4,'test',
                 clock_timestamp()-interval '1 minute',
                 clock_timestamp()+interval '1 hour','test')",
    )
    .bind(&fixture.tenant)
    .bind(&fixture.agent)
    .bind(&second_binding)
    .bind(&second_subject)
    .execute(&mut *grant_binding)
    .await
    .expect("insert second worker invocation binding");
    grant_binding.commit().await.expect("commit second worker binding");

    // Expire the fixture's initial lease. Both workers now contend for the
    // same single execution row through the production SKIP LOCKED claim path.
    let mut expire = pool.begin().await.expect("begin competing claim expiry");
    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(&fixture.tenant)
        .execute(&mut *expire)
        .await
        .expect("set expiry tenant");
    sqlx::query(
        "UPDATE aegis_authority.tool_execution_intents
         SET lease_expires_at=clock_timestamp()-interval '1 second',
             updated_at=clock_timestamp()
         WHERE tenant_id=$1 AND execution_id=$2 AND status='leased'",
    )
    .bind(&fixture.tenant)
    .bind(fixture.execution)
    .execute(&mut *expire)
    .await
    .expect("expire initial lease");
    expire.commit().await.expect("commit initial lease expiry");

    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(3));
    let first_repo = PostgresExecutionRepository::new(pool.clone());
    let second_repo = PostgresExecutionRepository::new(pool.clone());
    let first_principal = fixture.principal.clone();
    let second_principal_for_task = second_principal.clone();
    let first_barrier = barrier.clone();
    let second_barrier = barrier.clone();
    let first = tokio::spawn(async move {
        first_barrier.wait().await;
        first_repo.claim_one(&first_principal, 60).await
    });
    let second = tokio::spawn(async move {
        second_barrier.wait().await;
        second_repo.claim_one(&second_principal_for_task, 60).await
    });
    barrier.wait().await;

    let first_result = first
        .await
        .expect("join first competing worker")
        .expect("first claim query should complete");
    let second_result = second
        .await
        .expect("join second competing worker")
        .expect("second claim query should complete");
    assert_ne!(
        first_result.is_some(),
        second_result.is_some(),
        "exactly one competing worker must claim the execution"
    );
    let winner = first_result.or(second_result).expect("one worker must win");
    assert_eq!(winner.execution_id, fixture.execution);
    assert_eq!(winner.fencing_token, fixture.claim.fencing_token + 1);
    assert!(
        winner.lease_owner == fixture.claim.lease_owner
            || winner.lease_owner == second_subject,
        "the lease owner must be one of the two authenticated contenders"
    );

    let mut verify = pool.begin().await.expect("begin competing-claim verification");
    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(&fixture.tenant)
        .execute(&mut *verify)
        .await
        .expect("set verification tenant");
    let (status, token, owner, acquired_events): (String, i64, String, i64) =
        sqlx::query_as(
            "SELECT i.status,i.fencing_token,i.lease_owner,
                    (SELECT count(*) FROM aegis_authority.tool_execution_lease_events e
                     WHERE e.tenant_id=i.tenant_id AND e.execution_id=i.execution_id
                       AND e.event_type='acquired')
             FROM aegis_authority.tool_execution_intents i
             WHERE i.tenant_id=$1 AND i.execution_id=$2",
        )
        .bind(&fixture.tenant)
        .bind(fixture.execution)
        .fetch_one(&mut *verify)
        .await
        .expect("read persisted competing-claim state");
    verify.commit().await.expect("commit competing-claim verification");

    assert_eq!(status, "leased");
    assert_eq!(token, winner.fencing_token);
    assert_eq!(owner, winner.lease_owner);
    assert_eq!(
        acquired_events, 2,
        "only the initial claim and one successful reclaim may be recorded"
    );

    // Preserve append-only lease history in the disposable CI database.
    pool.close().await;

}

#[tokio::test]
async fn claim_and_binding_revocation_obey_commit_order() {
    let Some(pool) = test_pool().await else { return };

    // If revocation commits first, a later claim must not reserve the intent.
    let revoked_first = fixture(&pool).await;
    let mut expire = pool.begin().await.expect("begin first lease expiry");
    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(&revoked_first.tenant)
        .execute(&mut *expire)
        .await
        .expect("set first expiry tenant");
    sqlx::query(
        "UPDATE aegis_authority.tool_execution_intents
         SET lease_expires_at=clock_timestamp()-interval '1 second'
         WHERE tenant_id=$1 AND execution_id=$2 AND status='leased'",
    )
    .bind(&revoked_first.tenant)
    .bind(revoked_first.execution)
    .execute(&mut *expire)
    .await
    .expect("expire first lease");
    expire.commit().await.expect("commit first expiry");

    let mut revoke = pool.begin().await.expect("begin first binding revocation");
    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(&revoked_first.tenant)
        .execute(&mut *revoke)
        .await
        .expect("set first revocation tenant");
    sqlx::query(
        "UPDATE aegis_authority.agent_invocation_bindings
         SET revoked_at=clock_timestamp()
         WHERE tenant_id=$1 AND agent_id=$2 AND binding_id=$3 AND revoked_at IS NULL",
    )
    .bind(&revoked_first.tenant)
    .bind(&revoked_first.agent)
    .bind(&revoked_first.binding)
    .execute(&mut *revoke)
    .await
    .expect("revoke first binding");
    revoke.commit().await.expect("commit first binding revocation");

    let repository = PostgresExecutionRepository::new(pool.clone());
    assert!(
        repository.claim_one(&revoked_first.principal, 60).await
            .expect("claim after committed revocation")
            .is_none(),
        "a binding revoked before claim must not authorize a new lease"
    );

    // If claim starts while revocation is uncommitted, either it serializes
    // first (and the subsequent renewal is denied) or waits for revocation
    // and returns no claim. A lease is a reservation, never dispatch authority.
    let claim_first = fixture(&pool).await;
    let mut expire = pool.begin().await.expect("begin second lease expiry");
    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(&claim_first.tenant)
        .execute(&mut *expire)
        .await
        .expect("set second expiry tenant");
    sqlx::query(
        "UPDATE aegis_authority.tool_execution_intents
         SET lease_expires_at=clock_timestamp()-interval '1 second'
         WHERE tenant_id=$1 AND execution_id=$2 AND status='leased'",
    )
    .bind(&claim_first.tenant)
    .bind(claim_first.execution)
    .execute(&mut *expire)
    .await
    .expect("expire second lease");
    expire.commit().await.expect("commit second expiry");

    let mut revoke = pool.begin().await.expect("begin concurrent binding revocation");
    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(&claim_first.tenant)
        .execute(&mut *revoke)
        .await
        .expect("set concurrent revocation tenant");
    sqlx::query(
        "UPDATE aegis_authority.agent_invocation_bindings
         SET revoked_at=clock_timestamp()
         WHERE tenant_id=$1 AND agent_id=$2 AND binding_id=$3 AND revoked_at IS NULL",
    )
    .bind(&claim_first.tenant)
    .bind(&claim_first.agent)
    .bind(&claim_first.binding)
    .execute(&mut *revoke)
    .await
    .expect("stage concurrent binding revocation");

    // claim_one is a reservation operation: its eligibility snapshot may
    // precede an uncommitted revocation. It must complete without treating the
    // lease as dispatch authority; renewal revalidates the committed binding.
    let claimed = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        PostgresExecutionRepository::new(pool.clone())
            .claim_one(&claim_first.principal, 60),
    )
    .await
    .expect("claim should complete while revocation is still uncommitted")
    .expect("claim query before revocation commit")
    .expect("claim may reserve before revocation commits");

    revoke.commit().await.expect("commit revocation after claim");
    assert!(
        !PostgresExecutionRepository::new(pool.clone())
            .renew_lease(&claim_first.principal, &claimed, 60)
            .await
            .expect("revalidate claim after binding revocation"),
        "a lease claimed before revocation must not renew after revocation commits"
    );

    pool.close().await;
}

#[tokio::test]
async fn concurrent_renewals_serialize_without_lost_updates() {
    let Some(pool) = test_pool().await else { return };
    let fixture = fixture(&pool).await;

    // Hold the intent row so both production renewal calls reach and queue on
    // the same final compare-and-swap update before either can commit.
    let mut hold = pool.begin().await.expect("begin renewal serialization lock");
    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(&fixture.tenant)
        .execute(&mut *hold)
        .await
        .expect("set renewal lock tenant");
    sqlx::query(
        "SELECT execution_id FROM aegis_authority.tool_execution_intents
         WHERE tenant_id=$1 AND execution_id=$2 FOR UPDATE",
    )
    .bind(&fixture.tenant)
    .bind(fixture.execution)
    .fetch_one(&mut *hold)
    .await
    .expect("hold execution intent row");

    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(3));
    let first_repo = PostgresExecutionRepository::new(pool.clone());
    let second_repo = PostgresExecutionRepository::new(pool.clone());
    let first_principal = fixture.principal.clone();
    let second_principal = fixture.principal.clone();
    let first_claim = fixture.claim.clone();
    let second_claim = fixture.claim.clone();
    let first_barrier = barrier.clone();
    let second_barrier = barrier.clone();
    let first = tokio::spawn(async move {
        first_barrier.wait().await;
        first_repo.renew_lease(&first_principal, &first_claim, 60).await
    });
    let second = tokio::spawn(async move {
        second_barrier.wait().await;
        second_repo.renew_lease(&second_principal, &second_claim, 60).await
    });
    barrier.wait().await;

    tokio::time::timeout(std::time::Duration::from_secs(5), async {
        loop {
            let waiting: i64 = sqlx::query_scalar(
                "SELECT count(*)::bigint FROM pg_stat_activity
                 WHERE wait_event_type='Lock'
                   AND query LIKE '%UPDATE aegis_authority.tool_execution_intents%'
                   AND query LIKE '%lease_expires_at%'",
            )
            .fetch_one(&pool)
            .await
            .expect("inspect concurrent renewal lock waits");
            if waiting >= 2 {
                break;
            }
            tokio::task::yield_now().await;
        }
    })
    .await
    .expect("both renewals must queue on the execution-intent row");

    hold.commit().await.expect("release renewal serialization lock");
    assert!(
        first.await.expect("join first renewal").expect("first renewal SQL"),
        "first renewal should succeed for the current owner and token"
    );
    assert!(
        second.await.expect("join second renewal").expect("second renewal SQL"),
        "second renewal should serialize and succeed for the same current owner and token"
    );

    let mut verify = pool.begin().await.expect("begin concurrent renewal verification");
    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(&fixture.tenant)
        .execute(&mut *verify)
        .await
        .expect("set renewal verification tenant");
    let (status, token, live, renewed_events): (String, i64, bool, i64) =
        sqlx::query_as(
            "SELECT i.status,i.fencing_token,
                    i.lease_expires_at > clock_timestamp(),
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
        .expect("read concurrent renewal state");
    verify.commit().await.expect("commit renewal verification");

    assert_eq!(status, "leased");
    assert_eq!(token, fixture.claim.fencing_token);
    assert!(live, "the serialized renewals must leave a live lease");
    assert_eq!(renewed_events, 2, "both successful renewals must be audited");

    pool.close().await;
}

#[tokio::test]
async fn revoked_grant_blocks_lease_renewal_and_expired_reclaim() {
    let Some(pool) = test_pool().await else { return };
    let fixture = fixture(&pool).await;

    let mut revoke = pool.begin().await.expect("begin tool-grant revocation");
    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(&fixture.tenant)
        .execute(&mut *revoke)
        .await
        .expect("set grant revocation tenant");
    sqlx::query(
        "UPDATE aegis_authority.tool_grants
         SET revoked_at=clock_timestamp(), grant_version=grant_version+1
         WHERE tenant_id=$1 AND agent_id=$2 AND grant_id=$3 AND revoked_at IS NULL",
    )
    .bind(&fixture.tenant)
    .bind(&fixture.agent)
    .bind(&fixture.grant)
    .execute(&mut *revoke)
    .await
    .expect("stage fixture grant revocation");

    let repository_for_renewal = PostgresExecutionRepository::new(pool.clone());
    let principal = fixture.principal.clone();
    let claim = fixture.claim.clone();
    let renew = tokio::spawn(async move {
        repository_for_renewal.renew_lease(&principal, &claim, 60).await
    });
    let observed_wait = tokio::time::timeout(
        std::time::Duration::from_secs(5),
        async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                       SELECT 1 FROM pg_stat_activity
                       WHERE wait_event_type='Lock'
                         AND query LIKE '%tool_grants%'
                         AND query LIKE '%FOR SHARE%'
                     )",
                )
                .fetch_one(&pool)
                .await
                .expect("inspect grant-revocation lock wait");
                if waiting {
                    break;
                }
                tokio::task::yield_now().await;
            }
        },
    )
    .await;
    assert!(observed_wait.is_ok(), "renewal did not wait on the exact grant row");

    revoke.commit().await.expect("commit grant revocation");
    let renewed = tokio::time::timeout(std::time::Duration::from_secs(5), renew)
        .await
        .expect("renewal must finish after grant revocation commits")
        .expect("join renewal task")
        .expect("renewal SQL after grant revocation");
    assert!(
        !renewed,
        "a revoked or version-mismatched grant must not keep a lease alive"
    );

    let repository = PostgresExecutionRepository::new(pool.clone());
    assert!(
        !repository.renew_lease(&fixture.principal, &fixture.claim, 60)
            .await.expect("renewal after grant revocation"),
        "a revoked or version-mismatched grant must not keep a lease alive"
    );

    let mut expire = pool.begin().await.expect("begin revoked-grant lease expiry");
    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(&fixture.tenant)
        .execute(&mut *expire)
        .await
        .expect("set revoked-grant expiry tenant");
    sqlx::query(
        "UPDATE aegis_authority.tool_execution_intents
         SET lease_expires_at=clock_timestamp()-interval '1 second'
         WHERE tenant_id=$1 AND execution_id=$2 AND status='leased'",
    )
    .bind(&fixture.tenant)
    .bind(fixture.execution)
    .execute(&mut *expire)
    .await
    .expect("expire revoked-grant lease");
    expire.commit().await.expect("commit revoked-grant lease expiry");

    assert!(
        repository.claim_one(&fixture.principal, 60).await
            .expect("claim after grant revocation")
            .is_none(),
        "a revoked grant must not be eligible for lease reclaim"
    );

    pool.close().await;
}
