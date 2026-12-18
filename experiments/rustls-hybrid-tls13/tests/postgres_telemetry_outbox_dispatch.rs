use std::str::FromStr;

use chrono::Duration;
use sqlx::postgres::{PgConnectOptions, PgPoolOptions};
use sqlx::{PgPool, Row};
use uuid::Uuid;

use snarg_pq_rustls_hybrid_tls13_harness::telemetry_outbox_dispatch::{
    DeliveryFailureOutcome, TelemetryOutboxRepository,
};

async fn tenant_pool() -> PgPool {
    let url = std::env::var("DATABASE_URL")
        .expect("DATABASE_URL must point to the disposable PostgreSQL contract database");
    let options = PgConnectOptions::from_str(&url).expect("valid DATABASE_URL");
    PgPoolOptions::new()
        .max_connections(5)
        .after_connect(|connection, _| {
            Box::pin(async move {
                sqlx::query("SET SESSION AUTHORIZATION snarg_test_tenant_a")
                    .execute(connection)
                    .await?;
                Ok(())
            })
        })
        .connect_with(options)
        .await
        .expect("connect using tenant A's simulated authenticated session")
}

async fn seed_event(pool: &PgPool, producer: &str, event_id: Uuid, outbox_id: Uuid) {
    let mut tx = pool.begin().await.expect("begin seed transaction");
    sqlx::query("SET LOCAL ROLE snarg_tenant_runtime")
        .execute(&mut *tx).await.expect("assume runtime role");
    sqlx::query(
        r#"INSERT INTO aegis_authority.telemetry_events
           (tenant_id,producer_id,event_id,producer_type,environment,event_type,
            schema_version,occurred_at,severity,payload,payload_digest)
           VALUES ('tenant-a',$1,$2,'agent','test','agent.invocation.completed',
                   1,clock_timestamp(),'info','{"source":"rust-integration"}',
                   decode(repeat('ab',32),'hex'))"#
    ).bind(producer).bind(event_id).execute(&mut *tx).await.expect("insert event");
    sqlx::query(
        "INSERT INTO aegis_authority.telemetry_outbox(outbox_id,tenant_id,producer_id,event_id) VALUES ($1,'tenant-a',$2,$3)"
    ).bind(outbox_id).bind(producer).bind(event_id)
     .execute(&mut *tx).await.expect("insert outbox row");
    tx.commit().await.expect("commit seed transaction");
}

#[tokio::test]
#[ignore = "requires disposable PostgreSQL with migrations 0011 and 0012 and tenant identity fixtures"]
async fn rust_repository_enforces_concurrent_claims_fencing_retry_and_dead_letter() {
    let pool = tenant_pool().await;
    let repository = TelemetryOutboxRepository::new(pool.clone());
    let producer = format!("m23-rust-{}", Uuid::new_v4().simple());
    let event_a = Uuid::new_v4();
    let event_b = Uuid::new_v4();
    let event_c = Uuid::new_v4();
    let outbox_a = Uuid::new_v4();
    let outbox_b = Uuid::new_v4();
    let outbox_c = Uuid::new_v4();
    seed_event(&pool, &producer, event_a, outbox_a).await;
    seed_event(&pool, &producer, event_b, outbox_b).await;
    seed_event(&pool, &producer, event_c, outbox_c).await;

    // Two independent transactions must never receive the same outbox row.
    let (left, right) = tokio::join!(
        repository.claim_one("worker-left", Duration::seconds(30), 3),
        repository.claim_one("worker-right", Duration::seconds(30), 3),
    );
    let left = left.expect("left claim succeeds").expect("left receives an event");
    let right = right.expect("right claim succeeds").expect("right receives an event");
    assert_ne!(left.outbox_id, right.outbox_id, "concurrent workers duplicated a claim");
    assert_eq!(left.tenant_id, "tenant-a");

    assert!(repository.mark_published(&left).await.expect("acknowledgement query"));
    assert!(!repository.mark_published(&left).await.expect("duplicate acknowledgement query"));

    // Expire the other lease, reclaim it, and prove the stale fencing token fails.
    let mut expire = pool.begin().await.expect("begin lease expiry");
    sqlx::query("SET LOCAL ROLE snarg_tenant_runtime").execute(&mut *expire).await.unwrap();
    sqlx::query(
        "UPDATE aegis_authority.telemetry_outbox SET available_at='2000-01-01'::timestamptz, lease_expires_at=clock_timestamp()-interval '1 second' WHERE outbox_id=$1"
    ).bind(right.outbox_id).execute(&mut *expire).await.unwrap();
    expire.commit().await.unwrap();
    let reclaimed = repository.claim_one("worker-reclaimer", Duration::seconds(30), 3)
        .await.expect("reclaim query").expect("expired lease reclaimed");
    assert_eq!(reclaimed.outbox_id, right.outbox_id);
    assert!(reclaimed.fencing_token > right.fencing_token);
    assert!(!repository.mark_published(&right).await.expect("stale ack query"));
    assert!(repository.mark_published(&reclaimed).await.expect("current ack query"));

    // Exercise retry/dead-letter transitions on whichever row remains pending.
    // Concurrent claim ordering is intentionally unspecified when rows share timestamps.
    let first = repository.claim_one("worker-retry", Duration::seconds(30), 2)
        .await.expect("initial retry claim").expect("one row remains pending");
    let retry_outbox_id = first.outbox_id;
    assert_eq!(
        repository.record_failure(&first, "temporary_failure", 2).await.unwrap(),
        Some(DeliveryFailureOutcome::RetryScheduled)
    );
    tokio::time::sleep(std::time::Duration::from_secs(3)).await;
    // The disposable tenant database is shared with earlier contract fixtures,
    // so unrelated pending telemetry rows may be ahead of this retry in the
    // tenant-wide queue. Acknowledge those rows until this test's retry is
    // reclaimed; never assume a globally empty tenant queue.
    let second = loop {
        let claimed = repository.claim_one("worker-retry", Duration::seconds(30), 2)
            .await.expect("retry claim").expect("retry or fixture row becomes available");
        if claimed.outbox_id == retry_outbox_id {
            break claimed;
        }
        assert!(repository.mark_published(&claimed).await
            .expect("acknowledge unrelated fixture row"),
            "fixture row must still be owned by this worker");
    };
    assert_eq!(second.attempt, 2);
    assert_eq!(
        repository.record_failure(&second, "permanent_failure", 2).await.unwrap(),
        Some(DeliveryFailureOutcome::DeadLettered)
    );

    // A dead-lettered row is terminal and cannot be claimed again.
    let remaining = repository.claim_one("worker-final", Duration::seconds(30), 2)
        .await.expect("terminal claim query");
    assert!(remaining.is_none());
    let mut tx = pool.begin().await.unwrap();
    sqlx::query("SET LOCAL ROLE snarg_tenant_runtime").execute(&mut *tx).await.unwrap();
    let status: String = sqlx::query(
        "SELECT status FROM aegis_authority.telemetry_outbox WHERE outbox_id=$1"
    ).bind(retry_outbox_id).fetch_one(&mut *tx).await.unwrap().try_get("status").unwrap();
    assert_eq!(status, "dead_letter");
    tx.commit().await.unwrap();
    pool.close().await;
}
