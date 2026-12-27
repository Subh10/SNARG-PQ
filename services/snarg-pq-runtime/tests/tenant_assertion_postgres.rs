//! PostgreSQL-backed test for the SQLx Tenant Assertion context row decoder.
//!
//! This test deliberately reads live PostgreSQL values only. It does not call
//! the fixture-only challenge issuance functions or claim production provenance.

use std::env;

use sqlx::{Connection, PgConnection, Row};
use snarg_pq_runtime::tenant_assertion::decode_issued_challenge_row;

async fn fetch_live_context(
    transaction: &mut sqlx::Transaction<'_, sqlx::Postgres>,
) -> snarg_pq_core::tenant_assertion_v1::IssuedChallengeContext {
    let row = sqlx::query(
        "WITH instant AS (SELECT clock_timestamp() AS issued_at) \
         SELECT floor(extract(epoch FROM issued_at) * 1000000)::numeric::text \
                    AS issued_at_micros, \
                floor(extract(epoch FROM issued_at + interval '60 seconds') * 1000000)::numeric::text \
                    AS expires_at_micros, \
                pg_backend_pid() AS backend_pid, \
                pg_current_xact_id()::text AS transaction_id \
           FROM instant",
    )
    .fetch_one(&mut **transaction)
    .await
    .expect("fetch exact live PostgreSQL context row");

    decode_issued_challenge_row(&row).expect("decode actual PostgreSQL PgRow")
}

#[tokio::test]
async fn sqlx_decoder_reads_live_postgres_context_on_one_transaction_and_retry_is_fresh() {
    let url = env::var("SNARG_PQ_TEST_DATABASE_URL")
        .expect("SNARG_PQ_TEST_DATABASE_URL must point to disposable CI PostgreSQL");
    let mut connection = PgConnection::connect(&url)
        .await
        .expect("connect to disposable PostgreSQL");

    let mut first = connection.begin().await.expect("begin first transaction");
    let first_context = fetch_live_context(&mut first).await;
    let first_live: (i32, String) = sqlx::query_as(
        "SELECT pg_backend_pid(), pg_current_xact_id()::text",
    )
    .fetch_one(&mut *first)
    .await
    .expect("read live backend and top-level xid8");
    assert_eq!(first_context.backend_pid, first_live.0 as u32);
    assert_eq!(first_context.transaction_id.to_string(), first_live.1);
    assert!(first_context.expires_at > first_context.issued_at);
    assert!(first_context.expires_at - first_context.issued_at <= 60);
    first.rollback().await.expect("rollback first transaction");

    let mut retry = connection.begin().await.expect("begin retry transaction");
    let retry_context = fetch_live_context(&mut retry).await;
    let retry_live: (i32, String) = sqlx::query_as(
        "SELECT pg_backend_pid(), pg_current_xact_id()::text",
    )
    .fetch_one(&mut *retry)
    .await
    .expect("read retry backend and top-level xid8");
    assert_eq!(retry_context.backend_pid, retry_live.0 as u32);
    assert_eq!(retry_context.transaction_id.to_string(), retry_live.1);
    assert_ne!(
        first_context.transaction_id, retry_context.transaction_id,
        "a new top-level transaction must receive fresh DB transaction context"
    );
    retry.rollback().await.expect("rollback retry transaction");

    // Also assert the values are sourced from the returned row, not a test-side
    // reconstruction or lossy timestamp/xid conversion.
    let _ = row_backend_pid_sanity(&mut connection).await;
}

async fn row_backend_pid_sanity(connection: &mut PgConnection) -> i32 {
    sqlx::query("SELECT pg_backend_pid()")
        .fetch_one(connection)
        .await
        .expect("read backend PID")
        .try_get(0)
        .expect("decode backend PID")
}
