use std::{
    str::FromStr,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

use sqlx::{Connection, PgConnection, postgres::PgConnectOptions};
use tokio::time::{sleep, timeout};

static NEXT_SCHEMA: AtomicU64 = AtomicU64::new(1);
static MIGRATOR: sqlx::migrate::Migrator = sqlx::migrate!("./tests/fixtures/migrations");
static FAILING_MIGRATOR: sqlx::migrate::Migrator =
    sqlx::migrate!("./tests/fixtures/failing_migrations");

async fn run_migrations(mut connection: PgConnection) -> Result<(), sqlx::migrate::MigrateError> {
    MIGRATOR.run(&mut connection).await
}

fn spawn_migrations(
    connection: PgConnection,
) -> tokio::task::JoinHandle<Result<(), sqlx::migrate::MigrateError>> {
    tokio::task::spawn_blocking(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("migration test runtime");
        runtime.block_on(run_migrations(connection))
    })
}

async fn connection() -> Option<PgConnection> {
    let url = std::env::var("SNARG_PQ_MIGRATOR_TEST_DATABASE_URL").ok()?;
    let options = PgConnectOptions::from_str(&url).ok()?;
    PgConnection::connect_with(&options).await.ok()
}

async fn isolated_connection() -> Option<(PgConnection, String)> {
    let mut conn = connection().await?;
    let schema = format!(
        "snarg_migrator_test_{}_{}",
        std::process::id(),
        NEXT_SCHEMA.fetch_add(1, Ordering::Relaxed)
    );
    sqlx::query(&format!("CREATE SCHEMA \"{schema}\""))
        .execute(&mut conn)
        .await
        .ok()?;
    sqlx::query(&format!("SET search_path TO \"{schema}\""))
        .execute(&mut conn)
        .await
        .ok()?;
    Some((conn, schema))
}

async fn drop_schema(mut conn: PgConnection, schema: &str) {
    let _ = sqlx::query("SET search_path TO public")
        .execute(&mut conn)
        .await;
    let _ = sqlx::query(&format!("DROP SCHEMA IF EXISTS \"{schema}\" CASCADE"))
        .execute(&mut conn)
        .await;
    let _ = conn.close().await;
}

#[tokio::test]
async fn clean_install_and_repeat_run_are_idempotent() {
    let Some((mut conn, schema)) = isolated_connection().await else {
        return;
    };

    MIGRATOR.run(&mut conn).await.expect("first migration run");
    MIGRATOR
        .run(&mut conn)
        .await
        .expect("idempotent repeat run");

    let exists: bool =
        sqlx::query_scalar("SELECT to_regclass('migrator_fixture_probe') IS NOT NULL")
            .fetch_one(&mut conn)
            .await
            .expect("probe table lookup");
    assert!(exists);

    drop_schema(conn, &schema).await;
}

#[tokio::test]
async fn sqlx_lock_wait_obeys_connection_statement_timeout() {
    let Some((first, schema)) = isolated_connection().await else {
        return;
    };
    let url = std::env::var("SNARG_PQ_MIGRATOR_TEST_DATABASE_URL").unwrap();
    let options = PgConnectOptions::from_str(&url).unwrap();
    let mut second = PgConnection::connect_with(&options).await.unwrap();
    sqlx::query(&format!("SET search_path TO \"{schema}\""))
        .execute(&mut second)
        .await
        .unwrap();
    sqlx::query("SELECT set_config('statement_timeout', '150ms', false)")
        .execute(&mut second)
        .await
        .unwrap();

    let first_run = spawn_migrations(first);

    // Observe the first migration executing its deliberate delay before testing contention.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut first_migration_observed = false;
    while tokio::time::Instant::now() < deadline {
        let active: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND datname = current_database() AND state = 'active' AND query ILIKE '%pg_sleep%')"
        )
        .fetch_one(&mut second)
        .await
        .expect("inspect same-user PostgreSQL activity");
        if active {
            first_migration_observed = true;
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert!(
        first_migration_observed,
        "first migration must reach its lock-holding delay"
    );

    let second_result = timeout(Duration::from_secs(2), MIGRATOR.run(&mut second)).await;
    assert!(
        second_result.is_ok(),
        "statement timeout should bound lock wait"
    );
    assert!(
        second_result.unwrap().is_err(),
        "second runner must time out waiting for the lock"
    );

    first_run
        .await
        .expect("first runner task")
        .expect("first migration should finish");
    drop_schema(second, &schema).await;
}

#[tokio::test]
async fn migration_ledger_checksum_mismatch_is_rejected() {
    let Some((mut conn, schema)) = isolated_connection().await else {
        return;
    };
    MIGRATOR.run(&mut conn).await.expect("initial migration");

    sqlx::query(
        "UPDATE _sqlx_migrations SET checksum = decode(repeat('00', 48), 'hex') WHERE version = 1",
    )
    .execute(&mut conn)
    .await
    .expect("corrupt checksum fixture");
    assert!(MIGRATOR.run(&mut conn).await.is_err());

    drop_schema(conn, &schema).await;
}

#[tokio::test]
async fn dirty_and_missing_migration_ledger_entries_are_rejected() {
    let Some((mut dirty_conn, dirty_schema)) = isolated_connection().await else {
        return;
    };
    MIGRATOR
        .run(&mut dirty_conn)
        .await
        .expect("initial migration");
    sqlx::query("UPDATE _sqlx_migrations SET success = false WHERE version = 1")
        .execute(&mut dirty_conn)
        .await
        .expect("mark migration dirty");
    assert!(MIGRATOR.run(&mut dirty_conn).await.is_err());
    drop_schema(dirty_conn, &dirty_schema).await;

    let Some((mut missing_conn, missing_schema)) = isolated_connection().await else {
        return;
    };
    MIGRATOR
        .run(&mut missing_conn)
        .await
        .expect("initial migration");
    sqlx::query(
        "INSERT INTO _sqlx_migrations (version, description, success, checksum, execution_time) \
         VALUES (99, 'missing source fixture', true, decode(repeat('00', 48), 'hex'), 0)",
    )
    .execute(&mut missing_conn)
    .await
    .expect("insert applied version with absent source");
    assert!(MIGRATOR.run(&mut missing_conn).await.is_err());
    drop_schema(missing_conn, &missing_schema).await;
}

#[tokio::test]
async fn failed_transactional_migration_rolls_back_ddl_and_ledger_row() {
    let Some((mut conn, schema)) = isolated_connection().await else {
        return;
    };
    assert!(FAILING_MIGRATOR.run(&mut conn).await.is_err());

    let table_exists: bool =
        sqlx::query_scalar("SELECT to_regclass('migrator_rollback_probe') IS NOT NULL")
            .fetch_one(&mut conn)
            .await
            .expect("inspect rolled-back table");
    assert!(
        !table_exists,
        "DDL before the intentional error must roll back"
    );

    let ledger_rows: i64 =
        sqlx::query_scalar("SELECT count(*) FROM _sqlx_migrations WHERE version = 1")
            .fetch_one(&mut conn)
            .await
            .expect("inspect migration ledger");
    assert_eq!(
        ledger_rows, 0,
        "failed migration must not be recorded as applied"
    );

    drop_schema(conn, &schema).await;
}

#[tokio::test]
async fn cancelling_runner_drops_connection_and_releases_session_lock() {
    let Some((first, schema)) = isolated_connection().await else {
        return;
    };
    let url = std::env::var("SNARG_PQ_MIGRATOR_TEST_DATABASE_URL").unwrap();
    let options = PgConnectOptions::from_str(&url).unwrap();
    let mut observer = PgConnection::connect_with(&options).await.unwrap();
    sqlx::query(&format!("SET search_path TO \"{schema}\""))
        .execute(&mut observer)
        .await
        .unwrap();

    let (cancel_tx, cancel_rx) = tokio::sync::oneshot::channel();
    let first_run = tokio::task::spawn_blocking(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("migration test runtime");
        runtime.block_on(async move {
            tokio::select! {
                result = run_migrations(first) => Some(result),
                _ = cancel_rx => None,
            }
        })
    });

    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    let mut first_migration_observed = false;
    while tokio::time::Instant::now() < deadline {
        let active: bool = sqlx::query_scalar(
            "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE pid <> pg_backend_pid() AND datname = current_database() AND state = 'active' AND query ILIKE '%pg_sleep%')"
        )
        .fetch_one(&mut observer)
        .await
        .expect("inspect active migration");
        if active {
            first_migration_observed = true;
            break;
        }
        sleep(Duration::from_millis(20)).await;
    }
    assert!(
        first_migration_observed,
        "runner must hold the lock before cancellation"
    );

    cancel_tx.send(()).expect("send migration cancellation");
    assert!(
        first_run
            .await
            .expect("blocking migration task")
            .is_none(),
        "cancellation must drop the in-flight migration future"
    );

    // A new session must be able to acquire the same SQLx lock and finish the migration.
    MIGRATOR
        .run(&mut observer)
        .await
        .expect("lock released after connection drop");
    drop_schema(observer, &schema).await;
}
