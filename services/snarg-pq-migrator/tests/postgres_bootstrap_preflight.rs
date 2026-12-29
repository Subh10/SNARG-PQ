use std::str::FromStr;

use sqlx::{Connection, PgConnection, postgres::PgConnectOptions};

use snarg_pq_migrator::preflight::verify_bootstrap_roles;

const OWNER: &str = "snarg_control_owner";
const IDENTITY_OWNER: &str = "snarg_identity_owner";
const AUDIT_EXPORTER_FN_OWNER: &str = "snarg_audit_exporter_fn_owner";
const LEDGER_OWNER: &str = "snarg_migration_ledger_owner";
const MIGRATOR: &str = "snarg_control_migrator";
const EXTRA_ROLE: &str = "snarg_preflight_unexpected_role";
const RUNTIMES: &[&str] = &[
    "snarg_api_runtime",
    "snarg_broker_runtime",
    "snarg_worker_runtime",
    "snarg_provisioning_runtime",
];

async fn admin_connection() -> Option<PgConnection> {
    let url = std::env::var("SNARG_PQ_MIGRATOR_TEST_DATABASE_URL").ok()?;
    let options = PgConnectOptions::from_str(&url).ok()?;
    Some(
        PgConnection::connect_with(&options)
            .await
            .expect("connect to configured PostgreSQL bootstrap test database"),
    )
}

async fn cleanup(admin: &mut PgConnection) {
    for role in RUNTIMES.iter().copied().chain([
        EXTRA_ROLE,
        MIGRATOR,
        OWNER,
        IDENTITY_OWNER,
        AUDIT_EXPORTER_FN_OWNER,
        LEDGER_OWNER,
    ]) {
        // PostgreSQL DROP ROLE has no CASCADE option. Remove grants and
        // ownership dependencies first, then drop the role itself.
        let _ = sqlx::query(&format!("DROP OWNED BY {role}"))
            .execute(&mut *admin)
            .await;
        let _ = sqlx::query(&format!("DROP ROLE IF EXISTS {role}"))
            .execute(&mut *admin)
            .await;
    }
}

#[tokio::test]
async fn bootstrap_preflight_accepts_least_privilege_roles_and_rejects_unsafe_memberships() {
    let Some(mut admin) = admin_connection().await else {
        return;
    };
    cleanup(&mut admin).await;

    for role in [OWNER, IDENTITY_OWNER, AUDIT_EXPORTER_FN_OWNER, LEDGER_OWNER]
        .into_iter()
        .chain(RUNTIMES.iter().copied())
    {
        sqlx::query(&format!(
            "CREATE ROLE {role} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT"
        ))
        .execute(&mut admin)
        .await
        .expect("create non-login capability role");
    }
    sqlx::query(&format!(
        "CREATE ROLE {MIGRATOR} LOGIN PASSWORD 'snarg_preflight_test_only' NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT"
    ))
    .execute(&mut admin)
    .await
    .expect("create non-superuser deployment migrator");
    for owner_role in [OWNER, IDENTITY_OWNER, AUDIT_EXPORTER_FN_OWNER] {
        sqlx::query(&format!(
            "GRANT {owner_role} TO {MIGRATOR} WITH INHERIT FALSE, SET TRUE"
        ))
        .execute(&mut admin)
        .await
        .expect("grant non-inheriting owner SET capability");
    }

    verify_bootstrap_roles(&mut admin)
        .await
        .expect("valid bootstrap role contract should pass");

    sqlx::query(&format!("GRANT {OWNER} TO {}", RUNTIMES[0]))
        .execute(&mut admin)
        .await
        .expect("introduce deliberately unsafe runtime membership");
    assert!(
        verify_bootstrap_roles(&mut admin).await.is_err(),
        "preflight must reject runtime membership in the authority owner role"
    );
    sqlx::query(&format!("REVOKE {OWNER} FROM {}", RUNTIMES[0]))
        .execute(&mut admin)
        .await
        .expect("remove deliberately unsafe runtime membership");

    sqlx::query(&format!("GRANT {IDENTITY_OWNER} TO {}", RUNTIMES[0]))
        .execute(&mut admin)
        .await
        .expect("introduce unsafe runtime membership in identity owner");
    assert!(
        verify_bootstrap_roles(&mut admin).await.is_err(),
        "preflight must reject runtime membership in the identity owner role"
    );
    sqlx::query(&format!("REVOKE {IDENTITY_OWNER} FROM {}", RUNTIMES[0]))
        .execute(&mut admin)
        .await
        .expect("remove unsafe identity-owner runtime membership");

    sqlx::query(&format!(
        "GRANT {AUDIT_EXPORTER_FN_OWNER} TO {}",
        RUNTIMES[0]
    ))
    .execute(&mut admin)
    .await
    .expect("introduce unsafe exporter function-owner runtime membership");
    assert!(
        verify_bootstrap_roles(&mut admin).await.is_err(),
        "preflight must reject runtime membership in the exporter function owner"
    );
    sqlx::query(&format!(
        "REVOKE {AUDIT_EXPORTER_FN_OWNER} FROM {}",
        RUNTIMES[0]
    ))
    .execute(&mut admin)
    .await
    .expect("remove unsafe exporter function-owner runtime membership");

    sqlx::query(&format!(
        "GRANT {LEDGER_OWNER} TO {MIGRATOR} WITH INHERIT FALSE, SET TRUE"
    ))
    .execute(&mut admin)
    .await
    .expect("introduce deliberately unsafe ledger-owner membership");
    assert!(
        verify_bootstrap_roles(&mut admin).await.is_err(),
        "preflight must reject migrator membership in ledger-owner role"
    );
    sqlx::query(&format!("REVOKE {LEDGER_OWNER} FROM {MIGRATOR}"))
        .execute(&mut admin)
        .await
        .expect("remove deliberately unsafe ledger-owner membership");

    sqlx::query(&format!(
        "GRANT {IDENTITY_OWNER} TO {MIGRATOR} WITH INHERIT TRUE, SET TRUE"
    ))
    .execute(&mut admin)
    .await
    .expect("make identity-owner membership inheritable");
    assert!(
        verify_bootstrap_roles(&mut admin).await.is_err(),
        "preflight must reject inheritable identity-owner membership"
    );
    sqlx::query(&format!(
        "GRANT {IDENTITY_OWNER} TO {MIGRATOR} WITH INHERIT FALSE, SET TRUE"
    ))
    .execute(&mut admin)
    .await
    .expect("restore non-inheriting identity-owner membership");

    sqlx::query(&format!(
        "GRANT {OWNER} TO {MIGRATOR} WITH INHERIT TRUE, SET TRUE"
    ))
    .execute(&mut admin)
    .await
    .expect("make owner membership inheritable");
    assert!(
        verify_bootstrap_roles(&mut admin).await.is_err(),
        "preflight must reject inheritable owner membership"
    );
    sqlx::query(&format!(
        "GRANT {OWNER} TO {MIGRATOR} WITH INHERIT FALSE, SET TRUE"
    ))
    .execute(&mut admin)
    .await
    .expect("restore non-inheriting owner membership");

    sqlx::query(&format!(
        "CREATE ROLE {EXTRA_ROLE} NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT"
    ))
    .execute(&mut admin)
    .await
    .expect("create unexpected capability role");
    sqlx::query(&format!("GRANT {EXTRA_ROLE} TO {MIGRATOR}"))
        .execute(&mut admin)
        .await
        .expect("introduce unexpected migrator membership");
    assert!(
        verify_bootstrap_roles(&mut admin).await.is_err(),
        "preflight must reject any unapproved migrator membership"
    );
    sqlx::query(&format!("REVOKE {EXTRA_ROLE} FROM {MIGRATOR}"))
        .execute(&mut admin)
        .await
        .expect("remove unexpected migrator membership");

    sqlx::query(&format!("GRANT {EXTRA_ROLE} TO {}", RUNTIMES[1]))
        .execute(&mut admin)
        .await
        .expect("introduce unexpected role membership into a runtime identity");
    assert!(
        verify_bootstrap_roles(&mut admin).await.is_err(),
        "preflight must reject arbitrary role memberships involving runtime identities"
    );
    sqlx::query(&format!("REVOKE {EXTRA_ROLE} FROM {}", RUNTIMES[1]))
        .execute(&mut admin)
        .await
        .expect("remove unexpected runtime membership");

    // A two-edge path must also fail closed: runtime -> intermediary -> owner.
    sqlx::query(&format!("GRANT {EXTRA_ROLE} TO {}", RUNTIMES[2]))
        .execute(&mut admin)
        .await
        .expect("grant intermediary role to runtime");
    sqlx::query(&format!("GRANT {OWNER} TO {EXTRA_ROLE}"))
        .execute(&mut admin)
        .await
        .expect("make intermediary a member of the authority owner");
    assert!(
        verify_bootstrap_roles(&mut admin).await.is_err(),
        "preflight must reject transitive runtime-to-owner membership"
    );
    sqlx::query(&format!("REVOKE {OWNER} FROM {EXTRA_ROLE}"))
        .execute(&mut admin)
        .await
        .expect("remove intermediary owner membership");
    sqlx::query(&format!("REVOKE {EXTRA_ROLE} FROM {}", RUNTIMES[2]))
        .execute(&mut admin)
        .await
        .expect("remove intermediary runtime membership");

    sqlx::query(&format!("GRANT {EXTRA_ROLE} TO {OWNER}"))
        .execute(&mut admin)
        .await
        .expect("introduce unexpected membership into the authority owner");
    assert!(
        verify_bootstrap_roles(&mut admin).await.is_err(),
        "preflight must reject arbitrary memberships involving the authority owner"
    );
    sqlx::query(&format!("REVOKE {EXTRA_ROLE} FROM {OWNER}"))
        .execute(&mut admin)
        .await
        .expect("remove unexpected owner membership");

    // Exercise every elevated role attribute checked by the preflight.
    // Restore the safe value after each case so failures are independently attributable.
    for (attribute, unsafe_value, safe_value) in [
        ("SUPERUSER", "SUPERUSER", "NOSUPERUSER"),
        ("CREATEDB", "CREATEDB", "NOCREATEDB"),
        ("CREATEROLE", "CREATEROLE", "NOCREATEROLE"),
        ("REPLICATION", "REPLICATION", "NOREPLICATION"),
        ("BYPASSRLS", "BYPASSRLS", "NOBYPASSRLS"),
    ] {
        sqlx::query(&format!("ALTER ROLE {OWNER} WITH {unsafe_value}"))
            .execute(&mut admin)
            .await
            .unwrap_or_else(|error| panic!("enable unsafe {attribute} on owner: {error}"));
        assert!(
            verify_bootstrap_roles(&mut admin).await.is_err(),
            "preflight must reject owner with {attribute}"
        );
        sqlx::query(&format!("ALTER ROLE {OWNER} WITH {safe_value}"))
            .execute(&mut admin)
            .await
            .unwrap_or_else(|error| panic!("restore owner {attribute}: {error}"));
    }

    sqlx::query(&format!("ALTER ROLE {OWNER} WITH LOGIN"))
        .execute(&mut admin)
        .await
        .expect("make owner role unexpectedly login-capable");
    assert!(
        verify_bootstrap_roles(&mut admin).await.is_err(),
        "preflight must reject LOGIN on the owner role"
    );
    sqlx::query(&format!("ALTER ROLE {OWNER} WITH NOLOGIN"))
        .execute(&mut admin)
        .await
        .expect("restore owner NOLOGIN");

    sqlx::query(&format!("ALTER ROLE {MIGRATOR} WITH NOLOGIN"))
        .execute(&mut admin)
        .await
        .expect("make migrator unexpectedly non-login");
    assert!(
        verify_bootstrap_roles(&mut admin).await.is_err(),
        "preflight must reject NOLOGIN on the deployment migrator"
    );
    sqlx::query(&format!("ALTER ROLE {MIGRATOR} WITH LOGIN"))
        .execute(&mut admin)
        .await
        .expect("restore migrator LOGIN");

    sqlx::query(&format!("ALTER ROLE {MIGRATOR} WITH INHERIT"))
        .execute(&mut admin)
        .await
        .expect("make migrator unexpectedly inheriting");
    assert!(
        verify_bootstrap_roles(&mut admin).await.is_err(),
        "preflight must reject INHERIT on the deployment migrator"
    );
    sqlx::query(&format!("ALTER ROLE {MIGRATOR} WITH NOINHERIT"))
        .execute(&mut admin)
        .await
        .expect("restore migrator NOINHERIT");

    cleanup(&mut admin).await;
    admin
        .close()
        .await
        .expect("close bootstrap test connection");
}
