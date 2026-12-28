use sqlx::{PgConnection, Row};

const MIN_POSTGRES_VERSION_NUM: i32 = 160_000;

const OWNER_ROLE: &str = "snarg_control_owner";
const IDENTITY_OWNER_ROLE: &str = "snarg_identity_owner";
const AUDIT_EXPORTER_FUNCTION_OWNER_ROLE: &str = "snarg_audit_exporter_fn_owner";
const LEDGER_OWNER_ROLE: &str = "snarg_migration_ledger_owner";
const MIGRATOR_ROLE: &str = "snarg_control_migrator";

const RUNTIME_ROLES: &[&str] = &[
    "snarg_api_runtime",
    "snarg_broker_runtime",
    "snarg_worker_runtime",
    "snarg_provisioning_runtime",
];

/// Validate the bootstrap contract before any production migration is applied.
///
/// This deliberately validates provisioned identities; it never creates roles,
/// changes attributes, grants memberships, or repairs an unsafe database.
pub async fn verify_bootstrap_roles(
    connection: &mut PgConnection,
) -> Result<(), Box<dyn std::error::Error>> {
    let version_num: i32 =
        sqlx::query_scalar("SELECT current_setting('server_version_num')::integer")
            .fetch_one(&mut *connection)
            .await?;
    if version_num < MIN_POSTGRES_VERSION_NUM {
        return Err(format!(
            "PostgreSQL {} is below the supported minimum 16",
            version_num
        )
        .into());
    }

    let required_roles = [
        OWNER_ROLE,
        IDENTITY_OWNER_ROLE,
        AUDIT_EXPORTER_FUNCTION_OWNER_ROLE,
        LEDGER_OWNER_ROLE,
        MIGRATOR_ROLE,
        RUNTIME_ROLES[0],
        RUNTIME_ROLES[1],
        RUNTIME_ROLES[2],
        RUNTIME_ROLES[3],
    ];

    for role_name in required_roles {
        let row = sqlx::query(
            "SELECT rolcanlogin, rolsuper, rolcreatedb, rolcreaterole, \
                    rolreplication, rolbypassrls, rolinherit \
             FROM pg_roles WHERE rolname = $1",
        )
        .bind(role_name)
        .fetch_optional(&mut *connection)
        .await?
        .ok_or_else(|| format!("required bootstrap role {role_name} is missing"))?;

        let can_login: bool = row.try_get("rolcanlogin")?;
        let is_superuser: bool = row.try_get("rolsuper")?;
        let can_create_db: bool = row.try_get("rolcreatedb")?;
        let can_create_role: bool = row.try_get("rolcreaterole")?;
        let can_replicate: bool = row.try_get("rolreplication")?;
        let bypass_rls: bool = row.try_get("rolbypassrls")?;
        let inherit: bool = row.try_get("rolinherit")?;

        if is_superuser || can_create_db || can_create_role || can_replicate || bypass_rls {
            return Err(
                format!("bootstrap role {role_name} has unsafe elevated attributes").into(),
            );
        }

        if role_name == MIGRATOR_ROLE {
            if !can_login || inherit {
                return Err("deployment migrator must be LOGIN and NOINHERIT".into());
            }
        } else if can_login || inherit {
            return Err(
                format!("owner/capability role {role_name} must be NOLOGIN and NOINHERIT").into(),
            );
        }
    }

    for owner_role in [
        OWNER_ROLE,
        IDENTITY_OWNER_ROLE,
        AUDIT_EXPORTER_FUNCTION_OWNER_ROLE,
    ] {
        let membership: Option<(bool, bool, bool)> = sqlx::query_as(
            "SELECT m.inherit_option, m.set_option, m.admin_option
             FROM pg_auth_members m
             JOIN pg_roles parent ON parent.oid = m.roleid
             JOIN pg_roles member ON member.oid = m.member
             WHERE parent.rolname = $1 AND member.rolname = $2",
        )
        .bind(owner_role)
        .bind(MIGRATOR_ROLE)
        .fetch_optional(&mut *connection)
        .await?;
        match membership {
            Some((false, true, false)) => {}
            _ => {
                return Err(format!(
                    "migrator must have non-inheriting SET-only membership in {owner_role}"
                )
                .into());
            }
        }
    }

    let runtime_roles: Vec<String> = RUNTIME_ROLES
        .iter()
        .map(|role| (*role).to_owned())
        .collect();
    let unsafe_membership: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM pg_auth_members m
             JOIN pg_roles parent ON parent.oid = m.roleid
             JOIN pg_roles member ON member.oid = m.member
             WHERE parent.rolname IN ($1, $2, $3, $4)
               AND member.rolname = ANY($5)
         )",
    )
    .bind(OWNER_ROLE)
    .bind(MIGRATOR_ROLE)
    .bind(IDENTITY_OWNER_ROLE)
    .bind(AUDIT_EXPORTER_FUNCTION_OWNER_ROLE)
    .bind(runtime_roles)
    .fetch_one(&mut *connection)
    .await?;
    if unsafe_membership {
        return Err("a runtime role is a member of an owner or migrator role".into());
    }

    let ledger_owner_membership: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM pg_auth_members m
             JOIN pg_roles parent ON parent.oid = m.roleid
             JOIN pg_roles member ON member.oid = m.member
             WHERE parent.rolname = $1 AND member.rolname = $2
         )",
    )
    .bind(LEDGER_OWNER_ROLE)
    .bind(MIGRATOR_ROLE)
    .fetch_one(&mut *connection)
    .await?;
    if ledger_owner_membership {
        return Err("migrator must not be a member of the ledger-owner role".into());
    }

    let unexpected_migrator_membership: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM pg_auth_members m
             JOIN pg_roles parent ON parent.oid = m.roleid
             JOIN pg_roles member ON member.oid = m.member
             WHERE member.rolname = $1 AND parent.rolname NOT IN ($2, $3, $4)
         )",
    )
    .bind(MIGRATOR_ROLE)
    .bind(OWNER_ROLE)
    .bind(IDENTITY_OWNER_ROLE)
    .bind(AUDIT_EXPORTER_FUNCTION_OWNER_ROLE)
    .fetch_one(&mut *connection)
    .await?;
    if unexpected_migrator_membership {
        return Err("migrator has an unexpected role membership".into());
    }

    // Protected roles must have no additional incoming or outgoing membership
    // edges. Otherwise a runtime, owner, or ledger identity could acquire an
    // unintended SET ROLE path. The sole allowed edge is migrator -> owner.
    let protected_roles: Vec<String> = [
        OWNER_ROLE,
        IDENTITY_OWNER_ROLE,
        AUDIT_EXPORTER_FUNCTION_OWNER_ROLE,
        LEDGER_OWNER_ROLE,
        RUNTIME_ROLES[0],
        RUNTIME_ROLES[1],
        RUNTIME_ROLES[2],
        RUNTIME_ROLES[3],
    ]
    .iter()
    .map(|role| (*role).to_owned())
    .collect();
    let unexpected_protected_membership: bool = sqlx::query_scalar(
        "SELECT EXISTS (
             SELECT 1 FROM pg_auth_members m
             JOIN pg_roles parent ON parent.oid = m.roleid
             JOIN pg_roles member ON member.oid = m.member
             WHERE (parent.rolname = ANY($1) OR member.rolname = ANY($1))
               AND NOT (
                 (parent.rolname = $2 AND member.rolname = $3)
                 OR (parent.rolname = $4 AND member.rolname = $3)
                 OR (parent.rolname = $5 AND member.rolname = $3)
               )
         )",
    )
    .bind(&protected_roles)
    .bind(OWNER_ROLE)
    .bind(MIGRATOR_ROLE)
    .bind(IDENTITY_OWNER_ROLE)
    .bind(AUDIT_EXPORTER_FUNCTION_OWNER_ROLE)
    .fetch_one(&mut *connection)
    .await?;
    if unexpected_protected_membership {
        return Err("a protected bootstrap role has an unexpected role membership".into());
    }

    // Independently inspect the transitive membership closure. This is
    // intentionally redundant with the edge-level allowlist above: a future
    // change to that allowlist must not accidentally permit an indirect path
    // from a runtime identity to an owner, migrator, or ledger capability.
    let transitive_membership_path: bool = sqlx::query_scalar(
        "WITH RECURSIVE membership_paths(root_oid, reachable_oid, depth) AS (
             SELECT oid, oid, 0
             FROM pg_roles
             WHERE rolname = ANY($1)
             UNION
             SELECT paths.root_oid, memberships.roleid, paths.depth + 1
             FROM membership_paths paths
             JOIN pg_auth_members memberships
               ON memberships.member = paths.reachable_oid
             WHERE paths.depth < 32
         )
         SELECT EXISTS (
             SELECT 1
             FROM membership_paths paths
             JOIN pg_roles root_role ON root_role.oid = paths.root_oid
             JOIN pg_roles reachable_role ON reachable_role.oid = paths.reachable_oid
             WHERE paths.depth > 0
               AND reachable_role.rolname = ANY($1)
               AND NOT (
                   paths.depth = 1
                   AND root_role.rolname = $2
                   AND reachable_role.rolname IN ($3, $4, $5)
               )
         )",
    )
    .bind(&protected_roles)
    .bind(MIGRATOR_ROLE)
    .bind(OWNER_ROLE)
    .bind(IDENTITY_OWNER_ROLE)
    .bind(AUDIT_EXPORTER_FUNCTION_OWNER_ROLE)
    .fetch_one(&mut *connection)
    .await?;
    if transitive_membership_path {
        return Err(
            "a protected bootstrap role has an unapproved transitive membership path".into(),
        );
    }

    Ok(())
}
