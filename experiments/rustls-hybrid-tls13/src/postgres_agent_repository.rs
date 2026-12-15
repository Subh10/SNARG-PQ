//! PostgreSQL-backed agent registry repository for the isolated experiment.
//!
//! The caller must supply an authenticated, tenant-scoped administrator
//! context produced by the service's trusted authentication/authorization
//! boundary. This module does not authenticate humans or issue credentials.
//! It is not yet wired to a production tool-execution service.

use chrono::{DateTime, Utc};
use serde_json::json;
use sqlx::{PgPool, Postgres, Transaction};

/// Opaque tenant-administrator context passed by a trusted server boundary.
///
/// External crates cannot construct this value. The crate-private constructor
/// is a trust boundary: only call it after authenticating the caller and
/// authorizing tenant-administrator privileges. This type does not itself
/// verify credentials or establish administrator authority.
#[derive(Clone, Debug)]
pub struct TenantAdministrator {
    tenant_id: String,
    subject_id: String,
}

impl TenantAdministrator {
    /// Construct only from a verified server-side identity and admin decision.
    ///
    /// This is crate-private intentionally; never expose it through an
    /// untrusted API, deserializer, model output, or user-controlled input.
    pub(crate) fn from_verified_context(
        tenant_id: String,
        subject_id: String,
    ) -> Result<Self, &'static str> {
        if tenant_id.trim().is_empty() || subject_id.trim().is_empty() {
            return Err("tenant and administrator subject must be non-empty");
        }
        Ok(Self { tenant_id, subject_id })
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }

    pub fn subject_id(&self) -> &str {
        &self.subject_id
    }
}

#[derive(Clone, Debug)]
pub struct NewAgent {
    pub agent_id: String,
    pub display_name: String,
    pub purpose: String,
    pub agent_type: String,
    pub environment: String,
    pub owner_subject_id: String,
    pub model_policy_id: String,
    pub binding_id: String,
    pub binding_principal_type: String,
    pub binding_subject_id: String,
    pub binding_not_before: DateTime<Utc>,
    pub binding_expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct NewToolGrant {
    pub grant_id: String,
    pub grant_version: i64,
    pub tool_id: String,
    pub operation_id: String,
    pub schema_version: i32,
    pub side_effect_class: String,
    pub resource_ids: Vec<String>,
    pub not_before: DateTime<Utc>,
    pub expires_at: DateTime<Utc>,
}

#[derive(Clone, Debug)]
pub struct ToolAuthorization {
    pub tenant_id: String,
    pub agent_id: String,
    pub principal_type: String,
    pub subject_id: String,
    pub environment: String,
    pub tool_id: String,
    pub operation_id: String,
    pub schema_version: i32,
    pub side_effect_class: String,
    pub resource_id: String,
}

pub struct PostgresAgentRepository {
    pool: PgPool,
}

async fn set_transaction_tenant(
    tx: &mut Transaction<'_, Postgres>,
    tenant_id: &str,
) -> Result<(), sqlx::Error> {
    if tenant_id.trim().is_empty() {
        return Err(sqlx::Error::Protocol("tenant context must be non-empty".into()));
    }
    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(tenant_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

impl PostgresAgentRepository {
    pub fn new(pool: PgPool) -> Self {
        Self { pool }
    }

    /// Atomically registers an agent, its initial invocation binding, and audit event.
    /// The administrator context must come from trusted server-side authentication.
    pub async fn register_agent(
        &self,
        actor: &TenantAdministrator,
        agent: &NewAgent,
    ) -> Result<(), sqlx::Error> {
        if actor.tenant_id.is_empty()
            || actor.subject_id.is_empty()
            || agent.agent_id.is_empty()
            || agent.binding_expires_at <= agent.binding_not_before
        {
            return Err(sqlx::Error::Protocol("invalid registration input".into()));
        }

        let mut tx: Transaction<'_, Postgres> = self.pool.begin().await?;
        set_transaction_tenant(&mut tx, &actor.tenant_id).await?;
        sqlx::query(
            r#"INSERT INTO aegis_authority.agents
               (tenant_id, agent_id, display_name, purpose, owner_subject_id,
                agent_type, environment, status, model_policy_id)
               VALUES ($1,$2,$3,$4,$5,$6,$7,'pending',$8)"#,
        )
        .bind(&actor.tenant_id)
        .bind(&agent.agent_id)
        .bind(&agent.display_name)
        .bind(&agent.purpose)
        .bind(&agent.owner_subject_id)
        .bind(&agent.agent_type)
        .bind(&agent.environment)
        .bind(&agent.model_policy_id)
        .execute(&mut *tx)
        .await?;

        sqlx::query(
            r#"INSERT INTO aegis_authority.agent_invocation_bindings
               (tenant_id, agent_id, binding_id, principal_type, subject_id,
                environment, not_before, expires_at, created_by)
               VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)"#,
        )
        .bind(&actor.tenant_id)
        .bind(&agent.agent_id)
        .bind(&agent.binding_id)
        .bind(&agent.binding_principal_type)
        .bind(&agent.binding_subject_id)
        .bind(&agent.environment)
        .bind(agent.binding_not_before)
        .bind(agent.binding_expires_at)
        .bind(&actor.subject_id)
        .execute(&mut *tx)
        .await?;

        insert_audit(
            &mut tx,
            "agent_registered",
            &actor.tenant_id,
            &agent.agent_id,
            "human",
            &actor.subject_id,
            "not_applicable",
            "registration",
        )
        .await?;

        tx.commit().await
    }

    /// Adds a grant under an authenticated tenant administrator context.
    pub async fn add_tool_grant(
        &self,
        actor: &TenantAdministrator,
        agent_id: &str,
        grant: &NewToolGrant,
    ) -> Result<(), sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        set_transaction_tenant(&mut tx, &actor.tenant_id).await?;
        sqlx::query(
            r#"INSERT INTO aegis_authority.tool_grants
               (tenant_id, agent_id, grant_id, grant_version, tool_id, operation_id,
                schema_version, side_effect_class, resource_scope, constraints,
                not_before, expires_at, created_by)
               VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,'{}'::jsonb,$10,$11,$12)"#,
        )
        .bind(&actor.tenant_id)
        .bind(agent_id)
        .bind(&grant.grant_id)
        .bind(grant.grant_version)
        .bind(&grant.tool_id)
        .bind(&grant.operation_id)
        .bind(grant.schema_version)
        .bind(&grant.side_effect_class)
        .bind(json!({"ids": grant.resource_ids}))
        .bind(grant.not_before)
        .bind(grant.expires_at)
        .bind(&actor.subject_id)
        .execute(&mut *tx)
        .await?;

        insert_audit(
            &mut tx,
            "tool_grant_created",
            &actor.tenant_id,
            agent_id,
            "human",
            &actor.subject_id,
            "not_applicable",
            &grant.grant_id,
        )
        .await?;
        tx.commit().await
    }

    /// Evaluates persisted binding, agent status, grant, resource and validity
    /// in one SQL statement. False means deny; callers must fail closed on errors.
    pub(crate) async fn is_tool_call_authorized(
        &self,
        request: &ToolAuthorization,
    ) -> Result<bool, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        set_transaction_tenant(&mut tx, &request.tenant_id).await?;
        let allowed: bool = sqlx::query_scalar(
            r#"SELECT EXISTS (
                SELECT 1
                FROM aegis_authority.agents a
                JOIN aegis_authority.agent_invocation_bindings b
                  ON b.tenant_id = a.tenant_id AND b.agent_id = a.agent_id
                JOIN aegis_authority.tool_grants g
                  ON g.tenant_id = a.tenant_id AND g.agent_id = a.agent_id
                WHERE a.tenant_id = $1
                  AND a.agent_id = $2
                  AND a.environment = $5
                  AND a.status = 'active'
                  AND (a.expires_at IS NULL OR a.expires_at > clock_timestamp())
                  AND b.principal_type = $3
                  AND b.subject_id = $4
                  AND b.environment = $5
                  AND b.not_before <= clock_timestamp()
                  AND b.expires_at > clock_timestamp()
                  AND b.revoked_at IS NULL
                  AND g.tool_id = $6
                  AND g.operation_id = $7
                  AND g.schema_version = $8
                  AND g.side_effect_class = $9
                  AND g.resource_scope @> jsonb_build_object('ids', jsonb_build_array($10::text))
                  AND g.not_before <= clock_timestamp()
                  AND g.expires_at > clock_timestamp()
                  AND g.revoked_at IS NULL
            )"#,
        )
        .bind(&request.tenant_id)
        .bind(&request.agent_id)
        .bind(&request.principal_type)
        .bind(&request.subject_id)
        .bind(&request.environment)
        .bind(&request.tool_id)
        .bind(&request.operation_id)
        .bind(request.schema_version)
        .bind(&request.side_effect_class)
        .bind(&request.resource_id)
        .fetch_one(&mut *tx)
        .await?;
        tx.commit().await?;
        Ok(allowed)
    }

    /// Revocation is a durable update; the next authorization query observes it.
    pub async fn revoke_tool_grant(
        &self,
        actor: &TenantAdministrator,
        agent_id: &str,
        grant_id: &str,
    ) -> Result<bool, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        set_transaction_tenant(&mut tx, &actor.tenant_id).await?;
        let result = sqlx::query(
            r#"UPDATE aegis_authority.tool_grants
               SET revoked_at = clock_timestamp(), grant_version = grant_version + 1
               WHERE tenant_id = $1 AND agent_id = $2
                 AND grant_id = $3 AND revoked_at IS NULL"#,
        )
        .bind(&actor.tenant_id)
        .bind(agent_id)
        .bind(grant_id)
        .execute(&mut *tx)
        .await?;
        if result.rows_affected() == 1 {
            insert_audit(
                &mut tx,
                "tool_grant_revoked",
                &actor.tenant_id,
                agent_id,
                "human",
                &actor.subject_id,
                "not_applicable",
                grant_id,
            )
            .await?;
        }
        tx.commit().await?;
        Ok(result.rows_affected() == 1)
    }
}

async fn insert_audit(
    tx: &mut Transaction<'_, Postgres>,
    event_type: &str,
    tenant_id: &str,
    agent_id: &str,
    actor_type: &str,
    actor_subject: &str,
    decision: &str,
    reason: &str,
) -> Result<(), sqlx::Error> {
    let event_id = format!("evt_{}", uuid::Uuid::new_v4());
    sqlx::query(
        r#"INSERT INTO aegis_authority.agent_audit_events
           (event_id, tenant_id, agent_id, event_type, actor_principal_type,
            actor_subject_id, correlation_id, decision, reason_code)
           VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9)"#,
    )
    .bind(event_id)
    .bind(tenant_id)
    .bind(agent_id)
    .bind(event_type)
    .bind(actor_type)
    .bind(actor_subject)
    .bind(format!("corr_{}", uuid::Uuid::new_v4()))
    .bind(decision)
    .bind(reason)
    .execute(&mut **tx)
    .await?;
    Ok(())
}



#[cfg(test)]
mod postgres_repository_tests {
    use super::*;
    use sqlx::postgres::PgPoolOptions;

    async fn test_pool() -> Option<PgPool> {
        let url = match std::env::var("DATABASE_URL") {
            Ok(url) => url,
            Err(_) => {
                eprintln!("skipping PostgreSQL repository test: DATABASE_URL is unset");
                return None;
            }
        };
        Some(PgPoolOptions::new().max_connections(5).connect(&url).await.expect("connect to disposable PostgreSQL"))
    }

    fn new_agent(agent_id: &str, binding_id: &str) -> NewAgent {
        let now = Utc::now();
        NewAgent {
            agent_id: agent_id.to_owned(),
            display_name: "Repository integration test agent".to_owned(),
            purpose: "Verify transactional PostgreSQL repository behavior".to_owned(),
            agent_type: "security_operations".to_owned(),
            environment: "test".to_owned(),
            owner_subject_id: "human:owner".to_owned(),
            model_policy_id: "model-policy:test".to_owned(),
            binding_id: binding_id.to_owned(),
            binding_principal_type: "human".to_owned(),
            binding_subject_id: "human:operator".to_owned(),
            binding_not_before: now - chrono::Duration::minutes(1),
            binding_expires_at: now + chrono::Duration::hours(1),
        }
    }

    #[tokio::test]
    async fn postgres_repository_registers_authorizes_and_revokes_transactionally() {
        let Some(pool) = test_pool().await else { return };
        let repo = PostgresAgentRepository::new(pool.clone());
        let suffix = uuid::Uuid::new_v4().to_string();
        let tenant = format!("tenant-{suffix}");
        let agent_id = format!("agent-{suffix}");
        let binding_id = format!("binding-{suffix}");
        let grant_id = format!("grant-{suffix}");
        let actor = TenantAdministrator::from_verified_context(
            tenant.clone(),
            "human:admin".to_owned(),
        ).expect("valid test administrator context");

        repo.register_agent(&actor, &new_agent(&agent_id, &binding_id))
            .await.expect("register agent and binding atomically");

        sqlx::query("UPDATE aegis_authority.agents SET status = 'active' WHERE tenant_id = $1 AND agent_id = $2")
            .bind(&tenant).bind(&agent_id).execute(&pool).await.expect("activate test fixture");

        let now = Utc::now();
        repo.add_tool_grant(&actor, &agent_id, &NewToolGrant {
            grant_id: grant_id.clone(),
            grant_version: 1,
            tool_id: "inventory.read".to_owned(),
            operation_id: "list".to_owned(),
            schema_version: 1,
            side_effect_class: "read".to_owned(),
            resource_ids: vec!["app:crm".to_owned()],
            not_before: now - chrono::Duration::minutes(1),
            expires_at: now + chrono::Duration::hours(1),
        }).await.expect("persist tool grant");

        let request = ToolAuthorization {
            tenant_id: tenant.clone(),
            agent_id: agent_id.clone(),
            principal_type: "human".to_owned(),
            subject_id: "human:operator".to_owned(),
            environment: "test".to_owned(),
            tool_id: "inventory.read".to_owned(),
            operation_id: "list".to_owned(),
            schema_version: 1,
            side_effect_class: "read".to_owned(),
            resource_id: "app:crm".to_owned(),
        };
        assert!(repo.is_tool_call_authorized(&request).await.expect("authorization query"));

        let mut cross_tenant = request.clone();
        cross_tenant.tenant_id = format!("other-{suffix}");
        assert!(!repo.is_tool_call_authorized(&cross_tenant).await.expect("cross-tenant deny"));

        assert!(repo.revoke_tool_grant(&actor, &agent_id, &grant_id).await.expect("revoke grant"));
        assert!(!repo.is_tool_call_authorized(&request).await.expect("revocation observed"));

        let audit_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM aegis_authority.agent_audit_events WHERE tenant_id = $1 AND agent_id = $2"
        ).bind(&tenant).bind(&agent_id).fetch_one(&pool).await.expect("count audit events");
        assert_eq!(audit_count, 3, "registration, grant creation, and grant revocation must each be audited");

        sqlx::query("DELETE FROM aegis_authority.agent_audit_events WHERE tenant_id = $1")
            .bind(&tenant).execute(&pool).await.err();
        // Test rows are tenant-unique. Leave append-only audit evidence intact;
        // disposable CI PostgreSQL is dropped at the end of the job.
        pool.close().await;
    }

    #[tokio::test]
    async fn postgres_repository_rolls_back_agent_when_binding_insert_fails() {
        let Some(pool) = test_pool().await else { return };
        let repo = PostgresAgentRepository::new(pool.clone());
        let suffix = uuid::Uuid::new_v4().to_string();
        let tenant = format!("tenant-rollback-{suffix}");
        let agent_id = format!("agent-rollback-{suffix}");
        let actor = TenantAdministrator::from_verified_context(
            tenant.clone(),
            "human:admin".to_owned(),
        ).expect("valid test administrator context");
        let mut invalid = new_agent(&agent_id, &format!("binding-{suffix}"));
        invalid.binding_principal_type = "unrecognized".to_owned(); // Agent INSERT succeeds; binding CHECK fails.

        assert!(repo.register_agent(&actor, &invalid).await.is_err());
        let count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM aegis_authority.agents WHERE tenant_id = $1 AND agent_id = $2"
        ).bind(&tenant).bind(&agent_id).fetch_one(&pool).await.expect("check rollback");
        assert_eq!(count, 0, "agent row must roll back when registration transaction fails");
        pool.close().await;
    }
}
