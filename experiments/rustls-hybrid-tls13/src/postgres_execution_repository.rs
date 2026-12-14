//! Tenant-scoped durable execution intent and lease operations.
//!
//! This is a PostgreSQL reference repository only. It does not call external
//! providers; dispatch remains disabled until provider fencing/reconciliation
//! has been independently implemented and reviewed.

use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

use crate::{
    authenticated_workload_connection::AuthenticatedWorkloadConnection,
    workload_identity_repository::IdentityError,
};

async fn set_tenant(tx: &mut Transaction<'_, Postgres>, tenant_id: &str) -> Result<(), sqlx::Error> {
    if tenant_id.trim().is_empty() {
        return Err(sqlx::Error::Protocol("tenant context must be non-empty".into()));
    }
    sqlx::query("SELECT set_config('aegis.tenant_id', $1, true)")
        .bind(tenant_id)
        .execute(&mut **tx)
        .await?;
    Ok(())
}

/// Principal constructed only after server-side authentication and tenant mapping.
#[derive(Clone, Debug)]
pub struct VerifiedExecutionPrincipal {
    tenant_id: String,
    principal_type: String,
    subject_id: String,
}

impl VerifiedExecutionPrincipal {
    pub(crate) fn from_verified_context(
        tenant_id: String,
        principal_type: String,
        subject_id: String,
    ) -> Result<Self, &'static str> {
        if tenant_id.trim().is_empty()
            || subject_id.trim().is_empty()
            || !matches!(principal_type.as_str(), "human" | "agent" | "service")
        {
            return Err("invalid verified execution principal");
        }
        Ok(Self { tenant_id, principal_type, subject_id })
    }
}

#[derive(Clone, Debug)]
pub struct NewExecutionIntent {
    pub agent_id: String,
    pub grant_id: String,
    pub operation_id: String,
    pub resource_id: String,
    pub idempotency_key: String,
    /// SHA-256 over versioned canonical semantic request bytes.
    pub request_digest: [u8; 32],
    /// Validated, secret-free semantic intent. Never pass raw model output.
    pub intent: serde_json::Value,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CreatedExecution {
    pub execution_id: Uuid,
    pub grant_version: i64,
    pub already_existed: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ClaimedExecution {
    pub execution_id: Uuid,
    pub fencing_token: i64,
    pub lease_owner: String,
}

#[derive(Debug)]
pub enum CreateExecutionError {
    Database(sqlx::Error),
    NotAuthorized,
    IdempotencyConflict,
    InvalidInput,
}

impl From<sqlx::Error> for CreateExecutionError {
    fn from(value: sqlx::Error) -> Self { Self::Database(value) }
}

pub struct PostgresExecutionRepository {
    pool: PgPool,
}

impl PostgresExecutionRepository {
    pub fn new(pool: PgPool) -> Self { Self { pool } }

    /// Revalidates persisted authority and durably reserves an idempotency key.
    /// This method never performs network I/O.
    pub async fn create_intent(
        &self,
        principal: &VerifiedExecutionPrincipal,
        request: &NewExecutionIntent,
    ) -> Result<CreatedExecution, CreateExecutionError> {
        if request.agent_id.trim().is_empty()
            || request.grant_id.trim().is_empty()
            || request.operation_id.trim().is_empty()
            || request.resource_id.trim().is_empty()
            || !(22..=200).contains(&request.idempotency_key.len())
            || !request.intent.is_object()
            || request.intent.get("resource").and_then(serde_json::Value::as_str) != Some(request.resource_id.as_str())
        {
            return Err(CreateExecutionError::InvalidInput);
        }

        let mut tx = self.pool.begin().await?;
        set_tenant(&mut tx, &principal.tenant_id).await?;

        // Lock in the global order: agent, binding, grant. Revocation must use
        // the same order when it is extended to cancel pending/leased intents.
        let agent_row: Option<String> = sqlx::query_scalar(
            "SELECT agent_id FROM aegis_authority.agents WHERE tenant_id=$1 AND agent_id=$2 AND status='active' AND (expires_at IS NULL OR expires_at > clock_timestamp()) FOR SHARE"
        )
        .bind(&principal.tenant_id).bind(&request.agent_id)
        .fetch_optional(&mut *tx).await?;
        let binding_row: Option<String> = sqlx::query_scalar(
            "SELECT b.binding_id FROM aegis_authority.agent_invocation_bindings b JOIN aegis_authority.agents a ON a.tenant_id=b.tenant_id AND a.agent_id=b.agent_id AND a.environment=b.environment WHERE b.tenant_id=$1 AND b.agent_id=$2 AND a.status='active' AND (a.expires_at IS NULL OR a.expires_at > clock_timestamp()) AND b.principal_type=$3 AND b.subject_id=$4 AND b.not_before <= clock_timestamp() AND b.expires_at > clock_timestamp() AND b.revoked_at IS NULL FOR SHARE OF b"
        )
        .bind(&principal.tenant_id).bind(&request.agent_id)
        .bind(&principal.principal_type).bind(&principal.subject_id)
        .fetch_optional(&mut *tx).await?;
        let agent_ok = agent_row.is_some();
        let binding_ok = binding_row.is_some();
        let grant_version: Option<i64> = sqlx::query_scalar(
            "SELECT grant_version FROM aegis_authority.tool_grants WHERE tenant_id=$1 AND agent_id=$2 AND grant_id=$3 AND operation_id=$4 AND resource_scope @> jsonb_build_object('ids', jsonb_build_array($5::text)) AND not_before <= clock_timestamp() AND expires_at > clock_timestamp() AND revoked_at IS NULL FOR SHARE"
        )
        .bind(&principal.tenant_id).bind(&request.agent_id).bind(&request.grant_id)
        .bind(&request.operation_id).bind(&request.resource_id)
        .fetch_optional(&mut *tx).await?;

        if !agent_ok || !binding_ok || grant_version.is_none() {
            tx.rollback().await?;
            return Err(CreateExecutionError::NotAuthorized);
        }
        let grant_version = grant_version.expect("checked above");
        let proposed_id = Uuid::new_v4();
        let inserted: Option<Uuid> = sqlx::query_scalar(
            "INSERT INTO aegis_authority.tool_execution_intents (tenant_id, execution_id, agent_id, grant_id, grant_version, principal_type, principal_subject_id, operation_id, idempotency_key, request_digest, intent, status) VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,'pending') ON CONFLICT (tenant_id, principal_type, principal_subject_id, operation_id, idempotency_key) DO NOTHING RETURNING execution_id"
        )
        .bind(&principal.tenant_id).bind(proposed_id).bind(&request.agent_id)
        .bind(&request.grant_id).bind(grant_version).bind(&principal.principal_type)
        .bind(&principal.subject_id).bind(&request.operation_id).bind(&request.idempotency_key)
        .bind(request.request_digest.as_slice()).bind(&request.intent)
        .fetch_optional(&mut *tx).await?;

        let result = if let Some(execution_id) = inserted {
            CreatedExecution { execution_id, grant_version, already_existed: false }
        } else {
            let existing: (Uuid, Vec<u8>, i64) = sqlx::query_as(
                "SELECT execution_id, request_digest, grant_version FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND principal_type=$2 AND principal_subject_id=$3 AND operation_id=$4 AND idempotency_key=$5"
            )
            .bind(&principal.tenant_id).bind(&principal.principal_type)
            .bind(&principal.subject_id).bind(&request.operation_id).bind(&request.idempotency_key)
            .fetch_one(&mut *tx).await?;
            if existing.1.as_slice() != request.request_digest.as_slice() {
                tx.rollback().await?;
                return Err(CreateExecutionError::IdempotencyConflict);
            }
            CreatedExecution { execution_id: existing.0, grant_version: existing.2, already_existed: true }
        };
        tx.commit().await?;
        Ok(result)
    }

    /// Atomically claims one pending/expired pre-dispatch intent for the authenticated service subject tenant.
    /// The monotonically increasing token fences stale database writers.
    pub(crate) async fn claim_one(
        &self,
        principal: &VerifiedExecutionPrincipal,
        lease_seconds: i64,
    ) -> Result<Option<ClaimedExecution>, sqlx::Error> {
        // The worker identity is the authenticated service subject. Callers
        // cannot choose a tenant or a different lease owner independently.
        if principal.principal_type != "service"
            || principal.tenant_id.trim().is_empty()
            || principal.subject_id.trim().is_empty()
            || !(1..=300).contains(&lease_seconds)
        {
            return Err(sqlx::Error::Protocol("invalid verified worker lease context".into()));
        }
        let tenant_id = principal.tenant_id.as_str();
        let worker_id = principal.subject_id.as_str();
        let mut tx = self.pool.begin().await?;
        set_tenant(&mut tx, tenant_id).await?;
        let claimed: Option<(Uuid, i64)> = sqlx::query_as(
            "WITH candidate AS MATERIALIZED (
                SELECT i.tenant_id, i.execution_id, i.agent_id
                FROM aegis_authority.tool_execution_intents i
                WHERE i.tenant_id=$1
                  AND (i.status='pending' OR (i.status='leased' AND i.lease_expires_at <= clock_timestamp()))
                  AND EXISTS (
                    SELECT 1
                    FROM aegis_authority.agents a
                    JOIN aegis_authority.agent_invocation_bindings b
                      ON b.tenant_id=a.tenant_id AND b.agent_id=a.agent_id AND b.environment=a.environment
                    WHERE a.tenant_id=i.tenant_id AND a.agent_id=i.agent_id
                      AND a.status='active'
                      AND (a.expires_at IS NULL OR a.expires_at > clock_timestamp())
                      AND b.principal_type='service' AND b.subject_id=$2
                      AND b.not_before <= clock_timestamp()
                      AND b.expires_at > clock_timestamp()
                      AND b.revoked_at IS NULL
                  )
                ORDER BY i.created_at
                LIMIT 1
             ),
             locked_agent AS MATERIALIZED (
                SELECT a.agent_id, a.environment
                FROM aegis_authority.agents a
                JOIN candidate c ON c.tenant_id=a.tenant_id AND c.agent_id=a.agent_id
                WHERE a.status='active'
                  AND (a.expires_at IS NULL OR a.expires_at > clock_timestamp())
                FOR SHARE OF a
             ),
             locked_binding AS MATERIALIZED (
                SELECT b.binding_id
                FROM aegis_authority.agent_invocation_bindings b
                JOIN candidate c ON c.tenant_id=b.tenant_id AND c.agent_id=b.agent_id
                JOIN locked_agent a ON a.environment=b.environment
                WHERE b.principal_type='service'
                  AND b.subject_id=$2
                  AND b.not_before <= clock_timestamp()
                  AND b.expires_at > clock_timestamp()
                  AND b.revoked_at IS NULL
                FOR SHARE OF b
             ),
             locked_intent AS MATERIALIZED (
                SELECT i.tenant_id, i.execution_id
                FROM aegis_authority.tool_execution_intents i
                JOIN candidate c ON c.tenant_id=i.tenant_id AND c.execution_id=i.execution_id
                CROSS JOIN locked_agent a
                CROSS JOIN locked_binding b
                WHERE i.status='pending'
                   OR (i.status='leased' AND i.lease_expires_at <= clock_timestamp())
                FOR UPDATE OF i SKIP LOCKED
             )
             UPDATE aegis_authority.tool_execution_intents i
             SET status='leased', lease_owner=$2,
                 lease_expires_at=clock_timestamp() + ($3 * interval '1 second'),
                 fencing_token=i.fencing_token + 1, updated_at=clock_timestamp()
             FROM locked_intent c
             WHERE i.tenant_id=c.tenant_id AND i.execution_id=c.execution_id
             RETURNING i.execution_id, i.fencing_token"
        )
        .bind(tenant_id).bind(worker_id).bind(lease_seconds)
        .fetch_optional(&mut *tx).await?;

        if let Some((execution_id, token)) = claimed {
            sqlx::query(
                "INSERT INTO aegis_authority.tool_execution_lease_events (event_id, tenant_id, execution_id, fencing_token, lease_owner, event_type) VALUES ($1,$2,$3,$4,$5,'acquired')"
            )
            .bind(Uuid::new_v4()).bind(tenant_id).bind(execution_id).bind(token).bind(worker_id)
            .execute(&mut *tx).await?;
            tx.commit().await?;
            Ok(Some(ClaimedExecution { execution_id, fencing_token: token, lease_owner: worker_id.to_owned() }))
        } else {
            tx.commit().await?;
            Ok(None)
        }
    }

    /// Extends a live pre-dispatch lease only for its current owner and fencing token.
    /// An expired lease cannot be resurrected by its former worker.
    pub(crate) async fn renew_lease(
        &self,
        principal: &VerifiedExecutionPrincipal,
        claim: &ClaimedExecution,
        lease_seconds: i64,
    ) -> Result<bool, sqlx::Error> {
        // A lease can only be renewed by the same authenticated service
        // subject that owns it. Reject mismatches before opening a transaction.
        if principal.principal_type != "service"
            || principal.tenant_id.trim().is_empty()
            || principal.subject_id.trim().is_empty()
            || claim.lease_owner.as_str() != principal.subject_id.as_str()
            || !(1..=300).contains(&lease_seconds)
        {
            return Ok(false);
        }
        let tenant_id = principal.tenant_id.as_str();
        let mut tx = self.pool.begin().await?;
        set_tenant(&mut tx, tenant_id).await?;

        // Revalidate the current agent and worker binding before extending the
        // lease. Lock authority rows before the intent, matching dispatch order.
        let agent_id: Option<String> = sqlx::query_scalar(
            "SELECT agent_id FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND execution_id=$2 AND status='leased' AND lease_owner=$3 AND fencing_token=$4 AND lease_expires_at > clock_timestamp()"
        )
        .bind(tenant_id).bind(claim.execution_id).bind(&claim.lease_owner)
        .bind(claim.fencing_token)
        .fetch_optional(&mut *tx).await?;
        let Some(agent_id) = agent_id else {
            tx.rollback().await?;
            return Ok(false);
        };
        let agent_environment: Option<String> = sqlx::query_scalar(
            "SELECT environment FROM aegis_authority.agents WHERE tenant_id=$1 AND agent_id=$2 AND status='active' AND (expires_at IS NULL OR expires_at > clock_timestamp()) FOR SHARE"
        )
        .bind(tenant_id).bind(&agent_id)
        .fetch_optional(&mut *tx).await?;
        let Some(agent_environment) = agent_environment else {
            tx.rollback().await?;
            return Ok(false);
        };
        let binding: Option<String> = sqlx::query_scalar(
            "SELECT binding_id FROM aegis_authority.agent_invocation_bindings WHERE tenant_id=$1 AND agent_id=$2 AND principal_type='service' AND subject_id=$3 AND environment=$4 AND not_before <= clock_timestamp() AND expires_at > clock_timestamp() AND revoked_at IS NULL FOR SHARE"
        )
        .bind(tenant_id).bind(&agent_id).bind(&principal.subject_id)
        .bind(&agent_environment)
        .fetch_optional(&mut *tx).await?;
        if binding.is_none() {
            tx.rollback().await?;
            return Ok(false);
        }

        let renewed: Option<Uuid> = sqlx::query_scalar(
            "UPDATE aegis_authority.tool_execution_intents SET lease_expires_at=clock_timestamp() + ($5 * interval '1 second'), updated_at=clock_timestamp() WHERE tenant_id=$1 AND execution_id=$2 AND status='leased' AND lease_owner=$3 AND fencing_token=$4 AND lease_expires_at > clock_timestamp() RETURNING execution_id"
        )
        .bind(tenant_id).bind(claim.execution_id).bind(&claim.lease_owner)
        .bind(claim.fencing_token).bind(lease_seconds)
        .fetch_optional(&mut *tx).await?;
        if renewed.is_some() {
            sqlx::query(
                "INSERT INTO aegis_authority.tool_execution_lease_events (event_id,tenant_id,execution_id,fencing_token,lease_owner,event_type) VALUES ($1,$2,$3,$4,$5,'renewed')"
            )
            .bind(Uuid::new_v4()).bind(tenant_id).bind(claim.execution_id)
            .bind(claim.fencing_token).bind(&claim.lease_owner)
            .execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(renewed.is_some())
    }

    /// Authenticate the workload through an opaque connection created by a
    /// server-owned acceptor. Tenant, environment, profile version, and trust
    /// anchor are inseparably bound to the verifier configuration used at handshake.
    /// This transaction performs no provider/network I/O.
    pub async fn begin_dispatch_with_authenticated_workload(
        &self,
        connection: &AuthenticatedWorkloadConnection,
        claim: &ClaimedExecution,
    ) -> Result<bool, IdentityError> {
        connection.validate_hybrid_mtls().map_err(|_| IdentityError::WrongTlsProfile)?;
        let profile = connection.verifier_profile();
        let tenant_id = profile.tenant_id();
        let expected_environment = profile.environment();
        let (dns_san, leaf_fingerprint) = connection.peer_identity().map_err(|_| IdentityError::InvalidCertificate)?;

        let mut tx = self.pool.begin().await?;
        set_tenant(&mut tx, tenant_id).await?;

        // Read immutable intent attributes to discover the authorization rows.
        // The intent is locked and rechecked after registry/authority locks.
        let intent: Option<(String, String, String, String, String, i64, String)> =
            sqlx::query_as(
                "SELECT agent_id,grant_id,principal_type,principal_subject_id,operation_id,grant_version,COALESCE(intent->>'resource','') FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND execution_id=$2"
            )
            .bind(tenant_id)
            .bind(claim.execution_id)
            .fetch_optional(&mut *tx)
            .await?;
        let Some((agent_id, grant_id, principal_type, subject_id, operation_id, grant_version, resource_id)) = intent else {
            tx.rollback().await?;
            return Ok(false);
        };
        if principal_type != "service" || resource_id.is_empty() {
            tx.rollback().await?;
            return Ok(false);
        }

        // Global lock order: verifier profile -> issuer -> workload -> certificate ->
        // agent -> invocation binding -> grant -> execution intent. Lifecycle/revocation
        // writers must use the same order for conflicting updates.
        // First discover the immutable relationship, then lock each mutable row
        // explicitly in the documented order. Every locked row is revalidated.
        let registry_keys: Option<(String, String, String)> = sqlx::query_as(
            "SELECT certificate_id, workload_id, issuer_id FROM aegis_authority.workload_certificates WHERE tenant_id=$1 AND environment=$2 AND dns_san=$3 AND certificate_fingerprint=$4"
        )
        .bind(tenant_id)
        .bind(expected_environment)
        .bind(&dns_san)
        .bind(&leaf_fingerprint)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((certificate_id, workload_id, issuer_id)) = registry_keys else {
            tx.rollback().await?;
            return Ok(false);
        };

        // Resolve the exact immutable verifier profile bound by the acceptor.
        // The configured anchor, not the peer-presented chain, selects the issuer.
        let profile_row: Option<(String, Vec<u8>)> = sqlx::query_as(
            "SELECT issuer_id, trust_anchor_sha256 FROM aegis_authority.workload_verifier_profiles WHERE tenant_id=$1 AND profile_id=$2 AND profile_version=$3 AND environment=$4 AND trust_anchor_sha256=$5 AND status='active' AND not_before <= clock_timestamp() AND not_after > clock_timestamp() FOR SHARE"
        )
        .bind(tenant_id)
        .bind(profile.id())
        .bind(i64::try_from(profile.version()).map_err(|_| IdentityError::InvalidTrustedContext)?)
        .bind(expected_environment)
        .bind(profile.trust_anchor_sha256().as_slice())
        .fetch_optional(&mut *tx)
        .await?;
        let Some((profile_issuer_id, configured_anchor)) = profile_row else {
            tx.rollback().await?;
            return Ok(false);
        };
        if profile_issuer_id != issuer_id {
            tx.rollback().await?;
            return Ok(false);
        }
        let issuer: Option<Vec<u8>> = sqlx::query_scalar(
            "SELECT certificate_fingerprint FROM aegis_authority.workload_trust_issuers WHERE tenant_id=$1 AND issuer_id=$2 AND environment=$3 AND status='active' AND not_before <= clock_timestamp() AND not_after > clock_timestamp() AND certificate_fingerprint=$4 FOR SHARE"
        )
        .bind(tenant_id)
        .bind(&issuer_id)
        .bind(expected_environment)
        .bind(&configured_anchor)
        .fetch_optional(&mut *tx)
        .await?;
        if issuer.is_none() {
            tx.rollback().await?;
            return Ok(false);
        }

        let workload: Option<(String, String)> = sqlx::query_as(
            "SELECT workload_id,principal_subject_id FROM aegis_authority.workload_identities WHERE tenant_id=$1 AND workload_id=$2 AND environment=$3 AND dns_san=$4 AND status='active' FOR SHARE"
        )
        .bind(tenant_id)
        .bind(&workload_id)
        .bind(expected_environment)
        .bind(&dns_san)
        .fetch_optional(&mut *tx)
        .await?;
        let Some((locked_workload_id, authenticated_subject)) = workload else {
            tx.rollback().await?;
            return Ok(false);
        };

        let certificate: Option<String> = sqlx::query_scalar(
            "SELECT certificate_id FROM aegis_authority.workload_certificates WHERE tenant_id=$1 AND certificate_id=$2 AND workload_id=$3 AND issuer_id=$4 AND environment=$5 AND dns_san=$6 AND certificate_fingerprint=$7 AND status='active' AND certificate_not_before <= clock_timestamp() AND certificate_not_after > clock_timestamp() AND registration_not_before <= clock_timestamp() AND registration_not_after > clock_timestamp() FOR SHARE"
        )
        .bind(tenant_id)
        .bind(&certificate_id)
        .bind(&locked_workload_id)
        .bind(&issuer_id)
        .bind(expected_environment)
        .bind(&dns_san)
        .bind(&leaf_fingerprint)
        .fetch_optional(&mut *tx)
        .await?;
        if certificate.is_none() {
            tx.rollback().await?;
            return Ok(false);
        }
        if authenticated_subject != subject_id {
            tx.rollback().await?;
            return Ok(false);
        }

        let principal = VerifiedExecutionPrincipal::from_verified_context(
            tenant_id.to_owned(),
            "service".to_owned(),
            authenticated_subject,
        ).map_err(|_| IdentityError::InvalidTrustedContext)?;

        let agent: Option<String> = sqlx::query_scalar(
            "SELECT agent_id FROM aegis_authority.agents WHERE tenant_id=$1 AND agent_id=$2 AND environment=$3 AND status='active' AND (expires_at IS NULL OR expires_at > clock_timestamp()) FOR SHARE"
        )
        .bind(tenant_id).bind(&agent_id).bind(expected_environment)
        .fetch_optional(&mut *tx).await?;
        let binding: Option<String> = sqlx::query_scalar(
            "SELECT binding_id FROM aegis_authority.agent_invocation_bindings WHERE tenant_id=$1 AND agent_id=$2 AND principal_type='service' AND subject_id=$3 AND environment=$4 AND not_before <= clock_timestamp() AND expires_at > clock_timestamp() AND revoked_at IS NULL FOR SHARE"
        )
        .bind(tenant_id).bind(&agent_id)
        .bind(&principal.subject_id).bind(expected_environment)
        .fetch_optional(&mut *tx).await?;
        let grant: Option<i64> = sqlx::query_scalar(
            "SELECT grant_version FROM aegis_authority.tool_grants WHERE tenant_id=$1 AND agent_id=$2 AND grant_id=$3 AND operation_id=$4 AND grant_version=$5 AND resource_scope @> jsonb_build_object('ids',jsonb_build_array($6::text)) AND not_before <= clock_timestamp() AND expires_at > clock_timestamp() AND revoked_at IS NULL FOR SHARE"
        )
        .bind(tenant_id).bind(&agent_id).bind(&grant_id)
        .bind(&operation_id).bind(grant_version).bind(&resource_id)
        .fetch_optional(&mut *tx).await?;
        if agent.is_none() || binding.is_none() || grant.is_none() {
            tx.rollback().await?;
            return Ok(false);
        }

        // Lock and re-read the intent only after the authority rows, then make
        // the conditional transition under the same transaction snapshot/locks.
        let current: Option<(String, String, String, String, String, i64, String)> = sqlx::query_as(
            "SELECT principal_type,principal_subject_id,agent_id,grant_id,operation_id,grant_version,COALESCE(intent->>'resource','') FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND execution_id=$2 AND status='leased' AND lease_owner=$3 AND fencing_token=$4 AND lease_expires_at > clock_timestamp() FOR UPDATE"
        )
        .bind(tenant_id).bind(claim.execution_id)
        .bind(&claim.lease_owner).bind(claim.fencing_token)
        .fetch_optional(&mut *tx).await?;
        let valid_intent = current.as_ref().is_some_and(
            |(kind, subject, agent, current_grant, current_operation, version, current_resource)| {
                kind == "service"
                    && subject == &principal.subject_id
                    && agent == &agent_id
                    && current_grant == &grant_id
                    && current_operation == &operation_id
                    && *version == grant_version
                    && current_resource == &resource_id
            },
        );
        if !valid_intent {
            tx.rollback().await?;
            return Ok(false);
        }

        let transitioned: Option<Uuid> = sqlx::query_scalar(
            "UPDATE aegis_authority.tool_execution_intents SET status='dispatching',dispatch_started_at=clock_timestamp(),updated_at=clock_timestamp() WHERE tenant_id=$1 AND execution_id=$2 AND status='leased' AND lease_owner=$3 AND fencing_token=$4 AND lease_expires_at > clock_timestamp() AND grant_version=$5 RETURNING execution_id"
        )
        .bind(tenant_id).bind(claim.execution_id)
        .bind(&claim.lease_owner).bind(claim.fencing_token).bind(grant_version)
        .fetch_optional(&mut *tx).await?;
        tx.commit().await?;
        Ok(transitioned.is_some())
    }

    /// Moves expired dispatch attempts to UNKNOWN rather than retrying them.
    /// A worker crash or timeout cannot prove whether the external side effect
    /// happened; provider-specific reconciliation must resolve these records.
    pub async fn recover_expired_dispatches(
        &self,
        principal: &VerifiedExecutionPrincipal,
        batch_size: i64,
    ) -> Result<u64, sqlx::Error> {
        if principal.principal_type != "service"
            || principal.tenant_id.trim().is_empty()
            || principal.subject_id.trim().is_empty()
            || !(1..=500).contains(&batch_size)
        {
            return Err(sqlx::Error::Protocol("invalid verified recovery context".into()));
        }
        let tenant_id = principal.tenant_id.as_str();
        let mut tx = self.pool.begin().await?;
        set_tenant(&mut tx, tenant_id).await?;
        let recovered: Vec<(Uuid, i64, String)> = sqlx::query_as(
            "WITH expired AS (SELECT tenant_id,execution_id,fencing_token,lease_owner FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND status='dispatching' AND lease_expires_at <= clock_timestamp() ORDER BY lease_expires_at FOR UPDATE SKIP LOCKED LIMIT $2), moved AS (UPDATE aegis_authority.tool_execution_intents i SET status='unknown',lease_owner=NULL,lease_expires_at=NULL,updated_at=clock_timestamp() FROM expired e WHERE i.tenant_id=e.tenant_id AND i.execution_id=e.execution_id RETURNING i.execution_id,e.fencing_token,e.lease_owner) SELECT execution_id,fencing_token,lease_owner FROM moved"
        )
        .bind(tenant_id).bind(batch_size)
        .fetch_all(&mut *tx).await?;
        for (execution_id, token, owner) in &recovered {
            sqlx::query(
                "INSERT INTO aegis_authority.tool_execution_lease_events (event_id,tenant_id,execution_id,fencing_token,lease_owner,event_type) VALUES ($1,$2,$3,$4,$5,'expired')"
            )
            .bind(Uuid::new_v4()).bind(tenant_id).bind(execution_id)
            .bind(token).bind(owner)
            .execute(&mut *tx).await?;
        }
        tx.commit().await?;
        Ok(recovered.len() as u64)
    }

    /// Revalidates the original verified principal and current persisted authority
    /// immediately before changing a leased intent to dispatching. This only
    /// records a durable boundary; it does not invoke a provider.
    pub async fn begin_dispatch(
        &self,
        principal: &VerifiedExecutionPrincipal,
        claim: &ClaimedExecution,
    ) -> Result<bool, sqlx::Error> {
        // Service workloads must use the certificate-derived atomic gate below.
        // Keep this legacy path available only for non-workload principals.
        if principal.principal_type == "service" {
            return Ok(false);
        }
        let mut tx = self.pool.begin().await?;
        set_tenant(&mut tx, &principal.tenant_id).await?;

        let row: Option<(String, String, String, String, String, i64, String)> = sqlx::query_as(
            "SELECT agent_id,grant_id,principal_type,principal_subject_id,operation_id,grant_version,COALESCE(intent->>'resource','') FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND execution_id=$2"
        )
        .bind(&principal.tenant_id).bind(claim.execution_id)
        .fetch_optional(&mut *tx).await?;
        let Some((agent_id, grant_id, principal_type, subject_id, operation_id, grant_version, resource_id)) = row else {
            tx.rollback().await?;
            return Ok(false);
        };
        if principal_type != principal.principal_type || subject_id != principal.subject_id
            || resource_id.is_empty()
        {
            tx.rollback().await?;
            return Ok(false);
        }

        // Keep the authorization lock order consistent with intent creation:
        // agent, invocation binding, grant, then conditional intent transition.
        let agent: Option<String> = sqlx::query_scalar(
            "SELECT agent_id FROM aegis_authority.agents WHERE tenant_id=$1 AND agent_id=$2 AND status='active' AND (expires_at IS NULL OR expires_at > clock_timestamp()) FOR SHARE"
        )
        .bind(&principal.tenant_id).bind(&agent_id)
        .fetch_optional(&mut *tx).await?;
        let binding: Option<String> = sqlx::query_scalar(
            "SELECT binding_id FROM aegis_authority.agent_invocation_bindings WHERE tenant_id=$1 AND agent_id=$2 AND principal_type=$3 AND subject_id=$4 AND not_before <= clock_timestamp() AND expires_at > clock_timestamp() AND revoked_at IS NULL FOR SHARE"
        )
        .bind(&principal.tenant_id).bind(&agent_id)
        .bind(&principal.principal_type).bind(&principal.subject_id)
        .fetch_optional(&mut *tx).await?;
        let grant: Option<i64> = sqlx::query_scalar(
            "SELECT grant_version FROM aegis_authority.tool_grants WHERE tenant_id=$1 AND agent_id=$2 AND grant_id=$3 AND operation_id=$4 AND grant_version=$5 AND resource_scope @> jsonb_build_object('ids',jsonb_build_array($6::text)) AND not_before <= clock_timestamp() AND expires_at > clock_timestamp() AND revoked_at IS NULL FOR SHARE"
        )
        .bind(&principal.tenant_id).bind(&agent_id).bind(&grant_id)
        .bind(&operation_id).bind(grant_version).bind(&resource_id)
        .fetch_optional(&mut *tx).await?;
        if agent.is_none() || binding.is_none() || grant.is_none() {
            tx.rollback().await?;
            return Ok(false);
        }

        let transitioned: Option<Uuid> = sqlx::query_scalar(
            "UPDATE aegis_authority.tool_execution_intents SET status='dispatching', dispatch_started_at=clock_timestamp(), updated_at=clock_timestamp() WHERE tenant_id=$1 AND execution_id=$2 AND status='leased' AND lease_owner=$3 AND fencing_token=$4 AND lease_expires_at > clock_timestamp() AND grant_version=$5 RETURNING execution_id"
        )
        .bind(&principal.tenant_id).bind(claim.execution_id)
        .bind(&claim.lease_owner).bind(claim.fencing_token).bind(grant_version)
        .fetch_optional(&mut *tx).await?;
        tx.commit().await?;
        Ok(transitioned.is_some())
    }
}


#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, Utc};
    use sqlx::postgres::PgPoolOptions;

    async fn pool() -> Option<PgPool> {
        let url = std::env::var("DATABASE_URL").ok()?;
        Some(PgPoolOptions::new().max_connections(5).connect(&url).await.expect("connect disposable PostgreSQL"))
    }

    // Claims one named fixture intent without allowing an older expired lease
    // from another assertion in this integration test to be reclaimed first.
    async fn claim_specific_for_test(
        pool: &PgPool,
        tenant_id: &str,
        execution_id: Uuid,
        worker_id: &str,
    ) -> ClaimedExecution {
        let mut tx = pool.begin().await.expect("begin targeted test lease");
        set_tenant(&mut tx, tenant_id).await.expect("set targeted test lease tenant");
        let token: i64 = sqlx::query_scalar(
            "UPDATE aegis_authority.tool_execution_intents
             SET status='leased', lease_owner=$3,
                 lease_expires_at=clock_timestamp()+interval '60 seconds',
                 fencing_token=fencing_token+1, updated_at=clock_timestamp()
             WHERE tenant_id=$1 AND execution_id=$2 AND status='pending'
             RETURNING fencing_token"
        ).bind(tenant_id).bind(execution_id).bind(worker_id)
         .fetch_one(&mut *tx).await.expect("claim exact pending test intent");
        sqlx::query(
            "INSERT INTO aegis_authority.tool_execution_lease_events
             (event_id,tenant_id,execution_id,fencing_token,lease_owner,event_type)
             VALUES ($1,$2,$3,$4,$5,'acquired')"
        ).bind(Uuid::new_v4()).bind(tenant_id).bind(execution_id).bind(token).bind(worker_id)
         .execute(&mut *tx).await.expect("record targeted test lease event");
        tx.commit().await.expect("commit targeted test lease");
        ClaimedExecution { execution_id, fencing_token: token, lease_owner: worker_id.to_owned() }
    }

    #[tokio::test]
    async fn legacy_dispatch_rejects_service_principal_without_database_access() {
        let pool = PgPoolOptions::new()
            .connect_lazy("postgres://unused:unused@127.0.0.1:1/unused")
            .expect("lazy pool");
        let repo = PostgresExecutionRepository::new(pool);
        let principal = VerifiedExecutionPrincipal::from_verified_context(
            "tenant-test".into(),
            "service".into(),
            "service:worker-test".into(),
        ).expect("verified service principal");
        let claim = ClaimedExecution {
            execution_id: Uuid::new_v4(),
            fencing_token: 1,
            lease_owner: "worker-test".into(),
        };
        assert!(!repo.begin_dispatch(&principal, &claim).await
            .expect("legacy path denies service principal before DB access"));
    }

    #[tokio::test]
    async fn concurrent_certificate_revocation_wins_before_dispatch_linearization() {
        let Some(pool) = pool().await else { return };
        let (raw_connection, client_der) =
            crate::workload_identity_repository::tests::authenticated_hybrid_peer();
        let suffix = Uuid::new_v4().to_string();
        let tenant_id = format!("atomic-tenant-{suffix}");
        let issuer_id = format!("issuer-{suffix}");
        let workload_id = format!("workload-{suffix}");
        let certificate_id = format!("certificate-{suffix}");
        let agent_id = format!("agent-{suffix}");
        let binding_id = format!("binding-{suffix}");
        let grant_id = format!("grant-{suffix}");
        let subject_id = "worker-service".to_owned();
        let fingerprint = crate::workload_identity_repository::tests::sha256_for_test(&client_der);
        let anchor: [u8; 32] = fingerprint.as_slice().try_into().expect("32-byte trust anchor fingerprint");
        let connection = crate::authenticated_workload_connection::AuthenticatedWorkloadConnection::from_test_connection(
            raw_connection, tenant_id.clone(), "prod".into(), "test-profile".into(), 1, anchor,
        );
        let principal = VerifiedExecutionPrincipal::from_verified_context(
            tenant_id.clone(), "service".into(), subject_id.clone()
        ).expect("verified service principal");

        let mut fixture = pool.begin().await.expect("begin fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_trust_issuers (tenant_id,issuer_id,environment,trust_domain,issuer_name,certificate_fingerprint,status,not_before,not_after,created_by) VALUES ($1,$2,'prod','workloads.example','test-root',$3,'active',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&issuer_id).bind(fingerprint.clone())
         .execute(&mut *fixture).await.expect("insert issuer");
        fixture.commit().await.expect("commit trust issuer before profile allocation");
        let registrar = crate::postgres_verifier_profile_repository::VerifiedRegistrarContext
            ::from_verified_server_context(tenant_id.clone(), format!("human:registrar-{suffix}"))
            .expect("verified registrar context");
        let profile_repository =
            crate::postgres_verifier_profile_repository::PostgresVerifierProfileRepository::new(pool.clone());
        let registered = profile_repository.reserve_and_register(
            &registrar,
            &crate::postgres_verifier_profile_repository::NewVerifierProfile {
                profile_id: "test-profile".into(),
                issuer_id: issuer_id.clone(),
                environment: "prod".into(),
                trust_anchor_sha256: anchor,
                not_before: chrono::Utc::now() - chrono::Duration::hours(1),
                not_after: chrono::Utc::now() + chrono::Duration::hours(1),
                reason_code: format!("dispatch-test-{suffix}"),
            },
        ).await.expect("reserve and register verifier profile");
        assert_eq!(registered.profile_version, 1);
        let lifecycle =
            crate::postgres_verifier_profile_lifecycle::PostgresVerifierProfileLifecycleRepository::new(pool.clone());
        let lifecycle_context =
            crate::postgres_verifier_profile_lifecycle::VerifiedProfileLifecycleContext
                ::from_verified_server_context(
                    tenant_id.clone(),
                    format!("human:profile-admin-{suffix}"),
                    [
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Activate,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Disable,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Revoke,
                    ],
                ).expect("authorized lifecycle context");
        lifecycle.activate(
            &lifecycle_context, "test-profile", 1, 1,
            &format!("activate-test-profile-{suffix}"),
            &format!("corr-activate-test-profile-{suffix}"),
        ).await.expect("activate exact verifier profile");

        let mut fixture = pool.begin().await.expect("begin workload fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set workload fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_identities (tenant_id,workload_id,principal_subject_id,environment,dns_san,status,created_by) VALUES ($1,$2,$3,'prod','worker.prod.workloads.example','active','test')"
        ).bind(&tenant_id).bind(&workload_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert workload");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_certificates (tenant_id,certificate_id,workload_id,issuer_id,environment,dns_san,certificate_serial_hex,certificate_fingerprint,certificate_not_before,certificate_not_after,registration_not_before,registration_not_after,status,activated_at,created_by) VALUES ($1,$2,$3,$4,'prod','worker.prod.workloads.example','01',$5,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '2 hours',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','active',clock_timestamp(),'test')"
        ).bind(&tenant_id).bind(&certificate_id).bind(&workload_id).bind(&issuer_id).bind(fingerprint)
         .execute(&mut *fixture).await.expect("insert certificate");
        sqlx::query(
            "INSERT INTO aegis_authority.agents (tenant_id,agent_id,display_name,purpose,owner_subject_id,agent_type,environment,status,model_policy_id) VALUES ($1,$2,'Atomic dispatch test','Test workload dispatch','owner','service','prod','active','model-policy:test')"
        ).bind(&tenant_id).bind(&agent_id)
         .execute(&mut *fixture).await.expect("insert agent");
        sqlx::query(
            "INSERT INTO aegis_authority.agent_invocation_bindings (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,not_before,expires_at,created_by) VALUES ($1,$2,$3,'service',$4,'prod',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&binding_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert binding");
        sqlx::query(
            "INSERT INTO aegis_authority.tool_grants (tenant_id,agent_id,grant_id,grant_version,tool_id,operation_id,schema_version,side_effect_class,resource_scope,constraints,not_before,expires_at,created_by) VALUES ($1,$2,$3,1,'inventory.read','list',1,'read',$4,'{}'::jsonb,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&grant_id)
         .bind(serde_json::json!({"ids":["app:crm"]}))
         .execute(&mut *fixture).await.expect("insert grant");
        fixture.commit().await.expect("commit fixture");

        let repo = PostgresExecutionRepository::new(pool.clone());
        let intent = NewExecutionIntent {
            agent_id: agent_id.clone(),
            grant_id,
            operation_id: "list".into(),
            resource_id: "app:crm".into(),
            idempotency_key: format!("atomic-gate-{suffix}"),
            request_digest: [9u8; 32],
            intent: serde_json::json!({"resource":"app:crm"}),
        };
        let created = repo.create_intent(&principal, &intent).await.expect("create service intent");
        let claim = repo.claim_one(&principal, 60).await
            .expect("claim intent").expect("one claim");

        // Hold the certificate row in an uncommitted revocation. The dispatch
        // gate must block on its FOR SHARE lock, then observe the committed
        // revoked state and refuse the leased -> dispatching transition.
        let mut revoke = pool.begin().await.expect("begin concurrent suspension");
        set_tenant(&mut revoke, &tenant_id).await.expect("set revocation tenant");
        sqlx::query(
            "UPDATE aegis_authority.workload_certificates SET status='revoked',revoked_at=clock_timestamp(),updated_at=clock_timestamp() WHERE tenant_id=$1 AND certificate_id=$2"
        ).bind(&tenant_id).bind(&certificate_id)
         .execute(&mut *revoke).await.expect("stage certificate revocation");

        // Use the exact authenticated connection whose leaf certificate is
        // registered in this fixture. A fresh helper connection would carry a
        // different ephemeral certificate and be rejected before reaching the
        // certificate-row lock under test.
        let gate_pool = pool.clone();
        let gate = tokio::spawn(async move {
            PostgresExecutionRepository::new(gate_pool)
                .begin_dispatch_with_authenticated_workload(&connection, &claim)
                .await
        });

        let wait_for_lock = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%workload_certificates%' AND query LIKE '%FOR SHARE%')"
                ).fetch_one(&pool).await.expect("inspect PostgreSQL lock wait");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(wait_for_lock.is_ok(), "dispatch gate should wait on the revocation row lock");

        revoke.commit().await.expect("commit suspension");
        assert!(matches!(gate.await.expect("join dispatch gate"), Ok(false)),
            "dispatch must be denied after concurrent revocation commits");

        let mut cleanup = pool.begin().await.expect("begin fixture cleanup");
        set_tenant(&mut cleanup, &tenant_id).await.expect("set cleanup tenant");
        sqlx::query("DELETE FROM aegis_authority.workload_certificates WHERE tenant_id=$1 AND certificate_id=$2")
            .bind(&tenant_id).bind(&certificate_id).execute(&mut *cleanup).await.expect("delete certificate");
        sqlx::query("DELETE FROM aegis_authority.workload_identities WHERE tenant_id=$1 AND workload_id=$2")
            .bind(&tenant_id).bind(&workload_id).execute(&mut *cleanup).await.expect("delete workload");
        cleanup.commit().await.expect("commit cleanup");
        let _ = created;
        pool.close().await;
    }

    #[tokio::test]
    async fn concurrent_grant_revocation_wins_before_dispatch_linearization() {
        let Some(pool) = pool().await else { return };
        let (raw_connection, client_der) =
            crate::workload_identity_repository::tests::authenticated_hybrid_peer();
        let suffix = Uuid::new_v4().to_string();
        let tenant_id = format!("atomic-tenant-{suffix}");
        let issuer_id = format!("issuer-{suffix}");
        let workload_id = format!("workload-{suffix}");
        let certificate_id = format!("certificate-{suffix}");
        let agent_id = format!("agent-{suffix}");
        let binding_id = format!("binding-{suffix}");
        let grant_id = format!("grant-{suffix}");
        let subject_id = "worker-service".to_owned();
        let fingerprint = crate::workload_identity_repository::tests::sha256_for_test(&client_der);
        let anchor: [u8; 32] = fingerprint.as_slice().try_into().expect("32-byte trust anchor fingerprint");
        let connection = crate::authenticated_workload_connection::AuthenticatedWorkloadConnection::from_test_connection(
            raw_connection, tenant_id.clone(), "prod".into(), "test-profile".into(), 1, anchor,
        );
        let principal = VerifiedExecutionPrincipal::from_verified_context(
            tenant_id.clone(), "service".into(), subject_id.clone()
        ).expect("verified service principal");

        let mut fixture = pool.begin().await.expect("begin fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_trust_issuers (tenant_id,issuer_id,environment,trust_domain,issuer_name,certificate_fingerprint,status,not_before,not_after,created_by) VALUES ($1,$2,'prod','workloads.example','test-root',$3,'active',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&issuer_id).bind(fingerprint.clone())
         .execute(&mut *fixture).await.expect("insert issuer");
        fixture.commit().await.expect("commit trust issuer before profile allocation");
        let registrar = crate::postgres_verifier_profile_repository::VerifiedRegistrarContext
            ::from_verified_server_context(tenant_id.clone(), format!("human:registrar-{suffix}"))
            .expect("verified registrar context");
        let profile_repository =
            crate::postgres_verifier_profile_repository::PostgresVerifierProfileRepository::new(pool.clone());
        let registered = profile_repository.reserve_and_register(
            &registrar,
            &crate::postgres_verifier_profile_repository::NewVerifierProfile {
                profile_id: "test-profile".into(),
                issuer_id: issuer_id.clone(),
                environment: "prod".into(),
                trust_anchor_sha256: anchor,
                not_before: chrono::Utc::now() - chrono::Duration::hours(1),
                not_after: chrono::Utc::now() + chrono::Duration::hours(1),
                reason_code: format!("dispatch-test-{suffix}"),
            },
        ).await.expect("reserve and register verifier profile");
        assert_eq!(registered.profile_version, 1);
        let lifecycle =
            crate::postgres_verifier_profile_lifecycle::PostgresVerifierProfileLifecycleRepository::new(pool.clone());
        let lifecycle_context =
            crate::postgres_verifier_profile_lifecycle::VerifiedProfileLifecycleContext
                ::from_verified_server_context(
                    tenant_id.clone(),
                    format!("human:profile-admin-{suffix}"),
                    [
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Activate,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Disable,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Revoke,
                    ],
                ).expect("authorized lifecycle context");
        lifecycle.activate(
            &lifecycle_context, "test-profile", 1, 1,
            &format!("activate-test-profile-{suffix}"),
            &format!("corr-activate-test-profile-{suffix}"),
        ).await.expect("activate exact verifier profile");

        let mut fixture = pool.begin().await.expect("begin workload fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set workload fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_identities (tenant_id,workload_id,principal_subject_id,environment,dns_san,status,created_by) VALUES ($1,$2,$3,'prod','worker.prod.workloads.example','active','test')"
        ).bind(&tenant_id).bind(&workload_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert workload");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_certificates (tenant_id,certificate_id,workload_id,issuer_id,environment,dns_san,certificate_serial_hex,certificate_fingerprint,certificate_not_before,certificate_not_after,registration_not_before,registration_not_after,status,activated_at,created_by) VALUES ($1,$2,$3,$4,'prod','worker.prod.workloads.example','01',$5,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '2 hours',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','active',clock_timestamp(),'test')"
        ).bind(&tenant_id).bind(&certificate_id).bind(&workload_id).bind(&issuer_id).bind(fingerprint)
         .execute(&mut *fixture).await.expect("insert certificate");
        sqlx::query(
            "INSERT INTO aegis_authority.agents (tenant_id,agent_id,display_name,purpose,owner_subject_id,agent_type,environment,status,model_policy_id) VALUES ($1,$2,'Atomic dispatch test','Test workload dispatch','owner','service','prod','active','model-policy:test')"
        ).bind(&tenant_id).bind(&agent_id)
         .execute(&mut *fixture).await.expect("insert agent");
        sqlx::query(
            "INSERT INTO aegis_authority.agent_invocation_bindings (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,not_before,expires_at,created_by) VALUES ($1,$2,$3,'service',$4,'prod',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&binding_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert binding");
        sqlx::query(
            "INSERT INTO aegis_authority.tool_grants (tenant_id,agent_id,grant_id,grant_version,tool_id,operation_id,schema_version,side_effect_class,resource_scope,constraints,not_before,expires_at,created_by) VALUES ($1,$2,$3,1,'inventory.read','list',1,'read',$4,'{}'::jsonb,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&grant_id)
         .bind(serde_json::json!({"ids":["app:crm"]}))
         .execute(&mut *fixture).await.expect("insert grant");
        fixture.commit().await.expect("commit fixture");

        let repo = PostgresExecutionRepository::new(pool.clone());
        let intent = NewExecutionIntent {
            agent_id: agent_id.clone(),
            grant_id: grant_id.clone(),
            operation_id: "list".into(),
            resource_id: "app:crm".into(),
            idempotency_key: format!("atomic-gate-{suffix}"),
            request_digest: [9u8; 32],
            intent: serde_json::json!({"resource":"app:crm"}),
        };
        let created = repo.create_intent(&principal, &intent).await.expect("create service intent");
        let claim = repo.claim_one(&principal, 60).await
            .expect("claim intent").expect("one claim");

        // Hold the grant row in an uncommitted revocation. The dispatch gate must
        // block on its FOR SHARE lock, then observe the committed revoked state
        // and refuse the leased -> dispatching transition.
        let mut revoke = pool.begin().await.expect("begin concurrent revocation");
        set_tenant(&mut revoke, &tenant_id).await.expect("set revocation tenant");
        sqlx::query(
            "UPDATE aegis_authority.tool_grants SET revoked_at=clock_timestamp() WHERE tenant_id=$1 AND grant_id=$2"
        ).bind(&tenant_id).bind(&grant_id)
         .execute(&mut *revoke).await.expect("stage grant revocation");

        // Use the exact authenticated connection whose leaf certificate is
        // registered in this fixture. A fresh helper connection would carry a
        // different ephemeral certificate and be rejected before reaching the
        // certificate-row lock under test.
        let gate_pool = pool.clone();
        let gate = tokio::spawn(async move {
            PostgresExecutionRepository::new(gate_pool)
                .begin_dispatch_with_authenticated_workload(&connection, &claim)
                .await
        });

        let wait_for_lock = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%tool_grants%' AND query LIKE '%FOR SHARE%')"
                ).fetch_one(&pool).await.expect("inspect PostgreSQL lock wait");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(wait_for_lock.is_ok(), "dispatch gate should wait on the grant revocation row lock");

        revoke.commit().await.expect("commit revocation");
        assert!(matches!(gate.await.expect("join dispatch gate"), Ok(false)),
            "dispatch must be denied after concurrent grant revocation commits");

        let mut cleanup = pool.begin().await.expect("begin fixture cleanup");
        set_tenant(&mut cleanup, &tenant_id).await.expect("set cleanup tenant");
        sqlx::query("DELETE FROM aegis_authority.workload_certificates WHERE tenant_id=$1 AND certificate_id=$2")
            .bind(&tenant_id).bind(&certificate_id).execute(&mut *cleanup).await.expect("delete certificate");
        sqlx::query("DELETE FROM aegis_authority.workload_identities WHERE tenant_id=$1 AND workload_id=$2")
            .bind(&tenant_id).bind(&workload_id).execute(&mut *cleanup).await.expect("delete workload");
        cleanup.commit().await.expect("commit cleanup");
        let _ = created;
        pool.close().await;
    }

    #[tokio::test]
    async fn concurrent_binding_revocation_wins_before_dispatch_linearization() {
        let Some(pool) = pool().await else { return };
        let (raw_connection, client_der) =
            crate::workload_identity_repository::tests::authenticated_hybrid_peer();
        let suffix = Uuid::new_v4().to_string();
        let tenant_id = format!("atomic-tenant-{suffix}");
        let issuer_id = format!("issuer-{suffix}");
        let workload_id = format!("workload-{suffix}");
        let certificate_id = format!("certificate-{suffix}");
        let agent_id = format!("agent-{suffix}");
        let binding_id = format!("binding-{suffix}");
        let grant_id = format!("grant-{suffix}");
        let subject_id = "worker-service".to_owned();
        let fingerprint = crate::workload_identity_repository::tests::sha256_for_test(&client_der);
        let anchor: [u8; 32] = fingerprint.as_slice().try_into().expect("32-byte trust anchor fingerprint");
        let connection = crate::authenticated_workload_connection::AuthenticatedWorkloadConnection::from_test_connection(
            raw_connection, tenant_id.clone(), "prod".into(), "test-profile".into(), 1, anchor,
        );
        let principal = VerifiedExecutionPrincipal::from_verified_context(
            tenant_id.clone(), "service".into(), subject_id.clone()
        ).expect("verified service principal");

        let mut fixture = pool.begin().await.expect("begin fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_trust_issuers (tenant_id,issuer_id,environment,trust_domain,issuer_name,certificate_fingerprint,status,not_before,not_after,created_by) VALUES ($1,$2,'prod','workloads.example','test-root',$3,'active',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&issuer_id).bind(fingerprint.clone())
         .execute(&mut *fixture).await.expect("insert issuer");
        fixture.commit().await.expect("commit trust issuer before profile allocation");
        let registrar = crate::postgres_verifier_profile_repository::VerifiedRegistrarContext
            ::from_verified_server_context(tenant_id.clone(), format!("human:registrar-{suffix}"))
            .expect("verified registrar context");
        let profile_repository =
            crate::postgres_verifier_profile_repository::PostgresVerifierProfileRepository::new(pool.clone());
        let registered = profile_repository.reserve_and_register(
            &registrar,
            &crate::postgres_verifier_profile_repository::NewVerifierProfile {
                profile_id: "test-profile".into(),
                issuer_id: issuer_id.clone(),
                environment: "prod".into(),
                trust_anchor_sha256: anchor,
                not_before: chrono::Utc::now() - chrono::Duration::hours(1),
                not_after: chrono::Utc::now() + chrono::Duration::hours(1),
                reason_code: format!("dispatch-test-{suffix}"),
            },
        ).await.expect("reserve and register verifier profile");
        assert_eq!(registered.profile_version, 1);
        let lifecycle =
            crate::postgres_verifier_profile_lifecycle::PostgresVerifierProfileLifecycleRepository::new(pool.clone());
        let lifecycle_context =
            crate::postgres_verifier_profile_lifecycle::VerifiedProfileLifecycleContext
                ::from_verified_server_context(
                    tenant_id.clone(),
                    format!("human:profile-admin-{suffix}"),
                    [
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Activate,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Disable,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Revoke,
                    ],
                ).expect("authorized lifecycle context");
        lifecycle.activate(
            &lifecycle_context, "test-profile", 1, 1,
            &format!("activate-test-profile-{suffix}"),
            &format!("corr-activate-test-profile-{suffix}"),
        ).await.expect("activate exact verifier profile");

        let mut fixture = pool.begin().await.expect("begin workload fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set workload fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_identities (tenant_id,workload_id,principal_subject_id,environment,dns_san,status,created_by) VALUES ($1,$2,$3,'prod','worker.prod.workloads.example','active','test')"
        ).bind(&tenant_id).bind(&workload_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert workload");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_certificates (tenant_id,certificate_id,workload_id,issuer_id,environment,dns_san,certificate_serial_hex,certificate_fingerprint,certificate_not_before,certificate_not_after,registration_not_before,registration_not_after,status,activated_at,created_by) VALUES ($1,$2,$3,$4,'prod','worker.prod.workloads.example','01',$5,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '2 hours',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','active',clock_timestamp(),'test')"
        ).bind(&tenant_id).bind(&certificate_id).bind(&workload_id).bind(&issuer_id).bind(fingerprint)
         .execute(&mut *fixture).await.expect("insert certificate");
        sqlx::query(
            "INSERT INTO aegis_authority.agents (tenant_id,agent_id,display_name,purpose,owner_subject_id,agent_type,environment,status,model_policy_id) VALUES ($1,$2,'Atomic dispatch test','Test workload dispatch','owner','service','prod','active','model-policy:test')"
        ).bind(&tenant_id).bind(&agent_id)
         .execute(&mut *fixture).await.expect("insert agent");
        sqlx::query(
            "INSERT INTO aegis_authority.agent_invocation_bindings (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,not_before,expires_at,created_by) VALUES ($1,$2,$3,'service',$4,'prod',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&binding_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert binding");
        sqlx::query(
            "INSERT INTO aegis_authority.tool_grants (tenant_id,agent_id,grant_id,grant_version,tool_id,operation_id,schema_version,side_effect_class,resource_scope,constraints,not_before,expires_at,created_by) VALUES ($1,$2,$3,1,'inventory.read','list',1,'read',$4,'{}'::jsonb,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&grant_id)
         .bind(serde_json::json!({"ids":["app:crm"]}))
         .execute(&mut *fixture).await.expect("insert grant");
        fixture.commit().await.expect("commit fixture");

        let repo = PostgresExecutionRepository::new(pool.clone());
        let intent = NewExecutionIntent {
            agent_id: agent_id.clone(),
            grant_id: grant_id.clone(),
            operation_id: "list".into(),
            resource_id: "app:crm".into(),
            idempotency_key: format!("atomic-gate-{suffix}"),
            request_digest: [9u8; 32],
            intent: serde_json::json!({"resource":"app:crm"}),
        };
        let created = repo.create_intent(&principal, &intent).await.expect("create service intent");
        let claim = repo.claim_one(&principal, 60).await
            .expect("claim intent").expect("one claim");

        // Hold the invocation-binding row in an uncommitted revocation. The dispatch gate must
        // block on its FOR SHARE lock, then observe the committed revoked state
        // and refuse the leased -> dispatching transition.
        let mut revoke = pool.begin().await.expect("begin concurrent revocation");
        set_tenant(&mut revoke, &tenant_id).await.expect("set revocation tenant");
        sqlx::query(
            "UPDATE aegis_authority.agent_invocation_bindings SET revoked_at=clock_timestamp() WHERE tenant_id=$1 AND agent_id=$2 AND principal_type='service' AND subject_id=$3 AND environment='prod' AND revoked_at IS NULL"
        ).bind(&tenant_id).bind(&agent_id).bind(&subject_id)
         .execute(&mut *revoke).await.expect("stage invocation-binding revocation");

        // Use the exact authenticated connection whose leaf certificate is
        // registered in this fixture. A fresh helper connection would carry a
        // different ephemeral certificate and be rejected before reaching the
        // certificate-row lock under test.
        let gate_pool = pool.clone();
        let gate = tokio::spawn(async move {
            PostgresExecutionRepository::new(gate_pool)
                .begin_dispatch_with_authenticated_workload(&connection, &claim)
                .await
        });

        let wait_for_lock = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%agent_invocation_bindings%' AND query LIKE '%FOR SHARE%')"
                ).fetch_one(&pool).await.expect("inspect PostgreSQL lock wait");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(wait_for_lock.is_ok(), "dispatch gate should wait on the invocation-binding revocation row lock");

        revoke.commit().await.expect("commit revocation");
        assert!(matches!(gate.await.expect("join dispatch gate"), Ok(false)),
            "dispatch must be denied after concurrent invocation-binding revocation commits");

        let mut cleanup = pool.begin().await.expect("begin fixture cleanup");
        set_tenant(&mut cleanup, &tenant_id).await.expect("set cleanup tenant");
        sqlx::query("DELETE FROM aegis_authority.workload_certificates WHERE tenant_id=$1 AND certificate_id=$2")
            .bind(&tenant_id).bind(&certificate_id).execute(&mut *cleanup).await.expect("delete certificate");
        sqlx::query("DELETE FROM aegis_authority.workload_identities WHERE tenant_id=$1 AND workload_id=$2")
            .bind(&tenant_id).bind(&workload_id).execute(&mut *cleanup).await.expect("delete workload");
        cleanup.commit().await.expect("commit cleanup");
        let _ = created;
        pool.close().await;
    }

    #[tokio::test]
    async fn concurrent_tool_grant_revocation_waits_for_dispatch_linearization() {
        let Some(pool) = pool().await else { return };
        let (raw_connection, client_der) =
            crate::workload_identity_repository::tests::authenticated_hybrid_peer();
        let suffix = Uuid::new_v4().to_string();
        let tenant_id = format!("atomic-tenant-{suffix}");
        let issuer_id = format!("issuer-{suffix}");
        let workload_id = format!("workload-{suffix}");
        let certificate_id = format!("certificate-{suffix}");
        let agent_id = format!("agent-{suffix}");
        let binding_id = format!("binding-{suffix}");
        let grant_id = format!("grant-{suffix}");
        let subject_id = "worker-service".to_owned();
        let fingerprint = crate::workload_identity_repository::tests::sha256_for_test(&client_der);
        let anchor: [u8; 32] = fingerprint.as_slice().try_into().expect("32-byte trust anchor fingerprint");
        let connection = crate::authenticated_workload_connection::AuthenticatedWorkloadConnection::from_test_connection(
            raw_connection, tenant_id.clone(), "prod".into(), "test-profile".into(), 1, anchor,
        );
        let principal = VerifiedExecutionPrincipal::from_verified_context(
            tenant_id.clone(), "service".into(), subject_id.clone()
        ).expect("verified service principal");

        let mut fixture = pool.begin().await.expect("begin fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_trust_issuers (tenant_id,issuer_id,environment,trust_domain,issuer_name,certificate_fingerprint,status,not_before,not_after,created_by) VALUES ($1,$2,'prod','workloads.example','test-root',$3,'active',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&issuer_id).bind(fingerprint.clone())
         .execute(&mut *fixture).await.expect("insert issuer");
        fixture.commit().await.expect("commit trust issuer before profile allocation");
        let registrar = crate::postgres_verifier_profile_repository::VerifiedRegistrarContext
            ::from_verified_server_context(tenant_id.clone(), format!("human:registrar-{suffix}"))
            .expect("verified registrar context");
        let profile_repository =
            crate::postgres_verifier_profile_repository::PostgresVerifierProfileRepository::new(pool.clone());
        let registered = profile_repository.reserve_and_register(
            &registrar,
            &crate::postgres_verifier_profile_repository::NewVerifierProfile {
                profile_id: "test-profile".into(),
                issuer_id: issuer_id.clone(),
                environment: "prod".into(),
                trust_anchor_sha256: anchor,
                not_before: chrono::Utc::now() - chrono::Duration::hours(1),
                not_after: chrono::Utc::now() + chrono::Duration::hours(1),
                reason_code: format!("dispatch-test-{suffix}"),
            },
        ).await.expect("reserve and register verifier profile");
        assert_eq!(registered.profile_version, 1);
        let lifecycle =
            crate::postgres_verifier_profile_lifecycle::PostgresVerifierProfileLifecycleRepository::new(pool.clone());
        let lifecycle_context =
            crate::postgres_verifier_profile_lifecycle::VerifiedProfileLifecycleContext
                ::from_verified_server_context(
                    tenant_id.clone(),
                    format!("human:profile-admin-{suffix}"),
                    [
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Activate,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Disable,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Revoke,
                    ],
                ).expect("authorized lifecycle context");
        lifecycle.activate(
            &lifecycle_context, "test-profile", 1, 1,
            &format!("activate-test-profile-{suffix}"),
            &format!("corr-activate-test-profile-{suffix}"),
        ).await.expect("activate exact verifier profile");

        let mut fixture = pool.begin().await.expect("begin workload fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set workload fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_identities (tenant_id,workload_id,principal_subject_id,environment,dns_san,status,created_by) VALUES ($1,$2,$3,'prod','worker.prod.workloads.example','active','test')"
        ).bind(&tenant_id).bind(&workload_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert workload");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_certificates (tenant_id,certificate_id,workload_id,issuer_id,environment,dns_san,certificate_serial_hex,certificate_fingerprint,certificate_not_before,certificate_not_after,registration_not_before,registration_not_after,status,activated_at,created_by) VALUES ($1,$2,$3,$4,'prod','worker.prod.workloads.example','01',$5,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '2 hours',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','active',clock_timestamp(),'test')"
        ).bind(&tenant_id).bind(&certificate_id).bind(&workload_id).bind(&issuer_id).bind(fingerprint)
         .execute(&mut *fixture).await.expect("insert certificate");
        sqlx::query(
            "INSERT INTO aegis_authority.agents (tenant_id,agent_id,display_name,purpose,owner_subject_id,agent_type,environment,status,model_policy_id) VALUES ($1,$2,'Atomic dispatch test','Test workload dispatch','owner','service','prod','active','model-policy:test')"
        ).bind(&tenant_id).bind(&agent_id)
         .execute(&mut *fixture).await.expect("insert agent");
        sqlx::query(
            "INSERT INTO aegis_authority.agent_invocation_bindings (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,not_before,expires_at,created_by) VALUES ($1,$2,$3,'service',$4,'prod',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&binding_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert binding");
        sqlx::query(
            "INSERT INTO aegis_authority.tool_grants (tenant_id,agent_id,grant_id,grant_version,tool_id,operation_id,schema_version,side_effect_class,resource_scope,constraints,not_before,expires_at,created_by) VALUES ($1,$2,$3,1,'inventory.read','list',1,'read',$4,'{}'::jsonb,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&grant_id)
         .bind(serde_json::json!({"ids":["app:crm"]}))
         .execute(&mut *fixture).await.expect("insert grant");
        fixture.commit().await.expect("commit fixture");

        let repo = PostgresExecutionRepository::new(pool.clone());
        let intent = NewExecutionIntent {
            agent_id: agent_id.clone(),
            grant_id: grant_id.clone(),
            operation_id: "list".into(),
            resource_id: "app:crm".into(),
            idempotency_key: format!("atomic-gate-{suffix}"),
            request_digest: [9u8; 32],
            intent: serde_json::json!({"resource":"app:crm"}),
        };
        let created = repo.create_intent(&principal, &intent).await.expect("create service intent");
        let claim = repo.claim_one(&principal, 60).await
            .expect("claim intent").expect("one claim");

        // Hold the intent row so dispatch pauses only after acquiring the
        // active grant's FOR SHARE lock. A concurrent grant revocation must wait
        // until the durable dispatch transition commits.
        let mut intent_blocker = pool.begin().await.expect("begin dispatch intent blocker");
        set_tenant(&mut intent_blocker, &tenant_id).await.expect("set dispatch blocker tenant");
        sqlx::query(
            "UPDATE aegis_authority.tool_execution_intents SET updated_at=updated_at WHERE tenant_id=$1 AND execution_id=$2"
        ).bind(&tenant_id).bind(claim.execution_id)
         .execute(&mut *intent_blocker).await.expect("hold execution intent row");

        let gate_pool = pool.clone();
        let gate = tokio::spawn(async move {
            PostgresExecutionRepository::new(gate_pool)
                .begin_dispatch_with_authenticated_workload(&connection, &claim)
                .await
        });
        let dispatch_waiting = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%tool_execution_intents%' AND query LIKE '%FOR UPDATE%')"
                ).fetch_one(&pool).await.expect("inspect dispatch intent lock wait");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(dispatch_waiting.is_ok(),
            "dispatch must reach the intent transition while retaining the active-grant share lock");

        let mut suspend = pool.begin().await.expect("begin grant revocation after dispatch lock");
        set_tenant(&mut suspend, &tenant_id).await.expect("set grant revocation tenant");
        let revoke_pool = pool.clone();
        let revoke_tenant = tenant_id.clone();
        let revoke_agent = agent_id.clone();
        let revoke_grant_id = grant_id.clone();
        let revoke_task = tokio::spawn(async move {
            sqlx::query(
                "UPDATE aegis_authority.tool_grants SET revoked_at=clock_timestamp() WHERE tenant_id=$1 AND agent_id=$2 AND grant_id=$3 AND revoked_at IS NULL"
            ).bind(&revoke_tenant).bind(&revoke_agent).bind(&revoke_grant_id)
             .execute(&mut *suspend).await?;
            suspend.commit().await
        });
        let revocation_waiting = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%UPDATE aegis_authority.tool_grants%')"
                ).fetch_one(&revoke_pool).await.expect("inspect grant revocation lock wait");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(revocation_waiting.is_ok(),
            "grant revocation must wait while dispatch holds the grant share lock");

        intent_blocker.commit().await.expect("release dispatch intent blocker");
        assert!(matches!(gate.await.expect("join dispatch gate"), Ok(true)),
            "dispatch that acquired authority locks first must commit its durable transition");
        revoke_task.await.expect("join delayed grant revocation")
            .expect("grant revocation commits after dispatch releases grant lock");

        let mut cleanup = pool.begin().await.expect("begin fixture cleanup");
        set_tenant(&mut cleanup, &tenant_id).await.expect("set cleanup tenant");
        sqlx::query("DELETE FROM aegis_authority.workload_certificates WHERE tenant_id=$1 AND certificate_id=$2")
            .bind(&tenant_id).bind(&certificate_id).execute(&mut *cleanup).await.expect("delete certificate");
        sqlx::query("DELETE FROM aegis_authority.workload_identities WHERE tenant_id=$1 AND workload_id=$2")
            .bind(&tenant_id).bind(&workload_id).execute(&mut *cleanup).await.expect("delete workload");
        cleanup.commit().await.expect("commit cleanup");
        let _ = created;
        pool.close().await;
    }

    #[tokio::test]
    async fn concurrent_agent_expiry_wins_before_dispatch_linearization() {
        let Some(pool) = pool().await else { return };
        let (raw_connection, client_der) =
            crate::workload_identity_repository::tests::authenticated_hybrid_peer();
        let suffix = Uuid::new_v4().to_string();
        let tenant_id = format!("atomic-tenant-{suffix}");
        let issuer_id = format!("issuer-{suffix}");
        let workload_id = format!("workload-{suffix}");
        let certificate_id = format!("certificate-{suffix}");
        let agent_id = format!("agent-{suffix}");
        let binding_id = format!("binding-{suffix}");
        let grant_id = format!("grant-{suffix}");
        let subject_id = "worker-service".to_owned();
        let fingerprint = crate::workload_identity_repository::tests::sha256_for_test(&client_der);
        let anchor: [u8; 32] = fingerprint.as_slice().try_into().expect("32-byte trust anchor fingerprint");
        let connection = crate::authenticated_workload_connection::AuthenticatedWorkloadConnection::from_test_connection(
            raw_connection, tenant_id.clone(), "prod".into(), "test-profile".into(), 1, anchor,
        );
        let principal = VerifiedExecutionPrincipal::from_verified_context(
            tenant_id.clone(), "service".into(), subject_id.clone()
        ).expect("verified service principal");

        let mut fixture = pool.begin().await.expect("begin fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_trust_issuers (tenant_id,issuer_id,environment,trust_domain,issuer_name,certificate_fingerprint,status,not_before,not_after,created_by) VALUES ($1,$2,'prod','workloads.example','test-root',$3,'active',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&issuer_id).bind(fingerprint.clone())
         .execute(&mut *fixture).await.expect("insert issuer");
        fixture.commit().await.expect("commit trust issuer before profile allocation");
        let registrar = crate::postgres_verifier_profile_repository::VerifiedRegistrarContext
            ::from_verified_server_context(tenant_id.clone(), format!("human:registrar-{suffix}"))
            .expect("verified registrar context");
        let profile_repository =
            crate::postgres_verifier_profile_repository::PostgresVerifierProfileRepository::new(pool.clone());
        let registered = profile_repository.reserve_and_register(
            &registrar,
            &crate::postgres_verifier_profile_repository::NewVerifierProfile {
                profile_id: "test-profile".into(),
                issuer_id: issuer_id.clone(),
                environment: "prod".into(),
                trust_anchor_sha256: anchor,
                not_before: chrono::Utc::now() - chrono::Duration::hours(1),
                not_after: chrono::Utc::now() + chrono::Duration::hours(1),
                reason_code: format!("dispatch-test-{suffix}"),
            },
        ).await.expect("reserve and register verifier profile");
        assert_eq!(registered.profile_version, 1);
        let lifecycle =
            crate::postgres_verifier_profile_lifecycle::PostgresVerifierProfileLifecycleRepository::new(pool.clone());
        let lifecycle_context =
            crate::postgres_verifier_profile_lifecycle::VerifiedProfileLifecycleContext
                ::from_verified_server_context(
                    tenant_id.clone(),
                    format!("human:profile-admin-{suffix}"),
                    [
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Activate,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Disable,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Revoke,
                    ],
                ).expect("authorized lifecycle context");
        lifecycle.activate(
            &lifecycle_context, "test-profile", 1, 1,
            &format!("activate-test-profile-{suffix}"),
            &format!("corr-activate-test-profile-{suffix}"),
        ).await.expect("activate exact verifier profile");

        let mut fixture = pool.begin().await.expect("begin workload fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set workload fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_identities (tenant_id,workload_id,principal_subject_id,environment,dns_san,status,created_by) VALUES ($1,$2,$3,'prod','worker.prod.workloads.example','active','test')"
        ).bind(&tenant_id).bind(&workload_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert workload");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_certificates (tenant_id,certificate_id,workload_id,issuer_id,environment,dns_san,certificate_serial_hex,certificate_fingerprint,certificate_not_before,certificate_not_after,registration_not_before,registration_not_after,status,activated_at,created_by) VALUES ($1,$2,$3,$4,'prod','worker.prod.workloads.example','01',$5,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '2 hours',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','active',clock_timestamp(),'test')"
        ).bind(&tenant_id).bind(&certificate_id).bind(&workload_id).bind(&issuer_id).bind(fingerprint)
         .execute(&mut *fixture).await.expect("insert certificate");
        sqlx::query(
            "INSERT INTO aegis_authority.agents (tenant_id,agent_id,display_name,purpose,owner_subject_id,agent_type,environment,status,model_policy_id,created_at,expires_at) VALUES ($1,$2,'Atomic dispatch test','Test workload dispatch','owner','service','prod','active','model-policy:test',clock_timestamp()-interval '2 hours',clock_timestamp()+interval '1 hour')"
        ).bind(&tenant_id).bind(&agent_id)
         .execute(&mut *fixture).await.expect("insert agent");
        sqlx::query(
            "INSERT INTO aegis_authority.agent_invocation_bindings (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,not_before,expires_at,created_by) VALUES ($1,$2,$3,'service',$4,'prod',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&binding_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert binding");
        sqlx::query(
            "INSERT INTO aegis_authority.tool_grants (tenant_id,agent_id,grant_id,grant_version,tool_id,operation_id,schema_version,side_effect_class,resource_scope,constraints,not_before,expires_at,created_by) VALUES ($1,$2,$3,1,'inventory.read','list',1,'read',$4,'{}'::jsonb,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&grant_id)
         .bind(serde_json::json!({"ids":["app:crm"]}))
         .execute(&mut *fixture).await.expect("insert grant");
        fixture.commit().await.expect("commit fixture");

        let repo = PostgresExecutionRepository::new(pool.clone());
        let intent = NewExecutionIntent {
            agent_id: agent_id.clone(),
            grant_id: grant_id.clone(),
            operation_id: "list".into(),
            resource_id: "app:crm".into(),
            idempotency_key: format!("atomic-gate-{suffix}"),
            request_digest: [9u8; 32],
            intent: serde_json::json!({"resource":"app:crm"}),
        };
        let created = repo.create_intent(&principal, &intent).await.expect("create service intent");
        let claim = repo.claim_one(&principal, 60).await
            .expect("claim intent").expect("one claim");

        // Hold the agent row in an uncommitted expiry. The dispatch gate must
        // block on its FOR SHARE lock, then observe the committed expired state
        // and refuse the leased -> dispatching transition.
        let mut revoke = pool.begin().await.expect("begin concurrent revocation");
        set_tenant(&mut revoke, &tenant_id).await.expect("set revocation tenant");
        let expired_rows = sqlx::query(
            "UPDATE aegis_authority.agents SET expires_at=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND agent_id=$2 AND status='active' AND (expires_at IS NULL OR expires_at > clock_timestamp())"
        ).bind(&tenant_id).bind(&agent_id)
         .execute(&mut *revoke).await.expect("stage agent expiry").rows_affected();
        assert_eq!(expired_rows, 1, "exact active agent row must be expired");

        // Use the exact authenticated connection whose leaf certificate is
        // registered in this fixture. A fresh helper connection would carry a
        // different ephemeral certificate and be rejected before reaching the
        // certificate-row lock under test.
        let gate_pool = pool.clone();
        let gate = tokio::spawn(async move {
            PostgresExecutionRepository::new(gate_pool)
                .begin_dispatch_with_authenticated_workload(&connection, &claim)
                .await
        });

        let wait_for_lock = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%aegis_authority.agents%' AND query LIKE '%FOR SHARE%')"
                ).fetch_one(&pool).await.expect("inspect PostgreSQL lock wait");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(wait_for_lock.is_ok(), "dispatch gate should wait on the agent expiry row lock");

        revoke.commit().await.expect("commit revocation");
        assert!(matches!(gate.await.expect("join dispatch gate"), Ok(false)),
            "dispatch must be denied after concurrent agent expiry commits");

        let mut cleanup = pool.begin().await.expect("begin fixture cleanup");
        set_tenant(&mut cleanup, &tenant_id).await.expect("set cleanup tenant");
        sqlx::query("DELETE FROM aegis_authority.workload_certificates WHERE tenant_id=$1 AND certificate_id=$2")
            .bind(&tenant_id).bind(&certificate_id).execute(&mut *cleanup).await.expect("delete certificate");
        sqlx::query("DELETE FROM aegis_authority.workload_identities WHERE tenant_id=$1 AND workload_id=$2")
            .bind(&tenant_id).bind(&workload_id).execute(&mut *cleanup).await.expect("delete workload");
        cleanup.commit().await.expect("commit cleanup");
        let _ = created;
        pool.close().await;
    }

    #[tokio::test]
    async fn concurrent_agent_environment_change_wins_before_dispatch_linearization() {
        let Some(pool) = pool().await else { return };
        let (raw_connection, client_der) =
            crate::workload_identity_repository::tests::authenticated_hybrid_peer();
        let suffix = Uuid::new_v4().to_string();
        let tenant_id = format!("atomic-tenant-{suffix}");
        let issuer_id = format!("issuer-{suffix}");
        let workload_id = format!("workload-{suffix}");
        let certificate_id = format!("certificate-{suffix}");
        let agent_id = format!("agent-{suffix}");
        let binding_id = format!("binding-{suffix}");
        let grant_id = format!("grant-{suffix}");
        let subject_id = "worker-service".to_owned();
        let fingerprint = crate::workload_identity_repository::tests::sha256_for_test(&client_der);
        let anchor: [u8; 32] = fingerprint.as_slice().try_into().expect("32-byte trust anchor fingerprint");
        let connection = crate::authenticated_workload_connection::AuthenticatedWorkloadConnection::from_test_connection(
            raw_connection, tenant_id.clone(), "prod".into(), "test-profile".into(), 1, anchor,
        );
        let principal = VerifiedExecutionPrincipal::from_verified_context(
            tenant_id.clone(), "service".into(), subject_id.clone()
        ).expect("verified service principal");

        let mut fixture = pool.begin().await.expect("begin fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_trust_issuers (tenant_id,issuer_id,environment,trust_domain,issuer_name,certificate_fingerprint,status,not_before,not_after,created_by) VALUES ($1,$2,'prod','workloads.example','test-root',$3,'active',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&issuer_id).bind(fingerprint.clone())
         .execute(&mut *fixture).await.expect("insert issuer");
        fixture.commit().await.expect("commit trust issuer before profile allocation");
        let registrar = crate::postgres_verifier_profile_repository::VerifiedRegistrarContext
            ::from_verified_server_context(tenant_id.clone(), format!("human:registrar-{suffix}"))
            .expect("verified registrar context");
        let profile_repository =
            crate::postgres_verifier_profile_repository::PostgresVerifierProfileRepository::new(pool.clone());
        let registered = profile_repository.reserve_and_register(
            &registrar,
            &crate::postgres_verifier_profile_repository::NewVerifierProfile {
                profile_id: "test-profile".into(),
                issuer_id: issuer_id.clone(),
                environment: "prod".into(),
                trust_anchor_sha256: anchor,
                not_before: chrono::Utc::now() - chrono::Duration::hours(1),
                not_after: chrono::Utc::now() + chrono::Duration::hours(1),
                reason_code: format!("dispatch-test-{suffix}"),
            },
        ).await.expect("reserve and register verifier profile");
        assert_eq!(registered.profile_version, 1);
        let lifecycle =
            crate::postgres_verifier_profile_lifecycle::PostgresVerifierProfileLifecycleRepository::new(pool.clone());
        let lifecycle_context =
            crate::postgres_verifier_profile_lifecycle::VerifiedProfileLifecycleContext
                ::from_verified_server_context(
                    tenant_id.clone(),
                    format!("human:profile-admin-{suffix}"),
                    [
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Activate,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Disable,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Revoke,
                    ],
                ).expect("authorized lifecycle context");
        lifecycle.activate(
            &lifecycle_context, "test-profile", 1, 1,
            &format!("activate-test-profile-{suffix}"),
            &format!("corr-activate-test-profile-{suffix}"),
        ).await.expect("activate exact verifier profile");

        let mut fixture = pool.begin().await.expect("begin workload fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set workload fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_identities (tenant_id,workload_id,principal_subject_id,environment,dns_san,status,created_by) VALUES ($1,$2,$3,'prod','worker.prod.workloads.example','active','test')"
        ).bind(&tenant_id).bind(&workload_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert workload");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_certificates (tenant_id,certificate_id,workload_id,issuer_id,environment,dns_san,certificate_serial_hex,certificate_fingerprint,certificate_not_before,certificate_not_after,registration_not_before,registration_not_after,status,activated_at,created_by) VALUES ($1,$2,$3,$4,'prod','worker.prod.workloads.example','01',$5,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '2 hours',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','active',clock_timestamp(),'test')"
        ).bind(&tenant_id).bind(&certificate_id).bind(&workload_id).bind(&issuer_id).bind(fingerprint)
         .execute(&mut *fixture).await.expect("insert certificate");
        sqlx::query(
            "INSERT INTO aegis_authority.agents (tenant_id,agent_id,display_name,purpose,owner_subject_id,agent_type,environment,status,model_policy_id,created_at,expires_at) VALUES ($1,$2,'Atomic dispatch test','Test workload dispatch','owner','service','prod','active','model-policy:test',clock_timestamp()-interval '2 hours',clock_timestamp()+interval '1 hour')"
        ).bind(&tenant_id).bind(&agent_id)
         .execute(&mut *fixture).await.expect("insert agent");
        sqlx::query(
            "INSERT INTO aegis_authority.agent_invocation_bindings (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,not_before,expires_at,created_by) VALUES ($1,$2,$3,'service',$4,'prod',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&binding_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert binding");
        sqlx::query(
            "INSERT INTO aegis_authority.tool_grants (tenant_id,agent_id,grant_id,grant_version,tool_id,operation_id,schema_version,side_effect_class,resource_scope,constraints,not_before,expires_at,created_by) VALUES ($1,$2,$3,1,'inventory.read','list',1,'read',$4,'{}'::jsonb,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&grant_id)
         .bind(serde_json::json!({"ids":["app:crm"]}))
         .execute(&mut *fixture).await.expect("insert grant");
        fixture.commit().await.expect("commit fixture");

        let repo = PostgresExecutionRepository::new(pool.clone());
        let intent = NewExecutionIntent {
            agent_id: agent_id.clone(),
            grant_id: grant_id.clone(),
            operation_id: "list".into(),
            resource_id: "app:crm".into(),
            idempotency_key: format!("atomic-gate-{suffix}"),
            request_digest: [9u8; 32],
            intent: serde_json::json!({"resource":"app:crm"}),
        };
        let created = repo.create_intent(&principal, &intent).await.expect("create service intent");
        let claim = repo.claim_one(&principal, 60).await
            .expect("claim intent").expect("one claim");

        // Hold the agent row in an uncommitted environment change. The dispatch gate must
        // block on its FOR SHARE lock, then observe the committed environment mismatch
        // and refuse the leased -> dispatching transition.
        let mut revoke = pool.begin().await.expect("begin concurrent revocation");
        set_tenant(&mut revoke, &tenant_id).await.expect("set revocation tenant");
        let changed_rows = sqlx::query(
            "UPDATE aegis_authority.agents SET environment='staging' WHERE tenant_id=$1 AND agent_id=$2 AND status='active' AND environment='prod'"
        ).bind(&tenant_id).bind(&agent_id)
         .execute(&mut *revoke).await.expect("stage agent environment change").rows_affected();
        assert_eq!(changed_rows, 1, "exact active agent row must change environment");

        // Use the exact authenticated connection whose leaf certificate is
        // registered in this fixture. A fresh helper connection would carry a
        // different ephemeral certificate and be rejected before reaching the
        // certificate-row lock under test.
        let gate_pool = pool.clone();
        let gate = tokio::spawn(async move {
            PostgresExecutionRepository::new(gate_pool)
                .begin_dispatch_with_authenticated_workload(&connection, &claim)
                .await
        });

        let wait_for_lock = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%aegis_authority.agents%' AND query LIKE '%FOR SHARE%')"
                ).fetch_one(&pool).await.expect("inspect PostgreSQL lock wait");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(wait_for_lock.is_ok(), "dispatch gate should wait on the agent environment row lock");

        revoke.commit().await.expect("commit revocation");
        assert!(matches!(gate.await.expect("join dispatch gate"), Ok(false)),
            "dispatch must be denied after concurrent agent environment change commits");

        let mut cleanup = pool.begin().await.expect("begin fixture cleanup");
        set_tenant(&mut cleanup, &tenant_id).await.expect("set cleanup tenant");
        sqlx::query("DELETE FROM aegis_authority.workload_certificates WHERE tenant_id=$1 AND certificate_id=$2")
            .bind(&tenant_id).bind(&certificate_id).execute(&mut *cleanup).await.expect("delete certificate");
        sqlx::query("DELETE FROM aegis_authority.workload_identities WHERE tenant_id=$1 AND workload_id=$2")
            .bind(&tenant_id).bind(&workload_id).execute(&mut *cleanup).await.expect("delete workload");
        cleanup.commit().await.expect("commit cleanup");
        let _ = created;
        pool.close().await;
    }

    #[tokio::test]
    async fn concurrent_workload_disable_wins_before_dispatch_linearization() {
        let Some(pool) = pool().await else { return };
        let (raw_connection, client_der) =
            crate::workload_identity_repository::tests::authenticated_hybrid_peer();
        let suffix = Uuid::new_v4().to_string();
        let tenant_id = format!("atomic-tenant-{suffix}");
        let issuer_id = format!("issuer-{suffix}");
        let workload_id = format!("workload-{suffix}");
        let certificate_id = format!("certificate-{suffix}");
        let agent_id = format!("agent-{suffix}");
        let binding_id = format!("binding-{suffix}");
        let grant_id = format!("grant-{suffix}");
        let subject_id = "worker-service".to_owned();
        let fingerprint = crate::workload_identity_repository::tests::sha256_for_test(&client_der);
        let anchor: [u8; 32] = fingerprint.as_slice().try_into().expect("32-byte trust anchor fingerprint");
        let connection = crate::authenticated_workload_connection::AuthenticatedWorkloadConnection::from_test_connection(
            raw_connection, tenant_id.clone(), "prod".into(), "test-profile".into(), 1, anchor,
        );
        let principal = VerifiedExecutionPrincipal::from_verified_context(
            tenant_id.clone(), "service".into(), subject_id.clone()
        ).expect("verified service principal");

        let mut fixture = pool.begin().await.expect("begin fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_trust_issuers (tenant_id,issuer_id,environment,trust_domain,issuer_name,certificate_fingerprint,status,not_before,not_after,created_by) VALUES ($1,$2,'prod','workloads.example','test-root',$3,'active',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&issuer_id).bind(fingerprint.clone())
         .execute(&mut *fixture).await.expect("insert issuer");
        fixture.commit().await.expect("commit trust issuer before profile allocation");
        let registrar = crate::postgres_verifier_profile_repository::VerifiedRegistrarContext
            ::from_verified_server_context(tenant_id.clone(), format!("human:registrar-{suffix}"))
            .expect("verified registrar context");
        let profile_repository =
            crate::postgres_verifier_profile_repository::PostgresVerifierProfileRepository::new(pool.clone());
        let registered = profile_repository.reserve_and_register(
            &registrar,
            &crate::postgres_verifier_profile_repository::NewVerifierProfile {
                profile_id: "test-profile".into(),
                issuer_id: issuer_id.clone(),
                environment: "prod".into(),
                trust_anchor_sha256: anchor,
                not_before: chrono::Utc::now() - chrono::Duration::hours(1),
                not_after: chrono::Utc::now() + chrono::Duration::hours(1),
                reason_code: format!("dispatch-test-{suffix}"),
            },
        ).await.expect("reserve and register verifier profile");
        assert_eq!(registered.profile_version, 1);
        let lifecycle =
            crate::postgres_verifier_profile_lifecycle::PostgresVerifierProfileLifecycleRepository::new(pool.clone());
        let lifecycle_context =
            crate::postgres_verifier_profile_lifecycle::VerifiedProfileLifecycleContext
                ::from_verified_server_context(
                    tenant_id.clone(),
                    format!("human:profile-admin-{suffix}"),
                    [
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Activate,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Disable,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Revoke,
                    ],
                ).expect("authorized lifecycle context");
        lifecycle.activate(
            &lifecycle_context, "test-profile", 1, 1,
            &format!("activate-test-profile-{suffix}"),
            &format!("corr-activate-test-profile-{suffix}"),
        ).await.expect("activate exact verifier profile");

        let mut fixture = pool.begin().await.expect("begin workload fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set workload fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_identities (tenant_id,workload_id,principal_subject_id,environment,dns_san,status,created_by) VALUES ($1,$2,$3,'prod','worker.prod.workloads.example','active','test')"
        ).bind(&tenant_id).bind(&workload_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert workload");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_certificates (tenant_id,certificate_id,workload_id,issuer_id,environment,dns_san,certificate_serial_hex,certificate_fingerprint,certificate_not_before,certificate_not_after,registration_not_before,registration_not_after,status,activated_at,created_by) VALUES ($1,$2,$3,$4,'prod','worker.prod.workloads.example','01',$5,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '2 hours',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','active',clock_timestamp(),'test')"
        ).bind(&tenant_id).bind(&certificate_id).bind(&workload_id).bind(&issuer_id).bind(fingerprint)
         .execute(&mut *fixture).await.expect("insert certificate");
        sqlx::query(
            "INSERT INTO aegis_authority.agents (tenant_id,agent_id,display_name,purpose,owner_subject_id,agent_type,environment,status,model_policy_id) VALUES ($1,$2,'Atomic dispatch test','Test workload dispatch','owner','service','prod','active','model-policy:test')"
        ).bind(&tenant_id).bind(&agent_id)
         .execute(&mut *fixture).await.expect("insert agent");
        sqlx::query(
            "INSERT INTO aegis_authority.agent_invocation_bindings (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,not_before,expires_at,created_by) VALUES ($1,$2,$3,'service',$4,'prod',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&binding_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert binding");
        sqlx::query(
            "INSERT INTO aegis_authority.tool_grants (tenant_id,agent_id,grant_id,grant_version,tool_id,operation_id,schema_version,side_effect_class,resource_scope,constraints,not_before,expires_at,created_by) VALUES ($1,$2,$3,1,'inventory.read','list',1,'read',$4,'{}'::jsonb,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&grant_id)
         .bind(serde_json::json!({"ids":["app:crm"]}))
         .execute(&mut *fixture).await.expect("insert grant");
        fixture.commit().await.expect("commit fixture");

        let repo = PostgresExecutionRepository::new(pool.clone());
        let intent = NewExecutionIntent {
            agent_id: agent_id.clone(),
            grant_id: grant_id.clone(),
            operation_id: "list".into(),
            resource_id: "app:crm".into(),
            idempotency_key: format!("atomic-gate-{suffix}"),
            request_digest: [9u8; 32],
            intent: serde_json::json!({"resource":"app:crm"}),
        };
        let created = repo.create_intent(&principal, &intent).await.expect("create service intent");
        let claim = repo.claim_one(&principal, 60).await
            .expect("claim intent").expect("one claim");

        // Hold the workload identity row in an uncommitted disable. The dispatch gate must
        // block on its FOR SHARE lock, then observe the committed suspended state
        // and refuse the leased -> dispatching transition.
        let mut revoke = pool.begin().await.expect("begin concurrent revocation");
        set_tenant(&mut revoke, &tenant_id).await.expect("set revocation tenant");
        sqlx::query(
            "UPDATE aegis_authority.workload_identities SET status='disabled', disabled_at=clock_timestamp() WHERE tenant_id=$1 AND workload_id=$2 AND status='active'"
        ).bind(&tenant_id).bind(&workload_id)
         .execute(&mut *revoke).await.expect("stage workload disable");

        // Use the exact authenticated connection whose leaf certificate is
        // registered in this fixture. A fresh helper connection would carry a
        // different ephemeral certificate and be rejected before reaching the
        // certificate-row lock under test.
        let gate_pool = pool.clone();
        let gate = tokio::spawn(async move {
            PostgresExecutionRepository::new(gate_pool)
                .begin_dispatch_with_authenticated_workload(&connection, &claim)
                .await
        });

        let wait_for_lock = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%aegis_authority.workload_identities%' AND query LIKE '%FOR SHARE%')"
                ).fetch_one(&pool).await.expect("inspect PostgreSQL lock wait");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(wait_for_lock.is_ok(), "dispatch gate should wait on the workload disable row lock");

        revoke.commit().await.expect("commit revocation");
        assert!(matches!(gate.await.expect("join dispatch gate"), Ok(false)),
            "dispatch must be denied after concurrent workload disable commits");

        let mut cleanup = pool.begin().await.expect("begin fixture cleanup");
        set_tenant(&mut cleanup, &tenant_id).await.expect("set cleanup tenant");
        sqlx::query("DELETE FROM aegis_authority.workload_certificates WHERE tenant_id=$1 AND certificate_id=$2")
            .bind(&tenant_id).bind(&certificate_id).execute(&mut *cleanup).await.expect("delete certificate");
        sqlx::query("DELETE FROM aegis_authority.workload_identities WHERE tenant_id=$1 AND workload_id=$2")
            .bind(&tenant_id).bind(&workload_id).execute(&mut *cleanup).await.expect("delete workload");
        cleanup.commit().await.expect("commit cleanup");
        let _ = created;
        pool.close().await;
    }


    #[tokio::test]
    async fn concurrent_workload_certificate_revocation_wins_before_dispatch_linearization() {
        let Some(pool) = pool().await else { return };
        let (raw_connection, client_der) =
            crate::workload_identity_repository::tests::authenticated_hybrid_peer();
        let suffix = Uuid::new_v4().to_string();
        let tenant_id = format!("atomic-tenant-{suffix}");
        let issuer_id = format!("issuer-{suffix}");
        let workload_id = format!("workload-{suffix}");
        let certificate_id = format!("certificate-{suffix}");
        let agent_id = format!("agent-{suffix}");
        let binding_id = format!("binding-{suffix}");
        let grant_id = format!("grant-{suffix}");
        let subject_id = "worker-service".to_owned();
        let fingerprint = crate::workload_identity_repository::tests::sha256_for_test(&client_der);
        let anchor: [u8; 32] = fingerprint.as_slice().try_into().expect("32-byte trust anchor fingerprint");
        let connection = crate::authenticated_workload_connection::AuthenticatedWorkloadConnection::from_test_connection(
            raw_connection, tenant_id.clone(), "prod".into(), "test-profile".into(), 1, anchor,
        );
        let principal = VerifiedExecutionPrincipal::from_verified_context(
            tenant_id.clone(), "service".into(), subject_id.clone()
        ).expect("verified service principal");

        let mut fixture = pool.begin().await.expect("begin fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_trust_issuers (tenant_id,issuer_id,environment,trust_domain,issuer_name,certificate_fingerprint,status,not_before,not_after,created_by) VALUES ($1,$2,'prod','workloads.example','test-root',$3,'active',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&issuer_id).bind(fingerprint.clone())
         .execute(&mut *fixture).await.expect("insert issuer");
        fixture.commit().await.expect("commit trust issuer before profile allocation");
        let registrar = crate::postgres_verifier_profile_repository::VerifiedRegistrarContext
            ::from_verified_server_context(tenant_id.clone(), format!("human:registrar-{suffix}"))
            .expect("verified registrar context");
        let profile_repository =
            crate::postgres_verifier_profile_repository::PostgresVerifierProfileRepository::new(pool.clone());
        let registered = profile_repository.reserve_and_register(
            &registrar,
            &crate::postgres_verifier_profile_repository::NewVerifierProfile {
                profile_id: "test-profile".into(),
                issuer_id: issuer_id.clone(),
                environment: "prod".into(),
                trust_anchor_sha256: anchor,
                not_before: chrono::Utc::now() - chrono::Duration::hours(1),
                not_after: chrono::Utc::now() + chrono::Duration::hours(1),
                reason_code: format!("dispatch-test-{suffix}"),
            },
        ).await.expect("reserve and register verifier profile");
        assert_eq!(registered.profile_version, 1);
        let lifecycle =
            crate::postgres_verifier_profile_lifecycle::PostgresVerifierProfileLifecycleRepository::new(pool.clone());
        let lifecycle_context =
            crate::postgres_verifier_profile_lifecycle::VerifiedProfileLifecycleContext
                ::from_verified_server_context(
                    tenant_id.clone(),
                    format!("human:profile-admin-{suffix}"),
                    [
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Activate,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Disable,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Revoke,
                    ],
                ).expect("authorized lifecycle context");
        lifecycle.activate(
            &lifecycle_context, "test-profile", 1, 1,
            &format!("activate-test-profile-{suffix}"),
            &format!("corr-activate-test-profile-{suffix}"),
        ).await.expect("activate exact verifier profile");

        let mut fixture = pool.begin().await.expect("begin workload fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set workload fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_identities (tenant_id,workload_id,principal_subject_id,environment,dns_san,status,created_by) VALUES ($1,$2,$3,'prod','worker.prod.workloads.example','active','test')"
        ).bind(&tenant_id).bind(&workload_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert workload");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_certificates (tenant_id,certificate_id,workload_id,issuer_id,environment,dns_san,certificate_serial_hex,certificate_fingerprint,certificate_not_before,certificate_not_after,registration_not_before,registration_not_after,status,activated_at,created_by) VALUES ($1,$2,$3,$4,'prod','worker.prod.workloads.example','01',$5,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '2 hours',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','active',clock_timestamp(),'test')"
        ).bind(&tenant_id).bind(&certificate_id).bind(&workload_id).bind(&issuer_id).bind(fingerprint)
         .execute(&mut *fixture).await.expect("insert certificate");
        sqlx::query(
            "INSERT INTO aegis_authority.agents (tenant_id,agent_id,display_name,purpose,owner_subject_id,agent_type,environment,status,model_policy_id) VALUES ($1,$2,'Atomic dispatch test','Test workload dispatch','owner','service','prod','active','model-policy:test')"
        ).bind(&tenant_id).bind(&agent_id)
         .execute(&mut *fixture).await.expect("insert agent");
        sqlx::query(
            "INSERT INTO aegis_authority.agent_invocation_bindings (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,not_before,expires_at,created_by) VALUES ($1,$2,$3,'service',$4,'prod',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&binding_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert binding");
        sqlx::query(
            "INSERT INTO aegis_authority.tool_grants (tenant_id,agent_id,grant_id,grant_version,tool_id,operation_id,schema_version,side_effect_class,resource_scope,constraints,not_before,expires_at,created_by) VALUES ($1,$2,$3,1,'inventory.read','list',1,'read',$4,'{}'::jsonb,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&grant_id)
         .bind(serde_json::json!({"ids":["app:crm"]}))
         .execute(&mut *fixture).await.expect("insert grant");
        fixture.commit().await.expect("commit fixture");

        let repo = PostgresExecutionRepository::new(pool.clone());
        let intent = NewExecutionIntent {
            agent_id: agent_id.clone(),
            grant_id: grant_id.clone(),
            operation_id: "list".into(),
            resource_id: "app:crm".into(),
            idempotency_key: format!("atomic-gate-{suffix}"),
            request_digest: [9u8; 32],
            intent: serde_json::json!({"resource":"app:crm"}),
        };
        let created = repo.create_intent(&principal, &intent).await.expect("create service intent");
        let claim = repo.claim_one(&principal, 60).await
            .expect("claim intent").expect("one claim");

        // Hold the exact workload certificate row in an uncommitted revocation. The dispatch gate must
        // pass the unchanged workload identity lock, block on the certificate FOR SHARE lock,
        // then observe the committed expiry and refuse the leased -> dispatching transition.
        let mut revoke = pool.begin().await.expect("begin concurrent revocation");
        set_tenant(&mut revoke, &tenant_id).await.expect("set revocation tenant");
        sqlx::query(
            "UPDATE aegis_authority.workload_certificates SET status='revoked', revoked_at=clock_timestamp(), updated_at=clock_timestamp() WHERE tenant_id=$1 AND certificate_id=$2 AND status='active'"
        ).bind(&tenant_id).bind(&certificate_id)
         .execute(&mut *revoke).await.expect("stage workload certificate revocation");

        // Use the exact authenticated connection whose leaf certificate is
        // registered in this fixture. A fresh helper connection would carry a
        // different ephemeral certificate and be rejected before reaching the
        // certificate-row lock under test.
        let gate_pool = pool.clone();
        let gate = tokio::spawn(async move {
            PostgresExecutionRepository::new(gate_pool)
                .begin_dispatch_with_authenticated_workload(&connection, &claim)
                .await
        });

        let wait_for_lock = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%aegis_authority.workload_certificates%' AND query LIKE '%FOR SHARE%')"
                ).fetch_one(&pool).await.expect("inspect PostgreSQL lock wait");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(wait_for_lock.is_ok(), "dispatch gate should wait on the workload certificate revocation row lock");

        revoke.commit().await.expect("commit revocation");
        assert!(matches!(gate.await.expect("join dispatch gate"), Ok(false)),
            "dispatch must be denied after concurrent workload certificate revocation commits");

        let mut cleanup = pool.begin().await.expect("begin fixture cleanup");
        set_tenant(&mut cleanup, &tenant_id).await.expect("set cleanup tenant");
        sqlx::query("DELETE FROM aegis_authority.workload_certificates WHERE tenant_id=$1 AND certificate_id=$2")
            .bind(&tenant_id).bind(&certificate_id).execute(&mut *cleanup).await.expect("delete certificate");
        sqlx::query("DELETE FROM aegis_authority.workload_identities WHERE tenant_id=$1 AND workload_id=$2")
            .bind(&tenant_id).bind(&workload_id).execute(&mut *cleanup).await.expect("delete workload");
        cleanup.commit().await.expect("commit cleanup");
        let _ = created;
        pool.close().await;
    }
    #[tokio::test]
    async fn concurrent_workload_issuer_revocation_wins_before_dispatch_linearization() {
        let Some(pool) = pool().await else { return };
        let (raw_connection, client_der) =
            crate::workload_identity_repository::tests::authenticated_hybrid_peer();
        let suffix = Uuid::new_v4().to_string();
        let tenant_id = format!("atomic-tenant-{suffix}");
        let issuer_id = format!("issuer-{suffix}");
        let workload_id = format!("workload-{suffix}");
        let certificate_id = format!("certificate-{suffix}");
        let agent_id = format!("agent-{suffix}");
        let binding_id = format!("binding-{suffix}");
        let grant_id = format!("grant-{suffix}");
        let subject_id = "worker-service".to_owned();
        let fingerprint = crate::workload_identity_repository::tests::sha256_for_test(&client_der);
        let anchor: [u8; 32] = fingerprint.as_slice().try_into().expect("32-byte trust anchor fingerprint");
        let connection = crate::authenticated_workload_connection::AuthenticatedWorkloadConnection::from_test_connection(
            raw_connection, tenant_id.clone(), "prod".into(), "test-profile".into(), 1, anchor,
        );
        let principal = VerifiedExecutionPrincipal::from_verified_context(
            tenant_id.clone(), "service".into(), subject_id.clone()
        ).expect("verified service principal");

        let mut fixture = pool.begin().await.expect("begin fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_trust_issuers (tenant_id,issuer_id,environment,trust_domain,issuer_name,certificate_fingerprint,status,not_before,not_after,created_by) VALUES ($1,$2,'prod','workloads.example','test-root',$3,'active',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&issuer_id).bind(fingerprint.clone())
         .execute(&mut *fixture).await.expect("insert issuer");
        fixture.commit().await.expect("commit trust issuer before profile allocation");
        let registrar = crate::postgres_verifier_profile_repository::VerifiedRegistrarContext
            ::from_verified_server_context(tenant_id.clone(), format!("human:registrar-{suffix}"))
            .expect("verified registrar context");
        let profile_repository =
            crate::postgres_verifier_profile_repository::PostgresVerifierProfileRepository::new(pool.clone());
        let registered = profile_repository.reserve_and_register(
            &registrar,
            &crate::postgres_verifier_profile_repository::NewVerifierProfile {
                profile_id: "test-profile".into(),
                issuer_id: issuer_id.clone(),
                environment: "prod".into(),
                trust_anchor_sha256: anchor,
                not_before: chrono::Utc::now() - chrono::Duration::hours(1),
                not_after: chrono::Utc::now() + chrono::Duration::hours(1),
                reason_code: format!("dispatch-test-{suffix}"),
            },
        ).await.expect("reserve and register verifier profile");
        assert_eq!(registered.profile_version, 1);
        let lifecycle =
            crate::postgres_verifier_profile_lifecycle::PostgresVerifierProfileLifecycleRepository::new(pool.clone());
        let lifecycle_context =
            crate::postgres_verifier_profile_lifecycle::VerifiedProfileLifecycleContext
                ::from_verified_server_context(
                    tenant_id.clone(),
                    format!("human:profile-admin-{suffix}"),
                    [
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Activate,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Disable,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Revoke,
                    ],
                ).expect("authorized lifecycle context");
        lifecycle.activate(
            &lifecycle_context, "test-profile", 1, 1,
            &format!("activate-test-profile-{suffix}"),
            &format!("corr-activate-test-profile-{suffix}"),
        ).await.expect("activate exact verifier profile");

        let mut fixture = pool.begin().await.expect("begin workload fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set workload fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_identities (tenant_id,workload_id,principal_subject_id,environment,dns_san,status,created_by) VALUES ($1,$2,$3,'prod','worker.prod.workloads.example','active','test')"
        ).bind(&tenant_id).bind(&workload_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert workload");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_certificates (tenant_id,certificate_id,workload_id,issuer_id,environment,dns_san,certificate_serial_hex,certificate_fingerprint,certificate_not_before,certificate_not_after,registration_not_before,registration_not_after,status,activated_at,created_by) VALUES ($1,$2,$3,$4,'prod','worker.prod.workloads.example','01',$5,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '2 hours',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','active',clock_timestamp(),'test')"
        ).bind(&tenant_id).bind(&certificate_id).bind(&workload_id).bind(&issuer_id).bind(fingerprint)
         .execute(&mut *fixture).await.expect("insert certificate");
        sqlx::query(
            "INSERT INTO aegis_authority.agents (tenant_id,agent_id,display_name,purpose,owner_subject_id,agent_type,environment,status,model_policy_id) VALUES ($1,$2,'Atomic dispatch test','Test workload dispatch','owner','service','prod','active','model-policy:test')"
        ).bind(&tenant_id).bind(&agent_id)
         .execute(&mut *fixture).await.expect("insert agent");
        sqlx::query(
            "INSERT INTO aegis_authority.agent_invocation_bindings (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,not_before,expires_at,created_by) VALUES ($1,$2,$3,'service',$4,'prod',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&binding_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert binding");
        sqlx::query(
            "INSERT INTO aegis_authority.tool_grants (tenant_id,agent_id,grant_id,grant_version,tool_id,operation_id,schema_version,side_effect_class,resource_scope,constraints,not_before,expires_at,created_by) VALUES ($1,$2,$3,1,'inventory.read','list',1,'read',$4,'{}'::jsonb,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&grant_id)
         .bind(serde_json::json!({"ids":["app:crm"]}))
         .execute(&mut *fixture).await.expect("insert grant");
        fixture.commit().await.expect("commit fixture");

        let repo = PostgresExecutionRepository::new(pool.clone());
        let intent = NewExecutionIntent {
            agent_id: agent_id.clone(),
            grant_id: grant_id.clone(),
            operation_id: "list".into(),
            resource_id: "app:crm".into(),
            idempotency_key: format!("atomic-gate-{suffix}"),
            request_digest: [9u8; 32],
            intent: serde_json::json!({"resource":"app:crm"}),
        };
        let created = repo.create_intent(&principal, &intent).await.expect("create service intent");
        let claim = repo.claim_one(&principal, 60).await
            .expect("claim intent").expect("one claim");

        // Hold the exact trust issuer row in an uncommitted revocation. The dispatch gate must
        // pass the unchanged workload identity lock, block on the issuer FOR SHARE lock,
        // then observe the committed revocation and refuse the leased -> dispatching transition.
        let mut revoke = pool.begin().await.expect("begin concurrent revocation");
        set_tenant(&mut revoke, &tenant_id).await.expect("set revocation tenant");
        sqlx::query(
            "UPDATE aegis_authority.workload_trust_issuers SET status='revoked', updated_at=clock_timestamp(), row_version=row_version+1 WHERE tenant_id=$1 AND issuer_id=$2 AND environment='prod' AND status='active'"
        ).bind(&tenant_id).bind(&issuer_id)
         .execute(&mut *revoke).await.expect("stage trust issuer revocation");

        // Use the exact authenticated connection whose leaf certificate is
        // registered in this fixture. A fresh helper connection would carry a
        // different ephemeral certificate and be rejected before reaching the
        // issuer-row lock under test.
        let gate_pool = pool.clone();
        let gate = tokio::spawn(async move {
            PostgresExecutionRepository::new(gate_pool)
                .begin_dispatch_with_authenticated_workload(&connection, &claim)
                .await
        });

        let wait_for_lock = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%aegis_authority.workload_trust_issuers%' AND query LIKE '%FOR SHARE%')"
                ).fetch_one(&pool).await.expect("inspect PostgreSQL lock wait");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(wait_for_lock.is_ok(), "dispatch gate should wait on the trust issuer revocation row lock");

        revoke.commit().await.expect("commit revocation");
        assert!(matches!(gate.await.expect("join dispatch gate"), Ok(false)),
            "dispatch must be denied after concurrent workload issuer revocation commits");

        let mut cleanup = pool.begin().await.expect("begin fixture cleanup");
        set_tenant(&mut cleanup, &tenant_id).await.expect("set cleanup tenant");
        sqlx::query("DELETE FROM aegis_authority.workload_certificates WHERE tenant_id=$1 AND certificate_id=$2")
            .bind(&tenant_id).bind(&certificate_id).execute(&mut *cleanup).await.expect("delete certificate");
        sqlx::query("DELETE FROM aegis_authority.workload_identities WHERE tenant_id=$1 AND workload_id=$2")
            .bind(&tenant_id).bind(&workload_id).execute(&mut *cleanup).await.expect("delete workload");
        cleanup.commit().await.expect("commit cleanup");
        let _ = created;
        pool.close().await;
    }
    #[tokio::test]
    async fn concurrent_workload_issuer_revocation_waits_for_dispatch_linearization() {
        let Some(pool) = pool().await else { return };
        let (raw_connection, client_der) =
            crate::workload_identity_repository::tests::authenticated_hybrid_peer();
        let suffix = Uuid::new_v4().to_string();
        let tenant_id = format!("atomic-tenant-{suffix}");
        let issuer_id = format!("issuer-{suffix}");
        let workload_id = format!("workload-{suffix}");
        let certificate_id = format!("certificate-{suffix}");
        let agent_id = format!("agent-{suffix}");
        let binding_id = format!("binding-{suffix}");
        let grant_id = format!("grant-{suffix}");
        let subject_id = "worker-service".to_owned();
        let fingerprint = crate::workload_identity_repository::tests::sha256_for_test(&client_der);
        let anchor: [u8; 32] = fingerprint.as_slice().try_into().expect("32-byte trust anchor fingerprint");
        let connection = crate::authenticated_workload_connection::AuthenticatedWorkloadConnection::from_test_connection(
            raw_connection, tenant_id.clone(), "prod".into(), "test-profile".into(), 1, anchor,
        );
        let principal = VerifiedExecutionPrincipal::from_verified_context(
            tenant_id.clone(), "service".into(), subject_id.clone()
        ).expect("verified service principal");

        let mut fixture = pool.begin().await.expect("begin fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_trust_issuers (tenant_id,issuer_id,environment,trust_domain,issuer_name,certificate_fingerprint,status,not_before,not_after,created_by) VALUES ($1,$2,'prod','workloads.example','test-root',$3,'active',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&issuer_id).bind(fingerprint.clone())
         .execute(&mut *fixture).await.expect("insert issuer");
        fixture.commit().await.expect("commit trust issuer before profile allocation");
        let registrar = crate::postgres_verifier_profile_repository::VerifiedRegistrarContext
            ::from_verified_server_context(tenant_id.clone(), format!("human:registrar-{suffix}"))
            .expect("verified registrar context");
        let profile_repository =
            crate::postgres_verifier_profile_repository::PostgresVerifierProfileRepository::new(pool.clone());
        let registered = profile_repository.reserve_and_register(
            &registrar,
            &crate::postgres_verifier_profile_repository::NewVerifierProfile {
                profile_id: "test-profile".into(),
                issuer_id: issuer_id.clone(),
                environment: "prod".into(),
                trust_anchor_sha256: anchor,
                not_before: chrono::Utc::now() - chrono::Duration::hours(1),
                not_after: chrono::Utc::now() + chrono::Duration::hours(1),
                reason_code: format!("dispatch-test-{suffix}"),
            },
        ).await.expect("reserve and register verifier profile");
        assert_eq!(registered.profile_version, 1);
        let lifecycle =
            crate::postgres_verifier_profile_lifecycle::PostgresVerifierProfileLifecycleRepository::new(pool.clone());
        let lifecycle_context =
            crate::postgres_verifier_profile_lifecycle::VerifiedProfileLifecycleContext
                ::from_verified_server_context(
                    tenant_id.clone(),
                    format!("human:profile-admin-{suffix}"),
                    [
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Activate,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Disable,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Revoke,
                    ],
                ).expect("authorized lifecycle context");
        lifecycle.activate(
            &lifecycle_context, "test-profile", 1, 1,
            &format!("activate-test-profile-{suffix}"),
            &format!("corr-activate-test-profile-{suffix}"),
        ).await.expect("activate exact verifier profile");

        let mut fixture = pool.begin().await.expect("begin workload fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set workload fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_identities (tenant_id,workload_id,principal_subject_id,environment,dns_san,status,created_by) VALUES ($1,$2,$3,'prod','worker.prod.workloads.example','active','test')"
        ).bind(&tenant_id).bind(&workload_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert workload");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_certificates (tenant_id,certificate_id,workload_id,issuer_id,environment,dns_san,certificate_serial_hex,certificate_fingerprint,certificate_not_before,certificate_not_after,registration_not_before,registration_not_after,status,activated_at,created_by) VALUES ($1,$2,$3,$4,'prod','worker.prod.workloads.example','01',$5,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '2 hours',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','active',clock_timestamp(),'test')"
        ).bind(&tenant_id).bind(&certificate_id).bind(&workload_id).bind(&issuer_id).bind(fingerprint)
         .execute(&mut *fixture).await.expect("insert certificate");
        sqlx::query(
            "INSERT INTO aegis_authority.agents (tenant_id,agent_id,display_name,purpose,owner_subject_id,agent_type,environment,status,model_policy_id) VALUES ($1,$2,'Atomic dispatch test','Test workload dispatch','owner','service','prod','active','model-policy:test')"
        ).bind(&tenant_id).bind(&agent_id)
         .execute(&mut *fixture).await.expect("insert agent");
        sqlx::query(
            "INSERT INTO aegis_authority.agent_invocation_bindings (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,not_before,expires_at,created_by) VALUES ($1,$2,$3,'service',$4,'prod',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&binding_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert binding");
        sqlx::query(
            "INSERT INTO aegis_authority.tool_grants (tenant_id,agent_id,grant_id,grant_version,tool_id,operation_id,schema_version,side_effect_class,resource_scope,constraints,not_before,expires_at,created_by) VALUES ($1,$2,$3,1,'inventory.read','list',1,'read',$4,'{}'::jsonb,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&grant_id)
         .bind(serde_json::json!({"ids":["app:crm"]}))
         .execute(&mut *fixture).await.expect("insert grant");
        fixture.commit().await.expect("commit fixture");

        let repo = PostgresExecutionRepository::new(pool.clone());
        let intent = NewExecutionIntent {
            agent_id: agent_id.clone(),
            grant_id: grant_id.clone(),
            operation_id: "list".into(),
            resource_id: "app:crm".into(),
            idempotency_key: format!("atomic-gate-{suffix}"),
            request_digest: [9u8; 32],
            intent: serde_json::json!({"resource":"app:crm"}),
        };
        let created = repo.create_intent(&principal, &intent).await.expect("create service intent");
        let claim = repo.claim_one(&principal, 60).await
            .expect("claim intent").expect("one claim");

        // Hold the later execution-intent row first. Dispatch must acquire
        // the profile and issuer FOR SHARE locks before it blocks on this row.
        // This gives us a deterministic barrier without a production test hook.
        let mut hold_intent = pool.begin().await.expect("begin intent barrier");
        set_tenant(&mut hold_intent, &tenant_id).await.expect("set intent barrier tenant");
        sqlx::query(
            "SELECT execution_id FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND execution_id=$2 FOR UPDATE"
        ).bind(&tenant_id).bind(created.execution_id)
         .fetch_one(&mut *hold_intent).await.expect("hold execution intent row");

        // Use the exact authenticated connection whose leaf certificate is
        // registered in this fixture. Dispatch should now hold the issuer lock
        // and wait only for the intent barrier.
        let gate_pool = pool.clone();
        let gate = tokio::spawn(async move {
            PostgresExecutionRepository::new(gate_pool)
                .begin_dispatch_with_authenticated_workload(&connection, &claim)
                .await
        });
        let dispatch_waiting_on_intent = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%tool_execution_intents%' AND query LIKE '%FOR UPDATE%')"
                ).fetch_one(&pool).await.expect("inspect dispatch intent lock wait");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(dispatch_waiting_on_intent.is_ok(),
            "dispatch must acquire earlier authority locks before waiting on the intent barrier");

        // Revocation now contends with the issuer FOR SHARE lock already held
        // by dispatch. It must wait until the dispatch transaction commits.
        let issuer_lifecycle =
            crate::postgres_workload_lifecycle::PostgresWorkloadLifecycleRepository::new(pool.clone());
        let issuer_lifecycle_context =
            crate::postgres_workload_lifecycle::VerifiedWorkloadLifecycleContext
                ::from_verified_server_context(
                    tenant_id.clone(),
                    format!("human:issuer-admin-{suffix}"),
                    [crate::postgres_workload_lifecycle::WorkloadLifecycleAction::Revoke],
                ).expect("verified issuer revocation context");
        let revoke_task = tokio::spawn(async move {
            issuer_lifecycle.revoke_issuer(
                &issuer_lifecycle_context,
                &issuer_id,
                1,
                "dispatch-first-race",
                &format!("corr-dispatch-first-race-{suffix}"),
            ).await.expect("authorized issuer revocation must commit after dispatch");
        });
        let revocation_waiting_on_issuer = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%workload_trust_issuers%')"
                ).fetch_one(&pool).await.expect("inspect issuer revocation lock wait");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(revocation_waiting_on_issuer.is_ok(),
            "issuer revocation must block behind dispatch's earlier FOR SHARE lock");

        // Releasing the intent row lets dispatch commit first. Only then can
        // the issuer revocation commit; future dispatches must observe it.
        hold_intent.commit().await.expect("release intent barrier");
        assert!(matches!(gate.await.expect("join dispatch gate"), Ok(true)),
            "dispatch that linearized before revocation must be authorized");
        revoke_task.await.expect("join issuer revocation");
        let mut cleanup = pool.begin().await.expect("begin fixture cleanup");
        set_tenant(&mut cleanup, &tenant_id).await.expect("set cleanup tenant");
        sqlx::query("DELETE FROM aegis_authority.workload_certificates WHERE tenant_id=$1 AND certificate_id=$2")
            .bind(&tenant_id).bind(&certificate_id).execute(&mut *cleanup).await.expect("delete certificate");
        sqlx::query("DELETE FROM aegis_authority.workload_identities WHERE tenant_id=$1 AND workload_id=$2")
            .bind(&tenant_id).bind(&workload_id).execute(&mut *cleanup).await.expect("delete workload");
        cleanup.commit().await.expect("commit cleanup");
        let _ = created;
        pool.close().await;
    }
    #[tokio::test]
    async fn concurrent_verifier_profile_revocation_waits_for_dispatch_linearization() {
        let Some(pool) = pool().await else { return };
        let (raw_connection, client_der) =
            crate::workload_identity_repository::tests::authenticated_hybrid_peer();
        let suffix = Uuid::new_v4().to_string();
        let tenant_id = format!("atomic-tenant-{suffix}");
        let issuer_id = format!("issuer-{suffix}");
        let workload_id = format!("workload-{suffix}");
        let certificate_id = format!("certificate-{suffix}");
        let agent_id = format!("agent-{suffix}");
        let binding_id = format!("binding-{suffix}");
        let grant_id = format!("grant-{suffix}");
        let subject_id = "worker-service".to_owned();
        let fingerprint = crate::workload_identity_repository::tests::sha256_for_test(&client_der);
        let anchor: [u8; 32] = fingerprint.as_slice().try_into().expect("32-byte trust anchor fingerprint");
        let connection = crate::authenticated_workload_connection::AuthenticatedWorkloadConnection::from_test_connection(
            raw_connection, tenant_id.clone(), "prod".into(), "test-profile".into(), 1, anchor,
        );
        let principal = VerifiedExecutionPrincipal::from_verified_context(
            tenant_id.clone(), "service".into(), subject_id.clone()
        ).expect("verified service principal");

        let mut fixture = pool.begin().await.expect("begin fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_trust_issuers (tenant_id,issuer_id,environment,trust_domain,issuer_name,certificate_fingerprint,status,not_before,not_after,created_by) VALUES ($1,$2,'prod','workloads.example','test-root',$3,'active',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&issuer_id).bind(fingerprint.clone())
         .execute(&mut *fixture).await.expect("insert issuer");
        fixture.commit().await.expect("commit trust issuer before profile allocation");
        let registrar = crate::postgres_verifier_profile_repository::VerifiedRegistrarContext
            ::from_verified_server_context(tenant_id.clone(), format!("human:registrar-{suffix}"))
            .expect("verified registrar context");
        let profile_repository =
            crate::postgres_verifier_profile_repository::PostgresVerifierProfileRepository::new(pool.clone());
        let registered = profile_repository.reserve_and_register(
            &registrar,
            &crate::postgres_verifier_profile_repository::NewVerifierProfile {
                profile_id: "test-profile".into(),
                issuer_id: issuer_id.clone(),
                environment: "prod".into(),
                trust_anchor_sha256: anchor,
                not_before: chrono::Utc::now() - chrono::Duration::hours(1),
                not_after: chrono::Utc::now() + chrono::Duration::hours(1),
                reason_code: format!("dispatch-test-{suffix}"),
            },
        ).await.expect("reserve and register verifier profile");
        assert_eq!(registered.profile_version, 1);
        let lifecycle =
            crate::postgres_verifier_profile_lifecycle::PostgresVerifierProfileLifecycleRepository::new(pool.clone());
        let lifecycle_context =
            crate::postgres_verifier_profile_lifecycle::VerifiedProfileLifecycleContext
                ::from_verified_server_context(
                    tenant_id.clone(),
                    format!("human:profile-admin-{suffix}"),
                    [
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Activate,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Disable,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Revoke,
                    ],
                ).expect("authorized lifecycle context");
        lifecycle.activate(
            &lifecycle_context, "test-profile", 1, 1,
            &format!("activate-test-profile-{suffix}"),
            &format!("corr-activate-test-profile-{suffix}"),
        ).await.expect("activate exact verifier profile");

        let mut fixture = pool.begin().await.expect("begin workload fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set workload fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_identities (tenant_id,workload_id,principal_subject_id,environment,dns_san,status,created_by) VALUES ($1,$2,$3,'prod','worker.prod.workloads.example','active','test')"
        ).bind(&tenant_id).bind(&workload_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert workload");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_certificates (tenant_id,certificate_id,workload_id,issuer_id,environment,dns_san,certificate_serial_hex,certificate_fingerprint,certificate_not_before,certificate_not_after,registration_not_before,registration_not_after,status,activated_at,created_by) VALUES ($1,$2,$3,$4,'prod','worker.prod.workloads.example','01',$5,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '2 hours',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','active',clock_timestamp(),'test')"
        ).bind(&tenant_id).bind(&certificate_id).bind(&workload_id).bind(&issuer_id).bind(fingerprint)
         .execute(&mut *fixture).await.expect("insert certificate");
        sqlx::query(
            "INSERT INTO aegis_authority.agents (tenant_id,agent_id,display_name,purpose,owner_subject_id,agent_type,environment,status,model_policy_id) VALUES ($1,$2,'Atomic dispatch test','Test workload dispatch','owner','service','prod','active','model-policy:test')"
        ).bind(&tenant_id).bind(&agent_id)
         .execute(&mut *fixture).await.expect("insert agent");
        sqlx::query(
            "INSERT INTO aegis_authority.agent_invocation_bindings (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,not_before,expires_at,created_by) VALUES ($1,$2,$3,'service',$4,'prod',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&binding_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert binding");
        sqlx::query(
            "INSERT INTO aegis_authority.tool_grants (tenant_id,agent_id,grant_id,grant_version,tool_id,operation_id,schema_version,side_effect_class,resource_scope,constraints,not_before,expires_at,created_by) VALUES ($1,$2,$3,1,'inventory.read','list',1,'read',$4,'{}'::jsonb,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&grant_id)
         .bind(serde_json::json!({"ids":["app:crm"]}))
         .execute(&mut *fixture).await.expect("insert grant");
        fixture.commit().await.expect("commit fixture");

        let repo = PostgresExecutionRepository::new(pool.clone());
        let intent = NewExecutionIntent {
            agent_id: agent_id.clone(),
            grant_id: grant_id.clone(),
            operation_id: "list".into(),
            resource_id: "app:crm".into(),
            idempotency_key: format!("atomic-gate-{suffix}"),
            request_digest: [9u8; 32],
            intent: serde_json::json!({"resource":"app:crm"}),
        };
        let created = repo.create_intent(&principal, &intent).await.expect("create service intent");
        let claim = repo.claim_one(&principal, 60).await
            .expect("claim intent").expect("one claim");

        // Hold the later execution-intent row first. Dispatch must acquire
        // the profile and verifier-profile FOR SHARE locks before it blocks on this row.
        // This gives us a deterministic barrier without a production test hook.
        let mut hold_intent = pool.begin().await.expect("begin intent barrier");
        set_tenant(&mut hold_intent, &tenant_id).await.expect("set intent barrier tenant");
        sqlx::query(
            "SELECT execution_id FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND execution_id=$2 FOR UPDATE"
        ).bind(&tenant_id).bind(created.execution_id)
         .fetch_one(&mut *hold_intent).await.expect("hold execution intent row");

        // Use the exact authenticated connection whose leaf certificate is
        // registered in this fixture. Dispatch should now hold the verifier-profile lock
        // and wait only for the intent barrier.
        let gate_pool = pool.clone();
        let gate = tokio::spawn(async move {
            PostgresExecutionRepository::new(gate_pool)
                .begin_dispatch_with_authenticated_workload(&connection, &claim)
                .await
        });
        let dispatch_waiting_on_intent = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%tool_execution_intents%' AND query LIKE '%FOR UPDATE%')"
                ).fetch_one(&pool).await.expect("inspect dispatch intent lock wait");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(dispatch_waiting_on_intent.is_ok(),
            "dispatch must acquire earlier authority locks before waiting on the intent barrier");

        // Revocation now contends with the verifier-profile FOR SHARE lock already held
        // by dispatch. It must wait until the dispatch transaction commits.
        let profile_lifecycle =
            crate::postgres_verifier_profile_lifecycle::PostgresVerifierProfileLifecycleRepository::new(pool.clone());
        let profile_lifecycle_context =
            crate::postgres_verifier_profile_lifecycle::VerifiedProfileLifecycleContext
                ::from_verified_server_context(
                    tenant_id.clone(),
                    format!("human:issuer-admin-{suffix}"),
                    [crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Revoke],
                ).expect("verified verifier-profile revocation context");
        let revoke_task = tokio::spawn(async move {
            profile_lifecycle.revoke(
                &profile_lifecycle_context,
                "test-profile",
                1,
                2,
                "dispatch-first-race",
                &format!("corr-dispatch-first-race-{suffix}"),
            ).await.expect("authorized verifier-profile revocation must commit after dispatch");
        });
        let revocation_waiting_on_issuer = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%workload_verifier_profiles%')"
                ).fetch_one(&pool).await.expect("inspect verifier-profile revocation lock wait");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(revocation_waiting_on_issuer.is_ok(),
            "verifier-profile revocation must block behind dispatch's earlier FOR SHARE lock");

        // Releasing the intent row lets dispatch commit first. Only then can
        // the verifier-profile revocation commit; future dispatches must observe it.
        hold_intent.commit().await.expect("release intent barrier");
        assert!(matches!(gate.await.expect("join dispatch gate"), Ok(true)),
            "dispatch that linearized before revocation must be authorized");
        revoke_task.await.expect("join verifier-profile revocation");
        let mut cleanup = pool.begin().await.expect("begin fixture cleanup");
        set_tenant(&mut cleanup, &tenant_id).await.expect("set cleanup tenant");
        sqlx::query("DELETE FROM aegis_authority.workload_certificates WHERE tenant_id=$1 AND certificate_id=$2")
            .bind(&tenant_id).bind(&certificate_id).execute(&mut *cleanup).await.expect("delete certificate");
        sqlx::query("DELETE FROM aegis_authority.workload_identities WHERE tenant_id=$1 AND workload_id=$2")
            .bind(&tenant_id).bind(&workload_id).execute(&mut *cleanup).await.expect("delete workload");
        cleanup.commit().await.expect("commit cleanup");
        let _ = created;
        pool.close().await;
    }
    #[tokio::test]
    async fn concurrent_workload_registration_expiry_wins_before_dispatch_linearization() {
        let Some(pool) = pool().await else { return };
        let (raw_connection, client_der) =
            crate::workload_identity_repository::tests::authenticated_hybrid_peer();
        let suffix = Uuid::new_v4().to_string();
        let tenant_id = format!("atomic-tenant-{suffix}");
        let issuer_id = format!("issuer-{suffix}");
        let workload_id = format!("workload-{suffix}");
        let certificate_id = format!("certificate-{suffix}");
        let agent_id = format!("agent-{suffix}");
        let binding_id = format!("binding-{suffix}");
        let grant_id = format!("grant-{suffix}");
        let subject_id = "worker-service".to_owned();
        let fingerprint = crate::workload_identity_repository::tests::sha256_for_test(&client_der);
        let anchor: [u8; 32] = fingerprint.as_slice().try_into().expect("32-byte trust anchor fingerprint");
        let connection = crate::authenticated_workload_connection::AuthenticatedWorkloadConnection::from_test_connection(
            raw_connection, tenant_id.clone(), "prod".into(), "test-profile".into(), 1, anchor,
        );
        let principal = VerifiedExecutionPrincipal::from_verified_context(
            tenant_id.clone(), "service".into(), subject_id.clone()
        ).expect("verified service principal");

        let mut fixture = pool.begin().await.expect("begin fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_trust_issuers (tenant_id,issuer_id,environment,trust_domain,issuer_name,certificate_fingerprint,status,not_before,not_after,created_by) VALUES ($1,$2,'prod','workloads.example','test-root',$3,'active',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&issuer_id).bind(fingerprint.clone())
         .execute(&mut *fixture).await.expect("insert issuer");
        fixture.commit().await.expect("commit trust issuer before profile allocation");
        let registrar = crate::postgres_verifier_profile_repository::VerifiedRegistrarContext
            ::from_verified_server_context(tenant_id.clone(), format!("human:registrar-{suffix}"))
            .expect("verified registrar context");
        let profile_repository =
            crate::postgres_verifier_profile_repository::PostgresVerifierProfileRepository::new(pool.clone());
        let registered = profile_repository.reserve_and_register(
            &registrar,
            &crate::postgres_verifier_profile_repository::NewVerifierProfile {
                profile_id: "test-profile".into(),
                issuer_id: issuer_id.clone(),
                environment: "prod".into(),
                trust_anchor_sha256: anchor,
                not_before: chrono::Utc::now() - chrono::Duration::hours(1),
                not_after: chrono::Utc::now() + chrono::Duration::hours(1),
                reason_code: format!("dispatch-test-{suffix}"),
            },
        ).await.expect("reserve and register verifier profile");
        assert_eq!(registered.profile_version, 1);
        let lifecycle =
            crate::postgres_verifier_profile_lifecycle::PostgresVerifierProfileLifecycleRepository::new(pool.clone());
        let lifecycle_context =
            crate::postgres_verifier_profile_lifecycle::VerifiedProfileLifecycleContext
                ::from_verified_server_context(
                    tenant_id.clone(),
                    format!("human:profile-admin-{suffix}"),
                    [
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Activate,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Disable,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Revoke,
                    ],
                ).expect("authorized lifecycle context");
        lifecycle.activate(
            &lifecycle_context, "test-profile", 1, 1,
            &format!("activate-test-profile-{suffix}"),
            &format!("corr-activate-test-profile-{suffix}"),
        ).await.expect("activate exact verifier profile");

        let mut fixture = pool.begin().await.expect("begin workload fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set workload fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_identities (tenant_id,workload_id,principal_subject_id,environment,dns_san,status,created_by) VALUES ($1,$2,$3,'prod','worker.prod.workloads.example','active','test')"
        ).bind(&tenant_id).bind(&workload_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert workload");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_certificates (tenant_id,certificate_id,workload_id,issuer_id,environment,dns_san,certificate_serial_hex,certificate_fingerprint,certificate_not_before,certificate_not_after,registration_not_before,registration_not_after,status,activated_at,created_by) VALUES ($1,$2,$3,$4,'prod','worker.prod.workloads.example','01',$5,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '2 hours',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','active',clock_timestamp(),'test')"
        ).bind(&tenant_id).bind(&certificate_id).bind(&workload_id).bind(&issuer_id).bind(fingerprint)
         .execute(&mut *fixture).await.expect("insert certificate");
        sqlx::query(
            "INSERT INTO aegis_authority.agents (tenant_id,agent_id,display_name,purpose,owner_subject_id,agent_type,environment,status,model_policy_id) VALUES ($1,$2,'Atomic dispatch test','Test workload dispatch','owner','service','prod','active','model-policy:test')"
        ).bind(&tenant_id).bind(&agent_id)
         .execute(&mut *fixture).await.expect("insert agent");
        sqlx::query(
            "INSERT INTO aegis_authority.agent_invocation_bindings (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,not_before,expires_at,created_by) VALUES ($1,$2,$3,'service',$4,'prod',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&binding_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert binding");
        sqlx::query(
            "INSERT INTO aegis_authority.tool_grants (tenant_id,agent_id,grant_id,grant_version,tool_id,operation_id,schema_version,side_effect_class,resource_scope,constraints,not_before,expires_at,created_by) VALUES ($1,$2,$3,1,'inventory.read','list',1,'read',$4,'{}'::jsonb,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&grant_id)
         .bind(serde_json::json!({"ids":["app:crm"]}))
         .execute(&mut *fixture).await.expect("insert grant");
        fixture.commit().await.expect("commit fixture");

        let repo = PostgresExecutionRepository::new(pool.clone());
        let intent = NewExecutionIntent {
            agent_id: agent_id.clone(),
            grant_id: grant_id.clone(),
            operation_id: "list".into(),
            resource_id: "app:crm".into(),
            idempotency_key: format!("atomic-gate-{suffix}"),
            request_digest: [9u8; 32],
            intent: serde_json::json!({"resource":"app:crm"}),
        };
        let created = repo.create_intent(&principal, &intent).await.expect("create service intent");
        let claim = repo.claim_one(&principal, 60).await
            .expect("claim intent").expect("one claim");

        // Hold the exact workload certificate registration row while its validity is shortened in an uncommitted transaction. The dispatch gate must
        // pass the unchanged workload identity lock, block on the certificate FOR SHARE lock,
        // then observe the committed revocation and refuse the leased -> dispatching transition.
        let mut expire = pool.begin().await.expect("begin concurrent registration expiry");
        set_tenant(&mut expire, &tenant_id).await.expect("set registration-expiry tenant");
        let updated = sqlx::query(
            "UPDATE aegis_authority.workload_certificates SET registration_not_after=clock_timestamp()-interval '1 second', updated_at=clock_timestamp() WHERE tenant_id=$1 AND certificate_id=$2 AND status='active'"
        ).bind(&tenant_id).bind(&certificate_id)
         .execute(&mut *expire).await.expect("stage workload certificate registration expiry");
        assert_eq!(updated.rows_affected(), 1, "the exact active registration must be expired");

        // Use the exact authenticated connection whose leaf certificate is
        // registered in this fixture. A fresh helper connection would carry a
        // different ephemeral certificate and be rejected before reaching the
        // certificate-row lock under test.
        let gate_pool = pool.clone();
        let gate = tokio::spawn(async move {
            PostgresExecutionRepository::new(gate_pool)
                .begin_dispatch_with_authenticated_workload(&connection, &claim)
                .await
        });

        let wait_for_lock = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%aegis_authority.workload_certificates%' AND query LIKE '%FOR SHARE%')"
                ).fetch_one(&pool).await.expect("inspect PostgreSQL lock wait");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(wait_for_lock.is_ok(), "dispatch gate should wait on the workload certificate registration expiry row lock");

        expire.commit().await.expect("commit registration expiry");
        assert!(matches!(gate.await.expect("join dispatch gate"), Ok(false)),
            "dispatch must be denied after concurrent workload registration expiry commits");

        let mut cleanup = pool.begin().await.expect("begin fixture cleanup");
        set_tenant(&mut cleanup, &tenant_id).await.expect("set cleanup tenant");
        sqlx::query("DELETE FROM aegis_authority.workload_certificates WHERE tenant_id=$1 AND certificate_id=$2")
            .bind(&tenant_id).bind(&certificate_id).execute(&mut *cleanup).await.expect("delete certificate");
        sqlx::query("DELETE FROM aegis_authority.workload_identities WHERE tenant_id=$1 AND workload_id=$2")
            .bind(&tenant_id).bind(&workload_id).execute(&mut *cleanup).await.expect("delete workload");
        cleanup.commit().await.expect("commit cleanup");
        let _ = created;
        pool.close().await;
    }
    #[tokio::test]
    async fn concurrent_tool_grant_expiry_wins_before_dispatch_linearization() {
        let Some(pool) = pool().await else { return };
        let (raw_connection, client_der) =
            crate::workload_identity_repository::tests::authenticated_hybrid_peer();
        let suffix = Uuid::new_v4().to_string();
        let tenant_id = format!("atomic-tenant-{suffix}");
        let issuer_id = format!("issuer-{suffix}");
        let workload_id = format!("workload-{suffix}");
        let certificate_id = format!("certificate-{suffix}");
        let agent_id = format!("agent-{suffix}");
        let binding_id = format!("binding-{suffix}");
        let grant_id = format!("grant-{suffix}");
        let subject_id = "worker-service".to_owned();
        let fingerprint = crate::workload_identity_repository::tests::sha256_for_test(&client_der);
        let anchor: [u8; 32] = fingerprint.as_slice().try_into().expect("32-byte trust anchor fingerprint");
        let connection = crate::authenticated_workload_connection::AuthenticatedWorkloadConnection::from_test_connection(
            raw_connection, tenant_id.clone(), "prod".into(), "test-profile".into(), 1, anchor,
        );
        let principal = VerifiedExecutionPrincipal::from_verified_context(
            tenant_id.clone(), "service".into(), subject_id.clone()
        ).expect("verified service principal");

        let mut fixture = pool.begin().await.expect("begin fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_trust_issuers (tenant_id,issuer_id,environment,trust_domain,issuer_name,certificate_fingerprint,status,not_before,not_after,created_by) VALUES ($1,$2,'prod','workloads.example','test-root',$3,'active',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&issuer_id).bind(fingerprint.clone())
         .execute(&mut *fixture).await.expect("insert issuer");
        fixture.commit().await.expect("commit trust issuer before profile allocation");
        let registrar = crate::postgres_verifier_profile_repository::VerifiedRegistrarContext
            ::from_verified_server_context(tenant_id.clone(), format!("human:registrar-{suffix}"))
            .expect("verified registrar context");
        let profile_repository =
            crate::postgres_verifier_profile_repository::PostgresVerifierProfileRepository::new(pool.clone());
        let registered = profile_repository.reserve_and_register(
            &registrar,
            &crate::postgres_verifier_profile_repository::NewVerifierProfile {
                profile_id: "test-profile".into(),
                issuer_id: issuer_id.clone(),
                environment: "prod".into(),
                trust_anchor_sha256: anchor,
                not_before: chrono::Utc::now() - chrono::Duration::hours(1),
                not_after: chrono::Utc::now() + chrono::Duration::hours(1),
                reason_code: format!("dispatch-test-{suffix}"),
            },
        ).await.expect("reserve and register verifier profile");
        assert_eq!(registered.profile_version, 1);
        let lifecycle =
            crate::postgres_verifier_profile_lifecycle::PostgresVerifierProfileLifecycleRepository::new(pool.clone());
        let lifecycle_context =
            crate::postgres_verifier_profile_lifecycle::VerifiedProfileLifecycleContext
                ::from_verified_server_context(
                    tenant_id.clone(),
                    format!("human:profile-admin-{suffix}"),
                    [
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Activate,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Disable,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Revoke,
                    ],
                ).expect("authorized lifecycle context");
        lifecycle.activate(
            &lifecycle_context, "test-profile", 1, 1,
            &format!("activate-test-profile-{suffix}"),
            &format!("corr-activate-test-profile-{suffix}"),
        ).await.expect("activate exact verifier profile");

        let mut fixture = pool.begin().await.expect("begin workload fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set workload fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_identities (tenant_id,workload_id,principal_subject_id,environment,dns_san,status,created_by) VALUES ($1,$2,$3,'prod','worker.prod.workloads.example','active','test')"
        ).bind(&tenant_id).bind(&workload_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert workload");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_certificates (tenant_id,certificate_id,workload_id,issuer_id,environment,dns_san,certificate_serial_hex,certificate_fingerprint,certificate_not_before,certificate_not_after,registration_not_before,registration_not_after,status,activated_at,created_by) VALUES ($1,$2,$3,$4,'prod','worker.prod.workloads.example','01',$5,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '2 hours',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','active',clock_timestamp(),'test')"
        ).bind(&tenant_id).bind(&certificate_id).bind(&workload_id).bind(&issuer_id).bind(fingerprint)
         .execute(&mut *fixture).await.expect("insert certificate");
        sqlx::query(
            "INSERT INTO aegis_authority.agents (tenant_id,agent_id,display_name,purpose,owner_subject_id,agent_type,environment,status,model_policy_id) VALUES ($1,$2,'Atomic dispatch test','Test workload dispatch','owner','service','prod','active','model-policy:test')"
        ).bind(&tenant_id).bind(&agent_id)
         .execute(&mut *fixture).await.expect("insert agent");
        sqlx::query(
            "INSERT INTO aegis_authority.agent_invocation_bindings (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,not_before,expires_at,created_by) VALUES ($1,$2,$3,'service',$4,'prod',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&binding_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert binding");
        sqlx::query(
            "INSERT INTO aegis_authority.tool_grants (tenant_id,agent_id,grant_id,grant_version,tool_id,operation_id,schema_version,side_effect_class,resource_scope,constraints,not_before,expires_at,created_by) VALUES ($1,$2,$3,1,'inventory.read','list',1,'read',$4,'{}'::jsonb,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&grant_id)
         .bind(serde_json::json!({"ids":["app:crm"]}))
         .execute(&mut *fixture).await.expect("insert grant");
        fixture.commit().await.expect("commit fixture");

        let repo = PostgresExecutionRepository::new(pool.clone());
        let intent = NewExecutionIntent {
            agent_id: agent_id.clone(),
            grant_id: grant_id.clone(),
            operation_id: "list".into(),
            resource_id: "app:crm".into(),
            idempotency_key: format!("atomic-gate-{suffix}"),
            request_digest: [9u8; 32],
            intent: serde_json::json!({"resource":"app:crm"}),
        };
        let created = repo.create_intent(&principal, &intent).await.expect("create service intent");
        let claim = repo.claim_one(&principal, 60).await
            .expect("claim intent").expect("one claim");

        // Hold the exact tool grant row while its validity is shortened in an uncommitted transaction. The dispatch gate must
        // pass the unchanged workload identity lock, block on the grant FOR SHARE lock,
        // then observe the committed expiry and refuse the leased -> dispatching transition.
        let mut expire = pool.begin().await.expect("begin concurrent grant expiry");
        set_tenant(&mut expire, &tenant_id).await.expect("set grant-expiry tenant");
        let updated = sqlx::query(
            "UPDATE aegis_authority.tool_grants SET expires_at=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND agent_id=$2 AND grant_id=$3 AND revoked_at IS NULL"
        ).bind(&tenant_id).bind(&agent_id).bind(&grant_id)
         .execute(&mut *expire).await.expect("stage tool grant expiry");
        assert_eq!(updated.rows_affected(), 1, "the exact active grant must be expired");

        // Use the exact authenticated connection whose leaf certificate is
        // registered in this fixture. A fresh helper connection would carry a
        // different ephemeral certificate and be rejected before reaching the
        // grant-row lock under test.
        let gate_pool = pool.clone();
        let gate = tokio::spawn(async move {
            PostgresExecutionRepository::new(gate_pool)
                .begin_dispatch_with_authenticated_workload(&connection, &claim)
                .await
        });

        let wait_for_lock = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%aegis_authority.tool_grants%' AND query LIKE '%FOR SHARE%')"
                ).fetch_one(&pool).await.expect("inspect PostgreSQL lock wait");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(wait_for_lock.is_ok(), "dispatch gate should wait on the tool grant expiry row lock");

        expire.commit().await.expect("commit grant expiry");
        assert!(matches!(gate.await.expect("join dispatch gate"), Ok(false)),
            "dispatch must be denied after concurrent tool grant expiry commits");

        let mut cleanup = pool.begin().await.expect("begin fixture cleanup");
        set_tenant(&mut cleanup, &tenant_id).await.expect("set cleanup tenant");
        sqlx::query("DELETE FROM aegis_authority.workload_certificates WHERE tenant_id=$1 AND certificate_id=$2")
            .bind(&tenant_id).bind(&certificate_id).execute(&mut *cleanup).await.expect("delete certificate");
        sqlx::query("DELETE FROM aegis_authority.workload_identities WHERE tenant_id=$1 AND workload_id=$2")
            .bind(&tenant_id).bind(&workload_id).execute(&mut *cleanup).await.expect("delete workload");
        cleanup.commit().await.expect("commit cleanup");
        let _ = created;
        pool.close().await;
    }
    #[tokio::test]
    async fn verifier_profile_negative_dispatch_matrix_keeps_execution_leased() {
        let Some(pool) = pool().await else { return };
        let (raw_connection, client_der) =
            crate::workload_identity_repository::tests::authenticated_hybrid_peer();
        let suffix = Uuid::new_v4().to_string();
        let tenant_id = format!("atomic-tenant-{suffix}");
        let issuer_id = format!("issuer-{suffix}");
        let workload_id = format!("workload-{suffix}");
        let certificate_id = format!("certificate-{suffix}");
        let agent_id = format!("agent-{suffix}");
        let binding_id = format!("binding-{suffix}");
        let grant_id = format!("grant-{suffix}");
        let subject_id = "worker-service".to_owned();
        let fingerprint = crate::workload_identity_repository::tests::sha256_for_test(&client_der);
        let anchor: [u8; 32] = fingerprint.as_slice().try_into().expect("32-byte trust anchor fingerprint");
        let mut connection = crate::authenticated_workload_connection::AuthenticatedWorkloadConnection::from_test_connection(
            raw_connection, tenant_id.clone(), "prod".into(), "test-profile".into(), 1, anchor,
        );
        let principal = VerifiedExecutionPrincipal::from_verified_context(
            tenant_id.clone(), "service".into(), subject_id.clone()
        ).expect("verified service principal");

        let mut fixture = pool.begin().await.expect("begin fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_trust_issuers (tenant_id,issuer_id,environment,trust_domain,issuer_name,certificate_fingerprint,status,not_before,not_after,created_by) VALUES ($1,$2,'prod','workloads.example','test-root',$3,'active',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&issuer_id).bind(fingerprint.clone())
         .execute(&mut *fixture).await.expect("insert issuer");
        fixture.commit().await.expect("commit trust issuer before profile allocation");
        let registrar = crate::postgres_verifier_profile_repository::VerifiedRegistrarContext
            ::from_verified_server_context(tenant_id.clone(), format!("human:registrar-{suffix}"))
            .expect("verified registrar context");
        let profile_repository =
            crate::postgres_verifier_profile_repository::PostgresVerifierProfileRepository::new(pool.clone());
        let registered = profile_repository.reserve_and_register(
            &registrar,
            &crate::postgres_verifier_profile_repository::NewVerifierProfile {
                profile_id: "test-profile".into(),
                issuer_id: issuer_id.clone(),
                environment: "prod".into(),
                trust_anchor_sha256: anchor,
                not_before: chrono::Utc::now() - chrono::Duration::hours(1),
                not_after: chrono::Utc::now() + chrono::Duration::hours(1),
                reason_code: format!("dispatch-test-{suffix}"),
            },
        ).await.expect("reserve and register verifier profile");
        assert_eq!(registered.profile_version, 1);
        let lifecycle =
            crate::postgres_verifier_profile_lifecycle::PostgresVerifierProfileLifecycleRepository::new(pool.clone());
        let lifecycle_context =
            crate::postgres_verifier_profile_lifecycle::VerifiedProfileLifecycleContext
                ::from_verified_server_context(
                    tenant_id.clone(),
                    format!("human:profile-admin-{suffix}"),
                    [
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Activate,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Disable,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Revoke,
                    ],
                ).expect("authorized lifecycle context");
        lifecycle.activate(
            &lifecycle_context, "test-profile", 1, 1,
            &format!("activate-test-profile-{suffix}"),
            &format!("corr-activate-test-profile-{suffix}"),
        ).await.expect("activate exact verifier profile");

        let mut fixture = pool.begin().await.expect("begin workload fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set workload fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_identities (tenant_id,workload_id,principal_subject_id,environment,dns_san,status,created_by) VALUES ($1,$2,$3,'prod','worker.prod.workloads.example','active','test')"
        ).bind(&tenant_id).bind(&workload_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert workload");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_certificates (tenant_id,certificate_id,workload_id,issuer_id,environment,dns_san,certificate_serial_hex,certificate_fingerprint,certificate_not_before,certificate_not_after,registration_not_before,registration_not_after,status,activated_at,created_by) VALUES ($1,$2,$3,$4,'prod','worker.prod.workloads.example','01',$5,clock_timestamp()-interval '1 hour',clock_timestamp()+interval '2 hours',clock_timestamp()-interval '1 hour',clock_timestamp()+interval '1 hour','active',clock_timestamp(),'test')"
        ).bind(&tenant_id).bind(&certificate_id).bind(&workload_id).bind(&issuer_id).bind(fingerprint)
         .execute(&mut *fixture).await.expect("insert certificate");
        sqlx::query(
            "INSERT INTO aegis_authority.agents (tenant_id,agent_id,display_name,purpose,owner_subject_id,agent_type,environment,status,model_policy_id) VALUES ($1,$2,'Atomic dispatch test','Test workload dispatch','owner','service','prod','active','model-policy:test')"
        ).bind(&tenant_id).bind(&agent_id)
         .execute(&mut *fixture).await.expect("insert agent");
        sqlx::query(
            "INSERT INTO aegis_authority.agent_invocation_bindings (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,not_before,expires_at,created_by) VALUES ($1,$2,$3,'service',$4,'prod',clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&binding_id).bind(&subject_id)
         .execute(&mut *fixture).await.expect("insert binding");
        sqlx::query(
            "INSERT INTO aegis_authority.tool_grants (tenant_id,agent_id,grant_id,grant_version,tool_id,operation_id,schema_version,side_effect_class,resource_scope,constraints,not_before,expires_at,created_by) VALUES ($1,$2,$3,1,'inventory.read','list',1,'read',$4,'{}'::jsonb,clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&grant_id)
         .bind(serde_json::json!({"ids":["app:crm"]}))
         .execute(&mut *fixture).await.expect("insert grant");
        fixture.commit().await.expect("commit fixture");

        let repo = PostgresExecutionRepository::new(pool.clone());
        let intent = NewExecutionIntent {
            agent_id: agent_id.clone(),
            grant_id,
            operation_id: "list".into(),
            resource_id: "app:crm".into(),
            idempotency_key: format!("atomic-gate-{suffix}"),
            request_digest: [9u8; 32],
            intent: serde_json::json!({"resource":"app:crm"}),
        };
        let created = repo.create_intent(&principal, &intent).await.expect("create service intent");
        let claim = repo.claim_one(&principal, 60).await
            .expect("claim intent").expect("one claim");

        // The five negative cases below reuse this still-leased intent and the
        // immutable accepted connection. Every registry mutation is performed
        // under an explicit tenant context; each denial is checked in PostgreSQL.
        async fn assert_still_leased(pool: &PgPool, tenant: &str, execution_id: Uuid) {
            let mut tx = pool.begin().await.expect("begin status assertion");
            set_tenant(&mut tx, tenant).await.expect("set status tenant");
            let status: String = sqlx::query_scalar(
                "SELECT status FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND execution_id=$2"
            ).bind(tenant).bind(execution_id)
             .fetch_one(&mut *tx).await.expect("read persisted execution status");
            tx.commit().await.expect("commit status assertion");
            assert_eq!(status, "leased", "a denied verifier-profile case must not cross into dispatching");
        }

        // Negative cases use the test-only metadata setter to exercise the
        // database gate's exact tenant/profile/environment/anchor matching.
        // Production callers cannot mutate the acceptor-pinned profile.
        connection.set_test_profile(
            tenant_id.clone(), "prod".into(), "missing-profile".into(), 1, anchor,
        );
        assert!(!repo.begin_dispatch_with_authenticated_workload(&connection, &claim).await
            .expect("missing exact profile should deny"));
        assert_still_leased(&pool, &tenant_id, created.execution_id).await;

        let other_tenant = format!("other-tenant-{suffix}");
        connection.set_test_profile(
            other_tenant, "prod".into(), "test-profile".into(), 1, anchor,
        );
        assert!(!repo.begin_dispatch_with_authenticated_workload(&connection, &claim).await
            .expect("cross-tenant context must deny"));
        assert_still_leased(&pool, &tenant_id, created.execution_id).await;

        connection.set_test_profile(
            tenant_id.clone(), "staging".into(), "test-profile".into(), 1, anchor,
        );
        assert!(!repo.begin_dispatch_with_authenticated_workload(&connection, &claim).await
            .expect("wrong environment must deny"));
        assert_still_leased(&pool, &tenant_id, created.execution_id).await;

        let wrong_anchor = [0xA5u8; 32];
        connection.set_test_profile(
            tenant_id.clone(), "prod".into(), "test-profile".into(), 1, wrong_anchor,
        );
        assert!(!repo.begin_dispatch_with_authenticated_workload(&connection, &claim).await
            .expect("wrong trust anchor must deny"));
        assert_still_leased(&pool, &tenant_id, created.execution_id).await;

        connection.set_test_profile(
            tenant_id.clone(), "prod".into(), "test-profile".into(), 1, anchor,
        );

        // Positive control: the exact active, current profile and matching
        // tenant/environment/anchor still permit only the database transition.
        let mut positive_request = intent.clone();
        positive_request.idempotency_key = format!("profile-positive-{suffix}");
        let positive_execution = repo.create_intent(&principal, &positive_request)
            .await.expect("create positive-control intent");
        let positive_claim = repo.claim_one(&principal, 60).await
            .expect("claim positive-control intent").expect("positive-control claim");
        assert!(repo.begin_dispatch_with_authenticated_workload(&connection, &positive_claim).await
            .expect("valid exact verifier profile should permit test-only transition"));
        let mut positive_status_tx = pool.begin().await.expect("begin positive status read");
        set_tenant(&mut positive_status_tx, &tenant_id).await.expect("set positive status tenant");
        let positive_status: String = sqlx::query_scalar(
            "SELECT status FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND execution_id=$2"
        ).bind(&tenant_id).bind(positive_execution.execution_id)
         .fetch_one(&mut *positive_status_tx).await.expect("read positive-control status");
        positive_status_tx.commit().await.expect("commit positive status read");
        assert_eq!(positive_status, "dispatching", "positive control is only the durable database boundary");

        // Authorized rotation overlap: register v2 in an uncommitted transaction
        // while an already-authenticated connection remains pinned to v1. The
        // v1 dispatch must evaluate the exact v1 row, not wait for or inherit v2.
        // Both versions are active during the explicit overlap window.
        let mut overlap_request = intent.clone();
        overlap_request.idempotency_key = format!("profile-overlap-{suffix}");
        let overlap_execution = repo.create_intent(&principal, &overlap_request)
            .await.expect("create rotation-overlap intent");
        let overlap_claim = repo.claim_one(&principal, 60).await
            .expect("claim rotation-overlap intent").expect("rotation-overlap claim");

        let registrar = crate::postgres_verifier_profile_repository::VerifiedRegistrarContext
            ::from_verified_server_context(tenant_id.clone(), format!("human:rotation-registrar-{suffix}"))
            .expect("verified rotation registrar");
        let profile_repository =
            crate::postgres_verifier_profile_repository::PostgresVerifierProfileRepository::new(pool.clone());
        let registered_v2 = profile_repository.reserve_and_register(
            &registrar,
            &crate::postgres_verifier_profile_repository::NewVerifierProfile {
                profile_id: "test-profile".into(),
                issuer_id: issuer_id.clone(),
                environment: "prod".into(),
                trust_anchor_sha256: anchor,
                not_before: chrono::Utc::now() - chrono::Duration::hours(1),
                not_after: chrono::Utc::now() + chrono::Duration::hours(1),
                reason_code: format!("rotation-overlap-{suffix}"),
            },
        ).await.expect("reserve and register verifier profile v2");
        assert_eq!(registered_v2.profile_version, 2);

        let lifecycle = crate::postgres_verifier_profile_lifecycle::PostgresVerifierProfileLifecycleRepository::new(pool.clone());
        let lifecycle_context =
            crate::postgres_verifier_profile_lifecycle::VerifiedProfileLifecycleContext
                ::from_verified_server_context(
                    tenant_id.clone(),
                    format!("human:rotation-admin-{suffix}"),
                    [
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Activate,
                    ],
                ).expect("authorized rotation lifecycle context");
        lifecycle.activate(
            &lifecycle_context, "test-profile", 2, 1,
            &format!("activate-rotation-v2-{suffix}"),
            &format!("corr-activate-rotation-v2-{suffix}"),
        ).await.expect("activate exact verifier profile v2");

        assert!(repo.begin_dispatch_with_authenticated_workload(&connection, &overlap_claim).await
            .expect("v1-pinned connection should remain valid during authorized overlap"),
            "an active v1 connection must continue to resolve exact v1 while v2 is registered");

        let mut overlap_status_tx = pool.begin().await.expect("begin overlap status read");
        set_tenant(&mut overlap_status_tx, &tenant_id).await.expect("set overlap status tenant");
        let overlap_status: String = sqlx::query_scalar(
            "SELECT status FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND execution_id=$2"
        ).bind(&tenant_id).bind(overlap_execution.execution_id)
         .fetch_one(&mut *overlap_status_tx).await.expect("read overlap execution status");
        let active_versions: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM aegis_authority.workload_verifier_profiles WHERE tenant_id=$1 AND profile_id='test-profile' AND status='active' AND profile_version IN (1,2)"
        ).bind(&tenant_id).fetch_one(&mut *overlap_status_tx).await
         .expect("count active overlapping profile versions");
        overlap_status_tx.commit().await.expect("commit overlap status read");
        assert_eq!(overlap_status, "dispatching", "overlap permits only the database transition");
        assert_eq!(active_versions, 2, "both explicitly active versions must coexist during overlap");

        // Concurrent verifier-profile revocation: hold the profile row's
        // UPDATE lock before dispatch begins. The dispatch transaction must
        // block on its FOR SHARE read, then observe the committed revocation
        // and leave the intent leased. This proves the profile row participates
        // in the same database authorization linearization point.
        let mut race_request = intent.clone();
        race_request.idempotency_key = format!("profile-revoke-race-{suffix}");
        let race_execution = repo.create_intent(&principal, &race_request)
            .await.expect("create profile-revocation race intent");
        let race_claim = repo.claim_one(&principal, 60).await
            .expect("claim profile-revocation race intent").expect("race claim");

        let mut revoke_profile = pool.begin().await.expect("begin concurrent profile revocation");
        set_tenant(&mut revoke_profile, &tenant_id).await.expect("set profile-revocation tenant");
        sqlx::query(
            "UPDATE aegis_authority.workload_verifier_profiles SET status='revoked',revoked_at=clock_timestamp(),updated_at=clock_timestamp(),row_version=row_version+1 WHERE tenant_id=$1 AND profile_id='test-profile' AND profile_version=1"
        ).bind(&tenant_id).execute(&mut *revoke_profile).await
         .expect("hold verifier-profile revocation row lock");

        let gate_pool = pool.clone();
        let gate = tokio::spawn(async move {
            PostgresExecutionRepository::new(gate_pool)
                .begin_dispatch_with_authenticated_workload(&connection, &race_claim)
                .await
        });
        let wait_for_profile_lock = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%workload_verifier_profiles%' AND query LIKE '%FOR SHARE%')"
                ).fetch_one(&pool).await.expect("inspect verifier-profile lock wait");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(wait_for_profile_lock.is_ok(),
            "dispatch must wait on the concurrent verifier-profile revocation lock");

        revoke_profile.commit().await.expect("commit verifier-profile revocation");
        assert!(matches!(gate.await.expect("join profile-revocation dispatch"), Ok(false)),
            "dispatch must deny after verifier-profile revocation commits");
        assert_still_leased(&pool, &tenant_id, race_execution.execution_id).await;

        let _ = created;
        pool.close().await;
    }

    #[tokio::test]
    async fn durable_intent_is_idempotent_and_claim_is_tenant_scoped() {
        let Some(pool) = pool().await else { return };
        let repo = PostgresExecutionRepository::new(pool.clone());
        let suffix = Uuid::new_v4().to_string();
        let tenant = format!("tenant-{suffix}");
        let agent = format!("agent-{suffix}");
        let binding = format!("binding-{suffix}");
        let grant = format!("grant-{suffix}");
        let principal = VerifiedExecutionPrincipal::from_verified_context(
            tenant.clone(), "human".into(), format!("human:operator-{suffix}")
        ).expect("verified test principal");

        let worker_principal = VerifiedExecutionPrincipal::from_verified_context(
            tenant.clone(), "service".into(), format!("service:worker-{suffix}")
        ).expect("verified worker principal");

        let mut tx = pool.begin().await.expect("begin fixture");
        set_tenant(&mut tx, &tenant).await.expect("set fixture tenant");
        sqlx::query("INSERT INTO aegis_authority.agents (tenant_id,agent_id,display_name,purpose,owner_subject_id,agent_type,environment,status,model_policy_id) VALUES ($1,$2,'Execution test','Test durable execution','owner','test','test','active','model-policy:test')")
            .bind(&tenant).bind(&agent).execute(&mut *tx).await.expect("insert agent");
        sqlx::query("INSERT INTO aegis_authority.agent_invocation_bindings (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,not_before,expires_at,created_by) VALUES ($1,$2,$3,'human',$4,'test',$5,$6,'test-admin')")
            .bind(&tenant).bind(&agent).bind(&binding).bind(&principal.subject_id)
            .bind(Utc::now()-Duration::minutes(1)).bind(Utc::now()+Duration::hours(1))
            .execute(&mut *tx).await.expect("insert binding");
        sqlx::query("INSERT INTO aegis_authority.agent_invocation_bindings (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,not_before,expires_at,created_by) VALUES ($1,$2,$3,'service',$4,'test',$5,$6,'test-admin')")
            .bind(&tenant).bind(&agent).bind(format!("worker-binding-{suffix}")).bind(&worker_principal.subject_id)
            .bind(Utc::now()-Duration::minutes(1)).bind(Utc::now()+Duration::hours(1))
            .execute(&mut *tx).await.expect("insert worker invocation binding");
        let wrong_environment_worker = format!("service:wrong-environment-worker-{suffix}");
        sqlx::query("INSERT INTO aegis_authority.agent_invocation_bindings (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,not_before,expires_at,created_by) VALUES ($1,$2,$3,'service',$4,'production',$5,$6,'test-admin')")
            .bind(&tenant).bind(&agent).bind(format!("worker-binding-wrong-env-{suffix}")).bind(&wrong_environment_worker)
            .bind(Utc::now()-Duration::minutes(1)).bind(Utc::now()+Duration::hours(1))
            .execute(&mut *tx).await.expect("insert wrong-environment worker binding");
        sqlx::query("INSERT INTO aegis_authority.tool_grants (tenant_id,agent_id,grant_id,grant_version,tool_id,operation_id,schema_version,side_effect_class,resource_scope,constraints,not_before,expires_at,created_by) VALUES ($1,$2,$3,1,'inventory.read','list',1,'read',$4,'{}'::jsonb,$5,$6,'test-admin')")
            .bind(&tenant).bind(&agent).bind(&grant).bind(serde_json::json!({"ids":["app:crm"]}))
            .bind(Utc::now()-Duration::minutes(1)).bind(Utc::now()+Duration::hours(1))
            .execute(&mut *tx).await.expect("insert grant");
        tx.commit().await.expect("commit fixture");

        let request = NewExecutionIntent {
            agent_id: agent.clone(), grant_id: grant, operation_id: "list".into(),
            resource_id: "app:crm".into(), idempotency_key: format!("idem-key-{suffix}"),
            request_digest: [7u8; 32], intent: serde_json::json!({"resource":"app:crm"}),
        };
        let first = repo.create_intent(&principal, &request).await.expect("create intent");
        assert!(!first.already_existed);
        let retry = repo.create_intent(&principal, &request).await.expect("idempotent retry");
        assert!(retry.already_existed);
        assert_eq!(first.execution_id, retry.execution_id);

        let mut changed = request.clone();
        changed.request_digest = [8u8; 32];
        assert!(matches!(
            repo.create_intent(&principal, &changed).await,
            Err(CreateExecutionError::IdempotencyConflict)
        ));

        let wrong_environment_principal = VerifiedExecutionPrincipal::from_verified_context(
            tenant.clone(), "service".into(), wrong_environment_worker,
        ).expect("wrong-environment worker principal");
        let mut wrong_environment_request = request.clone();
        wrong_environment_request.idempotency_key = format!("idem-wrong-environment-{suffix}");
        assert!(matches!(
            repo.create_intent(&wrong_environment_principal, &wrong_environment_request).await,
            Err(CreateExecutionError::NotAuthorized)
        ), "a service binding for a different agent environment cannot create an intent");
        assert!(repo.claim_one(&wrong_environment_principal, 30).await
            .expect("wrong-environment worker claim check").is_none(),
            "a service binding for a different agent environment cannot reserve this intent");

        let unauthorized_worker = VerifiedExecutionPrincipal::from_verified_context(
            tenant.clone(), "service".into(), "service:unbound-worker".into(),
        ).expect("unbound worker principal");
        assert!(repo.claim_one(&unauthorized_worker, 30).await
            .expect("unbound worker claim check").is_none(),
            "a service without an active agent invocation binding cannot reserve the intent");
        let claim = repo.claim_one(&worker_principal, 30).await.expect("claim work")
            .expect("one pending intent");
        assert_eq!(claim.execution_id, first.execution_id);
        assert_eq!(claim.fencing_token, 1);
        assert_eq!(claim.lease_owner, worker_principal.subject_id);
        assert!(repo.renew_lease(&worker_principal, &claim, 45).await.expect("renew active lease"));

        // Renewal must serialize with a concurrent binding revocation. Hold
        // the revocation row lock, prove renewal waits on that authority row,
        // then commit revocation and verify renewal cannot extend the lease.
        let mut lease_before_race_tx = pool.begin().await.expect("read lease before renewal/revocation race");
        set_tenant(&mut lease_before_race_tx, &tenant).await.expect("set pre-race lease tenant");
        let lease_expiry_before_race: f64 = sqlx::query_scalar(
            "SELECT extract(epoch FROM lease_expires_at)::float8 FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND execution_id=$2"
        ).bind(&tenant).bind(claim.execution_id)
         .fetch_one(&mut *lease_before_race_tx).await.expect("read pre-race lease expiry");
        lease_before_race_tx.commit().await.expect("commit pre-race lease read");

        let mut renewal_race_revoke = pool.begin().await.expect("begin renewal/revocation race");
        set_tenant(&mut renewal_race_revoke, &tenant).await.expect("set renewal/revocation tenant");
        sqlx::query(
            "UPDATE aegis_authority.agent_invocation_bindings
             SET revoked_at=clock_timestamp()
             WHERE tenant_id=$1 AND agent_id=$2 AND principal_type='service'
               AND subject_id=$3 AND environment='test' AND revoked_at IS NULL"
        ).bind(&tenant).bind(&agent).bind(&worker_principal.subject_id)
         .execute(&mut *renewal_race_revoke).await.expect("stage renewal-race binding revocation");

        let renewal_pool = pool.clone();
        let renewal_principal = worker_principal.clone();
        let renewal_claim = claim.clone();
        let renewal_task = tokio::spawn(async move {
            PostgresExecutionRepository::new(renewal_pool)
                .renew_lease(&renewal_principal, &renewal_claim, 45).await
        });
        let renewal_waiting = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                        SELECT 1 FROM pg_stat_activity
                        WHERE wait_event_type='Lock'
                          AND query LIKE '%agent_invocation_bindings%'
                    )"
                ).fetch_one(&pool).await.expect("inspect renewal lock wait");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(renewal_waiting.is_ok(),
            "lease renewal must wait for an in-flight invocation-binding revocation");
        renewal_race_revoke.commit().await.expect("commit renewal-race binding revocation");
        assert!(!renewal_task.await.expect("join renewal task")
            .expect("renewal after revocation"),
            "renewal must reject the binding after concurrent revocation commits");

        let mut lease_after_race_tx = pool.begin().await.expect("read lease after renewal/revocation race");
        set_tenant(&mut lease_after_race_tx, &tenant).await.expect("set post-race lease tenant");
        let lease_expiry_after_race: f64 = sqlx::query_scalar(
            "SELECT extract(epoch FROM lease_expires_at)::float8 FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND execution_id=$2"
        ).bind(&tenant).bind(claim.execution_id)
         .fetch_one(&mut *lease_after_race_tx).await.expect("read post-race lease expiry");
        lease_after_race_tx.commit().await.expect("commit post-race lease read");
        assert_eq!(lease_expiry_after_race, lease_expiry_before_race,
            "denied renewal must leave the lease expiry unchanged");

        // A revoked worker binding must not keep extending an otherwise live lease.
        let mut revoke_worker_tx = pool.begin().await.expect("begin worker-binding revocation");
        set_tenant(&mut revoke_worker_tx, &tenant).await.expect("set worker-binding tenant");
        sqlx::query("UPDATE aegis_authority.agent_invocation_bindings SET revoked_at=clock_timestamp() WHERE tenant_id=$1 AND agent_id=$2 AND subject_id=$3 AND principal_type='service' AND environment='test' AND revoked_at IS NULL")
            .bind(&tenant).bind(&agent).bind(&worker_principal.subject_id)
            .execute(&mut *revoke_worker_tx).await.expect("revoke worker invocation binding");
        revoke_worker_tx.commit().await.expect("commit worker-binding revocation");
        assert!(!repo.renew_lease(&worker_principal, &claim, 45).await
            .expect("revoked worker cannot renew lease"));

        let mut restore_worker_tx = pool.begin().await.expect("begin worker-binding restoration");
        set_tenant(&mut restore_worker_tx, &tenant).await.expect("set restoration tenant");
        sqlx::query("INSERT INTO aegis_authority.agent_invocation_bindings (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,not_before,expires_at,created_by) VALUES ($1,$2,$3,'service',$4,'test',$5,$6,'test-admin')")
            .bind(&tenant).bind(&agent).bind(format!("worker-binding-restored-{suffix}"))
            .bind(&worker_principal.subject_id).bind(Utc::now()-Duration::minutes(1))
            .bind(Utc::now()+Duration::hours(1))
            .execute(&mut *restore_worker_tx).await.expect("restore worker invocation binding");
        restore_worker_tx.commit().await.expect("commit restored worker binding");

        // Complement the revocation-wins-first case above: renewal acquires
        // the binding's FOR SHARE lock first. Hold the intent row so renewal
        // remains in-flight while revocation attempts to acquire its row lock.
        let mut lease_before_wins_tx = pool.begin().await.expect("read lease before renewal-wins race");
        set_tenant(&mut lease_before_wins_tx, &tenant).await.expect("set pre-renewal-wins tenant");
        let lease_expiry_before_wins: f64 = sqlx::query_scalar(
            "SELECT extract(epoch FROM lease_expires_at)::float8 FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND execution_id=$2"
        ).bind(&tenant).bind(claim.execution_id)
         .fetch_one(&mut *lease_before_wins_tx).await.expect("read lease expiry before renewal-wins race");
        lease_before_wins_tx.commit().await.expect("commit pre-renewal-wins lease read");

        let mut intent_blocker = pool.begin().await.expect("begin intent-row blocker");
        set_tenant(&mut intent_blocker, &tenant).await.expect("set intent-blocker tenant");
        sqlx::query(
            "UPDATE aegis_authority.tool_execution_intents
             SET updated_at=updated_at
             WHERE tenant_id=$1 AND execution_id=$2"
        ).bind(&tenant).bind(claim.execution_id)
         .execute(&mut *intent_blocker).await.expect("hold execution-intent row lock");

        let renewal_wins_pool = pool.clone();
        let renewal_wins_principal = worker_principal.clone();
        let renewal_wins_claim = claim.clone();
        let renewal_wins_task = tokio::spawn(async move {
            PostgresExecutionRepository::new(renewal_wins_pool)
                .renew_lease(&renewal_wins_principal, &renewal_wins_claim, 90).await
        });
        let renewal_at_intent = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                        SELECT 1 FROM pg_stat_activity
                        WHERE wait_event_type='Lock'
                          AND query LIKE '%UPDATE aegis_authority.tool_execution_intents%'
                    )"
                ).fetch_one(&pool).await.expect("inspect renewal intent-row wait");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(renewal_at_intent.is_ok(),
            "renewal must reach the intent update while retaining its authority locks");

        let mut revoke_after_renewal = pool.begin().await.expect("begin revocation after renewal lock");
        set_tenant(&mut revoke_after_renewal, &tenant).await.expect("set revocation-after-renewal tenant");
        let revoke_tenant = tenant.clone();
        let revoke_agent = agent.clone();
        let revoke_subject = worker_principal.subject_id.clone();
        let revoke_task = tokio::spawn(async move {
            sqlx::query(
                "UPDATE aegis_authority.agent_invocation_bindings
                 SET revoked_at=clock_timestamp()
                 WHERE tenant_id=$1 AND agent_id=$2 AND principal_type='service'
                   AND subject_id=$3 AND environment='test' AND revoked_at IS NULL"
            ).bind(&revoke_tenant).bind(&revoke_agent).bind(&revoke_subject)
             .execute(&mut *revoke_after_renewal).await?;
            revoke_after_renewal.commit().await
        });
        let revocation_waiting = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                        SELECT 1 FROM pg_stat_activity
                        WHERE wait_event_type='Lock'
                          AND query LIKE '%UPDATE aegis_authority.agent_invocation_bindings%'
                    )"
                ).fetch_one(&pool).await.expect("inspect revocation wait on renewal binding lock");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(revocation_waiting.is_ok(),
            "binding revocation must wait while renewal holds the binding share lock");

        intent_blocker.commit().await.expect("release intent row after lock ordering established");
        assert!(renewal_wins_task.await.expect("join renewal-wins task")
            .expect("renewal transaction"),
            "renewal that acquired the binding lock first must complete");
        revoke_task.await.expect("join delayed binding revocation")
            .expect("revocation commits after renewal releases binding lock");

        let mut lease_after_wins_tx = pool.begin().await.expect("read lease after renewal-wins race");
        set_tenant(&mut lease_after_wins_tx, &tenant).await.expect("set post-renewal-wins tenant");
        let lease_expiry_after_wins: f64 = sqlx::query_scalar(
            "SELECT extract(epoch FROM lease_expires_at)::float8 FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND execution_id=$2"
        ).bind(&tenant).bind(claim.execution_id)
         .fetch_one(&mut *lease_after_wins_tx).await.expect("read lease expiry after renewal-wins race");
        lease_after_wins_tx.commit().await.expect("commit post-renewal-wins lease read");
        assert!(lease_expiry_after_wins > lease_expiry_before_wins,
            "successful renewal must extend the lease before revocation obtains its lock");

        // Restore an active binding so the subsequent independent claim-vs-
        // revocation regression starts from its intended authorized state.
        let mut restore_after_renewal_wins = pool.begin().await.expect("restore binding after renewal-wins race");
        set_tenant(&mut restore_after_renewal_wins, &tenant).await.expect("set post-renewal-wins restoration tenant");
        sqlx::query("INSERT INTO aegis_authority.agent_invocation_bindings (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,not_before,expires_at,created_by) VALUES ($1,$2,$3,'service',$4,'test',$5,$6,'test-admin')")
            .bind(&tenant).bind(&agent).bind(format!("worker-binding-renewal-wins-restored-{suffix}"))
            .bind(&worker_principal.subject_id).bind(Utc::now()-Duration::minutes(1))
            .bind(Utc::now()+Duration::hours(1))
            .execute(&mut *restore_after_renewal_wins).await.expect("restore active binding after renewal-wins race");
        restore_after_renewal_wins.commit().await.expect("commit post-renewal-wins binding restoration");

        // Claim must lock the active worker binding before locking/updating the
        // intent. Hold a concurrent revocation open and prove the claim waits,
        // then re-evaluates the binding after the revocation commits.
        let mut race_request = request.clone();
        race_request.idempotency_key = format!("idem-claim-revocation-race-{suffix}");
        let race_execution = repo.create_intent(&principal, &race_request).await
            .expect("create claim/revocation race intent");
        let mut race_revoke = pool.begin().await.expect("begin claim/revocation race");
        set_tenant(&mut race_revoke, &tenant).await.expect("set claim/revocation tenant");
        sqlx::query(
            "UPDATE aegis_authority.agent_invocation_bindings
             SET revoked_at=clock_timestamp()
             WHERE tenant_id=$1 AND agent_id=$2 AND principal_type='service'
               AND subject_id=$3 AND environment='test' AND revoked_at IS NULL"
        ).bind(&tenant).bind(&agent).bind(&worker_principal.subject_id)
         .execute(&mut *race_revoke).await.expect("stage worker-binding revocation");

        let claim_pool = pool.clone();
        let claim_principal = worker_principal.clone();
        let claim_task = tokio::spawn(async move {
            PostgresExecutionRepository::new(claim_pool)
                .claim_one(&claim_principal, 30).await
        });
        let claim_waiting = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                        SELECT 1 FROM pg_stat_activity
                        WHERE wait_event_type='Lock'
                          AND query LIKE '%agent_invocation_bindings%'
                    )"
                ).fetch_one(&pool).await.expect("inspect claim lock wait");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(claim_waiting.is_ok(),
            "worker claim must wait for an in-flight invocation-binding revocation");
        race_revoke.commit().await.expect("commit worker-binding revocation");
        assert!(claim_task.await.expect("join claim task")
            .expect("claim after revocation").is_none(),
            "claim must revalidate and reject the binding after revocation commits");

        let mut restore_after_race = pool.begin().await.expect("restore worker binding after race");
        set_tenant(&mut restore_after_race, &tenant).await.expect("set post-race restoration tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.agent_invocation_bindings
             (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,not_before,expires_at,created_by)
             VALUES ($1,$2,$3,'service',$4,'test',$5,$6,'test-admin')"
        ).bind(&tenant).bind(&agent).bind(format!("worker-binding-post-race-{suffix}"))
         .bind(&worker_principal.subject_id).bind(Utc::now()-Duration::minutes(1))
         .bind(Utc::now()+Duration::hours(1))
         .execute(&mut *restore_after_race).await.expect("restore worker binding after race");
        restore_after_race.commit().await.expect("commit post-race worker binding");
        assert_eq!(race_execution.execution_id,
            sqlx::query_scalar::<_, Uuid>(
                "SELECT execution_id FROM aegis_authority.tool_execution_intents
                 WHERE tenant_id=$1 AND execution_id=$2 AND status='pending'"
            ).bind(&tenant).bind(race_execution.execution_id)
             .fetch_one(&pool).await.expect("race intent remains pending"));
        let restored_race_claim = repo.claim_one(&worker_principal, 30).await
            .expect("claim pending intent after restoring binding")
            .expect("restored binding makes the pending race intent claimable");
        assert_eq!(restored_race_claim.execution_id, race_execution.execution_id,
            "revocation-denied intent remains claimable after a fresh binding is granted");

        // Agent suspension and lease operations share the agent-row lock as
        // their database linearization point. Cover both winner orderings for
        // claim and renewal; these tests concern durable DB state, not provider
        // cancellation.

        let mut suspend_first_request = request.clone();
        suspend_first_request.idempotency_key = format!("idem-agent-suspend-before-claim-{suffix}");
        let suspend_first_execution = repo.create_intent(&principal, &suspend_first_request).await
            .expect("create pending intent for suspension-before-claim test");
        // Suspension wins before claim obtains FOR SHARE: the waiting claim
        // must re-check the updated agent row and leave the intent pending.
        let mut suspended_claim_request = request.clone();
        suspended_claim_request.idempotency_key = format!("idem-agent-suspend-claim-denied-{suffix}");
        let suspended_claim_execution = repo.create_intent(&principal, &suspended_claim_request).await
            .expect("create pending intent for suspension-before-claim race");
        let mut suspend_before_claim = pool.begin().await.expect("begin suspension-before-claim");
        set_tenant(&mut suspend_before_claim, &tenant).await.expect("set suspension-before-claim tenant");
        sqlx::query("UPDATE aegis_authority.agents SET status='suspended' WHERE tenant_id=$1 AND agent_id=$2")
            .bind(&tenant).bind(&agent).execute(&mut *suspend_before_claim).await
            .expect("hold agent suspension row lock");
        let claim_after_suspension_pool = pool.clone();
        let claim_after_suspension_worker = worker_principal.clone();
        let claim_after_suspension = tokio::spawn(async move {
            PostgresExecutionRepository::new(claim_after_suspension_pool)
                .claim_one(&claim_after_suspension_worker, 30).await
        });
        let claim_waits_for_agent = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%aegis_authority.agents%' AND query LIKE '%FOR SHARE%')"
                ).fetch_one(&pool).await.expect("inspect claim wait on agent suspension");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(claim_waits_for_agent.is_ok(), "claim must wait for the in-flight agent suspension");
        suspend_before_claim.commit().await.expect("commit agent suspension before claim");
        assert!(claim_after_suspension.await.expect("join claim after suspension")
            .expect("claim after suspension").is_none(),
            "claim must reject an agent after suspension commits");
        let mut reactivate_after_claim = pool.begin().await.expect("begin agent reactivation after claim");
        set_tenant(&mut reactivate_after_claim, &tenant).await.expect("set agent reactivation tenant");
        sqlx::query("UPDATE aegis_authority.agents SET status='active' WHERE tenant_id=$1 AND agent_id=$2")
            .bind(&tenant).bind(&agent).execute(&mut *reactivate_after_claim).await
            .expect("reactivate agent after claim suspension test");
        reactivate_after_claim.commit().await.expect("commit agent reactivation after claim");
        let claim_after_reactivation = repo.claim_one(&worker_principal, 30).await
            .expect("claim pending intent after agent reactivation")
            .expect("reactivated agent makes the pending intent claimable");
        assert_eq!(claim_after_reactivation.execution_id, suspended_claim_execution.execution_id,
            "suspension-denied intent remains pending and claimable after reactivation");

        // Claim gets the agent shared lock first, then waits on the invocation-binding row.
        // Suspension must wait until the claim commits its lease.
        let mut claim_wins_request = request.clone();
        claim_wins_request.idempotency_key = format!("idem-agent-suspend-claim-wins-{suffix}");
        let claim_wins_execution = repo.create_intent(&principal, &claim_wins_request).await
            .expect("create agent-suspension claim-wins intent");
        let mut claim_intent_blocker = pool.begin().await.expect("begin claim intent blocker");
        set_tenant(&mut claim_intent_blocker, &tenant).await.expect("set claim intent blocker tenant");
        sqlx::query("UPDATE aegis_authority.agent_invocation_bindings SET revoked_at=revoked_at WHERE tenant_id=$1 AND agent_id=$2 AND principal_type='service' AND subject_id=$3 AND environment='test' AND revoked_at IS NULL")
            .bind(&tenant).bind(&agent).bind(&worker_principal.subject_id)
            .execute(&mut *claim_intent_blocker).await
            .expect("hold claim-wins invocation-binding row lock");
        let claim_wins_pool = pool.clone();
        let claim_wins_worker = worker_principal.clone();
        let claim_wins_task = tokio::spawn(async move {
            PostgresExecutionRepository::new(claim_wins_pool).claim_one(&claim_wins_worker, 30).await
        });
        let claim_at_binding = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%aegis_authority.agent_invocation_bindings%' AND query LIKE '%FOR SHARE%')"
                ).fetch_one(&pool).await.expect("inspect claim invocation-binding row wait");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(claim_at_binding.is_ok(), "claim must reach the binding lock while holding the agent lock");
        let mut suspend_after_claim = pool.begin().await.expect("begin suspension after claim lock");
        set_tenant(&mut suspend_after_claim, &tenant).await.expect("set suspension-after-claim tenant");
        let suspend_tenant = tenant.clone();
        let suspend_agent = agent.clone();
        let suspension_task = tokio::spawn(async move {
            sqlx::query("UPDATE aegis_authority.agents SET status='suspended' WHERE tenant_id=$1 AND agent_id=$2")
                .bind(&suspend_tenant).bind(&suspend_agent).execute(&mut *suspend_after_claim).await?;
            suspend_after_claim.commit().await
        });
        let suspension_waits_for_claim = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%UPDATE aegis_authority.agents%')"
                ).fetch_one(&pool).await.expect("inspect suspension wait behind claim");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(suspension_waits_for_claim.is_ok(), "suspension must wait while claim holds the agent shared lock");
        claim_intent_blocker.commit().await.expect("release claim intent blocker");
        let claim_wins_result = claim_wins_task.await.expect("join claim-wins task")
            .expect("claim-wins transaction").expect("claim must win before suspension");
        assert_eq!(claim_wins_result.execution_id, claim_wins_execution.execution_id);
        suspension_task.await.expect("join suspension-after-claim").expect("suspension commits after claim");
        let mut reactivate_after_claim_wins = pool.begin().await.expect("begin reactivation after claim-wins test");
        set_tenant(&mut reactivate_after_claim_wins, &tenant).await.expect("set claim-wins reactivation tenant");
        sqlx::query("UPDATE aegis_authority.agents SET status='active' WHERE tenant_id=$1 AND agent_id=$2")
            .bind(&tenant).bind(&agent).execute(&mut *reactivate_after_claim_wins).await
            .expect("reactivate agent after claim-wins test");
        reactivate_after_claim_wins.commit().await.expect("commit reactivation after claim-wins test");

        // Suspension wins before renewal obtains the agent FOR SHARE lock.
        let mut suspend_before_renewal = pool.begin().await.expect("begin suspension-before-renewal");
        set_tenant(&mut suspend_before_renewal, &tenant).await.expect("set suspension-before-renewal tenant");
        sqlx::query("UPDATE aegis_authority.agents SET status='suspended' WHERE tenant_id=$1 AND agent_id=$2")
            .bind(&tenant).bind(&agent).execute(&mut *suspend_before_renewal).await
            .expect("hold agent suspension before renewal");
        let renewal_after_suspension_pool = pool.clone();
        let renewal_after_suspension_worker = worker_principal.clone();
        let renewal_after_suspension_claim = restored_race_claim.clone();
        let renewal_after_suspension = tokio::spawn(async move {
            PostgresExecutionRepository::new(renewal_after_suspension_pool)
                .renew_lease(&renewal_after_suspension_worker, &renewal_after_suspension_claim, 45).await
        });
        let renewal_waits_for_agent = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%aegis_authority.agents%' AND query LIKE '%FOR SHARE%')"
                ).fetch_one(&pool).await.expect("inspect renewal wait on agent suspension");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(renewal_waits_for_agent.is_ok(), "renewal must wait for the in-flight agent suspension");
        suspend_before_renewal.commit().await.expect("commit agent suspension before renewal");
        assert!(!renewal_after_suspension.await.expect("join renewal after suspension")
            .expect("renewal after agent suspension"),
            "renewal must reject an agent after suspension commits");
        let mut reactivate_after_renewal = pool.begin().await.expect("begin reactivation after renewal suspension test");
        set_tenant(&mut reactivate_after_renewal, &tenant).await.expect("set renewal reactivation tenant");
        sqlx::query("UPDATE aegis_authority.agents SET status='active' WHERE tenant_id=$1 AND agent_id=$2")
            .bind(&tenant).bind(&agent).execute(&mut *reactivate_after_renewal).await
            .expect("reactivate agent after renewal suspension test");
        reactivate_after_renewal.commit().await.expect("commit reactivation after renewal suspension test");

        // Renewal obtains the agent and binding shared locks before waiting
        // on the intent update. Suspension must serialize after that renewal.
        let mut renewal_intent_blocker = pool.begin().await.expect("begin renewal intent blocker");
        set_tenant(&mut renewal_intent_blocker, &tenant).await.expect("set renewal intent blocker tenant");
        sqlx::query("UPDATE aegis_authority.tool_execution_intents SET updated_at=updated_at WHERE tenant_id=$1 AND execution_id=$2")
            .bind(&tenant).bind(restored_race_claim.execution_id).execute(&mut *renewal_intent_blocker).await
            .expect("hold renewal-wins intent row lock");
        let renewal_wins_pool = pool.clone();
        let renewal_wins_worker = worker_principal.clone();
        let renewal_wins_claim = restored_race_claim.clone();
        let renewal_wins_task = tokio::spawn(async move {
            PostgresExecutionRepository::new(renewal_wins_pool)
                .renew_lease(&renewal_wins_worker, &renewal_wins_claim, 90).await
        });
        let renewal_at_intent = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%UPDATE aegis_authority.tool_execution_intents%')"
                ).fetch_one(&pool).await.expect("inspect renewal intent-row wait for suspension test");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(renewal_at_intent.is_ok(), "renewal must reach the intent update while retaining authority locks");
        let mut suspend_after_renewal = pool.begin().await.expect("begin suspension after renewal lock");
        set_tenant(&mut suspend_after_renewal, &tenant).await.expect("set suspension-after-renewal tenant");
        let suspend_renewal_tenant = tenant.clone();
        let suspend_renewal_agent = agent.clone();
        let suspension_after_renewal = tokio::spawn(async move {
            sqlx::query("UPDATE aegis_authority.agents SET status='suspended' WHERE tenant_id=$1 AND agent_id=$2")
                .bind(&suspend_renewal_tenant).bind(&suspend_renewal_agent)
                .execute(&mut *suspend_after_renewal).await?;
            suspend_after_renewal.commit().await
        });
        let suspension_waits_for_renewal = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (SELECT 1 FROM pg_stat_activity WHERE wait_event_type='Lock' AND query LIKE '%UPDATE aegis_authority.agents%')"
                ).fetch_one(&pool).await.expect("inspect suspension wait behind renewal");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(suspension_waits_for_renewal.is_ok(), "suspension must wait while renewal holds the agent shared lock");
        renewal_intent_blocker.commit().await.expect("release renewal intent blocker");
        assert!(renewal_wins_task.await.expect("join renewal-wins suspension task")
            .expect("renewal-wins transaction"),
            "renewal that acquired the agent lock first must complete");
        suspension_after_renewal.await.expect("join suspension after renewal").expect("suspension commits after renewal");
        let mut restore_agent_after_races = pool.begin().await.expect("begin final agent restoration");
        set_tenant(&mut restore_agent_after_races, &tenant).await.expect("set final agent restoration tenant");
        sqlx::query("UPDATE aegis_authority.agents SET status='active' WHERE tenant_id=$1 AND agent_id=$2")
            .bind(&tenant).bind(&agent).execute(&mut *restore_agent_after_races).await
            .expect("restore active agent after suspension race coverage");
        restore_agent_after_races.commit().await.expect("commit final agent restoration");

        // Race a stale dispatch transition against a concurrent lease reclaim.
        // The reclaimer holds the intent row lock while publishing a newer
        // owner/token. The dispatch UPDATE must wait, then re-evaluate its
        // owner/token predicate against the committed row and fail closed.
        let mut reclaim_race = pool.begin().await.expect("begin dispatch/reclaim race");
        set_tenant(&mut reclaim_race, &tenant).await.expect("set dispatch/reclaim race tenant");
        let expired_rows = sqlx::query(
            "UPDATE aegis_authority.tool_execution_intents
             SET lease_expires_at=clock_timestamp()-interval '1 second',updated_at=clock_timestamp()
             WHERE tenant_id=$1 AND execution_id=$2 AND status='leased'
               AND lease_owner=$3 AND fencing_token=$4"
        ).bind(&tenant).bind(restored_race_claim.execution_id)
         .bind(&restored_race_claim.lease_owner).bind(restored_race_claim.fencing_token)
         .execute(&mut *reclaim_race).await.expect("expire exact old lease in reclaim transaction").rows_affected();
        assert_eq!(expired_rows, 1, "the stale worker's exact lease must be expired before reclaim");

        let reclaimed_token: i64 = sqlx::query_scalar(
            "UPDATE aegis_authority.tool_execution_intents
             SET lease_owner='service:worker-race-new',
                 lease_expires_at=clock_timestamp()+interval '60 seconds',
                 fencing_token=fencing_token+1,updated_at=clock_timestamp()
             WHERE tenant_id=$1 AND execution_id=$2 AND status='leased'
               AND lease_expires_at <= clock_timestamp()
             RETURNING fencing_token"
        ).bind(&tenant).bind(restored_race_claim.execution_id)
         .fetch_one(&mut *reclaim_race).await.expect("reclaim expired lease with newer owner and fencing token");

        let dispatch_pool = pool.clone();
        let dispatch_principal = principal.clone();
        let stale_dispatch_claim = restored_race_claim.clone();
        let dispatch_task = tokio::spawn(async move {
            PostgresExecutionRepository::new(dispatch_pool)
                .begin_dispatch(&dispatch_principal, &stale_dispatch_claim).await
        });
        let dispatch_waiting = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                let waiting: bool = sqlx::query_scalar(
                    "SELECT EXISTS (
                        SELECT 1 FROM pg_stat_activity
                        WHERE wait_event_type='Lock'
                          AND query LIKE '%tool_execution_intents%'
                    )"
                ).fetch_one(&pool).await.expect("inspect stale-dispatch lock wait");
                if waiting { break; }
                tokio::time::sleep(std::time::Duration::from_millis(10)).await;
            }
        }).await;
        assert!(dispatch_waiting.is_ok(),
            "stale dispatch must wait while the newer lease owner/token is being committed");
        reclaim_race.commit().await.expect("commit newer lease owner and fencing token");
        assert!(!dispatch_task.await.expect("join stale-dispatch task")
            .expect("stale dispatch after reclaim must resolve"),
            "stale dispatch must be rejected after the newer fencing token commits");
        let mut reclaimed_state_tx = pool.begin().await.expect("begin reclaimed-state verification");
        set_tenant(&mut reclaimed_state_tx, &tenant).await.expect("set reclaimed-state tenant");
        let reclaimed_state: (String, String, i64) = sqlx::query_as(
            "SELECT status,lease_owner,fencing_token FROM aegis_authority.tool_execution_intents
             WHERE tenant_id=$1 AND execution_id=$2"
        ).bind(&tenant).bind(restored_race_claim.execution_id)
         .fetch_one(&mut *reclaimed_state_tx).await.expect("read state after stale dispatch denial");
        reclaimed_state_tx.commit().await.expect("commit reclaimed-state verification");
        assert_eq!(reclaimed_state,
            ("leased".into(), "service:worker-race-new".into(), reclaimed_token),
            "stale dispatch must preserve the newer worker's live lease and fencing token");

        let other_worker = VerifiedExecutionPrincipal::from_verified_context(
            tenant.clone(), "service".into(), "service:other-worker".into(),
        ).expect("other worker principal");
        assert!(!repo.renew_lease(&other_worker, &claim, 45).await
            .expect("different authenticated worker cannot renew lease"));

        let human_principal = VerifiedExecutionPrincipal::from_verified_context(
            tenant.clone(), "human".into(), "human:operator".into(),
        ).expect("human principal");
        assert!(repo.claim_one(&human_principal, 30).await.is_err(),
            "only service principals may claim worker leases");
        let stale_owner = ClaimedExecution {
            execution_id: claim.execution_id,
            fencing_token: claim.fencing_token,
            lease_owner: "stale-worker".into(),
        };
        assert!(!repo.renew_lease(&worker_principal, &stale_owner, 45).await.expect("stale owner rejected"));
        assert!(repo.begin_dispatch(&principal, &claim).await.expect("pre-dispatch authorization"));
        assert!(!repo.renew_lease(&worker_principal, &claim, 45).await.expect("dispatching lease cannot renew"));

        assert!(repo.claim_one(&worker_principal, 30).await.expect("no duplicate claim").is_none());
        assert!(repo.claim_one(
            &VerifiedExecutionPrincipal::from_verified_context(
                format!("other-{suffix}"), "service".into(), "service:worker-c".into(),
            ).expect("other-tenant worker principal"),
            30,
        ).await.expect("cross-tenant claim denied").is_none());

        let mut second = request.clone();
        second.idempotency_key = format!("idem-second-{suffix}");
        let second_execution = repo.create_intent(&principal, &second).await.expect("second intent");
        let second_claim = repo.claim_one(&worker_principal, 30).await.expect("claim second")
            .expect("second pending intent");
        assert_eq!(second_claim.execution_id, second_execution.execution_id);
        let mut revoke_tx = pool.begin().await.expect("begin revocation");
        set_tenant(&mut revoke_tx, &tenant).await.expect("set revocation tenant");
        sqlx::query("UPDATE aegis_authority.agent_invocation_bindings SET revoked_at=clock_timestamp() WHERE tenant_id=$1 AND agent_id=$2 AND binding_id=$3")
            .bind(&tenant).bind(&agent).bind(&binding)
            .execute(&mut *revoke_tx).await.expect("revoke invocation binding");
        revoke_tx.commit().await.expect("commit revocation");
        assert!(!repo.begin_dispatch(&principal, &second_claim).await.expect("revocation blocks dispatch"));

        // Restore a fresh active binding for the independent crash-recovery case.
        let recovery_binding = format!("binding-recovery-{suffix}");
        let mut restore_tx = pool.begin().await.expect("begin recovery fixture");
        set_tenant(&mut restore_tx, &tenant).await.expect("set recovery tenant");
        sqlx::query("INSERT INTO aegis_authority.agent_invocation_bindings (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,not_before,expires_at,created_by) VALUES ($1,$2,$3,'human',$4,'test',$5,$6,'test-admin')")
            .bind(&tenant).bind(&agent).bind(&recovery_binding).bind(&principal.subject_id)
            .bind(Utc::now()-Duration::minutes(1)).bind(Utc::now()+Duration::hours(1))
            .execute(&mut *restore_tx).await.expect("insert active recovery binding");
        restore_tx.commit().await.expect("commit recovery binding");

        let mut third = request.clone();
        third.idempotency_key = format!("idem-third-{suffix}");
        let third_execution = repo.create_intent(&principal, &third).await.expect("third intent");
        let third_claim = repo.claim_one(&worker_principal, 30).await.expect("claim third")
            .expect("third pending intent");
        assert_eq!(third_claim.execution_id, third_execution.execution_id);
        assert!(repo.begin_dispatch(&principal, &third_claim).await.expect("begin third dispatch"));
        let mut expire_tx = pool.begin().await.expect("expire dispatch lease");
        set_tenant(&mut expire_tx, &tenant).await.expect("set expire tenant");
        sqlx::query("UPDATE aegis_authority.tool_execution_intents SET lease_expires_at=clock_timestamp()-interval '1 second' WHERE tenant_id=$1 AND execution_id=$2")
            .bind(&tenant).bind(third_execution.execution_id)
            .execute(&mut *expire_tx).await.expect("expire lease");
        expire_tx.commit().await.expect("commit expiry");
        assert!(repo.recover_expired_dispatches(&principal, 10).await.is_err(),
            "a human principal cannot run tenant-wide dispatch recovery");
        assert_eq!(repo.recover_expired_dispatches(&worker_principal, 10).await.expect("recover expired dispatch"), 1);
        let recovered_status: String = sqlx::query_scalar("SELECT status FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND execution_id=$2")
            .bind(&tenant).bind(third_execution.execution_id)
            .fetch_one(&pool).await.expect("read recovered status");
        assert_eq!(recovered_status, "unknown");
        assert_eq!(repo.recover_expired_dispatches(&worker_principal, 10).await.expect("recovery idempotence"), 0);
    }

    #[tokio::test]
    async fn end_to_end_authenticated_tls_profile_registry_authority_and_atomic_dispatch() {
        use chrono::{Duration, Utc};
        use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair, SanType};
        use rustls::{
            ClientConfig, ClientConnection, RootCertStore,
            pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName},
        };
        use std::{
            net::{TcpListener, TcpStream},
            sync::Arc,
            thread,
        };
        use sha2::{Digest, Sha256};

        let Some(pool) = pool().await else { return };
        let suffix = Uuid::new_v4().simple().to_string();
        let tenant_id = format!("e2e-tenant-{suffix}");
        let issuer_id = format!("e2e-issuer-{suffix}");
        let workload_id = format!("e2e-workload-{suffix}");
        let certificate_id = format!("e2e-certificate-{suffix}");
        let agent_id = format!("e2e-agent-{suffix}");
        let binding_id = format!("e2e-binding-{suffix}");
        let grant_id = format!("e2e-grant-{suffix}");
        let binding_grant_id = format!("e2e-binding-grant-{suffix}");
        let profile_id = format!("e2e-profile-{suffix}");
        let subject_id = format!("service:worker-{suffix}");
        let dns_san = "worker.prod.workloads.example";

        // Create a real test CA and leaf certificate. The server acceptor owns
        // the exact CA trust anchor and pins profile version 1 to this verifier.
        let root_key = KeyPair::generate().expect("root key");
        let mut root_params = CertificateParams::default();
        root_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let root = root_params.self_signed(&root_key).expect("root certificate");
        let root_der = root.der().clone();
        let root_fingerprint: [u8; 32] = Sha256::digest(root_der.as_ref()).into();

        let leaf_key = KeyPair::generate().expect("leaf key");
        let mut leaf_params = CertificateParams::default();
        leaf_params.subject_alt_names = vec![
            SanType::DnsName(dns_san.try_into().expect("workload DNS SAN")),
        ];
        let leaf = leaf_params
            .signed_by(&leaf_key, &root, &root_key)
            .expect("workload leaf certificate");
        let leaf_der = leaf.der().clone();
        let leaf_fingerprint = Sha256::digest(leaf_der.as_ref()).to_vec();
        let leaf_private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            leaf_key.serialize_der(),
        ));

        let server_identity = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("server identity");
        let server_cert = server_identity.cert.der().clone();
        let server_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            server_identity.key_pair.serialize_der(),
        ));
        let mut provider = rustls::crypto::aws_lc_rs::default_provider();
        provider.kx_groups = vec![rustls::crypto::aws_lc_rs::kx_group::X25519MLKEM768];
        let provider = Arc::new(provider);

        let now = Utc::now();
        let registrar = crate::postgres_verifier_profile_repository::VerifiedRegistrarContext
            ::from_verified_server_context(
                tenant_id.clone(), format!("human:registrar-{suffix}"),
            ).expect("verified registrar");
        let mut fixture = pool.begin().await.expect("begin tenant fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_trust_issuers
             (tenant_id,issuer_id,environment,trust_domain,issuer_name,certificate_fingerprint,status,not_before,not_after,created_by)
             VALUES ($1,$2,'prod','workloads.example','E2E test CA',$3,'active',clock_timestamp()-interval '5 minutes',clock_timestamp()+interval '2 hours','test')"
        )
        .bind(&tenant_id).bind(&issuer_id).bind(root_fingerprint.to_vec())
        .execute(&mut *fixture).await.expect("register trust issuer");
        fixture.commit().await.expect("commit trust issuer");

        let profile_repository =
            crate::postgres_verifier_profile_repository::PostgresVerifierProfileRepository::new(pool.clone());
        let registered = profile_repository.reserve_and_register(
            &registrar,
            &crate::postgres_verifier_profile_repository::NewVerifierProfile {
                profile_id: profile_id.clone(),
                issuer_id: issuer_id.clone(),
                environment: "prod".into(),
                trust_anchor_sha256: root_fingerprint,
                not_before: now - Duration::minutes(2),
                not_after: now + Duration::hours(2),
                reason_code: "end-to-end-authenticated-dispatch".into(),
            },
        ).await.expect("allocate and register verifier profile");
        assert_eq!(registered.profile_version, 1);

        let lifecycle = crate::postgres_verifier_profile_lifecycle::PostgresVerifierProfileLifecycleRepository::new(pool.clone());
        let lifecycle_context =
            crate::postgres_verifier_profile_lifecycle::VerifiedProfileLifecycleContext
                ::from_verified_server_context(
                    tenant_id.clone(),
                    format!("human:profile-admin-{suffix}"),
                    [
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Activate,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Disable,
                        crate::postgres_verifier_profile_lifecycle::ProfileLifecycleAction::Revoke,
                    ],
                ).expect("authorized lifecycle context");
        lifecycle.activate(
            &lifecycle_context, &profile_id, 1, 1,
            "activate-e2e-profile", &format!("corr-e2e-activate-{suffix}"),
        ).await.expect("activate exact verifier profile");

        let mut fixture = pool.begin().await.expect("begin workload and authority fixture");
        set_tenant(&mut fixture, &tenant_id).await.expect("set fixture tenant");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_identities
             (tenant_id,workload_id,principal_subject_id,environment,dns_san,status,created_by)
             VALUES ($1,$2,$3,'prod',$4,'active','test')"
        ).bind(&tenant_id).bind(&workload_id).bind(&subject_id).bind(dns_san)
        .execute(&mut *fixture).await.expect("register workload identity");
        sqlx::query(
            "INSERT INTO aegis_authority.workload_certificates
             (tenant_id,certificate_id,workload_id,issuer_id,environment,dns_san,certificate_serial_hex,certificate_fingerprint,
              certificate_not_before,certificate_not_after,registration_not_before,registration_not_after,status,activated_at,created_by)
             VALUES ($1,$2,$3,$4,'prod',$5,'01',$6,clock_timestamp()-interval '5 minutes',
              clock_timestamp()+interval '2 hours',clock_timestamp()-interval '5 minutes',
              clock_timestamp()+interval '1 hour','active',clock_timestamp(),'test')"
        ).bind(&tenant_id).bind(&certificate_id).bind(&workload_id).bind(&issuer_id)
        .bind(dns_san).bind(&leaf_fingerprint)
        .execute(&mut *fixture).await.expect("register workload certificate");
        sqlx::query(
            "INSERT INTO aegis_authority.agents
             (tenant_id,agent_id,display_name,purpose,owner_subject_id,agent_type,environment,status,model_policy_id)
             VALUES ($1,$2,'E2E workload agent','Authenticated workload dispatch test','owner','service','prod','active','model-policy:e2e')"
        ).bind(&tenant_id).bind(&agent_id)
        .execute(&mut *fixture).await.expect("register service agent");
        sqlx::query(
            "INSERT INTO aegis_authority.agent_invocation_bindings
             (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,not_before,expires_at,created_by)
             VALUES ($1,$2,$3,'service',$4,'prod',clock_timestamp()-interval '1 minute',
                     clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&binding_id).bind(&subject_id)
        .execute(&mut *fixture).await.expect("bind workload principal");
        sqlx::query(
            "INSERT INTO aegis_authority.tool_grants
             (tenant_id,agent_id,grant_id,grant_version,tool_id,operation_id,schema_version,side_effect_class,
              resource_scope,constraints,not_before,expires_at,created_by)
             VALUES ($1,$2,$3,1,'inventory.read','list',1,'read',$4,'{}'::jsonb,
                     clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&grant_id)
        .bind(serde_json::json!({"ids":["app:crm"]}))
        .execute(&mut *fixture).await.expect("grant scoped read operation");
        sqlx::query(
            "INSERT INTO aegis_authority.tool_grants
             (tenant_id,agent_id,grant_id,grant_version,tool_id,operation_id,schema_version,side_effect_class,
              resource_scope,constraints,not_before,expires_at,created_by)
             VALUES ($1,$2,$3,1,'inventory.read','list',1,'read',$4,'{}'::jsonb,
                     clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_id).bind(&agent_id).bind(&binding_grant_id)
        .bind(serde_json::json!({"ids":["app:crm"]}))
        .execute(&mut *fixture).await.expect("grant independent binding-revocation read operation");
        fixture.commit().await.expect("commit workload and authority fixture");

        // Build the acceptor from the exact registered trust anchor and profile
        // version, then complete an actual hybrid TLS 1.3 mandatory-mTLS handshake.
        let acceptor = crate::authenticated_workload_connection::WorkloadTlsAcceptor::new(
            profile_id.clone(),
            1,
            tenant_id.clone(),
            "prod".into(),
            root_der,
            vec![server_cert.clone()],
            server_key,
            provider.clone(),
        ).expect("server-owned verifier-profile acceptor");
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind TLS listener");
        let address = listener.local_addr().expect("TLS listener address");
        let server = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("accept TLS client");
            let mut connection = acceptor.accept().expect("create opaque TLS connection");
            while connection.is_handshaking() {
                connection.complete_io(&mut stream).expect("complete server TLS handshake");
            }
            connection.validate_hybrid_mtls().expect("validate hybrid mTLS");
            connection
        });
        let mut server_roots = RootCertStore::empty();
        server_roots.add(server_cert).expect("trust local server certificate");
        // Retain an independent copy of the registered workload leaf for
        // a second verifier profile used by the terminal-revocation test.
        let leaf_der_for_profile_test = leaf_der.clone();
        let leaf_key_for_profile_test = leaf_private_key.clone_key();
        let client_config = Arc::new(
            ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3 client")
                .with_root_certificates(server_roots)
                .with_client_auth_cert(vec![leaf_der], leaf_private_key)
                .expect("configure workload client certificate"),
        );
        let mut stream = TcpStream::connect(address).expect("connect TLS client");
        let server_name = ServerName::try_from("localhost".to_owned()).expect("server name");
        let mut client = ClientConnection::new(client_config, server_name).expect("TLS client connection");
        while client.is_handshaking() {
            client.complete_io(&mut stream).expect("complete client TLS handshake");
        }
        drop(client);
        drop(stream);
        let authenticated_connection = server.join().expect("join TLS acceptor thread");

        assert_eq!(authenticated_connection.verifier_profile().id(), profile_id);
        assert_eq!(authenticated_connection.verifier_profile().version(), 1);
        assert_eq!(authenticated_connection.verifier_profile().trust_anchor_sha256(), &root_fingerprint);
        assert_eq!(authenticated_connection.peer_chain_len().expect("peer chain"), 1);

        let principal = VerifiedExecutionPrincipal::from_verified_context(
            tenant_id.clone(), "service".into(), subject_id.clone(),
        ).expect("verified service execution principal");
        let repository = PostgresExecutionRepository::new(pool.clone());
        // A second tenant owns a separately authorized execution. The
        // tenant-A authenticated connection must neither read nor dispatch it,
        // even when the caller presents the exact execution ID and lease token.
        let tenant_b = format!("e2e-tenant-b-{suffix}");
        let tenant_b_agent = format!("e2e-agent-b-{suffix}");
        let tenant_b_binding = format!("e2e-binding-b-{suffix}");
        let tenant_b_grant = format!("e2e-grant-b-{suffix}");
        let tenant_b_subject = format!("service:worker-b-{suffix}");
        let mut tenant_b_fixture = pool.begin().await.expect("begin tenant-B authority fixture");
        set_tenant(&mut tenant_b_fixture, &tenant_b).await.expect("set tenant-B fixture context");
        sqlx::query(
            "INSERT INTO aegis_authority.agents
             (tenant_id,agent_id,display_name,purpose,owner_subject_id,agent_type,environment,status,model_policy_id)
             VALUES ($1,$2,'Tenant B E2E agent','Cross-tenant dispatch isolation','owner-b','service','prod','active','model-policy:e2e-b')"
        ).bind(&tenant_b).bind(&tenant_b_agent)
         .execute(&mut *tenant_b_fixture).await.expect("register tenant-B agent");
        sqlx::query(
            "INSERT INTO aegis_authority.agent_invocation_bindings
             (tenant_id,agent_id,binding_id,principal_type,subject_id,environment,not_before,expires_at,created_by)
             VALUES ($1,$2,$3,'service',$4,'prod',clock_timestamp()-interval '1 minute',
                     clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_b).bind(&tenant_b_agent).bind(&tenant_b_binding).bind(&tenant_b_subject)
         .execute(&mut *tenant_b_fixture).await.expect("bind tenant-B workload principal");
        sqlx::query(
            "INSERT INTO aegis_authority.tool_grants
             (tenant_id,agent_id,grant_id,grant_version,tool_id,operation_id,schema_version,side_effect_class,
              resource_scope,constraints,not_before,expires_at,created_by)
             VALUES ($1,$2,$3,1,'inventory.read','list',1,'read',$4,'{}'::jsonb,
                     clock_timestamp()-interval '1 minute',clock_timestamp()+interval '1 hour','test')"
        ).bind(&tenant_b).bind(&tenant_b_agent).bind(&tenant_b_grant)
         .bind(serde_json::json!({"ids":["app:tenant-b-crm"]}))
         .execute(&mut *tenant_b_fixture).await.expect("grant tenant-B read operation");
        tenant_b_fixture.commit().await.expect("commit tenant-B authority fixture");

        let tenant_b_principal = VerifiedExecutionPrincipal::from_verified_context(
            tenant_b.clone(), "service".into(), tenant_b_subject,
        ).expect("verified tenant-B principal");
        let tenant_b_execution = repository.create_intent(
            &tenant_b_principal,
            &NewExecutionIntent {
                agent_id: tenant_b_agent,
                grant_id: tenant_b_grant,
                operation_id: "list".into(),
                resource_id: "app:tenant-b-crm".into(),
                idempotency_key: format!("e2e-cross-tenant-{suffix}"),
                request_digest: Sha256::digest(format!("e2e-cross-tenant-request-{suffix}").as_bytes()).into(),
                intent: serde_json::json!({"resource":"app:tenant-b-crm"}),
            },
        ).await.expect("create tenant-B authorized execution");
        let tenant_b_claim = repository.claim_one(
            &tenant_b_principal, 60,
        ).await.expect("claim tenant-B execution").expect("tenant-B execution claimed");

        assert_eq!(tenant_b_execution.execution_id, tenant_b_claim.execution_id);

        // The CI connection is the disposable PostgreSQL bootstrap superuser.
        // Superusers bypass RLS even when FORCE ROW LEVEL SECURITY is enabled,
        // so run the visibility assertion under a dedicated non-superuser role.
        sqlx::query(
            "DO $role$
             BEGIN
                 IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'aegis_rls_probe') THEN
                     EXECUTE 'CREATE ROLE aegis_rls_probe NOLOGIN NOSUPERUSER NOBYPASSRLS';
                 END IF;
             END
             $role$"
        ).execute(&pool).await.expect("create non-superuser RLS probe role");
        sqlx::query("ALTER ROLE aegis_rls_probe NOSUPERUSER NOBYPASSRLS")
            .execute(&pool).await.expect("ensure RLS probe cannot bypass policies");
        sqlx::query("GRANT USAGE ON SCHEMA aegis_authority TO aegis_rls_probe")
            .execute(&pool).await.expect("grant RLS probe schema access");
        sqlx::query("GRANT SELECT ON aegis_authority.tool_execution_intents TO aegis_rls_probe")
            .execute(&pool).await.expect("grant RLS probe intent read access");
        let rls_probe_is_restricted: bool = sqlx::query_scalar(
            "SELECT NOT rolsuper AND NOT rolbypassrls FROM pg_roles WHERE rolname='aegis_rls_probe'"
        ).fetch_one(&pool).await.expect("inspect RLS probe role");
        assert!(rls_probe_is_restricted, "RLS visibility check must not use a bypass role");

        let mut tenant_a_visibility_tx = pool.begin().await.expect("begin tenant-A visibility check");
        set_tenant(&mut tenant_a_visibility_tx, &tenant_id).await.expect("set tenant-A visibility context");
        sqlx::query("SET LOCAL ROLE aegis_rls_probe")
            .execute(&mut *tenant_a_visibility_tx).await.expect("switch to non-superuser RLS probe role");
        let tenant_a_visible_count: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM aegis_authority.tool_execution_intents
             WHERE tenant_id=$1 AND execution_id=$2"
        ).bind(&tenant_b).bind(tenant_b_execution.execution_id)
         .fetch_one(&mut *tenant_a_visibility_tx).await.expect("check tenant-A cannot read tenant-B intent");
        tenant_a_visibility_tx.commit().await.expect("commit tenant-A visibility check");
        assert_eq!(tenant_a_visible_count, 0, "tenant-A RLS context must not expose tenant-B execution");

        assert!(
            !repository.begin_dispatch_with_authenticated_workload(
                &authenticated_connection, &tenant_b_claim,
            ).await.expect("tenant-A authenticated connection must deny tenant-B execution"),
            "a workload authenticated for tenant A must not dispatch tenant B's execution"
        );
        let mut tenant_b_status_tx = pool.begin().await.expect("begin tenant-B status verification");
        set_tenant(&mut tenant_b_status_tx, &tenant_b).await.expect("set tenant-B status context");
        let tenant_b_status: String = sqlx::query_scalar(
            "SELECT status FROM aegis_authority.tool_execution_intents
             WHERE tenant_id=$1 AND execution_id=$2"
        ).bind(&tenant_b).bind(tenant_b_execution.execution_id)
         .fetch_one(&mut *tenant_b_status_tx).await.expect("read tenant-B execution after denial");
        tenant_b_status_tx.commit().await.expect("commit tenant-B status verification");
        assert_eq!(tenant_b_status, "leased", "cross-tenant denial must preserve tenant-B leased state");

        // A worker whose lease has expired must be fenced out after another
        // worker reclaims the same execution with a strictly newer token.
        let stale_execution = repository.create_intent(
            &principal,
            &NewExecutionIntent {
                agent_id: agent_id.clone(),
                grant_id: grant_id.clone(),
                operation_id: "list".into(),
                resource_id: "app:crm".into(),
                idempotency_key: format!("e2e-stale-fencing-{suffix}"),
                request_digest: Sha256::digest(format!("e2e-stale-fencing-request-{suffix}").as_bytes()).into(),
                intent: serde_json::json!({"resource":"app:crm"}),
            },
        ).await.expect("create stale-fencing execution");
        let stale_claim = claim_specific_for_test(
            &pool, &tenant_id, stale_execution.execution_id, "e2e-worker-old",
        ).await;
        let mut expire_stale_lease = pool.begin().await.expect("begin stale lease expiry");
        set_tenant(&mut expire_stale_lease, &tenant_id).await.expect("set stale lease tenant");
        let expired_rows = sqlx::query(
            "UPDATE aegis_authority.tool_execution_intents
             SET lease_expires_at=clock_timestamp()-interval '1 second',updated_at=clock_timestamp()
             WHERE tenant_id=$1 AND execution_id=$2 AND status='leased'
               AND lease_owner=$3 AND fencing_token=$4"
        ).bind(&tenant_id).bind(stale_execution.execution_id)
         .bind(&stale_claim.lease_owner).bind(stale_claim.fencing_token)
         .execute(&mut *expire_stale_lease).await.expect("expire exact old lease").rows_affected();
        expire_stale_lease.commit().await.expect("commit stale lease expiry");
        assert_eq!(expired_rows, 1, "the exact old lease must be expired");

        let mut reclaim = pool.begin().await.expect("begin targeted stale-lease reclaim");
        set_tenant(&mut reclaim, &tenant_id).await.expect("set reclaim tenant");
        let new_token: i64 = sqlx::query_scalar(
            "UPDATE aegis_authority.tool_execution_intents
             SET lease_owner='e2e-worker-new',lease_expires_at=clock_timestamp()+interval '60 seconds',
                 fencing_token=fencing_token+1,updated_at=clock_timestamp()
             WHERE tenant_id=$1 AND execution_id=$2 AND status='leased'
               AND lease_expires_at <= clock_timestamp()
             RETURNING fencing_token"
        ).bind(&tenant_id).bind(stale_execution.execution_id)
         .fetch_one(&mut *reclaim).await.expect("reclaim exact expired lease with new fencing token");
        sqlx::query(
            "INSERT INTO aegis_authority.tool_execution_lease_events
             (event_id,tenant_id,execution_id,fencing_token,lease_owner,event_type)
             VALUES ($1,$2,$3,$4,'e2e-worker-new','acquired')"
        ).bind(Uuid::new_v4()).bind(&tenant_id).bind(stale_execution.execution_id).bind(new_token)
         .execute(&mut *reclaim).await.expect("record reclaimed lease event");
        reclaim.commit().await.expect("commit targeted stale-lease reclaim");
        let current_claim = ClaimedExecution {
            execution_id: stale_execution.execution_id,
            fencing_token: new_token,
            lease_owner: "e2e-worker-new".into(),
        };
        assert!(new_token > stale_claim.fencing_token, "reclaim must monotonically increase the fencing token");

        assert!(
            !repository.begin_dispatch_with_authenticated_workload(
                &authenticated_connection, &stale_claim,
            ).await.expect("stale worker claim must be denied"),
            "an expired worker claim must not dispatch after a newer lease is acquired"
        );
        let mut stale_status_tx = pool.begin().await.expect("begin stale-fencing status read");
        set_tenant(&mut stale_status_tx, &tenant_id).await.expect("set stale-fencing status tenant");
        let stale_status: (String, String, i64) = sqlx::query_as(
            "SELECT status,lease_owner,fencing_token FROM aegis_authority.tool_execution_intents
             WHERE tenant_id=$1 AND execution_id=$2"
        ).bind(&tenant_id).bind(stale_execution.execution_id)
         .fetch_one(&mut *stale_status_tx).await.expect("read current lease after stale denial");
        stale_status_tx.commit().await.expect("commit stale-fencing status read");
        assert_eq!(stale_status, ("leased".into(), "e2e-worker-new".into(), new_token),
            "stale denial must preserve the newer worker's live lease and fencing token");
        assert!(
            repository.begin_dispatch_with_authenticated_workload(
                &authenticated_connection, &current_claim,
            ).await.expect("current worker claim should pass database dispatch gate"),
            "the current lease owner with the current fencing token should pass the database dispatch gate"
        );
        // The positive control ends at the durable dispatching transition; no provider is called.

        // A persisted intent whose resource no longer falls within its grant
        // must fail closed at dispatch, even after the intent was authorized
        // and leased. Restore the exact authorized resource for a positive control.
        let resource_scope_execution = repository.create_intent(
            &principal,
            &NewExecutionIntent {
                agent_id: agent_id.clone(),
                grant_id: grant_id.clone(),
                operation_id: "list".into(),
                resource_id: "app:crm".into(),
                idempotency_key: format!("e2e-resource-scope-{suffix}"),
                request_digest: Sha256::digest(format!("e2e-resource-scope-request-{suffix}").as_bytes()).into(),
                intent: serde_json::json!({"resource":"app:crm"}),
            },
        ).await.expect("create in-scope resource execution");
        let resource_scope_claim = claim_specific_for_test(
            &pool, &tenant_id, resource_scope_execution.execution_id, "e2e-resource-scope-worker",
        ).await;
        let mut drift_resource = pool.begin().await.expect("begin resource-scope drift");
        set_tenant(&mut drift_resource, &tenant_id).await.expect("set resource-scope tenant");
        sqlx::query(
            "UPDATE aegis_authority.tool_execution_intents
             SET intent=jsonb_set(intent,'{resource}', to_jsonb('app:payroll'::text)),updated_at=clock_timestamp()
             WHERE tenant_id=$1 AND execution_id=$2 AND status='leased'"
        ).bind(&tenant_id).bind(resource_scope_execution.execution_id)
         .execute(&mut *drift_resource).await.expect("move persisted intent outside grant resource scope");
        drift_resource.commit().await.expect("commit resource-scope drift");
        assert!(
            !repository.begin_dispatch_with_authenticated_workload(
                &authenticated_connection, &resource_scope_claim,
            ).await.expect("out-of-scope resource must be denied"),
            "dispatch must be denied when the persisted resource is outside the grant scope"
        );
        let mut resource_denial_status_tx = pool.begin().await.expect("begin resource denial status read");
        set_tenant(&mut resource_denial_status_tx, &tenant_id).await.expect("set resource denial tenant");
        let resource_denial_status: String = sqlx::query_scalar(
            "SELECT status FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND execution_id=$2"
        ).bind(&tenant_id).bind(resource_scope_execution.execution_id)
         .fetch_one(&mut *resource_denial_status_tx).await.expect("read resource denial status");
        resource_denial_status_tx.commit().await.expect("commit resource denial status read");
        assert_eq!(resource_denial_status, "leased", "resource-scope denial must preserve leased state");

        let mut restore_resource = pool.begin().await.expect("begin authorized resource restore");
        set_tenant(&mut restore_resource, &tenant_id).await.expect("set resource restore tenant");
        sqlx::query(
            "UPDATE aegis_authority.tool_execution_intents
             SET intent=jsonb_set(intent,'{resource}', to_jsonb('app:crm'::text)),updated_at=clock_timestamp()
             WHERE tenant_id=$1 AND execution_id=$2 AND status='leased'"
        ).bind(&tenant_id).bind(resource_scope_execution.execution_id)
         .execute(&mut *restore_resource).await.expect("restore authorized resource scope");
        restore_resource.commit().await.expect("commit authorized resource restore");
        assert!(
            repository.begin_dispatch_with_authenticated_workload(
                &authenticated_connection, &resource_scope_claim,
            ).await.expect("in-scope resource should pass dispatch gate"),
            "the exact resource authorized by the grant should pass the durable dispatch gate"
        );
        // Positive control stops at the dispatching state; no provider transport is invoked.
        let created = repository.create_intent(
            &principal,
            &NewExecutionIntent {
                agent_id: agent_id.clone(),
                grant_id: grant_id.clone(),
                operation_id: "list".into(),
                resource_id: "app:crm".into(),
                idempotency_key: format!("e2e-idempotency-{suffix}"),
                request_digest: Sha256::digest(format!("e2e-request-{suffix}").as_bytes()).into(),
                intent: serde_json::json!({"resource":"app:crm"}),
            },
        ).await.expect("create authorized execution intent");
        let claim = repository.claim_one(&principal, 60).await
            .expect("claim execution").expect("one execution claimed");

        assert_eq!(created.execution_id, claim.execution_id);
        assert!(
            repository.begin_dispatch_with_authenticated_workload(
                &authenticated_connection, &claim,
            ).await.expect("atomic authenticated dispatch gate"),
            "exact active TLS verifier profile, workload certificate, principal binding, grant and lease must authorize transition"
        );

        let final_state: (String, i64) = sqlx::query_as(
            "SELECT status, grant_version FROM aegis_authority.tool_execution_intents
             WHERE tenant_id=$1 AND execution_id=$2"
        ).bind(&tenant_id).bind(created.execution_id)
        .fetch_one(&pool).await.expect("read final execution state");
        assert_eq!(final_state, ("dispatching".into(), 1));

        // A second, correctly CA-signed and hybrid-mTLS-authenticated leaf
        // has a valid DNS SAN but is deliberately absent from the durable
        // workload/certificate registry. It must not cross the dispatch gate.
        let unknown_dns_san = "unregistered.prod.workloads.example";
        let unknown_leaf_key = KeyPair::generate().expect("unknown workload leaf key");
        let mut unknown_leaf_params = CertificateParams::default();
        unknown_leaf_params.subject_alt_names = vec![
            SanType::DnsName(unknown_dns_san.try_into().expect("unknown workload DNS SAN")),
        ];
        let unknown_leaf = unknown_leaf_params
            .signed_by(&unknown_leaf_key, &root, &root_key)
            .expect("sign unregistered workload leaf");
        let unknown_leaf_der = unknown_leaf.der().clone();
        let unknown_leaf_private_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            unknown_leaf_key.serialize_der(),
        ));
        let unknown_server_identity = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("unknown-workload test server identity");
        let unknown_server_cert = unknown_server_identity.cert.der().clone();
        let unknown_server_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            unknown_server_identity.key_pair.serialize_der(),
        ));
        let unknown_acceptor = crate::authenticated_workload_connection::WorkloadTlsAcceptor::new(
            profile_id.clone(),
            1,
            tenant_id.clone(),
            "prod".into(),
            root.der().clone(),
            vec![unknown_server_cert.clone()],
            unknown_server_key,
            provider.clone(),
        ).expect("same registered verifier profile for unknown workload");
        let unknown_listener = TcpListener::bind("127.0.0.1:0").expect("bind unknown TLS listener");
        let unknown_address = unknown_listener.local_addr().expect("unknown TLS listener address");
        let unknown_server = thread::spawn(move || {
            let (mut socket, _) = unknown_listener.accept().expect("accept unknown workload client");
            let mut connection = unknown_acceptor.accept().expect("create unknown workload connection");
            while connection.is_handshaking() {
                connection.complete_io(&mut socket).expect("complete unknown workload handshake");
            }
            connection.validate_hybrid_mtls().expect("unknown leaf still passes CA and hybrid TLS checks");
            connection
        });
        let mut unknown_server_roots = RootCertStore::empty();
        unknown_server_roots.add(unknown_server_cert).expect("trust unknown-test server");
        let unknown_client_config = Arc::new(
            ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3 unknown workload client")
                .with_root_certificates(unknown_server_roots)
                .with_client_auth_cert(
                    vec![unknown_leaf_der, root.der().clone()],
                    unknown_leaf_private_key,
                )
                .expect("configure CA-signed unregistered workload certificate"),
        );
        let mut unknown_socket = TcpStream::connect(unknown_address).expect("connect unknown workload client");
        let unknown_server_name = ServerName::try_from("localhost".to_owned()).expect("unknown server name");
        let mut unknown_client = ClientConnection::new(unknown_client_config, unknown_server_name)
            .expect("create unknown workload TLS client");
        while unknown_client.is_handshaking() {
            unknown_client.complete_io(&mut unknown_socket).expect("complete unknown workload client handshake");
        }
        drop(unknown_client);
        drop(unknown_socket);
        let unknown_connection = unknown_server.join().expect("join unknown workload TLS server");

        let unknown_principal = VerifiedExecutionPrincipal::from_verified_context(
            tenant_id.clone(), "service".into(), subject_id.clone(),
        ).expect("verified principal for negative registry test");
        let unknown_intent = repository.create_intent(
            &unknown_principal,
            &NewExecutionIntent {
                agent_id: agent_id.clone(),
                grant_id: grant_id.clone(),
                operation_id: "list".into(),
                resource_id: "app:crm".into(),
                idempotency_key: format!("e2e-unregistered-idempotency-{suffix}"),
                request_digest: Sha256::digest(format!("e2e-unregistered-request-{suffix}").as_bytes()).into(),
                intent: serde_json::json!({"resource":"app:crm"}),
            },
        ).await.expect("create intent for unregistered workload");
        let unknown_claim = repository.claim_one(&principal, 60).await
            .expect("claim unregistered workload intent").expect("one negative-test intent claimed");
        assert_eq!(unknown_intent.execution_id, unknown_claim.execution_id);
        assert!(
            !repository.begin_dispatch_with_authenticated_workload(
                &unknown_connection, &unknown_claim,
            ).await.expect("unregistered workload must be denied"),
            "trusted CA and valid hybrid mTLS are insufficient without exact durable workload/certificate registration"
        );
        let denied_state: String = sqlx::query_scalar(
            "SELECT status FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND execution_id=$2"
        ).bind(&tenant_id).bind(unknown_intent.execution_id)
        .fetch_one(&pool).await.expect("read denied execution state");
        assert_eq!(denied_state, "leased", "denial must leave intent leased and must not dispatch");
        // An otherwise valid, previously authenticated workload must not dispatch
        // after its durable lease expires. Expire the lease in PostgreSQL so the
        // gate observes the authoritative database state, not the worker's stale
        // in-memory claim.
        let expired_lease_intent = repository.create_intent(
            &principal,
            &NewExecutionIntent {
                agent_id: agent_id.clone(), grant_id: grant_id.clone(),
                operation_id: "list".into(), resource_id: "app:crm".into(),
                idempotency_key: format!("e2e-expired-lease-{suffix}"),
                request_digest: Sha256::digest(format!("e2e-expired-lease-request-{suffix}").as_bytes()).into(),
                intent: serde_json::json!({"resource":"app:crm"}),
            },
        ).await.expect("create intent for expired-lease test");
        let expired_lease_claim = repository.claim_one(
            &principal, 60,
        ).await.expect("claim expired-lease intent")
         .expect("one expired-lease intent claimed");
        assert_eq!(expired_lease_intent.execution_id, expired_lease_claim.execution_id);
        let mut expire_lease_tx = pool.begin().await.expect("begin lease expiry");
        set_tenant(&mut expire_lease_tx, &tenant_id).await.expect("set lease expiry tenant");
        sqlx::query(
            "UPDATE aegis_authority.tool_execution_intents
             SET lease_expires_at=clock_timestamp()-interval '1 second'
             WHERE tenant_id=$1 AND execution_id=$2 AND status='leased'"
        ).bind(&tenant_id).bind(expired_lease_intent.execution_id)
         .execute(&mut *expire_lease_tx).await.expect("expire durable lease");
        expire_lease_tx.commit().await.expect("commit lease expiry");
        assert!(
            !repository.begin_dispatch_with_authenticated_workload(
                &authenticated_connection, &expired_lease_claim,
            ).await.expect("expired lease must deny dispatch"),
            "an expired database lease must not authorize dispatch even with a valid authenticated workload connection"
        );
        let mut expired_lease_status_tx = pool.begin().await.expect("begin expired-lease status read");
        set_tenant(&mut expired_lease_status_tx, &tenant_id).await.expect("set expired-lease status tenant");
        let expired_lease_status: String = sqlx::query_scalar(
            "SELECT status FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND execution_id=$2"
        ).bind(&tenant_id).bind(expired_lease_intent.execution_id)
         .fetch_one(&mut *expired_lease_status_tx).await.expect("read expired-lease execution status");
        expired_lease_status_tx.commit().await.expect("commit expired-lease status read");
        assert_eq!(expired_lease_status, "leased", "expired-lease denial must not cross into dispatching");

        // Register a second immutable verifier profile over the same issuer and
        // trust anchor. A separate real mTLS connection is authenticated under
        // this profile so terminal revocation is tested independently.
        let profile_test_id = format!("e2e-profile-revocation-{suffix}");
        let profile_test_registered = profile_repository.reserve_and_register(
            &registrar,
            &crate::postgres_verifier_profile_repository::NewVerifierProfile {
                profile_id: profile_test_id.clone(),
                issuer_id: issuer_id.clone(),
                environment: "prod".into(),
                trust_anchor_sha256: root_fingerprint,
                not_before: Utc::now() - Duration::minutes(2),
                not_after: Utc::now() + Duration::hours(2),
                reason_code: "independent-verifier-profile-revocation-test".into(),
            },
        ).await.expect("register independent verifier profile");
        assert_eq!(profile_test_registered.profile_version, 1);
        lifecycle.activate(
            &lifecycle_context, &profile_test_id, 1, 1,
            "activate-profile-revocation-test", &format!("corr-profile-revocation-{suffix}"),
        ).await.expect("activate independent verifier profile");

        let profile_test_server = rcgen::generate_simple_self_signed(vec!["localhost".to_owned()])
            .expect("profile-revocation test server identity");
        let profile_test_server_cert = profile_test_server.cert.der().clone();
        let profile_test_server_key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
            profile_test_server.key_pair.serialize_der(),
        ));
        let profile_test_acceptor = crate::authenticated_workload_connection::WorkloadTlsAcceptor::new(
            profile_test_id.clone(), 1, tenant_id.clone(), "prod".into(),
            root.der().clone(), vec![profile_test_server_cert.clone()],
            profile_test_server_key, provider.clone(),
        ).expect("profile-revocation acceptor");
        let profile_test_listener = TcpListener::bind("127.0.0.1:0")
            .expect("bind profile-revocation TLS listener");
        let profile_test_address = profile_test_listener.local_addr()
            .expect("profile-revocation TLS address");
        let profile_test_server_thread = thread::spawn(move || {
            let (mut socket, _) = profile_test_listener.accept()
                .expect("accept profile-revocation client");
            let mut connection = profile_test_acceptor.accept()
                .expect("create profile-revocation TLS connection");
            while connection.is_handshaking() {
                connection.complete_io(&mut socket)
                    .expect("complete profile-revocation server handshake");
            }
            connection.validate_hybrid_mtls()
                .expect("validate profile-revocation hybrid mTLS");
            connection
        });
        let mut profile_test_roots = RootCertStore::empty();
        profile_test_roots.add(profile_test_server_cert)
            .expect("trust profile-revocation test server");
        let profile_test_client_config = Arc::new(
            ClientConfig::builder_with_provider(provider.clone())
                .with_protocol_versions(&[&rustls::version::TLS13])
                .expect("TLS 1.3 profile-revocation client")
                .with_root_certificates(profile_test_roots)
                .with_client_auth_cert(
                    vec![leaf_der_for_profile_test],
                    leaf_key_for_profile_test,
                ).expect("configure registered workload leaf for second profile"),
        );
        let mut profile_test_socket = TcpStream::connect(profile_test_address)
            .expect("connect profile-revocation TLS client");
        let profile_test_server_name = ServerName::try_from("localhost".to_owned())
            .expect("profile-revocation server name");
        let mut profile_test_client = ClientConnection::new(
            profile_test_client_config, profile_test_server_name,
        ).expect("create profile-revocation TLS client");
        while profile_test_client.is_handshaking() {
            profile_test_client.complete_io(&mut profile_test_socket)
                .expect("complete profile-revocation client handshake");
        }
        drop(profile_test_client);
        drop(profile_test_socket);
        let profile_test_connection = profile_test_server_thread.join()
            .expect("join profile-revocation TLS server");
        assert_eq!(profile_test_connection.verifier_profile().id(), profile_test_id);
        assert_eq!(profile_test_connection.peer_chain_len().expect("profile-test peer chain"), 1);

        let mut revoke_profile = pool.begin().await.expect("begin verifier-profile revocation");
        set_tenant(&mut revoke_profile, &tenant_id).await.expect("set verifier-profile revocation tenant");
        sqlx::query(
            "UPDATE aegis_authority.workload_verifier_profiles SET status='revoked',revoked_at=clock_timestamp(),updated_at=clock_timestamp(),row_version=row_version+1 WHERE tenant_id=$1 AND profile_id=$2 AND profile_version=1 AND environment='prod'"
        ).bind(&tenant_id).bind(&profile_test_id)
         .execute(&mut *revoke_profile).await.expect("revoke exact verifier profile");
        revoke_profile.commit().await.expect("commit verifier-profile revocation");

        let profile_revoked_intent = repository.create_intent(
            &principal,
            &NewExecutionIntent {
                agent_id: agent_id.clone(), grant_id: grant_id.clone(),
                operation_id: "list".into(), resource_id: "app:crm".into(),
                idempotency_key: format!("e2e-revoked-profile-{suffix}"),
                request_digest: Sha256::digest(format!("e2e-revoked-profile-request-{suffix}").as_bytes()).into(),
                intent: serde_json::json!({"resource":"app:crm"}),
            },
        ).await.expect("create intent for revoked verifier-profile test");
        let profile_revoked_claim = claim_specific_for_test(
            &pool, &tenant_id, profile_revoked_intent.execution_id,
            "e2e-worker-profile-revoked",
        ).await;
        assert!(
            !repository.begin_dispatch_with_authenticated_workload(
                &profile_test_connection, &profile_revoked_claim,
            ).await.expect("revoked verifier profile must deny dispatch"),
            "revoking the exact verifier profile must deny dispatch on a connection authenticated under that profile"
        );
        let mut profile_status_tx = pool.begin().await.expect("begin revoked-profile status read");
        set_tenant(&mut profile_status_tx, &tenant_id).await.expect("set revoked-profile status tenant");
        let profile_denied_status: String = sqlx::query_scalar(
            "SELECT status FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND execution_id=$2"
        ).bind(&tenant_id).bind(profile_revoked_intent.execution_id)
         .fetch_one(&mut *profile_status_tx).await.expect("read revoked-profile execution status");
        profile_status_tx.commit().await.expect("commit revoked-profile status read");
        assert_eq!(profile_denied_status, "leased", "verifier-profile revocation denial must not cross into dispatching");


        // An already-authenticated workload must also be denied when its
        // durable certificate registration window expires before dispatch.
        // The leaf certificate and issuer remain valid; only the registration
        // validity window is expired for this isolated assertion.
        let expired_registration_intent = repository.create_intent(
            &principal,
            &NewExecutionIntent {
                agent_id: agent_id.clone(),
                grant_id: grant_id.clone(),
                operation_id: "list".into(),
                resource_id: "app:crm".into(),
                idempotency_key: format!("e2e-expired-registration-{suffix}"),
                request_digest: Sha256::digest(format!("e2e-expired-registration-request-{suffix}").as_bytes()).into(),
                intent: serde_json::json!({"resource":"app:crm"}),
            },
        ).await.expect("create intent before workload registration expiry");
        let expired_registration_claim = claim_specific_for_test(
            &pool, &tenant_id, expired_registration_intent.execution_id,
            "e2e-worker-expired-registration",
        ).await;
        let mut expire_registration = pool.begin().await.expect("begin workload registration expiry");
        set_tenant(&mut expire_registration, &tenant_id).await.expect("set workload registration expiry tenant");
        sqlx::query(
            "UPDATE aegis_authority.workload_certificates
             SET registration_not_after=clock_timestamp()-interval '1 second',updated_at=clock_timestamp()
             WHERE tenant_id=$1 AND certificate_id=$2 AND status='active'"
        ).bind(&tenant_id).bind(&certificate_id)
         .execute(&mut *expire_registration).await.expect("expire exact workload registration window");
        expire_registration.commit().await.expect("commit workload registration expiry");
        assert!(
            !repository.begin_dispatch_with_authenticated_workload(
                &authenticated_connection, &expired_registration_claim,
            ).await.expect("expired workload registration must deny dispatch"),
            "an expired durable workload registration must deny dispatch on an already-authenticated connection"
        );
        let mut expired_registration_status_tx = pool.begin().await.expect("begin expired-registration status read");
        set_tenant(&mut expired_registration_status_tx, &tenant_id).await.expect("set expired-registration status tenant");
        let expired_registration_status: String = sqlx::query_scalar(
            "SELECT status FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND execution_id=$2"
        ).bind(&tenant_id).bind(expired_registration_intent.execution_id)
         .fetch_one(&mut *expired_registration_status_tx).await.expect("read expired-registration execution status");
        expired_registration_status_tx.commit().await.expect("commit expired-registration status read");
        assert_eq!(expired_registration_status, "leased", "registration-expiry denial must not cross into dispatching");
        let mut restore_registration = pool.begin().await.expect("begin workload registration fixture reset");
        set_tenant(&mut restore_registration, &tenant_id).await.expect("set workload registration fixture reset tenant");
        sqlx::query(
            "UPDATE aegis_authority.workload_certificates
             SET registration_not_after=clock_timestamp()+interval '1 hour',updated_at=clock_timestamp()
             WHERE tenant_id=$1 AND certificate_id=$2 AND status='active'"
        ).bind(&tenant_id).bind(&certificate_id)
         .execute(&mut *restore_registration).await.expect("restore registration window for isolated subsequent cases");
        restore_registration.commit().await.expect("commit workload registration fixture reset");

        // A production-authenticated workload must not invoke an agent whose
        // durable service binding has been moved to a different environment.
        // Keep the TLS peer, certificate, issuer, agent and grant otherwise valid.
        let environment_mismatch_intent = repository.create_intent(
            &principal,
            &NewExecutionIntent {
                agent_id: agent_id.clone(),
                grant_id: grant_id.clone(),
                operation_id: "list".into(),
                resource_id: "app:crm".into(),
                idempotency_key: format!("e2e-environment-mismatch-{suffix}"),
                request_digest: Sha256::digest(format!("e2e-environment-mismatch-request-{suffix}").as_bytes()).into(),
                intent: serde_json::json!({"resource":"app:crm"}),
            },
        ).await.expect("create intent before invocation environment mismatch");
        let environment_mismatch_claim = claim_specific_for_test(
            &pool, &tenant_id, environment_mismatch_intent.execution_id,
            "e2e-worker-environment-mismatch",
        ).await;
        let mut move_binding_environment = pool.begin().await.expect("begin invocation environment mismatch");
        set_tenant(&mut move_binding_environment, &tenant_id).await.expect("set invocation environment mismatch tenant");
        sqlx::query(
            "UPDATE aegis_authority.agent_invocation_bindings
             SET environment='staging'
             WHERE tenant_id=$1 AND agent_id=$2 AND principal_type='service'
               AND subject_id=$3 AND environment='prod' AND revoked_at IS NULL"
        ).bind(&tenant_id).bind(&agent_id).bind(&principal.subject_id)
         .execute(&mut *move_binding_environment).await.expect("move exact invocation binding to staging");
        move_binding_environment.commit().await.expect("commit invocation environment mismatch");
        assert!(
            !repository.begin_dispatch_with_authenticated_workload(
                &authenticated_connection, &environment_mismatch_claim,
            ).await.expect("environment-mismatched invocation binding must deny dispatch"),
            "a prod-authenticated workload must not dispatch through a staging-only invocation binding"
        );
        let mut environment_mismatch_status_tx = pool.begin().await.expect("begin environment-mismatch status read");
        set_tenant(&mut environment_mismatch_status_tx, &tenant_id).await.expect("set environment-mismatch status tenant");
        let environment_mismatch_status: String = sqlx::query_scalar(
            "SELECT status FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND execution_id=$2"
        ).bind(&tenant_id).bind(environment_mismatch_intent.execution_id)
         .fetch_one(&mut *environment_mismatch_status_tx).await.expect("read environment-mismatch execution status");
        environment_mismatch_status_tx.commit().await.expect("commit environment-mismatch status read");
        assert_eq!(environment_mismatch_status, "leased", "environment-mismatch denial must not cross into dispatching");
        let mut restore_binding_environment = pool.begin().await.expect("begin invocation environment fixture reset");
        set_tenant(&mut restore_binding_environment, &tenant_id).await.expect("set invocation environment fixture reset tenant");
        sqlx::query(
            "UPDATE aegis_authority.agent_invocation_bindings
             SET environment='prod'
             WHERE tenant_id=$1 AND agent_id=$2 AND principal_type='service'
               AND subject_id=$3 AND environment='staging' AND revoked_at IS NULL"
        ).bind(&tenant_id).bind(&agent_id).bind(&principal.subject_id)
         .execute(&mut *restore_binding_environment).await.expect("restore exact invocation binding environment");
        restore_binding_environment.commit().await.expect("commit invocation environment fixture reset");

        // Independently revoke the registered issuer while the workload
        // certificate itself remains active. This proves issuer status is
        // rechecked at the database dispatch gate for an already-authenticated
        // connection, without certificate revocation masking the result.
        let mut revoke_issuer = pool.begin().await.expect("begin issuer revocation");
        set_tenant(&mut revoke_issuer, &tenant_id).await.expect("set issuer revocation tenant");
        sqlx::query(
            "UPDATE aegis_authority.workload_trust_issuers SET status='revoked',updated_at=clock_timestamp(),row_version=row_version+1 WHERE tenant_id=$1 AND issuer_id=$2 AND environment='prod'"
        ).bind(&tenant_id).bind(&issuer_id)
         .execute(&mut *revoke_issuer).await.expect("revoke registered trust issuer");
        revoke_issuer.commit().await.expect("commit issuer revocation");

        let issuer_revoked_intent = repository.create_intent(
            &principal,
            &NewExecutionIntent {
                agent_id: agent_id.clone(),
                grant_id: grant_id.clone(),
                operation_id: "list".into(),
                resource_id: "app:crm".into(),
                idempotency_key: format!("e2e-revoked-issuer-{suffix}"),
                request_digest: Sha256::digest(format!("e2e-revoked-issuer-request-{suffix}").as_bytes()).into(),
                intent: serde_json::json!({"resource":"app:crm"}),
            },
        ).await.expect("create intent for revoked issuer test");
        let issuer_revoked_claim = claim_specific_for_test(
            &pool, &tenant_id, issuer_revoked_intent.execution_id,
            "e2e-worker-issuer-revoked",
        ).await;
        assert!(
            !repository.begin_dispatch_with_authenticated_workload(
                &authenticated_connection, &issuer_revoked_claim,
            ).await.expect("revoked issuer must deny dispatch"),
            "a revoked trust issuer must deny dispatch even while its leaf certificate registration remains active"
        );
        let mut issuer_status_tx = pool.begin().await.expect("begin issuer-denied status read");
        set_tenant(&mut issuer_status_tx, &tenant_id).await.expect("set issuer-denied status tenant");
        let issuer_denied_status: String = sqlx::query_scalar(
            "SELECT status FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND execution_id=$2"
        ).bind(&tenant_id).bind(issuer_revoked_intent.execution_id)
         .fetch_one(&mut *issuer_status_tx).await.expect("read issuer-denied execution status");
        issuer_status_tx.commit().await.expect("commit issuer-denied status read");
        assert_eq!(issuer_denied_status, "leased", "issuer revocation denial must not cross into dispatching");

        // Restore only the disposable test fixture's issuer state so the
        // separate certificate-revocation assertion below tests that control
        // independently. This is fixture cleanup, not a supported lifecycle
        // transition or a production reactivation recommendation.
        let mut restore_issuer = pool.begin().await.expect("begin issuer fixture reset");
        set_tenant(&mut restore_issuer, &tenant_id).await.expect("set issuer fixture reset tenant");
        sqlx::query(
            "UPDATE aegis_authority.workload_trust_issuers SET status='active',updated_at=clock_timestamp(),row_version=row_version+1 WHERE tenant_id=$1 AND issuer_id=$2 AND environment='prod'"
        ).bind(&tenant_id).bind(&issuer_id)
         .execute(&mut *restore_issuer).await.expect("restore issuer for isolated certificate test");
        restore_issuer.commit().await.expect("commit issuer fixture reset");

        // A valid, previously authenticated TLS peer must still be denied when
        // its durable certificate registration is revoked before the database
        // dispatch linearization point. The denial must preserve the leased state.
        let mut revoke_certificate = pool.begin().await.expect("begin certificate revocation");
        set_tenant(&mut revoke_certificate, &tenant_id).await.expect("set certificate revocation tenant");
        sqlx::query(
            "UPDATE aegis_authority.workload_certificates SET status='revoked',revoked_at=clock_timestamp(),updated_at=clock_timestamp() WHERE tenant_id=$1 AND certificate_id=$2"
        ).bind(&tenant_id).bind(&certificate_id)
         .execute(&mut *revoke_certificate).await.expect("revoke registered workload certificate");
        revoke_certificate.commit().await.expect("commit certificate revocation");

        let revoked_intent = repository.create_intent(
            &principal,
            &NewExecutionIntent {
                agent_id: agent_id.clone(),
                grant_id: grant_id.clone(),
                operation_id: "list".into(),
                resource_id: "app:crm".into(),
                idempotency_key: format!("e2e-revoked-certificate-{suffix}"),
                request_digest: Sha256::digest(format!("e2e-revoked-certificate-request-{suffix}").as_bytes()).into(),
                intent: serde_json::json!({"resource":"app:crm"}),
            },
        ).await.expect("create intent for revoked certificate test");
        let revoked_claim = claim_specific_for_test(
            &pool, &tenant_id, revoked_intent.execution_id,
            "e2e-worker-revoked",
        ).await;
        assert!(
            !repository.begin_dispatch_with_authenticated_workload(
                &authenticated_connection, &revoked_claim,
            ).await.expect("revoked certificate registration must deny dispatch"),
            "a certificate revoked in the durable registry must not authorize dispatch even when the TLS connection was authenticated earlier"
        );
        let mut revoked_status_tx = pool.begin().await.expect("begin revoked execution status read");
        set_tenant(&mut revoked_status_tx, &tenant_id).await.expect("set revoked status tenant");
        let revoked_status: String = sqlx::query_scalar(
            "SELECT status FROM aegis_authority.tool_execution_intents WHERE tenant_id=$1 AND execution_id=$2"
        ).bind(&tenant_id).bind(revoked_intent.execution_id)
         .fetch_one(&mut *revoked_status_tx).await.expect("read revoked execution status");
        revoked_status_tx.commit().await.expect("commit revoked status read");
        assert_eq!(revoked_status, "leased", "revocation denial must not cross into dispatching");

        // A previously authenticated workload must not dispatch after its
        // exact tool grant is revoked in the tenant's durable authority registry.
        let revoked_grant_intent = repository.create_intent(
            &principal,
            &NewExecutionIntent {
                agent_id: agent_id.clone(),
                grant_id: grant_id.clone(),
                operation_id: "list".into(),
                resource_id: "app:crm".into(),
                idempotency_key: format!("e2e-revoked-grant-{suffix}"),
                request_digest: Sha256::digest(format!("e2e-revoked-grant-request-{suffix}").as_bytes()).into(),
                intent: serde_json::json!({"resource":"app:crm"}),
            },
        ).await.expect("create intent for revoked-grant test");
        let revoked_grant_claim = claim_specific_for_test(
            &pool, &tenant_id, revoked_grant_intent.execution_id,
            "e2e-worker-revoked-grant",
        ).await;
        let mut revoke_grant = pool.begin().await.expect("begin tool-grant revocation");
        set_tenant(&mut revoke_grant, &tenant_id).await.expect("set tool-grant revocation tenant");
        sqlx::query(
            "UPDATE aegis_authority.tool_grants
             SET revoked_at=clock_timestamp()
             WHERE tenant_id=$1 AND agent_id=$2 AND grant_id=$3 AND grant_version=1
               AND revoked_at IS NULL"
        ).bind(&tenant_id).bind(&agent_id).bind(&grant_id)
         .execute(&mut *revoke_grant).await.expect("revoke exact tool grant");
        revoke_grant.commit().await.expect("commit tool-grant revocation");
        assert!(
            !repository.begin_dispatch_with_authenticated_workload(
                &authenticated_connection, &revoked_grant_claim,
            ).await.expect("revoked tool grant must deny dispatch"),
            "revoking the exact tool grant must deny dispatch on an already-authenticated workload connection"
        );
        let mut revoked_grant_status_tx = pool.begin().await.expect("begin revoked-grant status read");
        set_tenant(&mut revoked_grant_status_tx, &tenant_id).await.expect("set revoked-grant status tenant");
        let revoked_grant_status: String = sqlx::query_scalar(
            "SELECT status FROM aegis_authority.tool_execution_intents
             WHERE tenant_id=$1 AND execution_id=$2"
        ).bind(&tenant_id).bind(revoked_grant_intent.execution_id)
         .fetch_one(&mut *revoked_grant_status_tx).await.expect("read revoked-grant execution status");
        revoked_grant_status_tx.commit().await.expect("commit revoked-grant status read");
        assert_eq!(revoked_grant_status, "leased", "grant-revocation denial must not cross into dispatching");



        // A previously authenticated workload must not dispatch after its exact
        // invocation binding is revoked in the tenant's durable authority registry.
        let revoked_binding_intent = repository.create_intent(
            &principal,
            &NewExecutionIntent {
                agent_id: agent_id.clone(), grant_id: binding_grant_id.clone(),
                operation_id: "list".into(), resource_id: "app:crm".into(),
                idempotency_key: format!("e2e-revoked-binding-{suffix}"),
                request_digest: Sha256::digest(format!("e2e-revoked-binding-request-{suffix}").as_bytes()).into(),
                intent: serde_json::json!({"resource":"app:crm"}),
            },
        ).await.expect("create intent for revoked-binding test");
        let revoked_binding_claim = claim_specific_for_test(
            &pool, &tenant_id, revoked_binding_intent.execution_id,
            "e2e-worker-revoked-binding",
        ).await;
        let mut revoke_binding = pool.begin().await.expect("begin invocation-binding revocation");
        set_tenant(&mut revoke_binding, &tenant_id).await.expect("set invocation-binding revocation tenant");
        sqlx::query(
            "UPDATE aegis_authority.agent_invocation_bindings
             SET revoked_at=clock_timestamp()
             WHERE tenant_id=$1 AND agent_id=$2 AND principal_type='service'
               AND subject_id=$3 AND environment='prod' AND revoked_at IS NULL"
        ).bind(&tenant_id).bind(&agent_id).bind(&principal.subject_id)
         .execute(&mut *revoke_binding).await.expect("revoke exact invocation binding");
        revoke_binding.commit().await.expect("commit invocation-binding revocation");
        assert!(
            !repository.begin_dispatch_with_authenticated_workload(
                &authenticated_connection, &revoked_binding_claim,
            ).await.expect("revoked invocation binding must deny dispatch"),
            "revoking the exact invocation binding must deny dispatch on an already-authenticated workload connection"
        );
        let mut revoked_binding_status_tx = pool.begin().await.expect("begin revoked-binding status read");
        set_tenant(&mut revoked_binding_status_tx, &tenant_id).await.expect("set revoked-binding status tenant");
        let revoked_binding_status: String = sqlx::query_scalar(
            "SELECT status FROM aegis_authority.tool_execution_intents
             WHERE tenant_id=$1 AND execution_id=$2"
        ).bind(&tenant_id).bind(revoked_binding_intent.execution_id)
         .fetch_one(&mut *revoked_binding_status_tx).await.expect("read revoked-binding execution status");
        revoked_binding_status_tx.commit().await.expect("commit revoked-binding status read");
        assert_eq!(revoked_binding_status, "leased", "binding-revocation denial must not cross into dispatching");

        // No provider transport is invoked by this acceptance test.
        // This acceptance test ends at the durable dispatch boundary. It does
        // not send a provider request or claim external side effects occurred.
        pool.close().await;
    }

}