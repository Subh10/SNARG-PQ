//! Trusted PostgreSQL persistence adapter for dry-run orchestration.
//!
//! This adapter intentionally does not reuse the legacy GUC-based agent
//! repository. Every transaction verifies both session_user and the trusted
//! M1 tenant resolver before touching orchestration tables. Deploy one pool per
//! tenant LOGIN identity; never share a pool across tenant identities.

use snarg_pq_core::{
    approval_lifecycle::{ApprovalDecisionRecord, ApprovalRequest},
    security_orchestration::{
        ApprovalDecision, ConnectorKind, OrchestrationAuditEvent, OrchestrationAuditKind,
        OrchestrationTrigger, SecurityWorkflow, validate_orchestration_audit_event, validate_security_workflow,
    },
};
use serde_json::{Value, json};
use sqlx::{PgPool, Postgres, Transaction};
use uuid::Uuid;

/// A repository bound to one authenticated PostgreSQL LOGIN and its resolved tenant.
///
/// Construction is a trusted service-boundary operation. The expected login and
/// tenant are assertions, not credentials; the PgPool must have been created
/// with credentials for that tenant's dedicated LOGIN role.
#[derive(Clone)]
pub struct TrustedPostgresOrchestrationRepository {
    pool: PgPool,
    expected_database_login: String,
    expected_tenant_id: String,
}

impl TrustedPostgresOrchestrationRepository {
    /// Bind a pool to the tenant identity expected by the authenticated service.
    ///
    /// Call only after authentication has selected a tenant-specific database
    /// credential. The constructor rejects blank identity values; each method
    /// additionally checks the live connection's session_user and resolver.
    pub fn new(
        pool: PgPool,
        expected_database_login: String,
        expected_tenant_id: String,
    ) -> Result<Self, sqlx::Error> {
        if expected_database_login.trim().is_empty() || expected_tenant_id.trim().is_empty() {
            return Err(protocol_error("expected database login and tenant must be non-empty"));
        }
        Ok(Self { pool, expected_database_login, expected_tenant_id })
    }

    async fn begin_verified(&self) -> Result<Transaction<'_, Postgres>, sqlx::Error> {
        let mut tx = self.pool.begin().await?;
        sqlx::query("SET LOCAL ROLE snarg_tenant_runtime")
            .execute(&mut *tx).await?;
        let (database_login, tenant_id): (String, Option<String>) = sqlx::query_as(
            "SELECT session_user::text, aegis_authority.current_tenant_id()"
        ).fetch_one(&mut *tx).await?;
        if database_login != self.expected_database_login
            || tenant_id.as_deref() != Some(self.expected_tenant_id.as_str())
        {
            return Err(protocol_error("PostgreSQL session identity does not match repository tenant binding"));
        }
        Ok(tx)
    }

    /// Insert an immutable workflow version as a draft. Activation is separate.
    pub async fn create_workflow(&self, workflow: &SecurityWorkflow) -> Result<(), sqlx::Error> {
        validate_security_workflow(workflow)
            .map_err(|_| protocol_error("workflow failed core dry-run validation"))?;
        let payload = workflow_json(workflow);
        let mut tx = self.begin_verified().await?;
        sqlx::query(
            "INSERT INTO aegis_authority.orchestration_workflows \
             (tenant_id, workflow_id, workflow_version, workflow, status) \
             VALUES ($1, $2, $3, $4, 'draft')"
        )
        .bind(&self.expected_tenant_id)
        .bind(&workflow.id)
        .bind(&workflow.version)
        .bind(payload)
        .execute(&mut *tx).await?;
        tx.commit().await
    }

    /// Perform the only permitted initial lifecycle transition: draft -> active.
    pub async fn activate_workflow(&self, workflow_id: &str, version: &str) -> Result<(), sqlx::Error> {
        let mut tx = self.begin_verified().await?;
        let result = sqlx::query(
            "UPDATE aegis_authority.orchestration_workflows SET status='active' \
             WHERE tenant_id=$1 AND workflow_id=$2 AND workflow_version=$3 AND status='draft'"
        )
        .bind(&self.expected_tenant_id)
        .bind(workflow_id)
        .bind(version)
        .execute(&mut *tx).await?;
        if result.rows_affected() != 1 {
            return Err(sqlx::Error::RowNotFound);
        }
        tx.commit().await
    }

    /// Append one audit event. Database uniqueness enforces durable idempotency.
    pub async fn append_audit_event(&self, workflow_version: &str, event: &OrchestrationAuditEvent) -> Result<Uuid, sqlx::Error> {
        validate_orchestration_audit_event(event)
            .map_err(|_| protocol_error("audit event failed core validation"))?;
        let event_id = Uuid::new_v4();
        let mut tx = self.begin_verified().await?;
        sqlx::query(
            "INSERT INTO aegis_authority.orchestration_audit_events \
             (tenant_id,event_id,workflow_id,workflow_version,event_kind,step_id,actor_id,idempotency_key) \
             VALUES ($1,$2,$3,$4,$5,$6,$7,$8)"
        )
        .bind(&self.expected_tenant_id)
        .bind(event_id)
        .bind(&event.workflow_id)
        .bind(workflow_version)
        .bind(audit_kind_name(event.kind))
        .bind(&event.step_id)
        .bind(&event.actor_id)
        .bind(&event.idempotency_key)
        .execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(event_id)
    }

    /// Persist an approval request. requested_by must be the authenticated DB LOGIN.
    pub async fn request_approval(
        &self,
        request: &ApprovalRequest,
        reason: &str,
        idempotency_key: &str,
    ) -> Result<Uuid, sqlx::Error> {
        if request.requested_by != self.expected_database_login {
            return Err(protocol_error("approval requester must match the tenant-authenticated database LOGIN"));
        }
        if reason.trim().is_empty() || idempotency_key.trim().is_empty() {
            return Err(protocol_error("approval reason and idempotency key must be non-empty"));
        }
        let approval_id = Uuid::new_v4();
        let mut tx = self.begin_verified().await?;
        sqlx::query(
            "INSERT INTO aegis_authority.orchestration_approval_requests \
             (tenant_id,approval_id,workflow_id,workflow_version,step_id,request_reason,idempotency_key) \
             VALUES ($1,$2,$3,$4,$5,$6,$7)"
        )
        .bind(&self.expected_tenant_id)
        .bind(approval_id)
        .bind(&request.workflow_id)
        .bind(&request.workflow_version)
        .bind(&request.step_id)
        .bind(reason)
        .bind(idempotency_key)
        .execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(approval_id)
    }

    /// Persist one terminal decision. The database trigger independently rejects self-approval.
    pub async fn record_approval_decision(
        &self,
        approval_id: Uuid,
        record: &ApprovalDecisionRecord,
    ) -> Result<Uuid, sqlx::Error> {
        if record.actor_id != self.expected_database_login {
            return Err(protocol_error("approval decision actor must match the tenant-authenticated database LOGIN"));
        }
        let decision = match record.decision {
            ApprovalDecision::Approved => "approved",
            ApprovalDecision::Rejected => "rejected",
            ApprovalDecision::Pending => return Err(protocol_error("pending is not a terminal approval decision")),
        };
        if record.reason.trim().is_empty() || record.idempotency_key.trim().is_empty() {
            return Err(protocol_error("decision reason and idempotency key must be non-empty"));
        }
        if record.decided_at_unix == 0 {
            return Err(protocol_error("approval decision timestamp must be non-zero"));
        }
        let decision_id = Uuid::new_v4();
        let mut tx = self.begin_verified().await?;
        let (workflow_id, workflow_version, step_id): (String, String, String) = sqlx::query_as(
            "SELECT workflow_id, workflow_version, step_id
             FROM aegis_authority.orchestration_approval_requests
             WHERE tenant_id=$1 AND approval_id=$2"
        )
        .bind(&self.expected_tenant_id)
        .bind(approval_id)
        .fetch_one(&mut *tx).await?;
        if record.workflow_id != workflow_id
            || record.workflow_version != workflow_version
            || record.step_id != step_id
        {
            return Err(protocol_error("approval decision does not match its persisted request"));
        }
        sqlx::query(
            "INSERT INTO aegis_authority.orchestration_approval_decisions
             (tenant_id,decision_id,approval_id,decision,decision_reason,idempotency_key)
             VALUES ($1,$2,$3,$4,$5,$6)"
        )
        .bind(&self.expected_tenant_id)
        .bind(decision_id)
        .bind(approval_id)
        .bind(decision)
        .bind(&record.reason)
        .bind(&record.idempotency_key)
        .execute(&mut *tx).await?;
        tx.commit().await?;
        Ok(decision_id)
    }
}

fn protocol_error(message: &str) -> sqlx::Error {
    sqlx::Error::Protocol(message.to_owned())
}

fn trigger_name(value: OrchestrationTrigger) -> &'static str {
    match value {
        OrchestrationTrigger::FindingCreated => "finding_created",
        OrchestrationTrigger::AiReviewValidated => "ai_review_validated",
        OrchestrationTrigger::ManualSecurityRequest => "manual_security_request",
    }
}

fn connector_name(value: ConnectorKind) -> &'static str {
    match value {
        ConnectorKind::LocalEvidenceReader => "local_evidence_reader",
        ConnectorKind::AdvisoryLookup => "advisory_lookup",
        ConnectorKind::TicketDraft => "ticket_draft",
    }
}

fn action_name(value: snarg_pq_core::ai_playbook::PlaybookAction) -> &'static str {
    use snarg_pq_core::ai_playbook::PlaybookAction::*;
    match value {
        InspectRuntimeDependencyUse => "inspect_runtime_dependency_use",
        VerifySelectedCryptographicAlgorithm => "verify_selected_cryptographic_algorithm",
        ReviewUpstreamVendorAdvisory => "review_upstream_vendor_advisory",
        CollectAdditionalEvidence => "collect_additional_evidence",
        RequestManualSecurityReview => "request_manual_security_review",
    }
}

fn workflow_json(workflow: &SecurityWorkflow) -> Value {
    json!({
        "id": workflow.id,
        "version": workflow.version,
        "trigger": trigger_name(workflow.trigger),
        "permissions": workflow.permissions.iter().map(|permission| json!({
            "connector": connector_name(permission.connector),
            "enabled": permission.enabled,
            "purpose": permission.purpose,
        })).collect::<Vec<_>>(),
        "steps": workflow.steps.iter().map(|step| json!({
            "id": step.id,
            "action": action_name(step.action),
            "connector": connector_name(step.connector),
            "rationale": step.rationale,
            "requires_human_approval": step.requires_human_approval,
            "retry_policy": { "max_attempts": step.retry_policy.max_attempts },
        })).collect::<Vec<_>>(),
        "dry_run": workflow.dry_run,
        "execution_enabled": workflow.execution_enabled,
    })
}

fn audit_kind_name(value: OrchestrationAuditKind) -> &'static str {
    match value {
        OrchestrationAuditKind::WorkflowPlanned => "workflow_planned",
        OrchestrationAuditKind::ApprovalRequested => "approval_requested",
        OrchestrationAuditKind::ApprovalGranted => "approval_granted",
        OrchestrationAuditKind::ApprovalRejected => "approval_rejected",
        OrchestrationAuditKind::DryRunCompleted => "dry_run_completed",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use snarg_pq_core::security_orchestration::{
        ConnectorPermission, OrchestrationStep, RetryPolicy,
    };
    use snarg_pq_core::ai_playbook::PlaybookAction;

    fn workflow() -> SecurityWorkflow {
        SecurityWorkflow {
            id: "workflow-test".into(),
            version: "1.0.0".into(),
            trigger: OrchestrationTrigger::FindingCreated,
            permissions: vec![ConnectorPermission {
                connector: ConnectorKind::LocalEvidenceReader,
                enabled: false,
                purpose: "Evidence collection proposal only".into(),
            }],
            steps: vec![OrchestrationStep {
                id: "review".into(),
                action: PlaybookAction::CollectAdditionalEvidence,
                connector: ConnectorKind::LocalEvidenceReader,
                rationale: "Collect corroborating evidence".into(),
                requires_human_approval: true,
                retry_policy: RetryPolicy { max_attempts: 1 },
            }],
            dry_run: true,
            execution_enabled: false,
        }
    }

    #[test]
    fn serializes_only_validated_dry_run_workflow_contract() {
        let value = workflow_json(&workflow());
        assert_eq!(value["dry_run"], true);
        assert_eq!(value["execution_enabled"], false);
        assert_eq!(value["steps"][0]["requires_human_approval"], true);
        assert_eq!(value["steps"][0]["action"], "collect_additional_evidence");
        assert_eq!(value["permissions"][0]["enabled"], false);
        assert!(validate_security_workflow(&workflow()).is_ok());
    }

    #[tokio::test]
    async fn rejects_wrong_database_identity_binding_at_construction() {
        let pool = PgPool::connect_lazy("postgres://unused:unused@localhost/unused").unwrap();
        assert!(TrustedPostgresOrchestrationRepository::new(pool, " ".into(), "tenant-a".into()).is_err());
    }
}
