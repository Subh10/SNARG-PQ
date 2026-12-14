//! Tenant-scoped, approval-bound connector dispatch intent contracts.
//!
//! This module creates a metadata-only dispatch envelope. It does not invoke
//! a connector, open a network connection, load credentials, or execute work.
//! A future runtime must revalidate tenant identity, approval state, grants,
//! revocation state, and idempotency inside its durable transaction boundary.

use crate::approval_lifecycle::ApprovalLifecycleState;
use crate::connector_authorization::{ConnectorAuthorizationError, authorize_approved_step};
use crate::security_orchestration::SecurityWorkflow;

/// Version of the connector dispatch intent contract.
pub const CONNECTOR_DISPATCH_VERSION: &str = "1.0.0";
/// Maximum length for caller-supplied opaque identifiers.
pub const MAX_DISPATCH_IDENTIFIER_LENGTH: usize = 200;

/// Metadata-only intent for one approved connector step.
///
/// The request digest identifies caller-canonicalized input without retaining
/// the input itself. This value is not a bearer capability and cannot execute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorDispatchIntent {
    tenant_id: String,
    execution_id: String,
    workflow_id: String,
    workflow_version: String,
    step_id: String,
    connector: crate::security_orchestration::ConnectorKind,
    approved_by: String,
    approval_idempotency_key: String,
    idempotency_key: String,
    request_digest_hex: String,
}

/// Validation errors for metadata-only connector dispatch intents.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectorDispatchError {
    InvalidIdentifier,
    InvalidRequestDigest,
    Authorization(ConnectorAuthorizationError),
}

/// Prepare a dispatch intent from an exact approved workflow step.
///
/// The caller must derive tenant identity from authenticated application
/// context, not model output. The digest must be computed over a canonical
/// request representation by the caller. No request body or secret is stored.
pub fn prepare_connector_dispatch(
    tenant_id: &str,
    execution_id: &str,
    idempotency_key: &str,
    request_digest_hex: &str,
    workflow: &SecurityWorkflow,
    approval: &ApprovalLifecycleState,
) -> Result<ConnectorDispatchIntent, ConnectorDispatchError> {
    for value in [tenant_id, execution_id, idempotency_key] {
        if value.trim().is_empty() || value.len() > MAX_DISPATCH_IDENTIFIER_LENGTH {
            return Err(ConnectorDispatchError::InvalidIdentifier);
        }
    }
    if request_digest_hex.len() != 64
        || !request_digest_hex
            .bytes()
            .all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(ConnectorDispatchError::InvalidRequestDigest);
    }

    let authorization = authorize_approved_step(workflow, approval)
        .map_err(ConnectorDispatchError::Authorization)?;

    Ok(ConnectorDispatchIntent {
        tenant_id: tenant_id.to_owned(),
        execution_id: execution_id.to_owned(),
        workflow_id: authorization.workflow_id().to_owned(),
        workflow_version: authorization.workflow_version().to_owned(),
        step_id: authorization.step_id().to_owned(),
        connector: authorization.connector(),
        approved_by: authorization.approved_by().to_owned(),
        approval_idempotency_key: authorization.approval_idempotency_key().to_owned(),
        idempotency_key: idempotency_key.to_owned(),
        request_digest_hex: request_digest_hex.to_ascii_lowercase(),
    })
}

impl ConnectorDispatchIntent {
    #[cfg(test)]
    pub(crate) fn test_fixture(
        tenant_id: &str,
        execution_id: &str,
        connector: crate::security_orchestration::ConnectorKind,
        idempotency_key: &str,
        request_digest_hex: &str,
    ) -> Self {
        Self {
            tenant_id: tenant_id.to_owned(),
            execution_id: execution_id.to_owned(),
            workflow_id: "test-workflow".into(),
            workflow_version: "1.0.0".into(),
            step_id: "test-step".into(),
            connector,
            approved_by: "test-approver".into(),
            approval_idempotency_key: "test-approval-key".into(),
            idempotency_key: idempotency_key.to_owned(),
            request_digest_hex: request_digest_hex.to_ascii_lowercase(),
        }
    }

    pub fn tenant_id(&self) -> &str {
        &self.tenant_id
    }
    pub fn execution_id(&self) -> &str {
        &self.execution_id
    }
    pub fn workflow_id(&self) -> &str {
        &self.workflow_id
    }
    pub fn workflow_version(&self) -> &str {
        &self.workflow_version
    }
    pub fn step_id(&self) -> &str {
        &self.step_id
    }
    pub fn connector(&self) -> crate::security_orchestration::ConnectorKind {
        self.connector
    }
    pub fn approved_by(&self) -> &str {
        &self.approved_by
    }
    pub fn approval_idempotency_key(&self) -> &str {
        &self.approval_idempotency_key
    }
    pub fn idempotency_key(&self) -> &str {
        &self.idempotency_key
    }
    pub fn request_digest_hex(&self) -> &str {
        &self.request_digest_hex
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ai_playbook::PlaybookAction;
    use crate::approval_lifecycle::{
        ApprovalDecisionRecord, ApprovalRequest, apply_approval_decision, new_approval_state,
    };
    use crate::security_orchestration::{
        ApprovalDecision, ConnectorKind, ConnectorPermission, OrchestrationStep,
        OrchestrationTrigger, RetryPolicy, SECURITY_ORCHESTRATION_VERSION,
    };

    fn workflow() -> SecurityWorkflow {
        SecurityWorkflow {
            id: "workflow-dispatch-1".into(),
            version: SECURITY_ORCHESTRATION_VERSION.into(),
            trigger: OrchestrationTrigger::FindingCreated,
            permissions: vec![ConnectorPermission {
                connector: ConnectorKind::LocalEvidenceReader,
                enabled: false,
                purpose: "Declared for approved local evidence review.".into(),
            }],
            steps: vec![OrchestrationStep {
                id: "step-evidence-1".into(),
                action: PlaybookAction::CollectAdditionalEvidence,
                connector: ConnectorKind::LocalEvidenceReader,
                rationale: "Collect corroborating evidence.".into(),
                requires_human_approval: true,
                retry_policy: RetryPolicy { max_attempts: 1 },
            }],
            dry_run: true,
            execution_enabled: false,
        }
    }

    fn approval(workflow: &SecurityWorkflow) -> ApprovalLifecycleState {
        let pending = new_approval_state(
            workflow,
            ApprovalRequest {
                workflow_id: workflow.id.clone(),
                workflow_version: workflow.version.clone(),
                step_id: "step-evidence-1".into(),
                requested_by: "requester-1".into(),
            },
        )
        .unwrap();
        apply_approval_decision(
            &pending,
            ApprovalDecisionRecord {
                workflow_id: workflow.id.clone(),
                workflow_version: workflow.version.clone(),
                step_id: "step-evidence-1".into(),
                actor_id: "reviewer-1".into(),
                decision: ApprovalDecision::Approved,
                decided_at_unix: 1_797_000_000,
                reason: "Approved the exact evidence step.".into(),
                idempotency_key: "approval-dispatch-1".into(),
            },
        )
        .unwrap()
    }

    #[test]
    fn prepares_tenant_and_approval_bound_metadata_only_intent() {
        let workflow = workflow();
        let intent = prepare_connector_dispatch(
            "tenant-a",
            "execution-1",
            "dispatch-key-1",
            &"ab".repeat(32),
            &workflow,
            &approval(&workflow),
        )
        .unwrap();
        assert_eq!(intent.tenant_id(), "tenant-a");
        assert_eq!(intent.execution_id(), "execution-1");
        assert_eq!(intent.workflow_id(), "workflow-dispatch-1");
        assert_eq!(intent.step_id(), "step-evidence-1");
        assert_eq!(intent.approved_by(), "reviewer-1");
        assert_eq!(intent.request_digest_hex(), &"ab".repeat(32));
        assert!(!workflow.execution_enabled);
        assert!(!workflow.permissions[0].enabled);
    }

    #[test]
    fn rejects_empty_or_oversized_dispatch_identifiers() {
        let workflow = workflow();
        let approval = approval(&workflow);
        assert_eq!(
            prepare_connector_dispatch(
                "",
                "execution-1",
                "key",
                &"ab".repeat(32),
                &workflow,
                &approval
            ),
            Err(ConnectorDispatchError::InvalidIdentifier)
        );
        assert_eq!(
            prepare_connector_dispatch(
                "tenant-a",
                "x".repeat(201).as_str(),
                "key",
                &"ab".repeat(32),
                &workflow,
                &approval
            ),
            Err(ConnectorDispatchError::InvalidIdentifier)
        );
    }

    #[test]
    fn rejects_non_sha256_hex_digests() {
        let workflow = workflow();
        let approval = approval(&workflow);
        let short_digest = "ab".repeat(31);
        let non_hex_digest = "g".repeat(64);
        for digest in ["", "xyz", short_digest.as_str(), non_hex_digest.as_str()] {
            assert_eq!(
                prepare_connector_dispatch(
                    "tenant-a",
                    "execution-1",
                    "key",
                    digest,
                    &workflow,
                    &approval
                ),
                Err(ConnectorDispatchError::InvalidRequestDigest)
            );
        }
    }

    #[test]
    fn refuses_pending_or_rejected_approval() {
        let workflow = workflow();
        let pending = new_approval_state(
            &workflow,
            ApprovalRequest {
                workflow_id: workflow.id.clone(),
                workflow_version: workflow.version.clone(),
                step_id: "step-evidence-1".into(),
                requested_by: "requester-1".into(),
            },
        )
        .unwrap();
        assert!(matches!(
            prepare_connector_dispatch(
                "tenant-a",
                "execution-1",
                "key",
                &"ab".repeat(32),
                &workflow,
                &pending
            ),
            Err(ConnectorDispatchError::Authorization(
                ConnectorAuthorizationError::ApprovalNotGranted
            ))
        ));
    }
}
