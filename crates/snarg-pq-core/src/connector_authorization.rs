//! Approval-bound connector authorization capabilities.
//!
//! This module validates whether a specific approved workflow step may receive
//! a narrowly scoped connector capability. It does not invoke connectors,
//! perform I/O, or enable workflow execution. Capabilities are data-only
//! authorization receipts and must be revalidated by any future executor.

use crate::approval_lifecycle::{ApprovalDecisionRecord, ApprovalLifecycleState};
use crate::security_orchestration::{
    ApprovalDecision, ConnectorKind, OrchestrationError, SecurityWorkflow,
    validate_security_workflow,
};

/// Version of the connector authorization contract.
pub const CONNECTOR_AUTHORIZATION_VERSION: &str = "1.0.0";

/// A narrowly scoped authorization receipt for one approved workflow step.
///
/// Fields are private so callers cannot construct a capability by struct
/// literal. This receipt is not a credential and does not itself execute work.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorAuthorization {
    workflow_id: String,
    workflow_version: String,
    step_id: String,
    connector: ConnectorKind,
    approved_by: String,
    approval_idempotency_key: String,
}

/// Errors returned when deriving a connector authorization receipt.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectorAuthorizationError {
    InvalidWorkflow(OrchestrationError),
    WorkflowBindingMismatch,
    UnknownStep,
    ConnectorNotDeclared,
    ApprovalNotGranted,
    MissingApprovalRecord,
    InvalidApprovalRecord,
    SelfApproval,
}

/// Derive a single-step connector capability from a validated approval state.
///
/// The workflow must remain dry-run-only and execution-disabled. The connector
/// permission must be declared but disabled: approval authorizes this exact
/// step for downstream policy evaluation; it does not flip a global connector
/// switch or authorize other steps.
pub fn authorize_approved_step(
    workflow: &SecurityWorkflow,
    approval: &ApprovalLifecycleState,
) -> Result<ConnectorAuthorization, ConnectorAuthorizationError> {
    validate_security_workflow(workflow).map_err(ConnectorAuthorizationError::InvalidWorkflow)?;

    if approval.request.workflow_id != workflow.id
        || approval.request.workflow_version != workflow.version
    {
        return Err(ConnectorAuthorizationError::WorkflowBindingMismatch);
    }

    let step = workflow
        .steps
        .iter()
        .find(|step| step.id == approval.request.step_id)
        .ok_or(ConnectorAuthorizationError::UnknownStep)?;

    if approval.decision != ApprovalDecision::Approved {
        return Err(ConnectorAuthorizationError::ApprovalNotGranted);
    }

    let record = approval
        .record
        .as_ref()
        .ok_or(ConnectorAuthorizationError::MissingApprovalRecord)?;

    validate_approval_record(workflow, approval, record)?;

    if record.actor_id == approval.request.requested_by {
        return Err(ConnectorAuthorizationError::SelfApproval);
    }

    if !workflow
        .permissions
        .iter()
        .any(|permission| permission.connector == step.connector && !permission.enabled)
    {
        return Err(ConnectorAuthorizationError::ConnectorNotDeclared);
    }

    Ok(ConnectorAuthorization {
        workflow_id: workflow.id.clone(),
        workflow_version: workflow.version.clone(),
        step_id: step.id.clone(),
        connector: step.connector,
        approved_by: record.actor_id.clone(),
        approval_idempotency_key: record.idempotency_key.clone(),
    })
}

fn validate_approval_record(
    workflow: &SecurityWorkflow,
    approval: &ApprovalLifecycleState,
    record: &ApprovalDecisionRecord,
) -> Result<(), ConnectorAuthorizationError> {
    if record.decision != ApprovalDecision::Approved
        || record.workflow_id != workflow.id
        || record.workflow_version != workflow.version
        || record.step_id != approval.request.step_id
        || record.actor_id.trim().is_empty()
        || record.reason.trim().is_empty()
        || record.idempotency_key.trim().is_empty()
        || record.decided_at_unix == 0
    {
        return Err(ConnectorAuthorizationError::InvalidApprovalRecord);
    }
    Ok(())
}

impl ConnectorAuthorization {
    /// Exact workflow identity to which this capability is bound.
    pub fn workflow_id(&self) -> &str {
        &self.workflow_id
    }

    /// Exact workflow version to which this capability is bound.
    pub fn workflow_version(&self) -> &str {
        &self.workflow_version
    }

    /// The only step this capability authorizes.
    pub fn step_id(&self) -> &str {
        &self.step_id
    }

    /// The only connector category this capability authorizes.
    pub fn connector(&self) -> ConnectorKind {
        self.connector
    }

    /// Human actor recorded as approving this step.
    pub fn approved_by(&self) -> &str {
        &self.approved_by
    }

    /// Idempotency key of the approval decision.
    pub fn approval_idempotency_key(&self) -> &str {
        &self.approval_idempotency_key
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
        ConnectorPermission, OrchestrationStep, OrchestrationTrigger, RetryPolicy,
        SECURITY_ORCHESTRATION_VERSION,
    };

    fn workflow() -> SecurityWorkflow {
        SecurityWorkflow {
            id: "workflow-auth-1".into(),
            version: SECURITY_ORCHESTRATION_VERSION.into(),
            trigger: OrchestrationTrigger::FindingCreated,
            permissions: vec![ConnectorPermission {
                connector: ConnectorKind::LocalEvidenceReader,
                enabled: false,
                purpose: "Declared for a single approved step only.".into(),
            }],
            steps: vec![OrchestrationStep {
                id: "step-read-evidence".into(),
                action: PlaybookAction::CollectAdditionalEvidence,
                connector: ConnectorKind::LocalEvidenceReader,
                rationale: "A reviewer requested additional local evidence.".into(),
                requires_human_approval: true,
                retry_policy: RetryPolicy { max_attempts: 1 },
            }],
            dry_run: true,
            execution_enabled: false,
        }
    }

    fn approved_state(workflow: &SecurityWorkflow) -> ApprovalLifecycleState {
        let pending = new_approval_state(
            workflow,
            ApprovalRequest {
                workflow_id: workflow.id.clone(),
                workflow_version: workflow.version.clone(),
                step_id: "step-read-evidence".into(),
                requested_by: "requester-1".into(),
            },
        )
        .unwrap();
        apply_approval_decision(
            &pending,
            ApprovalDecisionRecord {
                workflow_id: workflow.id.clone(),
                workflow_version: workflow.version.clone(),
                step_id: "step-read-evidence".into(),
                actor_id: "reviewer-1".into(),
                decision: ApprovalDecision::Approved,
                decided_at_unix: 1_797_000_000,
                reason: "Reviewed and approved this exact step.".into(),
                idempotency_key: "approval:workflow-auth-1:step-read-evidence:1".into(),
            },
        )
        .unwrap()
    }

    #[test]
    fn derives_capability_only_for_exact_approved_step_and_connector() {
        let workflow = workflow();
        let capability = authorize_approved_step(&workflow, &approved_state(&workflow)).unwrap();
        assert_eq!(capability.workflow_id(), "workflow-auth-1");
        assert_eq!(
            capability.workflow_version(),
            SECURITY_ORCHESTRATION_VERSION
        );
        assert_eq!(capability.step_id(), "step-read-evidence");
        assert_eq!(capability.connector(), ConnectorKind::LocalEvidenceReader);
        assert_eq!(capability.approved_by(), "reviewer-1");
        assert_eq!(
            capability.approval_idempotency_key(),
            "approval:workflow-auth-1:step-read-evidence:1"
        );
        assert!(!workflow.permissions[0].enabled);
        assert!(!workflow.execution_enabled);
    }

    #[test]
    fn rejects_pending_and_rejected_approval_states() {
        let workflow = workflow();
        let pending = new_approval_state(
            &workflow,
            ApprovalRequest {
                workflow_id: workflow.id.clone(),
                workflow_version: workflow.version.clone(),
                step_id: "step-read-evidence".into(),
                requested_by: "requester-1".into(),
            },
        )
        .unwrap();
        assert_eq!(
            authorize_approved_step(&workflow, &pending),
            Err(ConnectorAuthorizationError::ApprovalNotGranted)
        );

        let rejected = apply_approval_decision(
            &pending,
            ApprovalDecisionRecord {
                workflow_id: workflow.id.clone(),
                workflow_version: workflow.version.clone(),
                step_id: "step-read-evidence".into(),
                actor_id: "reviewer-1".into(),
                decision: ApprovalDecision::Rejected,
                decided_at_unix: 1_797_000_000,
                reason: "Not approved.".into(),
                idempotency_key: "approval:workflow-auth-1:step-read-evidence:2".into(),
            },
        )
        .unwrap();
        assert_eq!(
            authorize_approved_step(&workflow, &rejected),
            Err(ConnectorAuthorizationError::ApprovalNotGranted)
        );
    }

    #[test]
    fn rejects_forged_or_mismatched_approval_metadata() {
        let workflow = workflow();
        let mut approval = approved_state(&workflow);
        approval.record.as_mut().unwrap().workflow_version = "2.0.0".into();
        assert_eq!(
            authorize_approved_step(&workflow, &approval),
            Err(ConnectorAuthorizationError::InvalidApprovalRecord)
        );
    }

    #[test]
    fn rejects_workflow_binding_mismatch() {
        let workflow = workflow();
        let mut approval = approved_state(&workflow);
        approval.request.workflow_id = "other-workflow".into();
        assert_eq!(
            authorize_approved_step(&workflow, &approval),
            Err(ConnectorAuthorizationError::WorkflowBindingMismatch)
        );
    }

    #[test]
    fn rejects_missing_or_disabled_execution_contract_changes() {
        let mut workflow = workflow();
        let approval = approved_state(&workflow);
        workflow.execution_enabled = true;
        assert!(matches!(
            authorize_approved_step(&workflow, &approval),
            Err(ConnectorAuthorizationError::InvalidWorkflow(_))
        ));
    }

    #[test]
    fn rejects_missing_approval_record_even_if_state_claims_approved() {
        let workflow = workflow();
        let mut approval = approved_state(&workflow);
        approval.record = None;
        assert_eq!(
            authorize_approved_step(&workflow, &approval),
            Err(ConnectorAuthorizationError::MissingApprovalRecord)
        );
    }
}
