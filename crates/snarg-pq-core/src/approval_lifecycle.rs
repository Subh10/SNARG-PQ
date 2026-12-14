//! Human approval lifecycle for dry-run security orchestration.
//!
//! This module records validated approval decisions in memory only. It does
//! not persist events, grant connector permissions, or enable workflow execution.

use crate::security_orchestration::{
    validate_security_workflow, ApprovalDecision, OrchestrationError, SecurityWorkflow,
};

/// A pending approval is bound to one immutable workflow version and step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalRequest {
    pub workflow_id: String,
    pub workflow_version: String,
    pub step_id: String,
    pub requested_by: String,
}

/// A human decision with an auditable actor, timestamp, reason, and deduplication key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalDecisionRecord {
    pub workflow_id: String,
    pub workflow_version: String,
    pub step_id: String,
    pub actor_id: String,
    pub decision: ApprovalDecision,
    /// Unix timestamp in seconds supplied by the trusted caller.
    pub decided_at_unix: u64,
    pub reason: String,
    pub idempotency_key: String,
}

/// Current in-memory state for one approval request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovalLifecycleState {
    pub request: ApprovalRequest,
    pub decision: ApprovalDecision,
    pub record: Option<ApprovalDecisionRecord>,
}

/// Errors returned while validating or applying an approval decision.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalLifecycleError {
    InvalidWorkflow(OrchestrationError),
    EmptyRequestIdentity,
    WorkflowBindingMismatch,
    UnknownStep,
    EmptyDecisionIdentity,
    DecisionMustBeTerminal,
    EmptyDecisionReason,
    InvalidDecisionTimestamp,
    RequesterCannotApproveOwnRequest,
    AlreadyDecided,
    DuplicateIdempotencyKey,
}

/// Create an initially pending state after validating the referenced workflow and step.
pub fn new_approval_state(
    workflow: &SecurityWorkflow,
    request: ApprovalRequest,
) -> Result<ApprovalLifecycleState, ApprovalLifecycleError> {
    validate_security_workflow(workflow)
        .map_err(ApprovalLifecycleError::InvalidWorkflow)?;
    if request.workflow_id.trim().is_empty()
        || request.workflow_version.trim().is_empty()
        || request.step_id.trim().is_empty()
        || request.requested_by.trim().is_empty()
    {
        return Err(ApprovalLifecycleError::EmptyRequestIdentity);
    }
    if request.workflow_id != workflow.id || request.workflow_version != workflow.version {
        return Err(ApprovalLifecycleError::WorkflowBindingMismatch);
    }
    if !workflow.steps.iter().any(|step| step.id == request.step_id) {
        return Err(ApprovalLifecycleError::UnknownStep);
    }
    Ok(ApprovalLifecycleState {
        request,
        decision: ApprovalDecision::Pending,
        record: None,
    })
}

/// Apply exactly one terminal human decision to a pending approval state.
pub fn apply_approval_decision(
    state: &ApprovalLifecycleState,
    record: ApprovalDecisionRecord,
) -> Result<ApprovalLifecycleState, ApprovalLifecycleError> {
    if state.decision != ApprovalDecision::Pending || state.record.is_some() {
        return Err(ApprovalLifecycleError::AlreadyDecided);
    }
    if record.decision == ApprovalDecision::Pending {
        return Err(ApprovalLifecycleError::DecisionMustBeTerminal);
    }
    if record.workflow_id != state.request.workflow_id
        || record.workflow_version != state.request.workflow_version
        || record.step_id != state.request.step_id
    {
        return Err(ApprovalLifecycleError::WorkflowBindingMismatch);
    }
    if record.actor_id.trim().is_empty() || record.idempotency_key.trim().is_empty() {
        return Err(ApprovalLifecycleError::EmptyDecisionIdentity);
    }
    if record.reason.trim().is_empty() {
        return Err(ApprovalLifecycleError::EmptyDecisionReason);
    }
    if record.decided_at_unix == 0 {
        return Err(ApprovalLifecycleError::InvalidDecisionTimestamp);
    }
    if record.actor_id == state.request.requested_by {
        return Err(ApprovalLifecycleError::RequesterCannotApproveOwnRequest);
    }
    if state
        .record
        .as_ref()
        .is_some_and(|existing| existing.idempotency_key == record.idempotency_key)
    {
        return Err(ApprovalLifecycleError::DuplicateIdempotencyKey);
    }
    Ok(ApprovalLifecycleState {
        request: state.request.clone(),
        decision: record.decision,
        record: Some(record),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ai_playbook::PlaybookAction;
    use crate::security_orchestration::{
        ConnectorKind, ConnectorPermission, OrchestrationStep, OrchestrationTrigger, RetryPolicy,
        SECURITY_ORCHESTRATION_VERSION,
    };

    fn workflow() -> SecurityWorkflow {
        SecurityWorkflow {
            id: "workflow-1".into(),
            version: SECURITY_ORCHESTRATION_VERSION.into(),
            trigger: OrchestrationTrigger::FindingCreated,
            permissions: vec![ConnectorPermission {
                connector: ConnectorKind::LocalEvidenceReader,
                enabled: false,
                purpose: "Declared but not granted.".into(),
            }],
            steps: vec![OrchestrationStep {
                id: "step-1".into(),
                action: PlaybookAction::CollectAdditionalEvidence,
                connector: ConnectorKind::LocalEvidenceReader,
                rationale: "Collect evidence for human review.".into(),
                requires_human_approval: true,
                retry_policy: RetryPolicy { max_attempts: 1 },
            }],
            dry_run: true,
            execution_enabled: false,
        }
    }

    fn pending() -> ApprovalLifecycleState {
        new_approval_state(
            &workflow(),
            ApprovalRequest {
                workflow_id: "workflow-1".into(),
                workflow_version: SECURITY_ORCHESTRATION_VERSION.into(),
                step_id: "step-1".into(),
                requested_by: "requester-1".into(),
            },
        )
        .unwrap()
    }

    fn record(decision: ApprovalDecision) -> ApprovalDecisionRecord {
        ApprovalDecisionRecord {
            workflow_id: "workflow-1".into(),
            workflow_version: SECURITY_ORCHESTRATION_VERSION.into(),
            step_id: "step-1".into(),
            actor_id: "reviewer-1".into(),
            decision,
            decided_at_unix: 1_797_000_000,
            reason: "Reviewed the linked evidence.".into(),
            idempotency_key: "approval:workflow-1:step-1:1".into(),
        }
    }

    #[test]
    fn accepts_approved_and_rejected_terminal_decisions() {
        let approved = apply_approval_decision(&pending(), record(ApprovalDecision::Approved))
            .unwrap();
        assert_eq!(approved.decision, ApprovalDecision::Approved);
        assert!(approved.record.is_some());

        let rejected = apply_approval_decision(&pending(), record(ApprovalDecision::Rejected))
            .unwrap();
        assert_eq!(rejected.decision, ApprovalDecision::Rejected);
    }

    #[test]
    fn rejects_decisions_bound_to_another_workflow_version_or_step() {
        let mut wrong_binding = record(ApprovalDecision::Approved);
        wrong_binding.workflow_version = "2.0.0".into();
        assert_eq!(
            apply_approval_decision(&pending(), wrong_binding),
            Err(ApprovalLifecycleError::WorkflowBindingMismatch)
        );

        let mut wrong_step = record(ApprovalDecision::Approved);
        wrong_step.step_id = "step-other".into();
        assert_eq!(
            apply_approval_decision(&pending(), wrong_step),
            Err(ApprovalLifecycleError::WorkflowBindingMismatch)
        );
    }

    #[test]
    fn rejects_pending_decision_empty_reason_and_missing_timestamp() {
        assert_eq!(
            apply_approval_decision(&pending(), record(ApprovalDecision::Pending)),
            Err(ApprovalLifecycleError::DecisionMustBeTerminal)
        );

        let mut empty_reason = record(ApprovalDecision::Approved);
        empty_reason.reason.clear();
        assert_eq!(
            apply_approval_decision(&pending(), empty_reason),
            Err(ApprovalLifecycleError::EmptyDecisionReason)
        );

        let mut no_timestamp = record(ApprovalDecision::Approved);
        no_timestamp.decided_at_unix = 0;
        assert_eq!(
            apply_approval_decision(&pending(), no_timestamp),
            Err(ApprovalLifecycleError::InvalidDecisionTimestamp)
        );
    }

    #[test]
    fn prevents_self_approval_and_conflicting_second_decision() {
        let mut self_approval = record(ApprovalDecision::Approved);
        self_approval.actor_id = "requester-1".into();
        assert_eq!(
            apply_approval_decision(&pending(), self_approval),
            Err(ApprovalLifecycleError::RequesterCannotApproveOwnRequest)
        );

        let first = apply_approval_decision(&pending(), record(ApprovalDecision::Approved))
            .unwrap();
        assert_eq!(
            apply_approval_decision(&first, record(ApprovalDecision::Rejected)),
            Err(ApprovalLifecycleError::AlreadyDecided)
        );
    }

    #[test]
    fn binds_requests_to_existing_workflow_steps() {
        let mut request = pending().request;
        request.step_id = "missing-step".into();
        assert_eq!(
            new_approval_state(&workflow(), request),
            Err(ApprovalLifecycleError::UnknownStep)
        );
    }
}
