//! Approval-gated, dry-run security orchestration contracts.
//!
//! This module defines versioned workflow metadata and audit records only.
//! It does not execute steps, invoke connectors, perform retries, or mutate
//! external systems. Connector grants and execution remain disabled by design.

use crate::ai_playbook::PlaybookAction;

/// Version of the orchestration workflow contract.
pub const SECURITY_ORCHESTRATION_VERSION: &str = "1.0.0";
/// Hard upper bound on steps in a single workflow.
pub const MAX_ORCHESTRATION_STEPS: usize = 5;
/// Hard upper bound on retry attempts represented by a workflow policy.
pub const MAX_RETRY_ATTEMPTS: u8 = 3;

/// Typed events that may select a workflow for human review.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrchestrationTrigger {
    FindingCreated,
    AiReviewValidated,
    ManualSecurityRequest,
}

/// Narrow connector categories. These are identifiers, not executable clients.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectorKind {
    LocalEvidenceReader,
    AdvisoryLookup,
    TicketDraft,
}

/// Connector permission declarations are always denied in this planning phase.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConnectorPermission {
    pub connector: ConnectorKind,
    pub enabled: bool,
    pub purpose: String,
}

/// Bounded retry metadata. It is descriptive and never schedules a retry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RetryPolicy {
    /// Total attempts including the first attempt; zero is invalid.
    pub max_attempts: u8,
}

/// A proposed orchestration step with a fixed action and explicit approval gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrchestrationStep {
    pub id: String,
    pub action: PlaybookAction,
    pub connector: ConnectorKind,
    pub rationale: String,
    pub requires_human_approval: bool,
    pub retry_policy: RetryPolicy,
}

/// Versioned workflow definition. It is a plan, not a running workflow.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SecurityWorkflow {
    pub id: String,
    pub version: String,
    pub trigger: OrchestrationTrigger,
    pub permissions: Vec<ConnectorPermission>,
    pub steps: Vec<OrchestrationStep>,
    pub dry_run: bool,
    pub execution_enabled: bool,
}

/// Approval state recorded by a future orchestration service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalDecision {
    Pending,
    Approved,
    Rejected,
}

/// Audit event categories supported by this contract. No execution event exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrchestrationAuditKind {
    WorkflowPlanned,
    ApprovalRequested,
    ApprovalGranted,
    ApprovalRejected,
    DryRunCompleted,
}

/// Minimal audit record. It deliberately excludes prompts, credentials and evidence contents.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrchestrationAuditEvent {
    pub workflow_id: String,
    pub step_id: Option<String>,
    pub kind: OrchestrationAuditKind,
    pub actor_id: String,
    pub idempotency_key: String,
}

/// Validation errors for workflow definitions and audit records.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrchestrationError {
    EmptyWorkflowId,
    EmptyVersion,
    TooManySteps,
    MissingConnectorPermission,
    DuplicatePermission,
    ConnectorPermissionMustRemainDisabled,
    DuplicateStepId,
    EmptyStepRationale,
    HumanApprovalRequired,
    InvalidRetryPolicy,
    ExecutionMustRemainDisabled,
    EmptyAuditIdentity,
    EmptyIdempotencyKey,
}

/// Validate a workflow before it is displayed, exported or recorded.
pub fn validate_security_workflow(workflow: &SecurityWorkflow) -> Result<(), OrchestrationError> {
    if workflow.id.trim().is_empty() {
        return Err(OrchestrationError::EmptyWorkflowId);
    }
    if workflow.version.trim().is_empty() {
        return Err(OrchestrationError::EmptyVersion);
    }
    if workflow.steps.len() > MAX_ORCHESTRATION_STEPS {
        return Err(OrchestrationError::TooManySteps);
    }
    if !workflow.dry_run || workflow.execution_enabled {
        return Err(OrchestrationError::ExecutionMustRemainDisabled);
    }

    for (index, permission) in workflow.permissions.iter().enumerate() {
        if workflow.permissions[..index]
            .iter()
            .any(|prior| prior.connector == permission.connector)
        {
            return Err(OrchestrationError::DuplicatePermission);
        }
        if permission.enabled {
            return Err(OrchestrationError::ConnectorPermissionMustRemainDisabled);
        }
    }

    for (index, step) in workflow.steps.iter().enumerate() {
        if step.id.trim().is_empty()
            || workflow.steps[..index]
                .iter()
                .any(|prior| prior.id == step.id)
        {
            return Err(OrchestrationError::DuplicateStepId);
        }
        if step.rationale.trim().is_empty() {
            return Err(OrchestrationError::EmptyStepRationale);
        }
        if !step.requires_human_approval {
            return Err(OrchestrationError::HumanApprovalRequired);
        }
        if step.retry_policy.max_attempts == 0
            || step.retry_policy.max_attempts > MAX_RETRY_ATTEMPTS
        {
            return Err(OrchestrationError::InvalidRetryPolicy);
        }
        if !workflow
            .permissions
            .iter()
            .any(|permission| permission.connector == step.connector)
        {
            return Err(OrchestrationError::MissingConnectorPermission);
        }
    }
    Ok(())
}

/// Validate identity and deduplication fields before persisting an audit record.
pub fn validate_orchestration_audit_event(
    event: &OrchestrationAuditEvent,
) -> Result<(), OrchestrationError> {
    if event.workflow_id.trim().is_empty() || event.actor_id.trim().is_empty() {
        return Err(OrchestrationError::EmptyAuditIdentity);
    }
    if event.idempotency_key.trim().is_empty() {
        return Err(OrchestrationError::EmptyIdempotencyKey);
    }
    if event
        .step_id
        .as_ref()
        .is_some_and(|step_id| step_id.trim().is_empty())
    {
        return Err(OrchestrationError::EmptyAuditIdentity);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn workflow() -> SecurityWorkflow {
        SecurityWorkflow {
            id: "snarg-workflow-review-finding".into(),
            version: SECURITY_ORCHESTRATION_VERSION.into(),
            trigger: OrchestrationTrigger::FindingCreated,
            permissions: vec![ConnectorPermission {
                connector: ConnectorKind::LocalEvidenceReader,
                enabled: false,
                purpose: "Declare a future read-only evidence connector; not granted.".into(),
            }],
            steps: vec![OrchestrationStep {
                id: "step-001".into(),
                action: PlaybookAction::CollectAdditionalEvidence,
                connector: ConnectorKind::LocalEvidenceReader,
                rationale: "A human operator should collect corroborating evidence.".into(),
                requires_human_approval: true,
                retry_policy: RetryPolicy { max_attempts: 1 },
            }],
            dry_run: true,
            execution_enabled: false,
        }
    }

    #[test]
    fn accepts_versioned_dry_run_workflow_with_disabled_connector() {
        let candidate = workflow();
        assert_eq!(candidate.version, SECURITY_ORCHESTRATION_VERSION);
        assert!(validate_security_workflow(&candidate).is_ok());
    }

    #[test]
    fn rejects_enabled_execution_or_connector_permission() {
        let mut candidate = workflow();
        candidate.execution_enabled = true;
        assert_eq!(
            validate_security_workflow(&candidate),
            Err(OrchestrationError::ExecutionMustRemainDisabled)
        );

        let mut candidate = workflow();
        candidate.permissions[0].enabled = true;
        assert_eq!(
            validate_security_workflow(&candidate),
            Err(OrchestrationError::ConnectorPermissionMustRemainDisabled)
        );
    }

    #[test]
    fn requires_human_approval_and_declared_connector() {
        let mut candidate = workflow();
        candidate.steps[0].requires_human_approval = false;
        assert_eq!(
            validate_security_workflow(&candidate),
            Err(OrchestrationError::HumanApprovalRequired)
        );

        let mut candidate = workflow();
        candidate.steps[0].connector = ConnectorKind::AdvisoryLookup;
        assert_eq!(
            validate_security_workflow(&candidate),
            Err(OrchestrationError::MissingConnectorPermission)
        );
    }

    #[test]
    fn bounds_steps_and_retry_attempts() {
        let mut candidate = workflow();
        candidate.steps = (0..=MAX_ORCHESTRATION_STEPS)
            .map(|index| OrchestrationStep {
                id: format!("step-{index}"),
                action: PlaybookAction::RequestManualSecurityReview,
                connector: ConnectorKind::LocalEvidenceReader,
                rationale: "Human review required.".into(),
                requires_human_approval: true,
                retry_policy: RetryPolicy { max_attempts: 1 },
            })
            .collect();
        assert_eq!(
            validate_security_workflow(&candidate),
            Err(OrchestrationError::TooManySteps)
        );

        let mut candidate = workflow();
        candidate.steps[0].retry_policy.max_attempts = MAX_RETRY_ATTEMPTS + 1;
        assert_eq!(
            validate_security_workflow(&candidate),
            Err(OrchestrationError::InvalidRetryPolicy)
        );
    }

    #[test]
    fn rejects_duplicate_steps_and_permissions() {
        let mut candidate = workflow();
        candidate.steps.push(candidate.steps[0].clone());
        assert_eq!(
            validate_security_workflow(&candidate),
            Err(OrchestrationError::DuplicateStepId)
        );

        let mut candidate = workflow();
        candidate.permissions.push(candidate.permissions[0].clone());
        assert_eq!(
            validate_security_workflow(&candidate),
            Err(OrchestrationError::DuplicatePermission)
        );
    }

    #[test]
    fn validates_audit_identity_and_idempotency_key() {
        let mut event = OrchestrationAuditEvent {
            workflow_id: "workflow-1".into(),
            step_id: Some("step-1".into()),
            kind: OrchestrationAuditKind::ApprovalRequested,
            actor_id: "operator-1".into(),
            idempotency_key: "workflow-1:step-1:approval".into(),
        };
        assert!(validate_orchestration_audit_event(&event).is_ok());

        event.idempotency_key.clear();
        assert_eq!(
            validate_orchestration_audit_event(&event),
            Err(OrchestrationError::EmptyIdempotencyKey)
        );
    }
}
