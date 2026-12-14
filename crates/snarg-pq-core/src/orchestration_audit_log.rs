//! Bounded append-only orchestration audit history.
//!
//! This is an in-memory reference implementation. It validates ordering,
//! workflow binding, and idempotency but does not provide durable storage,
//! tamper evidence, distributed concurrency control, or external execution.

use crate::security_orchestration::{
    OrchestrationAuditEvent, OrchestrationAuditKind, OrchestrationError, SecurityWorkflow,
    validate_orchestration_audit_event, validate_security_workflow,
};

/// Maximum number of audit events retained by one in-memory log.
pub const MAX_ORCHESTRATION_AUDIT_EVENTS: usize = 256;

/// One event in the ordered audit history.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SequencedOrchestrationAuditEvent {
    pub sequence: u64,
    /// Unix timestamp in seconds supplied by the trusted caller.
    pub recorded_at_unix: u64,
    pub event: OrchestrationAuditEvent,
}

/// An append-only, bounded history for one exact workflow version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OrchestrationAuditLog {
    workflow_id: String,
    workflow_version: String,
    events: Vec<SequencedOrchestrationAuditEvent>,
}

/// Errors raised while appending an audit event.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OrchestrationAuditLogError {
    InvalidWorkflow(OrchestrationError),
    InvalidEvent(OrchestrationError),
    WorkflowBindingMismatch,
    UnknownStep,
    StepRequiredForEvent,
    StepForbiddenForEvent,
    InvalidTimestamp,
    NonMonotonicTimestamp,
    DuplicateIdempotencyKey,
    SequenceOverflow,
    CapacityExceeded,
}

impl OrchestrationAuditLog {
    /// Create an empty log bound to a validated workflow ID and version.
    pub fn new(workflow: &SecurityWorkflow) -> Result<Self, OrchestrationAuditLogError> {
        validate_security_workflow(workflow)
            .map_err(OrchestrationAuditLogError::InvalidWorkflow)?;
        Ok(Self {
            workflow_id: workflow.id.clone(),
            workflow_version: workflow.version.clone(),
            events: Vec::new(),
        })
    }

    /// Return the ordered events. Callers receive an immutable slice.
    pub fn events(&self) -> &[SequencedOrchestrationAuditEvent] {
        &self.events
    }

    /// Append one validated event. Existing entries cannot be edited through this API.
    pub fn append(
        &mut self,
        workflow: &SecurityWorkflow,
        event: OrchestrationAuditEvent,
        recorded_at_unix: u64,
    ) -> Result<&SequencedOrchestrationAuditEvent, OrchestrationAuditLogError> {
        validate_security_workflow(workflow)
            .map_err(OrchestrationAuditLogError::InvalidWorkflow)?;
        validate_orchestration_audit_event(&event)
            .map_err(OrchestrationAuditLogError::InvalidEvent)?;

        if workflow.id != self.workflow_id
            || workflow.version != self.workflow_version
            || event.workflow_id != self.workflow_id
        {
            return Err(OrchestrationAuditLogError::WorkflowBindingMismatch);
        }

        match event.kind {
            OrchestrationAuditKind::WorkflowPlanned => {
                if event.step_id.is_some() {
                    return Err(OrchestrationAuditLogError::StepForbiddenForEvent);
                }
            }
            OrchestrationAuditKind::ApprovalRequested
            | OrchestrationAuditKind::ApprovalGranted
            | OrchestrationAuditKind::ApprovalRejected => {
                let step_id = event
                    .step_id
                    .as_ref()
                    .ok_or(OrchestrationAuditLogError::StepRequiredForEvent)?;
                if !workflow.steps.iter().any(|step| step.id == *step_id) {
                    return Err(OrchestrationAuditLogError::UnknownStep);
                }
            }
            OrchestrationAuditKind::DryRunCompleted => {
                if event.step_id.is_some() {
                    return Err(OrchestrationAuditLogError::StepForbiddenForEvent);
                }
            }
        }

        if recorded_at_unix == 0 {
            return Err(OrchestrationAuditLogError::InvalidTimestamp);
        }
        if self.events.len() >= MAX_ORCHESTRATION_AUDIT_EVENTS {
            return Err(OrchestrationAuditLogError::CapacityExceeded);
        }
        if self
            .events
            .iter()
            .any(|prior| prior.event.idempotency_key == event.idempotency_key)
        {
            return Err(OrchestrationAuditLogError::DuplicateIdempotencyKey);
        }
        if self
            .events
            .last()
            .is_some_and(|prior| recorded_at_unix <= prior.recorded_at_unix)
        {
            return Err(OrchestrationAuditLogError::NonMonotonicTimestamp);
        }

        let sequence = u64::try_from(self.events.len())
            .ok()
            .and_then(|count| count.checked_add(1))
            .ok_or(OrchestrationAuditLogError::SequenceOverflow)?;
        self.events.push(SequencedOrchestrationAuditEvent {
            sequence,
            recorded_at_unix,
            event,
        });
        Ok(self.events.last().expect("event was just appended"))
    }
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
            id: "workflow-audit-1".into(),
            version: SECURITY_ORCHESTRATION_VERSION.into(),
            trigger: OrchestrationTrigger::FindingCreated,
            permissions: vec![ConnectorPermission {
                connector: ConnectorKind::LocalEvidenceReader,
                enabled: false,
                purpose: "Declared for planning only.".into(),
            }],
            steps: vec![OrchestrationStep {
                id: "step-1".into(),
                action: PlaybookAction::CollectAdditionalEvidence,
                connector: ConnectorKind::LocalEvidenceReader,
                rationale: "Human review of additional evidence.".into(),
                requires_human_approval: true,
                retry_policy: RetryPolicy { max_attempts: 1 },
            }],
            dry_run: true,
            execution_enabled: false,
        }
    }

    fn event(kind: OrchestrationAuditKind, key: &str) -> OrchestrationAuditEvent {
        let step_id = match kind {
            OrchestrationAuditKind::ApprovalRequested
            | OrchestrationAuditKind::ApprovalGranted
            | OrchestrationAuditKind::ApprovalRejected => Some("step-1".into()),
            OrchestrationAuditKind::WorkflowPlanned | OrchestrationAuditKind::DryRunCompleted => {
                None
            },
        };
        OrchestrationAuditEvent {
            workflow_id: "workflow-audit-1".into(),
            step_id,
            kind,
            actor_id: "operator-1".into(),
            idempotency_key: key.into(),
        }
    }

    #[test]
    fn appends_in_sequence_and_rejects_duplicate_idempotency_keys() {
        let workflow = workflow();
        let mut log = OrchestrationAuditLog::new(&workflow).unwrap();
        assert_eq!(
            log.append(
                &workflow,
                event(OrchestrationAuditKind::WorkflowPlanned, "plan-1"),
                100,
            )
            .unwrap()
            .sequence,
            1
        );
        assert_eq!(
            log.append(
                &workflow,
                event(OrchestrationAuditKind::ApprovalRequested, "request-1"),
                101,
            )
            .unwrap()
            .sequence,
            2
        );
        assert_eq!(
            log.append(
                &workflow,
                event(OrchestrationAuditKind::ApprovalGranted, "request-1"),
                102,
            ),
            Err(OrchestrationAuditLogError::DuplicateIdempotencyKey)
        );
        assert_eq!(log.events().len(), 2);
    }

    #[test]
    fn rejects_workflow_mismatch_unknown_step_and_invalid_event_shape() {
        let workflow = workflow();
        let mut log = OrchestrationAuditLog::new(&workflow).unwrap();

        let mut mismatch = event(OrchestrationAuditKind::WorkflowPlanned, "plan-1");
        mismatch.workflow_id = "another-workflow".into();
        assert_eq!(
            log.append(&workflow, mismatch, 100),
            Err(OrchestrationAuditLogError::WorkflowBindingMismatch)
        );

        let mut unknown = event(OrchestrationAuditKind::ApprovalRequested, "request-1");
        unknown.step_id = Some("missing".into());
        assert_eq!(
            log.append(&workflow, unknown, 100),
            Err(OrchestrationAuditLogError::UnknownStep)
        );

        let mut wrong_shape = event(OrchestrationAuditKind::WorkflowPlanned, "plan-2");
        wrong_shape.step_id = Some("step-1".into());
        assert_eq!(
            log.append(&workflow, wrong_shape, 100),
            Err(OrchestrationAuditLogError::StepForbiddenForEvent)
        );
    }

    #[test]
    fn enforces_strictly_increasing_timestamps_and_nonzero_time() {
        let workflow = workflow();
        let mut log = OrchestrationAuditLog::new(&workflow).unwrap();
        log.append(
            &workflow,
            event(OrchestrationAuditKind::WorkflowPlanned, "plan-1"),
            100,
        )
        .unwrap();

        assert_eq!(
            log.append(
                &workflow,
                event(OrchestrationAuditKind::DryRunCompleted, "dry-1"),
                100,
            ),
            Err(OrchestrationAuditLogError::NonMonotonicTimestamp)
        );
        assert_eq!(
            log.append(
                &workflow,
                event(OrchestrationAuditKind::DryRunCompleted, "dry-2"),
                0,
            ),
            Err(OrchestrationAuditLogError::InvalidTimestamp)
        );
    }

    #[test]
    fn rejects_events_after_capacity_is_reached() {
        let workflow = workflow();
        let mut log = OrchestrationAuditLog::new(&workflow).unwrap();
        for index in 0..MAX_ORCHESTRATION_AUDIT_EVENTS {
            log.append(
                &workflow,
                event(
                    OrchestrationAuditKind::WorkflowPlanned,
                    &format!("event-{index}"),
                ),
                index as u64 + 1,
            )
            .unwrap();
        }
        assert_eq!(
            log.append(
                &workflow,
                event(OrchestrationAuditKind::DryRunCompleted, "overflow"),
                MAX_ORCHESTRATION_AUDIT_EVENTS as u64 + 1,
            ),
            Err(OrchestrationAuditLogError::CapacityExceeded)
        );
        assert_eq!(log.events().len(), MAX_ORCHESTRATION_AUDIT_EVENTS);
    }
}
