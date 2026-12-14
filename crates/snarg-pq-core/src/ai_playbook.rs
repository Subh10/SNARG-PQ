//! Versioned, dry-run-only AI security playbooks.
//!
//! This module converts validated advisory review output into a bounded,
//! human-readable plan. It does not execute tools, modify repositories, open
//! tickets, change policy, or perform remediation. Every step is a proposal
//! for a human operator.

use crate::ai_review::{SuggestedReviewStep, ValidatedAiReview};

/// Version of the dry-run playbook contract.
pub const AI_SECURITY_PLAYBOOK_VERSION: &str = "1.0.0";
/// Hard upper bound on proposed steps in one playbook.
pub const MAX_PLAYBOOK_STEPS: usize = 5;

/// Narrow, non-executing actions that can appear in a playbook plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaybookAction {
    InspectRuntimeDependencyUse,
    VerifySelectedCryptographicAlgorithm,
    ReviewUpstreamVendorAdvisory,
    CollectAdditionalEvidence,
    RequestManualSecurityReview,
}

/// A single proposed operator task. It contains no executable command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlaybookStep {
    pub id: String,
    pub action: PlaybookAction,
    pub rationale: String,
    pub requires_human_approval: bool,
}

/// A proposed plan, explicitly marked as dry-run only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DryRunSecurityPlaybook {
    pub version: String,
    pub source_finding_id: String,
    pub source_evidence_paths: Vec<String>,
    pub steps: Vec<PlaybookStep>,
    pub dry_run: bool,
    pub execution_permitted: bool,
}

/// Errors when creating or validating a playbook plan.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PlaybookError {
    EmptyFindingId,
    MissingEvidence,
    TooManySteps,
    DuplicateStepId,
    EmptyStepRationale,
    ExecutionMustRemainDisabled,
}

/// Build a deterministic dry-run plan from a locally validated advisory review.
///
/// The mapping is deliberately narrow: model text is not converted into shell
/// commands, API calls, ticket mutations, or arbitrary tool invocations.
pub fn build_dry_run_playbook(
    review: &ValidatedAiReview,
) -> Result<DryRunSecurityPlaybook, PlaybookError> {
    if review.finding_id.trim().is_empty() {
        return Err(PlaybookError::EmptyFindingId);
    }
    if review.cited_evidence_paths.is_empty() {
        return Err(PlaybookError::MissingEvidence);
    }

    let (action, rationale) = match review.suggested_step {
        SuggestedReviewStep::VerifyRuntimeUse => (
            PlaybookAction::InspectRuntimeDependencyUse,
            "Human operator should determine whether inventory evidence corresponds to runtime use.",
        ),
        SuggestedReviewStep::VerifyAlgorithmSelection => (
            PlaybookAction::VerifySelectedCryptographicAlgorithm,
            "Human operator should inspect implementation and configuration evidence for algorithm selection.",
        ),
        SuggestedReviewStep::ReviewVendorAdvisory => (
            PlaybookAction::ReviewUpstreamVendorAdvisory,
            "Human operator should verify relevant upstream advisories and their applicability.",
        ),
        SuggestedReviewStep::RequestAdditionalEvidence => (
            PlaybookAction::CollectAdditionalEvidence,
            "Human operator should collect corroborating evidence before changing the assessment.",
        ),
        SuggestedReviewStep::ManualSecurityReview => (
            PlaybookAction::RequestManualSecurityReview,
            "Route the observation for a human security review; no automated remediation is proposed.",
        ),
    };

    let playbook = DryRunSecurityPlaybook {
        version: AI_SECURITY_PLAYBOOK_VERSION.into(),
        source_finding_id: review.finding_id.clone(),
        source_evidence_paths: review.cited_evidence_paths.clone(),
        steps: vec![PlaybookStep {
            id: "review-step-001".into(),
            action,
            rationale: rationale.into(),
            requires_human_approval: true,
        }],
        dry_run: true,
        execution_permitted: false,
    };
    validate_dry_run_playbook(&playbook)?;
    Ok(playbook)
}

/// Validate the safety invariants of a proposed playbook before display/export.
pub fn validate_dry_run_playbook(
    playbook: &DryRunSecurityPlaybook,
) -> Result<(), PlaybookError> {
    if playbook.source_finding_id.trim().is_empty() {
        return Err(PlaybookError::EmptyFindingId);
    }
    if playbook.source_evidence_paths.is_empty() {
        return Err(PlaybookError::MissingEvidence);
    }
    if playbook.steps.len() > MAX_PLAYBOOK_STEPS {
        return Err(PlaybookError::TooManySteps);
    }
    if !playbook.dry_run || playbook.execution_permitted {
        return Err(PlaybookError::ExecutionMustRemainDisabled);
    }

    for (index, step) in playbook.steps.iter().enumerate() {
        if step.id.trim().is_empty()
            || playbook.steps[..index]
                .iter()
                .any(|prior| prior.id == step.id)
        {
            return Err(PlaybookError::DuplicateStepId);
        }
        if step.rationale.trim().is_empty() {
            return Err(PlaybookError::EmptyStepRationale);
        }
        if !step.requires_human_approval {
            return Err(PlaybookError::ExecutionMustRemainDisabled);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn validated_review(step: SuggestedReviewStep) -> ValidatedAiReview {
        ValidatedAiReview {
            finding_id: "snarg:appsec:v1:fixture".into(),
            summary: "Review dependency evidence.".into(),
            explanation: "The dependency inventory requires human verification.".into(),
            cited_evidence_paths: vec!["Cargo.lock".into()],
            suggested_step: step,
            advisory_only: true,
        }
    }

    #[test]
    fn builds_versioned_human_approved_dry_run_plan() {
        let plan = build_dry_run_playbook(&validated_review(SuggestedReviewStep::VerifyRuntimeUse))
            .unwrap();

        assert_eq!(plan.version, AI_SECURITY_PLAYBOOK_VERSION);
        assert_eq!(plan.source_finding_id, "snarg:appsec:v1:fixture");
        assert_eq!(plan.source_evidence_paths, vec!["Cargo.lock"]);
        assert_eq!(plan.steps.len(), 1);
        assert_eq!(
            plan.steps[0].action,
            PlaybookAction::InspectRuntimeDependencyUse
        );
        assert!(plan.steps[0].requires_human_approval);
        assert!(plan.dry_run);
        assert!(!plan.execution_permitted);
    }

    #[test]
    fn maps_each_allowed_review_suggestion_to_a_fixed_action() {
        let suggestions = [
            SuggestedReviewStep::VerifyRuntimeUse,
            SuggestedReviewStep::VerifyAlgorithmSelection,
            SuggestedReviewStep::ReviewVendorAdvisory,
            SuggestedReviewStep::RequestAdditionalEvidence,
            SuggestedReviewStep::ManualSecurityReview,
        ];
        for suggestion in suggestions {
            let plan = build_dry_run_playbook(&validated_review(suggestion)).unwrap();
            assert_eq!(plan.steps.len(), 1);
            assert!(validate_dry_run_playbook(&plan).is_ok());
        }
    }

    #[test]
    fn rejects_empty_finding_or_missing_evidence() {
        let mut review = validated_review(SuggestedReviewStep::ManualSecurityReview);
        review.finding_id.clear();
        assert_eq!(
            build_dry_run_playbook(&review),
            Err(PlaybookError::EmptyFindingId)
        );

        let mut review = validated_review(SuggestedReviewStep::ManualSecurityReview);
        review.cited_evidence_paths.clear();
        assert_eq!(
            build_dry_run_playbook(&review),
            Err(PlaybookError::MissingEvidence)
        );
    }

    #[test]
    fn rejects_any_attempt_to_enable_execution() {
        let mut plan =
            build_dry_run_playbook(&validated_review(SuggestedReviewStep::ManualSecurityReview))
                .unwrap();
        plan.execution_permitted = true;
        assert_eq!(
            validate_dry_run_playbook(&plan),
            Err(PlaybookError::ExecutionMustRemainDisabled)
        );
    }

    #[test]
    fn rejects_steps_without_human_approval() {
        let mut plan =
            build_dry_run_playbook(&validated_review(SuggestedReviewStep::ManualSecurityReview))
                .unwrap();
        plan.steps[0].requires_human_approval = false;
        assert_eq!(
            validate_dry_run_playbook(&plan),
            Err(PlaybookError::ExecutionMustRemainDisabled)
        );
    }

    #[test]
    fn rejects_duplicate_step_ids_and_excessive_steps() {
        let mut plan =
            build_dry_run_playbook(&validated_review(SuggestedReviewStep::ManualSecurityReview))
                .unwrap();
        let mut duplicate = plan.steps[0].clone();
        duplicate.id = plan.steps[0].id.clone();
        plan.steps.push(duplicate);
        assert_eq!(
            validate_dry_run_playbook(&plan),
            Err(PlaybookError::DuplicateStepId)
        );

        plan.steps = (0..=MAX_PLAYBOOK_STEPS)
            .map(|index| PlaybookStep {
                id: format!("step-{index}"),
                action: PlaybookAction::RequestManualSecurityReview,
                rationale: "Human review required.".into(),
                requires_human_approval: true,
            })
            .collect();
        assert_eq!(
            validate_dry_run_playbook(&plan),
            Err(PlaybookError::TooManySteps)
        );
    }

    #[test]
    fn rejects_empty_step_rationale() {
        let mut plan =
            build_dry_run_playbook(&validated_review(SuggestedReviewStep::ManualSecurityReview))
                .unwrap();
        plan.steps[0].rationale.clear();
        assert_eq!(
            validate_dry_run_playbook(&plan),
            Err(PlaybookError::EmptyStepRationale)
        );
    }
}
