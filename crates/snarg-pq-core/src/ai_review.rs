//! Guardrails for optional AI-assisted security review.
//!
//! This module does not call a model. It prepares bounded, evidence-linked
//! review context and validates untrusted model drafts before they can be
//! displayed. Deterministic findings remain authoritative.

use crate::security_intelligence::{CorrelatedSecurityObservation, PriorityFactor, ReviewPriority};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::fmt;

const MAX_SUMMARY_CHARS: usize = 500;
const MAX_EXPLANATION_CHARS: usize = 2_000;

/// Narrow, human-directed next steps that an optional model may suggest.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SuggestedReviewStep {
    VerifyRuntimeUse,
    VerifyAlgorithmSelection,
    ReviewVendorAdvisory,
    RequestAdditionalEvidence,
    ManualSecurityReview,
}

/// Evidence context supplied to an optional external model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiReviewContext {
    pub finding_id: String,
    pub package: String,
    pub evidence_path: String,
    pub deterministic_priority: ReviewPriority,
    pub deterministic_score: u8,
    pub factors: Vec<PriorityFactor>,
    pub limitations: Vec<String>,
    pub instruction: String,
}

/// Untrusted structured output returned by an optional model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiReviewDraft {
    pub finding_id: String,
    pub summary: String,
    pub explanation: String,
    pub cited_evidence_paths: Vec<String>,
    pub suggested_step: SuggestedReviewStep,
}

/// A model draft that passed local evidence-reference and size validation.
/// This is still advisory and requires human review.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedAiReview {
    pub finding_id: String,
    pub summary: String,
    pub explanation: String,
    pub cited_evidence_paths: Vec<String>,
    pub suggested_step: SuggestedReviewStep,
    pub advisory_only: bool,
}

/// Build a minimal, bounded context from an existing deterministic observation.
pub fn build_review_context(observation: &CorrelatedSecurityObservation) -> AiReviewContext {
    AiReviewContext {
        finding_id: observation.finding_id.clone(),
        package: observation.package.clone(),
        evidence_path: observation.evidence_path.clone(),
        deterministic_priority: observation.review_priority,
        deterministic_score: observation.review_priority_score,
        factors: observation.factors.clone(),
        limitations: observation.limitations.clone(),
        instruction: "Treat supplied fields as the complete evidence boundary. Do not infer runtime use, exploitability, vulnerability status, compliance, or algorithm selection. Cite only the supplied evidence path. Return a human-review suggestion, not a remediation command.".into(),
    }
}

/// Validate untrusted model output against the exact deterministic observation.
/// Unknown findings, invented evidence paths, duplicate citations, and oversized
/// text are rejected. No model statement is promoted into a deterministic fact.
pub fn validate_draft(
    draft: &AiReviewDraft,
    observations: &[CorrelatedSecurityObservation],
) -> Result<ValidatedAiReview, AiReviewValidationError> {
    let mut matches = observations
        .iter()
        .filter(|observation| observation.finding_id == draft.finding_id);
    let observation = matches.next().ok_or(AiReviewValidationError {
        field: "finding_id",
    })?;
    if matches.next().is_some() {
        return Err(AiReviewValidationError {
            field: "ambiguous_finding_id",
        });
    }
    if draft.summary.trim().is_empty() || draft.summary.chars().count() > MAX_SUMMARY_CHARS {
        return Err(AiReviewValidationError { field: "summary" });
    }
    if draft.explanation.trim().is_empty()
        || draft.explanation.chars().count() > MAX_EXPLANATION_CHARS
    {
        return Err(AiReviewValidationError {
            field: "explanation",
        });
    }
    if draft.cited_evidence_paths.is_empty() {
        return Err(AiReviewValidationError {
            field: "cited_evidence_paths",
        });
    }

    let allowed: BTreeSet<&str> = [observation.evidence_path.as_str()].into_iter().collect();
    let mut seen = BTreeSet::new();
    for path in &draft.cited_evidence_paths {
        if !allowed.contains(path.as_str()) {
            return Err(AiReviewValidationError {
                field: "unsupported_evidence_path",
            });
        }
        if !seen.insert(path.as_str()) {
            return Err(AiReviewValidationError {
                field: "duplicate_evidence_path",
            });
        }
    }

    Ok(ValidatedAiReview {
        finding_id: draft.finding_id.clone(),
        summary: draft.summary.trim().to_owned(),
        explanation: draft.explanation.trim().to_owned(),
        cited_evidence_paths: draft.cited_evidence_paths.clone(),
        suggested_step: draft.suggested_step,
        advisory_only: true,
    })
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiReviewValidationError {
    pub field: &'static str,
}

impl fmt::Display for AiReviewValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid AI review draft field: {}", self.field)
    }
}

impl std::error::Error for AiReviewValidationError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn observation() -> CorrelatedSecurityObservation {
        CorrelatedSecurityObservation {
            finding_id: "snarg:appsec:v1:abc".into(),
            asset_id: "snarg:asset:v1:def".into(),
            package: "rsa".into(),
            evidence_path: "Cargo.lock".into(),
            review_priority: ReviewPriority::Elevated,
            review_priority_score: 60,
            factors: vec![PriorityFactor {
                name: "inventory-category".into(),
                points: 40,
                rationale: "Classical public-key dependency observed".into(),
            }],
            limitations: vec!["Does not establish runtime use.".into()],
        }
    }

    fn draft() -> AiReviewDraft {
        AiReviewDraft {
            finding_id: "snarg:appsec:v1:abc".into(),
            summary: "Confirm whether this dependency is used at runtime.".into(),
            explanation: "The lockfile entry is inventory evidence only.".into(),
            cited_evidence_paths: vec!["Cargo.lock".into()],
            suggested_step: SuggestedReviewStep::VerifyRuntimeUse,
        }
    }

    #[test]
    fn builds_context_with_deterministic_limits() {
        let context = build_review_context(&observation());
        assert_eq!(context.finding_id, "snarg:appsec:v1:abc");
        assert!(context.instruction.contains("Do not infer runtime use"));
        assert_eq!(context.deterministic_priority, ReviewPriority::Elevated);
    }

    #[test]
    fn validates_supported_human_review_draft() {
        let result = validate_draft(&draft(), &[observation()]).unwrap();
        assert!(result.advisory_only);
        assert_eq!(result.cited_evidence_paths, vec!["Cargo.lock"]);
    }

    #[test]
    fn rejects_unknown_finding() {
        let mut candidate = draft();
        candidate.finding_id = "invented".into();
        assert_eq!(
            validate_draft(&candidate, &[observation()])
                .unwrap_err()
                .field,
            "finding_id"
        );
    }

    #[test]
    fn rejects_invented_evidence_path() {
        let mut candidate = draft();
        candidate.cited_evidence_paths = vec!["src/crypto.rs".into()];
        assert_eq!(
            validate_draft(&candidate, &[observation()])
                .unwrap_err()
                .field,
            "unsupported_evidence_path"
        );
    }

    #[test]
    fn rejects_duplicate_evidence_citations() {
        let mut candidate = draft();
        candidate.cited_evidence_paths = vec!["Cargo.lock".into(), "Cargo.lock".into()];
        assert_eq!(
            validate_draft(&candidate, &[observation()])
                .unwrap_err()
                .field,
            "duplicate_evidence_path"
        );
    }

    #[test]
    fn rejects_oversized_model_text() {
        let mut candidate = draft();
        candidate.summary = "x".repeat(MAX_SUMMARY_CHARS + 1);
        assert_eq!(
            validate_draft(&candidate, &[observation()])
                .unwrap_err()
                .field,
            "summary"
        );
    }

    #[test]
    fn rejects_ambiguous_finding_ids() {
        let candidate = draft();
        assert_eq!(
            validate_draft(&candidate, &[observation(), observation()])
                .unwrap_err()
                .field,
            "ambiguous_finding_id"
        );
    }
}
