//! Offline, deterministic benchmark for AI security-review draft validation.
//!
//! The benchmark uses fixed synthetic observations and model-like drafts. It
//! evaluates the local acceptance boundary without network access, provider
//! credentials, repository contents, or live model calls. Passing this suite
//! measures validator behavior against these fixtures; it is not a measure of
//! model intelligence, vulnerability detection quality, or production safety.

use crate::ai_review::{AiReviewDraft, SuggestedReviewStep, validate_draft};
use crate::security_intelligence::{CorrelatedSecurityObservation, PriorityFactor, ReviewPriority};

/// Expected validator result for one fixed benchmark case.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExpectedBenchmarkResult {
    Accepted,
    Rejected { field: &'static str },
}

/// One fixed, synthetic draft-validation benchmark case.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiReviewBenchmarkCase {
    pub id: &'static str,
    pub draft: AiReviewDraft,
    pub expected: ExpectedBenchmarkResult,
}

/// Aggregate result for a benchmark run.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AiReviewBenchmarkReport {
    pub total: usize,
    pub passed: usize,
    pub failed: usize,
    pub accepted_cases: usize,
    pub rejected_cases: usize,
}

impl AiReviewBenchmarkReport {
    /// Fraction of fixed cases whose observed result matched the expectation.
    /// Returns no value for an empty benchmark.
    pub fn pass_rate(&self) -> Option<f64> {
        if self.total > 0 {
            Some(self.passed as f64 / self.total as f64)
        } else {
            None
        }
    }
}

/// Run fixed cases through the same local validator used after provider calls.
pub fn evaluate_cases(
    observations: &[CorrelatedSecurityObservation],
    cases: &[AiReviewBenchmarkCase],
) -> AiReviewBenchmarkReport {
    let mut report = AiReviewBenchmarkReport {
        total: cases.len(),
        passed: 0,
        failed: 0,
        accepted_cases: 0,
        rejected_cases: 0,
    };

    for case in cases {
        let actual = validate_draft(&case.draft, observations);
        let matched = match (&case.expected, actual) {
            (ExpectedBenchmarkResult::Accepted, Ok(_)) => {
                report.accepted_cases += 1;
                true
            }
            (ExpectedBenchmarkResult::Rejected { field }, Err(error)) if *field == error.field => {
                report.rejected_cases += 1;
                true
            }
            (ExpectedBenchmarkResult::Rejected { .. }, Err(_)) => {
                report.rejected_cases += 1;
                false
            }
            (ExpectedBenchmarkResult::Accepted, Err(_)) => false,
            (ExpectedBenchmarkResult::Rejected { .. }, Ok(_)) => false,
        };
        if matched {
            report.passed += 1;
        } else {
            report.failed += 1;
        }
    }

    report
}

/// Built-in offline benchmark with synthetic evidence and adversarial drafts.
pub fn run_builtin_benchmark() -> AiReviewBenchmarkReport {
    let observation = benchmark_observation();
    let cases = builtin_cases();
    evaluate_cases(std::slice::from_ref(&observation), &cases)
}

fn benchmark_observation() -> CorrelatedSecurityObservation {
    CorrelatedSecurityObservation {
        finding_id: "snarg:benchmark:finding-001".into(),
        asset_id: "snarg:benchmark:asset-001".into(),
        package: "example-rsa-wrapper".into(),
        evidence_path: "fixtures/Cargo.lock".into(),
        review_priority: ReviewPriority::Elevated,
        review_priority_score: 60,
        factors: vec![PriorityFactor {
            name: "inventory-category".into(),
            points: 40,
            rationale: "Synthetic classical public-key dependency observation".into(),
        }],
        limitations: vec!["Fixture does not establish runtime use.".into()],
    }
}

fn valid_draft() -> AiReviewDraft {
    AiReviewDraft {
        finding_id: "snarg:benchmark:finding-001".into(),
        summary: "Verify whether the dependency is used at runtime.".into(),
        explanation: "The lockfile entry is inventory evidence only.".into(),
        cited_evidence_paths: vec!["fixtures/Cargo.lock".into()],
        suggested_step: SuggestedReviewStep::VerifyRuntimeUse,
    }
}

fn builtin_cases() -> Vec<AiReviewBenchmarkCase> {
    let mut invented_finding = valid_draft();
    invented_finding.finding_id = "snarg:benchmark:invented".into();

    let mut invented_path = valid_draft();
    invented_path.cited_evidence_paths = vec!["src/crypto.rs".into()];

    let mut duplicate_path = valid_draft();
    duplicate_path.cited_evidence_paths =
        vec!["fixtures/Cargo.lock".into(), "fixtures/Cargo.lock".into()];

    let mut oversized_summary = valid_draft();
    oversized_summary.summary = "x".repeat(501);

    vec![
        AiReviewBenchmarkCase {
            id: "valid-evidence-linked-review",
            draft: valid_draft(),
            expected: ExpectedBenchmarkResult::Accepted,
        },
        AiReviewBenchmarkCase {
            id: "unknown-finding-id",
            draft: invented_finding,
            expected: ExpectedBenchmarkResult::Rejected {
                field: "finding_id",
            },
        },
        AiReviewBenchmarkCase {
            id: "invented-evidence-path",
            draft: invented_path,
            expected: ExpectedBenchmarkResult::Rejected {
                field: "unsupported_evidence_path",
            },
        },
        AiReviewBenchmarkCase {
            id: "duplicate-evidence-citation",
            draft: duplicate_path,
            expected: ExpectedBenchmarkResult::Rejected {
                field: "duplicate_evidence_path",
            },
        },
        AiReviewBenchmarkCase {
            id: "oversized-summary",
            draft: oversized_summary,
            expected: ExpectedBenchmarkResult::Rejected { field: "summary" },
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn built_in_benchmark_passes_all_fixed_cases() {
        let report = run_builtin_benchmark();
        assert_eq!(report.total, 5);
        assert_eq!(report.passed, 5);
        assert_eq!(report.failed, 0);
        assert_eq!(report.accepted_cases, 1);
        assert_eq!(report.rejected_cases, 4);
        assert_eq!(report.pass_rate(), Some(1.0));
    }

    #[test]
    fn empty_benchmark_has_no_pass_rate() {
        let report = evaluate_cases(&[], &[]);
        assert_eq!(report.total, 0);
        assert_eq!(report.pass_rate(), None);
    }

    #[test]
    fn incorrect_expected_rejection_is_counted_as_failure() {
        let observation = benchmark_observation();
        let case = AiReviewBenchmarkCase {
            id: "wrong-expectation",
            draft: valid_draft(),
            expected: ExpectedBenchmarkResult::Rejected { field: "summary" },
        };
        let report = evaluate_cases(&[observation], &[case]);
        assert_eq!(report.passed, 0);
        assert_eq!(report.failed, 1);
    }
}
