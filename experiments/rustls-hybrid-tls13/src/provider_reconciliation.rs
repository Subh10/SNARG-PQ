//! Provider capability contract for reconciling ambiguous external operations.
//!
//! This module is a policy decision model, not a provider adapter. It performs
//! no network calls and cannot establish that a provider's claims are truthful.
//! Adapters must document and test their idempotency scope, retention window,
//! status consistency, and authoritative "not found" semantics before use.

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderCapabilityClass {
    /// Idempotency key plus authoritative operation-status lookup.
    A,
    /// Idempotency key, but no operation-status lookup.
    B,
    /// Operation-status lookup, but no idempotency guarantee.
    C,
    /// Neither idempotency nor status lookup.
    D,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProviderObservation {
    /// Provider confirms the requested effect committed.
    Committed,
    /// Provider confirms the request failed permanently without the effect.
    FailedFinal,
    /// Provider knows the request but has not reached a terminal state.
    Pending,
    /// Provider reports no matching operation.
    NotFound { authoritative: bool },
    /// Lookup is unavailable, unsupported, or inconclusive.
    Unavailable,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReconciliationEvidence {
    pub capability: ProviderCapabilityClass,
    pub observation: ProviderObservation,
    /// True only while the original persisted provider key remains within
    /// the provider's documented deduplication-retention window.
    pub original_key_retained: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ReconciliationAction {
    MarkCommitted,
    MarkFailedFinal,
    KeepUnknown,
    /// Retry is permitted only with the exact persisted provider key.
    /// A fresh key or regenerated semantic request is never permitted.
    RetryWithSameProviderKey,
    RequireManualReconciliation,
}

/// Produces the safest action supported by the provider contract.
///
/// A provider's non-authoritative "not found" is never proof of non-execution.
/// Without a retained idempotency key, absence from a status API cannot make
/// resubmission safe. This function intentionally has no "retry with new key".
pub fn decide_reconciliation(evidence: ReconciliationEvidence) -> ReconciliationAction {
    use ProviderObservation as O;
    use ReconciliationAction as A;

    match evidence.observation {
        O::Committed => A::MarkCommitted,
        O::FailedFinal => A::MarkFailedFinal,
        O::Pending => A::KeepUnknown,
        O::NotFound { authoritative: true } => {
            if evidence.capability == ProviderCapabilityClass::A
                && evidence.original_key_retained
            {
                A::RetryWithSameProviderKey
            } else {
                A::RequireManualReconciliation
            }
        }
        O::NotFound { authoritative: false } => {
            if matches!(
                evidence.capability,
                ProviderCapabilityClass::A | ProviderCapabilityClass::B
            ) && evidence.original_key_retained
            {
                // Deduplication on the same persisted key protects against a
                // delayed or eventually-consistent status record.
                A::RetryWithSameProviderKey
            } else {
                A::RequireManualReconciliation
            }
        }
        O::Unavailable => {
            if matches!(
                evidence.capability,
                ProviderCapabilityClass::A | ProviderCapabilityClass::B
            ) && evidence.original_key_retained
            {
                A::RetryWithSameProviderKey
            } else {
                A::RequireManualReconciliation
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_capability_matrix_fails_closed() {
        let cases = [
            (ProviderCapabilityClass::A, ProviderObservation::Committed, true, ReconciliationAction::MarkCommitted),
            (ProviderCapabilityClass::A, ProviderObservation::FailedFinal, true, ReconciliationAction::MarkFailedFinal),
            (ProviderCapabilityClass::A, ProviderObservation::Pending, true, ReconciliationAction::KeepUnknown),
            (ProviderCapabilityClass::A, ProviderObservation::NotFound { authoritative: true }, true, ReconciliationAction::RetryWithSameProviderKey),
            (ProviderCapabilityClass::A, ProviderObservation::NotFound { authoritative: true }, false, ReconciliationAction::RequireManualReconciliation),
            (ProviderCapabilityClass::B, ProviderObservation::Unavailable, true, ReconciliationAction::RetryWithSameProviderKey),
            (ProviderCapabilityClass::B, ProviderObservation::Unavailable, false, ReconciliationAction::RequireManualReconciliation),
            (ProviderCapabilityClass::C, ProviderObservation::NotFound { authoritative: true }, true, ReconciliationAction::RequireManualReconciliation),
            (ProviderCapabilityClass::C, ProviderObservation::Committed, false, ReconciliationAction::MarkCommitted),
            (ProviderCapabilityClass::D, ProviderObservation::Unavailable, false, ReconciliationAction::RequireManualReconciliation),
            (ProviderCapabilityClass::D, ProviderObservation::NotFound { authoritative: false }, true, ReconciliationAction::RequireManualReconciliation),
        ];

        for (capability, observation, original_key_retained, expected) in cases {
            assert_eq!(
                decide_reconciliation(ReconciliationEvidence {
                    capability,
                    observation,
                    original_key_retained,
                }),
                expected,
                "capability={capability:?}, observation={observation:?}, key_retained={original_key_retained}"
            );
        }
    }

    #[test]
    fn only_original_provider_key_is_ever_retryable() {
        for capability in [ProviderCapabilityClass::A, ProviderCapabilityClass::B] {
            assert_eq!(
                decide_reconciliation(ReconciliationEvidence {
                    capability,
                    observation: ProviderObservation::Unavailable,
                    original_key_retained: true,
                }),
                ReconciliationAction::RetryWithSameProviderKey
            );
        }
        for capability in [ProviderCapabilityClass::C, ProviderCapabilityClass::D] {
            assert_eq!(
                decide_reconciliation(ReconciliationEvidence {
                    capability,
                    observation: ProviderObservation::Unavailable,
                    original_key_retained: true,
                }),
                ReconciliationAction::RequireManualReconciliation
            );
        }
    }
}
