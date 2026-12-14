//! Opt-in boundary for external AI review providers.
//!
//! This module defines a bounded transport contract only. It ships no network
//! client, provider SDK, credential loader, or default provider. Applications
//! must explicitly enable review and approve external data transfer. Provider
//! adapters must enforce their own TLS and secret-handling policies and honor
//! the caller's timeout without implicit retries. Returned drafts remain untrusted
//! and pass the existing local
//! evidence validator before being returned.

use crate::ai_review::{
    AiReviewContext, AiReviewDraft, AiReviewValidationError, ValidatedAiReview, validate_draft,
};
use crate::security_intelligence::CorrelatedSecurityObservation;
use serde::{Deserialize, Serialize};
use std::fmt;

const DEFAULT_MAX_REQUEST_BYTES: usize = 16 * 1024;
const DEFAULT_MAX_RESPONSE_BYTES: usize = 8 * 1024;
const HARD_MAX_REQUEST_BYTES: usize = 64 * 1024;
const HARD_MAX_RESPONSE_BYTES: usize = 32 * 1024;
const MAX_PROVIDER_TIMEOUT_MS: u64 = 120_000;

/// Explicit gates required before any provider adapter is invoked.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AiProviderConsent {
    /// AI review must be enabled by the application or operator.
    pub enabled: bool,
    /// The operator has approved sending the bounded review context externally.
    pub external_data_transfer_approved: bool,
}

/// Hard byte limits applied before and after provider transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AiProviderLimits {
    pub max_request_bytes: usize,
    pub max_response_bytes: usize,
}

impl Default for AiProviderLimits {
    fn default() -> Self {
        Self {
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }
}

/// Application-owned execution policy. Provider IDs must be explicitly
/// allowlisted; adapters must honor the timeout and must not retry implicitly.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiProviderPolicy {
    pub allowed_provider_ids: Vec<String>,
    /// Exact model identifiers approved for external review; no wildcards.
    pub allowed_model_ids: Vec<String>,
    pub timeout_ms: u64,
}

impl AiProviderPolicy {
    /// Reject unsafe or ambiguous execution policy before transport is invoked.
    pub fn validate(&self) -> Result<(), AiProviderError> {
        if self.allowed_provider_ids.is_empty()
            || self.allowed_provider_ids.iter().any(|id| {
                id.is_empty()
                    || !id.bytes().all(|byte| {
                        byte.is_ascii_lowercase()
                            || byte.is_ascii_digit()
                            || matches!(byte, b'-' | b'_' | b'.')
                    })
                    || !id.as_bytes()[0].is_ascii_lowercase()
            })
        {
            return Err(AiProviderError {
                field: "invalid_provider_allowlist",
            });
        }
        for (index, id) in self.allowed_provider_ids.iter().enumerate() {
            if self.allowed_provider_ids[index + 1..].contains(id) {
                return Err(AiProviderError {
                    field: "duplicate_provider_allowlist_entry",
                });
            }
        }
        if self.allowed_model_ids.is_empty()
            || self.allowed_model_ids.iter().any(|model| {
                model.is_empty()
                    || model.len() > 160
                    || !model.bytes().all(|byte| {
                        byte.is_ascii_alphanumeric()
                            || matches!(byte, b'/' | b'.' | b'_' | b'-' | b':')
                    })
                    || !model.contains('/')
                    || model.starts_with('/')
                    || model.ends_with('/')
                    || model.contains("//")
            })
        {
            return Err(AiProviderError {
                field: "invalid_model_allowlist",
            });
        }
        for (index, model) in self.allowed_model_ids.iter().enumerate() {
            if self.allowed_model_ids[index + 1..].contains(model) {
                return Err(AiProviderError {
                    field: "duplicate_model_allowlist_entry",
                });
            }
        }
        if self.timeout_ms == 0 || self.timeout_ms > MAX_PROVIDER_TIMEOUT_MS {
            return Err(AiProviderError {
                field: "invalid_provider_timeout",
            });
        }
        Ok(())
    }
}

/// Versioned, minimized request envelope. It contains only the review context
/// already constructed from deterministic observations.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AiProviderRequest {
    pub schema_version: u8,
    pub context: AiReviewContext,
}

/// Provider transport adapters implement this contract outside the core crate.
/// The adapter receives serialized request bytes, a strict response limit, and
/// an execution timeout. It must honor the timeout, avoid implicit retries, and
/// never log credentials or request contents.
pub trait AiReviewProvider {
    fn provider_id(&self) -> &'static str;

    /// Exact model identifier selected by the adapter. Unknown identity is denied.
    fn model_id(&self) -> Option<&str> {
        None
    }

    fn complete(
        &self,
        request_json: &[u8],
        max_response_bytes: usize,
        timeout_ms: u64,
    ) -> Result<Vec<u8>, ProviderTransportError>;
}

/// Prepare a bounded request only after both explicit opt-in gates pass.
pub fn prepare_request(
    context: &AiReviewContext,
    consent: AiProviderConsent,
    limits: AiProviderLimits,
) -> Result<Vec<u8>, AiProviderError> {
    if !consent.enabled {
        return Err(AiProviderError { field: "disabled" });
    }
    if !consent.external_data_transfer_approved {
        return Err(AiProviderError {
            field: "external_transfer_consent_required",
        });
    }
    if limits.max_request_bytes == 0
        || limits.max_response_bytes == 0
        || limits.max_request_bytes > HARD_MAX_REQUEST_BYTES
        || limits.max_response_bytes > HARD_MAX_RESPONSE_BYTES
    {
        return Err(AiProviderError {
            field: "invalid_limits",
        });
    }

    let request = AiProviderRequest {
        schema_version: 1,
        context: context.clone(),
    };
    let bytes = serde_json::to_vec(&request).map_err(|_| AiProviderError {
        field: "serialize_request",
    })?;
    if bytes.len() > limits.max_request_bytes {
        return Err(AiProviderError {
            field: "request_too_large",
        });
    }
    Ok(bytes)
}

/// Invoke an explicitly opted-in provider, bound its response, and validate
/// the untrusted draft against the original deterministic observations.
pub fn review_with_provider<P: AiReviewProvider>(
    provider: &P,
    context: &AiReviewContext,
    observations: &[CorrelatedSecurityObservation],
    consent: AiProviderConsent,
    limits: AiProviderLimits,
    policy: &AiProviderPolicy,
) -> Result<ValidatedAiReview, AiProviderError> {
    policy.validate()?;
    if !policy
        .allowed_provider_ids
        .iter()
        .any(|id| id == provider.provider_id())
    {
        return Err(AiProviderError {
            field: "provider_not_allowlisted",
        });
    }
    let model_id = provider.model_id().ok_or(AiProviderError {
        field: "model_identity_required",
    })?;
    if !policy
        .allowed_model_ids
        .iter()
        .any(|allowed| allowed == model_id)
    {
        return Err(AiProviderError {
            field: "model_not_allowlisted",
        });
    }
    let request = prepare_request(context, consent, limits)?;
    let response = provider
        .complete(&request, limits.max_response_bytes, policy.timeout_ms)
        .map_err(|_| AiProviderError {
            field: "provider_transport",
        })?;
    if response.len() > limits.max_response_bytes {
        return Err(AiProviderError {
            field: "response_too_large",
        });
    }
    let draft: AiReviewDraft = serde_json::from_slice(&response).map_err(|_| AiProviderError {
        field: "invalid_provider_response",
    })?;
    validate_draft(&draft, observations).map_err(AiProviderError::from)
}

/// Transport failures are intentionally opaque at this boundary so adapters
/// cannot accidentally surface credentials or raw provider response bodies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProviderTransportError;

/// Safe, field-only error suitable for logs and user-facing diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AiProviderError {
    pub field: &'static str,
}

impl From<AiReviewValidationError> for AiProviderError {
    fn from(error: AiReviewValidationError) -> Self {
        Self { field: error.field }
    }
}

impl fmt::Display for AiProviderError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AI provider review rejected: {}", self.field)
    }
}

impl std::error::Error for AiProviderError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ai_review::{SuggestedReviewStep, build_review_context};
    use crate::security_intelligence::{PriorityFactor, ReviewPriority};

    fn observation() -> CorrelatedSecurityObservation {
        CorrelatedSecurityObservation {
            finding_id: "snarg:appsec:v1:test".into(),
            asset_id: "snarg:asset:v1:test".into(),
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

    struct FakeProvider {
        response: Vec<u8>,
    }

    impl AiReviewProvider for FakeProvider {
        fn provider_id(&self) -> &'static str {
            "test-provider"
        }
        fn model_id(&self) -> Option<&str> {
            Some("test/model-v1")
        }

        fn complete(
            &self,
            _request_json: &[u8],
            _max_response_bytes: usize,
            _timeout_ms: u64,
        ) -> Result<Vec<u8>, ProviderTransportError> {
            Ok(self.response.clone())
        }
    }

    fn consent() -> AiProviderConsent {
        AiProviderConsent {
            enabled: true,
            external_data_transfer_approved: true,
        }
    }

    fn policy() -> AiProviderPolicy {
        AiProviderPolicy {
            allowed_provider_ids: vec!["test-provider".into()],
            allowed_model_ids: vec!["test/model-v1".into()],
            timeout_ms: 5_000,
        }
    }

    fn draft_bytes() -> Vec<u8> {
        serde_json::to_vec(&AiReviewDraft {
            finding_id: "snarg:appsec:v1:test".into(),
            summary: "Verify runtime use.".into(),
            explanation: "The lockfile is inventory evidence only.".into(),
            cited_evidence_paths: vec!["Cargo.lock".into()],
            suggested_step: SuggestedReviewStep::VerifyRuntimeUse,
        })
        .unwrap()
    }

    #[test]
    fn provider_is_not_called_without_both_opt_in_gates() {
        let context = build_review_context(&observation());
        let mut disabled = consent();
        disabled.enabled = false;
        assert_eq!(
            prepare_request(&context, disabled, AiProviderLimits::default())
                .unwrap_err()
                .field,
            "disabled"
        );
        let mut unapproved = consent();
        unapproved.external_data_transfer_approved = false;
        assert_eq!(
            prepare_request(&context, unapproved, AiProviderLimits::default())
                .unwrap_err()
                .field,
            "external_transfer_consent_required"
        );
    }

    #[test]
    fn request_is_bounded_and_versioned() {
        let context = build_review_context(&observation());
        let bytes = prepare_request(&context, consent(), AiProviderLimits::default()).unwrap();
        let request: AiProviderRequest = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(request.schema_version, 1);
        assert_eq!(request.context.finding_id, "snarg:appsec:v1:test");
        let limits = AiProviderLimits {
            max_request_bytes: 1,
            max_response_bytes: 8,
        };
        assert_eq!(
            prepare_request(&context, consent(), limits)
                .unwrap_err()
                .field,
            "request_too_large"
        );
    }

    #[test]
    fn provider_output_is_validated_before_acceptance() {
        let observation = observation();
        let context = build_review_context(&observation);
        let provider = FakeProvider {
            response: draft_bytes(),
        };
        let accepted = review_with_provider(
            &provider,
            &context,
            std::slice::from_ref(&observation),
            consent(),
            AiProviderLimits::default(),
            &policy(),
        )
        .unwrap();
        assert!(accepted.advisory_only);
    }

    #[test]
    fn oversized_provider_response_is_rejected() {
        let observation = observation();
        let context = build_review_context(&observation);
        let provider = FakeProvider {
            response: vec![b'x'; 9],
        };
        let limits = AiProviderLimits {
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_response_bytes: 8,
        };
        assert_eq!(
            review_with_provider(
                &provider,
                &context,
                &[observation],
                consent(),
                limits,
                &policy(),
            )
            .unwrap_err()
            .field,
            "response_too_large"
        );
    }

    #[test]
    fn provider_must_be_allowlisted_before_transport() {
        let observation = observation();
        let context = build_review_context(&observation);
        let provider = FakeProvider {
            response: draft_bytes(),
        };
        let denied = AiProviderPolicy {
            allowed_provider_ids: vec!["another-provider".into()],
            allowed_model_ids: vec!["test/model-v1".into()],
            timeout_ms: 5_000,
        };
        assert_eq!(
            review_with_provider(
                &provider,
                &context,
                &[observation],
                consent(),
                AiProviderLimits::default(),
                &denied,
            )
            .unwrap_err()
            .field,
            "provider_not_allowlisted"
        );
    }

    #[test]
    fn model_must_be_exactly_allowlisted_before_transport() {
        let observation = observation();
        let context = build_review_context(&observation);
        let provider = FakeProvider {
            response: draft_bytes(),
        };
        let denied = AiProviderPolicy {
            allowed_provider_ids: vec!["test-provider".into()],
            allowed_model_ids: vec!["another/model".into()],
            timeout_ms: 5_000,
        };
        assert_eq!(
            review_with_provider(
                &provider,
                &context,
                &[observation],
                consent(),
                AiProviderLimits::default(),
                &denied,
            )
            .unwrap_err()
            .field,
            "model_not_allowlisted"
        );
    }

    #[test]
    fn model_allowlist_rejects_wildcards_and_duplicates() {
        let wildcard = AiProviderPolicy {
            allowed_provider_ids: vec!["provider-a".into()],
            allowed_model_ids: vec!["provider/*".into()],
            timeout_ms: 5_000,
        };
        assert_eq!(
            wildcard.validate().unwrap_err().field,
            "invalid_model_allowlist"
        );
        let duplicate = AiProviderPolicy {
            allowed_provider_ids: vec!["provider-a".into()],
            allowed_model_ids: vec!["provider/model".into(), "provider/model".into()],
            timeout_ms: 5_000,
        };
        assert_eq!(
            duplicate.validate().unwrap_err().field,
            "duplicate_model_allowlist_entry"
        );
    }

    #[test]
    fn zero_timeout_is_rejected_before_transport() {
        let observation = observation();
        let context = build_review_context(&observation);
        let provider = FakeProvider {
            response: draft_bytes(),
        };
        let invalid = AiProviderPolicy {
            allowed_provider_ids: vec!["test-provider".into()],
            allowed_model_ids: vec!["test/model-v1".into()],
            timeout_ms: 0,
        };
        assert_eq!(
            review_with_provider(
                &provider,
                &context,
                &[observation],
                consent(),
                AiProviderLimits::default(),
                &invalid,
            )
            .unwrap_err()
            .field,
            "invalid_provider_timeout"
        );
    }

    #[test]
    fn hard_request_and_response_caps_cannot_be_overridden() {
        let context = build_review_context(&observation());
        let limits = AiProviderLimits {
            max_request_bytes: HARD_MAX_REQUEST_BYTES + 1,
            max_response_bytes: DEFAULT_MAX_RESPONSE_BYTES,
        };
        assert_eq!(
            prepare_request(&context, consent(), limits)
                .unwrap_err()
                .field,
            "invalid_limits"
        );
        let limits = AiProviderLimits {
            max_request_bytes: DEFAULT_MAX_REQUEST_BYTES,
            max_response_bytes: HARD_MAX_RESPONSE_BYTES + 1,
        };
        assert_eq!(
            prepare_request(&context, consent(), limits)
                .unwrap_err()
                .field,
            "invalid_limits"
        );
    }

    #[test]
    fn provider_policy_rejects_ambiguous_allowlists_and_excessive_timeouts() {
        let invalid_id = AiProviderPolicy {
            allowed_provider_ids: vec!["Test Provider".into()],
            allowed_model_ids: vec!["test/model-v1".into()],
            timeout_ms: 5_000,
        };
        assert_eq!(
            invalid_id.validate().unwrap_err().field,
            "invalid_provider_allowlist"
        );
        let duplicate = AiProviderPolicy {
            allowed_provider_ids: vec!["provider-a".into(), "provider-a".into()],
            allowed_model_ids: vec!["test/model-v1".into()],
            timeout_ms: 5_000,
        };
        assert_eq!(
            duplicate.validate().unwrap_err().field,
            "duplicate_provider_allowlist_entry"
        );
        let excessive = AiProviderPolicy {
            allowed_provider_ids: vec!["provider-a".into()],
            allowed_model_ids: vec!["test/model-v1".into()],
            timeout_ms: MAX_PROVIDER_TIMEOUT_MS + 1,
        };
        assert_eq!(
            excessive.validate().unwrap_err().field,
            "invalid_provider_timeout"
        );
    }

    #[test]
    fn invented_evidence_is_rejected_after_provider_response() {
        let observation = observation();
        let context = build_review_context(&observation);
        let mut draft: AiReviewDraft = serde_json::from_slice(&draft_bytes()).unwrap();
        draft.cited_evidence_paths = vec!["src/secret.rs".into()];
        let provider = FakeProvider {
            response: serde_json::to_vec(&draft).unwrap(),
        };
        assert_eq!(
            review_with_provider(
                &provider,
                &context,
                &[observation],
                consent(),
                AiProviderLimits::default(),
                &policy(),
            )
            .unwrap_err()
            .field,
            "unsupported_evidence_path"
        );
    }
}
