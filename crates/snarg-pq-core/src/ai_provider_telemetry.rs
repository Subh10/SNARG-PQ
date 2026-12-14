//! Privacy-minimized, application-owned telemetry for AI provider executions.
//!
//! This module stores only bounded provider/model identifiers, timing, token
//! counts, optional caller-supplied cost estimates, and outcome categories.
//! It never accepts prompts, responses, credentials, or evidence content.
//! Cost values are estimates supplied by the application; they are not billing
//! records and must not be represented as authoritative provider invoices.

const MAX_IDENTIFIER_BYTES: usize = 160;
const MAX_DURATION_MS: u64 = 24 * 60 * 60 * 1_000;
const MAX_TOKEN_COUNT: u64 = 10_000_000_000;
const MAX_COST_MICROS: u64 = 1_000_000_000_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AiProviderOutcome {
    Accepted,
    TransportError,
    InvalidResponse,
    PolicyRejected,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AiProviderUsageRecord {
    pub provider_id: String,
    pub model_id: String,
    pub duration_ms: u64,
    pub prompt_tokens: Option<u64>,
    pub completion_tokens: Option<u64>,
    /// Caller-supplied estimated cost in micros of the chosen currency.
    pub estimated_cost_micros: Option<u64>,
    pub outcome: AiProviderOutcome,
}

impl AiProviderUsageRecord {
    pub fn validate(&self) -> Result<(), TelemetryError> {
        if !valid_identifier(&self.provider_id) {
            return Err(TelemetryError::InvalidProviderId);
        }
        if !valid_identifier(&self.model_id) {
            return Err(TelemetryError::InvalidModelId);
        }
        if self.duration_ms > MAX_DURATION_MS {
            return Err(TelemetryError::InvalidDuration);
        }
        if self.prompt_tokens.is_some_and(|value| value > MAX_TOKEN_COUNT)
            || self.completion_tokens.is_some_and(|value| value > MAX_TOKEN_COUNT)
        {
            return Err(TelemetryError::InvalidTokenCount);
        }
        if self
            .estimated_cost_micros
            .is_some_and(|value| value > MAX_COST_MICROS)
        {
            return Err(TelemetryError::InvalidCost);
        }
        Ok(())
    }
}

fn valid_identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= MAX_IDENTIFIER_BYTES
        && value.bytes().all(|byte| {
            byte.is_ascii_alphanumeric()
                || matches!(byte, b'/' | b'.' | b'_' | b'-' | b':')
        })
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TelemetryError {
    InvalidProviderId,
    InvalidModelId,
    InvalidDuration,
    InvalidTokenCount,
    InvalidCost,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AiProviderUsageSummary {
    pub requests: u64,
    pub accepted: u64,
    pub transport_errors: u64,
    pub invalid_responses: u64,
    pub policy_rejections: u64,
    pub total_duration_ms: u64,
    pub prompt_tokens: u64,
    pub completion_tokens: u64,
    pub estimated_cost_micros: u64,
    pub records_with_prompt_tokens: u64,
    pub records_with_completion_tokens: u64,
    pub records_with_cost_estimate: u64,
}

impl AiProviderUsageSummary {
    /// Add one validated record using saturating arithmetic.
    pub fn record(&mut self, record: &AiProviderUsageRecord) -> Result<(), TelemetryError> {
        record.validate()?;
        self.requests = self.requests.saturating_add(1);
        self.total_duration_ms = self.total_duration_ms.saturating_add(record.duration_ms);
        match record.outcome {
            AiProviderOutcome::Accepted => self.accepted = self.accepted.saturating_add(1),
            AiProviderOutcome::TransportError => {
                self.transport_errors = self.transport_errors.saturating_add(1)
            }
            AiProviderOutcome::InvalidResponse => {
                self.invalid_responses = self.invalid_responses.saturating_add(1)
            }
            AiProviderOutcome::PolicyRejected => {
                self.policy_rejections = self.policy_rejections.saturating_add(1)
            }
        }
        if let Some(value) = record.prompt_tokens {
            self.prompt_tokens = self.prompt_tokens.saturating_add(value);
            self.records_with_prompt_tokens =
                self.records_with_prompt_tokens.saturating_add(1);
        }
        if let Some(value) = record.completion_tokens {
            self.completion_tokens = self.completion_tokens.saturating_add(value);
            self.records_with_completion_tokens =
                self.records_with_completion_tokens.saturating_add(1);
        }
        if let Some(value) = record.estimated_cost_micros {
            self.estimated_cost_micros = self.estimated_cost_micros.saturating_add(value);
            self.records_with_cost_estimate =
                self.records_with_cost_estimate.saturating_add(1);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn record() -> AiProviderUsageRecord {
        AiProviderUsageRecord {
            provider_id: "openrouter".into(),
            model_id: "openai/gpt-4o-mini".into(),
            duration_ms: 850,
            prompt_tokens: Some(400),
            completion_tokens: Some(120),
            estimated_cost_micros: Some(250),
            outcome: AiProviderOutcome::Accepted,
        }
    }

    #[test]
    fn aggregates_usage_without_prompt_or_response_content() {
        let mut summary = AiProviderUsageSummary::default();
        summary.record(&record()).unwrap();
        summary.record(&record()).unwrap();
        assert_eq!(summary.requests, 2);
        assert_eq!(summary.accepted, 2);
        assert_eq!(summary.total_duration_ms, 1_700);
        assert_eq!(summary.prompt_tokens, 800);
        assert_eq!(summary.completion_tokens, 240);
        assert_eq!(summary.estimated_cost_micros, 500);
    }

    #[test]
    fn rejects_unbounded_or_malformed_identifiers_and_metrics() {
        let mut invalid = record();
        invalid.provider_id = "Open Router".into();
        assert_eq!(
            invalid.validate(),
            Err(TelemetryError::InvalidProviderId)
        );
        let mut invalid = record();
        invalid.duration_ms = MAX_DURATION_MS + 1;
        assert_eq!(invalid.validate(), Err(TelemetryError::InvalidDuration));
        let mut invalid = record();
        invalid.prompt_tokens = Some(MAX_TOKEN_COUNT + 1);
        assert_eq!(
            invalid.validate(),
            Err(TelemetryError::InvalidTokenCount)
        );
        let mut invalid = record();
        invalid.estimated_cost_micros = Some(MAX_COST_MICROS + 1);
        assert_eq!(invalid.validate(), Err(TelemetryError::InvalidCost));
    }

    #[test]
    fn missing_provider_usage_is_not_misreported_as_zero_observed_usage() {
        let mut item = record();
        item.prompt_tokens = None;
        item.completion_tokens = None;
        item.estimated_cost_micros = None;
        let mut summary = AiProviderUsageSummary::default();
        summary.record(&item).unwrap();
        assert_eq!(summary.prompt_tokens, 0);
        assert_eq!(summary.records_with_prompt_tokens, 0);
        assert_eq!(summary.records_with_completion_tokens, 0);
        assert_eq!(summary.records_with_cost_estimate, 0);
    }

    #[test]
    fn counters_saturate_instead_of_overflowing() {
        let mut summary = AiProviderUsageSummary {
            requests: u64::MAX,
            ..AiProviderUsageSummary::default()
        };
        summary.record(&record()).unwrap();
        assert_eq!(summary.requests, u64::MAX);
    }
}
