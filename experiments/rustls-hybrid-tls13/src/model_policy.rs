//! Strict version-1 model-policy document parsing and execution-context evaluation.
//!
//! This module is a pure evaluator. Callers must resolve the tenant-scoped,
//! active policy identity, published revision, and environment-matched binding
//! inside the same transaction that authorizes dispatch.

use serde::Deserialize;

#[derive(Clone, Debug, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ModelPolicyV1 {
    pub allowed_models: Vec<String>,
    pub data_egress: String,
    pub tool_capabilities: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExecutionModelContext<'a> {
    pub model_artifact_id: &'a str,
    pub data_egress_classification: &'a str,
    pub required_tool_capability: &'a str,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ModelPolicyError {
    UnsupportedSchemaVersion,
    MalformedDocument,
    EmptyOrInvalidValue,
    DuplicateValue,
    ModelNotAllowed,
    DataEgressMismatch,
    ToolCapabilityNotAllowed,
}

impl ModelPolicyV1 {
    pub fn parse(schema_version: i32, document: &serde_json::Value) -> Result<Self, ModelPolicyError> {
        if schema_version != 1 {
            return Err(ModelPolicyError::UnsupportedSchemaVersion);
        }
        let policy: Self = serde_json::from_value(document.clone())
            .map_err(|_| ModelPolicyError::MalformedDocument)?;

        if policy.allowed_models.is_empty()
            || policy.tool_capabilities.is_empty()
            || !matches!(policy.data_egress.as_str(), "private" | "approved" | "public")
            || policy.allowed_models.iter().any(|value| value.trim().is_empty() || value.len() > 512)
            || policy.tool_capabilities.iter().any(|value| value.trim().is_empty() || value.len() > 256)
        {
            return Err(ModelPolicyError::EmptyOrInvalidValue);
        }
        if has_duplicates(&policy.allowed_models) || has_duplicates(&policy.tool_capabilities) {
            return Err(ModelPolicyError::DuplicateValue);
        }
        Ok(policy)
    }

    pub fn authorize(&self, context: &ExecutionModelContext<'_>) -> Result<(), ModelPolicyError> {
        if context.model_artifact_id.trim().is_empty()
            || context.model_artifact_id.len() > 512
            || context.required_tool_capability.trim().is_empty()
            || context.required_tool_capability.len() > 256
            || !matches!(context.data_egress_classification, "private" | "approved" | "public")
        {
            return Err(ModelPolicyError::EmptyOrInvalidValue);
        }
        if !self.allowed_models.iter().any(|model| model == context.model_artifact_id) {
            return Err(ModelPolicyError::ModelNotAllowed);
        }
        if self.data_egress != context.data_egress_classification {
            return Err(ModelPolicyError::DataEgressMismatch);
        }
        if !self.tool_capabilities.iter().any(|capability| capability == context.required_tool_capability) {
            return Err(ModelPolicyError::ToolCapabilityNotAllowed);
        }
        Ok(())
    }
}

fn has_duplicates(values: &[String]) -> bool {
    let mut seen = std::collections::HashSet::with_capacity(values.len());
    values.iter().any(|value| !seen.insert(value))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn valid_document() -> serde_json::Value {
        serde_json::json!({
            "allowed_models": ["model-artifact:sha256:abc"],
            "data_egress": "private",
            "tool_capabilities": ["saas.inventory:list"]
        })
    }

    #[test]
    fn parses_and_authorizes_exact_execution_context() {
        let policy = ModelPolicyV1::parse(1, &valid_document()).expect("valid v1 policy");
        assert_eq!(
            policy.authorize(&ExecutionModelContext {
                model_artifact_id: "model-artifact:sha256:abc",
                data_egress_classification: "private",
                required_tool_capability: "saas.inventory:list",
            }),
            Ok(())
        );
    }

    #[test]
    fn rejects_unknown_fields_and_unsupported_versions() {
        let mut document = valid_document();
        document["unexpected"] = serde_json::json!(true);
        assert_eq!(ModelPolicyV1::parse(1, &document), Err(ModelPolicyError::MalformedDocument));
        assert_eq!(ModelPolicyV1::parse(2, &valid_document()), Err(ModelPolicyError::UnsupportedSchemaVersion));
    }

    #[test]
    fn rejects_duplicate_entries_and_policy_mismatches() {
        let mut document = valid_document();
        document["allowed_models"] = serde_json::json!([
            "model-artifact:sha256:abc",
            "model-artifact:sha256:abc"
        ]);
        assert_eq!(ModelPolicyV1::parse(1, &document), Err(ModelPolicyError::DuplicateValue));

        let policy = ModelPolicyV1::parse(1, &valid_document()).expect("valid v1 policy");
        assert_eq!(
            policy.authorize(&ExecutionModelContext {
                model_artifact_id: "model-artifact:sha256:other",
                data_egress_classification: "private",
                required_tool_capability: "saas.inventory:list",
            }),
            Err(ModelPolicyError::ModelNotAllowed)
        );
        assert_eq!(
            policy.authorize(&ExecutionModelContext {
                model_artifact_id: "model-artifact:sha256:abc",
                data_egress_classification: "public",
                required_tool_capability: "saas.inventory:list",
            }),
            Err(ModelPolicyError::DataEgressMismatch)
        );
        assert_eq!(
            policy.authorize(&ExecutionModelContext {
                model_artifact_id: "model-artifact:sha256:abc",
                data_egress_classification: "private",
                required_tool_capability: "saas.inventory:write",
            }),
            Err(ModelPolicyError::ToolCapabilityNotAllowed)
        );
    }
}
