//! Evidence-oriented inventory types shared by local and CI discovery tools.
//! These types describe observations; they do not infer runtime use, reachability,
//! vulnerability, or quantum safety.

use serde::{Deserialize, Serialize};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum EvidenceType {
    ManifestDeclaration,
    LockfilePackage,
    SourceApiReference,
    RuntimeObservation,
    IndependentlyVerified,
}

impl EvidenceType {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ManifestDeclaration => "manifest-declaration",
            Self::LockfilePackage => "lockfile-package",
            Self::SourceApiReference => "source-api-reference",
            Self::RuntimeObservation => "runtime-observation",
            Self::IndependentlyVerified => "independently-verified",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum DependencyScope {
    Direct,
    Transitive,
    Development,
    Build,
    TargetSpecific,
    Unknown,
}

impl DependencyScope {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Transitive => "transitive",
            Self::Development => "development",
            Self::Build => "build",
            Self::TargetSpecific => "target-specific",
            Self::Unknown => "unknown",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClassificationRule {
    pub rule_id: String,
    pub registry_version: String,
    pub canonical_package: String,
    pub classification: String,
    pub source_reference: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryFinding {
    pub rule: ClassificationRule,
    pub evidence_type: EvidenceType,
    pub dependency_scope: DependencyScope,
    pub package: String,
    pub version: Option<String>,
    pub evidence_path: String,
}

impl InventoryFinding {
    /// Stable transparent ID. Components are UTF-8 hex encoded to avoid delimiter ambiguity.
    pub fn finding_id(&self) -> String {
        format!(
            "aegis:v1:{}:{}:{}:{}:{}:{}",
            hex(self.rule.rule_id.as_bytes()),
            hex(self.evidence_path.as_bytes()),
            hex(self.package.as_bytes()),
            self.version
                .as_deref()
                .map(|v| hex(v.as_bytes()))
                .unwrap_or_else(|| "unresolved".to_owned()),
            self.evidence_type.as_str(),
            self.dependency_scope.as_str()
        )
    }

    /// Serialize findings with stable schema metadata and transparent finding identifiers.
    pub fn report(findings: &[Self]) -> Result<String, String> {
        for finding in findings {
            finding.validate().map_err(|error| error.to_string())?;
        }
        let records: Vec<ReportFinding> = findings
            .iter()
            .cloned()
            .map(|finding| ReportFinding {
                finding_id: finding.finding_id(),
                finding,
            })
            .collect();
        serde_json::to_string_pretty(&InventoryReport {
            schema_version: 1,
            findings: records,
        })
        .map_err(|error| error.to_string())
    }

    pub fn validate(&self) -> Result<(), FindingValidationError> {
        for (field, value) in [
            ("rule_id", self.rule.rule_id.as_str()),
            ("registry_version", self.rule.registry_version.as_str()),
            ("canonical_package", self.rule.canonical_package.as_str()),
            ("classification", self.rule.classification.as_str()),
            ("source_reference", self.rule.source_reference.as_str()),
            ("package", self.package.as_str()),
            ("evidence_path", self.evidence_path.as_str()),
        ] {
            if value.trim().is_empty() {
                return Err(FindingValidationError { field });
            }
        }
        if self.evidence_path.starts_with('/')
            || self.evidence_path.split('/').any(|part| part == "..")
        {
            return Err(FindingValidationError {
                field: "evidence_path (must be repository-relative)",
            });
        }
        Ok(())
    }
}

/// Versioned JSON envelope for the local Discover evidence model.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryReport {
    pub schema_version: u32,
    pub findings: Vec<ReportFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReportFinding {
    pub finding_id: String,
    #[serde(flatten)]
    pub finding: InventoryFinding,
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut encoded = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        encoded.push(DIGITS[(byte >> 4) as usize] as char);
        encoded.push(DIGITS[(byte & 15) as usize] as char);
    }
    encoded
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FindingValidationError {
    pub field: &'static str,
}

impl fmt::Display for FindingValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid finding field: {}", self.field)
    }
}

impl std::error::Error for FindingValidationError {}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> InventoryFinding {
        InventoryFinding {
            rule: ClassificationRule {
                rule_id: "RUST-PQC-ML-KEM".into(),
                registry_version: "2026.12.0".into(),
                canonical_package: "ml-kem".into(),
                classification: "post-quantum".into(),
                source_reference: "https://crates.io/crates/ml-kem".into(),
            },
            evidence_type: EvidenceType::LockfilePackage,
            dependency_scope: DependencyScope::Unknown,
            package: "ml-kem".into(),
            version: Some("0.3.4".into()),
            evidence_path: "Cargo.lock".into(),
        }
    }

    #[test]
    fn finding_id_is_deterministic_and_unambiguous() {
        let finding = sample();
        assert_eq!(finding.finding_id(), finding.clone().finding_id());
        let mut changed = finding.clone();
        changed.package = "ml-kem|0.3.4".into();
        assert_ne!(finding.finding_id(), changed.finding_id());
    }

    #[test]
    fn valid_finding_passes_validation() {
        assert!(sample().validate().is_ok());
    }

    #[test]
    fn empty_rule_id_is_rejected() {
        let mut finding = sample();
        finding.rule.rule_id.clear();
        assert_eq!(finding.validate().unwrap_err().field, "rule_id");
    }

    #[test]
    fn unsafe_evidence_paths_are_rejected() {
        let mut finding = sample();
        finding.evidence_path = "../outside/Cargo.toml".into();
        assert!(finding.validate().is_err());
        finding.evidence_path = "/etc/passwd".into();
        assert!(finding.validate().is_err());
    }

    #[test]
    fn evidence_wire_names_are_stable() {
        assert_eq!(
            EvidenceType::ManifestDeclaration.as_str(),
            "manifest-declaration"
        );
        assert_eq!(EvidenceType::LockfilePackage.as_str(), "lockfile-package");
        assert_eq!(DependencyScope::TargetSpecific.as_str(), "target-specific");
    }
}
