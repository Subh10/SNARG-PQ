//! Deterministic, evidence-backed application-security observations.
//!
//! These findings summarize dependency inventory classifications. They do not
//! assert vulnerabilities, exploitability, runtime use, or compliance status.

use crate::inventory::{DependencyScope, EvidenceType, InventoryFinding};
use serde::{Deserialize, Serialize};
use std::fmt;

/// A deterministic observation category derived from the inventory classification.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AppSecObservationKind {
    PostQuantumDependencyObserved,
    ClassicalPublicKeyDependencyObserved,
    UnclassifiedDependencyObserved,
    OtherClassifiedDependencyObserved,
}

impl AppSecObservationKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PostQuantumDependencyObserved => "post-quantum-dependency-observed",
            Self::ClassicalPublicKeyDependencyObserved => {
                "classical-public-key-dependency-observed"
            }
            Self::UnclassifiedDependencyObserved => "unclassified-dependency-observed",
            Self::OtherClassifiedDependencyObserved => "other-classified-dependency-observed",
        }
    }
}

/// Conservative severity: inventory observations alone are not vulnerability findings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AppSecSeverity {
    Informational,
}

/// A bounded next step; it is guidance, not an automated remediation action.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RemediationGuidance {
    ReviewRuntimeUseAndConfiguration,
}

/// Source-linked application-security intelligence derived from one inventory record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AppSecFinding {
    pub finding_id: String,
    pub source_finding_id: String,
    pub observation_kind: AppSecObservationKind,
    pub severity: AppSecSeverity,
    pub package: String,
    pub version: Option<String>,
    pub classification: String,
    pub dependency_scope: DependencyScope,
    pub evidence_type: EvidenceType,
    pub evidence_path: String,
    pub rationale: String,
    pub remediation_guidance: RemediationGuidance,
}

impl AppSecFinding {
    pub fn from_inventory(finding: &InventoryFinding) -> Result<Self, AppSecValidationError> {
        finding.validate().map_err(|_| AppSecValidationError {
            field: "inventory_finding",
        })?;

        let classification = finding.rule.classification.as_str();
        let observation_kind = if classification.starts_with("post-quantum-") {
            AppSecObservationKind::PostQuantumDependencyObserved
        } else if classification == "classical-public-key" {
            AppSecObservationKind::ClassicalPublicKeyDependencyObserved
        } else if classification == "unclassified" {
            AppSecObservationKind::UnclassifiedDependencyObserved
        } else {
            AppSecObservationKind::OtherClassifiedDependencyObserved
        };

        let rationale = match observation_kind {
            AppSecObservationKind::PostQuantumDependencyObserved => {
                "The inventory rule classified this package as post-quantum related; this does not identify a concrete algorithm or prove runtime use."
            }
            AppSecObservationKind::ClassicalPublicKeyDependencyObserved => {
                "The inventory rule classified this package as a classical public-key dependency; actual use and exposure have not been established."
            }
            AppSecObservationKind::UnclassifiedDependencyObserved => {
                "No inventory classification rule matched this package; manual review may improve inventory coverage."
            }
            AppSecObservationKind::OtherClassifiedDependencyObserved => {
                "The inventory contains a package classification; this observation does not assert a security defect."
            }
        };

        let source_finding_id = finding.finding_id();
        let finding_id = format!("snarg:appsec:v1:{}", hex(source_finding_id.as_bytes()));
        let result = Self {
            finding_id,
            source_finding_id,
            observation_kind,
            severity: AppSecSeverity::Informational,
            package: finding.package.clone(),
            version: finding.version.clone(),
            classification: finding.rule.classification.clone(),
            dependency_scope: finding.dependency_scope,
            evidence_type: finding.evidence_type,
            evidence_path: finding.evidence_path.clone(),
            rationale: rationale.to_owned(),
            remediation_guidance: RemediationGuidance::ReviewRuntimeUseAndConfiguration,
        };
        result.validate()?;
        Ok(result)
    }

    pub fn validate(&self) -> Result<(), AppSecValidationError> {
        for (field, value) in [
            ("finding_id", self.finding_id.as_str()),
            ("source_finding_id", self.source_finding_id.as_str()),
            ("package", self.package.as_str()),
            ("classification", self.classification.as_str()),
            ("evidence_path", self.evidence_path.as_str()),
            ("rationale", self.rationale.as_str()),
        ] {
            if value.trim().is_empty() {
                return Err(AppSecValidationError { field });
            }
        }
        if self.finding_id != format!("snarg:appsec:v1:{}", hex(self.source_finding_id.as_bytes()))
        {
            return Err(AppSecValidationError {
                field: "finding_id",
            });
        }
        validate_repository_path(&self.evidence_path)?;
        Ok(())
    }
}

/// Build a stable, sorted set of observations from inventory evidence.
pub fn analyze_inventory(
    findings: &[InventoryFinding],
) -> Result<Vec<AppSecFinding>, AppSecValidationError> {
    let mut output = findings
        .iter()
        .map(AppSecFinding::from_inventory)
        .collect::<Result<Vec<_>, _>>()?;
    output.sort_by(|a, b| a.finding_id.cmp(&b.finding_id));
    if output
        .windows(2)
        .any(|pair| pair[0].finding_id == pair[1].finding_id)
    {
        return Err(AppSecValidationError {
            field: "duplicate_finding_id",
        });
    }
    Ok(output)
}

fn validate_repository_path(path: &str) -> Result<(), AppSecValidationError> {
    if path.trim().is_empty()
        || path.starts_with('/')
        || path.contains('\\')
        || path
            .split('/')
            .any(|part| part.is_empty() || part == "." || part == "..")
        || path.as_bytes().get(1) == Some(&b':')
    {
        return Err(AppSecValidationError {
            field: "evidence_path",
        });
    }
    Ok(())
}

fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut output = String::with_capacity(bytes.len() * 2);
    for byte in bytes {
        output.push(DIGITS[(byte >> 4) as usize] as char);
        output.push(DIGITS[(byte & 15) as usize] as char);
    }
    output
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AppSecValidationError {
    pub field: &'static str,
}

impl fmt::Display for AppSecValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "invalid AppSec finding field: {}", self.field)
    }
}

impl std::error::Error for AppSecValidationError {}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{ClassificationRule, DependencyScope, EvidenceType};

    fn inventory(package: &str, classification: &str, path: &str) -> InventoryFinding {
        InventoryFinding {
            rule: ClassificationRule {
                rule_id: format!("RULE-{package}"),
                registry_version: "2026.12.0".into(),
                canonical_package: package.into(),
                classification: classification.into(),
                source_reference: "https://example.invalid/rule".into(),
            },
            evidence_type: EvidenceType::LockfilePackage,
            dependency_scope: DependencyScope::Transitive,
            package: package.into(),
            version: Some("1.2.3".into()),
            evidence_path: path.into(),
        }
    }

    #[test]
    fn classifies_inventory_observations_without_claiming_vulnerabilities() {
        let pq =
            AppSecFinding::from_inventory(&inventory("ml-kem", "post-quantum-kem", "Cargo.lock"))
                .unwrap();
        assert_eq!(
            pq.observation_kind,
            AppSecObservationKind::PostQuantumDependencyObserved
        );
        assert_eq!(pq.severity, AppSecSeverity::Informational);
        assert!(
            pq.rationale
                .contains("does not identify a concrete algorithm")
        );

        let classical =
            AppSecFinding::from_inventory(&inventory("rsa", "classical-public-key", "Cargo.lock"))
                .unwrap();
        assert_eq!(
            classical.observation_kind,
            AppSecObservationKind::ClassicalPublicKeyDependencyObserved
        );

        let unknown =
            AppSecFinding::from_inventory(&inventory("mystery", "unclassified", "Cargo.toml"))
                .unwrap();
        assert_eq!(
            unknown.observation_kind,
            AppSecObservationKind::UnclassifiedDependencyObserved
        );
    }

    #[test]
    fn preserves_source_provenance_and_stable_identity() {
        let source = inventory("ml-kem", "post-quantum-kem", "Cargo.lock");
        let a = AppSecFinding::from_inventory(&source).unwrap();
        let b = AppSecFinding::from_inventory(&source).unwrap();
        assert_eq!(a.finding_id, b.finding_id);
        assert_eq!(a.source_finding_id, source.finding_id());
        assert_eq!(a.evidence_path, "Cargo.lock");
        assert_eq!(a.evidence_type, EvidenceType::LockfilePackage);
        assert_eq!(a.dependency_scope, DependencyScope::Transitive);
    }

    #[test]
    fn rejects_invalid_inventory_and_tampered_output() {
        let mut source = inventory("ml-kem", "post-quantum-kem", "../outside/Cargo.lock");
        assert_eq!(
            AppSecFinding::from_inventory(&source).unwrap_err().field,
            "inventory_finding"
        );
        source.evidence_path = "Cargo.lock".into();
        let mut output = AppSecFinding::from_inventory(&source).unwrap();
        output.finding_id.push_str("tampered");
        assert_eq!(output.validate().unwrap_err().field, "finding_id");
    }

    #[test]
    fn analysis_sorts_and_rejects_duplicate_observations() {
        let findings = vec![
            inventory("rsa", "classical-public-key", "Cargo.lock"),
            inventory("ml-kem", "post-quantum-kem", "Cargo.lock"),
        ];
        let output = analyze_inventory(&findings).unwrap();
        assert!(output[0].finding_id < output[1].finding_id);
        assert_eq!(
            analyze_inventory(&[findings[0].clone(), findings[0].clone()])
                .unwrap_err()
                .field,
            "duplicate_finding_id"
        );
    }
}
