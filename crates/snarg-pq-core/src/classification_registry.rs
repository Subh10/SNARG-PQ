//! Curated, provenance-backed package classification registry.
//!
//! A package match classifies a dependency name only. It does not establish
//! that the package is used at runtime, that a particular algorithm is enabled,
//! or that an application is quantum-safe.

use crate::inventory::ClassificationRule;

pub const REGISTRY_VERSION: &str = "2026.12.0";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MatchKind {
    Exact,
    Prefix,
}

#[derive(Debug, Clone, Copy)]
struct RegistryEntry {
    rule_id: &'static str,
    package_pattern: &'static str,
    match_kind: MatchKind,
    classification: &'static str,
    source_reference: &'static str,
}

const RULES: &[RegistryEntry] = &[
    RegistryEntry {
        rule_id: "PQC-ML-KEM",
        package_pattern: "ml-kem",
        match_kind: MatchKind::Exact,
        classification: "post-quantum-kem",
        source_reference: "https://crates.io/crates/ml-kem",
    },
    RegistryEntry {
        rule_id: "PQC-ML-DSA",
        package_pattern: "ml-dsa",
        match_kind: MatchKind::Exact,
        classification: "post-quantum-signature",
        source_reference: "https://crates.io/crates/ml-dsa",
    },
    RegistryEntry {
        rule_id: "PQC-SLH-DSA",
        package_pattern: "slh-dsa",
        match_kind: MatchKind::Exact,
        classification: "post-quantum-signature",
        source_reference: "https://crates.io/crates/slh-dsa",
    },
    RegistryEntry {
        rule_id: "PQC-FIPS203",
        package_pattern: "fips203",
        match_kind: MatchKind::Exact,
        classification: "post-quantum-kem",
        source_reference: "https://crates.io/crates/fips203",
    },
    RegistryEntry {
        rule_id: "PQC-LIBCRUX-ML-KEM",
        package_pattern: "libcrux-ml-kem",
        match_kind: MatchKind::Exact,
        classification: "post-quantum-kem",
        source_reference: "https://crates.io/crates/libcrux-ml-kem",
    },
    RegistryEntry {
        rule_id: "PQC-LIBCRUX-ML-DSA",
        package_pattern: "libcrux-ml-dsa",
        match_kind: MatchKind::Exact,
        classification: "post-quantum-signature",
        source_reference: "https://crates.io/crates/libcrux-ml-dsa",
    },
    RegistryEntry {
        rule_id: "PQC-PQCRYPTO-FAMILY",
        package_pattern: "pqcrypto-",
        match_kind: MatchKind::Prefix,
        classification: "post-quantum-cryptography-package",
        source_reference: "https://github.com/rustpq/pqcrypto",
    },
    RegistryEntry {
        rule_id: "CLASSICAL-RSA",
        package_pattern: "rsa",
        match_kind: MatchKind::Exact,
        classification: "classical-public-key",
        source_reference: "https://crates.io/crates/rsa",
    },
    RegistryEntry {
        rule_id: "CLASSICAL-ED25519-Dalek",
        package_pattern: "ed25519-dalek",
        match_kind: MatchKind::Exact,
        classification: "classical-public-key",
        source_reference: "https://crates.io/crates/ed25519-dalek",
    },
    RegistryEntry {
        rule_id: "CLASSICAL-X25519-Dalek",
        package_pattern: "x25519-dalek",
        match_kind: MatchKind::Exact,
        classification: "classical-public-key",
        source_reference: "https://crates.io/crates/x25519-dalek",
    },
    RegistryEntry {
        rule_id: "CLASSICAL-P256",
        package_pattern: "p256",
        match_kind: MatchKind::Exact,
        classification: "classical-public-key",
        source_reference: "https://crates.io/crates/p256",
    },
    RegistryEntry {
        rule_id: "CLASSICAL-P384",
        package_pattern: "p384",
        match_kind: MatchKind::Exact,
        classification: "classical-public-key",
        source_reference: "https://crates.io/crates/p384",
    },
    RegistryEntry {
        rule_id: "CLASSICAL-P521",
        package_pattern: "p521",
        match_kind: MatchKind::Exact,
        classification: "classical-public-key",
        source_reference: "https://crates.io/crates/p521",
    },
    RegistryEntry {
        rule_id: "CLASSICAL-K256",
        package_pattern: "k256",
        match_kind: MatchKind::Exact,
        classification: "classical-public-key",
        source_reference: "https://crates.io/crates/k256",
    },
    RegistryEntry {
        rule_id: "CLASSICAL-CURVE25519-Dalek",
        package_pattern: "curve25519-dalek",
        match_kind: MatchKind::Exact,
        classification: "classical-public-key",
        source_reference: "https://crates.io/crates/curve25519-dalek",
    },
];

/// Return a provenance-backed rule for a recognized Cargo package name.
///
/// Exact matching is used for named packages. The single pqcrypto family rule
/// is prefix-based because its crates share a maintained upstream namespace.
pub fn classify_package(package: &str) -> Option<ClassificationRule> {
    RULES
        .iter()
        .find(|entry| matches(entry, package))
        .map(|entry| ClassificationRule {
            rule_id: entry.rule_id.to_owned(),
            registry_version: REGISTRY_VERSION.to_owned(),
            canonical_package: package.to_owned(),
            classification: entry.classification.to_owned(),
            source_reference: entry.source_reference.to_owned(),
        })
}

/// Apply known package-name rules; unmatched packages remain explicitly unclassified.
pub fn apply_registry(findings: &mut [crate::inventory::InventoryFinding]) {
    for finding in findings {
        if let Some(rule) = classify_package(&finding.package) {
            finding.rule = rule;
        }
    }
}

fn matches(entry: &RegistryEntry, package: &str) -> bool {
    match entry.match_kind {
        MatchKind::Exact => package == entry.package_pattern,
        MatchKind::Prefix => {
            package.starts_with(entry.package_pattern)
                && package.len() > entry.package_pattern.len()
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{DependencyScope, EvidenceType, InventoryFinding};

    fn finding(package: &str) -> InventoryFinding {
        InventoryFinding {
            rule: ClassificationRule {
                rule_id: "UNCLASSIFIED".into(),
                registry_version: "none".into(),
                canonical_package: package.into(),
                classification: "unclassified".into(),
                source_reference: "aegis-pq:unclassified".into(),
            },
            evidence_type: EvidenceType::LockfilePackage,
            dependency_scope: DependencyScope::Unknown,
            package: package.into(),
            version: Some("1.0.0".into()),
            evidence_path: "Cargo.lock".into(),
        }
    }

    #[test]
    fn recognizes_named_pqc_packages_with_provenance() {
        for (package, expected) in [
            ("ml-kem", "post-quantum-kem"),
            ("ml-dsa", "post-quantum-signature"),
            ("slh-dsa", "post-quantum-signature"),
            ("fips203", "post-quantum-kem"),
            ("libcrux-ml-kem", "post-quantum-kem"),
            ("libcrux-ml-dsa", "post-quantum-signature"),
        ] {
            let rule = classify_package(package).unwrap();
            assert_eq!(rule.classification, expected);
            assert_eq!(rule.registry_version, REGISTRY_VERSION);
            assert!(rule.source_reference.starts_with("https://"));
            assert_ne!(rule.rule_id, "UNCLASSIFIED");
        }
    }

    #[test]
    fn recognizes_selected_classical_packages() {
        for package in [
            "rsa",
            "ed25519-dalek",
            "x25519-dalek",
            "p256",
            "p384",
            "p521",
            "k256",
            "curve25519-dalek",
        ] {
            assert_eq!(
                classify_package(package).unwrap().classification,
                "classical-public-key"
            );
        }
    }

    #[test]
    fn pqcrypto_family_rule_is_prefix_scoped() {
        assert_eq!(
            classify_package("pqcrypto-mlkem").unwrap().classification,
            "post-quantum-cryptography-package"
        );
        assert!(classify_package("pqcrypto").is_none());
        assert!(classify_package("not-pqcrypto-mlkem").is_none());
    }

    #[test]
    fn unknown_and_substring_only_names_remain_unclassified() {
        for package in ["unknown-crypto-widget", "my-ml-kem-wrapper", "rsa-helper"] {
            assert!(classify_package(package).is_none());
        }
    }

    #[test]
    fn applying_registry_preserves_unknown_findings() {
        let mut findings = vec![finding("ml-kem"), finding("unknown-crypto-widget")];
        apply_registry(&mut findings);
        assert_eq!(findings[0].rule.rule_id, "PQC-ML-KEM");
        assert_eq!(findings[1].rule.rule_id, "UNCLASSIFIED");
        assert_eq!(findings[1].rule.classification, "unclassified");
    }
}
