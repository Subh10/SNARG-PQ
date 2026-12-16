//! Curated, provenance-backed registry of finalized NIST post-quantum standards.
//!
//! Registry membership describes a published standard, not whether a dependency
//! is present, enabled, correctly implemented, or used at runtime. Detection and
//! evidence linkage are separate responsibilities.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AlgorithmFamily {
    KeyEncapsulation,
    DigitalSignature,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StandardLifecycle {
    Final,
}

/// A standards catalogue entry. The source URL identifies the normative publication.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AlgorithmRegistryEntry {
    pub canonical_id: &'static str,
    pub family: AlgorithmFamily,
    pub standard_id: &'static str,
    pub standard_title: &'static str,
    pub lifecycle: StandardLifecycle,
    pub publication_date: &'static str,
    pub source_url: &'static str,
}

/// Bump when entries or their normative metadata change.
pub const REGISTRY_VERSION: &str = "2026.12.0";

const NIST_FIPS_203: &str = "https://csrc.nist.gov/pubs/fips/203/final";
const NIST_FIPS_204: &str = "https://csrc.nist.gov/pubs/fips/204/final";
const NIST_FIPS_205: &str = "https://csrc.nist.gov/pubs/fips/205/final";

const ENTRIES: &[AlgorithmRegistryEntry] = &[
    AlgorithmRegistryEntry {
        canonical_id: "ML-KEM-512",
        family: AlgorithmFamily::KeyEncapsulation,
        standard_id: "FIPS 203",
        standard_title: "Module-Lattice-Based Key-Encapsulation Mechanism Standard",
        lifecycle: StandardLifecycle::Final,
        publication_date: "2024-08-13",
        source_url: NIST_FIPS_203,
    },
    AlgorithmRegistryEntry {
        canonical_id: "ML-KEM-768",
        family: AlgorithmFamily::KeyEncapsulation,
        standard_id: "FIPS 203",
        standard_title: "Module-Lattice-Based Key-Encapsulation Mechanism Standard",
        lifecycle: StandardLifecycle::Final,
        publication_date: "2024-08-13",
        source_url: NIST_FIPS_203,
    },
    AlgorithmRegistryEntry {
        canonical_id: "ML-KEM-1024",
        family: AlgorithmFamily::KeyEncapsulation,
        standard_id: "FIPS 203",
        standard_title: "Module-Lattice-Based Key-Encapsulation Mechanism Standard",
        lifecycle: StandardLifecycle::Final,
        publication_date: "2024-08-13",
        source_url: NIST_FIPS_203,
    },
    AlgorithmRegistryEntry {
        canonical_id: "ML-DSA-44",
        family: AlgorithmFamily::DigitalSignature,
        standard_id: "FIPS 204",
        standard_title: "Module-Lattice-Based Digital Signature Standard",
        lifecycle: StandardLifecycle::Final,
        publication_date: "2024-08-13",
        source_url: NIST_FIPS_204,
    },
    AlgorithmRegistryEntry {
        canonical_id: "ML-DSA-65",
        family: AlgorithmFamily::DigitalSignature,
        standard_id: "FIPS 204",
        standard_title: "Module-Lattice-Based Digital Signature Standard",
        lifecycle: StandardLifecycle::Final,
        publication_date: "2024-08-13",
        source_url: NIST_FIPS_204,
    },
    AlgorithmRegistryEntry {
        canonical_id: "ML-DSA-87",
        family: AlgorithmFamily::DigitalSignature,
        standard_id: "FIPS 204",
        standard_title: "Module-Lattice-Based Digital Signature Standard",
        lifecycle: StandardLifecycle::Final,
        publication_date: "2024-08-13",
        source_url: NIST_FIPS_204,
    },
    AlgorithmRegistryEntry {
        canonical_id: "SLH-DSA-SHA2-128s",
        family: AlgorithmFamily::DigitalSignature,
        standard_id: "FIPS 205",
        standard_title: "Stateless Hash-Based Digital Signature Standard",
        lifecycle: StandardLifecycle::Final,
        publication_date: "2024-08-13",
        source_url: NIST_FIPS_205,
    },
    AlgorithmRegistryEntry {
        canonical_id: "SLH-DSA-SHA2-128f",
        family: AlgorithmFamily::DigitalSignature,
        standard_id: "FIPS 205",
        standard_title: "Stateless Hash-Based Digital Signature Standard",
        lifecycle: StandardLifecycle::Final,
        publication_date: "2024-08-13",
        source_url: NIST_FIPS_205,
    },
    AlgorithmRegistryEntry {
        canonical_id: "SLH-DSA-SHA2-192s",
        family: AlgorithmFamily::DigitalSignature,
        standard_id: "FIPS 205",
        standard_title: "Stateless Hash-Based Digital Signature Standard",
        lifecycle: StandardLifecycle::Final,
        publication_date: "2024-08-13",
        source_url: NIST_FIPS_205,
    },
    AlgorithmRegistryEntry {
        canonical_id: "SLH-DSA-SHA2-192f",
        family: AlgorithmFamily::DigitalSignature,
        standard_id: "FIPS 205",
        standard_title: "Stateless Hash-Based Digital Signature Standard",
        lifecycle: StandardLifecycle::Final,
        publication_date: "2024-08-13",
        source_url: NIST_FIPS_205,
    },
    AlgorithmRegistryEntry {
        canonical_id: "SLH-DSA-SHA2-256s",
        family: AlgorithmFamily::DigitalSignature,
        standard_id: "FIPS 205",
        standard_title: "Stateless Hash-Based Digital Signature Standard",
        lifecycle: StandardLifecycle::Final,
        publication_date: "2024-08-13",
        source_url: NIST_FIPS_205,
    },
    AlgorithmRegistryEntry {
        canonical_id: "SLH-DSA-SHA2-256f",
        family: AlgorithmFamily::DigitalSignature,
        standard_id: "FIPS 205",
        standard_title: "Stateless Hash-Based Digital Signature Standard",
        lifecycle: StandardLifecycle::Final,
        publication_date: "2024-08-13",
        source_url: NIST_FIPS_205,
    },
    AlgorithmRegistryEntry {
        canonical_id: "SLH-DSA-SHAKE-128s",
        family: AlgorithmFamily::DigitalSignature,
        standard_id: "FIPS 205",
        standard_title: "Stateless Hash-Based Digital Signature Standard",
        lifecycle: StandardLifecycle::Final,
        publication_date: "2024-08-13",
        source_url: NIST_FIPS_205,
    },
    AlgorithmRegistryEntry {
        canonical_id: "SLH-DSA-SHAKE-128f",
        family: AlgorithmFamily::DigitalSignature,
        standard_id: "FIPS 205",
        standard_title: "Stateless Hash-Based Digital Signature Standard",
        lifecycle: StandardLifecycle::Final,
        publication_date: "2024-08-13",
        source_url: NIST_FIPS_205,
    },
    AlgorithmRegistryEntry {
        canonical_id: "SLH-DSA-SHAKE-192s",
        family: AlgorithmFamily::DigitalSignature,
        standard_id: "FIPS 205",
        standard_title: "Stateless Hash-Based Digital Signature Standard",
        lifecycle: StandardLifecycle::Final,
        publication_date: "2024-08-13",
        source_url: NIST_FIPS_205,
    },
    AlgorithmRegistryEntry {
        canonical_id: "SLH-DSA-SHAKE-192f",
        family: AlgorithmFamily::DigitalSignature,
        standard_id: "FIPS 205",
        standard_title: "Stateless Hash-Based Digital Signature Standard",
        lifecycle: StandardLifecycle::Final,
        publication_date: "2024-08-13",
        source_url: NIST_FIPS_205,
    },
    AlgorithmRegistryEntry {
        canonical_id: "SLH-DSA-SHAKE-256s",
        family: AlgorithmFamily::DigitalSignature,
        standard_id: "FIPS 205",
        standard_title: "Stateless Hash-Based Digital Signature Standard",
        lifecycle: StandardLifecycle::Final,
        publication_date: "2024-08-13",
        source_url: NIST_FIPS_205,
    },
    AlgorithmRegistryEntry {
        canonical_id: "SLH-DSA-SHAKE-256f",
        family: AlgorithmFamily::DigitalSignature,
        standard_id: "FIPS 205",
        standard_title: "Stateless Hash-Based Digital Signature Standard",
        lifecycle: StandardLifecycle::Final,
        publication_date: "2024-08-13",
        source_url: NIST_FIPS_205,
    },
];

/// Return the immutable registry entries in canonical identifier order.
pub fn entries() -> &'static [AlgorithmRegistryEntry] {
    ENTRIES
}

/// Look up an exact canonical algorithm identifier. Unknown identifiers are not guessed.
pub fn get(canonical_id: &str) -> Option<&'static AlgorithmRegistryEntry> {
    ENTRIES
        .iter()
        .find(|entry| entry.canonical_id == canonical_id)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn registry_is_versioned_and_contains_expected_final_fips_families() {
        assert_eq!(REGISTRY_VERSION, "2026.12.0");
        assert!(get("ML-KEM-768").is_some_and(|entry| {
            entry.standard_id == "FIPS 203"
                && entry.family == AlgorithmFamily::KeyEncapsulation
                && entry.lifecycle == StandardLifecycle::Final
        }));
        assert!(get("ML-DSA-65").is_some_and(|entry| entry.standard_id == "FIPS 204"));
        assert!(get("SLH-DSA-SHAKE-256f").is_some_and(|entry| entry.standard_id == "FIPS 205"));
    }

    #[test]
    fn every_entry_has_unique_id_and_normative_provenance() {
        let mut ids = HashSet::new();
        for entry in entries() {
            assert!(
                ids.insert(entry.canonical_id),
                "duplicate {}",
                entry.canonical_id
            );
            assert!(entry.source_url.starts_with("https://csrc.nist.gov/"));
            assert_eq!(entry.publication_date, "2024-08-13");
            assert_eq!(entry.lifecycle, StandardLifecycle::Final);
        }
    }

    #[test]
    fn unknown_algorithm_is_not_inferred() {
        assert!(get("UNKNOWN-PQC-ALGORITHM").is_none());
        assert!(get("ml-kem-768").is_none());
    }

    #[test]
    fn registry_covers_all_standardized_parameter_sets() {
        assert_eq!(
            entries()
                .iter()
                .filter(|entry| entry.standard_id == "FIPS 203")
                .count(),
            3
        );
        assert_eq!(
            entries()
                .iter()
                .filter(|entry| entry.standard_id == "FIPS 204")
                .count(),
            3
        );
        assert_eq!(
            entries()
                .iter()
                .filter(|entry| entry.standard_id == "FIPS 205")
                .count(),
            12
        );
    }
}
