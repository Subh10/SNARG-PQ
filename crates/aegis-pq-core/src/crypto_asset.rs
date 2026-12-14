//! Canonical cryptographic asset graph and evidence-preserving interchange.
//! This model records observations; it does not infer runtime use or security posture.
use crate::inventory::InventoryReport;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fmt,
};

pub const SCHEMA_VERSION: u32 = 1;
pub const MAX_IMPORT_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum AssetKind {
    Package,
    Algorithm,
    Protocol,
    Certificate,
    KeyMetadata,
    Provider,
}
impl AssetKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Package => "package",
            Self::Algorithm => "algorithm",
            Self::Protocol => "protocol",
            Self::Certificate => "certificate",
            Self::KeyMetadata => "key-metadata",
            Self::Provider => "provider",
        }
    }
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum RelationshipKind {
    DependsOn,
    Implements,
    Uses,
    Protects,
    IssuedBy,
    HostedBy,
}
impl RelationshipKind {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DependsOn => "depends-on",
            Self::Implements => "implements",
            Self::Uses => "uses",
            Self::Protects => "protects",
            Self::IssuedBy => "issued-by",
            Self::HostedBy => "hosted-by",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceProvenance {
    pub evidence_id: String,
    pub source_kind: String,
    /// Repository-relative path, registry URL, endpoint identifier, or connector reference.
    pub source_uri: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub locator: Option<String>,
    /// RFC 3339 timestamp supplied by the collector; absent means unknown.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<String>,
    pub collector: String,
    pub collector_version: String,
    #[serde(default)]
    pub limitations: Vec<String>,
    /// Source-specific structured metadata retained without interpreting it as posture.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub attributes: BTreeMap<String, String>,
}
impl EvidenceProvenance {
    pub fn stable_id(
        kind: &str,
        uri: &str,
        locator: Option<&str>,
        collector: &str,
        version: &str,
    ) -> String {
        format!(
            "aegis:evidence:v1:{}:{}:{}:{}:{}",
            hex(kind.as_bytes()),
            hex(uri.as_bytes()),
            locator
                .map(|v| hex(v.as_bytes()))
                .unwrap_or_else(|| "none".into()),
            hex(collector.as_bytes()),
            hex(version.as_bytes())
        )
    }
    fn validate(&self) -> Result<(), CryptoInventoryError> {
        for (field, value) in [
            ("evidence_id", &self.evidence_id),
            ("source_kind", &self.source_kind),
            ("source_uri", &self.source_uri),
            ("collector", &self.collector),
            ("collector_version", &self.collector_version),
        ] {
            if value.trim().is_empty() {
                return Err(CryptoInventoryError::EmptyField(field));
            }
        }
        let expected = Self::stable_id(
            &self.source_kind,
            &self.source_uri,
            self.locator.as_deref(),
            &self.collector,
            &self.collector_version,
        );
        if self.evidence_id != expected {
            return Err(CryptoInventoryError::EvidenceIdentityMismatch(
                self.evidence_id.clone(),
            ));
        }
        Ok(())
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoAsset {
    pub asset_id: String,
    pub kind: AssetKind,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub algorithm_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parameter_set: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub purl: Option<String>,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
}
impl CryptoAsset {
    /// Stable transparent identifier, not a cryptographic digest.
    pub fn stable_id(
        kind: AssetKind,
        name: &str,
        version: Option<&str>,
        class: Option<&str>,
        parameters: Option<&str>,
    ) -> String {
        format!(
            "aegis:asset:v1:{}:{}:{}:{}:{}",
            kind.as_str(),
            hex(name.trim().to_ascii_lowercase().as_bytes()),
            version
                .map(|v| hex(v.as_bytes()))
                .unwrap_or_else(|| "unversioned".into()),
            class
                .map(|v| hex(v.as_bytes()))
                .unwrap_or_else(|| "unclassified".into()),
            parameters
                .map(|v| hex(v.as_bytes()))
                .unwrap_or_else(|| "unspecified".into())
        )
    }
    fn validate(&self) -> Result<(), CryptoInventoryError> {
        if self.name.trim().is_empty() {
            return Err(CryptoInventoryError::EmptyField("asset.name"));
        }
        let expected = Self::stable_id(
            self.kind,
            &self.name,
            self.version.as_deref(),
            self.algorithm_class.as_deref(),
            self.parameter_set.as_deref(),
        );
        if self.asset_id != expected {
            return Err(CryptoInventoryError::AssetIdentityMismatch(
                self.asset_id.clone(),
            ));
        }
        if self.evidence_ids.iter().any(|v| v.trim().is_empty()) {
            return Err(CryptoInventoryError::EmptyField("asset.evidence_id"));
        }
        Ok(())
    }
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AssetRelationship {
    pub from_asset_id: String,
    pub to_asset_id: String,
    pub kind: RelationshipKind,
    #[serde(default)]
    pub evidence_ids: Vec<String>,
}
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CryptoInventory {
    pub schema_version: u32,
    pub assets: Vec<CryptoAsset>,
    pub evidence: Vec<EvidenceProvenance>,
    pub relationships: Vec<AssetRelationship>,
}
impl Default for CryptoInventory {
    fn default() -> Self {
        Self {
            schema_version: SCHEMA_VERSION,
            assets: vec![],
            evidence: vec![],
            relationships: vec![],
        }
    }
}
impl CryptoInventory {
    pub fn validate(&self) -> Result<(), CryptoInventoryError> {
        if self.schema_version != SCHEMA_VERSION {
            return Err(CryptoInventoryError::UnsupportedSchema(self.schema_version));
        }
        let mut assets = BTreeSet::new();
        for a in &self.assets {
            a.validate()?;
            if !assets.insert(a.asset_id.as_str()) {
                return Err(CryptoInventoryError::DuplicateAsset(a.asset_id.clone()));
            }
        }
        let mut evidence = BTreeSet::new();
        for e in &self.evidence {
            e.validate()?;
            if !evidence.insert(e.evidence_id.as_str()) {
                return Err(CryptoInventoryError::DuplicateEvidence(
                    e.evidence_id.clone(),
                ));
            }
        }
        for a in &self.assets {
            for id in &a.evidence_ids {
                if !evidence.contains(id.as_str()) {
                    return Err(CryptoInventoryError::UnknownEvidence(id.clone()));
                }
            }
        }
        let mut edges = BTreeSet::new();
        for edge in &self.relationships {
            if edge.from_asset_id == edge.to_asset_id {
                return Err(CryptoInventoryError::SelfRelationship(
                    edge.from_asset_id.clone(),
                ));
            }
            for id in [&edge.from_asset_id, &edge.to_asset_id] {
                if !assets.contains(id.as_str()) {
                    return Err(CryptoInventoryError::UnknownAsset(id.clone()));
                }
            }
            for id in &edge.evidence_ids {
                if !evidence.contains(id.as_str()) {
                    return Err(CryptoInventoryError::UnknownEvidence(id.clone()));
                }
            }
            if !edges.insert((
                edge.from_asset_id.as_str(),
                edge.to_asset_id.as_str(),
                edge.kind,
            )) {
                return Err(CryptoInventoryError::DuplicateRelationship);
            }
        }
        Ok(())
    }
    pub fn from_json(input: &str) -> Result<Self, CryptoInventoryError> {
        if input.len() > MAX_IMPORT_BYTES {
            return Err(CryptoInventoryError::ImportTooLarge);
        }
        let value: Self = serde_json::from_str(input)
            .map_err(|e| CryptoInventoryError::InvalidJson(e.to_string()))?;
        value.validate()?;
        Ok(value)
    }
    /// Import the existing Discover schema-v1 report without changing its wire contract.
    pub fn from_discover_v1(
        input: &str,
        collector_version: &str,
    ) -> Result<Self, CryptoInventoryError> {
        if input.len() > MAX_IMPORT_BYTES {
            return Err(CryptoInventoryError::ImportTooLarge);
        }
        let report: InventoryReport = serde_json::from_str(input)
            .map_err(|e| CryptoInventoryError::InvalidJson(e.to_string()))?;
        if report.schema_version != 1 {
            return Err(CryptoInventoryError::UnsupportedSchema(
                report.schema_version,
            ));
        }
        let mut out = Self::default();
        let mut assets: BTreeMap<String, CryptoAsset> = BTreeMap::new();
        let mut evidence: BTreeMap<String, EvidenceProvenance> = BTreeMap::new();
        for record in report.findings {
            let f = record.finding;
            f.validate()
                .map_err(|e| CryptoInventoryError::InvalidJson(e.to_string()))?;
            let id = CryptoAsset::stable_id(
                AssetKind::Package,
                &f.rule.canonical_package,
                f.version.as_deref(),
                Some(&f.rule.classification),
                None,
            );
            let source_kind = f.evidence_type.as_str().to_owned();
            let collector = "aegis-pq-discover";
            let finding_id = f.finding_id();
            let locator = Some(finding_id.as_str());
            let evidence_id = EvidenceProvenance::stable_id(
                &source_kind,
                &f.evidence_path,
                locator,
                collector,
                collector_version,
            );
            let provenance = EvidenceProvenance {
                evidence_id: evidence_id.clone(),
                source_kind,
                source_uri: f.evidence_path,
                locator: locator.map(str::to_owned),
                observed_at: None,
                collector: collector.into(),
                collector_version: collector_version.into(),
                limitations: vec![
                    "Package or source evidence does not establish runtime use.".into(),
                    "Classification is not an algorithm configuration or quantum-safety verdict."
                        .into(),
                ],
                attributes: BTreeMap::from([
                    ("discover.finding_id".into(), finding_id),
                    ("discover.rule_id".into(), f.rule.rule_id.clone()),
                    (
                        "discover.registry_version".into(),
                        f.rule.registry_version.clone(),
                    ),
                    (
                        "discover.source_reference".into(),
                        f.rule.source_reference.clone(),
                    ),
                    (
                        "discover.dependency_scope".into(),
                        f.dependency_scope.as_str().into(),
                    ),
                    ("discover.reported_package".into(), f.package.clone()),
                ]),
            };
            evidence.entry(evidence_id.clone()).or_insert(provenance);
            let asset = assets.entry(id.clone()).or_insert(CryptoAsset {
                asset_id: id,
                kind: AssetKind::Package,
                name: f.rule.canonical_package,
                version: f.version,
                algorithm_class: Some(f.rule.classification),
                parameter_set: None,
                purl: None,
                evidence_ids: vec![],
            });
            if !asset.evidence_ids.contains(&evidence_id) {
                asset.evidence_ids.push(evidence_id);
            }
        }
        out.assets = assets.into_values().collect();
        out.evidence = evidence.into_values().collect();
        out.validate()?;
        Ok(out)
    }
    /// Sorts all collections and references for reproducible canonical JSON.
    pub fn to_json(&self) -> Result<String, CryptoInventoryError> {
        self.validate()?;
        let mut v = self.clone();
        v.assets.sort_by(|a, b| a.asset_id.cmp(&b.asset_id));
        v.evidence.sort_by(|a, b| a.evidence_id.cmp(&b.evidence_id));
        v.relationships.sort_by(|a, b| {
            (&a.from_asset_id, &a.to_asset_id, a.kind).cmp(&(
                &b.from_asset_id,
                &b.to_asset_id,
                b.kind,
            ))
        });
        for a in &mut v.assets {
            a.evidence_ids.sort();
        }
        for e in &mut v.relationships {
            e.evidence_ids.sort();
        }
        serde_json::to_string_pretty(&v)
            .map_err(|e| CryptoInventoryError::InvalidJson(e.to_string()))
    }
    /// CycloneDX 1.6 base-envelope projection with namespaced AEGIS properties.
    /// This is not a claim of CBOM schema conformance.
    pub fn to_cbom_projection_json(&self) -> Result<String, CryptoInventoryError> {
        self.validate()?;
        let components:Vec<serde_json::Value>=self.assets.iter().map(|a|{
            let mut props=vec![serde_json::json!({"name":"aegis:asset-kind","value":a.kind.as_str()}),
                serde_json::json!({"name":"aegis:asset-id","value":a.asset_id})];
            if let Some(c)=&a.algorithm_class{props.push(serde_json::json!({"name":"aegis:algorithm-class","value":c}));}
            if let Some(p)=&a.parameter_set{props.push(serde_json::json!({"name":"aegis:parameter-set","value":p}));}
            props.extend(a.evidence_ids.iter().map(|id|serde_json::json!({"name":"aegis:evidence-id","value":id})));
            let mut c=serde_json::json!({"type":"library","bom-ref":a.asset_id,"name":a.name,"properties":props});
            if let Some(v) = &a.version {
                c["version"] = serde_json::json!(v);
            }
            if let Some(p) = &a.purl {
                c["purl"] = serde_json::json!(p);
            }
            c
        }).collect();
        let dependencies: Vec<serde_json::Value> = self
            .assets
            .iter()
            .map(|a| {
                let targets: Vec<String> = self
                    .relationships
                    .iter()
                    .filter(|e| {
                        e.from_asset_id == a.asset_id && e.kind == RelationshipKind::DependsOn
                    })
                    .map(|e| e.to_asset_id.clone())
                    .collect();
                serde_json::json!({"ref":a.asset_id,"dependsOn":targets})
            })
            .collect();
        let doc = serde_json::json!({"bomFormat":"CycloneDX","specVersion":"1.6","version":1,"components":components,
            "dependencies":dependencies,"metadata":{"properties":[
                {"name":"aegis:profile","value":"crypto-asset-graph-v1"},
                {"name":"aegis:cbom-conformance","value":"not-asserted; validate against selected CBOM schema before compliance use"}]}});
        serde_json::to_string_pretty(&doc)
            .map_err(|e| CryptoInventoryError::InvalidJson(e.to_string()))
    }
}
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CryptoInventoryError {
    EmptyField(&'static str),
    AssetIdentityMismatch(String),
    EvidenceIdentityMismatch(String),
    DuplicateAsset(String),
    DuplicateEvidence(String),
    DuplicateRelationship,
    UnknownAsset(String),
    UnknownEvidence(String),
    SelfRelationship(String),
    UnsupportedSchema(u32),
    ImportTooLarge,
    InvalidJson(String),
}
impl fmt::Display for CryptoInventoryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EmptyField(v) => write!(f, "empty required field: {v}"),
            Self::AssetIdentityMismatch(v) => {
                write!(f, "asset ID does not match canonical identity: {v}")
            }
            Self::EvidenceIdentityMismatch(v) => {
                write!(f, "evidence ID does not match canonical provenance: {v}")
            }
            Self::DuplicateAsset(v) => write!(f, "duplicate asset: {v}"),
            Self::DuplicateEvidence(v) => write!(f, "duplicate evidence: {v}"),
            Self::DuplicateRelationship => write!(f, "duplicate asset relationship"),
            Self::UnknownAsset(v) => write!(f, "unknown asset: {v}"),
            Self::UnknownEvidence(v) => write!(f, "unknown evidence: {v}"),
            Self::SelfRelationship(v) => write!(f, "self relationship: {v}"),
            Self::UnsupportedSchema(v) => write!(f, "unsupported schema version: {v}"),
            Self::ImportTooLarge => write!(f, "import exceeds 16 MiB limit"),
            Self::InvalidJson(v) => write!(f, "invalid inventory JSON: {v}"),
        }
    }
}
impl std::error::Error for CryptoInventoryError {}
fn hex(bytes: &[u8]) -> String {
    const D: &[u8; 16] = b"0123456789abcdef";
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push(D[(b >> 4) as usize] as char);
        s.push(D[(b & 15) as usize] as char);
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::inventory::{ClassificationRule, DependencyScope, EvidenceType, InventoryFinding};
    fn fixture() -> CryptoInventory {
        let eid =
            EvidenceProvenance::stable_id("lockfile-package", "Cargo.lock", None, "test", "1");
        let a = CryptoAsset {
            asset_id: CryptoAsset::stable_id(
                AssetKind::Package,
                "ml-kem",
                Some("0.3.4"),
                Some("post-quantum"),
                None,
            ),
            kind: AssetKind::Package,
            name: "ml-kem".into(),
            version: Some("0.3.4".into()),
            algorithm_class: Some("post-quantum".into()),
            parameter_set: None,
            purl: Some("pkg:cargo/ml-kem@0.3.4".into()),
            evidence_ids: vec![eid.clone()],
        };
        CryptoInventory {
            schema_version: 1,
            assets: vec![a],
            evidence: vec![EvidenceProvenance {
                evidence_id: eid,
                source_kind: "lockfile-package".into(),
                source_uri: "Cargo.lock".into(),
                locator: None,
                observed_at: None,
                collector: "test".into(),
                collector_version: "1".into(),
                limitations: vec!["Presence is not runtime use.".into()],
                attributes: BTreeMap::new(),
            }],
            relationships: vec![],
        }
    }
    #[test]
    fn identity_is_stable_and_name_case_normalized() {
        assert_eq!(
            CryptoAsset::stable_id(AssetKind::Package, "ML-KEM", Some("0.3.4"), None, None),
            CryptoAsset::stable_id(AssetKind::Package, "ml-kem", Some("0.3.4"), None, None)
        );
    }
    #[test]
    fn rejects_evidence_id_not_bound_to_its_provenance() {
        let mut v = fixture();
        v.evidence[0].source_uri = "attacker-controlled-source".into();
        assert!(matches!(
            v.validate(),
            Err(CryptoInventoryError::EvidenceIdentityMismatch(_))
        ));
    }

    #[test]
    fn rejects_unknown_references_and_self_edges() {
        let mut v = fixture();
        let id = v.assets[0].asset_id.clone();
        v.relationships.push(AssetRelationship {
            from_asset_id: id.clone(),
            to_asset_id: "missing".into(),
            kind: RelationshipKind::Uses,
            evidence_ids: vec![],
        });
        assert!(matches!(
            v.validate(),
            Err(CryptoInventoryError::UnknownAsset(_))
        ));
        v.relationships[0].to_asset_id = id;
        assert!(matches!(
            v.validate(),
            Err(CryptoInventoryError::SelfRelationship(_))
        ));
    }
    #[test]
    fn canonical_json_round_trips_deterministically() {
        let v = fixture();
        let a = v.to_json().unwrap();
        assert_eq!(a, v.to_json().unwrap());
        assert_eq!(CryptoInventory::from_json(&a).unwrap(), v);
    }
    #[test]
    fn imports_existing_discover_v1_report() {
        let f = InventoryFinding {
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
        };
        let legacy = InventoryFinding::report(&[f]).unwrap();
        let v = CryptoInventory::from_discover_v1(&legacy, "0.1.0").unwrap();
        assert_eq!(v.assets.len(), 1);
        assert_eq!(v.evidence.len(), 1);
        assert_eq!(v.assets[0].name, "ml-kem");
        assert_eq!(
            v.evidence[0]
                .attributes
                .get("discover.rule_id")
                .map(String::as_str),
            Some("RUST-PQC-ML-KEM")
        );
        assert_eq!(
            v.evidence[0]
                .attributes
                .get("discover.registry_version")
                .map(String::as_str),
            Some("2026.12.0")
        );
        assert_eq!(
            v.evidence[0]
                .attributes
                .get("discover.dependency_scope")
                .map(String::as_str),
            Some("unknown")
        );
    }
    #[test]
    fn cbom_projection_preserves_asset_and_dependency_edges() {
        let mut v = fixture();
        let eid = EvidenceProvenance::stable_id(
            "lockfile-package",
            "Cargo.lock",
            Some("dep"),
            "test",
            "1",
        );
        v.evidence.push(EvidenceProvenance {
            evidence_id: eid.clone(),
            source_kind: "lockfile-package".into(),
            source_uri: "Cargo.lock".into(),
            locator: Some("dep".into()),
            observed_at: None,
            collector: "test".into(),
            collector_version: "1".into(),
            limitations: vec![],
            attributes: BTreeMap::new(),
        });
        let target = CryptoAsset {
            asset_id: CryptoAsset::stable_id(AssetKind::Package, "dep", Some("1.0"), None, None),
            kind: AssetKind::Package,
            name: "dep".into(),
            version: Some("1.0".into()),
            algorithm_class: None,
            parameter_set: None,
            purl: Some("pkg:cargo/dep@1.0".into()),
            evidence_ids: vec![eid.clone()],
        };
        let from = v.assets[0].asset_id.clone();
        let to = target.asset_id.clone();
        v.assets.push(target);
        v.relationships.push(AssetRelationship {
            from_asset_id: from,
            to_asset_id: to,
            kind: RelationshipKind::DependsOn,
            evidence_ids: vec![eid],
        });
        let doc: serde_json::Value =
            serde_json::from_str(&v.to_cbom_projection_json().unwrap()).unwrap();
        assert_eq!(doc["bomFormat"], "CycloneDX");
        assert_eq!(doc["specVersion"], "1.6");
        assert_eq!(doc["components"].as_array().unwrap().len(), 2);
        assert_eq!(
            doc["dependencies"][0]["dependsOn"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
    }
    #[test]
    fn rejects_oversized_import() {
        assert!(matches!(
            CryptoInventory::from_json(&" ".repeat(MAX_IMPORT_BYTES + 1)),
            Err(CryptoInventoryError::ImportTooLarge)
        ));
    }
}
