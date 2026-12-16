//! Read-only parsing of Cargo manifests and lockfiles.
//!
//! Parsing never invokes Cargo, build scripts, proc macros, or repository code.
//! Manifest declarations and lockfile package records are distinct evidence.

use crate::inventory::{ClassificationRule, DependencyScope, EvidenceType, InventoryFinding};
use std::fmt;

const MAX_CARGO_INPUT_BYTES: usize = 64 * 1024 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoDependency {
    pub package: String,
    pub version: Option<String>,
    pub scope: DependencyScope,
    pub evidence_type: EvidenceType,
    pub evidence_path: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CargoParseError {
    message: String,
}

impl CargoParseError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
        }
    }
}

impl fmt::Display for CargoParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}

impl std::error::Error for CargoParseError {}

/// Parse package declarations from Cargo.toml text without resolving or executing them.
/// Supports normal, development, build, target-specific, and aliased dependencies.
pub fn parse_manifest(
    input: &str,
    evidence_path: &str,
) -> Result<Vec<CargoDependency>, CargoParseError> {
    check_input_size(input)?;
    validate_evidence_path(evidence_path)?;
    let document: toml::Value = toml::from_str(input)
        .map_err(|error| CargoParseError::new(format!("invalid Cargo.toml: {error}")))?;
    let root = document
        .as_table()
        .ok_or_else(|| CargoParseError::new("Cargo.toml root must be a table"))?;

    let mut dependencies = Vec::new();
    collect_dependency_table(
        root.get("dependencies"),
        DependencyScope::Direct,
        EvidenceType::ManifestDeclaration,
        evidence_path,
        &mut dependencies,
    );
    collect_dependency_table(
        root.get("dev-dependencies"),
        DependencyScope::Development,
        EvidenceType::ManifestDeclaration,
        evidence_path,
        &mut dependencies,
    );
    collect_dependency_table(
        root.get("build-dependencies"),
        DependencyScope::Build,
        EvidenceType::ManifestDeclaration,
        evidence_path,
        &mut dependencies,
    );

    if let Some(targets) = root.get("target").and_then(toml::Value::as_table) {
        for target in targets.values() {
            if let Some(target) = target.as_table() {
                for key in ["dependencies", "dev-dependencies", "build-dependencies"] {
                    collect_dependency_table(
                        target.get(key),
                        DependencyScope::TargetSpecific,
                        EvidenceType::ManifestDeclaration,
                        evidence_path,
                        &mut dependencies,
                    );
                }
            }
        }
    }

    dependencies.sort_by(|a, b| {
        (&a.package, &a.version, a.scope.as_str()).cmp(&(&b.package, &b.version, b.scope.as_str()))
    });
    Ok(dependencies)
}

/// Parse manifest declarations directly into explicitly unclassified evidence findings.
pub fn manifest_findings(
    input: &str,
    evidence_path: &str,
) -> Result<Vec<InventoryFinding>, CargoParseError> {
    parse_manifest(input, evidence_path).map(|items| items.into_iter().map(Into::into).collect())
}

/// Parse package records from Cargo.lock text. A package record is not proof of runtime use.
pub fn parse_lockfile(
    input: &str,
    evidence_path: &str,
) -> Result<Vec<CargoDependency>, CargoParseError> {
    check_input_size(input)?;
    validate_evidence_path(evidence_path)?;
    let document: toml::Value = toml::from_str(input)
        .map_err(|error| CargoParseError::new(format!("invalid Cargo.lock: {error}")))?;
    let packages = document
        .get("package")
        .and_then(toml::Value::as_array)
        .ok_or_else(|| CargoParseError::new("Cargo.lock must contain a package array"))?;

    let mut dependencies = Vec::with_capacity(packages.len());
    for package in packages {
        let table = package
            .as_table()
            .ok_or_else(|| CargoParseError::new("Cargo.lock package entry must be a table"))?;
        let name = table
            .get("name")
            .and_then(toml::Value::as_str)
            .filter(|name| !name.trim().is_empty())
            .ok_or_else(|| CargoParseError::new("Cargo.lock package has no valid name"))?;
        let version = table
            .get("version")
            .and_then(toml::Value::as_str)
            .filter(|version| !version.trim().is_empty())
            .ok_or_else(|| CargoParseError::new("Cargo.lock package has no valid version"))?;
        dependencies.push(CargoDependency {
            package: name.to_owned(),
            version: Some(version.to_owned()),
            scope: DependencyScope::Unknown,
            evidence_type: EvidenceType::LockfilePackage,
            evidence_path: evidence_path.to_owned(),
        });
    }
    dependencies.sort_by(|a, b| (&a.package, &a.version).cmp(&(&b.package, &b.version)));
    Ok(dependencies)
}

/// Parse Cargo.lock dependency edges and classify reachable packages by graph distance.
///
/// Workspace root package names must come from scanned workspace manifests. Cargo.lock does
/// not encode dependency kind, so this reports direct/transitive graph distance only; dev,
/// build, and target-specific distinctions remain unavailable from lockfile evidence.
pub fn parse_lockfile_graph(
    input: &str,
    evidence_path: &str,
    workspace_package_names: &[&str],
) -> Result<Vec<CargoDependency>, CargoParseError> {
    check_input_size(input)?;
    validate_evidence_path(evidence_path)?;
    let document: toml::Value = toml::from_str(input)
        .map_err(|error| CargoParseError::new(format!("invalid Cargo.lock: {error}")))?;
    let packages = document
        .get("package")
        .and_then(toml::Value::as_array)
        .ok_or_else(|| CargoParseError::new("Cargo.lock must contain a package array"))?;

    #[derive(Clone)]
    struct Node {
        name: String,
        version: String,
        source: Option<String>,
        dependencies: Vec<String>,
    }

    let mut nodes = Vec::with_capacity(packages.len());
    for package in packages {
        let table = package
            .as_table()
            .ok_or_else(|| CargoParseError::new("Cargo.lock package entry must be a table"))?;
        let name = table
            .get("name")
            .and_then(toml::Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| CargoParseError::new("Cargo.lock package has no valid name"))?;
        let version = table
            .get("version")
            .and_then(toml::Value::as_str)
            .filter(|value| !value.trim().is_empty())
            .ok_or_else(|| CargoParseError::new("Cargo.lock package has no valid version"))?;
        let source = table
            .get("source")
            .and_then(toml::Value::as_str)
            .map(str::to_owned);
        let dependencies = table
            .get("dependencies")
            .and_then(toml::Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .map(|item| {
                        item.as_str().map(str::to_owned).ok_or_else(|| {
                            CargoParseError::new("Cargo.lock dependency entry must be a string")
                        })
                    })
                    .collect::<Result<Vec<_>, _>>()
            })
            .transpose()?
            .unwrap_or_default();
        nodes.push(Node {
            name: name.to_owned(),
            version: version.to_owned(),
            source,
            dependencies,
        });
    }

    // Seed only from identified workspace package names; do not treat all path packages as roots.
    let mut distances = std::collections::BTreeMap::<usize, usize>::new();
    let mut queue = std::collections::VecDeque::new();
    for (index, node) in nodes.iter().enumerate() {
        if node.source.is_none() && workspace_package_names.contains(&node.name.as_str()) {
            queue.push_back((index, 0usize));
            distances.insert(index, 0);
        }
    }

    while let Some((index, distance)) = queue.pop_front() {
        for dependency in &nodes[index].dependencies {
            let Some((name, version, source)) = parse_lock_dependency(dependency) else {
                continue;
            };
            let matches: Vec<usize> = nodes
                .iter()
                .enumerate()
                .filter_map(|(candidate, node)| {
                    (node.name == name
                        && node.version == version
                        && source.is_none_or(|expected| node.source.as_deref() == Some(expected)))
                    .then_some(candidate)
                })
                .collect();
            // If source is omitted and multiple candidates exist, do not guess.
            if matches.len() != 1 {
                continue;
            }
            let target = matches[0];
            let next_distance = distance.saturating_add(1);
            if distances
                .get(&target)
                .is_none_or(|previous| next_distance < *previous)
            {
                distances.insert(target, next_distance);
                queue.push_back((target, next_distance));
            }
        }
    }

    let mut findings: Vec<CargoDependency> = distances
        .into_iter()
        .filter(|(_, distance)| *distance > 0)
        .map(|(index, distance)| CargoDependency {
            package: nodes[index].name.clone(),
            version: Some(nodes[index].version.clone()),
            scope: if distance == 1 {
                DependencyScope::Direct
            } else {
                DependencyScope::Transitive
            },
            evidence_type: EvidenceType::LockfilePackage,
            evidence_path: evidence_path.to_owned(),
        })
        .collect();
    findings.sort_by(|a, b| {
        (&a.package, &a.version, a.scope.as_str()).cmp(&(&b.package, &b.version, b.scope.as_str()))
    });
    Ok(findings)
}

fn parse_lock_dependency(value: &str) -> Option<(&str, &str, Option<&str>)> {
    let (name, remainder) = value.split_once(' ')?;
    if name.is_empty() {
        return None;
    }
    if let Some((version, source)) = remainder.split_once(" (") {
        let source = source.strip_suffix(')')?;
        if version.is_empty() || source.is_empty() {
            return None;
        }
        Some((name, version, Some(source)))
    } else if !remainder.is_empty() && !remainder.contains(' ') {
        Some((name, remainder, None))
    } else {
        None
    }
}

/// Parse lockfile package records directly into explicitly unclassified evidence findings.
pub fn lockfile_findings(
    input: &str,
    evidence_path: &str,
) -> Result<Vec<InventoryFinding>, CargoParseError> {
    parse_lockfile(input, evidence_path).map(|items| items.into_iter().map(Into::into).collect())
}

impl From<CargoDependency> for InventoryFinding {
    fn from(dependency: CargoDependency) -> Self {
        let package = dependency.package;
        Self {
            rule: ClassificationRule {
                rule_id: "UNCLASSIFIED".to_owned(),
                registry_version: "none".to_owned(),
                canonical_package: package.clone(),
                classification: "unclassified".to_owned(),
                source_reference: "aegis-pq:unclassified".to_owned(),
            },
            evidence_type: dependency.evidence_type,
            dependency_scope: dependency.scope,
            package,
            version: dependency.version,
            evidence_path: dependency.evidence_path,
        }
    }
}

fn collect_dependency_table(
    value: Option<&toml::Value>,
    scope: DependencyScope,
    evidence_type: EvidenceType,
    evidence_path: &str,
    output: &mut Vec<CargoDependency>,
) {
    let Some(table) = value.and_then(toml::Value::as_table) else {
        return;
    };
    for (alias, declaration) in table {
        let package = declaration
            .as_table()
            .and_then(|details| details.get("package"))
            .and_then(toml::Value::as_str)
            .unwrap_or(alias);
        let version = match declaration {
            toml::Value::String(version) => Some(version.clone()),
            toml::Value::Table(details) => details
                .get("version")
                .and_then(toml::Value::as_str)
                .map(str::to_owned),
            _ => None,
        };
        output.push(CargoDependency {
            package: package.to_owned(),
            version,
            scope,
            evidence_type,
            evidence_path: evidence_path.to_owned(),
        });
    }
}

fn check_input_size(input: &str) -> Result<(), CargoParseError> {
    if input.len() > MAX_CARGO_INPUT_BYTES {
        return Err(CargoParseError::new("Cargo input exceeds 64 MiB limit"));
    }
    Ok(())
}

fn validate_evidence_path(path: &str) -> Result<(), CargoParseError> {
    if path.trim().is_empty()
        || path.starts_with('/')
        || path.split('/').any(|part| part == "..")
        || path.contains('\\')
    {
        return Err(CargoParseError::new(
            "evidence path must be a non-empty repository-relative path",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_manifest_alias_and_dependency_scopes() {
        let input = r#"
[dependencies]
kem-alias = { package = "ml-kem", version = "0.3" }
serde = "1"

[dev-dependencies]
test-helper = { version = "2" }

[build-dependencies]
cc = "1"

[target.'cfg(unix)'.dependencies]
platform-kem = { package = "ml-kem", version = "0.3" }
"#;
        let parsed = parse_manifest(input, "Cargo.toml").unwrap();
        assert_eq!(parsed.len(), 5);
        assert!(
            parsed
                .iter()
                .any(|dep| { dep.package == "ml-kem" && dep.scope == DependencyScope::Direct })
        );
        assert!(parsed.iter().any(|dep| {
            dep.package == "ml-kem" && dep.scope == DependencyScope::TargetSpecific
        }));
        assert!(
            parsed
                .iter()
                .any(|dep| dep.scope == DependencyScope::Development)
        );
        assert!(parsed.iter().any(|dep| dep.scope == DependencyScope::Build));
        assert!(
            parsed
                .iter()
                .all(|dep| { dep.evidence_type == EvidenceType::ManifestDeclaration })
        );
    }

    #[test]
    fn parses_lockfile_packages_and_versions() {
        let input = r#"
version = 4

[[package]]
name = "ml-kem"
version = "0.3.4"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "serde"
version = "1.0.200"
"#;
        let parsed = parse_lockfile(input, "Cargo.lock").unwrap();
        assert_eq!(parsed.len(), 2);
        assert_eq!(parsed[0].package, "ml-kem");
        assert_eq!(parsed[0].version.as_deref(), Some("0.3.4"));
        assert_eq!(parsed[0].scope, DependencyScope::Unknown);
        assert_eq!(parsed[0].evidence_type, EvidenceType::LockfilePackage);
    }

    #[test]
    fn lockfile_graph_reports_direct_and_transitive_reachability() {
        let input = r#"
version = 4

[[package]]
name = "workspace-app"
version = "0.1.0"
dependencies = ["ml-kem 0.3.4"]

[[package]]
name = "ml-kem"
version = "0.3.4"
source = "registry+https://github.com/rust-lang/crates.io-index"
dependencies = ["kem-backend 0.1.0"]

[[package]]
name = "kem-backend"
version = "0.1.0"
source = "registry+https://github.com/rust-lang/crates.io-index"

[[package]]
name = "unreachable"
version = "9.9.9"
source = "registry+https://github.com/rust-lang/crates.io-index"
"#;
        let parsed = parse_lockfile_graph(input, "Cargo.lock", &["workspace-app"]).unwrap();
        assert_eq!(parsed.len(), 2);
        assert!(
            parsed
                .iter()
                .any(|item| item.package == "ml-kem" && item.scope == DependencyScope::Direct)
        );
        assert!(
            parsed
                .iter()
                .any(|item| item.package == "kem-backend"
                    && item.scope == DependencyScope::Transitive)
        );
        assert!(!parsed.iter().any(|item| item.package == "unreachable"));
    }

    #[test]
    fn lockfile_graph_does_not_guess_ambiguous_dependency_sources() {
        let input = r#"
version = 4

[[package]]
name = "workspace-app"
version = "0.1.0"
dependencies = ["shared 1.0.0"]

[[package]]
name = "shared"
version = "1.0.0"
source = "registry+https://one.invalid/index"

[[package]]
name = "shared"
version = "1.0.0"
source = "registry+https://two.invalid/index"
"#;
        let parsed = parse_lockfile_graph(input, "Cargo.lock", &["workspace-app"]).unwrap();
        assert!(parsed.is_empty());
    }

    #[test]
    fn parsed_manifest_becomes_unclassified_inventory_findings() {
        let findings =
            manifest_findings("[dependencies]\nml-kem = \"0.3\"\n", "Cargo.toml").unwrap();
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].rule.classification, "unclassified");
        assert_eq!(findings[0].evidence_type, EvidenceType::ManifestDeclaration);
        assert!(findings[0].validate().is_ok());
        let json = InventoryFinding::report(&findings).unwrap();
        assert!(json.contains("\"schema_version\": 1"));
        assert!(json.contains("\"finding_id\""));
        assert!(json.contains("\"classification\": \"unclassified\""));
    }

    #[test]
    fn rejects_invalid_toml_and_unsafe_paths() {
        assert!(parse_manifest("[dependencies", "Cargo.toml").is_err());
        assert!(parse_manifest("[dependencies]", "../Cargo.toml").is_err());
        assert!(parse_lockfile("version = 4", "Cargo.lock").is_err());
    }
}
