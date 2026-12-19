//! Bounded, read-only discovery of Cargo workspace member manifests.
//!
//! This module reads Cargo.toml files only. It never invokes Cargo or executes project code.

use crate::cargo::{CargoDependency, parse_manifest};
use std::collections::BTreeSet;
use std::fs;
use std::path::{Component, Path, PathBuf};

const MAX_WORKSPACE_MEMBERS: usize = 2_000;
const MAX_MANIFEST_BYTES: u64 = 4 * 1024 * 1024;

/// Return declared package names for workspace roots, for anchoring lockfile graph traversal.
pub fn workspace_package_names(root: &Path) -> Result<Vec<String>, String> {
    let root = root
        .canonicalize()
        .map_err(|error| format!("cannot resolve workspace root: {error}"))?;
    if !root.is_dir() {
        return Err("workspace scan target must be a directory".into());
    }
    let root_manifest = root.join("Cargo.toml");
    let root_doc = read_manifest(&root_manifest, &root)?;
    let mut names = BTreeSet::new();
    if let Some(name) = root_doc
        .get("package")
        .and_then(toml::Value::as_table)
        .and_then(|package| package.get("name"))
        .and_then(toml::Value::as_str)
    {
        names.insert(name.to_owned());
    }
    let Some(workspace) = root_doc.get("workspace").and_then(toml::Value::as_table) else {
        return Ok(names.into_iter().collect());
    };
    let members = workspace
        .get("members")
        .and_then(toml::Value::as_array)
        .cloned()
        .unwrap_or_default();
    let excludes = workspace
        .get("exclude")
        .and_then(toml::Value::as_array)
        .cloned()
        .unwrap_or_default();
    let mut member_dirs = BTreeSet::new();
    for item in members {
        let pattern = item
            .as_str()
            .ok_or("workspace member entry must be a string")?;
        for candidate in expand_member_pattern(&root, pattern)? {
            let relative = candidate
                .strip_prefix(&root)
                .map_err(|_| "workspace member escapes root")?;
            if is_excluded(relative, &excludes) {
                continue;
            }
            let manifest = candidate.join("Cargo.toml");
            if manifest.is_file() {
                let canonical = manifest.canonicalize().map_err(|error| {
                    format!("cannot resolve workspace member manifest: {error}")
                })?;
                if !canonical.starts_with(&root) {
                    return Err("workspace member manifest resolves outside scan root".into());
                }
                member_dirs.insert(candidate);
                if member_dirs.len() > MAX_WORKSPACE_MEMBERS {
                    return Err("workspace exceeds 2,000 member limit".into());
                }
            }
        }
    }
    for directory in member_dirs {
        let document = read_manifest(&directory.join("Cargo.toml"), &root)?;
        if let Some(name) = document
            .get("package")
            .and_then(toml::Value::as_table)
            .and_then(|package| package.get("name"))
            .and_then(toml::Value::as_str)
        {
            names.insert(name.to_owned());
        }
    }
    Ok(names.into_iter().collect())
}

pub fn parse_workspace(root: &Path) -> Result<Vec<CargoDependency>, String> {
    let root = root
        .canonicalize()
        .map_err(|e| format!("cannot resolve workspace root: {e}"))?;
    if !root.is_dir() {
        return Err("workspace scan target must be a directory".into());
    }
    let root_manifest = root.join("Cargo.toml");
    let root_doc = read_manifest(&root_manifest, &root)?;
    let mut findings = Vec::new();
    let root_text =
        toml::to_string(&root_doc).map_err(|e| format!("cannot serialize root manifest: {e}"))?;
    findings.extend(parse_manifest(&root_text, "Cargo.toml").map_err(|e| e.to_string())?);

    let Some(workspace) = root_doc.get("workspace").and_then(toml::Value::as_table) else {
        findings.sort_by(|a, b| {
            (&a.evidence_path, &a.package, &a.version, a.scope.as_str()).cmp(&(
                &b.evidence_path,
                &b.package,
                &b.version,
                b.scope.as_str(),
            ))
        });
        return Ok(findings);
    };
    let members = workspace
        .get("members")
        .and_then(toml::Value::as_array)
        .cloned()
        .unwrap_or_default();
    let excludes = workspace
        .get("exclude")
        .and_then(toml::Value::as_array)
        .cloned()
        .unwrap_or_default();
    let inherited = workspace
        .get("dependencies")
        .and_then(toml::Value::as_table)
        .cloned()
        .unwrap_or_default();

    let mut member_dirs = BTreeSet::new();
    for item in members {
        let pattern = item
            .as_str()
            .ok_or("workspace member entry must be a string")?;
        for candidate in expand_member_pattern(&root, pattern)? {
            let relative = candidate
                .strip_prefix(&root)
                .map_err(|_| "workspace member escapes root")?;
            if is_excluded(relative, &excludes) {
                continue;
            }
            let manifest = candidate.join("Cargo.toml");
            if manifest.is_file() {
                let canonical = manifest
                    .canonicalize()
                    .map_err(|e| format!("cannot resolve workspace member manifest: {e}"))?;
                if !canonical.starts_with(&root) {
                    return Err("workspace member manifest resolves outside scan root".into());
                }
                member_dirs.insert(candidate);
                if member_dirs.len() > MAX_WORKSPACE_MEMBERS {
                    return Err("workspace exceeds 2,000 member limit".into());
                }
            }
        }
    }

    for directory in member_dirs {
        let manifest = directory.join("Cargo.toml");
        let mut document = read_manifest(&manifest, &root)?;
        resolve_inherited_dependencies(&mut document, &inherited)?;
        let text = toml::to_string(&document)
            .map_err(|e| format!("cannot serialize member manifest: {e}"))?;
        let relative = manifest
            .canonicalize()
            .map_err(|e| format!("cannot resolve member manifest: {e}"))?
            .strip_prefix(&root)
            .map_err(|_| "member manifest escapes workspace root")?
            .to_string_lossy()
            .replace('\\', "/");
        findings.extend(parse_manifest(&text, &relative).map_err(|e| e.to_string())?);
    }

    findings.sort_by(|a, b| {
        (&a.evidence_path, &a.package, &a.version, a.scope.as_str()).cmp(&(
            &b.evidence_path,
            &b.package,
            &b.version,
            b.scope.as_str(),
        ))
    });
    findings.dedup_by(|a, b| {
        a.evidence_path == b.evidence_path
            && a.package == b.package
            && a.version == b.version
            && a.scope == b.scope
    });
    Ok(findings)
}

fn read_manifest(path: &Path, root: &Path) -> Result<toml::Value, String> {
    let canonical = path
        .canonicalize()
        .map_err(|e| format!("cannot resolve {}: {e}", path.display()))?;
    if !canonical.starts_with(root) {
        return Err("Cargo manifest resolves outside scan root; refusing symlink escape".into());
    }
    let metadata = fs::metadata(&canonical).map_err(|e| format!("cannot inspect manifest: {e}"))?;
    if metadata.len() > MAX_MANIFEST_BYTES {
        return Err("Cargo manifest exceeds 4 MiB limit".into());
    }
    let text = fs::read_to_string(&canonical)
        .map_err(|e| format!("cannot read manifest as UTF-8: {e}"))?;
    toml::from_str(&text).map_err(|e| format!("invalid {}: {e}", path.display()))
}

fn expand_member_pattern(root: &Path, pattern: &str) -> Result<Vec<PathBuf>, String> {
    let relative = Path::new(pattern);
    if relative.is_absolute()
        || relative.components().any(|c| {
            matches!(
                c,
                Component::ParentDir | Component::RootDir | Component::Prefix(_)
            )
        })
    {
        return Err("workspace member path must stay inside the workspace root".into());
    }
    if let Some((parent, leaf)) = pattern.rsplit_once('/') {
        if leaf == "*" {
            let base = root.join(parent);
            let canonical = base
                .canonicalize()
                .map_err(|e| format!("cannot resolve workspace member pattern {}: {e}", pattern))?;
            if !canonical.starts_with(root) {
                return Err("workspace member pattern escapes root".into());
            }
            let entries = fs::read_dir(canonical)
                .map_err(|e| format!("cannot enumerate workspace member pattern: {e}"))?;
            let mut paths = Vec::new();
            for (index, entry) in entries.enumerate() {
                if index >= MAX_WORKSPACE_MEMBERS {
                    return Err("workspace member pattern exceeds 2,000 directory entries".into());
                }
                let entry =
                    entry.map_err(|e| format!("cannot read workspace member entry: {e}"))?;
                if entry.file_type().map_err(|e| e.to_string())?.is_dir() {
                    paths.push(entry.path());
                }
            }
            return Ok(paths);
        }
    }
    if pattern.contains('*') {
        return Err("only one trailing workspace wildcard segment is supported".into());
    }
    let candidate = root.join(relative);
    if !candidate.is_dir() {
        return Err(format!(
            "workspace member directory does not exist: {pattern}"
        ));
    }
    Ok(vec![candidate])
}

fn is_excluded(relative: &Path, excludes: &[toml::Value]) -> bool {
    let value = relative.to_string_lossy().replace('\\', "/");
    excludes
        .iter()
        .filter_map(toml::Value::as_str)
        .any(|pattern| {
            if let Some(prefix) = pattern.strip_suffix("/*") {
                value.starts_with(&format!("{prefix}/"))
            } else {
                value == pattern
            }
        })
}

fn resolve_inherited_dependencies(
    document: &mut toml::Value,
    inherited: &toml::map::Map<String, toml::Value>,
) -> Result<(), String> {
    let root = document
        .as_table_mut()
        .ok_or("member manifest root must be a table")?;
    for key in ["dependencies", "dev-dependencies", "build-dependencies"] {
        resolve_table(root.get_mut(key), inherited)?;
    }
    if let Some(targets) = root.get_mut("target").and_then(toml::Value::as_table_mut) {
        for target in targets
            .iter_mut()
            .map(|(_, value)| value)
            .filter_map(toml::Value::as_table_mut)
        {
            for key in ["dependencies", "dev-dependencies", "build-dependencies"] {
                resolve_table(target.get_mut(key), inherited)?;
            }
        }
    }
    Ok(())
}

fn resolve_table(
    value: Option<&mut toml::Value>,
    inherited: &toml::map::Map<String, toml::Value>,
) -> Result<(), String> {
    let Some(table) = value.and_then(toml::Value::as_table_mut) else {
        return Ok(());
    };
    for (alias, declaration) in table.iter_mut() {
        let Some(details) = declaration.as_table_mut() else {
            continue;
        };
        if details.get("workspace").and_then(toml::Value::as_bool) != Some(true) {
            continue;
        }
        let base = inherited.get(alias).ok_or_else(|| {
            format!("workspace dependency '{alias}' is not declared in [workspace.dependencies]")
        })?;
        let mut merged = match base {
            toml::Value::Table(table) => table.clone(),
            toml::Value::String(version) => {
                let mut table = toml::map::Map::new();
                table.insert("version".to_owned(), toml::Value::String(version.clone()));
                table
            }
            _ => {
                return Err(format!(
                    "workspace dependency '{alias}' has an unsupported declaration"
                ));
            }
        };
        for (key, value) in details.iter() {
            if key != "workspace" {
                merged.insert(key.clone(), value.clone());
            }
        }
        *details = merged;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn discovers_members_and_resolves_workspace_inheritance() {
        let temp =
            std::env::temp_dir().join(format!("aegis-workspace-test-{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp);
        fs::create_dir_all(temp.join("crates/app")).unwrap();
        fs::create_dir_all(temp.join("crates/ignored")).unwrap();
        fs::write(
            temp.join("Cargo.toml"),
            r#"
[workspace]
members = ["crates/*"]
exclude = ["crates/ignored"]
[workspace.dependencies]
kem-alias = { package = "ml-kem", version = "0.3.4" }
"#,
        )
        .unwrap();
        fs::write(
            temp.join("crates/app/Cargo.toml"),
            r#"
[package]
name = "app"
version = "0.1.0"
[dependencies]
kem-alias = { workspace = true }
"#,
        )
        .unwrap();
        fs::write(
            temp.join("crates/ignored/Cargo.toml"),
            "[dependencies]\nrsa = \"0.9\"\n",
        )
        .unwrap();
        let result = parse_workspace(&temp).unwrap();
        assert!(result.iter().any(|d| d.package == "ml-kem"
            && d.version.as_deref() == Some("0.3.4")
            && d.evidence_path == "crates/app/Cargo.toml"));
        assert!(!result.iter().any(|d| d.package == "rsa"));
        let _ = fs::remove_dir_all(temp);
    }

    #[test]
    fn rejects_parent_traversal_member_patterns() {
        let temp =
            std::env::temp_dir().join(format!("aegis-workspace-escape-{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp);
        fs::create_dir_all(&temp).unwrap();
        fs::write(
            temp.join("Cargo.toml"),
            "[workspace]\nmembers = [\"../outside\"]\n",
        )
        .unwrap();
        assert!(parse_workspace(&temp).is_err());
        let _ = fs::remove_dir_all(temp);
    }

    #[test]
    fn resolves_string_form_inheritance_and_target_specific_dependencies() {
        let temp =
            std::env::temp_dir().join(format!("aegis-workspace-inherit-{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp);
        fs::create_dir_all(temp.join("crates/app")).unwrap();
        fs::write(
            temp.join("Cargo.toml"),
            r#"
[workspace]
members = ["crates/app"]

[workspace.dependencies]
serde = "1"
rsa-workspace = { package = "rsa", version = "0.9" }
"#,
        )
        .unwrap();
        fs::write(
            temp.join("crates/app/Cargo.toml"),
            r#"
[package]
name = "app"
version = "0.1.0"

[dependencies]
serde = { workspace = true }

[target.'cfg(unix)'.dependencies]
rsa-workspace = { workspace = true }
"#,
        )
        .unwrap();

        let result = parse_workspace(&temp).unwrap();
        assert!(result.iter().any(|d| {
            d.package == "serde"
                && d.version.as_deref() == Some("1")
                && d.evidence_path == "crates/app/Cargo.toml"
        }));
        assert!(result.iter().any(|d| {
            d.package == "rsa"
                && d.evidence_path == "crates/app/Cargo.toml"
                && d.scope == crate::inventory::DependencyScope::TargetSpecific
        }));
        let _ = fs::remove_dir_all(temp);
    }

    #[test]
    fn rejects_unsupported_workspace_glob_patterns() {
        let temp =
            std::env::temp_dir().join(format!("aegis-workspace-glob-{}", std::process::id()));
        let _ = fs::remove_dir_all(&temp);
        fs::create_dir_all(&temp).unwrap();
        fs::write(
            temp.join("Cargo.toml"),
            "[workspace]\nmembers = [\"crates/**\"]\n",
        )
        .unwrap();
        assert!(parse_workspace(&temp).is_err());
        let _ = fs::remove_dir_all(temp);
    }
}
