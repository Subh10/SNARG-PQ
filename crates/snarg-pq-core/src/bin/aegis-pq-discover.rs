//! Local, read-only Cargo dependency evidence scanner.
//!
//! This CLI does not execute Cargo or repository code. It emits evidence, not
//! runtime-use, vulnerability, compliance, or quantum-safety conclusions.

use aegis_pq_core::cargo::{lockfile_findings, parse_lockfile_graph};
use aegis_pq_core::classification_registry::{REGISTRY_VERSION, apply_registry};
use aegis_pq_core::inventory::InventoryFinding;
use aegis_pq_core::source::parse_rust_source;
use aegis_pq_core::workspace::{parse_workspace, workspace_package_names};
use std::env;
use std::path::PathBuf;
use std::process::ExitCode;

const MAX_INPUT_BYTES: u64 = 64 * 1024 * 1024;

fn main() -> ExitCode {
    match run(env::args_os().skip(1).collect()) {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("aegis-pq-discover: {message}");
            ExitCode::from(2)
        }
    }
}

fn run(args: Vec<std::ffi::OsString>) -> Result<(), String> {
    if args.is_empty() || args[0] == "--help" || args[0] == "-h" {
        print_help();
        return Ok(());
    }
    if args.len() != 2 || args[0] != "scan" {
        return Err("expected: aegis-pq-discover scan <workspace-directory> (or --help)".into());
    }

    let requested_root = PathBuf::from(&args[1]);
    let root = requested_root
        .canonicalize()
        .map_err(|error| format!("cannot resolve scan directory: {error}"))?;
    if !root.is_dir() {
        return Err("scan target must be a directory".into());
    }

    // A lockfile remains the preferred source of resolved package records.
    // Without one, discover the root manifest and bounded workspace member manifests.
    let lockfile = root.join("Cargo.lock");
    let source_label = if lockfile.exists() {
        "Cargo.lock"
    } else {
        "Cargo workspace manifests"
    };
    let mut findings: Vec<InventoryFinding> = if lockfile.exists() {
        let canonical_input = lockfile
            .canonicalize()
            .map_err(|error| format!("cannot resolve Cargo.lock: {error}"))?;
        if !canonical_input.starts_with(&root) {
            return Err(
                "Cargo.lock resolves outside the scan directory; refusing symlink escape".into(),
            );
        }
        let metadata = std::fs::metadata(&canonical_input)
            .map_err(|error| format!("cannot inspect Cargo.lock: {error}"))?;
        if metadata.len() > MAX_INPUT_BYTES {
            return Err("Cargo.lock exceeds the 64 MiB CLI limit".into());
        }
        let input = std::fs::read_to_string(&canonical_input)
            .map_err(|error| format!("cannot read Cargo.lock as UTF-8: {error}"))?;
        let relative = canonical_input
            .strip_prefix(&root)
            .map_err(|_| "Cargo.lock is outside scan directory".to_owned())?
            .to_string_lossy()
            .replace(std::path::MAIN_SEPARATOR, "/");
        let roots = workspace_package_names(&root)?;
        if roots.is_empty() {
            lockfile_findings(&input, &relative).map_err(|error| error.to_string())?
        } else {
            let root_names: Vec<&str> = roots.iter().map(String::as_str).collect();
            parse_lockfile_graph(&input, &relative, &root_names)
                .map_err(|error| error.to_string())?
                .into_iter()
                .map(Into::into)
                .collect()
        }
    } else {
        parse_workspace(&root)?
            .into_iter()
            .map(Into::into)
            .collect()
    };
    findings.extend(scan_rust_sources(&root)?);
    apply_registry(&mut findings);
    let json = InventoryFinding::report(&findings)
        .map_err(|error| format!("cannot serialize inventory report: {error}"))?;

    println!("{json}");
    eprintln!(
        "Scanned {}: {} evidence finding(s) using registry {}; unknown package names remain unclassified.",
        source_label,
        findings.len(),
        REGISTRY_VERSION
    );
    Ok(())
}

fn scan_rust_sources(root: &std::path::Path) -> Result<Vec<InventoryFinding>, String> {
    const MAX_SOURCE_FILES: usize = 5_000;
    const MAX_VISITED_ENTRIES: usize = 20_000;
    const MAX_TOTAL_SOURCE_BYTES: u64 = 64 * 1024 * 1024;

    let mut pending = vec![root.to_path_buf()];
    let mut findings: Vec<InventoryFinding> = Vec::new();
    let mut visited = 0usize;
    let mut files = 0usize;
    let mut total_bytes = 0u64;

    while let Some(directory) = pending.pop() {
        let entries = std::fs::read_dir(&directory)
            .map_err(|error| format!("cannot read source directory: {error}"))?;
        for entry in entries {
            visited += 1;
            if visited > MAX_VISITED_ENTRIES {
                return Err("Rust source scan exceeds 20,000 filesystem-entry limit".into());
            }
            let entry = entry.map_err(|error| format!("cannot inspect source entry: {error}"))?;
            let file_type = entry
                .file_type()
                .map_err(|error| format!("cannot inspect source entry type: {error}"))?;
            let path = entry.path();
            if file_type.is_symlink() {
                continue;
            }
            if file_type.is_dir() {
                let name = entry.file_name();
                if name != ".git" && name != "target" && name != ".cargo" {
                    pending.push(path);
                }
                continue;
            }
            if !file_type.is_file() || path.extension().is_none_or(|extension| extension != "rs") {
                continue;
            }
            files += 1;
            if files > MAX_SOURCE_FILES {
                return Err("Rust source scan exceeds 5,000-file limit".into());
            }
            let canonical = path
                .canonicalize()
                .map_err(|error| format!("cannot resolve Rust source file: {error}"))?;
            if !canonical.starts_with(root) {
                continue;
            }
            let metadata = std::fs::metadata(&canonical)
                .map_err(|error| format!("cannot inspect Rust source file: {error}"))?;
            total_bytes = total_bytes.saturating_add(metadata.len());
            if metadata.len() > 16 * 1024 * 1024 || total_bytes > MAX_TOTAL_SOURCE_BYTES {
                return Err(
                    "Rust source scan exceeds per-file or 64 MiB aggregate size limit".into(),
                );
            }
            let source = std::fs::read_to_string(&canonical)
                .map_err(|error| format!("cannot read Rust source as UTF-8: {error}"))?;
            let relative = canonical
                .strip_prefix(root)
                .map_err(|_| "Rust source file is outside scan root".to_owned())?
                .to_string_lossy()
                .replace(std::path::MAIN_SEPARATOR, "/");
            let parsed = parse_rust_source(&source, &relative)
                .map_err(|error| format!("cannot scan {relative}: {error}"))?;
            findings.extend(parsed.into_iter().map(Into::into));
        }
    }
    findings.sort_by(|a, b| (&a.package, &a.evidence_path).cmp(&(&b.package, &b.evidence_path)));
    Ok(findings)
}

fn print_help() {
    println!(
        "AEGIS-PQ Discover — local Cargo evidence inventory

USAGE:
    aegis-pq-discover scan <workspace-directory>

BEHAVIOR:
    Reads Cargo.lock when present; otherwise reads the root and bounded workspace member Cargo.toml files.
    Emits a versioned JSON evidence report to stdout.
    Writes no files and does not execute Cargo, build scripts, or project code.

LIMITATIONS:
    Exact package-name matches use the bundled, provenance-backed registry.
    Unknown package names remain unclassified.
    Workspace discovery supports explicit members and one-level trailing * patterns.
    Dependency graph edges, source analysis, CBOM, SARIF, and runtime observation
    are not yet implemented."
    );
}
