#!/usr/bin/env python3
"""Heuristic inventory of selected cryptography dependencies in Rust projects.

This tool inventories package names from Cargo.lock. It does not inspect runtime
usage or prove that a project is or is not quantum-safe.
"""
from __future__ import annotations

import html
import json
import os
import re
import sys
import tomllib
from pathlib import Path
from typing import Any

PQC_EXACT = {
    "ml-kem": "ML-KEM",
    "ml-dsa": "ML-DSA",
    "slh-dsa": "SLH-DSA",
    "fips203": "ML-KEM (FIPS 203 implementation)",
    "libcrux-ml-kem": "ML-KEM",
    "libcrux-ml-dsa": "ML-DSA",
}
CLASSICAL_EXACT = {
    "rsa": "RSA",
    "ed25519-dalek": "Ed25519",
    "x25519-dalek": "X25519",
    "p256": "NIST P-256",
    "p384": "NIST P-384",
    "p521": "NIST P-521",
    "k256": "secp256k1",
    "curve25519-dalek": "Curve25519",
}
PQC_PREFIX = ("pqcrypto-",)
LOCKFILE = "Cargo.lock"
MAX_LOCKFILE_BYTES = 64 * 1024 * 1024
MAX_MANIFEST_BYTES = 4 * 1024 * 1024
MAX_WORKSPACE_MEMBERS = 2_000
MAX_PACKAGE_ENTRIES = 250_000


def is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def read_toml(path: Path, max_bytes: int) -> dict[str, Any]:
    resolved = path.resolve(strict=True)
    if not resolved.is_file():
        raise ValueError(f"expected a regular TOML file: {path}")
    if resolved.stat().st_size > max_bytes:
        raise ValueError(f"TOML input exceeds the {max_bytes}-byte limit: {path}")
    with resolved.open("rb") as handle:
        data = tomllib.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"TOML document must contain a table: {path}")
    return data


def markdown_cell(value: object) -> str:
    """Render repository-controlled values as one safe Markdown table cell."""
    text = " ".join(str(value).split())
    return html.escape(text, quote=True).replace("|", "&#124;").replace(chr(96), "&#96;")


def resolve_scan_root(root_arg: str, checkout_root: Path | None = None) -> Path:
    checkout = (checkout_root or Path.cwd()).resolve()
    candidate = (checkout / root_arg).resolve()
    if not is_within(candidate, checkout):
        raise ValueError("scan path must remain inside the checked-out repository")
    if not candidate.is_dir():
        raise NotADirectoryError(f"scan path is not a directory: {candidate}")
    return candidate


def classify(name: str) -> tuple[str, str] | None:
    normalized = name.lower()
    if normalized in PQC_EXACT:
        return ("post-quantum", PQC_EXACT[normalized])
    if normalized.startswith(PQC_PREFIX):
        return ("post-quantum", "PQClean-derived algorithm package")
    if normalized in CLASSICAL_EXACT:
        return ("classical-public-key", CLASSICAL_EXACT[normalized])
    return None


def load_packages(root: Path) -> tuple[list[dict[str, str]], str]:
    root = root.resolve(strict=True)
    lock_path = root / LOCKFILE
    if lock_path.is_file():
        resolved_lock = lock_path.resolve(strict=True)
        if not is_within(resolved_lock, root):
            raise ValueError("Cargo.lock resolves outside the selected workspace")
        data = read_toml(resolved_lock, MAX_LOCKFILE_BYTES)
        packages = data.get("package", [])
        if not isinstance(packages, list):
            raise ValueError("Cargo.lock has an invalid package table")
        if len(packages) > MAX_PACKAGE_ENTRIES:
            raise ValueError(f"Cargo.lock exceeds the {MAX_PACKAGE_ENTRIES}-package limit")
        source = "Cargo.lock"
    else:
        manifest_path = root / "Cargo.toml"
        if not manifest_path.is_file():
            raise FileNotFoundError("Neither Cargo.lock nor Cargo.toml exists at the selected path")
        resolved_manifest = manifest_path.resolve(strict=True)
        if not is_within(resolved_manifest, root):
            raise ValueError("Cargo.toml resolves outside the selected workspace")
        manifest = read_toml(resolved_manifest, MAX_MANIFEST_BYTES)
        packages = []
        manifests = [manifest]
        workspace = manifest.get("workspace", {})
        if isinstance(workspace, dict):
            members = workspace.get("members", [])
            if isinstance(members, list):
                discovered: set[Path] = set()
                for pattern in members:
                    if not isinstance(pattern, str):
                        continue
                    for member_dir in root.glob(pattern):
                        resolved_member = member_dir.resolve()
                        if not is_within(resolved_member, root):
                            raise ValueError("workspace member resolves outside the selected workspace")
                        member_manifest = resolved_member / "Cargo.toml"
                        if member_manifest.is_file():
                            resolved_member_manifest = member_manifest.resolve(strict=True)
                            if not is_within(resolved_member_manifest, root):
                                raise ValueError("workspace member Cargo.toml resolves outside the selected workspace")
                            discovered.add(resolved_member_manifest)
                            if len(discovered) > MAX_WORKSPACE_MEMBERS:
                                raise ValueError(f"workspace exceeds the {MAX_WORKSPACE_MEMBERS}-member limit")
                for member_manifest in sorted(discovered):
                    manifests.append(read_toml(member_manifest, MAX_MANIFEST_BYTES))
            shared = workspace.get("dependencies", {})
            if isinstance(shared, dict):
                for name, spec in shared.items():
                    actual_name = spec.get("package", name) if isinstance(spec, dict) else name
                    version = spec if isinstance(spec, str) else (
                        spec.get("version", "unspecified") if isinstance(spec, dict) else "unspecified"
                    )
                    packages.append({"name": str(actual_name), "version": str(version)})
        for current_manifest in manifests:
            dependency_sections = []
            for section_name in ("dependencies", "dev-dependencies", "build-dependencies"):
                section = current_manifest.get(section_name, {})
                if isinstance(section, dict):
                    dependency_sections.append(section)
            target_sections = current_manifest.get("target", {})
            if isinstance(target_sections, dict):
                for target_config in target_sections.values():
                    if isinstance(target_config, dict):
                        for section_name in ("dependencies", "dev-dependencies", "build-dependencies"):
                            section = target_config.get(section_name, {})
                            if isinstance(section, dict):
                                dependency_sections.append(section)
            for section in dependency_sections:
                for declared_name, spec in section.items():
                    actual_name = spec.get("package", declared_name) if isinstance(spec, dict) else declared_name
                    version = spec if isinstance(spec, str) else (
                        spec.get("version", "unspecified") if isinstance(spec, dict) else "unspecified"
                    )
                    packages.append({"name": str(actual_name), "version": str(version)})
        if len(packages) > MAX_PACKAGE_ENTRIES:
            raise ValueError(f"manifest declarations exceed the {MAX_PACKAGE_ENTRIES}-entry limit")
        source = "Cargo.toml workspace manifests (unresolved declarations)"
    findings: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for package in packages:
        if not isinstance(package, dict):
            continue
        name = package.get("name")
        if not isinstance(name, str):
            continue
        match = classify(name)
        if not match:
            continue
        category, algorithm = match
        version = str(package.get("version", "unspecified"))
        key = (category, name, version)
        if key in seen:
            continue
        seen.add(key)
        findings.append({
            "category": category,
            "package": name,
            "version": version,
            "algorithm_family": algorithm,
        })
    findings.sort(key=lambda item: (item["category"], item["package"], item["version"]))
    return findings, source


def render_markdown(findings: list[dict[str, str]], source: str, root: str) -> str:
    pqc = [item for item in findings if item["category"] == "post-quantum"]
    classical = [item for item in findings if item["category"] == "classical-public-key"]
    lines = [
        "## SNARG-PQ Rust cryptography dependency inventory",
        "",
        f"- **Workspace:** {markdown_cell(root)}",
        f"- **Inventory source:** `{source}`",
        f"- **Recognized PQC entries:** {len(pqc)}",
        f"- **Selected classical public-key entries:** {len(classical)}",
        "",
        "> This is a package-name inventory, not a cryptographic audit. Dependency presence does not prove runtime use; absence does not prove absence of cryptography or quantum risk.",
        "",
    ]
    if findings:
        lines += ["| Category | Package | Version | Family |", "|---|---|---:|---|"]
        for item in findings:
            lines.append(
                f"| {markdown_cell(item['category'])} | {markdown_cell(item['package'])} | {markdown_cell(item['version'])} | {markdown_cell(item['algorithm_family'])} |"
            )
    else:
        lines.append("No packages in the current classification list were found.")
    lines.append("")
    return "\n".join(lines)


def env_value(primary: str, legacy: str, default: str) -> str:
    """Prefer the SNARG-PQ name while retaining backward compatibility."""
    return os.environ.get(primary, os.environ.get(legacy, default))


def main() -> int:
    root_arg = env_value("SNARG_PQ_SCAN_PATH", "AEGIS_PQ_SCAN_PATH", ".")
    try:
        root = resolve_scan_root(root_arg)
        findings, source = load_packages(root)
    except (OSError, RuntimeError, tomllib.TOMLDecodeError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    pqc_count = sum(item["category"] == "post-quantum" for item in findings)
    classical_count = sum(item["category"] == "classical-public-key" for item in findings)
    report = {
        "schema_version": 1,
        "scanner": "snarg-pq-rust-inventory",
        "scan_path": str(Path(root_arg)),
        "inventory_source": source,
        "limitations": [
            "Package-name matching only; runtime usage is not inspected.",
            "Classification is intentionally limited and is not exhaustive.",
            "No finding is a certification of quantum safety or vulnerability.",
        ],
        "counts": {
            "post_quantum": pqc_count,
            "selected_classical_public_key": classical_count,
        },
        "findings": findings,
    }
    report_path = Path(env_value("SNARG_PQ_REPORT", "AEGIS_PQ_REPORT", "snarg-pq-inventory.json"))
    summary_path = Path(env_value("SNARG_PQ_SUMMARY", "AEGIS_PQ_SUMMARY", "snarg-pq-inventory.md"))
    report_path.parent.mkdir(parents=True, exist_ok=True)
    summary_path.parent.mkdir(parents=True, exist_ok=True)
    report_path.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    markdown = render_markdown(findings, source, str(Path(root_arg)))
    summary_path.write_text(markdown, encoding="utf-8")
    summary_file = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_file:
        with open(summary_file, "a", encoding="utf-8") as handle:
            handle.write(markdown)
    output_file = os.environ.get("GITHUB_OUTPUT")
    if output_file:
        with open(output_file, "a", encoding="utf-8") as handle:
            handle.write(f"report={report_path}\n")
            handle.write(f"pqc-count={pqc_count}\n")
            handle.write(f"classical-count={classical_count}\n")
    print(f"SNARG-PQ inventory: {pqc_count} PQC, {classical_count} selected classical entries")
    if env_value("SNARG_PQ_FAIL_ON_CLASSICAL", "AEGIS_PQ_FAIL_ON_CLASSICAL", "false").lower() == "true" and classical_count:
        print("error: selected classical public-key dependencies detected (inventory is heuristic)", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
