#!/usr/bin/env python3
"""Compare AEGIS-PQ source-reference findings with audited upstream file labels.

No network access or repository cloning is performed. Prepare local clones at the
pinned commits listed in the manifest, then point this script at that directory.
"""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path


def git_output(repo: Path, *args: str) -> str:
    result = subprocess.run(
        ["git", "-C", str(repo), *args],
        check=True,
        capture_output=True,
        text=True,
    )
    return result.stdout.strip()


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--discover-bin", required=True, type=Path,
                        help="built aegis-pq-discover executable")
    parser.add_argument("--repos-dir", required=True, type=Path,
                        help="directory containing the local pinned repository clones")
    parser.add_argument("--manifest", type=Path,
                        default=Path(__file__).with_name("manifest.json"))
    args = parser.parse_args()

    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    if manifest.get("schema_version") != 1:
        raise SystemExit("unsupported benchmark manifest schema_version")
    tp = fp = fn = 0
    details = []

    for item in manifest["repositories"]:
        repo = (args.repos_dir / item["local_dir"]).resolve()
        if not repo.is_dir():
            raise SystemExit(f"missing local repository: {repo}")
        actual_commit = git_output(repo, "rev-parse", "HEAD")
        if actual_commit != item["commit"]:
            raise SystemExit(
                f"{item['name']} is at {actual_commit}, expected pinned {item['commit']}"
            )
        run = subprocess.run(
            [str(args.discover_bin.resolve()), "scan", str(repo)],
            check=True, capture_output=True, text=True,
        )
        report = json.loads(run.stdout)
        observed = set()
        source_records = []
        for record in report.get("findings", []):
            finding = record.get("finding", record)
            if finding.get("evidence_type") == "source-api-reference":
                evidence_path = finding.get("evidence_path") or ""
                # The CLI appends #L<line>; benchmark labels are file-level.
                observed.add((evidence_path.split("#L", 1)[0], finding.get("package")))
                source_records.append({
                    "evidence_path": finding.get("evidence_path"),
                    "package": finding.get("package"),
                })

        for audited in item["audited_files"]:
            path = audited["path"]
            expected = {(path, package) for package in audited["expected_packages"]}
            actual = {(p, package) for p, package in observed if p == path}
            file_tp = len(expected & actual)
            file_fp = len(actual - expected)
            file_fn = len(expected - actual)
            tp += file_tp
            fp += file_fp
            fn += file_fn
            details.append({
                "repository": item["name"],
                "file": path,
                "expected": sorted(package for _, package in expected),
                "detected": sorted(package for _, package in actual),
                "evidence": [
                    finding for finding in source_records
                    if finding["evidence_path"].split("#L", 1)[0] == path
                ],
                "true_positive": file_tp,
                "false_positive": file_fp,
                "false_negative": file_fn,
            })

    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    result = {
        "schema_version": 1,
        "metric_scope": "audited files only",
        "true_positive": tp,
        "false_positive": fp,
        "false_negative": fn,
        "precision": precision,
        "recall": recall,
        "specificity": None,
        "true_negative": None,
        "note": "No true-negative universe is defined; do not infer ecosystem-wide accuracy.",
        "files": details,
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if fp or fn else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except subprocess.CalledProcessError as error:
        print(error.stderr or str(error), file=sys.stderr)
        raise SystemExit(2)
