#!/usr/bin/env python3
"""Run deterministic synthetic positive/negative controls through AEGIS-PQ Discover."""
from __future__ import annotations

import argparse
import json
import subprocess
import sys
import tempfile
from pathlib import Path


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--discover-bin", required=True, type=Path)
    parser.add_argument("--fixtures", type=Path,
                        default=Path(__file__).with_name("negative_controls.json"))
    args = parser.parse_args()

    fixture_data = json.loads(args.fixtures.read_text(encoding="utf-8"))
    if fixture_data.get("schema_version") != 1:
        raise SystemExit("unsupported negative-control fixture schema")
    positive = fixture_data.get("positive", [])
    negative = fixture_data.get("negative", [])
    all_cases = [(case, True) for case in positive] + [(case, False) for case in negative]
    ids = [case.get("id") for case, _ in all_cases]
    if len(ids) != len(set(ids)) or any(not item for item in ids):
        raise SystemExit("fixture IDs must be non-empty and unique")
    if not positive or not negative:
        raise SystemExit("both positive and negative fixture sets must be non-empty")
    for case in positive:
        if not case.get("expected_package") or not case.get("source"):
            raise SystemExit(f"invalid positive fixture: {case.get('id')}")
    for case in negative:
        if not case.get("source"):
            raise SystemExit(f"invalid negative fixture: {case.get('id')}")

    details = []
    tp = fp = fn = tn = 0
    package_mismatches = []
    with tempfile.TemporaryDirectory(prefix="aegis-pq-negative-controls-") as temp:
        root = Path(temp)
        (root / "Cargo.toml").write_text(
            '[package]\nname = "aegis-pq-negative-controls"\nversion = "0.1.0"\nedition = "2021"\n',
            encoding="utf-8",
        )
        source_dir = root / "src" / "controls"
        source_dir.mkdir(parents=True)
        for case, expected_positive in all_cases:
            (source_dir / f"{case['id']}.rs").write_text(case["source"] + "\n", encoding="utf-8")

        run = subprocess.run(
            [str(args.discover_bin.resolve()), "scan", str(root)],
            check=True, capture_output=True, text=True,
        )
        report = json.loads(run.stdout)
        observed: dict[str, set[str]] = {}
        for record in report.get("findings", []):
            finding = record.get("finding", record)
            if finding.get("evidence_type") != "source-api-reference":
                continue
            evidence_path = finding.get("evidence_path") or ""
            file_path = evidence_path.split("#L", 1)[0]
            fixture_id = Path(file_path).stem
            observed.setdefault(fixture_id, set()).add(finding.get("package"))

        for case, expected_positive in all_cases:
            found = sorted(package for package in observed.get(case["id"], set()) if package)
            expected_package = case.get("expected_package")
            if expected_positive:
                if found:
                    tp += 1
                else:
                    fn += 1
                if expected_package not in found or len(found) != 1:
                    package_mismatches.append({
                        "id": case["id"], "expected_package": expected_package,
                        "detected_packages": found,
                    })
            elif found:
                fp += 1
            else:
                tn += 1
            details.append({
                "id": case["id"],
                "expected": "positive" if expected_positive else "negative",
                "expected_package": expected_package,
                "detected_packages": found,
                "result": (
                    "TP" if expected_positive and found else
                    "FN" if expected_positive else
                    "FP" if found else "TN"
                ),
            })

    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    specificity = tn / (tn + fp) if tn + fp else None
    result = {
        "schema_version": 1,
        "metric_scope": "synthetic labelled Rust source snippets only",
        "positive_fixtures": len(positive),
        "negative_fixtures": len(negative),
        "true_positive": tp,
        "false_positive": fp,
        "false_negative": fn,
        "true_negative": tn,
        "precision": precision,
        "recall": recall,
        "specificity": specificity,
        "package_mismatches": package_mismatches,
        "limitations": [
            "Synthetic fixtures are deterministic regression controls, not a representative sample of Rust projects.",
            "Specificity applies only to the explicitly listed negative snippets; it is not ecosystem-wide specificity.",
            "The scanner detects lexical crate-root references, not imports, type resolution, call reachability, runtime use, cryptographic correctness, or security."
        ],
        "cases": details,
    }
    print(json.dumps(result, indent=2, sort_keys=True))
    return 1 if fp or fn or package_mismatches else 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except subprocess.CalledProcessError as error:
        print(error.stderr or str(error), file=sys.stderr)
        raise SystemExit(2)
