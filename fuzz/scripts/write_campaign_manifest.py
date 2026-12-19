#!/usr/bin/env python3
"""Write reproducibility metadata and hashes for an AEGIS-PQ fuzz campaign."""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import platform
import subprocess
from pathlib import Path
from typing import Mapping

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus"
DEFAULT_OUTPUT = ROOT / "campaign-metadata.json"

CAMPAIGNS = {
    "aead_open": {
        "smoke_args": ["-runs=256", "-max_len=4126", "-timeout=10", "-rss_limit_mb=2048"],
        "scheduled_args": ["-max_total_time=300", "-max_len=4126", "-timeout=10", "-rss_limit_mb=2048"],
    },
    "aead_roundtrip": {
        "smoke_args": ["-runs=256", "-max_len=4126", "-timeout=10", "-rss_limit_mb=2048"],
        "scheduled_args": ["-max_total_time=300", "-max_len=4126", "-timeout=10", "-rss_limit_mb=2048"],
    },
    "hkdf_inputs": {
        "smoke_args": ["-runs=256", "-max_len=4096", "-timeout=10", "-rss_limit_mb=2048"],
        "scheduled_args": ["-max_total_time=300", "-max_len=4096", "-timeout=10", "-rss_limit_mb=2048"],
    },
    "ml_kem_decapsulate": {
        "smoke_args": ["-runs=256", "-max_len=1088", "-timeout=10", "-rss_limit_mb=2048"],
        "scheduled_args": ["-max_total_time=300", "-max_len=1088", "-timeout=10", "-rss_limit_mb=2048"],
    },
}


def hash_corpus(corpus_root: Path) -> list[dict[str, object]]:
    entries = []
    if not corpus_root.exists():
        return entries
    for path in sorted(item for item in corpus_root.rglob("*") if item.is_file()):
        data = path.read_bytes()
        entries.append(
            {
                "path": path.relative_to(corpus_root).as_posix(),
                "size_bytes": len(data),
                "sha256": hashlib.sha256(data).hexdigest(),
            }
        )
    return entries


def build_manifest(
    corpus_root: Path,
    environment: Mapping[str, str],
    tool_versions: Mapping[str, str],
    runner_os: str,
) -> dict[str, object]:
    return {
        "schema_version": 1,
        "source_commit": environment.get("GITHUB_SHA"),
        "workflow": environment.get("GITHUB_WORKFLOW"),
        "workflow_run_id": environment.get("GITHUB_RUN_ID"),
        "workflow_run_attempt": environment.get("GITHUB_RUN_ATTEMPT"),
        "event_name": environment.get("GITHUB_EVENT_NAME"),
        "ref": environment.get("GITHUB_REF"),
        "runner_os": runner_os,
        "tool_versions": dict(sorted(tool_versions.items())),
        "campaigns": {name: CAMPAIGNS[name] for name in sorted(CAMPAIGNS)},
        "seed_corpus": hash_corpus(corpus_root),
    }


def command_version(command: list[str]) -> str:
    return subprocess.check_output(command, text=True, stderr=subprocess.STDOUT).strip()


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    args = parser.parse_args()

    versions = {
        "rustc": command_version(["rustc", "--version", "--verbose"]),
        "cargo": command_version(["cargo", "--version"]),
        "cargo_fuzz": command_version(["cargo", "fuzz", "--version"]),
        "python": platform.python_version(),
    }
    manifest = build_manifest(CORPUS, os.environ, versions, platform.platform())
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(manifest, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )


if __name__ == "__main__":
    main()
