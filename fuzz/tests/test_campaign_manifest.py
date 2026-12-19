"""Contract tests for the fuzz campaign evidence manifest."""

import hashlib
import tempfile
import unittest
from pathlib import Path

from scripts.write_campaign_manifest import build_manifest


class CampaignManifestTests(unittest.TestCase):
    def test_manifest_records_run_identity_tools_campaign_bounds_and_seed_hashes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            corpus = Path(directory)
            seed = corpus / "aead_open" / "boundary"
            seed.parent.mkdir()
            seed.write_bytes(b"seed-bytes")

            manifest = build_manifest(
                corpus,
                {
                    "GITHUB_SHA": "abc123",
                    "GITHUB_WORKFLOW": "Integrate API fuzz smoke",
                    "GITHUB_RUN_ID": "12345",
                    "GITHUB_RUN_ATTEMPT": "2",
                    "GITHUB_EVENT_NAME": "pull_request",
                    "GITHUB_REF": "refs/pull/34/merge",
                },
                {"cargo": "cargo 1.x", "rustc": "rustc 1.x"},
                "test-runner",
            )

        self.assertEqual(manifest["schema_version"], 1)
        self.assertEqual(manifest["source_commit"], "abc123")
        self.assertEqual(manifest["workflow_run_id"], "12345")
        self.assertEqual(manifest["workflow_run_attempt"], "2")
        self.assertEqual(manifest["runner_os"], "test-runner")
        self.assertEqual(manifest["tool_versions"]["cargo"], "cargo 1.x")
        self.assertEqual(manifest["campaigns"]["aead_open"]["smoke_args"], [
            "-runs=256", "-max_len=4126", "-timeout=10", "-rss_limit_mb=2048"
        ])
        self.assertEqual(manifest["campaigns"]["aead_open"]["scheduled_args"], [
            "-max_total_time=300", "-max_len=4126", "-timeout=10", "-rss_limit_mb=2048"
        ])
        self.assertEqual(
            manifest["seed_corpus"],
            [{
                "path": "aead_open/boundary",
                "size_bytes": 10,
                "sha256": hashlib.sha256(b"seed-bytes").hexdigest(),
            }],
        )

    def test_manifest_is_stable_for_same_inputs_and_sorts_seed_paths(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            corpus = Path(directory)
            (corpus / "z-target").mkdir()
            (corpus / "a-target").mkdir()
            (corpus / "z-target" / "seed").write_bytes(b"z")
            (corpus / "a-target" / "seed").write_bytes(b"a")
            args = (corpus, {"GITHUB_SHA": "abc"}, {"rustc": "version"}, "runner")
            first = build_manifest(*args)
            second = build_manifest(*args)

        self.assertEqual(first, second)
        self.assertEqual(
            [item["path"] for item in first["seed_corpus"]],
            ["a-target/seed", "z-target/seed"],
        )

    def test_missing_corpus_is_recorded_as_empty(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            manifest = build_manifest(
                Path(directory) / "does-not-exist", {}, {}, "runner"
            )
        self.assertEqual(manifest["seed_corpus"], [])


if __name__ == "__main__":
    unittest.main()
