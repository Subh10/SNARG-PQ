import importlib.util
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).parents[1] / "tools" / "pqc_inventory.py"
SPEC = importlib.util.spec_from_file_location("pqc_inventory", MODULE_PATH)
scanner = importlib.util.module_from_spec(SPEC)
assert SPEC.loader is not None
SPEC.loader.exec_module(scanner)


class InventoryTests(unittest.TestCase):
    def test_classification(self):
        self.assertEqual(scanner.classify("ml-kem")[0], "post-quantum")
        self.assertEqual(scanner.classify("pqcrypto-ml-kem")[0], "post-quantum")
        self.assertEqual(scanner.classify("rsa")[0], "classical-public-key")
        self.assertIsNone(scanner.classify("serde"))

    def test_lockfile_inventory_deduplicates_exact_entries(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.lock").write_text(
                'version = 3\n\n[[package]]\nname = "ml-kem"\nversion = "0.3.4"\n'
                '\n[[package]]\nname = "rsa"\nversion = "0.9.8"\n'
                '\n[[package]]\nname = "ml-kem"\nversion = "0.3.4"\n',
                encoding="utf-8",
            )
            findings, source = scanner.load_packages(root)
            self.assertEqual(source, "Cargo.lock")
            self.assertEqual(len(findings), 2)
            self.assertEqual({item["package"] for item in findings}, {"ml-kem", "rsa"})

    def test_manifest_fallback_is_labeled_unresolved(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text(
                '[dependencies]\nml-kem = "0.3"\nrsa = { version = "0.9" }\n',
                encoding="utf-8",
            )
            findings, source = scanner.load_packages(root)
            self.assertIn("unresolved", source)
            self.assertEqual(len(findings), 2)

    def test_workspace_member_manifest_is_scanned(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/*"]\n',
                encoding="utf-8",
            )
            member = root / "crates" / "core"
            member.mkdir(parents=True)
            (member / "Cargo.toml").write_text(
                '[dependencies]\nml-kem = { version = "0.3", optional = true }\n',
                encoding="utf-8",
            )
            findings, source = scanner.load_packages(root)
            self.assertIn("workspace manifests", source)
            self.assertEqual([item["package"] for item in findings], ["ml-kem"])

    def test_malformed_lockfile_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.lock").write_text("[[package]\n", encoding="utf-8")
            with self.assertRaises(Exception):
                scanner.load_packages(root)

    def test_markdown_contains_limitations(self):
        summary = scanner.render_markdown(
            [{"category": "post-quantum", "package": "ml-kem", "version": "0.3.4", "algorithm_family": "ML-KEM"}],
            "Cargo.lock",
            ".",
        )
        self.assertIn("not a cryptographic audit", summary)
        self.assertIn("ml-kem", summary)

    def test_manifest_fallback_resolves_package_alias_and_target_dependencies(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text(
                '[dependencies]\ncrypto_alias = { package = "ml-kem", version = "0.3" }\n'
                '[target."cfg(unix)".dependencies]\nrsa = "0.9"\n',
                encoding="utf-8",
            )
            findings, _ = scanner.load_packages(root)
            self.assertEqual(
                {(item["package"], item["category"]) for item in findings},
                {("ml-kem", "post-quantum"), ("rsa", "classical-public-key")},
            )

    def test_markdown_escapes_untrusted_table_values(self):
        rendered = scanner.render_markdown(
            [{"category": "post-quantum", "package": "ml-kem|\n| injected", "version": "`bad`",
              "algorithm_family": "<script>alert(1)</script>"}],
            "Cargo.lock",
            ".",
        )
        self.assertNotIn("ml-kem|", rendered)
        self.assertNotIn("<script>", rendered)
        self.assertNotIn("`bad`", rendered)
        self.assertIn("&#124;", rendered)
        self.assertIn("&#96;", rendered)

    def test_scan_root_cannot_escape_checkout(self):
        with tempfile.TemporaryDirectory() as tmp:
            checkout = Path(tmp) / "checkout"
            outside = Path(tmp) / "outside"
            checkout.mkdir()
            outside.mkdir()
            with self.assertRaises(ValueError):
                scanner.resolve_scan_root("../outside", checkout)

    def test_workspace_member_symlink_cannot_escape_root(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "workspace"
            outside = Path(tmp) / "outside"
            (root / "crates").mkdir(parents=True)
            outside.mkdir()
            (root / "Cargo.toml").write_text(
                '[workspace]\nmembers = ["crates/*"]\n', encoding="utf-8"
            )
            (outside / "Cargo.toml").write_text(
                '[dependencies]\nml-kem = "0.3"\n', encoding="utf-8"
            )
            (root / "crates" / "escape").symlink_to(outside, target_is_directory=True)
            with self.assertRaises(ValueError):
                scanner.load_packages(root)

    def test_manifest_size_limit_is_enforced(self):
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "Cargo.toml").write_text('[dependencies]\nml-kem = "0.3"\n', encoding="utf-8")
            with patch.object(scanner, "MAX_MANIFEST_BYTES", 4):
                with self.assertRaises(ValueError):
                    scanner.load_packages(root)


if __name__ == "__main__":
    unittest.main()
