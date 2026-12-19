"""Contract tests for the deterministic libFuzzer seed generator."""

from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from scripts import seed_corpora


class SeedCorpusContractTests(unittest.TestCase):
    def generate(self, root: Path) -> dict[str, bytes]:
        with patch.object(seed_corpora, "CORPUS", root):
            seed_corpora.main()
        return {
            path.relative_to(root).as_posix(): path.read_bytes()
            for path in sorted(root.rglob("*"))
            if path.is_file()
        }

    def test_generation_is_deterministic_and_complete(self) -> None:
        with tempfile.TemporaryDirectory() as first, tempfile.TemporaryDirectory() as second:
            first_seeds = self.generate(Path(first))
            second_seeds = self.generate(Path(second))

        self.assertEqual(first_seeds, second_seeds)
        self.assertEqual(len(first_seeds), 15)
        self.assertEqual(
            {name.split("/", 1)[0] for name in first_seeds},
            set(seed_corpora.MAX_INPUTS),
        )

    def test_every_seed_respects_its_target_limit(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            seeds = self.generate(Path(directory))

        for name, data in seeds.items():
            target = name.split("/", 1)[0]
            with self.subTest(seed=name):
                self.assertLessEqual(len(data), seed_corpora.MAX_INPUTS[target])

    def test_full_aad_boundary_fits_campaign_input(self) -> None:
        seed = seed_corpora.aead_input(bytes([0xA5]) * 4096, bytes([0x5A]) * 16)
        self.assertEqual(len(seed), 4126)
        self.assertEqual(seed[:12], bytes(12))
        self.assertEqual(int.from_bytes(seed[12:14], "little"), 4096)
        self.assertEqual(seed[14:4110], bytes([0xA5]) * 4096)
        self.assertEqual(seed[4110:], bytes([0x5A]) * 16)

    def test_aead_generator_rejects_aad_over_limit(self) -> None:
        with self.assertRaises(ValueError):
            seed_corpora.aead_input(bytes(4097), b"")

    def test_seed_writer_rejects_unknown_target_and_oversized_seed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            with patch.object(seed_corpora, "CORPUS", Path(directory)):
                with self.assertRaises(ValueError):
                    seed_corpora.write_seed("unknown", "bad", b"x")
                with self.assertRaises(ValueError):
                    seed_corpora.write_seed("ml_kem_decapsulate", "too-large", bytes(1089))


if __name__ == "__main__":
    unittest.main()
