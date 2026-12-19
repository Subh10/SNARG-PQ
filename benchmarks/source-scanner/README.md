# Source scanner benchmark

This is a reproducible, deliberately narrow benchmark for AEGIS-PQ's lexical
Rust source-reference scanner. It compares the scanner's
`source-api-reference` findings against manually reviewed package labels for
seventeen complete upstream source files pinned to immutable Git commits.

## Prepare the pinned repositories

Clone the repositories into a directory using the exact folder names below,
then check out the listed commits. The runner does not clone or access the
network.

| Local directory | Upstream repository | Pinned commit |
|---|---|---|
| `signatures` | [RustCrypto/signatures](https://github.com/RustCrypto/signatures) | `69d25bc5ba2f1512104e0341e1155801af28d053` |
| `rsa` | [RustCrypto/RSA](https://github.com/RustCrypto/RSA) | `90fb18719b3bf1bcf3ed008e7cdc73d4d68bec5b` |
| `x25519-dalek` | [dalek-cryptography/x25519-dalek](https://github.com/dalek-cryptography/x25519-dalek) | `2ddda07333e5028698d8618428c783264ae38b40` |
| `rustls-provider-rustcrypto-pq` | [ctf16/rustls-provider-rustcrypto-pq](https://github.com/ctf16/rustls-provider-rustcrypto-pq) | `ca7acfa4d980ef70a2f3ed3eac52ae198e656609` |
| `kems` | [RustCrypto/KEMs](https://github.com/RustCrypto/KEMs) | `b26db85a9b44e532a0167333ce34743b6886e22c` |
| `rustls-rustcrypto` | [RustCrypto/rustls-rustcrypto](https://github.com/RustCrypto/rustls-rustcrypto) | `69e771683955d7b32c96b11908e9a9b00f0d51fe` |

Example preparation:

```sh
mkdir -p /tmp/aegis-pq-benchmark
git clone https://github.com/RustCrypto/signatures /tmp/aegis-pq-benchmark/signatures
git -C /tmp/aegis-pq-benchmark/signatures checkout 69d25bc5ba2f1512104e0341e1155801af28d053
# Repeat for the other five repositories using the manifest pins.
```

Build the scanner from the AEGIS-PQ workspace:

```sh
cargo build --release -p aegis-pq-core --bin aegis-pq-discover
```

Run the benchmark:

```sh
python3 benchmarks/source-scanner/run.py \
  --discover-bin target/release/aegis-pq-discover \
  --repos-dir /tmp/aegis-pq-benchmark
```

The script verifies every checkout's exact HEAD commit before scanning. It
reports TP, FP, FN, precision and recall for the explicitly audited files.
It exits non-zero if any false positive or false negative is found.

## Ground-truth scope and interpretation

The reviewed labels are in `manifest.json`. Each listed file is treated as a
complete labelled unit: a detected supported package reference in that file
must appear in its expected package set. Findings outside the listed files
are ignored. A package not represented in the scanner's supported registry
cannot be measured by this benchmark.

This dataset contains seventeen complete source files across six repositories, with positive and negative examples. It is a useful
regression and reproducibility check, not a representative sample of Rust
projects. It does not establish ecosystem-wide precision, recall, specificity,
security, runtime use, cryptographic correctness, or quantum safety. True
negatives and specificity are intentionally not reported because no defensible
universe of negative package/file pairs is defined. Review the labels whenever
the pinned source revision or scanner's supported package set changes.


## First measured run — 2026-12-05

The first complete run scanned the four pinned repositories and compared the six complete audited source files against the manifest labels. Result: **5 true positives, 0 false positives, 0 false negatives; precision 1.00 and recall 1.00 within this audited-file benchmark**. Specificity is not measured because there is no defined true-negative universe. This is a small regression result, not an estimate of ecosystem-wide scanner accuracy.

- Workflow: [run 47535972053](https://github.com/Subh10/Subh10-aegis-pq/actions/runs/47535972053)
- Machine-readable result: [2026-12-05.json](results/2026-12-05.json)
- CI artifact: [benchmark result artifact](https://github.com/Subh10/Subh10-aegis-pq/actions/runs/47535972053/artifacts/15939442526)


## Expanded audited-file set — pending measurement

The benchmark now includes two additional complete upstream source files: `RustCrypto/rustls-rustcrypto/src/kx.rs` (expected `p256` and `x25519-dalek`) and `RustCrypto/KEMs/ml-kem/src/lib.rs` (expected no source API references). The latter deliberately contains crate-path examples in documentation comments; the scanner should ignore them. These labels are pinned to the commits in `manifest.json`. The expanded run must pass before publishing updated metrics; the original five-TP result above remains the only measured result until then.


## Expanded measured run — 2026-12-05

The expanded benchmark scanned six complete audited source files across six pinned upstream repositories, including an intentionally empty-label source file whose documentation examples must not be reported as code references. Result: **8 true positives, 0 false positives, 0 false negatives; precision 1.00 and recall 1.00 within this six-file audited benchmark**. Specificity remains unmeasured because no true-negative universe is defined.

- Workflow: [run 47536729182](https://github.com/Subh10/Subh10-aegis-pq/actions/runs/47536729182)
- Machine-readable result: [2026-12-05-expanded.json](results/2026-12-05-expanded.json)
- CI artifact: [benchmark result artifact](https://github.com/Subh10/Subh10-aegis-pq/actions/runs/47536729182/artifacts/15939154712)

The expanded result supersedes the four-file result only as the latest regression measurement; neither result estimates ecosystem-wide accuracy.


## Expanded 17-file corpus — measured 2026-12-05

The manifest now contains 17 complete, manually reviewed source files across six pinned upstream repositories. New positive cases cover RSA, Ed25519, ECDSA P-256/P-384, ML-DSA, ML-KEM, and X25519 references in Rustls provider and hybrid KEM implementations. Negative cases include documentation-only examples and files with no supported package paths expected.

Result: **28 true positives, 0 false positives, 0 false negatives; precision 1.00 and recall 1.00 within this 17-file audited benchmark**. Specificity remains unmeasured because no true-negative universe is defined.

- Workflow: [run 47537936568](https://github.com/Subh10/Subh10-aegis-pq/actions/runs/47537936568)
- Machine-readable result: [2026-12-05-17-file.json](results/2026-12-05-17-file.json)
- CI artifact: [benchmark result artifact](https://github.com/Subh10/Subh10-aegis-pq/actions/runs/47537936568/artifacts/15939349803)

This remains a narrow manually labelled regression benchmark, not an estimate of ecosystem-wide scanner accuracy.


## Expanded 35-file, 10-repository corpus — measured 2026-12-05

The next corpus revision adds four pinned upstream projects: RustCrypto elliptic-curves, AEADs, crypto-bigint, and traits. It expands coverage to 35 complete, manually labelled files across ten repositories. Positive source-reference cases include P-256, P-384, ML-DSA, ML-KEM, RSA, Ed25519, and X25519 package paths. Negative cases include source files where the relevant package names occur only in documentation or where no supported package path is expected.

The expanded run passed with **34 true positives, 0 false positives, and 0 false negatives**. Precision and recall are both **1.00 within this manually audited corpus**. Specificity remains unmeasured because no true-negative universe is defined.

- Workflow: [run 47538717482](https://github.com/Subh10/Subh10-aegis-pq/actions/runs/47538717482)
- Machine-readable result: [2026-12-05-35-file.json](results/2026-12-05-35-file.json)
- CI artifact: [benchmark result artifact](https://github.com/Subh10/Subh10-aegis-pq/actions/runs/47538717482/artifacts/15941010227)

These metrics apply only to the 35 explicitly reviewed complete source files across ten pinned repositories. They are not an estimate of ecosystem-wide accuracy.


## Expanded 51-file, 15-repository corpus — measured 2026-12-05

The benchmark contains 51 complete source files across 15 repositories, all checked out at immutable commit pins. The 11-file expansion adds additional negative/control cases from RustCrypto hashes, block-ciphers, password-hashes, signatures, and elliptic-curves, plus three positive Curve25519 package-reference cases in the Dalek repositories. The positive additions are `curve25519-dalek` imports in `ed25519-dalek/src/signing.rs`, `ed25519-dalek/src/hazmat.rs`, and `x25519-dalek/src/x25519.rs`. The new control files include source files whose algorithm or crate names occur only in documentation or whose code imports do not match the scanner's supported package registry. Labels were checked against the complete source files at their pinned commits.

The 51-file run passed with **38 true positives, 0 false positives, and 0 false negatives**. Precision and recall are both **1.00 within this manually audited corpus**. Specificity remains unmeasured because no true-negative universe is defined.

- Workflow: [run 47539870032](https://github.com/Subh10/Subh10-aegis-pq/actions/runs/47539870032)
- Machine-readable result summary: [2026-12-05-51-file-summary.json](results/2026-12-05-51-file-summary.json)
- Full per-file CI artifact: [benchmark artifact 15941077234](https://github.com/Subh10/Subh10-aegis-pq/actions/runs/47539870032/artifacts/15941077234)

These metrics apply only to the 51 explicitly reviewed complete source files across 15 pinned repositories. They are not an estimate of ecosystem-wide accuracy, runtime use, cryptographic correctness, or security.


## Expanded 60-file, 15-repository corpus — measured 2026-12-05

Nine additional complete source files were manually inspected at the existing immutable repository pins. Positive examples add ML-KEM references in three benchmark/test files, ML-DSA references in checkct driver and signature-verification files, an RSA reference in the RSA benchmark, and Curve25519 references in Ed25519 verification/signature modules. These additions broaden coverage across the ML-KEM, ML-DSA, RSA, and Curve25519 source paths.

The 60-file run passed with **47 true positives, 0 false positives, and 0 false negatives**. Precision and recall are both **1.00 within this manually audited corpus**. Specificity remains unmeasured because no true-negative universe is defined.

- Workflow: [run 47540127279](https://github.com/Subh10/Subh10-aegis-pq/actions/runs/47540127279)
- Machine-readable result summary: [2026-12-05-60-file-summary.json](results/2026-12-05-60-file-summary.json)
- Full per-file CI artifact: [benchmark artifact 15941207196](https://github.com/Subh10/Subh10-aegis-pq/actions/runs/47540127279/artifacts/15941207196)

These metrics apply only to the 60 explicitly reviewed complete source files across 15 pinned repositories. They are not an estimate of ecosystem-wide accuracy, runtime use, cryptographic correctness, or security.

## Synthetic negative-control benchmark

The CI workflow also runs `negative_controls.py` against a separately labelled set of
synthetic Rust source snippets. Positive controls exercise each currently supported
crate-root identifier. Negative controls place lookalike names in line/block/doc
comments, ordinary/raw/byte strings, identifiers, unknown crate names, and nested
module paths, plus unrelated Rust code.

The runner reports a binary per-fixture confusion matrix (TP/FP/FN/TN), precision,
recall, and specificity, and separately fails on package-label mismatches. The
specificity denominator is the explicit synthetic negative-control set only. These
results are regression evidence for the listed lexical cases—not an estimate of
real-world or ecosystem-wide specificity, and not evidence of semantic or runtime
cryptographic use.

The synthetic result is uploaded alongside the existing audited-upstream-file
benchmark artifact as `source-scanner-negative-controls.json`.
