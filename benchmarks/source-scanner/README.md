# Source scanner benchmark

This is a reproducible, deliberately narrow benchmark for SNARG-PQ's lexical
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
mkdir -p /tmp/snarg-pq-benchmark
git clone https://github.com/RustCrypto/signatures /tmp/snarg-pq-benchmark/signatures
git -C /tmp/snarg-pq-benchmark/signatures checkout 69d25bc5ba2f1512104e0341e1155801af28d053
# Repeat for the other five repositories using the manifest pins.
```

Build the scanner from the SNARG-PQ workspace:

```sh
cargo build --release -p snarg-pq-core --bin snarg-pq-discover
```

Run the benchmark:

```sh
python3 benchmarks/source-scanner/run.py \
  --discover-bin target/release/snarg-pq-discover \
  --repos-dir /tmp/snarg-pq-benchmark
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

## Historical benchmark measurements

The following workflow runs and artifacts were produced under the repository's
former AEGIS-PQ identity. Their URLs are retained as immutable historical
evidence and are not current installation or repository references.

- Initial benchmark, 2026-12-05: 5 TP, 0 FP, 0 FN.
  [Historical workflow](https://github.com/Subh10/Subh10-aegis-pq/actions/runs/47535972053),
  [machine-readable result](results/2026-12-05.json).
- Expanded benchmark: 8 TP, 0 FP, 0 FN.
  [Historical workflow](https://github.com/Subh10/Subh10-aegis-pq/actions/runs/47536729182),
  [machine-readable result](results/2026-12-05-expanded.json).
- 17-file corpus: 28 TP, 0 FP, 0 FN.
  [Historical workflow](https://github.com/Subh10/Subh10-aegis-pq/actions/runs/47537936568),
  [machine-readable result](results/2026-12-05-17-file.json).
- 35-file corpus: 34 TP, 0 FP, 0 FN.
  [Historical workflow](https://github.com/Subh10/Subh10-aegis-pq/actions/runs/47538717482),
  [machine-readable result](results/2026-12-05-35-file.json).
- 51-file corpus: 38 TP, 0 FP, 0 FN.
  [Historical workflow](https://github.com/Subh10/Subh10-aegis-pq/actions/runs/47539870032),
  [machine-readable result](results/2026-12-05-51-file-summary.json).
- 60-file corpus: 47 TP, 0 FP, 0 FN.
  [Historical workflow](https://github.com/Subh10/Subh10-aegis-pq/actions/runs/47540127279),
  [machine-readable result](results/2026-12-05-60-file-summary.json).

All reported metrics apply only to their explicitly reviewed files and are not
estimates of ecosystem-wide scanner accuracy. Specificity was not measured.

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
