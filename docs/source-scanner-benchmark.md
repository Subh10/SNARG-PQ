# Source scanner labelled corpus

This corpus is a small, manually labelled regression set built from short Rust source excerpts in public repositories. Each fixture is pinned to an upstream commit so the provenance can be independently checked. The fixtures are excerpts, not complete projects, and do not imply that the scanner has been run against or audited the upstream repositories as a whole.

| Fixture | Expected package | Upstream repository and pinned source |
|---|---|---|
| `ml_dsa.rs` | `ml-dsa` | [RustCrypto/signatures](https://github.com/RustCrypto/signatures/blob/69d25bc5ba2f1512104e0341e1155801af28d053/ml-dsa/benches/ml_dsa.rs) |
| `rsa.rs` | `rsa` | [RustCrypto/RSA](https://github.com/RustCrypto/RSA/blob/90fb18719b3bf1bcf3ed008e7cdc73d4d68bec5b/marvin-toolkit/src/main.rs) |
| `x25519.rs` | `x25519-dalek` | [dalek-cryptography/x25519-dalek](https://github.com/dalek-cryptography/x25519-dalek/blob/2ddda07333e5028698d8618428c783264ae38b40/benches/x25519.rs) |
| `ml_kem.rs` | `ml-kem` | [ctf16/rustls-provider-rustcrypto-pq](https://github.com/ctf16/rustls-provider-rustcrypto-pq/blob/ca7acfa4d980ef70a2f3ed3eac52ae198e656609/src/kx.rs) |

The integration test also includes a documentation-comment-only negative case. The existing synthetic lexical corpus remains separate and continues to exercise comments, strings, raw strings, unknown identifiers, and a known nested-module false positive.

## Interpretation

- The upstream excerpts provide provenance-backed positive examples for four recognized crate roots.
- The documentation-only fixture checks that crypto-looking paths inside Rust documentation comments are ignored.
- This is not a representative sample of the Rust ecosystem and is too small to support a real-world precision or recall estimate.
- It does not measure alias resolution, re-exports, macros, dynamic loading, runtime execution, or algorithm use.
- No upstream repository is being endorsed, audited, or characterized as secure by inclusion in this corpus.

## Full-file benchmark

The excerpt regression fixtures are complemented by a separate reproducible benchmark that checks out four pinned upstream repositories, verifies each checkout SHA, scans the complete audited source files, and compares source-reference findings against reviewed package labels. See [`benchmarks/source-scanner/README.md`](../benchmarks/source-scanner/README.md). The runner is offline after the clones are prepared and deliberately reports metrics only for the audited files.


The first full-file benchmark completed on 2026-12-05: 5 TP, 0 FP, 0 FN (precision 1.00; recall 1.00) across the four audited files. This result is deliberately scoped to those labels and is not an ecosystem-wide accuracy claim. See the [machine-readable result](../benchmarks/source-scanner/results/2026-12-05.json) and [workflow run](https://github.com/Subh10/Subh10-aegis-pq/actions/runs/47536130445).
