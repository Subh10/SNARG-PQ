# AEGIS-PQ Integrate Fuzzing: Independent Review Brief

## Review request

Please independently review the bounded fuzzing harnesses and GitHub Actions automation for the experimental, opt-in AEGIS-PQ Integrate primitive APIs. The requested review is limited to fuzz harness quality, test coverage, workflow safety, reproducibility, and interpretation of results.

This is a request for critical findings, not an assertion that the work has been reviewed, approved, audited, or found secure.

## Scope under review

The review set is stacked on the Integrate work:

- PR #21 — bounded API fuzzing: https://github.com/Subh10/Subh10-aegis-pq/pull/21
- PR #22 — ML-KEM decapsulation ciphertext-content fuzzing: https://github.com/Subh10/Subh10-aegis-pq/pull/22
- PR #23 — scheduled extended fuzz campaigns: https://github.com/Subh10/Subh10-aegis-pq/pull/23
- PR #25 — fuzz input partitioning and target-specific bounds: https://github.com/Subh10/Subh10-aegis-pq/pull/25
- PR #26 — deterministic fuzz input contract tests: https://github.com/Subh10/Subh10-aegis-pq/pull/26
- PR #27 — pinned Rust and cargo-fuzz toolchain: https://github.com/Subh10/Subh10-aegis-pq/pull/27
- PR #28 — authenticated AEAD success-path fuzzing: https://github.com/Subh10/Subh10-aegis-pq/pull/28
- PR #29 — immutable GitHub Action pins and checkout credential hardening: https://github.com/Subh10/Subh10-aegis-pq/pull/29
- PR #30 — deterministic seed corpora and per-target input bounds: https://github.com/Subh10/Subh10-aegis-pq/pull/30
- PR #31 — deterministic seed corpus generator contract tests: https://github.com/Subh10/Subh10-aegis-pq/pull/31
- PR #32 — per-input timeout, RSS, and job-time resource guards: https://github.com/Subh10/Subh10-aegis-pq/pull/32
- PR #33 — generated fuzz dependency lockfile and `--locked` validation: https://github.com/Subh10/Subh10-aegis-pq/pull/33
- PR #34 — per-run campaign metadata, seed SHA-256 inventory, and artifact preservation: https://github.com/Subh10/Subh10-aegis-pq/pull/34

Relevant implementation files:

- `fuzz/fuzz_targets/aead_open.rs`
- `fuzz/fuzz_targets/aead_roundtrip.rs`
- `fuzz/fuzz_targets/hkdf_inputs.rs`
- `fuzz/fuzz_targets/ml_kem_decapsulate.rs`
- `fuzz/src/lib.rs`
- `fuzz/scripts/seed_corpora.py`
- `fuzz/scripts/write_campaign_manifest.py`
- `fuzz/tests/test_seed_corpora.py`
- `fuzz/tests/test_campaign_manifest.py`
- `.github/workflows/integrate-fuzz.yml`
- `.github/workflows/integrate-fuzz-scheduled.yml`
- `fuzz/Cargo.toml`
- `docs/integrate/API_FUZZING.md`

## Questions for reviewers

### Harness correctness and coverage

1. Do the harnesses actually reach the intended public API paths, and are their input transformations appropriate?
2. Are the deterministic input-layout tests sufficient, and do they correctly reflect the harness behavior and campaign maximums?
3. Do the Python seed-generator tests establish deterministic output, target coverage, and exact boundary layouts without masking defects?
4. Does `aead_open` exercise useful nonce, AAD, ciphertext, truncation, and authentication-failure cases? Are there blind spots in how the input is partitioned?
5. Does `aead_roundtrip` correctly reach the authenticated-success path and assert exact plaintext recovery, and are there worthwhile edge cases it misses?
6. Does `hkdf_inputs` meaningfully exercise empty, boundary, and over-limit salt/context cases, and are its assertions sound?
7. Does `ml_kem_decapsulate` correctly exercise fixed-length ML-KEM-768 ciphertext contents and implicit rejection? What additional tests would be valuable?
8. Are per-iteration key generation and encapsulation appropriate for these campaigns, or do they materially limit useful mutation throughput?
9. Are there missing parser, serialization, framing, stateful, concurrency, or cross-session targets that should be added later? These are not claimed to be covered today.

### Workflow and operational safety

1. Are the workflow triggers, permissions, concurrency behavior, per-input timeout, RSS limit, job timeouts, and artifact retention appropriate?
2. Are nightly Rust and cargo-fuzz installed and invoked reproducibly?
3. Are the immutable Action commit pins appropriate and correctly sourced? Is disabling checkout credential persistence sufficient for these read-only jobs?
4. Do the deterministic seed corpora meaningfully cover useful boundaries, and are the per-target maximum lengths correct?
5. Are the campaign durations and maximum input sizes sensible for CI cost and coverage?
6. Are crash artifacts and corpora captured reliably on both success and failure?
7. Does the campaign manifest capture sufficient run identity, tool versions, per-target bounds, and seed hashes to reproduce or compare a run?
8. Is the artifact upload policy adequate on both successful and failed campaigns, and are the manifest contents appropriately free of secrets or sensitive payloads?
9. Should corpus persistence, seed corpora, sanitizer settings, or scheduled execution policy be changed?

### Evidence and claims

1. Are the workflow results sufficient to support only the stated bounded-execution claims?
2. Are any documentation statements too broad or misleading?
3. What additional evidence is required before treating fuzzing as a meaningful security assurance activity?

## How to reproduce

With nightly Rust and cargo-fuzz installed:

```sh
cargo test --manifest-path fuzz/Cargo.toml --lib
cargo check --manifest-path fuzz/Cargo.toml --locked
cd fuzz
python3 -m unittest discover -s tests -p 'test_*.py'
python3 scripts/seed_corpora.py
cargo fuzz build
cargo fuzz run aead_open -- -max_total_time=60 -max_len=4126 -timeout=10 -rss_limit_mb=2048
cargo fuzz run aead_roundtrip -- -max_total_time=60 -max_len=4126 -timeout=10 -rss_limit_mb=2048
cargo fuzz run hkdf_inputs -- -max_total_time=60 -max_len=4096 -timeout=10 -rss_limit_mb=2048
cargo fuzz run ml_kem_decapsulate -- -max_total_time=60 -max_len=1088 -timeout=10 -rss_limit_mb=2048
```

The scheduled workflow runs for up to five minutes per target across four targets, with a 10-second libFuzzer per-input timeout and a 2,048 MiB RSS limit. The PR smoke job has a 15-minute GitHub Actions timeout. It generates deterministic seed corpora before each campaign and retains the resulting corpora and crash artifacts. AEAD campaigns use a 4,126-byte maximum input, HKDF uses 4,096 bytes, and fixed-size ML-KEM decapsulation uses 1,088 bytes. The scheduled workflow has a 30-minute job timeout, weekly schedule, and manual dispatch once the workflow exists on the repository's default branch. It pins Rust to `nightly-2026-12-08` and cargo-fuzz to `0.13.2`, pins checkout, toolchain-install, and artifact-upload Actions to immutable commit SHAs, disables persisted checkout credentials, and records tool versions in the run log. The fuzz package commits `fuzz/Cargo.lock`; both PR and scheduled workflows validate it with `cargo check --manifest-path fuzz/Cargo.toml --locked` before building or fuzzing. This pins Cargo's resolved package versions and registry checksums, not the complete compiler/OS/native environment.

## Current limitations — please preserve these distinctions

- The targets exercise selected primitive API paths, not a complete application protocol.
- The ML-KEM decapsulation target constructs the fixed-size 1,088-byte ML-KEM-768 ciphertext type; it does not fuzz variable-length wire parsing or malformed-length handling.
- The targets do not currently fuzz network framing, serialization, peer authentication, replay handling, key-directory trust, or native backend internals.
- A passing bounded smoke or scheduled campaign is not exhaustive fuzzing, a memory-safety proof, a cryptographic audit, protocol validation, side-channel assessment, FIPS validation, or production-readiness evidence.
- No independent review is claimed by publishing this brief.

## Requested reviewer output

Please report:

- Findings with severity and exact file/line references.
- Reproduction steps and minimized inputs for any failure.
- Coverage gaps and recommended additional targets.
- Workflow hardening recommendations.
- A clear conclusion distinguishing blockers, non-blocking improvements, and areas outside the review scope.

Please disclose relevant affiliations or conflicts and state which exact commits/PR revisions were reviewed.
