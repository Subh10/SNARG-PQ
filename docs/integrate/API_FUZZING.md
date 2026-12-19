# Integrate API fuzzing

This directory contains bounded libFuzzer targets for the current opt-in
ML-KEM-768 → HKDF-SHA-256 → AES-256-GCM-SIV primitive API.

## Targets and input contracts

- `aead_open`: generates a fresh real ML-KEM keypair and derived key for each
  input, then supplies fuzz-controlled nonce, associated data, and ciphertext
  bytes to the public `open` API. Its input layout is a 12-byte nonce, a
  two-byte little-endian requested AAD length, then AAD and ciphertext. The
  requested AAD length is clamped to 4,096 bytes and to available input bytes.
- `aead_roundtrip`: uses the bounded input layout's AAD and trailing payload as
  associated data and plaintext, seals with a fresh generated nonce, then opens
  the ciphertext and asserts the recovered plaintext exactly matches the input.
  This deliberately reaches the authenticated-success path; it does not test
  externally supplied nonce parsing.
- `hkdf_inputs`: generates a real ML-KEM shared secret and exercises public
  HKDF derivation with fuzz-controlled salt and context, including empty and
  over-limit cases. It asserts the documented input-bound behavior.
- `ml_kem_decapsulate`: generates a real ML-KEM-768 private key and passes
  fuzz-controlled contents through the public `decapsulate` API. Inputs are
  limited to at most 1,088 bytes and mapped to the exact 1,088-byte ML-KEM-768
  ciphertext type (short inputs are zero-padded). Oversized inputs are
  rejected, not silently truncated. This exercises fixed-size ciphertext
  contents and the implementation's implicit-rejection path; it does not test
  a variable-length wire parser or malformed-length handling.

The input-layout and fixed-size normalization helpers are unit-tested in
`fuzz/src/lib.rs`. The deterministic seed corpus generator is
`fuzz/scripts/seed_corpora.py`; its separate Python unit tests live in
`fuzz/tests/test_seed_corpora.py`. The tests verify deterministic output,
all four target directories, per-target size limits, the exact 4,096-byte AAD
boundary layout, and rejection of unknown targets or oversized seeds. Both
fuzz workflows run these tests before generating corpora and starting fuzzing.
The resulting corpora are included in both smoke and scheduled workflow artifacts. Each workflow also writes `fuzz/campaign-metadata.json` before fuzzing. The manifest records the source commit, workflow/run identity, runner platform, Rust/Cargo/cargo-fuzz/Python versions, per-target libFuzzer bounds, and each seed file's relative path, size, and SHA-256. It contains no keys, plaintext, or fuzz input contents; hashes identify the exact seed files used. Both workflows upload this manifest together with corpora and crash artifacts, including on failure when the files exist. Rust
input-layout tests cover AAD boundaries 0, 255, 256, and 4,096 bytes, AAD
clamping and truncation, the AEAD hard input bound, short and exact ML-KEM
ciphertext inputs, and rejection of oversized ciphertext inputs.

The harnesses use real cryptographic APIs, not mocks. Key generation is
intentionally part of each iteration and makes these smoke campaigns slower
than pure parser fuzzing.

## Local use

Use the workflow's pinned Rust toolchain (`nightly-2026-12-08`) and
cargo-fuzz `0.13.2` for reproduction. Install those versions, then run:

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

The pull-request workflow records the Rust, Cargo, and cargo-fuzz versions,
then builds all four targets and runs short 256-input smoke campaigns after
the deterministic input-contract tests. Each libFuzzer process has a 10-second
per-input timeout and a 2,048 MiB RSS limit; the PR smoke job itself has a
15-minute GitHub Actions timeout. Both fuzz workflows pin the nightly
toolchain date and cargo-fuzz version, pin GitHub Actions to immutable commit
SHAs, and disable persisted checkout credentials. The isolated fuzz package now commits `fuzz/Cargo.lock`. Both CI workflows run
`cargo check --manifest-path fuzz/Cargo.toml --locked` before campaigns, so
manifest/lockfile drift fails rather than silently resolving a new dependency graph.
This locks Cargo's resolved package versions and registry checksums; it does not
pin the Rust compiler, operating system, native build environment, or every
external tool beyond the separately recorded workflow pins. The scheduled workflow runs up
to five minutes per target, with target-specific maximum input sizes. AEAD
targets allow 4,126-byte inputs so the 12-byte nonce, 2-byte length field,
full 4,096-byte AAD, and a 16-byte trailing payload/tag-sized suffix can fit
in one input; HKDF remains capped at 4,096 bytes and ML-KEM at 1,088 bytes.
A passing smoke or scheduled campaign is only evidence that those bounded
executions completed; it is not exhaustive fuzzing, a proof of memory safety,
a cryptographic audit, or protocol validation.

## Scope and limitations

These targets exercise selected primitive API paths only. They do not fuzz
network framing, serialization, peer authentication, replay handling,
key-directory trust, compiler behavior, or native backend internals. The
decapsulation target uses a fixed-size ciphertext type and therefore does not
test length parsing. These campaigns do not establish side-channel resistance,
FIPS validation, production readiness, or complete secret erasure.

Keep the API experimental and opt-in. Protocol implementation remains gated
on independent cryptographic and protocol review.
