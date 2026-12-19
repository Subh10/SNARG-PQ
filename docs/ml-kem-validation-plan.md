# ML-KEM Validation and Interoperability Plan

**Status:** The 25 ML-KEM-768 key-generation cases (FIPS203 keyGen, tgId 2, tcIds 26-50) passed GitHub Actions run #16. The 25 ML-KEM-768 encapsulation cases (FIPS203 encapDecap, tgId 2, tcIds 26-50) passed run #27. The 10 decapsulation cases (FIPS203 encapDecap, tgId 5, tcIds 86-95) passed stable Rust and Rust 1.87 in run #30. NIST FIPS203 decapsulation-key check (tgId 9, tcIds 126-135) and encapsulation-key check (tgId 10, tcIds 136-145) passed stable Rust and Rust 1.87 in run #31. The decapsulation VAL runner now additionally classifies expected outputs against FIPS 203's `J(z || c) = SHAKE256(z || c, 32)` fallback and asserts that the pinned group exercises both implicit-rejection and valid-decapsulation paths; these assertions passed stable Rust and Rust 1.87 in GitHub Actions run #34. An OpenSSL 3.5.10 cross-implementation harness and pinned NIST fixture driver are committed. GitHub Actions run #2 passed: OpenSSL 3.5.10 matched all 25 pinned ML-KEM-768 encapsulation and 10 decapsulation NIST expected outputs byte-for-byte. The Rust stable and Rust 1.87 CI jobs also passed in run #45. Fuzzing is not yet implemented.

## Scope

This plan extends the ML-KEM-768 evaluation in `aegis-pq-core`. It does not change the production API and does not authorize production use.

## 1. Authoritative test sources

### NIST ACVP

Use the ML-KEM procedures defined by NIST's ACVP specification for the exact FIPS 203 revision under evaluation:

- `ML-KEM / keyGen / FIPS203`: deterministic key generation from supplied seeds.
- `ML-KEM / encapDecap / FIPS203`: encapsulation and decapsulation functional testing.
- Validation tests for valid and modified ciphertexts, encapsulation-key checks, and decapsulation-key checks.
- Track the newer `FIPS203-tr1` encap/decap test revision separately; do not silently mix its schema or key-format requirements with `FIPS203`.

Official sample vector sets are available in the NIST-maintained ACVP-Server repository under `gen-val/json-files/`. This repository contains ML-KEM keyGen FIPS203 vectors and encapDecap FIPS203 and FIPS203-tr1 vectors, including prompt and expected-results JSON. The FIPS203-tr1 sample is explicitly marked `isSample: true`; the FIPS203 keyGen corpus is a non-sample validation set. Pin the upstream repository commit and each fixture blob SHA before importing any files. Do not confuse public sample/validation vectors with a successful ACVP validation of this implementation. Never synthesize expected outputs or label locally generated examples as NIST vectors.

Verified upstream corpus snapshot (NIST ACVP-Server `master` at `c719d09ba78c58c8a2083f0967c23fafb2e088bc`):
- `ML-KEM-keyGen-FIPS203/prompt.json` blob `4ac096d383c99a5c18dd34a913e0b752385225bf`
- `ML-KEM-keyGen-FIPS203/expectedResults.json` blob `3fe5231fd27b789f4600a8c5c728ab9b0fd56305`
- `ML-KEM-encapDecap-FIPS203/prompt.json` blob `2e6814300bb3b9130a2e3463a26ccab65c1b84e1`
- `ML-KEM-encapDecap-FIPS203/expectedResults.json` blob `59638619edc66321fac4c3aca324c1d670052f8b`

The pinned ML-KEM-768 encapsulation group (tgId 2, tcIds 26-50) is stored as a reduced fixture at `crates/aegis-pq-core/tests/vectors/ml_kem_768_encapsulation_fips203.json` (Git blob `110ad43d4c06247ac9054e8c8cdf3ce2c9b8e69a`). It preserves each case's `ek` and `m` inputs and expected `c` and `k` outputs. Its source prompt and expected-results files are the two pinned blobs above.
- `ML-KEM-encapDecap-FIPS203-tr1/prompt.json` blob `568124cb68bf3ef9adfe6aa0d947a3206cbfcfec`
- `ML-KEM-encapDecap-FIPS203-tr1/expectedResults.json` blob `1da1e136a343465c3a6f2c33cf6d2998d32e1b3c`

References:
- NIST ACVP ML-KEM specification: https://pages.nist.gov/ACVP/draft-celi-acvp-ml-kem.html
- NIST ACVP-Server vector directory: https://github.com/usnistgov/ACVP-Server/tree/master/gen-val/json-files
- NIST ACVP project: https://github.com/usnistgov/ACVP
- NIST FIPS 203: https://doi.org/10.6028/NIST.FIPS.203

### Independent test corpus

Assess Project Wycheproof's ML-KEM coverage as a supplementary negative/edge-case corpus. It is maintained separately from RustCrypto and is Apache-2.0 licensed at the repository level. Pin a specific commit, inspect the individual vector file's metadata and license, and record exactly which test cases are applicable before importing fixtures.

Reference: https://github.com/C2SP/wycheproof

RustCrypto's own changelog records that its ML-KEM implementation added validation against Wycheproof vectors in the 0.3.0 release. This is useful upstream evidence, but it is not evidence that AEGIS-PQ independently ran those vectors. Do not count upstream tests as AEGIS-PQ test results.

## 2. Required test layers

1. **Deterministic key generation:** execute official ACVP keyGen cases for ML-KEM-768, comparing the complete encoded key outputs byte-for-byte. The complete ML-KEM-768 group (FIPS203 tgId 2, tcIds 26-50) is now in `crates/aegis-pq-core/tests/ml_kem_keygen_vectors.rs`. It compares the public encapsulation key and the legacy expanded decapsulation-key encoding required by this vector format; that deprecated encoding is confined to this evaluation test.
2. **Encapsulation:** the 25-case ML-KEM-768 FIPS203 AFT group is implemented in `crates/aegis-pq-core/tests/ml_kem_encapsulation_vectors.rs`; it uses RustCrypto's deterministic API only behind the dedicated `ml-kem-nist-vectors` feature and compares ciphertext and shared-secret bytes. All 25 cases passed stable Rust and Rust 1.87 in GitHub Actions run #27. This test-only feature must never be enabled in production builds.
3. **Decapsulation and implicit rejection:** the 10-case ML-KEM-768 FIPS203 VAL group (tgId 5, tcIds 86-95) is committed in `crates/aegis-pq-core/tests/vectors/ml_kem_768_decapsulation_fips203.json`, with a runner in `crates/aegis-pq-core/tests/ml_kem_decapsulation_vectors.rs`. It compares decapsulated shared-secret bytes against official expected results and independently computes `J(z || c) = SHAKE256(z || c, 32)` from the final 32-byte `z` field of each expanded decapsulation key. The test asserts the corpus includes both fallback-secret cases and valid decapsulation cases. This confirms implicit-rejection behavior without exposing a validity flag. The NIST inputs use the legacy 2400-byte expanded decapsulation-key encoding; compatibility parsing is isolated to this test because RustCrypto deprecates that representation in favor of 64-byte seeds. The original 10-case runner passed run #30; the fallback-path assertions passed in run #34.
4. **Implicit rejection:** the FIPS203 decapsulation VAL group includes potentially valid and invalid ciphertexts. The runner checks the expected result against the FIPS 203 fallback derivation `J(z || c)` and requires both paths to be represented. Do not expect a conventional invalid-ciphertext error: ML-KEM decapsulation deliberately returns a pseudorandom fallback secret on this path.
5. **Encapsulation-key validation:** the 10-case ML-KEM-768 FIPS203 validation group (tgId 10, tcIds 136-145) is stored in `crates/aegis-pq-core/tests/vectors/ml_kem_768_encapsulation_key_check_fips203.json`; `ml_kem_encapsulation_key_check_vectors.rs` compares RustCrypto key parsing acceptance against NIST `testPassed` results. CI execution passed in run #31.
6. **Decapsulation-key validation:** the 10-case ML-KEM-768 FIPS203 validation group (tgId 9, tcIds 126-135) is stored in `crates/aegis-pq-core/tests/vectors/ml_kem_768_decapsulation_key_check_fips203.json`; `ml_kem_decapsulation_key_check_vectors.rs` compares RustCrypto's expanded-key parser acceptance against NIST `testPassed` results. The deprecated 2400-byte expanded format is used only in this test; prefer 64-byte seeds in product APIs. CI execution passed in run #31.
7. **Length and parameter-set boundaries:** test truncated, oversized, and cross-parameter-set inputs at AEGIS-PQ's eventual byte-parsing boundary. Confirm that malformed lengths cannot be silently truncated or reinterpreted.
8. **Interoperability:** use OpenSSL 3.5 or later as the first independent implementation. OpenSSL added ML-KEM-512/768/1024 through its provider and EVP KEM APIs in 3.5. Import the NIST fixture's raw ML-KEM-768 encapsulation and decapsulation keys using the documented `EVP_PKEY_fromdata` key parameters, then compare OpenSSL encapsulation/decapsulation outputs with the pinned NIST cases and AEGIS-PQ outputs. For deterministic encapsulation, OpenSSL exposes the test-only `ikme` KEM parameter; use it only in this isolated test harness, never in production. Pin the exact OpenSSL release/source commit and record its build configuration. Do not count an OpenSSL CLI/API smoke test as cross-implementation agreement until byte-for-byte comparisons run. A same-library round trip is not interoperability.
9. **Fuzzing:** add fuzz targets for every byte-oriented parsing/decoding boundary once those boundaries exist. Keep fuzzing distinct from conformance testing.

## 3. Important semantic distinction

A modified ML-KEM ciphertext is not generally rejected by returning an error. FIPS 203 decapsulation uses implicit rejection: the recipient derives a fallback pseudorandom shared secret. Consequently:

- A test should compare the derived secret against the official expected fallback value when supplied.
- A test must not treat successful return from decapsulation as proof that the ciphertext was valid.
- Protocols using the shared secret must authenticate the resulting channel/transcript and must not expose a validity oracle.
- Key-encoding checks are a separate validation path and can fail before decapsulation.

## 4. Implementation constraints

- Keep the existing `ml-kem-eval` feature opt-in.
- Do not enable RustCrypto's `hazmat` feature in normal builds. Its deterministic encapsulation API is explicitly marked for testing purposes.
- The `ml-kem-nist-vectors` feature enables `hazmat` only for the dedicated vector-test command in CI; do not enable it in production builds or release configurations.
- Prefer seed-based decapsulation-key construction over deprecated expanded-key encodings.
- Do not add a hand-written ML-KEM implementation or custom cryptographic encoding.
- Do not log seeds, secret keys, or shared secrets in CI output.
- Keep vector fixtures small and provenance-documented; avoid copying large corpora without a clear need.

## 5. Acceptance gates

The overall validation milestone remains in progress. It may be marked complete only after all of the following are evidenced:

- Official ACVP vector fixtures are sourced, versioned, and pass for the claimed parameter set and modes.
- Negative key checks and implicit-rejection cases pass with semantics matching FIPS 203.
- At least one independent implementation agrees on fixed test cases.
- Parsing boundaries have fuzz targets and recorded fuzzing runs.
- CI runs the conformance and regression suites without exposing secret test material.
- Results identify the exact crate version, Rust toolchain, vector revision, and test corpus commit.

Passing these tests is evidence of implementation correctness for the covered cases. It is not a cryptographic audit, side-channel assessment, FIPS 140 validation, or production-security certification.


## 6. Independent implementation reference

OpenSSL 3.5 introduced ML-KEM-512, ML-KEM-768, and ML-KEM-1024 support through its EVP key-management and KEM interfaces. Its documentation specifies raw FIPS 203 public/private key import and the encapsulation/decapsulation EVP operations. The deterministic encapsulation parameter `ikme` exists specifically to support testing and must not be used for production operations.

- ML-KEM KEM API: https://docs.openssl.org/3.5/man7/EVP_KEM-ML-KEM/
- ML-KEM key import/export: https://docs.openssl.org/3.5/man7/EVP_PKEY-ML-KEM/
- EVP encapsulation: https://docs.openssl.org/3.5/man3/EVP_PKEY_encapsulate/
- EVP decapsulation: https://docs.openssl.org/3.5/man3/EVP_PKEY_decapsulate/

Implementation added: `interop/openssl_ml_kem_harness.c` imports raw ML-KEM-768 public/private keys through OpenSSL EVP, uses the test-only `ikme` parameter for deterministic encapsulation, and executes decapsulation. `interop/run_openssl_ml_kem_vectors.py` drives all 25 pinned encapsulation cases and 10 decapsulation VAL cases, comparing OpenSSL outputs byte-for-byte with NIST expected outputs. `.github/workflows/openssl-interop.yml` builds OpenSSL from the pinned release commit `938b2b47eb2a7c2d12fd0f23aa14b560249883ca` (tag `openssl-3.5.10`) and runs the harness. GitHub Actions workflow run #2 completed successfully: all 25 encapsulation and 10 decapsulation vectors matched NIST expected outputs byte-for-byte. OpenSSL source was built from pinned commit 938b2b47eb2a7c2d12fd0f23aa14b560249883ca (tag openssl-3.5.10; tag signature was not verified). This is independent implementation agreement for the tested cases, not ACVP validation, certification, or a security audit.
