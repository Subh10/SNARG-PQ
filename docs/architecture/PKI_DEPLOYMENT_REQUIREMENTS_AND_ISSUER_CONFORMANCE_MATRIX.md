# PKI Deployment Requirements and Issuer Conformance Matrix

**Status:** Draft requirements baseline; deployment-specific values remain open  
**Parent:** G1 Production Trust Infrastructure & Independent Security Readiness  
**Depends on:** `PRODUCTION_PKI_OPTIONS_AND_SOVEREIGN_TRUST_ARCHITECTURE.md`  
**Scope:** Requirements and repeatable conformance plan for workload attestation, certificate issuance, trust distribution, revocation, and operational recovery

## 1. Purpose

This document converts the G1 architecture proposal into a testable requirements baseline. It does not select a CA product, claim a deployment profile is already supported, or authorize production dispatch.

The same conformance suite must be applied to SPIRE/SPIFFE (attestation and SVID integration), Vault PKI, Smallstep step-ca, and any cloud-managed CA adapter. These systems do not provide identical functions; score each only against the responsibilities it actually performs. A workload attestor is not scored as a CA, and a CA is not scored as an authorization engine.

## 2. Deployment profiles

The product must preserve a common security contract across these deployment profiles:

| Profile | Control-plane ownership | Connectivity assumption | Required PKI posture |
|---|---|---|---|
| Shared SaaS | AEGIS operator, with tenant isolation | Connected service; regional dependencies possible | Tenant-separated trust domains and issuer policy; no cross-tenant trust or authorization |
| Dedicated single-tenant | Customer or contracted operator | Connected, private network, or restricted egress | Dedicated trust domain and independently governed issuer; customer-specific key custody options |
| Customer-managed sovereign / on-prem | Customer | May be disconnected from public cloud | Customer-controlled root and issuing hierarchy; no mandatory hyperscaler control plane |
| Air-gapped / disconnected | Customer | No continuous external connectivity | Offline trust distribution and renewal/recovery procedures; bounded certificate lifetime and explicitly documented revocation limitations |

**No profile is declared supported solely by this table.** Support requires successful deployment, isolation, failure, recovery, and operational acceptance tests in the target environment.

## 3. Requirements catalogue

Priority meanings: **P0** blocks production use; **P1** required before broad enterprise rollout; **P2** hardening or deployment-specific capability. All requirements below need an owner, evidence artifact, and pass/fail result before being marked accepted.

| ID | Priority | Requirement | Acceptance evidence |
|---|---|---|---|
| PKI-001 | P0 | Root CA key is offline or protected by a customer-approved HSM and separated from online workload issuance. | Ceremony record, architecture, access-control review, and key-custody test |
| PKI-002 | P0 | Root/intermediate hierarchy, path length, name constraints, EKU, key usage, and permitted algorithms are explicitly defined. | Signed certificate profile and positive/negative chain-validation tests |
| PKI-003 | P0 | Issuance requires authenticated workload attestation or a separately approved enrollment authority. | Unauthorized CSR and spoofed identity tests are denied |
| PKI-004 | P0 | Tenant, environment, trust domain, workload identity, and issuer are derived from trusted server-side registration/attestation, not caller or model claims. | Cross-tenant and cross-environment issuance tests |
| PKI-005 | P0 | AEGIS verifier profile pins exact immutable tenant/environment/profile/version/trust-anchor identity. | Exact-version tests; no latest fallback; peer-chain cannot select anchor |
| PKI-006 | P0 | Certificate identity format and normalization are explicit. DNS-SAN and SPIFFE URI SAN must not be silently conflated. | Canonicalization, duplicate SAN, wildcard, malformed SAN and identity-substitution tests |
| PKI-007 | P0 | Certificate renewal cannot silently change tenant, workload subject, issuer trust domain, or verifier-profile binding. | Renewal and rotation continuity/negative tests |
| PKI-008 | P0 | Revocation/disable semantics have a measurable maximum freshness bound and fail-closed behavior for consequential dispatch. | Timed propagation tests, stale-cache tests, CA/status outage tests |
| PKI-009 | P0 | Issuer/profile/workload/certificate emergency disable is enforced at dispatch, independent of certificate cache freshness. | Concurrent revocation-versus-dispatch test and post-revocation denial |
| PKI-010 | P0 | Root/intermediate compromise and trust rollover procedures are documented and rehearsed. | Tabletop plus lab trust rollover with old-profile denial |
| PKI-011 | P0 | Private signing keys are never stored in application databases, logs, source control, or ordinary certificate metadata. | Storage inspection, secret scanning, HSM/KMS integration evidence |
| PKI-012 | P0 | Production PKI algorithms and TLS algorithms are inventoried separately, including CA signatures, certificate signatures, leaf keys, TLS key exchange, and HSM support. | End-to-end algorithm matrix and interoperability evidence |
| PKI-013 | P0 | No consequential operation uses TLS early data/0-RTT. | Configuration assertion and replay/early-data negative test |
| PKI-014 | P0 | Certificate validation is performed by the configured verifier instance; caller-provided chain data cannot establish trust. | Opaque authenticated-connection API and wrong-anchor/root-omission tests |
| PKI-015 | P1 | Issuance, renewal, revocation, profile changes, and administrator actions are append-only auditable with actor and tenant context. | Audit completeness, tenant isolation, tamper-resistance tests |
| PKI-016 | P1 | Issuer and verifier-profile HA, backup, restore, and disaster recovery are tested. | Recovery-time and recovery-point evidence; restore drill |
| PKI-017 | P1 | Certificate lifetimes, renewal lead times, overlap windows, and clock-skew tolerances are bounded and configured per profile. | Expiry/renewal boundary tests and clock-skew test report |
| PKI-018 | P1 | CA/HSM/API outages have documented issuance, renewal, dispatch, and recovery behavior. | Fault injection and recovery runbook execution |
| PKI-019 | P1 | Workload attestation covers each supported runtime class (Kubernetes, VM, bare metal, container, edge, etc.) using approved attestors. | Per-platform attestation tests; unsupported platform denied |
| PKI-020 | P1 | Trust bundles and verifier profiles are distributed with authenticated versioning and rollback protection. | Tampered, stale, downgraded, wrong-tenant bundle tests |
| PKI-021 | P1 | Issuer implementation is replaceable behind a stable adapter contract and conformance suite. | Two independent adapter implementations pass shared tests |
| PKI-022 | P1 | Customer-controlled sovereign deployment can operate without mandatory vendor cloud control plane or telemetry egress. | Network-deny deployment test and outbound dependency inventory |
| PKI-023 | P1 | Administrative separation of duties covers root ceremony, intermediate operation, workload registration, and AEGIS authorization administration. | Role matrix and negative privilege tests |
| PKI-024 | P1 | Logs and telemetry exclude private keys, bearer credentials, sensitive CSR material, and unneeded certificate subject data. | Log review and automated secret/data leakage tests |
| PKI-025 | P2 | HSM/KMS vendor and firmware combinations are tested for required signing, backup, restore, failover, and audit functions. | Vendor/model/firmware qualification record |
| PKI-026 | P2 | Disconnected deployments have controlled trust-bundle update, emergency revocation distribution, and certificate renewal workflows. | Air-gap transfer ceremony and stale-bundle denial tests |

## 4. Responsibility boundaries

| Capability | SPIRE / SPIFFE | Vault PKI | step-ca | Cloud private CA | AEGIS |
|---|---|---|---|---|---|
| Workload/node attestation | Primary candidate | Requires separate attestor/auth | Requires separate attestor/auth | Requires separate attestor/auth | Consumes verified result; does not trust model claims |
| Certificate issuance | SVID issuance | Primary capability | Primary capability | Primary capability | Adapter/client and registry integration |
| Root/intermediate custody | Configurable upstream authority; deployment-specific | PKI engine and seal/HSM deployment-specific | Offline root + online intermediate pattern | Provider-managed service | Does not hold customer CA private keys |
| Trust bundle/profile governance | SPIFFE bundle mechanisms | CA/issuer metadata | Root/intermediate distribution | Provider CA metadata | Immutable tenant/environment/profile/version enforcement |
| Business-action authorization | No | No | No | No | Yes, via durable grants and atomic dispatch gate |
| Tenant isolation | Trust-domain/registration configuration | Namespace/policy/deployment-specific | Provisioner/authority deployment-specific | Account/CA/IAM deployment-specific | Mandatory tenant-scoped records and RLS |

This matrix is a responsibility map, not a claim that each product passes a requirement. Each adapter must demonstrate the required semantics with the exact product version, edition, plugins, HSM, and deployment configuration used.

## 5. Issuer adapter contract

Define an implementation-neutral interface with the following operations. Exact wire format and error types remain a separate API design task.

1. `describe_capabilities()`: supported certificate profiles, algorithms, key custody modes, identity formats, revocation mechanisms, and version.
2. `enroll_workload(attestation_evidence)`: validate an attestation reference and return an enrollment decision; never accept caller-supplied tenant/identity as authoritative.
3. `issue_certificate(enrollment_id, csr, profile_version)`: issue only a certificate matching the registered workload identity and approved profile.
4. `renew_certificate(certificate_id, enrollment_id)`: preserve authorized identity binding and return new certificate metadata.
5. `revoke_certificate(certificate_id, reason)`: perform revocation/disable and return authoritative status plus timestamp.
6. `get_status(certificate_id)`: return status and freshness metadata; stale/unknown/error states must be explicit.
7. `publish_trust_metadata(profile_id, version)`: publish authenticated trust metadata with immutable version and anchor fingerprint.
8. `health_and_readiness()`: distinguish healthy, degraded, unavailable, and unsafe states.
9. `audit_events(cursor)`: expose authenticated issuance/lifecycle events for reconciliation; event gaps must be detectable.

The adapter must not:
- choose the tenant from CSR fields, HTTP headers, model output, or worker-supplied parameters;
- activate a verifier profile by itself;
- modify AEGIS grants or execution state;
- perform provider business actions;
- silently retry ambiguous issuance or revocation operations without operation-specific idempotency/reconciliation;
- treat a cached "good" status as fresh beyond the configured maximum age.

## 6. Shared conformance test suite

Every implementation is tested with a common harness and test fixture authority. The harness records product version, edition, plugin versions, deployment manifest digest, HSM model/firmware, test time, and configuration digest.

### A. Issuance and identity
- Valid attested workload receives exactly one expected identity and approved extensions.
- Unattested, spoofed, expired, wrong-platform, or revoked workload is denied.
- CSR requests for another tenant, environment, SAN/URI, EKU, key usage, or algorithm are denied.
- Duplicate, wildcard, malformed, mixed-case, or ambiguous identity encodings are rejected according to the selected identity profile.
- A certificate from staging cannot authenticate production; no cross-tenant substitution.

### B. Chain and verifier profile
- Valid leaf/intermediate chain accepted under exact configured trust anchor.
- Root omitted from peer-presented chain still validates only when configured trust anchor is correct.
- Wrong root, wrong intermediate, wrong issuer, wrong tenant/environment/profile/version, and expired/not-yet-valid profile are denied.
- Peer-supplied chain cannot cause trust-anchor selection.
- A connection accepted under profile N remains pinned to N; activating N+1 does not silently change it.
- Revoking N denies a dispatch using a connection pinned to N even if N+1 is active.

### C. Renewal, revocation, and races
- Renewal before and after configured renewal threshold.
- Revocation propagates within declared freshness bound.
- Stale, missing, unknown, or unavailable status source follows fail-closed policy for consequential dispatch.
- Concurrent revocation and dispatch have one database linearization point; revoked identity/profile cannot dispatch after revocation commits.
- Disable and revoke are irreversible according to lifecycle rules; no reactivation of a revoked immutable version.
- Emergency issuer/anchor rollover prevents old trust from being accepted after its approved overlap ends.

### D. Availability and recovery
- CA unavailable during new enrollment, renewal, revocation, and recovery.
- HSM unavailable, quorum lost, key backup restore, and failover.
- SPIRE server/agent or attestor unavailable; stale workload API response.
- Database unavailable during profile lookup or atomic dispatch.
- Clock skew, leap, time rollback, and expired certificates.
- Offline trust-bundle update and recovery from a partially distributed update.
- Audit/event stream interruption and reconciliation after recovery.

### E. Security and tenant isolation
- Tenant A cannot enumerate, issue, revoke, or inspect Tenant B certificates or profiles.
- Operator roles cannot perform root ceremony and production workload registration without approved separation.
- Logs, traces, metrics, and errors contain no private key or bearer secret.
- Tampered trust bundle, downgraded profile version, replayed enrollment, and duplicated issuance request are rejected or reconciled safely.
- TLS 0-RTT/early data is disabled for consequential requests.
- No fallback to classical TLS or an unapproved issuer when the required algorithm/profile is unavailable.

## 7. Candidate evaluation scorecard

Do not assign numerical scores until a prototype is tested. Use **Pass / Partial / Fail / Not applicable / Not tested**, with evidence links.

| Dimension | SPIRE/SPIFFE | Vault PKI | step-ca | Cloud private CA |
|---|---|---|---|---|
| Workload attestation quality | Not tested | Not applicable without integration | Not applicable without integration | Not applicable without integration |
| Issuance profile enforcement | Not tested | Not tested | Not tested | Not tested |
| Customer-controlled root custody | Not tested | Not tested | Not tested | Deployment-dependent; not tested |
| HSM integration and recovery | Not tested | Not tested | Not tested | Provider/region-dependent; not tested |
| Revocation freshness and failure mode | Not tested | Not tested | Not tested | Not tested |
| Air-gap / disconnected operation | Not tested | Not tested | Not tested | Not tested |
| HA and disaster recovery | Not tested | Not tested | Not tested | Not tested |
| Tenant/environment isolation | Not tested | Not tested | Not tested | Not tested |
| Audit completeness | Not tested | Not tested | Not tested | Not tested |
| PQ certificate/CA signature readiness | Not tested | Not tested | Not tested | Not tested |
| Operational complexity and staffing | Not tested | Not tested | Not tested | Not tested |
| Adapter contract conformance | Not tested | Not tested | Not tested | Not tested |

**Scoring rule:** any P0 failure disqualifies that configuration for production, regardless of aggregate score. "Not applicable" requires a written responsibility explanation and a tested integration boundary. "Not tested" is never a pass.

## 8. Test evidence format

For each test, record:
- requirement and test-case IDs;
- product/version/edition and plugin versions;
- deployment profile and infrastructure manifest digest;
- issuer, trust-anchor, verifier-profile, and certificate identifiers (public metadata only);
- HSM model/firmware and key policy where relevant;
- expected and observed result;
- timestamps and measured revocation/status freshness;
- logs with secrets redacted;
- reproducible command/configuration and artifact digest;
- reviewer, date, exceptions, and remediation owner.

Never store private keys, CA key backups, bearer tokens, or raw secret material in the test evidence repository.

## 9. G1 exit criteria

G1 is complete only when:
- deployment-specific requirements and threat models are approved for each supported profile;
- root and intermediate custody, backup, recovery, and compromise procedures are demonstrated;
- at least one workload attestation integration and one CA implementation pass all applicable P0 tests;
- issuer adapter contract and repeatable conformance suite are implemented;
- revocation freshness is measured under healthy, degraded, and outage conditions;
- exact verifier-profile binding and atomic dispatch denial tests pass under concurrent revocation;
- air-gap claims are supported by an actual disconnected test where the profile is advertised;
- independent PKI/cryptographic review findings are recorded and remediated or explicitly accepted by an authorized security owner.

Until then, the architecture remains experimental and provider/network dispatch remains disabled.

## 10. Open decisions

- Which deployment profiles are in the first supported release?
- Is an air-gapped deployment a contractual requirement or a later roadmap item?
- Which customer party owns the offline root ceremony and HSM recovery?
- What revocation freshness bound is required for each certificate class?
- Which workload platforms and attestors are mandatory?
- Is SPIFFE URI SAN adoption approved, or does the DNS-SAN identity contract remain the supported profile?
- Which HSM vendors/models are actually available for qualification?
- What PQ certificate-signature algorithms are required, distinct from TLS hybrid key exchange?
- What independent reviewer and security owner will approve G1 exit?

**Approval status:** Requirements baseline only. No candidate is passed, no CA product is selected, and no production approval is implied.
