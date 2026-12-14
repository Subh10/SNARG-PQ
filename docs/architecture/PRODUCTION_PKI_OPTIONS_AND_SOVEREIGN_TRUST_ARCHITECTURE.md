# Production PKI Options and Sovereign Trust Architecture

**Status:** Architecture decision proposal; draft, not production approval  
**Parent milestone:** Production Trust Infrastructure & Independent Security Readiness (G1)  
**Decision scope:** Workload certificate issuance, workload attestation, CA key custody, trust distribution, and deployment portability  
**Non-goals:** Selecting a commercial vendor, declaring a production PKI conformant, enabling provider dispatch, or making FIPS/classified/defence claims

## 1. Executive decision

Adopt a **pluggable, customer-controlled PKI architecture** with three deliberately separate responsibilities:

1. **Workload attestation and identity issuance:** SPIFFE/SPIRE is the preferred integration candidate for environments where its node and workload attestors fit the deployment. It is not the authorization authority.
2. **Certificate authority and signing-key custody:** a customer-governed offline root and constrained online issuing intermediate(s), backed by customer-controlled HSM/KMS where required. Keep the CA implementation replaceable behind an AEGIS issuer adapter.
3. **Trust-domain and verifier governance:** AEGIS owns immutable, versioned verifier profiles, tenant/environment binding, explicit trust-anchor mapping, activation/disable/revocation state, and dispatch-time enforcement. No trust-on-first-use, latest-version fallback, or trust-anchor inference from a peer-supplied chain.

This split preserves sovereign/on-prem operation, avoids coupling AEGIS authorization to a CA vendor, and builds on the repository's exact-profile and atomic-dispatch work.

**Important compatibility constraint:** the current experimental AEGIS workload registry uses a canonical DNS SAN and certificate fingerprint. Do not silently replace this identity contract with SPIFFE URI SANs. A SPIFFE adapter requires a separately reviewed identity-schema and verifier migration, dual-format negative tests, and explicit profile-version transition.

## 2. Requirements and acceptance criteria

A candidate is acceptable only if the selected deployment can demonstrate:

- Offline or strongly isolated root-key custody, with documented ceremony, backup, recovery, dual control, and compromise response.
- Separate issuing intermediates by trust domain/environment or other defensible blast-radius boundary.
- Non-exportable signing keys in an HSM where the customer's threat model requires it; key backup and disaster recovery must be tested, not assumed.
- Authenticated enrollment/attestation before issuance; caller-supplied SANs, tenant IDs, profile IDs, or model-generated claims are not sufficient proof.
- Narrow issuance profiles: exact SAN/URI namespace, EKU, key usage, algorithm, validity, path length, and maximum lifetime.
- Automated renewal with bounded overlap and no identity/profile substitution.
- A defined revocation model with measured propagation/freshness bounds. If active revocation cannot be reliably checked, use sufficiently short-lived certificates plus an online AEGIS deny/disable control; do not claim instantaneous revocation.
- Versioned trust-anchor distribution and exact verifier-profile pinning; no TOFU or implicit fallback.
- Fully functional offline/on-prem/customer-controlled deployment without dependence on a hyperscaler control plane.
- Auditable issuance, renewal, rotation, disable, revocation, trust changes, and administrative actions.
- Tested HA, restore, loss of CA service, loss of HSM/KMS, root/intermediate compromise, and emergency trust rollover.
- Cryptographic algorithm agility. PQ TLS key exchange and certificate-signature algorithms are separate concerns; supporting one does not establish support for the other.

## 3. Candidate approaches

### A. SPIRE / SPIFFE workload identity

**Role:** workload and node attestation, workload identity registration, X.509-SVID issuance/delivery, and trust-bundle distribution.

SPIRE is specifically designed to attest nodes and workloads and issue SVIDs. Its server maintains workload registration entries; agents expose the Workload API and use configured attestors and key managers. Built-in attestors include platform-specific options such as Kubernetes, Unix, Docker, cloud instance identity, and TPM-related mechanisms, depending on the component and plugin. See [SPIRE concepts](https://spiffe.io/docs/latest/spire-about/spire-concepts/), [SPIRE configuration](https://spiffe.io/docs/latest/deploying/configuring/), and [agent plugins](https://spiffe.io/docs/latest/deploying/spire_agent/).

**Strengths**
- Explicit workload attestation rather than trusting a CSR's requested identity.
- Short-lived X.509-SVID delivery and automatic rotation through the Workload API.
- Trust domains and bundles provide a standard identity namespace and trust-distribution model.
- Extensible attestors and key-manager plugins can fit heterogeneous customer environments.

**Risks / limits**
- Requires operational deployment of SPIRE Server and Agents and correct attestor/registration policy.
- The control plane's signing-key and upstream-authority configuration still require customer PKI governance.
- SPIFFE trust bundles are not a substitute for AEGIS's tenant-scoped authorization or immutable verifier-profile records.
- SPIFFE X.509-SVID validation has specific SAN and certificate-profile requirements; migration from the current DNS-SAN contract is non-trivial. See [X.509-SVID specification](https://spiffe.io/docs/latest/spiffe-specs/x509-svid/).
- SPIRE's default configuration options and supported key types must be checked against each target platform and algorithm policy; do not infer PQ certificate-signature support from a TLS KEM setting.

**Assessment:** preferred workload-attestation integration candidate, not a complete enterprise CA or AEGIS authorization system. Keep optional and adapter-based until the identity-contract migration is separately approved.

### B. HashiCorp Vault PKI

**Role:** dynamic X.509 issuance, CA/intermediate management, issuance policy, and integration with Vault authentication/authorization.

Vault PKI generates dynamic X.509 certificates and supports root/intermediate setup, short TTLs, and multiple issuers for rotation. See [PKI secrets engine](https://developer.hashicorp.com/vault/docs/secrets/pki) and [rotation primitives](https://developer.hashicorp.com/vault/docs/secrets/pki/rotation-primitives).

**Strengths**
- Mature API-oriented dynamic issuance and role-based certificate policy.
- Multiple issuers support staged rotation.
- Fits environments already operating Vault for secrets and identity.
- Enterprise HSM/PKCS#11 options exist for Vault seal/HSM capabilities.

**Risks / limits**
- Vault is an additional critical control plane whose availability, recovery, upgrades, policy, and admin access become part of the PKI threat model.
- Some HSM capabilities, including PKCS#11 auto-unseal/seal wrapping, are Enterprise-licensed; verify the exact required feature and edition before procurement. See [Vault PKCS#11 seal documentation](https://developer.hashicorp.com/vault/docs/configuration/seal/pkcs11).
- Vault's PKI engine does not itself attest arbitrary processes; an upstream attestation/enrollment authority must authorize issuance.
- Vault deployment portability does not eliminate the need for customer-specific HSM, storage, quorum, backup, and operational validation.

**Assessment:** strong candidate where customers already operate Vault and require centralized policy-driven issuance. Do not make it a mandatory AEGIS dependency or assume OSS and Enterprise HSM capabilities are equivalent.

### C. Smallstep step-ca

**Role:** lightweight online X.509 CA, ACME and provisioner-based issuance, renewal, and intermediate-CA operation.

step-ca supports automated X.509 issuance and renewal, multiple provisioner types, and integrations with PKCS#11 HSMs and cloud KMS options in supported builds. See [step-ca overview](https://smallstep.com/docs/step-ca/) and [provisioners](https://smallstep.com/docs/step-ca/provisioners/).

**Strengths**
- Straightforward customer-hosted deployment and ACME automation.
- Can operate an online intermediate under an offline root.
- Provisioners support several enrollment patterns.
- A practical low-complexity option for smaller sovereign installations and development environments.

**Risks / limits**
- The project's documented design favors a two-tier hierarchy with one configured intermediate; it documents limited active CRL/OCSP revocation capabilities and other enterprise PKI limitations. See [documented limitations](https://smallstep.com/docs/step-ca/).
- PKCS#11 support requires a CGO build or the HSM image; it is not present in the standard binary. See [cryptographic protection](https://smallstep.com/docs/step-ca/cryptographic-protection/).
- Provisioner and authority-wide policy boundaries must be checked against AEGIS tenant and environment separation requirements.

**Assessment:** useful optional CA adapter for constrained deployments, but not the default choice for high-assurance multi-tenant issuance until revocation, policy isolation, HA, and audit gaps are closed with evidence.

### D. Cloud-managed private CA

Examples include AWS Private CA and Google Cloud Certificate Authority Service. They offer managed CA hierarchy and certificate issuance APIs; AWS documents hardware-protected CA keys and hybrid/on-prem hierarchy options, while Google documents custom root/subordinate CAs and external/on-prem root chaining. See [AWS Private CA](https://docs.aws.amazon.com/privateca/latest/userguide/creating-managing.html) and [Google CA Service](https://cloud.google.com/certificate-authority-service/docs/ca-service-overview).

**Strengths**
- Reduces customer-operated CA infrastructure and some availability burden.
- Integrates with cloud IAM, logging, and infrastructure automation.
- Can be suitable for cloud-hosted enterprise deployments.

**Risks / limits**
- Creates provider, region, account, IAM, service availability, and contractual dependencies.
- Does not satisfy air-gapped or fully customer-controlled sovereign deployments by itself.
- Must evaluate revocation propagation, export/backup, key custody, residency, and outage behavior per provider and region.
- A cloud-managed CA cannot become a universal AEGIS control-plane dependency.

**Assessment:** optional deployment-specific adapter only. Never the sole supported PKI path.

## 4. Recommended reference topology

Use a hierarchy with trust boundaries matching the customer deployment and security administration:

```
Customer-controlled offline root (HSM or offline ceremony)
                 |
       constrained subordinate CA
                 |
     environment-specific issuing CA
        /                 \
 production workloads   staging workloads
        |                 |
 short-lived certs     short-lived certs
        |                 |
 AEGIS exact verifier profile (tenant + environment + version + anchor)
        |
 completed authenticated TLS connection
        |
 durable identity + grant + lease checks
        |
 atomic dispatch transition (no provider I/O in transaction)
```

For a shared SaaS control plane, use distinct customer trust domains and per-tenant verifier-profile rows. Strongly consider per-customer issuing intermediates where customer risk, scale, or contractual requirements justify the operational cost. For dedicated single-tenant and sovereign installations, the customer should own the root and issuing hierarchy; AEGIS should consume the customer's published trust metadata and never export or centrally escrow customer CA private keys.

The diagram is conceptual. The exact number of tiers, HSM architecture, and CA product must be decided per deployment threat model and validated operationally.

## 5. Identity and authorization boundaries

- Attestation proves workload properties to the issuer; certificate issuance expresses a cryptographically authenticated workload identity.
- TLS authenticates a peer under a configured trust profile; it does not grant permission to execute a business action.
- AEGIS's persistent workload registry binds the verified certificate identity to tenant, environment, workload subject, issuer, and certificate fingerprint.
- AEGIS's verifier profile pins an immutable version and exact configured trust anchor. Peer-supplied chain contents must never choose the trust anchor.
- AEGIS authorization grants remain the source of permission; model output, SPIFFE ID, DNS SAN, certificate subject, and provider response are not authorization decisions.
- Dispatch continues to require the existing atomic identity + grant + lease + execution-state gate. No provider network call occurs inside that database transaction.

## 6. Revocation, renewal, and compromise policy

A production design must choose and test one explicit revocation strategy per certificate class:

1. **Online status validation:** define the authoritative status source, maximum staleness, fail-closed behavior, caching rules, and outage handling.
2. **Short-lived credentials:** bound the maximum certificate lifetime and ensure renewal stops after identity or issuer disable. This reduces but does not eliminate the exposure window.
3. **AEGIS runtime disable:** maintain immediate deny controls for tenant, issuer, verifier profile, workload identity, and individual certificate. This control must be checked on each consequential dispatch, not inferred from a stale certificate cache.

Emergency procedures must cover:
- compromised leaf key;
- compromised issuing intermediate;
- compromised root;
- lost/unavailable HSM or CA;
- compromised SPIRE server/agent or attestor;
- erroneous trust-bundle/profile rollout;
- cross-tenant or cross-environment issuance.

Rotation must use immutable new versions, explicit overlap windows, and a documented rollback/disable plan. Old connections remain pinned to the exact profile version used at handshake; activating a replacement profile must not silently upgrade an existing connection.

## 7. PQC and cryptographic agility

AEGIS currently experiments with TLS 1.3 hybrid X25519MLKEM768 key exchange. This is not evidence that the certificate public-key algorithm, certificate signature algorithm, CA signing key, HSM, or full PKI chain is post-quantum secure.

G1 must separately inventory and test:
- TLS key exchange groups and negotiated group;
- leaf and CA public-key algorithms;
- certificate signature algorithms and path validation;
- CSR and CA signing support;
- HSM/KMS algorithm and firmware support;
- issuance, renewal, revocation, and trust-bundle formats;
- interoperability across the actual client, server, gateway, and CA implementations.

No custom certificate format or custom handshake is proposed. Algorithm migration must follow standards-based profiles and independent cryptographic review.

## 8. Decision and implementation sequence

**Decision now:** adopt the separation of concerns and adapter boundary; do not select a CA vendor yet.

1. Define deployment profiles: shared SaaS, dedicated single-tenant, customer-managed sovereign/on-prem, and air-gapped.
2. Define a threat-model and capability matrix for root custody, HSM, attestation, issuance, revocation freshness, HA, audit, backup/restore, and offline operation.
3. Prototype SPIRE as a workload-attestation adapter in an isolated lab; retain the existing DNS-SAN adapter until an explicit SPIFFE identity migration is approved.
4. Evaluate Vault PKI and step-ca as issuer adapters against the same conformance tests; evaluate cloud CA only for cloud-specific deployment profiles.
5. Specify CA/issuer API contract independent of product: enroll, issue, renew, revoke, publish trust metadata, report issuer/version/status, and emit auditable events.
6. Extend the verifier-profile and certificate registry only after the API and identity format are stable.
7. Test root omission, wrong trust anchor, wrong tenant/environment, revoked/expired/not-yet-valid issuer, stale status, CA outage, overlapping versions, rollback, and concurrent revocation/dispatch.
8. Obtain independent PKI/cryptographic review before any production deployment approval.

## 9. Open questions requiring customer/deployment evidence

- Which customer environments require air-gap or disconnected operation?
- Who owns and operates root ceremonies and HSM backup/recovery?
- Which HSM vendors/models and PKCS#11 versions are actually available and validated?
- What maximum revocation freshness is contractually required?
- Which workload platforms must be attested (Kubernetes, VM, bare metal, Windows, container, edge)?
- Is SPIFFE URI SAN acceptable as the long-term workload identity, or must the DNS-SAN contract remain first-class?
- Which certificate algorithms and PQ migration timelines are required by customer policy?
- What CA and trust services must remain available during regional/network isolation?

## 10. Evidence and source references

- SPIRE architecture and workload attestation: https://spiffe.io/docs/latest/spire-about/spire-concepts/
- SPIRE deployment and attestation configuration: https://spiffe.io/docs/latest/deploying/configuring/
- SPIRE agent plugins: https://spiffe.io/docs/latest/deploying/spire_agent/
- SPIFFE X.509-SVID profile: https://spiffe.io/docs/latest/spiffe-specs/x509-svid/
- SPIFFE trust domains and bundles: https://spiffe.io/docs/latest/spiffe-specs/spiffe_trust_domain_and_bundle/
- Vault PKI engine: https://developer.hashicorp.com/vault/docs/secrets/pki
- Vault PKI rotation: https://developer.hashicorp.com/vault/docs/secrets/pki/rotation-primitives
- Vault PKCS#11 seal support: https://developer.hashicorp.com/vault/docs/configuration/seal/pkcs11
- step-ca capabilities and limitations: https://smallstep.com/docs/step-ca/
- step-ca provisioners: https://smallstep.com/docs/step-ca/provisioners/
- step-ca HSM integration: https://smallstep.com/docs/step-ca/cryptographic-protection/
- AWS Private CA hierarchy and management: https://docs.aws.amazon.com/privateca/latest/userguide/creating-managing.html
- Google Cloud Certificate Authority Service: https://cloud.google.com/certificate-authority-service/docs/ca-service-overview

---
**Approval status:** Proposed architecture only. G1 remains open until deployment requirements, threat model, vendor/implementation conformance evidence, and customer key-custody requirements are reviewed. This document does not authorize production use or external provider dispatch.
