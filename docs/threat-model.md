# Initial Threat Model

**Status:** Preliminary; must be reviewed and expanded before production use.

## Assets

- Private and secret key material.
- Encapsulated shared secrets and derived keys.
- Signing keys and signature-verification policy.
- Certificate and identity data.
- Application data protected by integrations.
- Build, release, and dependency provenance.

## Threat actors and risks

- Remote attackers submitting malformed inputs or exploiting protocol weaknesses.
- Attackers attempting downgrade, algorithm confusion, replay, or identity substitution.
- Malicious or compromised dependencies, build systems, or release credentials.
- Local attackers exploiting memory disclosure, process compromise, or side channels.
- Operators misconfiguring keys, certificates, access controls, or rotation.

## Security objectives

- Preserve confidentiality and integrity under explicitly documented assumptions.
- Authenticate identities and bind algorithm/parameter choices to protocol context.
- Prevent silent fallback to weaker or unsupported algorithms.
- Minimize secret exposure and provide safe key lifecycle integration points.
- Make security-relevant events auditable without logging secrets.

## Enterprise and sovereign deployment threat considerations

SNARG-PQ's strategic target includes sovereign institutions and large enterprises. This changes the threat model: deployment boundaries, data control, identity assurance, operational continuity and accountable response are core security properties.

Additional assets and trust boundaries to model before production deployment:

- Tenant-separated telemetry, asset inventories, findings, incident records, policy, audit events and connector credentials.
- Customer-controlled encryption keys, signing keys, trust anchors and key-rotation/revocation state.
- Telemetry source identities, connector tokens, event provenance, timestamps, sequence numbers and ingestion checkpoints.
- AI provider requests, model outputs, prompts, retrieved evidence, tool permissions and policy decisions.
- Incident response approvals, execution grants, revocation state and downstream control-plane credentials.
- Sovereign deployment infrastructure, regional control planes, update channels, build provenance and administrative access.

Additional adversarial scenarios:

- A tenant forges or replays telemetry, spoofs source identity, manipulates event time, or attempts cross-tenant event injection.
- A compromised connector or workload identity attempts to poison detections, enumerate assets, or invoke response actions outside its scope.
- An AI model or agent is manipulated by prompt injection, poisoned evidence, unsafe tool output or policy bypass.
- A compromised administrator, provider, support operator or control-plane component crosses a customer or sovereignty boundary.
- Telemetry floods, delayed delivery, queue exhaustion, clock skew, regional isolation or provider outage causes blind spots or unsafe automated response.
- An attacker tampers with audit history, evidence references, detection rules, model/prompt versions, or software update provenance.

Required design controls include independently authenticated source identities, cryptographically verifiable event provenance where supported, strict tenant-bound authorization, bounded and replay-resistant ingestion, data minimization and residency controls, customer-defined retention, auditable key custody, signed/versioned detection content, model/provider policy, execution-time authorization, human approval for high-impact actions, and tested backup, restore and regional-failure procedures.

These are threat-model requirements, not assertions that the current repository already implements them. Each must be mapped to concrete controls and adversarial tests before the relevant capability is described as production-ready.

## Out of scope for this preliminary document

This document is not a complete threat model, formal verification, certification, or assurance report. Physical attacks, compromised endpoints, provider-specific KMS/HSM threats, and application-layer authorization require dedicated analysis.

## Required before production

Document attacker capabilities, trust boundaries, protocol state machines, key custody, randomness sources, failure behavior, side-channel exposure, operational controls, and mitigations. Review the model whenever cryptographic protocols or trust boundaries change.
