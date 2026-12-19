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

## Out of scope for this preliminary document

This document is not a complete threat model, formal verification, certification, or assurance report. Physical attacks, compromised endpoints, provider-specific KMS/HSM threats, and application-layer authorization require dedicated analysis.

## Required before production

Document attacker capabilities, trust boundaries, protocol state machines, key custody, randomness sources, failure behavior, side-channel exposure, operational controls, and mitigations. Review the model whenever cryptographic protocols or trust boundaries change.
