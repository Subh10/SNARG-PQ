# Cryptographic Posture Assessment v1

## Scope
The first SNARG-PQ posture assessment pass converts explicit package classifications in a validated cryptographic asset inventory into deterministic, evidence-linked review signals.

## Signals
- Classical public-key package observed: review whether the dependency is actually enabled and used, and establish protocol, data sensitivity, lifetime, and ownership context.
- Post-quantum package observed: informational only; verify algorithm, parameter set, implementation, protocol integration, and deployment configuration.
- Unclassified package observed: needs context; the engine does not guess a cryptographic role.

## Output contract
The versioned JSON assessment records a stable transparent finding ID, asset reference, signal, triage priority, rationale, recommended action, evidence references, and limitations. Findings and evidence references are sorted for deterministic output.

## Safety and interpretation
Review priority is not a severity rating or quantified risk score. A dependency match does not prove runtime use, reachability, exploitability, cryptographic configuration, or quantum safety. The engine does not infer data sensitivity, algorithm usage, certificate validity, protocol negotiation, compliance, or migration completion. Missing evidence is explicit. No AI-generated conclusions or automatic remediation are included.

## Next inputs required for richer posture
Future collectors must provide evidence-backed algorithm and protocol usage, deployment/environment context, data sensitivity and retention, certificate/key metadata (never secret material), asset ownership, and independently verified observations. Only then should weighted risk scoring and migration prioritization be considered.
