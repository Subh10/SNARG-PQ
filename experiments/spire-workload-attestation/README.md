# SPIRE workload-attestation prototype (isolated lab)

**Status:** Experimental prototype scaffold. Not production PKI, not a production identity migration, and not an AEGIS dispatch authorization path.

## Objective

Evaluate SPIRE as a workload-attestation and short-lived X.509-SVID issuer while preserving the existing AEGIS identity contract. The prototype is deliberately outside the production Rust dependency graph and does not modify the DNS-SAN verifier profile.

SPIRE's agent authenticates a local workload through the Workload API, derives workload selectors from OS/process metadata, matches those selectors to a server-side registration entry, and returns an X.509-SVID containing a SPIFFE URI SAN. A workload can subscribe to the Workload API to receive updated SVIDs; a one-shot CLI fetch is only an issuance smoke test, not proof of automatic rotation.

## Pinned upstream baseline

- SPIRE release: **1.16.0**
- Official release artifacts and image tags: https://spiffe.io/downloads/
- Official Linux/macOS quickstart: https://spiffe.io/docs/latest/try/getting-started-linux-macos-x/
- SVID / Workload API behavior: https://spiffe.io/docs/latest/deploying/svids/
- SPIRE concepts and attestation flow: https://spiffe.io/docs/latest/spire-about/spire-concepts/

The quickstart uses the release-provided sample configurations and a one-time join token. The included script expects the extracted SPIRE release directory as `SPIRE_HOME`; it does not download or execute an unverified binary.

## Run the local issuance smoke test

Requirements: Linux x86_64, OpenSSL, and SPIRE 1.16.0 extracted locally.

```sh
export SPIRE_HOME="$PWD/spire-1.16.0"
bash experiments/spire-workload-attestation/run-issuance-smoke.sh
```

The script creates an isolated working directory, starts a local SPIRE Server and Agent using the release's sample configuration, attests the agent with a one-time join token, registers the current OS UID as a workload selector, fetches an X.509-SVID, and checks that its URI SAN is exactly the registered SPIFFE ID. It is a lab-only, same-host setup.

Stop the lab with the printed cleanup command or terminate the two recorded process IDs. The script stores its PID and temporary state in the lab directory; treat that directory as sensitive because the fetched SVID private key is present there. The registration uses a 30-second X.509-SVID TTL to make renewal observable in a lab.

## Negative workload and rotation observations

Run the negative test while the lab is still running:

```sh
export SPIRE_LAB_DIR="$PWD/.spire-workload-attestation-lab"
bash experiments/spire-workload-attestation/run-negative-uid-test.sh
```

It makes the local Workload API socket connectable to an unprivileged test process, then asks the API for an SVID as UID `nobody`. The expected result is denial because no registration entry matches that UID. Inspect the captured error and Agent log: a local socket-permission or filesystem failure is not proof of an attestation denial.

Run the streaming observation while the lab is still running:

```sh
export SPIRE_LAB_DIR="$PWD/.spire-workload-attestation-lab"
bash experiments/spire-workload-attestation/run-rotation-observation.sh
```

This invokes the SPIRE 1.16.0 `spire-agent api watch` command, which subscribes to the Workload API and prints X.509-SVID context updates. The capture runs for 100 seconds by default (override with `SPIRE_ROTATION_OBSERVE_SECONDS`). Review the log and compare at least two update responses. Record distinct leaf SHA-256 fingerprints and validity windows. The harness intentionally reports only `WATCH_CAPTURE=COMPLETE`; it does **not** claim rotation passed automatically. The Workload API is a streaming API and subsequent responses are sent when SVID or trust information changes.

Official references:
- SPIRE Agent `api watch` command: https://spiffe.io/docs/latest/deploying/spire_agent/
- Workload API streaming behavior: https://spiffe.io/docs/latest/spiffe-specs/spiffe_workload_api/

## Server outage and recovery observation

After issuance, UID denial, and streaming observation, run the bounded server interruption test while the lab is still running:

```sh
export SPIRE_HOME="$PWD/spire-1.16.0"
export SPIRE_LAB_DIR="$PWD/.spire-workload-attestation-lab"
bash experiments/spire-workload-attestation/run-outage-recovery-observation.sh
```

The harness starts a continuous Workload API watch, stops only the SPIRE Server for a bounded interval, leaves the Agent running, restarts the Server with the same lab state, and observes subsequent stream updates. It does **not** prove that an SVID remains acceptable after expiry, that dispatch is denied during an outage, or that production revocation freshness is adequate. Those require a verifier/dispatch integration test and explicit freshness policy.

## Required test stages

| Stage | Test | Evidence required | Current status |
|---|---|---|---|
| S1 | Server and agent bootstrap with one-time join token | Health checks and logs | Scripted; not executed in this authoring environment |
| S2 | Registered workload receives expected X.509-SVID | Exact SPIFFE URI SAN, issuer chain, validity window | Scripted; not executed in this authoring environment |
| S3 | Unregistered workload is denied | Workload API denial from a distinct UID/process identity | Pending |
| S4 | SVID renewal/rotation | Workload API streaming client observes a new leaf certificate before/at expiry without restarting workload | Pending |
| S5 | Server outage and recovery | Agent remains running; Server restarts; Workload API stream emits subsequent updates | Scripted in CI; outcome pending exact-head run; does not test expiry rejection |
| S6 | AEGIS boundary | Current DNS-SAN verifier rejects SPIFFE-only URI SAN; no implicit trust-domain conversion | Pending; separate verifier integration test required |

Do not mark the SPIRE candidate as conformant until S1-S6 have reproducible evidence. In particular, re-running the one-shot fetch command is not an automatic-rotation test. S4 uses SPIRE's Workload API watch subscription and must record old/new public certificate fingerprints and validity periods. The CLI watcher is a human-reviewed evidence harness, not an automated pass/fail oracle.

## AEGIS integration boundary

1. SPIRE is an attestation/SVID candidate, not an AEGIS authorization engine.
2. SPIFFE URI SAN (`spiffe://<trust-domain>/<path>`) is not interchangeable with the current exact DNS-SAN identity profile.
3. No automatic mapping from a SPIFFE ID to tenant, environment, agent, grant, or verifier profile is permitted.
4. A future adapter must resolve a SPIFFE identity through trusted server-side registration, bind it to an immutable AEGIS verifier profile, and preserve tenant isolation and the existing atomic dispatch gate.
5. No peer-supplied certificate chain, CSR subject, workload environment variable, model output, or caller-provided tenant value may select trust or authorization.
6. This experiment does not enable external provider dispatch, change production TLS topology, or introduce SPIRE into the default build.

## Exit criteria for the prototype milestone

- S1-S6 pass in a reproducible Linux CI or controlled lab run.
- Evidence records exact SPIRE version, config digest, OS/kernel, test identity, certificate fingerprints, validity periods, and timestamps.
- Unauthorized workload and wrong trust-domain cases fail closed.
- Rotation is demonstrated through the Workload API subscription, not a manual process restart or one-time fetch.
- A separate design review approves any SPIFFE URI SAN verifier profile before implementation or production use.

**Current conclusion:** SPIRE 1.16.0 is a viable experimental workload-attestation/SVID candidate. This scaffold does not establish issuance/rotation acceptance or production readiness.
