# SNARG-PQ cumulative integration status

**Branch:** `integration/snarg-pq-cumulative-release`  
**Snapshot basis:** cumulative feature chain through PR #244 (M34), plus product documentation reconciliation.  
**Status:** integration candidate only; not merged into `main`, not a release, and not a live deployment.

This document tracks work present on this integration branch. It does not supersede `implementation-status.json`, which describes the shipped `main` baseline.

## Integrated feature foundations on this branch

| Area | Included foundation | Remaining validation / scope |
|---|---|---|
| Trusted tenant identity and telemetry base (PR #120/#208 chain) | PostgreSQL tenant identity and active telemetry ingestion foundations | Reconcile stacked PR history, run combined tests, verify production credential provisioning and connection-pool isolation |
| Detection and alerting (M3 / PR #208) | Tenant-scoped detection and alert schema/contracts | Streaming correlation, operational alert lifecycle and live telemetry acceptance |
| Investigation (M4 / PR #209) | Investigation cases and evidence contracts | Analyst-facing service/API, notifications and operational workflows |
| Guarded playbooks (M5 / PR #210–211) | Approval and evidence foundations | Production executor remains gated; no autonomous external side effects |
| AI AppSec foundations (M6 / PR #212) | AppSec and AI provider abstractions | Production model evaluation, security efficacy, provider operations and human review |
| Enterprise persistence/governance (M7 / PR #214–215) | PostgreSQL persistence and adapter foundations | Complete RBAC, tenant lifecycle, operational administration and security review |
| Orchestration queue and preflight (M8–M9 / PR #216–217) | Durable queue, leases and pre-execution authorization foundations | Live provider integrations, failure recovery and end-to-end operational acceptance |
| Connector authorization (M10 / PR #218–220) | Read-only authorization and evidence persistence foundations | Broader connector coverage, retention operations and independent assurance |
| OpenBao evidence protection (PR #221–230) | Tenant evidence encryption/key resolution and OpenBao workload/Transit integration foundations | Deployed OpenBao configuration, key lifecycle operations, backup/recovery and security review |
| Active telemetry pipeline (M22–M32 / PR #231–241) | Authenticated ingestion, durable outbox, dispatcher/worker, metrics, HTTP endpoints, bearer rotation and listener lifecycle | Combined CI, deployed service verification, TLS/network boundary review and operational SLOs |
| Kubernetes deployment templates (M33–M34 / PR #242 and #244) | Restricted ingress, NetworkPolicy, Deployment and health-probe templates | Live cluster acceptance is deferred and remains a mandatory later production gate |

## Explicit non-claims

- PR CI success is not equivalent to a successful combined integration build.
- Draft/unmerged PR code is not shipped on `main`.
- Kubernetes manifests are templates, not evidence of a running or accepted cluster.
- AI/AppSec foundations do not establish production-grade AI security efficacy.
- Guarded playbook foundations do not authorize autonomous execution.
- OpenBao integration code does not mean a production OpenBao service is deployed or operated.
- This branch is not independently security-reviewed or production-ready.

## Current next gates

1. Reconcile the branch against the latest `main` commit.
2. Audit cumulative changes and stacked-PR overlap, especially #120/#208 and #211/#243.
3. Run full CI against the final combined head and repair failures.
4. Review security boundaries, migrations, deployment templates and documentation.
5. Obtain explicit review approval before opening the integration pull request.
6. Keep live Kubernetes acceptance as a later mandatory gate; the Hostinger VPS remains reserved and untouched.
