# M14 — Tenant-scoped evidence retention controls

## Scope

M14 adds immutable, tenant-scoped retention policy versions, legal-hold placement/release events, and retention assessments for M12 evidence receipts.

- Policy versions are append-only and bounded to 1–36,500 days.
- A legal hold protects its evidence result until an explicit, separately authorized release event is recorded.
- An assessment is accepted only when its outcome matches the effective policy age and current legal-hold state.
- All four relations use forced RLS backed by `aegis_authority.current_tenant_id()`; no caller-set GUC is trusted.
- Policy, hold, release, and assessment events are append-only and identify the authenticated PostgreSQL LOGIN.

## Safety boundary

This milestone does **not** delete, overwrite, redact-in-place, or cryptographically erase evidence. `eligible_for_disposition` is an assessment, not a deletion permit. M12 evidence remains append-only. Any future disposition worker must have a separate authorization model, race-safe hold revalidation, audit trail, recoverability analysis, and independent tests. Legal/compliance policy and jurisdictional requirements must be reviewed before enabling deletion.

## Not included

No scheduler, background worker, API, external notification, physical deletion, crypto-shredding, or key-management integration is introduced. Those remain later milestones.

## Acceptance

Apply migration `0021_tenant_evidence_retention_controls.sql` after migration 0020 and run `postgresql_evidence_retention_contract.sh`. The contract checks authorized policy/hold actions, held and released outcomes, retention-age eligibility, spoofed-GUC tenant isolation, and append-only enforcement.
