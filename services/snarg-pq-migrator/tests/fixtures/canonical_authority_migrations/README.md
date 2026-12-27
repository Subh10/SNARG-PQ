# Canonical authority baseline — test fixture only

`0001_canonical_authority.sql` is retained here solely for PostgreSQL integration tests that validate the current schema baseline and its owner/lifecycle/audit invariants.

It is deliberately outside `services/snarg-pq-migrator/migrations`, so it is not embedded in the deployment executable and cannot be applied by the production migrator.

This fixture is not an approved production migration or an upgrade path. Any future production baseline or additive migration must be separately reviewed, approved, and placed in the production migrations directory only after its deployment and recovery contract is complete.

`0003_trusted_anchor_registry.sql` is also a test fixture only. It adds an exact-byte scope registry, immutable trust-anchor revision rows, a database-owned monotonic version sequence, per-scope registration serialization, and a locked resolver primitive. The resolver takes issuer, key ID, and audience only; it obtains the public key from the protected registry, locks the permanent scope and matching revisions, evaluates eligibility after locking, and fails closed for missing, expired, revoked, or ambiguous state.

The fixture deliberately grants no runtime execution. It does not implement the production registration/revocation API, authenticated actor/bootstrap ceremony, audit/outbox integration, signed-assertion verification wrapper, challenge-to-verifier composition, or authorization binding. The SQL and tests establish database mechanics only; they do not pass Gate A.
