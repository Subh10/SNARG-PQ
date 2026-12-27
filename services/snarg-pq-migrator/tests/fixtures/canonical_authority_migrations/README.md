# Canonical authority baseline — test fixture only

`0001_canonical_authority.sql` is retained here solely for PostgreSQL integration tests that validate the current schema baseline and its owner/lifecycle/audit invariants.

It is deliberately outside `services/snarg-pq-migrator/migrations`, so it is not embedded in the deployment executable and cannot be applied by the production migrator.

This fixture is not an approved production migration or an upgrade path. Any future production baseline or additive migration must be separately reviewed, approved, and placed in the production migrations directory only after its deployment and recovery contract is complete.
