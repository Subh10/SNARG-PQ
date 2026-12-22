-- This fixture intentionally changes execution identity only for the DDL.
-- SQLx records the migration ledger row before committing the migration
-- transaction, so restore the migrator LOGIN before that ledger write.
SET LOCAL ROLE snarg_test_control_owner;
CREATE TABLE snarg_test_control.snarg_control_owner_probe (
    probe_id integer PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
RESET ROLE;
