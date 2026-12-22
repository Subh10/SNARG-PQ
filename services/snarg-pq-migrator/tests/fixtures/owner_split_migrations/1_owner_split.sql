-- This fixture intentionally changes execution identity only for the DDL.
-- SQLx writes the migration ledger row after this transaction as the migrator LOGIN.
SET LOCAL ROLE snarg_test_control_owner;
CREATE TABLE snarg_test_control.snarg_control_owner_probe (
    probe_id integer PRIMARY KEY,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp()
);
