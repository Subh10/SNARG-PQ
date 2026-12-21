-- SNARG-PQ F-04: configurable minimum audit retention and legal holds.
-- The default is one year. The constraint prevents configuration below one year.
-- This migration does not delete audit records; archival/deletion requires a
-- separately reviewed lifecycle worker and an independently auditable approval.
BEGIN;

CREATE TABLE aegis_authority.orchestration_audit_retention_policy (
    singleton boolean PRIMARY KEY DEFAULT true CHECK (singleton),
    minimum_retention interval NOT NULL DEFAULT interval '1 year',
    policy_version bigint NOT NULL DEFAULT 1 CHECK (policy_version > 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (minimum_retention >= interval '1 year')
);

INSERT INTO aegis_authority.orchestration_audit_retention_policy(singleton)
VALUES (true);

CREATE TABLE aegis_authority.orchestration_audit_legal_holds (
    hold_id uuid PRIMARY KEY,
    tenant_id text NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 200),
    workflow_id text NOT NULL CHECK (length(workflow_id) BETWEEN 1 AND 200),
    workflow_version text NOT NULL CHECK (length(workflow_version) BETWEEN 1 AND 80),
    reason text NOT NULL CHECK (length(reason) BETWEEN 1 AND 2000),
    placed_by text NOT NULL CHECK (length(placed_by) BETWEEN 1 AND 200),
    placed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    released_by text,
    released_at timestamptz,
    release_reason text,
    FOREIGN KEY (tenant_id, workflow_id, workflow_version)
      REFERENCES aegis_authority.orchestration_audit_streams
        (tenant_id, workflow_id, workflow_version)
      ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK (
      (released_at IS NULL AND released_by IS NULL AND release_reason IS NULL)
      OR
      (released_at IS NOT NULL
       AND released_by IS NOT NULL AND length(released_by) BETWEEN 1 AND 200
       AND release_reason IS NOT NULL AND length(release_reason) BETWEEN 1 AND 2000)
    )
);

CREATE INDEX orchestration_audit_legal_holds_active_idx
  ON aegis_authority.orchestration_audit_legal_holds
     (tenant_id, workflow_id, workflow_version)
  WHERE released_at IS NULL;

CREATE FUNCTION aegis_authority.reject_orchestration_audit_truncate()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, aegis_authority
AS $fn$
BEGIN
  RAISE EXCEPTION 'orchestration audit records and legal holds cannot be truncated';
END;
$fn$;

CREATE TRIGGER orchestration_audit_events_no_truncate
  BEFORE TRUNCATE ON aegis_authority.orchestration_audit_events
  FOR EACH STATEMENT EXECUTE FUNCTION aegis_authority.reject_orchestration_audit_truncate();
CREATE TRIGGER orchestration_audit_streams_no_truncate
  BEFORE TRUNCATE ON aegis_authority.orchestration_audit_streams
  FOR EACH STATEMENT EXECUTE FUNCTION aegis_authority.reject_orchestration_audit_truncate();
CREATE TRIGGER orchestration_audit_legal_holds_no_truncate
  BEFORE TRUNCATE ON aegis_authority.orchestration_audit_legal_holds
  FOR EACH STATEMENT EXECUTE FUNCTION aegis_authority.reject_orchestration_audit_truncate();

CREATE FUNCTION aegis_authority.enforce_orchestration_audit_legal_hold_lifecycle()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog, aegis_authority
AS $fn$
BEGIN
  IF TG_OP = 'DELETE' THEN
    RAISE EXCEPTION 'orchestration audit legal holds are append-only';
  END IF;
  IF NEW.hold_id IS DISTINCT FROM OLD.hold_id
     OR NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
     OR NEW.workflow_id IS DISTINCT FROM OLD.workflow_id
     OR NEW.workflow_version IS DISTINCT FROM OLD.workflow_version
     OR NEW.reason IS DISTINCT FROM OLD.reason
     OR NEW.placed_by IS DISTINCT FROM OLD.placed_by
     OR NEW.placed_at IS DISTINCT FROM OLD.placed_at THEN
    RAISE EXCEPTION 'legal hold identity and placement are immutable';
  END IF;
  IF OLD.released_at IS NOT NULL THEN
    RAISE EXCEPTION 'released legal hold is terminal';
  END IF;
  IF NEW.released_at IS NULL OR NEW.released_by IS NULL OR NEW.release_reason IS NULL THEN
    RAISE EXCEPTION 'legal hold release requires actor, timestamp and reason';
  END IF;
  RETURN NEW;
END;
$fn$;

CREATE TRIGGER orchestration_audit_legal_holds_lifecycle
  BEFORE UPDATE OR DELETE ON aegis_authority.orchestration_audit_legal_holds
  FOR EACH ROW EXECUTE FUNCTION aegis_authority.enforce_orchestration_audit_legal_hold_lifecycle();

ALTER TABLE aegis_authority.orchestration_audit_legal_holds ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.orchestration_audit_legal_holds FORCE ROW LEVEL SECURITY;
CREATE POLICY orchestration_audit_legal_holds_tenant_isolation
  ON aegis_authority.orchestration_audit_legal_holds
  USING (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''))
  WITH CHECK (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''));

REVOKE ALL ON aegis_authority.orchestration_audit_retention_policy FROM PUBLIC;
REVOKE ALL ON aegis_authority.orchestration_audit_legal_holds FROM PUBLIC;
REVOKE ALL ON FUNCTION aegis_authority.reject_orchestration_audit_truncate() FROM PUBLIC;
REVOKE ALL ON FUNCTION aegis_authority.enforce_orchestration_audit_legal_hold_lifecycle() FROM PUBLIC;

COMMIT;
