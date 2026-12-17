-- M14: tenant-scoped retention policy, legal hold, and immutable assessment.
-- This records retention decisions; it does not delete evidence or alter M12 receipts.
BEGIN;
DO $roles$
BEGIN
 IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='snarg_evidence_retention_authority') THEN
  CREATE ROLE snarg_evidence_retention_authority NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
 END IF;
END;
$roles$;
ALTER ROLE snarg_evidence_retention_authority NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;

CREATE TABLE aegis_authority.evidence_retention_policies (
 tenant_id text NOT NULL,
 policy_id uuid NOT NULL,
 policy_version integer NOT NULL CHECK (policy_version > 0),
 retention_days integer NOT NULL CHECK (retention_days BETWEEN 1 AND 36500),
 effective_at timestamptz NOT NULL,
 created_by name NOT NULL DEFAULT session_user,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant_id,policy_id,policy_version),
 UNIQUE (tenant_id,policy_id,effective_at)
);
CREATE FUNCTION aegis_authority.validate_evidence_retention_policy()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path=pg_catalog,aegis_authority AS $$
BEGIN
 IF NOT pg_has_role(session_user,'snarg_evidence_retention_authority','member')
    OR NEW.created_by IS DISTINCT FROM session_user
    OR NEW.effective_at < clock_timestamp() - interval '1 minute' THEN
  RAISE EXCEPTION 'retention policy requires an authorized tenant operator and valid effective time'
   USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END; $$;
REVOKE ALL ON FUNCTION aegis_authority.validate_evidence_retention_policy() FROM PUBLIC;
CREATE TRIGGER evidence_retention_policy_validate BEFORE INSERT
 ON aegis_authority.evidence_retention_policies
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.validate_evidence_retention_policy();
CREATE TRIGGER evidence_retention_policies_append_only BEFORE UPDATE OR DELETE
 ON aegis_authority.evidence_retention_policies
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_orchestration_evidence_mutation();

CREATE TABLE aegis_authority.evidence_legal_holds (
 tenant_id text NOT NULL,
 hold_id uuid NOT NULL,
 result_id uuid NOT NULL,
 hold_reason text NOT NULL CHECK (length(hold_reason) BETWEEN 1 AND 2000),
 placed_by name NOT NULL DEFAULT session_user,
 placed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant_id,hold_id),
 UNIQUE (tenant_id,hold_id,result_id),
 FOREIGN KEY (tenant_id,result_id)
  REFERENCES aegis_authority.orchestration_evidence_results(tenant_id,result_id)
);
CREATE TABLE aegis_authority.evidence_legal_hold_releases (
 tenant_id text NOT NULL,
 release_id uuid NOT NULL,
 hold_id uuid NOT NULL,
 release_reason text NOT NULL CHECK (length(release_reason) BETWEEN 1 AND 2000),
 released_by name NOT NULL DEFAULT session_user,
 released_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant_id,release_id),
 UNIQUE (tenant_id,hold_id),
 FOREIGN KEY (tenant_id,hold_id)
  REFERENCES aegis_authority.evidence_legal_holds(tenant_id,hold_id)
);
CREATE FUNCTION aegis_authority.validate_evidence_legal_hold_event()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path=pg_catalog,aegis_authority AS $$
BEGIN
 IF NOT pg_has_role(session_user,'snarg_evidence_retention_authority','member') THEN
  RAISE EXCEPTION 'legal hold changes require a separate authorized retention operator'
   USING ERRCODE='42501';
 END IF;
 IF TG_TABLE_NAME='evidence_legal_holds' THEN
  IF NEW.placed_by IS DISTINCT FROM session_user THEN
   RAISE EXCEPTION 'legal hold actor must match authenticated database login' USING ERRCODE='42501';
  END IF;
 ELSE
  IF NEW.released_by IS DISTINCT FROM session_user THEN
   RAISE EXCEPTION 'legal hold release actor must match authenticated database login' USING ERRCODE='42501';
  END IF;
 END IF;
 RETURN NEW;
END; $$;
REVOKE ALL ON FUNCTION aegis_authority.validate_evidence_legal_hold_event() FROM PUBLIC;
CREATE TRIGGER evidence_legal_hold_validate BEFORE INSERT ON aegis_authority.evidence_legal_holds
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.validate_evidence_legal_hold_event();
CREATE TRIGGER evidence_legal_hold_release_validate BEFORE INSERT ON aegis_authority.evidence_legal_hold_releases
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.validate_evidence_legal_hold_event();
CREATE TRIGGER evidence_legal_holds_append_only BEFORE UPDATE OR DELETE ON aegis_authority.evidence_legal_holds
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_orchestration_evidence_mutation();
CREATE TRIGGER evidence_legal_hold_releases_append_only BEFORE UPDATE OR DELETE ON aegis_authority.evidence_legal_hold_releases
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_orchestration_evidence_mutation();

CREATE TABLE aegis_authority.evidence_retention_assessments (
 tenant_id text NOT NULL,
 assessment_id uuid NOT NULL,
 result_id uuid NOT NULL,
 policy_id uuid NOT NULL,
 policy_version integer NOT NULL,
 outcome text NOT NULL CHECK (outcome IN ('retain','held','eligible_for_disposition')),
 assessed_by name NOT NULL DEFAULT session_user,
 assessed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant_id,assessment_id),
 FOREIGN KEY (tenant_id,result_id)
  REFERENCES aegis_authority.orchestration_evidence_results(tenant_id,result_id),
 FOREIGN KEY (tenant_id,policy_id,policy_version)
  REFERENCES aegis_authority.evidence_retention_policies(tenant_id,policy_id,policy_version)
);
CREATE FUNCTION aegis_authority.validate_evidence_retention_assessment()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path=pg_catalog,aegis_authority AS $$
DECLARE
 v_recorded_at timestamptz;
 v_retention_days integer;
 v_expected text;
BEGIN
 IF NOT pg_has_role(session_user,'snarg_evidence_retention_authority','member')
    OR NEW.assessed_by IS DISTINCT FROM session_user THEN
  RAISE EXCEPTION 'retention assessment requires authenticated retention authority'
   USING ERRCODE='42501';
 END IF;
 SELECT recorded_at INTO v_recorded_at FROM aegis_authority.orchestration_evidence_results
  WHERE tenant_id=NEW.tenant_id AND result_id=NEW.result_id;
 SELECT retention_days INTO v_retention_days FROM aegis_authority.evidence_retention_policies
  WHERE tenant_id=NEW.tenant_id AND policy_id=NEW.policy_id
    AND policy_version=NEW.policy_version AND effective_at <= NEW.assessed_at;
 IF v_recorded_at IS NULL OR v_retention_days IS NULL THEN
  RAISE EXCEPTION 'assessment requires tenant evidence and an effective retention policy'
   USING ERRCODE='42501';
 END IF;
 IF EXISTS (
   SELECT 1 FROM aegis_authority.evidence_legal_holds h
   WHERE h.tenant_id=NEW.tenant_id AND h.result_id=NEW.result_id
    AND NOT EXISTS (SELECT 1 FROM aegis_authority.evidence_legal_hold_releases r
      WHERE r.tenant_id=h.tenant_id AND r.hold_id=h.hold_id)
 ) THEN
  v_expected := 'held';
 ELSIF v_recorded_at + make_interval(days => v_retention_days) <= NEW.assessed_at THEN
  v_expected := 'eligible_for_disposition';
 ELSE
  v_expected := 'retain';
 END IF;
 IF NEW.outcome IS DISTINCT FROM v_expected THEN
  RAISE EXCEPTION 'retention assessment outcome does not match policy age and legal-hold state'
   USING ERRCODE='42501';
 END IF;
 RETURN NEW;
END; $$;
REVOKE ALL ON FUNCTION aegis_authority.validate_evidence_retention_assessment() FROM PUBLIC;
CREATE TRIGGER evidence_retention_assessment_validate BEFORE INSERT
 ON aegis_authority.evidence_retention_assessments
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.validate_evidence_retention_assessment();
CREATE TRIGGER evidence_retention_assessments_append_only BEFORE UPDATE OR DELETE
 ON aegis_authority.evidence_retention_assessments
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_orchestration_evidence_mutation();

DO $tables$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY['evidence_retention_policies','evidence_legal_holds',
  'evidence_legal_hold_releases','evidence_retention_assessments'] LOOP
  EXECUTE format('ALTER TABLE aegis_authority.%I ENABLE ROW LEVEL SECURITY',t);
  EXECUTE format('ALTER TABLE aegis_authority.%I FORCE ROW LEVEL SECURITY',t);
  EXECUTE format('CREATE POLICY %I ON aegis_authority.%I USING (tenant_id=aegis_authority.current_tenant_id()) WITH CHECK (tenant_id=aegis_authority.current_tenant_id())',t||'_tenant_isolation',t);
  EXECUTE format('REVOKE ALL ON aegis_authority.%I FROM PUBLIC',t);
  EXECUTE format('ALTER TABLE aegis_authority.%I OWNER TO snarg_tenant_identity_owner',t);
 END LOOP;
END; $tables$;
GRANT USAGE ON SCHEMA aegis_authority TO snarg_evidence_retention_authority;
GRANT EXECUTE ON FUNCTION aegis_authority.current_tenant_id() TO snarg_evidence_retention_authority;
GRANT SELECT ON aegis_authority.orchestration_evidence_results,
 aegis_authority.evidence_retention_policies,aegis_authority.evidence_legal_holds,
 aegis_authority.evidence_legal_hold_releases,aegis_authority.evidence_retention_assessments
 TO snarg_evidence_retention_authority;
-- Runtime analysts may read only rows authorized by the forced tenant RLS policy.
-- They receive no INSERT/UPDATE/DELETE capability on retention-control records.
GRANT SELECT ON aegis_authority.evidence_retention_policies,
 aegis_authority.evidence_legal_holds,aegis_authority.evidence_legal_hold_releases,
 aegis_authority.evidence_retention_assessments TO snarg_tenant_runtime;
GRANT INSERT (tenant_id,policy_id,policy_version,retention_days,effective_at)
 ON aegis_authority.evidence_retention_policies TO snarg_evidence_retention_authority;
GRANT INSERT (tenant_id,hold_id,result_id,hold_reason)
 ON aegis_authority.evidence_legal_holds TO snarg_evidence_retention_authority;
GRANT INSERT (tenant_id,release_id,hold_id,release_reason)
 ON aegis_authority.evidence_legal_hold_releases TO snarg_evidence_retention_authority;
GRANT INSERT (tenant_id,assessment_id,result_id,policy_id,policy_version,outcome)
 ON aegis_authority.evidence_retention_assessments TO snarg_evidence_retention_authority;
COMMIT;
