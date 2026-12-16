-- M10 foundation: explicit authorization and idempotent intents for one read-only connector.
-- This migration does not dispatch work or permit external side effects.
BEGIN;

DO $roles$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname='snarg_connector_authority') THEN
    CREATE ROLE snarg_connector_authority
      NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
  END IF;
END;
$roles$;
ALTER ROLE snarg_connector_authority
  NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;

CREATE TABLE aegis_authority.orchestration_connector_grants (
  tenant_id text NOT NULL,
  grant_id uuid NOT NULL,
  workflow_id text NOT NULL,
  workflow_version text NOT NULL,
  step_id text NOT NULL,
  connector_id text NOT NULL CHECK (connector_id = 'local_evidence_reader'),
  authorized_database_login name NOT NULL,
  scope jsonb NOT NULL CHECK (
    jsonb_typeof(scope) = 'object'
    AND scope->>'access' = 'read_only'
    AND scope->>'external_side_effects' = 'false'
  ),
  granted_by name NOT NULL DEFAULT session_user,
  granted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (tenant_id, grant_id),
  UNIQUE (tenant_id, grant_id, workflow_id, workflow_version, step_id, connector_id, authorized_database_login),
  FOREIGN KEY (tenant_id, workflow_id, workflow_version)
    REFERENCES aegis_authority.orchestration_workflows (tenant_id, workflow_id, workflow_version),
  CHECK (expires_at > granted_at)
);

CREATE FUNCTION aegis_authority.validate_orchestration_connector_grant()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, aegis_authority
AS $$
DECLARE
  v_workflow jsonb;
  v_status text;
BEGIN
  IF NOT pg_has_role(session_user, 'snarg_connector_authority', 'member')
     OR NEW.granted_by <> session_user
     OR NEW.authorized_database_login = session_user
     OR NEW.expires_at <= clock_timestamp()
     OR NEW.expires_at > clock_timestamp() + interval '24 hours' THEN
    RAISE EXCEPTION 'connector grant requires a separate authorized operator and a bounded future expiry'
      USING ERRCODE = '42501';
  END IF;
  SELECT workflow, status INTO v_workflow, v_status
    FROM aegis_authority.orchestration_workflows
   WHERE tenant_id=NEW.tenant_id AND workflow_id=NEW.workflow_id
     AND workflow_version=NEW.workflow_version;
  IF v_status IS DISTINCT FROM 'active'
     OR v_workflow->>'dry_run' IS DISTINCT FROM 'true'
     OR v_workflow->>'execution_enabled' IS DISTINCT FROM 'false'
     OR NOT EXISTS (
       SELECT 1 FROM jsonb_array_elements(v_workflow->'steps') step
        WHERE step->>'id'=NEW.step_id
          AND step->>'connector'='local_evidence_reader'
          AND step->>'action'='collect_additional_evidence'
          AND step->>'requires_human_approval'='true'
     ) THEN
    RAISE EXCEPTION 'grant is limited to an active, approval-gated local read-only evidence step'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION aegis_authority.validate_orchestration_connector_grant() FROM PUBLIC;
CREATE TRIGGER orchestration_connector_grant_validate
BEFORE INSERT ON aegis_authority.orchestration_connector_grants
FOR EACH ROW EXECUTE FUNCTION aegis_authority.validate_orchestration_connector_grant();

CREATE TABLE aegis_authority.orchestration_connector_revocations (
  tenant_id text NOT NULL,
  revocation_id uuid NOT NULL,
  grant_id uuid NOT NULL,
  revoked_by name NOT NULL DEFAULT session_user,
  revocation_reason text NOT NULL CHECK (length(revocation_reason) BETWEEN 1 AND 1000),
  revoked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, revocation_id),
  UNIQUE (tenant_id, grant_id),
  FOREIGN KEY (tenant_id, grant_id)
    REFERENCES aegis_authority.orchestration_connector_grants (tenant_id, grant_id)
);

CREATE FUNCTION aegis_authority.validate_orchestration_connector_revocation()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, aegis_authority
AS $$
BEGIN
  IF NOT pg_has_role(session_user, 'snarg_connector_authority', 'member')
     OR NEW.revoked_by <> session_user THEN
    RAISE EXCEPTION 'connector revocation requires an authorized operator identity'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION aegis_authority.validate_orchestration_connector_revocation() FROM PUBLIC;
CREATE TRIGGER orchestration_connector_revocation_validate
BEFORE INSERT ON aegis_authority.orchestration_connector_revocations
FOR EACH ROW EXECUTE FUNCTION aegis_authority.validate_orchestration_connector_revocation();

CREATE TRIGGER orchestration_connector_grants_append_only
BEFORE UPDATE OR DELETE ON aegis_authority.orchestration_connector_grants
FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_orchestration_evidence_mutation();
CREATE TRIGGER orchestration_connector_revocations_append_only
BEFORE UPDATE OR DELETE ON aegis_authority.orchestration_connector_revocations
FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_orchestration_evidence_mutation();

CREATE TABLE aegis_authority.orchestration_dispatch_intents (
  tenant_id text NOT NULL,
  intent_id uuid NOT NULL,
  run_id uuid NOT NULL,
  grant_id uuid NOT NULL,
  workflow_id text NOT NULL,
  workflow_version text NOT NULL,
  step_id text NOT NULL,
  connector_id text NOT NULL CHECK (connector_id = 'local_evidence_reader'),
  authorized_database_login name NOT NULL,
  fencing_token bigint NOT NULL CHECK (fencing_token > 0),
  action_digest bytea NOT NULL CHECK (octet_length(action_digest)=32),
  idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 240),
  intent_kind text NOT NULL DEFAULT 'read_only_evidence_request'
    CHECK (intent_kind='read_only_evidence_request'),
  recorded_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  PRIMARY KEY (tenant_id, intent_id),
  UNIQUE (tenant_id, idempotency_key),
  FOREIGN KEY (tenant_id, run_id)
    REFERENCES aegis_authority.orchestration_run_requests (tenant_id, run_id),
  FOREIGN KEY (tenant_id, grant_id, workflow_id, workflow_version, step_id,
               connector_id, authorized_database_login)
    REFERENCES aegis_authority.orchestration_connector_grants
      (tenant_id, grant_id, workflow_id, workflow_version, step_id,
       connector_id, authorized_database_login)
);

CREATE FUNCTION aegis_authority.validate_orchestration_dispatch_intent()
RETURNS trigger LANGUAGE plpgsql SECURITY INVOKER
SET search_path = pg_catalog, aegis_authority
AS $$
DECLARE
  v_run aegis_authority.orchestration_run_requests%ROWTYPE;
  v_scope jsonb;
  v_grant_expiry timestamptz;
  v_workflow jsonb;
  v_workflow_status text;
BEGIN
  SELECT * INTO v_run
    FROM aegis_authority.orchestration_run_requests
   WHERE tenant_id=NEW.tenant_id AND run_id=NEW.run_id;
  IF NOT FOUND
     OR v_run.status <> 'leased'
     OR v_run.lease_owner <> session_user
     OR NEW.authorized_database_login <> session_user
     OR v_run.lease_owner IS DISTINCT FROM NEW.authorized_database_login
     OR v_run.lease_expires_at <= clock_timestamp()
     OR v_run.fencing_token <> NEW.fencing_token
     OR v_run.action_digest IS DISTINCT FROM NEW.action_digest
     OR v_run.workflow_id IS DISTINCT FROM NEW.workflow_id
     OR v_run.workflow_version IS DISTINCT FROM NEW.workflow_version
     OR v_run.step_id IS DISTINCT FROM NEW.step_id THEN
    RAISE EXCEPTION 'dispatch intent requires the current authenticated worker lease and exact proposal binding'
      USING ERRCODE = '42501';
  END IF;

  SELECT scope, expires_at INTO v_scope, v_grant_expiry
    FROM aegis_authority.orchestration_connector_grants
   WHERE tenant_id=NEW.tenant_id AND grant_id=NEW.grant_id
     AND workflow_id=NEW.workflow_id
     AND workflow_version=NEW.workflow_version
     AND step_id=NEW.step_id
     AND connector_id=NEW.connector_id
     AND authorized_database_login=NEW.authorized_database_login;
  IF v_scope IS NULL OR v_scope->>'access' <> 'read_only'
     OR v_scope->>'external_side_effects' <> 'false'
     OR v_grant_expiry <= clock_timestamp()
     OR EXISTS (
       SELECT 1 FROM aegis_authority.orchestration_connector_revocations
        WHERE tenant_id=NEW.tenant_id AND grant_id=NEW.grant_id
     ) THEN
    RAISE EXCEPTION 'connector grant is missing, expired, revoked, or outside read-only scope'
      USING ERRCODE = '42501';
  END IF;

  IF NOT EXISTS (
    SELECT 1 FROM aegis_authority.orchestration_preflight_checks p
     WHERE p.tenant_id=NEW.tenant_id AND p.run_id=NEW.run_id
       AND p.fencing_token=NEW.fencing_token
       AND p.lease_owner=session_user
       AND p.action_digest=NEW.action_digest
  ) THEN
    RAISE EXCEPTION 'dispatch intent requires matching preflight evidence'
      USING ERRCODE = '42501';
  END IF;

  SELECT workflow, status INTO v_workflow, v_workflow_status
    FROM aegis_authority.orchestration_workflows
   WHERE tenant_id=NEW.tenant_id AND workflow_id=NEW.workflow_id
     AND workflow_version=NEW.workflow_version;
  IF v_workflow_status IS DISTINCT FROM 'active'
     OR v_workflow->>'dry_run' IS DISTINCT FROM 'true'
     OR v_workflow->>'execution_enabled' IS DISTINCT FROM 'false'
     OR NOT EXISTS (
       SELECT 1 FROM jsonb_array_elements(v_workflow->'steps') step
        WHERE step->>'id'=NEW.step_id
          AND step->>'connector'='local_evidence_reader'
          AND step->>'action'='collect_additional_evidence'
          AND step->>'requires_human_approval'='true'
     ) THEN
    RAISE EXCEPTION 'dispatch intent is restricted to the active read-only evidence step'
      USING ERRCODE = '42501';
  END IF;
  RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION aegis_authority.validate_orchestration_dispatch_intent() FROM PUBLIC;
CREATE TRIGGER orchestration_dispatch_intent_validate
BEFORE INSERT ON aegis_authority.orchestration_dispatch_intents
FOR EACH ROW EXECUTE FUNCTION aegis_authority.validate_orchestration_dispatch_intent();
CREATE TRIGGER orchestration_dispatch_intents_append_only
BEFORE UPDATE OR DELETE ON aegis_authority.orchestration_dispatch_intents
FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_orchestration_evidence_mutation();

GRANT CREATE ON SCHEMA aegis_authority TO snarg_tenant_identity_owner;

DO $policies$
DECLARE t text;
BEGIN
  FOREACH t IN ARRAY ARRAY[
    'orchestration_connector_grants',
    'orchestration_connector_revocations',
    'orchestration_dispatch_intents'
  ] LOOP
    EXECUTE format('ALTER TABLE aegis_authority.%I ENABLE ROW LEVEL SECURITY',t);
    EXECUTE format('ALTER TABLE aegis_authority.%I FORCE ROW LEVEL SECURITY',t);
    EXECUTE format(
      'CREATE POLICY %I ON aegis_authority.%I USING (tenant_id=aegis_authority.current_tenant_id()) WITH CHECK (tenant_id=aegis_authority.current_tenant_id())',
      t||'_tenant_isolation',t);
    EXECUTE format('REVOKE ALL ON aegis_authority.%I FROM PUBLIC',t);
    EXECUTE format('ALTER TABLE aegis_authority.%I OWNER TO snarg_tenant_identity_owner',t);
  END LOOP;
END;
$policies$;
REVOKE CREATE ON SCHEMA aegis_authority FROM snarg_tenant_identity_owner;

GRANT USAGE ON SCHEMA aegis_authority TO snarg_connector_authority;
-- The separate operator is subject to tenant RLS too; resolve its tenant from session_user.
GRANT EXECUTE ON FUNCTION aegis_authority.current_tenant_id() TO snarg_connector_authority;
GRANT SELECT ON aegis_authority.orchestration_workflows,
  aegis_authority.orchestration_connector_grants,
  aegis_authority.orchestration_connector_revocations
  TO snarg_tenant_runtime;
GRANT INSERT (tenant_id,grant_id,workflow_id,workflow_version,step_id,
  connector_id,authorized_database_login,scope,expires_at)
  ON aegis_authority.orchestration_connector_grants TO snarg_connector_authority;
GRANT SELECT ON aegis_authority.orchestration_workflows,
  aegis_authority.orchestration_connector_grants
  TO snarg_connector_authority;
GRANT INSERT (tenant_id,revocation_id,grant_id,revocation_reason)
  ON aegis_authority.orchestration_connector_revocations TO snarg_connector_authority;
GRANT SELECT ON aegis_authority.orchestration_connector_revocations
  TO snarg_connector_authority;
GRANT SELECT, INSERT (tenant_id,intent_id,run_id,grant_id,workflow_id,
  workflow_version,step_id,connector_id,authorized_database_login,
  fencing_token,action_digest,idempotency_key,intent_kind)
  ON aegis_authority.orchestration_dispatch_intents TO snarg_tenant_runtime;
GRANT SELECT ON aegis_authority.orchestration_dispatch_intents TO snarg_tenant_runtime;

COMMIT;
