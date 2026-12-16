-- Bind tenant RLS to the authenticated PostgreSQL session identity.
-- This replaces every GUC-derived tenant policy after migrations 0001-0010.
-- Each tenant must connect using a distinct LOGIN role. The application may SET ROLE
-- to a shared NOLOGIN runtime role; session_user remains the tenant-specific login.
BEGIN;

DO $roles$
BEGIN
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'snarg_tenant_identity_owner') THEN
        CREATE ROLE snarg_tenant_identity_owner
            NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
    END IF;
    IF NOT EXISTS (SELECT 1 FROM pg_catalog.pg_roles WHERE rolname = 'snarg_tenant_runtime') THEN
        CREATE ROLE snarg_tenant_runtime
            NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
    END IF;
END;
$roles$;

ALTER ROLE snarg_tenant_identity_owner
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
ALTER ROLE snarg_tenant_runtime
    NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;

GRANT USAGE, CREATE ON SCHEMA aegis_authority TO snarg_tenant_identity_owner;

CREATE TABLE aegis_authority.tenant_database_role_map (
    database_role name PRIMARY KEY,
    tenant_id text NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 200),
    enabled boolean NOT NULL DEFAULT true,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (database_role <> '')
);

ALTER TABLE aegis_authority.tenant_database_role_map
    OWNER TO snarg_tenant_identity_owner;
REVOKE ALL ON aegis_authority.tenant_database_role_map FROM PUBLIC;

CREATE FUNCTION aegis_authority.current_tenant_id()
RETURNS text
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, aegis_authority
AS $function$
    SELECT mapping.tenant_id
      FROM aegis_authority.tenant_database_role_map AS mapping
     WHERE mapping.database_role = session_user
       AND mapping.enabled
$function$;

ALTER FUNCTION aegis_authority.current_tenant_id()
    OWNER TO snarg_tenant_identity_owner;
REVOKE CREATE ON SCHEMA aegis_authority FROM snarg_tenant_identity_owner;
REVOKE ALL ON FUNCTION aegis_authority.current_tenant_id() FROM PUBLIC;
GRANT USAGE ON SCHEMA aegis_authority TO snarg_tenant_runtime;
GRANT EXECUTE ON FUNCTION aegis_authority.current_tenant_id() TO snarg_tenant_runtime;

DO $policies$
DECLARE
    table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'agents',
        'agent_invocation_bindings',
        'tool_grants',
        'agent_audit_events',
        'tool_execution_intents',
        'tool_execution_lease_events',
        'tool_provider_attempts',
        'tool_provider_observations',
        'workload_trust_issuers',
        'workload_identities',
        'workload_certificates',
        'workload_identity_audit_events',
        'workload_verifier_profiles',
        'workload_verifier_profile_audit_events',
        'workload_verifier_profile_counters',
        'workload_verifier_profile_version_reservations',
        'workload_verifier_profile_reservation_events',
        'agent_model_policies',
        'agent_model_policy_revisions',
        'agent_model_policy_bindings',
        'agent_model_policy_audit_events'
    ]
    LOOP
        EXECUTE format(
            'DROP POLICY IF EXISTS tenant_isolation ON aegis_authority.%I',
            table_name
        );
        EXECUTE format(
            'DROP POLICY IF EXISTS tenant_identity_isolation ON aegis_authority.%I',
            table_name
        );
        EXECUTE format(
            'ALTER TABLE aegis_authority.%I ENABLE ROW LEVEL SECURITY',
            table_name
        );
        EXECUTE format(
            'ALTER TABLE aegis_authority.%I FORCE ROW LEVEL SECURITY',
            table_name
        );
        EXECUTE format(
            'CREATE POLICY tenant_identity_isolation ON aegis_authority.%I
             USING (tenant_id = aegis_authority.current_tenant_id())
             WITH CHECK (tenant_id = aegis_authority.current_tenant_id())',
            table_name
        );
    END LOOP;
END;
$policies$;

COMMIT;
