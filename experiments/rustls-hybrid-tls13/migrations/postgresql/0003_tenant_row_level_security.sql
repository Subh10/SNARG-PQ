-- Enforce tenant isolation in PostgreSQL for the SNARG-PQ authority and execution tables.
-- TRANSITIONAL TEST/PROTOTYPE POLICY ONLY: snarg.tenant_id is caller-settable and is NOT an authenticated tenant identity.
-- Do not treat this GUC-based policy as a production tenant security boundary.
-- Production RLS must derive tenant identity from a trusted database-authenticated principal.
-- Apply after 0002_durable_tool_execution.sql.
BEGIN;

DO $$
DECLARE
    table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'agents',
        'agent_invocation_bindings',
        'tool_grants',
        'agent_audit_events',
        'tool_execution_intents',
        'tool_execution_lease_events'
    ]
    LOOP
        EXECUTE format(
            'ALTER TABLE aegis_authority.%I ENABLE ROW LEVEL SECURITY',
            table_name
        );
        EXECUTE format(
            'ALTER TABLE aegis_authority.%I FORCE ROW LEVEL SECURITY',
            table_name
        );
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON aegis_authority.%I
             USING (tenant_id = nullif(current_setting(''snarg.tenant_id'', true), ''''))
             WITH CHECK (tenant_id = nullif(current_setting(''snarg.tenant_id'', true), ''''))',
            table_name
        );
    END LOOP;
END;
$$;

COMMIT;
