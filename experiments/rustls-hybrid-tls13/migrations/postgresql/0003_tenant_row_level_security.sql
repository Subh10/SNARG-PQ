-- Enforce tenant isolation in PostgreSQL for the AEGIS authority and execution tables.
-- The application must set aegis.tenant_id transaction-locally from verified auth context.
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
             USING (tenant_id = nullif(current_setting(''aegis.tenant_id'', true), ''''))
             WITH CHECK (tenant_id = nullif(current_setting(''aegis.tenant_id'', true), ''''))',
            table_name
        );
    END LOOP;
END;
$$;

COMMIT;
