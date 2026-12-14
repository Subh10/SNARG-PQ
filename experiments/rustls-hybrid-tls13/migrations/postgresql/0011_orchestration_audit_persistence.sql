-- Durable tenant-scoped orchestration audit streams.
-- Append through the function below; audit event rows are immutable.
-- Runtime roles should receive function execution and the minimum table privileges,
-- not ownership or UPDATE/DELETE/TRUNCATE on the event table.
BEGIN;

CREATE TABLE aegis_authority.orchestration_audit_streams (
    tenant_id text NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 200),
    workflow_id text NOT NULL CHECK (length(workflow_id) BETWEEN 1 AND 200),
    workflow_version text NOT NULL CHECK (length(workflow_version) BETWEEN 1 AND 80),
    last_sequence bigint NOT NULL DEFAULT 0 CHECK (last_sequence >= 0),
    last_recorded_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, workflow_id, workflow_version),
    CHECK ((last_sequence = 0) = (last_recorded_at IS NULL))
);

CREATE TABLE aegis_authority.orchestration_audit_events (
    event_id uuid NOT NULL,
    tenant_id text NOT NULL,
    workflow_id text NOT NULL,
    workflow_version text NOT NULL,
    sequence bigint NOT NULL CHECK (sequence > 0),
    recorded_at timestamptz NOT NULL,
    event_kind text NOT NULL CHECK (
        event_kind IN (
            'workflow_planned',
            'approval_requested',
            'approval_granted',
            'approval_rejected',
            'dry_run_completed'
        )
    ),
    step_id text,
    actor_id text NOT NULL CHECK (length(actor_id) BETWEEN 1 AND 200),
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 200),
    UNIQUE (event_id),
    PRIMARY KEY (tenant_id, workflow_id, workflow_version, sequence),
    UNIQUE (tenant_id, workflow_id, workflow_version, idempotency_key),
    FOREIGN KEY (tenant_id, workflow_id, workflow_version)
        REFERENCES aegis_authority.orchestration_audit_streams
            (tenant_id, workflow_id, workflow_version)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK (
        (event_kind IN ('approval_requested', 'approval_granted', 'approval_rejected')
            AND step_id IS NOT NULL AND length(step_id) BETWEEN 1 AND 200)
        OR
        (event_kind IN ('workflow_planned', 'dry_run_completed') AND step_id IS NULL)
    )
);

CREATE INDEX orchestration_audit_events_tenant_time_idx
    ON aegis_authority.orchestration_audit_events
       (tenant_id, workflow_id, workflow_version, recorded_at DESC);

CREATE FUNCTION aegis_authority.reject_orchestration_audit_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'orchestration audit events are append-only';
END;
$$;

CREATE TRIGGER orchestration_audit_events_no_update_delete
    BEFORE UPDATE OR DELETE ON aegis_authority.orchestration_audit_events
    FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_orchestration_audit_mutation();

-- The function serializes writers on one stream row, assigns sequence numbers in
-- the database, and commits the event and stream cursor in the caller's transaction.
-- Tenant identity must come from verified application auth and be set transaction-locally.
CREATE FUNCTION aegis_authority.append_orchestration_audit_event(
    p_event_id uuid,
    p_tenant_id text,
    p_workflow_id text,
    p_workflow_version text,
    p_recorded_at timestamptz,
    p_event_kind text,
    p_step_id text,
    p_actor_id text,
    p_idempotency_key text
)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, aegis_authority
AS $audit$
DECLARE
    v_sequence bigint;
    v_last_recorded_at timestamptz;
    v_current_tenant text;
BEGIN
    v_current_tenant := nullif(current_setting('aegis.tenant_id', true), '');
    IF v_current_tenant IS NULL OR v_current_tenant <> p_tenant_id THEN
        RAISE EXCEPTION 'tenant context mismatch';
    END IF;
    IF p_event_id IS NULL OR p_recorded_at IS NULL OR NOT isfinite(p_recorded_at)
       OR p_workflow_id IS NULL OR length(p_workflow_id) NOT BETWEEN 1 AND 200
       OR p_workflow_version IS NULL OR length(p_workflow_version) NOT BETWEEN 1 AND 80
       OR p_actor_id IS NULL OR length(p_actor_id) NOT BETWEEN 1 AND 200
       OR p_idempotency_key IS NULL OR length(p_idempotency_key) NOT BETWEEN 1 AND 200
    THEN
        RAISE EXCEPTION 'invalid orchestration audit event';
    END IF;
    IF p_event_kind NOT IN (
        'workflow_planned', 'approval_requested', 'approval_granted',
        'approval_rejected', 'dry_run_completed'
    ) THEN
        RAISE EXCEPTION 'unsupported orchestration audit event kind';
    END IF;
    IF (p_event_kind IN ('approval_requested', 'approval_granted', 'approval_rejected')
        AND (p_step_id IS NULL OR length(p_step_id) NOT BETWEEN 1 AND 200))
       OR (p_event_kind IN ('workflow_planned', 'dry_run_completed') AND p_step_id IS NOT NULL)
    THEN
        RAISE EXCEPTION 'invalid orchestration audit step binding';
    END IF;

    INSERT INTO aegis_authority.orchestration_audit_streams (
        tenant_id, workflow_id, workflow_version
    ) VALUES (p_tenant_id, p_workflow_id, p_workflow_version)
    ON CONFLICT (tenant_id, workflow_id, workflow_version) DO NOTHING;

    SELECT last_sequence, last_recorded_at
      INTO v_sequence, v_last_recorded_at
      FROM aegis_authority.orchestration_audit_streams
     WHERE tenant_id = p_tenant_id
       AND workflow_id = p_workflow_id
       AND workflow_version = p_workflow_version
     FOR UPDATE;

    IF v_last_recorded_at IS NOT NULL AND p_recorded_at <= v_last_recorded_at THEN
        RAISE EXCEPTION 'orchestration audit timestamp must increase';
    END IF;

    v_sequence := v_sequence + 1;
    INSERT INTO aegis_authority.orchestration_audit_events (
        event_id, tenant_id, workflow_id, workflow_version, sequence,
        recorded_at, event_kind, step_id, actor_id, idempotency_key
    ) VALUES (
        p_event_id, p_tenant_id, p_workflow_id, p_workflow_version, v_sequence,
        p_recorded_at, p_event_kind, p_step_id, p_actor_id, p_idempotency_key
    );

    UPDATE aegis_authority.orchestration_audit_streams
       SET last_sequence = v_sequence,
           last_recorded_at = p_recorded_at,
           updated_at = clock_timestamp()
     WHERE tenant_id = p_tenant_id
       AND workflow_id = p_workflow_id
       AND workflow_version = p_workflow_version;

    RETURN v_sequence;
END;
$audit$;

REVOKE ALL ON FUNCTION aegis_authority.append_orchestration_audit_event(
    uuid, text, text, text, timestamptz, text, text, text, text
) FROM PUBLIC;

DO $rls$
DECLARE
    table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'orchestration_audit_streams',
        'orchestration_audit_events'
    ]
    LOOP
        EXECUTE format('ALTER TABLE aegis_authority.%I ENABLE ROW LEVEL SECURITY', table_name);
        EXECUTE format('ALTER TABLE aegis_authority.%I FORCE ROW LEVEL SECURITY', table_name);
        EXECUTE format(
            'CREATE POLICY tenant_isolation ON aegis_authority.%I
             USING (tenant_id = nullif(current_setting(''aegis.tenant_id'', true), ''''))
             WITH CHECK (tenant_id = nullif(current_setting(''aegis.tenant_id'', true), ''''))',
            table_name
        );
    END LOOP;
END;
$rls$;

COMMIT;
