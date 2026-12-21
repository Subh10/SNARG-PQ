-- SNARG-PQ F-04: per-stream SHA-256 hash chaining for orchestration audit events.
-- This detects row alteration, deletion, and sequence gaps when verified against
-- a separately protected checkpoint. It does not protect against a database
-- owner/superuser rewriting the entire chain and its checkpoint.
BEGIN;

-- pgcrypto provides digest(bytea, text); stock PostgreSQL does not enable it by default.
CREATE EXTENSION IF NOT EXISTS pgcrypto WITH SCHEMA public;

CREATE FUNCTION aegis_authority.orchestration_audit_event_digest(
    p_previous_hash bytea,
    p_event jsonb
)
RETURNS bytea
LANGUAGE sql
IMMUTABLE
STRICT
SET search_path = pg_catalog, public
AS $fn$
    SELECT public.digest(p_previous_hash || convert_to(p_event::text, 'UTF8'), 'sha256')
$fn$;

ALTER TABLE aegis_authority.orchestration_audit_events
    ADD COLUMN previous_hash bytea,
    ADD COLUMN event_hash bytea;

-- Backfill any pre-existing stream in sequence order. The existing immutable-row
-- trigger is disabled only inside this migration transaction.
ALTER TABLE aegis_authority.orchestration_audit_events
    DISABLE TRIGGER orchestration_audit_events_no_update_delete;

DO $backfill$
DECLARE
    v_stream record;
    v_event record;
    v_previous_hash bytea;
    v_event_json jsonb;
    v_event_hash bytea;
BEGIN
    FOR v_stream IN
        SELECT DISTINCT tenant_id, workflow_id, workflow_version
          FROM aegis_authority.orchestration_audit_events
         ORDER BY tenant_id, workflow_id, workflow_version
    LOOP
        v_previous_hash := decode(repeat('00', 32), 'hex');
        FOR v_event IN
            SELECT *
              FROM aegis_authority.orchestration_audit_events
             WHERE tenant_id = v_stream.tenant_id
               AND workflow_id = v_stream.workflow_id
               AND workflow_version = v_stream.workflow_version
             ORDER BY sequence
        LOOP
            v_event_json := jsonb_build_object(
                'event_id', v_event.event_id,
                'tenant_id', v_event.tenant_id,
                'workflow_id', v_event.workflow_id,
                'workflow_version', v_event.workflow_version,
                'sequence', v_event.sequence,
                'recorded_at_epoch', extract(epoch FROM v_event.recorded_at),
                'event_kind', v_event.event_kind,
                'step_id', v_event.step_id,
                'actor_id', v_event.actor_id,
                'idempotency_key', v_event.idempotency_key
            );
            v_event_hash := aegis_authority.orchestration_audit_event_digest(
                v_previous_hash, v_event_json
            );
            UPDATE aegis_authority.orchestration_audit_events
               SET previous_hash = v_previous_hash, event_hash = v_event_hash
             WHERE tenant_id = v_event.tenant_id
               AND workflow_id = v_event.workflow_id
               AND workflow_version = v_event.workflow_version
               AND sequence = v_event.sequence;
            v_previous_hash := v_event_hash;
        END LOOP;
    END LOOP;
END;
$backfill$;

ALTER TABLE aegis_authority.orchestration_audit_events
    ENABLE TRIGGER orchestration_audit_events_no_update_delete;

ALTER TABLE aegis_authority.orchestration_audit_events
    ALTER COLUMN previous_hash SET NOT NULL,
    ALTER COLUMN event_hash SET NOT NULL,
    ADD CONSTRAINT orchestration_audit_hash_lengths
      CHECK (octet_length(previous_hash) = 32 AND octet_length(event_hash) = 32);

CREATE OR REPLACE FUNCTION aegis_authority.append_orchestration_audit_event(
    p_event_id uuid,
    p_tenant_id text,
    p_workflow_id text,
    p_workflow_version text,
    p_event_kind text,
    p_step_id text,
    p_actor_id text,
    p_idempotency_key text
)
RETURNS bigint
LANGUAGE plpgsql
SECURITY DEFINER
SET search_path = pg_catalog, aegis_authority, public
AS $audit$
DECLARE
    v_sequence bigint;
    v_last_recorded_at timestamptz;
    v_recorded_at timestamptz;
    v_current_tenant text;
    v_previous_hash bytea;
    v_event_hash bytea;
    v_event_json jsonb;
BEGIN
    v_current_tenant := nullif(current_setting('aegis.tenant_id', true), '');
    IF v_current_tenant IS NULL OR v_current_tenant <> p_tenant_id THEN
        RAISE EXCEPTION 'tenant context mismatch';
    END IF;
    IF p_event_id IS NULL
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

    SELECT event_hash INTO v_previous_hash
      FROM aegis_authority.orchestration_audit_events
     WHERE tenant_id = p_tenant_id
       AND workflow_id = p_workflow_id
       AND workflow_version = p_workflow_version
       AND sequence = v_sequence;

    IF v_sequence = 0 THEN
        v_previous_hash := decode(repeat('00', 32), 'hex');
    ELSIF v_previous_hash IS NULL THEN
        RAISE EXCEPTION 'audit stream hash cursor is missing';
    END IF;

    v_recorded_at := clock_timestamp();
    IF v_last_recorded_at IS NOT NULL AND v_recorded_at <= v_last_recorded_at THEN
        v_recorded_at := v_last_recorded_at + interval '1 microsecond';
    END IF;
    v_sequence := v_sequence + 1;

    v_event_json := jsonb_build_object(
        'event_id', p_event_id,
        'tenant_id', p_tenant_id,
        'workflow_id', p_workflow_id,
        'workflow_version', p_workflow_version,
        'sequence', v_sequence,
        'recorded_at_epoch', extract(epoch FROM v_recorded_at),
        'event_kind', p_event_kind,
        'step_id', p_step_id,
        'actor_id', p_actor_id,
        'idempotency_key', p_idempotency_key
    );
    v_event_hash := aegis_authority.orchestration_audit_event_digest(
        v_previous_hash, v_event_json
    );

    INSERT INTO aegis_authority.orchestration_audit_events (
        event_id, tenant_id, workflow_id, workflow_version, sequence,
        recorded_at, event_kind, step_id, actor_id, idempotency_key,
        previous_hash, event_hash
    ) VALUES (
        p_event_id, p_tenant_id, p_workflow_id, p_workflow_version, v_sequence,
        v_recorded_at, p_event_kind, p_step_id, p_actor_id, p_idempotency_key,
        v_previous_hash, v_event_hash
    );

    UPDATE aegis_authority.orchestration_audit_streams
       SET last_sequence = v_sequence,
           last_recorded_at = v_recorded_at,
           updated_at = clock_timestamp()
     WHERE tenant_id = p_tenant_id
       AND workflow_id = p_workflow_id
       AND workflow_version = p_workflow_version;

    RETURN v_sequence;
END;
$audit$;

CREATE FUNCTION aegis_authority.verify_orchestration_audit_stream(
    p_tenant_id text,
    p_workflow_id text,
    p_workflow_version text
)
RETURNS boolean
LANGUAGE plpgsql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, aegis_authority, public
AS $verify$
DECLARE
    v_current_tenant text;
    v_stream record;
    v_event record;
    v_expected_sequence bigint := 0;
    v_previous_hash bytea := decode(repeat('00', 32), 'hex');
    v_event_json jsonb;
    v_expected_hash bytea;
BEGIN
    v_current_tenant := nullif(current_setting('aegis.tenant_id', true), '');
    IF v_current_tenant IS NULL OR v_current_tenant <> p_tenant_id THEN
        RAISE EXCEPTION 'tenant context mismatch';
    END IF;

    SELECT last_sequence INTO v_stream
      FROM aegis_authority.orchestration_audit_streams
     WHERE tenant_id = p_tenant_id
       AND workflow_id = p_workflow_id
       AND workflow_version = p_workflow_version;
    IF NOT FOUND THEN
        RETURN false;
    END IF;

    FOR v_event IN
        SELECT * FROM aegis_authority.orchestration_audit_events
         WHERE tenant_id = p_tenant_id
           AND workflow_id = p_workflow_id
           AND workflow_version = p_workflow_version
         ORDER BY sequence
    LOOP
        v_expected_sequence := v_expected_sequence + 1;
        IF v_event.sequence <> v_expected_sequence
           OR v_event.previous_hash IS DISTINCT FROM v_previous_hash THEN
            RETURN false;
        END IF;
        v_event_json := jsonb_build_object(
            'event_id', v_event.event_id,
            'tenant_id', v_event.tenant_id,
            'workflow_id', v_event.workflow_id,
            'workflow_version', v_event.workflow_version,
            'sequence', v_event.sequence,
            'recorded_at_epoch', extract(epoch FROM v_event.recorded_at),
            'event_kind', v_event.event_kind,
            'step_id', v_event.step_id,
            'actor_id', v_event.actor_id,
            'idempotency_key', v_event.idempotency_key
        );
        v_expected_hash := aegis_authority.orchestration_audit_event_digest(
            v_previous_hash, v_event_json
        );
        IF v_event.event_hash IS DISTINCT FROM v_expected_hash THEN
            RETURN false;
        END IF;
        v_previous_hash := v_expected_hash;
    END LOOP;

    RETURN v_expected_sequence = v_stream.last_sequence;
END;
$verify$;

REVOKE ALL ON FUNCTION aegis_authority.orchestration_audit_event_digest(bytea, jsonb) FROM PUBLIC;
REVOKE ALL ON FUNCTION aegis_authority.verify_orchestration_audit_stream(text, text, text) FROM PUBLIC;
REVOKE ALL ON FUNCTION aegis_authority.append_orchestration_audit_event(
    uuid, text, text, text, text, text, text, text
) FROM PUBLIC;

COMMIT;
