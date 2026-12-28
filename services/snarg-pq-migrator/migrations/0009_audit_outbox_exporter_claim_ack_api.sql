-- Ordered, lease-fenced authority audit outbox export protocol.
-- The exporter has no direct table access. Only a dedicated NOLOGIN function
-- owner receives the minimum table privileges required by the SECURITY DEFINER API.
SET LOCAL ROLE snarg_control_owner;

DO $guard$
BEGIN
    IF EXISTS (
        SELECT 1 FROM snarg_control.authority_audit_outbox
        WHERE exported_at IS NOT NULL
    ) THEN
        RAISE EXCEPTION
            'cannot initialize ordered exporter streams after legacy outbox export';
    END IF;
END
$guard$;

CREATE TABLE snarg_control.authority_audit_export_streams (
    stream_id text COLLATE "C" PRIMARY KEY,
    tenant_id text COLLATE "C"
        REFERENCES snarg_control.tenants(tenant_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    last_sequence bigint NOT NULL DEFAULT 0 CHECK (last_sequence >= 0),
    last_exported_sequence bigint NOT NULL DEFAULT 0
        CHECK (last_exported_sequence >= 0),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    CHECK (last_exported_sequence <= last_sequence),
    CHECK (
        (tenant_id IS NULL AND stream_id = 'system')
        OR (tenant_id IS NOT NULL AND stream_id = 'tenant:' || tenant_id)
    )
);
CREATE UNIQUE INDEX authority_audit_export_streams_tenant_uq
    ON snarg_control.authority_audit_export_streams (tenant_id)
    WHERE tenant_id IS NOT NULL;
CREATE UNIQUE INDEX authority_audit_export_streams_system_uq
    ON snarg_control.authority_audit_export_streams ((tenant_id IS NULL))
    WHERE tenant_id IS NULL;

ALTER TABLE snarg_control.authority_audit_outbox
    ADD COLUMN stream_id text COLLATE "C",
    ADD COLUMN stream_sequence bigint,
    ADD COLUMN encoding_version smallint NOT NULL DEFAULT 1
        CHECK (encoding_version = 1),
    ADD COLUMN lease_token uuid,
    ADD COLUMN lease_generation bigint NOT NULL DEFAULT 0
        CHECK (lease_generation >= 0),
    ADD COLUMN lease_expires_at timestamptz,
    ADD COLUMN lease_exporter_identity text COLLATE "C";

WITH ranked AS (
    SELECT
        event_id,
        CASE WHEN tenant_id IS NULL THEN 'system'
             ELSE 'tenant:' || tenant_id END AS stream_id,
        row_number() OVER (
            PARTITION BY tenant_id
            ORDER BY event_id
        )::bigint AS stream_sequence
    FROM snarg_control.authority_audit_outbox
)
UPDATE snarg_control.authority_audit_outbox AS outbox
   SET stream_id = ranked.stream_id,
       stream_sequence = ranked.stream_sequence
  FROM ranked
 WHERE ranked.event_id = outbox.event_id;

INSERT INTO snarg_control.authority_audit_export_streams
    (stream_id, tenant_id, last_sequence, last_exported_sequence)
SELECT stream_id, tenant_id, max(stream_sequence), 0
  FROM snarg_control.authority_audit_outbox
 GROUP BY stream_id, tenant_id;

ALTER TABLE snarg_control.authority_audit_outbox
    ALTER COLUMN stream_id SET NOT NULL,
    ALTER COLUMN stream_sequence SET NOT NULL,
    ADD CONSTRAINT authority_audit_outbox_stream_fk
        FOREIGN KEY (stream_id)
        REFERENCES snarg_control.authority_audit_export_streams(stream_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    ADD CONSTRAINT authority_audit_outbox_stream_sequence_uq
        UNIQUE (stream_id, stream_sequence),
    ADD CONSTRAINT authority_audit_outbox_lease_fields_ck
        CHECK (
            (lease_token IS NULL) = (lease_expires_at IS NULL)
            AND (lease_token IS NULL) = (lease_exporter_identity IS NULL)
        );
CREATE INDEX authority_audit_outbox_stream_pending_idx
    ON snarg_control.authority_audit_outbox (stream_id, stream_sequence)
    WHERE exported_at IS NULL;

CREATE OR REPLACE FUNCTION snarg_control.enqueue_authority_audit_outbox()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, snarg_control
AS $fn$
DECLARE
    v_stream_id text;
    v_sequence bigint;
BEGIN
    v_stream_id := CASE
        WHEN NEW.tenant_id IS NULL THEN 'system'
        ELSE 'tenant:' || NEW.tenant_id
    END;

    INSERT INTO snarg_control.authority_audit_export_streams (stream_id, tenant_id)
    VALUES (v_stream_id, NEW.tenant_id)
    ON CONFLICT (stream_id) DO NOTHING;

    -- The stream-head row lock serializes sequence allocation until the
    -- enclosing audit transaction commits or rolls back.
    UPDATE snarg_control.authority_audit_export_streams
       SET last_sequence = last_sequence + 1,
           updated_at = clock_timestamp()
     WHERE stream_id = v_stream_id
     RETURNING last_sequence INTO STRICT v_sequence;

    INSERT INTO snarg_control.authority_audit_outbox (
        event_id, event_uuid, tenant_id, occurred_at, event_type, event_payload,
        stream_id, stream_sequence, encoding_version
    )
    VALUES (
        NEW.event_id, NEW.event_uuid, NEW.tenant_id, NEW.occurred_at, NEW.event_type,
        jsonb_build_object(
            'event_uuid', NEW.event_uuid,
            'tenant_id', NEW.tenant_id,
            'actor_issuer', NEW.actor_issuer,
            'actor_subject', NEW.actor_subject,
            'actor_type', NEW.actor_type,
            'event_type', NEW.event_type,
            'target_type', NEW.target_type,
            'target_id', NEW.target_id,
            'decision', NEW.decision,
            'reason_code', NEW.reason_code,
            'correlation_id', NEW.correlation_id,
            'occurred_at', NEW.occurred_at,
            'details', NEW.details
        ),
        v_stream_id, v_sequence, 1
    );
    RETURN NEW;
END
$fn$;

-- The workload identity is the PostgreSQL login established by the selected
-- mTLS authentication profile. Caller-supplied IDs and session variables are
-- never treated as authentication.
GRANT USAGE, CREATE ON SCHEMA snarg_control TO snarg_audit_exporter_fn_owner;
GRANT SELECT ON snarg_control.authority_audit_outbox
    TO snarg_audit_exporter_fn_owner;
GRANT UPDATE (
    lease_token, lease_generation, lease_expires_at, lease_exporter_identity,
    attempt_count, exported_at
) ON snarg_control.authority_audit_outbox
    TO snarg_audit_exporter_fn_owner;
GRANT SELECT ON snarg_control.authority_audit_export_streams
    TO snarg_audit_exporter_fn_owner;
GRANT UPDATE (last_exported_sequence, updated_at)
    ON snarg_control.authority_audit_export_streams
    TO snarg_audit_exporter_fn_owner;

SET LOCAL ROLE snarg_audit_exporter_fn_owner;

CREATE FUNCTION snarg_control.claim_authority_audit_outbox_v1(
    p_tenant_id text,
    p_batch_size integer,
    p_lease_seconds integer
)
RETURNS TABLE (
    event_id bigint,
    event_uuid uuid,
    stream_id text,
    stream_sequence bigint,
    tenant_id text,
    occurred_at timestamptz,
    event_type text,
    event_payload jsonb,
    encoding_version smallint,
    lease_token uuid,
    lease_generation bigint,
    lease_expires_at timestamptz
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, snarg_control
AS $fn$
DECLARE
    v_stream_id text;
    v_last_exported bigint;
    v_count bigint;
    v_min_sequence bigint;
    v_max_sequence bigint;
    v_has_exported boolean;
    v_has_live_lease boolean;
    v_token uuid;
BEGIN
    IF session_user <> 'snarg_audit_exporter' THEN
        RAISE EXCEPTION 'dedicated audit exporter identity required'
            USING ERRCODE = '42501';
    END IF;
    IF p_batch_size IS NULL OR p_batch_size NOT BETWEEN 1 AND 100
       OR p_lease_seconds IS NULL OR p_lease_seconds NOT BETWEEN 1 AND 3600
       OR (p_tenant_id IS NOT NULL
           AND p_tenant_id !~ '^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$') THEN
        RAISE EXCEPTION 'invalid audit outbox claim bounds'
            USING ERRCODE = '22023';
    END IF;

    v_stream_id := CASE WHEN p_tenant_id IS NULL
                        THEN 'system' ELSE 'tenant:' || p_tenant_id END;

    SELECT stream.last_exported_sequence
      INTO v_last_exported
      FROM snarg_control.authority_audit_export_streams AS stream
     WHERE stream.stream_id = v_stream_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RETURN;
    END IF;

    SELECT count(*), min(batch.stream_sequence), max(batch.stream_sequence),
           COALESCE(bool_or(batch.exported_at IS NOT NULL), false),
           COALESCE(bool_or(batch.lease_expires_at > clock_timestamp()), false)
      INTO v_count, v_min_sequence, v_max_sequence,
           v_has_exported, v_has_live_lease
      FROM (
          SELECT outbox.stream_sequence, outbox.exported_at, outbox.lease_expires_at
            FROM snarg_control.authority_audit_outbox AS outbox
           WHERE outbox.stream_id = v_stream_id
             AND outbox.stream_sequence > v_last_exported
           ORDER BY outbox.stream_sequence
           LIMIT p_batch_size
      ) AS batch;

    IF v_count = 0 THEN
        RETURN;
    END IF;
    IF v_has_exported
       OR v_min_sequence <> v_last_exported + 1
       OR v_max_sequence <> v_last_exported + v_count THEN
        RAISE EXCEPTION 'audit outbox stream has an exported or missing sequence'
            USING ERRCODE = '55000';
    END IF;
    -- Do not let a second exporter leapfrog a live lease at the head of a stream.
    IF v_has_live_lease THEN
        RETURN;
    END IF;

    v_token := gen_random_uuid();
    RETURN QUERY
    WITH claimed AS (
        UPDATE snarg_control.authority_audit_outbox AS outbox
           SET lease_token = v_token,
               lease_generation = outbox.lease_generation + 1,
               lease_expires_at = clock_timestamp()
                   + make_interval(secs => p_lease_seconds),
               lease_exporter_identity = session_user,
               attempt_count = outbox.attempt_count + 1
         WHERE outbox.stream_id = v_stream_id
           AND outbox.stream_sequence BETWEEN v_last_exported + 1
                                          AND v_last_exported + v_count
           AND outbox.exported_at IS NULL
        RETURNING outbox.event_id, outbox.event_uuid, outbox.stream_id,
                  outbox.stream_sequence, outbox.tenant_id, outbox.occurred_at,
                  outbox.event_type, outbox.event_payload, outbox.encoding_version,
                  outbox.lease_token, outbox.lease_generation, outbox.lease_expires_at
    )
    SELECT claimed.event_id, claimed.event_uuid, claimed.stream_id,
           claimed.stream_sequence, claimed.tenant_id, claimed.occurred_at,
           claimed.event_type, claimed.event_payload, claimed.encoding_version,
           claimed.lease_token, claimed.lease_generation, claimed.lease_expires_at
      FROM claimed
     ORDER BY claimed.stream_sequence;
END
$fn$;

CREATE FUNCTION snarg_control.acknowledge_authority_audit_outbox_v1(
    p_event_ids bigint[],
    p_lease_generations bigint[],
    p_lease_token uuid
)
RETURNS TABLE (
    stream_id text,
    exported_through_sequence bigint,
    acknowledged_count integer,
    acknowledged_at timestamptz
)
LANGUAGE plpgsql
VOLATILE
SECURITY DEFINER
SET search_path = pg_catalog, snarg_control
AS $fn$
DECLARE
    v_stream_id text;
    v_last_exported bigint;
    v_count bigint;
    v_min_sequence bigint;
    v_max_sequence bigint;
    v_distinct_streams bigint;
    v_all_leases_valid boolean;
    v_input_order bigint[];
    v_sequence_order bigint[];
    v_now timestamptz;
BEGIN
    IF session_user <> 'snarg_audit_exporter' THEN
        RAISE EXCEPTION 'dedicated audit exporter identity required'
            USING ERRCODE = '42501';
    END IF;
    IF p_event_ids IS NULL OR p_lease_generations IS NULL
       OR cardinality(p_event_ids) NOT BETWEEN 1 AND 100
       OR cardinality(p_event_ids) <> cardinality(p_lease_generations)
       OR p_lease_token IS NULL
       OR array_position(p_event_ids, NULL) IS NOT NULL
       OR array_position(p_lease_generations, NULL) IS NOT NULL THEN
        RAISE EXCEPTION 'invalid audit outbox acknowledgement batch'
            USING ERRCODE = '22023';
    END IF;
    IF (SELECT count(DISTINCT event_id) FROM unnest(p_event_ids) AS ids(event_id))
       <> cardinality(p_event_ids) THEN
        RAISE EXCEPTION 'duplicate event ID in acknowledgement batch'
            USING ERRCODE = '22023';
    END IF;

    SELECT outbox.stream_id
      INTO v_stream_id
      FROM snarg_control.authority_audit_outbox AS outbox
     WHERE outbox.event_id = p_event_ids[1];
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unknown audit outbox event'
            USING ERRCODE = '22023';
    END IF;

    -- Lock order is stream head, then outbox rows ordered by sequence.
    SELECT stream.last_exported_sequence
      INTO v_last_exported
      FROM snarg_control.authority_audit_export_streams AS stream
     WHERE stream.stream_id = v_stream_id
     FOR UPDATE;
    IF NOT FOUND THEN
        RAISE EXCEPTION 'unknown audit export stream'
            USING ERRCODE = '55000';
    END IF;

    PERFORM outbox.event_id
      FROM snarg_control.authority_audit_outbox AS outbox
      JOIN unnest(p_event_ids, p_lease_generations)
           WITH ORDINALITY AS supplied(event_id, lease_generation, ordinal)
        ON supplied.event_id = outbox.event_id
     ORDER BY outbox.stream_sequence
     FOR UPDATE OF outbox;

    SELECT count(*), min(outbox.stream_sequence), max(outbox.stream_sequence),
           count(DISTINCT outbox.stream_id),
           COALESCE(bool_and(
               outbox.lease_token = p_lease_token
               AND outbox.lease_generation = supplied.lease_generation
               AND outbox.lease_exporter_identity = session_user
               AND outbox.lease_expires_at > clock_timestamp()
               AND outbox.exported_at IS NULL
           ), false),
           array_agg(outbox.event_id ORDER BY supplied.ordinal),
           array_agg(outbox.event_id ORDER BY outbox.stream_sequence)
      INTO v_count, v_min_sequence, v_max_sequence, v_distinct_streams,
           v_all_leases_valid, v_input_order, v_sequence_order
      FROM snarg_control.authority_audit_outbox AS outbox
      JOIN unnest(p_event_ids, p_lease_generations)
           WITH ORDINALITY AS supplied(event_id, lease_generation, ordinal)
        ON supplied.event_id = outbox.event_id;

    IF v_count <> cardinality(p_event_ids)
       OR v_distinct_streams <> 1
       OR NOT v_all_leases_valid
       OR v_min_sequence <> v_last_exported + 1
       OR v_max_sequence <> v_last_exported + v_count
       OR v_input_order IS DISTINCT FROM v_sequence_order THEN
        RAISE EXCEPTION 'audit outbox acknowledgement is stale, incomplete, or out of order'
            USING ERRCODE = '42501';
    END IF;

    v_now := clock_timestamp();
    UPDATE snarg_control.authority_audit_outbox AS outbox
       SET exported_at = v_now,
           lease_token = NULL,
           lease_expires_at = NULL,
           lease_exporter_identity = NULL
     WHERE outbox.event_id = ANY(p_event_ids);

    UPDATE snarg_control.authority_audit_export_streams AS stream
       SET last_exported_sequence = v_max_sequence,
           updated_at = v_now
     WHERE stream.stream_id = v_stream_id
       AND stream.last_exported_sequence = v_last_exported;

    IF NOT FOUND THEN
        RAISE EXCEPTION 'audit export checkpoint changed unexpectedly'
            USING ERRCODE = '40001';
    END IF;

    RETURN QUERY SELECT v_stream_id, v_max_sequence,
                        v_count::integer, v_now;
END
$fn$;

REVOKE ALL ON FUNCTION snarg_control.claim_authority_audit_outbox_v1(text, integer, integer)
    FROM PUBLIC;
REVOKE ALL ON FUNCTION snarg_control.acknowledge_authority_audit_outbox_v1(bigint[], bigint[], uuid)
    FROM PUBLIC;

COMMENT ON FUNCTION snarg_control.claim_authority_audit_outbox_v1(text, integer, integer) IS
    'Claims the next bounded contiguous batch for one stream; session_user must be snarg_audit_exporter; lease token and generation fence stale workers.';
COMMENT ON FUNCTION snarg_control.acknowledge_authority_audit_outbox_v1(bigint[], bigint[], uuid) IS
    'Advances one stream checkpoint only for the exact contiguous, unexpired batch leased to the authenticated exporter; caller asserts independent archive confirmation.';

RESET ROLE;
SET LOCAL ROLE snarg_control_owner;
REVOKE CREATE ON SCHEMA snarg_control FROM snarg_audit_exporter_fn_owner;
RESET ROLE;
