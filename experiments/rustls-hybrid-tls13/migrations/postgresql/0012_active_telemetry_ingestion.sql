BEGIN;
CREATE TABLE aegis_authority.telemetry_events (
 tenant_id text NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 200),
 producer_id text NOT NULL CHECK (length(producer_id) BETWEEN 1 AND 200),
 event_id uuid NOT NULL,
 producer_type text NOT NULL CHECK (producer_type IN ('agent','service','connector','gateway')),
 environment text NOT NULL CHECK (length(environment) BETWEEN 1 AND 100),
 event_type text NOT NULL CHECK (length(event_type) BETWEEN 1 AND 200),
 schema_version integer NOT NULL CHECK (schema_version > 0),
 occurred_at timestamptz NOT NULL,
 received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 correlation_id text CHECK (correlation_id IS NULL OR length(correlation_id) <= 200),
 trace_id text CHECK (trace_id IS NULL OR trace_id ~ '^[0-9a-f]{32}$'),
 span_id text CHECK (span_id IS NULL OR span_id ~ '^[0-9a-f]{16}$'),
 parent_span_id text CHECK (parent_span_id IS NULL OR parent_span_id ~ '^[0-9a-f]{16}$'),
 sequence_number bigint CHECK (sequence_number IS NULL OR sequence_number >= 0),
 severity text NOT NULL DEFAULT 'info' CHECK (severity IN ('debug','info','notice','warning','error','critical')),
 payload jsonb NOT NULL CHECK (jsonb_typeof(payload) = 'object'),
 payload_digest bytea NOT NULL CHECK (octet_length(payload_digest) = 32),
 PRIMARY KEY (tenant_id, producer_id, event_id)
);
CREATE INDEX telemetry_events_tenant_time_idx ON aegis_authority.telemetry_events (tenant_id, received_at DESC);
CREATE INDEX telemetry_events_tenant_type_time_idx ON aegis_authority.telemetry_events (tenant_id, event_type, received_at DESC);
CREATE INDEX telemetry_events_correlation_idx ON aegis_authority.telemetry_events (tenant_id, correlation_id) WHERE correlation_id IS NOT NULL;

CREATE TABLE aegis_authority.telemetry_outbox (
 outbox_id uuid PRIMARY KEY,
 tenant_id text NOT NULL,
 producer_id text NOT NULL,
 event_id uuid NOT NULL,
 status text NOT NULL DEFAULT 'pending' CHECK (status IN ('pending','leased','published','dead_letter')),
 attempts integer NOT NULL DEFAULT 0 CHECK (attempts >= 0),
 available_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 lease_owner text,
 lease_expires_at timestamptz,
 fencing_token bigint NOT NULL DEFAULT 0 CHECK (fencing_token >= 0),
 published_at timestamptz,
 last_error_code text CHECK (last_error_code IS NULL OR length(last_error_code) <= 200),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 UNIQUE (tenant_id, producer_id, event_id),
 FOREIGN KEY (tenant_id, producer_id, event_id)
  REFERENCES aegis_authority.telemetry_events (tenant_id, producer_id, event_id),
 CHECK ((status = 'leased' AND lease_owner IS NOT NULL AND lease_expires_at IS NOT NULL)
     OR (status <> 'leased' AND lease_owner IS NULL AND lease_expires_at IS NULL)),
 CHECK ((status = 'published') = (published_at IS NOT NULL))
);
CREATE INDEX telemetry_outbox_ready_idx ON aegis_authority.telemetry_outbox (tenant_id, available_at, created_at) WHERE status = 'pending';
CREATE INDEX telemetry_outbox_expired_lease_idx ON aegis_authority.telemetry_outbox (tenant_id, lease_expires_at) WHERE status = 'leased';

ALTER TABLE aegis_authority.telemetry_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.telemetry_events FORCE ROW LEVEL SECURITY;
CREATE POLICY telemetry_events_tenant_isolation ON aegis_authority.telemetry_events
 USING (tenant_id = aegis_authority.current_tenant_id())
 WITH CHECK (tenant_id = aegis_authority.current_tenant_id());
ALTER TABLE aegis_authority.telemetry_outbox ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.telemetry_outbox FORCE ROW LEVEL SECURITY;
CREATE POLICY telemetry_outbox_tenant_isolation ON aegis_authority.telemetry_outbox
 USING (tenant_id = aegis_authority.current_tenant_id())
 WITH CHECK (tenant_id = aegis_authority.current_tenant_id());

REVOKE ALL ON aegis_authority.telemetry_events FROM PUBLIC;
REVOKE ALL ON aegis_authority.telemetry_outbox FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE, DELETE ON aegis_authority.telemetry_events TO snarg_tenant_runtime;
-- UPDATE/DELETE are granted so the append-only trigger is the enforced control;
-- runtime roles still cannot bypass the trigger or own/alter the table.
GRANT SELECT, INSERT, UPDATE ON aegis_authority.telemetry_outbox TO snarg_tenant_runtime;

CREATE FUNCTION aegis_authority.reject_telemetry_event_mutation()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, aegis_authority
AS $$
BEGIN
 RAISE EXCEPTION 'telemetry events are append-only' USING ERRCODE = '55000';
END;
$$;
REVOKE ALL ON FUNCTION aegis_authority.reject_telemetry_event_mutation() FROM PUBLIC;
CREATE TRIGGER telemetry_events_append_only
 BEFORE UPDATE OR DELETE ON aegis_authority.telemetry_events
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_telemetry_event_mutation();
COMMIT;
