-- Durable execution intent and lease/fencing ledger.
-- PostgreSQL reference migration; external dispatch remains adapter-gated.
-- Apply after 0001_agent_authority.sql.
BEGIN;
CREATE TABLE aegis_authority.tool_execution_intents (
 tenant_id text NOT NULL, execution_id uuid NOT NULL, agent_id text NOT NULL,
 grant_id text NOT NULL, grant_version bigint NOT NULL CHECK (grant_version > 0),
 principal_type text NOT NULL CHECK (principal_type IN ('human','agent','service')),
 principal_subject_id text NOT NULL, operation_id text NOT NULL,
 idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 22 AND 200),
 request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
 intent jsonb NOT NULL CHECK (jsonb_typeof(intent) = 'object'),
 status text NOT NULL CHECK (status IN ('pending','leased','dispatching','unknown','reconciling','committed','failed_retryable','failed_final','cancelled')),
 lease_owner text, lease_expires_at timestamptz,
 fencing_token bigint NOT NULL DEFAULT 0 CHECK (fencing_token >= 0),
 provider_idempotency_key text, provider_reference text, result_reference text,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 dispatch_started_at timestamptz, completed_at timestamptz,
 PRIMARY KEY (tenant_id, execution_id),
 UNIQUE (tenant_id, principal_type, principal_subject_id, operation_id, idempotency_key),
 FOREIGN KEY (tenant_id, agent_id, grant_id)
  REFERENCES aegis_authority.tool_grants (tenant_id, agent_id, grant_id)
  ON UPDATE RESTRICT ON DELETE RESTRICT,
 CHECK ((lease_owner IS NULL) = (lease_expires_at IS NULL)),
 CHECK (status <> 'leased' OR (lease_owner IS NOT NULL AND lease_expires_at IS NOT NULL)),
 CHECK (status <> 'dispatching' OR dispatch_started_at IS NOT NULL),
 CHECK (status NOT IN ('committed','failed_final') OR completed_at IS NOT NULL),
 CHECK (provider_idempotency_key IS NULL OR length(provider_idempotency_key) BETWEEN 1 AND 200)
);
CREATE INDEX tool_execution_claim_idx ON aegis_authority.tool_execution_intents(status, lease_expires_at, created_at)
 WHERE status IN ('pending','leased','failed_retryable','reconciling');
CREATE INDEX tool_execution_agent_idx ON aegis_authority.tool_execution_intents(tenant_id, agent_id, created_at DESC);
CREATE TABLE aegis_authority.tool_execution_lease_events (
 event_id uuid PRIMARY KEY, tenant_id text NOT NULL, execution_id uuid NOT NULL,
 fencing_token bigint NOT NULL CHECK (fencing_token > 0), lease_owner text NOT NULL,
 event_type text NOT NULL CHECK (event_type IN ('acquired','renewed','expired','released','fenced')),
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 FOREIGN KEY (tenant_id, execution_id)
  REFERENCES aegis_authority.tool_execution_intents(tenant_id, execution_id)
  ON UPDATE RESTRICT ON DELETE RESTRICT
);
CREATE INDEX tool_execution_lease_events_lookup_idx
 ON aegis_authority.tool_execution_lease_events(tenant_id, execution_id, occurred_at);
CREATE FUNCTION aegis_authority.reject_execution_lease_event_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'execution lease events are append-only'; END;
$$;
CREATE TRIGGER execution_lease_events_no_update
 BEFORE UPDATE OR DELETE ON aegis_authority.tool_execution_lease_events
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_execution_lease_event_mutation();
COMMIT;
