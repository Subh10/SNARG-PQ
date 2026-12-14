-- Provider attempt identity and append-only reconciliation evidence.
-- PostgreSQL reference migration; Stripe test mode only at this milestone.
-- Apply after 0003_tenant_row_level_security.sql.
BEGIN;

CREATE TABLE aegis_authority.tool_provider_attempts (
    tenant_id text NOT NULL,
    execution_id uuid NOT NULL,
    provider text NOT NULL CHECK (provider = 'stripe'),
    environment text NOT NULL CHECK (environment = 'test'),
    provider_account_scope text NOT NULL,
    api_version text,
    endpoint text NOT NULL CHECK (endpoint = '/v1/payment_intents'),
    provider_idempotency_key text NOT NULL CHECK (length(provider_idempotency_key) BETWEEN 16 AND 255),
    request_digest bytea NOT NULL CHECK (octet_length(request_digest) = 32),
    first_dispatch_at timestamptz,
    retry_deadline timestamptz NOT NULL,
    provider_reference text,
    status text NOT NULL CHECK (status IN ('prepared','dispatching','unknown','reconciling','observed','manual_review')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, execution_id),
    UNIQUE (tenant_id, provider, environment, provider_account_scope, provider_idempotency_key),
    FOREIGN KEY (tenant_id, execution_id)
      REFERENCES aegis_authority.tool_execution_intents (tenant_id, execution_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK (retry_deadline > created_at),
    CHECK (provider_reference IS NULL OR left(provider_reference, 3) = 'pi_')
);

CREATE INDEX tool_provider_attempts_reconcile_idx
 ON aegis_authority.tool_provider_attempts (tenant_id, status, retry_deadline);

CREATE TABLE aegis_authority.tool_provider_observations (
    observation_id uuid PRIMARY KEY,
    tenant_id text NOT NULL,
    execution_id uuid NOT NULL,
    provider text NOT NULL CHECK (provider = 'stripe'),
    observation_type text NOT NULL CHECK (observation_type IN ('create_response','retrieve_response','webhook','transport_error','manual_evidence')),
    provider_reference text,
    provider_request_id text,
    provider_event_id text,
    provider_status text,
    evidence_digest bytea NOT NULL CHECK (octet_length(evidence_digest) = 32),
    observed_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (tenant_id, execution_id)
      REFERENCES aegis_authority.tool_execution_intents (tenant_id, execution_id)
      ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE UNIQUE INDEX tool_provider_observations_event_dedupe
 ON aegis_authority.tool_provider_observations (tenant_id, provider, provider_event_id)
 WHERE provider_event_id IS NOT NULL;
CREATE INDEX tool_provider_observations_execution_idx
 ON aegis_authority.tool_provider_observations (tenant_id, execution_id, observed_at);

CREATE FUNCTION aegis_authority.reject_provider_observation_mutation()
RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN RAISE EXCEPTION 'provider observations are append-only'; END;
$$;
CREATE TRIGGER provider_observations_no_update
 BEFORE UPDATE OR DELETE ON aegis_authority.tool_provider_observations
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_provider_observation_mutation();

DO $rls$
DECLARE
    table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY['tool_provider_attempts', 'tool_provider_observations']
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
