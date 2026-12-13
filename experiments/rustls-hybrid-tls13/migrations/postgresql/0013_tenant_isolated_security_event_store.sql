-- Tenant-isolated normalized security events and evidence references.
-- Raw evidence bytes are intentionally stored outside this relational metadata layer.
BEGIN;

CREATE TABLE aegis_control_plane.security_events (
    tenant_id text NOT NULL REFERENCES aegis_control_plane.tenants(tenant_id),
    event_id text NOT NULL CHECK (length(btrim(event_id)) BETWEEN 1 AND 256),
    schema_version smallint NOT NULL CHECK (schema_version = 1),
    source text NOT NULL CHECK (length(btrim(source)) BETWEEN 1 AND 256),
    source_event_id text NOT NULL CHECK (length(btrim(source_event_id)) BETWEEN 1 AND 256),
    event_type text NOT NULL CHECK (length(btrim(event_type)) BETWEEN 1 AND 128),
    severity text NOT NULL CHECK (severity IN ('informational', 'low', 'medium', 'high', 'critical')),
    observed_at timestamptz NOT NULL,
    ingested_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    source_version text NOT NULL CHECK (length(btrim(source_version)) BETWEEN 1 AND 256),
    attributes jsonb NOT NULL CHECK (jsonb_typeof(attributes) IN ('object', 'array', 'string', 'number', 'boolean', 'null')),
    PRIMARY KEY (tenant_id, event_id),
    UNIQUE (tenant_id, source, source_event_id)
);

CREATE INDEX security_events_tenant_observed_idx
    ON aegis_control_plane.security_events (tenant_id, observed_at DESC, event_id);
CREATE INDEX security_events_tenant_severity_idx
    ON aegis_control_plane.security_events (tenant_id, severity, observed_at DESC);

CREATE TABLE aegis_control_plane.security_evidence (
    tenant_id text NOT NULL,
    evidence_id text NOT NULL CHECK (length(btrim(evidence_id)) BETWEEN 1 AND 256),
    schema_version smallint NOT NULL CHECK (schema_version = 1),
    event_id text NOT NULL,
    source text NOT NULL CHECK (length(btrim(source)) BETWEEN 1 AND 256),
    source_record_id text NOT NULL CHECK (length(btrim(source_record_id)) BETWEEN 1 AND 256),
    sha256 char(64) NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    media_type text NOT NULL CHECK (length(btrim(media_type)) BETWEEN 1 AND 128),
    captured_at timestamptz NOT NULL,
    collector_version text NOT NULL CHECK (length(btrim(collector_version)) BETWEEN 1 AND 256),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    PRIMARY KEY (tenant_id, evidence_id),
    FOREIGN KEY (tenant_id, event_id)
        REFERENCES aegis_control_plane.security_events(tenant_id, event_id)
);

CREATE INDEX security_evidence_event_idx
    ON aegis_control_plane.security_evidence (tenant_id, event_id, captured_at DESC);

ALTER TABLE aegis_control_plane.security_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_control_plane.security_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON aegis_control_plane.security_events
    USING (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''))
    WITH CHECK (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''));

ALTER TABLE aegis_control_plane.security_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_control_plane.security_evidence FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON aegis_control_plane.security_evidence
    USING (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''))
    WITH CHECK (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''));

CREATE FUNCTION aegis_control_plane.reject_security_record_mutation()
RETURNS trigger
LANGUAGE plpgsql
AS $$
BEGIN
    RAISE EXCEPTION 'security event and evidence records are append-only'
        USING ERRCODE = '55000';
END;
$$;

CREATE TRIGGER security_events_append_only
    BEFORE UPDATE OR DELETE ON aegis_control_plane.security_events
    FOR EACH ROW EXECUTE FUNCTION aegis_control_plane.reject_security_record_mutation();

CREATE TRIGGER security_evidence_append_only
    BEFORE UPDATE OR DELETE ON aegis_control_plane.security_evidence
    FOR EACH ROW EXECUTE FUNCTION aegis_control_plane.reject_security_record_mutation();

COMMENT ON TABLE aegis_control_plane.security_events IS
    'Tenant-isolated normalized security event observations; append-only at the application database layer.';
COMMENT ON TABLE aegis_control_plane.security_evidence IS
    'Tenant-isolated evidence references and SHA-256 digests; raw evidence bytes are stored separately.';

COMMIT;
