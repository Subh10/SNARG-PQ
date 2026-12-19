-- Durable server-owned TLS verifier profiles.
-- This stores the trust anchor actually configured in a server acceptor.
-- It deliberately does not infer the trust anchor from client-presented chain data.
-- Experimental schema only; no runtime dispatch integration is implied.
BEGIN;

CREATE TABLE aegis_authority.workload_verifier_profiles (
    tenant_id text NOT NULL,
    profile_id text NOT NULL CHECK (length(profile_id) BETWEEN 1 AND 200),
    profile_version bigint NOT NULL CHECK (profile_version > 0),
    issuer_id text NOT NULL,
    environment text NOT NULL,
    trust_anchor_sha256 bytea NOT NULL CHECK (octet_length(trust_anchor_sha256) = 32),
    status text NOT NULL CHECK (status IN ('pending', 'active', 'disabled', 'revoked')),
    not_before timestamptz NOT NULL,
    not_after timestamptz NOT NULL,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    revoked_at timestamptz,
    reason_code text,
    row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
    PRIMARY KEY (tenant_id, profile_id, profile_version),
    FOREIGN KEY (tenant_id, issuer_id, environment)
        REFERENCES aegis_authority.workload_trust_issuers
            (tenant_id, issuer_id, environment)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, environment, trust_anchor_sha256)
        REFERENCES aegis_authority.workload_trust_issuers
            (tenant_id, environment, certificate_fingerprint)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK (not_after > not_before),
    CHECK ((status = 'revoked') = (revoked_at IS NOT NULL))
);

CREATE INDEX workload_verifier_profile_active_idx
    ON aegis_authority.workload_verifier_profiles
       (tenant_id, environment, profile_id, profile_version)
    WHERE status = 'active';

CREATE TABLE aegis_authority.workload_verifier_profile_audit_events (
    tenant_id text NOT NULL,
    event_id text NOT NULL,
    profile_id text NOT NULL,
    profile_version bigint NOT NULL,
    event_type text NOT NULL CHECK (event_type IN (
        'profile_registered', 'profile_activated', 'profile_disabled',
        'profile_revoked', 'profile_rotated'
    )),
    actor_subject_id text NOT NULL,
    correlation_id text NOT NULL,
    reason_code text NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    details jsonb NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(details) = 'object'),
    PRIMARY KEY (tenant_id, event_id),
    FOREIGN KEY (tenant_id, profile_id, profile_version)
        REFERENCES aegis_authority.workload_verifier_profiles
            (tenant_id, profile_id, profile_version)
        ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE INDEX workload_verifier_profile_audit_time_idx
    ON aegis_authority.workload_verifier_profile_audit_events
       (tenant_id, profile_id, profile_version, occurred_at DESC);

CREATE TRIGGER workload_verifier_profile_audit_no_mutation
    BEFORE UPDATE OR DELETE ON aegis_authority.workload_verifier_profile_audit_events
    FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_audit_mutation();

ALTER TABLE aegis_authority.workload_verifier_profiles ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.workload_verifier_profiles FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON aegis_authority.workload_verifier_profiles
    USING (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''))
    WITH CHECK (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''));

ALTER TABLE aegis_authority.workload_verifier_profile_audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.workload_verifier_profile_audit_events FORCE ROW LEVEL SECURITY;
CREATE POLICY tenant_isolation ON aegis_authority.workload_verifier_profile_audit_events
    USING (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''))
    WITH CHECK (tenant_id = nullif(current_setting('aegis.tenant_id', true), ''));

COMMIT;
