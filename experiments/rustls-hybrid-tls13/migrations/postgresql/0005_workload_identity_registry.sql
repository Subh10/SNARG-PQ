-- Durable tenant-scoped workload identity and certificate lifecycle registry.
-- PostgreSQL reference migration; public certificate metadata only. No private keys.
-- Apply after migrations 0001-0004.
BEGIN;

CREATE TABLE aegis_authority.workload_trust_issuers (
    tenant_id text NOT NULL,
    issuer_id text NOT NULL,
    environment text NOT NULL,
    trust_domain text NOT NULL CHECK (length(trust_domain) BETWEEN 1 AND 253),
    issuer_name text NOT NULL CHECK (length(issuer_name) BETWEEN 1 AND 200),
    certificate_fingerprint bytea NOT NULL CHECK (octet_length(certificate_fingerprint) = 32),
    status text NOT NULL CHECK (status IN ('pending', 'active', 'disabled', 'revoked')),
    not_before timestamptz NOT NULL,
    not_after timestamptz NOT NULL,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
    PRIMARY KEY (tenant_id, issuer_id, environment),
    UNIQUE (tenant_id, environment, certificate_fingerprint),
    CHECK (not_after > not_before)
);

CREATE INDEX workload_issuer_status_idx
    ON aegis_authority.workload_trust_issuers (tenant_id, environment, status);

CREATE TABLE aegis_authority.workload_identities (
    tenant_id text NOT NULL,
    workload_id text NOT NULL,
    principal_subject_id text NOT NULL,
    environment text NOT NULL,
    dns_san text NOT NULL CHECK (
        length(dns_san) BETWEEN 3 AND 253
        AND dns_san = lower(dns_san)
        AND dns_san !~ '[*:]'
        AND dns_san !~ '[.]$'
        AND dns_san ~ '^[a-z0-9]([a-z0-9-]*[a-z0-9])?([.][a-z0-9]([a-z0-9-]*[a-z0-9])?)+$'
    ),
    status text NOT NULL CHECK (status IN ('pending', 'active', 'disabled', 'revoked')),
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    disabled_at timestamptz,
    revoked_at timestamptz,
    reason_code text,
    row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
    PRIMARY KEY (tenant_id, workload_id),
    UNIQUE (tenant_id, workload_id, environment, dns_san)
);

CREATE INDEX workload_identity_lookup_idx
    ON aegis_authority.workload_identities
       (tenant_id, environment, dns_san, status);

CREATE TABLE aegis_authority.workload_certificates (
    tenant_id text NOT NULL,
    certificate_id text NOT NULL,
    workload_id text NOT NULL,
    issuer_id text NOT NULL,
    environment text NOT NULL,
    dns_san text NOT NULL,
    certificate_serial_hex text NOT NULL
        CHECK (certificate_serial_hex ~ '^[0-9a-f]+$'),
    certificate_fingerprint bytea NOT NULL
        CHECK (octet_length(certificate_fingerprint) = 32),
    certificate_not_before timestamptz NOT NULL,
    certificate_not_after timestamptz NOT NULL,
    registration_not_before timestamptz NOT NULL,
    registration_not_after timestamptz NOT NULL,
    status text NOT NULL CHECK (status IN ('pending', 'active', 'revoked', 'expired', 'disabled')),
    activated_at timestamptz,
    revoked_at timestamptz,
    disabled_at timestamptz,
    reason_code text,
    created_by text NOT NULL,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    row_version bigint NOT NULL DEFAULT 1 CHECK (row_version > 0),
    PRIMARY KEY (tenant_id, certificate_id),
    UNIQUE (tenant_id, certificate_fingerprint),
    UNIQUE (tenant_id, issuer_id, environment, certificate_serial_hex),
    FOREIGN KEY (tenant_id, workload_id, environment, dns_san)
        REFERENCES aegis_authority.workload_identities
            (tenant_id, workload_id, environment, dns_san)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, issuer_id, environment)
        REFERENCES aegis_authority.workload_trust_issuers
            (tenant_id, issuer_id, environment)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK (certificate_not_after > certificate_not_before),
    CHECK (registration_not_after > registration_not_before),
    CHECK (registration_not_before >= certificate_not_before),
    CHECK (registration_not_after <= certificate_not_after)
);

CREATE INDEX workload_certificate_auth_lookup_idx
    ON aegis_authority.workload_certificates
       (tenant_id, environment, dns_san, certificate_fingerprint, status);
CREATE INDEX workload_certificate_expiry_idx
    ON aegis_authority.workload_certificates (registration_not_after)
    WHERE status = 'active';

CREATE TABLE aegis_authority.workload_identity_audit_events (
    tenant_id text NOT NULL,
    event_id text NOT NULL,
    event_type text NOT NULL CHECK (event_type IN (
        'issuer_registered', 'issuer_activated', 'issuer_disabled', 'issuer_revoked',
        'workload_registered', 'workload_activated', 'workload_disabled', 'workload_revoked',
        'certificate_registered', 'certificate_activated', 'rotation_started',
        'rotation_completed', 'certificate_revoked', 'certificate_disabled',
        'certificate_reenabled', 'trust_configuration_changed'
    )),
    workload_id text,
    certificate_id text,
    issuer_id text,
    actor_subject_id text NOT NULL,
    correlation_id text NOT NULL,
    reason_code text NOT NULL,
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    details jsonb NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(details) = 'object'),
    PRIMARY KEY (tenant_id, event_id)
);

CREATE INDEX workload_identity_audit_time_idx
    ON aegis_authority.workload_identity_audit_events (tenant_id, occurred_at DESC);
CREATE INDEX workload_identity_audit_workload_idx
    ON aegis_authority.workload_identity_audit_events
       (tenant_id, workload_id, occurred_at DESC);

CREATE TRIGGER workload_identity_audit_no_mutation
    BEFORE UPDATE OR DELETE ON aegis_authority.workload_identity_audit_events
    FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_audit_mutation();

-- Fail closed unless trusted server code establishes transaction-local tenant context.
DO $$
DECLARE
    table_name text;
BEGIN
    FOREACH table_name IN ARRAY ARRAY[
        'workload_trust_issuers',
        'workload_identities',
        'workload_certificates',
        'workload_identity_audit_events'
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
