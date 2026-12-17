BEGIN;

-- M22: producer credentials are tenant-scoped and are only provisioned by a
-- deployment/security administrator. The raw credential is never persisted.
CREATE TABLE aegis_authority.telemetry_producers (
 tenant_id text NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 200),
 producer_id text NOT NULL CHECK (length(producer_id) BETWEEN 1 AND 200),
 producer_type text NOT NULL CHECK (producer_type IN ('agent','service','connector','gateway')),
 environment text NOT NULL CHECK (length(environment) BETWEEN 1 AND 100),
 credential_digest bytea NOT NULL CHECK (octet_length(credential_digest) = 32),
 allowed_event_types text[] NOT NULL CHECK (
   cardinality(allowed_event_types) BETWEEN 1 AND 64
   AND array_position(allowed_event_types, NULL) IS NULL
 ),
 status text NOT NULL DEFAULT 'active' CHECK (status IN ('active','revoked')),
 credential_version integer NOT NULL DEFAULT 1 CHECK (credential_version > 0),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 expires_at timestamptz,
 revoked_at timestamptz,
 PRIMARY KEY (tenant_id, producer_id),
 CHECK ((status = 'revoked') = (revoked_at IS NOT NULL)),
 CHECK (expires_at IS NULL OR expires_at > created_at)
);

ALTER TABLE aegis_authority.telemetry_producers ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.telemetry_producers FORCE ROW LEVEL SECURITY;
CREATE POLICY telemetry_producers_tenant_isolation
 ON aegis_authority.telemetry_producers
 USING (tenant_id = aegis_authority.current_tenant_id())
 WITH CHECK (tenant_id = aegis_authority.current_tenant_id());

REVOKE ALL ON aegis_authority.telemetry_producers FROM PUBLIC;
GRANT SELECT ON aegis_authority.telemetry_producers TO snarg_tenant_runtime;
-- No runtime INSERT/UPDATE/DELETE: credential provisioning and revocation are
-- privileged administrative operations, never exposed through event ingestion.

CREATE INDEX telemetry_producers_active_idx
 ON aegis_authority.telemetry_producers (tenant_id, producer_id)
 WHERE status = 'active';

COMMENT ON TABLE aegis_authority.telemetry_producers IS
 'M22 tenant-scoped producer credential digests and event-type grants; raw credentials are never stored.';

COMMIT;
