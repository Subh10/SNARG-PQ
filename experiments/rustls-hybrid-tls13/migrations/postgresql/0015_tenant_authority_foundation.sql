-- SNARG-PQ canonical tenant authority schema (additive foundation).
-- Experimental migration: no broker, provisioning API, RLS identity binding,
-- production verifier, or runtime grants are implemented by this migration.
-- Requires PostgreSQL 14+.

BEGIN;

CREATE TABLE aegis_authority.tenants (
    tenant_id text PRIMARY KEY CHECK (length(tenant_id) BETWEEN 1 AND 200),
    display_name text NOT NULL CHECK (length(display_name) BETWEEN 1 AND 200),
    lifecycle_state text NOT NULL DEFAULT 'provisioning'
        CHECK (lifecycle_state IN ('provisioning', 'active', 'suspended', 'disabled')),
    created_by text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 300),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    lifecycle_version bigint NOT NULL DEFAULT 1 CHECK (lifecycle_version > 0)
);

CREATE TABLE aegis_authority.principals (
    principal_id text PRIMARY KEY CHECK (length(principal_id) BETWEEN 1 AND 200),
    principal_type text NOT NULL CHECK (principal_type IN ('human', 'service', 'worker')),
    lifecycle_state text NOT NULL DEFAULT 'active'
        CHECK (lifecycle_state IN ('active', 'disabled')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    disabled_at timestamptz,
    CHECK ((lifecycle_state = 'disabled') = (disabled_at IS NOT NULL))
);

-- Multiple explicitly linked identities may resolve to one principal.
-- C collation makes equality/uniqueness deterministic and case-sensitive;
-- adapter-owned canonicalization of issuer URI is still required.
CREATE TABLE aegis_authority.principal_identity_bindings (
    identity_binding_id text PRIMARY KEY
        CHECK (length(identity_binding_id) BETWEEN 1 AND 200),
    principal_id text NOT NULL
        REFERENCES aegis_authority.principals(principal_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    identity_kind text NOT NULL CHECK (identity_kind IN ('oidc', 'workload_uri')),
    identity_issuer text COLLATE "C" NOT NULL
        CHECK (length(identity_issuer) BETWEEN 1 AND 2048),
    identity_subject text COLLATE "C" NOT NULL
        CHECK (length(identity_subject) BETWEEN 1 AND 2048),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    created_by text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 300),
    UNIQUE (identity_kind, identity_issuer, identity_subject),
    UNIQUE (identity_binding_id, principal_id)
);

CREATE INDEX principal_identity_bindings_principal_idx
    ON aegis_authority.principal_identity_bindings (principal_id);

CREATE TABLE aegis_authority.tenant_memberships (
    tenant_id text NOT NULL
        REFERENCES aegis_authority.tenants(tenant_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    principal_id text NOT NULL
        REFERENCES aegis_authority.principals(principal_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    membership_state text NOT NULL
        CHECK (membership_state IN ('invited', 'active', 'suspended', 'revoked')),
    valid_from timestamptz NOT NULL DEFAULT clock_timestamp(),
    valid_until timestamptz,
    provisioning_source text NOT NULL
        CHECK (provisioning_source IN ('platform_admin', 'invitation', 'scim', 'federation')),
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    changed_by text NOT NULL CHECK (length(changed_by) BETWEEN 1 AND 300),
    version bigint NOT NULL DEFAULT 1 CHECK (version > 0),
    PRIMARY KEY (tenant_id, principal_id),
    CHECK (valid_until IS NULL OR valid_until > valid_from)
);

CREATE INDEX tenant_memberships_principal_state_idx
    ON aegis_authority.tenant_memberships (principal_id, membership_state);

CREATE TABLE aegis_authority.authorization_grants (
    tenant_id text NOT NULL,
    principal_id text NOT NULL,
    grant_id text NOT NULL CHECK (length(grant_id) BETWEEN 1 AND 200),
    permission text NOT NULL CHECK (length(permission) BETWEEN 1 AND 300),
    permission_version integer NOT NULL CHECK (permission_version > 0),
    resource_scope jsonb NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(resource_scope) = 'object'),
    grant_state text NOT NULL DEFAULT 'active'
        CHECK (grant_state IN ('active', 'suspended', 'revoked')),
    valid_from timestamptz NOT NULL DEFAULT clock_timestamp(),
    valid_until timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    created_by text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 300),
    version bigint NOT NULL DEFAULT 1 CHECK (version > 0),
    PRIMARY KEY (tenant_id, principal_id, grant_id),
    FOREIGN KEY (tenant_id, principal_id)
        REFERENCES aegis_authority.tenant_memberships(tenant_id, principal_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    CHECK (valid_until IS NULL OR valid_until > valid_from)
);

CREATE INDEX authorization_grants_lookup_idx
    ON aegis_authority.authorization_grants
       (tenant_id, principal_id, permission, grant_state);

CREATE TABLE aegis_authority.tenant_invitations (
    invitation_id text PRIMARY KEY CHECK (length(invitation_id) BETWEEN 1 AND 200),
    tenant_id text NOT NULL
        REFERENCES aegis_authority.tenants(tenant_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    intended_issuer text COLLATE "C",
    intended_subject text COLLATE "C",
    token_sha256 bytea NOT NULL UNIQUE CHECK (octet_length(token_sha256) = 32),
    grant_bundle jsonb NOT NULL DEFAULT '[]'::jsonb
        CHECK (jsonb_typeof(grant_bundle) = 'array'),
    invitation_state text NOT NULL DEFAULT 'pending'
        CHECK (invitation_state IN ('pending', 'accepted', 'revoked', 'expired')),
    expires_at timestamptz NOT NULL,
    accepted_by_principal_id text
        REFERENCES aegis_authority.principals(principal_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    accepted_at timestamptz,
    created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    created_by text NOT NULL CHECK (length(created_by) BETWEEN 1 AND 300),
    idempotency_key text NOT NULL CHECK (length(idempotency_key) BETWEEN 1 AND 300),
    UNIQUE (tenant_id, idempotency_key),
    CHECK ((intended_issuer IS NULL) = (intended_subject IS NULL)),
    CHECK (intended_issuer IS NULL OR length(intended_issuer) BETWEEN 1 AND 2048),
    CHECK (intended_subject IS NULL OR length(intended_subject) BETWEEN 1 AND 2048),
    CHECK ((invitation_state = 'accepted') = (accepted_at IS NOT NULL)),
    CHECK ((invitation_state = 'accepted') = (accepted_by_principal_id IS NOT NULL))
);

CREATE INDEX tenant_invitations_pending_expiry_idx
    ON aegis_authority.tenant_invitations (tenant_id, expires_at)
    WHERE invitation_state = 'pending';

CREATE TABLE aegis_authority.tenant_authority_audit_events (
    event_id text PRIMARY KEY CHECK (length(event_id) BETWEEN 1 AND 200),
    tenant_id text REFERENCES aegis_authority.tenants(tenant_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    event_type text NOT NULL CHECK (length(event_type) BETWEEN 1 AND 200),
    schema_version integer NOT NULL DEFAULT 1 CHECK (schema_version > 0),
    actor_principal_id text
        REFERENCES aegis_authority.principals(principal_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    actor_type text NOT NULL
        CHECK (actor_type IN ('human', 'service', 'worker', 'platform')),
    target_principal_id text
        REFERENCES aegis_authority.principals(principal_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    target_membership_principal_id text,
    target_grant_id text,
    request_reference text,
    idempotency_key text NOT NULL UNIQUE
        CHECK (length(idempotency_key) BETWEEN 1 AND 300),
    outcome text NOT NULL CHECK (outcome IN ('succeeded', 'denied', 'failed')),
    reason_code text NOT NULL CHECK (length(reason_code) BETWEEN 1 AND 200),
    change_summary jsonb NOT NULL DEFAULT '{}'::jsonb
        CHECK (jsonb_typeof(change_summary) = 'object'),
    occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
    FOREIGN KEY (tenant_id, target_membership_principal_id)
        REFERENCES aegis_authority.tenant_memberships(tenant_id, principal_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT,
    FOREIGN KEY (tenant_id, target_membership_principal_id, target_grant_id)
        REFERENCES aegis_authority.authorization_grants(tenant_id, principal_id, grant_id)
        ON UPDATE RESTRICT ON DELETE RESTRICT
);

CREATE INDEX tenant_authority_audit_tenant_time_idx
    ON aegis_authority.tenant_authority_audit_events (tenant_id, occurred_at DESC);
CREATE INDEX tenant_authority_audit_target_time_idx
    ON aegis_authority.tenant_authority_audit_events
       (target_principal_id, occurred_at DESC);

-- Prevent ordinary UPDATE/DELETE of audit rows. Database owners/superusers
-- remain privileged and external tamper-evident archival is still required.
CREATE FUNCTION aegis_authority.reject_tenant_authority_audit_mutation()
RETURNS trigger
LANGUAGE plpgsql
SET search_path = pg_catalog
AS $$
BEGIN
    RAISE EXCEPTION 'tenant authority audit events are append-only'
        USING ERRCODE = '55000';
END;
$$;

CREATE TRIGGER tenant_authority_audit_no_update_delete
BEFORE UPDATE OR DELETE ON aegis_authority.tenant_authority_audit_events
FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_tenant_authority_audit_mutation();

-- No application or PUBLIC privileges are granted here. A separately reviewed
-- broker/provisioning migration must add narrowly scoped privileges and routines.
REVOKE ALL ON
    aegis_authority.tenants,
    aegis_authority.principals,
    aegis_authority.principal_identity_bindings,
    aegis_authority.tenant_memberships,
    aegis_authority.authorization_grants,
    aegis_authority.tenant_invitations,
    aegis_authority.tenant_authority_audit_events
FROM PUBLIC;
REVOKE ALL ON FUNCTION aegis_authority.reject_tenant_authority_audit_mutation() FROM PUBLIC;

COMMIT;
