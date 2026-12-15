-- SNARG-PQ tenant/principal/membership authority reference schema.
-- DESIGN ARTIFACT ONLY; not a numbered executable migration.
-- Requires PostgreSQL 14+. Review ownership, grants, retention, and migration order
-- before promotion. Apply only in an isolated review database.

BEGIN;
CREATE SCHEMA snarg_identity;

CREATE TABLE snarg_identity.tenants (
  tenant_id uuid PRIMARY KEY,
  tenant_key text NOT NULL UNIQUE CHECK (tenant_key ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  display_name text NOT NULL CHECK (length(btrim(display_name)) BETWEEN 1 AND 200),
  lifecycle_state text NOT NULL CHECK (lifecycle_state IN ('provisioning','active','suspended','closed')),
  lifecycle_version bigint NOT NULL DEFAULT 1 CHECK (lifecycle_version > 0),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  closed_at timestamptz,
  CHECK ((lifecycle_state = 'closed') = (closed_at IS NOT NULL))
);

CREATE TABLE snarg_identity.principals (
  principal_id uuid PRIMARY KEY,
  principal_kind text NOT NULL CHECK (principal_kind IN ('human','service','worker')),
  lifecycle_state text NOT NULL CHECK (lifecycle_state IN ('pending','active','suspended','revoked')),
  display_label text CHECK (display_label IS NULL OR length(display_label) <= 200),
  lifecycle_version bigint NOT NULL DEFAULT 1 CHECK (lifecycle_version > 0),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  revoked_at timestamptz,
  CHECK ((lifecycle_state = 'revoked') = (revoked_at IS NOT NULL)),
  UNIQUE (principal_id, principal_kind)
);

CREATE TABLE snarg_identity.federated_identities (
  identity_id uuid PRIMARY KEY,
  principal_id uuid NOT NULL,
  identity_kind text NOT NULL CHECK (identity_kind IN ('oidc','spiffe','mtls_subject')),
  issuer text NOT NULL CHECK (length(btrim(issuer)) BETWEEN 1 AND 2048),
  subject text NOT NULL CHECK (length(btrim(subject)) BETWEEN 1 AND 2048),
  credential_class text NOT NULL CHECK (credential_class IN ('human','service','worker')),
  lifecycle_state text NOT NULL CHECK (lifecycle_state IN ('active','suspended','revoked')),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  revoked_at timestamptz,
  UNIQUE (identity_kind, issuer, subject),
  FOREIGN KEY (principal_id, credential_class)
    REFERENCES snarg_identity.principals(principal_id, principal_kind)
    ON UPDATE RESTRICT ON DELETE RESTRICT,
  CHECK ((lifecycle_state = 'revoked') = (revoked_at IS NOT NULL))
);
CREATE INDEX federated_identity_principal_lookup ON snarg_identity.federated_identities (principal_id, lifecycle_state);

CREATE TABLE snarg_identity.memberships (
  membership_id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES snarg_identity.tenants(tenant_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
  principal_id uuid NOT NULL REFERENCES snarg_identity.principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
  lifecycle_state text NOT NULL CHECK (lifecycle_state IN ('pending','active','suspended','revoked')),
  membership_version bigint NOT NULL DEFAULT 1 CHECK (membership_version > 0),
  valid_from timestamptz NOT NULL DEFAULT clock_timestamp(),
  valid_until timestamptz,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  revoked_at timestamptz,
  UNIQUE (tenant_id, principal_id),
  CHECK (valid_until IS NULL OR valid_until > valid_from),
  CHECK ((lifecycle_state = 'revoked') = (revoked_at IS NOT NULL))
);
CREATE INDEX membership_authorization_lookup ON snarg_identity.memberships (tenant_id, principal_id, lifecycle_state, valid_from, valid_until);

CREATE TABLE snarg_identity.role_definitions (
  role_id uuid PRIMARY KEY,
  tenant_id uuid REFERENCES snarg_identity.tenants(tenant_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
  role_key text NOT NULL CHECK (role_key ~ '^[a-z][a-z0-9_.-]{1,95}$'),
  display_name text NOT NULL CHECK (length(btrim(display_name)) BETWEEN 1 AND 160),
  policy_bundle text NOT NULL,
  policy_version integer NOT NULL CHECK (policy_version > 0),
  is_system_role boolean NOT NULL DEFAULT false,
  lifecycle_state text NOT NULL CHECK (lifecycle_state IN ('active','retired'))
);
CREATE UNIQUE INDEX role_version_global_unique ON snarg_identity.role_definitions (role_key, policy_version) WHERE tenant_id IS NULL;
CREATE UNIQUE INDEX role_version_tenant_unique ON snarg_identity.role_definitions (tenant_id, role_key, policy_version) WHERE tenant_id IS NOT NULL;

CREATE FUNCTION snarg_identity.reject_membership_authority_change()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id
     OR NEW.principal_id IS DISTINCT FROM OLD.principal_id THEN
    RAISE EXCEPTION 'membership tenant and principal are immutable; revoke and provision a new membership';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER membership_authority_immutable
  BEFORE UPDATE OF tenant_id, principal_id ON snarg_identity.memberships
  FOR EACH ROW EXECUTE FUNCTION snarg_identity.reject_membership_authority_change();

CREATE FUNCTION snarg_identity.reject_principal_kind_change()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  IF NEW.principal_kind IS DISTINCT FROM OLD.principal_kind THEN
    RAISE EXCEPTION 'principal kind is immutable; provision a new principal';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER principal_kind_immutable
  BEFORE UPDATE OF principal_kind ON snarg_identity.principals
  FOR EACH ROW EXECUTE FUNCTION snarg_identity.reject_principal_kind_change();

CREATE TABLE snarg_identity.membership_roles (
  membership_id uuid NOT NULL REFERENCES snarg_identity.memberships(membership_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
  role_id uuid NOT NULL REFERENCES snarg_identity.role_definitions(role_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
  granted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  granted_by_principal_id uuid REFERENCES snarg_identity.principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
  grant_reason text NOT NULL CHECK (length(btrim(grant_reason)) BETWEEN 1 AND 1000),
  PRIMARY KEY (membership_id, role_id)
);

CREATE FUNCTION snarg_identity.enforce_membership_role_tenant()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog, snarg_identity AS $$
DECLARE
  membership_tenant uuid;
  role_tenant uuid;
BEGIN
  SELECT tenant_id INTO membership_tenant
    FROM snarg_identity.memberships
    WHERE membership_id = NEW.membership_id
    FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'membership does not exist' USING ERRCODE = '23503';
  END IF;

  SELECT tenant_id INTO role_tenant
    FROM snarg_identity.role_definitions
    WHERE role_id = NEW.role_id
    FOR KEY SHARE;
  IF NOT FOUND THEN
    RAISE EXCEPTION 'role does not exist' USING ERRCODE = '23503';
  END IF;

  IF role_tenant IS NOT NULL AND role_tenant <> membership_tenant THEN
    RAISE EXCEPTION 'tenant-scoped role cannot be assigned across tenants'
      USING ERRCODE = '23514';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER membership_role_tenant_guard
  BEFORE INSERT OR UPDATE
  ON snarg_identity.membership_roles FOR EACH ROW
  EXECUTE FUNCTION snarg_identity.enforce_membership_role_tenant();

CREATE FUNCTION snarg_identity.reject_role_scope_change()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  IF NEW.tenant_id IS DISTINCT FROM OLD.tenant_id THEN
    RAISE EXCEPTION 'role tenant scope is immutable; create a new role version';
  END IF;
  RETURN NEW;
END;
$$;
CREATE TRIGGER role_scope_immutable
  BEFORE UPDATE OF tenant_id ON snarg_identity.role_definitions
  FOR EACH ROW EXECUTE FUNCTION snarg_identity.reject_role_scope_change();

CREATE TABLE snarg_identity.provisioning_sources (
  source_id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES snarg_identity.tenants(tenant_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
  source_kind text NOT NULL CHECK (source_kind IN ('manual','scim','oidc_group_sync','workload_registry')),
  external_source_key text NOT NULL CHECK (length(btrim(external_source_key)) BETWEEN 1 AND 512),
  lifecycle_state text NOT NULL CHECK (lifecycle_state IN ('active','suspended','revoked')),
  configuration_version bigint NOT NULL DEFAULT 1 CHECK (configuration_version > 0),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  UNIQUE (tenant_id, source_kind, external_source_key)
);

CREATE TABLE snarg_identity.lifecycle_audit (
  audit_id uuid PRIMARY KEY,
  tenant_id uuid REFERENCES snarg_identity.tenants(tenant_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
  actor_principal_id uuid REFERENCES snarg_identity.principals(principal_id) ON UPDATE RESTRICT ON DELETE RESTRICT,
  action text NOT NULL CHECK (length(btrim(action)) BETWEEN 1 AND 128),
  target_kind text NOT NULL CHECK (target_kind IN ('tenant','principal','federated_identity','membership','role','provisioning_source')),
  target_id uuid NOT NULL,
  decision text NOT NULL CHECK (decision IN ('allow','deny','system')),
  reason_code text NOT NULL CHECK (length(btrim(reason_code)) BETWEEN 1 AND 128),
  source_kind text NOT NULL,
  correlation_id uuid NOT NULL,
  occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(metadata) = 'object')
);
CREATE INDEX identity_audit_tenant_time ON snarg_identity.lifecycle_audit (tenant_id, occurred_at DESC);
CREATE INDEX identity_audit_target_time ON snarg_identity.lifecycle_audit (target_kind, target_id, occurred_at DESC);

CREATE FUNCTION snarg_identity.reject_lifecycle_audit_mutation()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  RAISE EXCEPTION 'SNARG-PQ identity lifecycle audit is append-only';
END;
$$;
CREATE TRIGGER lifecycle_audit_immutable BEFORE UPDATE OR DELETE
  ON snarg_identity.lifecycle_audit FOR EACH ROW
  EXECUTE FUNCTION snarg_identity.reject_lifecycle_audit_mutation();
CREATE TRIGGER lifecycle_audit_no_truncate BEFORE TRUNCATE
  ON snarg_identity.lifecycle_audit FOR EACH STATEMENT
  EXECUTE FUNCTION snarg_identity.reject_lifecycle_audit_mutation();

REVOKE ALL ON SCHEMA snarg_identity FROM PUBLIC;
REVOKE ALL ON ALL TABLES IN SCHEMA snarg_identity FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA snarg_identity FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA snarg_identity FROM PUBLIC;
COMMIT;

-- Integrity guards in this reference schema enforce principal/credential-class
-- agreement, tenant-scoped role assignment, immutable role tenant scope, and audit
-- UPDATE/DELETE/TRUNCATE rejection. Tenant/principal membership bindings and principal
-- credential classes are immutable. These are not substitutes for controlled writes.
-- Before executable migration: assign dedicated NOLOGIN ownership; grant only
-- control-plane writes and broker reads/audit writes; implement concurrency-safe,
-- audited lifecycle procedures and atomic audit writes; define provisioning semantics,
-- break-glass, legal hold, retention, and emergency revocation behavior.
