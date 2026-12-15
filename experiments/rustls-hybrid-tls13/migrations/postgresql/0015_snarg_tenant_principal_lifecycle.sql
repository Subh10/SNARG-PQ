-- SNARG-PQ trusted tenant/principal authority lifecycle.
-- PostgreSQL 14+. Additive migration; does not retrofit existing RLS policies.
-- A separately authenticated broker must authorize each lifecycle request before
-- invoking lifecycle SECURITY DEFINER functions. The lifecycle LOGIN is granted
-- membership in snarg_identity_lifecycle; the read-only broker LOGIN uses the
-- separate snarg_identity_broker role. Neither LOGIN is created here.

BEGIN;

CREATE ROLE snarg_identity_owner NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
CREATE ROLE snarg_identity_lifecycle NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;
CREATE ROLE snarg_identity_broker NOLOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOINHERIT NOBYPASSRLS;

CREATE SCHEMA snarg_identity AUTHORIZATION snarg_identity_owner;
REVOKE ALL ON SCHEMA snarg_identity FROM PUBLIC;

SET ROLE snarg_identity_owner;

CREATE TABLE snarg_identity.tenants (
  tenant_id uuid PRIMARY KEY,
  tenant_key text NOT NULL UNIQUE CHECK (tenant_key ~ '^[a-z0-9][a-z0-9-]{1,62}$'),
  display_name text NOT NULL CHECK (length(btrim(display_name)) BETWEEN 1 AND 200),
  state text NOT NULL CHECK (state IN ('provisioning','active','suspended','closed')),
  version bigint NOT NULL DEFAULT 1 CHECK (version > 0),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  closed_at timestamptz,
  CHECK ((state = 'closed') = (closed_at IS NOT NULL))
);

CREATE TABLE snarg_identity.principals (
  principal_id uuid PRIMARY KEY,
  kind text NOT NULL CHECK (kind IN ('human','service','worker')),
  state text NOT NULL CHECK (state IN ('pending','active','suspended','revoked')),
  version bigint NOT NULL DEFAULT 1 CHECK (version > 0),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  revoked_at timestamptz,
  UNIQUE (principal_id, kind),
  CHECK ((state = 'revoked') = (revoked_at IS NOT NULL))
);

CREATE TABLE snarg_identity.federated_identities (
  identity_id uuid PRIMARY KEY,
  principal_id uuid NOT NULL REFERENCES snarg_identity.principals(principal_id) ON DELETE RESTRICT,
  credential_class text NOT NULL CHECK (credential_class IN ('human','service','worker')),
  issuer text NOT NULL CHECK (length(btrim(issuer)) BETWEEN 1 AND 2048),
  subject text NOT NULL CHECK (length(btrim(subject)) BETWEEN 1 AND 2048),
  state text NOT NULL CHECK (state IN ('active','suspended','revoked')),
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  revoked_at timestamptz,
  UNIQUE (issuer, subject),
  FOREIGN KEY (principal_id, credential_class)
    REFERENCES snarg_identity.principals(principal_id, kind) ON DELETE RESTRICT,
  CHECK ((state = 'revoked') = (revoked_at IS NOT NULL))
);

CREATE TABLE snarg_identity.memberships (
  membership_id uuid PRIMARY KEY,
  tenant_id uuid NOT NULL REFERENCES snarg_identity.tenants(tenant_id) ON DELETE RESTRICT,
  principal_id uuid NOT NULL REFERENCES snarg_identity.principals(principal_id) ON DELETE RESTRICT,
  state text NOT NULL CHECK (state IN ('pending','active','suspended','revoked')),
  version bigint NOT NULL DEFAULT 1 CHECK (version > 0),
  valid_from timestamptz NOT NULL DEFAULT clock_timestamp(),
  valid_until timestamptz,
  created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  revoked_at timestamptz,
  UNIQUE (tenant_id, principal_id),
  CHECK (valid_until IS NULL OR valid_until > valid_from),
  CHECK ((state = 'revoked') = (revoked_at IS NOT NULL))
);

CREATE TABLE snarg_identity.roles (
  role_id uuid PRIMARY KEY,
  tenant_id uuid REFERENCES snarg_identity.tenants(tenant_id) ON DELETE RESTRICT,
  role_key text NOT NULL CHECK (role_key ~ '^[a-z][a-z0-9_.-]{1,95}$'),
  state text NOT NULL CHECK (state IN ('active','retired')),
  operations text[] NOT NULL CHECK (cardinality(operations) > 0),
  UNIQUE (role_id, tenant_id)
);
CREATE UNIQUE INDEX snarg_identity_global_role_key ON snarg_identity.roles(role_key) WHERE tenant_id IS NULL;
CREATE UNIQUE INDEX snarg_identity_tenant_role_key ON snarg_identity.roles(tenant_id, role_key) WHERE tenant_id IS NOT NULL;

CREATE TABLE snarg_identity.membership_roles (
  membership_id uuid NOT NULL REFERENCES snarg_identity.memberships(membership_id) ON DELETE RESTRICT,
  role_id uuid NOT NULL REFERENCES snarg_identity.roles(role_id) ON DELETE RESTRICT,
  granted_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  granted_by uuid REFERENCES snarg_identity.principals(principal_id) ON DELETE RESTRICT,
  grant_reason text NOT NULL CHECK (length(btrim(grant_reason)) BETWEEN 1 AND 1000),
  PRIMARY KEY (membership_id, role_id)
);

CREATE TABLE snarg_identity.lifecycle_audit (
  audit_id uuid PRIMARY KEY,
  tenant_id uuid,
  actor_principal_id uuid REFERENCES snarg_identity.principals(principal_id) ON DELETE RESTRICT,
  action text NOT NULL,
  target_kind text NOT NULL,
  target_id uuid NOT NULL,
  correlation_id uuid NOT NULL,
  reason text NOT NULL,
  occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(metadata) = 'object')
);
CREATE INDEX identity_lifecycle_audit_tenant_time ON snarg_identity.lifecycle_audit(tenant_id, occurred_at DESC);

CREATE FUNCTION snarg_identity.reject_audit_mutation()
RETURNS trigger LANGUAGE plpgsql SET search_path = pg_catalog AS $$
BEGIN
  RAISE EXCEPTION 'identity lifecycle audit is append-only';
END;
$$;
CREATE TRIGGER lifecycle_audit_no_update_delete
  BEFORE UPDATE OR DELETE ON snarg_identity.lifecycle_audit
  FOR EACH ROW EXECUTE FUNCTION snarg_identity.reject_audit_mutation();
CREATE TRIGGER lifecycle_audit_no_truncate
  BEFORE TRUNCATE ON snarg_identity.lifecycle_audit
  FOR EACH STATEMENT EXECUTE FUNCTION snarg_identity.reject_audit_mutation();

CREATE FUNCTION snarg_identity.create_tenant(
  p_tenant_id uuid, p_tenant_key text, p_display_name text,
  p_actor uuid, p_correlation uuid, p_reason text
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, snarg_identity
AS $$
DECLARE v_existing snarg_identity.tenants%ROWTYPE;
BEGIN
  IF p_tenant_id IS NULL OR p_correlation IS NULL OR length(btrim(coalesce(p_reason,''))) = 0 THEN
    RAISE EXCEPTION 'invalid tenant provisioning request' USING ERRCODE='22023';
  END IF;
  INSERT INTO snarg_identity.tenants(tenant_id,tenant_key,display_name,state)
  VALUES(p_tenant_id,p_tenant_key,p_display_name,'provisioning')
  ON CONFLICT (tenant_id) DO NOTHING;
  SELECT * INTO v_existing FROM snarg_identity.tenants WHERE tenant_id=p_tenant_id FOR UPDATE;
  IF v_existing.tenant_key <> p_tenant_key OR v_existing.display_name <> p_display_name THEN
    RAISE EXCEPTION 'tenant idempotency conflict' USING ERRCODE='23505';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM snarg_identity.lifecycle_audit
                 WHERE correlation_id=p_correlation AND target_id=p_tenant_id
                   AND action='tenant.provisioned') THEN
    INSERT INTO snarg_identity.lifecycle_audit(audit_id,tenant_id,actor_principal_id,action,target_kind,target_id,correlation_id,reason)
    VALUES(gen_random_uuid(),p_tenant_id,p_actor,'tenant.provisioned','tenant',p_tenant_id,p_correlation,p_reason);
  END IF;
  RETURN p_tenant_id;
END;
$$;

CREATE FUNCTION snarg_identity.create_principal(
  p_principal_id uuid, p_kind text, p_actor uuid, p_correlation uuid, p_reason text
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, snarg_identity
AS $$
DECLARE v_kind text;
BEGIN
  IF p_principal_id IS NULL OR p_correlation IS NULL OR p_kind NOT IN ('human','service','worker')
     OR length(btrim(coalesce(p_reason,'')))=0 THEN
    RAISE EXCEPTION 'invalid principal provisioning request' USING ERRCODE='22023';
  END IF;
  INSERT INTO snarg_identity.principals(principal_id,kind,state)
  VALUES(p_principal_id,p_kind,'pending') ON CONFLICT(principal_id) DO NOTHING;
  SELECT kind INTO v_kind FROM snarg_identity.principals WHERE principal_id=p_principal_id FOR UPDATE;
  IF v_kind IS DISTINCT FROM p_kind THEN
    RAISE EXCEPTION 'principal idempotency conflict' USING ERRCODE='23505';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM snarg_identity.lifecycle_audit
                 WHERE correlation_id=p_correlation AND target_id=p_principal_id AND action='principal.provisioned') THEN
    INSERT INTO snarg_identity.lifecycle_audit(audit_id,actor_principal_id,action,target_kind,target_id,correlation_id,reason)
    VALUES(gen_random_uuid(),p_actor,'principal.provisioned','principal',p_principal_id,p_correlation,p_reason);
  END IF;
  RETURN p_principal_id;
END;
$$;

CREATE FUNCTION snarg_identity.link_federated_identity(
  p_identity_id uuid, p_principal_id uuid, p_issuer text, p_subject text,
  p_actor uuid, p_correlation uuid, p_reason text
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, snarg_identity
AS $$
DECLARE v_identity snarg_identity.federated_identities%ROWTYPE; v_class text;
BEGIN
  SELECT kind INTO v_class FROM snarg_identity.principals
    WHERE principal_id=p_principal_id AND state IN ('pending','active') FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'principal unavailable for identity linking' USING ERRCODE='42501'; END IF;
  IF p_identity_id IS NULL OR p_correlation IS NULL OR length(btrim(coalesce(p_reason,'')))=0
     OR length(btrim(coalesce(p_issuer,'')))=0 OR length(btrim(coalesce(p_subject,'')))=0 THEN
    RAISE EXCEPTION 'invalid federated identity link request' USING ERRCODE='22023';
  END IF;
  INSERT INTO snarg_identity.federated_identities(identity_id,principal_id,credential_class,issuer,subject,state)
  VALUES(p_identity_id,p_principal_id,v_class,p_issuer,p_subject,'active')
  ON CONFLICT (issuer,subject) DO NOTHING;
  SELECT * INTO v_identity FROM snarg_identity.federated_identities
    WHERE issuer=p_issuer AND subject=p_subject FOR UPDATE;
  IF v_identity.principal_id <> p_principal_id OR v_identity.identity_id <> p_identity_id THEN
    RAISE EXCEPTION 'federated identity is already bound to another immutable principal' USING ERRCODE='23505';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM snarg_identity.lifecycle_audit
                 WHERE correlation_id=p_correlation AND target_id=p_identity_id AND action='identity.linked') THEN
    INSERT INTO snarg_identity.lifecycle_audit(audit_id,actor_principal_id,action,target_kind,target_id,correlation_id,reason)
    VALUES(gen_random_uuid(),p_actor,'identity.linked','federated_identity',p_identity_id,p_correlation,p_reason);
  END IF;
  RETURN p_identity_id;
END;
$$;

CREATE FUNCTION snarg_identity.create_membership(
  p_membership_id uuid, p_tenant_id uuid, p_principal_id uuid,
  p_valid_from timestamptz, p_valid_until timestamptz,
  p_actor uuid, p_correlation uuid, p_reason text
) RETURNS uuid
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, snarg_identity
AS $$
DECLARE v_membership snarg_identity.memberships%ROWTYPE;
BEGIN
  PERFORM 1 FROM snarg_identity.tenants WHERE tenant_id=p_tenant_id AND state IN ('provisioning','active') FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'tenant unavailable' USING ERRCODE='42501'; END IF;
  PERFORM 1 FROM snarg_identity.principals WHERE principal_id=p_principal_id AND state IN ('pending','active') FOR UPDATE;
  IF NOT FOUND THEN RAISE EXCEPTION 'principal unavailable' USING ERRCODE='42501'; END IF;
  INSERT INTO snarg_identity.memberships(membership_id,tenant_id,principal_id,state,valid_from,valid_until)
  VALUES(p_membership_id,p_tenant_id,p_principal_id,'pending',coalesce(p_valid_from,clock_timestamp()),p_valid_until)
  ON CONFLICT(tenant_id,principal_id) DO NOTHING;
  SELECT * INTO v_membership FROM snarg_identity.memberships
    WHERE tenant_id=p_tenant_id AND principal_id=p_principal_id FOR UPDATE;
  IF v_membership.membership_id <> p_membership_id THEN
    RAISE EXCEPTION 'membership already exists; explicit lifecycle operation required' USING ERRCODE='23505';
  END IF;
  IF NOT EXISTS (SELECT 1 FROM snarg_identity.lifecycle_audit
                 WHERE correlation_id=p_correlation AND target_id=p_membership_id AND action='membership.provisioned') THEN
    INSERT INTO snarg_identity.lifecycle_audit(audit_id,tenant_id,actor_principal_id,action,target_kind,target_id,correlation_id,reason)
    VALUES(gen_random_uuid(),p_tenant_id,p_actor,'membership.provisioned','membership',p_membership_id,p_correlation,p_reason);
  END IF;
  RETURN p_membership_id;
END;
$$;

CREATE FUNCTION snarg_identity.transition_membership(
  p_membership_id uuid, p_expected_version bigint, p_new_state text,
  p_actor uuid, p_correlation uuid, p_reason text
) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, snarg_identity
AS $$
DECLARE v_row snarg_identity.memberships%ROWTYPE; v_new_version bigint;
BEGIN
  SELECT * INTO v_row FROM snarg_identity.memberships WHERE membership_id=p_membership_id FOR UPDATE;
  IF NOT FOUND OR v_row.version <> p_expected_version THEN
    RAISE EXCEPTION 'membership missing or stale version' USING ERRCODE='40001';
  END IF;
  IF p_new_state NOT IN ('pending','active','suspended','revoked')
     OR v_row.state='revoked'
     OR (v_row.state='pending' AND p_new_state NOT IN ('active','suspended','revoked'))
     OR (v_row.state='active' AND p_new_state NOT IN ('suspended','revoked'))
     OR (v_row.state='suspended' AND p_new_state NOT IN ('active','revoked')) THEN
    RAISE EXCEPTION 'invalid membership lifecycle transition' USING ERRCODE='23514';
  END IF;
  UPDATE snarg_identity.memberships
     SET state=p_new_state, version=version+1, updated_at=clock_timestamp(),
         revoked_at=CASE WHEN p_new_state='revoked' THEN clock_timestamp() ELSE NULL END
   WHERE membership_id=p_membership_id RETURNING version INTO v_new_version;
  INSERT INTO snarg_identity.lifecycle_audit(audit_id,tenant_id,actor_principal_id,action,target_kind,target_id,correlation_id,reason,metadata)
  VALUES(gen_random_uuid(),v_row.tenant_id,p_actor,'membership.state_changed','membership',p_membership_id,p_correlation,p_reason,
         jsonb_build_object('from',v_row.state,'to',p_new_state,'old_version',v_row.version,'new_version',v_new_version));
  RETURN v_new_version;
END;
$$;

CREATE FUNCTION snarg_identity.assign_membership_role(
  p_membership_id uuid, p_role_id uuid, p_actor uuid,
  p_correlation uuid, p_reason text
) RETURNS boolean
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, snarg_identity
AS $$
DECLARE
  v_membership snarg_identity.memberships%ROWTYPE;
  v_role snarg_identity.roles%ROWTYPE;
  v_tenant_state text;
  v_principal_state text;
  v_now timestamptz := clock_timestamp();
BEGIN
  SELECT * INTO v_membership FROM snarg_identity.memberships WHERE membership_id=p_membership_id FOR UPDATE;
  IF NOT FOUND OR v_membership.state <> 'active'
     OR v_membership.valid_from > v_now
     OR (v_membership.valid_until IS NOT NULL AND v_membership.valid_until <= v_now) THEN
    RAISE EXCEPTION 'currently valid active membership required' USING ERRCODE='42501';
  END IF;
  SELECT state INTO v_tenant_state FROM snarg_identity.tenants
    WHERE tenant_id=v_membership.tenant_id FOR SHARE;
  IF v_tenant_state IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'active tenant required for role assignment' USING ERRCODE='42501';
  END IF;
  SELECT state INTO v_principal_state FROM snarg_identity.principals
    WHERE principal_id=v_membership.principal_id FOR SHARE;
  IF v_principal_state IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'active principal required for role assignment' USING ERRCODE='42501';
  END IF;
  SELECT * INTO v_role FROM snarg_identity.roles WHERE role_id=p_role_id FOR UPDATE;
  IF NOT FOUND OR v_role.state <> 'active'
     OR (v_role.tenant_id IS NOT NULL AND v_role.tenant_id <> v_membership.tenant_id) THEN
    RAISE EXCEPTION 'role unavailable or tenant scope mismatch' USING ERRCODE='42501';
  END IF;
  INSERT INTO snarg_identity.membership_roles(membership_id,role_id,granted_by,grant_reason)
  VALUES(p_membership_id,p_role_id,p_actor,p_reason) ON CONFLICT DO NOTHING;
  IF FOUND THEN
    UPDATE snarg_identity.memberships SET version=version+1,updated_at=clock_timestamp()
      WHERE membership_id=p_membership_id;
    INSERT INTO snarg_identity.lifecycle_audit(audit_id,tenant_id,actor_principal_id,action,target_kind,target_id,correlation_id,reason)
    VALUES(gen_random_uuid(),v_membership.tenant_id,p_actor,'membership.role_assigned','membership',p_membership_id,p_correlation,p_reason);
    RETURN true;
  END IF;
  RETURN false;
END;
$$;


INSERT INTO snarg_identity.roles(role_id,tenant_id,role_key,state,operations) VALUES
 ('10000000-0000-4000-8000-000000000001',NULL,'tenant-owner','active',ARRAY['tenant.manage','identity.manage','security.read','security.respond','audit.read']),
 ('10000000-0000-4000-8000-000000000002',NULL,'tenant-admin','active',ARRAY['identity.manage','security.read','security.respond','audit.read']),
 ('10000000-0000-4000-8000-000000000003',NULL,'security-admin','active',ARRAY['security.read','security.respond','policy.manage','audit.read']),
 ('10000000-0000-4000-8000-000000000004',NULL,'operator','active',ARRAY['security.read','security.respond']),
 ('10000000-0000-4000-8000-000000000005',NULL,'auditor','active',ARRAY['security.read','audit.read']),
 ('10000000-0000-4000-8000-000000000006',NULL,'read-only','active',ARRAY['security.read']);

CREATE FUNCTION snarg_identity.transition_tenant(
 p_tenant_id uuid,p_expected_version bigint,p_new_state text,
 p_actor uuid,p_correlation uuid,p_reason text
) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, snarg_identity
AS $tenant_transition$
DECLARE v_row snarg_identity.tenants%ROWTYPE; v_version bigint;
BEGIN
 SELECT * INTO v_row FROM snarg_identity.tenants WHERE tenant_id=p_tenant_id FOR UPDATE;
 IF NOT FOUND OR v_row.version<>p_expected_version THEN
   RAISE EXCEPTION 'tenant missing or stale version' USING ERRCODE='40001';
 END IF;
 IF p_new_state NOT IN ('active','suspended','closed') OR v_row.state='closed'
   OR (v_row.state='provisioning' AND p_new_state NOT IN ('active','suspended','closed'))
   OR (v_row.state='active' AND p_new_state NOT IN ('suspended','closed'))
   OR (v_row.state='suspended' AND p_new_state NOT IN ('active','closed')) THEN
   RAISE EXCEPTION 'invalid tenant lifecycle transition' USING ERRCODE='23514';
 END IF;
 UPDATE snarg_identity.tenants SET state=p_new_state,version=version+1,
   updated_at=clock_timestamp(),closed_at=CASE WHEN p_new_state='closed' THEN clock_timestamp() ELSE NULL END
   WHERE tenant_id=p_tenant_id RETURNING version INTO v_version;
 INSERT INTO snarg_identity.lifecycle_audit(audit_id,tenant_id,actor_principal_id,action,target_kind,target_id,correlation_id,reason,metadata)
 VALUES(gen_random_uuid(),p_tenant_id,p_actor,'tenant.state_changed','tenant',p_tenant_id,p_correlation,p_reason,
   jsonb_build_object('from',v_row.state,'to',p_new_state,'old_version',v_row.version,'new_version',v_version));
 RETURN v_version;
END;
$tenant_transition$;

CREATE FUNCTION snarg_identity.transition_principal(
 p_principal_id uuid,p_expected_version bigint,p_new_state text,
 p_actor uuid,p_correlation uuid,p_reason text
) RETURNS bigint
LANGUAGE plpgsql SECURITY DEFINER
SET search_path = pg_catalog, snarg_identity
AS $principal_transition$
DECLARE v_row snarg_identity.principals%ROWTYPE; v_version bigint;
BEGIN
 SELECT * INTO v_row FROM snarg_identity.principals WHERE principal_id=p_principal_id FOR UPDATE;
 IF NOT FOUND OR v_row.version<>p_expected_version THEN
   RAISE EXCEPTION 'principal missing or stale version' USING ERRCODE='40001';
 END IF;
 IF p_new_state NOT IN ('active','suspended','revoked') OR v_row.state='revoked'
   OR (v_row.state='pending' AND p_new_state NOT IN ('active','suspended','revoked'))
   OR (v_row.state='active' AND p_new_state NOT IN ('suspended','revoked'))
   OR (v_row.state='suspended' AND p_new_state NOT IN ('active','revoked')) THEN
   RAISE EXCEPTION 'invalid principal lifecycle transition' USING ERRCODE='23514';
 END IF;
 UPDATE snarg_identity.principals SET state=p_new_state,version=version+1,
   updated_at=clock_timestamp(),revoked_at=CASE WHEN p_new_state='revoked' THEN clock_timestamp() ELSE NULL END
   WHERE principal_id=p_principal_id RETURNING version INTO v_version;
 INSERT INTO snarg_identity.lifecycle_audit(audit_id,actor_principal_id,action,target_kind,target_id,correlation_id,reason,metadata)
 VALUES(gen_random_uuid(),p_actor,'principal.state_changed','principal',p_principal_id,p_correlation,p_reason,
   jsonb_build_object('from',v_row.state,'to',p_new_state,'old_version',v_row.version,'new_version',v_version));
 RETURN v_version;
END;
$principal_transition$;

RESET ROLE;

ALTER TABLE snarg_identity.tenants OWNER TO snarg_identity_owner;
ALTER TABLE snarg_identity.principals OWNER TO snarg_identity_owner;
ALTER TABLE snarg_identity.federated_identities OWNER TO snarg_identity_owner;
ALTER TABLE snarg_identity.memberships OWNER TO snarg_identity_owner;
ALTER TABLE snarg_identity.roles OWNER TO snarg_identity_owner;
ALTER TABLE snarg_identity.membership_roles OWNER TO snarg_identity_owner;
ALTER TABLE snarg_identity.lifecycle_audit OWNER TO snarg_identity_owner;

REVOKE ALL ON ALL TABLES IN SCHEMA snarg_identity FROM PUBLIC;
REVOKE ALL ON ALL FUNCTIONS IN SCHEMA snarg_identity FROM PUBLIC;
GRANT USAGE ON SCHEMA snarg_identity TO snarg_identity_lifecycle;
GRANT EXECUTE ON FUNCTION snarg_identity.create_tenant(uuid,text,text,uuid,uuid,text) TO snarg_identity_lifecycle;
GRANT EXECUTE ON FUNCTION snarg_identity.create_principal(uuid,text,uuid,uuid,text) TO snarg_identity_lifecycle;
GRANT EXECUTE ON FUNCTION snarg_identity.link_federated_identity(uuid,uuid,text,text,uuid,uuid,text) TO snarg_identity_lifecycle;
GRANT EXECUTE ON FUNCTION snarg_identity.create_membership(uuid,uuid,uuid,timestamptz,timestamptz,uuid,uuid,text) TO snarg_identity_lifecycle;
GRANT EXECUTE ON FUNCTION snarg_identity.transition_membership(uuid,bigint,text,uuid,uuid,text) TO snarg_identity_lifecycle;
GRANT EXECUTE ON FUNCTION snarg_identity.assign_membership_role(uuid,uuid,uuid,uuid,text) TO snarg_identity_lifecycle;
GRANT EXECUTE ON FUNCTION snarg_identity.transition_tenant(uuid,bigint,text,uuid,uuid,text) TO snarg_identity_lifecycle;
GRANT EXECUTE ON FUNCTION snarg_identity.transition_principal(uuid,bigint,text,uuid,uuid,text) TO snarg_identity_lifecycle;


-- Narrow broker read API: return only the requested tenant/principal membership
-- and its assigned roles. No federated issuer/subject, audit history, or unrelated
-- tenant records are exposed. Missing/cross-tenant membership is an explicit deny result.
CREATE FUNCTION snarg_identity.get_authorization_snapshot(
  p_tenant_id uuid,
  p_principal_id uuid
) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, snarg_identity
AS $authorization_snapshot$
DECLARE
  v_snapshot jsonb;
BEGIN
  IF p_tenant_id IS NULL OR p_principal_id IS NULL THEN
    RETURN jsonb_build_object('found', false);
  END IF;

  SELECT jsonb_build_object(
    'found', true,
    'tenant', jsonb_build_object(
      'id', t.tenant_id,
      'state', t.state
    ),
    'principal', jsonb_build_object(
      'id', p.principal_id,
      'kind', p.kind,
      'state', p.state
    ),
    'membership', jsonb_build_object(
      'id', m.membership_id,
      'state', m.state,
      'version', m.version,
      'valid_from', m.valid_from,
      'valid_until', m.valid_until
    ),
    'roles', COALESCE((
      SELECT jsonb_agg(
        jsonb_build_object(
          'id', r.role_id,
          'key', r.role_key,
          'state', r.state,
          'scope_matches', (r.tenant_id IS NULL OR r.tenant_id = p_tenant_id),
          'operations', to_jsonb(r.operations)
        ) ORDER BY r.role_key
      )
      FROM snarg_identity.membership_roles mr
      JOIN snarg_identity.roles r ON r.role_id = mr.role_id
      WHERE mr.membership_id = m.membership_id
    ), '[]'::jsonb)
  )
  INTO v_snapshot
  FROM snarg_identity.tenants t
  JOIN snarg_identity.memberships m ON m.tenant_id = t.tenant_id
  JOIN snarg_identity.principals p ON p.principal_id = m.principal_id
  WHERE t.tenant_id = p_tenant_id
    AND p.principal_id = p_principal_id;

  RETURN COALESCE(v_snapshot, jsonb_build_object('found', false));
END;
$authorization_snapshot$;
ALTER FUNCTION snarg_identity.get_authorization_snapshot(uuid,uuid) OWNER TO snarg_identity_owner;
REVOKE ALL ON FUNCTION snarg_identity.get_authorization_snapshot(uuid,uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snarg_identity.get_authorization_snapshot(uuid,uuid) TO snarg_identity_lifecycle;
GRANT USAGE ON SCHEMA snarg_identity TO snarg_identity_broker;
GRANT EXECUTE ON FUNCTION snarg_identity.get_authorization_snapshot(uuid,uuid) TO snarg_identity_broker;


-- Resolve only the authenticated federation tuple to its immutable SNARG-PQ
-- principal. The caller must validate the OIDC/SPIFFE credential before calling.
-- This function does not establish authentication or tenant membership.
CREATE FUNCTION snarg_identity.resolve_federated_principal(
  p_issuer text,
  p_subject text
) RETURNS jsonb
LANGUAGE plpgsql STABLE SECURITY DEFINER
SET search_path = pg_catalog, snarg_identity
AS $federated_principal_resolution$
DECLARE
  v_result jsonb;
BEGIN
  IF p_issuer IS NULL OR p_subject IS NULL
     OR length(btrim(p_issuer)) = 0 OR length(btrim(p_subject)) = 0 THEN
    RETURN jsonb_build_object('found', false);
  END IF;

  SELECT jsonb_build_object(
    'found', true,
    'identity_id', fi.identity_id,
    'principal_id', p.principal_id,
    'credential_class', fi.credential_class,
    'identity_state', fi.state,
    'principal_state', p.state
  )
  INTO v_result
  FROM snarg_identity.federated_identities fi
  JOIN snarg_identity.principals p ON p.principal_id = fi.principal_id
  WHERE fi.issuer = p_issuer
    AND fi.subject = p_subject;

  RETURN COALESCE(v_result, jsonb_build_object('found', false));
END;
$federated_principal_resolution$;
ALTER FUNCTION snarg_identity.resolve_federated_principal(text,text) OWNER TO snarg_identity_owner;
REVOKE ALL ON FUNCTION snarg_identity.resolve_federated_principal(text,text) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION snarg_identity.resolve_federated_principal(text,text) TO snarg_identity_lifecycle;
GRANT EXECUTE ON FUNCTION snarg_identity.resolve_federated_principal(text,text) TO snarg_identity_broker;

COMMIT;
