#!/usr/bin/env bash
set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL must point to a disposable PostgreSQL database}"
# Exercise the exact non-owner capability granted to the identity broker.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET ROLE snarg_identity_lifecycle;
SELECT snarg_identity.create_tenant(
 '20000000-0000-4000-8000-000000000001','tenant-one','Tenant One',NULL,
 '30000000-0000-4000-8000-000000000001','bootstrap'
);
SELECT snarg_identity.transition_tenant(
 '20000000-0000-4000-8000-000000000001',1,'active',NULL,
 '30000000-0000-4000-8000-000000000002','activate'
);
SELECT snarg_identity.create_principal(
 '40000000-0000-4000-8000-000000000001','human',NULL,
 '30000000-0000-4000-8000-000000000003','federated-enrollment'
);
SELECT snarg_identity.transition_principal(
 '40000000-0000-4000-8000-000000000001',1,'active',NULL,
 '30000000-0000-4000-8000-000000000004','verified-authentication'
);
SELECT snarg_identity.link_federated_identity(
 '50000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-000000000001',
 'https://issuer.example','subject-123',NULL,
 '30000000-0000-4000-8000-000000000005','verified-oidc'
);
SELECT snarg_identity.create_membership(
 '60000000-0000-4000-8000-000000000001',
 '20000000-0000-4000-8000-000000000001',
 '40000000-0000-4000-8000-000000000001',
 clock_timestamp() - interval '1 minute',NULL,NULL,
 '30000000-0000-4000-8000-000000000006','approved-enrollment'
);
SELECT snarg_identity.transition_membership(
 '60000000-0000-4000-8000-000000000001',1,'active',NULL,
 '30000000-0000-4000-8000-000000000007','activate-membership'
);
SELECT snarg_identity.assign_membership_role(
 '60000000-0000-4000-8000-000000000001',
 '10000000-0000-4000-8000-000000000006',
 NULL,'30000000-0000-4000-8000-000000000008','least-privilege-default'
);
RESET ROLE;
SQL

# Same-key provisioning is idempotent; conflicting immutable identity mapping fails closed.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 SET ROLE snarg_identity_lifecycle;
 SELECT snarg_identity.create_tenant(
  '20000000-0000-4000-8000-000000000001','tenant-one','Tenant One',NULL,
  '30000000-0000-4000-8000-000000000001','bootstrap-retry');
 RESET ROLE;
"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 SET ROLE snarg_identity_lifecycle;
 SELECT snarg_identity.create_principal(
  '40000000-0000-4000-8000-000000000002','human',NULL,
  '30000000-0000-4000-8000-000000000009','second-principal');
 RESET ROLE;
"
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 SET ROLE snarg_identity_lifecycle;
 SELECT snarg_identity.link_federated_identity(
  '50000000-0000-4000-8000-000000000002',
  '40000000-0000-4000-8000-000000000002',
  'https://issuer.example','subject-123',NULL,
  '30000000-0000-4000-8000-000000000010','conflicting-link');
"; then
  echo "ERROR: federated issuer+subject was rebound to a different principal" >&2
  exit 1
fi

# Stale versions and unauthorized direct table access must be rejected.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 SET ROLE snarg_identity_lifecycle;
 SELECT snarg_identity.transition_membership(
  '60000000-0000-4000-8000-000000000001',1,'suspended',NULL,
  '30000000-0000-4000-8000-000000000011','stale-version');
"; then
  echo "ERROR: stale membership version was accepted" >&2
  exit 1
fi
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 SET ROLE snarg_identity_lifecycle;
 SELECT * FROM snarg_identity.tenants;
"; then
  echo "ERROR: lifecycle broker role can read authority tables directly" >&2
  exit 1
fi

# Audit and lifecycle writes share a transaction: rollback removes both effects.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET ROLE snarg_identity_lifecycle;
SELECT snarg_identity.transition_membership(
 '60000000-0000-4000-8000-000000000001',3,'suspended',NULL,
 '30000000-0000-4000-8000-000000000012','rollback-probe'
);
ROLLBACK;
SQL
version="$(psql "$DATABASE_URL" --tuples-only --no-align --command="
 SELECT version FROM snarg_identity.memberships
 WHERE membership_id='60000000-0000-4000-8000-000000000001';
")"
test "$version" = "3"

# Tenant suspension blocks new membership provisioning.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET ROLE snarg_identity_lifecycle;
SELECT snarg_identity.create_tenant(
 '20000000-0000-4000-8000-000000000002','tenant-two','Tenant Two',NULL,
 '30000000-0000-4000-8000-000000000013','bootstrap');
SELECT snarg_identity.transition_tenant(
 '20000000-0000-4000-8000-000000000002',1,'suspended',NULL,
 '30000000-0000-4000-8000-000000000014','suspend');
RESET ROLE;
SQL
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 SET ROLE snarg_identity_lifecycle;
 SELECT snarg_identity.create_membership(
  '60000000-0000-4000-8000-000000000002',
  '20000000-0000-4000-8000-000000000002',
  '40000000-0000-4000-8000-000000000001',
  clock_timestamp(),NULL,NULL,
  '30000000-0000-4000-8000-000000000015','must-deny');
"; then
  echo "ERROR: suspended tenant accepted a new membership" >&2
  exit 1
fi

# Parent principal suspension must block subsequent role grants.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 SET ROLE snarg_identity_lifecycle;
 SELECT snarg_identity.transition_principal(
  '40000000-0000-4000-8000-000000000001',2,'suspended',NULL,
  '30000000-0000-4000-8000-000000000016','suspend-principal');
 RESET ROLE;
"
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 SET ROLE snarg_identity_lifecycle;
 SELECT snarg_identity.assign_membership_role(
  '60000000-0000-4000-8000-000000000001',
  '10000000-0000-4000-8000-000000000005',NULL,
  '30000000-0000-4000-8000-000000000017','must-deny-suspended-principal');
"; then
  echo "ERROR: suspended principal received a new role grant" >&2
  exit 1
fi

# Audit mutation is rejected; count provides a durable assertion for the exercised lifecycle.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 UPDATE snarg_identity.lifecycle_audit SET reason='tampered' WHERE action='tenant.provisioned';
"; then
  echo "ERROR: lifecycle audit UPDATE was accepted" >&2
  exit 1
fi
audit_count="$(psql "$DATABASE_URL" --tuples-only --no-align --command="SELECT count(*) FROM snarg_identity.lifecycle_audit;")"
test "$audit_count" -ge 8


# The broker can read only the requested tenant/principal authorization snapshot.
# It receives lifecycle state and explicitly assigned roles, not raw identity or audit data.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET ROLE snarg_identity_lifecycle;
DO $snapshot_contract$
DECLARE
  v_snapshot jsonb;
BEGIN
  v_snapshot := snarg_identity.get_authorization_snapshot(
    '20000000-0000-4000-8000-000000000001',
    '40000000-0000-4000-8000-000000000001'
  );
  IF v_snapshot->>'found' IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'expected tenant membership authorization snapshot';
  END IF;
  IF v_snapshot#>>'{tenant,state}' IS DISTINCT FROM 'active' THEN
    RAISE EXCEPTION 'snapshot did not return authoritative tenant state';
  END IF;
  IF v_snapshot#>>'{principal,state}' IS DISTINCT FROM 'suspended' THEN
    RAISE EXCEPTION 'snapshot did not expose suspended principal state';
  END IF;
  IF jsonb_array_length(v_snapshot->'roles') <> 1 THEN
    RAISE EXCEPTION 'snapshot did not return exactly the membership-assigned role';
  END IF;
  IF v_snapshot#>>'{roles,0,scope_matches}' IS DISTINCT FROM 'true' THEN
    RAISE EXCEPTION 'global role should be compatible with requested tenant';
  END IF;

  v_snapshot := snarg_identity.get_authorization_snapshot(
    '20000000-0000-4000-8000-000000000002',
    '40000000-0000-4000-8000-000000000001'
  );
  IF v_snapshot->>'found' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'cross-tenant lookup disclosed a membership';
  END IF;
END;
$snapshot_contract$;
RESET ROLE;
SQL

# Verify the function ACL does not grant EXECUTE to PUBLIC (OID 0).
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
DO $public_acl$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM pg_proc p
    CROSS JOIN LATERAL aclexplode(p.proacl) a
    WHERE p.oid = 'snarg_identity.get_authorization_snapshot(uuid,uuid)'::regprocedure
      AND a.grantee = 0
      AND a.privilege_type = 'EXECUTE'
  ) THEN
    RAISE EXCEPTION 'PUBLIC has EXECUTE on authorization snapshot function';
  END IF;
END;
$public_acl$;
SQL


# Resolve an already-authenticated issuer+subject tuple to its immutable principal.
# This lookup does not authenticate the tuple or establish tenant membership.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET ROLE snarg_identity_lifecycle;
DO $federated_resolution_contract$
DECLARE
  v_identity jsonb;
BEGIN
  v_identity := snarg_identity.resolve_federated_principal(
    'https://issuer.example','subject-123'
  );
  IF v_identity->>'found' IS DISTINCT FROM 'true'
     OR v_identity->>'principal_id' IS DISTINCT FROM '40000000-0000-4000-8000-000000000001'
     OR v_identity->>'credential_class' IS DISTINCT FROM 'human'
     OR v_identity->>'identity_state' IS DISTINCT FROM 'active'
     OR v_identity->>'principal_state' IS DISTINCT FROM 'suspended' THEN
    RAISE EXCEPTION 'federated identity resolution returned unexpected authority state';
  END IF;

  v_identity := snarg_identity.resolve_federated_principal(
    'https://unknown-issuer.example','unknown-subject'
  );
  IF v_identity->>'found' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'unknown federation tuple must fail closed';
  END IF;

  v_identity := snarg_identity.resolve_federated_principal(NULL,'subject-123');
  IF v_identity->>'found' IS DISTINCT FROM 'false' THEN
    RAISE EXCEPTION 'null issuer must fail closed';
  END IF;
END;
$federated_resolution_contract$;
RESET ROLE;
SQL

# The resolver is not executable by PUBLIC.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
DO $resolver_public_acl$
BEGIN
  IF EXISTS (
    SELECT 1
    FROM pg_proc p
    CROSS JOIN LATERAL aclexplode(p.proacl) a
    WHERE p.oid = 'snarg_identity.resolve_federated_principal(text,text)'::regprocedure
      AND a.grantee = 0
      AND a.privilege_type = 'EXECUTE'
  ) THEN
    RAISE EXCEPTION 'PUBLIC has EXECUTE on federated principal resolver';
  END IF;
END;
$resolver_public_acl$;
SQL

echo "PostgreSQL tenant/principal lifecycle contract passed"
