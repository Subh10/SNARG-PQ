#!/usr/bin/env bash
set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL must point to a disposable PostgreSQL database}"

# Tenant B receives a test-only OpenBao reference through its trusted LOGIN.
# No endpoint, token, or key material is stored in PostgreSQL.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
GRANT snarg_evidence_retention_authority TO snarg_test_tenant_b;
SET SESSION AUTHORIZATION snarg_test_tenant_b;
SET ROLE snarg_evidence_retention_authority;

INSERT INTO aegis_authority.tenant_evidence_encryption_keys
 (tenant_id,key_id,key_version,provider,key_reference,wrapping_algorithm,state)
VALUES
 ('tenant-b','00000000-0000-4000-8000-000000000c11',1,
  'openbao_transit','openbao-transit://transit/tenant_b_evidence',
  'kms_envelope_v1','active');

INSERT INTO aegis_authority.tenant_evidence_encryption_key_events
 (tenant_id,event_id,key_id,key_version,event_type,event_reason)
VALUES
 ('tenant-b','00000000-0000-4000-8000-000000000c12',
  '00000000-0000-4000-8000-000000000c11',1,'registered',
  'M17 trusted OpenBao tenant resolution contract fixture');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# Tenant B resolves its own active OpenBao key metadata from session_user.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 'tenant-b|snarg_test_tenant_b|openbao_transit|openbao-transit://transit/tenant_b_evidence'
SET SESSION AUTHORIZATION snarg_test_tenant_b;
SET ROLE snarg_tenant_runtime;
SELECT aegis_authority.current_tenant_id(), session_user,
       provider, key_reference
  FROM aegis_authority.tenant_evidence_encryption_keys
 WHERE state='active' AND tenant_id=aegis_authority.current_tenant_id();
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# Spoofing the legacy GUC cannot make Tenant A resolve Tenant B's OpenBao key.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 'tenant-a|0'
SET SESSION AUTHORIZATION snarg_test_tenant_a;
SET ROLE snarg_tenant_runtime;
SET snarg.tenant_id='tenant-b';
SELECT aegis_authority.current_tenant_id(),
       count(*)
  FROM aegis_authority.tenant_evidence_encryption_keys
 WHERE state='active'
   AND provider='openbao_transit'
   AND tenant_id=aegis_authority.current_tenant_id()
 GROUP BY aegis_authority.current_tenant_id();
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# An unmapped LOGIN must fail closed rather than see another tenant's key.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx '|0'
SET SESSION AUTHORIZATION snarg_test_unmapped;
SET ROLE snarg_tenant_runtime;
SELECT aegis_authority.current_tenant_id(),
       count(*)
  FROM aegis_authority.tenant_evidence_encryption_keys
 WHERE state='active'
   AND tenant_id=aegis_authority.current_tenant_id()
 GROUP BY aegis_authority.current_tenant_id();
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL

# A duplicate active key is rejected by the per-tenant unique index.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_b;
SET ROLE snarg_evidence_retention_authority;
INSERT INTO aegis_authority.tenant_evidence_encryption_keys
 (tenant_id,key_id,key_version,provider,key_reference,wrapping_algorithm,state)
VALUES
 ('tenant-b','00000000-0000-4000-8000-000000000c13',2,
  'openbao_transit','openbao-transit://transit/tenant_b_evidence_v2',
  'kms_envelope_v1','active');
SQL
then
  echo "ERROR: a second active tenant evidence key was accepted" >&2
  exit 1
fi

echo "Trusted OpenBao tenant-key registry contract passed."
