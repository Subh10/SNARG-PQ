#!/usr/bin/env bash
set -euo pipefail
: "${DATABASE_URL:?DATABASE_URL must point to a disposable PostgreSQL database}"
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
GRANT snarg_evidence_retention_authority TO snarg_test_tenant_a_worker;
GRANT snarg_evidence_retention_authority TO snarg_test_tenant_b;
SQL
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_evidence_retention_authority;
INSERT INTO aegis_authority.tenant_evidence_encryption_keys
 (tenant_id,key_id,key_version,provider,key_reference,wrapping_algorithm,state)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000c01',1,
 'external_kms','kms://tenant-a/evidence/key-1','kms_envelope_v1','active');
INSERT INTO aegis_authority.tenant_evidence_encryption_key_events
 (tenant_id,event_id,key_id,key_version,event_type,event_reason)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000c02',
 '00000000-0000-4000-8000-000000000c01',1,'registered','Initial tenant evidence key registration');
RESET ROLE;
RESET SESSION AUTHORIZATION;
SQL
# A tenant may not have two active key versions simultaneously.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_evidence_retention_authority;
INSERT INTO aegis_authority.tenant_evidence_encryption_keys
 (tenant_id,key_id,key_version,provider,key_reference,wrapping_algorithm,state)
VALUES ('tenant-a','00000000-0000-4000-8000-000000000c03',2,
 'external_kms','kms://tenant-a/evidence/key-2','kms_envelope_v1','active');
SQL
then echo "ERROR: more than one active tenant key was accepted" >&2; exit 1; fi
# Tenant B cannot read tenant A key references, even with a spoofed legacy GUC.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx '0|0'
SET SESSION AUTHORIZATION snarg_test_tenant_b;
SET ROLE snarg_evidence_retention_authority;
SET snarg.tenant_id='tenant-a';
SELECT (SELECT count(*) FROM aegis_authority.tenant_evidence_encryption_keys),
       (SELECT count(*) FROM aegis_authority.tenant_evidence_encryption_key_events);
SQL
# Lifecycle events are append-only.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET SESSION AUTHORIZATION snarg_test_tenant_a_worker;
SET ROLE snarg_evidence_retention_authority;
DELETE FROM aegis_authority.tenant_evidence_encryption_key_events
 WHERE event_id='00000000-0000-4000-8000-000000000c02';
SQL
then echo "ERROR: encryption key lifecycle event deletion succeeded" >&2; exit 1; fi
echo "Tenant evidence encryption key registry contract passed."
