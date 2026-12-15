#!/usr/bin/env bash
set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL must point to the disposable PostgreSQL contract database}"

# A second valid issuer in the same tenant proves this is the immutability
# trigger—not a missing-parent foreign-key failure—that rejects reassignment.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.workload_trust_issuers (
 tenant_id, issuer_id, environment, trust_domain, issuer_name,
 certificate_fingerprint, status, not_before, not_after, created_by
) VALUES (
 'tenant-a', 'issuer-alternate', 'test', 'tenant-a.alternate.test.workloads.example',
 'Alternate test issuer', decode(repeat('cc', 32), 'hex'), 'active',
 clock_timestamp() - interval '1 day', clock_timestamp() + interval '30 days',
 'human:security-admin'
);
SQL

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
UPDATE aegis_authority.workload_certificates
SET issuer_id = 'issuer-alternate', row_version = row_version + 1,
    updated_at = clock_timestamp()
WHERE tenant_id = 'tenant-a' AND certificate_id = 'cert-a';
SQL
then
  echo "ERROR: certificate issuer reassignment unexpectedly succeeded" >&2
  exit 1
fi

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align --command="
 SELECT issuer_id FROM aegis_authority.workload_certificates
 WHERE tenant_id = 'tenant-a' AND certificate_id = 'cert-a';
" | grep -qx issuer-a

echo "PostgreSQL certificate trust-identity immutability contract passed."
