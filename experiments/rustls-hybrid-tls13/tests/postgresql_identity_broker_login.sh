#!/usr/bin/env bash
set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL must identify the PostgreSQL migration/admin connection}"
: "${BROKER_DATABASE_URL:?BROKER_DATABASE_URL must identify the dedicated broker LOGIN}"

# Disposable CI credential only. Production credentials are provisioned by the deployment secret manager.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
DO $role$
BEGIN
  IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'snarg_identity_broker_login') THEN
    CREATE ROLE snarg_identity_broker_login LOGIN PASSWORD 'ci_only_snarg_identity_broker';
  ELSE
    ALTER ROLE snarg_identity_broker_login LOGIN PASSWORD 'ci_only_snarg_identity_broker';
  END IF;
END;
$role$;
GRANT snarg_identity_broker TO snarg_identity_broker_login;
SQL

# Exercise the exact read-only capability through a separate authenticated LOGIN.
psql "$BROKER_DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
SET ROLE snarg_identity_broker;
SELECT snarg_identity.resolve_federated_principal(
  'https://unknown-issuer.example', 'unknown-subject'
);
SELECT snarg_identity.get_authorization_snapshot(
  '20000000-0000-4000-8000-000000000001',
  '40000000-0000-4000-8000-000000000001'
);
RESET ROLE;
SQL

# Direct table reads and lifecycle writes must be denied to the broker LOGIN.
if psql "$BROKER_DATABASE_URL" --set ON_ERROR_STOP=1 --command="
  SET ROLE snarg_identity_broker;
  SELECT * FROM snarg_identity.tenants;
"; then
  echo "ERROR: read-only broker can read identity tables directly" >&2
  exit 1
fi

if psql "$BROKER_DATABASE_URL" --set ON_ERROR_STOP=1 --command="
  SET ROLE snarg_identity_broker;
  SELECT snarg_identity.create_tenant(
    '70000000-0000-4000-8000-000000000001',
    'must-not-create','Must Not Create',NULL,
    '30000000-0000-4000-8000-000000000099','broker-write-denial'
  );
"; then
  echo "ERROR: read-only broker can execute tenant lifecycle writes" >&2
  exit 1
fi

echo "PostgreSQL read-only broker LOGIN privilege contract passed"
