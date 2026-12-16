#!/usr/bin/env bash
set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL must point to a disposable PostgreSQL database}"
ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
MIGRATION="${ROOT_DIR}/experiments/rustls-hybrid-tls13/migrations/postgresql/0015_tenant_authority_foundation.sql"

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --file "$MIGRATION"

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.tenants (tenant_id, display_name, lifecycle_state, created_by)
VALUES ('authority-tenant-a', 'Tenant A', 'active', 'platform:bootstrap'),
       ('authority-tenant-b', 'Tenant B', 'active', 'platform:bootstrap');

INSERT INTO aegis_authority.principals (principal_id, principal_type)
VALUES ('principal-human-a', 'human'), ('principal-human-b', 'human');

INSERT INTO aegis_authority.principal_identity_bindings
(identity_binding_id, principal_id, identity_kind, identity_issuer, identity_subject, created_by)
VALUES ('identity-a', 'principal-human-a', 'oidc', 'https://id.example.test', 'Subject-A', 'platform:bootstrap');

INSERT INTO aegis_authority.tenant_memberships
(tenant_id, principal_id, membership_state, provisioning_source, changed_by)
VALUES ('authority-tenant-a', 'principal-human-a', 'active', 'platform_admin', 'platform:bootstrap');

INSERT INTO aegis_authority.authorization_grants
(tenant_id, principal_id, grant_id, permission, permission_version, resource_scope, created_by)
VALUES ('authority-tenant-a', 'principal-human-a', 'grant-read', 'inventory.read', 1,
        '{"resource_type":"inventory"}'::jsonb, 'platform:bootstrap');

INSERT INTO aegis_authority.tenant_invitations
(invitation_id, tenant_id, token_sha256, grant_bundle, expires_at, created_by, idempotency_key)
VALUES ('invite-a', 'authority-tenant-a', decode(repeat('ab', 32), 'hex'),
        '[{"permission":"inventory.read","version":1}]'::jsonb,
        clock_timestamp() + interval '7 days', 'platform:bootstrap', 'invite-key-a');

INSERT INTO aegis_authority.tenant_authority_audit_events
(event_id, tenant_id, event_type, actor_type, target_principal_id,
 idempotency_key, outcome, reason_code)
VALUES ('audit-a', 'authority-tenant-a', 'membership_created', 'platform',
        'principal-human-a', 'audit-key-a', 'succeeded', 'bootstrap');
SQL

# Identity uniqueness is exact and case-sensitive; duplicate binding is rejected.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.principal_identity_bindings
(identity_binding_id, principal_id, identity_kind, identity_issuer, identity_subject, created_by)
VALUES ('identity-duplicate', 'principal-human-b', 'oidc',
        'https://id.example.test', 'Subject-A', 'platform:bootstrap');
SQL
then
  echo "ERROR: duplicate issuer/subject identity binding unexpectedly succeeded" >&2
  exit 1
fi

# Cross-tenant grant references cannot be created without a matching membership.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.authorization_grants
(tenant_id, principal_id, grant_id, permission, permission_version, created_by)
VALUES ('authority-tenant-b', 'principal-human-a', 'cross-tenant-grant',
        'inventory.admin', 1, 'platform:bootstrap');
SQL
then
  echo "ERROR: cross-tenant grant unexpectedly succeeded" >&2
  exit 1
fi

# An invitation cannot be accepted without both acceptance fields.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.tenant_invitations
(invitation_id, tenant_id, token_sha256, invitation_state, expires_at,
 accepted_by_principal_id, created_by, idempotency_key)
VALUES ('invite-invalid', 'authority-tenant-a', decode(repeat('cd', 32), 'hex'),
        'accepted', clock_timestamp() + interval '1 day',
        NULL, 'platform:bootstrap', 'invite-key-invalid');
SQL
then
  echo "ERROR: malformed accepted invitation unexpectedly succeeded" >&2
  exit 1
fi

# Audit history is append-only for ordinary table mutation.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 UPDATE aegis_authority.tenant_authority_audit_events
 SET reason_code = 'tampered' WHERE event_id = 'audit-a';
"; then
  echo "ERROR: audit UPDATE unexpectedly succeeded" >&2
  exit 1
fi
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 DELETE FROM aegis_authority.tenant_authority_audit_events
 WHERE event_id = 'audit-a';
"; then
  echo "ERROR: audit DELETE unexpectedly succeeded" >&2
  exit 1
fi

# PUBLIC receives no table privileges.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align <<'SQL' | grep -qx 'f|f|f|f|f|f|f'
SELECT
 has_table_privilege('public', 'aegis_authority.tenants', 'SELECT'),
 has_table_privilege('public', 'aegis_authority.principals', 'SELECT'),
 has_table_privilege('public', 'aegis_authority.principal_identity_bindings', 'SELECT'),
 has_table_privilege('public', 'aegis_authority.tenant_memberships', 'SELECT'),
 has_table_privilege('public', 'aegis_authority.authorization_grants', 'SELECT'),
 has_table_privilege('public', 'aegis_authority.tenant_invitations', 'SELECT'),
 has_table_privilege('public', 'aegis_authority.tenant_authority_audit_events', 'SELECT');
SQL

echo "Tenant authority foundation migration contracts passed."
