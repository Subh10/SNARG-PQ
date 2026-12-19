#!/usr/bin/env bash
set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL must point to a disposable PostgreSQL database}"

psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.agents (
    tenant_id, agent_id, display_name, purpose, owner_subject_id,
    agent_type, environment, status, model_policy_id
) VALUES
    ('tenant-auth-a', 'agent-auth', 'Authorization test agent', 'Test exact server-side grant checks',
     'human:owner-a', 'soc', 'test', 'active', 'model-policy:test'),
    ('tenant-auth-b', 'agent-auth', 'Other tenant agent', 'Test tenant scoping',
     'human:owner-b', 'soc', 'test', 'active', 'model-policy:test');

INSERT INTO aegis_authority.tool_grants (
    tenant_id, agent_id, grant_id, grant_version, tool_id, operation_id,
    schema_version, side_effect_class, resource_scope, constraints,
    not_before, expires_at, created_by
) VALUES (
    'tenant-auth-a', 'agent-auth', 'grant-auth', 1, 'saas.inventory', 'list',
    1, 'read', '{"resource_type":"application","ids":["app:crm"]}'::jsonb,
    '{}'::jsonb, clock_timestamp() - interval '1 minute',
    clock_timestamp() + interval '1 hour', 'human:admin-a'
);
SQL

# The authorization predicate is intentionally evaluated by a fresh psql
# connection each time, demonstrating persisted state rather than process memory.
authorize() {
  local tenant="$1" tool="$2" operation="$3" schema="$4" effect="$5" resource="$6"
  psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --tuples-only --no-align \
    --set tenant="$tenant" --set tool="$tool" --set operation="$operation" \
    --set schema="$schema" --set effect="$effect" --set resource="$resource" <<'SQL'
SELECT EXISTS (
    SELECT 1
    FROM aegis_authority.agents AS a
    JOIN aegis_authority.tool_grants AS g
      ON g.tenant_id = a.tenant_id AND g.agent_id = a.agent_id
    WHERE a.tenant_id = :'tenant'
      AND a.agent_id = 'agent-auth'
      AND a.status = 'active'
      AND (a.expires_at IS NULL OR a.expires_at > clock_timestamp())
      AND g.tool_id = :'tool'
      AND g.operation_id = :'operation'
      AND g.schema_version = :'schema'::integer
      AND g.side_effect_class = :'effect'
      AND g.resource_scope @> jsonb_build_object('ids', jsonb_build_array(:'resource'))
      AND g.not_before <= clock_timestamp()
      AND g.expires_at > clock_timestamp()
      AND g.revoked_at IS NULL
);
SQL
}

expect_allow() {
  local result
  result="$(authorize "$@")"
  if [[ "$result" != "t" ]]; then
    echo "ERROR: expected authorization allow; got '$result'" >&2
    exit 1
  fi
}

expect_deny() {
  local result
  result="$(authorize "$@")"
  if [[ "$result" != "f" ]]; then
    echo "ERROR: expected authorization deny; got '$result'" >&2
    exit 1
  fi
}

expect_allow tenant-auth-a saas.inventory list 1 read app:crm
expect_deny tenant-auth-b saas.inventory list 1 read app:crm
expect_deny tenant-auth-a saas.inventory delete 1 read app:crm
expect_deny tenant-auth-a saas.inventory list 2 read app:crm
expect_deny tenant-auth-a saas.inventory list 1 consequential app:crm
expect_deny tenant-auth-a saas.inventory list 1 read app:payroll

# A revocation committed on one connection must be observed by the next.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
  UPDATE aegis_authority.tool_grants
  SET revoked_at = clock_timestamp(), grant_version = grant_version + 1
  WHERE tenant_id = 'tenant-auth-a' AND agent_id = 'agent-auth' AND grant_id = 'grant-auth';
"
expect_deny tenant-auth-a saas.inventory list 1 read app:crm

# Agent suspension is also immediately visible to a fresh authorization read.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
  UPDATE aegis_authority.agents
  SET status = 'suspended', row_version = row_version + 1, updated_at = clock_timestamp()
  WHERE tenant_id = 'tenant-auth-a' AND agent_id = 'agent-auth';
"
expect_deny tenant-auth-a saas.inventory list 1 read app:crm

echo "PostgreSQL persisted authorization contract checks passed."
