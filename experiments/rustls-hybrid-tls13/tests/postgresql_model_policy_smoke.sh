#!/usr/bin/env bash
set -euo pipefail

: "${DATABASE_URL:?DATABASE_URL must point to a disposable PostgreSQL database}"

# Migration 0009 adds these tables after the base smoke test created the least-privilege role.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
GRANT SELECT, INSERT, UPDATE, DELETE ON
  aegis_authority.agent_model_policies,
  aegis_authority.agent_model_policy_revisions,
  aegis_authority.agent_model_policy_bindings,
  aegis_authority.agent_model_policy_audit_events
TO aegis_tenant_test;
SQL

# Model-policy registry: explicit publication, exact revision binding, and one-way lifecycle.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.agent_model_policies (
 tenant_id, policy_id, display_name, owner_subject_id, status
) VALUES ('tenant-a', 'policy-a', 'Approved read-only model policy', 'human:policy-owner', 'active');

INSERT INTO aegis_authority.agent_model_policy_revisions (
 tenant_id, policy_id, policy_version, schema_version, policy_document,
 policy_digest, status, created_by
) VALUES (
 'tenant-a', 'policy-a', 1, 1,
 '{"allowed_models":["model-artifact:sha256:abc"],"data_egress":"private","tool_capabilities":["saas.inventory:list"]}'::jsonb,
 public.digest(convert_to('{"allowed_models":["model-artifact:sha256:abc"],"data_egress":"private","tool_capabilities":["saas.inventory:list"]}'::jsonb::text, 'UTF8'), 'sha256'), 'draft', 'human:policy-owner'
);

UPDATE aegis_authority.agent_model_policy_revisions
 SET status='published', published_by='human:security-approver',
     published_at=clock_timestamp(), row_version=row_version+1
 WHERE tenant_id='tenant-a' AND policy_id='policy-a' AND policy_version=1;

INSERT INTO aegis_authority.agent_model_policy_bindings (
 tenant_id, agent_id, binding_id, policy_id, policy_version, environment,
 status, not_before, expires_at, created_by
) VALUES (
 'tenant-a', 'agent-a', 'model-binding-a', 'policy-a', 1, 'test',
 'active', clock_timestamp()-interval '1 minute',
 clock_timestamp()+interval '1 hour', 'human:security-approver'
);

INSERT INTO aegis_authority.agent_model_policy_audit_events (
 tenant_id, event_id, policy_id, policy_version, agent_id, binding_id,
 event_type, actor_subject_id, correlation_id, reason_code, evidence_digest
) VALUES (
 'tenant-a', 'model-policy-event-a', 'policy-a', 1, 'agent-a', 'model-binding-a',
 'policy_binding_created', 'human:security-approver', 'model-policy-corr-a',
 'smoke_test', decode(repeat('cd', 32), 'hex')
);
SQL

# A digest that does not match the canonical JSONB document is rejected by the database.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.agent_model_policy_revisions (
 tenant_id, policy_id, policy_version, schema_version, policy_document,
 policy_digest, status, created_by
) VALUES (
 'tenant-a', 'policy-a', 99, 1, '{"allowed_models":["model-artifact:untrusted"]}'::jsonb,
 decode(repeat('00', 32), 'hex'), 'draft', 'human:policy-owner'
);
SQL
then
  echo "ERROR: model policy revision accepted a digest that does not match its document" >&2
  exit 1
fi

# A binding cannot reference an unpublished revision.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
INSERT INTO aegis_authority.agent_model_policy_revisions (
 tenant_id, policy_id, policy_version, schema_version, policy_document,
 policy_digest, status, created_by
) VALUES (
 'tenant-a', 'policy-a', 2, 1, '{"allowed_models":[]}'::jsonb,
 public.digest(convert_to('{"allowed_models":[]}'::jsonb::text, 'UTF8'), 'sha256'), 'draft', 'human:policy-owner'
);
INSERT INTO aegis_authority.agent_model_policy_bindings (
 tenant_id, agent_id, binding_id, policy_id, policy_version, environment,
 status, not_before, created_by
) VALUES (
 'tenant-a', 'agent-a', 'model-binding-draft', 'policy-a', 2, 'test',
 'active', clock_timestamp(), 'human:attacker'
);
SQL
then
  echo "ERROR: agent binding accepted an unpublished model policy revision" >&2
  exit 1
fi

# A draft revision cannot be revoked before it has ever been published.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 UPDATE aegis_authority.agent_model_policy_revisions
 SET status='revoked', revoked_by='human:security-approver',
     revoked_at=clock_timestamp(), row_version=row_version+1
 WHERE tenant_id='tenant-a' AND policy_id='policy-a' AND policy_version=2;
"; then
  echo "ERROR: draft model policy revision was revoked without publication" >&2
  exit 1
fi

# Published policy content and digest cannot be changed in place.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 UPDATE aegis_authority.agent_model_policy_revisions
 SET policy_document='{"allowed_models":["model-artifact:unapproved"]}'::jsonb,
     row_version=row_version+1
 WHERE tenant_id='tenant-a' AND policy_id='policy-a' AND policy_version=1;
"; then
  echo "ERROR: published model policy revision content unexpectedly changed" >&2
  exit 1
fi

# Disable is terminal for a policy identity; reactivation is forbidden.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 UPDATE aegis_authority.agent_model_policies
 SET status='disabled', row_version=row_version+1, updated_at=clock_timestamp()
 WHERE tenant_id='tenant-a' AND policy_id='policy-a';
"
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 UPDATE aegis_authority.agent_model_policies
 SET status='active', row_version=row_version+1, updated_at=clock_timestamp()
 WHERE tenant_id='tenant-a' AND policy_id='policy-a';
"; then
  echo "ERROR: disabled model policy identity unexpectedly reactivated" >&2
  exit 1
fi

# Binding lifecycle is one-way; a disabled binding cannot be reactivated.
psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 UPDATE aegis_authority.agent_model_policy_bindings
 SET status='disabled', row_version=row_version+1, updated_at=clock_timestamp()
 WHERE tenant_id='tenant-a' AND agent_id='agent-a' AND binding_id='model-binding-a';
"
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 UPDATE aegis_authority.agent_model_policy_bindings
 SET status='active', row_version=row_version+1, updated_at=clock_timestamp()
 WHERE tenant_id='tenant-a' AND agent_id='agent-a' AND binding_id='model-binding-a';
"; then
  echo "ERROR: disabled agent model policy binding unexpectedly reactivated" >&2
  exit 1
fi

if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --command="
 UPDATE aegis_authority.agent_model_policy_audit_events
 SET reason_code='tampered' WHERE event_id='model-policy-event-a';
"; then
  echo "ERROR: model policy audit UPDATE unexpectedly succeeded" >&2
  exit 1
fi



# Model-policy registry RLS: each of the four new tables is tenant-isolated.
for table in agent_model_policies agent_model_policy_revisions agent_model_policy_bindings agent_model_policy_audit_events; do
  expected_rows=1
  # The draft revision inserted above is intentionally retained after the
  # rejected binding attempt, so this table has two tenant-A rows.
  if [[ "$table" == "agent_model_policy_revisions" ]]; then
    expected_rows=2
  fi
  echo "Checking matching-tenant RLS visibility: ${table} (expected ${expected_rows})"
  psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --quiet --tuples-only --no-align <<SQL | grep -qx "$expected_rows"
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
SELECT count(*) FROM aegis_authority.${table} WHERE tenant_id = 'tenant-a';
ROLLBACK;
SQL
  echo "Checking cross-tenant RLS denial: ${table}"
  psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --quiet --tuples-only --no-align <<SQL | grep -qx 0
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-b';
SELECT count(*) FROM aegis_authority.${table} WHERE tenant_id = 'tenant-a';
ROLLBACK;
SQL
  echo "Checking missing-context RLS denial: ${table}"
  psql "$DATABASE_URL" --set ON_ERROR_STOP=1 --quiet --tuples-only --no-align <<SQL | grep -qx 0
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SELECT count(*) FROM aegis_authority.${table} WHERE tenant_id = 'tenant-a';
ROLLBACK;
SQL
done

# Missing tenant context must deny writes to the new registry.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
INSERT INTO aegis_authority.agent_model_policies (
 tenant_id, policy_id, display_name, owner_subject_id, status
) VALUES ('tenant-a', 'policy-no-context', 'Must be denied', 'human:owner', 'active');
COMMIT;
SQL
then
  echo "ERROR: model-policy registry allowed an insert without tenant context" >&2
  exit 1
fi

# A tenant-A context cannot insert a tenant-B model-policy identity.
if psql "$DATABASE_URL" --set ON_ERROR_STOP=1 <<'SQL'
BEGIN;
SET LOCAL ROLE aegis_tenant_test;
SET LOCAL aegis.tenant_id = 'tenant-a';
INSERT INTO aegis_authority.agent_model_policies (
 tenant_id, policy_id, display_name, owner_subject_id, status
) VALUES ('tenant-b', 'policy-cross-tenant', 'Must be denied', 'human:owner-b', 'active');
COMMIT;
SQL
then
  echo "ERROR: model-policy registry allowed a cross-tenant insert" >&2
  exit 1
fi


echo "Model-policy registry publication, immutable revision, binding lifecycle, append-only audit, and tenant RLS smoke checks passed."
