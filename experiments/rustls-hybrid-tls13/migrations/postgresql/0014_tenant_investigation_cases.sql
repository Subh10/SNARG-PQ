BEGIN;

CREATE TABLE aegis_authority.investigation_cases (
 tenant_id text NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 200),
 case_id uuid NOT NULL,
 title text NOT NULL CHECK (length(title) BETWEEN 1 AND 200),
 status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','in_review','closed')),
 priority text NOT NULL DEFAULT 'medium' CHECK (priority IN ('low','medium','high','critical')),
 created_by text NOT NULL DEFAULT session_user,
 assigned_to text CHECK (assigned_to IS NULL OR length(assigned_to) <= 200),
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant_id, case_id)
);
CREATE INDEX investigation_cases_tenant_status_idx
 ON aegis_authority.investigation_cases (tenant_id, status, updated_at DESC);

CREATE TABLE aegis_authority.investigation_case_evidence (
 tenant_id text NOT NULL,
 case_id uuid NOT NULL,
 alert_id uuid NOT NULL,
 producer_id text NOT NULL,
 event_id uuid NOT NULL,
 linked_by text NOT NULL DEFAULT session_user,
 linked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant_id, case_id, alert_id, producer_id, event_id),
 FOREIGN KEY (tenant_id, case_id)
  REFERENCES aegis_authority.investigation_cases (tenant_id, case_id),
 FOREIGN KEY (tenant_id, alert_id, producer_id, event_id)
  REFERENCES aegis_authority.telemetry_alert_evidence
   (tenant_id, alert_id, producer_id, event_id)
);
CREATE INDEX investigation_case_evidence_event_idx
 ON aegis_authority.investigation_case_evidence (tenant_id, producer_id, event_id);

CREATE TABLE aegis_authority.investigation_case_activity (
 tenant_id text NOT NULL,
 activity_id uuid NOT NULL,
 case_id uuid NOT NULL,
 actor_database_role text NOT NULL DEFAULT session_user,
 action text NOT NULL CHECK (action IN ('case_created','status_changed','evidence_linked','evidence_unlinked','analyst_note')),
 details jsonb NOT NULL DEFAULT '{}'::jsonb CHECK (jsonb_typeof(details) = 'object'),
 occurred_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant_id, activity_id),
 FOREIGN KEY (tenant_id, case_id)
  REFERENCES aegis_authority.investigation_cases (tenant_id, case_id)
);
CREATE INDEX investigation_case_activity_case_idx
 ON aegis_authority.investigation_case_activity (tenant_id, case_id, occurred_at);

DO $$
DECLARE t text;
BEGIN
 FOREACH t IN ARRAY ARRAY[
  'investigation_cases',
  'investigation_case_evidence',
  'investigation_case_activity'
 ] LOOP
  EXECUTE format('ALTER TABLE aegis_authority.%I ENABLE ROW LEVEL SECURITY', t);
  EXECUTE format('ALTER TABLE aegis_authority.%I FORCE ROW LEVEL SECURITY', t);
  EXECUTE format(
   'CREATE POLICY %I ON aegis_authority.%I USING (tenant_id = aegis_authority.current_tenant_id()) WITH CHECK (tenant_id = aegis_authority.current_tenant_id())',
   t || '_tenant_isolation', t
  );
 END LOOP;
END;
$$;

REVOKE ALL ON aegis_authority.investigation_cases FROM PUBLIC;
REVOKE ALL ON aegis_authority.investigation_case_evidence FROM PUBLIC;
REVOKE ALL ON aegis_authority.investigation_case_activity FROM PUBLIC;
GRANT SELECT ON aegis_authority.investigation_cases TO snarg_tenant_runtime;
GRANT INSERT (tenant_id, case_id, title, status, priority, assigned_to)
 ON aegis_authority.investigation_cases TO snarg_tenant_runtime;
GRANT UPDATE (title, status, priority, assigned_to)
 ON aegis_authority.investigation_cases TO snarg_tenant_runtime;
GRANT SELECT, INSERT (tenant_id, case_id, alert_id, producer_id, event_id)
 ON aegis_authority.investigation_case_evidence TO snarg_tenant_runtime;
GRANT SELECT, INSERT (tenant_id, activity_id, case_id, action, details)
 ON aegis_authority.investigation_case_activity TO snarg_tenant_runtime;

CREATE FUNCTION aegis_authority.touch_investigation_case_updated_at()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, aegis_authority
AS $$
BEGIN
 NEW.updated_at := clock_timestamp();
 RETURN NEW;
END;
$$;
REVOKE ALL ON FUNCTION aegis_authority.touch_investigation_case_updated_at() FROM PUBLIC;
CREATE TRIGGER investigation_case_updated_at
 BEFORE UPDATE ON aegis_authority.investigation_cases
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.touch_investigation_case_updated_at();

CREATE FUNCTION aegis_authority.reject_investigation_activity_mutation()
RETURNS trigger LANGUAGE plpgsql
SET search_path = pg_catalog, aegis_authority
AS $$
BEGIN
 RAISE EXCEPTION 'investigation case activity is append-only' USING ERRCODE = '55000';
END;
$$;
REVOKE ALL ON FUNCTION aegis_authority.reject_investigation_activity_mutation() FROM PUBLIC;
CREATE TRIGGER investigation_case_activity_append_only
 BEFORE UPDATE OR DELETE ON aegis_authority.investigation_case_activity
 FOR EACH ROW EXECUTE FUNCTION aegis_authority.reject_investigation_activity_mutation();

-- Return bounded, structured evidence metadata only. Raw event payloads, free-form
-- producer content, secrets, and model-generated content are deliberately excluded.
CREATE FUNCTION aegis_authority.build_investigation_packet(p_case_id uuid)
RETURNS jsonb
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, aegis_authority
AS $$
DECLARE
 v_tenant_id text := aegis_authority.current_tenant_id();
 v_packet jsonb;
BEGIN
 IF v_tenant_id IS NULL THEN
  RAISE EXCEPTION 'authenticated tenant identity required' USING ERRCODE = '42501';
 END IF;

 SELECT jsonb_build_object(
  'case', jsonb_build_object(
   'case_id', c.case_id,
   'title', c.title,
   'status', c.status,
   'priority', c.priority,
   'created_at', c.created_at,
   'updated_at', c.updated_at
  ),
  'evidence', COALESCE((
   SELECT jsonb_agg(jsonb_build_object(
    'alert_id', evidence.alert_id,
    'alert_severity', evidence.alert_severity,
    'alert_status', evidence.alert_status,
    'occurrence_count', evidence.occurrence_count,
    'producer_id', evidence.producer_id,
    'event_id', evidence.event_id,
    'event_type', evidence.event_type,
    'event_severity', evidence.event_severity,
    'received_at', evidence.received_at,
    'payload_digest_sha256', encode(evidence.payload_digest, 'hex')
   ) ORDER BY evidence.received_at DESC)
   FROM (
    SELECT a.alert_id, a.severity AS alert_severity, a.status AS alert_status,
     a.occurrence_count, e.producer_id, e.event_id, te.event_type,
     te.severity AS event_severity, te.received_at, te.payload_digest
    FROM aegis_authority.investigation_case_evidence e
    JOIN aegis_authority.telemetry_alerts a
     ON a.tenant_id = e.tenant_id AND a.alert_id = e.alert_id
    JOIN aegis_authority.telemetry_events te
     ON te.tenant_id = e.tenant_id
    AND te.producer_id = e.producer_id AND te.event_id = e.event_id
    WHERE e.tenant_id = v_tenant_id AND e.case_id = c.case_id
    ORDER BY te.received_at DESC
    LIMIT 100
   ) AS evidence
  ), '[]'::jsonb)
 ) INTO v_packet
 FROM aegis_authority.investigation_cases c
 WHERE c.tenant_id = v_tenant_id AND c.case_id = p_case_id;

 IF v_packet IS NULL THEN
  RAISE EXCEPTION 'investigation case not found for authenticated tenant' USING ERRCODE = 'P0002';
 END IF;
 RETURN v_packet;
END;
$$;
REVOKE ALL ON FUNCTION aegis_authority.build_investigation_packet(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION aegis_authority.build_investigation_packet(uuid) TO snarg_tenant_runtime;

COMMIT;
