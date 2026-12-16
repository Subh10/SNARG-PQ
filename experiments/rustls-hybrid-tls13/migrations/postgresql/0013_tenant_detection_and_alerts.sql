BEGIN;

CREATE TABLE aegis_authority.telemetry_detection_rules (
 tenant_id text NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 200),
 rule_id uuid NOT NULL,
 rule_key text NOT NULL CHECK (length(rule_key) BETWEEN 1 AND 120),
 event_type text NOT NULL CHECK (length(event_type) BETWEEN 1 AND 200),
 minimum_severity text NOT NULL CHECK (minimum_severity IN ('debug','info','notice','warning','error','critical')),
 alert_severity text NOT NULL CHECK (alert_severity IN ('low','medium','high','critical')),
 threshold_count integer NOT NULL DEFAULT 1 CHECK (threshold_count BETWEEN 1 AND 10000),
 window_seconds integer NOT NULL DEFAULT 300 CHECK (window_seconds BETWEEN 1 AND 86400),
 enabled boolean NOT NULL DEFAULT true,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant_id, rule_id),
 UNIQUE (tenant_id, rule_key)
);
CREATE INDEX telemetry_detection_rules_match_idx
 ON aegis_authority.telemetry_detection_rules (tenant_id, event_type)
 WHERE enabled;

CREATE TABLE aegis_authority.telemetry_alerts (
 tenant_id text NOT NULL CHECK (length(tenant_id) BETWEEN 1 AND 200),
 alert_id uuid NOT NULL,
 rule_id uuid NOT NULL,
 fingerprint text NOT NULL CHECK (length(fingerprint) BETWEEN 1 AND 500),
 severity text NOT NULL CHECK (severity IN ('low','medium','high','critical')),
 status text NOT NULL DEFAULT 'open' CHECK (status IN ('open','acknowledged','resolved')),
 summary text NOT NULL CHECK (length(summary) BETWEEN 1 AND 1000),
 occurrence_count bigint NOT NULL CHECK (occurrence_count > 0),
 first_seen_at timestamptz NOT NULL,
 last_seen_at timestamptz NOT NULL,
 created_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 updated_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant_id, alert_id),
 UNIQUE (tenant_id, rule_id, fingerprint),
 FOREIGN KEY (tenant_id, rule_id)
  REFERENCES aegis_authority.telemetry_detection_rules (tenant_id, rule_id),
 CHECK (last_seen_at >= first_seen_at)
);
CREATE INDEX telemetry_alerts_tenant_status_idx
 ON aegis_authority.telemetry_alerts (tenant_id, status, last_seen_at DESC);

CREATE TABLE aegis_authority.telemetry_alert_evidence (
 tenant_id text NOT NULL,
 alert_id uuid NOT NULL,
 producer_id text NOT NULL,
 event_id uuid NOT NULL,
 linked_at timestamptz NOT NULL DEFAULT clock_timestamp(),
 PRIMARY KEY (tenant_id, alert_id, producer_id, event_id),
 FOREIGN KEY (tenant_id, alert_id)
  REFERENCES aegis_authority.telemetry_alerts (tenant_id, alert_id),
 FOREIGN KEY (tenant_id, producer_id, event_id)
  REFERENCES aegis_authority.telemetry_events (tenant_id, producer_id, event_id)
);
CREATE INDEX telemetry_alert_evidence_event_idx
 ON aegis_authority.telemetry_alert_evidence (tenant_id, producer_id, event_id);

ALTER TABLE aegis_authority.telemetry_detection_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.telemetry_detection_rules FORCE ROW LEVEL SECURITY;
CREATE POLICY telemetry_detection_rules_tenant_isolation
 ON aegis_authority.telemetry_detection_rules
 USING (tenant_id = aegis_authority.current_tenant_id())
 WITH CHECK (tenant_id = aegis_authority.current_tenant_id());

ALTER TABLE aegis_authority.telemetry_alerts ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.telemetry_alerts FORCE ROW LEVEL SECURITY;
CREATE POLICY telemetry_alerts_tenant_isolation
 ON aegis_authority.telemetry_alerts
 USING (tenant_id = aegis_authority.current_tenant_id())
 WITH CHECK (tenant_id = aegis_authority.current_tenant_id());

ALTER TABLE aegis_authority.telemetry_alert_evidence ENABLE ROW LEVEL SECURITY;
ALTER TABLE aegis_authority.telemetry_alert_evidence FORCE ROW LEVEL SECURITY;
CREATE POLICY telemetry_alert_evidence_tenant_isolation
 ON aegis_authority.telemetry_alert_evidence
 USING (tenant_id = aegis_authority.current_tenant_id())
 WITH CHECK (tenant_id = aegis_authority.current_tenant_id());

REVOKE ALL ON aegis_authority.telemetry_detection_rules FROM PUBLIC;
REVOKE ALL ON aegis_authority.telemetry_alerts FROM PUBLIC;
REVOKE ALL ON aegis_authority.telemetry_alert_evidence FROM PUBLIC;
GRANT SELECT, INSERT, UPDATE ON aegis_authority.telemetry_detection_rules TO snarg_tenant_runtime;
GRANT SELECT, INSERT, UPDATE ON aegis_authority.telemetry_alerts TO snarg_tenant_runtime;
GRANT SELECT, INSERT ON aegis_authority.telemetry_alert_evidence TO snarg_tenant_runtime;

-- Explicit, tenant-scoped evaluator. The caller supplies only an event UUID;
-- tenant identity comes from the protected session_user resolver.
CREATE FUNCTION aegis_authority.evaluate_telemetry_detection(p_event_id uuid)
RETURNS uuid
LANGUAGE plpgsql
SECURITY INVOKER
SET search_path = pg_catalog, aegis_authority
AS $$
DECLARE
 v_tenant_id text := aegis_authority.current_tenant_id();
 v_event aegis_authority.telemetry_events%ROWTYPE;
 v_rule aegis_authority.telemetry_detection_rules%ROWTYPE;
 v_match_count bigint;
 v_alert_id uuid;
 v_severity_rank integer;
BEGIN
 IF v_tenant_id IS NULL THEN
  RAISE EXCEPTION 'authenticated tenant identity required' USING ERRCODE = '42501';
 END IF;

 SELECT * INTO v_event
 FROM aegis_authority.telemetry_events
 WHERE tenant_id = v_tenant_id AND event_id = p_event_id;

 IF NOT FOUND THEN
  RAISE EXCEPTION 'telemetry event not found for authenticated tenant' USING ERRCODE = 'P0002';
 END IF;

 FOR v_rule IN
  SELECT * FROM aegis_authority.telemetry_detection_rules
  WHERE tenant_id = v_tenant_id AND enabled AND event_type = v_event.event_type
 LOOP
  v_severity_rank := CASE v_event.severity
   WHEN 'debug' THEN 0 WHEN 'info' THEN 1 WHEN 'notice' THEN 2
   WHEN 'warning' THEN 3 WHEN 'error' THEN 4 WHEN 'critical' THEN 5
  END;

  IF v_severity_rank < (CASE v_rule.minimum_severity
   WHEN 'debug' THEN 0 WHEN 'info' THEN 1 WHEN 'notice' THEN 2
   WHEN 'warning' THEN 3 WHEN 'error' THEN 4 WHEN 'critical' THEN 5
  END) THEN
   CONTINUE;
  END IF;

  SELECT count(*) INTO v_match_count
  FROM aegis_authority.telemetry_events e
  WHERE e.tenant_id = v_tenant_id
    AND e.producer_id = v_event.producer_id
    AND e.event_type = v_rule.event_type
    AND (CASE e.severity
      WHEN 'debug' THEN 0 WHEN 'info' THEN 1 WHEN 'notice' THEN 2
      WHEN 'warning' THEN 3 WHEN 'error' THEN 4 WHEN 'critical' THEN 5
    END) >= (CASE v_rule.minimum_severity
      WHEN 'debug' THEN 0 WHEN 'info' THEN 1 WHEN 'notice' THEN 2
      WHEN 'warning' THEN 3 WHEN 'error' THEN 4 WHEN 'critical' THEN 5
    END)
    AND e.received_at >= clock_timestamp() - make_interval(secs => v_rule.window_seconds);

  IF v_match_count < v_rule.threshold_count THEN
   CONTINUE;
  END IF;

  INSERT INTO aegis_authority.telemetry_alerts
   (tenant_id, alert_id, rule_id, fingerprint, severity, status, summary,
    occurrence_count, first_seen_at, last_seen_at)
  VALUES
   (v_tenant_id, gen_random_uuid(), v_rule.rule_id,
    v_rule.rule_key || ':' || v_event.producer_id || ':' || v_event.event_type,
    v_rule.alert_severity, 'open',
    'Detection rule ' || v_rule.rule_key || ' matched ' || v_match_count ||
      ' event(s) for producer ' || v_event.producer_id,
    v_match_count, v_event.received_at, v_event.received_at)
  ON CONFLICT (tenant_id, rule_id, fingerprint)
  DO UPDATE SET
   severity = EXCLUDED.severity,
   status = CASE WHEN aegis_authority.telemetry_alerts.status = 'resolved'
                 THEN 'open' ELSE aegis_authority.telemetry_alerts.status END,
   occurrence_count = EXCLUDED.occurrence_count,
   last_seen_at = GREATEST(aegis_authority.telemetry_alerts.last_seen_at, EXCLUDED.last_seen_at),
   summary = EXCLUDED.summary,
   updated_at = clock_timestamp()
  RETURNING alert_id INTO v_alert_id;

  INSERT INTO aegis_authority.telemetry_alert_evidence
   (tenant_id, alert_id, producer_id, event_id)
  VALUES (v_tenant_id, v_alert_id, v_event.producer_id, v_event.event_id)
  ON CONFLICT DO NOTHING;
 END LOOP;

 RETURN v_alert_id;
END;
$$;

REVOKE ALL ON FUNCTION aegis_authority.evaluate_telemetry_detection(uuid) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION aegis_authority.evaluate_telemetry_detection(uuid) TO snarg_tenant_runtime;

COMMIT;
