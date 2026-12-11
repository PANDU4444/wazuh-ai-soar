-- SOAR v2 · 005 effects: soar2.apply (worker results), housekeeping, analyst feedback.
-- Idempotent (CREATE OR REPLACE).

BEGIN;

-- ─── apply: commit everything a worker decided, atomically ──────────────────
-- p = { claimer, complete:[job_id], fail:[{job_id,error}], result:{},
--       incidents:[{incident_id, fields:{...}, flags:{...}}],
--       events:[{incident_id, actor, type, notify, ticket, data}],
--       enqueue:[{stage, action, incident_id, dedupe_key, payload, priority, delay_sec}],
--       iocs:[{value, type, provider, verdict, score, data, ttl_sec}],
--       ai_verdicts:[...], ai_calls:[...], actions:[{op:'insert'|'update', ...}],
--       counters:[{key, ttl_sec, inc, sliding}], require_running:[job_id] }
-- Jobs complete LAST: if anything above fails, the whole call rolls back and the job is retried.

CREATE OR REPLACE FUNCTION soar2.apply(p jsonb)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
  r jsonb; f jsonb; v_id bigint;
  v_claimer text := NULLIF(p->>'claimer', '');
  n_inc int := 0; n_evt int := 0; n_enq int := 0; n_ioc int := 0; n_done int := 0;
  n_fail int := 0; n_ai int := 0; n_call int := 0; n_act int := 0;
  v_urgent boolean := false; v_due boolean := false;
  v_action_results jsonb := '[]'::jsonb;
BEGIN
  -- a worker that made external calls applies its bookkeeping only while its jobs are still running: a failed
  -- call already handed the job back for retry (soar2.fail), so its cursors must not move
  IF p ? 'require_running' AND EXISTS (
       SELECT 1 FROM jsonb_array_elements_text(p->'require_running') x
        WHERE NOT EXISTS (SELECT 1 FROM soar2.job j WHERE j.job_id = soar2.safe_num(x)::bigint AND j.status = 'running')) THEN
    RETURN jsonb_build_object('skipped', true, 'reason', 'job is no longer running (a call failed and it was handed back for retry)', 'kick', false);
  END IF;

  FOR r IN SELECT value FROM jsonb_array_elements(COALESCE(p->'incidents', '[]'::jsonb)) LOOP
    f := COALESCE(r->'fields', '{}'::jsonb);
    UPDATE soar2.incident i SET
      stage         = CASE WHEN f ? 'stage'         THEN f->>'stage'                         ELSE i.stage END,
      band          = CASE WHEN f ? 'band'          THEN f->>'band'                          ELSE i.band END,
      risk_det      = CASE WHEN f ? 'risk_det'      THEN soar2.safe_num(f->>'risk_det')::int ELSE i.risk_det END,
      risk_ai       = CASE WHEN f ? 'risk_ai'       THEN soar2.safe_num(f->>'risk_ai')::int  ELSE i.risk_ai END,
      risk_final    = CASE WHEN f ? 'risk_final'    THEN soar2.safe_num(f->>'risk_final')::int ELSE i.risk_final END,
      ti_verdict    = CASE WHEN f ? 'ti_verdict'    THEN f->>'ti_verdict'                    ELSE i.ti_verdict END,
      ti_score      = CASE WHEN f ? 'ti_score'      THEN soar2.safe_num(f->>'ti_score')::int ELSE i.ti_score END,
      ai_verdict    = CASE WHEN f ? 'ai_verdict'    THEN f->>'ai_verdict'                    ELSE i.ai_verdict END,
      ai_confidence = CASE WHEN f ? 'ai_confidence' THEN soar2.safe_num(f->>'ai_confidence')::int ELSE i.ai_confidence END,
      ai_summary    = CASE WHEN f ? 'ai_summary'    THEN left(f->>'ai_summary', 2000)        ELSE i.ai_summary END,
      severity      = CASE WHEN f ? 'severity'      THEN f->>'severity'                      ELSE i.severity END,
      status        = CASE WHEN f ? 'status'        THEN f->>'status'                        ELSE i.status END,
      closed_at     = CASE WHEN f ? 'closed_at'     THEN (f->>'closed_at')::timestamptz      ELSE i.closed_at END,
      closed_reason = CASE WHEN f ? 'closed_reason' THEN f->>'closed_reason'                 ELSE i.closed_reason END,
      jira_key      = CASE WHEN f ? 'jira_key'      THEN f->>'jira_key'                      ELSE i.jira_key END,
      slack_channel = CASE WHEN f ? 'slack_channel' THEN f->>'slack_channel'                 ELSE i.slack_channel END,
      slack_ts      = CASE WHEN f ? 'slack_ts'      THEN f->>'slack_ts'                      ELSE i.slack_ts END,
      block_state   = CASE WHEN f ? 'block_state'   THEN f->>'block_state'                   ELSE i.block_state END,
      protected     = CASE WHEN f ? 'protected'     THEN (f->>'protected')::boolean          ELSE i.protected END,
      case_cursor   = GREATEST(i.case_cursor,   COALESCE(soar2.safe_num(f->>'case_cursor')::bigint, 0)),
      notify_cursor = GREATEST(i.notify_cursor, COALESCE(soar2.safe_num(f->>'notify_cursor')::bigint, 0)),
      flags         = i.flags || COALESCE(r->'flags', '{}'::jsonb),
      updated_at    = now()
    WHERE i.incident_id = soar2.safe_uuid(r->>'incident_id');
    n_inc := n_inc + 1;
  END LOOP;

  FOR r IN SELECT value FROM jsonb_array_elements(COALESCE(p->'events', '[]'::jsonb)) LOOP
    INSERT INTO soar2.event (incident_id, actor, type, notify, ticket, data)
    VALUES (soar2.safe_uuid(r->>'incident_id'), COALESCE(r->>'actor', 'system'), r->>'type',
            COALESCE(NULLIF(r->>'notify', ''), 'none'), COALESCE((r->>'ticket')::boolean, false),
            COALESCE(r->'data', '{}'::jsonb));
    n_evt := n_evt + 1;
  END LOOP;

  FOR r IN SELECT value FROM jsonb_array_elements(COALESCE(p->'iocs', '[]'::jsonb)) LOOP
    INSERT INTO soar2.ioc (value, type, provider, verdict, score, data, checked_at, expires_at)
    VALUES (r->>'value', COALESCE(r->>'type', 'unknown'), r->>'provider', r->>'verdict',
            soar2.safe_num(r->>'score')::int, COALESCE(r->'data', '{}'::jsonb), now(),
            now() + make_interval(secs => COALESCE(soar2.safe_num(r->>'ttl_sec'), 86400)::double precision))
    ON CONFLICT (value, provider) DO UPDATE
       SET type = EXCLUDED.type, verdict = EXCLUDED.verdict, score = EXCLUDED.score, data = EXCLUDED.data,
           checked_at = EXCLUDED.checked_at, expires_at = EXCLUDED.expires_at;
    n_ioc := n_ioc + 1;
  END LOOP;

  FOR r IN SELECT value FROM jsonb_array_elements(COALESCE(p->'ai_verdicts', '[]'::jsonb)) LOOP
    INSERT INTO soar2.ai_verdict (incident_id, job_id, task, role, provider, model, prompt_version,
                                  evidence, output, status, latency_ms, tokens_in, tokens_out)
    VALUES (soar2.safe_uuid(r->>'incident_id'), soar2.safe_num(r->>'job_id')::bigint, COALESCE(r->>'task', 'triage'),
            COALESCE(r->>'role', 'triage'), r->>'provider', r->>'model', r->>'prompt_version',
            COALESCE(r->'evidence', '{}'::jsonb), r->'output', COALESCE(r->>'status', 'ok'),
            soar2.safe_num(r->>'latency_ms')::int, soar2.safe_num(r->>'tokens_in')::int, soar2.safe_num(r->>'tokens_out')::int);
    n_ai := n_ai + 1;
  END LOOP;

  FOR r IN SELECT value FROM jsonb_array_elements(COALESCE(p->'ai_calls', '[]'::jsonb)) LOOP
    INSERT INTO soar2.ai_call (task, role, provider, model, job_ref, status, queue_wait_ms, latency_ms, load_ms,
                               tokens_in, tokens_out, schema_valid, repaired, error)
    VALUES (COALESCE(r->>'task', 'unknown'), COALESCE(r->>'role', 'triage'), r->>'provider', r->>'model', r->>'job_ref',
            COALESCE(r->>'status', 'ok'), soar2.safe_num(r->>'queue_wait_ms')::int, soar2.safe_num(r->>'latency_ms')::int,
            soar2.safe_num(r->>'load_ms')::int, soar2.safe_num(r->>'tokens_in')::int, soar2.safe_num(r->>'tokens_out')::int,
            (r->>'schema_valid')::boolean, COALESCE((r->>'repaired')::boolean, false), left(r->>'error', 1000));
    n_call := n_call + 1;
  END LOOP;

  FOR r IN SELECT value FROM jsonb_array_elements(COALESCE(p->'actions', '[]'::jsonb)) LOOP
    IF COALESCE(r->>'op', 'insert') = 'insert' THEN
      v_id := NULL;
      INSERT INTO soar2.action (incident_id, type, target, agent_id, state, attempts, result)
      VALUES (soar2.safe_uuid(r->>'incident_id'), r->>'type', r->>'target', COALESCE(r->>'agent_id', ''),
              COALESCE(r->>'state', 'proposed'), COALESCE(soar2.safe_num(r->>'attempts')::int, 0), COALESCE(r->'result', '{}'::jsonb))
      ON CONFLICT DO NOTHING                       -- one active action per target (partial unique index)
      RETURNING id INTO v_id;
      v_action_results := v_action_results || jsonb_build_object('target', r->>'target', 'action_id', v_id, 'inserted', v_id IS NOT NULL);
    ELSE
      UPDATE soar2.action SET
        state       = COALESCE(r->>'state', state),
        decided_at  = CASE WHEN r ? 'decided_by' THEN now() ELSE decided_at END,
        decided_by  = COALESCE(r->>'decided_by', decided_by),
        executed_at = CASE WHEN r->>'state' IN ('succeeded', 'failed') THEN now() ELSE executed_at END,
        attempts    = attempts + COALESCE(soar2.safe_num(r->>'attempts_inc')::int, 0),
        retry_after = CASE WHEN r ? 'retry_after_sec'
                           THEN now() + make_interval(secs => soar2.safe_num(r->>'retry_after_sec')::double precision)
                           ELSE retry_after END,
        result      = COALESCE(result, '{}'::jsonb) || COALESCE(r->'result', '{}'::jsonb)
      WHERE id = soar2.safe_num(r->>'action_id')::bigint;
    END IF;
    n_act := n_act + 1;
  END LOOP;

  FOR r IN SELECT value FROM jsonb_array_elements(COALESCE(p->'breakers', '[]'::jsonb)) LOOP
    PERFORM soar2.breaker_record(r->>'role', COALESCE((r->>'ok')::boolean, false), r->>'error');
  END LOOP;

  FOR r IN SELECT value FROM jsonb_array_elements(COALESCE(p->'counters', '[]'::jsonb)) LOOP
    PERFORM soar2.counter_hit(r->>'key', COALESCE(soar2.safe_num(r->>'ttl_sec')::int, 3600),
                              COALESCE(soar2.safe_num(r->>'inc')::int, 1), COALESCE((r->>'sliding')::boolean, false));
  END LOOP;

  FOR r IN SELECT value FROM jsonb_array_elements(COALESCE(p->'enqueue', '[]'::jsonb)) LOOP
    PERFORM soar2.enqueue(r->>'stage', COALESCE(r->>'action', 'run'), soar2.safe_uuid(r->>'incident_id'), r->>'dedupe_key',
                          COALESCE(r->'payload', '{}'::jsonb), COALESCE(soar2.safe_num(r->>'priority')::int, 5),
                          COALESCE(soar2.safe_num(r->>'delay_sec'), 0));
    n_enq := n_enq + 1;
    IF COALESCE(soar2.safe_num(r->>'delay_sec'), 0) <= 0 THEN v_due := true; END IF;
    IF COALESCE(soar2.safe_num(r->>'priority')::int, 5) = 0 THEN v_urgent := true; END IF;
  END LOOP;

  IF jsonb_array_length(COALESCE(p->'complete', '[]'::jsonb)) > 0 THEN
    n_done := soar2.complete(ARRAY(SELECT x::bigint FROM jsonb_array_elements_text(p->'complete') x), v_claimer, p->'result');
  END IF;
  FOR r IN SELECT value FROM jsonb_array_elements(COALESCE(p->'fail', '[]'::jsonb)) LOOP
    PERFORM soar2.fail(soar2.safe_num(r->>'job_id')::bigint, COALESCE(r->>'error', 'failed'));
    n_fail := n_fail + 1;
  END LOOP;

  RETURN jsonb_build_object(
    'incidents', n_inc, 'events', n_evt, 'enqueued', n_enq, 'iocs', n_ioc, 'ai_verdicts', n_ai,
    'ai_calls', n_call, 'actions', n_act, 'action_results', v_action_results,
    'completed', n_done, 'failed', n_fail,
    'kick', CASE WHEN v_urgent THEN true WHEN v_due THEN soar2.try_kick(1500) ELSE false END);
END $$;

-- ─── Housekeeping: storm end, idle closure, reminders, retention ────────────

CREATE OR REPLACE FUNCTION soar2.housekeeping()
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
  v_now timestamptz := now();
  v_max int := soar2.cfg_num('closure_max_per_run', 25)::int;
  v_end_at numeric := soar2.cfg_num('storm_end_at', 4);
  v_reaped int; v_closed int := 0; v_reminded int := 0; v_timeout int;
  v_storm jsonb; v_storm_ended boolean := false; v_ret jsonb := NULL;
  v_room numeric; v_tickets int := 0; v_checks int := 0; v_health jsonb;
  r record;
BEGIN
  v_reaped := soar2.reap_leases();

  -- storm ends when the current and previous minute are both below the threshold
  IF soar2.storm_active()
     AND soar2.counter_get('rate:' || to_char(v_now, 'YYYYMMDDHH24MI')) < v_end_at
     AND soar2.counter_get('rate:' || to_char(v_now - interval '1 minute', 'YYYYMMDDHH24MI')) < v_end_at THEN
    v_storm := soar2.state_get('storm');
    PERFORM soar2.state_set('storm', jsonb_build_object('active', false, 'ended_at', v_now, 'started_at', v_storm->'started_at'));
    DELETE FROM soar2.state WHERE key = 'storm_notice';
    PERFORM soar2.enqueue('notify', 'ops', NULL, 'notify:ops:storm_end', jsonb_build_object('kind', 'storm_ended',
              'duration_min', round(extract(epoch FROM (v_now - COALESCE((v_storm->>'started_at')::timestamptz, v_now))) / 60)), 2, 0);
    v_storm_ended := true;
  END IF;

  -- idle closure; high-value incidents (BLOCK band, critical, critical FIM path, analyst-protected) never auto-close
  FOR r IN
    SELECT i.incident_id, i.category, i.last_seen, i.flags
      FROM soar2.incident i
     WHERE i.status = 'OPEN' AND NOT i.protected
       AND COALESCE(i.band, 'INFO') <> 'BLOCK' AND i.category <> 'critical'
       AND NOT COALESCE((i.flags->>'crit_path_seen')::boolean, false)
       AND i.last_seen < v_now - interval '15 minutes'
     ORDER BY i.last_seen
     LIMIT GREATEST(v_max, 1) * 4
     FOR UPDATE SKIP LOCKED
  LOOP
    v_timeout := CASE r.category WHEN 'flood' THEN 15 WHEN 'fim' THEN 60 WHEN 'cve' THEN 360 ELSE 30 END;
    IF EXISTS (SELECT 1 FROM soar2.feedback fb JOIN soar2.incident x ON x.incident_id = fb.incident_id
                WHERE fb.verdict = 'reopen' AND x.flags->>'rule_key' = r.flags->>'rule_key') THEN
      v_timeout := GREATEST(v_timeout * 8, 1440);  -- learned caution: analysts reopened this rule before
    END IF;
    CONTINUE WHEN r.last_seen >= v_now - make_interval(mins => v_timeout);
    EXIT WHEN v_closed >= v_max;
    UPDATE soar2.incident SET status = 'CLOSED', closed_at = v_now, updated_at = v_now,
           closed_reason = format('auto-closed after %s min without activity (timeout %s min for %s)',
                                  round(extract(epoch FROM (v_now - r.last_seen)) / 60), v_timeout, r.category)
     WHERE incident_id = r.incident_id;
    INSERT INTO soar2.event (incident_id, actor, type, notify, ticket, data)
    VALUES (r.incident_id, 'housekeeping', 'closed', 'thread', true,
            jsonb_build_object('reason', 'inactivity', 'timeout_min', v_timeout));
    PERFORM soar2.enqueue('case',   'sync', r.incident_id, 'case:'   || r.incident_id, '{"reasons":["closed"]}', 6, 0);
    PERFORM soar2.enqueue('notify', 'sync', r.incident_id, 'notify:' || r.incident_id, '{"reasons":["closed"]}', 6, 0);
    v_closed := v_closed + 1;
  END LOOP;

  -- daily reminder for open high-value incidents that went quiet
  FOR r IN
    SELECT i.incident_id FROM soar2.incident i
     WHERE i.status = 'OPEN' AND (i.band = 'BLOCK' OR i.category = 'critical' OR i.protected)
       AND i.last_seen < v_now - interval '24 hours'
       AND COALESCE((i.flags->>'reminded_at')::timestamptz, '-infinity'::timestamptz) < v_now - interval '24 hours'
     LIMIT 20
  LOOP
    UPDATE soar2.incident SET flags = flags || jsonb_build_object('reminded_at', v_now), updated_at = v_now
     WHERE incident_id = r.incident_id;
    INSERT INTO soar2.event (incident_id, actor, type, notify, ticket, data)
    VALUES (r.incident_id, 'housekeeping', 'reminder', 'thread', false,
            jsonb_build_object('text', 'High-risk incident idle for more than 24 h; it will not auto-close and needs analyst sign-off'));
    PERFORM soar2.enqueue('notify', 'sync', r.incident_id, 'notify:' || r.incident_id, '{"reasons":["reminder"]}', 5, 0);
    v_reminded := v_reminded + 1;
  END LOOP;

  -- tickets held back by the hourly budget: created while the incident is open and there is room (013)
  v_room := soar2.cfg_num('ticket_budget_per_hour', 30) - soar2.counter_get('budget:ticket:' || to_char(v_now, 'YYYYMMDDHH24'));
  IF v_room > 0 THEN v_tickets := soar2.ticket_catch_up(NULL, v_room::int, true); END IF;

  PERFORM soar2.report_tidy();           -- a report whose run broke off for good (015)

  -- are the connections fine? Open problems are announced in Slack (013)
  v_checks := soar2.check_schedule();
  v_health := soar2.health_watch();

  IF soar2.state_get('retention_at') IS NULL THEN
    v_ret := soar2.retention();
    PERFORM soar2.state_set('retention_at', jsonb_build_object('at', v_now, 'result', v_ret), 3600);
  END IF;

  PERFORM soar2.state_set('heartbeat:housekeeping', jsonb_build_object('at', v_now));
  RETURN jsonb_build_object('reaped', v_reaped, 'storm_ended', v_storm_ended, 'closed', v_closed,
                            'reminded', v_reminded, 'retention', v_ret, 'tickets', v_tickets, 'checks', v_checks, 'health', v_health,
                            'kick', EXISTS (SELECT 1 FROM soar2.job WHERE status = 'queued' AND run_after <= v_now));
END $$;

-- ─── Analyst feedback (fixes v1 bug B2: references resolve, learning is recorded) ───

CREATE OR REPLACE FUNCTION soar2.feedback_apply(p_ref text, p_verdict text, p_analyst text, p_notes text, p_source text DEFAULT 'form')
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
  v_iid uuid := soar2.resolve_incident(p_ref);
  -- accepts codes (tp/fp) and form labels ("True positive", "Benign (expected activity)", ...)
  v_v text := regexp_replace(lower(btrim(COALESCE(p_verdict, ''))), '[\s-]+', '_', 'g');
  v_verdict text := CASE
                      WHEN v_v = 'tp' OR v_v LIKE 'true%' THEN 'true_positive'
                      WHEN v_v = 'fp' OR v_v LIKE 'false%' THEN 'false_positive'
                      WHEN v_v LIKE 'benign%' THEN 'benign'
                      WHEN v_v LIKE 'reopen%' THEN 'reopen'
                      WHEN v_v LIKE 'escalat%' THEN 'escalate' END;
  inc soar2.incident%ROWTYPE;
  v_ai bigint; v_msg text;
BEGIN
  IF v_iid IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Incident not found: ' || COALESCE(p_ref, '') || ' (use INC-number or the incident ID)');
  END IF;
  IF v_verdict IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'error', 'Verdict must be true positive, false positive, benign, reopen or escalate');
  END IF;
  SELECT * INTO inc FROM soar2.incident WHERE incident_id = v_iid FOR UPDATE;
  IF v_verdict = 'reopen' AND inc.status <> 'OPEN' AND EXISTS (
       SELECT 1 FROM soar2.incident x
        WHERE x.tenant_id = inc.tenant_id AND x.correlation_key = inc.correlation_key AND x.status = 'OPEN') THEN
    RETURN jsonb_build_object('ok', false, 'error', 'A newer open incident exists for the same activity; give feedback on that one');
  END IF;

  INSERT INTO soar2.feedback (incident_id, verdict, analyst, notes, source)
  VALUES (v_iid, v_verdict, left(COALESCE(p_analyst, ''), 80), left(COALESCE(p_notes, ''), 1000), COALESCE(p_source, 'form'));

  UPDATE soar2.ai_verdict SET analyst_label = v_verdict, labeled_at = now()
   WHERE id = (SELECT v.id FROM soar2.ai_verdict v WHERE v.incident_id = v_iid AND v.task = 'triage'
                ORDER BY v.created_at DESC LIMIT 1)
  RETURNING id INTO v_ai;

  CASE v_verdict
    WHEN 'reopen' THEN
      UPDATE soar2.incident SET status = 'OPEN', closed_at = NULL, closed_reason = NULL, protected = true,
             last_seen = now(), updated_at = now(),
             flags = flags || jsonb_build_object('reopened_by', left(p_analyst, 80), 'reopened_at', now())
       WHERE incident_id = v_iid;
      v_msg := 'reopened; auto-close is now off for this incident';
    WHEN 'false_positive', 'benign' THEN
      IF inc.status = 'OPEN' THEN
        UPDATE soar2.incident SET status = 'CLOSED', closed_at = now(), updated_at = now(),
               closed_reason = 'analyst verdict: ' || replace(v_verdict, '_', ' ')
         WHERE incident_id = v_iid;
      END IF;
      v_msg := 'closed as ' || replace(v_verdict, '_', ' ');
    WHEN 'escalate' THEN
      UPDATE soar2.incident SET protected = true, updated_at = now(),
             flags = flags || jsonb_build_object('analyst_escalated', true)
       WHERE incident_id = v_iid;
      PERFORM soar2.enqueue('decide', 'run', v_iid, 'decide:' || v_iid, '{"reasons":["analyst_escalation"]}', 0, 0);
      v_msg := 'escalated to the BLOCK band';
    ELSE
      UPDATE soar2.incident SET protected = true, updated_at = now() WHERE incident_id = v_iid;
      v_msg := 'confirmed as a true positive; it will not auto-close';
  END CASE;

  INSERT INTO soar2.event (incident_id, actor, type, notify, ticket, data)
  VALUES (v_iid, 'analyst', 'feedback', 'thread', true,
          jsonb_strip_nulls(jsonb_build_object('verdict', v_verdict, 'analyst', NULLIF(left(p_analyst, 80), ''),
                                               'notes', NULLIF(left(p_notes, 500), ''), 'ai_verdict_id', v_ai)));
  PERFORM soar2.enqueue('case',   'sync', v_iid, 'case:'   || v_iid, '{"reasons":["feedback"]}', 3, 0);
  PERFORM soar2.enqueue('notify', 'sync', v_iid, 'notify:' || v_iid, '{"reasons":["feedback"]}', 3, 0);

  RETURN jsonb_build_object('ok', true, 'incident', 'INC-' || inc.ref, 'verdict', v_verdict,
                            'message', 'INC-' || inc.ref || ' ' || v_msg, 'kick', soar2.try_kick(0));
END $$;

-- The form has no sign-in. It takes a verdict only together with the code of the incident (feedback_code, 002), which stands in the link of its Slack message and ticket.
-- Whatever is wrong, the answer is the same and repeats nothing: it does not tell which incidents exist.
CREATE OR REPLACE FUNCTION soar2.feedback_form(p_ref text, p_code text, p_verdict text, p_analyst text, p_notes text)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE v_iid uuid := soar2.resolve_incident(btrim(p_ref));
BEGIN
  IF COALESCE(btrim(p_code) = soar2.feedback_code(v_iid), false) THEN
    RETURN soar2.feedback_apply(v_iid::text, p_verdict, p_analyst, p_notes, 'form');
  END IF;
  RETURN jsonb_build_object('ok', false, 'error', 'This form only works when it is opened with the link of the incident. The link stands in the Slack message and in the Jira ticket, '
    'and the incident''s page in the SOAR Control Panel has the button "Give a verdict". Links from before this check was added no longer work.');
END $$;

COMMIT;
