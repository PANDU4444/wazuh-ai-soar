-- SOAR v2 · 013 health: the pipeline checks its own connections, finds out why a call failed, says so, and recovers.
--   * Stage "check" asks Jira, Slack and the Wazuh API with the accounts saved in n8n (section ⑧ of the workflow,
--     lib/check.lib.js): can they do what the pipeline needs? If not: the service's own words and how to fix it.
--     It runs when the Control Panel asks, right after a failed call (check_auto), and every health_check_minutes.
--     A check creates and posts nothing.
--   * health_watch() keeps the open problems in soar2.health_log and announces new and fixed ones in the Slack alerts channel.
--   * A service that works again gets the work that was waiting for it, also the jobs given up meanwhile (requeue).
--   * Tickets held back by the hourly budget are created once there is room (ticket_catch_up).
-- Your settings stay in the n8n nodes and credentials; what is stored here are answers and times. Idempotent.

BEGIN;

INSERT INTO soar2.config (name, value, note) VALUES
  ('health_check_minutes', '60', 'how often the Jira, Slack and Wazuh API connections are checked (0 = only after a failed call or when you press a test)'),
  ('health_recheck_minutes', '10', 'how often a broken connection is checked again until it works'),
  ('health_notify', 'true', 'announce problems of the pipeline itself, and when they are fixed, in the Slack alerts channel'),
  ('health_repeat_hours', '24', 'an unsolved critical problem is announced again after this many hours'),
  ('health_silence_hours', '24', 'a problem is raised when Wazuh has sent no alert for this many hours (0 = never)'),
  ('health_recover_hours', '48', 'when a service works again, tickets and messages that were given up in the last hours are sent after all')
ON CONFLICT (name) DO NOTHING;

INSERT INTO soar2.stage (stage, enabled, max_inflight, batch_size, lease_sec, dry_run, note) VALUES
  ('check', true, 2, 5, 120, false, 'connection checks with the saved accounts: Jira, Slack, Wazuh API')
ON CONFLICT (stage) DO NOTHING;

-- problems of the pipeline itself: open while fixed_at is empty
CREATE TABLE IF NOT EXISTS soar2.health_log (
  id        bigserial PRIMARY KEY,
  problem   text NOT NULL,                          -- jira | slack | wazuh | jobs:<stage> | queue:<stage> | ai | silence | buffer | buffer:paused | buffer:failed
  severity  text NOT NULL,                          -- critical | warning
  title     text NOT NULL,
  detail    text NOT NULL DEFAULT '',
  fix       text NOT NULL DEFAULT '',
  seen      int  NOT NULL DEFAULT 1,                -- watch rounds in a row
  opened_at timestamptz NOT NULL DEFAULT now(),
  last_seen timestamptz NOT NULL DEFAULT now(),
  said_at   timestamptz,                            -- last announced in Slack
  fixed_at  timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS health_one_open ON soar2.health_log (problem) WHERE fixed_at IS NULL;

-- ─── asking for a check ─────────────────────────────────────────────────────
-- payload: {list: true} also returns the Jira spaces or Slack channels to pick from, {key: "SOC"} looks one space up,
-- {channel: ...} or {pick: {project_id, type_id, ...}} tries a Slack channel or a Jira space before it is saved,
-- {test_text: ...} posts that text (you pressed the button)
CREATE OR REPLACE FUNCTION soar2.check_request(p_service text, p_payload jsonb DEFAULT '{}'::jsonb, p_incident uuid DEFAULT NULL, p_priority int DEFAULT 1)
RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE
  v jsonb := COALESCE(p_payload, '{}'::jsonb) || jsonb_build_object('service', p_service);
  v_id bigint;
BEGIN
  IF p_service NOT IN ('jira', 'slack', 'wazuh') THEN RAISE EXCEPTION 'no connection check for "%"', p_service; END IF;
  IF p_service = 'jira' THEN
    v := v || jsonb_strip_nulls(jsonb_build_object(
      'site', COALESCE(soar2.state_get('jira:site')->>'url', soar2.state_get('jira:meta')->>'base_url'),
      'last_key', COALESCE((SELECT i.jira_key FROM soar2.incident i WHERE i.incident_id = p_incident),
                           (SELECT i.jira_key FROM soar2.incident i WHERE i.jira_key IS NOT NULL ORDER BY i.created_at DESC LIMIT 1))));
  END IF;
  v_id := soar2.enqueue('check', 'run', p_incident, 'check:' || p_service, v, p_priority, 0);
  UPDATE soar2.job SET max_attempts = 2 WHERE job_id = v_id;
  RETURN v_id;
END $$;

-- which connection a stage depends on
CREATE OR REPLACE FUNCTION soar2.stage_service(p_stage text)
RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE p_stage WHEN 'case' THEN 'jira' WHEN 'notify' THEN 'slack' WHEN 'respond' THEN 'wazuh' END       -- a report (015) also posts in Slack, but fails for other reasons too
$$;

-- after a failed call (soar2.fail): ask that service why, at most every 5 minutes. The job's own retry goes on meanwhile.
CREATE OR REPLACE FUNCTION soar2.check_auto(p_stage text, p_incident uuid, p_error text)
RETURNS void LANGUAGE plpgsql AS $$
DECLARE v_service text := soar2.stage_service(p_stage);
BEGIN
  IF v_service IS NULL OR COALESCE(p_error, '') LIKE 'lease expired%' THEN RETURN; END IF;
  IF soar2.counter_hit('check_auto:' || v_service, 300) = 1 THEN
    PERFORM soar2.check_request(v_service, jsonb_build_object('reason', 'failed call', 'error', left(p_error, 300)), p_incident, 1);
  END IF;
EXCEPTION WHEN OTHERS THEN
  RAISE WARNING 'check_auto: %', SQLERRM;           -- a diagnosis never gets in the way of the retry
END $$;

-- housekeeping: every connection regularly, a broken one more often
CREATE OR REPLACE FUNCTION soar2.check_schedule()
RETURNS int LANGUAGE plpgsql AS $$
DECLARE
  s text; c jsonb; v_min numeric; n int := 0;
  v_regular numeric := soar2.cfg_num('health_check_minutes', 60);
  v_broken  numeric := soar2.cfg_num('health_recheck_minutes', 10);
BEGIN
  IF v_regular <= 0 THEN RETURN 0; END IF;
  FOREACH s IN ARRAY ARRAY['jira', 'slack', 'wazuh'] LOOP
    c := soar2.state_get('check:' || s);
    v_min := CASE WHEN c->>'state' = 'bad' THEN v_broken ELSE v_regular END;
    IF c IS NULL OR (c->>'at')::timestamptz < now() - make_interval(secs => (v_min * 60)::double precision) THEN
      PERFORM soar2.check_request(s, '{"reason":"schedule"}'::jsonb, NULL, 6);
      n := n + 1;
    END IF;
  END LOOP;
  RETURN n;
END $$;

-- ─── work that waited for a service ─────────────────────────────────────────
-- jobs waiting for their next try run now; jobs given up in the last p_hours are queued again (merged per incident)
CREATE OR REPLACE FUNCTION soar2.requeue(p_stage text, p_hours numeric DEFAULT 48)
RETURNS int LANGUAGE plpgsql AS $$
DECLARE r record; v_new bigint; n int := 0;
BEGIN
  UPDATE soar2.job SET run_after = now(), updated_at = now()
   WHERE stage = p_stage AND status = 'queued' AND last_error IS NOT NULL AND run_after > now();
  GET DIAGNOSTICS n = ROW_COUNT;
  FOR r IN SELECT j.* FROM soar2.job j
            WHERE j.stage = p_stage AND j.status = 'dead'
              AND j.done_at > now() - make_interval(secs => (p_hours * 3600)::double precision)
              AND (j.action <> 'ops' OR j.created_at > now() - interval '1 hour')          -- an old notice helps nobody
            ORDER BY j.job_id FOR UPDATE SKIP LOCKED LOOP
    v_new := soar2.enqueue(r.stage, r.action, r.incident_id, r.dedupe_key, r.payload, r.priority, 0);
    UPDATE soar2.job SET status = 'cancelled', last_error = left('tried again as job ' || v_new || ': ' || COALESCE(r.last_error, ''), 2000), updated_at = now()
     WHERE job_id = r.job_id;
    n := n + 1;
  END LOOP;
  RETURN n;
END $$;

-- Open REVIEW and BLOCK incidents without a ticket: those handled while Jira was not set up (you decide, on the Jira page),
-- or held back by the hourly ticket budget (p_deferred_only, every housekeeping round)
CREATE OR REPLACE FUNCTION soar2.ticket_catch_up(p_hours numeric DEFAULT NULL, p_max int DEFAULT 200, p_deferred_only boolean DEFAULT false)
RETURNS int LANGUAGE plpgsql AS $$
DECLARE r record; n int := 0;
BEGIN
  FOR r IN SELECT i.incident_id FROM soar2.incident i
            WHERE i.status = 'OPEN' AND i.jira_key IS NULL AND i.band IN ('BLOCK', 'REVIEW')
              AND (p_hours IS NULL OR i.last_seen > now() - make_interval(secs => (p_hours * 3600)::double precision))
              AND (NOT p_deferred_only OR COALESCE((i.flags->>'ticket_deferred')::boolean, false))
            ORDER BY (i.band = 'BLOCK') DESC, i.last_seen DESC
            LIMIT GREATEST(p_max, 0) LOOP
    PERFORM soar2.enqueue('case', 'sync', r.incident_id, 'case:' || r.incident_id, '{"reasons":["catch_up"]}'::jsonb, 5, 0);
    n := n + 1;
  END LOOP;
  RETURN n;
END $$;

-- ─── the answer of a check ──────────────────────────────────────────────────
-- p = {job_id, claimer, service, result: {state: ok|warn|bad|off, code, text, fix, said, steps, ...}, list, probe}
CREATE OR REPLACE FUNCTION soar2.check_save(p jsonb)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
  v_service text := p->>'service';
  v_res  jsonb := COALESCE(p->'result', '{}'::jsonb) || jsonb_build_object('at', now());
  v_prev jsonb := soar2.state_get('check:' || (p->>'service'));
  v_sent int := 0;
BEGIN
  IF jsonb_typeof(p->'list') = 'object' THEN
    PERFORM soar2.state_set('check:' || v_service || ':list', COALESCE(soar2.state_get('check:' || v_service || ':list'), '{}'::jsonb)
                            || (p->'list') || jsonb_build_object('at', now()), 86400);
  END IF;
  IF COALESCE((p->>'probe')::boolean, false) THEN               -- something not saved yet was tried: not the state of the pipeline
    PERFORM soar2.state_set('check:' || v_service || ':probe', v_res, 3600);
  ELSE
    v_res := v_res || jsonb_build_object('since', CASE WHEN v_prev->>'state' = v_res->>'state' AND v_prev->>'code' IS NOT DISTINCT FROM v_res->>'code'
                                                       THEN COALESCE(v_prev->'since', v_res->'at') ELSE v_res->'at' END);
    PERFORM soar2.state_set('check:' || v_service, v_res);
    IF v_service = 'jira' AND COALESCE(v_res->>'site', '') <> '' THEN
      PERFORM soar2.state_set('jira:site', jsonb_build_object('url', v_res->>'site', 'at', now()));
    END IF;
    IF v_prev->>'state' = 'bad' AND v_res->>'state' IN ('ok', 'warn') AND v_service IN ('jira', 'slack') THEN
      v_sent := soar2.requeue(CASE v_service WHEN 'jira' THEN 'case' ELSE 'notify' END, soar2.cfg_num('health_recover_hours', 48));
    END IF;
  END IF;
  PERFORM soar2.complete(ARRAY[soar2.safe_num(p->>'job_id')::bigint], NULLIF(p->>'claimer', ''), v_res - 'steps');
  PERFORM soar2.health_watch(v_sent);
  RETURN jsonb_build_object('service', v_service, 'state', v_res->>'state', 'code', v_res->>'code', 'sent_again', v_sent,
    'kick', EXISTS (SELECT 1 FROM soar2.job WHERE status = 'queued' AND run_after <= now() AND stage <> 'triage'));
END $$;

-- ─── open problems ──────────────────────────────────────────────────────────
-- confirm: so many rounds in a row before it is announced (a round = housekeeping or a finished check)
CREATE OR REPLACE FUNCTION soar2.health_problems()
RETURNS TABLE (problem text, severity text, confirm int, title text, detail text, fix text) LANGUAGE plpgsql STABLE AS $$
#variable_conflict use_column
DECLARE
  r record; c jsonb; v_hours numeric; v_last timestamptz;
  v_up CONSTANT text := 'Open the SOAR Control Panel → Health: it shows the error, what it means and what to do.';
BEGIN
  -- 1. a connection does not do what the pipeline needs (the last check says why)
  FOR r IN SELECT * FROM (VALUES ('jira', 'critical', 'Jira: tickets cannot be created or updated'),
                                 ('slack', 'critical', 'Slack: messages cannot be posted'),
                                 ('wazuh', 'warning', 'Wazuh API: attackers cannot be blocked')) AS x(svc, sev, ttl) LOOP
    c := soar2.state_get('check:' || r.svc);
    IF c->>'state' = 'bad' THEN
      problem := r.svc; severity := r.sev; confirm := 1; title := r.ttl;
      detail := upper(left(c->>'text', 1)) || substr(c->>'text', 2) || '.'
             || CASE WHEN COALESCE(c->>'said', '') <> '' THEN ' The answer was: ' || left(c->>'said', 300) ELSE '' END;
      fix := COALESCE(c->>'fix', '');
      RETURN NEXT;
    END IF;
  END LOOP;

  -- 2. work given up after its last try, although the connection itself answers
  FOR r IN SELECT j.stage, count(*) AS n, (array_agg(j.last_error ORDER BY j.done_at DESC))[1] AS err
             FROM soar2.job j
            WHERE j.status = 'dead' AND j.stage <> 'check' AND j.done_at > now() - interval '24 hours'
            GROUP BY j.stage LOOP
    CONTINUE WHEN soar2.state_get('check:' || COALESCE(soar2.stage_service(r.stage), '-'))->>'state' = 'bad';
    problem := 'jobs:' || r.stage; severity := CASE WHEN r.stage IN ('case', 'notify', 'decide') THEN 'critical' ELSE 'warning' END; confirm := 1;
    title := r.n || ' ' || CASE r.stage WHEN 'case' THEN 'Jira ticket update' WHEN 'notify' THEN 'Slack message' WHEN 'enrich' THEN 'threat-intel and scoring job'
                                        WHEN 'decide' THEN 'decision' WHEN 'respond' THEN 'blocking request' WHEN 'triage' THEN 'AI triage' WHEN 'report' THEN 'SOC report' ELSE r.stage || ' job' END
             || CASE WHEN r.n > 1 THEN 's' ELSE '' END || ' failed for good in the last 24 hours';
    detail := 'Last error: ' || left(COALESCE(r.err, 'unknown'), 300);
    fix := v_up;
    RETURN NEXT;
  END LOOP;

  -- 3. due work nobody picks up (a storm holds some stages back on purpose)
  FOR r IN SELECT j.stage, count(*) AS n, min(j.run_after) AS oldest
             FROM soar2.job j JOIN soar2.stage s ON s.stage = j.stage
            WHERE j.status = 'queued' AND s.enabled AND s.max_inflight > 0 AND j.stage NOT IN ('triage', 'investigate', 'check')
              AND NOT (soar2.storm_active() AND s.defer_in_storm)
              AND NOT (j.stage = 'report' AND EXISTS (SELECT 1 FROM soar2.job r WHERE r.stage = 'report' AND r.status = 'running'))          -- one report at a time
              AND j.run_after < now() - interval '10 minutes'
            GROUP BY j.stage LOOP
    problem := 'queue:' || r.stage; severity := 'warning'; confirm := 2;
    title := r.n || ' ' || r.stage || ' job' || CASE WHEN r.n > 1 THEN 's are' ELSE ' is' END || ' waiting too long';
    detail := 'The oldest has been due for ' || round(extract(epoch FROM now() - r.oldest) / 60) || ' minutes.';
    fix := 'If alerts keep arriving faster than they are handled, give the pipeline more memory on the Capacity page. Otherwise restart n8n on the Docker page.';
    RETURN NEXT;
  END LOOP;

  -- 4. the local AI model is away (incidents are decided without it meanwhile)
  IF EXISTS (SELECT 1 FROM soar2.stage WHERE stage = 'triage' AND enabled) AND soar2.cfg_bool('ai_enabled', true)
     AND soar2.state_get('heartbeat:model:triage')->>'ok' = 'false' THEN
    problem := 'ai'; severity := 'warning'; confirm := 3; title := 'AI triage is paused: the local model does not answer';
    detail := 'Incidents are decided by the rules alone until it is back.'
           || COALESCE((SELECT ' Last error: ' || left(b.last_error, 200) FROM soar2.breaker b WHERE b.role = 'triage' AND b.last_error <> ''), '');
    fix := 'Start the Ollama app on this computer (it normally starts when you sign in to Windows).';
    RETURN NEXT;
  END IF;

  -- 5. Wazuh went silent
  v_hours := soar2.cfg_num('health_silence_hours', 24);
  IF v_hours > 0 THEN
    SELECT GREATEST((SELECT max(a.received_at) FROM soar2.alert a), (SELECT max(b.received_at) FROM soar2.buffer b)) INTO v_last;
    IF v_last < now() - make_interval(secs => (v_hours * 3600)::double precision) AND v_last > now() - interval '30 days' THEN
      problem := 'silence'; severity := 'warning'; confirm := 1;
      title := 'Wazuh has sent no alerts for ' || round(extract(epoch FROM now() - v_last) / 3600) || ' hours';
      detail := 'The last one arrived ' || to_char(v_last, 'YYYY-MM-DD HH24:MI') || '.';
      fix := 'Check that the Wazuh manager is running and that its <integration> block points at this computer (Wazuh page of the Control Panel). Testing without Wazuh? Set health_silence_hours to 0.';
      RETURN NEXT;
    END IF;
  END IF;

  -- 6. the alert buffer (016): stored alerts must reach the pipeline
  c := soar2.buffer_status();
  IF NOT (c->>'on')::boolean THEN
    IF (c->>'waiting')::int > 0 AND (c->>'behind_sec')::int > 600 THEN
      problem := 'buffer:paused'; severity := 'warning'; confirm := 1;
      title := c->>'waiting' || ' alert' || CASE WHEN (c->>'waiting')::int > 1 THEN 's wait' ELSE ' waits' END || ': sending is paused';
      detail := 'New alerts are stored, but nothing is sent on to the pipeline. The oldest has waited for ' || round((c->>'behind_sec')::numeric / 60) || ' minutes.';
      fix := 'Switch sending on again on the Wazuh page of the Control Panel. Nothing is lost: the stored alerts are then worked off.';
      RETURN NEXT;
    END IF;
  ELSIF (c->>'waiting')::int > 0 AND (c->>'behind_sec')::int > 120
        AND ((c->>'fails')::int > 0 OR COALESCE((c->>'last_ok')::timestamptz, '-infinity') < now() - interval '2 minutes') THEN
    problem := 'buffer'; severity := 'critical'; confirm := 1;
    title := c->>'waiting' || ' alert' || CASE WHEN (c->>'waiting')::int > 1 THEN 's wait' ELSE ' waits' END || ' in the buffer: the pipeline does not take them';
    detail := COALESCE(upper(left(c->>'error', 1)) || substr(c->>'error', 2) || '.', 'Nobody sends them on.') || ' The oldest has waited for ' || round((c->>'behind_sec')::numeric / 60)
           || ' minutes. They are stored and will be worked off as soon as the pipeline takes alerts again.';
    fix := CASE WHEN (c->>'fails')::int = 0 OR c->>'status' = '0' THEN 'Check on the Docker page of the Control Panel that n8n is running, and in n8n that the workflow "Wazuh SOAR Pipeline · Alert Buffer" is switched on.'
                ELSE 'Press "Redeploy the workflows" on the Docker page of the Control Panel. That puts the address, the secret and the workflows right.' END;
    RETURN NEXT;
  ELSIF (c->>'waiting')::int > 0 AND (c->>'behind_sec')::int > 1800 THEN
    problem := 'buffer'; severity := 'warning'; confirm := 2;
    title := 'The pipeline is ' || round((c->>'behind_sec')::numeric / 60) || ' minutes behind: ' || c->>'waiting' || ' alerts are waiting in the buffer';
    detail := 'They are stored and worked off in batches; critical alerts go first.';
    fix := 'A flood settles by itself. If this happens every day, give the pipeline more memory on the Capacity page, or raise the level from which Wazuh sends alerts.';
    RETURN NEXT;
  END IF;
  IF (c->>'failed')::int > 0 THEN
    problem := 'buffer:failed'; severity := 'warning'; confirm := 1;
    title := c->>'failed' || ' message' || CASE WHEN (c->>'failed')::int > 1 THEN 's' ELSE '' END || ' from Wazuh could not be processed';
    detail := 'Last reason: ' || left(COALESCE(c->>'failed_why', 'unknown'), 300) || '. The texts are kept.';
    fix := 'See them on the Wazuh page of the Control Panel. There you can try them again or delete them.';
    RETURN NEXT;
  END IF;
END $$;

-- open new problems, close the ones that are gone, announce both in Slack (not a Slack failure itself, while it lasts)
CREATE OR REPLACE FUNCTION soar2.health_watch(p_sent_again int DEFAULT 0)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
  r record; h soar2.health_log%ROWTYPE;
  v_say boolean := soar2.cfg_bool('health_notify', true);
  v_repeat interval := make_interval(secs => (soar2.cfg_num('health_repeat_hours', 24) * 3600)::double precision);
  v_ids text[] := '{}'; n_new int := 0; n_fixed int := 0;
BEGIN
  PERFORM pg_advisory_xact_lock(hashtext('soar2.health_watch'));
  FOR r IN SELECT * FROM soar2.health_problems() LOOP
    v_ids := v_ids || r.problem;
    INSERT INTO soar2.health_log AS l (problem, severity, title, detail, fix)
    VALUES (r.problem, r.severity, r.title, r.detail, r.fix)
    ON CONFLICT (problem) WHERE fixed_at IS NULL
    DO UPDATE SET severity = EXCLUDED.severity, title = EXCLUDED.title, detail = EXCLUDED.detail, fix = EXCLUDED.fix,
                  seen = l.seen + 1, last_seen = now()
    RETURNING l.* INTO h;
    IF h.seen = 1 THEN n_new := n_new + 1; END IF;
    IF v_say AND r.problem <> 'slack' AND h.seen >= r.confirm
       AND (h.said_at IS NULL OR (r.severity = 'critical' AND h.said_at < now() - v_repeat)) THEN
      PERFORM soar2.enqueue('notify', 'ops', NULL, 'notify:ops:health:' || r.problem, jsonb_build_object('kind', 'health', 'state', 'failing',
        'severity', r.severity, 'title', r.title, 'detail', r.detail, 'fix', r.fix), 2, 0);
      UPDATE soar2.health_log SET said_at = now() WHERE id = h.id;
    END IF;
  END LOOP;
  FOR h IN UPDATE soar2.health_log l SET fixed_at = now() WHERE l.fixed_at IS NULL AND l.problem <> ALL (v_ids) RETURNING l.* LOOP
    n_fixed := n_fixed + 1;
    IF v_say AND (h.said_at IS NOT NULL OR h.problem = 'slack') THEN
      PERFORM soar2.enqueue('notify', 'ops', NULL, 'notify:ops:health:' || h.problem, jsonb_build_object('kind', 'health', 'state', 'fixed', 'title', h.title,
        'minutes', round(extract(epoch FROM now() - h.opened_at) / 60),
        'detail', CASE WHEN h.problem IN ('jira', 'slack') AND p_sent_again > 0 THEN p_sent_again || ' waiting '
                       || CASE h.problem WHEN 'jira' THEN 'ticket update' ELSE 'message' END || CASE WHEN p_sent_again > 1 THEN 's are' ELSE ' is' END || ' sent now.' END), 2, 0);
    END IF;
  END LOOP;
  RETURN jsonb_build_object('open', cardinality(v_ids), 'new', n_new, 'fixed', n_fixed);
END $$;

-- ─── everything the Control Panel needs for its live view, in one quick read ─
-- (indexes keep it quick on large installations: it is read every half minute while the panel is open)
CREATE INDEX IF NOT EXISTS alert_received    ON soar2.alert (received_at);
CREATE INDEX IF NOT EXISTS event_ts          ON soar2.event (ts);
CREATE INDEX IF NOT EXISTS ioc_provider_time ON soar2.ioc (provider, checked_at DESC);
CREATE INDEX IF NOT EXISTS incident_ticket   ON soar2.incident (created_at DESC) WHERE jira_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS incident_thread   ON soar2.incident (created_at DESC) WHERE slack_ts IS NOT NULL;

CREATE OR REPLACE FUNCTION soar2.health()
RETURNS jsonb LANGUAGE sql STABLE AS $$
  WITH j AS (                                       -- unfinished work, and what finished in the last 24 hours
    SELECT stage, status, run_after, lease_until, done_at, updated_at, last_error FROM soar2.job WHERE status IN ('queued', 'running')
    UNION ALL
    SELECT stage, status, run_after, lease_until, done_at, updated_at, last_error FROM soar2.job
     WHERE status IN ('done', 'dead', 'cancelled') AND done_at > now() - interval '24 hours'
  ), q AS (
    SELECT stage, count(*) FILTER (WHERE status = 'queued') AS queued,
           count(*) FILTER (WHERE status = 'queued' AND run_after <= now()) AS due,
           round(extract(epoch FROM now() - min(run_after) FILTER (WHERE status = 'queued' AND run_after <= now()))) AS oldest,
           count(*) FILTER (WHERE status = 'running' AND lease_until > now()) AS running,
           count(*) FILTER (WHERE status = 'queued' AND last_error IS NOT NULL) AS retrying,
           count(*) FILTER (WHERE status = 'dead') AS dead,
           count(*) FILTER (WHERE status = 'done') AS done,
           max(done_at) FILTER (WHERE status = 'done') AS last_done,
           (array_agg(last_error ORDER BY updated_at DESC) FILTER (WHERE last_error IS NOT NULL AND status IN ('queued', 'dead')))[1] AS last_error,
           max(updated_at) FILTER (WHERE last_error IS NOT NULL AND status IN ('queued', 'dead')) AS last_error_at
      FROM j GROUP BY stage
  ), tk AS (
    SELECT i.incident_id, i.jira_key FROM soar2.incident i WHERE i.jira_key IS NOT NULL ORDER BY i.created_at DESC LIMIT 1
  )
  SELECT jsonb_build_object(
    'now', now(),
    'checks', jsonb_build_object('jira', soar2.state_get('check:jira'), 'slack', soar2.state_get('check:slack'), 'wazuh', soar2.state_get('check:wazuh')),
    'open', COALESCE((SELECT jsonb_agg(to_jsonb(l) ORDER BY l.opened_at) FROM soar2.health_log l WHERE l.fixed_at IS NULL), '[]'::jsonb),
    'stages', (SELECT jsonb_object_agg(s.stage, jsonb_build_object('enabled', s.enabled, 'dry_run', s.dry_run, 'max_inflight', s.max_inflight, 'held_by_storm', s.defer_in_storm,
                 'queued', COALESCE(q.queued, 0), 'due', COALESCE(q.due, 0), 'oldest_due_sec', q.oldest, 'running', COALESCE(q.running, 0), 'retrying', COALESCE(q.retrying, 0),
                 'dead', COALESCE(q.dead, 0), 'done', COALESCE(q.done, 0), 'last_done', q.last_done, 'last_error', q.last_error, 'last_error_at', q.last_error_at))
                 FROM soar2.stage s LEFT JOIN q ON q.stage = s.stage),
    'heartbeats', (SELECT COALESCE(jsonb_object_agg(substr(st.key, 11), st.value), '{}'::jsonb) FROM soar2.state st WHERE st.key LIKE 'heartbeat:%'),
    'breakers', (SELECT COALESCE(jsonb_object_agg(b.role, to_jsonb(b) - 'role'), '{}'::jsonb) FROM soar2.breaker b),
    'storm', soar2.state_get('storm'),
    'alerts', jsonb_build_object('last', (SELECT max(a.received_at) FROM soar2.alert a),
                 'last_hour', (SELECT count(*) FROM soar2.alert a WHERE a.received_at > now() - interval '1 hour'),
                 'last_day', (SELECT count(*) FROM soar2.alert a WHERE a.received_at > now() - interval '24 hours')),
    'incidents', (SELECT jsonb_build_object('open', count(*), 'no_ticket', count(*) FILTER (WHERE i.jira_key IS NULL AND i.band IN ('BLOCK', 'REVIEW')),
                 'no_ticket_last', max(i.last_seen) FILTER (WHERE i.jira_key IS NULL AND i.band IN ('BLOCK', 'REVIEW')),
                 'no_ticket_24h', count(*) FILTER (WHERE i.jira_key IS NULL AND i.band IN ('BLOCK', 'REVIEW') AND i.last_seen > now() - interval '24 hours'),
                 'deferred', count(*) FILTER (WHERE i.jira_key IS NULL AND COALESCE((i.flags->>'ticket_deferred')::boolean, false)),
                 'last_ticket_key', (SELECT tk.jira_key FROM tk),
                 'last_ticket_at', (SELECT max(e.ts) FROM soar2.event e, tk WHERE e.incident_id = tk.incident_id AND e.type = 'ticketed'),
                 'last_thread_at', (SELECT x.created_at FROM soar2.incident x WHERE x.slack_ts IS NOT NULL ORDER BY x.created_at DESC LIMIT 1))
                 FROM soar2.incident i WHERE i.status = 'OPEN'),
    'dry_runs', (SELECT COALESCE(jsonb_object_agg(d.type, d.x), '{}'::jsonb) FROM (
                   SELECT e.type, jsonb_build_object('n', count(*), 'last', max(e.ts), 'why', (array_agg(e.data->>'why' ORDER BY e.ts DESC))[1]) AS x
                     FROM soar2.event e WHERE e.ts > now() - interval '24 hours' AND e.type IN ('case_dry_run', 'notify_dry_run') GROUP BY e.type) d),
    'ti', (SELECT COALESCE(jsonb_object_agg(t.provider, t.x), '{}'::jsonb) FROM (
                   SELECT DISTINCT ON (o.provider) o.provider, jsonb_build_object('verdict', o.verdict, 'error', o.data->>'error', 'at', o.checked_at) AS x
                     FROM soar2.ioc o ORDER BY o.provider, o.checked_at DESC) t),
    'ti_parked', (SELECT COALESCE(jsonb_agg(substr(c.key, 9) ORDER BY c.key), '[]'::jsonb) FROM soar2.counter c WHERE c.key LIKE 'ti\_auth:%' AND c.expires_at > now()),
    'ai', (SELECT jsonb_build_object('calls_24h', count(*), 'bad_24h', count(*) FILTER (WHERE a.status <> 'ok'), 'avg_sec', round(avg(a.latency_ms) FILTER (WHERE a.status = 'ok' AND a.task = 'triage') / 1000.0, 1),
                 'last', max(a.ts), 'last_error', (array_agg(a.error ORDER BY a.ts DESC) FILTER (WHERE a.error <> ''))[1]) FROM soar2.ai_call a WHERE a.ts > now() - interval '24 hours'),
    'blocks_failed', (SELECT count(*) FROM soar2.action x WHERE x.state = 'failed' AND x.executed_at > now() - interval '24 hours'),
    'db', jsonb_build_object('size_mb', round(pg_database_size(current_database()) / 1048576.0), 'connections', (SELECT count(*) FROM pg_stat_activity),
                 'max_connections', current_setting('max_connections')::int, 'started', pg_postmaster_start_time()))
$$;

COMMIT;
