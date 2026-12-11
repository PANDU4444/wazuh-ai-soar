-- SOAR v2 · 014 tickets: which incident has its Jira ticket, which one failed and why, and getting them back in step with Jira.
--   * soar2.ticket_board: one row per incident with the state of its ticket
--       failed    creating or updating it was given up              retrying  it failed and is tried again later
--       waiting   it is being created right now                     missing   an open incident that should have one and has none
--       held      held back by the hourly ticket limit              gone      it was deleted in Jira
--       ok        it is there                                       none      no ticket, on purpose (low risk, or closed before)
--   * soar2.ticket_compare: asks Jira which of the pipeline's tickets exist (they carry the labels soar-v2 and soar-iid-<incident>).
--     A ticket whose key was lost is found again instead of being created twice, a deleted one is noticed, and so is one that is
--     still open although its incident is closed.
--   * soar2.ticket_sync: does what you tick on the Tickets page of the Control Panel: try failed ones again, create missing ones,
--     create deleted ones again, close leftovers, send the latest details.
-- Idempotent.

BEGIN;

CREATE INDEX IF NOT EXISTS job_case_incident ON soar2.job (incident_id, job_id DESC) WHERE stage = 'case';

CREATE OR REPLACE VIEW soar2.ticket_board AS
SELECT i.incident_id, i.ref, i.status, i.band, i.severity, i.category, i.risk_final, i.alert_count, i.first_seen, i.last_seen, i.closed_at, i.jira_key,
       i.entities->'agents'->>0 AS host, i.entities->'ips'->>0 AS src_ip, i.flags->>'ticket_status' AS jira_status,
       COALESCE((i.flags->>'ticket_open')::boolean, false) AND i.status <> 'OPEN' AS left_open,
       COALESCE(a.last_error, d.last_error) AS error, COALESCE(a.updated_at, d.done_at) AS error_at,
       COALESCE(a.attempts, d.attempts) AS attempts, COALESCE(a.max_attempts, d.max_attempts) AS max_attempts,
       CASE WHEN a.status = 'queued' THEN a.run_after END AS next_try,
       CASE
         WHEN a.job_id IS NOT NULL AND a.last_error IS NOT NULL THEN 'retrying'
         WHEN a.job_id IS NOT NULL AND i.jira_key IS NULL THEN 'waiting'
         WHEN d.job_id IS NOT NULL THEN 'failed'
         WHEN i.flags ? 'ticket_gone' THEN 'gone'
         WHEN i.jira_key IS NOT NULL THEN 'ok'
         WHEN i.status = 'OPEN' AND (i.band IN ('BLOCK', 'REVIEW') OR (i.band = 'INFO' AND soar2.cfg_bool('ticket_info_band', false)))
           THEN CASE WHEN COALESCE((i.flags->>'ticket_deferred')::boolean, false) THEN 'held' ELSE 'missing' END
         ELSE 'none'
       END AS ticket
  FROM soar2.incident i
  -- the job that is working on it, or waits to
  LEFT JOIN LATERAL (SELECT j.job_id, j.status, j.last_error, j.attempts, j.max_attempts, j.run_after, j.updated_at FROM soar2.job j
                      WHERE j.stage = 'case' AND j.incident_id = i.incident_id AND j.status IN ('queued', 'running')
                      ORDER BY (j.last_error IS NOT NULL) DESC, j.job_id DESC LIMIT 1) a ON true
  -- the last one that was given up, unless a later one succeeded
  LEFT JOIN LATERAL (SELECT j.job_id, j.last_error, j.attempts, j.max_attempts, j.done_at FROM soar2.job j
                      WHERE j.stage = 'case' AND j.incident_id = i.incident_id AND j.status = 'dead'
                        AND NOT EXISTS (SELECT 1 FROM soar2.job n WHERE n.stage = 'case' AND n.incident_id = i.incident_id AND n.status = 'done' AND n.done_at > j.done_at)
                      ORDER BY j.job_id DESC LIMIT 1) d ON a.job_id IS NULL;

-- how many per state (open incidents, and closed ones of the last 30 days)
CREATE OR REPLACE FUNCTION soar2.ticket_counts()
RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT COALESCE(jsonb_object_agg(x.ticket, x.n) FILTER (WHERE x.ticket IS NOT NULL), '{}'::jsonb)
      || jsonb_build_object('left_open', COALESCE(sum(x.left_open), 0), 'missing_24h', COALESCE(sum(x.recent) FILTER (WHERE x.ticket IN ('missing', 'held')), 0),
                            'gone_open', COALESCE(sum(x.still_open) FILTER (WHERE x.ticket = 'gone'), 0))
    FROM (SELECT b.ticket, count(*) AS n, count(*) FILTER (WHERE b.left_open) AS left_open, count(*) FILTER (WHERE b.last_seen > now() - interval '24 hours') AS recent,
                 count(*) FILTER (WHERE b.status = 'OPEN') AS still_open
            FROM soar2.ticket_board b WHERE b.status = 'OPEN' OR b.last_seen > now() - interval '30 days' GROUP BY b.ticket) x
$$;

-- one page of the list: p = {filter: all|problems|failed|missing|ok|gone, q: text, limit, offset}
CREATE OR REPLACE FUNCTION soar2.tickets(p jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb LANGUAGE sql STABLE AS $$
  WITH f AS (
    SELECT b.* FROM soar2.ticket_board b
     WHERE (b.status = 'OPEN' OR b.last_seen > now() - interval '30 days') AND b.ticket <> 'none'
       AND CASE COALESCE(p->>'filter', 'all')
             WHEN 'problems' THEN b.ticket IN ('failed', 'retrying', 'gone') OR b.left_open
             WHEN 'failed'   THEN b.ticket IN ('failed', 'retrying')
             WHEN 'missing'  THEN b.ticket IN ('missing', 'held', 'waiting')
             WHEN 'ok'       THEN b.ticket = 'ok'
             WHEN 'gone'     THEN b.ticket = 'gone'
             ELSE true END
       AND (btrim(COALESCE(p->>'q', '')) = '' OR ('INC-' || b.ref || ' ' || COALESCE(b.jira_key, '') || ' ' || COALESCE(b.host, '') || ' ' || COALESCE(b.src_ip, '') || ' '
            || COALESCE(b.category, '') || ' ' || COALESCE(b.band, '') || ' ' || COALESCE(b.error, '')) ILIKE '%' || replace(replace(btrim(p->>'q'), '%', '\%'), '_', '\_') || '%')
  )
  SELECT jsonb_build_object('counts', soar2.ticket_counts(), 'total', (SELECT count(*) FROM f), 'compared', soar2.state_get('check:jira:tickets'),
    'rows', COALESCE((SELECT jsonb_agg(to_jsonb(r) ORDER BY r.ord) FROM (
       SELECT f.*, row_number() OVER (ORDER BY (f.ticket IN ('failed', 'retrying', 'gone')) DESC, (f.status = 'OPEN') DESC, f.last_seen DESC, f.ref DESC) AS ord FROM f
        ORDER BY ord LIMIT LEAST(GREATEST(COALESCE(soar2.safe_num(p->>'limit')::int, 50), 1), 500) OFFSET GREATEST(COALESCE(soar2.safe_num(p->>'offset')::int, 0), 0)) r), '[]'::jsonb))
$$;

-- ─── getting back in step ───────────────────────────────────────────────────
-- p = {failed, missing, gone, close, refresh: true|false, hours: only missing ones active recently, ids: [incident, …] only these, max}
-- You asked for it, so the hourly ticket limit does not hold these back (payload "asked", sync.lib.js casePlan).
CREATE OR REPLACE FUNCTION soar2.ticket_sync(p jsonb)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
  r record;
  v_ids uuid[] := CASE WHEN jsonb_typeof(p->'ids') = 'array' THEN ARRAY(SELECT soar2.safe_uuid(x) FROM jsonb_array_elements_text(p->'ids') x) END;
  v_hours numeric := soar2.safe_num(p->>'hours');
  v_failed  boolean := COALESCE((p->>'failed')::boolean, false);
  v_missing boolean := COALESCE((p->>'missing')::boolean, false);
  v_gone    boolean := COALESCE((p->>'gone')::boolean, false);
  v_close   boolean := COALESCE((p->>'close')::boolean, false);
  v_refresh boolean := COALESCE((p->>'refresh')::boolean, false);
  n jsonb := '{"failed":0,"missing":0,"gone":0,"close":0,"refresh":0}'::jsonb;
  v_what text; v_job bigint; v_jobs jsonb := '[]'::jsonb;
BEGIN
  FOR r IN SELECT b.* FROM soar2.ticket_board b
            WHERE (v_ids IS NULL OR b.incident_id = ANY (v_ids))
              AND ((v_failed AND b.ticket IN ('failed', 'retrying'))
                OR (v_missing AND b.ticket IN ('missing', 'held') AND (v_hours IS NULL OR b.last_seen > now() - make_interval(secs => (v_hours * 3600)::double precision)))
                OR (v_gone AND b.ticket = 'gone' AND b.status = 'OPEN')
                OR (v_close AND b.ticket = 'ok' AND b.left_open)
                OR (v_refresh AND b.ticket = 'ok'))
            ORDER BY (b.band = 'BLOCK') DESC, b.last_seen DESC
            LIMIT LEAST(GREATEST(COALESCE(soar2.safe_num(p->>'max')::int, 1000), 1), 5000) LOOP
    v_what := CASE WHEN r.ticket IN ('failed', 'retrying') THEN 'failed' WHEN r.ticket IN ('missing', 'held') THEN 'missing' WHEN r.ticket = 'gone' THEN 'gone'
                   WHEN r.left_open AND v_close THEN 'close' ELSE 'refresh' END;
    IF v_what = 'gone' THEN                                         -- forget the deleted one: the next sync creates a new ticket
      UPDATE soar2.incident SET jira_key = NULL, updated_at = now(),
             flags = flags - 'ticket_gone' - 'ticket_status' - 'ticket_open' - 'case_synced_band' - 'case_synced_risk' - 'case_synced_priority' - 'case_closed'
       WHERE incident_id = r.incident_id;
      INSERT INTO soar2.event (incident_id, actor, type, data) VALUES (r.incident_id, 'analyst', 'ticket_recreated', jsonb_build_object('old_key', r.jira_key));
    ELSIF v_what IN ('close', 'refresh') THEN                       -- forget what was sent, so everything is sent again
      UPDATE soar2.incident SET updated_at = now(), flags = flags - 'case_synced_band' - 'case_synced_risk' - 'case_synced_priority' - 'case_closed' WHERE incident_id = r.incident_id;
    END IF;

    -- one that waits for its next try starts now with fresh tries; one that was given up is replaced
    UPDATE soar2.job SET run_after = now(), attempts = 0, last_error = NULL, priority = LEAST(priority, 2), payload = payload || '{"asked":true}'::jsonb, updated_at = now()
     WHERE stage = 'case' AND incident_id = r.incident_id AND status = 'queued' RETURNING job_id INTO v_job;
    IF v_job IS NULL THEN
      v_job := soar2.enqueue('case', 'sync', r.incident_id, 'case:' || r.incident_id, '{"reasons":["asked"],"asked":true}'::jsonb, 2, 0);
    END IF;
    UPDATE soar2.job SET status = 'cancelled', last_error = left('tried again as job ' || v_job || ': ' || COALESCE(last_error, ''), 2000), updated_at = now()
     WHERE stage = 'case' AND incident_id = r.incident_id AND status = 'dead';
    n := jsonb_set(n, ARRAY[v_what], to_jsonb((n->>v_what)::int + 1));
    v_jobs := v_jobs || to_jsonb(v_job);
    v_job := NULL;
  END LOOP;
  RETURN n || jsonb_build_object('total', jsonb_array_length(v_jobs), 'jobs', v_jobs);
END $$;

-- how the tickets of a re-sync are doing: {done, left, failed: [{ref, error}]}
CREATE OR REPLACE FUNCTION soar2.ticket_sync_progress(p_jobs bigint[])
RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object('total', count(*), 'done', count(*) FILTER (WHERE j.status = 'done'),
    'left', count(*) FILTER (WHERE j.status IN ('queued', 'running') AND j.last_error IS NULL),
    'failed', COALESCE(jsonb_agg(jsonb_build_object('ref', 'INC-' || i.ref, 'error', left(j.last_error, 400), 'again', j.status = 'queued') ORDER BY i.ref)
                       FILTER (WHERE j.last_error IS NOT NULL AND j.status IN ('queued', 'running', 'dead')), '[]'::jsonb),
    'keys', COALESCE(jsonb_agg(i.jira_key ORDER BY i.ref) FILTER (WHERE j.status = 'done' AND i.jira_key IS NOT NULL), '[]'::jsonb))
    FROM soar2.job j LEFT JOIN soar2.incident i ON i.incident_id = j.incident_id WHERE j.job_id = ANY (p_jobs)
$$;

-- ─── comparing with Jira (section ⑧ of the workflow, service "tickets") ──────
CREATE OR REPLACE FUNCTION soar2.ticket_compare_request()
RETURNS bigint LANGUAGE plpgsql AS $$
DECLARE v_id bigint;
BEGIN
  -- the newest 500 keys: one that is not among the labelled tickets is looked up by itself
  v_id := soar2.enqueue('check', 'run', NULL, 'check:tickets', jsonb_build_object('service', 'tickets', 'keys', COALESCE((
            SELECT jsonb_agg(x.jira_key) FROM (SELECT i.jira_key FROM soar2.incident i WHERE i.jira_key IS NOT NULL ORDER BY i.created_at DESC LIMIT 500) x), '[]'::jsonb)), 0, 0);
  UPDATE soar2.job SET max_attempts = 2 WHERE job_id = v_id;
  RETURN v_id;
END $$;

-- p = {job_id, claimer, error, found: [{key, iid, status, done, created}] newest first, gone: [key], moved: [{from, to}]}
CREATE OR REPLACE FUNCTION soar2.ticket_compare(p jsonb)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE r record; n_found int := 0; n_back int := 0; n_gone int := 0; n_open int := 0; v_dup jsonb; v_res jsonb; v_other int;
BEGIN
  IF COALESCE(p->>'error', '') = '' THEN
    CREATE TEMP TABLE IF NOT EXISTS t_found (key text, iid uuid, status text, done boolean, created timestamptz, n int) ON COMMIT DROP;
    TRUNCATE t_found;
    INSERT INTO t_found SELECT x->>'key', soar2.safe_uuid(x->>'iid'), x->>'status', COALESCE((x->>'done')::boolean, false), (x->>'created')::timestamptz, o::int
      FROM jsonb_array_elements(COALESCE(p->'found', '[]'::jsonb)) WITH ORDINALITY AS e(x, o);
    SELECT count(*) INTO n_found FROM t_found;
    -- moved to another space: the same ticket with a new key
    UPDATE soar2.incident i SET jira_key = m->>'to', updated_at = now() FROM jsonb_array_elements(COALESCE(p->'moved', '[]'::jsonb)) m WHERE i.jira_key = m->>'from';

    -- a ticket that exists although the incident lost its key (an answer that never arrived): found again, not created twice
    FOR r IN SELECT DISTINCT ON (f.iid) f.iid, f.key FROM t_found f JOIN soar2.incident i ON i.incident_id = f.iid
              WHERE i.jira_key IS NULL ORDER BY f.iid, f.done, f.n LOOP
      UPDATE soar2.incident SET jira_key = r.key, updated_at = now(),
             flags = flags - 'ticket_deferred' - 'case_synced_band' - 'case_synced_risk' - 'case_synced_priority' WHERE incident_id = r.iid;
      UPDATE soar2.job SET status = 'cancelled', last_error = left('the ticket exists: ' || r.key || '. ' || COALESCE(last_error, ''), 2000), updated_at = now(), done_at = COALESCE(done_at, now())
       WHERE stage = 'case' AND incident_id = r.iid AND status = 'dead';
      INSERT INTO soar2.event (incident_id, actor, type, data) VALUES (r.iid, 'case', 'ticket_found', jsonb_build_object('key', r.key));
      n_back := n_back + 1;
    END LOOP;

    -- what Jira says about the tickets we know
    UPDATE soar2.incident i SET flags = (i.flags - 'ticket_gone' - 'ticket_open') || jsonb_build_object('ticket_status', f.status)
             || CASE WHEN i.status <> 'OPEN' AND NOT f.done THEN '{"ticket_open":true}'::jsonb ELSE '{}'::jsonb END
      FROM t_found f WHERE i.jira_key = f.key
       AND (i.flags->>'ticket_status' IS DISTINCT FROM f.status OR i.flags ? 'ticket_gone' OR COALESCE((i.flags->>'ticket_open')::boolean, false) <> (i.status <> 'OPEN' AND NOT f.done));
    UPDATE soar2.incident i SET flags = i.flags || jsonb_build_object('ticket_gone', now()) - 'ticket_open'
     WHERE i.jira_key IN (SELECT jsonb_array_elements_text(COALESCE(p->'gone', '[]'::jsonb))) AND NOT i.flags ? 'ticket_gone';

    SELECT count(*) FILTER (WHERE i.flags ? 'ticket_gone'), count(*) FILTER (WHERE i.status <> 'OPEN' AND COALESCE((i.flags->>'ticket_open')::boolean, false)) INTO n_gone, n_open
      FROM soar2.incident i WHERE i.jira_key IS NOT NULL;
    SELECT COALESCE(jsonb_agg(jsonb_build_object('ref', 'INC-' || d.ref, 'keys', d.keys)), '[]'::jsonb) INTO v_dup
      FROM (SELECT i.ref, jsonb_agg(f.key ORDER BY f.n DESC) AS keys FROM t_found f JOIN soar2.incident i ON i.incident_id = f.iid GROUP BY i.ref HAVING count(*) > 1 ORDER BY i.ref DESC LIMIT 50) d;
    SELECT count(*) INTO v_other FROM t_found f WHERE NOT EXISTS (SELECT 1 FROM soar2.incident i WHERE i.incident_id = f.iid OR i.jira_key = f.key);
  END IF;
  v_res := jsonb_build_object('at', now(), 'error', COALESCE(p->>'error', ''), 'in_jira', n_found, 'found_again', n_back, 'gone', n_gone, 'left_open', n_open,
                              'duplicates', COALESCE(v_dup, '[]'::jsonb), 'without_incident', COALESCE(v_other, 0));
  PERFORM soar2.state_set('check:jira:tickets', v_res);
  PERFORM soar2.complete(ARRAY[soar2.safe_num(p->>'job_id')::bigint], NULLIF(p->>'claimer', ''), v_res);
  RETURN v_res || jsonb_build_object('kick', EXISTS (SELECT 1 FROM soar2.job WHERE status = 'queued' AND run_after <= now() AND stage <> 'triage'));
END $$;

COMMIT;
