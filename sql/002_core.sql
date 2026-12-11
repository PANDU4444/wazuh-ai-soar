-- SOAR v2 · 002 core functions: config, hot state, job bus, dispatch, breaker, leases, IP classes, retention.
-- Idempotent (CREATE OR REPLACE). Workflows call these through the n8n Postgres node: one round trip each.

BEGIN;

-- ─── Config ─────────────────────────────────────────────────────────────────

CREATE OR REPLACE FUNCTION soar2.cfg(p_name text, p_default text DEFAULT NULL)
RETURNS text LANGUAGE sql STABLE AS $$
  SELECT COALESCE((SELECT NULLIF(btrim(c.value), '') FROM soar2.config c WHERE c.name = p_name), p_default)
$$;

CREATE OR REPLACE FUNCTION soar2.cfg_num(p_name text, p_default numeric)
RETURNS numeric LANGUAGE plpgsql STABLE AS $$
DECLARE v text := soar2.cfg(p_name, NULL);
BEGIN
  IF v IS NULL OR v !~ '^-?[0-9]+(\.[0-9]+)?$' THEN RETURN p_default; END IF;
  RETURN v::numeric;
END $$;

CREATE OR REPLACE FUNCTION soar2.cfg_bool(p_name text, p_default boolean)
RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT CASE lower(COALESCE(soar2.cfg(p_name, NULL), ''))
           WHEN '' THEN p_default
           WHEN '1' THEN true WHEN 'true' THEN true WHEN 'yes' THEN true WHEN 'on' THEN true
           ELSE false END
$$;

-- ─── Named state, storm flag, kick debounce ─────────────────────────────────

CREATE OR REPLACE FUNCTION soar2.state_get(p_key text)
RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT s.value FROM soar2.state s
   WHERE s.key = p_key AND (s.expires_at IS NULL OR s.expires_at > now())
$$;

CREATE OR REPLACE FUNCTION soar2.state_set(p_key text, p_value jsonb, p_ttl_sec int DEFAULT NULL)
RETURNS void LANGUAGE sql AS $$
  INSERT INTO soar2.state AS s (key, value, expires_at, updated_at)
  VALUES (p_key, p_value,
          CASE WHEN p_ttl_sec IS NULL THEN NULL ELSE now() + make_interval(secs => p_ttl_sec) END, now())
  ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value, expires_at = EXCLUDED.expires_at, updated_at = now()
$$;

CREATE OR REPLACE FUNCTION soar2.storm_active()
RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT COALESCE((soar2.state_get('storm')->>'active')::boolean, false)
$$;

-- true at most once per debounce window: lets producers kick the Orchestrator without a kick storm
CREATE OR REPLACE FUNCTION soar2.try_kick(p_debounce_ms int DEFAULT 1500)
RETURNS boolean LANGUAGE sql AS $$
  WITH k AS (
    INSERT INTO soar2.state AS s (key, value, expires_at, updated_at)
    VALUES ('kick', '{}'::jsonb, now() + make_interval(secs => (p_debounce_ms / 1000.0)::double precision), now())
    ON CONFLICT (key) DO UPDATE SET expires_at = EXCLUDED.expires_at, updated_at = now()
      WHERE s.expires_at IS NULL OR s.expires_at <= now()
    RETURNING true AS ok)
  SELECT COALESCE((SELECT ok FROM k), false)
$$;

-- ─── The link to the verdict form has a code for every incident ─────────────
-- n8n's form knows no sign-in and incident numbers can be guessed, so the form takes a verdict only together with this code. It is made with a key that is drawn once. The key
-- is no setting: those are given to every worker and stand in the settings export. Delete this row and run the files again, and every link given out so far stops working.
INSERT INTO soar2.state (key, value) VALUES ('feedback:key', jsonb_build_object('key', replace(gen_random_uuid()::text || gen_random_uuid()::text, '-', '')))
ON CONFLICT (key) DO NOTHING;

CREATE OR REPLACE FUNCTION soar2.feedback_code(p_id uuid)
RETURNS text LANGUAGE sql STABLE AS $$
  SELECT left(encode(sha256(convert_to(x.k || encode(sha256(convert_to(x.k || ':' || p_id, 'UTF8')), 'hex'), 'UTF8')), 'hex'), 20)
    FROM (SELECT soar2.state_get('feedback:key')->>'key' AS k) x
$$;

-- ─── Windowed counters (dedup, flood, storm rate, budgets) ──────────────────
-- p_sliding = true  → every hit extends the window (v1 dedup/flood semantics)
-- p_sliding = false → fixed window from the first hit (budgets)

CREATE OR REPLACE FUNCTION soar2.counter_hit(p_key text, p_ttl_sec int, p_inc int DEFAULT 1, p_sliding boolean DEFAULT false)
RETURNS bigint LANGUAGE sql AS $$
  INSERT INTO soar2.counter AS c (key, n, expires_at)
  VALUES (p_key, p_inc, now() + make_interval(secs => p_ttl_sec))
  ON CONFLICT (key) DO UPDATE
     SET n          = CASE WHEN c.expires_at <= now() THEN EXCLUDED.n ELSE c.n + EXCLUDED.n END,
         expires_at = CASE WHEN c.expires_at <= now() OR p_sliding THEN EXCLUDED.expires_at ELSE c.expires_at END
  RETURNING n
$$;

CREATE OR REPLACE FUNCTION soar2.counter_get(p_key text)
RETURNS bigint LANGUAGE sql STABLE AS $$
  SELECT COALESCE((SELECT c.n FROM soar2.counter c WHERE c.key = p_key AND c.expires_at > now()), 0)
$$;

-- ─── Job bus ────────────────────────────────────────────────────────────────

CREATE OR REPLACE FUNCTION soar2.backoff(p_attempts int)
RETURNS interval LANGUAGE sql IMMUTABLE AS $$
  SELECT make_interval(secs => (ARRAY[15, 60, 300, 900, 3600])[LEAST(GREATEST(p_attempts, 1), 5)])
$$;

-- merge two payload objects; the "reasons" arrays are unioned
CREATE OR REPLACE FUNCTION soar2.jsonb_merge_reasons(a jsonb, b jsonb)
RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
  SELECT (COALESCE(a, '{}'::jsonb) || COALESCE(b, '{}'::jsonb))
      || jsonb_build_object('reasons', COALESCE((
           SELECT jsonb_agg(DISTINCT e) FROM (
             SELECT jsonb_array_elements(CASE WHEN jsonb_typeof(a->'reasons') = 'array' THEN a->'reasons' ELSE '[]'::jsonb END) AS e
             UNION ALL
             SELECT jsonb_array_elements(CASE WHEN jsonb_typeof(b->'reasons') = 'array' THEN b->'reasons' ELSE '[]'::jsonb END)
           ) x), '[]'::jsonb))
$$;

-- enqueue with coalescing: a queued job with the same dedupe_key absorbs the new one
CREATE OR REPLACE FUNCTION soar2.enqueue(
  p_stage text, p_action text, p_incident uuid, p_dedupe text,
  p_payload jsonb DEFAULT '{}'::jsonb, p_priority int DEFAULT 5, p_delay_sec numeric DEFAULT 0)
RETURNS bigint LANGUAGE sql AS $$
  INSERT INTO soar2.job AS j (stage, action, incident_id, dedupe_key, payload, priority, run_after)
  VALUES (p_stage, COALESCE(p_action, 'run'), p_incident, p_dedupe, COALESCE(p_payload, '{}'::jsonb),
          LEAST(GREATEST(p_priority, 0), 9),
          now() + make_interval(secs => GREATEST(p_delay_sec, 0)::double precision))
  ON CONFLICT (dedupe_key) WHERE status = 'queued'
  DO UPDATE SET payload    = soar2.jsonb_merge_reasons(j.payload, EXCLUDED.payload),
                priority   = LEAST(j.priority, EXCLUDED.priority),
                run_after  = LEAST(j.run_after, EXCLUDED.run_after),
                updated_at = now()
  RETURNING j.job_id
$$;

-- claim due jobs for one stage; never two running jobs of the same stage for the same incident
CREATE OR REPLACE FUNCTION soar2.claim(p_stage text, p_max int, p_lease_sec int, p_claimer text, p_max_priority int DEFAULT 9)
RETURNS SETOF soar2.job LANGUAGE sql AS $$
  WITH due AS (
    SELECT j.job_id
      FROM soar2.job j
     WHERE j.stage = p_stage AND j.status = 'queued' AND j.run_after <= now()
       AND j.priority <= p_max_priority
       AND (j.incident_id IS NULL OR NOT EXISTS (
             SELECT 1 FROM soar2.job r
              WHERE r.stage = j.stage AND r.incident_id = j.incident_id
                AND r.status = 'running' AND r.lease_until > now()))
     ORDER BY j.priority, j.run_after, j.job_id
     LIMIT GREATEST(p_max, 0)
     FOR UPDATE OF j SKIP LOCKED)
  UPDATE soar2.job j
     SET status = 'running', attempts = j.attempts + 1,
         lease_until = now() + make_interval(secs => p_lease_sec),
         claimed_by = p_claimer, updated_at = now()
    FROM due
   WHERE j.job_id = due.job_id
  RETURNING j.*
$$;

CREATE OR REPLACE FUNCTION soar2.complete(p_job_ids bigint[], p_claimer text DEFAULT NULL, p_result jsonb DEFAULT NULL)
RETURNS int LANGUAGE sql AS $$
  WITH d AS (
    UPDATE soar2.job j
       SET status = 'done', done_at = now(), updated_at = now(), lease_until = NULL,
           result = COALESCE(p_result, j.result)
     WHERE j.job_id = ANY(p_job_ids) AND j.status = 'running'
       AND (p_claimer IS NULL OR j.claimed_by = p_claimer)
    RETURNING 1)
  SELECT count(*)::int FROM d
$$;

-- retry with backoff, merge into a queued twin, or mark dead after max_attempts
CREATE OR REPLACE FUNCTION soar2.fail(p_job_id bigint, p_error text)
RETURNS text LANGUAGE plpgsql AS $$
DECLARE
  j soar2.job%ROWTYPE;
  v_twin bigint;
BEGIN
  SELECT * INTO j FROM soar2.job WHERE job_id = p_job_id FOR UPDATE;
  IF NOT FOUND OR j.status <> 'running' THEN RETURN 'noop'; END IF;
  PERFORM soar2.check_auto(j.stage, j.incident_id, p_error);      -- why? asks Jira/Slack/Wazuh itself (013)

  IF j.attempts >= j.max_attempts THEN
    UPDATE soar2.job SET status = 'dead', last_error = left(p_error, 2000), lease_until = NULL,
           updated_at = now(), done_at = now()
     WHERE job_id = p_job_id;
    RETURN 'dead';
  END IF;

  IF j.dedupe_key IS NOT NULL THEN
    SELECT t.job_id INTO v_twin FROM soar2.job t
     WHERE t.dedupe_key = j.dedupe_key AND t.status = 'queued' FOR UPDATE;
    IF FOUND THEN
      UPDATE soar2.job SET priority = LEAST(priority, j.priority),
             payload = soar2.jsonb_merge_reasons(j.payload, payload), updated_at = now()
       WHERE job_id = v_twin;
      UPDATE soar2.job SET status = 'cancelled', last_error = left('merged into ' || v_twin || ': ' || p_error, 2000),
             lease_until = NULL, updated_at = now(), done_at = now()
       WHERE job_id = p_job_id;
      RETURN 'merged';
    END IF;
  END IF;

  BEGIN
    UPDATE soar2.job SET status = 'queued', run_after = now() + soar2.backoff(j.attempts),
           last_error = left(p_error, 2000), claimed_by = NULL, lease_until = NULL, updated_at = now()
     WHERE job_id = p_job_id;
  EXCEPTION WHEN unique_violation THEN          -- a twin was queued concurrently
    UPDATE soar2.job SET status = 'cancelled', last_error = left('merged (race): ' || p_error, 2000),
           lease_until = NULL, updated_at = now(), done_at = now()
     WHERE job_id = p_job_id;
    RETURN 'merged';
  END;
  RETURN 'retry';
END $$;

-- requeue jobs whose worker died or timed out
CREATE OR REPLACE FUNCTION soar2.reap_leases()
RETURNS int LANGUAGE plpgsql AS $$
DECLARE r record; n int := 0;
BEGIN
  FOR r IN SELECT job_id FROM soar2.job
            WHERE status = 'running' AND lease_until < now()
            FOR UPDATE SKIP LOCKED LOOP
    PERFORM soar2.fail(r.job_id, 'lease expired (worker crashed or timed out)');
    n := n + 1;
  END LOOP;
  RETURN n;
END $$;

-- ─── Circuit breaker per model role ─────────────────────────────────────────

CREATE OR REPLACE FUNCTION soar2.breaker_is_open(p_role text)
RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT COALESCE((SELECT b.state = 'open' AND b.open_until > now() FROM soar2.breaker b WHERE b.role = p_role), false)
$$;

-- may a call go out now? Lets exactly one probe through after the cooldown (half-open).
CREATE OR REPLACE FUNCTION soar2.breaker_allow(p_role text)
RETURNS boolean LANGUAGE plpgsql AS $$
DECLARE b soar2.breaker%ROWTYPE;
BEGIN
  INSERT INTO soar2.breaker (role) VALUES (p_role) ON CONFLICT (role) DO NOTHING;
  SELECT * INTO b FROM soar2.breaker WHERE role = p_role FOR UPDATE;
  IF b.state = 'closed' THEN RETURN true; END IF;
  IF b.state = 'open' AND b.open_until > now() THEN RETURN false; END IF;
  IF b.state = 'half_open' AND b.updated_at > now() - interval '5 minutes' THEN RETURN false; END IF;
  UPDATE soar2.breaker SET state = 'half_open', updated_at = now() WHERE role = p_role;
  RETURN true;
END $$;

CREATE OR REPLACE FUNCTION soar2.breaker_record(p_role text, p_ok boolean, p_error text DEFAULT NULL)
RETURNS text LANGUAGE plpgsql AS $$
DECLARE
  b soar2.breaker%ROWTYPE;
  v_threshold int := soar2.cfg_num('ai_breaker_failures', 3)::int;
  v_cooldown  int := soar2.cfg_num('ai_breaker_cooldown_sec', 120)::int;
BEGIN
  INSERT INTO soar2.breaker (role) VALUES (p_role) ON CONFLICT (role) DO NOTHING;
  SELECT * INTO b FROM soar2.breaker WHERE role = p_role FOR UPDATE;
  IF p_ok THEN
    UPDATE soar2.breaker SET state = 'closed', failures = 0, open_until = NULL, updated_at = now()
     WHERE role = p_role;
    RETURN 'closed';
  END IF;
  IF b.state = 'half_open' OR b.failures + 1 >= v_threshold THEN
    UPDATE soar2.breaker SET state = 'open', failures = b.failures + 1,
           open_until = now() + make_interval(secs => v_cooldown),
           last_error = left(p_error, 500), updated_at = now()
     WHERE role = p_role;
    RETURN 'open';
  END IF;
  UPDATE soar2.breaker SET failures = b.failures + 1, last_error = left(p_error, 500), updated_at = now()
   WHERE role = p_role;
  RETURN b.state;
END $$;

-- ─── Leases: GPU semaphore slots and single-flight locks ────────────────────

CREATE OR REPLACE FUNCTION soar2.lease_acquire(p_prefix text, p_slots int, p_holder text, p_ttl_sec int)
RETURNS text LANGUAGE plpgsql AS $$
DECLARE i int; v_name text;
BEGIN
  FOR i IN 1..GREATEST(p_slots, 1) LOOP
    v_name := p_prefix || ':' || i;
    INSERT INTO soar2.lease (name) VALUES (v_name) ON CONFLICT (name) DO NOTHING;
    UPDATE soar2.lease
       SET holder = p_holder, lease_until = now() + make_interval(secs => p_ttl_sec)
     WHERE name = v_name AND (holder IS NULL OR lease_until < now() OR holder = p_holder);
    IF FOUND THEN RETURN v_name; END IF;
  END LOOP;
  RETURN NULL;                                   -- all slots busy
END $$;

CREATE OR REPLACE FUNCTION soar2.lease_release(p_name text, p_holder text)
RETURNS boolean LANGUAGE sql AS $$
  WITH r AS (
    UPDATE soar2.lease SET holder = NULL, lease_until = '-infinity'
     WHERE name = p_name AND holder = p_holder
    RETURNING 1)
  SELECT EXISTS (SELECT 1 FROM r)
$$;

-- ─── AI helpers ─────────────────────────────────────────────────────────────

CREATE OR REPLACE FUNCTION soar2.ai_agrees(p_ai_verdict text, p_label text)
RETURNS boolean LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE
           WHEN p_ai_verdict IS NULL OR p_label IS NULL THEN NULL
           WHEN p_label IN ('true_positive','reopen','escalate') THEN p_ai_verdict = 'true_positive'
           WHEN p_label IN ('false_positive','benign') THEN p_ai_verdict IN ('false_positive','benign_true_positive')
           ELSE NULL END
$$;

-- model down: triage jobs older than p_max_wait_sec go to deterministic routing instead of waiting forever
CREATE OR REPLACE FUNCTION soar2.ai_fallback(p_max_wait_sec int)
RETURNS int LANGUAGE plpgsql AS $$
DECLARE r record; n int := 0;
BEGIN
  FOR r IN SELECT j.job_id, j.incident_id, j.priority, j.payload
             FROM soar2.job j
            WHERE j.stage = 'triage' AND j.status = 'queued'
              AND j.created_at < now() - make_interval(secs => p_max_wait_sec)
            FOR UPDATE SKIP LOCKED LOOP
    UPDATE soar2.job SET status = 'cancelled', done_at = now(), updated_at = now(),
           last_error = 'AI unavailable: routed deterministically'
     WHERE job_id = r.job_id;
    PERFORM soar2.enqueue('decide', 'run', r.incident_id, 'decide:' || r.incident_id,
            soar2.jsonb_merge_reasons(r.payload,
              jsonb_build_object('reasons', jsonb_build_array('ai_unavailable'), 'ai_status', 'unavailable')),
            r.priority, 0);
    n := n + 1;
  END LOOP;
  RETURN n;
END $$;

-- soar2.dispatch(claimer, stages[]) lives in 006_two_workflows.sql (the single-workflow-per-stage version was retired).

-- resolve an analyst's reference: full UUID, unique UUID prefix, "INC-1042" or "1042" (fixes v1 bug B2)
CREATE OR REPLACE FUNCTION soar2.resolve_incident(p_ref text)
RETURNS uuid LANGUAGE plpgsql STABLE AS $$
DECLARE v text := lower(btrim(COALESCE(p_ref, ''))); r uuid;
BEGIN
  IF v = '' THEN RETURN NULL; END IF;
  IF v ~ '^(inc-)?[0-9]{1,18}$' THEN
    SELECT i.incident_id INTO r FROM soar2.incident i WHERE i.ref = regexp_replace(v, '^inc-', '')::bigint;
    -- no such INC number: an all-digit value of 6+ characters may be a UUID prefix (about 2% of them are)
    IF r IS NOT NULL OR v LIKE 'inc-%' OR length(v) < 6 THEN RETURN r; END IF;
  END IF;
  IF v ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$' THEN
    SELECT i.incident_id INTO r FROM soar2.incident i WHERE i.incident_id = v::uuid;
    RETURN r;
  END IF;
  IF v ~ '^[0-9a-f-]{6,35}$' THEN
    SELECT CASE WHEN count(*) = 1 THEN min(i.incident_id::text)::uuid END INTO r
      FROM soar2.incident i WHERE i.incident_id::text LIKE v || '%';
    RETURN r;
  END IF;
  RETURN NULL;
END $$;

-- ─── IP classes ─────────────────────────────────────────────────────────────

-- What an address is: public, special (private, documentation, …), one of your own networks, never to be blocked. Decided from the IANA
-- registries in soar2.ip_registry (the most specific block wins) and your own lists, not from ranges written down here.
CREATE OR REPLACE FUNCTION soar2.ip_class(p_ip inet)
RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN p_ip IS NULL THEN jsonb_build_object('valid', false) ELSE (
    WITH reg AS (
      SELECT r.name, r.globally_reachable
        FROM soar2.ip_registry r
       WHERE p_ip <<= r.cidr
       ORDER BY masklen(r.cidr) DESC, r.globally_reachable ASC
       LIMIT 1
    ), c AS (
      SELECT EXISTS (SELECT 1 FROM soar2.ip_registry) AS known,
             (SELECT name FROM reg) AS block,
             COALESCE((SELECT NOT globally_reachable FROM reg), false)
               AND NOT (COALESCE(soar2.cfg_bool('lab_testnets_public', NULL), false)
                        AND COALESCE((SELECT name ~* soar2.cfg('lab_public_block_pattern') FROM reg), false)) AS special,
             EXISTS (SELECT 1 FROM soar2.internal_network n WHERE p_ip <<= n.cidr) AS is_internal,
             EXISTS (SELECT 1 FROM soar2.ip_allowlist a WHERE p_ip <<= a.ip) AS is_allowlisted)
    SELECT jsonb_build_object(
             'valid', true, 'registry', CASE WHEN known THEN 'loaded' ELSE 'missing' END, 'block', block,
             'private', special, 'reserved', special,
             'internal', is_internal, 'allowlisted', is_allowlisted,
             'public',    known AND NOT special AND NOT is_internal,
             'blockable', known AND NOT special AND NOT is_internal AND NOT is_allowlisted)
      FROM c) END
$$;

-- ─── Config snapshot: one call replaces v1's five loader nodes ──────────────

CREATE OR REPLACE FUNCTION soar2.config_snapshot()
RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object(
    'cfg',          COALESCE((SELECT jsonb_object_agg(c.name, c.value) FROM soar2.config c), '{}'::jsonb),
    'assets',       COALESCE((SELECT jsonb_agg(jsonb_build_object('prefix', a.prefix, 'weight', a.weight)
                                               ORDER BY length(a.prefix) DESC)
                                FROM soar2.asset_criticality a), '[]'::jsonb),
    'ai_models',    COALESCE((SELECT jsonb_object_agg(m.role, to_jsonb(m) - 'role') FROM soar2.ai_model m WHERE m.enabled), '{}'::jsonb),
    'stages',       COALESCE((SELECT jsonb_object_agg(s.stage, to_jsonb(s) - 'stage') FROM soar2.stage s), '{}'::jsonb),
    'storm',        soar2.storm_active(),
    'generated_at', now())
$$;

-- ─── Retention (called by Housekeeping) ─────────────────────────────────────

CREATE OR REPLACE FUNCTION soar2.retention()
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
  v_counters int; v_state int; v_ioc int; v_jobs int; v_dead int;
  v_alerts int; v_incidents int; v_calls int;
BEGIN
  DELETE FROM soar2.counter WHERE expires_at < now();                                          GET DIAGNOSTICS v_counters = ROW_COUNT;
  DELETE FROM soar2.state   WHERE expires_at IS NOT NULL AND expires_at < now() - interval '1 day'; GET DIAGNOSTICS v_state = ROW_COUNT;
  DELETE FROM soar2.ioc     WHERE expires_at < now() - interval '7 days';                      GET DIAGNOSTICS v_ioc = ROW_COUNT;
  DELETE FROM soar2.job     WHERE status IN ('done','cancelled') AND done_at < now() - interval '7 days'; GET DIAGNOSTICS v_jobs = ROW_COUNT;
  DELETE FROM soar2.job     WHERE status = 'dead' AND done_at < now() - interval '30 days';    GET DIAGNOSTICS v_dead = ROW_COUNT;
  DELETE FROM soar2.alert   WHERE ts < now() - make_interval(days => soar2.cfg_num('retention_alert_days', 90)::int);
  GET DIAGNOSTICS v_alerts = ROW_COUNT;
  DELETE FROM soar2.incident WHERE status <> 'OPEN'
     AND closed_at < now() - make_interval(days => soar2.cfg_num('retention_closed_days', 180)::int);
  GET DIAGNOSTICS v_incidents = ROW_COUNT;
  DELETE FROM soar2.ai_call WHERE ts < now() - interval '90 days';                             GET DIAGNOSTICS v_calls = ROW_COUNT;
  DELETE FROM soar2.health_log WHERE fixed_at < now() - interval '180 days';
  PERFORM soar2.buffer_tidy();                                                                 -- alerts as they were sent (016)
  DELETE FROM soar2.report WHERE status NOT IN ('queued', 'running') AND created_at < now() - make_interval(days => soar2.cfg_num('report_keep_days', 365)::int);
  RETURN jsonb_build_object('counters', v_counters, 'state', v_state, 'ioc', v_ioc, 'jobs', v_jobs,
                            'dead_jobs', v_dead, 'alerts', v_alerts, 'incidents', v_incidents, 'ai_calls', v_calls);
END $$;

-- ─── Views ──────────────────────────────────────────────────────────────────

CREATE OR REPLACE VIEW soar2.queue_status AS
SELECT s.stage, s.enabled, s.dry_run, s.max_inflight,
       count(j.job_id) FILTER (WHERE j.status = 'queued')                          AS queued,
       count(j.job_id) FILTER (WHERE j.status = 'queued' AND j.run_after <= now()) AS due,
       count(DISTINCT j.claimed_by) FILTER (WHERE j.status = 'running')            AS running_batches,
       count(j.job_id) FILTER (WHERE j.status = 'dead')                            AS dead,
       max(now() - j.created_at) FILTER (WHERE j.status = 'queued')                AS oldest_queued
  FROM soar2.stage s
  LEFT JOIN soar2.job j ON j.stage = s.stage
 GROUP BY s.stage, s.enabled, s.dry_run, s.max_inflight;

-- analyst labels and AI agreement per rule: drives FP dampening and earned quieting
CREATE OR REPLACE VIEW soar2.rule_stats AS
WITH latest AS (
  SELECT DISTINCT ON (f.incident_id) f.incident_id, f.verdict
    FROM soar2.feedback f
   ORDER BY f.incident_id, f.created_at DESC
)
SELECT COALESCE(i.flags->>'rule_key', i.category)                                  AS rule_key,
       count(*)                                                                    AS labeled,
       count(*) FILTER (WHERE l.verdict IN ('true_positive','reopen','escalate'))  AS tp,
       count(*) FILTER (WHERE l.verdict = 'false_positive')                        AS fp,
       count(*) FILTER (WHERE l.verdict = 'benign')                                AS benign,
       count(v.id)                                                                 AS ai_judged,
       count(v.id) FILTER (WHERE soar2.ai_agrees(v.output->>'verdict', l.verdict)) AS ai_agreed
  FROM latest l
  JOIN soar2.incident i ON i.incident_id = l.incident_id
  LEFT JOIN LATERAL (
        SELECT av.id, av.output
          FROM soar2.ai_verdict av
         WHERE av.incident_id = i.incident_id AND av.task = 'triage' AND av.status = 'ok'
         ORDER BY av.created_at DESC
         LIMIT 1) v ON true
 GROUP BY 1;

COMMIT;
