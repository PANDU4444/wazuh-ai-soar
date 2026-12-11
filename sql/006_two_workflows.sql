-- SOAR v2 · 006 two-workflow profile (Core + AI).
-- Stages run inside the dispatching workflow instead of separate worker workflows, so dispatch
-- filters by stage list and no longer needs a workflow_id. Idempotent.

BEGIN;

DROP FUNCTION IF EXISTS soar2.dispatch(text);

CREATE OR REPLACE FUNCTION soar2.dispatch(p_claimer text, p_stages text[] DEFAULT NULL)
RETURNS TABLE (stage text, workflow_id text, batch_no int, claimer text, dry_run boolean, jobs jsonb)
LANGUAGE plpgsql AS $$
#variable_conflict use_column
DECLARE
  s         soar2.stage%ROWTYPE;
  v_running int;
  v_slots   int;
  v_i       int;
  v_claimer text;
  v_jobs    jsonb;
  v_storm   boolean := soar2.storm_active();
BEGIN
  -- a sign of life for the Control Panel, at most once a minute per workflow (core-…, ai-…)
  IF COALESCE((soar2.state_get('heartbeat:dispatch:' || split_part(p_claimer, '-', 1))->>'at')::timestamptz, '-infinity') < now() - interval '1 minute' THEN
    PERFORM soar2.state_set('heartbeat:dispatch:' || split_part(p_claimer, '-', 1), jsonb_build_object('at', now()));
  END IF;
  PERFORM soar2.reap_leases();
  PERFORM soar2.ai_deadline();          -- a busy model never holds a decision past v2_ai_max_wait_sec (010)
  FOR s IN SELECT * FROM soar2.stage st
            WHERE st.enabled AND (p_stages IS NULL OR st.stage = ANY (p_stages))
            ORDER BY st.stage LOOP
    IF s.stage IN ('triage', 'investigate')
       AND soar2.breaker_is_open(CASE WHEN s.stage = 'triage' THEN 'triage' ELSE 'deep' END) THEN
      PERFORM soar2.ai_fallback(soar2.cfg_num('v2_ai_max_wait_sec', 300)::int);
      CONTINUE;
    END IF;

    PERFORM pg_advisory_xact_lock(hashtext('soar2.claim:' || s.stage));
    SELECT count(DISTINCT j.claimed_by) INTO v_running
      FROM soar2.job j
     WHERE j.stage = s.stage AND j.status = 'running' AND j.lease_until > now();

    v_slots := s.max_inflight - v_running;
    v_i := 0;
    WHILE v_i < v_slots LOOP
      v_i := v_i + 1;
      v_claimer := p_claimer || ':' || s.stage || ':' || v_i;
      SELECT jsonb_agg(to_jsonb(c) ORDER BY c.priority, c.job_id) INTO v_jobs
        FROM soar2.claim(s.stage, s.batch_size, s.lease_sec, v_claimer,
                         CASE WHEN v_storm AND s.defer_in_storm THEN 1 ELSE 9 END) c;
      EXIT WHEN v_jobs IS NULL;
      stage := s.stage; workflow_id := s.workflow_id; batch_no := v_i;
      claimer := v_claimer; dry_run := s.dry_run; jobs := v_jobs;
      RETURN NEXT;
    END LOOP;
  END LOOP;
END $$;

COMMIT;
