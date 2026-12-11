-- SOAR v2 · 010 AI deadline: a busy model never holds up a decision or a page.
-- Found by a 4,150-alert load test: with AI on every incident, the local model (~60 triages/hour) fell hours behind,
-- and incidents waiting for their first AI verdict were never decided, so they could not page or ticket.
--   * foreground triage (the incident waits for the AI before its first decision) gets v2_ai_max_wait_sec: after that
--     it is decided without the AI now, and the triage continues in the background; decide re-runs with the verdict
--   * background triage older than ai_background_max_age_min is dropped: a verdict that late helps nobody
-- Runs on every dispatch (both workflows), so the deadline holds within one sweep. Idempotent.

BEGIN;

INSERT INTO soar2.config (name, value, note) VALUES
  ('ai_background_max_age_min', '120', 'background AI triage older than this is dropped (AI backlog protection)'),
  ('ai_background_priority', '7', 'queue priority of background triage (higher = later; foreground work goes first)')
ON CONFLICT (name) DO NOTHING;

CREATE OR REPLACE FUNCTION soar2.ai_deadline()
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
  r record;
  n_decided int := 0;
  n_stale int := 0;
  v_wait numeric := soar2.cfg_num('v2_ai_max_wait_sec', NULL);
  v_age numeric := soar2.cfg_num('ai_background_max_age_min', NULL);
  v_bg int := soar2.cfg_num('ai_background_priority', NULL)::int;
BEGIN
  IF v_wait IS NOT NULL THEN
    FOR r IN SELECT j.job_id, j.incident_id, j.priority, j.payload
               FROM soar2.job j
              WHERE j.stage = 'triage' AND j.status = 'queued'
                AND NOT COALESCE((j.payload->>'background')::boolean, false)
                AND j.created_at < now() - make_interval(secs => v_wait)
              FOR UPDATE SKIP LOCKED LOOP
      PERFORM soar2.enqueue('decide', 'run', r.incident_id, 'decide:' || r.incident_id,
              soar2.jsonb_merge_reasons(r.payload, jsonb_build_object('reasons', jsonb_build_array('ai_deadline'), 'ai_status', 'deadline')),
              r.priority, 0);
      UPDATE soar2.job
         SET payload = payload || jsonb_build_object('background', true, 'deadline_at', now()),
             priority = GREATEST(priority, COALESCE(v_bg, priority)), updated_at = now()
       WHERE job_id = r.job_id;
      n_decided := n_decided + 1;
    END LOOP;
  END IF;
  IF v_age IS NOT NULL THEN
    UPDATE soar2.job
       SET status = 'cancelled', done_at = now(), updated_at = now(),
           last_error = 'background AI triage dropped: older than ai_background_max_age_min (AI backlog)'
     WHERE stage = 'triage' AND status = 'queued' AND COALESCE((payload->>'background')::boolean, false)
       AND created_at < now() - make_interval(mins => v_age::int);
    GET DIAGNOSTICS n_stale = ROW_COUNT;
  END IF;
  RETURN jsonb_build_object('decided_without_ai', n_decided, 'stale_dropped', n_stale);
END $$;

COMMIT;
