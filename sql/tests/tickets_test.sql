-- Ticket test for 014: the state of every incident's ticket, comparing with Jira, and every way to re-sync.
-- Runs in one transaction and rolls back.
\set ON_ERROR_STOP on
\set AUTOCOMMIT off
-- AUTOCOMMIT off: nothing of this is ever kept, not even when the file is run behind another one that ends with COMMIT
BEGIN;

-- a clean slate inside this transaction
UPDATE soar2.job SET status = 'cancelled' WHERE status IN ('queued', 'running', 'dead');
UPDATE soar2.incident SET status = 'CLOSED', closed_at = now(), jira_key = NULL, last_seen = now() - interval '60 days' WHERE true;
UPDATE soar2.config SET value = 'false' WHERE name = 'ticket_info_band';

CREATE FUNCTION pg_temp.inc(p_ref int, p_band text, p_status text DEFAULT 'OPEN', p_key text DEFAULT NULL, p_flags jsonb DEFAULT '{}', p_hours int DEFAULT 1) RETURNS uuid LANGUAGE sql AS $$
  INSERT INTO soar2.incident (ref, correlation_key, category, severity, band, risk_final, stage, status, jira_key, flags, last_seen, closed_at, entities)
  VALUES (900000 + p_ref, 'test|ticket|' || p_ref, 'authentication', 'medium', p_band, 60, 'decided', p_status, p_key, p_flags, now() - make_interval(hours => p_hours),
          CASE WHEN p_status <> 'OPEN' THEN now() END, jsonb_build_object('agents', jsonb_build_array('host-' || p_ref), 'ips', jsonb_build_array('203.0.113.' || p_ref))) RETURNING incident_id $$;
CREATE FUNCTION pg_temp.st(p uuid) RETURNS text LANGUAGE sql AS $$ SELECT ticket FROM soar2.ticket_board WHERE incident_id = p $$;

DO $$
DECLARE
  a uuid := pg_temp.inc(1, 'REVIEW');                                      -- open, no ticket
  b uuid := pg_temp.inc(2, 'BLOCK', 'OPEN', NULL, '{}', 40);               -- open, no ticket, quiet for 40 hours
  c uuid := pg_temp.inc(3, 'INFO');                                        -- low risk: none on purpose
  d uuid := pg_temp.inc(4, 'REVIEW');                                      -- creating it was given up
  e uuid := pg_temp.inc(5, 'REVIEW');                                      -- failed once, tried again later
  f uuid := pg_temp.inc(6, 'REVIEW', 'OPEN', 'KAN-6', '{"case_synced_band":"REVIEW","case_synced_risk":60,"case_synced_priority":"2"}');
  g uuid := pg_temp.inc(7, 'REVIEW', 'OPEN', 'KAN-7', '{"case_synced_band":"REVIEW"}');
  h uuid := pg_temp.inc(8, 'REVIEW', 'CLOSED', 'KAN-8', '{"case_closed":true}');
  k uuid := pg_temp.inc(9, 'REVIEW', 'OPEN', NULL, '{"ticket_deferred":true}');
  v bigint; x bigint; r jsonb; n int;
BEGIN
  v := soar2.enqueue('case', 'sync', d, 'case:' || d);
  UPDATE soar2.job SET status = 'dead', done_at = now() - interval '2 hours', attempts = 5, last_error = 'Jira create INC-900004: Bad request' WHERE job_id = v;
  x := soar2.enqueue('case', 'sync', e, 'case:' || e, '{}', 3, 900);
  UPDATE soar2.job SET attempts = 2, last_error = 'Jira create INC-900005: The service was not able to process your request' WHERE job_id = x;

  ASSERT pg_temp.st(a) = 'missing' AND pg_temp.st(b) = 'missing' AND pg_temp.st(c) = 'none' AND pg_temp.st(d) = 'failed' AND pg_temp.st(e) = 'retrying'
     AND pg_temp.st(f) = 'ok' AND pg_temp.st(h) = 'ok' AND pg_temp.st(k) = 'held', 'states';
  ASSERT (SELECT next_try > now() AND error LIKE '%not able%' AND attempts = 2 FROM soar2.ticket_board WHERE incident_id = e), 'why, and when it is tried again';
  r := soar2.ticket_counts();
  ASSERT (r->>'missing')::int = 2 AND (r->>'held')::int = 1 AND (r->>'failed')::int = 1 AND (r->>'retrying')::int = 1 AND (r->>'ok')::int = 3 AND (r->>'missing_24h')::int = 2, 'counts ' || r::text;
  RAISE NOTICE 'ok  every incident shows the state of its ticket';

  r := soar2.tickets('{"filter":"problems"}');
  ASSERT (r->>'total')::int = 2 AND r->'rows'->0->>'error' IS NOT NULL, 'problems ' || (r->'rows')::text;
  ASSERT (soar2.tickets('{"filter":"missing"}')->>'total')::int = 3 AND (soar2.tickets('{"q":"kan-7"}')->>'total')::int = 1 AND (soar2.tickets('{"q":"203.0.113.4"}')->>'total')::int = 1
     AND (soar2.tickets('{"q":"100%"}')->>'total')::int = 0 AND jsonb_array_length(soar2.tickets('{"limit":2,"offset":1}')->'rows') = 2, 'filter, search and pages';
  RAISE NOTICE 'ok  the list: filters, search, pages';

  -- comparing: KAN-6 is fine, KAN-7 was deleted, KAN-8 is still open, and the lost ticket of d turns up (with a second one)
  PERFORM soar2.ticket_compare_request();
  SELECT job_id INTO v FROM soar2.job WHERE stage = 'check' AND status = 'queued' AND payload->>'service' = 'tickets';
  ASSERT (SELECT payload->'keys' @> '["KAN-6","KAN-7","KAN-8"]' FROM soar2.job WHERE job_id = v), 'the known keys go along';
  PERFORM soar2.claim('check', 9, 60, 'tickettest');
  r := soar2.ticket_compare(jsonb_build_object('job_id', v, 'claimer', 'tickettest', 'gone', '["KAN-7"]'::jsonb, 'found', jsonb_build_array(
         jsonb_build_object('key', 'KAN-12', 'iid', d, 'status', 'To Do', 'done', false, 'created', now()), jsonb_build_object('key', 'KAN-11', 'iid', d, 'status', 'To Do', 'done', false, 'created', now()),
         jsonb_build_object('key', 'KAN-8', 'iid', h, 'status', 'In Progress', 'done', false, 'created', now()), jsonb_build_object('key', 'KAN-6', 'iid', f, 'status', 'To Do', 'done', false, 'created', now()),
         jsonb_build_object('key', 'KAN-1', 'iid', gen_random_uuid(), 'status', 'Done', 'done', true, 'created', now()))));
  ASSERT (r->>'in_jira')::int = 5 AND (r->>'found_again')::int = 1 AND (r->>'gone')::int = 1 AND (r->>'left_open')::int = 1 AND (r->>'without_incident')::int = 1, r::text;
  ASSERT r->'duplicates'->0->>'ref' = 'INC-900004' AND jsonb_array_length(r->'duplicates'->0->'keys') = 2, 'two tickets for one incident: ' || (r->'duplicates')::text;
  ASSERT (SELECT jira_key FROM soar2.incident WHERE incident_id = d) = 'KAN-12' AND pg_temp.st(d) = 'ok', 'found again, not created twice';
  ASSERT pg_temp.st(g) = 'gone' AND pg_temp.st(f) = 'ok' AND (SELECT jira_status FROM soar2.ticket_board WHERE incident_id = f) = 'To Do', 'deleted one noticed';
  ASSERT (SELECT left_open FROM soar2.ticket_board WHERE incident_id = h), 'open in Jira although the incident is closed';
  ASSERT (SELECT status FROM soar2.job WHERE job_id = v) = 'done', 'check job done';
  RAISE NOTICE 'ok  comparing with Jira';

  -- an error changes nothing
  r := soar2.ticket_compare('{"error":"Authorization failed"}');
  ASSERT r->>'error' = 'Authorization failed' AND pg_temp.st(g) = 'gone' AND pg_temp.st(f) = 'ok', 'a failed comparison leaves everything';

  -- only what is ticked
  r := soar2.ticket_sync('{"failed":true}');
  ASSERT (r->>'failed')::int = 1 AND (r->>'total')::int = 1, 'only the failing one: ' || r::text;
  ASSERT (SELECT run_after <= now() AND attempts = 0 AND last_error IS NULL AND payload->>'asked' = 'true' FROM soar2.job WHERE job_id = x) AND pg_temp.st(e) = 'waiting', 'it starts now, with fresh tries';
  r := soar2.ticket_sync('{"missing":true,"hours":24}');
  ASSERT (r->>'missing')::int = 2 AND pg_temp.st(a) = 'waiting' AND pg_temp.st(k) = 'waiting' AND pg_temp.st(b) = 'missing' AND pg_temp.st(c) = 'none', 'recent ones only, never low-risk ones: ' || r::text;
  r := soar2.ticket_sync('{"gone":true}');
  ASSERT (r->>'gone')::int = 1 AND pg_temp.st(g) = 'waiting' AND (SELECT jira_key IS NULL AND NOT flags ? 'ticket_gone' AND NOT flags ? 'case_synced_band' FROM soar2.incident WHERE incident_id = g), 'deleted one is created again';
  ASSERT EXISTS (SELECT 1 FROM soar2.event WHERE incident_id = g AND type = 'ticket_recreated' AND data->>'old_key' = 'KAN-7'), 'on the timeline';
  r := soar2.ticket_sync('{"close":true}');
  ASSERT (r->>'close')::int = 1 AND (SELECT NOT flags ? 'case_closed' FROM soar2.incident WHERE incident_id = h), 'leftover is closed';
  r := soar2.ticket_sync(jsonb_build_object('refresh', true, 'ids', jsonb_build_array(f)));
  ASSERT (r->>'refresh')::int = 1 AND (SELECT NOT flags ? 'case_synced_band' AND jira_key = 'KAN-6' FROM soar2.incident WHERE incident_id = f), 'latest details are sent again';
  RAISE NOTICE 'ok  re-sync does what is ticked, and nothing else';

  -- given up for good, then asked for one by one
  v := (soar2.ticket_sync(jsonb_build_object('missing', true, 'ids', jsonb_build_array(b)))->'jobs'->>0)::bigint;
  UPDATE soar2.job SET status = 'dead', done_at = now(), last_error = 'Jira create: Forbidden' WHERE job_id = v;
  r := soar2.ticket_sync_progress(ARRAY[v]);
  ASSERT (r->>'total')::int = 1 AND (r->>'left')::int = 0 AND r->'failed'->0->>'error' = 'Jira create: Forbidden' AND NOT (r->'failed'->0->>'again')::boolean, 'progress names the failure: ' || r::text;
  ASSERT pg_temp.st(b) = 'failed', 'failed';
  r := soar2.ticket_sync(jsonb_build_object('failed', true, 'ids', jsonb_build_array(b)));
  ASSERT (r->>'failed')::int = 1 AND (SELECT status = 'cancelled' AND last_error LIKE 'tried again as job %' FROM soar2.job WHERE job_id = v) AND pg_temp.st(b) = 'waiting', 'tried again';
  UPDATE soar2.job SET status = 'done', done_at = now() WHERE stage = 'case' AND incident_id = b AND status = 'queued';
  UPDATE soar2.incident SET jira_key = 'KAN-20' WHERE incident_id = b;
  ASSERT pg_temp.st(b) = 'ok', 'a later success counts';
  RAISE NOTICE 'ok  one ticket at a time, with its progress';
END $$;

ROLLBACK;
