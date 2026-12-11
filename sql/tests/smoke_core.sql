-- Smoke test for 002_core.sql. Runs in one transaction and rolls back: leaves no data behind.
--   Get-Content v2\sql\tests\smoke_core.sql | docker exec -i soar-postgres psql -v ON_ERROR_STOP=1 -U soar -d soar
\set ON_ERROR_STOP on
\set AUTOCOMMIT off
-- AUTOCOMMIT off: nothing of this is ever kept, not even when the file is run behind another one that ends with COMMIT
BEGIN;

DO $$
DECLARE
  v bigint; v_twin bigint; j1 bigint; j2 bigint; j3 bigint; n int; nj bigint;
  r record; t text; inc uuid; inc_ref bigint; js jsonb; slot text;
BEGIN
  -- config
  ASSERT soar2.cfg('correlation_mode') = 'attacker', 'cfg default';
  ASSERT soar2.cfg_num('dedup_ttl_min', 1) = 60, 'cfg_num';
  ASSERT soar2.cfg_bool('ai_enabled', false) = true, 'cfg_bool';
  ASSERT soar2.cfg('no_such_key', 'dflt') = 'dflt', 'cfg fallback';
  js := soar2.config_snapshot();
  ASSERT js->'cfg'->>'correlation_mode' = 'attacker', 'snapshot cfg';
  ASSERT js->'ai_models' ? 'triage', 'snapshot models';
  ASSERT NOT (js->'ai_models' ? 'embed'), 'disabled model left out';
  RAISE NOTICE 'ok  config';

  -- counters: fixed and sliding windows
  ASSERT soar2.counter_hit('t:fixed', 60) = 1, 'counter first hit';
  ASSERT soar2.counter_hit('t:fixed', 60) = 2, 'counter second hit';
  ASSERT soar2.counter_hit('t:fixed', 60, 5) = 7, 'counter increment';
  UPDATE soar2.counter SET expires_at = now() - interval '1 second' WHERE key = 't:fixed';
  ASSERT soar2.counter_hit('t:fixed', 60) = 1, 'expired window resets';
  ASSERT soar2.counter_get('t:fixed') = 1 AND soar2.counter_get('t:none') = 0, 'counter_get';
  PERFORM soar2.counter_hit('t:slide', 60);
  UPDATE soar2.counter SET expires_at = now() + interval '10 seconds' WHERE key IN ('t:slide', 't:fixed');
  PERFORM soar2.counter_hit('t:slide', 60, 1, true);
  PERFORM soar2.counter_hit('t:fixed', 60);
  ASSERT (SELECT expires_at FROM soar2.counter WHERE key = 't:slide') = now() + interval '60 seconds', 'sliding window extends';
  ASSERT (SELECT expires_at FROM soar2.counter WHERE key = 't:fixed') = now() + interval '10 seconds', 'fixed window does not';
  RAISE NOTICE 'ok  counters';

  -- payload merge
  js := soar2.jsonb_merge_reasons('{"a":1,"reasons":["x"]}', '{"b":2,"reasons":["y","x"]}');
  ASSERT js->>'a' = '1' AND js->>'b' = '2' AND jsonb_array_length(js->'reasons') = 2, 'merge reasons';
  ASSERT jsonb_array_length(soar2.jsonb_merge_reasons(NULL, '{"reasons":"bad"}')->'reasons') = 0, 'merge tolerates bad input';
  RAISE NOTICE 'ok  payload merge';

  -- the job bus tests need an empty queue: park the live work (rolled back with everything else)
  UPDATE soar2.job SET status = 'cancelled', done_at = now()
   WHERE job_id IN (SELECT job_id FROM soar2.job WHERE status IN ('queued', 'running') FOR UPDATE SKIP LOCKED);
  PERFORM soar2.state_set('storm', '{"active": false}');

  -- job bus: coalescing
  INSERT INTO soar2.incident (correlation_key, category, severity)
  VALUES ('test|smoke', 'other', 'low') RETURNING incident_id, ref INTO inc, inc_ref;
  j1 := soar2.enqueue('triage', 'run', inc, 'triage:' || inc, '{"reasons":["created"]}', 5, 30);
  j2 := soar2.enqueue('triage', 'run', inc, 'triage:' || inc, '{"reasons":["escalated"]}', 1, 0);
  ASSERT j1 = j2, 'burst coalesced into one job';
  SELECT * INTO r FROM soar2.job WHERE job_id = j1;
  ASSERT r.priority = 1, 'priority takes the most urgent';
  ASSERT r.run_after <= now(), 'run_after takes the earliest';
  ASSERT r.payload->'reasons' @> '["created","escalated"]', 'reasons merged';
  RAISE NOTICE 'ok  enqueue / coalescing';

  -- claim, per-incident serialization, complete
  SELECT count(*) INTO n FROM soar2.claim('triage', 5, 60, 'smoke:1');
  ASSERT n = 1, 'claimed one';
  j3 := soar2.enqueue('triage', 'run', inc, 'triage:' || inc, '{"reasons":["spread"]}', 3, 0);
  ASSERT j3 <> j1, 'change during a run queues a fresh job';
  SELECT count(*) INTO n FROM soar2.claim('triage', 5, 60, 'smoke:2');
  ASSERT n = 0, 'same incident is not claimed twice';
  ASSERT soar2.complete(ARRAY[j1], 'smoke:1') = 1, 'complete';
  ASSERT soar2.complete(ARRAY[j1], 'smoke:1') = 0, 'complete is idempotent';
  SELECT count(*) INTO n FROM soar2.claim('triage', 5, 60, 'smoke:3');
  ASSERT n = 1, 'next job claimable after completion';
  RAISE NOTICE 'ok  claim / serialization / complete';

  -- fail: retry with backoff, merge into a queued twin, dead after max attempts
  t := soar2.fail(j3, 'boom');
  ASSERT t = 'retry', 'fail retries, got ' || t;
  SELECT * INTO r FROM soar2.job WHERE job_id = j3;
  ASSERT r.status = 'queued' AND r.run_after = now() + interval '15 seconds', 'first backoff is 15 s';
  UPDATE soar2.job SET run_after = now() WHERE job_id = j3;
  SELECT count(*) INTO n FROM soar2.claim('triage', 5, 60, 'smoke:4');
  ASSERT n = 1, 'retry claimable';
  v_twin := soar2.enqueue('triage', 'run', inc, 'triage:' || inc, '{"reasons":["milestone"]}', 4, 0);
  t := soar2.fail(j3, 'boom2');
  ASSERT t = 'merged', 'fail merges into queued twin, got ' || t;
  ASSERT (SELECT priority FROM soar2.job WHERE job_id = v_twin) = 3, 'twin inherits the more urgent priority';
  ASSERT (SELECT status FROM soar2.job WHERE job_id = j3) = 'cancelled', 'merged job cancelled';
  v := soar2.enqueue('enrich', 'run', inc, 'enrich:' || inc, '{}', 5, 0);
  UPDATE soar2.job SET max_attempts = 1 WHERE job_id = v;
  PERFORM soar2.claim('enrich', 1, 60, 'smoke:5');
  ASSERT soar2.fail(v, 'fatal') = 'dead', 'dead after max attempts';
  RAISE NOTICE 'ok  fail / backoff / merge / dead';

  -- lease reaping
  v := soar2.enqueue('case', 'run', inc, 'case:' || inc, '{}', 5, 0);
  PERFORM soar2.claim('case', 1, 60, 'smoke:6');
  UPDATE soar2.job SET lease_until = now() - interval '1 second' WHERE job_id = v;
  ASSERT soar2.reap_leases() >= 1, 'expired lease reaped';
  ASSERT (SELECT status FROM soar2.job WHERE job_id = v) = 'queued', 'reaped job requeued';
  RAISE NOTICE 'ok  lease reaping';

  -- dispatch: batches, max_inflight (only the stage under test is on, whatever the live config enables)
  UPDATE soar2.stage SET enabled = false WHERE stage <> 'notify';
  UPDATE soar2.stage SET enabled = true, workflow_id = 'wf-test', max_inflight = 2, batch_size = 2 WHERE stage = 'notify';
  PERFORM soar2.enqueue('notify', 'run', NULL, 'n:1', '{}', 5, 0);
  PERFORM soar2.enqueue('notify', 'run', NULL, 'n:2', '{}', 5, 0);
  PERFORM soar2.enqueue('notify', 'run', NULL, 'n:3', '{}', 5, 0);
  SELECT count(*), sum(jsonb_array_length(d.jobs)) INTO n, nj FROM soar2.dispatch('smoke') d WHERE d.stage = 'notify';
  ASSERT n = 2 AND nj = 3, format('dispatch: %s batches, %s jobs', n, nj);
  SELECT count(*) INTO n FROM soar2.dispatch('smoke2') d WHERE d.stage = 'notify';
  ASSERT n = 0, 'max_inflight respected';
  RAISE NOTICE 'ok  dispatch';

  -- storm mode defers non-urgent triage
  ASSERT soar2.storm_active() = false, 'storm off';
  PERFORM soar2.state_set('storm', '{"active": true}');
  ASSERT soar2.storm_active() = true, 'storm on';
  UPDATE soar2.stage SET enabled = true, workflow_id = 'wf-triage' WHERE stage = 'triage';
  SELECT count(*) INTO n FROM soar2.dispatch('smoke3') d WHERE d.stage = 'triage';
  ASSERT n = 0, 'storm defers priority-3 triage';
  PERFORM soar2.state_set('storm', '{"active": false}');
  SELECT count(*) INTO n FROM soar2.dispatch('smoke4') d WHERE d.stage = 'triage';
  ASSERT n = 1, 'triage dispatched after the storm';
  RAISE NOTICE 'ok  storm deferral';

  -- circuit breaker
  ASSERT soar2.breaker_allow('fast') = true, 'closed allows';
  PERFORM soar2.breaker_record('fast', false, 'e1');
  PERFORM soar2.breaker_record('fast', false, 'e2');
  ASSERT soar2.breaker_is_open('fast') = false, 'still closed after 2 failures';
  ASSERT soar2.breaker_record('fast', false, 'e3') = 'open', 'opens at 3 failures';
  ASSERT soar2.breaker_allow('fast') = false, 'open blocks';
  UPDATE soar2.breaker SET open_until = now() - interval '1 second' WHERE role = 'fast';
  ASSERT soar2.breaker_allow('fast') = true, 'half-open lets one probe through';
  ASSERT soar2.breaker_allow('fast') = false, 'only one probe at a time';
  ASSERT soar2.breaker_record('fast', true) = 'closed', 'successful probe closes';
  RAISE NOTICE 'ok  circuit breaker';

  -- model-down fallback: old triage jobs go to deterministic routing
  v := soar2.enqueue('triage', 'run', inc, 'triage-fb:' || inc, '{"reasons":["x"]}', 2, 0);
  UPDATE soar2.job SET created_at = now() - interval '10 minutes' WHERE job_id = v;
  ASSERT soar2.ai_fallback(300) >= 1, 'fallback converted';
  ASSERT (SELECT status FROM soar2.job WHERE job_id = v) = 'cancelled', 'stale triage cancelled';
  ASSERT EXISTS (SELECT 1 FROM soar2.job WHERE stage = 'decide' AND dedupe_key = 'decide:' || inc
                  AND status = 'queued' AND payload->>'ai_status' = 'unavailable'), 'decide job queued';
  RAISE NOTICE 'ok  AI fallback';

  -- GPU semaphore
  slot := soar2.lease_acquire('smoke:gpu', 1, 'h1', 60);          -- own prefix: a live AI run may hold ai:triage
  ASSERT slot = 'smoke:gpu:1', 'slot acquired';
  ASSERT soar2.lease_acquire('smoke:gpu', 1, 'h2', 60) IS NULL, 'second holder blocked';
  ASSERT soar2.lease_release(slot, 'h2') = false, 'only the holder can release';
  ASSERT soar2.lease_release(slot, 'h1') = true, 'released';
  ASSERT soar2.lease_acquire('smoke:gpu', 1, 'h2', 60) = 'smoke:gpu:1', 'free after release';
  RAISE NOTICE 'ok  leases';

  -- kick debounce
  DELETE FROM soar2.state WHERE key = 'kick';                       -- the live pipeline may have kicked a moment ago
  ASSERT soar2.try_kick(1500) = true, 'first kick';
  ASSERT soar2.try_kick(1500) = false, 'second kick debounced';
  RAISE NOTICE 'ok  kick debounce';

  -- IP classification
  ASSERT (soar2.ip_class('10.1.2.3')->>'private')::boolean, 'rfc1918';
  ASSERT (soar2.ip_class('8.8.8.8')->>'public')::boolean AND (soar2.ip_class('8.8.8.8')->>'blockable')::boolean, 'public';
  UPDATE soar2.config SET value = 'false' WHERE name = 'lab_testnets_public';   -- the live box may run in lab mode
  ASSERT (soar2.ip_class('203.0.113.7')->>'reserved')::boolean, 'TEST-NET reserved by default';
  ASSERT (soar2.ip_class('2001:4860:4860::8888')->>'public')::boolean, 'ipv6 public';
  ASSERT (soar2.ip_class('fe80::1')->>'private')::boolean, 'ipv6 link-local';
  ASSERT (soar2.ip_class(NULL)->>'valid')::boolean = false, 'null ip';
  INSERT INTO soar2.ip_allowlist (ip, reason) VALUES ('8.8.8.0/24', 'smoke');
  ASSERT NOT (soar2.ip_class('8.8.8.8')->>'blockable')::boolean, 'allowlisted is not blockable';
  INSERT INTO soar2.internal_network (cidr, note) VALUES ('100.80.0.0/16', 'smoke');
  ASSERT (soar2.ip_class('100.80.1.1')->>'internal')::boolean, 'custom internal range';
  UPDATE soar2.config SET value = 'true' WHERE name = 'lab_testnets_public';
  ASSERT (soar2.ip_class('203.0.113.7')->>'public')::boolean, 'test nets public in lab mode';
  RAISE NOTICE 'ok  IP classification';

  -- incident references (v1 bug B2)
  ASSERT soar2.resolve_incident('INC-' || inc_ref) = inc, 'INC- reference';
  ASSERT soar2.resolve_incident(inc_ref::text) = inc, 'bare number';
  ASSERT soar2.resolve_incident(inc::text) = inc, 'full uuid';
  ASSERT soar2.resolve_incident(left(inc::text, 8)) = inc, '8-char prefix as shown in Slack';
  ASSERT soar2.resolve_incident('12345678') IS NOT DISTINCT FROM (SELECT incident_id FROM soar2.incident WHERE incident_id::text LIKE '12345678%' AND (SELECT count(*) FROM soar2.incident WHERE incident_id::text LIKE '12345678%') = 1), 'all-digit prefix falls through to the UUID lookup';
  ASSERT soar2.resolve_incident('nonsense!') IS NULL, 'garbage';
  RAISE NOTICE 'ok  incident references';

  -- learning view
  INSERT INTO soar2.ai_verdict (incident_id, task, role, evidence, output, status)
  VALUES (inc, 'triage', 'triage', '{}', '{"verdict":"false_positive"}', 'ok');
  INSERT INTO soar2.feedback (incident_id, verdict) VALUES (inc, 'false_positive');
  SELECT * INTO r FROM soar2.rule_stats WHERE rule_key = 'other';
  ASSERT r.labeled = 1 AND r.fp = 1 AND r.ai_judged = 1 AND r.ai_agreed = 1, 'rule_stats';
  PERFORM * FROM soar2.queue_status;
  RAISE NOTICE 'ok  views';

  -- retention runs
  js := soar2.retention();
  ASSERT js ? 'jobs' AND js ? 'incidents', 'retention report';
  RAISE NOTICE 'ok  retention';

  RAISE NOTICE 'ALL SMOKE TESTS PASSED';
END $$;

ROLLBACK;
