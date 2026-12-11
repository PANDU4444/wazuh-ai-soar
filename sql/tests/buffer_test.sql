-- Test for 016: storing, batches, exactly once, bad alerts, errors and pauses, clean-up, health.
-- Runs in one transaction and rolls back.
\set ON_ERROR_STOP on
\set AUTOCOMMIT off
-- AUTOCOMMIT off: nothing of this is ever kept, not even when the file is run behind another one that ends with COMMIT
BEGIN;
UPDATE soar2.config SET value = 'true' WHERE name = 'lab_testnets_public';
UPDATE soar2.config SET value = 'p/a-t-h' WHERE name = 'pipeline_webhook_path';
UPDATE soar2.config SET value = '1024' WHERE name = 'buffer_batch_kb';
UPDATE soar2.stage SET enabled = true, batch_size = 200, lease_sec = 90 WHERE stage = 'buffer';
DELETE FROM soar2.buffer; DELETE FROM soar2.buffer_day; DELETE FROM soar2.buffer_delivery;
DELETE FROM soar2.lease WHERE name = 'buffer'; DELETE FROM soar2.state WHERE key = 'buffer';

-- what the pipeline makes of a batch, as far as this test needs it (workflows/lib/normalize.lib.js does it for real)
CREATE FUNCTION pg_temp.normal(p_batch text, p_bad int DEFAULT 0) RETURNS jsonb LANGUAGE sql AS $$
  SELECT jsonb_build_object('alerts', COALESCE(jsonb_agg(jsonb_build_object('alert_id', gen_random_uuid(), 'buffer_id', x->'buffer_id', 'received_at', x->'received_at', 'ts', now(),
           'rule_id', x->'alert'->'rule'->>'id', 'rule_level', x->'alert'->'rule'->'level', 'rule_desc', 'test', 'agent_name', 'buffer-test', 'base_category', 'other', 'severity', 'low',
           'dedup_key', 'buffertest|' || COALESCE(x->'alert'->>'n', ''),
           'iocs', CASE WHEN (x->'alert'->>'n')::int = p_bad THEN '5'::jsonb ELSE '[]'::jsonb END) ORDER BY n), '[]'::jsonb))
    FROM jsonb_array_elements(p_batch::jsonb) WITH ORDINALITY t(x, n)
$$;
CREATE FUNCTION pg_temp.alert(n int, lvl int DEFAULT 3) RETURNS json LANGUAGE sql AS $$
  SELECT json_build_object('n', n, 'rule', json_build_object('id', '9' || n, 'level', lvl, 'description', 'buffer test'), 'agent', json_build_object('id', '001', 'name', 'buffer-test'))
$$;

DO $$
DECLARE
  r jsonb; t jsonb; s jsonb; v_n int; v_txt text; p record;
BEGIN
  -- 1 storing: one alert, an array, what postgres' jsonb refuses, and requests without an alert
  r := soar2.buffer_store(pg_temp.alert(1));
  ASSERT (r->>'stored')::int = 1 AND (r->>'kick')::boolean, 'the first alert starts the sender: ' || r;
  r := soar2.buffer_store(json_build_array(pg_temp.alert(2), pg_temp.alert(3)), 'Tenant-A');
  ASSERT (r->>'stored')::int = 2 AND NOT (r->>'kick')::boolean, 'the next request need not start it again: ' || r;
  r := soar2.buffer_store('{"n":4,"rule":{"id":"94","level":"13"},"full_log":"a\u0000b \ud83d c"}'::json);
  ASSERT (r->>'stored')::int = 1, 'NUL characters and half an emoji are no obstacle';
  ASSERT (SELECT fast FROM soar2.buffer ORDER BY id DESC LIMIT 1), 'its level (13, as text) is read all the same';
  ASSERT (SELECT alert::text LIKE '%a\\u0000b%' FROM soar2.buffer ORDER BY id DESC LIMIT 1), 'stored as it was sent';
  ASSERT (soar2.buffer_store('{"severity":3,"title":"x","all_fields":{"n":5,"rule":{"id":"95","level":12}}}'::json)->>'stored')::int = 1, 'payload of the old script';
  ASSERT (SELECT fast FROM soar2.buffer ORDER BY id DESC LIMIT 1), 'level 12 inside all_fields';
  FOREACH v_txt IN ARRAY ARRAY['[]', '{}', ' { } ', 'null', '""', '[{}, null]'] LOOP
    r := soar2.buffer_store(v_txt::json);
    ASSERT (r->>'ok')::boolean AND (r->>'stored')::int = 0 AND NOT (r->>'kick')::boolean, 'an empty request stores nothing: ' || v_txt || ' ' || r;
  END LOOP;
  ASSERT (soar2.buffer_store(NULL)->>'stored')::int = 0, 'no body at all';
  ASSERT (SELECT count(*) = 5 AND count(*) FILTER (WHERE tenant = 'Tenant-A') = 2 FROM soar2.buffer), 'five alerts stored';
  RAISE NOTICE 'ok  storing: single, array, odd characters, old payload, empty requests';

  -- 2 a batch that names itself is stored once
  r := soar2.buffer_store(json_build_array(pg_temp.alert(6), pg_temp.alert(7)), '', 'mgr1-000001');
  ASSERT (r->>'stored')::int = 2, 'delivery stored';
  r := soar2.buffer_store(json_build_array(pg_temp.alert(6), pg_temp.alert(7)), '', 'mgr1-000001');
  ASSERT (r->>'stored')::int = 0 AND (r->>'known')::boolean AND (r->>'ok')::boolean, 'sent again because the answer got lost: ' || r;
  ASSERT (SELECT count(*) FROM soar2.buffer) = 7, 'seven alerts';
  RAISE NOTICE 'ok  a delivery sent twice is stored once';

  -- 3 the batch: critical ones first, valid JSON, one sender at a time
  t := soar2.buffer_take('run-1');
  ASSERT (t->>'go')::boolean AND (t->>'n')::int = 7 AND t->>'url' = 'http://n8n:5678/webhook/p/a-t-h', 'batch: ' || (t - 'batch');
  ASSERT (soar2.buffer_take('run-2')->>'why') = 'busy', 'only one sender';
  ASSERT json_array_length((t->>'batch')::json) = 7, 'valid JSON';
  SELECT string_agg(x[1], ',') INTO v_txt FROM regexp_matches(t->>'batch', '"n" ?: ?(\d+)', 'g') x;
  ASSERT v_txt = '4,5,1,2,3,6,7', 'critical ones overtake, the others keep their order: ' || v_txt;
  ASSERT NOT (soar2.buffer_store(pg_temp.alert(8))->>'kick')::boolean, 'while somebody sends nobody else is started';
  RAISE NOTICE 'ok  batch: order, JSON, one sender at a time';

  -- 4 into the pipeline, marked as done with the same transaction; the same batch once more changes nothing
  s := pg_temp.normal(replace(replace(t->>'batch', '\u0000', ''), '\ud83d', ''));
  r := soar2.buffer_ingest(s);
  ASSERT (r->>'ok')::boolean AND (r->>'taken')::int = 7 AND (r->>'known')::int = 0 AND jsonb_array_length(r->'results') = 7, 'taken: ' || (r - 'results');
  ASSERT (SELECT count(*) FROM soar2.buffer WHERE done_at IS NULL) = 1, 'only number 8 still waits';
  SELECT count(*) INTO v_n FROM soar2.alert WHERE agent_name = 'buffer-test';
  r := soar2.buffer_ingest(s);
  ASSERT (r->>'taken')::int = 0 AND (r->>'known')::int = 7, 'the same batch again: ' || (r - 'results');
  ASSERT (SELECT count(*) FROM soar2.alert WHERE agent_name = 'buffer-test') = v_n AND v_n = 7, 'nothing counted twice';
  ASSERT (SELECT bool_and(a.received_at = date_trunc('milliseconds', b.received_at)) FROM soar2.alert a JOIN soar2.buffer b ON a.rule_id = '91' AND b.alert::text LIKE '%"91"%'), 'the pipeline knows when the buffer got it';
  -- the answer got lost (no status): what counts is that the alerts are in
  r := soar2.buffer_sent(jsonb_build_object('holder', 'run-1', 'ids', t->'ids', 'started', t->'started', 'error', 'timeout of 60000ms exceeded'));
  ASSERT (r->>'ok')::boolean AND (r->>'more')::boolean, 'a lost answer is no failure, and number 8 is waiting: ' || r;
  RAISE NOTICE 'ok  exactly once, also when a batch or its answer is repeated or lost';

  -- 5 the next run goes on, then everything is done and the next alert starts the sender again
  t := soar2.buffer_take('run-3');
  ASSERT (t->>'n')::int = 1, 'the next run takes over';
  PERFORM soar2.buffer_ingest(pg_temp.normal(t->>'batch'));
  r := soar2.buffer_sent(jsonb_build_object('holder', 'run-3', 'ids', t->'ids', 'started', t->'started', 'status', 200));
  ASSERT (r->>'ok')::boolean AND NOT (r->>'more')::boolean, 'done: ' || r;
  ASSERT (soar2.buffer_take('run-4')->>'why') = 'nothing waiting', 'nothing left';
  ASSERT (soar2.buffer_store(pg_temp.alert(9))->>'kick')::boolean, 'free again: the next alert starts the sender';
  RAISE NOTICE 'ok  goes on until nothing waits';

  -- 6 "200 OK" without the work done is an error: pause, then half as many
  PERFORM soar2.buffer_store((SELECT json_agg(pg_temp.alert(g)) FROM generate_series(10, 39) g));
  UPDATE soar2.stage SET batch_size = 20 WHERE stage = 'buffer';
  t := soar2.buffer_take('run-5');
  ASSERT (t->>'n')::int = 20, 'batch size of the stage';
  r := soar2.buffer_sent(jsonb_build_object('holder', 'run-5', 'ids', t->'ids', 'status', 200));
  ASSERT NOT (r->>'ok')::boolean AND (r->>'left')::int = 20 AND r->>'error' LIKE '%did not take the alerts%', 'not taken: ' || r;
  ASSERT (soar2.buffer_take('run-6')->>'why') = 'busy', 'a short pause after an error';
  ASSERT NOT (soar2.buffer_store(pg_temp.alert(40))->>'kick')::boolean, 'a new alert does not shorten it';
  ASSERT (SELECT count(*) FROM soar2.buffer WHERE done_at IS NULL) = 32, 'everything still waits';
  UPDATE soar2.lease SET lease_until = now() - interval '1 second' WHERE name = 'buffer';
  t := soar2.buffer_take('run-7');
  ASSERT (t->>'n')::int = 10, 'then half as many: ' || (t->>'n');
  r := soar2.buffer_sent(jsonb_build_object('holder', 'run-7', 'ids', t->'ids', 'status', 404));
  ASSERT r->>'error' LIKE '%does not listen%' AND (r->>'next_try_sec')::int = 2, 'says why: ' || r;
  FOR i IN 1..12 LOOP
    UPDATE soar2.lease SET lease_until = now() - interval '1 second' WHERE name = 'buffer';
    t := soar2.buffer_take('run-x');
    r := soar2.buffer_sent(jsonb_build_object('holder', 'run-x', 'ids', t->'ids', 'status', 404));
  END LOOP;
  ASSERT (t->>'n')::int = 1 AND (r->>'next_try_sec')::int = 60, 'in the end one at a time, once a minute';
  ASSERT (SELECT count(*) FROM soar2.buffer WHERE done_at IS NULL) = 32, 'a pipeline that is switched off never costs an alert';
  s := soar2.buffer_status();
  ASSERT (s->>'waiting')::int = 32 AND (s->>'fails')::int = 14 AND s->>'error' LIKE '%does not listen%' AND NOT (s->>'sending')::boolean, 'status: ' || s;
  UPDATE soar2.buffer SET received_at = received_at - interval '3 minutes' WHERE done_at IS NULL;
  SELECT * INTO p FROM soar2.health_problems() x WHERE x.problem = 'buffer';
  ASSERT p.severity = 'critical' AND p.title LIKE '32 alerts wait in the buffer%' AND p.detail LIKE 'The pipeline does not listen%' AND p.fix LIKE '%Redeploy the workflows%', 'announced: ' || p::text;
  RAISE NOTICE 'ok  errors: pause, smaller batches, nothing lost, announced';

  -- 7 the pipeline answers again: full batches at once
  UPDATE soar2.lease SET lease_until = now() - interval '1 second' WHERE name = 'buffer';
  t := soar2.buffer_take('run-8');
  PERFORM soar2.buffer_ingest(pg_temp.normal(t->>'batch'));
  r := soar2.buffer_sent(jsonb_build_object('holder', 'run-8', 'ids', t->'ids', 'status', 200));
  ASSERT (r->>'more')::boolean, 'goes on';
  t := soar2.buffer_take('run-9');
  ASSERT (t->>'n')::int = 20, 'full batch again: ' || (t->>'n');
  ASSERT NOT EXISTS (SELECT 1 FROM soar2.health_problems() x WHERE x.problem = 'buffer' AND x.severity = 'critical'), 'no longer a problem';

  -- 8 one bad alert in the batch: the others go through, it is put aside with the reason
  v_txt := (SELECT x->'alert'->>'n' FROM jsonb_array_elements((t->>'batch')::jsonb) x LIMIT 1 OFFSET 4);
  r := soar2.buffer_ingest(pg_temp.normal(t->>'batch', v_txt::int));
  ASSERT (r->>'failed')::int = 1 AND (r->>'taken')::int = 20, 'one put aside: ' || (r - 'results');
  ASSERT (SELECT count(*) = 1 AND min(error) LIKE '%cannot extract elements%' FROM soar2.buffer WHERE result = 'failed'), 'with the reason: ' || (SELECT string_agg(error, '|') FROM soar2.buffer WHERE result = 'failed');
  r := soar2.buffer_sent(jsonb_build_object('holder', 'run-9', 'ids', t->'ids', 'status', 200));
  ASSERT (r->>'ok')::boolean, 'the batch counts as sent';
  ASSERT EXISTS (SELECT 1 FROM soar2.health_problems() x WHERE x.problem = 'buffer:failed' AND x.title = '1 message from Wazuh could not be processed'), 'announced';
  s := soar2.buffer_status();
  ASSERT (s->>'failed')::int = 1 AND (s->>'failed_today')::int = 1, 'counted: ' || s;
  ASSERT soar2.buffer_retry() = 1, 'it can be tried again';
  s := soar2.buffer_status();
  ASSERT (s->>'failed')::int = 0 AND (s->>'failed_today')::int = 0, 'and is then waiting again: ' || s;
  RAISE NOTICE 'ok  one bad alert never holds up the others';

  -- 9 an error that is not the alerts' fault marks nothing
  t := soar2.buffer_take('run-10');
  s := pg_temp.normal(t->>'batch');
  BEGIN
    EXECUTE 'CREATE OR REPLACE FUNCTION soar2.ingest(p_alerts jsonb) RETURNS jsonb LANGUAGE plpgsql AS $f$ BEGIN RAISE EXCEPTION ''no more memory'' USING ERRCODE = ''53200''; END $f$';
    PERFORM soar2.buffer_ingest(s);
    RAISE EXCEPTION 'not reached' USING ERRCODE = 'P0004';
  EXCEPTION WHEN out_of_memory THEN NULL;               -- also takes the replaced function back
  END;
  ASSERT (SELECT count(*) FROM soar2.buffer WHERE done_at IS NULL AND id IN (SELECT x::bigint FROM jsonb_array_elements_text(t->'ids') x)) = (t->>'n')::int, 'they all keep waiting';
  PERFORM soar2.buffer_ingest(s);
  PERFORM soar2.buffer_sent(jsonb_build_object('holder', 'run-10', 'ids', t->'ids', 'status', 200));
  ASSERT (soar2.buffer_status()->>'waiting')::int = 0, 'and go through afterwards: ' || soar2.buffer_status();
  RAISE NOTICE 'ok  a fault of the machine is not blamed on the alerts';

  -- 10 what is no alert, and alerts posted straight to the pipeline
  PERFORM soar2.buffer_store('[{"hello":"world"}]'::json);
  t := soar2.buffer_take('run-11');
  r := soar2.buffer_ingest(jsonb_build_object('alerts', '[]'::jsonb, 'skipped', jsonb_build_array(jsonb_build_object('buffer_id', t->'ids'->0, 'why', 'it has no "rule"'))));
  ASSERT (r->>'failed')::int = 1 AND (SELECT error FROM soar2.buffer WHERE result = 'failed') = 'it has no "rule"', 'put aside: ' || r;
  PERFORM soar2.buffer_sent(jsonb_build_object('holder', 'run-11', 'ids', t->'ids', 'status', 200));
  r := soar2.buffer_ingest(pg_temp.normal('[{"alert":{"n":501,"rule":{"id":"9501","level":3}}}]') #- '{alerts,0,buffer_id}');
  ASSERT (r->>'taken')::int = 1 AND r->'results'->0->>'status' IN ('new', 'updated'), 'a direct alert is taken: ' || r;
  BEGIN
    PERFORM soar2.buffer_ingest(pg_temp.normal('[{"alert":{"n":502,"rule":{"id":"9502","level":3}}}]', 502) #- '{alerts,0,buffer_id}');
    RAISE EXCEPTION 'not reached' USING ERRCODE = 'P0004';
  EXCEPTION WHEN data_exception THEN NULL;
  END;
  r := soar2.buffer_ingest('{"alerts":[]}');
  ASSERT (r->>'ok')::boolean AND r ? 'kick', 'an empty batch still means "look for work now"';
  RAISE NOTICE 'ok  no alert, direct alerts, empty batch';

  -- 11 an alert the pipeline breaks on: the others go first, it is tried again on its own, and put aside in the end
  PERFORM soar2.buffer_store(json_build_array(pg_temp.alert(601), pg_temp.alert(602), pg_temp.alert(603)));
  v_txt := '';
  FOR i IN 1..20 LOOP                                     -- everything with 601 in it fails
    UPDATE soar2.lease SET lease_until = now() - interval '1 second' WHERE name = 'buffer';
    t := soar2.buffer_take('run-12');
    EXIT WHEN NOT (t->>'go')::boolean;
    v_txt := v_txt || (t->>'n') || CASE WHEN t->>'batch' LIKE '%"n" : 601%' OR t->>'batch' LIKE '%"n":601%' THEN '! ' ELSE ' ' END;
    IF right(v_txt, 2) = '! ' THEN
      r := soar2.buffer_sent(jsonb_build_object('holder', 'run-12', 'ids', t->'ids', 'status', 500, 'said', 'Error in workflow'));
    ELSE
      PERFORM soar2.buffer_ingest(pg_temp.normal(t->>'batch'));
      r := soar2.buffer_sent(jsonb_build_object('holder', 'run-12', 'ids', t->'ids', 'status', 200));
    END IF;
  END LOOP;
  ASSERT v_txt ~ '^3! ([32]! )+1! 1 1 $' AND t->>'why' = 'nothing waiting', 'found alone, and the others went through: ' || v_txt || (t - 'batch');
  s := soar2.buffer_status();
  ASSERT (s->>'waiting')::int = 1 AND (s->>'trouble')::int = 1 AND (s->>'fails')::int = 0 AND (s->>'behind_sec')::int = 0, 'it still waits: ' || s;
  ASSERT NOT EXISTS (SELECT 1 FROM soar2.health_problems() x WHERE x.problem = 'buffer'), 'and is no reason for an alarm';
  FOR i IN 2..5 LOOP
    UPDATE soar2.buffer SET try_at = now() - interval '1 second', trouble_at = now() - interval '1 hour' WHERE tries > 0 AND done_at IS NULL;
    UPDATE soar2.lease SET lease_until = now() - interval '1 second' WHERE name = 'buffer';
    ASSERT (SELECT tries FROM soar2.buffer WHERE tries > 0 AND done_at IS NULL) = i - 1, 'counted';
    t := soar2.buffer_take('run-12');
    ASSERT (t->>'n')::int = 1, 'tried again on its own when it is due';
    r := soar2.buffer_sent(jsonb_build_object('holder', 'run-12', 'ids', t->'ids', 'status', CASE WHEN i = 3 THEN 0 ELSE 500 END, 'said', 'Error in workflow', 'error', CASE WHEN i = 3 THEN 'timeout of 60000ms exceeded' END));
  END LOOP;
  ASSERT (SELECT count(*) FROM soar2.buffer WHERE result = 'failed' AND error LIKE 'the pipeline breaks on it: %(500): Error in workflow') = 1 AND (soar2.buffer_status()->>'waiting')::int = 0, 'put aside: ' || r;
  ASSERT soar2.buffer_retry() > 0 AND NOT EXISTS (SELECT 1 FROM soar2.buffer WHERE tries > 0 AND done_at IS NULL), 'tried again like a new one';
  UPDATE soar2.lease SET lease_until = now() - interval '1 second' WHERE name = 'buffer';
  UPDATE soar2.state SET value = value || '{"fails":0}' WHERE key = 'buffer';
  t := soar2.buffer_take('run-12');
  PERFORM soar2.buffer_ingest(jsonb_build_object('alerts', '[]'::jsonb, 'skipped', (SELECT jsonb_agg(jsonb_build_object('buffer_id', x, 'why', 'not needed any more')) FROM jsonb_array_elements(t->'ids') x)));
  PERFORM soar2.buffer_sent(jsonb_build_object('holder', 'run-12', 'ids', t->'ids', 'status', 200));
  RAISE NOTICE 'ok  an alert that breaks the pipeline steps behind the others and is put aside in the end';

  -- a pipeline that is away is never blamed on an alert
  PERFORM soar2.buffer_store(pg_temp.alert(604));
  FOR i IN 1..15 LOOP
    UPDATE soar2.lease SET lease_until = now() - interval '1 second' WHERE name = 'buffer';
    t := soar2.buffer_take('run-12');
    r := soar2.buffer_sent(jsonb_build_object('holder', 'run-12', 'ids', t->'ids') || (ARRAY['{"status":404}', '{"status":403}', '{"error":"connect ECONNREFUSED 172.18.0.5:5678"}'])[1 + i % 3]::jsonb);
  END LOOP;
  ASSERT (SELECT tries FROM soar2.buffer WHERE done_at IS NULL) = 0, 'not counted: ' || r;
  UPDATE soar2.lease SET lease_until = now() - interval '1 second' WHERE name = 'buffer';
  t := soar2.buffer_take('run-12');
  PERFORM soar2.buffer_ingest(pg_temp.normal(t->>'batch'));
  PERFORM soar2.buffer_sent(jsonb_build_object('holder', 'run-12', 'ids', t->'ids', 'status', 200));
  ASSERT (soar2.buffer_status()->>'waiting')::int = 0, 'through: ' || soar2.buffer_status();
  RAISE NOTICE 'ok  a pipeline that is away is not blamed on the alerts';

  -- 12 size limit: at most buffer_batch_kb, a larger single alert goes alone
  UPDATE soar2.config SET value = '4' WHERE name = 'buffer_batch_kb';
  PERFORM soar2.buffer_store((SELECT json_agg(json_build_object('n', g, 'rule', json_build_object('id', '9' || g, 'level', 3), 'full_log', repeat('x', CASE g WHEN 704 THEN 9000 ELSE 1200 END))) FROM generate_series(701, 706) g));
  v_txt := '';
  FOR i IN 1..10 LOOP
    t := soar2.buffer_take('run-13');
    EXIT WHEN NOT (t->>'go')::boolean;
    v_txt := v_txt || (t->>'n') || ' ';
    PERFORM soar2.buffer_ingest(pg_temp.normal(t->>'batch'));
    PERFORM soar2.buffer_sent(jsonb_build_object('holder', 'run-13', 'ids', t->'ids', 'status', 200));
  END LOOP;
  ASSERT v_txt = '3 1 2 ', 'batches of: ' || v_txt;
  RAISE NOTICE 'ok  batches are limited by size';

  -- 13 paused: stored, not sent
  UPDATE soar2.stage SET enabled = false WHERE stage = 'buffer';
  r := soar2.buffer_store(pg_temp.alert(801));
  ASSERT (r->>'stored')::int = 1 AND NOT (r->>'kick')::boolean AND (soar2.buffer_take('run-14')->>'why') = 'paused', 'paused';
  UPDATE soar2.buffer SET received_at = now() - interval '20 minutes' WHERE done_at IS NULL;
  SELECT * INTO p FROM soar2.health_problems() x WHERE x.problem = 'buffer:paused';
  ASSERT p.title = '1 alert waits: sending is paused', 'says so: ' || p::text;
  ASSERT NOT (soar2.buffer_store('[]')->>'kick')::boolean, 'an empty request does not end the pause';
  UPDATE soar2.stage SET enabled = true WHERE stage = 'buffer';
  ASSERT (soar2.buffer_store('[]')->>'kick')::boolean AND NOT (soar2.buffer_store('[]')->>'kick')::boolean, 'after the pause an empty request starts the sender, once';
  t := soar2.buffer_take('run-15');
  PERFORM soar2.buffer_ingest(pg_temp.normal(t->>'batch'));
  PERFORM soar2.buffer_sent(jsonb_build_object('holder', 'run-15', 'ids', t->'ids', 'status', 200));
  ASSERT NOT (soar2.buffer_store('[]')->>'kick')::boolean, 'nothing waits, nothing to start';
  RAISE NOTICE 'ok  paused: alerts are stored and wait, and go on at once afterwards';

  -- 14 clean-up: what went through goes, what waits or could not be read stays
  PERFORM soar2.buffer_store(json_build_array(pg_temp.alert(901), pg_temp.alert(902)));
  UPDATE soar2.buffer SET received_at = now() - interval '9 days';
  SELECT count(*) INTO v_n FROM soar2.buffer WHERE result <> 'failed';
  ASSERT v_n > 40, 'there is something to clean: ' || v_n;
  ASSERT soar2.buffer_tidy() = v_n, 'older than buffer_keep_days';
  ASSERT (SELECT count(*) FILTER (WHERE done_at IS NULL) = 2 AND count(*) FILTER (WHERE result = 'failed') = 2 AND count(*) = 4 FROM soar2.buffer), 'the waiting ones and the failed ones stay: ' || (SELECT string_agg(COALESCE(result, 'waiting'), ',') FROM soar2.buffer);
  PERFORM soar2.buffer_store((SELECT json_agg(pg_temp.alert(g)) FROM generate_series(1001, 1050) g));
  UPDATE soar2.buffer SET done_at = now(), result = 'new' WHERE received_at > now() - interval '1 day';
  UPDATE soar2.config SET value = '30' WHERE name = 'buffer_keep_max';
  ASSERT soar2.buffer_tidy() = 20, 'at most buffer_keep_max';
  ASSERT (SELECT count(*) FROM soar2.buffer WHERE result = 'new') = 30, 'the newest ones stay';
  ASSERT (SELECT count(*) FROM soar2.buffer WHERE done_at IS NULL) = 2, 'the waiting ones always stay';
  ASSERT (soar2.retention() ? 'alerts'), 'part of the hourly clean-up';
  RAISE NOTICE 'ok  clean-up never touches what waits';

  -- 15 the numbers of the day add up
  s := soar2.buffer_status();
  SELECT COALESCE(sum(n), 0) INTO v_n FROM soar2.buffer_day;
  ASSERT (s->>'received_today')::int = v_n + (SELECT count(*) FROM soar2.buffer WHERE done_at IS NULL AND received_at >= date_trunc('day', now())), 'received = done + waiting: ' || s;
  ASSERT (s->>'received_today')::int = (s->>'done_today')::int + (s->>'failed_today')::int + (SELECT count(*) FROM soar2.buffer WHERE done_at IS NULL AND received_at >= date_trunc('day', now())), 'adds up: ' || s;
  RAISE NOTICE 'ok  the numbers add up';
END $$;
ROLLBACK;
\echo BUFFER TEST PASSED
