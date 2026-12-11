-- SOAR v2 · 016 alert buffer: every alert from Wazuh is stored first and handed to the pipeline in batches.
--   Wazuh → workflow "Wazuh SOAR Pipeline · Alert Buffer" → buffer_store() → 200 OK
--   buffer_take() → one batch → webhook "Wazuh alerts" of the pipeline → buffer_ingest() → buffer_sent()
--   * Wazuh gets its "200 OK" only after the alert is stored. An alert is marked as done in the same transaction that puts it into
--     the pipeline: whatever stops or restarts in between, none is lost and none is counted twice.
--   * One batch at a time, and the next one only when the pipeline has answered: a flood makes the buffer longer, never the load higher.
--   * An alert that cannot be read is put aside with the reason and can be tried again (buffer_retry). One on which the pipeline breaks steps
--     behind the others and is tried again on its own. Neither ever holds up the rest.
--   * What still waits is never deleted.
-- Idempotent.

BEGIN;

CREATE TABLE IF NOT EXISTS soar2.buffer (
  id          bigint GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
  received_at timestamptz NOT NULL DEFAULT clock_timestamp(),
  fast        boolean NOT NULL DEFAULT false,           -- critical rule level: overtakes the others
  tenant      text    NOT NULL DEFAULT '',              -- header X-Tenant-Id of the request
  alert       json    NOT NULL,                         -- as it was sent; json also takes what jsonb refuses (\u0000, half an emoji)
  done_at     timestamptz,                              -- empty = still waiting
  result      text,                                     -- new | updated | duplicate | failed
  error       text,                                     -- why it could not be read
  tries       int         NOT NULL DEFAULT 0,           -- how often the pipeline broke on this alert alone: it then waits behind the others,
  try_at      timestamptz,                              -- is tried again at this time,
  trouble_at  timestamptz                               -- and this is since when
);
CREATE INDEX IF NOT EXISTS buffer_waiting  ON soar2.buffer (fast DESC, id) WHERE done_at IS NULL AND tries = 0;
CREATE INDEX IF NOT EXISTS buffer_trouble  ON soar2.buffer (try_at) WHERE done_at IS NULL AND tries > 0;
CREATE INDEX IF NOT EXISTS buffer_failed   ON soar2.buffer (id) WHERE result = 'failed';
CREATE INDEX IF NOT EXISTS buffer_received ON soar2.buffer (received_at);
ALTER TABLE soar2.buffer SET (autovacuum_vacuum_scale_factor = 0.05, autovacuum_analyze_scale_factor = 0.05);

-- batches that name themselves (header X-Soar-Batch): sent twice, stored once
CREATE TABLE IF NOT EXISTS soar2.buffer_delivery (
  delivery    text PRIMARY KEY,
  received_at timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS buffer_delivery_received ON soar2.buffer_delivery (received_at);

-- what became of the alerts, per day on which they arrived
CREATE TABLE IF NOT EXISTS soar2.buffer_day (
  day    date NOT NULL,
  result text NOT NULL,
  n      bigint NOT NULL DEFAULT 0,
  PRIMARY KEY (day, result)
);

INSERT INTO soar2.stage (stage, enabled, max_inflight, batch_size, lease_sec, dry_run, note) VALUES
  ('buffer', true, 1, 200, 90, false, 'alert buffer: alerts per batch; off = alerts are only stored, nothing is sent on')
ON CONFLICT (stage) DO NOTHING;

INSERT INTO soar2.config (name, value, note) VALUES
  ('pipeline_webhook_path', '', 'mirror of the "Wazuh alerts" node path: where the alert buffer sends its batches'),
  ('n8n_internal_url', 'http://n8n:5678', 'how the alert buffer reaches the pipeline inside Docker'),
  ('buffer_batch_kb', '1024', 'a batch is at most this large; a single larger alert goes alone'),
  ('buffer_timeout_ms', '60000', 'how long the pipeline may take for one batch'),
  ('buffer_keep_days', '7', 'alerts that went through are kept this long in the buffer, as they were sent'),
  ('buffer_keep_max', '200000', 'and at most this many of them')
ON CONFLICT (name) DO NOTHING;
UPDATE soar2.config SET note = 'mirror of the "Alerts from Wazuh" node path in the alert buffer: the address Wazuh uses (set it in that node, then redeploy)'
 WHERE name = 'alert_webhook_path' AND note LIKE 'mirror of the "Wazuh alerts" node%';

-- ─── storing ────────────────────────────────────────────────────────────────
-- rule level of an alert as it was sent. Postgres cannot read into a json text that holds \u0000 or half an emoji: then it looks again without them
CREATE OR REPLACE FUNCTION soar2.buffer_level(p json)
RETURNS int LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
  RETURN COALESCE(soar2.safe_num(btrim(COALESCE(p->'rule'->'level', p->'all_fields'->'rule'->'level')::text, '"'))::int, 0);
EXCEPTION WHEN OTHERS THEN
  BEGIN
    p := regexp_replace(p::text, '\\u(0000|[dD][89a-fA-F][0-9a-fA-F]{2})', '', 'g')::json;
    RETURN COALESCE(soar2.safe_num(btrim(COALESCE(p->'rule'->'level', p->'all_fields'->'rule'->'level')::text, '"'))::int, 0);
  EXCEPTION WHEN OTHERS THEN RETURN 0;                  -- it waits its turn like the others
  END;
END $$;

-- One request of Wazuh: one alert or an array of them. Returns {ok, stored, kick}; kick = start the sender now.
-- An empty request stores nothing, but also starts the sender when alerts wait: that is how the Control Panel goes on after a pause.
CREATE OR REPLACE FUNCTION soar2.buffer_store(p_body json, p_tenant text DEFAULT '', p_delivery text DEFAULT '')
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
  n int := 0;
  v_kick boolean := false;
  v_fast int := COALESCE(soar2.safe_num(soar2.cfg('intake_rules', '{}')::jsonb->'severity_levels'->>'critical')::int, 12);
BEGIN
  IF btrim(COALESCE(p_delivery, '')) <> '' THEN
    INSERT INTO soar2.buffer_delivery (delivery) VALUES (left(btrim(p_delivery), 200)) ON CONFLICT (delivery) DO NOTHING;
    IF NOT FOUND THEN RETURN jsonb_build_object('ok', true, 'stored', 0, 'known', true, 'kick', false); END IF;
  END IF;

  INSERT INTO soar2.buffer (fast, tenant, alert)
  SELECT soar2.buffer_level(a) >= v_fast, left(COALESCE(p_tenant, ''), 100), a
    FROM json_array_elements(CASE WHEN json_typeof(p_body) = 'array' THEN p_body ELSE json_build_array(p_body) END) a
   WHERE p_body IS NOT NULL AND regexp_replace(left(a::text, 40), '\s', '', 'g') NOT IN ('{}', '[]', '""', 'null');      -- an empty request only asks whether the address works
  GET DIAGNOSTICS n = ROW_COUNT;

  IF (n > 0 OR soar2.buffer_due()) AND EXISTS (SELECT 1 FROM soar2.stage WHERE stage = 'buffer' AND enabled) THEN
    -- Nobody is sending (and no pause after an error)? Then this request starts the sender, and the next ones need not. This also locks the row,
    -- which the sender locks before it looks whether more is waiting: either it sees these alerts, or this request finds it free.
    INSERT INTO soar2.lease AS l (name, holder, lease_until) VALUES ('buffer', 'called', clock_timestamp() + interval '5 seconds')
    ON CONFLICT (name) DO UPDATE SET holder = EXCLUDED.holder, lease_until = EXCLUDED.lease_until
     WHERE l.holder IS NULL OR l.lease_until < clock_timestamp();
    v_kick := FOUND;
  END IF;
  RETURN jsonb_build_object('ok', true, 'stored', n, 'kick', v_kick);
END $$;

-- ─── sending ────────────────────────────────────────────────────────────────
-- is there anything to send now?
CREATE OR REPLACE FUNCTION soar2.buffer_due()
RETURNS boolean LANGUAGE sql VOLATILE AS $$
  SELECT EXISTS (SELECT 1 FROM soar2.buffer WHERE done_at IS NULL AND tries = 0)
      OR EXISTS (SELECT 1 FROM soar2.buffer WHERE done_at IS NULL AND tries > 0 AND try_at <= clock_timestamp())
$$;

-- The next batch: {go, url, timeout_ms, holder, n, ids, batch}. batch is the JSON text of [{buffer_id, received_at, tenant, alert}, …].
-- One sender at a time; after an error it waits (buffer_sent) and then tries with half as many alerts, so that one that breaks a batch ends up alone.
-- Such an alert (tries > 0) goes on its own, and only when no others wait.
CREATE OR REPLACE FUNCTION soar2.buffer_take(p_holder text)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
  st soar2.stage%ROWTYPE;
  l soar2.lease%ROWTYPE;
  v_fails int := COALESCE((soar2.state_get('buffer')->>'fails')::int, 0);
  v_path text := soar2.cfg('pipeline_webhook_path', '');
  v_kb numeric := GREATEST(soar2.cfg_num('buffer_batch_kb', 1024), 1);
  v_size int; v_ids bigint[]; v_batch text;
BEGIN
  IF COALESCE((soar2.state_get('heartbeat:dispatch:buffer')->>'at')::timestamptz, '-infinity') < now() - interval '1 minute' THEN
    PERFORM soar2.state_set('heartbeat:dispatch:buffer', jsonb_build_object('at', now()));            -- a sign of life for the Control Panel
  END IF;
  SELECT * INTO st FROM soar2.stage WHERE stage = 'buffer';
  IF NOT FOUND OR NOT st.enabled THEN RETURN '{"go":false,"why":"paused"}'; END IF;
  SELECT * INTO l FROM soar2.lease WHERE name = 'buffer';
  IF FOUND AND l.holder <> 'called' AND l.lease_until >= clock_timestamp() THEN RETURN '{"go":false,"why":"busy"}'; END IF;

  v_size := GREATEST(1, st.batch_size / (2 ^ LEAST(v_fails, 20))::int);
  FOR i IN 1..2 LOOP
    WITH f AS MATERIALIZED (
      SELECT b.id, b.fast FROM soar2.buffer b WHERE b.done_at IS NULL AND b.tries = 0 ORDER BY b.fast DESC, b.id LIMIT v_size
    ), p AS (
      SELECT * FROM f
      UNION ALL
      (SELECT b.id, b.fast FROM soar2.buffer b WHERE b.done_at IS NULL AND b.tries > 0 AND b.try_at <= clock_timestamp() AND NOT EXISTS (SELECT 1 FROM f) ORDER BY b.try_at LIMIT 1)
    ), w AS (
      SELECT b.id, b.fast, '{"buffer_id":' || b.id || ',"received_at":"' || to_char(b.received_at AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"')
             || '","tenant":' || to_json(b.tenant)::text || ',"alert":' || b.alert::text || '}' AS t
        FROM p JOIN soar2.buffer b USING (id)
    ), s AS (
      SELECT id, t, row_number() OVER o AS n, sum(octet_length(t)) OVER o AS bytes FROM w WINDOW o AS (ORDER BY fast DESC, id)
    )
    SELECT array_agg(s.id ORDER BY s.n), '[' || string_agg(s.t, ',' ORDER BY s.n) || ']' INTO v_ids, v_batch FROM s WHERE s.n = 1 OR s.bytes <= v_kb * 1024;

    IF i = 1 THEN                                       -- the batch is ready: now take the turn (the lock on this row is kept short, storing needs it too)
      INSERT INTO soar2.lease AS x (name, holder, lease_until) VALUES ('buffer', p_holder, clock_timestamp() + make_interval(secs => st.lease_sec))
      ON CONFLICT (name) DO UPDATE SET holder = EXCLUDED.holder, lease_until = EXCLUDED.lease_until
       WHERE x.holder IS NULL OR x.holder = 'called' OR x.lease_until < clock_timestamp();
      IF NOT FOUND THEN RETURN '{"go":false,"why":"busy"}'; END IF;
    END IF;
    EXIT WHEN v_ids IS NOT NULL;
    IF i = 2 OR NOT soar2.buffer_due() THEN                                                           -- looked again with the row locked: really nothing
      UPDATE soar2.lease SET holder = NULL, lease_until = '-infinity' WHERE name = 'buffer' AND holder = p_holder;
      RETURN '{"go":false,"why":"nothing waiting"}';
    END IF;
  END LOOP;
  IF v_path = '' THEN
    RETURN soar2.buffer_sent(jsonb_build_object('holder', p_holder, 'ids', to_jsonb(v_ids), 'error', 'the address of the pipeline is not known: deploy the workflows again'))
           || '{"go":false,"why":"no address"}';
  END IF;
  RETURN jsonb_build_object('go', true, 'holder', p_holder, 'n', cardinality(v_ids), 'ids', to_jsonb(v_ids), 'batch', v_batch, 'started', extract(epoch FROM clock_timestamp()),
    'url', rtrim(soar2.cfg('n8n_internal_url', 'http://n8n:5678'), '/') || '/webhook/' || v_path, 'timeout_ms', soar2.cfg_num('buffer_timeout_ms', 60000));
END $$;

-- What became of a batch: p = {holder, ids, started, status, said, error}. Not the answer counts, but whether the pipeline has marked the alerts as
-- done: an answer that got lost is no failure, and "200 OK" without the work done is one. Returns {ok, more}; more = start the next run now.
CREATE OR REPLACE FUNCTION soar2.buffer_sent(p jsonb)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
  v_ids bigint[] := ARRAY(SELECT x::bigint FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(p->'ids') = 'array' THEN p->'ids' ELSE '[]'::jsonb END) x);
  s jsonb := COALESCE(soar2.state_get('buffer'), '{}'::jsonb);
  v_status int := COALESCE(soar2.safe_num(p->>'status')::int, 0);
  v_left int; v_fails int; v_more boolean; v_err text; v_wait numeric;
BEGIN
  SELECT count(*) INTO v_left FROM soar2.buffer WHERE id = ANY (v_ids) AND done_at IS NULL;

  IF v_left = 0 THEN
    PERFORM soar2.state_set('buffer', (s - '{error,status,next_try,since}'::text[]) || jsonb_build_object('fails', 0, 'last_ok', clock_timestamp(), 'batch', cardinality(v_ids),
      'ms', round(1000 * (extract(epoch FROM clock_timestamp()) - COALESCE(soar2.safe_num(p->>'started'), extract(epoch FROM clock_timestamp()))))));
    -- first lock the row, then look: an alert that is being stored at this moment is either visible here, or finds the sender free and starts it
    PERFORM 1 FROM soar2.lease WHERE name = 'buffer' AND holder = p->>'holder' FOR UPDATE;
    IF NOT FOUND THEN RETURN '{"ok":true,"more":false}'; END IF;                                      -- this run took too long and another one has the turn
    v_more := soar2.buffer_due() AND EXISTS (SELECT 1 FROM soar2.stage WHERE stage = 'buffer' AND enabled);
    UPDATE soar2.lease SET holder = CASE WHEN v_more THEN 'called' END, lease_until = CASE WHEN v_more THEN clock_timestamp() + interval '10 seconds' ELSE '-infinity' END
     WHERE name = 'buffer';
    RETURN jsonb_build_object('ok', true, 'more', v_more);
  END IF;

  v_fails := COALESCE((s->>'fails')::int, 0) + 1;
  v_err := CASE
    WHEN COALESCE(p->>'error', '') <> '' THEN p->>'error'
    WHEN v_status = 404 THEN 'the pipeline does not listen at its address (404): its workflow is switched off, or the path of "Wazuh alerts" was changed'
    WHEN v_status IN (401, 403) THEN 'the pipeline refuses the secret (' || v_status || '): the nodes "Send batch" and "Wazuh alerts" need the same credential'
    WHEN v_status = 413 THEN 'the batch is too large for n8n (413)'
    WHEN v_status BETWEEN 200 AND 299 THEN 'the pipeline answered, but did not take the alerts: deploy the workflows again'
    WHEN v_status > 0 THEN 'the pipeline answered with an error (' || v_status || ')' || COALESCE(': ' || NULLIF(p->>'said', ''), '')
    ELSE 'n8n did not answer' END;
  -- The pipeline is there, but breaks on this one alert, or never comes back from it: the others go first, and it is tried again on its own (after 1, 2, 5, 10, 30 minutes).
  -- Put aside with the reason when that has happened five times and others went through in the meantime, or it has gone on for a day.
  IF cardinality(v_ids) = 1 AND v_status NOT IN (401, 403, 404) AND v_err !~ 'ECONNREFUSED|ENOTFOUND|EAI_AGAIN|address of the pipeline' THEN
    UPDATE soar2.buffer SET tries = tries + 1, trouble_at = COALESCE(trouble_at, clock_timestamp()), error = left('the pipeline breaks on it: ' || v_err, 500),
           try_at = clock_timestamp() + make_interval(mins => (ARRAY[1, 2, 5, 10, 30])[LEAST(tries + 1, 5)])
     WHERE id = v_ids[1] AND done_at IS NULL;
    WITH u AS (
      UPDATE soar2.buffer SET done_at = clock_timestamp(), result = 'failed' WHERE id = v_ids[1] AND done_at IS NULL AND tries >= 5
         AND (trouble_at < COALESCE((s->>'last_ok')::timestamptz, '-infinity') OR trouble_at < now() - interval '1 day') RETURNING received_at
    )
    INSERT INTO soar2.buffer_day AS d (day, result, n) SELECT received_at::date, 'failed', count(*) FROM u GROUP BY 1
    ON CONFLICT (day, result) DO UPDATE SET n = d.n + EXCLUDED.n;
  END IF;
  v_wait := (ARRAY[2, 2, 3, 3, 5, 5, 5, 10, 20, 40, 60])[LEAST(v_fails, 11)];
  PERFORM soar2.state_set('buffer', s || jsonb_build_object('fails', v_fails, 'error', left(v_err, 500), 'status', v_status, 'failed_at', now(),
    'since', CASE WHEN v_fails = 1 THEN to_jsonb(now()) ELSE COALESCE(s->'since', to_jsonb(now())) END, 'next_try', now() + make_interval(secs => v_wait::double precision)));
  UPDATE soar2.lease SET holder = 'waiting', lease_until = clock_timestamp() + make_interval(secs => v_wait::double precision) WHERE name = 'buffer' AND holder = p->>'holder';
  RETURN jsonb_build_object('ok', false, 'more', false, 'error', v_err, 'left', v_left, 'next_try_sec', v_wait);
END $$;

-- ─── into the pipeline ──────────────────────────────────────────────────────
-- Called by the pipeline (node "Ingest") with p = {alerts: normalized alerts, skipped: [{buffer_id, why}]}. Alerts from the buffer carry their buffer_id;
-- those posted straight to the pipeline have none and are taken as they come.
CREATE OR REPLACE FUNCTION soar2.buffer_ingest(p jsonb)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
  v_alerts  jsonb := CASE WHEN jsonb_typeof(p->'alerts')  = 'array' THEN p->'alerts'  ELSE '[]'::jsonb END;
  v_skipped jsonb := CASE WHEN jsonb_typeof(p->'skipped') = 'array' THEN p->'skipped' ELSE '[]'::jsonb END;
  v_ids bigint[]; v_todo bigint[] := '{}';
  v_new jsonb; r jsonb; one jsonb; a jsonb; v_results jsonb := '[]'::jsonb; v_kick boolean := false;
  v_failed int := 0;
BEGIN
  -- the alerts of the buffer that still wait. A batch that arrives twice waits here for its twin, and then finds nothing left to do
  v_ids := ARRAY(SELECT DISTINCT (x->>'buffer_id')::bigint FROM jsonb_array_elements(v_alerts || v_skipped) x WHERE x->>'buffer_id' IS NOT NULL);
  IF cardinality(v_ids) > 0 THEN
    v_todo := ARRAY(SELECT b.id FROM soar2.buffer b WHERE b.id = ANY (v_ids) AND b.done_at IS NULL ORDER BY b.id FOR UPDATE);
  END IF;
  SELECT COALESCE(jsonb_agg(t.x ORDER BY t.n), '[]'::jsonb) INTO v_new
    FROM jsonb_array_elements(v_alerts) WITH ORDINALITY t(x, n)
   WHERE t.x->>'buffer_id' IS NULL OR (t.x->>'buffer_id')::bigint = ANY (v_todo);

  BEGIN
    r := soar2.ingest(v_new);
  EXCEPTION WHEN data_exception OR integrity_constraint_violation OR program_limit_exceeded THEN
    -- one alert breaks the batch: one by one, and only that one is put aside. Any other error is not the alerts' fault and ends this run: they keep waiting
    IF EXISTS (SELECT 1 FROM jsonb_array_elements(v_new) x WHERE x->>'buffer_id' IS NULL) THEN RAISE; END IF;         -- posted directly: the sender must hear about it
    FOR a IN SELECT x FROM jsonb_array_elements(v_new) x LOOP
      BEGIN
        one := soar2.ingest(jsonb_build_array(a));
        v_results := v_results || (one->'results');
        v_kick := v_kick OR COALESCE((one->>'kick')::boolean, false);
      EXCEPTION WHEN data_exception OR integrity_constraint_violation OR program_limit_exceeded THEN
        v_results := v_results || jsonb_build_object('alert_id', a->>'alert_id', 'status', 'failed', 'error', left(SQLERRM, 500));
      END;
    END LOOP;
    r := jsonb_build_object('results', v_results, 'kick', v_kick, 'storm', soar2.storm_active());
  END;

  IF cardinality(v_todo) > 0 THEN
    WITH m AS (
      SELECT (t.x->>'buffer_id')::bigint AS id, q.res->>'status' AS result, q.res->>'error' AS error
        FROM jsonb_array_elements(v_new) WITH ORDINALITY t(x, n) JOIN jsonb_array_elements(r->'results') WITH ORDINALITY q(res, n) ON q.n = t.n
       WHERE t.x->>'buffer_id' IS NOT NULL
      UNION ALL
      SELECT DISTINCT ON (1) (x->>'buffer_id')::bigint, 'failed', left(COALESCE(x->>'why', 'this is not a Wazuh alert'), 500)
        FROM jsonb_array_elements(v_skipped) x WHERE (x->>'buffer_id')::bigint = ANY (v_todo)
    ), u AS (
      UPDATE soar2.buffer b SET done_at = clock_timestamp(), result = m.result, error = m.error FROM m WHERE b.id = m.id RETURNING b.received_at::date AS day, b.result
    ), d AS (
      INSERT INTO soar2.buffer_day AS d (day, result, n) SELECT u.day, u.result, count(*) FROM u GROUP BY 1, 2
      ON CONFLICT (day, result) DO UPDATE SET n = d.n + EXCLUDED.n)
    SELECT count(*) FILTER (WHERE u.result = 'failed') INTO v_failed FROM u;
  END IF;

  -- the single results are only for reading in n8n: leave them out of a large batch
  RETURN CASE WHEN jsonb_array_length(r->'results') <= 25 THEN r ELSE r - 'results' END
      || jsonb_build_object('ok', true, 'taken', jsonb_array_length(v_new), 'known', cardinality(v_ids) - cardinality(v_todo),
                            'failed', v_failed, 'skipped', jsonb_array_length(v_skipped));
END $$;

-- alerts that could not be read: once more (the Control Panel, and every deploy, because a new version may read them)
CREATE OR REPLACE FUNCTION soar2.buffer_retry()
RETURNS int LANGUAGE sql AS $$
  WITH u AS (
    UPDATE soar2.buffer SET done_at = NULL, result = NULL, error = NULL, tries = 0, try_at = NULL, trouble_at = NULL WHERE result = 'failed' RETURNING received_at::date AS day
  ), d AS (
    UPDATE soar2.buffer_day b SET n = GREATEST(b.n - x.n, 0) FROM (SELECT day, count(*) AS n FROM u GROUP BY 1) x WHERE b.day = x.day AND b.result = 'failed')
  SELECT count(*)::int FROM u
$$;

-- hourly (soar2.retention): alerts that went through are kept for a while as they were sent, the waiting ones always
CREATE OR REPLACE FUNCTION soar2.buffer_tidy()
RETURNS int LANGUAGE plpgsql AS $$
DECLARE n int; v int; v_keep interval := make_interval(secs => (soar2.cfg_num('buffer_keep_days', 7) * 86400)::double precision);
BEGIN
  DELETE FROM soar2.buffer WHERE received_at < now() - v_keep AND done_at IS NOT NULL AND result <> 'failed';
  GET DIAGNOSTICS n = ROW_COUNT;
  DELETE FROM soar2.buffer WHERE id <= (SELECT max(id) FROM soar2.buffer) - soar2.cfg_num('buffer_keep_max', 200000)::bigint AND done_at IS NOT NULL AND result <> 'failed';
  GET DIAGNOSTICS v = ROW_COUNT;
  n := n + v;
  DELETE FROM soar2.buffer WHERE result = 'failed' AND done_at < now() - make_interval(days => soar2.cfg_num('retention_alert_days', 90)::int);
  GET DIAGNOSTICS v = ROW_COUNT;
  DELETE FROM soar2.buffer_delivery WHERE received_at < now() - GREATEST(v_keep, interval '7 days');
  DELETE FROM soar2.buffer_day WHERE day < now() - interval '400 days';
  RETURN n + v;
END $$;

-- ─── how is it going? ───────────────────────────────────────────────────────
CREATE OR REPLACE FUNCTION soar2.buffer_status()
RETURNS jsonb LANGUAGE sql STABLE AS $$
  WITH w AS (
    SELECT count(*) AS n, count(*) FILTER (WHERE received_at >= date_trunc('day', now())) AS today, min(received_at) FILTER (WHERE tries = 0) AS oldest,
           count(*) FILTER (WHERE tries > 0) AS trouble FROM soar2.buffer WHERE done_at IS NULL
  ), d AS (
    SELECT COALESCE(sum(n), 0) AS n, COALESCE(sum(n) FILTER (WHERE result = 'duplicate'), 0) AS repeats, COALESCE(sum(n) FILTER (WHERE result = 'failed'), 0) AS failed
      FROM soar2.buffer_day WHERE day = now()::date
  ), l AS (
    SELECT holder, lease_until FROM soar2.lease WHERE name = 'buffer'
  ), s AS (
    SELECT COALESCE(soar2.state_get('buffer'), '{}'::jsonb) AS v
  )
  SELECT jsonb_build_object(
    'on', COALESCE((SELECT enabled FROM soar2.stage WHERE stage = 'buffer'), false), 'batch_size', (SELECT batch_size FROM soar2.stage WHERE stage = 'buffer'),
    'waiting', w.n, 'trouble', w.trouble, 'oldest', w.oldest, 'behind_sec', COALESCE(round(extract(epoch FROM now() - w.oldest)), 0),
    'received_today', d.n + w.today, 'done_today', d.n - d.failed, 'repeats_today', d.repeats, 'failed_today', d.failed,
    'failed', (SELECT count(*) FROM soar2.buffer WHERE result = 'failed'),
    'failed_why', (SELECT error FROM soar2.buffer WHERE result = 'failed' ORDER BY id DESC LIMIT 1),
    'last', (SELECT max(received_at) FROM soar2.buffer), 'last_minute', (SELECT count(*) FROM soar2.buffer WHERE received_at > now() - interval '1 minute'),
    'sending', COALESCE((SELECT holder IS NOT NULL AND holder <> 'waiting' AND lease_until > now() FROM l), false),
    'fails', COALESCE((s.v->>'fails')::int, 0), 'error', s.v->>'error', 'status', s.v->'status', 'since', s.v->'since', 'next_try', s.v->'next_try',
    'last_ok', s.v->'last_ok', 'batch', s.v->'batch', 'ms', s.v->'ms',
    'size_mb', round(pg_total_relation_size('soar2.buffer') / 1048576.0))
  FROM w, d, s
$$;

COMMIT;
