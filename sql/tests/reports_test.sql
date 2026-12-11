-- Report test for 015: the figures of a period, the alerts for the AI, and the whole life of a request.
-- Runs in one transaction and rolls back.
\set ON_ERROR_STOP on
\set AUTOCOMMIT off
-- AUTOCOMMIT off: nothing of this is ever kept, not even when the file is run behind another one that ends with COMMIT
BEGIN;

-- a clean slate inside this transaction
UPDATE soar2.job SET status = 'cancelled' WHERE stage = 'report' AND status IN ('queued', 'running');
UPDATE soar2.report SET status = 'cancelled' WHERE status IN ('queued', 'running');
UPDATE soar2.stage SET enabled = true, dry_run = false WHERE stage IN ('report', 'notify');
INSERT INTO soar2.config (name, value) VALUES ('retention_alert_days', '90') ON CONFLICT (name) DO UPDATE SET value = '90';
DELETE FROM soar2.state WHERE key = 'storm';

-- one day 50 days ago: an SSH attack that worked (BLOCK, open), a scanner (REVIEW, closed), updates (INFO), and something open since before
CREATE TEMP TABLE d AS SELECT date_trunc('day', now() - interval '50 days') AS d0;
DELETE FROM soar2.alert WHERE ts >= (SELECT d0 - interval '3 days' FROM d) AND ts < (SELECT d0 + interval '2 days' FROM d);
UPDATE soar2.incident SET status = 'CLOSED', closed_at = COALESCE(closed_at, now()) WHERE status = 'OPEN';
CREATE FUNCTION pg_temp.inc(p_ref int, p_band text, p_status text, p_cat text, p_at interval, p_flags jsonb DEFAULT '{}', p_ent jsonb DEFAULT '{}', p_ti text DEFAULT 'unknown') RETURNS uuid LANGUAGE sql AS $$
  INSERT INTO soar2.incident (ref, correlation_key, category, severity, band, risk_final, stage, status, flags, entities, ti_verdict, first_seen, last_seen, created_at, closed_at)
  SELECT 910000 + p_ref, 'test|report|' || p_ref, p_cat, 'medium', p_band, CASE p_band WHEN 'BLOCK' THEN 80 WHEN 'REVIEW' THEN 50 ELSE 10 END, 'decided', p_status, p_flags, p_ent, p_ti, d0 + p_at, d0 + p_at + interval '1 hour', d0 + p_at, CASE WHEN p_status <> 'OPEN' THEN d0 + p_at + interval '5 hours' END
    FROM d RETURNING incident_id $$;
CREATE FUNCTION pg_temp.alert(p_inc uuid, p_at interval, p_rule text, p_level int, p_host text, p_ip text, p_user text, p_facts jsonb DEFAULT '{}', p_n int DEFAULT 1, p_cat text DEFAULT 'authentication', p_mitre text[] DEFAULT '{}') RETURNS void LANGUAGE sql AS $$
  INSERT INTO soar2.alert (alert_id, incident_id, ts, received_at, rule_id, rule_level, rule_desc, category, severity, agent_name, src_ip, username, dedup_count, mitre, facts)
  SELECT gen_random_uuid(), p_inc, d0 + p_at, now(), p_rule, p_level, 'rule ' || p_rule, p_cat, CASE WHEN p_level >= 12 THEN 'critical' WHEN p_level >= 10 THEN 'high' WHEN p_level >= 7 THEN 'medium' ELSE 'low' END, p_host, p_ip::inet, p_user, p_n, p_mitre, p_facts FROM d $$;

DO $$
DECLARE
  t0 timestamptz := (SELECT d0 FROM d); f jsonb; a jsonb; r jsonb; j jsonb; n int; v_id bigint; v_job bigint; v text; jobs jsonb; i int;
  ssh uuid := pg_temp.inc(1, 'BLOCK', 'OPEN', 'authentication', '2 hours', '{"auth_failure_seen":true,"auth_success_seen":true}', '{"agents":["web-01"],"ips":["203.0.113.9"],"users":["root","admin","deploy"]}', 'malicious');
  web uuid := pg_temp.inc(2, 'REVIEW', 'CLOSED', 'web_attack', '3 hours', '{}', '{"agents":["portal-01"],"ips":["198.51.100.7"]}');
  upd uuid := pg_temp.inc(3, 'INFO', 'CLOSED', 'other', '4 hours');
  old uuid := pg_temp.inc(4, 'BLOCK', 'OPEN', 'critical', '-60 hours', '{}', '{"agents":["old-01"]}');
BEGIN
  FOR i IN 1..9 LOOP
    PERFORM pg_temp.alert(ssh, make_interval(mins => 120 + i), '5710', 5, 'web-01', '203.0.113.9', 'user' || i, '{"flags":{"auth_failure":true},"groups":["sshd","authentication_failed"]}', CASE WHEN i = 1 THEN 4 ELSE 1 END, 'authentication', ARRAY['T1110']);
  END LOOP;
  PERFORM pg_temp.alert(ssh, '135 minutes', '5715', 3, 'web-01', '203.0.113.9', 'deploy', '{"flags":{"auth_success":true},"groups":["sshd"],"full_log":"Accepted   password\nfor deploy"}', 1, 'authentication', ARRAY['T1078']);
  FOR i IN 1..5 LOOP PERFORM pg_temp.alert(web, make_interval(mins => 180 + i), '31151', 10, 'portal-01', '198.51.100.7', '', jsonb_build_object('url', '/x' || i), 1, 'web_attack'); END LOOP;
  FOR i IN 1..3 LOOP PERFORM pg_temp.alert(upd, make_interval(mins => 240 + i), '2902', 7, 'db-01', NULL, '', '{}', 1, 'other'); END LOOP;
  PERFORM pg_temp.alert(upd, '-5 hours', '2902', 7, 'db-02', NULL, '', '{}', 1, 'other');          -- the day before
  PERFORM pg_temp.alert(old, '-59 hours', '1000', 13, 'old-01', NULL, '', '{}', 1, 'critical');

  -- ── the figures ──
  f := soar2.report_facts(t0, t0 + interval '1 day');
  ASSERT (f->>'alerts')::int = 18, 'alerts: ' || (f->>'alerts');
  ASSERT (f->>'events')::int = 21, 'repeats that were absorbed count: ' || (f->>'events');
  ASSERT (f->>'hosts')::int = 3 AND (f->>'sources')::int = 2 AND (f->>'users')::int = 10, 'hosts, sources, users';
  ASSERT f->'incidents' @> '{"active":3,"new":3,"block":1,"review":1,"info":1,"open":1,"open_block":1,"open_review":0,"open_no_ticket":1,"malicious":1,"login_after_failures":1}', 'incidents: ' || (f->>'incidents');
  ASSERT f->'sure'->'login'->'examples'->0 @> '{"user":"deploy","host":"web-01","ip":"203.0.113.9","fails":12}', 'who got in: ' || (f->'sure'->>'login');
  ASSERT f->'sure'->'intel'->'refs' = '["INC-910001"]', 'known as malicious';
  ASSERT f->'before' @> '{"alerts":1,"events":1,"known":true}', 'the day before: ' || (f->>'before');
  ASSERT (SELECT sum((b->>'n')::int) FROM jsonb_array_elements(f->'bars'->'list') b) = 21 AND jsonb_array_length(f->'bars'->'list') = 24 AND f->'bars'->>'step' = 'hour', 'bars';
  ASSERT f->'severity' = '{"low":13,"high":5,"medium":3}', 'levels: ' || (f->>'severity');
  ASSERT f->'list'->0->>'ref' = '910001' AND jsonb_array_length(f->'list') = 2, 'the list: the open one first, no INFO';
  ASSERT f->'list'->0->>'login_user' = 'deploy', 'the account that got in';
  ASSERT f->'older' @> '{"open":1,"block":1}' AND f->'older'->'list'->0->>'ref' = '910004', 'open from before: ' || (f->'older'->>'open');
  ASSERT f->'gaps'->'silent_hosts' @> '{"n":2}', 'hosts that went silent: ' || (f->'gaps'->>'silent_hosts');
  ASSERT (f->'gaps'->'quiet'->>'hours')::numeric > 19, 'the quiet time';
  ASSERT f->'window'->>'hours_text' = '24 hours' AND soar2.hours_text(168) = '7 days' AND soar2.hours_text(0.5) = '30 minutes' AND soar2.hours_text(34.5) = '34.5 hours', 'hours in words';
  ASSERT soar2.report_facts(t0 - interval '2 days', t0 - interval '1 day')->>'alerts' = '0', 'a period without alerts';
  ASSERT soar2.report_facts(t0, t0 + interval '3 hours')->'bars'->>'step' = '10 minutes' AND soar2.report_facts(t0 - interval '20 days', t0)->'bars'->>'step' = 'day', 'the step follows the length';

  -- what an analyst cleared is no sign of a successful attack; the last word counts
  INSERT INTO soar2.feedback (incident_id, verdict, analyst, created_at) VALUES (ssh, 'benign', 'Ana', t0 + interval '5 hours');
  f := soar2.report_facts(t0, t0 + interval '1 day');
  ASSERT f->'incidents' @> '{"cleared":1,"malicious":0,"login_after_failures":0,"block":1}' AND f->'sure' = '{}' AND f->'list'->0->>'analyst' = 'benign', 'cleared by an analyst: ' || (f->>'incidents') || (f->>'sure');
  INSERT INTO soar2.feedback (incident_id, verdict, analyst, created_at) VALUES (ssh, 'reopen', 'Bo', t0 + interval '6 hours');
  f := soar2.report_facts(t0, t0 + interval '1 day');
  ASSERT f->'incidents' @> '{"cleared":0,"malicious":1,"login_after_failures":1}' AND f->'sure' ? 'login', 'and reopened';
  DELETE FROM soar2.feedback WHERE incident_id = ssh;
  f := soar2.report_facts(t0, t0 + interval '1 day');

  -- ── the alerts for the AI ──
  a := soar2.report_alerts(t0, t0 + interval '1 day', 1000);
  ASSERT jsonb_array_length(a->'rows') = 18 AND jsonb_array_length(a->'times') = 18 AND jsonb_array_length(a->'open') = 18 AND jsonb_array_length(a->'columns') = jsonb_array_length(a->'rows'->0), 'shape';
  ASSERT (SELECT sum(x::int) FROM jsonb_array_elements_text(a->'times') x) = 21 AND (SELECT sum(x::int) FROM jsonb_array_elements_text(a->'open') x) = 10, 'times and open';
  ASSERT EXISTS (SELECT 1 FROM jsonb_array_elements(a->'rows') x WHERE x->>21 = 'Accepted password for deploy' AND x->>18 = 'INC-910001' AND x->>19 = 'BLOCK' AND x->>20 = 'malicious'), 'one line per log, with incident, rating and threat intel';
  ASSERT (SELECT bool_and(p <= q) FROM (SELECT x->>0 AS q, lag(x->>0) OVER (ORDER BY o) AS p FROM jsonb_array_elements(a->'rows') WITH ORDINALITY y(x, o)) z WHERE p IS NOT NULL), 'in the order of time';
  a := soar2.report_alerts(t0, t0 + interval '1 day', 12);
  ASSERT jsonb_array_length(a->'rows') = 12 AND (SELECT count(*) FROM jsonb_array_elements(a->'rows') x WHERE x->>19 = 'BLOCK') = 10 AND (SELECT count(*) FROM jsonb_array_elements(a->'rows') x WHERE x->>19 = 'REVIEW') = 2, 'too many: the most important ones';

  -- ── addresses of the own network: the AI must not call them external or advise to block them ──
  INSERT INTO soar2.config (name, value) VALUES ('lab_testnets_public', 'true') ON CONFLICT (name) DO UPDATE SET value = 'true';
  DELETE FROM soar2.internal_network WHERE cidr && '198.51.100.0/24' OR cidr && '203.0.113.0/24';
  f := soar2.report_facts(t0, t0 + interval '1 day');
  a := soar2.report_alerts(t0, t0 + interval '1 day', 1000);
  ASSERT f->>'sources_inside' = '0' AND a->'inside' = '[]' AND NOT (f->'list'->0->>'inside')::boolean, 'public addresses are not internal: ' || (a->>'inside');
  INSERT INTO soar2.internal_network (cidr, note) VALUES ('203.0.113.9/32', 'test');
  f := soar2.report_facts(t0, t0 + interval '1 day');
  a := soar2.report_alerts(t0, t0 + interval '1 day', 1000);
  ASSERT f->>'sources_inside' = '1' AND a->'inside' = '["203.0.113.9"]' AND (f->'list'->0->>'inside')::boolean AND (f->'sure'->'login'->'examples'->0->>'inside')::boolean, 'one of your own machines: ' || (a->>'inside');
  ASSERT soar2.ip_inside('10.1.2.3') AND NOT soar2.ip_inside('8.8.8.8') AND NOT soar2.ip_inside(NULL), 'private, public, none';

  -- ── the AI triage: each incident once, with its last usable verdict, and nothing about incidents that are gone ──
  INSERT INTO soar2.ai_verdict (incident_id, task, role, evidence, output, status, created_at) VALUES
    (ssh, 'triage', 'triage', '{}', '{"verdict":"needs_review"}', 'ok', t0 + interval '3 hours'), (ssh, 'triage', 'triage', '{}', '{"verdict":"true_positive"}', 'ok', t0 + interval '4 hours'),
    (ssh, 'triage', 'triage', '{}', NULL, 'timeout', t0 + interval '5 hours'), (web, 'triage', 'triage', '{}', NULL, 'error', t0 + interval '5 hours'),
    (NULL, 'triage', 'triage', '{}', '{"verdict":"true_positive"}', 'ok', t0 + interval '3 hours'), (upd, 'triage', 'triage', '{}', '{"verdict":"true_positive"}', 'ok', t0 - interval '3 hours');
  f := soar2.report_facts(t0, t0 + interval '1 day');
  ASSERT f->'ai' = '{"triaged":1,"failed":1,"true_positive":1,"false_positive":0,"needs_review":0}', 'the AI triage: ' || (f->>'ai');

  -- ── asking ──
  ASSERT soar2.report_request('{"from":"lunch"}')->>'code' = 'from' AND soar2.report_request('{"to":"infinity"}')->>'code' = 'to', 'no time';
  ASSERT soar2.report_request(jsonb_build_object('from', now() + interval '1 hour'))->>'code' = 'future', 'not begun';
  ASSERT soar2.report_request(jsonb_build_object('from', t0 + interval '1 day', 'to', t0))->>'code' = 'order', 'the wrong way round';
  ASSERT soar2.report_request(jsonb_build_object('from', t0 - interval '20 days', 'to', t0 + interval '20 days'))->>'code' = 'long', 'too long';
  ASSERT soar2.report_request(jsonb_build_object('from', now() - interval '100 days', 'to', now() - interval '95 days'))->>'code' = 'old', 'nothing left of it';
  UPDATE soar2.stage SET enabled = false WHERE stage = 'report';
  ASSERT soar2.report_request('{"hours":1}')->>'code' = 'off', 'switched off';
  UPDATE soar2.stage SET enabled = true WHERE stage = 'report';
  r := soar2.report_request(jsonb_build_object('from', t0, 'to', t0 + interval '1 day', 'by', ' Ana ', 'source', 'api'));
  v_id := (r->>'report_id')::bigint;
  ASSERT (r->>'ok')::boolean AND (r->>'alerts')::int = 18 AND (r->>'ahead')::int = 0, 'asked: ' || r;
  ASSERT (soar2.report_request(jsonb_build_object('from', t0, 'to', t0 + interval '1 day'))->>'again')::boolean, 'asked twice, made once';
  r := soar2.report_request('{"type":"shift_handover","source":"schedule"}');
  ASSERT (SELECT window_end - window_start FROM soar2.report WHERE id = (r->>'report_id')::bigint) = interval '12 hours', 'a shift is 12 hours';
  ASSERT (SELECT priority FROM soar2.job WHERE stage = 'report' AND payload->>'report_id' = v_id::text) = 1, 'somebody waits for it';
  ASSERT (SELECT array_agg(priority ORDER BY job_id) FROM soar2.job WHERE stage = 'report' AND status = 'queued') = ARRAY[1, 5]::smallint[], 'the schedule can wait';

  -- ── a run: one at a time, the one somebody waits for first ──
  SELECT x.jobs INTO jobs FROM soar2.dispatch('report-t1', '{report}') x;
  v_job := (jobs->0->>'job_id')::bigint;
  ASSERT jobs->0->'payload'->>'report_id' = v_id::text, 'the asked one first';
  ASSERT NOT EXISTS (SELECT 1 FROM soar2.dispatch('report-t2', '{report}')), 'one at a time';
  j := soar2.report_begin(jobs);
  ASSERT j->>'phase' = 'make' AND j->>'by' = 'Ana' AND (j->'facts'->>'alerts')::int = 18 AND jsonb_array_length(j->'alerts'->'rows') = 18 AND NOT (j->>'dry_run')::boolean, 'begin';
  ASSERT j->'indexer_query'->'query'->'bool'->'filter'->0->'range'->'@timestamp' ? 'gte', 'the question for the Wazuh Indexer';
  ASSERT (j->'models') ? 'triage' AND (j->'cfg') ? 'report_max_chunks', 'models and settings';
  ASSERT (soar2.report_step(jsonb_build_object('report_id', v_id, 'job_id', v_job, 'step', 'read', 'part', 1, 'of', 2))->>'go')::boolean, 'go on';
  PERFORM soar2.report_step(jsonb_build_object('report_id', v_id, 'job_id', v_job, 'step', 'read', 'part', 1, 'of', 2, 'key', 'k1', 'note', jsonb_build_object('ok', true, 'notes', '[]'::jsonb)));
  ASSERT (soar2.report_step(jsonb_build_object('report_id', v_id, 'job_id', v_job, 'step', 'read', 'part', 2, 'of', 2, 'failed', true))->>'failed')::int = 1, 'a failed answer is counted';
  ASSERT (SELECT lease_until > now() + interval '10 minutes' FROM soar2.job WHERE job_id = v_job), 'a new lease with every step';

  -- it breaks off: tried again, and what was read is kept
  ASSERT soar2.report_failed(jsonb_build_object('report_id', v_id, 'job_id', v_job, 'error', 'a step failed'))->>'next' = 'retry', 'tried again';
  ASSERT (SELECT status = 'running' AND progress->>'step' = 'retry' FROM soar2.report WHERE id = v_id), 'and says so';
  UPDATE soar2.job SET run_after = now() WHERE job_id = v_job;
  SELECT x.jobs INTO jobs FROM soar2.dispatch('report-t3', '{report}') x;
  j := soar2.report_begin(jobs);
  ASSERT (j->'done_notes') ? 'k1' AND NOT (j->'done_notes') ? 'failed', 'chunks already read are not read again';

  -- finished, but Slack does not answer: only posting is tried again
  ASSERT (soar2.report_save(jsonb_build_object('report_id', v_id, 'job_id', v_job, 'status', 'ok', 'model', 'm', 'stats', j->'facts', 'report', '{"headline":"h","file_name":"f.docx","rating":{"level":"low","word":"Calm"}}'::jsonb, 'message', '{"text":"t","blocks":[]}'::jsonb, 'document', 'UEs=',
            'ai_calls', '[{"task":"report_write","role":"deep","model":"m","status":"ok"}]'::jsonb, 'breakers', '[{"role":"deep","ok":true}]'::jsonb))->>'saved')::boolean, 'saved';
  ASSERT soar2.report_sent(jsonb_build_object('report_id', v_id, 'job_id', v_job, 'delivery', '{"state":"failed","error":"not_in_channel"}'::jsonb))->>'next' = 'retry', 'posting is tried again';
  ASSERT (SELECT status = 'ok' AND delivery->>'state' = 'failed' FROM soar2.report WHERE id = v_id), 'the report itself is fine';
  UPDATE soar2.job SET run_after = now() WHERE job_id = v_job;
  SELECT x.jobs INTO jobs FROM soar2.dispatch('report-t4', '{report}') x;
  j := soar2.report_begin(jobs);
  ASSERT j->>'phase' = 'send' AND j->'message'->>'text' = 't' AND j->>'document' = 'UEs=' AND j->>'file_name' = 'f.docx', 'only posting is left';
  PERFORM soar2.report_sent(jsonb_build_object('report_id', v_id, 'job_id', v_job, 'delivery', '{"state":"sent","channel":"C1","ts":"1.2"}'::jsonb));
  ASSERT (SELECT status FROM soar2.job WHERE job_id = v_job) = 'done' AND (SELECT progress->>'step' FROM soar2.report WHERE id = v_id) = 'done', 'done';

  -- ── for the Control Panel ──
  ASSERT (soar2.reports('{"limit":1}')->'rows'->0->>'id')::bigint > v_id AND jsonb_array_length(soar2.reports()->'rows') >= 2, 'the list, newest first';
  ASSERT soar2.report_get(v_id)->'report'->>'headline' = 'h' AND NOT soar2.report_get(v_id) ? 'document' AND soar2.report_get(v_id, true)->>'document' = 'UEs=' AND (soar2.report_get(v_id)->>'has_file')::boolean, 'one report';
  ASSERT soar2.report_preview((t0)::text, (t0 + interval '1 day')::text) @> '{"alerts":18,"incidents":3}', 'how many alerts';
  r := soar2.report_again(v_id, 'send');
  ASSERT (r->>'ok')::boolean AND (SELECT count(*) FROM soar2.job WHERE stage = 'report' AND status = 'queued' AND payload->>'report_id' = v_id::text) = 1, 'posted again';
  UPDATE soar2.job SET status = 'cancelled' WHERE stage = 'report' AND payload->>'report_id' = v_id::text;
  r := soar2.report_again(v_id, 'make', 'Bo');
  ASSERT (r->>'ok')::boolean AND (r->>'report_id')::bigint <> v_id AND (SELECT requested_by = 'Bo' AND window_start = t0 FROM soar2.report WHERE id = (r->>'report_id')::bigint), 'the same period once more';

  -- cancelled while it runs: the next step says stop
  SELECT x.jobs INTO jobs FROM soar2.dispatch('report-t5', '{report}') x;
  v_id := (jobs->0->'payload'->>'report_id')::bigint; v_job := (jobs->0->>'job_id')::bigint;
  PERFORM soar2.report_begin(jobs);
  r := soar2.report_cancel(v_id);
  ASSERT (r->>'ok')::boolean, 'cancelled';
  r := soar2.report_cancel(v_id);
  ASSERT NOT (r->>'ok')::boolean, 'once';
  ASSERT NOT (soar2.report_step(jsonb_build_object('report_id', v_id, 'job_id', v_job, 'step', 'write'))->>'go')::boolean, 'stop';
  ASSERT NOT (soar2.report_save(jsonb_build_object('report_id', v_id, 'job_id', v_job, 'status', 'ok', 'report', '{}'::jsonb))->>'saved')::boolean, 'nothing is saved any more';
  ASSERT soar2.report_begin(jobs)->>'phase' = 'none', 'and it is not begun again';

  -- given up after three tries
  v_id := (soar2.report_request('{"hours":2}')->>'report_id')::bigint;
  UPDATE soar2.job SET priority = 0 WHERE stage = 'report' AND payload->>'report_id' = v_id::text;
  FOR i IN 1..3 LOOP
    UPDATE soar2.job SET run_after = now() WHERE stage = 'report' AND payload->>'report_id' = v_id::text;
    SELECT x.jobs INTO jobs FROM soar2.dispatch('report-u' || i, '{report}') x;
    v_job := (jobs->0->>'job_id')::bigint;
    PERFORM soar2.report_begin(jobs);
    v := soar2.report_failed(jsonb_build_object('report_id', v_id, 'job_id', v_job, 'error', 'try ' || i))->>'next';
  END LOOP;
  ASSERT v = 'dead' AND (SELECT status = 'failed' AND error = 'try 3' FROM soar2.report WHERE id = v_id), 'given up: ' || COALESCE(v, '?');
  ASSERT EXISTS (SELECT 1 FROM soar2.health_problems() h WHERE h.problem = 'jobs:report' AND h.title LIKE '1 SOC report failed%'), 'the health watch says it';
  -- a run that vanished takes its report along
  INSERT INTO soar2.report (report_type, window_start, window_end, status, created_at) VALUES ('on_demand', t0, now(), 'running', now() - interval '1 hour') RETURNING id INTO v_id;
  n := soar2.report_tidy();
  ASSERT n >= 1 AND (SELECT status FROM soar2.report WHERE id = v_id) = 'failed', 'tidied up';
  -- too many waiting
  FOR i IN 1..12 LOOP r := soar2.report_request(jsonb_build_object('hours', 10 + i)); END LOOP;
  ASSERT r->>'code' = 'many', 'ten are enough: ' || r;

  -- "record only" for Slack covers the reports too
  UPDATE soar2.stage SET dry_run = true WHERE stage = 'notify';
  ASSERT (soar2.reports()->>'dry_run')::boolean AND soar2.report_asks_begin()->>'why' = 'record', 'record only';
  UPDATE soar2.stage SET dry_run = false WHERE stage = 'notify';

  -- ── asked in Slack ──
  UPDATE soar2.config SET value = 'true' WHERE name = 'report_ask_in_slack';
  UPDATE soar2.report SET status = 'cancelled' WHERE status IN ('queued', 'running');
  DELETE FROM soar2.state WHERE key = 'slack:asks';
  PERFORM soar2.state_set('check:slack', '{"state":"ok","channel_id":"C0TEST0001","user_id":"UBOT","scopes":["chat:write"]}');
  ASSERT soar2.report_asks_begin()->>'why' = 'scope', 'the app may not read the channel';
  PERFORM soar2.state_set('check:slack', '{"state":"ok","channel_id":"C0TEST0001","user_id":"UBOT","scopes":["chat:write","channels:history"]}');
  r := soar2.report_asks_begin();
  ASSERT (r->>'go')::boolean AND r->>'channel' = 'C0TEST0001' AND r->>'me' = 'UBOT' AND (r->>'last')::numeric > extract(epoch FROM now() - interval '2 minutes'), 'the first look starts now: ' || r;
  ASSERT soar2.report_asks_begin()->>'why' = 'later', 'not every few seconds';
  SELECT s.answer INTO v FROM soar2.report_asks_save('{"last":"9999999999.000100","asks":[{"ok":true,"from":"yesterday","to":"today","type":"on_demand","asked":{"channel":"C0TEST0001","ts":"9999999999.000100","user":"U7"}}]}') s;
  ASSERT v LIKE 'On it: the report for %alerts) will be posted in this channel%', 'the answer: ' || COALESCE(v, 'none');
  ASSERT (SELECT requested_by = '<@U7>' AND source = 'slack' AND asked->>'ts' = '9999999999.000100' FROM soar2.report ORDER BY id DESC LIMIT 1), 'who asked';
  ASSERT NOT EXISTS (SELECT 1 FROM soar2.report_asks_save('{"asks":[{"ok":true,"hours":3,"asked":{"channel":"C0TEST0001","ts":"9999999999.000100","user":"U7"}}]}')), 'the same message is answered once';
  SELECT s.answer INTO v FROM soar2.report_asks_save('{"asks":[{"ok":false,"error":"not a time I know","asked":{"channel":"C0TEST0001","ts":"9999999999.000200","user":"U7"}}]}') s;
  ASSERT v = 'not a time I know', 'and what could not be understood';
  SELECT s.answer INTO v FROM soar2.report_asks_save('{"asks":[{"ok":false,"error":"\"<https://evil.example|here> & <@U1>\" is not a date","asked":{"channel":"C0TEST0001","ts":"9999999999.000300","user":"U7"}}]}') s;
  ASSERT v = '"&lt;https://evil.example|here&gt; &amp; &lt;@U1&gt;" is not a date', 'typed words are shown as they are, they are no link and call nobody: ' || v;
  PERFORM * FROM soar2.report_asks_save('{"error":"missing_scope"}');
  UPDATE soar2.state SET value = value || jsonb_build_object('at', now() - interval '10 minutes') WHERE key = 'slack:asks';
  ASSERT soar2.report_asks_begin()->>'why' = 'later', 'after a refusal only once an hour';

  RAISE NOTICE 'REPORT TEST PASSED';
END $$;

ROLLBACK;
