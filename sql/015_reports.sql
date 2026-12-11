-- SOAR v2 · 015 reports: a SOC report for any period, made when somebody asks for it or by schedule, and posted in Slack.
-- The workflow "SOAR - 24h SOC Report Engine" does the work; these functions hold the requests, the figures and the results.
--   * report_request()  asked for by a schedule, the Control Panel, the n8n form, the API or a message in Slack: one row in soar2.report
--                       and one job of the stage "report"
--   * report_facts()    every number of a report, counted here for the whole period. The AI never counts.
--   * report_alerts()   the alerts themselves, for the chunker (workflows/lib/chunk.lib.js)
--   * report_begin(), report_step(), report_save(), report_sent()   the steps of a run. What is done is kept, so a retry goes on
--                       where the last try stopped: chunks already read are not read again, a finished report is only sent again.
--   * report_asks_begin(), report_asks_save()   questions for a report in the Slack channel
--   * reports(), report_get(), report_cancel(), report_again()      for the Control Panel
-- Idempotent.

BEGIN;

INSERT INTO soar2.config (name, value, note) VALUES
  ('report_max_hours',    '744',   'a SOC report covers at most this many hours (744 = 31 days)'),
  ('report_max_alerts',   '20000', 'the AI is given at most this many alerts of a period, the most important first; the figures always cover all of them'),
  ('report_max_chunks',   '6',     'the AI reads the alerts of a report in at most this many parts (about a minute each on a laptop); details are summarised until they fit'),
  ('report_chunk_tokens', '5000',  'size of one part in tokens; never more than fits into the window of the model that reads it'),
  ('report_attach_file',  'true',  'attach the full report as a Word file in its Slack thread (the Slack app needs the permission files:write)'),
  ('report_ask_in_slack', 'true',  'people can ask for a report by writing "report yesterday" or "report 2026-12-01 08:00 to 17:00" in the channel (the Slack app needs channels:history)'),
  ('report_ask_seconds',  '60',    'how often the report workflow looks for new requests in the Slack channel'),
  ('report_keep_days',    '365',   'reports are kept this many days')
ON CONFLICT (name) DO NOTHING;
UPDATE soar2.config SET note = 'the period of a report nobody named one for (the daily report)' WHERE name = 'report_window_hours' AND note = '';
UPDATE soar2.config SET note = 'no longer used: the address of the Wazuh Indexer is set in the node "Wazuh Indexer Search" of the report workflow' WHERE name = 'wazuh_indexer_url' AND note LIKE 'e.g.%';
UPDATE soar2.config SET note = 'no longer used: see wazuh_indexer_url' WHERE name = 'wazuh_indexer_index' AND note = '';

-- the models that read (fast) and write (deep) a report: measured on real alerts, qwen3.5:4b is twice as fast as qwen3:8b and wrote the better
-- report, and notmythos called a patch backlog a successful attack. Once only: what you pick on the AI page stays.
DO $$
BEGIN
  IF soar2.state_get('done:015_models') IS NULL THEN
    UPDATE soar2.ai_model SET model = 'qwen3.5:4b', max_tokens = 800, timeout_ms = GREATEST(timeout_ms, 600000), keep_alive = '10m' WHERE role = 'fast' AND model = 'CyberCrew/notmythos-8b:latest';
    UPDATE soar2.ai_model SET model = 'qwen3.5:4b', max_tokens = 1500, timeout_ms = GREATEST(timeout_ms, 600000), keep_alive = '10m' WHERE role = 'deep' AND model = 'qwen3:8b';
    PERFORM soar2.state_set('done:015_models', jsonb_build_object('at', now()));
  END IF;
END $$;

-- every step of a run renews the lease, so it only has to outlast one answer of the model
UPDATE soar2.stage SET lease_sec = 900, note = 'SOC reports: one at a time (workflow "SOAR - 24h SOC Report Engine")' WHERE stage = 'report' AND note = '95 Reports';

ALTER TABLE soar2.report
  ADD COLUMN IF NOT EXISTS requested_by text NOT NULL DEFAULT '',
  ADD COLUMN IF NOT EXISTS source       text NOT NULL DEFAULT 'panel',      -- schedule | panel | form | api | slack
  ADD COLUMN IF NOT EXISTS asked        jsonb NOT NULL DEFAULT '{}',        -- the Slack message that asked: {channel, ts, user}
  ADD COLUMN IF NOT EXISTS progress     jsonb NOT NULL DEFAULT '{}',        -- {step, part, of, text, at}
  ADD COLUMN IF NOT EXISTS notes        jsonb NOT NULL DEFAULT '{}',        -- what the AI wrote down per chunk, by the chunk's fingerprint
  ADD COLUMN IF NOT EXISTS delivery     jsonb NOT NULL DEFAULT '{}',        -- {state: sent|dry_run|failed, channel, ts, file, error, at}
  ADD COLUMN IF NOT EXISTS document     text,                               -- the Word file, base64
  ADD COLUMN IF NOT EXISTS started_at   timestamptz,
  ADD COLUMN IF NOT EXISTS finished_at  timestamptz;
-- status: queued | running | ok | degraded (without the AI's text) | failed | cancelled
CREATE INDEX IF NOT EXISTS report_recent ON soar2.report (created_at DESC);

CREATE OR REPLACE FUNCTION soar2.safe_ts(p text)
RETURNS timestamptz LANGUAGE plpgsql STABLE AS $$
DECLARE v timestamptz;
BEGIN
  v := NULLIF(btrim(p), '')::timestamptz;                           -- without an offset: the time zone of this installation
  RETURN CASE WHEN isfinite(v) THEN v END;
EXCEPTION WHEN OTHERS THEN RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION soar2.hours_text(p numeric)
RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN p >= 48 AND p % 24 = 0 THEN (p / 24)::int || ' days' WHEN p < 1 THEN round(p * 60) || ' minutes'
              WHEN p = 1 THEN '1 hour' ELSE trim_scale(round(p, 1)) || ' hours' END
$$;

-- ─── asking for a report ────────────────────────────────────────────────────
-- p = {from, to: time, or hours: the last n hours, type: daily_24h | shift_handover | on_demand, by: who, source, asked}
CREATE OR REPLACE FUNCTION soar2.report_request(p jsonb)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
  v_type text := CASE WHEN p->>'type' IN ('daily_24h', 'shift_handover') THEN p->>'type' ELSE 'on_demand' END;
  v_src  text := COALESCE(NULLIF(btrim(p->>'source'), ''), 'panel');
  v_to   timestamptz := soar2.safe_ts(p->>'to');
  v_from timestamptz := soar2.safe_ts(p->>'from');
  v_max  numeric := soar2.cfg_num('report_max_hours', 744);
  v_keep numeric := soar2.cfg_num('retention_alert_days', 90);
  v_id bigint; v_job bigint; v_alerts bigint; v_ahead int; v_label text;
  v_shape CONSTANT text := ' Write it like 2026-12-01 08:00.';
BEGIN
  IF NOT COALESCE((SELECT s.enabled FROM soar2.stage s WHERE s.stage = 'report'), false) THEN
    RETURN jsonb_build_object('ok', false, 'code', 'off', 'error', 'SOC reports are switched off. Switch them on in the SOAR Control Panel, page Reports.');
  END IF;
  IF COALESCE(btrim(p->>'from'), '') <> '' AND v_from IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'code', 'from', 'error', 'The start "' || left(p->>'from', 60) || '" is not a date and time.' || v_shape);
  END IF;
  IF COALESCE(btrim(p->>'to'), '') <> '' AND v_to IS NULL THEN
    RETURN jsonb_build_object('ok', false, 'code', 'to', 'error', 'The end "' || left(p->>'to', 60) || '" is not a date and time.' || v_shape);
  END IF;
  IF v_from > now() THEN
    RETURN jsonb_build_object('ok', false, 'code', 'future', 'error', 'That period has not begun yet.');
  END IF;
  v_to := LEAST(COALESCE(v_to, now()), now());
  v_from := COALESCE(v_from, v_to - make_interval(secs => (COALESCE(NULLIF(soar2.safe_num(p->>'hours'), 0),
              CASE WHEN v_type = 'shift_handover' THEN 12 ELSE soar2.cfg_num('report_window_hours', 24) END) * 3600)::double precision));
  IF v_from >= v_to THEN
    RETURN jsonb_build_object('ok', false, 'code', 'order', 'error', 'The start must be before the end.');
  END IF;
  IF v_to - v_from > make_interval(secs => (v_max * 3600)::double precision) + interval '2 hours' THEN           -- a month with a clock change is not too long
    RETURN jsonb_build_object('ok', false, 'code', 'long', 'error', 'A report covers at most ' || soar2.hours_text(v_max) || '. Choose a shorter period.');
  END IF;
  IF v_to < now() - make_interval(days => v_keep::int) THEN
    RETURN jsonb_build_object('ok', false, 'code', 'old', 'error', 'Alerts are kept for ' || v_keep || ' days, so there is nothing left of that period.');
  END IF;

  v_label := to_char(v_from, 'YYYY-MM-DD HH24:MI') || ' to ' || to_char(v_to, 'YYYY-MM-DD HH24:MI');
  SELECT r.id INTO v_id FROM soar2.report r                         -- asked twice: one report is enough
   WHERE r.status IN ('queued', 'running') AND r.report_type = v_type
     AND abs(extract(epoch FROM r.window_start - v_from)) < 120 AND abs(extract(epoch FROM r.window_end - v_to)) < 120 LIMIT 1;
  IF FOUND THEN
    RETURN jsonb_build_object('ok', true, 'report_id', v_id, 'again', true, 'label', v_label, 'message', 'This report is already being made.');
  END IF;
  SELECT count(*) INTO v_ahead FROM soar2.report r WHERE r.status IN ('queued', 'running');
  IF v_ahead >= 10 THEN
    RETURN jsonb_build_object('ok', false, 'code', 'many', 'error', 'Ten reports are waiting already. Try again when some of them are done.');
  END IF;

  INSERT INTO soar2.report (report_type, window_start, window_end, status, requested_by, source, asked, progress)
  VALUES (v_type, v_from, v_to, 'queued', left(btrim(COALESCE(p->>'by', '')), 80), v_src, COALESCE(p->'asked', '{}'::jsonb), jsonb_build_object('step', 'queued', 'at', now()))
  RETURNING id INTO v_id;
  -- one somebody waits for goes first, and is made during an alert storm too
  v_job := soar2.enqueue('report', 'run', NULL, 'report:' || v_id, jsonb_build_object('report_id', v_id), CASE WHEN v_src = 'schedule' THEN 5 ELSE 1 END, 0);
  UPDATE soar2.job SET max_attempts = 3 WHERE job_id = v_job;
  SELECT count(*) INTO v_alerts FROM soar2.alert a WHERE a.ts >= v_from AND a.ts < v_to;
  RETURN jsonb_build_object('ok', true, 'report_id', v_id, 'label', v_label, 'alerts', v_alerts, 'ahead', v_ahead,
    'from', v_from, 'to', v_to, 'message', 'The report for ' || v_label || ' is being made' || CASE WHEN v_ahead > 0 THEN ' (' || v_ahead || ' before it)' ELSE '' END || '.');
END $$;

-- ─── the figures ────────────────────────────────────────────────────────────
-- an address of the own network: a private one, or one of your machines. Nobody on the internet has it, so a report must not call it external or advise to block it
CREATE OR REPLACE FUNCTION soar2.ip_inside(p_ip inet)
RETURNS boolean LANGUAGE sql STABLE AS $$
  SELECT COALESCE((c->>'private')::boolean OR (c->>'internal')::boolean, false) FROM soar2.ip_class(p_ip) c
$$;

-- one incident as a report shows it. p_alerts: its alerts in the period (NULL = all of them)
CREATE OR REPLACE FUNCTION soar2.report_incident(p_id uuid, p_alerts numeric, p_new boolean, p_user text)
RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object('ref', i.ref, 'status', i.status, 'band', i.band, 'category', i.category, 'severity', i.severity, 'level', i.max_level,
           'risk', COALESCE(i.risk_final, i.risk_det), 'alerts', COALESCE(p_alerts, i.alert_count + i.dup_count), 'first', to_char(i.first_seen, 'YYYY-MM-DD HH24:MI'), 'last', to_char(i.last_seen, 'YYYY-MM-DD HH24:MI'),
           'new', p_new, 'hosts', jsonb_array_length(COALESCE(i.entities->'agents', '[]')), 'host', i.entities->'agents'->>0, 'ips', jsonb_array_length(COALESCE(i.entities->'ips', '[]')), 'ip', i.entities->'ips'->>0, 'inside', soar2.ip_inside(soar2.safe_inet(i.entities->'ips'->>0)),
           'users', jsonb_array_length(COALESCE(i.entities->'users', '[]')), 'user', i.entities->'users'->>0, 'files', jsonb_array_length(COALESCE(i.entities->'files', '[]')), 'file', i.entities->'files'->>0,
           'cves', jsonb_array_length(COALESCE(i.entities->'cves', '[]')), 'cve', i.entities->'cves'->>0, 'rule', i.flags->>'last_rule_desc',
           'login_after_failures', COALESCE((i.flags->>'auth_success_seen')::boolean AND (i.flags->>'auth_failure_seen')::boolean, false), 'login_user', p_user, 'critical_file', COALESCE((i.flags->>'crit_path_seen')::boolean, false),
           'intel', i.ti_verdict, 'intel_score', i.ti_score, 'ai', i.ai_verdict, 'ai_confidence', i.ai_confidence,
           'ai_succeeded', (SELECT v.output->>'attack_succeeded' FROM soar2.ai_verdict v WHERE v.incident_id = i.incident_id AND v.task = 'triage' AND v.status = 'ok' ORDER BY v.created_at DESC LIMIT 1),
           'analyst', (SELECT f.verdict FROM soar2.feedback f WHERE f.incident_id = i.incident_id ORDER BY f.created_at DESC LIMIT 1), 'jira', i.jira_key, 'block', i.block_state, 'closed', i.closed_reason)
    FROM soar2.incident i WHERE i.incident_id = p_id
$$;

-- an alert belongs to the period in which it happened (ts). Repeats that were absorbed on arrival count too ("events").
CREATE OR REPLACE FUNCTION soar2.report_facts(p_from timestamptz, p_to timestamptz)
RETURNS jsonb LANGUAGE plpgsql STABLE AS $$
DECLARE
  v_len  interval := p_to - p_from;
  v_hrs  numeric := extract(epoch FROM p_to - p_from) / 3600;
  v_step interval := CASE WHEN extract(epoch FROM p_to - p_from) <= 4 * 3600 THEN interval '10 minutes' WHEN extract(epoch FROM p_to - p_from) <= 49 * 3600 THEN interval '1 hour'
                          WHEN extract(epoch FROM p_to - p_from) <= 8.5 * 86400 THEN interval '6 hours' ELSE interval '1 day' END;
  v_base timestamptz := date_trunc('day', p_from);
  f jsonb;
BEGIN
  WITH a AS MATERIALIZED (
    SELECT a.ts, a.rule_id, a.rule_level, a.rule_desc, a.category, a.severity, a.agent_name, a.src_ip, a.username, a.dedup_count, a.mitre, a.facts, a.incident_id,
           i.ref, i.band, i.status, CASE i.band WHEN 'BLOCK' THEN 2 WHEN 'REVIEW' THEN 1 ELSE 0 END AS rank
      FROM soar2.alert a LEFT JOIN soar2.incident i USING (incident_id)
     WHERE a.ts >= p_from AND a.ts < p_to
  ), n AS (
    SELECT count(*) AS alerts, COALESCE(sum(dedup_count), 0) AS events, count(DISTINCT agent_name) FILTER (WHERE agent_name <> '') AS hosts, count(DISTINCT src_ip) AS sources,
           count(DISTINCT username) FILTER (WHERE username <> '') AS users, count(DISTINCT rule_id) AS rules, min(ts) AS first, max(ts) AS last FROM a
  ), i AS MATERIALIZED (                                            -- incidents that had an alert in the period; cleared: an analyst called it a false alarm or harmless
    SELECT x.n, inc.*, COALESCE((SELECT fb.verdict FROM soar2.feedback fb WHERE fb.incident_id = inc.incident_id ORDER BY fb.created_at DESC LIMIT 1) IN ('false_positive', 'benign'), false) AS cleared
      FROM (SELECT a.incident_id AS iid, sum(a.dedup_count) AS n FROM a WHERE a.incident_id IS NOT NULL GROUP BY a.incident_id) x JOIN soar2.incident inc ON inc.incident_id = x.iid
  ), got_in AS (                                                    -- a login that worked after failed ones by the same attacker: which account, where, from where
    SELECT DISTINCT ON (a.incident_id) a.incident_id, a.username, a.agent_name, host(a.src_ip) AS ip, to_char(a.ts, 'YYYY-MM-DD HH24:MI') AS at,
           (SELECT COALESCE(sum(b.dedup_count), 0) FROM a b WHERE b.incident_id = a.incident_id AND (b.facts->'flags'->>'auth_failure')::boolean) AS fails
      FROM a JOIN i USING (incident_id) WHERE (a.facts->'flags'->>'auth_success')::boolean AND (i.flags->>'auth_failure_seen')::boolean ORDER BY a.incident_id, a.ts DESC
  ), src AS (
    SELECT a.src_ip, sum(a.dedup_count) AS n, count(DISTINCT a.agent_name) AS hosts, max(a.rank) AS rank, max(a.rule_level) AS level,
           (array_agg(DISTINCT a.category))[1:3] AS kinds, (array_agg(a.agent_name ORDER BY a.rank DESC, a.rule_level DESC))[1] AS host
      FROM a WHERE a.src_ip IS NOT NULL GROUP BY a.src_ip
  ), intel AS (
    SELECT s.src_ip, max(o.score) FILTER (WHERE o.provider IN ('abuseipdb', 'otx', 'threatfox')) AS score,
           bool_or(o.verdict = 'malicious') AS bad, bool_or(o.verdict = 'suspicious') AS odd,
           max(COALESCE(o.data->>'country', '')) AS country, max(COALESCE(o.data->>'org', o.data->>'isp', '')) AS owner
      FROM src s JOIN soar2.ioc o ON o.value = host(s.src_ip) AND o.type = 'ip' GROUP BY s.src_ip
  ), bars AS (
    SELECT g.at, COALESCE(b.n, 0) AS n, COALESCE(b.block, 0) AS block, COALESCE(b.review, 0) AS review
      FROM generate_series(date_bin(v_step, p_from, v_base), p_to - interval '1 second', v_step) AS g(at)
      LEFT JOIN (SELECT date_bin(v_step, ts, v_base) AS at, sum(dedup_count) AS n, sum(dedup_count) FILTER (WHERE band = 'BLOCK') AS block, sum(dedup_count) FILTER (WHERE band = 'REVIEW') AS review
                   FROM a GROUP BY 1) b ON b.at = g.at
  ), quiet AS (                                                     -- the longest time without any alert
    SELECT q.since, q.until, extract(epoch FROM q.until - q.since) / 3600 AS hours
      FROM (SELECT t AS since, lead(t) OVER (ORDER BY t) AS until FROM (SELECT p_from AS t UNION SELECT p_to UNION SELECT ts FROM a) z) q
     WHERE q.until IS NOT NULL ORDER BY hours DESC LIMIT 1
  )
  SELECT jsonb_build_object(
    'window', jsonb_build_object('from', p_from, 'to', p_to, 'from_local', to_char(p_from, 'YYYY-MM-DD HH24:MI'), 'to_local', to_char(p_to, 'YYYY-MM-DD HH24:MI'), 'now_local', to_char(now(), 'YYYY-MM-DD HH24:MI'),
       'hours', round(v_hrs, 2), 'hours_text', soar2.hours_text(round(v_hrs, 1)), 'zone', current_setting('TimeZone'), 'zone_short', to_char(p_to, 'TZ')),
    'alerts', n.alerts, 'events', n.events, 'hosts', n.hosts, 'sources', n.sources, 'sources_inside', (SELECT count(*) FROM src WHERE soar2.ip_inside(src.src_ip)), 'users', n.users, 'rules', n.rules,
    'first', to_char(n.first, 'YYYY-MM-DD HH24:MI'), 'last', to_char(n.last, 'YYYY-MM-DD HH24:MI'),
    'before', (SELECT jsonb_build_object('alerts', count(*), 'events', COALESCE(sum(dedup_count), 0)) FROM soar2.alert b WHERE b.ts >= p_from - v_len AND b.ts < p_from)
           || (SELECT jsonb_build_object('incidents', count(*), 'block', count(*) FILTER (WHERE b.band = 'BLOCK')) FROM soar2.incident b WHERE b.first_seen >= p_from - v_len AND b.first_seen < p_from)
           || jsonb_build_object('known', EXISTS (SELECT 1 FROM soar2.alert b WHERE b.ts < p_from - v_len * 0.5)),          -- was the pipeline running then?
    'severity', (SELECT COALESCE(jsonb_object_agg(s.severity, s.n), '{}'::jsonb) FROM (SELECT severity, sum(dedup_count) AS n FROM a GROUP BY 1) s),
    'incidents', (SELECT jsonb_build_object('active', count(*), 'new', count(*) FILTER (WHERE i.first_seen >= p_from AND i.first_seen < p_to),
                    'block', count(*) FILTER (WHERE i.band = 'BLOCK'), 'review', count(*) FILTER (WHERE i.band = 'REVIEW'), 'info', count(*) FILTER (WHERE i.band = 'INFO'), 'undecided', count(*) FILTER (WHERE i.band IS NULL),
                    'open', count(*) FILTER (WHERE i.status = 'OPEN'), 'open_block', count(*) FILTER (WHERE i.status = 'OPEN' AND i.band = 'BLOCK'), 'open_review', count(*) FILTER (WHERE i.status = 'OPEN' AND i.band = 'REVIEW'),
                    'open_no_ticket', count(*) FILTER (WHERE i.status = 'OPEN' AND i.band IN ('BLOCK', 'REVIEW') AND i.jira_key IS NULL),
                    'cleared', count(*) FILTER (WHERE i.cleared), 'malicious', count(*) FILTER (WHERE i.ti_verdict = 'malicious' AND NOT i.cleared),
                    'login_after_failures', count(*) FILTER (WHERE (i.flags->>'auth_success_seen')::boolean AND (i.flags->>'auth_failure_seen')::boolean AND NOT i.cleared)) FROM i),
    -- what is known for sure, with the incidents behind it: the report says it whether the AI saw it or not. A person who cleared an incident knows better
    'sure', (SELECT COALESCE(jsonb_object_agg(s.what, s.j), '{}'::jsonb) FROM (
                    SELECT x.what, jsonb_build_object('n', count(*), 'open', count(*) FILTER (WHERE i.status = 'OPEN'), 'refs', to_jsonb((array_agg('INC-' || i.ref ORDER BY (i.status = 'OPEN') DESC, i.risk_final DESC NULLS LAST, i.last_seen DESC))[1:200]),
                             'examples', to_jsonb((array_agg(jsonb_build_object('ref', i.ref, 'host', COALESCE(g.agent_name, i.entities->'agents'->>0), 'user', COALESCE(g.username, i.entities->'users'->>0), 'ip', COALESCE(g.ip, i.entities->'ips'->>0), 'inside', soar2.ip_inside(soar2.safe_inet(COALESCE(g.ip, i.entities->'ips'->>0))), 'at', g.at, 'fails', g.fails)
                                                             ORDER BY (i.status = 'OPEN') DESC, i.risk_final DESC NULLS LAST, i.last_seen DESC))[1:3])) AS j
                      FROM i LEFT JOIN got_in g USING (incident_id) CROSS JOIN LATERAL (VALUES ('login', (i.flags->>'auth_success_seen')::boolean AND (i.flags->>'auth_failure_seen')::boolean), ('intel', i.ti_verdict = 'malicious'), ('files', (i.flags->>'crit_path_seen')::boolean)) AS x(what, yes)
                     WHERE x.yes AND NOT i.cleared GROUP BY x.what) s),
    'categories', (SELECT COALESCE(jsonb_agg(to_jsonb(c) ORDER BY c.alerts DESC), '[]'::jsonb) FROM (
                    SELECT a.category, sum(a.dedup_count) AS alerts, count(DISTINCT a.incident_id) AS incidents, max(a.rule_level) AS level, count(DISTINCT a.agent_name) AS hosts,
                           count(DISTINCT a.incident_id) FILTER (WHERE a.band = 'BLOCK') AS block, count(DISTINCT a.incident_id) FILTER (WHERE a.band = 'REVIEW') AS review FROM a GROUP BY 1) c),
    'top_rules', (SELECT COALESCE(jsonb_agg(to_jsonb(r) ORDER BY r.alerts DESC, r.rule), '[]'::jsonb) FROM (
                    SELECT a.rule_id AS rule, max(a.rule_level) AS level, mode() WITHIN GROUP (ORDER BY a.rule_desc) AS what, sum(a.dedup_count) AS alerts, count(DISTINCT a.agent_name) AS hosts,
                           count(DISTINCT a.incident_id) FILTER (WHERE a.rank > 0) AS serious, count(DISTINCT a.incident_id) AS incidents, count(DISTINCT a.rule_desc) AS texts
                      FROM a GROUP BY 1 ORDER BY 4 DESC, 1 LIMIT 15) r),
    'top_hosts', (SELECT COALESCE(jsonb_agg(to_jsonb(h) ORDER BY h.block DESC, h.review DESC, h.alerts DESC, h.host), '[]'::jsonb) FROM (
                    SELECT a.agent_name AS host, sum(a.dedup_count) AS alerts, max(a.rule_level) AS level, count(DISTINCT a.incident_id) FILTER (WHERE a.band = 'BLOCK') AS block,
                           count(DISTINCT a.incident_id) FILTER (WHERE a.band = 'REVIEW') AS review, count(DISTINCT a.incident_id) FILTER (WHERE a.status = 'OPEN' AND a.rank > 0) AS open,
                           mode() WITHIN GROUP (ORDER BY a.category) AS mostly
                      FROM a WHERE a.agent_name <> '' GROUP BY 1 ORDER BY 4 DESC, 5 DESC, 2 DESC, 1 LIMIT 15) h),
    'top_sources', (SELECT COALESCE(jsonb_agg(to_jsonb(s) ORDER BY s.bad DESC, s.odd DESC, s.rank DESC, s.alerts DESC, s.ip), '[]'::jsonb) FROM (
                    SELECT host(src.src_ip) AS ip, src.n AS alerts, src.hosts, src.rank, src.level, src.kinds, src.host, COALESCE(t.score, 0) AS score, COALESCE(t.bad, false) AS bad, COALESCE(t.odd, false) AS odd,
                           COALESCE(t.country, '') AS country, COALESCE(t.owner, '') AS owner, soar2.ip_class(src.src_ip) AS class,
                           (SELECT x.state FROM soar2.action x WHERE x.type = 'block_ip' AND x.target = host(src.src_ip) ORDER BY x.requested_at DESC LIMIT 1) AS block
                      FROM src LEFT JOIN intel t USING (src_ip)
                     ORDER BY COALESCE(t.bad, false) DESC, COALESCE(t.odd, false) DESC, src.rank DESC, src.n DESC, 1 LIMIT 15) s),
    'top_users', (SELECT COALESCE(jsonb_agg(to_jsonb(u) ORDER BY u.alerts DESC, u."user"), '[]'::jsonb) FROM (
                    SELECT a.username AS "user", sum(a.dedup_count) AS alerts, count(DISTINCT a.agent_name) AS hosts, count(DISTINCT a.src_ip) AS sources FROM a WHERE a.username <> '' GROUP BY 1 ORDER BY 2 DESC, 1 LIMIT 10) u),
    'mitre', (SELECT COALESCE(jsonb_agg(to_jsonb(m) ORDER BY m.alerts DESC, m.id), '[]'::jsonb) FROM (
                    SELECT t.id, max(COALESCE(CASE WHEN jsonb_array_length(COALESCE(a.facts->'mitre_techniques', '[]'::jsonb)) = cardinality(a.mitre) THEN a.facts->'mitre_techniques'->>(t.ord::int - 1) END, '')) AS name,
                           sum(a.dedup_count) AS alerts, count(DISTINCT a.agent_name) AS hosts, count(DISTINCT a.incident_id) FILTER (WHERE a.rank = 2) AS block
                      FROM a CROSS JOIN LATERAL unnest(a.mitre) WITH ORDINALITY AS t(id, ord) GROUP BY t.id ORDER BY 3 DESC, 1 LIMIT 15) m),
    'cves', (SELECT jsonb_build_object('alerts', COALESCE(sum(c.alerts), 0), 'different', count(*), 'hosts', (SELECT count(DISTINCT a.agent_name) FROM a WHERE COALESCE(a.facts->>'cve', '') <> ''),
                    'critical', count(*) FILTER (WHERE c.cvss >= 9), 'high', count(*) FILTER (WHERE c.cvss >= 7 AND c.cvss < 9), 'exploited', count(*) FILTER (WHERE c.kev),
                    'top', COALESCE((jsonb_agg(to_jsonb(c) ORDER BY c.kev DESC, c.cvss DESC NULLS LAST, c.epss DESC NULLS LAST, c.hosts DESC, c.cve) FILTER (WHERE c.ord <= 12)), '[]'::jsonb)) FROM (
                    SELECT b.*, row_number() OVER (ORDER BY b.kev DESC, b.cvss DESC NULLS LAST, b.epss DESC NULLS LAST, b.hosts DESC, b.cve) AS ord FROM (
                      SELECT v.*, COALESCE((SELECT o.data->>'listed' = 'true' OR o.verdict = 'malicious' FROM soar2.ioc o WHERE o.value = v.cve AND o.provider = 'kev'), false) AS kev,
                             (SELECT soar2.safe_num(o.data->>'epss') FROM soar2.ioc o WHERE o.value = v.cve AND o.provider = 'epss') AS epss
                        FROM (SELECT a.facts->>'cve' AS cve, sum(a.dedup_count) AS alerts, count(DISTINCT a.agent_name) AS hosts, min(a.agent_name) AS host, max(soar2.safe_num(a.facts->>'vuln_cvss')) AS cvss,
                                     max(a.facts->>'vuln_package') AS package, max(left(a.facts->>'vuln_title', 120)) AS title FROM a WHERE COALESCE(a.facts->>'cve', '') <> '' GROUP BY 1) v) b) c),
    'bars', jsonb_build_object('step', CASE v_step WHEN interval '10 minutes' THEN '10 minutes' WHEN interval '1 hour' THEN 'hour' WHEN interval '6 hours' THEN '6 hours' ELSE 'day' END,
                    'list', (SELECT COALESCE(jsonb_agg(jsonb_build_object('at', to_char(b.at, 'YYYY-MM-DD HH24:MI'), 'n', b.n, 'block', b.block, 'review', b.review) ORDER BY b.at), '[]'::jsonb) FROM bars b)),
    'list', (SELECT COALESCE(jsonb_agg(soar2.report_incident(x.incident_id, x.n, x.first_seen >= p_from, (SELECT g.username FROM got_in g WHERE g.incident_id = x.incident_id)) ORDER BY x.ord), '[]'::jsonb) FROM (          -- the ones that matter most
                    SELECT i.incident_id, i.n, i.first_seen, row_number() OVER w AS ord FROM i
                     WHERE i.band IN ('BLOCK', 'REVIEW') OR i.band IS NULL
                    WINDOW w AS (ORDER BY (i.status = 'OPEN') DESC, (i.band = 'BLOCK') DESC, ((i.flags->>'auth_success_seen')::boolean AND (i.flags->>'auth_failure_seen')::boolean) IS TRUE DESC, COALESCE(i.risk_final, i.risk_det) DESC NULLS LAST, i.n DESC, i.ref DESC)
                     LIMIT 40) x),
    -- open at the end of the period without an alert in it: the next shift inherits them too
    'older', (SELECT jsonb_build_object('open', count(*), 'block', count(*) FILTER (WHERE o.band = 'BLOCK'), 'review', count(*) FILTER (WHERE o.band = 'REVIEW'), 'since', to_char(min(o.first_seen), 'YYYY-MM-DD HH24:MI'),
                    'list', COALESCE(jsonb_agg(soar2.report_incident(o.incident_id, NULL, false, NULL) ORDER BY o.ord) FILTER (WHERE o.ord <= 12), '[]'::jsonb)) FROM (
                    SELECT x.incident_id, x.band, x.first_seen, row_number() OVER (ORDER BY (x.band = 'BLOCK') DESC, COALESCE(x.risk_final, x.risk_det) DESC NULLS LAST, x.last_seen DESC) AS ord FROM soar2.incident x
                     WHERE x.status = 'OPEN' AND x.band IN ('BLOCK', 'REVIEW') AND x.first_seen < p_to AND NOT EXISTS (SELECT 1 FROM i WHERE i.incident_id = x.incident_id)) o),
    'response', (SELECT jsonb_build_object('tickets', (SELECT count(DISTINCT e.incident_id) FROM soar2.event e WHERE e.type = 'ticketed' AND e.ts >= p_from AND e.ts < p_to),
                    'threads', (SELECT count(*) FROM i WHERE i.slack_ts IS NOT NULL), 'closed', (SELECT count(*) FROM soar2.incident c WHERE c.closed_at >= p_from AND c.closed_at < p_to),
                    'blocks', (SELECT COALESCE(jsonb_object_agg(s.state, s.n), '{}'::jsonb) FROM (SELECT x.state, count(*) AS n FROM soar2.action x WHERE x.requested_at >= p_from AND x.requested_at < p_to GROUP BY 1) s),
                    'feedback', (SELECT count(*) FROM soar2.feedback fb WHERE fb.created_at >= p_from AND fb.created_at < p_to),
                    'decided', (SELECT jsonb_build_object('n', count(*), 'median', round(percentile_cont(0.5) WITHIN GROUP (ORDER BY d.s)::numeric, 1), 'p90', round(percentile_cont(0.9) WITHIN GROUP (ORDER BY d.s)::numeric, 1))
                                  FROM (SELECT extract(epoch FROM min(e.ts) - i.created_at) AS s FROM i JOIN soar2.event e ON e.incident_id = i.incident_id AND e.type = 'decided' WHERE i.first_seen >= p_from GROUP BY i.incident_id, i.created_at) d WHERE d.s >= 0))),
    'ai', (SELECT jsonb_build_object('triaged', count(*) FILTER (WHERE v.status = 'ok'), 'failed', count(*) FILTER (WHERE v.status <> 'ok'), 'true_positive', count(*) FILTER (WHERE v.output->>'verdict' = 'true_positive'),
                    'false_positive', count(*) FILTER (WHERE v.output->>'verdict' IN ('false_positive', 'benign_true_positive')), 'needs_review', count(*) FILTER (WHERE v.output->>'verdict' = 'needs_review'))
                    FROM (SELECT DISTINCT ON (x.incident_id) x.status, x.output FROM soar2.ai_verdict x WHERE x.task = 'triage' AND x.incident_id IS NOT NULL AND x.created_at >= p_from AND x.created_at < p_to
                           ORDER BY x.incident_id, (x.status = 'ok') DESC, x.id DESC) v),          -- each incident once, with its last usable verdict
    'gaps', jsonb_build_object('quiet', (SELECT jsonb_build_object('since', to_char(q.since, 'YYYY-MM-DD HH24:MI'), 'until', to_char(q.until, 'YYYY-MM-DD HH24:MI'), 'hours', round(q.hours::numeric, 1)) FROM quiet q),
                    'silent_hosts', (SELECT jsonb_build_object('n', count(*), 'list', COALESCE(to_jsonb((array_agg(s.agent_name ORDER BY s.n DESC))[1:8]), '[]'::jsonb)) FROM (
                        SELECT b.agent_name, count(*) AS n FROM soar2.alert b WHERE b.ts >= p_from - interval '7 days' AND b.ts < p_from AND b.agent_name <> '' AND NOT EXISTS (SELECT 1 FROM a WHERE a.agent_name = b.agent_name) GROUP BY 1) s),
                    'problems', (SELECT COALESCE(jsonb_agg(jsonb_build_object('title', l.title, 'from', to_char(l.opened_at, 'YYYY-MM-DD HH24:MI'), 'to', to_char(l.fixed_at, 'YYYY-MM-DD HH24:MI'), 'severity', l.severity) ORDER BY l.opened_at), '[]'::jsonb)
                                   FROM (SELECT * FROM soar2.health_log h WHERE h.opened_at < p_to AND COALESCE(h.fixed_at, now()) > p_from ORDER BY (h.severity = 'critical') DESC, h.opened_at DESC LIMIT 8) l),
                    'wazuh_api', COALESCE(soar2.state_get('check:wazuh')->>'state', 'off')))
    INTO f FROM n;
  RETURN f;
END $$;

-- ─── the alerts for the chunker ─────────────────────────────────────────────
-- with Wazuh's own field names. Too many? The most important ones (report_max_alerts), still in the order of time.
CREATE OR REPLACE FUNCTION soar2.report_alerts(p_from timestamptz, p_to timestamptz, p_max int DEFAULT 20000)
RETURNS jsonb LANGUAGE sql STABLE AS $$
  WITH x AS MATERIALIZED (
    SELECT a.*, i.ref, i.band, i.status, i.ti_verdict FROM soar2.alert a LEFT JOIN soar2.incident i USING (incident_id)
     WHERE a.ts >= p_from AND a.ts < p_to
     ORDER BY CASE i.band WHEN 'BLOCK' THEN 0 WHEN 'REVIEW' THEN 1 ELSE 2 END, a.rule_level DESC, a.ts DESC, a.alert_id
     LIMIT GREATEST(p_max, 1)
  )
  SELECT jsonb_build_object(
    'columns', '["@timestamp","rule.level","rule.id","rule.description","rule.groups","rule.mitre.id","agent.name","data.srcip","data.dstip","data.srcuser","data.url","syscheck.path","data.vulnerability.cve","data.vulnerability.severity","data.vulnerability.cvss","data.vulnerability.package","data.aws.errorCode","data.aws.bucket","incident","incident.band","threat_intel","full_log"]'::jsonb,
    'rows', COALESCE(jsonb_agg(jsonb_build_array(
        to_char(x.ts, 'YYYY-MM-DD HH24:MI:SS'), x.rule_level::text, x.rule_id, x.rule_desc, (SELECT string_agg(g, ', ') FROM jsonb_array_elements_text(CASE WHEN jsonb_typeof(x.facts->'groups') = 'array' THEN x.facts->'groups' ELSE '[]'::jsonb END) g),
        NULLIF(array_to_string(x.mitre, ', '), ''), x.agent_name, host(x.src_ip), host(x.dst_ip), NULLIF(x.username, ''), x.facts->>'url', x.facts->>'file_path', x.facts->>'cve', x.facts->>'vuln_severity', x.facts->>'vuln_cvss', x.facts->>'vuln_package',
        x.facts->>'aws_error', x.facts->>'aws_bucket', 'INC-' || x.ref, x.band, CASE WHEN x.ti_verdict IN ('malicious', 'suspicious') THEN x.ti_verdict END,
        left(regexp_replace(COALESCE(x.facts->>'full_log', ''), '\s+', ' ', 'g'), 300)) ORDER BY x.ts, x.alert_id), '[]'::jsonb),
    'times', COALESCE(jsonb_agg(x.dedup_count ORDER BY x.ts, x.alert_id), '[]'::jsonb),          -- how often each one came
    'open', COALESCE(jsonb_agg(CASE WHEN x.status = 'OPEN' THEN 1 ELSE 0 END ORDER BY x.ts, x.alert_id), '[]'::jsonb),          -- is its incident still open?
    'inside', (SELECT COALESCE(jsonb_agg(host(d.src_ip) ORDER BY d.src_ip), '[]'::jsonb) FROM (SELECT DISTINCT y.src_ip FROM x y WHERE y.src_ip IS NOT NULL) d WHERE soar2.ip_inside(d.src_ip)))          -- source addresses of the own network
    FROM x
$$;

-- ─── a run ──────────────────────────────────────────────────────────────────
-- p_jobs = what soar2.dispatch() claimed. phase: make (all steps) | send (the report is written, only Slack is missing) | none
CREATE OR REPLACE FUNCTION soar2.report_begin(p_jobs jsonb)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
  j jsonb := p_jobs->0;
  r soar2.report%ROWTYPE;
  v_job bigint := (p_jobs->0->>'job_id')::bigint;
  v_out jsonb;
BEGIN
  SELECT * INTO r FROM soar2.report WHERE id = soar2.safe_num(j->'payload'->>'report_id')::bigint FOR UPDATE;
  v_out := jsonb_build_object('job_id', v_job, 'claimer', j->>'claimed_by', 'attempt', j->'attempts', 'report_id', r.id, 'type', r.report_type, 'by', r.requested_by, 'source', r.source, 'asked', r.asked,
    'dry_run', COALESCE((SELECT bool_or(s.dry_run) FROM soar2.stage s WHERE s.stage IN ('report', 'notify')), false),          -- "record only" for Slack covers the reports too
    'attach', soar2.cfg_bool('report_attach_file', true),
    'alerts_channel', COALESCE(NULLIF(soar2.state_get('check:slack')->>'channel_id', ''), (SELECT i.slack_channel FROM soar2.incident i WHERE i.slack_channel LIKE 'C%' ORDER BY i.created_at DESC LIMIT 1), ''), 'scopes', COALESCE(soar2.state_get('check:slack')->'scopes', '[]'::jsonb),
    'jira_url', COALESCE(soar2.state_get('jira:site')->>'url', soar2.state_get('jira:meta')->>'base_url', ''));
  IF r.id IS NULL OR r.status = 'cancelled' THEN
    PERFORM soar2.complete(ARRAY[v_job], NULL, '{"skipped":"cancelled"}'::jsonb);
    RETURN v_out || '{"phase":"none"}'::jsonb;
  END IF;
  IF r.status IN ('ok', 'degraded') AND r.report IS NOT NULL THEN
    RETURN v_out || jsonb_build_object('phase', 'send', 'message', r.rendered::jsonb, 'document', r.document, 'file_name', r.report->>'file_name', 'delivery', r.delivery);
  END IF;
  UPDATE soar2.report SET status = 'running', started_at = COALESCE(started_at, now()), error = NULL, notes = notes - 'failed', progress = jsonb_build_object('step', 'collect', 'at', now()) WHERE id = r.id;
  RETURN v_out || jsonb_build_object('phase', 'make',
    'facts', soar2.report_facts(r.window_start, r.window_end),
    -- for the Wazuh Indexer, when its address is set in the workflow: everything Wazuh stored, also what is never sent to the pipeline
    'indexer_query', jsonb_build_object('size', 0, 'track_total_hits', true,
       'query', jsonb_build_object('bool', jsonb_build_object('filter', jsonb_build_array(jsonb_build_object('range', jsonb_build_object('@timestamp', jsonb_build_object('gte', r.window_start, 'lt', r.window_end)))))),
       'aggs', '{"agent":{"terms":{"field":"agent.name","size":500}},"level":{"terms":{"field":"rule.level","size":16}},"rule":{"terms":{"field":"rule.id","size":10},"aggs":{"what":{"terms":{"field":"rule.description","size":1}}}}}'::jsonb),
    'alerts', soar2.report_alerts(r.window_start, r.window_end, soar2.cfg_num('report_max_alerts', 20000)::int),
    'done_notes', r.notes - 'failed',
    'cfg', (SELECT jsonb_object_agg(c.name, c.value) FROM soar2.config c WHERE c.name LIKE 'report\_%' OR c.name IN ('ai_injection_patterns', 'ai_enabled')),
    'models', (SELECT COALESCE(jsonb_object_agg(m.role, to_jsonb(m) || jsonb_build_object('sampling', soar2.cfg('ai_sampling')::jsonb, 'thinking_pattern', soar2.cfg('ai_thinking_model_pattern'), 'open', soar2.breaker_is_open(m.role))), '{}'::jsonb)
                 FROM soar2.ai_model m WHERE m.enabled AND m.role <> 'embed'));
END $$;

-- before each answer of the model: where the run is, a new lease, and whether to go on (it may have been cancelled).
-- p = {report_id, job_id, step, part, of, text, key, note, failed}: note is what the AI wrote down about the chunk with that fingerprint;
-- failed: this answer was of no use. After two of them the AI is not asked again in this run (failed in the answer).
CREATE OR REPLACE FUNCTION soar2.report_step(p jsonb)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE v_status text; v_failed int; v_id bigint := soar2.safe_num(p->>'report_id')::bigint;
BEGIN
  UPDATE soar2.report SET progress = jsonb_strip_nulls(jsonb_build_object('step', p->>'step', 'part', p->'part', 'of', p->'of', 'text', p->>'text', 'model', p->>'model', 'at', now())),
         notes = CASE WHEN COALESCE(p->>'key', '') <> '' AND jsonb_typeof(p->'note') = 'object' THEN notes || jsonb_build_object(p->>'key', p->'note')
                      WHEN COALESCE((p->>'failed')::boolean, false) THEN notes || jsonb_build_object('failed', COALESCE(soar2.safe_num(notes->>'failed'), 0) + 1) ELSE notes END
   WHERE id = v_id AND status = 'running' RETURNING status, COALESCE(soar2.safe_num(notes->>'failed'), 0)::int INTO v_status, v_failed;
  UPDATE soar2.job SET lease_until = now() + make_interval(secs => COALESCE((SELECT s.lease_sec FROM soar2.stage s WHERE s.stage = 'report'), 900)), updated_at = now()
   WHERE job_id = soar2.safe_num(p->>'job_id')::bigint AND status = 'running';
  RETURN jsonb_build_object('go', v_status IS NOT NULL AND FOUND, 'failed', COALESCE(v_failed, 0), 'why', CASE WHEN v_status IS NULL THEN 'cancelled' WHEN NOT FOUND THEN 'the run was given up' END);
END $$;

-- the finished text. p = {report_id, job_id, status: ok|degraded, model, stats, report, message (for Slack), document (base64), error, ai_calls, breakers}
CREATE OR REPLACE FUNCTION soar2.report_save(p jsonb)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE v_id bigint;
BEGIN
  PERFORM soar2.apply(jsonb_build_object('ai_calls', COALESCE(p->'ai_calls', '[]'::jsonb), 'breakers', COALESCE(p->'breakers', '[]'::jsonb)));
  UPDATE soar2.report SET status = CASE WHEN p->>'status' = 'ok' THEN 'ok' ELSE 'degraded' END, model = p->>'model', stats = COALESCE(p->'stats', '{}'::jsonb), report = p->'report',
         rendered = (p->'message')::text, document = NULLIF(p->>'document', ''), error = NULLIF(left(p->>'error', 1000), ''), finished_at = now(), progress = jsonb_build_object('step', 'send', 'at', now())
   WHERE id = soar2.safe_num(p->>'report_id')::bigint AND status = 'running' RETURNING id INTO v_id;
  RETURN jsonb_build_object('saved', v_id IS NOT NULL, 'report_id', v_id);
END $$;

-- what became of it in Slack. p = {report_id, job_id, claimer, delivery: {state: sent|dry_run|failed, channel, label, ts, file, error}}
-- failed: the job is tried again later, and then only posts
CREATE OR REPLACE FUNCTION soar2.report_sent(p jsonb)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
  d jsonb := COALESCE(p->'delivery', '{}'::jsonb);
  v_job bigint := soar2.safe_num(p->>'job_id')::bigint; v_next text;
BEGIN
  UPDATE soar2.report SET delivery = d || jsonb_build_object('at', now()), progress = jsonb_build_object('step', CASE WHEN d->>'state' = 'failed' THEN 'send' ELSE 'done' END, 'at', now())
   WHERE id = soar2.safe_num(p->>'report_id')::bigint;
  IF d->>'state' = 'failed' THEN
    v_next := soar2.fail(v_job, 'Slack: ' || COALESCE(NULLIF(d->>'error', ''), 'the report could not be posted'));
    UPDATE soar2.report SET delivery = delivery || jsonb_build_object('next', v_next) WHERE id = soar2.safe_num(p->>'report_id')::bigint;
  ELSE
    PERFORM soar2.complete(ARRAY[v_job], NULL, d);
  END IF;
  RETURN jsonb_build_object('state', d->>'state', 'next', v_next);
END $$;

-- a step of the workflow failed: try again soon (the chunks already read are kept), or give up. p = {job_id, report_id, error}
CREATE OR REPLACE FUNCTION soar2.report_failed(p jsonb)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE v_id bigint := soar2.safe_num(p->>'report_id')::bigint; v_err text := left(COALESCE(NULLIF(p->>'error', ''), 'a step of the workflow failed'), 1000); v_next text;
BEGIN
  v_next := soar2.fail(soar2.safe_num(p->>'job_id')::bigint, v_err);
  UPDATE soar2.report SET status = CASE WHEN v_next = 'dead' THEN 'failed' ELSE status END, error = v_err, finished_at = CASE WHEN v_next = 'dead' THEN now() ELSE finished_at END,
         progress = jsonb_build_object('step', CASE WHEN v_next = 'dead' THEN 'failed' ELSE 'retry' END, 'text', v_err, 'at', now()) WHERE id = v_id AND status = 'running';
  RETURN jsonb_build_object('next', v_next);
END $$;

-- a run that broke off for good takes its report along (housekeeping)
CREATE OR REPLACE FUNCTION soar2.report_tidy()
RETURNS int LANGUAGE sql AS $$
  WITH x AS (
    UPDATE soar2.report r SET status = 'failed', finished_at = now(), progress = jsonb_build_object('step', 'failed', 'at', now()),
           error = left(COALESCE((SELECT j.last_error FROM soar2.job j WHERE j.stage = 'report' AND j.payload->>'report_id' = r.id::text ORDER BY j.job_id DESC LIMIT 1), 'the run broke off'), 1000)
     WHERE r.status IN ('queued', 'running') AND r.created_at < now() - interval '2 minutes'
       AND NOT EXISTS (SELECT 1 FROM soar2.job j WHERE j.stage = 'report' AND j.status IN ('queued', 'running') AND j.payload->>'report_id' = r.id::text)
    RETURNING 1)
  SELECT count(*)::int FROM x
$$;

-- how long will it take? As long as the last reports with about as many alerts (NULL: there is none to compare with)
CREATE OR REPLACE FUNCTION soar2.report_minutes(p_alerts bigint)
RETURNS int LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN count(*) > 0 THEN GREATEST(1, ceil(avg(x.sec) / 60))::int END FROM (
    SELECT extract(epoch FROM r.finished_at - r.started_at) AS sec FROM soar2.report r
     WHERE r.status = 'ok' AND COALESCE(r.model, '') <> '' AND r.finished_at > r.started_at AND soar2.safe_num(r.stats->>'alerts') BETWEEN p_alerts / 4 AND (p_alerts + 5) * 4
     ORDER BY r.id DESC LIMIT 5) x
$$;

-- ─── asked in Slack ─────────────────────────────────────────────────────────
-- Is it time to look, and where? Only when it is switched on, the app may read its channel (scope channels:history or groups:history), and the
-- last look was long enough ago; after a refusal only once an hour.
CREATE OR REPLACE FUNCTION soar2.report_asks_begin()
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
  c jsonb := soar2.state_get('check:slack'); s jsonb := COALESCE(soar2.state_get('slack:asks'), '{}'::jsonb);
  v_channel text := COALESCE(c->>'channel_id', ''); v_every numeric := GREATEST(soar2.cfg_num('report_ask_seconds', 60), 15); v_why text;
BEGIN
  v_why := CASE WHEN NOT soar2.cfg_bool('report_ask_in_slack', true) THEN 'off'
                WHEN NOT COALESCE((SELECT x.enabled FROM soar2.stage x WHERE x.stage = 'report'), false) THEN 'off'
                WHEN (SELECT bool_or(x.dry_run) FROM soar2.stage x WHERE x.stage IN ('report', 'notify')) THEN 'record'
                WHEN c->>'state' IS DISTINCT FROM 'ok' OR v_channel !~ '^[CG][A-Z0-9]{6,}$' THEN 'slack'
                WHEN NOT (COALESCE(c->'scopes', '[]'::jsonb) ?| ARRAY['channels:history', 'groups:history']) THEN 'scope' END;
  IF v_why IS NOT NULL THEN
    IF s->>'why' IS DISTINCT FROM v_why THEN PERFORM soar2.state_set('slack:asks', (s - 'error') || jsonb_build_object('why', v_why, 'at', now())); END IF;
    RETURN jsonb_build_object('go', false, 'why', v_why);
  END IF;
  IF (s->>'at')::timestamptz > now() - make_interval(secs => (CASE WHEN COALESCE(s->>'error', '') <> '' THEN 3600 ELSE v_every - 5 END)::double precision) AND s->>'channel' = v_channel THEN
    RETURN jsonb_build_object('go', false, 'why', 'later');
  END IF;
  -- the first look (also after the channel changed or a longer break) starts now, so nothing old is answered
  IF s->>'channel' IS DISTINCT FROM v_channel OR COALESCE((s->>'at')::timestamptz, '-infinity') < now() - interval '2 hours' THEN s := jsonb_build_object('last', to_char(extract(epoch FROM now() - interval '1 minute'), 'FM9999999999.000000')); END IF;
  PERFORM soar2.state_set('slack:asks', s - 'why' || jsonb_build_object('channel', v_channel, 'at', now()));
  RETURN jsonb_build_object('go', true, 'channel', v_channel, 'last', s->>'last', 'oldest', to_char(to_timestamp((s->>'last')::double precision) AT TIME ZONE 'UTC', 'YYYY-MM-DD"T"HH24:MI:SS.MS"Z"'), 'me', COALESCE(c->>'user_id', ''));
END $$;

-- p = {last: ts of the newest message seen, error, asks: [{ok, from, to, type, asked: {channel, ts, user}, error}]}: one row per question with the answer to give
CREATE OR REPLACE FUNCTION soar2.report_asks_save(p jsonb)
RETURNS TABLE (channel text, ts text, answer text) LANGUAGE plpgsql AS $$
#variable_conflict use_column
DECLARE q jsonb; r jsonb; s jsonb := COALESCE(soar2.state_get('slack:asks'), '{}'::jsonb); v_min int;
BEGIN
  PERFORM soar2.state_set('slack:asks', s - 'error' || jsonb_strip_nulls(jsonb_build_object('last', COALESCE(NULLIF(p->>'last', ''), s->>'last'), 'error', NULLIF(left(p->>'error', 300), ''), 'at', now())));
  FOR q IN SELECT value FROM jsonb_array_elements(COALESCE(p->'asks', '[]'::jsonb)) LOOP
    CONTINUE WHEN soar2.counter_hit('asked:' || (q->'asked'->>'channel') || ':' || (q->'asked'->>'ts'), 86400) > 1;          -- answered already
    channel := q->'asked'->>'channel'; ts := q->'asked'->>'ts';
    IF COALESCE((q->>'ok')::boolean, false) THEN
      r := soar2.report_request(q || jsonb_build_object('source', 'slack', 'by', '<@' || (q->'asked'->>'user') || '>'));
      v_min := soar2.report_minutes(soar2.safe_num(r->>'alerts')::bigint);
      answer := CASE WHEN COALESCE((r->>'ok')::boolean, false) THEN
                  CASE WHEN COALESCE((r->>'again')::boolean, false) THEN 'That report is already being made. It will be posted in this channel.'
                       ELSE 'On it: the report for ' || (r->>'label') || ' (' || (r->>'alerts') || ' alerts) will be posted in this channel' || CASE WHEN v_min IS NULL OR (r->>'ahead')::int > 0 THEN ' when it is ready' ELSE ' in about ' || v_min || CASE WHEN v_min = 1 THEN ' minute' ELSE ' minutes' END END || '.' END
                ELSE r->>'error' END;
    ELSE answer := q->>'error'; END IF;
    answer := replace(replace(replace(answer, '&', '&amp;'), '<', '&lt;'), '>', '&gt;');          -- it may repeat what somebody typed: Slack shows it and neither links nor calls anybody
    RETURN NEXT;
  END LOOP;
END $$;

-- ─── for the Control Panel ──────────────────────────────────────────────────
CREATE OR REPLACE FUNCTION soar2.report_line(r soar2.report)
RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object('id', r.id, 'type', r.report_type, 'status', r.status, 'from', extract(epoch FROM r.window_start), 'to', extract(epoch FROM r.window_end), 'hours', round(extract(epoch FROM r.window_end - r.window_start) / 3600, 2),
    'by', r.requested_by, 'source', r.source, 'created', extract(epoch FROM r.created_at), 'started', extract(epoch FROM r.started_at), 'finished', extract(epoch FROM r.finished_at), 'progress', r.progress, 'model', r.model, 'error', r.error,
    'delivery', r.delivery, 'headline', r.report->>'headline', 'rating', r.report->'rating', 'alerts', r.stats->'alerts', 'has_file', r.document IS NOT NULL,
    'job', (SELECT jsonb_build_object('status', j.status, 'attempts', j.attempts, 'next', extract(epoch FROM j.run_after), 'error', j.last_error) FROM soar2.job j
             WHERE j.stage = 'report' AND j.payload->>'report_id' = r.id::text ORDER BY j.job_id DESC LIMIT 1))
$$;

-- the newest ones first. p = {limit}
CREATE OR REPLACE FUNCTION soar2.reports(p jsonb DEFAULT '{}'::jsonb)
RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object(
    'rows', COALESCE((SELECT jsonb_agg(soar2.report_line(r) ORDER BY r.id DESC) FROM (SELECT * FROM soar2.report ORDER BY id DESC LIMIT LEAST(GREATEST(COALESCE(soar2.safe_num(p->>'limit')::int, 30), 1), 200)) r), '[]'::jsonb),
    'total', (SELECT count(*) FROM soar2.report),
    'enabled', COALESCE((SELECT s.enabled FROM soar2.stage s WHERE s.stage = 'report'), false), 'dry_run', COALESCE((SELECT bool_or(s.dry_run) FROM soar2.stage s WHERE s.stage IN ('report', 'notify')), false),
    'workflow_id', (SELECT s.workflow_id FROM soar2.stage s WHERE s.stage = 'report'),
    'beat', extract(epoch FROM (soar2.state_get('heartbeat:dispatch:report')->>'at')::timestamptz), 'asks', soar2.state_get('slack:asks'),
    'slack', jsonb_build_object('channel', soar2.state_get('check:slack')->>'channel', 'scopes', COALESCE(soar2.state_get('check:slack')->'scopes', '[]'::jsonb), 'state', soar2.state_get('check:slack')->>'state'),
    'cfg', (SELECT jsonb_object_agg(c.name, c.value) FROM soar2.config c WHERE c.name LIKE 'report\_%'))
$$;

-- one report with its text; with_file: the Word file too
CREATE OR REPLACE FUNCTION soar2.report_get(p_id bigint, p_with_file boolean DEFAULT false)
RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT soar2.report_line(r) || jsonb_build_object('report', r.report) || CASE WHEN p_with_file THEN jsonb_build_object('document', r.document, 'file_name', r.report->>'file_name') ELSE '{}'::jsonb END
    FROM soar2.report r WHERE r.id = p_id
$$;

-- how many alerts a period has, before somebody asks for it
CREATE OR REPLACE FUNCTION soar2.report_preview(p_from text, p_to text)
RETURNS jsonb LANGUAGE sql STABLE AS $$
  SELECT jsonb_build_object('from', x.f, 'to', x.t, 'alerts', (SELECT count(*) FROM soar2.alert a WHERE a.ts >= x.f AND a.ts < x.t),
    'incidents', (SELECT count(DISTINCT a.incident_id) FROM soar2.alert a WHERE a.ts >= x.f AND a.ts < x.t),
    'minutes', soar2.report_minutes((SELECT count(*) FROM soar2.alert a WHERE a.ts >= x.f AND a.ts < x.t)))
    FROM (SELECT soar2.safe_ts(p_from) AS f, LEAST(COALESCE(soar2.safe_ts(p_to), now()), now()) AS t) x
$$;

CREATE OR REPLACE FUNCTION soar2.report_cancel(p_id bigint)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE v text;
BEGIN
  UPDATE soar2.report SET status = 'cancelled', finished_at = now(), progress = jsonb_build_object('step', 'cancelled', 'at', now()) WHERE id = p_id AND status IN ('queued', 'running') RETURNING status INTO v;
  IF v IS NULL THEN RETURN jsonb_build_object('ok', false, 'error', 'This report is not being made any more.'); END IF;
  UPDATE soar2.job SET status = 'cancelled', done_at = now(), updated_at = now(), lease_until = NULL, last_error = 'cancelled' WHERE stage = 'report' AND payload->>'report_id' = p_id::text AND status IN ('queued', 'running');
  RETURN jsonb_build_object('ok', true);
END $$;

-- p_what: send = post the finished report in Slack again; make = the same period once more
CREATE OR REPLACE FUNCTION soar2.report_again(p_id bigint, p_what text DEFAULT 'make', p_by text DEFAULT '')
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE r soar2.report%ROWTYPE; v_job bigint;
BEGIN
  SELECT * INTO r FROM soar2.report WHERE id = p_id FOR UPDATE;
  IF NOT FOUND THEN RETURN jsonb_build_object('ok', false, 'error', 'There is no such report.'); END IF;
  IF p_what = 'send' THEN
    IF r.report IS NULL OR r.status NOT IN ('ok', 'degraded') THEN RETURN jsonb_build_object('ok', false, 'error', 'This report was not finished, so there is nothing to send.'); END IF;
    UPDATE soar2.job SET run_after = now(), attempts = 0, last_error = NULL, updated_at = now() WHERE stage = 'report' AND payload->>'report_id' = p_id::text AND status = 'queued' RETURNING job_id INTO v_job;
    IF v_job IS NULL THEN v_job := soar2.enqueue('report', 'run', NULL, 'report:' || p_id, jsonb_build_object('report_id', p_id), 1, 0); END IF;
    UPDATE soar2.job SET max_attempts = 3 WHERE job_id = v_job;
    UPDATE soar2.report SET progress = jsonb_build_object('step', 'send', 'at', now()), delivery = delivery - 'state' - 'ts' - 'file' - 'error' - 'next' WHERE id = p_id;
    RETURN jsonb_build_object('ok', true, 'report_id', p_id, 'message', 'The report is being posted in Slack again.');
  END IF;
  RETURN soar2.report_request(jsonb_build_object('from', r.window_start, 'to', r.window_end, 'type', r.report_type, 'by', COALESCE(NULLIF(p_by, ''), r.requested_by), 'source', 'panel'));
END $$;

COMMIT;
