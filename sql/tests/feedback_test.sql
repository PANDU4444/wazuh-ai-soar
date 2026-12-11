-- Verdict form test for 002 and 005: the form only takes a verdict from somebody who has the link of that incident.
-- Runs in one transaction and rolls back.
\set ON_ERROR_STOP on
\set AUTOCOMMIT off
-- AUTOCOMMIT off: nothing of this is ever kept, not even when the file is run behind another one that ends with COMMIT
BEGIN;

CREATE FUNCTION pg_temp.inc(p_ref int, p_status text DEFAULT 'OPEN') RETURNS uuid LANGUAGE sql AS $$
  INSERT INTO soar2.incident (ref, correlation_key, category, severity, band, risk_final, stage, status, last_seen)
  VALUES (900000 + p_ref, 'test|feedback|' || p_ref, 'authentication', 'medium', 'REVIEW', 60, 'decided', p_status, now()) RETURNING incident_id $$;

DO $$
DECLARE
  a uuid := pg_temp.inc(1); b uuid := pg_temp.inc(2); c uuid := pg_temp.inc(3);
  code text := soar2.feedback_code(a); r jsonb; x text; no_such jsonb;
BEGIN
  -- the code: the same one every time, another one for every incident, nothing that can be worked out from the number or the ID
  ASSERT code = soar2.feedback_code(a) AND code ~ '^[0-9a-f]{20}$', 'a code of 20 characters: ' || COALESCE(code, '-');
  ASSERT code <> soar2.feedback_code(b) AND soar2.feedback_code(NULL) IS NULL, 'every incident has its own';
  ASSERT code <> left(encode(sha256(convert_to(a::text, 'UTF8')), 'hex'), 20) AND position(code IN replace(a::text, '-', '')) = 0, 'it is made with the key';
  ASSERT length(soar2.state_get('feedback:key')->>'key') >= 64, 'the key is long';
  RAISE NOTICE 'ok  every incident has a code of its own';

  -- without the right code nothing happens, and the answer is the same whether the incident exists or not
  no_such := soar2.feedback_form('INC-999999999', code, 'False positive', 'x', 'x');
  FOREACH x IN ARRAY ARRAY['', '0', soar2.feedback_code(b), upper(code) || '0', left(code, 19), code || 'a', '%', '<script>'] LOOP
    r := soar2.feedback_form('INC-900001', x, 'False positive', 'nobody', 'closed by a stranger');
    ASSERT NOT (r->>'ok')::boolean AND r = no_such, 'code "' || x || '": ' || r::text;
  END LOOP;
  ASSERT NOT (soar2.feedback_form('INC-900001', NULL, 'False positive', 'x', 'x')->>'ok')::boolean, 'no code at all';
  ASSERT NOT (soar2.feedback_form(a::text, '', 'False positive', 'x', 'x')->>'ok')::boolean, 'the ID of the incident is no code';
  ASSERT NOT (soar2.feedback_form(NULL, code, 'False positive', 'x', 'x')->>'ok')::boolean AND NOT (soar2.feedback_form('', '', '', '', '')->>'ok')::boolean, 'nothing filled in';
  ASSERT position('INC-900001' IN soar2.feedback_form('INC-900001', 'x', 'False positive', 'x', 'x')::text) = 0 AND position('<script>' IN soar2.feedback_form('<script>', '<script>', '<script>', 'x', 'x')::text) = 0, 'the answer does not repeat what was sent';
  ASSERT no_such->>'error' ~ 'link', 'and says where to find the form: ' || no_such::text;
  ASSERT (SELECT status FROM soar2.incident WHERE incident_id = a) = 'OPEN' AND NOT EXISTS (SELECT 1 FROM soar2.feedback WHERE incident_id = a) AND NOT EXISTS (SELECT 1 FROM soar2.event WHERE incident_id = a), 'nothing has changed';
  RAISE NOTICE 'ok  without the code of the incident the form changes nothing and tells nothing';

  -- with the code it works as before
  r := soar2.feedback_form(' INC-900001 ', ' ' || code || ' ', 'False positive', 'Ana', 'our own scanner');
  ASSERT (r->>'ok')::boolean AND r->>'incident' = 'INC-900001' AND r->>'message' ~ 'closed as false positive', r::text;
  ASSERT (SELECT status FROM soar2.incident WHERE incident_id = a) = 'CLOSED' AND (SELECT verdict || '|' || analyst || '|' || source FROM soar2.feedback WHERE incident_id = a) = 'false_positive|Ana|form', 'recorded';
  ASSERT NOT (soar2.feedback_form('INC-900001', code, 'nonsense', 'Ana', '')->>'ok')::boolean, 'a verdict that does not exist';
  RAISE NOTICE 'ok  with the code the verdict is recorded';

  -- long names and notes are cut everywhere they are kept
  r := soar2.feedback_form('INC-900001', code, 'Reopen', repeat('n', 5000), repeat('t', 50000));
  ASSERT (r->>'ok')::boolean AND (SELECT length(flags->>'reopened_by') FROM soar2.incident WHERE incident_id = a) = 80, 'who reopened it: ' || r::text;
  ASSERT (SELECT length(data->>'analyst') = 80 AND length(data->>'notes') <= 500 FROM soar2.event WHERE incident_id = a AND type = 'feedback' ORDER BY event_id DESC LIMIT 1), 'on the timeline';
  RAISE NOTICE 'ok  long texts are cut';

  -- the API has a secret of its own in the webhook: it needs no code
  r := soar2.feedback_apply('INC-900002', 'benign', 'Jira Automation', 'expected', 'api');
  ASSERT (r->>'ok')::boolean AND (SELECT source FROM soar2.feedback WHERE incident_id = b) = 'api', r::text;
  RAISE NOTICE 'ok  the API works as before';

  -- only the two stages that write the link are given the code; it is in no setting, so no export has it either
  SELECT string_agg(s || ':' || (j->>'feedback_code' IS NOT DISTINCT FROM soar2.feedback_code(c))::text, ' ' ORDER BY s) INTO x
    FROM unnest(ARRAY['enrich', 'triage', 'decide', 'case', 'notify', 'respond']) s, LATERAL soar2.job_context(jsonb_build_array(jsonb_build_object('job_id', 1, 'stage', s, 'incident_id', c, 'claimed_by', 't'))) j;
  ASSERT x = 'case:true decide:false enrich:false notify:true respond:false triage:false', x;
  ASSERT NOT EXISTS (SELECT 1 FROM soar2.config WHERE name ILIKE '%feedback%key%') AND position(soar2.state_get('feedback:key')->>'key' IN soar2.config_snapshot()::text) = 0, 'the key is no setting';
  ASSERT position(soar2.state_get('feedback:key')->>'key' IN (SELECT string_agg(j::text, '') FROM soar2.job_context(jsonb_build_array(jsonb_build_object('job_id', 1, 'stage', 'notify', 'incident_id', c, 'claimed_by', 't'))) j)) = 0, 'and no job is given it';
  RAISE NOTICE 'ok  only Slack and Jira are given the code, nobody the key';
END $$;

-- a second run of the files must not make a new key: the links in Slack and Jira would stop working
CREATE TEMP TABLE before AS SELECT soar2.state_get('feedback:key') AS k;
INSERT INTO soar2.state (key, value) VALUES ('feedback:key', '{"key":"other"}') ON CONFLICT (key) DO NOTHING;
DO $$ BEGIN ASSERT (SELECT k FROM before) = soar2.state_get('feedback:key'), 'the key stays'; RAISE NOTICE 'ok  the key stays'; END $$;

ROLLBACK;
\echo ALL FEEDBACK TESTS PASSED
