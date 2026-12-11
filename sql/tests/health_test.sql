-- Health test for 013: check requests, automatic diagnosis after a failed call, verdicts, problems opened / announced /
-- fixed, recovery of waiting work, tickets held back by the budget. Runs in one transaction and rolls back.
\set ON_ERROR_STOP on
\set AUTOCOMMIT off
-- AUTOCOMMIT off: nothing of this is ever kept, not even when the file is run behind another one that ends with COMMIT
BEGIN;

-- a clean slate inside this transaction: live work, checks and problems are out of the way
UPDATE soar2.job SET status = 'cancelled' WHERE status IN ('queued', 'running', 'dead');
DELETE FROM soar2.job WHERE stage = 'check';
DELETE FROM soar2.state WHERE key LIKE 'check:%' OR key IN ('jira:site', 'jira:meta');
DELETE FROM soar2.counter WHERE key LIKE 'check_auto:%' OR key LIKE 'budget:ticket:%';
DELETE FROM soar2.health_log;
UPDATE soar2.incident SET status = 'CLOSED', closed_at = now() WHERE status = 'OPEN';
UPDATE soar2.config SET value = '0' WHERE name = 'health_silence_hours';
UPDATE soar2.config SET value = 'true' WHERE name = 'health_notify';
UPDATE soar2.stage SET enabled = false WHERE stage = 'triage';

DO $$
DECLARE
  v_inc uuid; v_inc2 uuid; v_job bigint; v_id bigint; v_claimer text; r jsonb; h soar2.health_log%ROWTYPE; n int;
  bad jsonb := '{"state":"bad","code":"required_field","text":"this issue type has a required field the pipeline does not fill in: Customer impact","said":"customfield_10050: Customer impact is required.","fix":"Make it optional.","site":"https://example.atlassian.net","steps":[{"id":"rehearsal"}]}';
  ok  jsonb := '{"state":"ok","code":"ok","text":"works","fix":"","said":"","site":"https://example.atlassian.net","steps":[]}';
BEGIN
  INSERT INTO soar2.incident (correlation_key, category, severity, band, risk_final, stage) VALUES ('test|health|1', 'authentication', 'medium', 'REVIEW', 60, 'decided') RETURNING incident_id INTO v_inc;
  INSERT INTO soar2.incident (correlation_key, category, severity, band, risk_final, stage) VALUES ('test|health|2', 'authentication', 'medium', 'REVIEW', 60, 'decided') RETURNING incident_id INTO v_inc2;

  -- asking: one queued check per service, requests merge
  v_id := soar2.check_request('jira', '{"reason":"schedule"}');
  ASSERT soar2.check_request('jira', '{"list":true}') = v_id, 'a second request joins the queued one';
  ASSERT (SELECT payload->>'list' = 'true' AND max_attempts = 2 AND dedupe_key = 'check:jira' FROM soar2.job WHERE job_id = v_id), 'list kept, two tries';
  BEGIN PERFORM soar2.check_request('fax'); ASSERT false, 'unknown service accepted'; EXCEPTION WHEN raise_exception THEN NULL; END;
  UPDATE soar2.job SET status = 'cancelled' WHERE job_id = v_id;
  RAISE NOTICE 'ok  check requests merge per service';

  -- a failed Jira call: the job is retried AND Jira is asked why, with that incident, at most every 5 minutes
  v_job := soar2.enqueue('case', 'sync', v_inc, 'case:' || v_inc);
  PERFORM soar2.claim('case', 5, 60, 'healthtest');
  ASSERT soar2.fail(v_job, 'Jira create INC-1: Bad request - please check your parameters') = 'retry', 'retry';
  SELECT job_id INTO v_id FROM soar2.job WHERE stage = 'check' AND status = 'queued';
  ASSERT (SELECT incident_id = v_inc AND payload->>'service' = 'jira' AND payload->>'reason' = 'failed call' FROM soar2.job WHERE job_id = v_id), 'diagnosis queued for that incident';
  UPDATE soar2.job SET run_after = now() WHERE job_id = v_job;
  PERFORM soar2.claim('case', 5, 60, 'healthtest');
  PERFORM soar2.fail(v_job, 'again');
  ASSERT (SELECT count(*) FROM soar2.job WHERE stage = 'check') = 2, 'one per 5 minutes';      -- the cancelled one above + this one
  PERFORM soar2.fail(v_job, 'x');
  RAISE NOTICE 'ok  a failed call asks the service why';

  -- a crashed worker is not the service's fault
  DELETE FROM soar2.counter WHERE key LIKE 'check_auto:%';
  PERFORM soar2.check_auto('notify', NULL, 'lease expired (worker crashed or timed out)');
  ASSERT NOT EXISTS (SELECT 1 FROM soar2.job WHERE stage = 'check' AND payload->>'service' = 'slack'), 'no Slack check for a crashed worker';
  PERFORM soar2.check_auto('enrich', NULL, 'boom');
  RAISE NOTICE 'ok  crashed workers do not trigger connection checks';

  -- the verdict "bad": stored, the problem opens and is announced once
  PERFORM soar2.claim('check', 5, 60, 'healthtest');
  r := soar2.check_save(jsonb_build_object('job_id', v_id, 'claimer', 'healthtest', 'service', 'jira', 'result', bad));
  ASSERT r->>'state' = 'bad' AND (SELECT status FROM soar2.job WHERE job_id = v_id) = 'done', 'check job done: ' || r::text;
  ASSERT soar2.state_get('check:jira')->>'code' = 'required_field' AND soar2.state_get('check:jira') ? 'since', 'verdict kept';
  ASSERT soar2.state_get('jira:site')->>'url' = 'https://example.atlassian.net', 'site remembered';
  SELECT * INTO h FROM soar2.health_log WHERE problem = 'jira' AND fixed_at IS NULL;
  ASSERT h.severity = 'critical' AND h.said_at IS NOT NULL AND h.detail LIKE '%Customer impact%' AND h.fix = 'Make it optional.', 'problem opened with the reason: ' || h.detail;
  ASSERT (SELECT payload->>'state' = 'failing' AND payload->>'kind' = 'health' FROM soar2.job WHERE dedupe_key = 'notify:ops:health:jira' AND status = 'queued'), 'announced in Slack';
  UPDATE soar2.job SET status = 'done', done_at = now() WHERE dedupe_key = 'notify:ops:health:jira';
  PERFORM soar2.health_watch();
  ASSERT NOT EXISTS (SELECT 1 FROM soar2.job WHERE dedupe_key = 'notify:ops:health:jira' AND status = 'queued'), 'not announced again at once';
  ASSERT (SELECT seen FROM soar2.health_log WHERE problem = 'jira') = 2, 'still the same problem';
  UPDATE soar2.health_log SET said_at = now() - interval '25 hours' WHERE problem = 'jira';
  PERFORM soar2.health_watch();
  ASSERT EXISTS (SELECT 1 FROM soar2.job WHERE dedupe_key = 'notify:ops:health:jira' AND status = 'queued'), 'a critical one is repeated after a day';
  UPDATE soar2.job SET status = 'done', done_at = now() WHERE dedupe_key = 'notify:ops:health:jira';
  RAISE NOTICE 'ok  a broken connection opens one problem, announced once, repeated daily';

  -- a broken connection is checked again soon, a healthy one hourly
  UPDATE soar2.state SET value = value || jsonb_build_object('at', now() - interval '11 minutes') WHERE key = 'check:jira';
  PERFORM soar2.state_set('check:slack', ok || jsonb_build_object('at', now() - interval '11 minutes'));
  PERFORM soar2.state_set('check:wazuh', ok || jsonb_build_object('at', now() - interval '61 minutes'));
  n := soar2.check_schedule();
  ASSERT n = 2 AND NOT EXISTS (SELECT 1 FROM soar2.job WHERE stage = 'check' AND status = 'queued' AND payload->>'service' = 'slack'), 'jira (broken) and wazuh (due), not slack: ' || n;
  RAISE NOTICE 'ok  schedule: broken every 10 min, healthy every 60 min';

  -- Jira works again: the job waiting for its next try and the one given up both go out, and Slack hears it
  v_id := soar2.enqueue('case', 'sync', v_inc2, 'case:' || v_inc2);
  UPDATE soar2.job SET status = 'dead', done_at = now() - interval '3 hours', last_error = 'Jira create INC-2: Bad request', attempts = 5 WHERE job_id = v_id;
  SELECT job_id INTO v_job FROM soar2.job WHERE stage = 'case' AND incident_id = v_inc AND status = 'queued';
  ASSERT v_job IS NOT NULL AND (SELECT run_after > now() FROM soar2.job WHERE job_id = v_job), 'first job waits for its retry';
  r := soar2.check_save(jsonb_build_object('service', 'jira', 'result', ok));
  ASSERT (r->>'sent_again')::int = 2 AND (r->>'kick')::boolean, 'both sent again: ' || r::text;
  ASSERT (SELECT run_after <= now() FROM soar2.job WHERE job_id = v_job), 'the waiting one is due now';
  ASSERT (SELECT status = 'cancelled' AND last_error LIKE 'tried again as job %' FROM soar2.job WHERE job_id = v_id), 'the dead one is replaced';
  ASSERT EXISTS (SELECT 1 FROM soar2.job WHERE stage = 'case' AND incident_id = v_inc2 AND status = 'queued' AND attempts = 0), 'with fresh tries';
  ASSERT (SELECT fixed_at IS NOT NULL FROM soar2.health_log WHERE problem = 'jira' ORDER BY id DESC LIMIT 1), 'problem closed';
  ASSERT (SELECT payload->>'state' = 'fixed' AND payload->>'detail' LIKE '2 waiting ticket updates%' FROM soar2.job WHERE dedupe_key = 'notify:ops:health:jira' AND status = 'queued'), 'the fix is announced';
  RAISE NOTICE 'ok  recovery sends the waiting work and says so';

  -- a probe (something not saved yet) says nothing about the pipeline's own state
  PERFORM soar2.check_save(jsonb_build_object('service', 'slack', 'probe', true, 'result', bad, 'list', '{"channels":[{"id":"C1","name":"soc"}]}'::jsonb));
  ASSERT soar2.state_get('check:slack')->>'state' = 'ok' AND soar2.state_get('check:slack:probe')->>'state' = 'bad', 'probe kept apart';
  ASSERT soar2.state_get('check:slack:list')->'channels'->0->>'name' = 'soc', 'list kept';
  PERFORM soar2.check_save(jsonb_build_object('service', 'jira', 'result', ok, 'list', '{"projects":[{"key":"KAN"}]}'::jsonb));
  PERFORM soar2.check_save(jsonb_build_object('service', 'jira', 'result', ok, 'list', '{"key":"SOC","found":{"key":"SOC"}}'::jsonb));
  ASSERT soar2.state_get('check:jira:list')->'projects'->0->>'key' = 'KAN' AND soar2.state_get('check:jira:list')->'found'->>'key' = 'SOC', 'looking up one space keeps the list';
  RAISE NOTICE 'ok  probes are kept apart';

  -- Slack itself is down: nothing to announce it with; when it is back, it says so
  PERFORM soar2.check_save(jsonb_build_object('service', 'slack', 'result', bad));
  ASSERT (SELECT said_at IS NULL FROM soar2.health_log WHERE problem = 'slack' AND fixed_at IS NULL), 'a Slack failure is not sent to Slack';
  PERFORM soar2.check_save(jsonb_build_object('service', 'slack', 'result', ok));
  ASSERT EXISTS (SELECT 1 FROM soar2.job WHERE dedupe_key = 'notify:ops:health:slack' AND status = 'queued' AND payload->>'state' = 'fixed'), 'back again';
  RAISE NOTICE 'ok  Slack failures are announced when Slack is back';

  -- work given up although the connection answers
  UPDATE soar2.job SET status = 'cancelled' WHERE status = 'queued';
  v_id := soar2.enqueue('decide', 'run', v_inc, 'decide:' || v_inc);
  UPDATE soar2.job SET status = 'dead', done_at = now(), last_error = 'decide: boom' WHERE job_id = v_id;
  PERFORM soar2.health_watch();
  ASSERT (SELECT title LIKE '1 decision failed for good%' AND detail LIKE '%boom%' FROM soar2.health_log WHERE problem = 'jobs:decide' AND fixed_at IS NULL), 'dead job reported';
  ASSERT soar2.requeue('decide') = 1, 'requeue by hand';
  PERFORM soar2.health_watch();
  ASSERT NOT EXISTS (SELECT 1 FROM soar2.health_log WHERE problem = 'jobs:decide' AND fixed_at IS NULL), 'and the problem is gone';
  RAISE NOTICE 'ok  failed-for-good work is reported and can be tried again';

  -- notices can be switched off
  UPDATE soar2.config SET value = 'false' WHERE name = 'health_notify';
  UPDATE soar2.job SET status = 'cancelled' WHERE status = 'queued';
  PERFORM soar2.check_save(jsonb_build_object('service', 'jira', 'result', bad));
  ASSERT NOT EXISTS (SELECT 1 FROM soar2.job WHERE stage = 'notify' AND status = 'queued'), 'no notice with health_notify off';
  ASSERT EXISTS (SELECT 1 FROM soar2.health_log WHERE problem = 'jira' AND fixed_at IS NULL), 'but the problem is still recorded';
  RAISE NOTICE 'ok  Slack notices can be switched off';

  -- tickets held back by the hourly budget: housekeeping creates them while the incident is open and there is room
  UPDATE soar2.job SET status = 'cancelled' WHERE status = 'queued';
  UPDATE soar2.incident SET flags = flags || '{"ticket_deferred":true}' WHERE incident_id = v_inc;
  UPDATE soar2.config SET value = '5' WHERE name = 'ticket_budget_per_hour';
  PERFORM soar2.counter_hit('budget:ticket:' || to_char(now(), 'YYYYMMDDHH24'), 3900, 5);
  r := soar2.housekeeping();
  ASSERT (r->>'tickets')::int = 0, 'budget used up: wait';
  UPDATE soar2.config SET value = '6' WHERE name = 'ticket_budget_per_hour';
  r := soar2.housekeeping();
  ASSERT (r->>'tickets')::int = 1 AND EXISTS (SELECT 1 FROM soar2.job WHERE stage = 'case' AND incident_id = v_inc AND status = 'queued'), 'room for one: ' || r::text;
  ASSERT soar2.ticket_catch_up(24, 10) = 2, 'by hand: every open incident without a ticket';
  UPDATE soar2.incident SET jira_key = 'SOC-1' WHERE incident_id = v_inc;
  ASSERT soar2.ticket_catch_up(24, 10) = 1, 'not the one that has a ticket';
  RAISE NOTICE 'ok  tickets held back by the budget are created later';

  -- an empty batch means "look for work now"
  ASSERT (soar2.ingest('[]'::jsonb)->>'kick')::boolean, 'due work: kick';
  UPDATE soar2.job SET status = 'cancelled' WHERE status = 'queued';
  ASSERT NOT (soar2.ingest('[]'::jsonb)->>'kick')::boolean, 'nothing due: no kick';
  RAISE NOTICE 'ok  empty batch kicks the dispatcher';

  -- silence
  UPDATE soar2.config SET value = '24' WHERE name = 'health_silence_hours';
  UPDATE soar2.alert SET received_at = now() - interval '25 hours';
  IF EXISTS (SELECT 1 FROM soar2.alert) THEN
    ASSERT EXISTS (SELECT 1 FROM soar2.health_problems() WHERE problem = 'silence'), 'silence noticed';
    UPDATE soar2.config SET value = '0' WHERE name = 'health_silence_hours';
    ASSERT NOT EXISTS (SELECT 1 FROM soar2.health_problems() WHERE problem = 'silence'), 'can be switched off';
    RAISE NOTICE 'ok  silence of Wazuh is noticed';
  END IF;

  -- the live view
  r := soar2.health();
  ASSERT r ? 'stages' AND r->'stages' ? 'check' AND r->'checks' ? 'jira' AND (r->'incidents'->>'open')::int = 2, 'health(): ' || (r->'incidents')::text;
  RAISE NOTICE 'ok  live view';
END $$;

ROLLBACK;
