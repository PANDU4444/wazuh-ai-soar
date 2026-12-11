-- Pipeline test for 004/005: ingest, correlation, dedup, supersede, reopen, context, apply, housekeeping, feedback.
-- Runs in one transaction and rolls back.
\set ON_ERROR_STOP on
\set AUTOCOMMIT off
-- AUTOCOMMIT off: nothing of this is ever kept, not even when the file is run behind another one that ends with COMMIT
BEGIN;
UPDATE soar2.config SET value = 'true' WHERE name = 'lab_testnets_public';   -- 203.0.113.0/24 acts as public here

CREATE TEMP TABLE t_alert (n int PRIMARY KEY, a jsonb);
INSERT INTO t_alert VALUES
 (1, '{"alert_id":"00000000-0000-4000-8000-000000000001","ts":"2026-11-29T12:00:00Z","rule_id":"5710","rule_level":5,
       "rule_desc":"sshd: Attempt to login using a non-existent user","groups":["syslog","sshd","authentication_failed"],
       "agent_id":"001","agent_name":"web-01","src_ip":"203.0.113.50","user":"admin","base_category":"authentication",
       "severity":"low","mitre_ids":["T1110.001"],"flags":{"auth_failure":true},"dedup_key":"5710|001|203.0.113.50|admin",
       "iocs":[{"value":"203.0.113.50","type":"ip"}],"full_log":"Failed password for invalid user admin from 203.0.113.50"}'),
 (2, '{"alert_id":"00000000-0000-4000-8000-000000000002","ts":"2026-11-29T12:00:05Z","rule_id":"5710","rule_level":5,
       "rule_desc":"sshd: Attempt to login using a non-existent user","groups":["syslog","sshd","authentication_failed"],
       "agent_id":"001","agent_name":"web-01","src_ip":"203.0.113.50","user":"admin","base_category":"authentication",
       "severity":"low","mitre_ids":["T1110.001"],"flags":{"auth_failure":true},"dedup_key":"5710|001|203.0.113.50|admin",
       "iocs":[{"value":"203.0.113.50","type":"ip"}],"full_log":"Failed password for invalid user admin from 203.0.113.50"}'),
 (3, '{"alert_id":"00000000-0000-4000-8000-000000000003","ts":"2026-11-29T12:00:09Z","rule_id":"5710","rule_level":5,
       "rule_desc":"sshd: Attempt to login using a non-existent user","groups":["syslog","sshd","authentication_failed"],
       "agent_id":"001","agent_name":"web-01","src_ip":"203.0.113.50","user":"oracle","base_category":"authentication",
       "severity":"low","mitre_ids":["T1110.001"],"flags":{"auth_failure":true},"dedup_key":"5710|001|203.0.113.50|oracle",
       "iocs":[{"value":"203.0.113.50","type":"ip"}],"full_log":"Failed password for invalid user oracle from 203.0.113.50"}'),
 (4, '{"alert_id":"00000000-0000-4000-8000-000000000004","ts":"2026-11-29T12:01:10Z","rule_id":"5715","rule_level":3,
       "rule_desc":"sshd: authentication success","groups":["syslog","sshd","authentication_success"],
       "agent_id":"001","agent_name":"web-01","src_ip":"203.0.113.50","user":"deploy","base_category":"authentication",
       "severity":"low","mitre_ids":["T1078"],"flags":{"auth_success":true},"dedup_key":"5715|001|203.0.113.50|deploy",
       "iocs":[{"value":"203.0.113.50","type":"ip"}],"full_log":"Accepted password for deploy from 203.0.113.50"}'),
 (5, '{"alert_id":"00000000-0000-4000-8000-000000000005","ts":"2026-11-29T12:02:00Z","rule_id":"550","rule_level":7,
       "rule_desc":"Integrity checksum changed.","groups":["ossec","syscheck","syscheck_entry_modified"],
       "agent_id":"001","agent_name":"web-01","src_ip":"","file_path":"/etc/passwd","base_category":"fim",
       "severity":"medium","flags":{"crit_fim_path":true},"dedup_key":"550|001|/etc/passwd","iocs":[]}'),
 (6, '{"alert_id":"00000000-0000-4000-8000-000000000006","ts":"2026-11-29T12:03:00Z","rule_id":"23506","rule_level":13,
       "rule_desc":"CVE-2024-6387 affects openssh-server","groups":["vulnerability-detector"],"agent_id":"001",
       "agent_name":"web-01","cve":"CVE-2024-6387","vuln_cvss":"9.8","vuln_severity":"Critical","vuln_package":"openssh-server 1:9.6p1",
       "base_category":"cve","severity":"critical","dedup_key":"23506|001|CVE-2024-6387","iocs":[{"value":"CVE-2024-6387","type":"cve"}]}');

DO $$
DECLARE r jsonb; v_inc uuid; v_inc2 uuid; v_fim uuid; v_cve uuid; ctx jsonb; res jsonb; v_job jsonb;
BEGIN
  -- 1: new incident keyed on the attacker IP
  r := soar2.ingest((SELECT jsonb_agg(a) FROM t_alert WHERE n = 1));
  ASSERT r->'results'->0->>'status' = 'new', 'alert 1 new: ' || r::text;
  ASSERT r->'results'->0->>'correlation_key' = 'ioc|203.0.113.50', 'attacker key: ' || (r->'results'->0->>'correlation_key');
  v_inc := (r->'results'->0->>'incident_id')::uuid;
  ASSERT (SELECT count(*) FROM soar2.job WHERE incident_id = v_inc AND stage = 'enrich' AND status = 'queued') = 1, 'enrich queued';
  ASSERT r->>'kick' = 'true', 'kick on new work';
  RAISE NOTICE 'ok  new incident (ioc key, enrich queued, kick)';

  -- 2: exact duplicate is counted, not re-processed
  r := soar2.ingest((SELECT jsonb_agg(a) FROM t_alert WHERE n = 2));
  ASSERT r->'results'->0->>'status' = 'duplicate', 'alert 2 duplicate';
  ASSERT (SELECT dup_count FROM soar2.incident WHERE incident_id = v_inc) = 1, 'dup_count';
  ASSERT (SELECT count(*) FROM soar2.alert WHERE incident_id = v_inc) = 1, 'duplicate not stored as an alert';
  RAISE NOTICE 'ok  duplicate counted';

  -- 3: same attacker, new user: same incident, no material change, no new job
  r := soar2.ingest((SELECT jsonb_agg(a) FROM t_alert WHERE n = 3));
  ASSERT r->'results'->0->>'status' = 'updated' AND (r->'results'->0->>'incident_id')::uuid = v_inc, 'alert 3 merged';
  ASSERT jsonb_array_length(r->'results'->0->'reasons') = 0, 'no material change: ' || (r->'results'->0->>'reasons');
  ASSERT (SELECT alert_count FROM soar2.incident WHERE incident_id = v_inc) = 2, 'alert_count 2';
  ASSERT (SELECT entities->'users' FROM soar2.incident WHERE incident_id = v_inc) @> '["admin","oracle"]', 'users merged';
  RAISE NOTICE 'ok  merge without re-assessment';

  -- 4: login success after failures: high-signal, fast lane
  r := soar2.ingest((SELECT jsonb_agg(a) FROM t_alert WHERE n = 4));
  ASSERT r->'results'->0->'reasons' ? 'auth_success_after_failures', 'auth success detected: ' || (r->'results'->0->>'reasons');
  ASSERT r->'results'->0->'jobs' ? 'decide', 'fast-lane decide';
  ASSERT (SELECT priority FROM soar2.job WHERE incident_id = v_inc AND stage = 'enrich' AND status = 'queued') = 0, 'enrich escalated to p0';
  RAISE NOTICE 'ok  auth success after failures -> fast lane';

  -- 5 and 6: critical FIM path, critical CVE (separate incidents by grain)
  r := soar2.ingest((SELECT jsonb_agg(a ORDER BY n) FROM t_alert WHERE n IN (5, 6)));
  ASSERT r->'results'->0->>'correlation_key' = 'fim|550|critical', 'fim key';
  ASSERT r->'results'->0->'reasons' ? 'critical_path', 'critical path';
  ASSERT r->'results'->1->>'correlation_key' = 'cve|web-01', 'cve key: ' || (r->'results'->1->>'correlation_key');
  ASSERT r->'results'->1->'reasons' ? 'critical_cve', 'critical cve';
  v_fim := (r->'results'->0->>'incident_id')::uuid;
  v_cve := (r->'results'->1->>'incident_id')::uuid;
  ASSERT (SELECT category FROM soar2.incident WHERE incident_id = v_cve) = 'cve', 'critical CVE stays a cve incident';
  ASSERT (SELECT severity FROM soar2.incident WHERE incident_id = v_cve) = 'critical', 'but keeps critical severity';
  RAISE NOTICE 'ok  FIM critical path and critical CVE';

  -- supersede: an expired correlation window opens a NEW incident and keeps the old one (v1 bug B5)
  UPDATE soar2.incident SET last_seen = now() - interval '3 hours' WHERE incident_id = v_inc;
  r := soar2.ingest(jsonb_build_array((SELECT a FROM t_alert WHERE n = 3) ||
         '{"alert_id":"00000000-0000-4000-8000-000000000007","dedup_key":"5710|001|203.0.113.50|guest","user":"guest"}'));
  v_inc2 := (r->'results'->0->>'incident_id')::uuid;
  ASSERT v_inc2 <> v_inc AND r->'results'->0->>'status' = 'new', 'new incident after window';
  ASSERT (SELECT status FROM soar2.incident WHERE incident_id = v_inc) = 'SUPERSEDED', 'old incident superseded, not overwritten';
  ASSERT (SELECT supersedes FROM soar2.incident WHERE incident_id = v_inc2) = v_inc, 'linked';
  ASSERT EXISTS (SELECT 1 FROM soar2.event WHERE incident_id = v_inc AND type = 'superseded' AND ticket), 'old ticket gets a pointer';
  RAISE NOTICE 'ok  supersede instead of overwrite';

  -- reopen: a recently closed incident reopens on new activity
  UPDATE soar2.incident SET status = 'CLOSED', closed_at = now() - interval '1 hour' WHERE incident_id = v_fim;
  r := soar2.ingest(jsonb_build_array((SELECT a FROM t_alert WHERE n = 5) ||
         '{"alert_id":"00000000-0000-4000-8000-000000000008","dedup_key":"550|001|/etc/passwd|2"}'));
  ASSERT (r->'results'->0->>'incident_id')::uuid = v_fim AND r->'results'->0->'reasons' ? 'reopened', 'reopened';
  ASSERT (SELECT status FROM soar2.incident WHERE incident_id = v_fim) = 'OPEN', 'open again';
  RAISE NOTICE 'ok  reopen';

  -- worker context + apply
  UPDATE soar2.stage SET enabled = true, workflow_id = 'wf-enrich' WHERE stage = 'enrich';
  SELECT d.jobs->0 INTO v_job FROM soar2.dispatch('test') d WHERE d.stage = 'enrich' LIMIT 1;
  ASSERT v_job IS NOT NULL, 'enrich dispatched';
  SELECT c INTO ctx FROM soar2.job_context(jsonb_build_array(v_job)) c;
  ASSERT ctx->'incident'->>'ref_label' LIKE 'INC-%', 'context incident';
  ASSERT jsonb_array_length(ctx->'alerts') >= 1, 'context alerts';
  ASSERT ctx->'cfg'->>'correlation_mode' = 'attacker', 'context cfg';
  ASSERT ctx->'primary_ip' IS NULL OR (ctx->'primary_ip'->>'public')::boolean, 'primary ip public';
  res := soar2.apply(jsonb_build_object(
    'claimer', v_job->>'claimed_by',
    'complete', jsonb_build_array((v_job->>'job_id')::bigint),
    'incidents', jsonb_build_array(jsonb_build_object('incident_id', v_job->>'incident_id',
                    'fields', jsonb_build_object('stage', 'enriched', 'risk_det', 64, 'ti_verdict', 'unknown'),
                    'flags', jsonb_build_object('scored_at', now()))),
    'events', jsonb_build_array(jsonb_build_object('incident_id', v_job->>'incident_id', 'actor', 'enrich', 'type', 'enriched',
                    'data', jsonb_build_object('risk_det', 64))),
    'iocs', jsonb_build_array(jsonb_build_object('value', '203.0.113.50', 'type', 'ip', 'provider', 'test', 'verdict', 'suspicious', 'score', 40, 'ttl_sec', 60)),
    'enqueue', jsonb_build_array(jsonb_build_object('stage', 'decide', 'incident_id', v_job->>'incident_id',
                    'dedupe_key', 'decide:' || (v_job->>'incident_id'), 'payload', jsonb_build_object('reasons', jsonb_build_array('enriched')), 'priority', 3))));
  ASSERT (res->>'completed')::int = 1 AND (res->>'events')::int = 1 AND (res->>'enqueued')::int = 1, 'apply counts: ' || res::text;
  ASSERT (SELECT stage FROM soar2.incident WHERE incident_id = (v_job->>'incident_id')::uuid) = 'enriched', 'incident updated';
  ASSERT (SELECT status FROM soar2.job WHERE job_id = (v_job->>'job_id')::bigint) = 'done', 'job done';
  RAISE NOTICE 'ok  dispatch -> job_context -> apply';

  -- housekeeping closes idle low-value incidents, keeps high-value ones
  -- older than every live incident, so live idle ones cannot use up closure_max_per_run first
  UPDATE soar2.incident SET last_seen = LEAST(now() - interval '2 hours', (SELECT min(last_seen) FROM soar2.incident) - interval '1 minute')
   WHERE incident_id IN (v_inc2, v_fim);
  res := soar2.housekeeping();
  ASSERT (SELECT status FROM soar2.incident WHERE incident_id = v_inc2) = 'CLOSED', 'idle auth incident closed';
  ASSERT (SELECT status FROM soar2.incident WHERE incident_id = v_fim) = 'OPEN', 'critical FIM path never auto-closes';
  RAISE NOTICE 'ok  housekeeping (%)', res->>'closed';

  -- analyst feedback by INC number (v1 bug B2)
  res := soar2.feedback_apply('INC-' || (SELECT ref FROM soar2.incident WHERE incident_id = v_fim), 'False positive', 'alice', 'package update', 'test');
  ASSERT (res->>'ok')::boolean, 'feedback ok: ' || res::text;
  ASSERT (SELECT status FROM soar2.incident WHERE incident_id = v_fim) = 'CLOSED', 'FP closes';
  res := soar2.feedback_apply(left(v_fim::text, 8), 'reopen', 'alice', '', 'test');
  ASSERT (res->>'ok')::boolean AND (SELECT protected FROM soar2.incident WHERE incident_id = v_fim), 'reopen by short id protects';
  res := soar2.feedback_apply('INC-999999', 'tp', 'alice', '', 'test');
  ASSERT NOT (res->>'ok')::boolean, 'unknown incident reported';
  RAISE NOTICE 'ok  feedback';

  RAISE NOTICE 'ALL PIPELINE TESTS PASSED';
END $$;

ROLLBACK;
