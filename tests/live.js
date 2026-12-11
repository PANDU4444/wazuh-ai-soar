// What e2e.js, burst.js and flood.js have in common: they send alerts through your live pipeline and must not touch anything of yours.
//   - Every alert of a run belongs to a tenant of its own (header X-Tenant-Id). It never joins one of your incidents, and exactly the run's own data is removed at the end.
//   - Slack, Jira and blocking only record what they would do while a run goes on. Every setting is put back, also when the test fails or is stopped.
//     If it was killed, the next run of any of these tests puts everything back first.
//   - Your counters stay as they are: the used part of the threat-intel quotas, and which report requests were answered already.
//     Nor are the made-up hosts of a test learned as addresses of your network (learn_agent_ips is off meanwhile; a host of yours is learned with its next alert).
const fs = require('fs');
const path = require('path');
const { execFileSync } = require('child_process');

const STACK = path.join(__dirname, '..', 'stack');
const env = Object.fromEntries(fs.readFileSync(path.join(STACK, '.env'), 'utf8').split('\n')
  .filter((l) => l.includes('=') && !l.startsWith('#')).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1).trim()]));
const API_KEY = fs.readFileSync(path.join(STACK, '.n8n-api-key'), 'utf8').trim();
const N8N = 'http://' + (/^(|0\.0\.0\.0|::|\*)$/.test(env.N8N_BIND || '') ? '127.0.0.1' : env.N8N_BIND) + ':' + env.N8N_PORT;
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
const psql = (sql) => execFileSync('docker', ['exec', '-i', 'soar-postgres', 'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'soar', '-d', 'soar', '-At', '-q'], { input: sql, encoding: 'utf8', maxBuffer: 1 << 28 }).trim();
const q = (sql) => JSON.parse(psql("SELECT COALESCE(json_agg(t), '[]') FROM (" + sql + ') t') || '[]');
const lit = (v) => "'" + String(v).replace(/'/g, "''") + "'";
const api = (p) => fetch(N8N + '/api/v1' + p, { headers: { 'X-N8N-API-KEY': API_KEY } }).then((r) => r.json());

/** the paths set in the n8n nodes. hook: where Wazuh sends its alerts (the alert buffer); inner: where the buffer hands them to the pipeline */
async function triggerPaths() {
  const nodes = [];
  for (const stage of ['enrich', 'buffer']) nodes.push(...((await api('/workflows/' + psql('SELECT workflow_id FROM soar2.stage WHERE stage = ' + lit(stage)))).nodes || []));
  const node = (n) => nodes.find((x) => x.name === n) || { parameters: {} };
  const p = { hook: node('Alerts from Wazuh').parameters.path, inner: node('Wazuh alerts').parameters.path, api: node('Feedback API').parameters.path, form: node('Feedback form').parameters.path };
  if (!p.hook || !p.inner || !p.api || !p.form) throw new Error('could not read the trigger paths: deploy the workflows first');
  return p;
}

// ─── the run ───
const RECORD_ONLY = "('notify', 'case', 'respond')";
let own = '';                                                            // the tenant of this run, from begin() to end()
const alive = (pid) => { try { process.kill(Number(pid), 0); return true; } catch (e) { return e.code === 'EPERM'; } };

/** name: e2e, burst or flood; overrides: settings (soar2.config) for this run. Returns {tenant, t0, at} */
function begin(name, overrides) {
  const old = q("SELECT value, updated_at > now() - interval '12 hours' AS fresh FROM soar2.state WHERE key = 'test'")[0];
  if (old && old.fresh && alive(old.value.pid)) throw new Error('another test is running (' + old.value.tenant + '): let it finish first');
  if (old) {
    console.log('An earlier test (' + old.value.tenant + ') was cut off: putting its settings back and removing its data first.\n');
    settle(old.value.tenant, 3);
    clean(old.value.tenant);
    restore();
  }
  const tenant = name + '-' + Date.now().toString(36);
  const set = Object.assign({ tenancy_enabled: 'true', learn_agent_ips: 'false' }, overrides);
  psql(`BEGIN;
    INSERT INTO soar2.state (key, value) SELECT 'test', jsonb_build_object('tenant', ${lit(tenant)}, 'pid', ${process.pid}, 'started', clock_timestamp(),
      'config', (SELECT jsonb_object_agg(name, value) FROM soar2.config WHERE name IN (${Object.keys(set).map(lit).join(', ')})),
      'stages', (SELECT jsonb_object_agg(stage, dry_run) FROM soar2.stage WHERE stage IN ${RECORD_ONLY}),
      'budgets', (SELECT COALESCE(jsonb_object_agg(key, n), '{}') FROM soar2.counter WHERE key LIKE 'budget:notify:%' OR key LIKE 'budget:ticket:%'));
    ${Object.entries(set).map(([k, v]) => `UPDATE soar2.config SET value = ${lit(v)} WHERE name = ${lit(k)};`).join(' ')}
    UPDATE soar2.stage SET dry_run = true WHERE stage IN ${RECORD_ONLY};
    COMMIT;`);
  own = tenant;
  for (const s of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(s, () => { console.log('\nstopped: putting everything back ...'); end(false, true); process.exit(1); });
  return { tenant, t0: psql('SELECT clock_timestamp()'), at: new Date().toISOString() };
}

/** the settings as they were */
function restore() {
  psql(`BEGIN;
    UPDATE soar2.config c SET value = x.value FROM soar2.state s, jsonb_each_text(s.value->'config') x WHERE s.key = 'test' AND c.name = x.key;
    UPDATE soar2.stage t SET dry_run = x.value::boolean FROM soar2.state s, jsonb_each_text(s.value->'stages') x WHERE s.key = 'test' AND t.stage = x.key;
    DELETE FROM soar2.state WHERE key = 'test';
    COMMIT;`);
}

/** nothing of the run may be on its way any more when the settings go back: alerts that still wait are taken out, jobs that wait are dropped, running ones finish.
    looks = how often in a row nothing may be found: alerts of a run that was stopped can still come out of n8n for a few seconds */
function settle(tenant, looks) {
  const mine = `incident_id IN (SELECT incident_id FROM soar2.incident WHERE tenant_id = ${lit(tenant)})`;
  for (let quiet = 0, i = 0; quiet < looks && i < 90; i++) {
    if (i) Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 1000);
    const left = psql(`WITH b AS (DELETE FROM soar2.buffer WHERE tenant = ${lit(tenant)} AND done_at IS NULL RETURNING 1), j AS (DELETE FROM soar2.job WHERE status = 'queued' AND ${mine} RETURNING 1)
      SELECT (SELECT count(*) FROM b) + (SELECT count(*) FROM soar2.job WHERE status = 'running' AND ${mine})`);
    quiet = left === '0' ? quiet + 1 : 0;
  }
}

/** removes what the run made, and nothing else. keep = its incidents and alerts stay, but closed: nothing may happen to them when Slack and Jira are live again */
function clean(tenant, keep) {
  const T = lit(tenant);
  psql(`BEGIN;
    CREATE TEMP TABLE mine ON COMMIT DROP AS SELECT incident_id FROM soar2.incident WHERE tenant_id = ${T};
    DELETE FROM soar2.counter WHERE key LIKE 'dedup:' || ${T} || ':%' OR key LIKE 'rate:%'
       OR key IN (SELECT 'flood:' || host(src_ip) FROM soar2.alert WHERE tenant_id = ${T} UNION SELECT 'campaign_notice:' || agent_name FROM soar2.alert WHERE tenant_id = ${T});
    -- pages and tickets were only recorded meanwhile, so the hour's budget is what it was
    DELETE FROM soar2.counter c USING soar2.state s WHERE s.key = 'test' AND (c.key LIKE 'budget:notify:%' OR c.key LIKE 'budget:ticket:%') AND NOT COALESCE(s.value->'budgets' ? c.key, false);
    UPDATE soar2.counter c SET n = (s.value->'budgets'->>c.key)::bigint FROM soar2.state s WHERE s.key = 'test' AND s.value->'budgets' ? c.key;
    DELETE FROM soar2.job j USING soar2.state s WHERE s.key = 'test' AND j.incident_id IS NULL AND j.stage = 'notify' AND (j.payload->>'kind' LIKE 'storm%' OR j.payload->>'kind' = 'health') AND j.created_at >= (s.value->>'started')::timestamptz;
    -- what the pipeline found wrong with itself meanwhile (a test sends a broken message on purpose) was only recorded. What is real is found again at the next look, and announced then
    DELETE FROM soar2.health_log h USING soar2.state s WHERE s.key = 'test' AND h.opened_at >= (s.value->>'started')::timestamptz;
    DELETE FROM soar2.state WHERE key IN ('storm', 'storm_notice', 'kick');
    ${keep ? `UPDATE soar2.incident SET status = 'CLOSED', closed_at = now() WHERE tenant_id = ${T} AND status = 'OPEN';` : `
    DELETE FROM soar2.action WHERE incident_id IN (SELECT incident_id FROM mine);
    DELETE FROM soar2.ai_verdict WHERE incident_id IN (SELECT incident_id FROM mine);
    DELETE FROM soar2.ai_call WHERE job_ref IN (SELECT job_id::text FROM soar2.job WHERE incident_id IN (SELECT incident_id FROM mine));
    DELETE FROM soar2.job WHERE incident_id IN (SELECT incident_id FROM mine);
    DELETE FROM soar2.incident WHERE incident_id IN (SELECT incident_id FROM mine);
    DELETE FROM soar2.alert WHERE tenant_id = ${T};
    WITH d AS (DELETE FROM soar2.buffer WHERE tenant = ${T} RETURNING received_at::date AS day, result)
      UPDATE soar2.buffer_day b SET n = GREATEST(b.n - x.n, 0) FROM (SELECT day, result, count(*) AS n FROM d GROUP BY 1, 2) x WHERE b.day = x.day AND b.result = x.result;
    DELETE FROM soar2.buffer_day WHERE n = 0;`}
    COMMIT;`);
}

/** at the end of every run; keep = leave the run's data in the database; cut = it was stopped or broke off */
function end(keep, cut) {
  if (!own) return;                                                      // it never began (another test is running), or everything is put back already
  const tenant = own;
  own = '';
  settle(tenant, cut ? 3 : 1);
  clean(tenant, keep);
  restore();
}

/** a run that broke off: everything back, say why, leave */
function broke(name, keep, e) {
  try { end(keep, true); } catch (x) { console.error('The settings could not be put back now (' + x.message.split('\n')[0] + '): start any of these tests again, it does that first.'); }
  console.error(name + ' ERROR: ' + e.message);
  process.exit(1);
}

/** headers of an alert of this run */
const headers = (run) => ({ 'Content-Type': 'application/json', 'X-Wazuh-Secret': env.WAZUH_WEBHOOK_SECRET, 'X-Tenant-Id': run.tenant });

/** what the alert buffer has of this run: {stored, different, waiting, new, updated, duplicate, failed} */
const buffered = (run) => q(`SELECT count(*)::int AS stored, (count(*) FILTER (WHERE done_at IS NULL))::int AS waiting, ${['new', 'updated', 'duplicate', 'failed'].map((r) => `(count(*) FILTER (WHERE result = '${r}'))::int AS ${r}`).join(', ')}
  FROM soar2.buffer WHERE tenant = ${lit(run.tenant)}`)[0];

/** jobs of this run that are not finished yet */
const pending = (run, stages) => Number(psql(`SELECT count(*) FROM soar2.job j JOIN soar2.incident i USING (incident_id) WHERE i.tenant_id = ${lit(run.tenant)} AND j.status IN ('queued', 'running') AND j.stage IN (${stages.map(lit).join(', ')})`));

/** n8n runs with this status (error, waiting) that began during the test */
const runs = async (run, status) => ((await api('/executions?status=' + status + '&limit=100')).data || []).filter((x) => x.startedAt >= run.at).map((x) => x.workflowId + ' #' + x.id);
const executionErrors = (run) => runs(run, 'error');

let failures = 0;
function check(name, fn) { try { fn(); console.log('ok   ' + name); } catch (e) { failures++; console.log('FAIL ' + name + '\n     ' + e.message); } }

module.exports = { N8N, env, api, alive, sleep, psql, q, lit, triggerPaths, begin, end, broke, headers, buffered, pending, runs, executionErrors, check, failures: () => failures };
