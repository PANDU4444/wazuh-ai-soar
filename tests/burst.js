// Burst test: a massive, continuous hit through the live webhook, the way Wazuh delivers it (one alert per request).
// Checks exact-duplicate suppression, correlation, flood escalation to the fast track, storm mode and paging control.
//   node v2/tests/burst.js           run, report, then delete the test data
//   node v2/tests/burst.js --keep    keep the test incidents for inspection
// Your own incidents, Slack, Jira and Wazuh are not touched, see live.js.
// AI routing is switched off for the run (triage is deferred during a storm anyway); storm_per_min keeps its live value.
const assert = require('assert');
const live = require('./live.js');

const { N8N, sleep, psql, q, lit, check } = live;
const KEEP = process.argv.includes('--keep');
let HOOK = '';

const ATTACKER = '203.0.113.66';
const OVERRIDES = { lab_testnets_public: 'true', ai_enabled: 'false' };
let run;

let seq = 0;
function wazuhAlert(o) {
  seq++;
  return { timestamp: new Date(Date.now() + seq).toISOString().replace('Z', '+0000'), id: String(1790000000 + seq),
    rule: { id: o.rule, level: o.level, description: o.desc, groups: o.groups },
    agent: { id: o.agentId, name: o.agent, ip: '192.168.56.20' }, manager: { name: 'wazuh-manager' },
    full_log: o.log, data: o.data, location: o.location };
}
function sshFail(user) {
  return wazuhAlert({ rule: '5710', level: 5, desc: 'sshd: Attempt to login using a non-existent user',
    groups: ['syslog', 'sshd', 'authentication_failed', 'invalid_login'], agentId: '001', agent: 'web-01', location: '/var/log/auth.log',
    log: 'Nov 30 12:00:00 web-01 sshd[' + (3000 + seq) + ']: Failed password for invalid user ' + user + ' from ' + ATTACKER + ' port ' + (40000 + seq) + ' ssh2',
    data: { srcip: ATTACKER, srcport: String(40000 + seq), dstuser: user } });
}
function sqli(src) {
  return wazuhAlert({ rule: '31103', level: 7, desc: 'SQL injection attempt.', groups: ['web', 'accesslog', 'attack', 'sql_injection'],
    agentId: '002', agent: 'web-02', location: '/var/log/nginx/access.log',
    log: src + ' - - [30/Nov/2026:12:00:00 +0000] "GET /products.php?id=1%20UNION%20SELECT%20password%20FROM%20users HTTP/1.1" 404 512 "-" "sqlmap/1.8"',
    data: { srcip: src, url: '/products.php?id=1 UNION SELECT password FROM users', id: '404' } });
}

async function post(batch, concurrency) {
  const codes = {};
  let i = 0;
  const worker = async () => {
    while (i < batch.length) {
      const a = batch[i++];
      const r = await fetch(HOOK, { method: 'POST', headers: live.headers(run), body: JSON.stringify(a) }).catch((e) => ({ status: 'ERR ' + e.message }));
      codes[r.status] = (codes[r.status] || 0) + 1;
    }
  };
  await Promise.all(Array.from({ length: concurrency }, worker));
  return codes;
}

(async () => {
  run = live.begin('burst', OVERRIDES);
  const MINE = 'i.tenant_id = ' + lit(run.tenant);                       // in every query: FROM soar2.incident i
  HOOK = N8N + '/webhook/' + (await live.triggerPaths()).hook;
  const cfg = Object.fromEntries(q("SELECT name, value FROM soar2.config WHERE name IN ('storm_per_min','flood_category_at','flood_spike_at','dedup_escalate_thresholds')").map((r) => [r.name, r.value]));
  console.log('thresholds: storm ' + cfg.storm_per_min + '/min · flood category at ' + cfg.flood_category_at + ' and critical at ' + cfg.flood_spike_at
    + ' alerts per source in 5 min · duplicate escalation at ' + cfg.dedup_escalate_thresholds);

  // 1. continuous hit: 300 SSH failures from one attacker, half of them exact repeats (same rule, host, source, user)
  const hit = [];
  for (let n = 0; n < 150; n++) { hit.push(sshFail('admin')); hit.push(sshFail('user' + n)); }
  // 2. spray: 30 sources, one SQL injection probe each, against the same web server
  const spray = [];
  for (let n = 101; n <= 130; n++) spray.push(sqli('198.51.100.' + n));

  const tPost = Date.now();
  const codes = await post(hit.concat(spray), 10);
  const postSec = (Date.now() - tPost) / 1000;
  const total = hit.length + spray.length;
  console.log('posted ' + total + ' alerts in ' + postSec.toFixed(1) + ' s (' + Math.round(total / postSec) + ' alerts/s accepted) · HTTP ' + JSON.stringify(codes));

  for (let i = 0; i < 240 && live.buffered(run).waiting; i++) await sleep(500);
  const buf = live.buffered(run);
  console.log('the alert buffer handed everything over ' + ((Date.now() - tPost) / 1000).toFixed(1) + ' s after the first alert');
  let pending = -1;
  for (let i = 0; i < 90; i++) {
    await sleep(2000);
    pending = live.pending(run, ['enrich', 'decide', 'case', 'notify', 'respond']);
    if (pending === 0) break;
  }
  console.log('queue drained ' + Math.round((Date.now() - tPost) / 1000) + ' s after the first alert (pending: ' + pending + ')\n');

  const incs = q("SELECT 'INC-' || i.ref AS ref, i.correlation_key AS key, i.category, i.band, i.risk_det, i.risk_final, i.alert_count, i.dup_count, "
    + "i.flags->>'dedup_escalated' AS esc, (i.entities->'ips') AS ips FROM soar2.incident i WHERE " + MINE + ' ORDER BY i.ref');
  const mine = incs.filter((i) => (i.ips || []).includes(ATTACKER));
  const sprayInc = incs.filter((i) => (i.ips || []).some((x) => x.startsWith('198.51.100.')));
  const rows = Number(psql('SELECT count(*) FROM soar2.alert WHERE tenant_id = ' + lit(run.tenant) + " AND src_ip = '" + ATTACKER + "'"));
  const pages = q("SELECT 'INC-' || i.ref AS ref, i.correlation_key AS key, e.ts FROM soar2.event e JOIN soar2.incident i USING (incident_id) WHERE " + MINE + " AND e.notify = 'page' ORDER BY e.event_id");
  const jobs = q('SELECT j.stage, j.status, count(*)::int AS n FROM soar2.job j JOIN soar2.incident i USING (incident_id) WHERE ' + MINE + ' GROUP BY 1, 2 ORDER BY 1, 2');
  const opsNotices = q("SELECT action, payload->>'kind' AS kind, count(*)::int AS n FROM soar2.job WHERE created_at >= '" + run.t0 + "' AND stage = 'notify' AND incident_id IS NULL GROUP BY 1, 2");
  const fast = q("SELECT 'INC-' || i.ref AS ref, i.correlation_key AS key, "
    + "round(extract(epoch FROM (SELECT min(e.ts) FROM soar2.event e WHERE e.incident_id = i.incident_id AND e.notify = 'page') "
    + '- (SELECT min(a.received_at) FROM soar2.alert a WHERE a.incident_id = i.incident_id)) * 1000)::int AS page_ms '
    + 'FROM soar2.incident i WHERE ' + MINE + " AND i.category = 'critical' AND i.entities->'ips' ? '" + ATTACKER + "' "
    + "AND EXISTS (SELECT 1 FROM soar2.job j WHERE j.incident_id = i.incident_id AND j.stage = 'decide' AND (j.payload->>'fast_lane')::boolean)");
  const storm = psql("SELECT COALESCE((value->>'active')::text, 'false') FROM soar2.state WHERE key = 'storm'") || 'false';

  console.log('attacker ' + ATTACKER + ': 300 alerts -> ' + mine.length + ' incidents, ' + rows + ' alert rows stored, '
    + mine.reduce((n, i) => n + Number(i.dup_count || 0), 0) + ' counted as duplicates');
  for (const i of mine) console.log('  ' + i.ref.padEnd(8) + i.key.padEnd(34) + String(i.band || '-').padEnd(7) + String(i.risk_final ?? i.risk_det ?? '-').padStart(4)
    + '  alerts ' + i.alert_count + '  dups ' + i.dup_count + (i.esc ? '  (duplicate volume escalated)' : ''));
  console.log('spray: 30 sources -> ' + sprayInc.length + ' incidents (one per attacker, attacker correlation)');
  console.log('pages: ' + pages.length + ' for ' + total + ' alerts' + (pages.length ? ' -> ' + pages.map((p) => p.ref + ' ' + p.key).join(', ') : ''));
  console.log('operations notices: ' + (opsNotices.map((o) => o.kind + ' x' + o.n).join(', ') || 'none') + ' · storm mode now: ' + storm);
  if (fast.length) console.log('fast track: ' + fast.map((f) => f.ref + ' paged ' + f.page_ms + ' ms after its first alert').join(', '));
  console.log('jobs: ' + jobs.map((j) => j.stage + ':' + j.status + '=' + j.n).join('  ') + '\n');

  check('every alert was accepted by the webhook (HTTP 200)', () => assert.deepStrictEqual(Object.keys(codes), ['200'], JSON.stringify(codes)));
  check('the alert buffer stored every one of them and handed them over', () => assert.deepStrictEqual([buf.stored, buf.waiting, buf.failed], [total, 0, 0]));
  check('exact repeats are counted, not stored or processed again', () => {
    assert(rows <= 160, rows + ' alert rows for 300 alerts (150 are exact repeats)');
    assert(mine.reduce((n, i) => n + Number(i.dup_count || 0), 0) >= 140, 'duplicates counted');
  });
  check('one attacker stays a handful of incidents (correlation), not 300', () => assert(mine.length >= 1 && mine.length <= 4, mine.length + ' incidents'));
  check('sustained volume escalates to a critical incident on the fast track (paged before enrichment and AI)', () => {
    assert(fast.length >= 1, 'no fast-lane critical incident');
    assert(pages.some((p) => fast.some((f) => f.ref === p.ref)), 'fast-lane incident was not paged');
    assert(fast.every((f) => f.page_ms != null && f.page_ms < 15000), JSON.stringify(fast));
  });
  check('storm mode switched on, with ONE operations notice', () => {
    assert(opsNotices.some((o) => o.kind === 'storm_started'), JSON.stringify(opsNotices));
    assert(opsNotices.filter((o) => o.kind === 'storm_started').reduce((n, o) => n + o.n, 0) === 1);
  });
  check('paging stays human-scale: at most 5 pages for 330 alerts', () => assert(pages.length <= 5, pages.length + ' pages'));
  check('the queue drained, nothing stuck or dead', () => {
    assert.strictEqual(pending, 0);
    assert(jobs.every((j) => ['done', 'cancelled'].includes(j.status)), JSON.stringify(jobs));
  });
  const errs = await live.executionErrors(run);
  check('no n8n execution errors under load', () => assert.deepStrictEqual(errs, []));

  live.end(KEEP);
  console.log('\n' + (KEEP ? 'the test data stays: tenant ' + run.tenant : 'test data removed (use --keep to inspect it)'));
  console.log('\n' + (live.failures() ? live.failures() + ' FAILURE(S)' : 'ALL BURST TESTS PASSED'));
  process.exit(live.failures() ? 1 : 0);
})().catch((e) => live.broke('BURST', KEEP, e));
