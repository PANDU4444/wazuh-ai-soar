// End-to-end test against the running stack: Wazuh fixtures -> live webhook -> every deployed workflow.
//   node v2/tests/e2e.js            deterministic pipeline (AI routing switched off for the run), then delete the test data
//   node v2/tests/e2e.js --ai       also through "Wazuh SOAR Pipeline · AI" with the local model (takes minutes on CPU)
//   node v2/tests/e2e.js --keep     keep the test incidents for inspection
// Your own incidents, Slack, Jira and Wazuh are not touched, see live.js.
const fs = require('fs');
const path = require('path');
const assert = require('assert');
const live = require('./live.js');

const { N8N, env, sleep, psql, q, lit, check } = live;
const KEEP = process.argv.includes('--keep');
const AI = process.argv.includes('--ai');
// settings for the run
const OVERRIDES = Object.assign({ lab_testnets_public: 'true', storm_per_min: '1000' }, AI ? { v2_settle_seconds: '5' } : { ai_enabled: 'false' });

(async () => {
  const fixtures = JSON.parse(fs.readFileSync(path.join(__dirname, 'fixtures', 'wazuh-alerts.json'), 'utf8'));
  const run = live.begin('e2e', OVERRIDES);
  const MINE = 'i.tenant_id = ' + lit(run.tenant);                       // in every query: FROM soar2.incident i
  if (AI) console.log('AI mode: triage model ' + psql("SELECT model FROM soar2.ai_model WHERE role = 'triage'") + ', policy ' + psql("SELECT value FROM soar2.config WHERE name = 'v2_ai_mode'"));
  const P = await live.triggerPaths();
  const HOOK = N8N + '/webhook/' + P.hook;
  console.log('posting ' + fixtures.length + ' fixtures to /webhook/' + P.hook + ' ...');

  // auth is enforced
  const denied = await fetch(HOOK, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
  check('webhook rejects a request without the secret', () => assert.strictEqual(denied.status, 403));
  const inner = await fetch(N8N + '/webhook/' + P.inner, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '[]' });
  check("so does the pipeline's own address behind the alert buffer", () => assert.strictEqual(inner.status, 403));

  for (const a of fixtures) {
    const r = await fetch(HOOK, { method: 'POST', headers: live.headers(run), body: JSON.stringify(a) });
    if (r.status !== 200) console.log('  webhook HTTP ' + r.status + ': ' + (await r.text()).slice(0, 200));
    await sleep(250);
  }
  const posted = Date.now();

  // wait for the alert buffer to hand everything over, then for the pipeline to drain
  for (let i = 0; i < 60 && live.buffered(run).waiting; i++) await sleep(500);
  const buf = live.buffered(run);
  const aside = psql("SELECT error FROM soar2.buffer WHERE result = 'failed' AND tenant = " + lit(run.tenant));
  let pending = -1;
  const stages = ['enrich', 'decide', 'case', 'notify', 'respond'].concat(AI ? ['triage'] : []);
  for (let i = 0; i < (AI ? 600 : 60); i++) {
    await sleep(2000);
    pending = live.pending(run, stages);
    if (AI && i % 15 === 14) console.log('  ... ' + Math.round((Date.now() - posted) / 1000) + ' s, ' + pending + ' jobs pending');
    if (pending === 0 && Number(psql('SELECT count(*) FROM soar2.incident i WHERE ' + MINE)) > 0) break;
  }
  console.log('pipeline drained in ' + Math.round((Date.now() - posted) / 1000) + ' s (pending jobs: ' + pending + ')\n');

  const incs = q("SELECT 'INC-' || i.ref AS ref, i.correlation_key AS key, i.category, i.band, i.risk_det, i.risk_final, i.stage, i.alert_count, i.dup_count, i.status, i.flags "
    + 'FROM soar2.incident i WHERE ' + MINE + ' ORDER BY i.ref');
  const evts = q("SELECT 'INC-' || i.ref AS ref, e.actor, e.type, e.notify, e.ticket, e.data FROM soar2.event e JOIN soar2.incident i USING (incident_id) WHERE " + MINE + ' ORDER BY e.event_id');
  const jobs = q('SELECT j.stage, j.status, count(*)::int AS n FROM soar2.job j JOIN soar2.incident i USING (incident_id) WHERE ' + MINE + ' GROUP BY 1, 2 ORDER BY 1, 2');
  const acts = q("SELECT c.target, c.state, c.result->'request'->>'ref' AS ref FROM soar2.action c JOIN soar2.incident i USING (incident_id) WHERE " + MINE);
  const lat = q('SELECT round(extract(epoch FROM min(e.ts) - min(a.received_at)) * 1000)::int AS ms FROM soar2.alert a JOIN soar2.event e '
    + "ON e.incident_id = a.incident_id AND e.notify = 'page' WHERE a.tenant_id = " + lit(run.tenant) + ' GROUP BY a.incident_id ORDER BY 1 LIMIT 1');

  console.log('incidents:');
  for (const i of incs) console.log('  ' + i.ref.padEnd(8) + i.key.padEnd(34) + String(i.band || '-').padEnd(7) + String(i.risk_final ?? i.risk_det ?? '-').padStart(4)
    + '  ' + i.stage.padEnd(9) + ' alerts ' + i.alert_count + (i.dup_count ? ' +' + i.dup_count + ' dup' : ''));
  console.log('\njobs:  ' + jobs.map((j) => j.stage + ':' + j.status + '=' + j.n).join('  '));
  console.log('pages: ' + evts.filter((e) => e.notify === 'page').map((e) => e.ref).join(', '));
  if (lat.length) console.log('fastest alert -> page decision: ' + lat[0].ms + ' ms');

  const by = (k) => incs.find((i) => i.key === k) || {};
  const evOf = (ref, type) => evts.filter((e) => e.ref === ref && e.type === type);
  check('the alert buffer stored all ' + fixtures.length + ' messages and handed them over; the malformed one is set aside with the reason', () => {
    assert.deepStrictEqual([buf.stored, buf.waiting, buf.failed], [fixtures.length, 0, 1]);
    assert(/has no "rule"/.test(aside), aside);
  });
  check('13 alerts became 10 incidents (SSH attack correlated into one)', () => assert.strictEqual(incs.length, 10));
  check('no job is stuck or dead', () => assert(jobs.every((j) => ['done', 'cancelled'].includes(j.status)), JSON.stringify(jobs)));
  check('brute force then login: BLOCK band', () => assert.strictEqual(by('ioc|203.0.113.50').band, 'BLOCK'));
  check('brute force: containment proposed (dry run, nothing executed)', () => assert(acts.some((a) => a.target === '203.0.113.50' && a.state === 'proposed')));
  check('brute force: paged and a Jira ticket planned (dry run)', () => {
    const r = by('ioc|203.0.113.50').ref;
    assert(evts.some((e) => e.ref === r && e.notify === 'page'));
    assert(evOf(r, 'case_dry_run').some((e) => e.data.ops.some((o) => o.op === 'create')));
    assert(evOf(r, 'notify_dry_run').some((e) => e.data.ops.some((o) => o.op === 'post_parent')));
  });
  check('critical FIM path, critical CVE, new listening port: REVIEW', () => {
    for (const k of ['fim|550|critical', 'cve|web-01', 'rule|533|system_change']) assert.strictEqual(by(k).band, 'REVIEW', k + ' -> ' + by(k).band);
  });
  check('INFO incidents are never paged', () => {
    for (const i of incs.filter((x) => x.band === 'INFO')) assert(!evts.some((e) => e.ref === i.ref && e.notify === 'page'), i.ref);
  });
  check('every incident went through enrich and decide', () => assert(incs.every((i) => i.stage === 'decided'), incs.map((i) => i.stage).join(',')));

  if (AI) {
    const ai = q("SELECT 'INC-' || i.ref AS ref, i.correlation_key AS key, v.status, v.model, v.latency_ms, v.output->>'verdict' AS verdict, "
      + "(v.output->>'confidence')::int AS confidence, (v.output->>'injection_detected')::boolean AS injection, v.output->>'summary' AS summary "
      + 'FROM soar2.ai_verdict v JOIN soar2.incident i USING (incident_id) WHERE ' + MINE + " AND v.task = 'triage' ORDER BY v.id");
    const routed = [...new Set(evts.filter((e) => e.type === 'scored' && e.data.next === 'triage').map((e) => e.ref))];
    console.log('\nAI verdicts (' + ai.length + ' for ' + routed.length + ' incidents routed to triage):');
    for (const v of ai) console.log('  ' + v.ref.padEnd(8) + v.key.padEnd(28) + String(v.verdict || v.status).padEnd(22) + String(v.confidence ?? '').padStart(3) + '%  '
      + (v.injection ? 'injection detected  ' : '') + Math.round((v.latency_ms || 0) / 1000) + ' s  ' + String(v.summary || '').slice(0, 90));
    check('AI: every incident routed to triage got a verdict from the local model', () => {
      assert(routed.length > 0, 'nothing was routed to triage');
      for (const r of routed) assert(ai.some((v) => v.ref === r), r + ' has no verdict');
    });
    check('AI: every verdict is schema-valid', () => assert(ai.every((v) => v.status === 'ok'), ai.map((v) => v.ref + ':' + v.status).join(', ')));
    check('AI: decide re-ran with each verdict (ai_verdict event on the timeline)', () => {
      for (const v of ai.filter((x) => x.status === 'ok')) assert(evOf(v.ref, 'ai_verdict').length > 0, v.ref);
    });
  }

  // feedback over the API (Jira Automation / scripts)
  const fim = by('fim|550|critical').ref;
  const fb = await fetch(N8N + '/webhook/' + P.api, { method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Wazuh-Secret': env.WAZUH_WEBHOOK_SECRET },
    body: JSON.stringify({ incident: fim, verdict: 'false_positive', analyst: 'e2e-test', notes: 'package update' }) });
  const fbj = await fb.json().catch(() => ({}));
  check('feedback API: verdict recorded by INC number, incident closed', () => {
    assert.strictEqual(fbj.ok, true, JSON.stringify(fbj));
    assert.strictEqual(psql("SELECT status FROM soar2.incident WHERE 'INC-' || ref = '" + fim + "'"), 'CLOSED');
  });
  // the form has no sign-in: it needs the link of the incident, which carries a code
  const code = psql("SELECT soar2.feedback_code(incident_id) FROM soar2.incident WHERE 'INC-' || ref = '" + fim + "'");
  const at = N8N + '/form/' + P.form + '?Incident=' + fim + '&code=' + code;
  const form = await fetch(at);
  const page = await form.text();
  check('feedback form: the link fills in the incident and its code', () => {
    assert.strictEqual(form.status, 200);
    assert(new RegExp('value="' + fim + '"').test(page) && new RegExp('value="' + code + '"').test(page), page.slice(0, 300));
  });
  const verdict = async (incident, c) => {                             // what a browser sends when somebody fills in the form
    const d = new FormData();
    [incident, c, 'Reopen', 'a note', 'e2e-form'].forEach((v, i) => d.append('field-' + i, v));
    const t = await (await fetch(N8N + '/form/' + P.form, { method: 'POST', body: d })).text();
    try { return JSON.parse(t).formSubmittedText || t; } catch (e) { return t; }      // the text the form's page then shows
  };
  const stateOf = () => psql("SELECT status || '|' || (SELECT count(*) FROM soar2.feedback f WHERE f.incident_id = i.incident_id) FROM soar2.incident i WHERE 'INC-' || ref = '" + fim + "'");
  for (const [what, c] of [['without a code', ''], ['with the code of another incident', psql("SELECT soar2.feedback_code(gen_random_uuid())")]]) {
    const a = await verdict(fim, c);
    check('feedback form ' + what + ': nothing is recorded', () => { assert(/NOT recorded/.test(a), a.slice(0, 300)); assert.strictEqual(stateOf(), 'CLOSED|1'); });
  }
  const done = await verdict(fim, code);
  check('feedback form with the right code: recorded, and the incident is open again', () => { assert(/Feedback recorded/.test(done), done.slice(0, 300)); assert.strictEqual(stateOf(), 'OPEN|2'); });

  // whatever somebody sends, the form refuses it like any other: n8n keeps a run that fails with everything that was sent, for days (the check for errors below sees it)
  const send = async (fill) => { const d = new FormData(); fill(d); return (await fetch(N8N + '/form/' + P.form, { method: 'POST', body: d })).text(); };
  const five = (d, v) => v.forEach((x, i) => d.append('field-' + i, x));
  const odd = [await send((d) => five(d, [fim + '\u0000', 'x\u0000', 'Reopen', 'a\u0000b', 'e2e'])), await send((d) => { five(d, [fim, 'x', 'Reopen', 'a', 'e2e']); five(d, [fim, 'x', 'Reopen', 'b', 'e2e']); }),
    await send((d) => five(d, [fim, 'x', 'Reopen', 'x'.repeat(1 << 20), 'e2e'])), await send((d) => d.append('other', 'x'))];
  check('feedback form: odd input is refused like any other, and nothing is recorded', () => { for (const a of odd) assert(/NOT recorded/.test(a), a.slice(0, 200)); assert.strictEqual(stateOf(), 'OPEN|2'); });

  const waits = await live.runs(run, 'waiting');
  check('the form leaves no n8n run behind that waits for somebody', () => assert.deepStrictEqual(waits, []));

  const errs = await live.executionErrors(run);
  check('no n8n execution errors during the run', () => assert.deepStrictEqual(errs, []));

  live.end(KEEP);
  console.log('\n' + (KEEP ? 'the test data stays: tenant ' + run.tenant : 'test data removed (use --keep to inspect it)'));
  console.log('\n' + (live.failures() ? live.failures() + ' FAILURE(S)' : 'ALL END-TO-END TESTS PASSED'));
  process.exit(live.failures() ? 1 : 0);
})().catch((e) => live.broke('E2E', KEEP, e));
