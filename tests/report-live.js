// Asks the real report engine for a report, through its API in n8n, and looks at what comes out. Needs the stack running, a deployed
// workflow and alerts in the period. Nothing is posted: reports are set to "record only" while it runs, and the test reports are deleted.
//   node v2/tests/report-live.js                       the last 24 hours, or the last day that had alerts
//   node v2/tests/report-live.js 2026-12-01 2026-12-02 a period of your own
//   node v2/tests/report-live.js --no-ai               the models are switched off for a moment: the report must come anyway
//   node v2/tests/report-live.js --show                prints the text of the report too, for example to judge another model
// It can be stopped with Ctrl+C at any time: everything is put back. If it was killed, the next run does that first.
const assert = require('assert');
const { N8N, env, api, alive, sleep, psql, q, lit, runs } = require('./live');

const days = process.argv.slice(2).filter((a) => !a.startsWith('--'));
const noAi = process.argv.includes('--no-ai');
const show = process.argv.includes('--show');
let failed = 0;
const check = (name, fn) => { try { const r = fn(); console.log('  ok    ' + name + (r ? '  (' + r + ')' : '')); } catch (e) { failed++; console.log('  FAIL  ' + name + '\n        ' + e.message); } };

// what this run changes is noted in the database first (soar2.state, key "test:report"), so it can always be put back
let own = false;
function putBack() {
  const s = (q("SELECT value FROM soar2.state WHERE key = 'test:report'")[0] || {}).value;
  own = false;
  if (!s) return;
  if (s.id) psql('SELECT soar2.report_cancel(' + s.id + "); DELETE FROM soar2.job WHERE stage = 'report' AND payload->>'report_id' = '" + s.id + "'; DELETE FROM soar2.ai_call WHERE job_ref = 'report " + s.id + "'; DELETE FROM soar2.report WHERE id = " + s.id + ';');
  psql('BEGIN; ' + (s.models.length ? 'UPDATE soar2.ai_model SET enabled = true WHERE role IN (' + s.models.map(lit).join(', ') + '); ' : '') + 'UPDATE soar2.stage SET dry_run = ' + s.dry + " WHERE stage = 'report'; DELETE FROM soar2.state WHERE key = 'test:report'; COMMIT;");
}
for (const s of ['SIGINT', 'SIGTERM', 'SIGHUP']) process.on(s, () => { if (own) { console.log('\nstopped: putting everything back ...'); putBack(); } process.exit(1); });

(async () => {
  const wf = psql("SELECT workflow_id FROM soar2.stage WHERE stage = 'report' AND enabled AND workflow_id NOT IN (SELECT workflow_id FROM soar2.stage WHERE stage = 'enrich')");
  if (!wf) throw new Error('reports are switched off or not deployed (node v2/workflows/deploy.js)');
  const nodes = (await api('/workflows/' + wf)).nodes;
  const hook = N8N + '/webhook/' + nodes.find((n) => n.name === 'Run Report Now').parameters.path;
  const ask = async (body, secret) => { const r = await fetch(hook, { method: 'POST', headers: Object.assign({ 'Content-Type': 'application/json' }, secret === false ? {} : { 'X-Wazuh-Secret': env.WAZUH_WEBHOOK_SECRET }), body: JSON.stringify(body) }); const t = await r.text(); let b = t; try { b = JSON.parse(t); } catch (e) { /* text */ } return { status: r.status, body: b }; };
  const old = q("SELECT value, updated_at > now() - interval '12 hours' AS fresh FROM soar2.state WHERE key = 'test:report'")[0];
  if (old && old.fresh && alive(old.value.pid)) throw new Error('this test is running already: let it finish first');
  if (old) { console.log('An earlier run was cut off: putting its settings back first.\n'); putBack(); }
  try {
    psql(`BEGIN;
      INSERT INTO soar2.state (key, value) SELECT 'test:report', jsonb_build_object('pid', ${process.pid}, 'dry', (SELECT dry_run FROM soar2.stage WHERE stage = 'report'),
        'models', (SELECT COALESCE(jsonb_agg(role), '[]') FROM soar2.ai_model WHERE ${noAi} AND enabled AND role <> 'embed'));
      UPDATE soar2.stage SET dry_run = true WHERE stage = 'report';
      UPDATE soar2.ai_model SET enabled = false WHERE ${noAi} AND role <> 'embed';
      COMMIT;`);
    own = true;
    const no = await ask({ hours: 1 }, false);
    check('the API wants its secret', () => assert.strictEqual(no.status, 403));
    const bad = await ask({ from: 'lunch' });
    check('the API says what is wrong', () => { assert.strictEqual(bad.status, 400); assert.match(bad.body.error, /not a date and time/); });
    // the form in a browser: the answer comes at once and leaves no n8n run behind that waits for somebody
    const sent = { at: new Date().toISOString() };
    const d = new FormData();
    ['From … to … (fill in below)', '2026-01-02', '08:00', '2026-01-01', '08:00', 'SOC report', 'report-live.js'].forEach((v, i) => d.append('field-' + i, v));
    const page = await (await fetch(N8N + '/form/' + nodes.find((n) => n.name === 'Report form').parameters.path, { method: 'POST', body: d })).text();
    check('the form says what is wrong', () => assert.match(JSON.parse(page).formSubmittedText, /^No report was started\. The start .*must be before the end/, page.slice(0, 200)));
    // half an emoji where the text is shortened, the character NUL, and a very long text: refused with a reason, and no run fails
    const answers = [];
    for (const v of ['x'.repeat(38) + '\u{1F600}yyyy', 'lunch\u0000', 'x'.repeat(1 << 20)]) { const o = new FormData(); o.append('field-0', v); o.append('field-6', 'report-live.js'); answers.push(await (await fetch(N8N + '/form/' + nodes.find((n) => n.name === 'Report form').parameters.path, { method: 'POST', body: o })).text()); }
    check('the form refuses odd text like any other', () => { for (const t of answers) assert.match(t, /No report was started. .* is not a date or time I know/, t.slice(0, 200)); });
    const left = (await runs(sent, 'waiting')).concat(await runs(sent, 'error'));
    check('the form leaves nothing behind, and no run failed', () => assert.deepStrictEqual(left, []));

    const last = psql("SELECT date_trunc('day', max(ts)) FROM soar2.alert");
    const from = days[0] || (Number(psql("SELECT count(*) FROM soar2.alert WHERE ts > now() - interval '24 hours'")) ? '' : last);
    const body = from ? { from, to: days[1] || psql("SELECT '" + from + "'::timestamptz + interval '1 day'") } : { hours: 24 };
    const r = await ask(Object.assign({ by: 'report-live.js' }, body));
    check('the report is ordered', () => { assert.strictEqual(r.status, 202, JSON.stringify(r.body)); return r.body.label + ', ' + r.body.alerts + ' alerts'; });
    if (!r.body.report_id) throw new Error('nothing to follow');
    psql("UPDATE soar2.state SET value = value || '" + JSON.stringify({ id: r.body.report_id }) + "' WHERE key = 'test:report'");
    const t0 = Date.now();
    let x;
    let said = '';
    for (;;) {
      x = JSON.parse(psql('SELECT soar2.report_get(' + r.body.report_id + ', true)'));
      const p = x.progress || {};
      const now = (p.step || '') + (p.of ? ' ' + p.part + ' of ' + p.of : '') + (p.text ? ': ' + p.text : '');
      if (now !== said) { said = now; console.log('        ' + Math.round((Date.now() - t0) / 1000) + ' s  ' + now); }
      if (p.step === 'done' || ['failed', 'cancelled'].includes(x.status)) break;
      if (Date.now() - t0 > 3600000) throw new Error('not finished after an hour');
      await sleep(2000);
    }
    const p = x.report || {};
    check('it is finished', () => { assert.strictEqual(x.status, noAi ? 'degraded' : 'ok', x.status + ': ' + x.error); return Math.round(x.finished - x.started) + ' s, ' + (x.model || 'without a model'); });
    check('every alert of the period was counted, and the AI read what it was given', () => { assert.strictEqual(Number(x.alerts), r.body.alerts); if (!noAi && r.body.alerts) assert.strictEqual(p.coverage.read, Math.min(p.coverage.given, p.coverage.alerts)); return p.coverage.parts_read + ' parts, ' + p.coverage.patterns + ' patterns'; });
    check('it says something', () => { assert.ok(p.headline && p.summary && p.rating.word && p.verdict.text); if (r.body.alerts) assert.ok(p.findings.length); return p.rating.word + ': ' + p.headline; });
    check('the Word file is there', () => { const b = Buffer.from(x.document || '', 'base64'); assert.strictEqual(b.subarray(0, 2).toString(), 'PK'); return x.file_name + ', ' + b.length + ' bytes'; });
    check('nothing was posted', () => assert.strictEqual(x.delivery.state, 'dry_run', JSON.stringify(x.delivery)));
    if (noAi) check('it says that the AI did not write it', () => assert.match(p.limits.join(' '), /written by fixed rules, not by the AI/));
    if (show && p.findings) {
      console.log('\n' + p.rating.word + ': ' + p.headline + '\n' + p.verdict.text + '. ' + p.verdict.why + '\n\n' + p.summary);
      for (const f of p.findings) console.log('\n' + [f.id, f.severity, f.kind, f.outcome].join('  ') + '\n' + f.title + '\n  ' + f.meaning + '\n  = ' + f.proof + '\n  > ' + f.action);
      console.log('\nTo watch: ' + (p.watch.join(' | ') || '-') + '\nSentences of the AI that were taken out or shortened: ' + p.ai.removed);
    }
  } finally {
    if (own) putBack();
  }
  console.log('\n' + (failed ? failed + ' FAILED' : 'all fine'));
  process.exit(failed ? 1 : 0);
})().catch((e) => { console.error('FAILED: ' + e.message); process.exit(1); });
