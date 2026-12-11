// Runs the pipeline's own Jira section and connection checks inside n8n, against a mock Jira, Slack and Wazuh API that
// enforce the real services' rules (sign-in, required fields, valid transition IDs, ...). Nothing real is contacted:
//   node v2/tests/connections.js            (add --keep to leave the temporary workflow in n8n for a look)
// It creates one temporary workflow from the same node definitions the deploy uses, with made-up accounts that point at
// the mocks, and deletes everything again. The live workflows, the database and your credentials are not touched.
const fs = require('fs');
const path = require('path');
const http = require('http');
const assert = require('assert');
const crypto = require('crypto');
const { execFileSync } = require('child_process');

const V2 = path.join(__dirname, '..');
const WF = path.join(V2, 'workflows');
const KEEP = process.argv.includes('--keep');
const NAME = 'SOAR connection test (temporary)';
const env = Object.fromEntries(fs.readFileSync(path.join(V2, 'stack', '.env'), 'utf8').split('\n').filter((l) => /^[A-Z]/.test(l)).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1).trim()]));
const N8N = 'http://127.0.0.1:' + (env.N8N_PORT || '5678');
const KEY = fs.readFileSync(path.join(V2, 'stack', '.n8n-api-key'), 'utf8').trim();
const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function api(method, p, body) {
  const r = await fetch(N8N + '/api/v1' + p, { method, headers: { 'X-N8N-API-KEY': KEY, 'Content-Type': 'application/json' }, body: body ? JSON.stringify(body) : undefined });
  const t = await r.text();
  let j; try { j = JSON.parse(t); } catch (e) { j = t; }
  return { ok: r.ok, status: r.status, body: j };
}
function psql(sql) {
  return execFileSync('docker', ['exec', '-i', 'soar-postgres', 'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'soar', '-d', 'soar', '-At', '-q'], { input: sql, encoding: 'utf8', maxBuffer: 64 * 1024 * 1024 });
}
let failures = 0;
function check(name, fn) { try { fn(); console.log('ok   ' + name); } catch (e) { failures++; console.log('FAIL ' + name + '\n     ' + String(e.message).split('\n').slice(0, 12).join('\n     ')); } }

// ─── mock Jira Cloud ────────────────────────────────────────────────────────
const EMAIL = 'mock@example.invalid';
const TOKEN = 'mock-' + crypto.randomBytes(6).toString('hex');
const J = { base: '', calls: [], issues: new Map(), next: 1, tokenOk: true, down: false, required: {}, formLacks: [], typeIds: ['10004', '10010'], moves: null, lockDone: false, style: 'classic', pageSize: 2 };
const STATUS = { todo: { name: 'To Do', statusCategory: { key: 'new' } }, done: { name: 'Done', statusCategory: { key: 'done' } }, wont: { name: "Won't Do", statusCategory: { key: 'done' } } };
const SPACE = () => ({ id: '10001', key: 'SOC', name: 'Security Operations', issueTypes: [{ id: '10004', name: 'Task', subtask: false }, { id: '10010', name: 'Incident', subtask: false },
  { id: '10005', name: 'Sub-task', subtask: true }].filter((t) => t.subtask || J.typeIds.includes(t.id)) });
// every ticket has its own transitions with its own IDs: a fixed ID would only ever work by luck
const movesOf = (i) => J.moves || (i.status === 'todo' ? [{ id: String(i.n * 10 + 1), name: 'Start progress', to: { name: 'In Progress', statusCategory: { key: 'indeterminate' } } },
  { id: String(i.n * 10 + 2), name: "Won't do", to: STATUS.wont }, { id: String(i.n * 10 + 3), name: 'Mark as done', to: STATUS.done }] : [{ id: String(i.n * 10 + 4), name: 'Reopen', to: STATUS.todo }]);
function jira(req, res, body) {
  const u = new URL(req.url, 'http://x');
  const v3 = u.pathname.startsWith('/rest/api/3/');
  const p = u.pathname.replace(/^\/rest\/api\/[23]/, '');
  const send = (code, obj, raw) => { res.writeHead(code, { 'Content-Type': raw ? 'text/html' : 'application/json' }); res.end(raw || (obj === undefined ? '' : JSON.stringify(obj))); };
  J.calls.push({ method: req.method, path: p, query: Object.fromEntries(u.searchParams), body });
  if (J.down) return send(503, undefined, '<html>Service unavailable</html>');
  if (req.headers.authorization !== 'Basic ' + Buffer.from(EMAIL + ':' + TOKEN).toString('base64') || !J.tokenOk) {
    return send(401, { message: 'Client must be authenticated to access this resource.', 'status-code': 401 });
  }
  if (req.method === 'GET' && req.headers['content-length'] > 0) return send(400, { errorMessages: ['a GET with a body'] });
  if (req.method !== 'GET' && !String(req.headers['x-atlassian-token'] || '').includes('no-check')) return send(403, { errorMessages: ['XSRF check failed'] });
  const bad = (errors, errorMessages) => send(400, { errorMessages: errorMessages || [], errors: errors || {} });
  const issue = (k) => J.issues.get(decodeURIComponent(k));
  let m;
  if ((m = p.match(/^\/issue\/([^/]+)\/(comment|transitions)$/)) && !issue(m[1])) return send(404, { errorMessages: ['Issue does not exist or you do not have permission to see it.'], errors: {} });
  if (p === '/myself') return send(200, { displayName: 'Mock Analyst', accountId: 'mock', emailAddress: EMAIL });
  if (p === '/issuetype') return send(200, [{ id: '10004', name: 'Task', subtask: false }, { id: '10010', name: 'Incident', subtask: false }, { id: '10005', name: 'Sub-task', subtask: true }]);
  if (p === '/search/jql' && req.method === 'POST') {
    const label = (body.jql.match(/labels = "([^"]+)"/) || [])[1];
    if (!/created >=/.test(body.jql) && !label) return bad({}, ['Unbounded JQL queries are not allowed here.']);
    const all = [...new Set(J.issues.values())].filter((i) => !label || (i.fields.labels || []).includes(label)).sort((a, b) => b.n - a.n);
    const from = Number(body.nextPageToken || 0);                       // two per page, so reading all of them has to page
    const page = all.slice(from, from + Math.min(body.maxResults || 50, J.pageSize));
    const more = from + page.length < all.length && page.length === J.pageSize;
    return send(200, { issues: page.map((i) => ({ id: i.id, key: i.key, self: J.base + '/rest/api/2/issue/' + i.id, fields: { status: STATUS[i.status], labels: i.fields.labels, created: '2026-12-01T10:00:00.000+0000' } })),
      isLast: !more, ...(more ? { nextPageToken: String(from + page.length) } : {}) });
  }
  if (p === '/project/search') return send(200, { total: 1, isLast: true, values: Number(u.searchParams.get('startAt') || 0) ? [] : [SPACE()] });
  if ((m = p.match(/^\/project\/([^/]+)$/))) return ['10001', 'SOC'].includes(m[1]) ? send(200, SPACE()) : send(404, { errorMessages: ["No project could be found with key '" + m[1] + "'."], errors: {} });
  if (p === '/project/10001/statuses') return send(200, SPACE().issueTypes.map((t) => ({ id: t.id, name: t.name, statuses: [STATUS.todo, STATUS.done] })));
  if (p === '/mypermissions') return send(200, { permissions: Object.fromEntries(String(u.searchParams.get('permissions')).split(',').map((k) => [k, { key: k, havePermission: true }])) });
  if ((m = p.match(/^\/issue\/createmeta\/10001\/issuetypes\/(\d+)$/))) {
    return send(200, { fields: [{ fieldId: 'summary', name: 'Summary', required: true }, { fieldId: 'description', name: 'Description' }, { fieldId: 'labels', name: 'Labels' }]
      .filter((f) => !J.formLacks.includes(f.fieldId)).concat(Object.entries(J.required).map(([k, n]) => ({ fieldId: k, name: n, required: true }))) });
  }
  if (p === '/issue' && req.method === 'POST') {
    const f = (body || {}).fields || {};
    if (String((f.project || {}).id) !== '10001') return bad({ project: 'valid project is required' });
    if (!J.typeIds.includes(String((f.issuetype || {}).id))) return bad({ issuetype: 'The issue type selected is invalid.' });
    const e = {};
    if (!f.summary) e.summary = 'You must specify a summary of the issue.';
    else if (/[\r\n]/.test(f.summary)) e.summary = 'The summary is invalid because it contains newline characters.';
    else if (f.summary.length > 255) e.summary = 'Summary must be less than 255 characters.';
    if (String(f.description || '').length > 32767) e.description = 'The entered text is too long. It exceeds the allowed limit of 32,767 characters.';
    if (f.labels !== undefined && (!Array.isArray(f.labels) || f.labels.some((l) => /\s/.test(l)))) e.labels = 'The label contains spaces which is invalid.';
    for (const [k, n] of Object.entries(J.required)) if (!f[k]) e[k] = n + ' is required.';
    for (const k of J.formLacks) if (f[k] !== undefined) e[k] = "Field '" + k + "' cannot be set. It is not on the appropriate screen, or unknown.";
    if (J.style === 'short' && e.summary) return bad({}, ['Summary: Summary is required.']);      // seen in a real space: stops at the title
    if (Object.keys(e).length) return bad(e);
    const n = J.next++;
    const i = { n, id: String(20000 + n), key: 'SOC-' + n, status: 'todo', fields: { ...f }, comments: [], priority: '3' };
    J.issues.set(i.key, i); J.issues.set(i.id, i);
    return send(201, { id: i.id, key: i.key, self: J.base + '/rest/api/2/issue/' + i.id });
  }
  if ((m = p.match(/^\/issue\/([^/]+)$/)) && req.method === 'GET') {
    const i = issue(m[1]);
    if (!i) return send(404, { errorMessages: ['Issue does not exist or you do not have permission to see it.'], errors: {} });
    const ex = String(u.searchParams.get('expand') || '');
    return send(200, { id: i.id, key: i.key, self: J.base + '/rest/api/2/issue/' + i.id,
      fields: u.searchParams.get('fields') === 'status' ? { status: STATUS[i.status] } : u.searchParams.get('fields') ? { status: STATUS[i.status], labels: i.fields.labels, created: '2026-12-01T10:00:00.000+0000' } : { ...i.fields, status: STATUS[i.status], project: { key: 'SOC', name: 'Security Operations' }, issuetype: { name: 'Task' } },
      ...(ex.includes('transitions') ? { transitions: movesOf(i) } : {}),
      ...(ex.includes('editmeta') ? { editmeta: { fields: { priority: { allowedValues: [{ id: '1', name: 'Highest' }, { id: '2', name: 'High' }, { id: '3', name: 'Medium' }, { id: '4', name: 'Low' }] } } } } : {}) });
  }
  if ((m = p.match(/^\/issue\/([^/]+)$/)) && req.method === 'PUT') {
    const i = issue(m[1]);
    if (!i) return send(404, { errorMessages: ['Issue does not exist or you do not have permission to see it.'], errors: {} });
    if (J.lockDone && i.status !== 'todo') return bad({}, ['You can not edit this issue as its workflow state is no longer editable.']);
    const f = (body || {}).fields || {};
    if (f.priority && !['1', '2', '3', '4'].includes(String(f.priority.id))) return bad({ priority: 'The priority selected is invalid.' });
    if (f.priority) i.priority = String(f.priority.id);
    Object.assign(i.fields, f);
    return send(204);
  }
  if ((m = p.match(/^\/issue\/([^/]+)\/comment$/)) && req.method === 'POST') {
    const doc = Boolean(body.body) && body.body.type === 'doc';         // API 3 takes a document, API 2 a text whose markup Jira reads; each refuses the other
    if (doc !== v3) return bad({ comment: 'Comment body is not valid!' });
    const bits = doc ? body.body.content.flatMap((x) => x.content) : [];
    issue(m[1]).comments.push(doc && bits.every((x) => x.type === 'text' && !x.marks) ? bits.map((x) => x.text).join('') : 'not plain text: ' + JSON.stringify(body.body));
    return send(201, { id: '1', body: body.body });
  }
  if ((m = p.match(/^\/issue\/([^/]+)\/transitions$/)) && req.method === 'POST') {
    const i = issue(m[1]);
    const id = ((body || {}).transition || {}).id;
    const t = movesOf(i).find((x) => x.id === id);                // a real string ID of THIS ticket, nothing else
    if (!t) return bad({}, ["Transition id '" + id + "' is not valid for this issue."]);
    if (t.needs) return bad({ [t.needs]: t.needs + ' is required.' });
    i.status = Object.keys(STATUS).find((k) => STATUS[k].name === (t.to || {}).name) || i.status;
    return send(204);
  }
  return send(404, { errorMessages: ['mock: ' + req.method + ' ' + p] });
}

// ─── mock Slack and Wazuh API ───────────────────────────────────────────────
const S = { token: 'xoxb-mock-' + crypto.randomBytes(6).toString('hex'), scopes: 'chat:write,channels:read', channel: 'C0MOCK12345', member: true, calls: [] };
function slack(req, res, body) {
  const u = new URL(req.url, 'http://x');
  const op = u.pathname.split('/').pop();
  S.calls.push({ op, body });
  const send = (o) => { res.writeHead(200, { 'Content-Type': 'application/json', 'x-oauth-scopes': S.scopes }); res.end(JSON.stringify(o)); };
  if (req.headers.authorization !== 'Bearer ' + S.token) return send({ ok: false, error: 'invalid_auth' });
  if (op === 'auth.test') return send({ ok: true, team: 'Mock team', user: 'soar' });
  if (op === 'conversations.info') return u.searchParams.get('channel') === S.channel ? send({ ok: true, channel: { id: S.channel, name: 'soc-alerts', is_member: S.member } }) : send({ ok: false, error: 'channel_not_found' });
  if (op === 'conversations.list') return send({ ok: true, channels: [{ id: 'C9', name: 'general' }, { id: S.channel, name: 'soc-alerts', is_member: true }] });
  if (op === 'chat.postMessage') return !body ? send({ ok: false, error: 'no_body' }) : body.channel !== S.channel ? send({ ok: false, error: 'channel_not_found' }) : !S.member ? send({ ok: false, error: 'not_in_channel' }) : !body.text ? send({ ok: false, error: 'no_text' }) : send({ ok: true, ts: '1.1', channel: S.channel });
  return send({ ok: false, error: 'unknown_method' });
}
const W = { user: 'wazuh-wui', password: 'mock-' + crypto.randomBytes(6).toString('hex') };
function wazuh(req, res) {
  const ok = req.headers.authorization === 'Basic ' + Buffer.from(W.user + ':' + W.password).toString('base64');
  res.writeHead(ok ? 200 : 401, { 'Content-Type': 'application/json' });
  res.end(JSON.stringify(ok ? { data: { token: 'eyJ-secret-token' }, error: 0 } : { title: 'Unauthorized', detail: 'Invalid credentials' }));
}
const listen = (fn) => new Promise((ok) => {
  const srv = http.createServer((req, res) => { let b = ''; req.on('data', (d) => { b += d; }); req.on('end', () => { let j = null; try { j = b ? JSON.parse(b) : null; } catch (e) { j = b; } fn(req, res, j); }); });
  srv.listen(0, '127.0.0.1', () => ok(srv));
});

// ─── the temporary workflow: the deploy's own nodes; the database nodes become "what would be saved" ───────────────
async function build(ports, creds) {
  execFileSync('node', [path.join(WF, 'deploy.js'), '--build'], { encoding: 'utf8' });
  const file = path.join(WF, 'export', 'core.build.json');
  const core = JSON.parse(fs.readFileSync(file, 'utf8'));
  for (const f of ['core', 'ai', 'buffer', 'report'].map((n) => n + '.build.json')) fs.rmSync(path.join(WF, 'export', f), { force: true });
  const params = ['Slack: post message', 'Slack: approve block?', 'Wazuh: get token'];          // read by the planners, never run here
  const use = new Set(['Route by stage', ...params]);
  const walk = (name) => { if (use.has(name) && name !== 'Route by stage') return; use.add(name); for (const o of (core.connections[name] || { main: [] }).main) for (const t of o || []) if (!/^Kick/.test(t.node)) walk(t.node); };
  walk('Plan Jira sync'); walk('Plan connection check');
  const nodes = core.nodes.filter((n) => use.has(n.name)).map((n) => {
    if (n.type === 'n8n-nodes-base.postgres') {
      return { id: n.id, name: n.name, type: 'n8n-nodes-base.code', typeVersion: 2, position: n.position, parameters: { jsCode: 'return $input.all().map((i) => ({ json: { saved: i.json.save || i.json, r: {} } }));' } };
    }
    const c = { ...n, credentials: n.credentials ? Object.fromEntries(Object.keys(n.credentials).map((t) => [t, creds[t]])) : undefined };
    if (n.name === 'Jira: create issue') Object.assign(c.parameters, { project: { __rl: true, mode: 'list', value: '10001', cachedResultName: 'Security Operations (SOC)' }, issueType: { __rl: true, mode: 'list', value: '10004', cachedResultName: 'Task' } });
    if (n.name === 'Slack: post message') c.parameters.channelId = { __rl: true, mode: 'id', value: S.channel };
    if (n.name === 'Wazuh: get token') c.parameters.url = 'http://host.docker.internal:' + ports.wazuh + '/security/user/authenticate';
    if (n.name === 'Plan connection check') c.parameters.jsCode = c.parameters.jsCode.replaceAll('https://slack.com/api/', 'http://host.docker.internal:' + ports.slack + '/api/');
    return c;
  });
  const hook = crypto.randomUUID();
  nodes.push({ id: crypto.randomUUID(), name: 'Test in', type: 'n8n-nodes-base.webhook', typeVersion: 2, position: [400, 510], webhookId: hook, parameters: { httpMethod: 'POST', path: hook, responseMode: 'onReceived', options: {} } },
    { id: crypto.randomUUID(), name: 'Contexts', type: 'n8n-nodes-base.code', typeVersion: 2, position: [640, 510], parameters: { jsCode: 'return $input.first().json.body.ctxs.map((ctx) => ({ json: { ctx } }));' } });
  const connections = { 'Test in': { main: [[{ node: 'Contexts', type: 'main', index: 0 }]] }, Contexts: { main: [[{ node: 'Route by stage', type: 'main', index: 0 }]] } };
  for (const n of nodes) if (core.connections[n.name]) connections[n.name] = { main: core.connections[n.name].main.map((o) => (o || []).filter((t) => use.has(t.node) && !params.includes(t.node))) };
  const r = await api('POST', '/workflows', { name: NAME, nodes, connections, settings: { executionOrder: 'v1', saveDataSuccessExecution: 'all', saveDataErrorExecution: 'all', executionTimeout: 120 } });
  if (!r.ok) throw new Error('create: ' + JSON.stringify(r.body).slice(0, 600));
  const a = await api('POST', '/workflows/' + r.body.id + '/activate');
  if (!a.ok) { await api('DELETE', '/workflows/' + r.body.id); throw new Error('activate: ' + JSON.stringify(a.body).slice(0, 600)); }
  return { id: r.body.id, hook };
}
let last = 0;
async function run(wf, ctxs) {                                     // -> {node name: {runs: [items], at: start time}}
  J.calls.length = 0; S.calls.length = 0;
  let sent;
  for (let i = 0; i < 20; i++) { sent = await fetch(N8N + '/webhook/' + wf.hook, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ ctxs }) }); if (sent.ok) break; await sleep(500); }
  if (!sent.ok) throw new Error('webhook ' + sent.status);
  for (let i = 0; i < 120; i++) {
    await sleep(500);
    const e = ((await api('GET', '/executions?workflowId=' + wf.id + '&limit=1&includeData=true')).body.data || [])[0];
    if (!e || Number(e.id) <= last || !e.finished && !['error', 'crashed', 'success'].includes(e.status)) continue;
    last = Number(e.id);
    const rd = e.data.resultData;
    const out = { status: e.status, error: rd.error ? (rd.error.message + ' @ ' + ((rd.error.node || {}).name || rd.lastNodeExecuted)) : '' };
    for (const [n, runs] of Object.entries(rd.runData)) out[n] = { at: Math.min(...runs.map((x) => x.startTime)), order: Math.min(...runs.map((x) => (x.executionIndex == null ? 0 : x.executionIndex))),
      items: runs.flatMap((x) => ((x.data || {}).main || []).flat().filter(Boolean).map((y) => y.json)) };
    return out;
  }
  throw new Error('the run did not finish within 60 s');
}

(async () => {
  const old = (await api('GET', '/workflows?limit=250')).body.data.filter((w) => w.name === NAME);
  for (const w of old) { await api('POST', '/workflows/' + w.id + '/deactivate'); await api('DELETE', '/workflows/' + w.id); }
  for (const c of (await api('GET', '/credentials?limit=250')).body.data.filter((x) => x.name.startsWith(NAME))) await api('DELETE', '/credentials/' + c.id);

  const servers = [await listen(jira), await listen(slack), await listen(wazuh)];
  const ports = { jira: servers[0].address().port, slack: servers[1].address().port, wazuh: servers[2].address().port };
  J.base = 'http://host.docker.internal:' + ports.jira;
  const creds = {};
  let wf = null;
  try {
    for (const [type, data] of [['jiraSoftwareCloudApi', { email: EMAIL, apiToken: TOKEN, domain: J.base }], ['slackApi', { accessToken: S.token }], ['httpBasicAuth', { user: W.user, password: W.password }]]) {
      const c = await api('POST', '/credentials', { name: NAME + ' ' + type, type, data });
      if (!c.ok) throw new Error('credential ' + type + ': ' + JSON.stringify(c.body).slice(0, 300));
      creds[type] = { id: c.body.id, name: c.body.name };
    }
    wf = await build(ports, creds);

    const snap = JSON.parse(psql('SELECT soar2.config_snapshot()'));
    let ref = 900;
    const ctx = (o) => {                                            // one job with its incident, as soar2.job_context gives it
      const n = ++ref;
      const incident = { incident_id: '00000000-0000-4000-8000-000000000' + n, ref: n, status: 'OPEN', band: 'BLOCK', category: 'authentication', severity: 'critical', risk_final: 80, risk_det: 80,
        alert_count: 4, dup_count: 0, max_level: 10, entities: { agents: ['web-01'], ips: ['203.0.113.9'], users: ['admin'] }, details: {}, flags: {}, mitre: [], correlation_key: 'test|' + n,
        first_seen: new Date().toISOString(), last_seen: new Date().toISOString(), jira_key: null, ...(o.incident || {}) };
      return { job: { job_id: n, stage: 'case', claimed_by: 'conntest', payload: {}, ...(o.job || {}) }, cfg: snap.cfg, stages: snap.stages, budgets: {}, alerts: [], events_case: o.events || [], hour_key: 'x',
        incident: o.noIncident ? null : incident, jira_meta: o.meta || null };
    };
    const checkJob = (service, payload) => ctx({ noIncident: true, job: { stage: 'check', payload: { service, ...payload } } });
    const saved = (r, node) => ((r[node] || {}).items || []).map((x) => x.saved);
    const META = { base_url: J.base, priorities: [{ id: '1', name: 'Highest' }, { id: '2', name: 'High' }, { id: '3', name: 'Medium' }], learned_from: 'SOC-1' };

    // ── tickets ──
    let r = await run(wf, [ctx({}), ctx({ incident: { category: 'fim', severity: 'medium', band: 'REVIEW', risk_final: 60 } })]);
    check('create: two incidents become two tickets; title, text, labels, space and issue type are right', () => {
      assert.strictEqual(r.error, ''); const made = J.calls.filter((c) => c.method === 'POST' && c.path === '/issue');
      assert.strictEqual(made.length, 2); const f = made[0].body.fields;
      assert(f.project.id === '10001' && f.issuetype.id === '10004' && /^INC-90/.test(f.summary) && f.labels.includes('soar') && f.description.length > 100, JSON.stringify(f).slice(0, 300));
    });
    check('create: each incident gets its own ticket key, saved before the site settings are learned', () => {
      const inc = saved(r, 'Save Jira result').flatMap((s) => s.effects.incidents);
      assert.deepStrictEqual(inc.map((i) => i.fields.jira_key), ['SOC-1', 'SOC-2']); assert.notStrictEqual(inc[0].incident_id, inc[1].incident_id);
      assert(r['Save Jira result'].order < r['Learn site settings?'].order, 'key first: ' + r['Save Jira result'].order + ' vs ' + r['Learn site settings?'].order);
      const m = saved(r, 'Save Jira settings')[0].result;
      assert(m.ok && m.meta.base_url === J.base && m.meta.priorities.length === 4, JSON.stringify(m));
    });
    r = await run(wf, [ctx({ meta: META, incident: { jira_key: 'SOC-1', flags: { case_synced_band: 'REVIEW', case_synced_risk: 50 } }, events: [{ event_id: 5, type: 'reminder', ticket: true, data: { text: 'still open' } }] })]);
    check('update, priority and comment reach the ticket', () => {
      assert.strictEqual(r.error, ''); const i = J.issues.get('SOC-1');
      assert.strictEqual(i.priority, '1'); assert.deepStrictEqual(i.comments, ['SOAR: still open']); assert(/INC-/.test(i.fields.summary));
      assert(!saved(r, 'Save Jira result').some((s) => (s.effects.fail || []).length), 'no failure');
    });
    const closing = (key, extra) => ctx({ meta: META, incident: { jira_key: key, status: 'CLOSED', closed_reason: 'idle', flags: { case_synced_band: 'BLOCK', case_synced_risk: 80, case_synced_priority: '1' }, ...(extra || {}) } });
    r = await run(wf, [closing('SOC-1'), closing('SOC-2')]);
    check('close: every ticket is closed with ITS OWN transition ID, looked up on the ticket', () => {
      assert.strictEqual(r.error, ''); const t = J.calls.filter((c) => /\/transitions$/.test(c.path));
      assert.deepStrictEqual(t.map((c) => [c.path, c.body.transition.id]), [['/issue/SOC-1/transitions', '13'], ['/issue/SOC-2/transitions', '23']]);
      assert(J.issues.get('SOC-1').status === 'done' && J.issues.get('SOC-2').status === 'done', 'both done, not "Won\'t Do"');
      assert(!saved(r, 'Save Jira result').some((s) => (s.effects.fail || []).length), JSON.stringify(saved(r, 'Save Jira result')));
    });
    r = await run(wf, [closing('SOC-1')]);
    check('close: a ticket that is closed already (by hand, or an earlier try) is left alone and is no failure', () => {
      assert.strictEqual(r.error, ''); assert(!J.calls.some((c) => c.method !== 'GET'), 'nothing is written');
      assert(!saved(r, 'Save Jira result').some((s) => (s.effects.fail || []).length));
    });
    J.issues.get('SOC-2').status = 'todo'; J.lockDone = true;
    r = await run(wf, [closing('SOC-2')]);
    const firstTry = saved(r, 'Save Jira result').flatMap((s) => s.effects.fail || []);
    r = await run(wf, [closing('SOC-2')]);
    check('close: a space that locks closed tickets only costs one retry', () => {
      assert.strictEqual(firstTry.length, 1, 'the first answer is a refusal'); assert.strictEqual(J.issues.get('SOC-2').status, 'done');
      assert(!saved(r, 'Save Jira result').some((s) => (s.effects.fail || []).length), 'the retry sees that it is closed');
    });
    J.lockDone = false; J.issues.get('SOC-1').status = 'todo'; J.moves = [{ id: '7', name: 'Start progress', to: { name: 'In Progress', statusCategory: { key: 'indeterminate' } } }];
    r = await run(wf, [closing('SOC-1')]);
    check('close: no way into a "done" status is reported in plain words', () => {
      const f = saved(r, 'Save Jira result').flatMap((s) => s.effects.fail || []);
      assert(f.length === 1 && /no transition into a "done" status on SOC-1.*available: Start progress/.test(f[0].error), JSON.stringify(f));
    });
    J.moves = null; J.required = { customfield_10050: 'Customer impact' };
    r = await run(wf, [ctx({ meta: META }), ctx({ meta: META, incident: { jira_key: 'SOC-2', flags: { case_synced_band: 'BLOCK', case_synced_risk: 80, case_synced_priority: '1' } }, events: [{ event_id: 6, type: 'reminder', ticket: true, data: { text: 'two [here|https://evil.example/x] {panel} [~admin] !https://evil.example/a.png!' } }] })]);
    check('a refused ticket hands back only its own job; n8n\'s node gives no reason, which is why the check exists', () => {
      const f = saved(r, 'Save Jira result').flatMap((s) => s.effects.fail || []);
      assert.strictEqual(f.length, 1); assert(/Jira create INC-\d+: Bad request - please check your parameters/.test(f[0].error), f[0].error);
      assert.strictEqual(J.issues.get('SOC-2').comments.length, 1, 'the other job went through');
    });
    check('a comment is plain text: what stands in it becomes no link, picture, panel or mention', () => {
      assert.deepStrictEqual(J.issues.get('SOC-2').comments, ['SOAR: two [here|hxxps://evil.example/x] {panel} [~admin] !hxxps://evil.example/a.png!']);
    });

    // ── re-sync: comparing the tickets with Jira ──
    J.required = {};
    r = await run(wf, [ctx({ meta: META }), ctx({ meta: META }), ctx({ meta: META })]);
    const iidOfKey = (k) => (J.issues.get(k).fields.labels.find((l) => l.startsWith('soar-iid-')) || '').slice(9);
    const newest = 'SOC-' + (J.next - 1); const moved = J.issues.get('SOC-2'); const gone = J.issues.get('SOC-1');
    J.issues.delete('SOC-1'); J.issues.delete(gone.id); moved.key = 'OPS-2';                                   // one deleted, one moved to another space (its old key still works)
    const total = new Set(J.issues.values()).size;
    r = await run(wf, [checkJob('tickets', { keys: ['SOC-1', 'SOC-2', newest] })]);
    check('re-sync: every ticket of the pipeline is listed (page by page) with its incident; the deleted and the moved one are recognised', () => {
      assert.strictEqual(r.error, ''); const v = saved(r, 'Save ticket comparison')[0];
      assert(total >= 4 && v.found.length === total, v.found.length + ' of ' + total); assert(J.calls.filter((c) => c.path === '/search/jql').length === 2, 'paged');
      assert.deepStrictEqual(v.gone, ['SOC-1']); assert.deepStrictEqual(v.moved, [{ from: 'SOC-2', to: 'OPS-2' }]);
      assert.strictEqual(v.found.find((x) => x.key === newest).iid, iidOfKey(newest)); assert.strictEqual(v.error, ''); assert(!J.calls.some((c) => c.method !== 'GET' && c.path !== '/search/jql'), 'read only');
    });
    r = await run(wf, [ctx({ meta: META, incident: { jira_key: 'SOC-1', status: 'CLOSED', flags: { case_synced_band: 'REVIEW', case_synced_risk: 1 } }, events: [{ event_id: 7, type: 'reminder', ticket: true, data: { text: 'x' } }] })]);
    check('a ticket deleted in Jira is marked as deleted after one try, not given up after five', () => {
      const e = saved(r, 'Save Jira result').map((x) => x.effects); assert(!e.some((x) => (x.fail || []).length), JSON.stringify(e).slice(0, 400));
      assert(e.every((x) => x.incidents.every((i) => i.flags.ticket_gone)) && e.flatMap((x) => x.events || []).every((x) => x.type === 'ticket_gone'), JSON.stringify(e).slice(0, 400));
    });
    J.tokenOk = false;
    r = await run(wf, [checkJob('tickets', { keys: [newest] })]);
    check('re-sync: without access to Jira nothing is concluded', () => { const v = saved(r, 'Save ticket comparison')[0]; assert(/Authorization failed/.test(v.error) && !v.gone, JSON.stringify(v)); });
    J.tokenOk = true; moved.key = 'SOC-2'; J.issues.set('SOC-1', gone); J.issues.set(gone.id, gone); gone.status = 'todo';

    // ── connection checks ──
    const verdict = (x) => { assert.strictEqual(x.error, ''); const s = saved(x, 'Save check result'); assert.strictEqual(s.length, 1, JSON.stringify(s).slice(0, 300)); return s[0]; };
    const before = J.next; J.required = { customfield_10050: 'Customer impact' };
    r = await run(wf, [checkJob('jira', { last_key: 'SOC-2', list: true, key: 'soc' })]);
    check('check: Jira names the required field, in its own words, without creating anything', () => {
      const v = verdict(r);
      assert(v.result.state === 'bad' && v.result.code === 'required_field' && /Customer impact is required/.test(v.result.said), JSON.stringify(v.result).slice(0, 500));
      assert.strictEqual(J.next, before, 'no ticket was created');
    });
    J.required = {};
    r = await run(wf, [checkJob('jira', { last_key: 'SOC-1', list: true, key: 'soc' })]);
    check('check: with the cause gone Jira is ok; site, account, space, issue type, rights and transition ID are shown', () => {
      const v = verdict(r); const R = v.result;
      assert(R.state === 'ok' && R.site === J.base && R.user === 'Mock Analyst' && R.project === 'Security Operations (SOC)' && R.issue_type === 'Task', JSON.stringify(R).slice(0, 600));
      assert.deepStrictEqual(R.transition, { id: '13', name: 'Mark as done', to: 'Done' }); assert.strictEqual(R.steps.length, 6);
      assert(v.list.projects[0].key === 'SOC' && v.list.found.types.length === 2 && v.list.visible === 1, JSON.stringify(v.list)); assert.strictEqual(J.next, before);
    });
    J.style = 'short';
    r = await run(wf, [checkJob('jira', { pick: { project_id: '10001', project_name: 'Security Operations (SOC)', type_id: '10010', type_name: 'Incident' } })]);
    check('check: a space and issue type can be tried before they are saved; the other answer style is understood', () => {
      const v = verdict(r); assert(v.probe === true && v.result.state === 'ok' && v.result.issue_type === 'Incident', JSON.stringify(v).slice(0, 500)); assert.strictEqual(J.next, before);
    });
    J.required = { customfield_10050: 'Customer impact' };
    r = await run(wf, [checkJob('jira', {})]);
    check('check: a required field is seen on the form even when Jira stops at the missing title', () => { const v = verdict(r).result; assert(v.state === 'warn' && v.code === 'required_field' && /Customer impact/.test(v.text), JSON.stringify(v).slice(0, 400)); });
    J.style = 'classic'; J.required = {};
    J.tokenOk = false;
    r = await run(wf, [checkJob('jira', { site: J.base })]);
    check('check: a revoked token is recognised', () => { const v = verdict(r).result; assert(v.state === 'bad' && v.code === 'auth' && /must be authenticated/.test(v.said), JSON.stringify(v)); });
    J.tokenOk = true; J.down = true;
    r = await run(wf, [checkJob('jira', { site: J.base })]);
    check('check: an outage of Jira is recognised (it answers with a web page)', () => assert.strictEqual(verdict(r).result.code, 'down'));
    J.down = false; J.typeIds = ['10010'];
    r = await run(wf, [checkJob('jira', {})]);
    check('check: an issue type that was removed is recognised, with the ones to pick from', () => { const v = verdict(r).result; assert(v.code === 'type_gone' && /Incident/.test(v.fix), JSON.stringify(v)); });
    J.typeIds = ['10004', '10010'];
    r = await run(wf, [checkJob('slack', { list: true }), checkJob('wazuh', {})]);
    check('check: Slack and the Wazuh API are ok; no message is posted and no token is kept', () => {
      assert.strictEqual(r.error, ''); const all = saved(r, 'Save check result'); const by = Object.fromEntries(all.map((v) => [v.service, v]));
      assert(by.slack.result.state === 'ok' && by.slack.result.channel === '#soc-alerts' && by.slack.list.channels[0].name === 'soc-alerts', JSON.stringify(by.slack).slice(0, 500));
      assert(by.wazuh.result.state === 'ok', JSON.stringify(by.wazuh)); assert(!S.calls.some((c) => c.body && c.body.text)); assert(!JSON.stringify(all).includes('eyJ-secret') && !JSON.stringify(all).includes(S.token));
    });
    S.member = false; W.password = 'changed';
    r = await run(wf, [checkJob('slack', {}), checkJob('wazuh', {})]);
    check('check: not invited to the channel, and a changed Wazuh password', () => {
      const by = Object.fromEntries(saved(r, 'Save check result').map((v) => [v.service, v.result]));
      assert.strictEqual(by.slack.code, 'not_in_channel', JSON.stringify(by.slack)); assert(/invite/.test(by.slack.fix)); assert.strictEqual(by.wazuh.code, 'auth', JSON.stringify(by.wazuh));
    });
  } finally {
    for (const s of servers) s.close();
    if (!KEEP) {
      if (wf) { await api('POST', '/workflows/' + wf.id + '/deactivate'); for (let i = 0; i < 6; i++) { const d = await api('DELETE', '/workflows/' + wf.id); if (d.ok || d.status === 404) break; await sleep(800); } }
      for (const c of Object.values(creds)) await api('DELETE', '/credentials/' + c.id);
    } else if (wf) console.log('kept: ' + N8N + '/workflow/' + wf.id);
  }
  console.log(failures ? '\n' + failures + ' FAILURE(S)' : '\nall good; temporary workflow and accounts removed');
  process.exit(failures ? 1 : 0);
})().catch((e) => { console.error('TEST STOPPED: ' + e.message); process.exit(1); });
