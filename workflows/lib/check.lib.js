// check.lib.js: do Jira, Slack and the Wazuh API accept what the pipeline sends? Each service is asked with the account
// saved in n8n, and its answers become one verdict: what works, what does not, the service's own words, how to fix it.
// Pure (no I/O). Runs when you press a test in the Control Panel, right after a failed call, and every health_check_minutes.
// A check creates and posts nothing. Jira's "rehearsal" sends a ticket without a title: Jira checks everything else
// (project, issue type, rights, required fields) and then refuses it because the title is missing.

const R = (typeof L !== 'undefined' && L.render) || require('./render.lib.js');
const Y = (typeof L !== 'undefined' && L.sync) || require('./sync.lib.js');

const list = (v) => (Array.isArray(v) ? v.filter((x) => x !== null && x !== undefined) : []);
const clip = (s, n) => { const t = String(s == null ? '' : s).replace(/\s+/g, ' ').trim(); return t.length > n ? t.slice(0, n - 1) + '…' : t; };
const step = (id, label, state, text, more) => Object.assign({ id, label, state, text }, more || {});
const lc = (v) => String(v == null ? '' : v).trim().toLowerCase();
const CFG = (cfg, k) => String((cfg || {})[k] == null ? '' : cfg[k]).trim();

// ─── what to ask ────────────────────────────────────────────────────────────
// meta: what the nodes you set up hold: jira_node {project, issueType}, slack_channel, approval_channel, wazuh_url.
// Jobs: {payload: {service, list, key, pick, channel, test_text, site, last_key}}; a job with an incident rehearses with its
// texts. pick {project_id, type_id, ...} and channel try something that is not saved yet (a probe).
// Jira now calls a project a "space" and an issue type a "work type"; its API keeps the old words. key = the space key you
// typed (SOC, as in SOC-12): Jira's own ID for it is looked up.
function planChecks(ctxs, meta) {
  const out = [];
  for (const ctx of ctxs) {
    const job = ctx.job || {};
    const p = job.payload || {};
    const base = { job_id: job.job_id, claimer: job.claimed_by || '', service: String(p.service || '') };
    if (base.service === 'jira') out.push(planJira(ctx, p, base, meta));
    else if (base.service === 'slack') out.push(...planSlack(ctx, p, base, meta));
    else if (base.service === 'wazuh') out.push(planWazuh(ctx, base, meta));
    else if (base.service === 'tickets') out.push(Object.assign({ op: 'tickets', keys: list(p.keys).map(String) }, base));
    else out.push(finish(base, { state: 'off', code: 'unknown_service', text: 'nothing to check for "' + base.service + '"', steps: [] }));
  }
  return out;
}
// what soar2.check_save stores (op finish: no call needed)
function finish(base, result, extra) {
  return { op: 'finish', save: Object.assign({ job_id: base.job_id, claimer: base.claimer, service: base.service, result }, base.probe ? { probe: true } : {}, extra || {}) };
}

// ─── Jira ───────────────────────────────────────────────────────────────────
const rlName = (v) => String((v && typeof v === 'object' && v.cachedResultName) || '');
function planJira(ctx, p, base, meta) {
  const node = meta.jira_node || {};
  const pick = p.pick && p.pick.project_id && p.pick.type_id ? p.pick : null;       // chosen in the Control Panel, not saved yet
  const inc = ctx.incident;
  const sample = inc ? { description: R.jiraDescription(ctx), labels: R.jiraLabels(inc) }
    : { description: 'SOAR connection check. If you see this ticket, delete it.', labels: ['soar', 'soar-v2'] };
  return Object.assign({ op: 'jira', list: p.list === true, key: String(p.key || '').trim().toUpperCase(),
    site: String(p.site || ''), last_key: String(p.last_key || ''),
    project: pick ? { id: String(pick.project_id), name: String(pick.project_name || '') } : { id: Y.userValue(node.project), name: rlName(node.project) },
    type: pick ? { id: String(pick.type_id), name: String(pick.type_name || '') } : { id: Y.userValue(node.issueType), name: rlName(node.issueType) }, probe: Boolean(pick),
    done_name: CFG(ctx.cfg, 'jira_done_transition_name'), avoid: CFG(ctx.cfg, 'jira_done_avoid_re') }, base, sample);
}

// "Jira: newest ticket" (n8n's Jira node, newest issue this account can see) tells the site address and whether the
// sign-in works -> the detailed questions, or the verdict when there is nothing more to ask
const siteOf = (url) => { const m = String(url || '').match(/^(https?:\/\/.+?)\/rest\/api\//); return m ? m[1] : ''; };
function jiraCalls(req, found) {
  const items = list(found);
  const bad = items.find((x) => x.error);
  const site = siteOf((items.find((x) => x.self) || {}).self) || String(req.site || '').replace(/\/+$/, '');
  if (!site) return [Object.assign({ call: false }, finish(req, jiraWithoutSite(req, bad)))];
  const api = site + '/rest/api/2/';
  const call = (id, path, extra) => Object.assign({ call: true, step: id, method: 'GET', url: api + path, body: null, site, search_ok: !bad }, extra || {});
  const calls = [call('signin', 'myself')];
  if (req.key) {
    const k = encodeURIComponent(req.key);
    calls.push(call('key', 'project/' + k), call('key_rights', 'mypermissions?projectKey=' + k + '&permissions=CREATE_ISSUES'));
  }
  if (req.list) {
    for (const at of [0, 100, 200]) calls.push(call('list', 'project/search?action=create&expand=issueTypes&orderBy=key&maxResults=100&startAt=' + at));
    calls.push(call('visible', 'project/search?maxResults=1'));
  }
  const pid = encodeURIComponent(req.project.id);
  const tid = encodeURIComponent(req.type.id);
  if (req.project.id) {
    calls.push(call('project', 'project/' + pid));
    calls.push(call('rights', 'mypermissions?projectId=' + pid + '&permissions=' + Object.keys(RIGHTS).join(',')));
    calls.push(call('statuses', 'project/' + pid + '/statuses'));
  }
  if (req.project.id && req.type.id) {
    calls.push(call('form', 'issue/createmeta/' + pid + '/issuetypes/' + tid + '?maxResults=200'));
    calls.push(call('rehearsal', 'issue', { method: 'POST', body: { fields: {       // no summary on purpose: Jira refuses it
      project: { id: req.project.id }, issuetype: { id: req.type.id }, description: req.description, labels: req.labels } } }));
  }
  if (req.last_key) calls.push(call('ticket', 'issue/' + encodeURIComponent(req.last_key) + '?fields=status&expand=transitions'));
  return calls;
}
// what the pipeline (or Jira itself) fills in on a new ticket
const FILLED = ['summary', 'project', 'issuetype', 'description', 'labels', 'reporter'];
// what each right is for; a missing one is named this way
const RIGHTS = { BROWSE_PROJECTS: 'see the space', CREATE_ISSUES: 'create tickets', EDIT_ISSUES: 'edit tickets',
  ADD_COMMENTS: 'comment on tickets', TRANSITION_ISSUES: 'change the status of tickets (needed to close them)' };

// n8n's Jira node passes on only a general sentence when a call fails; enough to tell the kind of problem
function jiraWithoutSite(req, bad) {
  const label = 'Sign in to Jira';
  if (bad) {
    const said = clip(typeof bad.error === 'string' ? bad.error : (bad.error.message || JSON.stringify(bad.error)), 300);
    const p = sentenceProblem(said);
    return verdict('jira', [step('signin', label, 'bad', p.text, { code: p.code, fix: p.fix, said })], { set_up: Boolean(req.project.id && req.type.id) });
  }
  return verdict('jira', [step('signin', label, 'ok', 'the saved account signs in'),
    step('site', 'Find the site', 'warn', 'this account sees no ticket yet, so the site address is not known', { code: 'no_site',
      fix: SITE_FIX })], { set_up: Boolean(req.project.id && req.type.id) });
}
const SITE_FIX = 'Type your Jira site address (like https://your-team.atlassian.net) on the Jira page of the Control Panel and press Connect.';
const JIRA_FIX = {
  auth: 'Create a new API token at id.atlassian.com (the plain "Create API token", not the one "with scopes") and save it on the Jira page, with the e-mail of the same account.',
  forbidden: 'Sign in to Jira once in a browser with this account, then test again. If your company limits Jira to certain networks, allow this computer\'s address.',
  wrong_site: 'Correct the site address on the Jira page. It is the address you open Jira at, like https://your-team.atlassian.net.',
  dns: 'Check the site address on the Jira page, and that this computer and Docker Desktop are online.',
  unreachable: 'Check this computer\'s internet connection, VPN, proxy and firewall. The pipeline keeps retrying by itself.',
  down: 'Nothing to fix here: Jira itself has a problem (see status.atlassian.com). The pipeline keeps retrying by itself.',
  rate_limited: 'Nothing to fix: the pipeline slows down and retries. If it keeps happening, lower "New tickets per hour" on the Jira page.',
};
function sentenceProblem(said) {
  const hit = [
    [/authorization failed|unauthori[sz]ed|\b401\b/i, 'auth', 'Jira does not accept the saved e-mail and API token'],
    [/forbidden|\b403\b/i, 'forbidden', 'Jira refuses this account'],
    [/could not be found|\b404\b/i, 'wrong_site', 'there is no Jira at the saved site address'],
    [/too many requests|\b429\b/i, 'rate_limited', 'Jira asks to slow down (too many requests)'],
    [/enotfound|getaddrinfo|eai_again|invalid url/i, 'dns', 'the saved site address was not found on the internet'],
    [/refused|aborted|timed? ?out|socket|econn|offline|network/i, 'unreachable', 'Jira could not be reached'],
    [/gateway|unavailable|not able to process|failed to process|\b50\d\b/i, 'down', 'Jira itself has a problem right now'],
  ].find(([re]) => re.test(said));
  return hit ? { code: hit[1], text: hit[2], fix: JIRA_FIX[hit[1]] }
    : { code: 'refused', text: 'Jira refused the request', fix: 'Check the account on the Jira page: save the site address, e-mail and API token again.' };
}

// the same for a direct answer from the site
function httpProblem(a) {
  if (a.net) return sentenceProblem(a.net);
  if (a.code >= 500) return { code: 'down', text: 'Jira itself has a problem right now (HTTP ' + a.code + ')', fix: JIRA_FIX.down };
  return sentenceProblem('HTTP ' + a.code);
}

// one HTTP answer (fullResponse + neverError, or an n8n error item)
function answer(h) {
  const r = h || {};
  let body = r.body !== undefined ? r.body : r.data;        // n8n puts an answer read as text into "data"
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch (e) { /* a web page or plain text */ } }
  const code = Number(r.statusCode || 0);
  const err = r.error ? (typeof r.error === 'string' ? r.error : String(r.error.message || r.error.description || 'request failed')) : '';
  return { code, body, headers: r.headers || {}, ok: code >= 200 && code < 300, net: code ? '' : (err || 'no answer') };
}
// Jira's own words: errorMessages + errors {field: message}
function jiraSaid(a) {
  const b = a.body && typeof a.body === 'object' ? a.body : {};
  const out = list(b.errorMessages).map(String);
  for (const [f, m] of Object.entries(b.errors && typeof b.errors === 'object' ? b.errors : {})) out.push(f + ': ' + m);
  if (!out.length && (b.message || b.errorMessage)) out.push(String(b.message || b.errorMessage));
  return clip(out.join(' | ') || (a.net ? a.net : 'HTTP ' + a.code), 600);
}

function readJira(req, calls, answers) {
  const got = {};
  calls.forEach((c, i) => { (got[c.step] = got[c.step] || []).push(answer(answers[i])); });
  const one = (id) => (got[id] || [])[0] || null;
  const site = (calls[0] || {}).site || '';
  const info = { site, set_up: Boolean(req.project.id && req.type.id) };
  const steps = [];

  // 1. sign in
  const me = one('signin') || answer(null);
  if (!me.ok) {
    if ((calls[0] || {}).search_ok && [401, 403, 404].includes(me.code)) {      // n8n's own Jira node just signed in fine
      steps.push(step('signin', 'Sign in to Jira', 'ok', 'the saved account signs in'));
      steps.push(step('site', 'Find the site', 'warn', 'the saved account works, but not at ' + site + ', the address the pipeline remembers', { code: 'no_site', said: jiraSaid(me), fix: SITE_FIX }));
      return finish(req, verdict('jira', steps, Object.assign(info, { site: '' }))).save;
    }
    const p = httpProblem(me);
    steps.push(step('signin', 'Sign in to Jira', 'bad', p.text, { code: p.code, fix: p.fix, said: jiraSaid(me) }));
    return finish(req, verdict('jira', steps, info)).save;
  }
  info.user = clip((me.body || {}).displayName || (me.body || {}).emailAddress || '', 80);
  steps.push(step('signin', 'Sign in to Jira', 'ok', 'signed in' + (info.user ? ' as ' + info.user : '') + ' at ' + site.replace(/^https?:\/\//, '')));

  const extra = {};
  if (req.list || req.key) extra.list = projectList(req, got);

  // 2. project and issue type picked?
  if (!info.set_up) {
    steps.push(step('project', 'Space and issue type', 'off', 'the space key is not set yet, so no tickets are created', { code: 'not_picked',
      fix: 'On the Jira page of the Control Panel, set the space key (the letters in front of your ticket numbers, like SOC in SOC-12) and the issue type.' }));
    return finish(req, verdict('jira', steps, info), extra).save;
  }
  const pr = one('project');
  const pname = req.project.name || req.project.id;
  if (!pr.ok) {
    const p = pr.code === 404 || pr.code === 400 ? { code: 'project_gone', text: 'the space "' + pname + '" no longer exists, or this account may not see it',
      fix: 'Set the space key again on the Jira page, or ask a Jira admin to give the account access to that space.' } : httpProblem(pr);
    steps.push(step('project', 'Space (project)', 'bad', p.text, { code: p.code, said: jiraSaid(pr), fix: p.fix }));
    return finish(req, verdict('jira', steps, info), extra).save;
  }
  const P = pr.body || {};
  info.project = P.key ? P.name + ' (' + P.key + ')' : pname;
  info.project_key = String(P.key || '');
  steps.push(step('project', 'Space (project)', 'ok', info.project));
  const types = list(P.issueTypes);
  const T = types.find((t) => String(t.id) === req.type.id);
  const usable = types.filter((t) => !t.subtask).map((t) => t.name).join(', ');
  if (types.length && (!T || T.subtask)) {
    steps.push(step('type', 'Issue type (work type)', 'bad', T ? '"' + T.name + '" is a sub-task type: it can only live inside another ticket'
      : 'the issue type "' + (req.type.name || req.type.id) + '" is not in this space (any more)', { code: T ? 'type_subtask' : 'type_gone',
      fix: 'Pick another issue type on the Jira page. This space has: ' + (usable || 'none') + '.' }));
    return finish(req, verdict('jira', steps, info), extra).save;
  }
  info.issue_type = (T && T.name) || req.type.name || req.type.id;
  steps.push(step('type', 'Issue type (work type)', 'ok', info.issue_type));

  // 3. rights
  const rights = one('rights');
  if (rights && rights.ok && rights.body && rights.body.permissions) {
    const missing = Object.keys(RIGHTS).filter((k) => rights.body.permissions[k] && rights.body.permissions[k].havePermission === false);
    steps.push(missing.length ? step('rights', 'Permissions', missing.includes('CREATE_ISSUES') || missing.includes('BROWSE_PROJECTS') ? 'bad' : 'warn',
      'in this space the account may not ' + missing.map((k) => RIGHTS[k]).join(', '), { code: 'no_permission', said: missing.join(', '),
        fix: 'Ask a Jira admin: in the space settings under Access, give ' + (info.user || 'the account') + ' a role that may create, edit, comment on and move tickets (for example Member).' })
      : step('rights', 'Permissions', 'ok', 'may create, edit, comment on and close tickets'));
  }

  // 4. the rehearsal: the answer Jira would give to the next real ticket, judged together with the ticket form itself (Jira
  // answers in the account's language, and some spaces stop at the first complaint, the missing title)
  const form = one('form');
  const fields = form && form.ok ? list((form.body || {}).fields || (form.body || {}).values) : [];
  const idOf = (f) => String(f.fieldId || f.key || '');
  const onForm = (k) => fields.find((f) => idOf(f) === k || lc(f.name) === lc(k));
  const nameOf = (k) => (onForm(k) || {}).name || k.charAt(0).toUpperCase() + k.slice(1);
  const rh = one('rehearsal') || answer(null);
  const body = rh.body && typeof rh.body === 'object' ? rh.body : {};
  const found = Object.entries(body.errors && typeof body.errors === 'object' ? body.errors : {}).map(([k, m]) => [k, String(m)]);
  const msgs = [];
  for (const t of list(body.errorMessages).map(String)) {                 // also seen: "Customer impact: Customer impact is required."
    const m = t.match(/^([^:]{1,80}):\s+(.+)$/);
    if (m && (lc(m[1]) === 'summary' || onForm(m[1]))) found.push([m[1], m[2]]); else msgs.push(t);
  }
  const isTitle = (k) => lc(k) === 'summary' || (onForm(k) && idOf(onForm(k)) === 'summary');
  const title = found.some(([k]) => isTitle(k));
  const others = found.filter(([k]) => !isTitle(k));
  const label = 'Rehearse a ticket';
  const requiredFix = (n) => 'In Jira, make "' + n.join('", "') + '" optional for this issue type (space settings → Work types), or pick an issue type without it on the Jira page.';
  const lacksFix = (n) => 'In Jira, add "' + n.join('", "') + '" to this issue type (space settings → Work types, or Screens), or pick another issue type on the Jira page.';
  // what the form itself says: fields it insists on that the pipeline does not fill in, fields the pipeline fills in that it lacks
  const insists = fields.filter((f) => f.required === true && f.hasDefaultValue !== true && !FILLED.includes(idOf(f))).map((f) => f.name || idOf(f));
  const lacks = fields.length ? ['description', 'labels'].filter((k) => !onForm(k)).map(nameOf) : [];
  if (fields.length) info.form = { insists, lacks };
  if (rh.ok) {
    steps.push(step('rehearsal', label, 'warn', 'Jira accepted a ticket without a title: ' + (body.key || '') + '. Please delete it.', { code: 'rehearsal_created' }));
  } else if (rh.code === 400 && title && !others.length && !msgs.length) {
    steps.push(insists.length ? step('rehearsal', label, 'warn', 'the ticket form insists on a field the pipeline does not fill in: ' + insists.join(', '), { code: 'required_field', fix: requiredFix(insists) })
      : lacks.length ? step('rehearsal', label, 'warn', 'the ticket form lacks a field the pipeline fills in: ' + lacks.join(', '), { code: 'field_not_on_form', fix: lacksFix(lacks) })
        : step('rehearsal', label, 'ok', 'Jira accepts the ticket (it only misses the title, left out on purpose, so nothing was created)'));
  } else {
    const said = jiraSaid({ code: rh.code, net: rh.net, body: { errorMessages: msgs, errors: Object.fromEntries(others) } });
    const field = others.filter(([k]) => k !== 'project' && k !== 'issuetype');
    const notThere = field.filter(([k, m]) => /cannot be set|not on the appropriate screen/i.test(m) || (fields.length && !onForm(k))).map(([k]) => nameOf(k));
    const required = field.filter(([k, m]) => !notThere.includes(nameOf(k)) && (/is required/i.test(m) || (onForm(k) || {}).required === true)).map(([k]) => nameOf(k));
    const p = rh.net || rh.code === 429 || rh.code >= 500 || rh.code === 401 ? httpProblem(rh)
      : required.length ? { code: 'required_field', text: 'this issue type has a required field the pipeline does not fill in: ' + required.join(', '), fix: requiredFix(required) }
        : notThere.length ? { code: 'field_not_on_form', text: 'the ticket form of this issue type lacks a field the pipeline fills in: ' + notThere.join(', '), fix: lacksFix(notThere) }
          : rh.code === 403 || /permission/i.test(said) ? { code: 'no_permission', text: 'the account may not create tickets in this space',
            fix: 'Ask a Jira admin to let this account create tickets in the space (space settings → Access).' }
            : { code: 'refused', text: 'Jira refuses the ticket', fix: 'Read Jira\'s own words. Picking another issue type on the Jira page often helps.' };
    steps.push(step('rehearsal', label, 'bad', p.text, { code: p.code, said, fix: p.fix }));
  }

  // 5. closing: the transition ID belongs to each ticket, so it is looked up, never configured
  steps.push(closingStep(req, one('ticket'), one('statuses'), info));
  return finish(req, verdict('jira', steps, info), extra).save;
}

function closingStep(req, ticket, statuses, info) {
  const label = 'Close a ticket (transition ID)';
  const named = req.done_name ? 'named "' + req.done_name + '"' : '';
  const nameFix = 'Clear "Closing status" on the Jira page (then the ticket\'s own "done" status is used), or type a name this space has.';
  if (ticket && ticket.ok) {
    const c = Y.closingOf(ticket.body, { to: req.done_name, avoid: req.avoid });
    if (c.state === 'done') return step('closing', label, 'ok', req.last_key + ' is closed already ("' + c.status + '")');
    if (c.state === 'none') {
      return step('closing', label, 'warn', req.last_key + ' is "' + c.status + '" and cannot move to a "done" status from there', { code: 'no_done_status',
        said: 'it can move to: ' + (c.available.join(', ') || 'nothing'), fix: 'In Jira, add a transition into a "done" status to the workflow of this issue type.' });
    }
    info.transition = { id: c.id, name: c.name, to: c.to };
    const text = req.last_key + ' can be closed with its own transition "' + c.name + '" (ID ' + c.id + ', found automatically)';
    if (!c.named) return step('closing', label, 'warn', text + '; there is none ' + named, { code: 'closing_name', fix: nameFix });
    return step('closing', label, 'ok', text + (c.form ? '. It opens a form: if a field on it is required (often Resolution), Jira refuses to close it automatically' : ''));
  }
  const mine = list(statuses && statuses.ok ? statuses.body : []).find((t) => String(t.id) === req.type.id);
  const all = list((mine || {}).statuses);
  if (!all.length) return step('closing', label, 'ok', 'the transition ID is looked up on each ticket when it closes');
  const done = all.filter((s) => String(((s.statusCategory || {}).key) || '').toLowerCase() === 'done').map((s) => String(s.name));
  if (!done.length) {
    return step('closing', label, 'warn', 'this issue type has no "done" status, so tickets can be created but not closed', { code: 'no_done_status',
      said: 'its statuses: ' + all.map((s) => s.name).join(', '), fix: 'In Jira, give one status of this issue type the category "Done" (space settings → Workflows).' });
  }
  if (req.done_name && !all.some((s) => String(s.name).trim().toLowerCase() === req.done_name.toLowerCase())) {
    return step('closing', label, 'warn', 'no status ' + named + '; "' + done[0] + '" is used unless a transition has that name', { code: 'closing_name', fix: nameFix });
  }
  return step('closing', label, 'ok', 'tickets will close into "' + (req.done_name || done[0]) + '"; the transition ID is looked up on each ticket');
}

// the spaces (projects) this account can create tickets in, with their issue types, for the lists in the Control Panel;
// found = the one whose key you typed
const spaceOf = (p) => ({ id: String(p.id), key: String(p.key || ''), name: String(p.name || ''),
  types: list(p.issueTypes).filter((t) => !t.subtask).map((t) => ({ id: String(t.id), name: String(t.name) })) });
function projectList(req, got) {
  const seen = new Map();
  for (const a of got.list || []) for (const p of list(a.ok ? (a.body || {}).values : [])) seen.set(String(p.id), spaceOf(p));
  const first = (got.list || [])[0];
  const vis = (got.visible || [])[0];
  const out = req.list ? { projects: [...seen.values()].sort((x, y) => x.key.localeCompare(y.key)), visible: vis && vis.ok ? Number((vis.body || {}).total) || 0 : null,
    error: first && !first.ok ? jiraSaid(first) : '' } : {};              // looking up one key keeps the list from before (soar2.check_save merges)
  if (req.key) {
    const k = (got.key || [])[0] || answer(null);
    const r = (got.key_rights || [])[0];
    const may = !(r && r.ok && (((r.body || {}).permissions || {}).CREATE_ISSUES || {}).havePermission === false);
    Object.assign(out, { key: req.key, found: k.ok && k.body && k.body.id ? Object.assign(spaceOf(k.body), { may_create: may }) : null,
      key_error: k.ok ? '' : k.code === 404 ? 'there is no space with the key "' + req.key + '" that this account can see' : jiraSaid(k) });
  }
  return out;
}

// ─── the pipeline's tickets, compared with the incidents (soar2.ticket_compare) ─────────────────────────────────
// Every ticket carries the labels soar-v2 and soar-iid-<incident>. "Jira: list our tickets" finds them all; a key the pipeline
// knows that is not among them (deleted, moved, or somebody removed the label) is looked up by itself.
const iidOf = (labels) => { const l = list(labels).map(String).find((x) => x.startsWith('soar-iid-')); return l ? l.slice('soar-iid-'.length) : null; };
const ticketOf = (x) => { const f = x.fields || {}; const s = f.status || {}; return { key: String(x.key), iid: iidOf(f.labels), status: String(s.name || ''),
  done: lc((s.statusCategory || {}).key) === 'done', created: f.created || null }; };
const errorOf = (x) => clip(typeof x.error === 'string' ? x.error : ((x.error || {}).message || JSON.stringify(x.error)), 300);
const LOOKUPS_MAX = 60;
function ticketLookups(req, found) {
  const items = list(found);
  const bad = items.find((x) => x.error);
  if (bad) return [{ call: false, error: errorOf(bad) }];
  const have = new Set(items.filter((x) => x.key).map((x) => String(x.key)));
  const miss = list(req.keys).filter((k) => !have.has(k)).slice(0, LOOKUPS_MAX);
  return miss.length ? miss.map((key) => ({ call: true, key })) : [{ call: false }];
}
function readTickets(req, found, lookups, answers) {
  const base = { job_id: req.job_id, claimer: req.claimer, error: '' };
  if (lookups[0] && lookups[0].error) return Object.assign(base, { error: lookups[0].error });
  const items = list(found).filter((x) => x.key);
  const byId = new Map(items.map((x) => [String(x.id), x]));
  const out = { found: items.map(ticketOf), gone: [], moved: [] };
  if (lookups[0] && lookups[0].call) {
    lookups.forEach((l, i) => {
      const a = answers[i] || {};
      if (a.error) { if (/could not be found|does not exist/i.test(errorOf(a))) out.gone.push(l.key); return; }      // any other error says nothing about the ticket
      if (!a.key) return;
      if (String(a.key) !== l.key) out.moved.push({ from: l.key, to: String(a.key) });                               // moved to another space
      if (!byId.has(String(a.id))) out.found.push(ticketOf(a));
    });
  }
  return Object.assign(base, out);
}

// ─── Slack ──────────────────────────────────────────────────────────────────
const SLACK_API = 'https://slack.com/api/';
const isSlackId = (c) => /^[CGD][A-Z0-9]{6,}$/.test(String(c || ''));
function planSlack(ctx, p, base, meta) {
  const alerts = String(p.channel || meta.slack_channel || '');
  const approvals = String(meta.approval_channel || '');
  const call = (id, method, path, body, extra) => Object.assign({ op: 'slack', step: id, method, url: SLACK_API + path, body: body || null,
    alerts, set_up: Boolean(meta.slack_channel || p.channel), probe: Boolean(p.channel) }, base, extra || {});
  const calls = [call('signin', 'POST', 'auth.test', {})];
  for (const [id, ch] of [['channel', alerts], ['approvals', approvals !== alerts ? approvals : '']]) {
    if (!ch) continue;
    if (isSlackId(ch)) calls.push(call(id, 'GET', 'conversations.info?channel=' + encodeURIComponent(ch), null, { channel: ch }));
    // no text: Slack has nothing to post, and says so (no_text) only after it accepted the channel
    calls.push(call(id + '_try', 'POST', 'chat.postMessage', { channel: ch }, { channel: ch }));
  }
  if (p.list === true) {
    const q = 'conversations.list?exclude_archived=true&limit=1000&types=';
    calls.push(call('list', 'GET', q + 'public_channel,private_channel'), call('list', 'GET', q + 'public_channel'));
  }
  if (p.test_text && alerts) calls.push(call('post', 'POST', 'chat.postMessage', { channel: alerts, text: clip(p.test_text, 400) }, { channel: alerts }));   // only when you press "Send a test message"
  return calls;
}
const SLACK_FIX = {
  auth: 'On api.slack.com/apps open your app → OAuth & Permissions, copy the "Bot User OAuth Token" (xoxb-…) and save it on the Slack page. If the app was removed, press "Install to Workspace" first.',
  scope: 'On api.slack.com/apps open your app → OAuth & Permissions → Bot Token Scopes, add chat:write, then press "Reinstall to Workspace".',
  channel_gone: 'Pick the channel again on the Slack page. For a private channel, first invite the app there: /invite @your-app-name.',
  not_in_channel: 'In Slack, open the channel and type: /invite @your-app-name',
  archived: 'Unarchive the channel in Slack, or pick another one on the Slack page.',
  unreachable: 'Check this computer\'s internet connection, VPN, proxy and firewall. The pipeline keeps retrying by itself.',
  rate_limited: 'Nothing to fix: Slack asks to slow down and the pipeline retries. If it keeps happening, lower "New-incident alerts per hour" on the Slack page.',
  restricted: 'The workspace lets only some people post in this channel. Pick another channel, or ask a Slack admin to allow the app.',
};
// Slack's error word -> [code, what it means]
const SLACK_ERR = {
  invalid_auth: ['auth', 'Slack does not accept the saved bot token'], not_authed: ['auth', 'no bot token is saved'],
  token_revoked: ['auth', 'the bot token was revoked'], token_expired: ['auth', 'the bot token has expired'],
  account_inactive: ['auth', 'the Slack app was removed from the workspace'], not_allowed_token_type: ['auth', 'this is not a bot token (xoxb-…)'],
  missing_scope: ['scope', 'the Slack app lacks a permission (scope)'], channel_not_found: ['channel_gone', 'Slack does not find this channel'],
  not_in_channel: ['not_in_channel', 'the app is not a member of this channel'], is_archived: ['archived', 'this channel is archived'],
  ratelimited: ['rate_limited', 'Slack asks to slow down'], rate_limited: ['rate_limited', 'Slack asks to slow down'],
  restricted_action: ['restricted', 'posting in this channel is restricted'], restricted_action_read_only_channel: ['restricted', 'this channel is read-only'],
};
function slackProblem(a) {
  if (a.net) return { code: 'unreachable', text: 'Slack could not be reached', fix: SLACK_FIX.unreachable, said: clip(a.net, 300) };
  const e = String((a.body || {}).error || '');
  if (a.code === 429) return { code: 'rate_limited', text: SLACK_ERR.ratelimited[1], fix: SLACK_FIX.rate_limited, said: 'HTTP 429' };
  const k = SLACK_ERR[e];
  const said = (e || 'HTTP ' + a.code) + ((a.body || {}).needed ? ' (needed: ' + a.body.needed + ')' : '');
  return k ? { code: k[0], text: k[1], fix: SLACK_FIX[k[0]], said } : { code: 'refused', text: 'Slack refused the request', fix: 'Look up "' + e + '" at docs.slack.dev, or try another channel.', said };
}
function readSlack(calls, answers) {
  const base = calls[0];
  const got = {};
  calls.forEach((c, i) => { (got[c.step] = got[c.step] || []).push(Object.assign({ call: c }, answer(answers[i]))); });
  const one = (id) => (got[id] || [])[0] || null;
  const yes = (a) => Boolean(a && a.ok && a.body && a.body.ok === true);
  const info = { set_up: base.set_up };
  const steps = [];
  const me = one('signin');
  if (!yes(me)) {
    steps.push(step('signin', 'Sign in to Slack', 'bad', slackProblem(me).text, slackProblem(me)));
    return finish(base, verdict('slack', steps, info)).save;
  }
  info.team = clip(me.body.team, 80); info.user = clip(me.body.user, 80); info.user_id = clip(me.body.user_id, 20);
  steps.push(step('signin', 'Sign in to Slack', 'ok', 'signed in to "' + info.team + '" as ' + info.user));
  const h = me.headers['x-oauth-scopes'];
  const scopes = String(Array.isArray(h) ? h.join(',') : h || '').split(',').map((s) => s.trim()).filter(Boolean);
  if (scopes.length) {
    info.scopes = scopes;
    const can = scopes.includes('chat:write') || scopes.includes('chat:write:bot');
    steps.push(can ? step('scope', 'Permissions', 'ok', 'the app may post messages')
      : step('scope', 'Permissions', 'bad', 'the app may not post messages: the scope chat:write is missing', { code: 'scope', fix: SLACK_FIX.scope, said: 'it has: ' + scopes.join(', ') }));
  }
  if (!base.alerts) {
    steps.push(step('channel', 'Alerts channel', 'off', 'no channel is picked yet, so nothing is posted', { code: 'not_picked', fix: 'Pick the alerts channel on the Slack page of the Control Panel.' }));
  }
  for (const [id, label] of [['channel', 'Alerts channel'], ['approvals', 'Approvals channel']]) {
    const look = one(id);
    const tried = one(id + '_try');
    if (!look && !tried) continue;
    const ch = ((look && yes(look) && look.body.channel) || {});
    const name = ch.name ? '#' + ch.name : (tried || look).call.channel;
    if (id === 'channel') { info.channel = name; info.channel_id = String(ch.id || (tried || look).call.channel); }      // reports go there too (015)
    const refused = tried && !yes(tried) && String((tried.body || {}).error || '') !== 'no_text' ? slackProblem(tried) : null;
    if (ch.is_archived) steps.push(step(id, label, 'bad', name + ' is archived', { code: 'archived', fix: SLACK_FIX.archived }));
    else if (refused) steps.push(step(id, label, 'bad', name + ': ' + refused.text, { code: refused.code, fix: refused.fix, said: refused.said }));
    else if (ch.is_member === false && !scopes.includes('chat:write.public')) {
      steps.push(step(id, label, 'bad', 'the app is not a member of ' + name, { code: 'not_in_channel', fix: SLACK_FIX.not_in_channel }));
    } else steps.push(step(id, label, 'ok', name + (ch.is_member ? ': the app is a member and may post' : ': Slack accepts the channel')));
  }
  const post = one('post');
  if (post) {
    const p = yes(post) ? null : slackProblem(post);
    steps.push(p ? step('post', 'Test message', 'bad', 'not posted: ' + p.text, { code: p.code, fix: p.fix, said: p.said }) : step('post', 'Test message', 'ok', 'posted; look in the channel'));
  }
  const extra = {};
  if (got.list) {
    const good = got.list.find(yes);
    extra.list = { error: good ? '' : slackProblem(got.list[0]).said, channels: list(good ? good.body.channels : [])
      .map((c) => ({ id: String(c.id), name: String(c.name || c.id), member: c.is_member === true }))
      .sort((x, y) => (y.member - x.member) || x.name.localeCompare(y.name)).slice(0, 1000) };
  }
  return finish(base, verdict('slack', steps, info), extra).save;
}

// ─── Wazuh API (blocking) ───────────────────────────────────────────────────
function planWazuh(ctx, base, meta) {
  if (!meta.wazuh_url) {
    return finish(base, { state: 'off', code: 'not_picked', set_up: false, text: 'not set up: blocks are only proposed, never carried out',
      fix: 'Optional: set the Wazuh manager address and API account on the Wazuh page.', steps: [] });
  }
  return Object.assign({ op: 'wazuh', url: String(meta.wazuh_url).replace(/\/+$/, '') + '/security/user/authenticate',
    timeout_ms: Number(CFG(ctx.cfg, 'wazuh_timeout_ms')) || 15000 }, base);
}
function readWazuh(req, http) {
  const a = answer(http);
  const where = String(req.url || '').replace(/\/security\/.*$/, '');
  const info = { set_up: true, site: where };
  if (a.ok && a.body && a.body.data && a.body.data.token) {                 // the token itself is never kept
    return finish(req, verdict('wazuh', [step('signin', 'Sign in to the Wazuh API', 'ok', 'the manager at ' + where + ' accepts the account')], info)).save;
  }
  const rejected = a.code === 401 || a.code === 403;
  const b = a.body && typeof a.body === 'object' ? a.body : {};
  return finish(req, verdict('wazuh', [step('signin', 'Sign in to the Wazuh API', 'bad',
    a.net ? 'the Wazuh manager at ' + where + ' does not answer' : rejected ? 'the Wazuh manager rejects the API user or password' : 'unexpected answer from the Wazuh manager (HTTP ' + a.code + ')', {
      code: a.net ? 'unreachable' : rejected ? 'auth' : 'refused', said: clip(a.net || [b.title, b.detail].filter(Boolean).join(': ') || 'HTTP ' + a.code, 300),
      fix: a.net ? 'Check that the Wazuh manager is running and reachable from this computer (port 55000), and that its address on the Wazuh page is right.'
        : 'Save the Wazuh API user and password again on the Wazuh page (the API account, usually wazuh-wui, not your dashboard login).' })], info)).save;
}

// ─── the verdict ────────────────────────────────────────────────────────────
// state: ok | warn (works, but have a look) | bad | off (not set up yet, so nothing is sent). The first bad step explains it.
function verdict(service, steps, info) {
  const bad = steps.find((s) => s.state === 'bad');
  const off = steps.find((s) => s.state === 'off');
  const warn = steps.find((s) => s.state === 'warn');
  const why = bad || off || warn;
  const set = info.set_up !== false;
  const last = steps[steps.length - 1] || {};
  return Object.assign({ state: bad ? (set ? 'bad' : 'off') : off ? 'off' : warn ? 'warn' : 'ok', code: why ? why.code || '' : 'ok',
    text: why ? why.text : service === 'jira' ? 'tickets go to ' + info.project + ' as ' + info.issue_type : service === 'slack' ? 'messages go to ' + info.channel : (last.text || 'works'), fix: why ? why.fix || '' : '', said: why ? why.said || '' : '' }, info, { steps });
}

/* @export */ module.exports = { planChecks, jiraCalls, readJira, ticketLookups, readTickets, readSlack, readWazuh, answer, jiraSaid, siteOf };
