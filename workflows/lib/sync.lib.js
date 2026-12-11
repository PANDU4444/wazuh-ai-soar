// sync.lib.js: plans for the three outward-facing workers (Case/Jira, Notify/Slack, Response/containment).
// Pure (no I/O). Each worker reconciles the outside system with the incident state plus the timeline events
// after its cursor, so retries never double-post and a burst of changes becomes one sync.
// dry_run: the plan is recorded as a timeline event instead of being executed.

const R = (typeof L !== 'undefined' && L.render) || require('./render.lib.js');

function arr(v) { return Array.isArray(v) ? v : []; }
function num(v, d) { const n = Number(v); return Number.isFinite(n) ? n : (d === undefined ? 0 : d); }
// a number from soar2.config; with no fallback given, a missing key is an error rather than a silent default
function cfgNum(cfg, k, d) {
  const v = parseFloat((cfg || {})[k]);
  if (Number.isFinite(v)) return v;
  if (d === undefined) throw new Error('soar2.config "' + k + '" is not set (apply v2/sql/009_dynamic_config.sql)');
  return d;
}
function cfgBool(cfg, k, d) {
  const v = String(((cfg || {})[k] == null) ? '' : cfg[k]).trim().toLowerCase();
  return v === '' ? d : (v === '1' || v === 'true' || v === 'yes' || v === 'on');
}
function maxId(events) { return arr(events).reduce((m, e) => Math.max(m, num(e.event_id)), 0); }
function clip(s, n) { const t = String(s == null ? '' : s); return t.length > n ? t.slice(0, n).replace(/[\ud800-\udbff]$/, '') + '…' : t; }

// ─── Case (Jira) ────────────────────────────────────────────────────────────
function casePlan(ctx, dry) {
  const inc = ctx.incident;
  const cfg = ctx.cfg || {};
  const flags = inc.flags || {};
  const band = R.bandOf(inc, cfg);
  const key = inc.jira_key || (dry ? flags.dry_ticket : null);
  // the site's own priority for this band ({id, name}) once learned from a ticket (learnJira); until then the project default
  const prio = R.jiraPriority(inc, (ctx.jira_meta || {}).priorities);
  const ops = [];
  // somebody deleted the ticket in Jira: nothing is sent until you ask for a new one (Control Panel, Tickets -> soar2.ticket_sync)
  if (!dry && inc.jira_key && flags.ticket_gone) return { ops, deferred: '', cursor: maxId(ctx.events_case), band, key };
  const qualifies = inc.status === 'OPEN' && (band === 'BLOCK' || band === 'REVIEW' || (band === 'INFO' && cfgBool(cfg, 'ticket_info_band', false)));
  let deferred = '';
  if (!key && qualifies) {
    const exempt = ((ctx.job || {}).payload || {}).asked === true || band === 'BLOCK' || inc.severity === 'critical' || num(inc.alert_count) >= cfgNum(cfg, 'ticket_exempt_alert_count', 200);
    if (!exempt && num((ctx.budgets || {}).ticket_used) >= cfgNum(cfg, 'ticket_budget_per_hour', 30)) {
      deferred = 'hourly ticket budget reached; retried on the next change or by housekeeping';
    } else {
      // project and issue type are what you picked in the "Jira: create issue" node; the priority follows in a
      // separate step (the node cannot leave it empty), right after the ticket exists
      ops.push({ op: 'create', fields: { summary: R.jiraSummary(inc), description: R.jiraDescription(ctx), labels: R.jiraLabels(inc) },
        priority: prio });
    }
  } else if (key) {
    if (flags.case_synced_band !== band || num(flags.case_synced_risk, -1) !== num(R.riskOf(inc), -1)) {
      ops.push({ op: 'update', key, fields: { summary: R.jiraSummary(inc), description: R.jiraDescription(ctx), labels: R.jiraLabels(inc) } });
    }
    if (inc.status === 'OPEN' && prio && prio.id && String(flags.case_synced_priority || '') !== String(prio.id)) {
      ops.push({ op: 'priority', key, priority: prio });
    }
    // a comment is sent as plain text (no marks at all), so one line of it is enough
    for (const ev of arr(ctx.events_case)) ops.push({ op: 'comment', key, event_id: ev.event_id, body: 'SOAR: ' + R.oneLine(R.eventText(ev), 1500) });
    if (inc.status !== 'OPEN' && !flags.case_closed) {
      // the transition ID is looked up on the issue itself at close time (closingOf); "to" is only an optional name
      ops.push({ op: 'transition', key, to: String(cfg.jira_done_transition_name || '').trim(), reason: inc.closed_reason || inc.status });
    }
  }
  return { ops, deferred, cursor: maxId(ctx.events_case), band, key };
}

// what the incident remembers about its ticket after these ops (so the next sync only sends what changed)
function syncedFlags(p, inc) {
  const f = {};
  if (p.ops.some((o) => o.op === 'create' || o.op === 'update')) { f.case_synced_band = p.band; f.case_synced_risk = R.riskOf(inc); }
  const pr = p.ops.find((o) => o.op === 'priority');
  if (pr) f.case_synced_priority = String(pr.priority.id);
  if (p.ops.some((o) => o.op === 'transition')) f.case_closed = true;
  return f;
}

function caseEffects(ctxs, meta) {
  const dry = Boolean(meta.dry_run);
  const eff = { claimer: meta.claimer, complete: [], incidents: [], events: [], counters: [], enqueue: [] };
  const live = [];
  for (const ctx of ctxs) {
    eff.complete.push((ctx.job || {}).job_id);
    const inc = ctx.incident;
    if (!inc) continue;
    const p = casePlan(ctx, dry);
    const flags = {};
    if (p.ops.some((o) => o.op === 'create')) {
      eff.counters.push({ key: 'budget:ticket:' + ctx.hour_key, ttl_sec: 3900 });
      if (dry) flags.dry_ticket = 'DRY-' + R.refOf(inc);
    }
    Object.assign(flags, syncedFlags(p, inc));
    if (dry || !p.ops.length) {
      if (p.ops.length || p.deferred) {
        eff.events.push({ incident_id: inc.incident_id, actor: 'case', type: 'case_dry_run', data: {
          why: meta.why || undefined, deferred: p.deferred || undefined,
          ops: p.ops.map((o) => ({ op: o.op, key: o.key || flags.dry_ticket || p.key,
            summary: o.fields && o.fields.summary, priority: o.priority ? o.priority.name : undefined,
            body: o.body && clip(o.body, 300), description_chars: o.fields && o.fields.description ? o.fields.description.length : undefined,
            to: o.to })) } });
      }
      eff.incidents.push({ incident_id: inc.incident_id, fields: { case_cursor: p.cursor }, flags });
    } else {
      live.push({ incident_id: inc.incident_id, ops: p.ops, cursor: p.cursor, flags });
    }
  }
  return { effects: eff, live };
}

// ─── Notify (Slack) ─────────────────────────────────────────────────────────
// New messages go to the channel picked in the "Slack: post message" node; replies and updates go to the incident's
// own thread (the channel and ts Slack returned for its first message).
function notifyPlan(ctx, dry) {
  const job = ctx.job || {};
  const ops = [];
  if (!ctx.incident) {                                   // ops notice (storm, host campaign)
    if (job.action === 'ops') ops.push({ op: 'post', text: R.opsText(job.payload || {}) });
    return { ops, cursor: 0 };
  }
  const inc = ctx.incident;
  const flags = inc.flags || {};
  let parent = inc.slack_ts || (dry ? flags.dry_slack_ts : null);
  let cursor = 0;
  let more = false;
  for (const ev of arr(ctx.events_notify)) {
    if (!dry && parent === 'PENDING') { more = true; break; }   // live: replies need the new parent's real ts
    cursor = Math.max(cursor, num(ev.event_id));
    if (ev.notify === 'page') {
      if (!parent) {
        ops.push({ op: 'post_parent', text: R.slackParent(ctx), event_id: ev.event_id });
        parent = 'PENDING';
      } else {
        ops.push({ op: 'reply', thread: parent, broadcast: true, text: ':arrow_up: ' + R.slackText(R.eventText(ev)), event_id: ev.event_id });
        ops.push({ op: 'update_parent', ts: parent, text: R.slackParent(ctx) });
      }
    } else if (parent) {
      ops.push({ op: 'reply', thread: parent, broadcast: false, text: R.slackText(R.eventText(ev)), event_id: ev.event_id });
    }
  }
  return { ops, cursor: dry ? maxId(ctx.events_notify) : cursor, more };
}

// meta.why: why this is a dry run (the stage override, or a node that is not set up yet)
function notifyEffects(ctxs, meta) {
  const dry = Boolean(meta.dry_run);
  const eff = { claimer: meta.claimer, complete: [], incidents: [], events: [] };
  const live = [];
  for (const ctx of ctxs) {
    eff.complete.push((ctx.job || {}).job_id);
    const p = notifyPlan(ctx, dry);
    const inc = ctx.incident;
    if (dry || !p.ops.length) {
      if (inc) {
        if (p.ops.length) {
          eff.events.push({ incident_id: inc.incident_id, actor: 'notify', type: 'notify_dry_run', data: { why: meta.why || undefined,
            ops: p.ops.map((o) => ({ op: o.op, channel: o.op === 'post' || o.op === 'post_parent' ? (meta.slack_channel_label || undefined) : undefined,
              thread: o.thread, text: clip(o.text, 600) })) } });
        }
        const flags = p.ops.some((o) => o.op === 'post_parent') ? { dry_slack_ts: 'DRY' } : {};
        eff.incidents.push({ incident_id: inc.incident_id, fields: { notify_cursor: p.cursor }, flags });
      } else if (p.ops.length) {
        eff.result = { ops_notice_dry_run: p.ops.map((o) => clip(o.text, 300)) };
      }
    } else {
      live.push({ incident_id: inc ? inc.incident_id : null, ops: p.ops, cursor: p.cursor });
    }
  }
  return { effects: eff, live };
}

// ─── Response (containment) ─────────────────────────────────────────────────
// meta.approval_channel: the channel picked in "Slack: approve block?", else the alerts channel; meta.wazuh_url: the
// manager address in the "Wazuh: get token" node. Without either it is a dry run: proposed, nobody is asked.
function respondEffects(ctxs, meta) {
  const why = meta.dry_run ? 'dry run (soar2.stage)'
    : !meta.approval_channel ? 'no Slack channel picked in "Slack: post message"'
    : !meta.wazuh_url ? 'no Wazuh manager address in the "Wazuh: get token" node' : '';
  const dry = Boolean(why);
  const eff = { claimer: meta.claimer, complete: [], incidents: [], events: [], actions: [], enqueue: [] };
  const live = [];
  for (const ctx of ctxs) {
    const job = ctx.job || {};
    eff.complete.push(job.job_id);
    const inc = ctx.incident;
    if (!inc) continue;
    const ip = ctx.primary_ip || {};
    const target = (job.payload || {}).target || ip.ip;
    // the newest alert of a real agent: a number, never "all" or a list, which Wazuh would also take. The approval names the host it runs on.
    const from = arr(ctx.alerts).find((a) => /^\d+$/.test(String(a.agent_id || ''))) || {};
    const agentId = String(from.agent_id || '');
    const agent = from.agent || arr((inc.entities || {}).agents)[0] || '';
    let skip = '';
    if (inc.status !== 'OPEN') skip = 'incident is no longer open';
    else if (R.bandOf(inc, ctx.cfg) !== 'BLOCK') skip = 'incident dropped below the BLOCK band';
    else if (!target || ip.ip !== target || !ip.blockable) skip = 'target is not a blockable public IP';
    else if (!agentId) skip = 'no Wazuh agent id to run active response on';
    // a proposal for this target already exists (two decisions raced): nothing new to say
    if (!skip && arr(ctx.actions).some((a) => a.target === target && ['proposed', 'awaiting_approval', 'approved'].includes(a.state))) continue;
    if (skip) {
      eff.events.push({ incident_id: inc.incident_id, actor: 'response', type: 'block_skipped', notify: 'thread', ticket: true, data: { reason: skip, target } });
      eff.enqueue.push({ stage: 'notify', action: 'sync', incident_id: inc.incident_id, dedupe_key: 'notify:' + inc.incident_id, payload: { reasons: ['response'] }, priority: 2 });
      continue;
    }
    const ai = ctx.latest_ai && ctx.latest_ai.status === 'ok' ? ctx.latest_ai.output : null;
    const request = { incident_id: inc.incident_id, ref: R.refOf(inc), target, agent, agent_id: agentId,
      headline: R.headline(inc), risk: R.riskOf(inc), ti: R.tiLine(inc),
      channel: String(meta.approval_channel || ''), wazuh_api_url: String(meta.wazuh_url || '').replace(/\/+$/, ''),
      // the rest of what the containment nodes need comes from soar2.config (tuning, not something you fill in)
      ar_command: String((ctx.cfg || {}).wazuh_ar_command || ''), timeout_ms: cfgNum(ctx.cfg, 'wazuh_timeout_ms'),
      approval_wait_min: cfgNum(ctx.cfg, 'containment_approval_wait_min'),
      denied_retry_sec: cfgNum(ctx.cfg, 'containment_denied_retry_sec'), failed_retry_sec: cfgNum(ctx.cfg, 'containment_failed_retry_sec'),
      ai_opinion: ai ? (String(ai.verdict).replace(/_/g, ' ') + ' (' + ai.confidence + '%): ' + (ai.summary || '')) : 'no AI opinion yet' };
    eff.actions.push({ op: 'insert', incident_id: inc.incident_id, type: 'block_ip', target, agent_id: agentId,
      state: dry ? 'proposed' : 'awaiting_approval', result: { dry_run: dry, request } });
    eff.events.push({ incident_id: inc.incident_id, actor: 'response', type: 'block_proposed', notify: 'thread', ticket: true,
      data: { target, agent, dry_run: dry, why: why || undefined } });
    eff.enqueue.push({ stage: 'notify', action: 'sync', incident_id: inc.incident_id, dedupe_key: 'notify:' + inc.incident_id, payload: { reasons: ['response'] }, priority: 1 });
    eff.incidents.push({ incident_id: inc.incident_id, fields: { block_state: dry ? 'proposed (dry run)' : 'awaiting approval' } });
    if (!dry) live.push(request);
  }
  return { effects: eff, live };
}

// ─── live op items for the visible Jira / Slack / containment nodes ─────────
// *Items() return one item per external call plus one "finish" item per job (dry run: one finish item per
// batch carrying the dry-run effects). The finish branch sits lowest on the canvas, so n8n runs it after every
// call branch. A failed call hands only ITS job back for retry (soar2.fail); that job's finish item carries
// require_running, so soar2.apply skips its bookkeeping and the cursor stays put for the retry.

function httpResult(http) {
  const code = Number((http && http.statusCode) || 0);
  let body = http ? (http.body !== undefined ? http.body : http) : null;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch (e) { /* keep text */ } }
  const error = http && http.error ? String(http.error.message || http.error || 'request failed')
    : (code >= 200 && code < 300 ? '' : 'HTTP ' + code);
  return { ok: !error, code, body, error };
}
function failed(req, what, detail) {
  return { fail: [{ job_id: req.job_id, error: clip(what + ': ' + detail, 600) }] };
}
function batchFailure(cs, meta, e) {
  return { op: 'finish', claimer: meta.claimer, effects: { claimer: meta.claimer,
    fail: cs.map((c) => ({ job_id: (c.job || {}).job_id, error: meta.stage + ': ' + clip((e && e.message) || e, 500) })) } };
}

function errText(e) {
  if (e == null) return '';
  if (typeof e === 'string') return e;
  return String(e.message || e.description || e.error || JSON.stringify(e));
}
// a resource-locator parameter ({__rl, mode, value}) or a plain value -> the value as text
function rlValue(v) { return String(v && typeof v === 'object' ? (v.value == null ? '' : v.value) : (v == null ? '' : v)).trim(); }
// A value you filled in or picked in a node. '' for an empty field and for the deploy's own expressions there: the
// stand-in note ={{ 'pick …' }} (n8n refuses to run a workflow while a required field is empty) and the automatic
// ={{ $json.… }} defaults. What you type or pick yourself is never an expression of that kind.
function userValue(v) {
  const s = rlValue(v);
  return /^=\{\{\s*('pick |\$json\.)/.test(s) ? '' : s;
}
// the Slack channel picked in a Slack node: From list / By ID / By Name give it directly, By URL has the ID inside
function slackChannelOf(rl) {
  const v = userValue(rl);
  if (!v || !(rl && rl.mode === 'url')) return v;
  const m = v.match(/\/([CGD][A-Z0-9]{6,})(?:[/?#]|$)/);
  return m ? m[1] : '';
}
function slackChannelLabel(rl) {
  const v = slackChannelOf(rl);
  if (!v) return '';
  return rl && rl.cachedResultName ? '#' + String(rl.cachedResultName).replace(/^#/, '') : v;
}
// the Wazuh API address from the "Wazuh: get token" node's URL; '' while it still says <your-wazuh-manager>
function wazuhBaseOf(url) {
  const u = userValue(url);
  if (!u || u.startsWith('=') || /<[^>]*>/.test(u)) return '';
  return u.replace(/\/security\/user\/authenticate.*$/i, '').replace(/\/+$/, '');
}

// ─── Jira: n8n's Jira Software node ─────────────────────────────────────────
// The site address is in the node's credential ("Jira SW Cloud API": email, API token, domain) and the project and
// issue type are picked from the lists in the "Jira: create issue" node, so soar2.config holds nothing about Jira.
// What the node cannot list (site URL for links, priority scheme) is learned from the first ticket (learnJira ->
// soar2.state "jira:meta"); the transition that closes an issue is looked up on the issue itself (closingOf).
// meta.jira_node = that node's parameters ($('Jira: create issue').params), read by the "Plan Jira sync" node.
// Until a project is picked there, the plan is written to the incident timeline (dry run); nothing is held back.
function jiraItems(ctxs, meta) {
  const node = meta.jira_node || {};
  const picked = Boolean(userValue(node.project) && userValue(node.issueType));
  if (meta.dry_run || !picked) {
    return [{ op: 'finish', claimer: meta.claimer, effects: caseEffects(ctxs, Object.assign({}, meta, { dry_run: true,
      why: meta.dry_run ? 'dry run (soar2.stage)' : 'Jira is not set up yet: pick the Project and Issue Type in "Jira: create issue"' })).effects }];
  }
  const items = [];
  for (const ctx of ctxs) {
    const job = ctx.job || {};
    const inc = ctx.incident;
    const eff = { claimer: meta.claimer, complete: [job.job_id], require_running: [job.job_id], incidents: [], events: [], counters: [], enqueue: [] };
    if (inc) {
      const p = casePlan(ctx, false);
      const common = { job_id: job.job_id, incident_id: inc.incident_id, ref: R.refOf(inc) };
      for (const o of p.ops) {
        if (o.op === 'create') {
          items.push(Object.assign({ op: 'create', summary: o.fields.summary, description: o.fields.description, labels: o.fields.labels,
            learn: !ctx.jira_meta, follow_up: Boolean(!ctx.jira_meta || o.priority), requeue_delay_sec: cfgNum(ctx.cfg, 'requeue_delay_sec') }, common));
          eff.counters.push({ key: 'budget:ticket:' + ctx.hour_key, ttl_sec: 3900 });
        } else if (o.op === 'update') {
          items.push(Object.assign({ op: 'update', key: o.key, summary: o.fields.summary, description: o.fields.description, labels: o.fields.labels }, common));
        } else if (o.op === 'priority') items.push(Object.assign({ op: 'priority', key: o.key, priority_id: String(o.priority.id), priority_name: o.priority.name }, common));
        else if (o.op === 'comment') items.push(Object.assign({ op: 'comment', key: o.key, comment: o.body }, common));
        else if (o.op === 'transition') items.push(Object.assign({ op: 'close', key: o.key, to: o.to, avoid: (ctx.cfg || {}).jira_done_avoid_re || '' }, common));
      }
      const flags = syncedFlags(p, inc);
      if (p.deferred) flags.ticket_deferred = true;                           // housekeeping tries again once there is room
      else if ((inc.flags || {}).ticket_deferred) flags.ticket_deferred = false;
      eff.incidents.push({ incident_id: inc.incident_id, fields: { case_cursor: p.cursor }, flags });
      if (p.deferred) eff.events.push({ incident_id: inc.incident_id, actor: 'case', type: 'ticket_deferred', data: { reason: p.deferred } });
    }
    items.push({ op: 'finish', claimer: meta.claimer, job_id: job.job_id, effects: eff });
  }
  return items;
}

// "Jira: get issue" (expand=editmeta) on the first ticket -> what the Jira node cannot list: the site URL (for links in
// Slack) and the priorities this project accepts, highest first, with their ids. Saved by soar2.jira_meta_save.
// A project without an editable priority field gets none (the ticket keeps the project default).
function learnJira(issue) {
  const i = issue || {};
  if (i.error) return { ok: false, error: 'Jira lookup failed: ' + clip(errText(i.error), 300) };
  const m = String(i.self || '').match(/^(https?:\/\/.+?)\/rest\/api\//);
  if (!m) return { ok: false, error: 'the Jira answer had no site address' };
  const f = i.fields || {};
  const allowed = arr((((i.editmeta || {}).fields || {}).priority || {}).allowedValues);
  return { ok: true, meta: { base_url: m[1], project_key: String((f.project || {}).key || ''), project_name: String((f.project || {}).name || ''),
    issue_type: String((f.issuetype || {}).name || ''),
    priorities: allowed.filter((p) => p && p.id != null).map((p) => ({ id: String(p.id), name: String(p.name || p.id) })),
    learned_from: String(i.key || ''), discovered_at: new Date().toISOString() } };
}

// How can this ticket be closed? Every Jira ticket has its own list of transitions, each with its own ID, so there is no
// transition ID to configure. issue = "Jira: look up status" (fields=status, expand=transitions).
// o.to = jira_done_transition_name (the name of a transition or of the status it leads to), o.avoid = jira_done_avoid_re
// -> { state: 'done' (closed already, e.g. by hand) | 'transition' (id, name, to, form) | 'none', status, available, named }
function closingOf(issue, o) {
  const i = issue || {};
  const lc = (v) => String(v == null ? '' : v).trim().toLowerCase();
  const isDone = (st) => lc(((st || {}).statusCategory || {}).key) === 'done';
  const status = (i.fields || {}).status || {};
  const list = arr(i.transitions).filter((t) => t && t.id != null);
  const out = { status: String(status.name || ''), available: list.map((t) => String(t.name || t.id)), named: true };
  if (isDone(status)) return Object.assign(out, { state: 'done' });
  const w = lc((o || {}).to);
  const done = list.filter((t) => isDone(t.to));
  const avoid = (o || {}).avoid ? new RegExp(o.avoid, 'i') : null;
  const byName = w && (list.find((t) => lc(t.name) === w) || list.find((t) => lc((t.to || {}).name) === w));
  const t = byName || (avoid && done.find((x) => !avoid.test(String(x.name)) && !avoid.test(String((x.to || {}).name)))) || done[0];
  if (!t) return Object.assign(out, { state: 'none' });
  return Object.assign(out, { state: 'transition', id: String(t.id), name: String(t.name || ''), to: String((t.to || {}).name || ''),
    form: t.hasScreen === true, named: !w || Boolean(byName) });      // form: a screen opens, its required fields could refuse the close
}
// the close request with the transition this ticket itself offers; one that is closed already needs nothing (already_closed)
function pickTransition(req, issue) {
  const i = issue || {};
  const fail = (message) => Object.assign({}, req, { transition_id: null, error: { message } });
  if (i.error) return fail('status lookup failed: ' + clip(errText(i.error), 300));
  const c = closingOf(i, { to: req.to, avoid: req.avoid });
  if (c.state === 'done') return Object.assign({}, req, { transition_id: null, already_closed: c.status });
  if (c.state === 'none') {
    return fail('no transition into a "done" status on ' + req.key + (req.to ? ' named "' + req.to + '"' : '')
      + ' (it is "' + c.status + '"; available: ' + (c.available.join(', ') || 'none') + ')');
  }
  return Object.assign({}, req, { transition_id: c.id, transition_name: c.name });
}

// one Jira node result -> effects (a failure hands the job back for retry). With "continue on error" the node answers
// {error}; otherwise create -> {id, key, self}, update/priority/close -> {success: true}, comment -> the comment.
const GONE = /could not be found|issue does not exist/i;
function jiraResult(req, res) {
  const r = res || {};
  // the ticket was deleted (or the account may no longer see it): remembered, not tried five times. Re-sync notices when it is back.
  if (r.error && req.op !== 'create' && GONE.test(errText(r.error))) {
    return { incidents: [{ incident_id: req.incident_id, fields: {}, flags: { ticket_gone: new Date().toISOString() } }],
      events: [{ incident_id: req.incident_id, actor: 'case', type: 'ticket_gone', notify: 'none', ticket: false, data: { key: String(req.key || '') } }] };
  }
  if (r.error) return failed(req, 'Jira ' + req.op + ' ' + (req.key || req.ref || ''), clip(errText(r.error), 400));
  if (req.op !== 'create') return {};
  const key = r.key;
  if (!key) return failed(req, 'Jira create ' + req.ref, 'the Jira node returned no issue key');
  const out = { incidents: [{ incident_id: req.incident_id, fields: { jira_key: String(key) }, flags: { case_synced_priority: '' } }],
    events: [{ incident_id: req.incident_id, actor: 'case', type: 'ticketed', notify: 'thread', ticket: false, data: { key: String(key) } }],
    enqueue: [{ stage: 'notify', action: 'sync', incident_id: req.incident_id, dedupe_key: 'notify:' + req.incident_id,
      payload: { reasons: ['ticketed'] }, priority: 3 }] };
  // the new ticket has the project's default priority: sync it again shortly to set the band's priority
  // (known now, or learned from this very ticket by the "Jira: get issue" branch)
  if (req.follow_up) {
    out.enqueue.push({ stage: 'case', action: 'sync', incident_id: req.incident_id, dedupe_key: 'case:' + req.incident_id,
      payload: { reasons: ['priority'] }, priority: 3, delay_sec: num(req.requeue_delay_sec, 0) });
  }
  return out;
}

// several calls to one deleted ticket in a row: one line on the timeline is enough
function oneGone(effects) {
  const seen = new Set();
  if (effects.events) effects.events = effects.events.filter((e) => e.type !== 'ticket_gone' || (!seen.has(e.incident_id) && Boolean(seen.add(e.incident_id))));
  return effects;
}

// ─── Slack ───────────────────────────────────────────────────────────────────
// meta.slack_channel: the alerts channel picked in the "Slack: post message" node (read by "Plan Slack messages").
// Until one is picked, the plan is written to the incident timeline (dry run); nothing is held back.
function slackItems(ctxs, meta) {
  if (meta.dry_run || !meta.slack_channel) {
    return [{ op: 'finish', claimer: meta.claimer, effects: notifyEffects(ctxs, Object.assign({}, meta, { dry_run: true,
      why: meta.dry_run ? 'dry run (soar2.stage)' : 'Slack is not set up yet: pick the alerts channel in "Slack: post message"' })).effects }];
  }
  const items = [];
  for (const ctx of ctxs) {
    const job = ctx.job || {};
    const inc = ctx.incident;
    const iid = inc ? inc.incident_id : null;
    const eff = { claimer: meta.claimer, complete: [job.job_id], require_running: [job.job_id], incidents: [], events: [], enqueue: [] };
    const p = notifyPlan(ctx, false);
    for (const o of p.ops) {
      const common = { job_id: job.job_id, incident_id: iid, text: o.text };
      // a new message goes where "Slack: post message" points; replies and updates to the incident's own thread
      if (o.op === 'post_parent' || o.op === 'post') { items.push(Object.assign({ op: 'post', parent: o.op === 'post_parent' }, common)); continue; }
      const ch = inc && inc.slack_channel;
      if (!ch) {
        if (inc) eff.events.push({ incident_id: iid, actor: 'notify', type: 'notify_skipped', data: { reason: 'the incident has no Slack thread yet', text: clip(o.text, 200) } });
        continue;
      }
      if (o.op === 'reply') items.push(Object.assign({ op: 'reply', channel: ch, thread_ts: String(o.thread), broadcast: Boolean(o.broadcast) }, common));
      else if (o.op === 'update_parent') items.push(Object.assign({ op: 'update', channel: ch, ts: String(o.ts) }, common));
    }
    if (inc) {
      eff.incidents.push({ incident_id: iid, fields: { notify_cursor: p.cursor } });
      if (p.more) eff.enqueue.push({ stage: 'notify', action: 'sync', incident_id: iid, dedupe_key: 'notify:' + iid,
        payload: { reasons: ['continue thread'] }, priority: 1, delay_sec: cfgNum(ctx.cfg, 'thread_continue_delay_sec') });
    }
    items.push({ op: 'finish', claimer: meta.claimer, job_id: job.job_id, effects: eff });
  }
  return items;
}

// Slack node output -> effects; a new parent message stores its channel + ts for later thread replies
function slackResult(req, res) {
  if (!res || res.error || res.ok === false) return failed(req, 'Slack ' + req.op, clip(JSON.stringify((res && res.error) || res), 300));
  if (!(req.op === 'post' && req.parent)) return {};
  const ts = String(res.ts || res.message_timestamp || (res.message && res.message.ts) || '');
  if (!ts) return failed(req, 'Slack post', 'response had no message timestamp');
  return { incidents: [{ incident_id: req.incident_id, fields: { slack_ts: ts, slack_channel: String(res.channel || req.channel) } }] };
}

// a SOC report (015): what became of the post, its details and its file. q = what was to be sent; the answers are null when a step was not needed.
// Only a report that is not in the channel is tried again; details or a file that Slack refused are noted.
function reportDelivery(q, post, details, file) {
  const said = (x) => clip((x && x.error && (x.error.message || x.error.description || (typeof x.error === 'string' ? x.error : JSON.stringify(x.error)))) || '', 300);
  if (!q.post) return { state: 'dry_run', channel: q.channel || '', error: q.why };
  const ts = post && !post.error ? String(post.message_timestamp || post.ts || (post.message && post.message.ts) || '') : '';
  if (!ts) return { state: 'failed', channel: q.channel, error: said(post) || 'Slack gave no answer' };
  return { state: 'sent', channel: String(post.channel || q.channel), ts, details: details && !details.error ? 'sent' : 'failed', file: !q.attach ? 'none' : file && !file.error && (file.id || file.ok) ? 'sent' : 'failed', error: said(details) || said(file) };
}

// ─── containment: proposal, Slack approval, Wazuh active response ───────────
function approvalText(q) {                                             // Slack refuses a section over 3,000 characters, and then nobody could approve: every part has its limit
  const t = R.slackText;
  return ':no_entry: *BLOCK APPROVAL NEEDED* ' + q.ref + ' - ' + t(q.headline, 600) + '\n'
    + '*IP:* `' + t(q.target, 60) + '` on agent *' + t(q.agent || q.agent_id, 120) + '*  |  *Risk:* ' + q.risk + '/100\n'
    + '*' + t(q.ti, 700) + '*\n'
    + '*AI opinion:* ' + t(q.ai_opinion, 600) + '\n'
    + '*Scope:* Wazuh active response `' + t(q.ar_command, 60) + '` on that agent ONLY (its local firewall), not an edge block.\n'
    + 'Approve to execute. No answer within ' + q.approval_wait_min + ' minutes means NO block. The first click decides.';
}
// A Slack send-and-wait pauses the whole n8n run and resumes with ONE answer, so a run asks for at most one
// approval; any further block request in the same claim is handed back to the queue for the next run.
function containmentItems(ctxs, meta) {
  const eff = { claimer: meta.claimer, complete: [], incidents: [], events: [], actions: [], enqueue: [] };
  const requests = [];
  for (const ctx of ctxs) {
    const r = respondEffects([ctx], meta);
    const job = ctx.job || {};
    if (r.live.length && requests.length) {
      eff.complete.push(job.job_id);
      eff.enqueue.push({ stage: 'respond', action: job.action || 'block_ip', incident_id: job.incident_id,
        dedupe_key: job.dedupe_key || ('respond:' + job.incident_id), payload: job.payload || {}, priority: num(job.priority, 0),
        delay_sec: cfgNum(ctx.cfg, 'requeue_delay_sec') });
      continue;
    }
    for (const k of Object.keys(eff)) if (Array.isArray(eff[k])) eff[k] = eff[k].concat(arr(r.effects[k]));
    for (const q of r.live) requests.push(Object.assign({}, q, { approval_text: approvalText(q) }));
  }
  return { effects: eff, request: requests[0] || null };
}
function actionIdFor(applyResult, target) {
  const hit = arr((applyResult || {}).action_results).find((a) => a.target === target && a.action_id);
  return hit ? hit.action_id : null;
}
// approval = Slack send-and-wait output ({data:{approved}}; a timeout passes the input through; an n8n error item has .error)
function approvalOf(out) {
  const o = out || {};
  if (o.error) return { approved: false, error: clip(typeof o.error === 'string' ? o.error : (o.error.message || JSON.stringify(o.error)), 300) };
  return { approved: Boolean(o.data && o.data.approved === true), timed_out: !(o.data && typeof o.data.approved === 'boolean') };
}
function containmentOutcome(q, actionId, approval, arHttp) {
  const followUp = [
    { stage: 'notify', action: 'sync', incident_id: q.incident_id, dedupe_key: 'notify:' + q.incident_id, payload: { reasons: ['containment'] }, priority: 0 },
    { stage: 'case', action: 'sync', incident_id: q.incident_id, dedupe_key: 'case:' + q.incident_id, payload: { reasons: ['containment'] }, priority: 1 }];
  const out = (state, blockState, notify, detail, extra) => ({
    actions: [Object.assign({ op: 'update', action_id: actionId, state, decided_by: 'slack' }, extra || {})],
    incidents: [{ incident_id: q.incident_id, fields: { block_state: blockState },
      flags: state === 'failed' ? { needs_manual_containment: true } : {} }],
    events: [{ incident_id: q.incident_id, actor: 'response', type: 'block_result', notify, ticket: true,
      data: { state: state === 'failed' ? 'FAILED' : state, target: q.target, detail } }],
    enqueue: followUp });
  if (approval.error) {
    return out('failed', 'approval request failed', 'page', 'could not ask for approval in Slack (' + approval.error + '); contain manually if needed',
      { result: { approval_error: approval.error } });
  }
  if (!approval.approved) {
    return out('denied', approval.timed_out ? 'not approved (timed out)' : 'denied', 'thread',
      approval.timed_out ? 'no approval within ' + q.approval_wait_min + ' minutes; may be asked again after '
        + Math.round(q.denied_retry_sec / 60) + ' min if it recurs' : 'an analyst declined the block',
      { attempts_inc: 1, retry_after_sec: q.denied_retry_sec });
  }
  const r = httpResult(arHttp);
  const ok = r.ok && r.body && Number(r.body.error) === 0;
  return out(ok ? 'succeeded' : 'failed', ok ? 'blocked' : 'block failed', ok ? 'thread' : 'page',
    ok ? q.ar_command + ' applied on ' + (q.agent || q.agent_id) : 'Wazuh active response failed (' + (r.error || clip(JSON.stringify(r.body), 200)) + '); contain manually',
    Object.assign({ result: { http: r.code, response: clip(JSON.stringify(r.body), 500) } }, ok ? {} : { attempts_inc: 1, retry_after_sec: q.failed_retry_sec }));
}

/* @export */ module.exports = { casePlan, caseEffects, notifyPlan, notifyEffects, respondEffects,
  httpResult, batchFailure, userValue, slackChannelOf, slackChannelLabel, wazuhBaseOf, jiraItems, learnJira, closingOf, pickTransition, jiraResult, oneGone,
  slackItems, slackResult, reportDelivery,
  approvalText, containmentItems, actionIdFor, approvalOf, containmentOutcome };
