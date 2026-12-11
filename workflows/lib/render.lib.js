// render.lib.js: every human-facing text, once (v1 kept ~600 lines of this in each of three Prep nodes).
// Pure (no I/O). Jira descriptions/comments, Slack parent messages and thread replies, ops notices, channel routing.
// headline(), tiLine(), aiLines(), detailTable() and eventText() give plain text; it goes out through the functions below.

// ─── text from outside ──────────────────────────────────────────────────────
// An attacker chooses user names, paths and what stands in a log, and the AI repeats them. Slack and Jira read marks in a text: <!channel> calls everybody, <address|text>
// and [text|address] hide where a link goes, {adf} and !picture! put anything into a ticket. So all such text is shown letter for letter:
//   oneLine()    plain text in one line, without control characters and those that turn the reading direction; a web address can be read (hxxp://), not clicked
//   slackText()  the same for Slack        jiraText()  the same for the text of a ticket        jiraLog()  a log in a box of its own in the ticket, as it was written
const ODD = /[\u0000-\u001f\u007f-\u009f\u061c\u200b\u200e\u200f\u2028-\u202e\u2060-\u206f\ufeff]/g;
const ZW = '\u200b';                                                 // takes no room and cannot be seen: keeps two characters apart
function cut(s, n) { return n && s.length > n ? s.slice(0, n - 1).replace(/[\ud800-\udbff]$/, '') + '…' : s; }
const unlink = (s) => s.replace(/http(?=s?:\/\/)/gi, 'hxxp').replace(/ftp(?=s?:\/\/)/gi, 'fxp').replace(/(?<!hxxps?|fxps?):(?=\/\/)|(?<=mailto):/gi, '[:]');
function oneLine(v, n, links) {                                      // links: our own text, its addresses stay as they are
  const s = String(v == null ? '' : v).replace(/\s+/g, ' ').replace(ODD, '\ufffd').trim();
  return cut(links ? s : unlink(s), n);
}
function slackText(v, n, links) {
  const s = oneLine(v, 0, links).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\*/g, '∗').replace(/`/g, "'").replace(/@(?=(?:here|channel|everyone)\b)/gi, '@' + ZW);
  const max = n || 1500;
  return s.length > max ? s.slice(0, max - 1).replace(/[\ud800-\udbff]$|&[a-z]*$/, '') + '…' : s;
}
const slackLink = (url, text) => '<' + url.replace(/&/g, '&amp;').replace(/[<>|\s]/g, encodeURIComponent) + '|' + text + '>';
// In a ticket a \ shows the mark behind it, but not when the text itself has a \ in front of that one; then ZW goes between. Only what could begin a mark is changed, so
// web-01 and sshd_config stay as they are. (The rules are Atlassian's own; ../../tests/jira-reader.js has them, and run-libs.js tries thousands of mixtures.)
const JIRA_MARKS = new RegExp([
  '[{[!]',                                                           // {macro}, [link|address] and [~person], !picture!
  '^[-*_+^~#|]', '(?<![A-Za-z0-9])[-*_+^~](?! )', '(?<=-)-',           // lists, lines and tables, *bold* and the like, dashes
  '\\?(?=\\?)',                                                      // ??quotation??
  '\\((?=(?:[-yni/x!+?]|on|off|\\*[rgby]?|flag(?:off)?)\\))', '(?<=[:;]-?)[()]',     // (x) and :) become little pictures
].join('|'), 'g');
function jiraText(v, n) {
  return oneLine(v, n)
    .replace(/\\(?=[\\\-#*_+?^~|%{}[\]()!@]|$)/g, '\\' + ZW)
    // a list looks for {noformat} and other macros without minding the \ in front of them
    .replace(JIRA_MARKS, (m, at, all) => '\\' + m + (m === '{' && /[a-z]/i.test(all.charAt(at + 1)) ? ZW : ''))
    .replace(/:(?=[PpD](?![A-Za-z0-9]))/g, ':' + ZW)
    .replace(/^(?=h[1-6]\.|bq\.)/, ZW);
}
function jiraLog(v, n) {
  const s = cut(String(v == null ? '' : v).replace(/\r\n?/g, '\n').replace(ODD, (c) => (c === '\n' || c === '\t' ? c : '\ufffd')).trim(), n).replace(/\{(?=noformat)/gi, '{' + ZW);
  return s ? '{noformat}\n' + s + '\n{noformat}' : '';
}

// ─── the texts ──────────────────────────────────────────────────────────────

const CRIT_FIM = /\/etc\/(passwd|shadow|sudoers|gshadow)|\.ssh\/authorized_keys|\/etc\/sudoers\.d\/|\/var\/www\/|\/var\/spool\/cron|\/etc\/crontab/i;

function arr(v) { return Array.isArray(v) ? v.filter((x) => x !== null && x !== undefined && x !== '') : []; }
function list(v, n) {
  const a = arr(v);
  const k = n || 5;
  return a.length ? a.slice(0, k).join(', ') + (a.length > k ? ' (+' + (a.length - k) + ' more)' : '') : '-';
}
function refOf(inc) { return 'INC-' + (inc && inc.ref != null ? inc.ref : '?'); }
function riskOf(inc) { return inc.risk_final != null ? inc.risk_final : inc.risk_det != null ? inc.risk_det : null; }
// the decided band; before a decision, derived from the risk with the configured cut-offs (risk_model.bands)
function bandOf(inc, cfg) {
  if (inc.band) return inc.band;
  const r = riskOf(inc);
  const model = cfg && cfg.risk_model ? (typeof cfg.risk_model === 'string' ? JSON.parse(cfg.risk_model) : cfg.risk_model) : null;
  if (r == null || !model) return 'PENDING';
  return r >= model.bands.block ? 'BLOCK' : r >= model.bands.review ? 'REVIEW' : 'INFO';
}
function fmtTime(t) { const d = new Date(t); return isNaN(d) ? '-' : d.toISOString().replace('T', ' ').slice(0, 16) + 'Z'; }
function count(inc) { return (Number(inc.alert_count) || 0) + (Number(inc.dup_count) || 0); }

function headline(inc) {
  const e = inc.entities || {};
  const d = inc.details || {};
  const f = inc.flags || {};
  const host = arr(e.agents)[0] || 'unknown host';
  const moreHosts = arr(e.agents).length > 1 ? ' (+' + (arr(e.agents).length - 1) + ' hosts)' : '';
  const ip = arr(e.ips)[0] || 'local';
  const n = count(inc);
  const desc = f.last_rule_desc || '';
  switch (inc.category) {
    case 'cve': {
      const ids = Object.keys(d.cves || {});
      return '[VULN] ' + (ids.length || arr(e.cves).length) + ' CVE(s) to patch on ' + host;
    }
    case 'fim': {
      const files = Object.keys(d.files || {});
      const crit = files.filter((p) => CRIT_FIM.test(p));
      return '[FIM] ' + files.length + ' file change(s) on ' + host + moreHosts + (crit.length ? ' - critical: ' + crit.slice(0, 2).join(', ') : '');
    }
    case 'authentication':
      return '[AUTH] ' + n + ' auth event(s) from ' + ip + ' targeting ' + (arr(e.users).length || 0) + ' user(s) on ' + host
        + moreHosts + (f.auth_success_seen && f.auth_failure_seen ? ' - LOGIN SUCCEEDED after failures' : '');
    case 'web_attack': return '[WEB] ' + n + ' attack event(s) from ' + ip + ' on ' + host + moreHosts;
    case 'internal_recon': return '[RECON] internal source ' + ip + ' probing ' + host;
    case 'critical': return '[CRITICAL] ' + n + ' high-severity event(s) on ' + host + moreHosts + (desc ? ': ' + desc : '');
    case 'flood': return '[FLOOD] volumetric activity from ' + ip + ' on ' + host;
    case 'privilege': return '[PRIV] privilege use by ' + (arr(e.users)[0] || 'unknown user') + ' on ' + host;
    case 'system_change': return '[SYSTEM] ' + (desc || 'host change') + ' on ' + host;
    case 'aws': return '[AWS] ' + (desc || 'cloud finding') + (arr(e.ips).length ? ' from ' + list(e.ips, 3) : '');
    default: return '[' + String(inc.category || 'event').toUpperCase() + '] ' + (desc || 'activity') + ' on ' + host + moreHosts;
  }
}

function tiContext(inc) {
  const c = ((inc.flags || {}).ti_context) || {};
  const parts = [];
  if (c.geo && (c.geo.country || c.geo.org)) parts.push('source ' + [c.geo.country, c.geo.asn, c.geo.org].filter(Boolean).join(' '));
  if (arr(c.kev).length) parts.push('KNOWN EXPLOITED (CISA KEV): ' + arr(c.kev).join(', '));
  const ep = Object.entries(c.epss || {}).sort((a, b) => b[1] - a[1]).slice(0, 3);
  if (ep.length) parts.push('EPSS ' + ep.map(([cve, p]) => cve + ' ' + Math.round(p * 100) + '%').join(', '));
  return parts.length ? ' | ' + parts.join(' | ') : '';
}
function tiLine(inc) {
  const f = inc.flags || {};
  const st = f.ti_status || '';
  if (st === 'not_configured') return 'Threat intel: no reputation providers configured yet' + tiContext(inc);
  if (st === 'pending' || !st) return 'Threat intel: not checked yet' + tiContext(inc);
  if (st === 'error') return 'Threat intel: LOOKUP FAILED, reputation unknown (score has no TI component)' + tiContext(inc);
  const hits = arr(f.ti_hits);
  return 'Threat intel: ' + String(inc.ti_verdict || 'unknown').toUpperCase() + ' (' + (inc.ti_score || 0) + '/100)'
    + (hits.length ? ' - ' + hits.slice(0, 5).map((h) => h.type + ' ' + oneLine(h.ioc, 60) + ' [' + h.provider + ']').join('; ') + (hits.length > 5 ? ' (+' + (hits.length - 5) + ' more)' : '') : '')
    + tiContext(inc);
}

function aiLines(ai) {
  if (!ai || ai.status !== 'ok' || !ai.output) return [];
  const o = ai.output;
  const L = ['AI triage (' + (ai.model || 'local model') + '): ' + String(o.verdict || '').replace(/_/g, ' ').toUpperCase()
    + ' - confidence ' + o.confidence + '%, risk ' + o.risk + '/100'
    + (o.attack_succeeded && o.attack_succeeded !== 'unknown' ? ', attack succeeded: ' + o.attack_succeeded : '')];
  if (o.summary) L.push('Summary: ' + o.summary);
  for (const e of arr(o.key_evidence).slice(0, 5)) L.push('  - ' + e);
  for (const a of arr(o.recommended_actions).slice(0, 3)) {
    L.push('  > ' + String(a.action || '').replace(/_/g, ' ') + (a.target ? ' ' + a.target : '') + (a.why ? ': ' + a.why : ''));
  }
  if (o.hunt_query) L.push('Hunt: ' + o.hunt_query);
  if (o.injection_detected) L.push('WARNING: the alert content looked like a prompt-injection attempt; AI output was not used for routing.');
  return L;
}

function detailTable(inc) {
  const d = inc.details || {};
  const L = [];
  const cves = Object.entries(d.cves || {});
  if (cves.length) {
    L.push('', 'CVEs (' + cves.length + '):');
    cves.sort((a, b) => (Number(b[1].cvss) || 0) - (Number(a[1].cvss) || 0)).slice(0, 30).forEach(([id, v]) =>
      L.push('- ' + id + ' | ' + (v.package || '-') + ' | ' + (v.severity || '-') + ' | CVSS ' + (v.cvss == null ? '-' : v.cvss) + ' | ' + String(v.title || '').slice(0, 90)));
  }
  const files = Object.entries(d.files || {});
  if (files.length) {
    L.push('', 'Files changed (' + files.length + '):');
    files.sort((a, b) => (CRIT_FIM.test(b[0]) - CRIT_FIM.test(a[0])) || ((b[1].count || 0) - (a[1].count || 0))).slice(0, 30)
      .forEach(([p, v]) => L.push('- ' + p + (CRIT_FIM.test(p) ? ' [CRITICAL]' : '') + ' | x' + (v.count || 1) + ' | last ' + fmtTime(v.last)));
  }
  const users = Object.entries(d.users || {});
  if (users.length && inc.category === 'authentication') {
    L.push('', 'Users targeted (' + users.length + '):');
    users.sort((a, b) => (b[1].count || 0) - (a[1].count || 0)).slice(0, 20).forEach(([u, v]) => L.push('- ' + u + ' | x' + (v.count || 1)));
  }
  const rules = Object.entries(d.rules || {});
  if (rules.length) {
    L.push('', 'Rules (' + rules.length + '):');
    rules.sort((a, b) => (b[1].count || 0) - (a[1].count || 0)).slice(0, 20).forEach(([r, v]) =>
      L.push('- ' + r + ' (lvl ' + (v.level == null ? '-' : v.level) + ') ' + String(v.desc || '').slice(0, 80) + ' | x' + (v.count || 1)));
  }
  if (d._overflow) L.push('(' + d._overflow + ' further detail entries counted but not listed)');
  return L;
}

function nextSteps(inc) {
  const ip = arr((inc.entities || {}).ips)[0] || 'the source';
  const host = arr((inc.entities || {}).agents)[0] || 'the host';
  switch (inc.category) {
    case 'authentication': return ['Look for a successful login after the failures from ' + ip + ' (e.g. rule 5715 after 5710/5712)',
      'Success found: assume compromise - reset the credential, end sessions, escalate',
      'Check ' + ip + ' is not your VPN/office/partner egress before blocking'];
    case 'fim': return ['Match each change to a change ticket, maintenance window or package update',
      'Verify package ownership: dpkg -V <pkg> or rpm -Vf <path>',
      'Unexplained change to shadow/sudoers/authorized_keys/cron: isolate ' + host + ' and escalate'];
    case 'web_attack': return ['Pull the full requests from the access log on ' + host,
      '200/302 responses to attack payloads mean possible success - check app and database logs',
      'Hunt the same source across the other web hosts'];
    case 'internal_recon': return ['Identify the owner of ' + ip + ' (CMDB/DHCP/AD); it may be a compromised internal host',
      'Rule out authorized scanners (Nessus/Qualys/pentest calendar)', 'Unexplained: isolate and capture volatile state'];
    case 'cve': return ['Patch per vendor advisory (packages and CVSS above)', 'Prioritize CVSS >= 9, known-exploited and internet-facing',
      'Confirm on the next vulnerability scan'];
    case 'critical': case 'flood': return ['Triage now: assume active until disproven',
      'Host compromise: isolate the agent. Network flood: engage edge/WAF (a per-agent block does not stop a distributed flood)',
      'Preserve evidence (memory, logs) before remediation'];
    case 'privilege': return ['Confirm the sudo/su/pkexec was authorized (admin, change window, time)',
      'Review the command and target user', 'First-time sudo by a service or unfamiliar account is a red flag'];
    case 'system_change': return ['New listening port: find the owning process (ss -ltnp / lsof -i)',
      'Match the change to an expected deploy or restart', 'AppArmor/SELinux denials: check what was blocked'];
    default: return ['Review the raw log; if this recurs, map the Wazuh rule group to a category'];
  }
}

// the feedback form's path is whatever you set in the "Feedback form" node (the deploy mirrors it into soar2.config). The form only takes a verdict with the code of
// the incident (soar2.feedback_code, in the job context of Slack and Jira), so only who sees the message or the ticket can judge the incident.
function feedbackUrl(cfg, inc, code) {
  const base = String((cfg || {}).n8n_base_url || '').trim().replace(/\/+$/, '');
  const p = String((cfg || {}).feedback_form_path || '').trim().replace(/^\/+/, '');
  return base && p && code ? base + '/form/' + p + '?Incident=' + encodeURIComponent(refOf(inc)) + '&code=' + encodeURIComponent(code) : '';
}
// the site address comes from the Jira node's own answers (learnJira -> soar2.state "jira:meta"), not from config
function jiraUrl(jiraMeta, key) {
  const base = String((jiraMeta || {}).base_url || '').replace(/\/+$/, '');
  return base && key && !String(key).startsWith('DRY-') ? base + '/browse/' + key : '';
}

// Jira refuses a title with a line break or over 255 characters, a label with a space, and a description over 32,767
function jiraSummary(inc) { return oneLine(refOf(inc) + ' ' + headline(inc), 250); }
// map the incident onto the Jira site's own priority scheme ({id, name}, learned from a ticket, highest first): BLOCK or
// critical -> the top, REVIEW -> the next, anything else -> two thirds of the way down. Nothing learned -> project default.
function jiraPriority(inc, priorities) {
  const p = (Array.isArray(priorities) ? priorities : []).filter(Boolean);
  if (!p.length) return null;
  const b = bandOf(inc);
  const i = (b === 'BLOCK' || inc.severity === 'critical') ? 0 : b === 'REVIEW' ? 1 : Math.floor(((p.length - 1) * 2) / 3);
  return p[Math.min(i, p.length - 1)];
}
function jiraLabels(inc) {
  return ['soar', 'soar-v2', 'band-' + bandOf(inc).toLowerCase(), 'cat-' + (inc.category || 'other'), 'soar-iid-' + inc.incident_id]
    .map((x) => x.replace(/\s+/g, '-'));
}

const JIRA_MAX = 32000;
const jiraLine = (l) => { const m = /^(\s*- )?([\s\S]*)$/.exec(l); return (m[1] || '') + jiraText(m[2], 2000); };      // "- " at the start is our own list
const paragraphs = (lines) => lines.join('\n').replace(/\n{3,}/g, '\n\n');
function jiraDescription(ctx) {
  const inc = ctx.incident;
  const e = inc.entities || {};
  const b = (inc.flags || {}).risk_breakdown || {};
  const L = [
    refOf(inc) + ' - ' + headline(inc),
    'Decision: ' + bandOf(inc) + ' band, risk ' + (riskOf(inc) == null ? 'pending' : riskOf(inc) + '/100')
      + (b.floor_reason ? ' (floor: ' + b.floor_reason + ')' : ''),
    'Category: ' + inc.category + ' | Severity: ' + inc.severity + ' | Max rule level: ' + inc.max_level,
    'Alerts: ' + inc.alert_count + (inc.dup_count ? ' (+' + inc.dup_count + ' duplicates)' : '')
      + ' | First seen: ' + fmtTime(inc.first_seen) + ' | Last seen: ' + fmtTime(inc.last_seen),
    'Hosts: ' + list(e.agents, 10) + ' | Source IPs: ' + list(e.ips, 10) + ' | Users: ' + list(e.users, 10),
    (arr(inc.mitre).length ? 'MITRE ATT&CK: ' + list(inc.mitre, 8) : ''),
    'Correlation key: ' + inc.correlation_key,
    '',
    'Score: ioc ' + (b.ioc || 0) + ' + rule ' + (b.rule_level || 0) + ' + asset ' + (b.asset || 0) + ' + frequency ' + (b.frequency || 0)
      + ' + duration ' + (b.duration || 0) + (b.critical_path ? ' + critical path ' + b.critical_path : '')
      + (b.fp_dampen ? ' - analyst FP dampening ' + b.fp_dampen : ''),
    tiLine(inc),
    ...aiLines(ctx.latest_ai),
    ...detailTable(inc),
  ].map(jiraLine);
  const link = feedbackUrl(ctx.cfg, inc, ctx.feedback_code);
  const sample = arr(ctx.alerts)[0] || {};
  const log = jiraLog((sample.facts || {}).full_log, 900);
  const end = paragraphs(['', 'Recommended next steps:', ...nextSteps(inc).map((s, i) => (i + 1) + '. ' + s)].map(jiraLine).concat('', link ? 'Feedback: ' + link : jiraLine('Feedback: form path not known yet (run the deploy)')))
    + (log ? '\n\n' + jiraLine('Latest log (' + sample.rule_id + '):') + '\n' + log : '');
  // too long: lines fall out at the end of the lists; the steps, the link and the log always stay
  let room = JIRA_MAX - end.length;
  const top = [];
  for (const l of L) {
    room -= l.length + 1;
    if (room < 0) { top.push('… (shortened: Jira takes 32,767 characters)'); break; }
    top.push(l);
  }
  return paragraphs(top) + '\n' + end;
}

const EVENT_TEXT = {
  created: (ev) => 'New incident: ' + (ev.data.desc || 'first alert'),
  changed: (ev) => 'Update: ' + arr(ev.data.reasons).join(', ').replace(/_/g, ' ') + (ev.data.desc ? ' - ' + ev.data.desc : ''),
  reopened: () => 'Activity resumed: incident reopened',
  superseded: (ev) => 'Superseded by ' + (ev.data.by_ref || 'a new incident') + ' (correlation window expired)',
  decided: (ev) => 'Decision: ' + ev.data.band + ' band, risk ' + ev.data.risk + (ev.data.why ? ' (' + ev.data.why + ')' : ''),
  escalated: (ev) => 'ESCALATED to ' + ev.data.band + ' band (risk ' + ev.data.risk + ')' + (ev.data.why ? ': ' + ev.data.why : ''),
  ai_verdict: (ev) => 'AI triage: ' + String(ev.data.verdict || '').replace(/_/g, ' ') + ', confidence ' + ev.data.confidence
    + '%' + (ev.data.summary ? ' - ' + ev.data.summary : ''),
  block_proposed: (ev) => 'Containment proposed: block ' + ev.data.target + ' on ' + (ev.data.agent || 'the agent')
    + (ev.data.dry_run ? ' (dry run: no approval request sent)' : ' - approval requested'),
  block_skipped: (ev) => 'Containment not proposed: ' + ev.data.reason,
  block_result: (ev) => 'Containment ' + ev.data.state + ' for ' + ev.data.target + (ev.data.detail ? ': ' + ev.data.detail : ''),
  closed: (ev) => 'Closed: ' + (ev.data.reason === 'inactivity' ? 'no activity for ' + ev.data.timeout_min + ' min' : (ev.data.reason || 'closed')),
  feedback: (ev) => 'Analyst feedback: ' + String(ev.data.verdict || '').replace(/_/g, ' ') + (ev.data.analyst ? ' by ' + ev.data.analyst : '')
    + (ev.data.notes ? ' - ' + ev.data.notes : ''),
  reminder: (ev) => ev.data.text || 'Reminder: still open',
  ticketed: (ev) => 'Jira ticket ' + (ev.data.key || '') + ' created',
  ticket_gone: (ev) => 'Jira ticket ' + (ev.data.key || '') + ' was deleted in Jira',
  ticket_found: (ev) => 'Jira ticket ' + (ev.data.key || '') + ' found again',
  ticket_recreated: (ev) => 'A new Jira ticket is created instead of the deleted ' + (ev.data.old_key || 'one'),
};
function eventText(ev) {
  const fn = EVENT_TEXT[ev.type];
  return fn ? fn({ ...ev, data: ev.data || {} }) : ev.type.replace(/_/g, ' ');
}

function slackParent(ctx) {
  const inc = ctx.incident;
  const e = inc.entities || {};
  const band = bandOf(inc);
  const icon = band === 'BLOCK' ? ':rotating_light:' : band === 'REVIEW' ? ':warning:' : ':information_source:';
  const jira = jiraUrl(ctx.jira_meta, inc.jira_key);
  const t = slackText;                                               // each part has its limit: Slack refuses to change a message over 4,000 characters
  const lines = [
    icon + ' *' + band + ' - risk ' + (riskOf(inc) == null ? 'pending' : riskOf(inc) + '/100') + '* ' + refOf(inc) + ' - ' + t(headline(inc), 600),
    '> *Hosts:* ' + t(list(e.agents, 3), 300) + '  |  *Src:* ' + t(list(e.ips, 3), 150) + '  |  *Rule:* ' + t((inc.flags || {}).last_rule_id || '-', 40) + ' lvl ' + inc.max_level,
    '> ' + t(tiLine(inc), 800),
  ];
  const ai = ctx.latest_ai;
  if (ai && ai.status === 'ok' && ai.output) {
    lines.push('> *AI:* ' + t(String(ai.output.verdict || '').replace(/_/g, ' ') + ' (' + ai.output.confidence + '%) - ' + (ai.output.summary || ''), 600));
  } else {
    lines.push('> *AI:* analysis pending');
  }
  const fb = feedbackUrl(ctx.cfg, inc, ctx.feedback_code);
  lines.push('> ' + (jira ? slackLink(jira, t(inc.jira_key, 40)) : 'Ticket: ' + t(inc.jira_key || 'pending', 40)) + (fb ? '  |  ' + slackLink(fb, 'Give feedback') : ''));
  return lines.join('\n');
}

function opsText(p) {
  const t = slackText;
  if (p.kind === 'storm_started') {
    return ':fire: *ALERT STORM* - ' + p.rate_per_min + ' alerts/min. Top sources: '
      + (arr(p.top_sources).map((s) => t(s.ip, 60) + ' (' + s.alerts + 'x)').join(', ') || 'n/a')
      + '. Only BLOCK-band escalations page until it ends.';
  }
  if (p.kind === 'storm_ended') return ':white_check_mark: *Alert storm ended* after ~' + (p.duration_min || '?') + ' min; normal paging resumed.';
  if (p.kind === 'host_campaign') {
    return ':rotating_light: *Distributed attack on ' + t(p.agent, 120) + '* - ' + p.distinct_sources + ' public sources in ~' + p.window_min
      + ' min. Per-source REVIEW pages are folded into this notice; BLOCK-band sources still page.';
  }
  if (p.kind === 'health') {                              // a connection or stage broke, or works again (soar2.health_watch, 013)
    if (p.state === 'fixed') {
      return ':white_check_mark: *Fixed:* ' + t(p.title, 200) + (p.minutes ? ' (after ' + p.minutes + ' min)' : '') + (p.detail ? '\n> ' + t(p.detail, 1200) : '');
    }
    return (p.severity === 'critical' ? ':rotating_light:' : ':warning:') + ' *' + t(p.title, 200) + '*\n> ' + t(p.detail, 1200)       // what went wrong can repeat what came in
      + (p.fix ? '\n> *To fix it:* ' + t(p.fix, 800, true) : '') + '\n> Details: SOAR Control Panel → Health';
  }
  return ':gear: ' + t(p.text || JSON.stringify(p));
}

// (The Slack channel is the one picked in the "Slack: post message" node; replies follow each incident's thread.)

/* @export */ module.exports = { oneLine, slackText, jiraText, jiraLog, headline, tiLine, aiLines, detailTable, nextSteps, jiraSummary, jiraPriority, jiraLabels,
  jiraDescription, eventText, slackParent, opsText, feedbackUrl, jiraUrl, refOf, bandOf, riskOf, list };
