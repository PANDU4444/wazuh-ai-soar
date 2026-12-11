// reportview.lib.js: the finished report (report.lib.js finish()) for people. Pure.
//   slack()     the message for the channel and the details for its thread, as Slack blocks
//   document()  the same report in full, as blocks for the Word file (docx.lib.js) and for the Control Panel

const R = (typeof L !== 'undefined' && L.report) || require('./report.lib.js');
const { num, many, some, clip, cap, arr, str, human, evidenceText, incidentText, catName, share, change, RANK } = R;

const WORD = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };
const LIGHT = { critical: '🔴', high: '🟠', medium: '🟡', low: '🟢', info: '⚪' };
const OUTCOME = { succeeded: 'It worked.', failed: 'It did not work.', unclear: 'The AI thinks it may have worked; nothing else in the data says so.', signs: 'In some of these incidents there are signs that it worked.', unknown: '' };
const outcome = (x) => ((x.outcome === 'failed' && /\b(fail|refus|block|denied|reject|unsuccess|not succeed|did not|no success)/i.test(x.meaning)) || (x.outcome === 'succeeded' && /\b(success|succeed|logged in|got in|worked)/i.test(x.meaning)) ? '' : OUTCOME[x.outcome] || '');
const SOURCE = { schedule: 'schedule', panel: 'Control Panel', form: 'n8n form', api: 'API', slack: 'Slack' };
const rateWord = (b) => b || 'not rated';
const ticketWord = (i) => (i.jira ? i.jira : i.status === 'OPEN' && (i.band === 'BLOCK' || i.band === 'REVIEW') ? 'no ticket' : '');
const intelWord = (s) => (s.bad ? 'known as malicious (' + num(s.score) + '/100)' : s.odd ? 'suspicious (' + num(s.score) + '/100)' : (s.class || {}).internal || (s.class || {}).private ? 'internal address' : s.owner || s.country ? [s.country, s.owner].filter(Boolean).join(', ') : 'nothing known');
const blockWord = (s) => ({ succeeded: 'blocked', proposed: 'block proposed', awaiting_approval: 'waits for approval', approved: 'approved', denied: 'block denied', expired: 'approval expired', failed: 'blocking failed' }[s.block] || '');

function keyFigures(f) {
  const i = f.incidents;
  const r = f.response;
  const b = r.blocks || {};
  return [
    ['Alerts', num(f.events), change(f.events, f.before.events, f.before.known)],
    ['Incidents', num(i.active), num(i.block) + ' BLOCK, ' + num(i.review) + ' REVIEW, ' + num(i.info) + ' INFO'],
    ['Still open', num(i.open), [Number(i.open) ? num(i.open_block) + ' BLOCK, ' + num(i.open_review) + ' REVIEW' : '', Number((f.older || {}).open) ? 'and ' + num(f.older.open) + ' from before' : ''].filter(Boolean).join(', ')],
    ['Hosts with alerts', num(f.hosts), Number(f.sources) ? 'from ' + many(f.sources, 'address', 'addresses') : ''],
    ['Tickets created', num(r.tickets), Number(i.open_no_ticket) ? many(i.open_no_ticket, 'open incident') + ' without one' : ''],
    ['Addresses blocked', num(b.succeeded || 0), [b.proposed ? num(b.proposed) + ' proposed' : '', b.denied ? num(b.denied) + ' denied' : '', b.awaiting_approval ? num(b.awaiting_approval) + ' waiting' : ''].filter(Boolean).join(', ')],
  ];
}
function written(r) {                                               // who wrote it, and did the AI see everything
  const c = r.coverage;
  if (!Number(c.alerts)) return 'There was nothing to read.';
  if (r.ai.why) return 'Written by fixed rules without the AI (' + r.ai.why + ').';
  return 'The AI (' + r.ai.model.join(', ') + ') read ' + (c.read >= c.alerts ? 'all ' + num(c.alerts) : num(c.read) + ' of ' + num(c.alerts)) + ' alerts in ' + many(r.ai.parts_read, 'part') + ' and wrote the text. All figures are counted by the pipeline.';
}

// ─── Slack ──────────────────────────────────────────────────────────────────
const S = (v) => str(v).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/\*/g, '∗').replace(/`/g, "'");      // log text can neither mention people nor break the layout
const cut = (s, n) => (s.length > n ? s.slice(0, n - 2).replace(/&[a-z]*$/, '').trimEnd() + ' …' : s);
const section = (text) => ({ type: 'section', text: { type: 'mrkdwn', text: cut(text, 2950), verbatim: true } });
const context = (text) => ({ type: 'context', elements: [{ type: 'mrkdwn', text: cut(text, 1950), verbatim: true }] });
const jiraLink = (key, url) => (key ? (url ? '<' + url.replace(/\/+$/, '') + '/browse/' + encodeURIComponent(key) + '|' + S(key) + '>' : S(key)) : '');
function incidentLine(i, url) {
  return (i.band === 'BLOCK' ? '🔴' : i.band === 'REVIEW' ? '🟠' : '⚪') + ' *INC-' + i.ref + '* ' + S(clip(incidentText(i), 150)) + '  _' + many(i.alerts, 'alert') + ', ' + human(i.last, false, false) + (i.jira ? '_, ' + jiraLink(i.jira, url) : ticketWord(i) ? ', ' + ticketWord(i) + '_' : '_');
}
function linesIn(title, lines, limit) {                             // as many lines as fit into one section
  const out = [];
  let n = title.length;
  for (const l of lines) { if (n + l.length + 1 > (limit || 2800)) break; out.push(l); n += l.length + 1; }
  return section(title + '\n' + out.join('\n') + (out.length < lines.length ? '\n_and ' + num(lines.length - out.length) + ' more_' : ''));
}
// o: {attach: the Word file will be in the thread}
function slack(r, f, o) {
  const url = r.jira_url;
  const handover = r.type === 'shift_handover';
  const some5 = r.findings.slice(0, 5);
  const older = f.older || { list: [] };
  const open = arr(f.list).filter((i) => i.status === 'OPEN');
  const inherit = handover ? open.concat(arr(older.list)) : open;          // the next shift also gets what was open before
  const blocks = [
    { type: 'header', text: { type: 'plain_text', emoji: true, text: cut(r.kind + ': ' + r.period.label, 148) } },
    context([r.period.hours_text, r.period.zone_short || r.period.zone, r.by ? 'asked for by ' + (r.source === 'slack' && /^<@[A-Z0-9]+>$/.test(r.by) ? r.by : S(r.by)) : ''].filter(Boolean).join('  ·  ')),
    section(LIGHT[r.rating.level] + ' *' + S(r.rating.word) + '.* ' + S(r.headline)),
    section('*' + S(r.verdict.text) + '.* ' + S(r.verdict.why)),
    { type: 'section', fields: keyFigures(f).map(([k, v, more]) => ({ type: 'mrkdwn', text: '*' + k + '*\n' + v + (more ? '  _' + S(more) + '_' : ''), verbatim: true })) },
    section('*Summary*\n' + S(r.summary)),
  ];
  if (inherit.length && handover) blocks.push({ type: 'divider' }, linesIn('*Still open* (' + num(Number(f.incidents.open) + (Number(older.open) || 0)) + ', the most important first)', inherit.slice(0, 10).map((i) => incidentLine(i, url)), 2500));
  if (some5.length) blocks.push({ type: 'divider' });
  for (const x of some5) {
    blocks.push(section(LIGHT[x.severity] + ' *' + x.id + '  ' + S(x.title) + '*  _' + WORD[x.severity] + '_\n' + S(x.meaning) + (outcome(x) ? ' ' + outcome(x) : '') + '\n_' + S(evidenceText(x.evidence, true)) + '_'));
  }
  if (r.findings.length > some5.length) blocks.push(context('And ' + many(r.findings.length - some5.length, 'more finding') + ': ' + S(r.findings.slice(5).map((x) => x.id + ' ' + x.title).join('; '))));
  if (r.steps.length) {
    const by = {};
    for (const s of r.steps) (by[s.when] = by[s.when] || []).push(s);
    blocks.push({ type: 'divider' }, linesIn('*Next steps*', Object.entries(by).flatMap(([when, list]) => list.map((s) => '• *' + when + ':* ' + S(s.step) + (s.ref ? ' _(' + s.ref + ')_' : ''))), 2500));
  }
  if (r.watch.length) blocks.push(section('*Keep an eye on*\n' + r.watch.map((w) => '• ' + S(w)).join('\n')));
  blocks.push(context(S(written(r)) + (o && o.attach ? ' The full report is in the thread as a Word file.' : ' Details are in the thread.')));

  const more = [];
  if (!handover && open.length) more.push(linesIn('*Open incidents* (' + num(f.incidents.open) + ', the most important first)', open.slice(0, 12).map((i) => incidentLine(i, url))));
  const hosts = arr(f.top_hosts).filter((h) => h.block || h.review).slice(0, 6);
  if (hosts.length) more.push(linesIn('*Hosts to look at*', hosts.map((h) => '• *' + S(h.host) + '*  ' + many(h.alerts, 'alert') + ', ' + [h.block ? num(h.block) + ' BLOCK' : '', h.review ? num(h.review) + ' REVIEW' : ''].filter(Boolean).join(', ') + (h.open ? ', ' + num(h.open) + ' open' : '') + ', mostly ' + S(catName(h.mostly).toLowerCase()))));
  const src = arr(f.top_sources).filter((s) => s.rank > 0 || s.bad || s.odd).slice(0, 6);
  if (src.length) more.push(linesIn('*Addresses behind the serious alerts*', src.map((s) => '• *' + S(s.ip) + '*  ' + many(s.alerts, 'alert') + ' on ' + many(s.hosts, 'host') + ', ' + S(intelWord(s)) + (blockWord(s) ? ', ' + blockWord(s) : ''))));
  if (arr(f.top_rules).length) more.push(linesIn('*Rules with the most alerts*', arr(f.top_rules).slice(0, 5).map((x) => '• *' + S(x.rule) + '*  ' + many(x.alerts, 'alert') + ', level ' + x.level + ', ' + S(clip(x.what, 90)))));
  if (r.tune.length) more.push(linesIn('*Less noise*', r.tune.map((t) => '• ' + S(t.text))));
  more.push(linesIn('*Good to know*', r.limits.map((l) => '• ' + S(l))));
  const text = r.kind + ' ' + r.period.label + ': ' + r.rating.word + '. ' + r.headline;
  return { text: S(cut(text, 600)), blocks: blocks.slice(0, 49), details: { text: 'Details of the ' + r.kind, blocks: more.slice(0, 49) }, comment: S('The full ' + (handover ? 'handover' : 'report') + ' as a Word file.') };
}

// ─── the document ───────────────────────────────────────────────────────────
const tone = (sev) => ({ text: WORD[sev], tone: sev });
const bandCell = (b) => (b === 'BLOCK' ? { text: 'BLOCK', tone: 'critical' } : b === 'REVIEW' ? { text: 'REVIEW', tone: 'medium' } : b === 'INFO' ? { text: 'INFO', tone: 'low' } : { text: 'not rated', tone: 'info' });
function barLabel(at, step, f) {
  const day = human(at, false, false).split(', ');
  if (step === 'day') return day[0];
  return Number(f.window.hours) <= 25 && step !== '6 hours' ? day[1] : day[0] + ' ' + day[1];
}
function barRows(bars, f) {                                         // a long time without alerts is one line
  const label = (b) => barLabel(b.at, f.bars.step, f);
  const out = [];
  const list = bars.slice(-62);
  for (let i = 0; i < list.length; i++) {
    let j = i;
    while (j < list.length && !Number(list[j].n)) j++;
    if (j - i >= 4) { out.push({ label: label(list[i]) + ' to ' + label(list[j - 1]), parts: [], text: 'none' }); i = j - 1; continue; }
    const b = list[i];
    out.push({ label: label(b), parts: [[Number(b.block), 'block'], [Number(b.review), 'review'], [Math.max(0, b.n - b.block - b.review), 'rest']], text: num(b.n) });
  }
  return out;
}
function document(r, f) {
  const i = f.incidents;
  const B = [{ t: 'title', text: r.kind, sub: r.period.label + '  ·  ' + r.period.hours_text }];
  B.push({ t: 'kv', rows: [
    ['Rating', { text: r.rating.word + ': ' + r.rating.why, tone: r.rating.level }],
    ['Did an attack work?', '**' + r.verdict.text + '.** ' + r.verdict.why],
    ['Period', human(r.period.from, true) + ' to ' + human(r.period.to, true) + ' (' + r.period.zone + ')'],
    ['Based on', num(f.events) + ' Wazuh alerts that reached the SOAR pipeline, from ' + many(f.hosts, 'host')],
    ['Made', human(r.made, true) + (r.by && !/^<@/.test(r.by) ? ', asked for by ' + r.by : '') + (SOURCE[r.source] ? ' (' + SOURCE[r.source] + ')' : '')],
    ['Written by', written(r)]] });

  B.push({ t: 'h1', text: '1. Summary' }, { t: 'p', text: r.headline, look: 'lead' }, { t: 'p', text: r.summary });
  const k = keyFigures(f);
  B.push({ t: 'table', head: ['Figure', 'Value', 'Figure', 'Value'], widths: [20, 30, 20, 30], rows: [0, 2, 4].map((n) => [k[n], k[n + 1]].flatMap(([a, b, c]) => [{ text: a, bold: true }, b + (c ? '\n' + c : '')])) });
  if (r.findings.length) B.push({ t: 'table', head: ['No.', 'Severity', 'Finding', 'Alerts', 'Open incidents'], widths: [9, 13, 52, 11, 15], rows: r.findings.map((x) => [x.id, tone(x.severity), x.title, num(x.evidence.alerts), x.open ? num(x.open) : '-']) });
  if (r.watch.length) B.push({ t: 'h2', text: 'Keep an eye on' }, { t: 'ul', items: r.watch });

  if (r.steps.length) B.push({ t: 'h1', text: '2. Next steps' }, { t: 'table', head: ['When', 'Step', 'Finding'], widths: [20, 68, 12], rows: r.steps.map((s) => [{ text: s.when, bold: true }, s.step, s.ref || '-']) });

  if (r.findings.length) B.push({ t: 'h1', text: '3. Findings' });
  for (const x of r.findings) {
    const e = x.evidence;
    B.push({ t: 'h2', text: x.id + '  ' + x.title }, { t: 'kv', rows: [
      ['Severity', tone(x.severity)],
      ['Assessment', x.meaning + (outcome(x) ? ' ' + outcome(x) : '')],
      ['Hosts', e.n_hosts ? some(e.hosts.map(([h, n]) => h + ' (' + num(n) + ')'), e.n_hosts, 8) : '-'],
      ['Evidence', evidenceText(e) + (e.urls.length ? '\nRequests such as ' + e.urls.join('  ') : '') + (e.malicious.length ? '\nKnown as malicious: ' + e.malicious.join(', ') : '') + e.rules.map((y) => '\nRule ' + y.id + ': ' + y.what).join('')],
      ...(e.n_sources ? [['Addresses', some(e.sources.map(([h, n]) => h + ' (' + num(n) + ')'), e.n_sources, 8)]] : []),
      ...(e.mitre.length ? [['MITRE ATT&CK', e.mitre.map((m) => { const t = arr(f.mitre).find((y) => y.id === m); return m + (t && t.name ? ' ' + t.name : ''); }).join(', ')]] : []),
      ...(arr(x.also).length ? [['Also part of it', x.also.join('\n')]] : []),
      ['Next step', x.action || '-'],
      ['Status', x.open ? many(x.open, 'incident') + ' still open' : e.n_incidents ? 'no open incident' : '-']] });
  }

  B.push({ t: 'h1', text: '4. Figures' });
  const bars = arr((f.bars || {}).list);
  if (bars.some((b) => Number(b.n))) {
    B.push({ t: 'h2', text: 'Alerts per ' + f.bars.step }, { t: 'p', look: 'note', text: 'Dark orange: alerts of incidents rated BLOCK, yellow: REVIEW, grey: all others.' },
      { t: 'bars', rows: barRows(bars, f) });
  }
  if (arr(f.categories).length) B.push({ t: 'h2', text: 'What the alerts are about' }, { t: 'table', head: ['Kind', 'Alerts', 'Share', 'Hosts', 'Incidents', 'BLOCK', 'REVIEW', 'Highest level'], widths: [28, 11, 10, 9, 12, 9, 10, 11],
    rows: f.categories.map((c) => [catName(c.category), num(c.alerts), num(share(c.alerts, f.events)) + ' %', num(c.hosts), num(c.incidents), num(c.block), num(c.review), str(c.level)]) });
  if (arr(f.top_hosts).length) B.push({ t: 'h2', text: 'Hosts' }, { t: 'table', head: ['Host', 'Alerts', 'BLOCK', 'REVIEW', 'Open', 'Highest level', 'Mostly'], widths: [27, 11, 9, 10, 8, 11, 24], rows: f.top_hosts.map((h) => [h.host, num(h.alerts), num(h.block), num(h.review), num(h.open), str(h.level), catName(h.mostly)]) });
  if (arr(f.top_sources).length) B.push({ t: 'h2', text: 'Addresses' }, { t: 'table', head: ['Address', 'Alerts', 'Hosts', 'What is known about it', 'Blocked?'], widths: [20, 11, 9, 42, 18], rows: f.top_sources.map((s) => [s.ip, num(s.alerts), num(s.hosts), s.bad ? { text: intelWord(s), tone: 'critical' } : s.odd ? { text: intelWord(s), tone: 'medium' } : intelWord(s), blockWord(s) || '-']) });
  if (arr(f.top_rules).length) B.push({ t: 'h2', text: 'Rules' }, { t: 'table', head: ['Rule', 'Level', 'Description', 'Alerts', 'Hosts', 'Serious incidents'], widths: [10, 8, 48, 11, 9, 14], rows: f.top_rules.map((x) => [x.rule, str(x.level), clip(x.what, 110) + (x.texts > 1 ? ' (one of ' + num(x.texts) + ' texts)' : ''), num(x.alerts), num(x.hosts), num(x.serious)]) });
  const users = arr(f.top_users).filter((u) => Number(u.alerts) > 1);
  if (users.length) B.push({ t: 'h2', text: 'Users' }, { t: 'table', head: ['User', 'Alerts', 'Hosts', 'Addresses'], widths: [40, 20, 20, 20], rows: users.map((u) => [u.user, num(u.alerts), num(u.hosts), num(u.sources)]) });
  if (arr(f.mitre).length) B.push({ t: 'h2', text: 'MITRE ATT&CK techniques' }, { t: 'table', head: ['Technique', 'Name', 'Alerts', 'Hosts', 'BLOCK incidents'], widths: [16, 44, 13, 11, 16], rows: f.mitre.map((m) => [m.id, m.name || '-', num(m.alerts), num(m.hosts), num(m.block)]) });
  const c = f.cves || {};
  if (Number(c.different)) {
    B.push({ t: 'h2', text: 'Vulnerabilities' }, { t: 'p', text: num(c.alerts) + ' alerts about ' + many(c.different, 'different CVE') + ' on ' + many(c.hosts, 'host') + ': ' + num(c.critical) + ' with a score of 9 or more, ' + num(c.high) + ' between 7 and 9, ' + num(c.exploited) + ' known to be exploited (CISA).' });
    if (arr(c.top).length) B.push({ t: 'table', head: ['CVE', 'Score', 'Chance of attack (EPSS)', 'Package', 'Hosts', 'About'], widths: [18, 8, 14, 18, 14, 28], rows: c.top.map((v) => [v.kev ? { text: v.cve + '\nexploited', tone: 'critical' } : v.cve, v.cvss === null || v.cvss === undefined ? '-' : str(v.cvss), v.epss === null || v.epss === undefined ? '-' : num(v.epss * 100) + ' %', v.package || '-', v.hosts > 1 ? num(v.hosts) : v.host, clip(v.title, 90)]) });
  }
  const x = r.indexer;
  if (x && x.ok) B.push({ t: 'h2', text: 'Everything Wazuh stored' }, { t: 'p', text: 'The Wazuh Indexer holds ' + num(x.total) + ' alerts of this period from ' + many(x.agents.length, 'agent') + '. ' + num(f.events) + ' of them reached the pipeline.' },
    ...(x.rules.length ? [{ t: 'table', head: ['Rule', 'Description', 'Alerts'], widths: [14, 70, 16], rows: x.rules.map((y) => [y.rule, y.what || '-', num(y.n)]) }] : []));

  const old = f.older || {};
  if (Number(old.open)) B.push({ t: 'h2', text: 'Open from before' }, { t: 'p', text: many(old.open, 'incident') + ' without an alert in this period ' + (Number(old.open) === 1 ? 'is' : 'are') + ' still open (' + num(old.block) + ' BLOCK, ' + num(old.review) + ' REVIEW), the oldest since ' + human(old.since, true) + '. The most important ones:' },
    { t: 'table', head: ['Incident', 'Rating', 'What', 'Last alert', 'Ticket'], widths: [12, 12, 48, 15, 13], rows: arr(old.list).map((n) => ['INC-' + n.ref, bandCell(n.band), incidentText(n), human(n.last, false, false), n.jira || '-']) });
  const list = arr(f.list);
  if (list.length) {
    B.push({ t: 'h1', text: '5. Incidents' }, { t: 'p', text: num(i.active) + ' incidents had alerts in this period, ' + num(i.new) + ' of them are new. ' + (list.length < i.block + i.review + i.undecided ? 'The ' + num(list.length) + ' most important ones:' : 'All that were rated BLOCK or REVIEW:') });
    B.push({ t: 'table', head: ['Incident', 'Rating', 'What', 'Alerts', 'Last alert', 'State'], widths: [11, 11, 42, 9, 13, 14], rows: list.map((n) => ['INC-' + n.ref, bandCell(n.band), incidentText(n) + (n.intel === 'malicious' ? '\nKnown as malicious.' : '') + (n.ai ? '\nAI triage: ' + n.ai.replace(/_/g, ' ') + '.' : '') + (n.analyst ? '\nAnalyst: ' + n.analyst.replace(/_/g, ' ') + '.' : ''), num(n.alerts), human(n.last, false, false),
      { text: cap(n.status.toLowerCase()) + (n.jira ? '\n' + n.jira : ticketWord(n) ? '\n' + ticketWord(n) : ''), tone: n.status === 'OPEN' ? 'strong' : 'soft' }]) });
  }
  const q = f.response;
  const b = q.blocks || {};
  const d = q.decided || {};
  B.push({ t: 'h1', text: (list.length ? '6' : '5') + '. What was done' }, { t: 'ul', items: [
    many(q.tickets, 'ticket') + ' created in Jira, ' + many(q.threads, 'incident') + ' with a thread in Slack, ' + many(q.closed, 'incident') + ' closed.',
    Number(d.n) ? 'Half of the new incidents were rated within ' + num(d.median) + ' seconds after their first alert.' : '',
    f.ai.triaged ? 'The AI triage looked at ' + many(f.ai.triaged, 'incident') + '. Its opinion: ' + num(f.ai.true_positive) + (f.ai.true_positive === 1 ? ' real attack, ' : ' real attacks, ') + num(f.ai.false_positive) + ' probably harmless, ' + num(f.ai.needs_review) + ' for a person to decide.' : '',
    Object.keys(b).length ? 'Blocking: ' + Object.entries(b).map(([s, n]) => num(n) + ' ' + s.replace(/_/g, ' ')).join(', ') + '.' : 'No address was blocked.',
    q.feedback ? many(q.feedback, 'verdict') + ' from analysts.' : 'No verdicts from analysts. With them the AI and the rules get better.'].filter(Boolean) });
  if (r.tune.length) B.push({ t: 'h2', text: 'Rules that only make noise' }, { t: 'ul', items: r.tune.map((t) => t.text) });
  B.push({ t: 'h1', text: (list.length ? '7' : '6') + '. Scope and limits' }, { t: 'ul', items: r.limits });
  if (Number(r.coverage.parts)) B.push({ t: 'p', look: 'note', text: 'How the alerts were read: ' + num(r.coverage.given) + ' alerts were grouped into ' + many(r.coverage.patterns, 'pattern') + ' and packed into ' + many(r.coverage.parts, 'part')
    + ' (chunk_logs_for_ai). A check rebuilt every alert from the parts and found none missing and none twice.' + (r.ai.removed ? ' ' + many(r.ai.removed, 'sentence') + ' of the AI ' + (r.ai.removed === 1 ? 'was' : 'were') + ' taken out or shortened, because of a number or name that is not in the data or a conclusion the alerts cannot carry.' : '') });
  return B;
}
const docMeta = (r) => ({ title: r.kind + ' ' + r.period.label, footer: r.kind + ', ' + r.period.label, author: 'SOAR pipeline' });

/* @export */ module.exports = { slack, document, docMeta, written, keyFigures };
