// The workflow "SOAR - 24h SOC Report Engine": a SOC report for any period, posted in Slack. Built by deploy.js, which hands over its
// node builders (kit). The logic is in lib/period, chunk, report, reportview and docx; requests, figures and results are in sql/015_reports.sql.
module.exports = (kit) => () => {
  const { N, pg, code, iff, sw, http, slack, channel, cron, schedule, sticky, wire, place, uid, NOTES, SETTINGS, NAME, PIPE, HOOK } = kit;
  const LIBS = ['score', 'triage', 'chunk', 'period', 'report'];
  const ASKS = 'Every 30 s (asked in Slack?)';
  const S = sticky;
  const onFail = { onError: 'continueErrorOutput' };               // a failing step hands its report back at once instead of waiting for the lease
  const STEP = 'SELECT soar2.report_step($1::jsonb) AS r';
  const ctx = "const r = $('Load the period').first().json.r;\nconst plan = $('Collect & Chunk').first().json;\n";
  const NOW = "$now.toFormat('yyyy-MM-dd HH:mm')";
  const ask = (name) => pg(name, "SELECT CASE WHEN COALESCE(($1::jsonb->>'ok')::boolean, false) THEN soar2.report_request($1::jsonb) ELSE $1::jsonb END AS r", '={{ [ JSON.stringify($json) ] }}');
  const ai = (name, q) => N(name, 'n8n-nodes-base.httpRequest', 4.2, { method: 'POST', url: '={{ ' + q + '.url }}', sendBody: true, specifyBody: 'json', jsonBody: '={{ JSON.stringify(' + q + '.body) }}',
    options: { timeout: '={{ ' + q + '.timeout_ms }}', response: { response: { neverError: true, fullResponse: true } } } }, { onError: 'continueRegularOutput' });
  const quiet = { includeLinkToWorkflow: false, unfurl_links: false, unfurl_media: false };
  const thread = (ts) => ({ thread_ts: { replyValues: { thread_ts: '={{ ' + ts + ' }}' } } });
  const TS = (x) => x + '.message_timestamp || ' + x + '.ts || (' + x + '.message || {}).ts';
  const READY = "$('Ready to send').first().json";
  const POST = "$('Slack Report').first().json";

  const nodes = [
    S('About', '## SOAR - 24h SOC Report Engine (v2)\n'
      + 'A SOC report for any period, asked for by an analyst or manager, or made by schedule, and posted in Slack.\n\n'
      + '**① Ask** (schedules, form, API, a message in Slack, the Control Panel) → a request in `soar2.report` → **② Claim** it → **③ Collect**: every figure is counted in the database, '
      + 'and the alerts are packed into a few chunks (`chunk_logs_for_ai`, here `lib/chunk.lib.js`) that fit the window of the local model → **④ Read**: one question per chunk → '
      + '**⑤ Write** the report, check every number and name in it, and make the Word file → **⑥ Slack**.\n\n'
      + 'What is done is kept: a run that breaks off goes on where it stopped. Without the AI the report is written by fixed rules.\n'
      + 'Logic: `v2/workflows/lib/`; redeploy with `node v2/workflows/deploy.js` (your times, channel, paths and credentials are kept).', [-80, -800], 1060, 440, 7),
    S('⚙ START HERE', '## ⚙ START HERE\n'
      + '**Easiest:** the **Reports** page of the SOAR Control Panel.\n\n'
      + '**Ask for a report**\n'
      + '- **In Slack**, in your alerts channel: `report yesterday` · `report last 8 hours` · `report 2026-12-01 08:00 to 17:00` · `shift handover` (the app needs the scope `channels:history`)\n'
      + '- **In a browser:** the *Production URL* of **Report form**\n'
      + '- **From a script:** `POST` the *Production URL* of **Run Report Now** with the header of *SOAR webhook auth* and `{"from":"2026-12-01 08:00","to":"2026-12-01 17:00"}` or `{"hours":8}`\n\n'
      + '**Set once, if you like**\n'
      + '- **Daily 24h Report** and **Shift Handover 12h**: the times. Switch one off with *Deactivate* on the node.\n'
      + '- **Slack Report**: pick another channel; otherwise reports go to your alerts channel. For the Word file the app needs the scope `files:write`.\n'
      + '- **Wazuh Indexer Search**: your indexer\'s address in the URL and its account, to also count the alerts that never reach the pipeline.', [1080, -800], 1060, 440, 3),
    S('① Ask', '### ① Ask for a report\nEvery way ends in `soar2.report_request()`: it checks the period and queues one report. The same period asked twice is made once.', [-80, -300], 1420, 960, 5),
    S('② Claim', '### ② Claim the next request\nOne report at a time; one somebody waits for goes first. A finished report that could not be posted is only posted again.', [-80, 700], 1420, 300, 5),
    S('③ Collect', '### ③ Collect & chunk\nFigures and alerts of the period, the models that are installed, and optionally what the Wazuh Indexer holds. '
      + 'Then the alerts become chunks: patterns with counts instead of single lines, details summarised until everything fits. A check rebuilds every alert from the chunks.', [-80, 1040], 1760, 360, 4),
    S('④ Read', '### ④ The AI reads, part by part\nEach part becomes one to four notes. The model names the LOGs a note is about; hosts, addresses and counts are computed from them.', [-80, 1440], 1760, 380, 6),
    S('⑤ Write', '### ⑤ Write the report\nFindings, headline and summary from the notes. A number, address, CVE or incident that is not in the data is taken out. The rating follows fixed rules.', [-80, 1860], 1760, 360, 6),
    S('⑥ Slack', '### ⑥ Slack\nThe report in the channel, the details and the Word file in its thread. If Slack does not answer, it is tried again later.', [-80, 2260], 2420, 380, 3),
    S('A step failed', '### A step failed\nThe report is handed back at once and tried again (3 times). Chunks already read are kept.', [1740, 1440], 620, 380, 1),

    // ① asking
    cron('Daily 24h Report', '0 7 * * *'),
    pg('Queue daily report', "SELECT soar2.report_request('{\"type\":\"daily_24h\",\"source\":\"schedule\"}') AS r"),
    cron('Shift Handover 12h', '0 7,19 * * *'),
    pg('Queue shift handover', "SELECT soar2.report_request('{\"type\":\"shift_handover\",\"source\":\"schedule\"}') AS r"),
    N('Run Report Now', 'n8n-nodes-base.webhook', 2, { httpMethod: 'POST', path: '', authentication: 'headerAuth', responseMode: 'responseNode', options: {} }, { credentials: { httpHeaderAuth: HOOK } }),
    code('Read request', ['period'], 'return [{ json: L.period.askOf($input.first().json.body, ' + NOW + ", 'api') }];"),
    ask('Queue report'),
    N('Respond', 'n8n-nodes-base.respondToWebhook', 1.1, { respondWith: 'json', responseBody: '={{ JSON.stringify($json.r) }}', options: { responseCode: '={{ $json.r.ok ? 202 : 400 }}' } }),
    // version 2.1 on purpose, see the feedback form in deploy.js
    N('Report form', 'n8n-nodes-base.formTrigger', 2.1, { path: '', formTitle: 'SOC report', formDescription: 'Choose a period. The report is posted in Slack when it is ready, usually after a few minutes.',
      formFields: { values: [
        { fieldLabel: 'Period', fieldType: 'dropdown', requiredField: true, fieldOptions: { values: ['Last 24 hours', 'Last 12 hours', 'Last 8 hours', 'Last hour', 'Today', 'Yesterday', 'This week', 'Last week', 'Last 7 days', 'From … to … (fill in below)'].map((option) => ({ option })) } },
        { fieldLabel: 'From date', fieldType: 'date' }, { fieldLabel: 'From time', fieldType: 'text', placeholder: '08:00' },
        { fieldLabel: 'To date', fieldType: 'date' }, { fieldLabel: 'To time', fieldType: 'text', placeholder: '17:00 (empty: until now)' },
        { fieldLabel: 'Kind', fieldType: 'dropdown', fieldOptions: { values: [{ option: 'SOC report' }, { option: 'Shift handover' }] } },
        { fieldLabel: 'Your name', fieldType: 'text', requiredField: true }] },
      responseMode: 'responseNode', options: {} }),
    code('Read form', ['period'], 'return [{ json: L.period.askOf($input.first().json, ' + NOW + ", 'form') }];"),
    ask('Queue report (form)'),
    N('Form answer', 'n8n-nodes-base.respondToWebhook', 1.1, { respondWith: 'json',
      responseBody: "={{ JSON.stringify({ formSubmittedText: $json.r.ok ? $json.r.message + ' It covers ' + ($json.r.alerts || 0) + ' alerts and will be posted in Slack.' : 'No report was started. ' + $json.r.error }) }}", options: {} }),
    schedule(ASKS, 'seconds', 30),
    pg('Time to look?', 'SELECT soar2.report_asks_begin() AS r'),
    iff('Look?', '={{ $json.r.go }}'),
    slack('Slack: read channel', { resource: 'channel', operation: 'history', channelId: channel('={{ $json.r.channel }}'), returnAll: false, limit: 50, filters: { oldest: '={{ $json.r.oldest }}' } }, { alwaysOutputData: true }),
    code('Find requests', ['period'], `
const q = $('Time to look?').first().json.r;
const got = $input.all().map((i) => i.json);
const refused = got.find((m) => m && m.error);
const news = refused ? [] : got.filter((m) => m && m.ts && Number(m.ts) > Number(q.last || 0));
const asks = L.period.asksInSlack(news.map((m) => Object.assign({}, m, { channel: q.channel })), q.me, ${NOW});
return [{ json: { last: news.reduce((a, m) => (Number(m.ts) > Number(a || 0) ? m.ts : a), q.last), asks, error: refused ? String((refused.error && refused.error.message) || refused.error).slice(0, 300) : '' } }];`),
    pg('Queue report (Slack)', 'SELECT * FROM soar2.report_asks_save($1::jsonb)', '={{ [ JSON.stringify($json) ] }}'),
    slack('Slack: answer', { select: 'channel', channelId: channel('={{ $json.channel }}'), text: '={{ $json.answer }}', otherOptions: Object.assign({}, quiet, thread('$json.ts')) }),

    // ② claim
    schedule('On-Demand Queue', 'seconds', PIPE.sweep),
    pg('Claim Report Request', 'SELECT * FROM soar2.dispatch($1, $2::text[])', "={{ [ 'report-' + $execution.id, '{report}' ] }}"),
    iff('Has work?', '={{ !!$json.jobs }}'),
    pg('Load the period', 'SELECT soar2.report_begin($1::jsonb) AS r', '={{ [ JSON.stringify($json.jobs) ] }}', onFail),
    sw('What is left to do?', '={{ $json.r.phase }}', [['make it', 'make'], ['post it', 'send']]),

    // ③ collect
    code('Which model servers?', [], `
const seen = {};
for (const m of Object.values($input.first().json.r.models || {})) seen[m.base_url] = m;
const list = Object.values(seen).map((m) => ({ json: { base_url: m.base_url, timeout_ms: 8000, url: String(m.base_url).replace(/\\/+$/, '') + (m.provider === 'openai' ? '/v1/models' : '/api/tags') } }));
return list.length ? list : [{ json: { base_url: '', url: 'http://localhost/none', timeout_ms: 1000 } }];`),
    http('Which models are installed?', 'GET', '={{ $json.url }}', { format: 'text' }),
    // your Wazuh Indexer goes in the URL of "Wazuh Indexer Search"; until then this is skipped
    iff('Indexer Configured?', "={{ !/<[^>]*>/.test($('Wazuh Indexer Search').params.url) }}"),
    http('Wazuh Indexer Search', 'POST', 'https://<your-wazuh-indexer>:9200/wazuh-alerts-*/_search', { auth: 'httpBasicAuth', cred: 'indexer', insecure: true, timeout: 30000, format: 'text',
      json: "={{ JSON.stringify($('Load the period').first().json.r.indexer_query) }}" }, { executeOnce: true }),
    code('Collect & Chunk', LIBS, `
const r = $('Load the period').first().json.r;
const tags = {};
const asked = $('Which model servers?').all();
$('Which models are installed?').all().forEach((it, i) => { tags[asked[i].json.base_url] = L.report.modelsIn(it.json); });
let indexer = null;
try { indexer = L.report.readIndexer($('Wazuh Indexer Search').first().json); } catch (e) { /* not set up */ }
const picked = L.report.pickModels(r.models, tags, r.cfg);
const p = L.report.plan(r, picked);
const before = r.done_notes || {};                                 // read in an earlier try
return [{ json: { chunks: p.chunks, coverage: p.coverage, reader: picked.reader, writer: picked.writer, why: picked.why, indexer,
  done: p.chunks.map((c) => before[c.key]).filter(Boolean), todo: p.chunks.filter((c) => !before[c.key]) } }];`, onFail),

    // ④ read
    iff('Anything to read?', '={{ $json.todo.length > 0 }}'),
    N('One item per part', 'n8n-nodes-base.splitOut', 1, { fieldToSplitOut: 'todo', options: {} }),
    N('For each part', 'n8n-nodes-base.splitInBatches', 3, { batchSize: 1, options: {} }),
    pg('Go on?', STEP + ', $2::jsonb AS part', "={{ [ JSON.stringify({ report_id: $('Load the period').first().json.r.report_id, job_id: $('Load the period').first().json.r.job_id, step: 'read', part: $json.n, of: $json.of, "
      + "model: $('Collect & Chunk').first().json.reader.model }), JSON.stringify($json) ] }}", onFail),
    code('Build question', [...LIBS, 'gateway'], `
const { r, part } = $input.first().json;
if (!r.go) return [];                                              // cancelled, or given to another run: this one ends here
const model = $('Collect & Chunk').first().json.reader;
if (r.failed >= 2) return [{ json: { call: false, part, model: model.model, error: 'the model failed twice before' } }];
const input = L.report.readRequest(part);
return [{ json: { call: true, part, role: model.role, schema: input.schema, request: L.gateway.buildRequest(input, model), started_at: Date.now() } }];`, onFail),
    iff('Ask the AI?', '={{ $json.call }}'),
    ai('AI: read part', '$json.request'),
    code('Keep notes', [...LIBS, 'gateway'], `
const q = $('Build question').first().json;
const r = $('Load the period').first().json.r;
const answer = $input.first().json;
const res = q.call ? L.gateway.parseResponse(q.request, answer, q.schema, q.started_at) : { ok: false, status: 'skipped', error: q.error, model: q.model };
const kept = L.report.notesOf(q.part, res, q.call ? answer : null);
return [{ json: { kept, effects: q.call ? L.report.callEffects('report_read', q.role, res, r) : {},
  step: { report_id: r.report_id, job_id: r.job_id, step: 'read', part: q.part.n, of: q.part.of, model: res.model, key: kept.ok ? kept.key : '', note: kept.ok ? kept : null, failed: !kept.ok } } }];`, onFail),
    pg('Save notes', STEP + ', soar2.apply($2::jsonb) AS a, $3::jsonb AS kept', '={{ [ JSON.stringify($json.step), JSON.stringify($json.effects), JSON.stringify($json.kept) ] }}', onFail),

    // ⑤ write
    code('Prepare the report', [...LIBS, 'gateway'], ctx + `
const kept = plan.done.concat($input.all().map((i) => i.json.kept).filter(Boolean));
const notes = L.report.gather(r, plan, kept);
const step = { report_id: r.report_id, job_id: r.job_id, step: 'write' };
if (!plan.writer || !notes.length) return [{ json: { call: false, kept, step } }];
const q = L.report.writeRequest(r, notes, plan.writer);
return [{ json: { call: true, kept, step: Object.assign(step, { model: plan.writer.model }), role: plan.writer.role, question: { prompt: q.prompt, schema: q.schema }, request: L.gateway.buildRequest(q, plan.writer) } }];`, onFail),
    pg('Still wanted?', STEP, '={{ [ JSON.stringify($json.step) ] }}', onFail),
    iff('Write it?', '={{ $json.r.go }}'),
    iff('With the AI?', "={{ $('Prepare the report').first().json.call }}"),
    ai('AI Report', "$('Prepare the report').first().json.request"),
    code('Format & Store', [...LIBS, 'gateway', 'reportview', 'docx'], ctx + `
const p = $('Prepare the report').first().json;
const answer = p.call ? $input.first().json : null;
const result = p.call ? L.gateway.parseResponse(p.request, answer, p.question.schema) : null;
const done = L.report.finish(Object.assign({}, r, { indexer: plan.indexer }), plan, p.kept, p.call ? { request: p.question, result, http: answer } : null, { why: plan.why });
Object.assign(done.report, { figures: L.reportview.keyFigures(r.facts), written: L.reportview.written(done.report) });          // for the Control Panel
const attach = Boolean(r.attach) && (r.scopes || []).includes('files:write');
const message = L.reportview.slack(done.report, r.facts, { attach });
const document = L.docx.docx(L.reportview.document(done.report, r.facts), Object.assign(L.reportview.docMeta(done.report), { created: new Date().toISOString().slice(0, 19) + 'Z' }));
return [{ json: { message, document, file_name: done.report.file_name, save: Object.assign({ report_id: r.report_id, job_id: r.job_id, status: done.status, model: done.model, stats: r.facts, report: done.report, message, document, error: done.error },
  result ? L.report.callEffects('report_write', p.role, Object.assign(result, { latency_ms: L.report.tookMs(answer) }), r) : {}) } }];`, onFail),
    pg('Save report', 'SELECT soar2.report_save($1::jsonb) AS r', '={{ [ JSON.stringify($json.save) ] }}', onFail),

    // ⑥ slack
    code('Ready to send', ['render', 'sync'], `
const r = $('Load the period').first().json.r;
let m = { message: r.message, document: r.document, file_name: r.file_name };          // posted again: what the database kept
if (r.phase === 'make') {
  if (!$input.first().json.r.saved) return [];                     // cancelled while it was written
  m = $('Format & Store').first().json;
}
const ch = L.sync.slackChannelOf($('Slack Report').params.channelId) || r.alerts_channel || '';          // the channel you picked in that node, else the alerts channel
return [{ json: { channel: ch, post: Boolean(ch) && !r.dry_run, why: r.dry_run ? 'record only' : 'no Slack channel is picked yet', text: m.message.text, blocks: m.message.blocks, details: m.message.details, comment: m.message.comment,
  attach: Boolean(r.attach && m.document && (r.scopes || []).includes('files:write')), document: m.document, file_name: m.file_name || 'SOC-report.docx' } }];`, onFail),
    iff('Slack Configured?', '={{ $json.post }}'),
    slack('Slack Report', { select: 'channel', channelId: channel('={{ $json.channel }}'), messageType: 'block', blocksUi: '={{ JSON.stringify({ blocks: $json.blocks }) }}', text: '={{ $json.text }}', otherOptions: quiet }),
    iff('Posted?', '={{ !$json.error && !!(' + TS('$json') + ') }}'),
    slack('Slack: details', { select: 'channel', channelId: channel('={{ $json.channel || ' + READY + '.channel }}'), messageType: 'block', blocksUi: '={{ JSON.stringify({ blocks: ' + READY + '.details.blocks }) }}', text: '={{ ' + READY + '.details.text }}',
      otherOptions: Object.assign({}, quiet, thread(TS('$json'))) }),
    iff('Attach the file?', '={{ ' + READY + '.attach }}'),
    N('Keep only the file', 'n8n-nodes-base.set', 3.4, { assignments: { assignments: [{ id: uid(), name: 'document', value: '={{ ' + READY + '.document }}', type: 'string' }] }, options: {} }),
    N('Word file', 'n8n-nodes-base.convertToFile', 1.1, { operation: 'toBinary', sourceProperty: 'document', binaryPropertyName: 'data', options: { fileName: '={{ ' + READY + '.file_name }}', mimeType: 'application/vnd.openxmlformats-officedocument.wordprocessingml.document' } }, { onError: 'continueRegularOutput' }),
    slack('Slack: attach file', { resource: 'file', operation: 'upload', binaryPropertyName: 'data', options: { channelId: '={{ ' + POST + '.channel || ' + READY + '.channel }}', threadTs: '={{ ' + TS(POST) + ' }}',
      initialComment: '={{ ' + READY + '.comment }}', fileName: '={{ ' + READY + '.file_name }}', title: '={{ ' + READY + '.file_name }}' } }),
    code('Slack result', ['render', 'sync'], `
const r = $('Load the period').first().json.r;
const q = ${READY};
const of = (name) => { try { return $(name).first().json; } catch (e) { return null; } };          // null: that step was not needed
return [{ json: { report_id: r.report_id, job_id: r.job_id, claimer: r.claimer, delivery: L.sync.reportDelivery(q, q.post ? of('Slack Report') : null, of('Slack: details'), of('Slack: attach file')) } }];`, onFail),
    pg('Save delivery', 'SELECT soar2.report_sent($1::jsonb) AS r', '={{ [ JSON.stringify($json) ] }}'),

    // a step failed
    code('What went wrong?', [], `
const of = (f) => { try { return f() || {}; } catch (e) { return {}; } };
const r = of(() => $('Load the period').first().json.r);
const job = of(() => $('Claim Report Request').first().json.jobs[0]);
const x = $input.first().json || {};
return [{ json: { report_id: r.report_id || (job.payload || {}).report_id, job_id: r.job_id || job.job_id, error: String((x.error && (x.error.message || x.error)) || x.message || 'a step failed').slice(0, 900) } }];`),
    pg('Hand it back', 'SELECT soar2.report_failed($1::jsonb) AS r', '={{ [ JSON.stringify($json) ] }}'),
  ];
  for (const n of nodes) if (NOTES[n.name]) Object.assign(n, { notes: NOTES[n.name], notesInFlow: true });

  place(nodes, {
    'Daily 24h Report': [0, -180], 'Queue daily report': [260, -180], 'Shift Handover 12h': [0, -20], 'Queue shift handover': [260, -20],
    'Run Report Now': [0, 140], 'Read request': [260, 140], 'Queue report': [480, 140], Respond: [700, 140],
    'Report form': [0, 300], 'Read form': [260, 300], 'Queue report (form)': [480, 300], 'Form answer': [700, 300],
    [ASKS]: [0, 480], 'Time to look?': [220, 480], 'Look?': [420, 480], 'Slack: read channel': [620, 460], 'Find requests': [820, 460], 'Queue report (Slack)': [1000, 460], 'Slack: answer': [1180, 460],
    'On-Demand Queue': [0, 840], 'Claim Report Request': [240, 840], 'Has work?': [480, 840], 'Load the period': [700, 840], 'What is left to do?': [920, 840],
    'Which model servers?': [0, 1220], 'Which models are installed?': [220, 1220], 'Indexer Configured?': [460, 1220], 'Wazuh Indexer Search': [700, 1180], 'Collect & Chunk': [940, 1220], 'Anything to read?': [1160, 1220], 'One item per part': [1400, 1200],
    'For each part': [0, 1620], 'Go on?': [220, 1640], 'Build question': [420, 1640], 'Ask the AI?': [640, 1640], 'AI: read part': [860, 1600], 'Keep notes': [1080, 1640], 'Save notes': [1300, 1640],
    'Prepare the report': [0, 2040], 'Still wanted?': [220, 2040], 'Write it?': [420, 2040], 'With the AI?': [640, 2040], 'AI Report': [860, 2000], 'Format & Store': [1080, 2040], 'Save report': [1300, 2040],
    'Ready to send': [0, 2460], 'Slack Configured?': [220, 2460], 'Slack Report': [440, 2420], 'Posted?': [660, 2420], 'Slack: details': [880, 2380], 'Attach the file?': [1100, 2380], 'Keep only the file': [1300, 2360], 'Word file': [1480, 2360],
    'Slack: attach file': [1680, 2360], 'Slack result': [1900, 2460], 'Save delivery': [2100, 2460],
    'What went wrong?': [1820, 1640], 'Hand it back': [2060, 1640],
  });
  const failing = nodes.filter((n) => n.onError === 'continueErrorOutput').map((n) => n.name);
  return { name: NAME.report, settings: SETTINGS(PIPE.reportTimeout), nodes,
    connections: wire([
      ['Daily 24h Report', 'Queue daily report'], ['Shift Handover 12h', 'Queue shift handover'],
      ['Run Report Now', 'Read request', 'Queue report', 'Respond'], ['Report form', 'Read form', 'Queue report (form)', 'Form answer'],
      [ASKS, 'Time to look?', 'Look?', 'Slack: read channel', 'Find requests', 'Queue report (Slack)', 'Slack: answer'],
      ['On-Demand Queue', 'Claim Report Request', 'Has work?', 'Load the period', 'What is left to do?', 'Which model servers?', 'Which models are installed?', 'Indexer Configured?', 'Wazuh Indexer Search', 'Collect & Chunk', 'Anything to read?',
        'One item per part', 'For each part'],
      ['Go on?', 'Build question', 'Ask the AI?', 'AI: read part', 'Keep notes', 'Save notes', 'For each part'],
      ['Prepare the report', 'Still wanted?', 'Write it?', 'With the AI?', 'AI Report', 'Format & Store', 'Save report', 'Ready to send', 'Slack Configured?', 'Slack Report', 'Posted?', 'Slack: details', 'Attach the file?', 'Keep only the file', 'Word file',
        'Slack: attach file', 'Slack result', 'Save delivery'],
      ['What went wrong?', 'Hand it back'],
    ], [
      ['What is left to do?', 'Ready to send', 1], ['Indexer Configured?', 'Collect & Chunk', 1], ['Anything to read?', 'Prepare the report', 1], ['For each part', 'Prepare the report', 0], ['For each part', 'Go on?', 1], ['Ask the AI?', 'Keep notes', 1],
      ['With the AI?', 'Format & Store', 1], ['Slack Configured?', 'Slack result', 1], ['Posted?', 'Slack result', 1], ['Attach the file?', 'Slack result', 1],
      ...failing.map((n) => [n, 'What went wrong?', 1]),
    ]) };
};
