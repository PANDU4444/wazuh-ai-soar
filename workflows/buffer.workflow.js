// The workflow "Wazuh SOAR Pipeline · Alert Buffer": takes every alert from Wazuh, stores it, and hands the stored alerts to the pipeline in
// batches. Built by deploy.js, which hands over its node builders (kit). The rules (what waits, who sends, what happens after an error) are in
// sql/016_buffer.sql.
// KEEP IT SMALL: n8n copies the whole workflow into every execution, and this one runs once per request of Wazuh. That is why it has no Code nodes.
module.exports = (kit) => () => {
  const { N, pg, iff, http, call, kickTrigger, schedule, sticky, wire, place, NOTES, SETTINGS, NAME, ID, PIPE, HOOK, SWEEP, PIPELINE_AUTH } = kit;
  const send = { auth: PIPELINE_AUTH.type, timeout: '={{ $json.r.timeout_ms }}', format: 'text', raw: { type: 'application/json', body: '={{ $json.r.batch }}' } };
  const nodes = [
    sticky('About', '## Alert Buffer\n**① Store:** every alert Wazuh sends is written to the database first, and only then Wazuh gets its "200 OK".\n'
      + '**② Send:** the stored alerts go to the webhook **Wazuh alerts** of *Wazuh SOAR Pipeline*, one batch at a time (critical ones first). The next batch goes when the pipeline has answered, '
      + 'so a flood makes the buffer longer, never the load higher. Nothing is deleted before the pipeline has taken it.\n\n'
      + 'How many are waiting, pause, try again: **Wazuh** page of the SOAR Control Panel.\n\n'
      + '### ⚙ Set up once\nCopy the *Production URL* of **Alerts from Wazuh** into `ossec.conf` (`<hook_url>`), and the secret of its credential into `<api_key>`.', [-80, -420], 1180, 360, 3),
    sticky('① Store', '### ① Store', [-80, -20], 1180, 260, 5),
    sticky('② Send', '### ② Send', [-80, 280], 1180, 520, 4),

    N('Alerts from Wazuh', 'n8n-nodes-base.webhook', 2, { httpMethod: 'POST', path: '', authentication: 'headerAuth', responseMode: 'responseNode', options: {} }, { credentials: { httpHeaderAuth: HOOK } }),
    pg('Store alert', 'SELECT soar2.buffer_store($1::json, $2, $3) AS r', "={{ [ JSON.stringify($json.body), $json.headers['x-tenant-id'] || '', $json.headers['x-soar-batch'] || '' ] }}",
      { retryOnFail: true, maxTries: 3, waitBetweenTries: 1000 }),
    N('Answer Wazuh', 'n8n-nodes-base.respondToWebhook', 1.1, { respondWith: 'json', responseBody: '={{ JSON.stringify({ ok: true, stored: $json.r.stored }) }}', options: {} }),
    iff('Nobody sending yet?', '={{ $json.r.kick }}'),
    call('Start sending', ID.buffer),

    kickTrigger(),
    schedule(SWEEP, 'seconds', PIPE.sweep),
    pg('Next batch', 'SELECT soar2.buffer_take($1) AS r', "={{ [ 'buffer-' + $execution.id ] }}"),
    iff('Anything waiting?', '={{ $json.r.go }}'),
    http('Send batch', 'POST', '={{ $json.r.url }}', send, PIPELINE_AUTH.type ? { credentials: { [PIPELINE_AUTH.type]: PIPELINE_AUTH.credential } } : {}),
    pg('Note the result', 'SELECT soar2.buffer_sent($1::jsonb) AS r', "={{ [ JSON.stringify(Object.assign({ status: $json.statusCode, said: String($json.data || '').slice(0, 200), "
      + "error: $json.error ? String($json.error.message || $json.error).slice(0, 300) : '' }, $('Next batch').first().json.r, { batch: undefined })) ] }}"),
    iff('More waiting?', '={{ $json.r.more }}'),
    call('Send the next batch', ID.buffer),
  ];
  for (const n of nodes) if (NOTES[n.name]) Object.assign(n, { notes: NOTES[n.name], notesInFlow: true });
  place(nodes, {
    'Alerts from Wazuh': [0, 60], 'Store alert': [220, 60], 'Answer Wazuh': [440, 60], 'Nobody sending yet?': [660, 60], 'Start sending': [880, 60],
    Kick: [0, 360], [SWEEP]: [0, 520], 'Next batch': [220, 440], 'Anything waiting?': [440, 440], 'Send batch': [660, 420],
    'Note the result': [220, 640], 'More waiting?': [440, 640], 'Send the next batch': [660, 620],
  });
  return { name: NAME.buffer, settings: SETTINGS(PIPE.coreTimeout), nodes,
    connections: wire([
      ['Alerts from Wazuh', 'Store alert', 'Answer Wazuh', 'Nobody sending yet?', 'Start sending'],
      ['Kick', 'Next batch', 'Anything waiting?', 'Send batch', 'Note the result', 'More waiting?', 'Send the next batch'],
    ], [[SWEEP, 'Next batch', 0]]) };
};
