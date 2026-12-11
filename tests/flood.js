// Flood test: far more alerts at once than the pipeline can handle, and then a count: is every single one there?
//   node v2/tests/flood.js                          1,000 alerts from 25 senders at once, one alert per request, no second try (the worst case)
//   node v2/tests/flood.js --alerts=9000 --threads=100
//   node v2/tests/flood.js --alerts=9000 --per=200  200 alerts in each request, as the script on the Wazuh manager does when alerts come fast
//   node v2/tests/flood.js --keep                   keep the test data
// Nothing reaches your Slack, Jira or Wazuh, the AI is left out, and your own incidents are not touched, see live.js.
const http = require('http');
const { execFileSync } = require('child_process');
const live = require('./live.js');

const { N8N, sleep, psql, q, lit, check } = live;
const arg = Object.fromEntries(process.argv.slice(2).map((a) => { const [k, v] = a.replace(/^--/, '').split('='); return [k, v === undefined ? true : v]; }));
const N = Math.max(1, Number(arg.alerts) || 1000);
const THREADS = Math.max(1, Number(arg.threads) || 25);
const PER = Math.max(1, Number(arg.per) || 1);
const num = (x) => Number(x).toLocaleString('en');
const started = () => { try { return execFileSync('docker', ['inspect', '-f', '{{.RestartCount}} {{.State.StartedAt}}', 'soar-n8n'], { encoding: 'utf8' }).trim(); } catch (e) { return ''; } };

const RULES = [['5710', 5, 'sshd: Attempt to login using a non-existent user', ['syslog', 'sshd', 'authentication_failed']], ['31151', 10, 'Multiple web server 400 error codes from same source ip.', ['web', 'accesslog', 'web_scan']],
  ['31103', 7, 'SQL injection attempt.', ['web', 'accesslog', 'attack', 'sql_injection']], ['550', 7, 'Integrity checksum changed.', ['ossec', 'syscheck']], ['5503', 5, 'PAM: User login failed.', ['pam', 'syslog', 'authentication_failed']],
  ['2902', 7, 'New dpkg (Debian Package) installed.', ['syslog', 'dpkg', 'config_changed']], ['87105', 12, 'VirusTotal: Alert - malicious file', ['virustotal']]];
function alert(run, i) {
  const [id, level, description, groups] = RULES[i % RULES.length];
  const ip = '198.18.' + (Math.floor(i / 7) % 250) + '.' + (1 + (i % 250));         // addresses that are reserved for tests
  return { timestamp: new Date().toISOString().replace('Z', '+0000'), id: run.tenant + '.' + i, rule: { id, level, description, groups }, agent: { id: String(900 + (i % 40)), name: run.tenant + '-' + (i % 40) },
    manager: { name: 'flood-test' }, data: { srcip: ip, dstuser: 'user' + (i % 500) }, full_log: 'flood test ' + i + ' from ' + ip + ' ' + 'x'.repeat(200), location: '/var/log/flood' };
}

const codes = {}; const ms = [];
function post(url, headers, body) {                                      // a connection of its own for every request, 15 s patience, no second try
  return new Promise((resolve) => {
    const s = Date.now(); const u = new URL(url);
    const end = (c) => { clearTimeout(timer); codes[c] = (codes[c] || 0) + 1; ms.push(Date.now() - s); resolve(c); };
    const req = http.request({ host: u.hostname, port: u.port, path: u.pathname, method: 'POST', agent: false, headers: { ...headers, 'Content-Length': Buffer.byteLength(body) } },
      (r) => { r.resume(); r.on('end', () => end(r.statusCode)); r.on('error', () => end('broken')); });
    const timer = setTimeout(() => req.destroy(new Error('no answer in 15 s')), 15000);
    req.on('error', (e) => end(e.message.startsWith('no answer') ? e.message : e.code || e.message));
    req.end(body);
  });
}

(async () => {
  const run = live.begin('flood', { ai_enabled: 'false' });
  const url = N8N + '/webhook/' + (await live.triggerPaths()).hook;
  const boot = started();
  const parts = [];
  for (let i = 0; i < N; i += PER) parts.push(Array.from({ length: Math.min(PER, N - i) }, (_, k) => alert(run, i + k)));
  console.log(num(N) + ' alerts in ' + num(parts.length) + ' requests from ' + THREADS + ' senders at once ...');
  let next = 0; let most = 0; let taken = 0;
  const a = Date.now();
  const look = setInterval(() => {
    const w = live.buffered(run).waiting; most = Math.max(most, w);
    process.stdout.write('\r  ' + String(Math.round((Date.now() - a) / 1000)).padStart(4) + ' s: sent ' + num(Math.min(next * PER, N)) + ', waiting in the buffer ' + num(w) + '        ');
  }, 2000);
  await Promise.all(Array.from({ length: THREADS }, async () => { while (next < parts.length) { const p = parts[next++]; if (await post(url, live.headers(run), JSON.stringify(PER === 1 ? p[0] : p)) === 200) taken += p.length; } }));
  const sent = (Date.now() - a) / 1000;
  for (let i = 0; i < 7200 && live.buffered(run).waiting; i++) await sleep(500);
  const all = (Date.now() - a) / 1000;
  clearInterval(look);
  const r = live.buffered(run);
  const different = Number(psql("SELECT count(DISTINCT alert->>'id') FROM soar2.buffer WHERE tenant = " + lit(run.tenant)));
  const rows = Number(psql('SELECT count(*) FROM soar2.alert WHERE tenant_id = ' + lit(run.tenant)));
  ms.sort((x, y) => x - y);
  console.log('\r  sent in ' + sent.toFixed(1) + ' s (' + Math.round(N / sent) + ' a second), answers ' + JSON.stringify(codes) + ', half within ' + ms[ms.length >> 1] + ' ms, the slowest ' + ms[ms.length - 1] + ' ms');
  console.log('  stored ' + num(r.stored) + '; at most ' + num(most) + ' were waiting; the last one was handed to the pipeline after ' + all.toFixed(0) + ' s');
  console.log('  ' + num(r.new) + ' opened an incident, ' + num(r.updated) + ' were added to one, ' + num(r.duplicate) + ' were repeats (only counted), ' + num(r.failed) + ' could not be processed\n');
  const is = (ok, why) => { if (!ok) throw new Error(why); };
  check('every alert was accepted', () => is(taken === N, (N - taken) + ' were not: ' + JSON.stringify(codes)));
  check('every accepted alert is stored, once', () => is(different >= taken && r.stored === different, r.stored + ' rows for ' + different + ' alerts'));
  check('every stored alert was processed', () => is(r.waiting === 0 && r.failed === 0 && r.new + r.updated + r.duplicate === r.stored, JSON.stringify(r)));
  check('the pipeline has exactly those that are no repeats', () => is(rows === r.new + r.updated, rows + ' of ' + (r.new + r.updated)));
  check('n8n did not crash', () => is(started() === boot, 'it was started again meanwhile'));
  if (!arg.keep) process.stdout.write('\nremoving the test data ...');
  live.end(arg.keep);
  console.log(arg.keep ? '\nthe test data stays: tenant ' + run.tenant : ' done');
  console.log('\n' + (live.failures() ? live.failures() + ' FAILURE(S)' : 'FLOOD TEST PASSED: nothing was lost'));
  process.exit(live.failures() ? 1 : 0);
})().catch((e) => live.broke('FLOOD', arg.keep, e));
