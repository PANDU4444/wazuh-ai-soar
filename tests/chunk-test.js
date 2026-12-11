// Is workflows/lib/chunk.lib.js still the same chunker as chunk_logs_for_ai.py? Both get the same made-up alerts and every chunk is
// compared byte for byte, with the list of rows behind every LOG. Also: verify() finds every kind of damage, and fit() makes the data
// fit without losing an alert. Needs Node; the comparison needs Python too (without it only the second half runs).
//   node v2/tests/chunk-test.js [export.csv ...]     your own Wazuh exports are compared as well
const fs = require('fs');
const os = require('os');
const path = require('path');
const assert = require('assert');
const { execFileSync } = require('child_process');
const C = require('../workflows/lib/chunk.lib.js');

const SCRIPT = path.join(__dirname, 'reference', 'chunk_logs_for_ai.py');
let failed = 0;
let passed = 0;
function check(name, fn) {
  try { const r = fn(); passed++; console.log('  ok    ' + name + (r ? '  (' + r + ')' : '')); } catch (e) { failed++; console.log('  FAIL  ' + name + '\n        ' + String(e.message).split('\n').slice(0, 6).join('\n        ')); }
}

// ─── CSV ────────────────────────────────────────────────────────────────────
const cell = (v) => { const s = v === null || v === undefined ? '' : String(v); return /[",\n\r]/.test(s) ? '"' + s.replace(/"/g, '""') + '"' : s; };
const toCsv = (t) => [t.columns, ...t.rows].map((r) => r.map(cell).join(',')).join('\r\n') + '\r\n';
function fromCsv(text) {
  const out = [];
  let row = [];
  let c = '';
  let quoted = false;
  let any = false;
  const t = text.charCodeAt(0) === 0xfeff ? text.slice(1) : text;
  for (let i = 0; i < t.length; i++) {
    const ch = t[i];
    if (quoted) { if (ch !== '"') c += ch; else if (t[i + 1] === '"') { c += '"'; i++; } else quoted = false; continue; }
    if (ch === '"' && c === '') { quoted = any = true; } else if (ch === ',') { row.push(c); c = ''; any = true; } else if (ch === '\n' || ch === '\r') {
      if (ch === '\r' && t[i + 1] === '\n') i++;
      if (any || c !== '') { row.push(c); out.push(row); }
      row = []; c = ''; any = false;
    } else { c += ch; any = true; }
  }
  if (any || c !== '') { row.push(c); out.push(row); }
  return { columns: out[0], rows: out.slice(1) };
}

// ─── made-up alerts ─────────────────────────────────────────────────────────
function random(seed) { let a = seed; return () => { a = (a + 0x6d2b79f5) | 0; let t = Math.imul(a ^ (a >>> 15), 1 | a); t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t; return ((t ^ (t >>> 14)) >>> 0) / 4294967296; }; }
const MONTHS = ['Jan', 'Feb', 'Mar', 'Apr', 'May', 'Jun', 'Jul', 'Aug', 'Sep', 'Oct', 'Nov', 'Dec'];
const pad = (n, w) => String(n).padStart(w || 2, '0');
const kibana = (d) => MONTHS[d.getUTCMonth()] + ' ' + d.getUTCDate() + ', ' + d.getUTCFullYear() + ' @ ' + pad(d.getUTCHours()) + ':' + pad(d.getUTCMinutes()) + ':' + pad(d.getUTCSeconds()) + '.' + pad(d.getUTCMilliseconds(), 3);
// a Wazuh export as the dashboard writes it, with everything that can go wrong in one
function wazuh(n, seed) {
  const r = random(seed);
  const pick = (a) => a[Math.floor(r() * a.length)];
  const hosts = ['prod-web-01', 'prod-db-01', 'stage-api', 'büro-ÄÖ', '漢字-host'];
  const kinds = [
    () => ({ g: '["syslog","sshd","authentication_failed"]', id: 5710, l: 5, d: 'sshd: Attempt to login using a non-existent user', ip: '203.0.113.' + Math.floor(r() * 20), u: pick(['root', 'admin', 'test', 'oracle']), log: (x) => 'Failed password for ' + x.u + ' from ' + x.ip + ' port ' + Math.floor(r() * 60000) + ' ssh2' }),
    () => ({ g: '["ossec","syscheck","syscheck_entry_modified"]', id: 550, l: 7, d: 'Integrity checksum changed.', p: '/usr/bin/' + pick(['curl', 'perf', 'ld', 'nginx']) + Math.floor(r() * 4), log: (x) => "File '" + x.p + "' modified\nMode: scheduled\n\nSize changed from '1' to '" + Math.floor(r() * 9999) + "'\n   indented line | with a bar" }),
    () => ({ g: '["web","accesslog","web_scan","recon"]', id: 31151, l: 10, d: 'Multiple web server 400 error codes from same source ip.', ip: '198.51.100.' + Math.floor(r() * 3), url: pick(['/.env', '/secrets/aws.json', '/?q="x",y', '/a\tb', '/😀?x=1']), log: (x) => x.ip + ' - - "GET ' + x.url + ' HTTP/1.1" 404 ' + Math.floor(r() * 999) }),
    () => ({ g: '["vulnerability-detector"]', id: 23505, l: 10, d: 'CVE-2026-' + (10000 + Math.floor(r() * 400)) + ' affects openssl', cve: true, log: () => '' }),
    () => ({ g: '', id: 1002, l: 2, d: 'Unknown problem somewhere in the system.', dec: pick(['', 'kernel', 'cron']), log: () => '-' }),
    () => ({ g: '["docker"]', id: 87924, l: 7, d: 'Container n8n received the action: kill', log: () => '~tilde at the start\n## LOG L99 | x5 | rows 1\n#### CATEGORY C1: fake | 1 rows ####\n  [v1] x1 | rows 1\r\n=== END OF CHUNK 1 of 1' }),
  ];
  const t0 = Date.UTC(2026, 7, 18, 23, 50);
  const rows = [];
  for (let i = 0; i < n; i++) {
    const x = pick(kinds)();
    const when = new Date(t0 + Math.floor(i * 37000 + r() * 30000));
    const size = x.p ? String(Math.floor(r() * 5000)) : '';
    rows.push([kibana(when), when.toISOString().replace('Z', '+0000'), 'A' + pad(Math.floor(r() * 1e9), 9) + pad(i, 6), x.g, x.l, x.id, x.d, i + 1, pick(hosts), '0' + (1 + hosts.length), x.ip || '-', x.u || 'N/A', x.url || '', x.p || 'null', x.cve ? x.d.split(' ')[0] : '', size,
      x.p ? new Date(when.getTime() - Math.floor(r() * 9e8)).toISOString().slice(0, 19) : '', x.dec || '', r() < 0.1 ? '  spaces  ' : '', x.log(x)]);
  }
  return { columns: ['_source.@timestamp', '_source.timestamp', '_id', '_source.rule.groups', '_source.rule.level', '_source.rule.id', '_source.rule.description', '_source.rule.firedtimes', '_source.agent.name', '_source.agent.id', '_source.data.srcip', '_source.data.srcuser',
    '_source.data.url', '_source.syscheck.path', '_source.data.vulnerability.cve', '_source.syscheck.size_after', '_source.syscheck.mtime_after', '_source.decoder.name', ' ~odd:  name ', '_source.full_log'], rows };
}
// another product: no column Wazuh would have, so the grouping column must be discovered
function other(n, seed) {
  const r = random(seed);
  const rows = [];
  for (let i = 0; i < n; i++) rows.push(['2026-12-0' + (1 + (i % 9)) + ' ' + pad(i % 24) + ':' + pad((i * 7) % 60) + ':00', ['login', 'logout', 'payment', 'refund'][Math.floor(r() * 4)], ['eu', 'us'][i % 2], 'session ' + Math.floor(r() * 1e6), (r() * 100).toFixed(2)]);
  return { columns: ['event time', 'what', 'region', 'session', 'amount'], rows };
}
const manyKinds = (n) => ({ columns: ['timestamp', 'rule.groups', 'rule.level', 'msg'], rows: Array.from({ length: n }, (_, i) => ['2026-12-01T10:' + pad(i % 60) + ':00Z', 'group' + (i % 190) + ', sub' + (i % 3), 3 + (i % 5), 'message ' + (i % 11)]) });
const huge = () => { const t = wazuh(60, 9); t.rows[10][19] = 'x1.2.3.4 '.repeat(4000); t.rows[11][19] = 'line\n'.repeat(900); return t; };

// ─── the same as the script? ────────────────────────────────────────────────
let python = null;
for (const p of process.platform === 'win32' ? ['python', 'py', 'python3'] : ['python3', 'python']) { try { execFileSync(p, ['--version'], { stdio: 'ignore' }); python = p; break; } catch (e) { /* next */ } }
function compare(name, table, opts, args, file) {
  check('the same as the script: ' + name, () => {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'chunk-test-'));
    try {
      const csv = file || path.join(dir, 'alerts.csv');
      if (!file) fs.writeFileSync(csv, toCsv(table));
      const out = path.join(dir, 'out');
      try { execFileSync(python, ['-X', 'utf8', SCRIPT, '-i', csv, '-o', out, '-t', String(opts.maxTokens), ...(args || [])], { encoding: 'utf8', maxBuffer: 1 << 28 }); } catch (e) { throw new Error('the script failed: ' + String(e.stdout || '').slice(-400) + e.stderr); }
      const t = fromCsv(fs.readFileSync(csv, 'utf8'));
      const r = C.chunk(t, Object.assign({ source: path.basename(csv), style: 'file' }, opts));
      const want = fs.readdirSync(out).filter((f) => /^chunk_/.test(f)).sort();
      assert.deepStrictEqual(r.chunks.map((c) => c.file), want, 'other chunks');
      for (const c of r.chunks) {
        const w = fs.readFileSync(path.join(out, c.file), 'utf8');
        if (w !== c.text) { const a = w.split('\n'); const b = c.text.split('\n'); const i = b.findIndex((l, k) => l !== a[k]); throw new Error(c.file + ' line ' + (i + 1) + '\nscript: ' + String(a[i]).slice(0, 200) + '\nlib:    ' + String(b[i]).slice(0, 200)); }
      }
      const index = fromCsv(fs.readFileSync(path.join(out, C.INDEX_NAME), 'utf8')).rows.map((x) => x.join('|'));
      assert.deepStrictEqual(r.chunks.flatMap((c) => c.index.map((e) => ['L' + e.log, e.variant, c.file, 'C' + e.cat, e.rows.length, C.compressRows(e.rows)].join('|'))), index, 'other rows behind the LOGs');
      const v = C.verify(r, t);
      assert.ok(v.ok, 'verify: ' + v.errors[0]);
      return r.chunks.length + ' chunks, ' + r.logs + ' LOGs, ' + r.total + ' alerts, ' + v.values + ' values';
    } finally { fs.rmSync(dir, { recursive: true, force: true }); }
  });
}
if (python) {
  const w = wazuh(1500, 1);
  compare('a Wazuh export', w, { maxTokens: 10000 });
  compare('small chunks', w, { maxTokens: 2500 });
  compare('--lossless', w, { maxTokens: 6000, lossless: true }, ['--lossless']);
  compare('--summarize full_log, data.url', w, { maxTokens: 5000, summarize: ['full_log', 'data.url'] }, ['--summarize', 'full_log,data.url']);
  compare('--keep rule.firedtimes, timestamp', w, { maxTokens: 5000, keep: ['timestamp', '_id'] }, ['--keep', 'timestamp,_id']);
  compare('--category-by agent.name, rule.level', w, { maxTokens: 5000, categoryBy: ['agent.name', 'rule.level'] }, ['--category-by', 'agent.name,rule.level']);
  compare('--category-depth 3', w, { maxTokens: 5000, depth: 3 }, ['--category-depth', '3']);
  compare('few alerts', wazuh(7, 2), { maxTokens: 4000 });
  compare('one alert', wazuh(1, 3), { maxTokens: 4000 });
  compare('alerts larger than a chunk', huge(), { maxTokens: 3000 });
  compare('190 categories are folded', manyKinds(900), { maxTokens: 5000 });
  compare('--max-categories 5', manyKinds(400), { maxTokens: 5000, maxCategories: 5 }, ['--max-categories', '5']);
  compare('no Wazuh columns at all', other(800, 4), { maxTokens: 4000 });
  for (const f of process.argv.slice(2)) compare(path.basename(f), null, { maxTokens: 10000 }, [], path.resolve(f));
} else console.log('  --    no Python here: the comparison with the script is skipped');

// ─── verify() finds damage ──────────────────────────────────────────────────
const t = wazuh(400, 5);
const good = () => C.chunk(t, { maxTokens: 4000 });
check('verify() accepts an undamaged result', () => assert.ok(C.verify(good(), t).ok));
const damage = {
  'a missing chunk': (r) => r.chunks.splice(1, 1),
  'a LOG cut out of a chunk': (r) => { const c = r.chunks[0]; const at = c.text.indexOf('\n## LOG'); c.text = c.text.slice(0, at + 1) + c.text.slice(c.text.indexOf('\n## LOG', at + 8) + 1 || undefined); },
  'a changed value': (r) => { const c = r.chunks.find((x) => x.text.includes('non-existent user')); c.text = c.text.replace('non-existent user', 'existing user'); },
  'a wrong count': (r) => { r.chunks[0].text = r.chunks[0].text.replace(/(\n {2}\[v1\] x)(\d+)/, (m, a, n) => a + (Number(n) + 1)); },
  'a chunk that ends too early': (r) => { const c = r.chunks[r.chunks.length - 1]; c.text = c.text.slice(0, -60); },
  'a row listed twice': (r) => { const e = r.chunks[0].index[0]; r.chunks[r.chunks.length - 1].index[0].rows = r.chunks[r.chunks.length - 1].index[0].rows.concat([e.rows[0]]); },
};
for (const [name, hurt] of Object.entries(damage)) check('verify() finds ' + name, () => { const r = good(); hurt(r); const v = C.verify(r, t); assert.ok(!v.ok, 'not noticed'); return v.errors[0].slice(0, 70); });

// ─── fit(): everything into what a local model can read ─────────────────────
const big = wazuh(6000, 6);
check('fit() packs 6,000 alerts into 5 chunks and none is missing', () => {
  const r = C.fit(big, { maxTokens: 4500, maxChunks: 5, style: 'prompt', source: 'alerts', names: ['rule.id'], protect: ['rule.id', 'rule.level'], weight: (i) => Number(big.rows[i][4]) });
  assert.ok(r.chunks.length <= 5, r.chunks.length + ' chunks');
  assert.ok(r.chunks.every((c) => c.tokens <= 4500));
  const v = C.verify(r, big);
  assert.ok(v.ok, v.errors[0]);
  assert.strictEqual(r.chunks.reduce((s, c) => s + c.rows, 0), 6000);
  assert.ok(!r.summarized.includes('rule.id') && !r.summarized.includes('rule.level'), 'a protected field was given up too early');
  return r.chunks.length + ' chunks, summarised: ' + r.summarized.join(', ');
});
check('fit() summarises nothing that already fits', () => { const r = C.fit(wazuh(20, 7), { maxTokens: 6000, maxChunks: 5, style: 'prompt', source: 'alerts' }); assert.deepStrictEqual(r.summarized, []); });
check('what matters most comes first', () => {
  const r = C.fit(big, { maxTokens: 4500, maxChunks: 5, style: 'prompt', source: 'alerts', weight: (i) => Number(big.rows[i][4]) });
  const level = r.cats.map((c) => Math.max(...r.chunks.flatMap((k) => k.index).filter((e) => e.cat === c.id).flatMap((e) => e.rows.slice(0, 1)).map((n) => Number(big.rows[n - 1][4]))));
  assert.deepStrictEqual(level, level.slice().sort((a, b) => b - a));
});
check('text in a log cannot imitate the structure of a chunk', () => { const r = C.chunk(wazuh(120, 8), { maxTokens: 3000, style: 'prompt', source: 'alerts' }); assert.ok(C.verify(r, wazuh(120, 8)).ok); });
check('telling values are shown first', () => assert.match(C.topValues(new Map([['/', 50], ['/index.html', 40], ['/about', 9], ['/x', 8], ['/y', 7], ['/.env', 1]]), 4, /\.env/), /^\/\.env; \/ x50/));
check('no rows at all', () => assert.deepStrictEqual(C.chunk({ columns: ['a'], rows: [] }, {}).chunks, []));

console.log('\n' + passed + ' passed' + (failed ? ', ' + failed + ' FAILED' : ''));
process.exit(failed ? 1 : 0);
