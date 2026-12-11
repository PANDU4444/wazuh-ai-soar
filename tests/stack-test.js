#!/usr/bin/env node
// The files of the stack: who may read the secrets, what is open to the network, what the containers may do.
//   node v2/tests/stack-test.js
// Works on copies in a temporary folder; your own .env, the containers and the database are not touched.
const assert = require('assert');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const STACK = path.join(__dirname, '..', 'stack');
const { writeSecret, othersOf } = require(path.join(STACK, 'secret-file.js'));
let failed = 0;
const check = (name, fn) => { try { fn(); console.log('ok   ' + name); } catch (e) { failed++; console.log('FAIL ' + name + '\n     ' + String(e.message).split('\n').slice(0, 8).join('\n     ')); } };
const valuesOf = (file) => Object.fromEntries(fs.readFileSync(file, 'utf8').split(/\r?\n/).filter((l) => /^[A-Z]/.test(l)).map((l) => [l.slice(0, l.indexOf('=')), l.slice(l.indexOf('=') + 1)]));

const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'soar-stack-'));
try {
  if (process.platform === 'win32') execFileSync('icacls', [dir, '/grant', '*S-1-5-11:(OI)(CI)M'], { stdio: 'ignore' });          // like a folder outside the user's own: every account has rights to new files
  else fs.chmodSync(dir, 0o777);
  for (const f of ['make-env.js', 'secret-file.js', '.env.example']) fs.copyFileSync(path.join(STACK, f), path.join(dir, f));
  const env = path.join(dir, '.env');
  const SECRETS = ['POSTGRES_SUPERUSER_PASSWORD', 'N8N_DB_PASSWORD', 'SOAR_DB_PASSWORD', 'N8N_ENCRYPTION_KEY', 'REDIS_PASSWORD'];

  fs.writeFileSync(path.join(dir, 'open.txt'), 'x');
  if (process.platform !== 'win32') fs.chmodSync(path.join(dir, 'open.txt'), 0o666);
  check('the test sees a file that others may read', () => assert.ok((othersOf(path.join(dir, 'open.txt')) || []).length > 0, JSON.stringify(othersOf(path.join(dir, 'open.txt')))));

  const said = execFileSync(process.execPath, [path.join(dir, 'make-env.js')], { encoding: 'utf8' });
  const v = valuesOf(env);
  check('make-env.js: every secret is random and has at least 128 bits, and none of them is shown', () => {
    assert.strictEqual(new Set(SECRETS.map((k) => v[k])).size, SECRETS.length);
    for (const k of SECRETS) { assert.ok((v[k] || '').length >= 32, k); assert.ok(!said.includes(v[k]), k + ' was printed'); }
  });
  check('only you, the system and the administrators may read .env', () => assert.deepStrictEqual(othersOf(env), []));
  const before = fs.readFileSync(env, 'utf8');
  execFileSync(process.execPath, [path.join(dir, 'make-env.js')]);
  check('a second run leaves it unchanged', () => assert.strictEqual(fs.readFileSync(env, 'utf8'), before));

  const old = path.join(dir, 'open.txt');
  writeSecret(old, 'SECRET=1\nü=2\n');
  check('a file that was open to others is closed when it is written, and nothing else stays behind', () => {
    assert.deepStrictEqual(othersOf(old), []);
    assert.strictEqual(fs.readFileSync(old, 'utf8'), 'SECRET=1\nü=2\n');
    assert.deepStrictEqual(fs.readdirSync(dir).sort(), ['.env', '.env.example', 'make-env.js', 'open.txt', 'secret-file.js']);
  });
  check('tune.js and make-env.js write .env in this way only', () => {
    for (const f of ['tune.js', 'make-env.js']) assert.ok(!/fs\.writeFileSync\((?:ENV|file)\b/.test(fs.readFileSync(path.join(STACK, f), 'utf8')), f);
  });
} finally { fs.rmSync(dir, { recursive: true, force: true }); }

const example = valuesOf(path.join(STACK, '.env.example'));
check('a new installation is reached from this computer only, until you open it', () => {
  assert.strictEqual(example.N8N_BIND, '127.0.0.1');
  assert.strictEqual(example.PG_BIND, '127.0.0.1');
});
check('.env.example holds no secret', () => { for (const [k, x] of Object.entries(example)) if (/PASSWORD|KEY$|SECRET|TOKEN/.test(k)) assert.ok(/^change-me/.test(x), k); });

const compose = fs.readFileSync(path.join(STACK, 'docker-compose.yml'), 'utf8');
const services = compose.slice(compose.indexOf('\nservices:'), compose.lastIndexOf('\nvolumes:')).split(/\n(?=  [a-z][\w-]*:\n)/).slice(1).map((t) => [t.trim().split(':')[0], t]);
check('only n8n and the database have a port, each on the address from .env', () => {
  const ports = services.flatMap(([name, t]) => [...t.matchAll(/^\s+- "([^"]+:\d+)"/gm)].map((m) => [name, m[1]]));
  assert.deepStrictEqual(ports.map(([n]) => n).sort(), ['n8n', 'postgres']);
  for (const [n, p] of ports) assert.ok(/^\$\{(N8N|PG)_BIND:/.test(p), n + ': ' + p);
});
check('nobody can leave files in n8n: its forms have no sign-in', () => {
  assert.ok(/^ {2}N8N_FORMDATA_FILE_SIZE_MAX: \$\{N8N_UPLOAD_SIZE_MAX_MB:-0\}$/m.test(compose), 'the setting every n8n process shares, 0 also where .env does not have it yet');
  assert.strictEqual(example.N8N_UPLOAD_SIZE_MAX_MB, '0');
});
check('no container can get more rights than it starts with, and n8n, where workflows run, has none of the special ones', () => {
  assert.deepStrictEqual(services.map(([n]) => n).sort(), ['n8n', 'n8n-worker', 'postgres', 'redis']);
  for (const [n, t] of services) assert.ok(/security_opt: \["no-new-privileges:true"\]/.test(t), n);
  for (const [n, t] of services) if (n.startsWith('n8n')) assert.ok(/cap_drop: \["ALL"\]/.test(t), n);
  assert.ok(!/privileged|docker\.sock|network_mode|pid: host/.test(compose), 'and nothing reaches into the computer');
});
console.log(failed ? '\n' + failed + ' FAILED' : '\nall good');
process.exit(failed ? 1 : 0);
