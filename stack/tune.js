// Capacity tuning for the SOAR stack, for any size of installation (method: the soar-capacity-tuning reference).
// You give it the memory the whole stack may use; it works out every container's limits, the n8n heaps, how many
// executions run in parallel, how many n8n workers to run, and how fast the pipeline feeds itself.
//
//   node tune.js                      size for THIS machine (what Docker has, minus the host's needs), write .env, print the plan
//   node tune.js --budget=8192        size for a fixed amount of memory for the stack, in MiB (e.g. a small office: 4096)
//   node tune.js --mode=auto|single|workers
//                                     single  = one n8n container (small installs)
//                                     workers = n8n main + N workers + Redis (n8n queue mode: uses every CPU core)
//                                     auto    = single below MODEL.workers.minBudgetMiB, workers above (default)
//   node tune.js --workers=N          force the number of workers (workers mode)
//   node tune.js --cpus=N             CPU cores to plan for (default: what Docker has)
//   node tune.js --json               print the plan as JSON and change nothing (the SOAR Control Panel uses this)
//   node tune.js --dry-run            print the plan and change nothing
//   node tune.js --again              the same size as last time: only adds settings a newer version needs
//   node tune.js --feed               only tells the pipeline's database how much to do at once, for the size in .env (a new database does not know it yet)
//   node tune.js --audit              compare the running containers with .env
// Detection can be skipped by giving it: --docker-mem=MiB --host-mem=MiB --ollama=MiB --ssd=1|0 (and --cpus).
// Other overrides (MiB): --host-reserve=N --vm-reserve=N
//
// Invariant enforced (from the reference): in every n8n container, main heap + task-runner heap <= 70% of its memory
// limit, because both Node processes also need 150-300 MiB outside the heap and the kernel kills the container before
// V8 collects. Writing changes only the capacity block in .env (plus REDIS_PASSWORD once, never printed) and the
// pipeline's stage parallelism in the database. Applying needs `docker compose up -d`, which keeps every volume.
const crypto = require('crypto');
const { writeSecret } = require('./secret-file');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { execFileSync } = require('child_process');

const ENV = path.join(__dirname, '.env');
const START = '# >>> capacity (written by tune.js; rerun it after hardware or workload changes)';
const END = '# <<< capacity';
const MiB = 1024 * 1024;
const args = Object.fromEntries(process.argv.slice(2).map((a) => { const [k, v] = a.replace(/^--/, '').split('='); return [k, v === undefined ? true : v]; }));
const num = (v) => (v === undefined || v === true || v === '' ? undefined : Number(v));
const clamp = (v, lo, hi) => Math.max(lo, Math.min(hi, v));
const down = (v, step) => Math.floor(v / step) * step;

// The method's numbers, in one place (the reference's measurements and rules of thumb).
const MODEL = {
  heap: { node: 0.45, runner: 0.25 },            // of each n8n container's limit: 70% together (the invariant)
  execBaseMiB: 350, execMiB: 100,                // an n8n process: ~350 MiB baseline + ~100 MiB per parallel execution
  minBudgetMiB: 1536,
  hostReserve: { share: 0.2, minMiB: 4096 },     // the host OS and its apps (Windows, browser, ...)
  vmReserveMiB: 1024,                            // the Docker VM's kernel and dockerd
  single: { pgShare: 0.25, pgMin: 512, pgMax: 8192, n8nShare: 0.5, n8nMin: 1024, n8nMax: 16384, concMax: 50, cpuConc: 2 },
  workers: {
    minBudgetMiB: 6144,                          // below this, one container is cheaper than main + workers + Redis
    redisShare: 0.04, redisMin: 256, redisMax: 1024, redisMaxmemory: 0.75,   // maxmemory below the limit (fork, fragmentation)
    pgShare: 0.2, pgMin: 768, pgMax: 8192,
    // main only takes webhooks, runs triggers and enqueues. But every alert goes through its heap, so it gets more of it than
    // of the runner's, which only helps in the editor (measured: 9,000 alerts from 100 senders at once need up to 370 MiB)
    mainShare: 0.12, mainMin: 1280, mainMax: 3072, mainHeap: { node: 0.5, runner: 0.2 },
    spare: 0.06,                                                          // of what is left for workers: headroom
    workerMinMiB: 1536, workerMaxMiB: 8192, cpusPerWorker: 2, maxWorkers: 16, concMax: 32,
  },
  // pipeline stages whose parallel batches follow the parallel executions (the reference: the feed must match the
  // concurrency, or slots sit idle). Not here: triage (the GPU sets its pace) and respond (one approval at a time).
  feed: { enrich: { per: 6, min: 2, max: 16, batch: 10 }, decide: { per: 6, min: 2, max: 16, batch: 20 },
          notify: { per: 12, min: 1, max: 4, batch: 20 }, case: { per: 12, min: 1, max: 4, batch: 10 } },
  // measured on this stack: the 330-alert burst test drained at ~550 alerts/min with 44 parallel executions
  alertsPerExecPerMin: 12.5,
};

// a Docker that hangs must not hold this up: after a while its answer counts as none
const LIMIT = { timeout: 30000, killSignal: 'SIGKILL' };
function sh(cmd, argv) { try { return execFileSync(cmd, argv, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'], ...LIMIT }).trim(); } catch (e) { return ''; } }
async function getJson(url) { try { const r = await fetch(url, { signal: AbortSignal.timeout(3000) }); return r.ok ? r.json() : null; } catch (e) { return null; } }
function readEnvKeys() {
  const o = {};
  if (!fs.existsSync(ENV)) return o;
  for (const l of fs.readFileSync(ENV, 'utf8').split(/\r?\n/)) { const i = l.indexOf('='); if (i > 0 && !l.startsWith('#')) o[l.slice(0, i)] = l.slice(i + 1).trim(); }
  return o;
}

// what was asked for the last time, as arguments: the same size comes out again
function sameAsLastTime() {
  const env = readEnvKeys();
  if (!env.SOAR_CAPACITY_BUDGET_MB) throw new Error('no size in .env yet: run node tune.js first');
  Object.assign(args, { budget: env.SOAR_CAPACITY_BUDGET_MB, cpus: env.SOAR_CAPACITY_CPUS, mode: env.SOAR_CAPACITY_MODE || 'auto' });
  if (env.SOAR_CAPACITY_WORKERS && env.SOAR_CAPACITY_WORKERS !== 'auto') args.workers = env.SOAR_CAPACITY_WORKERS;
  return env.SOAR_CAPACITY_GIVEN || 'yes';
}

async function detect() {
  if (num(args['docker-mem']) !== undefined) {                     // given by the caller: no probing
    const mem = num(args['docker-mem']);
    return { host: { mem: num(args['host-mem']) ?? mem, cpus: num(args.cpus) ?? os.cpus().length },
             docker: { mem, cpus: num(args.cpus) ?? os.cpus().length }, ollama: num(args.ollama) ?? 0, ssd: args.ssd !== '0' };
  }
  const host = { mem: Math.round(os.totalmem() / MiB), cpus: os.cpus().length };
  const info = sh('docker', ['info', '--format', '{{.MemTotal}} {{.NCPU}}']).split(' ');
  const docker = { mem: Math.round(Number(info[0] || 0) / MiB) || host.mem, cpus: Number(info[1]) || host.cpus };
  // the local model lives on the host (Ollama on Windows): its memory is not available to Docker
  let ollama = num(args.ollama);
  if (ollama === undefined) {
    const model = sh('docker', ['exec', 'soar-postgres', 'psql', '-U', 'soar', '-d', 'soar', '-At', '-c',
      "SELECT string_agg(DISTINCT model, ',') FROM soar2.ai_model WHERE enabled"]).split(',').filter(Boolean);
    const ps = await getJson('http://127.0.0.1:11434/api/ps');
    const tags = await getJson('http://127.0.0.1:11434/api/tags');
    const loaded = ((ps && ps.models) || []).reduce((n, m) => n + m.size, 0);
    // planned: every enabled model resident at once, x1.25 for KV cache and runtime
    const planned = ((tags && tags.models) || []).filter((m) => model.includes(m.name)).reduce((n, m) => n + m.size * 1.25, 0);
    ollama = Math.round(Math.max(loaded, planned) / MiB);
  }
  const ssd = /SSD/i.test(sh('powershell', ['-NoProfile', '-Command', '(Get-PhysicalDisk | Select-Object -ExpandProperty MediaType) -join ","']))
    || process.platform !== 'win32';
  return { host, docker, ollama, ssd };
}

// one n8n process: heaps inside the invariant, parallel executions from what is left
function n8nSizes(memMiB, concMax, heap = MODEL.heap) {
  const node = down(memMiB * heap.node, 64);
  const runner = down(memMiB * heap.runner, 64);
  const conc = clamp(Math.floor((memMiB - MODEL.execBaseMiB) / MODEL.execMiB), 2, concMax);
  return { mem: memMiB, node, runner, conc, heapPct: Math.round(((node + runner) / memMiB) * 100) };
}

function plan(d) {
  const hostReserve = num(args['host-reserve']) ?? Math.max(MODEL.hostReserve.minMiB, Math.round(d.host.mem * MODEL.hostReserve.share));
  const vmReserve = num(args['vm-reserve']) ?? MODEL.vmReserveMiB;
  const fromVm = d.docker.mem - vmReserve;
  const fromHost = d.host.mem - hostReserve - d.ollama;
  const fitted = Math.min(fromVm, fromHost);
  const budget = Math.round(num(args.budget) ?? Math.max(MODEL.minBudgetMiB, fitted));
  const cpus = Math.max(1, Math.round(num(args.cpus) ?? d.docker.cpus));
  const warnings = [];
  if (budget < MODEL.minBudgetMiB) {
    return { error: `At least ${MODEL.minBudgetMiB} MiB (1.5 GiB) is needed for the stack; ${budget} MiB is too little.`, budget };
  }
  if (num(args.budget) !== undefined && budget > fromVm) {
    warnings.push(`Docker can only give about ${Math.max(0, fromVm)} MiB (it has ${d.docker.mem} MiB): raise Docker's memory (Docker Desktop → Settings → Resources) or choose less.`);
  }
  const wantMode = String(args.mode || 'auto');
  const mode = wantMode === 'auto' ? (budget >= MODEL.workers.minBudgetMiB ? 'workers' : 'single') : (wantMode === 'workers' ? 'workers' : 'single');
  if (mode === 'workers' && budget < MODEL.workers.minBudgetMiB) {
    warnings.push(`Workers need main + Redis + workers; with less than ${MODEL.workers.minBudgetMiB} MiB one container usually does more.`);
  }
  const ssdCost = d.ssd ? '1.1' : '4';
  const ssdIo = d.ssd ? '200' : '2';
  let pgMem, main, workers = 0, worker = n8nSizes(MODEL.workers.workerMinMiB, MODEL.workers.concMax), redis = MODEL.workers.redisMin;
  if (mode === 'single') {
    const S = MODEL.single;
    pgMem = down(clamp(budget * S.pgShare, S.pgMin, S.pgMax), 64);
    main = n8nSizes(down(clamp(budget * S.n8nShare, S.n8nMin, S.n8nMax), 64), S.concMax);
    main.conc = Math.min(main.conc, cpus * S.cpuConc);
  } else {
    const W = MODEL.workers;
    redis = down(clamp(budget * W.redisShare, W.redisMin, W.redisMax), 64);
    pgMem = down(clamp(budget * W.pgShare, W.pgMin, W.pgMax), 64);
    main = n8nSizes(down(clamp(budget * W.mainShare, W.mainMin, W.mainMax), 64), MODEL.single.concMax, W.mainHeap);
    const pool = down((budget - redis - pgMem - main.mem) * (1 - W.spare), 64);
    const byCpu = Math.max(1, Math.floor(cpus / W.cpusPerWorker));
    const byMem = Math.max(1, Math.floor(pool / W.workerMinMiB));
    workers = num(args.workers) !== undefined ? clamp(Math.round(num(args.workers)), 1, 64) : clamp(Math.min(byCpu, byMem), 1, W.maxWorkers);
    worker = n8nSizes(down(Math.min(pool / workers, W.workerMaxMiB), 64), W.concMax);
    if (worker.mem < 1024) warnings.push(`Each worker would get only ${worker.mem} MiB: use fewer workers or more memory.`);
    if (num(args.workers) !== undefined && workers > byCpu) warnings.push(`${workers} workers on ${cpus} CPU cores: they will compete for CPU (about ${byCpu} fit).`);
  }
  const parallel = mode === 'single' ? main.conc : workers * worker.conc;
  const pool = (c) => String(clamp(Math.ceil(c / 4), 2, 10));
  const instances = mode === 'single' ? [main.conc] : [main.conc, ...Array(workers).fill(worker.conc)];
  const pgConn = clamp(parallel * 2 + 30 + instances.reduce((n, c) => n + Number(pool(c)), 0), 50, 500);
  const total = pgMem + main.mem + (mode === 'workers' ? redis + workers * worker.mem : 0);
  if (budget - total < 256) warnings.push(`Only ${budget - total} MiB is left over for Docker's own needs: consider a little more memory.`);
  const wCpus = mode === 'workers' ? Math.max(1, Math.floor(((cpus * 0.75) / workers) * 10) / 10) : 1;
  const v = {
    // what was asked for (so the Control Panel can show it again); compose does not read these
    SOAR_CAPACITY_BUDGET_MB: String(budget),
    SOAR_CAPACITY_CPUS: String(cpus),
    SOAR_CAPACITY_MODE: wantMode === 'workers' || wantMode === 'single' ? wantMode : 'auto',
    SOAR_CAPACITY_WORKERS: num(args.workers) !== undefined ? String(workers) : 'auto',
    SOAR_CAPACITY_GIVEN: num(args.budget) !== undefined ? 'yes' : 'no',
    N8N_EXECUTIONS_MODE: mode === 'workers' ? 'queue' : 'regular',
    COMPOSE_PROFILES: mode === 'workers' ? 'queue' : '',
    N8N_BINARY_DATA_MODE: mode === 'workers' ? 'database' : 'filesystem',   // workers share binary data through the database
    N8N_MEM_LIMIT: main.mem + 'm',
    N8N_CPUS: String(Math.max(1, Math.round(cpus * (mode === 'workers' ? 0.25 : 0.75)))),
    N8N_NODE_HEAP_MB: String(main.node),
    N8N_RUNNERS_HEAP_MB: String(main.runner),
    N8N_CONCURRENCY: String(main.conc),
    N8N_DB_POOL_SIZE: pool(main.conc),
    N8N_WORKERS: String(workers),
    N8N_WORKER_MEM_LIMIT: worker.mem + 'm',
    N8N_WORKER_CPUS: String(wCpus),
    N8N_WORKER_NODE_HEAP_MB: String(worker.node),
    N8N_WORKER_RUNNERS_HEAP_MB: String(worker.runner),
    N8N_WORKER_CONCURRENCY: String(worker.conc),
    N8N_WORKER_DB_POOL_SIZE: pool(worker.conc),
    REDIS_MEM_LIMIT: redis + 'm',
    REDIS_MAXMEMORY: down(redis * MODEL.workers.redisMaxmemory, 64) + 'mb',
    PG_MEM_LIMIT: pgMem + 'm',
    PG_CPUS: String(Math.max(1, Math.round(cpus * 0.5))),
    PG_SHM_SIZE: down(clamp(pgMem / 4, 128, 1024), 64) + 'm',
    PG_SHARED_BUFFERS: down(pgMem * 0.25, 16) + 'MB',
    PG_EFFECTIVE_CACHE_SIZE: down(pgMem * 0.7, 16) + 'MB',
    PG_MAINTENANCE_WORK_MEM: down(clamp(pgMem / 16, 64, 1024), 16) + 'MB',
    PG_WORK_MEM: clamp(Math.floor((pgMem * 0.25) / pgConn), 4, 64) + 'MB',
    PG_MAX_CONNECTIONS: String(pgConn),
    PG_MAX_WAL_SIZE: down(clamp(pgMem, 1024, 4096), 256) + 'MB',
    PG_RANDOM_PAGE_COST: ssdCost,
    PG_EFFECTIVE_IO_CONCURRENCY: ssdIo,
  };
  const stages = {};
  for (const [stage, f] of Object.entries(MODEL.feed)) stages[stage] = { max_inflight: clamp(Math.round(parallel / f.per), f.min, f.max), batch_size: f.batch };
  const containers = [{ name: mode === 'workers' ? 'n8n main' : 'n8n', count: 1, mem: main.mem, node: main.node, runner: main.runner, heapPct: main.heapPct,
    conc: mode === 'workers' ? 0 : main.conc, cpus: Number(v.N8N_CPUS) }];
  if (mode === 'workers') {
    containers.push({ name: 'n8n worker', count: workers, mem: worker.mem, node: worker.node, runner: worker.runner, heapPct: worker.heapPct, conc: worker.conc, cpus: wCpus });
    containers.push({ name: 'redis (queue)', count: 1, mem: redis, cpus: 0 });
  }
  containers.push({ name: 'database', count: 1, mem: pgMem, cpus: Number(v.PG_CPUS) });
  return { mode, budget, cpus, fitted, fromVm, fromHost, hostReserve, vmReserve, detected: d, v, stages, containers, total,
    spare: budget - total, parallel, workers, alertsPerMin: Math.round(parallel * MODEL.alertsPerExecPerMin), warnings,
    invariantOk: containers.every((c) => c.heapPct === undefined || c.heapPct <= 70) };
}

function writeBlock(v, d, p) {
  const stamp = new Date().toISOString().slice(0, 16).replace('T', ' ');
  const block = [START,
    '# ' + stamp + ': ' + (p.mode === 'workers' ? `n8n main + ${p.workers} workers` : 'one n8n container') + ', '
      + (p.budget / 1024).toFixed(1) + ' GiB for the stack, ' + p.cpus + ' CPUs (Docker VM ' + (d.docker.mem / 1024).toFixed(1)
      + ' GiB, host ' + (d.host.mem / 1024).toFixed(1) + ' GiB, local model ' + (d.ollama / 1024).toFixed(1) + ' GiB)',
    ...Object.entries(v).map(([k, val]) => k + '=' + val), END].join('\n');
  let text = fs.existsSync(ENV) ? fs.readFileSync(ENV, 'utf8') : '';
  const re = new RegExp(START.replace(/[.*+?^${}()|[\]\\]/g, '\\$&') + '[\\s\\S]*?' + END.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'));
  text = text.replace(re, '');                                                   // the previous block
  const keys = new Set(Object.keys(v));
  text = text.split(/\r?\n/).filter((l) => !keys.has(l.slice(0, Math.max(0, l.indexOf('='))))).join('\n');   // loose copies
  if (!/^REDIS_PASSWORD=/m.test(text)) {                                         // the queue's password: once, never printed
    text = text.replace(/\s*$/, '\n') + 'REDIS_PASSWORD=' + crypto.randomBytes(24).toString('base64url') + '\n';
  }
  writeSecret(ENV, text.replace(/\s*$/, '\n\n') + block + '\n');
}

function writeStages(stages) {
  const sql = Object.entries(stages).map(([s, x]) => `UPDATE soar2.stage SET max_inflight = ${x.max_inflight}, batch_size = ${x.batch_size} WHERE stage = '${s}';`).join('\n');
  try {
    execFileSync('docker', ['exec', '-i', 'soar-postgres', 'psql', '-v', 'ON_ERROR_STOP=1', '-U', 'soar', '-d', 'soar', '-q'], { input: sql, stdio: ['pipe', 'ignore', 'pipe'], ...LIMIT });
    return true;
  } catch (e) {
    return false;
  }
}

// non-secret settings missing from .env (pipeline schedules, paths, images) are copied from .env.example,
// which documents every setting; secrets ("change-me") are left to make-env.js
function syncFromExample() {
  const exFile = path.join(__dirname, '.env.example');
  if (!fs.existsSync(exFile)) return [];
  const have = readEnvKeys();
  const capacity = new Set(Object.keys(plan({ host: { mem: 8192, cpus: 4 }, docker: { mem: 8192, cpus: 4 }, ollama: 0, ssd: true }).v));
  const add = [];
  for (const l of fs.readFileSync(exFile, 'utf8').split(/\r?\n/)) {
    const i = l.indexOf('=');
    if (i <= 0 || l.startsWith('#')) continue;
    const k = l.slice(0, i);
    const val = l.slice(i + 1).trim();
    if (have[k] !== undefined || capacity.has(k) || /change-me/i.test(val)) continue;
    add.push(k + '=' + val);
  }
  if (add.length) fs.appendFileSync(ENV, '\n# added by tune.js from .env.example\n' + add.join('\n') + '\n');
  return add.map((l) => l.slice(0, l.indexOf('=')));
}

function audit(envKeys) {
  console.log('\naudit: running containers vs .env');
  const workers = sh('docker', ['ps', '--filter', 'label=com.docker.compose.service=n8n-worker', '--format', '{{.Names}}']).split(/\s+/).filter(Boolean);
  const rows = [['soar-n8n', 'N8N_MEM_LIMIT', ['N8N_NODE_HEAP_MB', 'N8N_RUNNERS_HEAP_MB']], ['soar-postgres', 'PG_MEM_LIMIT', []], ['soar-redis', 'REDIS_MEM_LIMIT', []],
    ...workers.map((w) => [w, 'N8N_WORKER_MEM_LIMIT', ['N8N_WORKER_NODE_HEAP_MB', 'N8N_WORKER_RUNNERS_HEAP_MB']])];
  for (const [svc, memKey, heapKeys] of rows) {
    const ins = sh('docker', ['inspect', '--format', '{{.HostConfig.Memory}} {{.RestartCount}} {{.State.OOMKilled}}', svc]).split(' ');
    if (!ins[0]) continue;
    const use = sh('docker', ['stats', '--no-stream', '--format', '{{.MemUsage}}', svc]);
    const limit = Number(ins[0] || 0) / MiB;
    const want = parseInt(envKeys[memKey] || '0', 10);
    const heaps = heapKeys.reduce((n, k) => n + Number(envKeys[k] || 0), 0);
    const pct = want ? Math.round((heaps / want) * 100) : 0;
    console.log('  ' + svc.padEnd(22) + ' limit ' + (limit ? Math.round(limit) + ' MiB' : 'none').padEnd(10) + ' .env ' + (want ? want + ' MiB' : '-').padEnd(10)
      + ' using ' + (use || '?').padEnd(22) + (heapKeys.length ? ' heaps ' + heaps + ' MiB = ' + pct + '% of limit ' + (pct <= 70 ? 'ok' : 'OVER 70%') : '')
      + '  restarts ' + (ins[1] || '?') + ' oom ' + (ins[2] || '?') + (want && Math.round(limit) !== want ? '  -> recreate: docker compose up -d' : ''));
  }
}

(async () => {
  if (args.audit) { audit(readEnvKeys()); return; }
  const given = args.again || args.feed ? sameAsLastTime() : '';
  const d = args.feed ? { host: { mem: 0, cpus: 1 }, docker: { mem: 0, cpus: 1 }, ollama: 0, ssd: true } : await detect();
  const p = plan(d);
  if (given) p.v && (p.v.SOAR_CAPACITY_GIVEN = given);
  if (args.json) { console.log(JSON.stringify(p)); return; }
  if (p.error) { console.error(p.error); process.exit(1); }
  if (args.feed) {
    if (!writeStages(p.stages)) { console.error('the database is not running, or has no pipeline in it yet'); process.exit(1); }
    console.log('pipeline feed saved in the database: ' + Object.entries(p.stages).map(([s, x]) => `${s} ${x.max_inflight}x${x.batch_size}`).join(', '));
    return;
  }
  console.log('host ' + (d.host.mem / 1024).toFixed(1) + ' GiB / ' + d.host.cpus + ' CPUs · Docker VM ' + (d.docker.mem / 1024).toFixed(1) + ' GiB / '
    + d.docker.cpus + ' CPUs · local model needs ' + (d.ollama / 1024).toFixed(1) + ' GiB · disk ' + (d.ssd ? 'SSD' : 'HDD'));
  console.log('budget ' + p.budget + ' MiB' + (num(args.budget) !== undefined ? ' (given)' : ' = min(Docker VM - ' + p.vmReserve + ' reserve = ' + p.fromVm
    + ', host - ' + p.hostReserve + ' reserve - model = ' + p.fromHost + ')') + ' · ' + p.cpus + ' CPUs');
  console.log('mode: ' + (p.mode === 'workers' ? `n8n main + ${p.workers} workers (queue mode, Redis)` : 'one n8n container') + ' · '
    + p.parallel + ' executions in parallel · roughly ' + p.alertsPerMin + ' alerts/min');
  for (const c of p.containers) {
    console.log('  ' + (c.count > 1 ? c.count + ' x ' : '') + c.name.padEnd(16) + String(c.mem).padStart(6) + ' MiB'
      + (c.heapPct !== undefined ? `  heaps ${c.node} + ${c.runner} MiB = ${c.heapPct}% (<= 70%: ${c.heapPct <= 70 ? 'ok' : 'VIOLATED'})` : '')
      + (c.conc ? `  ${c.conc} in parallel` : ''));
  }
  console.log('allocated ' + p.total + ' MiB of ' + p.budget + ', ' + p.spare + ' MiB spare · pipeline feed: '
    + Object.entries(p.stages).map(([s, x]) => `${s} ${x.max_inflight}x${x.batch_size}`).join(', '));
  for (const w of p.warnings) console.log('  ! ' + w);
  if (!p.invariantOk) { console.error('refusing to write: heap invariant violated'); process.exit(1); }
  if (args['dry-run']) { console.log('\n(dry run: nothing changed)'); return; }
  writeBlock(p.v, d, p);
  const added = syncFromExample();
  if (added.length) console.log('added missing settings from .env.example: ' + added.join(', '));
  console.log(writeStages(p.stages) ? 'pipeline feed saved in the database.' : 'pipeline feed not saved: the database is not there yet ("node tune.js --feed" does it once it is).');
  console.log('\n.env capacity block updated. Apply: docker compose up -d   (recreates only the containers whose settings changed; volumes are kept)');
})().catch((e) => { console.error('tune failed: ' + e.message); process.exit(1); });
