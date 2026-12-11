// normalize.lib.js: Wazuh webhook payload -> normalized alerts for soar2.ingest().
// Pure (no I/O). Ports v1 "Validate & Parse", "Normalize" and "Extract IOCs" into one place.
// State-dependent decisions (internal networks, allowlist, flood counts, dedup, correlation) happen in SQL.
// Classification rules (Wazuh rule groups per category, description patterns, critical file paths, severity levels,
// limits) come from soar2.config "intake_rules" via opts.rules; this file holds no lists or thresholds of its own.

function compileRules(r) {
  if (!r || typeof r !== 'object') throw new Error('intake rules missing: soar2.config "intake_rules" (apply v2/sql/009_dynamic_config.sql)');
  const need = (k) => {
    if (r[k] === undefined || r[k] === null || r[k] === '') throw new Error('intake_rules.' + k + ' is not set');
    return r[k];
  };
  const set = (k) => new Set([].concat(need(k)).map((x) => String(x).toLowerCase()));
  const re = (k) => new RegExp(need(k), 'i');
  const sev = need('severity_levels');
  return {
    auth: set('auth_groups'), authFail: set('auth_fail_groups'), authOk: set('auth_success_groups'), web: set('web_groups'),
    aws: set('aws_groups'), fim: set('fim_groups'), priv: set('priv_groups'), sys: set('sys_groups'),
    cveGroup: String(need('cve_group_contains')).toLowerCase(), privDesc: re('priv_desc_re'), sysDesc: re('sys_desc_re'),
    newPort: re('new_port_desc_re'), critFim: re('crit_fim_path_re'),
    sev: { critical: Number(sev.critical), high: Number(sev.high), medium: Number(sev.medium) },
    maxIocs: Number(need('max_iocs_per_alert')),
    domain: new RegExp('\\b(?:[a-z0-9-]+\\.)+(?:' + need('domain_tlds') + ')\\b', 'gi'),
  };
}

function dig(o, ...path) {
  let c = o;
  for (const p of path) { if (!c || typeof c !== 'object') return ''; c = c[p]; }
  return c == null ? '' : c;
}
// AWS and some decoders send objects where a string is expected ({name: "..."}): never "[object Object]"
function scalar(v, max) {
  let s = '';
  if (v == null) s = '';
  else if (typeof v === 'object') s = typeof v.name === 'string' ? v.name : '';
  else s = String(v);
  if (s === '[object Object]') s = '';
  return max ? s.slice(0, max) : s;
}

// 53-bit string hash (cyrb53), hex
function cyrb53(str, seed) {
  let h1 = 0xdeadbeef ^ (seed || 0), h2 = 0x41c6ce57 ^ (seed || 0);
  for (let i = 0; i < str.length; i++) {
    const ch = str.charCodeAt(i);
    h1 = Math.imul(h1 ^ ch, 2654435761);
    h2 = Math.imul(h2 ^ ch, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(16);
}

function uuid4() {
  if (typeof crypto !== 'undefined' && crypto && typeof crypto.randomUUID === 'function') return crypto.randomUUID();
  return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, (c) => {
    const r = (Math.random() * 16) | 0;
    return (c === 'x' ? r : ((r & 0x3) | 0x8)).toString(16);
  });
}

function isIpv4(s) {
  const p = String(s).split('.');
  return p.length === 4 && p.every((x) => /^\d{1,3}$/.test(x) && Number(x) <= 255);
}
// syntactic normalization only; Postgres (inet) validates and classifies
function normIp(raw) {
  let s = scalar(raw).trim();
  if (!s) return '';
  if (s[0] === '[' && s[s.length - 1] === ']') s = s.slice(1, -1);
  const pct = s.indexOf('%');
  if (pct !== -1) s = s.slice(0, pct);
  const mapped = /^::ffff:(\d{1,3}(?:\.\d{1,3}){3})$/i.exec(s);
  if (mapped) s = mapped[1];
  if (isIpv4(s)) return s;
  if (s.includes(':') && /^[0-9a-f:.]+$/i.test(s) && s.split(':').length <= 9) return s.toLowerCase();
  return '';
}
// Whether an address is private is NOT decided here: Postgres classifies every IP against the IANA registries and
// your internal networks (soar2.ip_class), and drops non-public IPs from the indicators at ingest.

function isoTs(raw, received) {
  const s = scalar(raw).trim().replace(/([+-]\d{2})(\d{2})$/, '$1:$2');  // Wazuh "+0000" -> "+00:00"
  const t = Date.parse(s);
  return Number.isFinite(t) ? new Date(t).toISOString() : (received || new Date().toISOString());
}

// Postgres keeps neither NUL characters nor half characters (an emoji cut in two) in a text: one of them would make it refuse the whole batch
const ODD = /[\u0000\uD800-\uDFFF]/;
const HALF = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/g;
function clean(v) {
  if (typeof v === 'string') return ODD.test(v) ? v.replace(/\u0000/g, '').replace(HALF, '\uFFFD') : v;
  if (Array.isArray(v)) return v.map(clean);
  if (v && typeof v === 'object') { const o = {}; for (const k of Object.keys(v)) o[k] = clean(v[k]); return o; }
  return v;
}

const isObj = (x) => Boolean(x) && typeof x === 'object' && !Array.isArray(x);
const parsed = (x) => { if (typeof x !== 'string') return x; try { return JSON.parse(x); } catch (e) { return x; } };
// webhook items -> raw Wazuh alerts, and what is none, with the reason (nothing is dropped silently). A request brings one alert, an array of them,
// a batch of the alert buffer [{buffer_id, received_at, tenant, alert}, …], or the legacy {severity,title,...,all_fields} script payload
function unwrap(items) {
  const list = [];
  const skipped = [];
  for (const it of (Array.isArray(items) ? items : [])) {
    const j = it || {};
    const payload = parsed(Object.prototype.hasOwnProperty.call(j, 'body') ? j.body : j);
    for (const x of Array.isArray(payload) ? payload : [payload]) {
      const b = isObj(x) && x.buffer_id !== undefined && x.alert !== undefined ? x : null;
      let a = parsed(b ? b.alert : x);
      if (isObj(a) && !isObj(a.rule) && isObj(a.all_fields)) a = a.all_fields;
      const from = b ? { buffer_id: b.buffer_id, received_at: b.received_at } : {};
      if (isObj(a) && isObj(a.rule)) list.push(Object.assign({ alert: a, headers: b ? { 'x-tenant-id': b.tenant } : j.headers || {} }, from));
      else if (b || (a !== null && a !== undefined && a !== '' && !(isObj(a) && !Object.keys(a).length))) {       // an empty request is only a test
        skipped.push({ buffer_id: from.buffer_id, why: isObj(a) ? 'this is not a Wazuh alert: it has no "rule"' : 'this is not a Wazuh alert: ' + String(JSON.stringify(a)).slice(0, 120) });
      }
    }
  }
  return { list, skipped };
}

function extractIocs(fields, text, rules) {
  const iocs = [];
  const seen = {};
  const add = (value, type) => {
    const v = String(value || '').trim();
    if (v && !seen[v] && iocs.length < rules.maxIocs) { seen[v] = true; iocs.push({ value: v, type }); }
  };
  const ipCands = [fields.src_ip, fields.dst_ip]
    .concat(text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || [])
    .concat(text.match(/(?:[0-9a-fA-F]{1,4}:){2,7}[0-9a-fA-F:.]{1,50}/g) || []);
  for (const raw of ipCands) { const ip = normIp(raw); if (ip) add(ip, 'ip'); }   // classified in Postgres
  for (const h of text.match(/\b[a-fA-F0-9]{64}\b/g) || []) add(h.toLowerCase(), 'sha256');
  for (const h of text.match(/\b[a-fA-F0-9]{40}\b/g) || []) add(h.toLowerCase(), 'sha1');
  for (const h of text.match(/\b[a-fA-F0-9]{32}\b/g) || []) add(h.toLowerCase(), 'md5');
  for (const u of text.match(/https?:\/\/[^\s"'<>]+/g) || []) add(u.slice(0, 300), 'url');
  for (const e of text.match(/\b[\w.+-]+@[\w-]+\.[\w.-]+\b/g) || []) add(e.toLowerCase(), 'email');
  for (const d of text.match(rules.domain) || []) add(d.toLowerCase(), 'domain');
  if (fields.file_path) add(fields.file_path, 'file_path');
  if (fields.cve) add(fields.cve, 'cve');
  return iocs;
}

function normalizeAlert(a, headers, opts, rules, from) {
  const rule = (a.rule && typeof a.rule === 'object') ? a.rule : {};
  const data = (a.data && typeof a.data === 'object') ? a.data : {};
  const agent = (a.agent && typeof a.agent === 'object') ? a.agent : {};
  const syscheck = (a.syscheck && typeof a.syscheck === 'object') ? a.syscheck : {};
  const groups = Array.isArray(rule.groups) ? rule.groups.map(String) : [];
  const gl = groups.map((g) => g.toLowerCase());
  const level = Math.max(0, Math.min(99, parseInt(rule.level, 10) || 0));
  const desc = scalar(rule.description, 500);
  const descL = desc.toLowerCase();
  const fullLog = scalar(a.full_log, 900);

  const srcIp = normIp(data.srcip || dig(data, 'aws', 'sourceIPAddress') || dig(data, 'aws', 'remote_ip')
    || dig(data, 'win', 'eventdata', 'ipAddress'));
  const dstIp = normIp(data.dstip);
  // privilege escalation (sudo, su, pkexec): the account that ACTED is srcuser; dstuser is only the target (usually root).
  // Logins keep dstuser first: there it is the account that was logged into.
  const isPriv = gl.some((g) => rules.priv.has(g)) || rules.privDesc.test(descL);
  const user = scalar((isPriv ? (data.srcuser || data.dstuser) : (data.dstuser || data.srcuser))
    || dig(data, 'aws', 'userIdentity', 'userName')
    || dig(data, 'win', 'eventdata', 'targetUserName')).replace(/\s*\(uid=\d+\)\s*/gi, '').trim().slice(0, 120);
  const filePath = scalar(syscheck.path, 500);
  const url = scalar(data.url, 500);
  const vuln = (data.vulnerability && typeof data.vulnerability === 'object') ? data.vulnerability : {};
  const cve = scalar(vuln.cve, 40);
  const cvss = scalar(dig(vuln, 'cvss', 'cvss3', 'base_score') || dig(vuln, 'score', 'base'), 10);
  const pkg = (scalar(dig(vuln, 'package', 'name')) + ' ' + scalar(dig(vuln, 'package', 'version'))).trim();
  const mitre = (rule.mitre && typeof rule.mitre === 'object') ? rule.mitre : {};
  const mitreIds = (Array.isArray(mitre.id) ? mitre.id : (mitre.id ? [mitre.id] : [])).map(String).slice(0, 10);
  const mitreTech = (Array.isArray(mitre.technique) ? mitre.technique : (mitre.technique ? [mitre.technique] : []))
    .map(String).slice(0, 10);

  // category (state-free part; SQL adds internal_recon, flood and critical)
  const isWeb = gl.some((g) => rules.web.has(g));
  const isAuth = gl.some((g) => rules.auth.has(g));
  const isFim = gl.some((g) => rules.fim.has(g));
  const isCve = Boolean(cve) || gl.some((g) => g.includes(rules.cveGroup));
  const isAws = Boolean(data.aws) || gl.some((g) => rules.aws.has(g));
  const newPort = rules.newPort.test(descL);
  const isSys = newPort || gl.some((g) => rules.sys.has(g)) || rules.sysDesc.test(descL);
  const baseCategory = isAuth ? 'authentication' : isWeb ? 'web_attack' : isFim ? 'fim' : isCve ? 'cve'
    : isPriv ? 'privilege' : isSys ? 'system_change' : isAws ? 'aws' : 'other';
  const severity = level >= rules.sev.critical ? 'critical' : level >= rules.sev.high ? 'high' : level >= rules.sev.medium ? 'medium' : 'low';

  // dedup: one counter per distinct event shape
  let dedupExtra = '';
  if (newPort) {
    const ports = (fullLog.match(/(?:tcp|udp)6?\s+\S+/gi) || []).map((s) => s.replace(/\s+/g, ' ').trim()).sort().join(',');
    dedupExtra = 'ports:' + cyrb53(ports);
  } else if (scalar(dig(data, 'sca', 'check', 'id')) !== '') {
    // SCA fires one rule id for every CIS check: the check id (and result) must be part of the key
    dedupExtra = 'sca:' + scalar(dig(data, 'sca', 'check', 'id')) + ':' + scalar(dig(data, 'sca', 'check', 'result'));
  }
  const agentId = scalar(agent.id, 40);
  const ruleId = scalar(rule.id, 20);
  const dedupKey = ruleId + '|' + agentId + '|' + cyrb53([ruleId, agentId, srcIp, dstIp, user, url, filePath, cve, dedupExtra].join('|'));

  const fields = { src_ip: srcIp, dst_ip: dstIp, file_path: filePath, cve };
  const tenantHdr = scalar((headers || {})['x-tenant-id']).toLowerCase().replace(/[^a-z0-9_-]/g, '').slice(0, 40);

  return {
    alert_id: uuid4(),
    buffer_id: (from || {}).buffer_id,            // from the alert buffer: marked as done there once it is in
    received_at: (from || {}).received_at,
    ts: isoTs(a.timestamp, (from || {}).received_at),
    tenant_id: (opts && opts.tenancy && tenantHdr) ? tenantHdr : 'default',
    rule_id: ruleId,
    rule_level: level,
    rule_desc: desc,
    groups,
    agent_id: agentId,
    agent_name: scalar(agent.name, 120),
    agent_ip: normIp(agent.ip),
    manager: scalar(dig(a, 'manager', 'name'), 120),
    src_ip: srcIp,
    dst_ip: dstIp,
    user,
    file_path: filePath,
    url,
    cve,
    vuln_title: scalar(vuln.title, 200),
    vuln_severity: scalar(vuln.severity, 20),
    vuln_package: pkg.slice(0, 120),
    vuln_cvss: cvss,
    aws_bucket: scalar(dig(data, 'aws', 'bucket'), 200) || scalar(dig(data, 'aws', 'log_info', 's3bucket'), 200),
    aws_error: scalar(dig(data, 'aws', 'error_code'), 80),
    mitre_ids: mitreIds,
    mitre_techniques: mitreTech,
    base_category: baseCategory,
    is_web: isWeb,
    severity,
    flags: {
      auth_success: gl.some((g) => rules.authOk.has(g)),
      auth_failure: gl.some((g) => rules.authFail.has(g)),
      new_port: newPort,
      crit_fim_path: isFim && rules.critFim.test(filePath),
      sca: dedupExtra.startsWith('sca:'),
    },
    dedup_key: dedupKey,
    iocs: extractIocs(fields, fullLog + ' ' + url, rules),
    full_log: fullLog,
  };
}

// entry point used by the Ingest workflow; opts.rules = soar2.config "intake_rules"
function normalizeBatch(items, opts) {
  const o = opts || {};
  const rules = compileRules(o.rules);
  const { list, skipped } = unwrap(items);
  const alerts = [];
  for (const x of list) {                                // an alert this code stumbles over never takes the others with it
    try { alerts.push(clean(normalizeAlert(x.alert, x.headers, o, rules, x))); }
    catch (e) { skipped.push({ buffer_id: x.buffer_id, why: 'it could not be read: ' + String((e && e.message) || e).slice(0, 300) }); }
  }
  return { alerts, skipped: clean(skipped), received: alerts.length + skipped.length, accepted: alerts.length };
}

/* @export */ module.exports = { normalizeBatch, normalizeAlert, unwrap, clean, normIp, cyrb53, extractIocs, compileRules };
