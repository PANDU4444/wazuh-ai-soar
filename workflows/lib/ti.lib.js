// ti.lib.js: threat-intel lookups for the Enrich stage. Pure (no I/O).
// planLookups() turns enrich contexts into one HTTP request item per provider lookup (plus a "finish" item per batch);
// readResponse() turns a provider's HTTP response into soar2.ioc cache rows.
// Which providers exist, their endpoints, the indicator types they take, cache lifetimes, daily-cap keys, timeouts and
// how their answers are scored all come from soar2.config "ti_settings". Every provider is used: one whose key is
// rejected (HTTP 401/403, e.g. its n8n credential is still a placeholder) is parked for ti_auth_retry_sec and then
// tried again, so setting the credential in n8n is all it takes to switch a provider on.
// Each request item carries everything its HTTP node and readResponse need, so the workflow holds no values of its own.

function arr(v) { return Array.isArray(v) ? v : []; }
function num(v, d) { const n = Number(v); return Number.isFinite(n) ? n : (d === undefined ? 0 : d); }
const MEMO = new Map();
function settings(cfg) {
  const raw = (cfg || {}).ti_settings;
  if (!raw) throw new Error('soar2.config "ti_settings" is not set (apply v2/sql/009_dynamic_config.sql)');
  if (typeof raw === 'object') return raw;
  if (!MEMO.has(raw)) MEMO.set(raw, JSON.parse(raw));
  return MEMO.get(raw);
}
function cfgNum(cfg, k) {
  const v = parseFloat((cfg || {})[k]);
  if (!Number.isFinite(v)) throw new Error('soar2.config "' + k + '" is not set');
  return v;
}
// parked: providers whose key was just rejected (job context budgets.ti_parked, from the "ti_auth:<provider>" counters)
function enabledProviders(cfg, parked) {
  const st = settings(cfg);
  const off = new Set(arr(parked).map((p) => String(p).toLowerCase()));
  return Object.keys(st.providers).filter((p) => !off.has(p));
}
function verdictOf(score, sc) { return score >= sc.verdict_thresholds.malicious ? 'malicious' : score >= sc.verdict_thresholds.suspicious ? 'suspicious' : 'clean'; }
function otxSection(type, value, st) {
  const s = st.otx_sections;
  if (type === 'ip') return value.includes(':') ? s.ipv6 : s.ipv4;
  if (type === 'domain') return s.domain;
  if (type === 'url') return s.url;
  return s.hash;
}
// "{value}" style placeholders in configured URLs and JSON bodies
function fill(tpl, vars) { return String(tpl).replace(/\{(\w+)\}/g, (m, k) => (vars[k] !== undefined ? vars[k] : m)); }
function fillDeep(v, vars) {
  if (typeof v === 'string') return fill(v, vars);
  if (Array.isArray(v)) return v.map((x) => fillDeep(x, vars));
  if (v && typeof v === 'object') return Object.fromEntries(Object.entries(v).map(([k, x]) => [k, fillDeep(x, vars)]));
  return v;
}

// What an outside service is told about an indicator. A web address goes out without login, "?…", "#…" and ";…": these hold passwords, tokens and names, and the lists
// know the file, not the visit. Nothing is asked about your own machines: addresses that are not public (pub = the public ones of this incident, Postgres sorts them out),
// names without a dot, and names that end in one of soar2.config "internal_domains" (own; null = not set up yet, then no name goes out). '' = nothing is asked.
function outgoing(ioc, own, pub) {
  if (ioc.type !== 'url' && ioc.type !== 'domain') return ioc.value;
  const m = ioc.type === 'url' ? /^([a-z]+:\/\/)([^/?#\\]*)([^?#]*)/i.exec(ioc.value) : ['', '', ioc.value, ''];
  if (!m) return '';
  const at = m[2].slice(m[2].lastIndexOf('@') + 1);
  const name = (/^\[([^\]]*)\]/.exec(at) || ['', at.replace(/:\d*$/, '')])[1].toLowerCase().replace(/\.+$/, '');
  if (/^[\d.]+$|:/.test(name)) return pub.has(name) ? m[1] + at + m[3].replace(/;[^/]*/g, '') : '';
  if (!own || !name.includes('.') || own.some((d) => name === d || name.endsWith('.' + d))) return '';
  return m[1] + at + m[3].replace(/;[^/]*/g, '');
}
const ownDomains = (cfg) => (cfg.internal_domains == null ? null : String(cfg.internal_domains).toLowerCase().split(/[\s,;]+/).map((d) => d.replace(/^[*.]+|\.+$/g, '')).filter(Boolean));

function requestFor(provider, value, type, st) {
  const p = st.providers[provider];
  if (!p) return null;
  if (p.url_by_type) {                                   // e.g. URLhaus: endpoint and form field depend on the type
    const url = p.url_by_type[type];
    if (!url || !(p.form_key_by_type || {})[type]) return null;
    return { method: p.method, url, form: p.form_key_by_type[type] + '=' + encodeURIComponent(value) };
  }
  const out = { method: p.method, url: fill(p.url, { value: encodeURIComponent(value), otx_section: otxSection(type, value, st) }) };
  if (p.json) out.body = fillDeep(p.json, { value });
  return out;
}

// contexts (all of one stage) -> lookup items + one finish item per batch
function planLookups(ctxs) {
  const items = [];
  const batches = {};
  for (const c of ctxs) (batches[c.job.claimed_by] = batches[c.job.claimed_by] || []).push(c);
  for (const [claimer, cs] of Object.entries(batches)) {
    const cfg = cs[0].cfg || {};
    const st = settings(cfg);
    const budgets = cs[0].budgets || {};
    const providers = enabledProviders(cfg, budgets.ti_parked);
    const scoring = { verdict_thresholds: st.verdict_thresholds, otx_pulse_scores: st.otx_pulse_scores, urlhaus_scores: st.urlhaus_scores,
      threatfox_min_score: st.threatfox_min_score, kev_score: st.kev_score };
    const cached = new Set();
    const own = ownDomains(cfg);
    const wanted = {};               // provider -> Map(what is asked for -> {type, incidents, values: the indicators it answers})
    for (const c of cs) {
      for (const t of arr(c.ti)) cached.add(t.value + '|' + t.provider);
      if (!c.incident || c.incident.status !== 'OPEN') continue;
      const iocs = arr(c.incident.iocs).filter((i) => i.type !== 'ip');
      const pub = new Set(arr(c.incident.iocs).filter((i) => i.type === 'ip').map((i) => i.value));
      // IPs: only the incident's public source (Postgres classified it), never internal or reserved addresses
      if (c.primary_ip && c.primary_ip.public) { iocs.unshift({ value: c.primary_ip.ip, type: 'ip' }); pub.add(c.primary_ip.ip); }
      for (const p of providers) {
        for (const ioc of iocs) {
          if (!st.providers[p].types.includes(ioc.type) || cached.has(ioc.value + '|' + p)) continue;
          const ask = outgoing(ioc, own, pub);
          if (!ask) continue;
          wanted[p] = wanted[p] || new Map();
          const w = wanted[p].get(ask) || { type: ioc.type, incidents: [], values: [] };
          w.incidents.push(c.incident.incident_id);
          if (!w.values.includes(ioc.value)) w.values.push(ioc.value);
          wanted[p].set(ask, w);
        }
      }
    }
    for (const [p, m] of Object.entries(wanted)) {
      const spec = st.providers[p];
      const common = { provider: p, claimer, day_key: budgets.day_key || '', ttl_sec: spec.ttl_sec, error_ttl_sec: st.error_ttl_sec,
        budget: spec.budget || '', timeout_ms: cfgNum(cfg, spec.timeout_key || 'http_timeout_ms'), scoring,
        auth_retry_sec: cfgNum(cfg, 'ti_auth_retry_sec') };
      if (spec.batch) {                                    // one request covers every value in the batch (KEV, EPSS)
        const values = [...m.keys()].slice(0, st.batch_max_values);
        const type = [...m.values()][0].type;
        items.push(Object.assign({ values, type, method: spec.method, url: fill(spec.url, { values: values.map(encodeURIComponent).join(',') }) }, common));
        continue;
      }
      let left = Math.min(st.per_run_cap, cfgNum(cfg, spec.cap_key) - num(budgets[spec.budget + '_used'], 0));
      for (const [value, w] of m) {
        if (left-- <= 0) break;
        const r = requestFor(p, value, w.type, st);
        if (r) items.push(Object.assign({ value, values: w.values, type: w.type, incidents: w.incidents }, r, common));
      }
    }
    items.push({ provider: 'finish', claimer, jobs: cs.map((c) => c.job) });
  }
  return items;
}

// one HTTP response (fullResponse + neverError, or an n8n error item) -> cache rows and budget counters
function readResponse(req, http, dayKey) {
  const rows = [];
  const counters = [];
  const sc = req.scoring;
  const code = Number((http && http.statusCode) || 0);
  let body = http ? (http.body !== undefined ? http.body : http) : null;
  if (typeof body === 'string') { try { body = JSON.parse(body); } catch (e) { /* keep text */ } }
  // MaxMind has no record of reserved (test, documentation) and unknown addresses: that is an answer, not a failure
  const noGeo = req.provider === 'geoip' && (code === 400 || code === 404) && /^IP_ADDRESS_/.test(String((body && body.code) || ''));
  const failed = !noGeo && (!http || http.error || code >= 400 || code === 0);
  const values = req.values || [req.value];                          // the indicators this answer is for: all of a batch, or all that were asked for as one web address
  if (req.budget) counters.push({ key: 'budget:' + req.budget + ':' + dayKey, ttl_sec: 90000 });   // daily window + margin
  if (failed) {
    const rejected = code === 401 || code === 403;
    // a rejected key parks the provider for a while (no credential yet, or a wrong one): set it in n8n and it is back
    if (rejected) counters.push({ key: 'ti_auth:' + req.provider, ttl_sec: req.auth_retry_sec });
    const err = http && http.error ? (http.error.message || 'request failed')
      : rejected ? 'key rejected (HTTP ' + code + '): set this provider\'s credential in n8n' : 'HTTP ' + code;
    for (const v of values) rows.push({ value: v, type: req.type, provider: req.provider, verdict: 'error', score: null, data: { error: String(err).slice(0, 200) }, ttl_sec: req.error_ttl_sec });
    return { rows, counters };
  }
  const b = body || {};
  const row = (verdict, score, data, value) => {
    for (const v of value ? [value] : values) rows.push({ value: v, type: req.type, provider: req.provider, verdict, score, data: data || {}, ttl_sec: req.ttl_sec });
  };
  switch (req.provider) {
    case 'abuseipdb': {
      const d = b.data || {};
      const s = Math.round(num(d.abuseConfidenceScore, 0));
      row(verdictOf(s, sc), s, { isp: d.isp, country: d.countryCode, usage: d.usageType, reports: d.totalReports, last_reported: d.lastReportedAt });
      break;
    }
    case 'otx': {
      const pulses = num((b.pulse_info || {}).count, 0);
      const step = arr(sc.otx_pulse_scores).find(([at]) => pulses >= at);
      const s = step ? step[1] : 0;
      row(verdictOf(s, sc), s, { pulses, reputation: b.reputation });
      break;
    }
    case 'geoip': {
      if (noGeo) { row('info', null, { note: 'no location data: ' + b.code }); break; }
      const t = b.traits || {};
      row('info', null, { country: (b.country || {}).iso_code || null, city: ((b.city || {}).names || {}).en || null,
        asn: t.autonomous_system_number ? 'AS' + t.autonomous_system_number : null, org: t.autonomous_system_organization || null });
      break;
    }
    case 'threatfox': {
      const hit = b.query_status === 'ok' && Array.isArray(b.data) && b.data[0];
      if (hit) {
        const s = Math.max(num(hit.confidence_level, sc.threatfox_min_score), sc.threatfox_min_score);
        row('malicious', s, { malware: hit.malware_printable || hit.threat_type, first_seen: hit.first_seen });
      } else row('clean', 0, { status: b.query_status });
      break;
    }
    case 'urlhaus': {
      if (b.query_status !== 'ok') { row('clean', 0, { status: b.query_status }); break; }
      if (req.type === 'url') {
        const online = String(b.url_status || '') === 'online';
        row('malicious', online ? sc.urlhaus_scores.online : sc.urlhaus_scores.offline, { threat: b.threat, status: b.url_status });
      } else if (b.signature) row('malicious', sc.urlhaus_scores.payload, { malware: b.signature });
      else row('clean', 0, { status: 'known file without malware signature' });   // v1 fix: empty-file false positive
      break;
    }
    case 'kev': {
      const kev = new Map(arr(b.vulnerabilities).map((v) => [String(v.cveID).toUpperCase(), v]));
      for (const v of values) {
        const k = kev.get(String(v).toUpperCase());
        row(k ? 'malicious' : 'clean', k ? sc.kev_score : 0, k ? { date_added: k.dateAdded, ransomware: k.knownRansomwareCampaignUse,
          vendor: k.vendorProject, product: k.product, action_due: k.dueDate } : { listed: false }, v);
      }
      break;
    }
    case 'epss': {
      const m = new Map(arr(b.data).map((d) => [String(d.cve).toUpperCase(), d]));
      for (const v of values) {
        const d = m.get(String(v).toUpperCase());
        row('info', d ? Math.round(num(d.epss, 0) * 100) : null, d ? { epss: num(d.epss), percentile: num(d.percentile) } : { scored: false }, v);
      }
      break;
    }
    default: break;
  }
  return { rows, counters };
}

/* @export */ module.exports = { enabledProviders, planLookups, readResponse, requestFor, settings };
