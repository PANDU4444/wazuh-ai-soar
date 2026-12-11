// score.lib.js: threat-intel fold, deterministic risk score, and the next step after enrichment.
// Pure (no I/O). Ports v1 "Merge TI" + "Risk Score"; adds the AI-worthiness gate from the v2 plan (§6.2).

const BAND_RANK = { INFO: 0, REVIEW: 1, BLOCK: 2 };
const ESCALATING_REASONS = ['severity_escalation', 'category_escalation', 'auth_success_after_failures', 'critical_path',
  'critical_cve', 'volume_spike', 'spread', 'analyst_escalation', 'reopened'];

function num(v, d) { const n = Number(v); return Number.isFinite(n) ? n : (d === undefined ? 0 : d); }
function clamp(v, lo, hi) { return Math.max(lo, Math.min(hi, v)); }
function cfgNum(cfg, k, d) { const v = parseFloat((cfg || {})[k]); return Number.isFinite(v) ? v : d; }
function cfgBool(cfg, k, d) {
  const v = String(((cfg || {})[k] == null) ? '' : cfg[k]).trim().toLowerCase();
  if (v === '') return d;
  return v === '1' || v === 'true' || v === 'yes' || v === 'on';
}
// JSON settings from soar2.config (the context's cfg holds them as text); parsed once per distinct value
const JSON_MEMO = new Map();
function jsonCfg(cfg, key) {
  const raw = (cfg || {})[key];
  if (raw === undefined || raw === null || raw === '') throw new Error('soar2.config "' + key + '" is not set (apply v2/sql/009_dynamic_config.sql)');
  if (typeof raw === 'object') return raw;
  if (!JSON_MEMO.has(raw)) JSON_MEMO.set(raw, JSON.parse(raw));
  return JSON_MEMO.get(raw);
}
const riskModel = (cfg) => jsonCfg(cfg, 'risk_model');
const tiSettings = (cfg) => jsonCfg(cfg, 'ti_settings');
function bandFor(score, cfg) {
  const b = riskModel(cfg).bands;
  return score >= b.block ? 'BLOCK' : score >= b.review ? 'REVIEW' : 'INFO';
}
function pct(seed) {  // deterministic 0-99 from a string (sampling)
  let h = 2166136261;
  const s = String(seed || '');
  for (let i = 0; i < s.length; i++) { h ^= s.charCodeAt(i); h = Math.imul(h, 16777619); }
  return (h >>> 0) % 100;
}
function maxCvss(details) {
  const m = (details && details.cves) || {};
  let best = 0;
  for (const k of Object.keys(m)) best = Math.max(best, num(m[k] && m[k].cvss, 0));
  return best;
}
// [[threshold, points], ...] highest threshold first
function stepScore(steps, v) { for (const [at, w] of steps || []) if (v >= at) return w; return 0; }

// fold cached provider results (soar2.ioc rows for this incident) into one verdict; each provider's role
// (reputation or context) and the verdict cut-offs come from soar2.config "ti_settings"
function tiSummary(ctx) {
  const st = tiSettings(ctx.cfg);
  const role = (p) => ((st.providers || {})[p] || {}).role;
  const rows = Array.isArray(ctx.ti) ? ctx.ti : [];
  // every provider is in use except one whose key was just rejected (ti.lib: parked until ti_auth_retry_sec passes)
  const parked = new Set(Array.isArray((ctx.budgets || {}).ti_parked) ? ctx.budgets.ti_parked : []);
  const providers = Object.keys(st.providers || {}).filter((p) => !parked.has(p));
  let score = 0;
  let errors = 0;
  const hits = [];
  const sources = {};
  for (const r of rows) {
    if (role(r.provider) !== 'reputation') continue;
    if (r.verdict === 'error') { errors++; continue; }
    const s = num(r.score, 0);
    sources[r.provider] = true;
    if (r.verdict === 'malicious' || r.verdict === 'suspicious') {
      hits.push({ ioc: r.value, type: r.type, provider: r.provider, score: s, verdict: r.verdict,
        malware: (r.data && (r.data.malware || r.data.threat)) || undefined });
    }
    score = Math.max(score, s);
  }
  const checked = Object.keys(sources).length > 0;
  const vt = st.verdict_thresholds;
  const verdict = score >= vt.malicious ? 'malicious' : score >= vt.suspicious ? 'suspicious' : checked ? 'clean' : 'unknown';
  const status = checked ? 'checked' : errors ? 'error'
    : (providers.some((p) => role(p) === 'reputation') ? 'pending' : 'not_configured');
  const kev = rows.filter((r) => r.provider === 'kev' && r.verdict === 'malicious').map((r) => r.value);
  const epss = {};
  for (const r of rows) if (r.provider === 'epss' && r.data && r.data.epss != null) epss[r.value] = r.data.epss;
  const geoRow = rows.find((r) => r.provider === 'geoip' && r.data);
  return { score, verdict, status, hits: hits.slice(0, 10), sources: Object.keys(sources), kev, epss,
    geo: geoRow ? geoRow.data : null };
}

// deterministic risk: every weight, step, threshold and floor comes from soar2.config "risk_model"
function computeRisk(ctx, ti) {
  const m = riskModel(ctx.cfg);
  const W = m.weights;
  const T = m.thresholds;
  const F = m.floors;
  const D = m.fp_dampen;
  const inc = ctx.incident || {};
  const flags = inc.flags || {};
  const iocW = Math.round(clamp(num(ti.score), 0, 100) * W.ti_score_factor);
  const ruleW = Math.min(W.rule_level_max, Math.round(num(inc.max_level) * W.rule_level_max / W.rule_level_full_at));
  const assetW = ctx.asset_weight == null ? W.asset_default : num(ctx.asset_weight, W.asset_default);
  const freq = num(inc.alert_count, 1) + num(inc.dup_count, 0);
  const freqW = stepScore(m.frequency_steps, freq);
  const ageH = (Date.parse(ctx.now || new Date().toISOString()) - Date.parse(inc.first_seen || ctx.now)) / 3600000;
  const durW = stepScore(m.duration_steps_hours, ageH);
  const critBump = flags.crit_path_seen ? W.critical_path_bump : 0;

  // severity floors: never lowered by dampening or by the AI
  let floor = 0;
  let floorReason = '';
  const lift = (key, why) => { const v = num(F[key], 0); if (v > floor) { floor = v; floorReason = why; } };
  if (inc.category === 'critical' || flags.dedup_escalated) {
    lift(flags.dedup_escalated ? 'volume_escalation' : 'critical_event', flags.dedup_escalated ? 'volume-escalation' : 'critical-event');
  }
  if (flags.analyst_escalated) lift('analyst_escalation', 'analyst-escalation');
  if (ti.verdict === 'malicious') lift('ti_malicious', 'ti-malicious');
  if (ti.kev && ti.kev.length) lift('known_exploited_cve', 'known-exploited-cve');
  const cvss = maxCvss(inc.details);
  if (cvss >= T.cvss_critical) lift('cvss_critical', 'cvss-critical'); else if (cvss >= T.cvss_high) lift('cvss_high', 'cvss-high');
  if (flags.crit_path_seen) lift('fim_critical_path', 'fim-critical-path');
  if (num(inc.max_level) >= T.rule_level_high && inc.category !== 'cve') lift('rule_level_high', 'rule-level-' + inc.max_level);
  if (inc.category === 'internal_recon') lift('internal_recon', 'internal-recon');
  if (flags.new_port_seen) lift('new_listening_port', 'new-listening-port');
  if (flags.auth_success_seen && flags.auth_failure_seen) {
    // Wazuh's frequency-based brute-force rules (e.g. 5712, 5720) are high-level: they already mean "many failures"
    if (freq >= T.brute_force_min_alerts || num(inc.max_level) >= T.brute_force_rule_level) lift('brute_force_then_login', 'brute-force-then-login');
    else lift('login_after_failures', 'login-after-failures');
  }
  if (ti.status === 'error' && ctx.primary_ip) lift('ti_unresolved', 'ti-unresolved');

  // analyst FP learning may lower the score within a band, never across REVIEW -> INFO
  const rs = ctx.rule_stats || {};
  const fp = num(rs.fp);
  const tp = num(rs.tp);
  const fpDampen = (fp >= D.min_fp && fp > D.fp_to_tp_ratio * tp) ? Math.min(D.max, fp * D.per_fp) : 0;
  const composite = clamp(iocW + ruleW + assetW + freqW + durW + critBump, 0, 100);
  let dampened = Math.max(0, composite - fpDampen);
  if (composite >= m.bands.review && dampened < m.bands.review) dampened = m.bands.review;
  const risk = Math.max(floor, dampened);
  return {
    risk, band: bandFor(risk, ctx.cfg),
    breakdown: { ioc: iocW, rule_level: ruleW, asset: assetW, frequency: freqW, duration: durW,
      critical_path: critBump, fp_dampen: fpDampen, floor, floor_reason: floorReason },
  };
}

// which stage comes next: AI triage (if the incident deserves it) or straight to Decide
function planNext(ctx, risk) {
  const inc = ctx.incident || {};
  const cfg = ctx.cfg || {};
  const job = ctx.job || {};
  const flags = inc.flags || {};
  const reasons = (job.payload && Array.isArray(job.payload.reasons)) ? job.payload.reasons : [];
  const stages = ctx.stages || {};
  const triageOn = cfgBool(cfg, 'ai_enabled', true) && Boolean(stages.triage && stages.triage.enabled);
  const urgent = num(job.priority, 5) <= 1;
  const escalating = reasons.some((r) => ESCALATING_REASONS.includes(r));

  // ai_triage_scope: 'worthy' = only incidents worth the model's time (plus an INFO audit sample); 'all' = every incident.
  // Background triage never holds anything up: the incident is decided now and the AI verdict follows at low priority
  // (decide re-runs with it). It is used for incidents triaged only because the scope is 'all', and for storm deferrals.
  const allScope = String(cfg.ai_triage_scope || 'worthy').trim().toLowerCase() === 'all';
  let ai = false;
  let background = false;
  let why = triageOn ? 'below-ai-threshold' : 'ai-off';
  if (triageOn) {
    if (risk.band !== 'INFO') { ai = true; why = 'band-' + risk.band.toLowerCase(); }
    else if (['critical', 'privilege', 'system_change', 'internal_recon'].includes(inc.category) || flags.crit_path_seen) {
      ai = true; why = 'category-' + inc.category;
    } else if (allScope) { ai = true; background = true; why = 'scope-all'; }
    else if (pct(inc.incident_id) < cfgNum(cfg, 'v2_info_audit_sample_pct', 5)) { ai = true; why = 'info-audit-sample'; }
    if (ai && ctx.storm && risk.band !== 'BLOCK' && !urgent) {
      if (allScope) { background = true; why = 'storm-deferred-background'; }   // queued for after the storm, decided now
      else { ai = false; why = 'storm-deferred'; }
    }
    const last = ctx.latest_ai;
    if (ai && last && last.created_at && !escalating) {
      const ageMin = (Date.parse(ctx.now) - Date.parse(last.created_at)) / 60000;
      if (ageMin < cfgNum(cfg, 'v2_retriage_min_interval_min', 10)) { ai = false; why = 'retriage-throttled'; }
    }
  }
  const isNew = reasons.includes('created');
  const settle = (isNew && !urgent && risk.band !== 'BLOCK') ? cfgNum(cfg, 'v2_settle_seconds', 45) : 0;
  if (ai && background) return { stage: 'triage', delay_sec: settle, why, background: true, priority: cfgNum(cfg, 'ai_background_priority', undefined) };
  return ai ? { stage: 'triage', delay_sec: settle, why } : { stage: 'decide', delay_sec: 0, why };
}

// Enrich & Score worker: contexts -> effects for soar2.apply()
function enrichEffects(ctxs, meta) {
  const eff = { claimer: meta.claimer, complete: [], incidents: [], events: [], enqueue: [] };
  for (const ctx of ctxs) {
    const job = ctx.job || {};
    eff.complete.push(job.job_id);
    const inc = ctx.incident;
    if (!inc || inc.status !== 'OPEN') continue;
    const ti = tiSummary(ctx);
    const risk = computeRisk(ctx, ti);
    const next = planNext(ctx, risk);
    const reasons = (job.payload && job.payload.reasons) || [];
    const notified = num((inc.flags || {}).notified_band, -1);
    eff.incidents.push({
      incident_id: inc.incident_id,
      fields: { stage: 'enriched', risk_det: risk.risk, ti_verdict: ti.verdict, ti_score: ti.score },
      flags: { risk_breakdown: risk.breakdown, scored_at: ctx.now, ti_status: ti.status, ti_hits: ti.hits,
        ti_context: { kev: ti.kev, epss: ti.epss, geo: ti.geo } },
    });
    eff.events.push({ incident_id: inc.incident_id, actor: 'enrich', type: 'scored',
      data: { risk: risk.risk, band: risk.band, floor_reason: risk.breakdown.floor_reason || undefined,
        ti: ti.verdict, ti_status: ti.status, next: next.stage, why: next.why, background: next.background || undefined } });
    eff.enqueue.push({ stage: next.stage, action: 'run', incident_id: inc.incident_id,
      dedupe_key: next.stage + ':' + inc.incident_id, payload: { reasons, from: 'enrich', background: next.background || undefined },
      priority: next.priority != null ? Math.max(next.priority, num(job.priority, 5)) : num(job.priority, 5), delay_sec: next.delay_sec });
    if (next.background) {                                // decided now; the AI verdict follows and decide re-runs with it
      eff.enqueue.push({ stage: 'decide', action: 'run', incident_id: inc.incident_id, dedupe_key: 'decide:' + inc.incident_id,
        payload: { reasons, from: 'enrich' }, priority: num(job.priority, 5), delay_sec: 0 });
    }
    // BLOCK band reached here (e.g. TI-malicious) pages now; the AI verdict follows in the thread
    if (next.stage === 'triage' && risk.band === 'BLOCK' && notified < BAND_RANK.BLOCK) {
      eff.enqueue.push({ stage: 'decide', action: 'run', incident_id: inc.incident_id, dedupe_key: 'decide:' + inc.incident_id,
        payload: { reasons, fast_lane: true, from: 'enrich' }, priority: 0, delay_sec: 0 });
    }
  }
  return eff;
}

/* @export */ module.exports = { tiSummary, computeRisk, planNext, enrichEffects, bandFor, maxCvss, BAND_RANK, cfgNum, cfgBool, num,
  jsonCfg, riskModel, tiSettings };
