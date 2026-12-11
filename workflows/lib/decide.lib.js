// decide.lib.js: Decide & Route. Final band = deterministic floors + AI policy; then noise controls and
// the desired actions (page, ticket, containment proposal). Pure (no I/O). Replaces v1 "Risk Level?",
// the three Prep nodes' decisions, "Block Allowed?", "Notify?" and the notify budget / host-campaign logic.

const S = (typeof L !== 'undefined' && L.score) || require('./score.lib.js');

function arr(v) { return Array.isArray(v) ? v : []; }
const ACTIVE = ['proposed', 'awaiting_approval', 'approved'];
const BACKOFF = ['denied', 'failed', 'expired'];

// v2 plan §6.5: P1 floors are already in risk_det; here P2 escalation, P3 earned quieting, P4 injection
function aiPolicy(ctx, det) {
  const cfg = ctx.cfg || {};
  const mode = String(cfg.v2_ai_mode || 'shadow');
  const ai = ctx.latest_ai;
  const flags = (ctx.incident || {}).flags || {};
  const res = { mode, final: det, applied: false, ai_risk: null, quiet: false, note: 'no-ai' };
  if (!ai || ai.status !== 'ok' || !ai.output) return res;
  const o = ai.output;
  res.ai_risk = Math.max(0, Math.min(100, S.num(o.risk, det)));
  if (o.injection_detected) {
    res.final = Math.max(det, S.riskModel(cfg).ai.injection_floor); res.applied = res.final !== det; res.note = 'injection-detected';
    return res;
  }
  if (mode === 'shadow') { res.note = 'shadow'; return res; }
  const conf = S.num(o.confidence, 0);
  let final = det;
  const aiCfg = S.riskModel(cfg).ai;
  if (S.BAND_RANK[S.bandFor(res.ai_risk, cfg)] > S.BAND_RANK[S.bandFor(det, cfg)] && conf >= aiCfg.escalate_min_confidence) { final = res.ai_risk; res.note = 'ai-escalated'; }
  if (o.attack_succeeded === 'yes' && final < aiCfg.attack_succeeded_floor) { final = aiCfg.attack_succeeded_floor; res.note = 'attack-succeeded'; }
  if (mode === 'earned' && ['false_positive', 'benign_true_positive'].includes(o.verdict)
      && conf >= S.cfgNum(cfg, 'ai_downgrade_min_confidence', 85)) {
    const rs = ctx.rule_stats || {};
    const judged = S.num(rs.ai_judged);
    const agreed = S.num(rs.ai_agreed);
    const floor = S.num((flags.risk_breakdown || {}).floor);
    if (judged >= 20 && agreed / judged >= 0.95 && floor < 40) { res.quiet = true; res.note = 'earned-quiet'; }
  }
  res.final = final;
  res.applied = final !== det;
  return res;
}

function containment(ctx, band) {
  const ip = ctx.primary_ip;
  if (band !== 'BLOCK') return null;
  if (!ip || !ip.ip) return { skip: 'no public source IP' };
  if (!ip.blockable) return { skip: ip.allowlisted ? 'source is allowlisted' : 'source is internal or reserved' };
  const acts = arr(ctx.actions).filter((a) => a.target === ip.ip);
  if (acts.some((a) => ACTIVE.includes(a.state))) return { skip: 'containment already in progress' };
  const until = acts.filter((a) => BACKOFF.includes(a.state) && a.retry_after && Date.parse(a.retry_after) > Date.parse(ctx.now));
  if (until.length) return { skip: 'backoff after a denied/failed attempt until ' + until[0].retry_after };
  return { target: ip.ip };
}

function decideEffects(ctxs, meta) {
  const eff = { claimer: meta.claimer, complete: [], incidents: [], events: [], enqueue: [], counters: [] };
  for (const ctx of ctxs) {
    const job = ctx.job || {};
    eff.complete.push(job.job_id);
    const inc = ctx.incident;
    if (!inc || inc.status !== 'OPEN') continue;
    const cfg = ctx.cfg || {};
    const flags = inc.flags || {};
    const payload = job.payload || {};
    const reasons = arr(payload.reasons);
    const iid = inc.incident_id;

    // deterministic score, always recomputed from the incident's CURRENT state: the stored risk_det can be
    // older than the alerts that triggered this decision (coalesced jobs, fast lane before enrichment)
    const fresh = S.computeRisk(ctx, S.tiSummary(ctx));
    const det = Math.max(fresh.risk, S.num(inc.risk_det, 0));
    const flagsSet = { decided_at: ctx.now, risk_breakdown: fresh.breakdown };
    const pol = aiPolicy(ctx, det);
    const final = pol.final;
    const band = S.bandFor(final, ctx.cfg);
    const rank = S.BAND_RANK[band];
    const prev = S.num(flags.notified_band, -1);
    const analyst = reasons.includes('analyst_escalation');
    const fast = Boolean(payload.fast_lane);

    // paging: first page at REVIEW+, re-page on escalation, fast lane for critical, analyst escalation
    let page = false;
    let why = '';
    if (band !== 'INFO' && rank > prev) { page = true; why = prev < 0 ? 'first page' : 'band escalation'; }
    if (fast && band !== 'INFO' && rank > prev) { page = true; why = 'critical fast lane'; }
    if (analyst) { page = true; why = 'analyst escalation'; }
    const exempt = band === 'BLOCK' || fast || analyst || inc.severity === 'critical';
    let suppressed = '';
    if (page && pol.quiet) { page = false; suppressed = 'AI earned-quiet (ticket only)'; }
    if (page && ctx.storm && !exempt) { page = false; suppressed = 'storm mode'; }
    const hc = ctx.host_campaign;
    if (page && band === 'REVIEW' && S.cfgBool(cfg, 'host_campaign_enabled', true) && hc && ctx.primary_ip
        && S.num(hc.distinct_sources) >= S.cfgNum(cfg, 'host_campaign_min_ips', 8)) {
      page = false;
      suppressed = 'host campaign (folded into one notice)';
      if (!hc.noticed) {
        eff.enqueue.push({ stage: 'notify', action: 'ops', incident_id: null, dedupe_key: 'notify:ops:campaign:' + hc.agent,
          payload: { kind: 'host_campaign', agent: hc.agent, distinct_sources: hc.distinct_sources, window_min: hc.window_min },
          priority: 1, delay_sec: 0 });
        eff.counters.push({ key: 'campaign_notice:' + hc.agent, ttl_sec: S.cfgNum(cfg, 'host_campaign_notify_cooldown_min', 10) * 60 });
      }
    }
    if (page && !exempt && S.num((ctx.budgets || {}).notify_used) >= S.cfgNum(cfg, 'notify_budget_per_hour', 20)) {
      page = false; suppressed = 'hourly page budget';
    }
    if (page) {
      eff.counters.push({ key: 'budget:notify:' + ctx.hour_key, ttl_sec: 3900 });
      flagsSet.notified_band = Math.max(prev, rank);
      flagsSet.paged_at = ctx.now;
    }

    const data = { band, risk: final, det, why: why || undefined, suppressed: suppressed || undefined,
      ai_mode: pol.mode, ai_note: pol.note, ai_applied: pol.applied || undefined };
    eff.events.push({ incident_id: iid, actor: 'decide', type: page && prev >= 0 ? 'escalated' : 'decided',
      notify: page ? 'page' : 'none', ticket: page && prev >= 0, data });

    let notifyNeeded = page;
    let ticketEvents = page && prev >= 0;
    const ai = ctx.latest_ai;
    if (ai && ai.status === 'ok' && ai.output && ai.id && S.num(flags.ai_posted_id, 0) !== Number(ai.id)) {
      eff.events.push({ incident_id: iid, actor: 'ai', type: 'ai_verdict', notify: 'thread', ticket: true,
        data: { verdict: ai.output.verdict, confidence: ai.output.confidence, risk: ai.output.risk,
          summary: ai.output.summary, model: ai.model, mode: pol.mode, applied: pol.applied } });
      flagsSet.ai_posted_id = Number(ai.id);
      notifyNeeded = true;
      ticketEvents = true;
    }

    const c = containment(ctx, band);
    if (c && c.target) {
      eff.enqueue.push({ stage: 'respond', action: 'block_ip', incident_id: iid, dedupe_key: 'respond:' + iid,
        payload: { target: c.target, reasons }, priority: 1, delay_sec: 0 });
    } else if (c && c.skip && !flags.block_skip_noted) {
      eff.events.push({ incident_id: iid, actor: 'decide', type: 'block_skipped', notify: 'thread', ticket: true, data: { reason: c.skip } });
      flagsSet.block_skip_noted = true;
      notifyNeeded = true;
      ticketEvents = true;
    }

    const ticketWanted = band !== 'INFO' || S.cfgBool(cfg, 'ticket_info_band', false);
    const hasTicket = Boolean(inc.jira_key);                  // a "dry" one from before Jira was set up is not a ticket
    if ((ticketWanted && !hasTicket) || ((hasTicket || flags.dry_ticket) && ticketEvents)) {
      eff.enqueue.push({ stage: 'case', action: 'sync', incident_id: iid, dedupe_key: 'case:' + iid,
        payload: { reasons: ['decided'] }, priority: band === 'BLOCK' ? 1 : 3, delay_sec: 0 });
    }
    if (notifyNeeded) {
      eff.enqueue.push({ stage: 'notify', action: 'sync', incident_id: iid, dedupe_key: 'notify:' + iid,
        payload: { reasons: ['decided'] }, priority: band === 'BLOCK' || fast ? 0 : 2, delay_sec: 0 });
    }

    const fields = { stage: 'decided', band, risk_final: final };
    if (pol.ai_risk != null) fields.risk_ai = pol.ai_risk;
    if (ai && ai.status === 'ok' && ai.output) {
      fields.ai_verdict = ai.output.verdict;
      fields.ai_confidence = S.num(ai.output.confidence, 0);
      fields.ai_summary = String(ai.output.summary || '');
    }
    eff.incidents.push({ incident_id: iid, fields, flags: flagsSet });
  }
  return eff;
}

/* @export */ module.exports = { decideEffects, aiPolicy, containment };
