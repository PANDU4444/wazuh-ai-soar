-- SOAR v2 · 003 seed: defaults for the laptop profile.
-- Re-runnable: existing rows are never overwritten, so your edits survive.

BEGIN;

INSERT INTO soar2.tenant (tenant_id, name) VALUES ('default', 'Default tenant')
ON CONFLICT (tenant_id) DO NOTHING;

-- ─── Config defaults (v1 values kept where the behaviour is kept) ───────────
INSERT INTO soar2.config (name, value, note) VALUES
  -- correlation and noise control
  ('correlation_mode',               'attacker', 'attacker = one incident per campaign; legacy = per agent'),
  ('correlation_window_min',         '120',  'idle minutes before the next alert opens a new incident'),
  ('v2_reopen_window_hours',         '24',   'a closed incident reopens if its key fires again within this window'),
  ('dedup_ttl_min',                  '60',   'exact-duplicate window (sliding)'),
  ('dedup_escalate_thresholds',      '100,500,1000,5000,10000', 'repeat counts that escalate attack-shaped duplicates'),
  ('volume_escalate_categories',     'authentication,web_attack,critical,flood,internal_recon,privilege', ''),
  ('flood_category_at',              '25',   'alerts per source IP in 5 min that mark the category as flood'),
  ('flood_spike_at',                 '100',  'alerts per source IP in 5 min that mark the category as critical'),
  ('storm_per_min',                  '8',    'alerts per minute that start storm mode (v1 name: storm_per_5min)'),
  ('storm_end_at',                   '4',    'alerts per minute below which storm mode ends'),
  ('host_campaign_enabled',          '1',    ''),
  ('host_campaign_min_ips',          '8',    'distinct sources on one host before per-IP pages are coalesced'),
  ('host_campaign_window_min',       '5',    ''),
  ('host_campaign_notify_cooldown_min', '10', ''),
  ('notify_budget_per_hour',         '20',   'Slack pages per hour; BLOCK escalations are exempt'),
  ('ticket_budget_per_hour',         '30',   'new Jira tickets per hour; critical and high-signal are exempt'),
  ('ticket_exempt_alert_count',      '200',  'incidents this large always get a ticket'),
  ('ticket_info_band',               'false','open tickets for INFO-band incidents'),
  ('closure_max_per_run',            '25',   'auto-closures per housekeeping run'),
  ('sla_minutes_critical',           '15',   ''),
  ('sla_minutes_high',               '60',   ''),
  ('sla_minutes_medium',             '480',  ''),
  ('sla_minutes_low',                '1440', ''),
  -- AI triage
  ('ai_enabled',                     'true', ''),
  ('v2_ai_mode',                     'shadow', 'shadow = record only · escalate = AI may raise the band · earned = per-rule quieting allowed'),
  ('ai_min_risk',                    '40',   'deterministic risk that makes an incident AI-worthy'),
  ('ai_min_rule_level',              '7',    ''),
  ('ai_downgrade_min_confidence',    '85',   'used only in earned mode'),
  ('ai_anonymize',                   'false','local model: keep usernames and hostnames as evidence'),
  ('ai_redact_internal_ips',         'false','local model: keep internal IPs as evidence'),
  ('ai_breaker_failures',            '3',    'consecutive failures that open the model circuit breaker'),
  ('ai_breaker_cooldown_sec',        '120',  ''),
  ('v2_settle_seconds',              '45',   'triage waits this long after a new incident so the AI sees the burst'),
  ('v2_retriage_min_interval_min',   '10',   'minimum gap between re-triages unless the change is an escalation'),
  ('v2_ai_max_wait_sec',             '300',  'how long routing waits for an unavailable model before going deterministic'),
  ('v2_info_audit_sample_pct',       '5',    'share of INFO incidents triaged anyway, to measure missed true positives'),
  ('v2_evidence_max_tokens',         '3000', 'evidence pack budget (laptop: keep small)'),
  ('ai_triage_scope',                'all',  'all = AI triage on every incident (low-risk ones in the background, never delaying a decision); worthy = only AI-worthy incidents plus the INFO audit sample'),
  ('ai_related_window_min',          '240',  'AI triage sees other incidents on the same host, user or source IP within this many minutes'),
  ('ai_related_max',                 '6',    'at most this many related incidents in the evidence pack (closest in time first)'),
  ('lab_testnets_public',            'false','treat 192.0.2/24, 198.51.100/24, 203.0.113/24 as public (test fixtures only)'),
  -- retention
  ('retention_alert_days',           '90',   ''),
  ('retention_closed_days',          '180',  ''),
  -- integrations: Slack channel, Jira project, Wazuh address and API keys are set in the n8n workflow (011, 012)
  ('jira_done_transition_name',      'Done', ''),
  ('wazuh_indexer_url',              '',     'e.g. https://192.168.56.10:9200'),
  ('wazuh_indexer_index',            'wazuh-alerts-*', ''),
  ('abuse_daily_cap',                '950',  'AbuseIPDB free tier is 1000/day'),
  ('abusech_hourly_cap',             '300',  ''),
  ('report_window_hours',            '24',   ''),
  ('heartbeat_ping_url',             '',     'optional dead-man switch URL'),
  ('n8n_base_url',                   'http://localhost:5678', 'used for feedback-form links in Slack and Jira'),
  ('otx_daily_cap',                  '2000', ''),
  ('geoip_daily_cap',                '900',  'MaxMind GeoLite web service allows 1000/day'),
  ('abusech_daily_cap',              '3000', 'ThreatFox + URLhaus combined'),
  -- tenancy
  ('tenancy_enabled',                'false',''),
  ('tenant_default',                 'default', ''),
  ('tenant_strict',                  'false','drop alerts that map to no tenant')
ON CONFLICT (name) DO NOTHING;

INSERT INTO soar2.asset_criticality (prefix, weight, note) VALUES
  ('prod', 20, 'v1 default'), ('dc', 20, 'v1 default'), ('db', 16, 'v1 default'), ('web', 12, 'v1 default')
ON CONFLICT (prefix) DO NOTHING;

-- ─── Stages (enabled once their workflow exists; external actions start in dry run) ───
INSERT INTO soar2.stage (stage, max_inflight, batch_size, lease_sec, defer_in_storm, dry_run, note) VALUES
  ('enrich',      4,  10,  120, false, false, '30 Enrich & Score'),
  ('triage',      1,   1,  600, true,  false, '40 AI Triage: one at a time on the laptop GPU'),
  ('investigate', 1,   1,  900, true,  false, '41 AI Investigator (phase 4)'),
  ('decide',      4,  20,   60, false, false, '50 Decide & Route'),
  ('case',        2,  10,  120, false, true,  '60 Case Sync (Jira)'),
  ('notify',      2,  20,   60, false, true,  '70 Notify Sync (Slack)'),
  ('respond',     4,   1,  300, false, true,  '80 Response (approval + Wazuh AR)'),
  ('learn',       1,  20,  300, true,  false, '85 learning jobs (phase 4)'),
  ('report',      1,   1, 2400, true,  false, '95 Reports')
ON CONFLICT (stage) DO NOTHING;

-- ─── Model roles: Ollama on the Windows host ────────────────────────────────
-- triage: qwen3:8b won the Phase 0 eval (plan §6.10). fast reads the alerts of a SOC report part by part, deep writes the report: qwen3.5:4b is
-- twice as fast and wrote the better report (plan §9.10); without it the triage model does both.
INSERT INTO soar2.ai_model (role, provider, base_url, model, num_ctx, max_tokens, timeout_ms, keep_alive, enabled) VALUES
  ('triage', 'ollama', 'http://host.docker.internal:11434', 'qwen3:8b',                      8192,  900, 300000, '30m', true),
  ('fast',   'ollama', 'http://host.docker.internal:11434', 'qwen3.5:4b',                    8192,  800, 600000, '10m', true),
  ('deep',   'ollama', 'http://host.docker.internal:11434', 'qwen3.5:4b',                    8192, 1500, 600000, '10m', true),
  ('embed',  'ollama', 'http://host.docker.internal:11434', 'nomic-embed-text',              8192,    0,  60000, '10m', false)
ON CONFLICT (role) DO NOTHING;

INSERT INTO soar2.breaker (role) VALUES ('triage'), ('deep'), ('fast'), ('embed')
ON CONFLICT (role) DO NOTHING;

COMMIT;
