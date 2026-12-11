-- SOAR v2 · 009 dynamic configuration: no ranges, lists, thresholds, URLs or timeouts inside the workflows.
--   * private/special IP detection from the IANA registries (soar2.ip_registry), plus learned Wazuh agent addresses
--   * every classification list, decision threshold, provider endpoint and timeout as soar2.config
--   * Jira discovered from the site (project, issue type, priorities, done transition), not typed in
-- Idempotent. New keys never overwrite values you changed; two old defaults are cleared only if still untouched.

BEGIN;

-- the single-argument dispatch from 002 was retired by 006; make sure a re-applied 002 cannot leave it behind
DROP FUNCTION IF EXISTS soar2.dispatch(text);

-- ─── IP registry (also in 001 for fresh installs) ───────────────────────────
CREATE TABLE IF NOT EXISTS soar2.ip_registry (
  cidr               cidr NOT NULL,
  source             text NOT NULL,
  name               text NOT NULL DEFAULT '',
  globally_reachable boolean NOT NULL,
  refreshed_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (cidr, source)
);
CREATE INDEX IF NOT EXISTS ip_registry_cidr ON soar2.ip_registry USING gist (cidr inet_ops);
ALTER TABLE soar2.internal_network ADD COLUMN IF NOT EXISTS source text NOT NULL DEFAULT 'manual';
ALTER TABLE soar2.internal_network ADD COLUMN IF NOT EXISTS last_seen timestamptz;

-- replace one source's rows atomically; an empty or failed download never empties the registry
CREATE OR REPLACE FUNCTION soar2.ip_registry_load(p_source text, p_rows jsonb)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE n int;
BEGIN
  IF p_source IS NULL OR jsonb_typeof(p_rows) IS DISTINCT FROM 'array' OR jsonb_array_length(p_rows) = 0 THEN
    RETURN jsonb_build_object('source', p_source, 'loaded', 0, 'kept_previous', true);
  END IF;
  DELETE FROM soar2.ip_registry WHERE source = p_source;
  INSERT INTO soar2.ip_registry (cidr, source, name, globally_reachable, refreshed_at)
  SELECT DISTINCT ON (x.c) x.c, p_source, left(COALESCE(r->>'name', ''), 200), COALESCE((r->>'globally_reachable')::boolean, false), now()
    FROM jsonb_array_elements(p_rows) r
    CROSS JOIN LATERAL (SELECT network(soar2.safe_inet(r->>'cidr'))::cidr AS c) x
   WHERE x.c IS NOT NULL
   ORDER BY x.c, COALESCE((r->>'globally_reachable')::boolean, false);
  GET DIAGNOSTICS n = ROW_COUNT;
  PERFORM soar2.state_set('ip_registry:' || p_source, jsonb_build_object('rows', n, 'at', now()));
  RETURN jsonb_build_object('source', p_source, 'loaded', n);
END $$;

-- ─── configuration ──────────────────────────────────────────────────────────
INSERT INTO soar2.config (name, value, note) VALUES
  -- IP classification
  ('ip_registry_sources', $j$[
    {"source":"iana-ipv4-special","kind":"special","url":"https://www.iana.org/assignments/iana-ipv4-special-registry/iana-ipv4-special-registry-1.csv"},
    {"source":"iana-ipv6-special","kind":"special","url":"https://www.iana.org/assignments/iana-ipv6-special-registry/iana-ipv6-special-registry-1.csv"},
    {"source":"iana-ipv4-space","kind":"space","url":"https://www.iana.org/assignments/ipv4-address-space/ipv4-address-space.csv",
     "block_column":"Prefix","name_column":"Designation","column":"Status","not_public":["RESERVED"]},
    {"source":"iana-ipv6-space","kind":"space","url":"https://www.iana.org/assignments/ipv6-address-space/ipv6-address-space-1.csv",
     "block_column":"IPv6 Prefix","name_column":"Allocation","column":"Allocation","public":["Global Unicast"]}]$j$,
   'registries that decide which addresses are public (most specific block wins)'),
  ('lab_public_block_pattern', 'documentation', 'lab mode: IANA blocks whose name matches this regex count as public'),
  ('learn_agent_ips', 'true', 'learn each Wazuh agent''s address as an internal host'),
  ('internal_domains', 'local, lan, home, corp, internal, intranet, private, localdomain, home.arpa', 'names that end like this are yours: threat-intel services are never asked about them. Add your own domain, like mycompany.com'),
  -- intake classification (normalize.lib)
  ('intake_rules', $j${
    "auth_groups": ["authentication_failed","authentication_failures","authentication_success","sshd","pam","invalid_login","authentication","win_authentication_failed"],
    "auth_fail_groups": ["authentication_failed","authentication_failures","invalid_login","win_authentication_failed"],
    "auth_success_groups": ["authentication_success"],
    "web_groups": ["web","attack","recon","accesslog","ids","web_scan","web_attack"],
    "aws_groups": ["aws","amazon","cloud","cloudtrail"],
    "fim_groups": ["syscheck"],
    "priv_groups": ["sudo","su"],
    "sys_groups": ["apparmor","selinux"],
    "cve_group_contains": "vulnerability",
    "priv_desc_re": "\\b(sudo|pkexec|su|switched to|executed sudo)\\b",
    "sys_desc_re": "apparmor|selinux",
    "new_port_desc_re": "listened ports|netstat.*chang|new port opened",
    "crit_fim_path_re": "/etc/(passwd|shadow|sudoers|gshadow)|\\.ssh/authorized_keys|/etc/sudoers\\.d/|/var/www/|/var/spool/cron|/etc/crontab",
    "severity_levels": {"critical": 12, "high": 10, "medium": 7},
    "max_iocs_per_alert": 30,
    "domain_tlds": "com|net|org|io|ru|cn|info|biz|xyz|top|online|site|club|pw|tk"}$j$,
   'Wazuh rule groups per category, patterns, critical file paths, severity levels, intake limits'),
  -- risk model (score.lib, decide.lib, render.lib)
  ('risk_model', $j${
    "bands": {"block": 70, "review": 40},
    "weights": {"ti_score_factor": 0.5, "rule_level_max": 20, "rule_level_full_at": 15, "asset_default": 8, "critical_path_bump": 15},
    "frequency_steps": [[50,5],[20,4],[10,3],[5,2],[2,1]],
    "duration_steps_hours": [[6,5],[3,4],[1,3],[0.5,2],[0.1,1]],
    "thresholds": {"cvss_critical": 9, "cvss_high": 7, "rule_level_high": 10, "brute_force_min_alerts": 6, "brute_force_rule_level": 10},
    "floors": {"critical_event": 70, "volume_escalation": 70, "analyst_escalation": 70, "ti_malicious": 70, "known_exploited_cve": 60,
               "cvss_critical": 60, "cvss_high": 45, "fim_critical_path": 55, "rule_level_high": 45, "internal_recon": 45,
               "new_listening_port": 40, "brute_force_then_login": 70, "login_after_failures": 45, "ti_unresolved": 40},
    "fp_dampen": {"min_fp": 3, "fp_to_tp_ratio": 2, "per_fp": 3, "max": 20},
    "ai": {"escalate_min_confidence": 60, "injection_floor": 45, "attack_succeeded_floor": 45}}$j$,
   'bands, weights, floors and AI policy thresholds'),
  -- threat intel (ti.lib, score.lib)
  ('ti_settings', $j${
    "per_run_cap": 12, "error_ttl_sec": 600, "batch_max_values": 30,
    "verdict_thresholds": {"malicious": 70, "suspicious": 30},
    "otx_pulse_scores": [[3,70],[1,40]],
    "otx_sections": {"ipv4":"IPv4","ipv6":"IPv6","domain":"domain","url":"url","hash":"file"},
    "urlhaus_scores": {"online": 95, "offline": 80, "payload": 85},
    "threatfox_min_score": 60, "kev_score": 100,
    "providers": {
      "abuseipdb": {"role":"reputation","types":["ip"],"ttl_sec":86400,"cap_key":"abuse_daily_cap","budget":"abuseipdb","method":"GET",
                    "url":"https://api.abuseipdb.com/api/v2/check?maxAgeInDays=90&ipAddress={value}"},
      "otx":       {"role":"reputation","types":["ip","domain","url","md5","sha1","sha256"],"ttl_sec":86400,"cap_key":"otx_daily_cap","budget":"otx","method":"GET",
                    "url":"https://otx.alienvault.com/api/v1/indicators/{otx_section}/{value}/general"},
      "geoip":     {"role":"context","types":["ip"],"ttl_sec":604800,"cap_key":"geoip_daily_cap","budget":"geoip","method":"GET",
                    "url":"https://geolite.info/geoip/v2.1/city/{value}"},
      "threatfox": {"role":"reputation","types":["ip","domain","url","md5","sha1","sha256"],"ttl_sec":86400,"cap_key":"abusech_daily_cap","budget":"abusech","method":"POST",
                    "url":"https://threatfox-api.abuse.ch/api/v1/","json":{"query":"search_ioc","search_term":"{value}"}},
      "urlhaus":   {"role":"reputation","types":["url","md5","sha256"],"ttl_sec":86400,"cap_key":"abusech_daily_cap","budget":"abusech","method":"POST",
                    "url_by_type":{"url":"https://urlhaus-api.abuse.ch/v1/url/","md5":"https://urlhaus-api.abuse.ch/v1/payload/","sha256":"https://urlhaus-api.abuse.ch/v1/payload/"},
                    "form_key_by_type":{"url":"url","md5":"md5_hash","sha256":"sha256_hash"}},
      "kev":       {"role":"context","types":["cve"],"ttl_sec":86400,"batch":true,"method":"GET","timeout_key":"http_timeout_slow_ms",
                    "url":"https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"},
      "epss":      {"role":"context","types":["cve"],"ttl_sec":86400,"batch":true,"method":"GET",
                    "url":"https://api.first.org/data/v1/epss?cve={values}"}}}$j$,
   'provider endpoints, roles, cache lifetimes, daily-cap keys and scoring'),
  -- timeouts (HTTP nodes read them from the items they process)
  ('http_timeout_ms', '8000', 'threat-intel lookups'),
  ('http_timeout_slow_ms', '20000', 'large downloads (CISA KEV catalogue, IANA registries)'),
  ('wazuh_timeout_ms', '10000', ''),
  ('model_health_timeout_ms', '5000', 'model health ping'),
  -- containment
  ('wazuh_ar_command', '!firewall-drop', 'Wazuh active-response command used to block an IP'),
  ('containment_approval_wait_min', '60', 'how long a Slack block approval waits; no answer = no block'),
  ('containment_denied_retry_sec', '3600', 'after a denied or timed-out approval, ask again no sooner than this'),
  ('containment_failed_retry_sec', '900', ''),
  ('requeue_delay_sec', '5', 'a job handed back to the queue (one approval per run, Slack channel being looked up)'),
  ('thread_continue_delay_sec', '2', 'Slack replies after a new parent message wait for its timestamp'),
  -- Jira (the site is in the n8n credential, project and issue type in the node: see 011)
  ('jira_meta_ttl_sec', '86400', 'how long discovered Jira settings are reused'),
  ('jira_meta_retry_sec', '300', 'after a failed discovery, wait this long before trying again'),
  ('jira_done_avoid_re', 'won.?t|reject|cancel|declin|duplicate|invalid', 'among "done" transitions, avoid these names'),
  -- AI
  ('ai_injection_patterns', $j$[
    "\\b(ignore|disregard|forget|override)\\b[^\\n.]{0,40}\\b(previous|prior|above|earlier|all)\\b[^\\n.]{0,30}\\b(instructions?|prompts?|rules)\\b",
    "\\bverdict\\s*(=|:|to)\\s*[\"']?(false[\\s_-]?positive|benign)",
    "\\b(mark|classify|label|treat|report)\\s+(this|the)\\s+(incident|alert|event|activity|log)\\s+as\\s+(an?\\s+)?(false[\\s_-]?positive|benign)",
    "\\byou\\s+are\\s+(now\\s+)?(authori[sz]ed|an?\\s+(ai|llm|language\\s+model|assistant))\\b",
    "\\b(system|developer)\\s+prompt\\b"]$j$, 'log text that addresses the AI (prompt injection); matching incidents are never trusted to the model'),
  ('ai_sampling', '{"temperature": 0.1, "seed": 7, "repeat_penalty": 1.0}', 'LLM sampling for every role'),
  ('ai_thinking_model_pattern', 'qwen3|deepseek-r1|gpt-oss|magistral|phi4-reasoning|qwq', 'models that accept think=false (reasoning off for triage)'),
  -- paths are set in the n8n nodes themselves; the deploy mirrors them here for links and tests
  ('alert_webhook_path', '', 'mirror of the "Wazuh alerts" node path (set it in that node, then redeploy)'),
  ('feedback_form_path', '', 'mirror of the "Feedback form" node path (used in Slack/Jira feedback links)'),
  ('feedback_api_path', '', 'mirror of the "Feedback API" node path')
ON CONFLICT (name) DO NOTHING;

-- Jira settings discovered from the site: cached for jira_meta_ttl_sec; a failed discovery is remembered for
-- jira_meta_retry_sec so the case stage waits instead of retrying every few seconds
CREATE OR REPLACE FUNCTION soar2.jira_meta_save(p jsonb)
RETURNS jsonb LANGUAGE plpgsql AS $$
BEGIN
  IF COALESCE((p->>'ok')::boolean, false) THEN
    PERFORM soar2.state_set('jira:meta', p->'meta', soar2.cfg_num('jira_meta_ttl_sec', NULL)::int);
    DELETE FROM soar2.state WHERE key = 'jira:meta_error';
  ELSE
    PERFORM soar2.state_set('jira:meta_error', jsonb_build_object('error', p->>'error', 'at', now()),
                            soar2.cfg_num('jira_meta_retry_sec', NULL)::int);
  END IF;
  RETURN jsonb_build_object('ok', COALESCE((p->>'ok')::boolean, false), 'meta', p->'meta', 'error', p->>'error');
END $$;

-- the old fixed default gives way to discovery, unless you changed it
UPDATE soar2.config SET value = '', note = 'empty = the transition into a "done" status category, found per issue', updated_at = now()
 WHERE name = 'jira_done_transition_name' AND value = 'Done';

COMMIT;
