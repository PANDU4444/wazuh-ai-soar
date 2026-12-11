-- SOAR v2 · 001 schema
-- Laptop profile: PostgreSQL holds durable state, hot counters/leases and the job queue (no Redis).
-- Idempotent. Apply with 002_core.sql and 003_seed.sql (see v2/stack/README.md).

BEGIN;

CREATE SCHEMA IF NOT EXISTS soar2;

-- ─── Configuration ──────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS soar2.config (
  name       text PRIMARY KEY,
  value      text NOT NULL DEFAULT '',
  note       text NOT NULL DEFAULT '',
  updated_at timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS soar2.ip_allowlist (
  ip     cidr PRIMARY KEY,                        -- a single host is stored as /32 or /128
  reason text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS soar2.internal_network (
  cidr      cidr PRIMARY KEY,                     -- your own networks/hosts beyond the IANA non-public blocks
  note      text NOT NULL DEFAULT '',
  source    text NOT NULL DEFAULT 'manual',       -- manual | wazuh-agent (learned from alerts)
  last_seen timestamptz
);

-- IANA address registries (special-purpose + address space), loaded and refreshed by the pipeline
-- (soar2.ip_registry_load); soar2.ip_class decides "public" from these rows, not from hardcoded ranges
CREATE TABLE IF NOT EXISTS soar2.ip_registry (
  cidr               cidr NOT NULL,
  source             text NOT NULL,
  name               text NOT NULL DEFAULT '',
  globally_reachable boolean NOT NULL,
  refreshed_at       timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (cidr, source)
);
CREATE INDEX IF NOT EXISTS ip_registry_cidr ON soar2.ip_registry USING gist (cidr inet_ops);

CREATE TABLE IF NOT EXISTS soar2.asset_criticality (
  prefix text PRIMARY KEY,                        -- lower-case agent-name prefix
  weight int  NOT NULL CHECK (weight BETWEEN 0 AND 20),
  note   text NOT NULL DEFAULT ''
);

CREATE TABLE IF NOT EXISTS soar2.tenant (
  tenant_id text PRIMARY KEY,
  name      text NOT NULL DEFAULT '',
  enabled   boolean NOT NULL DEFAULT true
);

CREATE TABLE IF NOT EXISTS soar2.tenant_map (
  match_type  text NOT NULL CHECK (match_type IN ('header','webhook_path','manager','agent_prefix')),
  match_value text NOT NULL,
  tenant_id   text NOT NULL REFERENCES soar2.tenant(tenant_id),
  priority    int  NOT NULL DEFAULT 100,
  PRIMARY KEY (match_type, match_value)
);

CREATE TABLE IF NOT EXISTS soar2.tenant_config (
  tenant_id text NOT NULL REFERENCES soar2.tenant(tenant_id),
  name      text NOT NULL,
  value     text NOT NULL,
  PRIMARY KEY (tenant_id, name)
);

-- Orchestrator routing: one row per stage. workflow_id is filled in when the workflow exists.
CREATE TABLE IF NOT EXISTS soar2.stage (
  stage          text PRIMARY KEY,
  workflow_id    text    NOT NULL DEFAULT '',
  enabled        boolean NOT NULL DEFAULT false,
  max_inflight   int     NOT NULL DEFAULT 2   CHECK (max_inflight >= 0),
  batch_size     int     NOT NULL DEFAULT 10  CHECK (batch_size > 0),
  lease_sec      int     NOT NULL DEFAULT 300 CHECK (lease_sec > 0),
  defer_in_storm boolean NOT NULL DEFAULT false,
  dry_run        boolean NOT NULL DEFAULT true,
  note           text    NOT NULL DEFAULT ''
);

-- LLM Gateway: model per role. One model may serve several roles.
CREATE TABLE IF NOT EXISTS soar2.ai_model (
  role            text PRIMARY KEY CHECK (role IN ('triage','deep','fast','embed')),
  provider        text NOT NULL CHECK (provider IN ('ollama','openai')),
  base_url        text NOT NULL,
  model           text NOT NULL,
  num_ctx         int  NOT NULL DEFAULT 8192,
  max_tokens      int  NOT NULL DEFAULT 900,
  temperature     numeric NOT NULL DEFAULT 0.1,
  repeat_penalty  numeric NOT NULL DEFAULT 1.0,
  seed            int  NOT NULL DEFAULT 7,
  keep_alive      text NOT NULL DEFAULT '30m',
  think           boolean NOT NULL DEFAULT false,
  max_concurrency int  NOT NULL DEFAULT 1,
  timeout_ms      int  NOT NULL DEFAULT 240000,
  enabled         boolean NOT NULL DEFAULT true,
  updated_at      timestamptz NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS soar2.prompt (
  name       text NOT NULL,
  version    int  NOT NULL,
  system     text NOT NULL,
  schema     jsonb NOT NULL,
  notes      text NOT NULL DEFAULT '',
  active     boolean NOT NULL DEFAULT false,
  created_at timestamptz NOT NULL DEFAULT now(),
  PRIMARY KEY (name, version)
);
CREATE UNIQUE INDEX IF NOT EXISTS prompt_one_active ON soar2.prompt (name) WHERE active;

-- Evidence collectors per category (Wazuh Indexer query templates)
CREATE TABLE IF NOT EXISTS soar2.playbook (
  category   text NOT NULL,
  collector  text NOT NULL,
  enabled    boolean NOT NULL DEFAULT true,
  window_min int  NOT NULL DEFAULT 60,
  query      jsonb NOT NULL,
  summary    text NOT NULL DEFAULT '',
  PRIMARY KEY (category, collector)
);

-- ─── Incidents, alerts, timeline ────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS soar2.incident (
  incident_id     uuid PRIMARY KEY DEFAULT gen_random_uuid(),
  ref             bigserial UNIQUE,                 -- shown as INC-<ref>
  tenant_id       text NOT NULL DEFAULT 'default',
  correlation_key text NOT NULL,
  status          text NOT NULL DEFAULT 'OPEN' CHECK (status IN ('OPEN','CLOSED','SUPERSEDED')),
  stage           text NOT NULL DEFAULT 'new'  CHECK (stage IN ('new','enriched','triaged','decided')),
  category        text NOT NULL,
  severity        text NOT NULL,
  max_level       int  NOT NULL DEFAULT 0,
  alert_count     int  NOT NULL DEFAULT 1,
  dup_count       int  NOT NULL DEFAULT 0,
  risk_det        int,
  risk_ai         int,
  risk_final      int,
  band            text CHECK (band IN ('BLOCK','REVIEW','INFO')),
  ti_verdict      text,
  ti_score        int,
  ai_verdict      text,
  ai_confidence   int,
  ai_summary      text,
  entities        jsonb NOT NULL DEFAULT '{}',      -- agents, ips, users, files, urls, cves (capped)
  details         jsonb NOT NULL DEFAULT '{}',      -- rule/cve/file/user detail maps (capped)
  iocs            jsonb NOT NULL DEFAULT '[]',
  mitre           text[] NOT NULL DEFAULT '{}',
  flags           jsonb NOT NULL DEFAULT '{}',      -- rule_key, high_signal, crit_path_seen, storm, ...
  jira_key        text,
  slack_channel   text,
  slack_ts        text,
  case_cursor     bigint NOT NULL DEFAULT 0,        -- last event mirrored to Jira
  notify_cursor   bigint NOT NULL DEFAULT 0,        -- last event mirrored to Slack
  block_state     text,
  protected       boolean NOT NULL DEFAULT false,   -- analyst reopened: never auto-close
  supersedes      uuid REFERENCES soar2.incident(incident_id) ON DELETE SET NULL,
  first_seen      timestamptz NOT NULL DEFAULT now(),
  last_seen       timestamptz NOT NULL DEFAULT now(),
  last_change_at  timestamptz,                      -- last material change
  closed_at       timestamptz,
  closed_reason   text,
  created_at      timestamptz NOT NULL DEFAULT now(),
  updated_at      timestamptz NOT NULL DEFAULT now()
);
CREATE UNIQUE INDEX IF NOT EXISTS incident_one_open_per_key ON soar2.incident (tenant_id, correlation_key) WHERE status = 'OPEN';
CREATE INDEX IF NOT EXISTS incident_open_idle  ON soar2.incident (last_seen) WHERE status = 'OPEN';
CREATE INDEX IF NOT EXISTS incident_key_recent ON soar2.incident (tenant_id, correlation_key, last_seen DESC);
CREATE INDEX IF NOT EXISTS incident_closed_at  ON soar2.incident (closed_at) WHERE status <> 'OPEN';

CREATE TABLE IF NOT EXISTS soar2.alert (
  alert_id       uuid PRIMARY KEY,
  incident_id    uuid REFERENCES soar2.incident(incident_id) ON DELETE CASCADE,
  tenant_id      text NOT NULL DEFAULT 'default',
  ts             timestamptz NOT NULL,              -- Wazuh event time
  received_at    timestamptz NOT NULL DEFAULT now(),
  rule_id        text NOT NULL DEFAULT '',
  rule_level     int  NOT NULL DEFAULT 0,
  rule_desc      text NOT NULL DEFAULT '',
  category       text NOT NULL DEFAULT 'other',
  severity       text NOT NULL DEFAULT 'low',
  agent_id       text NOT NULL DEFAULT '',
  agent_name     text NOT NULL DEFAULT '',
  src_ip         inet,
  dst_ip         inet,
  username       text NOT NULL DEFAULT '',
  flood_eligible boolean NOT NULL DEFAULT false,
  dedup_count    int  NOT NULL DEFAULT 1,
  mitre          text[] NOT NULL DEFAULT '{}',
  iocs           jsonb NOT NULL DEFAULT '[]',
  facts          jsonb NOT NULL DEFAULT '{}'        -- file, url, cve/vuln, aws, groups, full_log (<= 900 chars)
);
CREATE INDEX IF NOT EXISTS alert_by_incident ON soar2.alert (incident_id, ts);
CREATE INDEX IF NOT EXISTS alert_by_ts       ON soar2.alert (ts);
CREATE INDEX IF NOT EXISTS alert_agent_ts    ON soar2.alert (agent_name, ts);
CREATE INDEX IF NOT EXISTS alert_src_ts      ON soar2.alert (src_ip, ts) WHERE src_ip IS NOT NULL;

CREATE TABLE IF NOT EXISTS soar2.event (
  event_id    bigserial PRIMARY KEY,
  incident_id uuid NOT NULL REFERENCES soar2.incident(incident_id) ON DELETE CASCADE,
  ts          timestamptz NOT NULL DEFAULT now(),
  actor       text NOT NULL,                        -- ingest|enrich|ai|decide|case|notify|response|analyst|housekeeping
  type        text NOT NULL,                        -- created|escalated|enriched|triaged|decided|paged|block_requested|blocked|closed|feedback|...
  notify      text NOT NULL DEFAULT 'none' CHECK (notify IN ('page','thread','none')),
  ticket      boolean NOT NULL DEFAULT false,       -- mirror as a Jira comment
  data        jsonb NOT NULL DEFAULT '{}'
);
CREATE INDEX IF NOT EXISTS event_by_incident ON soar2.event (incident_id, event_id);

-- ─── Job bus ────────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS soar2.job (
  job_id       bigserial PRIMARY KEY,
  stage        text NOT NULL,                       -- enrich|triage|investigate|decide|case|notify|respond|learn|report
  action       text NOT NULL DEFAULT 'run',
  incident_id  uuid REFERENCES soar2.incident(incident_id) ON DELETE CASCADE,
  dedupe_key   text,                                -- coalesces queued work, e.g. 'triage:<incident>'
  payload      jsonb NOT NULL DEFAULT '{}',
  priority     smallint NOT NULL DEFAULT 5,         -- 0 = most urgent
  status       text NOT NULL DEFAULT 'queued' CHECK (status IN ('queued','running','done','dead','cancelled')),
  attempts     int  NOT NULL DEFAULT 0,
  max_attempts int  NOT NULL DEFAULT 5,
  run_after    timestamptz NOT NULL DEFAULT now(),
  lease_until  timestamptz,
  claimed_by   text,
  last_error   text,
  result       jsonb,
  created_at   timestamptz NOT NULL DEFAULT now(),
  updated_at   timestamptz NOT NULL DEFAULT now(),
  done_at      timestamptz
);
CREATE UNIQUE INDEX IF NOT EXISTS job_coalesce         ON soar2.job (dedupe_key) WHERE status = 'queued';
CREATE INDEX IF NOT EXISTS        job_due              ON soar2.job (stage, priority, run_after) WHERE status = 'queued';
CREATE INDEX IF NOT EXISTS        job_running          ON soar2.job (stage, lease_until) WHERE status = 'running';
CREATE INDEX IF NOT EXISTS        job_running_incident ON soar2.job (stage, incident_id) WHERE status = 'running';
CREATE INDEX IF NOT EXISTS        job_finished         ON soar2.job (done_at) WHERE status IN ('done','dead','cancelled');

-- ─── Threat intel cache (durable; there is no Redis layer on the laptop) ────

CREATE TABLE IF NOT EXISTS soar2.ioc (
  value      text NOT NULL,
  type       text NOT NULL,                         -- ip|domain|url|md5|sha1|sha256|cve
  provider   text NOT NULL,                         -- geoip|abuseipdb|otx|threatfox|urlhaus|kev|epss
  verdict    text,                                  -- malicious|suspicious|clean|unknown
  score      int,
  data       jsonb NOT NULL DEFAULT '{}',
  checked_at timestamptz NOT NULL DEFAULT now(),
  expires_at timestamptz NOT NULL,
  PRIMARY KEY (value, provider)
);
CREATE INDEX IF NOT EXISTS ioc_expiry ON soar2.ioc (expires_at);

-- ─── AI records ─────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS soar2.ai_verdict (
  id             bigserial PRIMARY KEY,
  incident_id    uuid REFERENCES soar2.incident(incident_id) ON DELETE SET NULL,  -- kept for evaluation
  job_id         bigint,
  task           text NOT NULL,                     -- triage|investigate|storm_summary|report_section
  role           text NOT NULL,
  provider       text,
  model          text,
  prompt_version text,
  evidence       jsonb NOT NULL,                    -- exact evidence pack sent: enables replay and eval
  output         jsonb,                             -- validated model output
  status         text NOT NULL,                     -- ok|invalid|timeout|error|skipped
  latency_ms     int,
  tokens_in      int,
  tokens_out     int,
  analyst_label  text,
  labeled_at     timestamptz,
  created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ai_verdict_by_incident ON soar2.ai_verdict (incident_id, created_at DESC);

CREATE TABLE IF NOT EXISTS soar2.ai_call (
  id            bigserial PRIMARY KEY,
  ts            timestamptz NOT NULL DEFAULT now(),
  task          text NOT NULL,
  role          text NOT NULL,
  provider      text,
  model         text,
  job_ref       text,
  status        text NOT NULL,                      -- ok|invalid|timeout|error|busy|breaker_open
  queue_wait_ms int,
  latency_ms    int,
  load_ms       int,
  tokens_in     int,
  tokens_out    int,
  schema_valid  boolean,
  repaired      boolean NOT NULL DEFAULT false,
  error         text
);
CREATE INDEX IF NOT EXISTS ai_call_ts ON soar2.ai_call (ts);

CREATE TABLE IF NOT EXISTS soar2.ai_eval (
  id             bigserial PRIMARY KEY,
  run_id         text NOT NULL,
  model          text NOT NULL,
  prompt_version text,
  sample_ref     text NOT NULL,                     -- ai_verdict id or fixture name
  expected       jsonb,
  output         jsonb,
  correct        boolean,
  schema_valid   boolean,
  latency_ms     int,
  tokens_in      int,
  tokens_out     int,
  created_at     timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS ai_eval_run ON soar2.ai_eval (run_id);

-- ─── Analyst feedback and containment ───────────────────────────────────────

CREATE TABLE IF NOT EXISTS soar2.feedback (
  id          bigserial PRIMARY KEY,
  incident_id uuid NOT NULL REFERENCES soar2.incident(incident_id) ON DELETE CASCADE,
  verdict     text NOT NULL CHECK (verdict IN ('true_positive','false_positive','benign','reopen','escalate')),
  analyst     text NOT NULL DEFAULT '',
  notes       text NOT NULL DEFAULT '',
  source      text NOT NULL DEFAULT 'form',         -- form|api|panel (the Control Panel)
  created_at  timestamptz NOT NULL DEFAULT now()
);
CREATE INDEX IF NOT EXISTS feedback_by_incident ON soar2.feedback (incident_id, created_at DESC);

CREATE TABLE IF NOT EXISTS soar2.action (
  id           bigserial PRIMARY KEY,
  incident_id  uuid NOT NULL REFERENCES soar2.incident(incident_id) ON DELETE CASCADE,
  type         text NOT NULL CHECK (type IN ('block_ip','unblock_ip','isolate_host')),
  target       text NOT NULL,
  agent_id     text NOT NULL DEFAULT '',
  state        text NOT NULL CHECK (state IN ('proposed','awaiting_approval','approved','denied','expired','succeeded','failed')),
  attempts     int  NOT NULL DEFAULT 0,
  retry_after  timestamptz,
  requested_at timestamptz NOT NULL DEFAULT now(),
  decided_at   timestamptz,
  decided_by   text,
  executed_at  timestamptz,
  result       jsonb
);
CREATE UNIQUE INDEX IF NOT EXISTS action_one_active ON soar2.action (type, target)
  WHERE state IN ('proposed','awaiting_approval','approved');

-- ─── Reports ────────────────────────────────────────────────────────────────

CREATE TABLE IF NOT EXISTS soar2.report (
  id           bigserial PRIMARY KEY,
  report_type  text NOT NULL,                       -- daily_24h|shift_handover|on_demand
  window_start timestamptz NOT NULL,
  window_end   timestamptz NOT NULL,
  status       text NOT NULL,                       -- ok|degraded|failed
  model        text,
  stats        jsonb NOT NULL DEFAULT '{}',
  report       jsonb,
  rendered     text,
  error        text,
  created_at   timestamptz NOT NULL DEFAULT now()
);

-- ─── Hot state (replaces Redis on the laptop) ───────────────────────────────

-- Windowed counters: dedup, flood, storm rate, budgets. UNLOGGED: fast, may reset after a crash.
CREATE UNLOGGED TABLE IF NOT EXISTS soar2.counter (
  key        text PRIMARY KEY,
  n          bigint NOT NULL,
  expires_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS counter_expiry ON soar2.counter (expires_at);

-- Named leases: GPU semaphore slots, single-flight locks
CREATE UNLOGGED TABLE IF NOT EXISTS soar2.lease (
  name        text PRIMARY KEY,
  holder      text,
  lease_until timestamptz NOT NULL DEFAULT '-infinity'
);

-- Small named state values: storm flag, kick debounce, heartbeats
CREATE TABLE IF NOT EXISTS soar2.state (
  key        text PRIMARY KEY,
  value      jsonb NOT NULL DEFAULT '{}',
  expires_at timestamptz,
  updated_at timestamptz NOT NULL DEFAULT now()
);

-- Circuit breaker per model role
CREATE TABLE IF NOT EXISTS soar2.breaker (
  role       text PRIMARY KEY,
  state      text NOT NULL DEFAULT 'closed' CHECK (state IN ('closed','open','half_open')),
  failures   int  NOT NULL DEFAULT 0,
  open_until timestamptz,
  last_error text,
  updated_at timestamptz NOT NULL DEFAULT now()
);

COMMIT;
