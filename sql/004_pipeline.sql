-- SOAR v2 · 004 pipeline: ingest, worker context, effects, housekeeping, feedback.
-- Idempotent (CREATE OR REPLACE). Workers follow one pattern:
--   load context (soar2.job_context) → pure JS decides → external calls → soar2.apply(effects)

BEGIN;

-- ─── Small helpers ──────────────────────────────────────────────────────────

CREATE OR REPLACE FUNCTION soar2.safe_inet(p text)
RETURNS inet LANGUAGE plpgsql IMMUTABLE AS $$
BEGIN
  IF p IS NULL OR btrim(p) = '' THEN RETURN NULL; END IF;
  RETURN btrim(p)::inet;
EXCEPTION WHEN others THEN RETURN NULL;
END $$;

CREATE OR REPLACE FUNCTION soar2.safe_uuid(p text)
RETURNS uuid LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN lower(btrim(COALESCE(p, ''))) ~ '^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$'
              THEN btrim(p)::uuid END
$$;

CREATE OR REPLACE FUNCTION soar2.safe_num(p text)
RETURNS numeric LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN btrim(COALESCE(p, '')) ~ '^-?[0-9]+(\.[0-9]+)?$' THEN btrim(p)::numeric END
$$;

CREATE OR REPLACE FUNCTION soar2.cat_rank(p text)
RETURNS int LANGUAGE sql IMMUTABLE AS $$
  SELECT COALESCE(array_position(ARRAY['critical','flood','internal_recon','web_attack','authentication',
                                       'privilege','system_change','fim','cve','aws','other'], p), 99)
$$;

CREATE OR REPLACE FUNCTION soar2.sev_rank(p text)
RETURNS int LANGUAGE sql IMMUTABLE AS $$
  SELECT COALESCE(array_position(ARRAY['low','medium','high','critical'], p), 0)
$$;

-- add a string to a jsonb array once, up to a cap
CREATE OR REPLACE FUNCTION soar2.jarr_add(p_arr jsonb, p_val text, p_cap int DEFAULT 100)
RETURNS jsonb LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE
           WHEN p_val IS NULL OR p_val = '' THEN COALESCE(p_arr, '[]'::jsonb)
           WHEN COALESCE(p_arr, '[]'::jsonb) ? p_val THEN p_arr
           WHEN jsonb_array_length(COALESCE(p_arr, '[]'::jsonb)) >= p_cap THEN p_arr
           ELSE COALESCE(p_arr, '[]'::jsonb) || to_jsonb(p_val) END
$$;

-- bump details[map][key] = {count, last, ...meta}; at most p_cap keys per map (overflow is counted)
CREATE OR REPLACE FUNCTION soar2.detail_bump(p_details jsonb, p_map text, p_key text, p_meta jsonb, p_cap int DEFAULT 100)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE d jsonb := COALESCE(p_details, '{}'::jsonb); m jsonb; cur jsonb;
BEGIN
  IF p_key IS NULL OR p_key = '' THEN RETURN d; END IF;
  m := COALESCE(d->p_map, '{}'::jsonb);
  IF NOT (m ? p_key) AND (SELECT count(*) FROM jsonb_object_keys(m)) >= p_cap THEN
    RETURN jsonb_set(d, '{_overflow}', to_jsonb(COALESCE((d->>'_overflow')::int, 0) + 1));
  END IF;
  cur := COALESCE(m->p_key, '{}'::jsonb);
  cur := cur || jsonb_strip_nulls(COALESCE(p_meta, '{}'::jsonb))
             || jsonb_build_object('count', COALESCE((cur->>'count')::int, 0) + 1, 'last', now());
  RETURN jsonb_set(d, ARRAY[p_map], m || jsonb_build_object(p_key, cur));
END $$;

-- v1's correlation grain, ported once (v1 kept two copies in sync with a test harness)
CREATE OR REPLACE FUNCTION soar2.correlation_key(
  p_mode text, p_cat text, p_agent text, p_src text, p_user text, p_rule text,
  p_mitre1 text, p_bucket text, p_err text, p_crit_fim boolean, p_flood_eligible boolean)
RETURNS text LANGUAGE sql IMMUTABLE AS $$
  SELECT CASE WHEN p_mode = 'legacy' THEN
    CASE
      WHEN p_cat IN ('web_attack','internal_recon','critical','flood') THEN p_cat || '|' || p_agent || '|' || p_src
      WHEN p_cat = 'authentication' THEN p_cat || '|' || p_agent || '|' || COALESCE(NULLIF(p_src, ''), p_user)
      WHEN p_cat = 'fim' THEN p_cat || '|' || p_agent || '|' || CASE WHEN p_crit_fim THEN 'critical' ELSE 'routine' END
      WHEN p_cat = 'privilege' THEN p_cat || '|' || p_agent || '|' || p_user
      ELSE p_cat || '|' || p_agent END
  ELSE
    CASE
      WHEN p_cat = 'internal_recon' THEN 'internal_recon|' || p_agent || '|' || p_src
      WHEN p_cat = 'privilege' THEN 'privilege|' || p_agent || '|' || p_user
      WHEN p_cat = 'cve' THEN 'cve|' || p_agent
      WHEN p_cat = 'aws' AND p_bucket <> '' THEN 'aws|' || p_bucket || CASE WHEN p_err <> '' THEN '|' || p_err ELSE '' END
      WHEN p_cat = 'fim' THEN 'fim|' || p_rule || '|' || CASE WHEN p_crit_fim THEN 'critical' ELSE 'routine' END
      WHEN p_flood_eligible AND p_src <> '' THEN 'ioc|' || p_src
      WHEN p_mitre1 <> '' THEN 'mitre|' || p_mitre1 || '|' || p_rule
      ELSE 'rule|' || COALESCE(NULLIF(p_rule, ''), p_cat) || '|' || p_cat END
  END
$$;

-- ─── Ingest: one call per webhook batch ─────────────────────────────────────
-- Input: array of alerts normalized by the Ingest workflow's Code node.
-- Output: {results:[{alert_id,status,incident_id,ref,reasons,jobs}], kick, storm}

CREATE OR REPLACE FUNCTION soar2.ingest(p_alerts jsonb)
RETURNS jsonb LANGUAGE plpgsql AS $$
DECLARE
  a jsonb; v_ioc jsonb;
  v_now      timestamptz := now();
  v_results  jsonb := '[]'::jsonb;
  v_any_kick boolean := false;
  v_urgent   boolean := false;
  v_storm    boolean := soar2.storm_active();
  -- config
  c_mode      text     := soar2.cfg('correlation_mode', 'attacker');
  c_window    interval := make_interval(mins => soar2.cfg_num('correlation_window_min', 120)::int);
  c_reopen    interval := make_interval(hours => soar2.cfg_num('v2_reopen_window_hours', 24)::int);
  c_dedup_ttl int      := (soar2.cfg_num('dedup_ttl_min', 60) * 60)::int;
  c_esc       int[]    := ARRAY(SELECT soar2.safe_num(x)::int FROM unnest(string_to_array(
                             soar2.cfg('dedup_escalate_thresholds', '100,500,1000,5000,10000'), ',')) x
                           WHERE soar2.safe_num(x) IS NOT NULL);
  c_esc_cats  text[]   := string_to_array(replace(soar2.cfg('volume_escalate_categories',
                             'authentication,web_attack,critical,flood,internal_recon,privilege'), ' ', ''), ',');
  c_flood_cat   int    := soar2.cfg_num('flood_category_at', 25)::int;
  c_flood_spike int    := soar2.cfg_num('flood_spike_at', 100)::int;
  c_storm_at    int    := soar2.cfg_num('storm_per_min', 8)::int;
  -- per alert
  inc soar2.incident%ROWTYPE;
  v_tenant text; v_level int; v_rule text; v_agent text; v_user text; v_mitre1 text;
  v_ip inet; v_agent_ip inet; v_src text; v_cls jsonb; v_public boolean; v_flood_eligible boolean; v_internal_src boolean;
  v_flood bigint; v_rate bigint; v_storm_transition boolean;
  v_cat text; v_orig_cat text; v_sev text; v_crit_fim boolean; v_key text;
  v_dedup bigint; v_dedup_escalated boolean; v_telemetry boolean;
  v_found boolean; v_new boolean; v_reopened boolean; v_superseded uuid;
  v_iid uuid; v_ref bigint;
  v_reasons text[]; v_jobs jsonb; v_prio int;
  v_old_level int; v_old_cat text; v_old_flags jsonb; v_old_agents jsonb;
  v_ent jsonb; v_det jsonb; v_iocs jsonb; v_new_iocs jsonb; v_mitre text[]; v_flags_set jsonb;
  v_cve text; v_cve_first boolean; v_cvss numeric; v_new_count int;
BEGIN
  FOR a IN SELECT value FROM jsonb_array_elements(COALESCE(p_alerts, '[]'::jsonb)) LOOP
    v_reasons := '{}'; v_jobs := '[]'::jsonb; v_flags_set := '{}'::jsonb;
    v_new := false; v_reopened := false; v_superseded := NULL;
    v_dedup_escalated := false; v_telemetry := false; v_storm_transition := false; v_orig_cat := NULL;

    v_tenant := COALESCE(NULLIF(a->>'tenant_id', ''), 'default');
    v_level  := COALESCE(soar2.safe_num(a->>'rule_level')::int, 0);
    v_rule   := COALESCE(a->>'rule_id', '');
    v_agent  := COALESCE(NULLIF(a->>'agent_name', ''), a->>'agent_id', '');
    v_user   := COALESCE(a->>'user', '');
    v_mitre1 := COALESCE(a->'mitre_ids'->>0, '');
    -- our own hosts are never "attackers": each Wazuh agent's address is learned as internal before classification
    v_agent_ip := soar2.safe_inet(a->>'agent_ip');
    IF v_agent_ip IS NOT NULL AND COALESCE(soar2.cfg_bool('learn_agent_ips', NULL), false) THEN
      INSERT INTO soar2.internal_network AS n (cidr, note, source, last_seen)
      VALUES (host(v_agent_ip)::cidr, left('Wazuh agent ' || v_agent, 200), 'wazuh-agent', v_now)
      ON CONFLICT (cidr) DO UPDATE SET last_seen = EXCLUDED.last_seen
       WHERE n.source = 'wazuh-agent' AND n.last_seen IS DISTINCT FROM EXCLUDED.last_seen
         AND (n.last_seen IS NULL OR n.last_seen < EXCLUDED.last_seen - interval '1 hour');   -- write at most hourly per agent
    END IF;
    v_ip     := soar2.safe_inet(a->>'src_ip');
    v_src    := COALESCE(host(v_ip), '');
    v_cls    := soar2.ip_class(v_ip);
    v_public := COALESCE((v_cls->>'public')::boolean, false);
    v_flood_eligible := v_public AND NOT COALESCE((v_cls->>'allowlisted')::boolean, false);
    v_internal_src   := v_ip IS NOT NULL AND NOT v_public;

    -- flood (per public source) and storm (global rate) count every alert, duplicates included
    v_flood := CASE WHEN v_flood_eligible THEN soar2.counter_hit('flood:' || v_src, 300, 1, true) ELSE 0 END;
    v_rate  := soar2.counter_hit('rate:' || to_char(v_now, 'YYYYMMDDHH24MI'), 120);
    IF NOT v_storm AND v_rate >= c_storm_at THEN
      v_storm := true;
      PERFORM soar2.state_set('storm', jsonb_build_object('active', true, 'started_at', v_now, 'rate', v_rate));
    END IF;
    IF v_storm AND soar2.state_get('storm_notice') IS NULL THEN
      PERFORM soar2.state_set('storm_notice', jsonb_build_object('at', v_now), 900);
      v_storm_transition := true;
      PERFORM soar2.enqueue('notify', 'ops', NULL, 'notify:ops:storm',
        jsonb_build_object('kind', 'storm_started', 'rate_per_min', v_rate, 'top_sources',
          (SELECT COALESCE(jsonb_agg(jsonb_build_object('ip', substr(c.key, 7), 'alerts', c.n) ORDER BY c.n DESC), '[]'::jsonb)
             FROM (SELECT key, n FROM soar2.counter WHERE key LIKE 'flood:%' AND expires_at > v_now
                    ORDER BY n DESC LIMIT 3) c)), 0, 0);
      v_urgent := true;
    END IF;

    -- category: the parts that need state (internal source, flood counts, level 12+)
    v_cat := COALESCE(NULLIF(a->>'base_category', ''), 'other');
    IF COALESCE((a->>'is_web')::boolean, false) AND v_internal_src AND v_cat IN ('authentication', 'web_attack') THEN
      v_cat := 'internal_recon';
    END IF;
    -- level 12+ means "active critical event", except vulnerability findings: a critical CVE is a
    -- patch task on its host (it escalates via CVSS / critical_cve), not an attack in progress.
    IF (v_level >= 12 AND v_cat <> 'cve') OR v_flood >= c_flood_spike THEN v_cat := 'critical';
    ELSIF v_flood >= c_flood_cat THEN v_cat := 'flood';
    END IF;
    v_sev := COALESCE(NULLIF(a->>'severity', ''), 'low');
    IF v_cat = 'critical' THEN v_sev := 'critical'; END IF;
    v_crit_fim := COALESCE((a->'flags'->>'crit_fim_path')::boolean, false);
    v_key := soar2.correlation_key(c_mode, v_cat, v_agent, v_src, v_user, v_rule, v_mitre1,
               COALESCE(a->>'aws_bucket', ''), COALESCE(a->>'aws_error', ''), v_crit_fim, v_flood_eligible);

    -- exact-duplicate suppression (sliding window); attack-shaped repetition escalates at thresholds
    v_dedup := soar2.counter_hit('dedup:' || v_tenant || ':' || COALESCE(NULLIF(a->>'dedup_key', ''), a->>'alert_id'),
                                 c_dedup_ttl, 1, true);
    IF v_dedup > 1 THEN
      IF v_dedup = ANY (c_esc) THEN
        IF v_flood_eligible OR v_cat = ANY (c_esc_cats) THEN
          v_dedup_escalated := true; v_orig_cat := v_cat; v_cat := 'critical'; v_sev := 'critical';
          v_key := soar2.correlation_key(c_mode, v_cat, v_agent, v_src, v_user, v_rule, v_mitre1,
                     COALESCE(a->>'aws_bucket', ''), COALESCE(a->>'aws_error', ''), v_crit_fim, v_flood_eligible);
        ELSE
          v_telemetry := true;            -- benign telemetry at volume: counted, never escalated
        END IF;
      ELSIF NOT v_storm_transition THEN
        UPDATE soar2.incident SET dup_count = dup_count + 1, last_seen = GREATEST(last_seen, v_now), updated_at = v_now
         WHERE tenant_id = v_tenant AND correlation_key = v_key AND status = 'OPEN'
        RETURNING incident_id, ref INTO v_iid, v_ref;
        v_results := v_results || jsonb_build_object('alert_id', a->>'alert_id', 'status', 'duplicate',
                       'incident_id', v_iid, 'ref', v_ref, 'dedup_count', v_dedup);
        CONTINUE;
      END IF;
    END IF;

    -- correlate: same-key writers serialize; different keys run concurrently
    PERFORM pg_advisory_xact_lock(hashtext(v_tenant || '|' || v_key));
    SELECT * INTO inc FROM soar2.incident
     WHERE tenant_id = v_tenant AND correlation_key = v_key AND status = 'OPEN' FOR UPDATE;
    v_found := FOUND;

    IF v_found AND inc.last_seen < v_now - c_window THEN
      -- never overwrite an expired incident (v1 bug B5): retire it and link the new one
      UPDATE soar2.incident
         SET status = 'SUPERSEDED', closed_at = v_now, updated_at = v_now,
             closed_reason = 'correlation window expired; activity resumed as a new incident'
       WHERE incident_id = inc.incident_id;
      v_superseded := inc.incident_id;
      v_found := false;
    END IF;

    IF NOT v_found AND v_superseded IS NULL THEN
      SELECT * INTO inc FROM soar2.incident
       WHERE tenant_id = v_tenant AND correlation_key = v_key AND status = 'CLOSED' AND closed_at > v_now - c_reopen
       ORDER BY closed_at DESC LIMIT 1 FOR UPDATE;
      IF FOUND THEN
        UPDATE soar2.incident
           SET status = 'OPEN', closed_at = NULL, closed_reason = NULL, updated_at = v_now,
               flags = flags || jsonb_build_object('reopen_count', COALESCE((flags->>'reopen_count')::int, 0) + 1)
         WHERE incident_id = inc.incident_id
        RETURNING * INTO inc;
        v_found := true; v_reopened := true;
        v_reasons := v_reasons || 'reopened'::text;
      END IF;
    END IF;

    IF NOT v_found THEN
      INSERT INTO soar2.incident (tenant_id, correlation_key, category, severity, max_level, alert_count,
                                  supersedes, first_seen, last_seen, last_change_at, flags)
      VALUES (v_tenant, v_key, v_cat, v_sev, v_level, 0, v_superseded, v_now, v_now, v_now,
              jsonb_build_object('rule_key', v_rule || '|' || v_cat))
      RETURNING * INTO inc;
      v_new := true;
      v_reasons := v_reasons || 'created'::text;
      IF v_superseded IS NOT NULL THEN
        INSERT INTO soar2.event (incident_id, actor, type, notify, ticket, data)
        VALUES (v_superseded, 'ingest', 'superseded', 'thread', true,
                jsonb_build_object('by', inc.incident_id, 'by_ref', 'INC-' || inc.ref));
        PERFORM soar2.enqueue('case', 'sync', v_superseded, 'case:' || v_superseded, '{"reasons":["superseded"]}', 5, 0);
        PERFORM soar2.enqueue('notify', 'sync', v_superseded, 'notify:' || v_superseded, '{"reasons":["superseded"]}', 5, 0);
      END IF;
    END IF;

    -- merge the alert into the incident
    v_old_level  := inc.max_level;
    v_old_cat    := inc.category;
    v_old_flags  := COALESCE(inc.flags, '{}'::jsonb);
    v_old_agents := COALESCE(inc.entities->'agents', '[]'::jsonb);
    v_new_count  := inc.alert_count + 1;

    v_ent := COALESCE(inc.entities, '{}'::jsonb);
    v_ent := jsonb_set(v_ent, '{agents}',     soar2.jarr_add(v_ent->'agents', v_agent));
    v_ent := jsonb_set(v_ent, '{ips}',        soar2.jarr_add(v_ent->'ips', v_src));
    v_ent := jsonb_set(v_ent, '{users}',      soar2.jarr_add(v_ent->'users', v_user));
    v_ent := jsonb_set(v_ent, '{files}',      soar2.jarr_add(v_ent->'files', a->>'file_path'));
    v_ent := jsonb_set(v_ent, '{urls}',       soar2.jarr_add(v_ent->'urls', left(a->>'url', 300)));
    v_ent := jsonb_set(v_ent, '{cves}',       soar2.jarr_add(v_ent->'cves', a->>'cve'));
    v_ent := jsonb_set(v_ent, '{categories}', soar2.jarr_add(v_ent->'categories', v_cat));

    v_cve := NULLIF(a->>'cve', '');
    v_cvss := soar2.safe_num(a->>'vuln_cvss');
    v_cve_first := v_cve IS NOT NULL AND NOT (COALESCE(inc.details->'cves', '{}'::jsonb) ? v_cve);
    v_det := soar2.detail_bump(inc.details, 'rules', v_rule,
               jsonb_build_object('desc', left(a->>'rule_desc', 160), 'level', v_level));
    IF v_cve IS NOT NULL THEN
      v_det := soar2.detail_bump(v_det, 'cves', v_cve, jsonb_build_object(
                 'package', NULLIF(a->>'vuln_package', ''), 'severity', NULLIF(a->>'vuln_severity', ''),
                 'cvss', v_cvss, 'title', left(NULLIF(a->>'vuln_title', ''), 120)));
    END IF;
    IF COALESCE(a->>'file_path', '') <> '' THEN
      v_det := soar2.detail_bump(v_det, 'files', a->>'file_path', jsonb_build_object('change', left(a->>'rule_desc', 120)));
    END IF;
    IF v_user <> '' THEN
      v_det := soar2.detail_bump(v_det, 'users', v_user, '{}'::jsonb);
    END IF;

    v_iocs := COALESCE(inc.iocs, '[]'::jsonb);
    v_new_iocs := '[]'::jsonb;
    FOR v_ioc IN SELECT value FROM jsonb_array_elements(COALESCE(a->'iocs', '[]'::jsonb)) LOOP
      CONTINUE WHEN COALESCE(v_ioc->>'value', '') = '';
      -- an IP is an indicator only when the IANA registry and your internal networks say it is public
      CONTINUE WHEN v_ioc->>'type' = 'ip'
        AND NOT COALESCE((soar2.ip_class(soar2.safe_inet(v_ioc->>'value'))->>'public')::boolean, false);
      IF NOT (v_iocs @> jsonb_build_array(jsonb_build_object('value', v_ioc->>'value')))
         AND jsonb_array_length(v_iocs) < 200 THEN
        v_iocs := v_iocs || jsonb_build_array(jsonb_build_object('value', v_ioc->>'value', 'type', v_ioc->>'type'));
        IF v_ioc->>'type' IN ('ip','domain','url','md5','sha1','sha256','cve') THEN
          v_new_iocs := v_new_iocs || jsonb_build_array(v_ioc);
        END IF;
      END IF;
    END LOOP;

    v_mitre := ARRAY(SELECT DISTINCT m FROM unnest(inc.mitre || ARRAY(
                 SELECT jsonb_array_elements_text(COALESCE(a->'mitre_ids', '[]'::jsonb)))) m LIMIT 50);

    -- material changes: these, and only these, trigger re-assessment
    IF NOT v_new THEN
      IF v_level >= 10 AND v_level > v_old_level AND v_cat <> 'cve' THEN v_reasons := v_reasons || 'severity_escalation'::text; END IF;
      IF soar2.cat_rank(v_cat) < soar2.cat_rank(v_old_cat) THEN v_reasons := v_reasons || 'category_escalation'::text; END IF;
      IF jsonb_array_length(v_new_iocs) > 0 THEN v_reasons := v_reasons || 'new_ioc'::text; END IF;
      IF v_agent <> '' AND NOT (v_old_agents ? v_agent)
         AND (v_key LIKE 'ioc|%' OR v_key LIKE 'mitre|%' OR v_key LIKE 'rule|%') THEN
        v_reasons := v_reasons || 'spread'::text;
      END IF;
      IF v_new_count IN (10, 100, 1000) OR (v_new_count > 1000 AND v_new_count % 1000 = 0) THEN
        v_reasons := v_reasons || 'milestone'::text;
      END IF;
    END IF;
    IF v_crit_fim AND NOT COALESCE((v_old_flags->>'crit_path_seen')::boolean, false) THEN
      v_reasons := v_reasons || 'critical_path'::text;
      v_flags_set := v_flags_set || '{"crit_path_seen": true}'::jsonb;
    END IF;
    IF v_cve_first AND COALESCE(v_cvss, 0) >= 9
       AND (v_old_flags->>'cve_escalated_at' IS NULL
            OR (v_old_flags->>'cve_escalated_at')::timestamptz < v_now - interval '15 minutes') THEN
      v_reasons := v_reasons || 'critical_cve'::text;
      v_flags_set := v_flags_set || jsonb_build_object('cve_escalated_at', v_now);
    END IF;
    IF COALESCE((a->'flags'->>'auth_success')::boolean, false)
       AND COALESCE((v_old_flags->>'auth_failure_seen')::boolean, false)
       AND NOT COALESCE((v_old_flags->>'auth_success_seen')::boolean, false) THEN
      v_reasons := v_reasons || 'auth_success_after_failures'::text;
    END IF;
    IF COALESCE((a->'flags'->>'auth_failure')::boolean, false) THEN v_flags_set := v_flags_set || '{"auth_failure_seen": true}'::jsonb; END IF;
    IF COALESCE((a->'flags'->>'new_port')::boolean, false) THEN v_flags_set := v_flags_set || '{"new_port_seen": true}'::jsonb; END IF;
    IF COALESCE((a->'flags'->>'auth_success')::boolean, false) THEN v_flags_set := v_flags_set || '{"auth_success_seen": true}'::jsonb; END IF;
    IF v_dedup_escalated THEN
      v_reasons := v_reasons || 'volume_spike'::text;
      v_flags_set := v_flags_set || jsonb_build_object('dedup_escalated', true, 'dedup_count', v_dedup, 'original_category', v_orig_cat);
    END IF;
    IF v_storm_transition THEN v_reasons := v_reasons || 'storm'::text; END IF;

    UPDATE soar2.incident SET
      alert_count    = v_new_count,
      max_level      = GREATEST(max_level, v_level),
      severity       = CASE WHEN soar2.sev_rank(v_sev) > soar2.sev_rank(severity) THEN v_sev ELSE severity END,
      category       = CASE WHEN soar2.cat_rank(v_cat) < soar2.cat_rank(category) THEN v_cat ELSE category END,
      entities       = v_ent,
      details        = v_det,
      iocs           = v_iocs,
      mitre          = v_mitre,
      flags          = flags || v_flags_set || jsonb_build_object('last_rule_id', v_rule, 'last_rule_desc', left(a->>'rule_desc', 160)),
      last_seen      = GREATEST(last_seen, v_now),
      last_change_at = CASE WHEN cardinality(v_reasons) > 0 THEN v_now ELSE last_change_at END,
      updated_at     = v_now
    WHERE incident_id = inc.incident_id;

    INSERT INTO soar2.alert (alert_id, incident_id, tenant_id, ts, received_at, rule_id, rule_level, rule_desc, category, severity,
                             agent_id, agent_name, src_ip, dst_ip, username, flood_eligible, dedup_count, mitre, iocs, facts)
    VALUES ((a->>'alert_id')::uuid, inc.incident_id, v_tenant,
            CASE WHEN COALESCE(a->>'ts', '') ~ '^\d{4}-\d{2}-\d{2}T' THEN (a->>'ts')::timestamptz ELSE v_now END,
            CASE WHEN COALESCE(a->>'received_at', '') ~ '^\d{4}-\d{2}-\d{2}T' THEN (a->>'received_at')::timestamptz ELSE v_now END,        -- when the alert buffer got it (016)
            v_rule, v_level, left(COALESCE(a->>'rule_desc', ''), 500), v_cat, v_sev,
            COALESCE(a->>'agent_id', ''), COALESCE(a->>'agent_name', ''), v_ip, soar2.safe_inet(a->>'dst_ip'), v_user,
            v_flood_eligible, v_dedup::int,
            ARRAY(SELECT jsonb_array_elements_text(COALESCE(a->'mitre_ids', '[]'::jsonb))),
            COALESCE(a->'iocs', '[]'::jsonb),
            jsonb_strip_nulls(jsonb_build_object(
              'groups', a->'groups', 'file_path', NULLIF(a->>'file_path', ''), 'url', NULLIF(a->>'url', ''),
              'cve', v_cve, 'vuln_title', NULLIF(a->>'vuln_title', ''), 'vuln_severity', NULLIF(a->>'vuln_severity', ''),
              'vuln_package', NULLIF(a->>'vuln_package', ''), 'vuln_cvss', v_cvss,
              'aws_bucket', NULLIF(a->>'aws_bucket', ''), 'aws_error', NULLIF(a->>'aws_error', ''),
              'mitre_techniques', a->'mitre_techniques', 'agent_ip', NULLIF(a->>'agent_ip', ''),
              'flood_count', NULLIF(v_flood, 0), 'telemetry_volume', CASE WHEN v_telemetry THEN true END,
              'flags', a->'flags', 'full_log', left(COALESCE(a->>'full_log', ''), 900))))
    ON CONFLICT (alert_id) DO NOTHING;

    IF cardinality(v_reasons) > 0 THEN
      INSERT INTO soar2.event (incident_id, actor, type, data)
      VALUES (inc.incident_id, 'ingest',
              CASE WHEN v_new THEN 'created' WHEN v_reopened THEN 'reopened' ELSE 'changed' END,
              jsonb_strip_nulls(jsonb_build_object('reasons', to_jsonb(v_reasons), 'alert_id', a->>'alert_id',
                'rule_id', v_rule, 'level', v_level, 'category', v_cat, 'src_ip', NULLIF(v_src, ''),
                'agent', NULLIF(v_agent, ''), 'user', NULLIF(v_user, ''), 'desc', left(a->>'rule_desc', 160),
                'new_iocs', CASE WHEN jsonb_array_length(v_new_iocs) > 0 THEN v_new_iocs END)));

      v_prio := CASE
        WHEN v_cat = 'critical' OR v_level >= 12 OR v_dedup_escalated
             OR 'auth_success_after_failures' = ANY (v_reasons) THEN 0
        WHEN v_level >= 10 OR 'critical_path' = ANY (v_reasons) OR 'critical_cve' = ANY (v_reasons) THEN 1
        WHEN v_level >= 7 THEN 3
        ELSE 6 END;
      PERFORM soar2.enqueue('enrich', 'run', inc.incident_id, 'enrich:' || inc.incident_id,
                            jsonb_build_object('reasons', to_jsonb(v_reasons)), v_prio, 0);
      v_jobs := v_jobs || '"enrich"'::jsonb;
      v_any_kick := true;
      IF v_prio = 0 THEN                      -- fast lane: page before enrichment and AI finish
        PERFORM soar2.enqueue('decide', 'run', inc.incident_id, 'decide:' || inc.incident_id,
                              jsonb_build_object('reasons', to_jsonb(v_reasons), 'fast_lane', true), 0, 0);
        v_jobs := v_jobs || '"decide"'::jsonb;
        v_urgent := true;
      END IF;
    END IF;

    v_results := v_results || jsonb_build_object(
      'alert_id', a->>'alert_id', 'status', CASE WHEN v_new THEN 'new' ELSE 'updated' END,
      'incident_id', inc.incident_id, 'ref', 'INC-' || inc.ref, 'correlation_key', v_key,
      'category', v_cat, 'reasons', to_jsonb(v_reasons), 'jobs', v_jobs, 'dedup_count', v_dedup);
  END LOOP;

  RETURN jsonb_build_object('results', v_results, 'storm', v_storm,
    'kick', CASE WHEN v_urgent THEN true WHEN v_any_kick THEN soar2.try_kick(1500)
                 -- an empty batch is the Control Panel's "look for work now"
                 WHEN jsonb_array_length(COALESCE(p_alerts, '[]'::jsonb)) = 0
                 THEN EXISTS (SELECT 1 FROM soar2.job q WHERE q.status = 'queued' AND q.run_after <= now() AND q.stage <> 'triage')
                 ELSE false END);
END $$;

-- ─── Worker context: everything a worker needs, one row per job ─────────────

-- related-incident lookup for AI triage scans a time window of incidents
CREATE INDEX IF NOT EXISTS incident_seen_window ON soar2.incident (tenant_id, last_seen);

CREATE OR REPLACE FUNCTION soar2.job_context(p_jobs jsonb)
RETURNS SETOF jsonb LANGUAGE sql STABLE AS $$
  WITH j AS (
    SELECT value AS job
      FROM jsonb_array_elements(COALESCE(p_jobs, '[]'::jsonb))
  ), cfg AS (
    SELECT soar2.config_snapshot() AS snap
  )
  SELECT jsonb_build_object(
    'job', j.job,
    'cfg', (SELECT snap->'cfg' FROM cfg),
    'assets', (SELECT snap->'assets' FROM cfg),
    'stages', (SELECT snap->'stages' FROM cfg),
    'storm', soar2.storm_active(),
    'now', now(),
    'hour_key', to_char(now(), 'YYYYMMDDHH24'),
    'budgets', jsonb_build_object(
       'notify_used', soar2.counter_get('budget:notify:' || to_char(now(), 'YYYYMMDDHH24')),
       'ticket_used', soar2.counter_get('budget:ticket:' || to_char(now(), 'YYYYMMDDHH24')),
       'day_key', to_char(now(), 'YYYYMMDD'),
       'abuseipdb_used', soar2.counter_get('budget:abuseipdb:' || to_char(now(), 'YYYYMMDD')),
       'otx_used', soar2.counter_get('budget:otx:' || to_char(now(), 'YYYYMMDD')),
       'geoip_used', soar2.counter_get('budget:geoip:' || to_char(now(), 'YYYYMMDD')),
       'abusech_used', soar2.counter_get('budget:abusech:' || to_char(now(), 'YYYYMMDD')),
       -- threat-intel providers whose key was just rejected (012): skipped until the counter expires
       'ti_parked', (SELECT COALESCE(jsonb_agg(substr(c.key, 9) ORDER BY c.key), '[]'::jsonb)
                       FROM soar2.counter c WHERE c.key LIKE 'ti\_auth:%' AND c.expires_at > now())),
    'incident', CASE WHEN i.incident_id IS NULL THEN NULL
                     ELSE to_jsonb(i) || jsonb_build_object('ref_label', 'INC-' || i.ref) END,
    'alerts', CASE WHEN i.incident_id IS NULL THEN '[]'::jsonb ELSE COALESCE((
       SELECT jsonb_agg(d.x ORDER BY d.ts DESC) FROM (
         SELECT * FROM (
           SELECT DISTINCT ON (al.rule_id) al.ts,
                  jsonb_build_object('alert_id', al.alert_id, 'ts', al.ts, 'rule_id', al.rule_id, 'level', al.rule_level,
                    'desc', al.rule_desc, 'category', al.category, 'agent', al.agent_name, 'agent_id', al.agent_id,
                    'src_ip', host(al.src_ip),
                    'user', al.username, 'dedup_count', al.dedup_count, 'facts', al.facts) AS x
             FROM soar2.alert al WHERE al.incident_id = i.incident_id
            ORDER BY al.rule_id, al.ts DESC) u
          ORDER BY u.ts DESC LIMIT 5) d), '[]'::jsonb) END,
    'events_recent', CASE WHEN i.incident_id IS NULL THEN '[]'::jsonb ELSE COALESCE((
       SELECT jsonb_agg(to_jsonb(e) ORDER BY e.event_id) FROM (
         SELECT * FROM soar2.event ev WHERE ev.incident_id = i.incident_id ORDER BY ev.event_id DESC LIMIT 20) e), '[]'::jsonb) END,
    'events_case', CASE WHEN i.incident_id IS NULL THEN '[]'::jsonb ELSE COALESCE((
       SELECT jsonb_agg(to_jsonb(e) ORDER BY e.event_id) FROM (
         SELECT * FROM soar2.event ev WHERE ev.incident_id = i.incident_id AND ev.ticket AND ev.event_id > i.case_cursor
          ORDER BY ev.event_id LIMIT 50) e), '[]'::jsonb) END,
    'events_notify', CASE WHEN i.incident_id IS NULL THEN '[]'::jsonb ELSE COALESCE((
       SELECT jsonb_agg(to_jsonb(e) ORDER BY e.event_id) FROM (
         SELECT * FROM soar2.event ev WHERE ev.incident_id = i.incident_id AND ev.notify <> 'none' AND ev.event_id > i.notify_cursor
          ORDER BY ev.event_id LIMIT 50) e), '[]'::jsonb) END,
    'latest_ai', (SELECT jsonb_build_object('id', v.id, 'status', v.status, 'output', v.output, 'model', v.model,
                                            'created_at', v.created_at, 'latency_ms', v.latency_ms)
                    FROM soar2.ai_verdict v WHERE v.incident_id = i.incident_id AND v.task = 'triage'
                   ORDER BY v.created_at DESC LIMIT 1),
    'ti', CASE WHEN i.incident_id IS NULL THEN '[]'::jsonb ELSE COALESCE((
       SELECT jsonb_agg(jsonb_build_object('value', t.value, 'type', t.type, 'provider', t.provider, 'verdict', t.verdict,
                                           'score', t.score, 'data', t.data, 'checked_at', t.checked_at))
         FROM soar2.ioc t
        WHERE t.expires_at > now()
          AND t.value IN (SELECT x->>'value' FROM jsonb_array_elements(i.iocs) x)), '[]'::jsonb) END,
    'asset_weight', (SELECT a.weight FROM soar2.asset_criticality a
                      WHERE lower(COALESCE(i.entities->'agents'->>0, '')) LIKE a.prefix || '%'
                      ORDER BY length(a.prefix) DESC LIMIT 1),
    'rule_stats', (SELECT to_jsonb(rs) FROM soar2.rule_stats rs WHERE rs.rule_key = i.flags->>'rule_key'),
    'primary_ip', (SELECT jsonb_build_object('ip', x.ip) || soar2.ip_class(soar2.safe_inet(x.ip))
                     FROM jsonb_array_elements_text(COALESCE(i.entities->'ips', '[]'::jsonb)) AS x(ip)
                    WHERE COALESCE((soar2.ip_class(soar2.safe_inet(x.ip))->>'public')::boolean, false)
                    LIMIT 1),
    'host_campaign', CASE WHEN i.incident_id IS NULL OR COALESCE(i.entities->'agents'->>0, '') = '' THEN NULL ELSE (
       SELECT jsonb_build_object('agent', i.entities->'agents'->>0, 'distinct_sources', count(DISTINCT al.src_ip),
                                 'window_min', soar2.cfg_num('host_campaign_window_min', 5),
                                 'noticed', soar2.counter_get('campaign_notice:' || (i.entities->'agents'->>0)) > 0)
         FROM soar2.alert al
        WHERE al.agent_name = i.entities->'agents'->>0 AND al.flood_eligible
          AND al.ts > now() - make_interval(mins => soar2.cfg_num('host_campaign_window_min', 5)::int)) END,
    'actions', CASE WHEN i.incident_id IS NULL THEN '[]'::jsonb ELSE COALESCE((
       SELECT jsonb_agg(to_jsonb(ac) ORDER BY ac.id DESC) FROM (
         SELECT * FROM soar2.action x WHERE x.incident_id = i.incident_id
             OR x.target IN (SELECT jsonb_array_elements_text(COALESCE(i.entities->'ips', '[]'::jsonb)))
          ORDER BY x.id DESC LIMIT 10) ac), '[]'::jsonb) END,
    -- Jira settings learned from the site itself (011), cached with a TTL: the site URL + priority scheme
    -- (tickets; ticket links in Slack)
    'jira_meta', CASE WHEN j.job->>'stage' IN ('case', 'notify') THEN soar2.state_get('jira:meta') END,
    'feedback_code', CASE WHEN j.job->>'stage' IN ('case', 'notify') THEN soar2.feedback_code(i.incident_id) END,          -- for the link to the verdict form: only these two write it
    'jira_meta_error', CASE WHEN j.job->>'stage' = 'case' THEN soar2.state_get('jira:meta_error') END,
    -- AI stages only: other incidents sharing a host, user or source IP within ai_related_window_min, closest
    -- in event time first, so the model can see one attack that correlation split into several incidents.
    -- offset_sec uses Wazuh event time (first alert), falling back to first_seen.
    'related', CASE WHEN i.incident_id IS NULL OR COALESCE(j.job->>'stage', '') NOT IN ('triage', 'investigate') THEN '[]'::jsonb
      ELSE COALESCE((
       SELECT jsonb_agg(r.x ORDER BY r.dist)
         FROM (SELECT ARRAY(SELECT jsonb_array_elements_text(COALESCE(i.entities->'agents', '[]'::jsonb))) AS agents,
                      ARRAY(SELECT jsonb_array_elements_text(COALESCE(i.entities->'users', '[]'::jsonb))) AS users,
                      ARRAY(SELECT jsonb_array_elements_text(COALESCE(i.entities->'ips', '[]'::jsonb))) AS ips,
                      COALESCE((SELECT min(al.ts) FROM soar2.alert al WHERE al.incident_id = i.incident_id), i.first_seen) AS t0) me
        CROSS JOIN LATERAL (
          SELECT jsonb_build_object(
                   'ref', 'INC-' || o.ref,
                   'shared', to_jsonb(array_remove(ARRAY[
                      CASE WHEN COALESCE(o.entities->'agents', '[]'::jsonb) ?| me.agents THEN 'host' END,
                      CASE WHEN COALESCE(o.entities->'users', '[]'::jsonb) ?| me.users THEN 'user' END,
                      CASE WHEN COALESCE(o.entities->'ips', '[]'::jsonb) ?| me.ips THEN 'source_ip' END], NULL)),
                   'offset_sec', round(extract(epoch FROM ot.t0 - me.t0))::int,
                   'category', o.category, 'severity', o.severity, 'band', o.band,
                   'risk', COALESCE(o.risk_final, o.risk_det), 'status', o.status,
                   'alerts', o.alert_count, 'max_level', o.max_level,
                   'hosts', COALESCE(o.entities->'agents', '[]'::jsonb),
                   -- most recent first: after a brute force, the account that finally logged in leads the list
                   'users', (SELECT COALESCE(jsonb_agg(uu.u ORDER BY uu.t DESC), '[]'::jsonb)
                               FROM (SELECT al.username AS u, max(al.ts) AS t FROM soar2.alert al
                                      WHERE al.incident_id = o.incident_id AND al.username <> ''
                                      GROUP BY al.username ORDER BY max(al.ts) DESC LIMIT 5) uu),
                   'source_ips', COALESCE(o.entities->'ips', '[]'::jsonb),
                   -- up to 4 distinct rules, most severe first (a single "authentication success" must not be crowded out)
                   'rules', (SELECT COALESCE(jsonb_agg(jsonb_build_object('rule', rr.k, 'level', rr.v->'level', 'count', rr.v->'count',
                                                                       'description', rr.v->>'desc') ORDER BY rr.lvl DESC, rr.cnt DESC), '[]'::jsonb)
                               FROM (SELECT k, v, soar2.safe_num(v->>'level') AS lvl, soar2.safe_num(v->>'count') AS cnt
                                       FROM jsonb_each(COALESCE(o.details->'rules', '{}'::jsonb)) AS t(k, v)
                                      ORDER BY soar2.safe_num(v->>'level') DESC NULLS LAST, soar2.safe_num(v->>'count') DESC NULLS LAST LIMIT 4) rr),
                   'signals', (SELECT COALESCE(jsonb_agg(f), '[]'::jsonb)
                                 FROM unnest(ARRAY['auth_failure_seen', 'auth_success_seen', 'crit_path_seen', 'new_port_seen']) AS f
                                WHERE COALESCE(o.flags->>f, '') IN ('true', '1')),
                   'ai_verdict', o.ai_verdict) AS x,
                 abs(extract(epoch FROM ot.t0 - me.t0)) AS dist
            FROM soar2.incident o
            CROSS JOIN LATERAL (SELECT COALESCE((SELECT min(al.ts) FROM soar2.alert al WHERE al.incident_id = o.incident_id), o.first_seen) AS t0) ot
           WHERE o.incident_id <> i.incident_id AND o.tenant_id = i.tenant_id
             AND o.last_seen  >= i.first_seen - make_interval(mins => soar2.cfg_num('ai_related_window_min', 240)::int)
             AND o.first_seen <= i.last_seen  + make_interval(mins => soar2.cfg_num('ai_related_window_min', 240)::int)
             AND (COALESCE(o.entities->'agents', '[]'::jsonb) ?| me.agents
                  OR COALESCE(o.entities->'users', '[]'::jsonb) ?| me.users
                  OR COALESCE(o.entities->'ips', '[]'::jsonb) ?| me.ips)
           ORDER BY abs(extract(epoch FROM ot.t0 - me.t0))
           LIMIT soar2.cfg_num('ai_related_max', 6)::int) r), '[]'::jsonb) END
  )
  FROM j
  LEFT JOIN soar2.incident i ON i.incident_id = soar2.safe_uuid(j.job->>'incident_id')
$$;

COMMIT;
