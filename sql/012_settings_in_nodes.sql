-- SOAR v2 · 012 what you fill in lives in the workflow (nodes and credentials), not in this database.
--   * Slack: the alerts channel is picked in the "Slack: post message" node. Block approvals go to the same channel,
--     or to another one picked in "Slack: approve block?". Replies and updates follow each incident's own thread.
--     The per-band channel keys and the channel lookup of 011 go.
--   * Wazuh API address: the URL of the "Wazuh: get token" node.
--   * Threat intel: every provider is used, and one whose key is rejected (HTTP 401/403) is skipped for
--     ti_auth_retry_sec. Setting its credential in n8n is all it takes, so ti_providers goes.
--   * Slack, Jira and containment run live. A section that is not set up yet (no channel, no Jira project, no Wazuh
--     address) writes what it would do to the incident timeline instead (dry run). soar2.stage.dry_run stays as an
--     override, used by the end-to-end and burst tests.
-- Idempotent; the stages are switched to live once only.

BEGIN;

DELETE FROM soar2.config
 WHERE name LIKE 'slack\_channel\_%' OR name IN ('slack_meta_ttl_sec', 'slack_meta_retry_sec', 'wazuh_api_url', 'ti_providers');
DELETE FROM soar2.state WHERE key IN ('slack:meta', 'slack:meta_error');
DROP FUNCTION IF EXISTS soar2.slack_meta_save(jsonb);

INSERT INTO soar2.config (name, value, note) VALUES
  ('ti_auth_retry_sec', '3600', 'a threat-intel provider whose key is rejected (HTTP 401/403) is skipped this long, then tried again')
ON CONFLICT (name) DO NOTHING;

DO $$
BEGIN
  IF soar2.state_get('setup:012_live') IS NULL THEN
    UPDATE soar2.stage SET dry_run = false WHERE stage IN ('notify', 'case', 'respond');
    PERFORM soar2.state_set('setup:012_live', jsonb_build_object('at', now()));
  END IF;
END $$;

COMMIT;
