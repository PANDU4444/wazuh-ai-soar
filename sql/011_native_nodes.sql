-- SOAR v2 · 011 n8n's own Jira node: Jira settings come from the service, not from soar2.config.
--   Jira runs on the Jira Software node. The site address is in its "Jira SW Cloud API" credential and the project
--   and issue type are picked in the "Jira: create issue" node, so the HTTP-era keys below go away. What the node
--   cannot list (the site URL for links, the priority scheme) is learned from the first ticket and cached in
--   soar2.state 'jira:meta' (soar2.jira_meta_save, 009).
--   (The Slack channel lookup first added here was replaced by the channel picked in the Slack node: see 012.)
-- Idempotent.

BEGIN;

-- the site is in the n8n credential, project and issue type in the node, and the node has no request timeout
DELETE FROM soar2.config
 WHERE name IN ('jira_base_url', 'jira_project_key', 'jira_issue_type', 'jira_project_hint_re', 'jira_issue_type_prefer', 'jira_timeout_ms');
UPDATE soar2.config SET note = 'how long the Jira settings learned from a ticket (site URL, priority scheme) are reused', updated_at = now()
 WHERE name = 'jira_meta_ttl_sec';
UPDATE soar2.config SET note = 'after a failed lookup of the Jira settings, wait this long before trying again', updated_at = now()
 WHERE name = 'jira_meta_retry_sec';
-- settings learned by the HTTP design (project by key, priorities by name only) do not fit the node: learn them again
DELETE FROM soar2.state WHERE key IN ('jira:meta', 'jira:meta_error') AND NOT (value ? 'learned_from');

COMMIT;
