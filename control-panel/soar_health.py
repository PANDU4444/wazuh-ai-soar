# -*- coding: utf-8 -*-
"""
soar_health.py: finds out what is wrong with the SOAR pipeline, why, and what to do about it.

  explain(area, text)   what an error message means, and how to fix it
  Doctor.look(deep)     reads the live signals: containers, n8n, the pipeline database (also the checks the pipeline runs
                        with your saved Jira, Slack and Wazuh accounts), the local AI model, failed runs, error logs
  judge(look)           turns the signals into parts (one line each) and problems (cause, evidence, steps, one-click fixes)
  Doctor.errors(hours)  everything that went wrong lately, grouped by cause
  Doctor.trace(ref)     the story of one incident: why it got its message and ticket, or why not
  Doctor.report(...)    a text to send to somebody who helps you (no passwords, tokens or keys)
  AlertBook             which problems are new and which are fixed, with a history kept between starts

Nothing here changes anything; the fixes are carried out by the window, through soar_core.py. Standard library only.
"""
from __future__ import annotations

import json
import os
import re
import shutil
import sys
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

import soar_core as S

STAGE_NAMES = {'enrich': 'threat intel and scoring', 'decide': 'decisions', 'notify': 'Slack messages', 'case': 'Jira tickets', 'respond': 'blocking',
               'triage': 'AI triage', 'check': 'connection checks', 'investigate': 'AI investigation', 'learn': 'learning', 'report': 'SOC reports', 'buffer': 'alert buffer'}
STAGE_AREA = {'buffer': 'intake', 'report': 'pipeline', 'notify': 'slack', 'case': 'jira', 'respond': 'wazuh', 'triage': 'ai', 'enrich': 'ti', 'decide': 'pipeline', 'check': 'pipeline'}
TI_NAMES = {'abuseipdb': 'AbuseIPDB', 'otx': 'AlienVault OTX', 'geoip': 'MaxMind GeoLite', 'threatfox': 'ThreatFox (abuse.ch)', 'urlhaus': 'URLhaus (abuse.ch)', 'kev': 'CISA KEV', 'epss': 'FIRST EPSS'}
AREA_PAGE = {'jira': 'Jira', 'slack': 'Slack', 'wazuh': 'Wazuh', 'intake': 'Wazuh', 'ti': 'Threat intel', 'ai': 'AI', 'docker': 'Docker', 'n8n': 'Docker',
             'db': 'Docker', 'pipeline': 'Pipeline', 'tickets': 'Tickets'}
TOKEN_URL = 'https://id.atlassian.com/manage-profile/security/api-tokens'
SLACK_APPS = 'https://api.slack.com/apps'
RANK = {'critical': 0, 'warning': 1, 'info': 2}


# ── what an error means ─────────────────────────────────────────────────────
class Cause:
    def __init__(self, id, areas, pattern, title, cause, steps=(), fixes=(), page=None, severity='warning'):
        self.id, self.areas, self.re = id, areas.split(), re.compile(pattern, re.I | re.S)
        self.title, self.cause, self.steps, self.fixes, self.page, self.severity = title, cause, list(steps), list(fixes), page, severity

    def as_dict(self):
        return {'id': self.id, 'title': self.title, 'cause': self.cause, 'steps': list(self.steps), 'fixes': list(self.fixes), 'page': self.page,
                'severity': self.severity, 'known': True}


NET = r'econnrefused|connection refused|refused the connection|etimedout|timed? ?out|timeout|aborted|econnreset|socket hang up|offline|ehostunreach|enetunreach|could not be reached|not reachable'
KB = [
    Cause('n8n.lease', 'any', r'lease expired', 'A worker stopped in the middle of this job', 'Its run was cut off: n8n or a worker was restarted, ran out of memory, or the run took longer than allowed. The job was repeated by itself.',
          ['Nothing to fix if it happened around a restart.', 'If it keeps happening: give the stack more memory on the Capacity page, or look at the worker logs on the Docker page.'], page='Capacity', severity='info'),

    # ── Jira: n8n's own node passes on a general sentence, the connection check has Jira's exact words ──
    Cause('jira.no_done', 'jira', r'no transition into a "done" status', 'The ticket cannot be closed from its current status',
          'Every Jira ticket has its own list of transitions. The pipeline looks for one that leads to a "done" status, and this ticket has none from where it stands.',
          ['Open the ticket in Jira and look at the statuses you can move it to.', 'In the space settings → Workflows, add a transition from that status into a "done" status.',
           'Or close the ticket by hand: the pipeline then sees that it is closed and is content.'], page='Jira'),
    Cause('jira.transition', 'jira', r'transition id|status lookup failed', 'Closing the ticket failed at the transition',
          'The transition ID is looked up on the ticket itself right before closing, so it is never configured. It was refused because the ticket or its workflow changed at that moment, or the ticket is gone.',
          ['Nothing to set up: the pipeline tries again by itself.', 'If it keeps failing, press "Test Jira" on the Troubleshoot page: it shows the transition it would use.'],
          [('Test Jira', 'check', 'jira')], page='Jira'),
    Cause('jira.close_form', 'jira', r'jira close .*(bad request|check your parameters)', 'Jira refuses to close the ticket',
          'The transition into "done" probably opens a form with a required field (often Resolution). The pipeline cannot fill in such a form.',
          ['In the space settings → Workflows, open the transition into "done" and remove the form, or make its field optional.',
           'Or type another closing status on the Jira page → Ticket rules → Closing status.'], [('Test Jira', 'check', 'jira')], page='Jira'),
    Cause('jira.ticket_gone', 'jira', r'jira (update|comment|priority|close) .*(could not be found|\b404\b)', 'The ticket is no longer in Jira',
          'The incident has a ticket, but Jira does not find it: it was deleted, or the account lost access to its space.',
          ['Open the ticket in Jira. If it was deleted on purpose, nothing needs doing.', 'If tickets of this space fail in general, press "Test Jira".'], [('Test Jira', 'check', 'jira')], page='Jira'),
    Cause('jira.wrong_site', 'jira', r'could not be found|\b404\b|no jira at', 'There is no Jira at the saved site address',
          'The site address is wrong, or the site was renamed or deleted.',
          ['Open Jira in your browser and copy the first part of the address, for example https://your-team.atlassian.net.', 'Type it on the Jira page and press Connect.'], page='Jira', severity='critical'),
    Cause('jira.auth', 'jira', r'authori[sz]ation failed|unauthori[sz]ed|\b401\b|must be authenticated|does not accept the saved', 'Jira does not accept the saved account',
          'The API token has expired (Atlassian tokens last at most a year), was revoked, belongs to another e-mail, or is a token "with scopes", which does not work here.',
          ['Create a new token at id.atlassian.com → Security → API tokens, with the plain "Create API token" button.', 'On the Jira page, type the site address, the e-mail of that same account and the new token, then press Connect.'],
          [('Create a token ↗', 'url', TOKEN_URL)], page='Jira', severity='critical'),
    Cause('jira.forbidden', 'jira', r'forbidden|\b403\b|not have permission|may not create', 'Jira refuses this account',
          'The account may not do this in the space, is locked after failed sign-ins, or your company allows Jira only from certain networks.',
          ['Sign in to Jira once in a browser with this account.', 'Ask a Jira admin: in the space settings → Access, give the account a role that may create, edit, comment on and move tickets.'],
          [('Test Jira', 'check', 'jira')], page='Jira', severity='critical'),
    Cause('jira.subtask', 'jira', r'parent issue key|sub-?task', 'The chosen issue type is a sub-task', 'A sub-task can only live inside another ticket.',
          ['Pick another issue type on the Jira page, for example Task or Incident.'], page='Jira', severity='critical'),
    Cause('jira.priority', 'jira', r"field 'priority'|jira priority .*(bad request|check your parameters)", 'The ticket has no priority field',
          'The issue type of this space has no Priority field, or not the priority that was learned from the first ticket.',
          ['In the space settings → Work types, add the field Priority to the issue type. Tickets are created either way, with the default priority.'], page='Jira'),
    Cause('jira.required', 'jira', r'is required', 'The ticket form insists on a field the pipeline does not fill in',
          'The pipeline fills in title, description and labels. This issue type asks for more.',
          ['In the space settings → Work types, make that field optional for this issue type.', 'Or pick an issue type without it on the Jira page.'], page='Jira', severity='critical'),
    Cause('jira.field', 'jira', r'cannot be set|not on the appropriate screen', 'The ticket form lacks a field the pipeline fills in', 'The pipeline sets description and labels; one of them is not on the form of this issue type.',
          ['In the space settings → Work types (or Screens), add the field to the issue type.', 'Or pick another issue type on the Jira page.'], page='Jira', severity='critical'),
    Cause('jira.refused', 'jira', r'jira (create|update|comment) .*(bad request|check your parameters)|bad request', 'Jira refused the request',
          "n8n's Jira node passes on only this general sentence. The connection check asks Jira for its exact reason with the same account and the same ticket, without creating anything.",
          ['Press "Test Jira": the step that fails names the reason and the fix.'], [('Test Jira', 'check', 'jira')], page='Jira', severity='critical'),
    Cause('jira.nokey', 'jira', r'returned no issue key', 'Jira answered without a ticket key', 'An unusual answer, for example from a proxy or a maintenance page.',
          ['The pipeline tries again by itself. If it keeps happening, press "Test Jira".'], [('Test Jira', 'check', 'jira')], page='Jira'),

    # ── Slack ──
    Cause('slack.auth', 'slack', r'invalid_auth|not_authed|token_revoked|token_expired|account_inactive|invalid access token|not_allowed_token_type|does not accept the saved', 'Slack does not accept the bot token',
          'The token was revoked or replaced, or the app was removed from the workspace.',
          ['On api.slack.com/apps open your app → OAuth & Permissions. If it says "Install to Workspace", press it.', 'Copy the "Bot User OAuth Token" (xoxb-…) and save it on the Slack page.'],
          [('Open api.slack.com/apps ↗', 'url', SLACK_APPS)], page='Slack', severity='critical'),
    Cause('slack.scope', 'slack', r'missing_scope|lacks a permission', 'The Slack app lacks a permission',
          'A bot needs the scope chat:write to post (and channels:read to list channels).',
          ['On api.slack.com/apps open your app → OAuth & Permissions → Bot Token Scopes and add chat:write.', 'Press "Reinstall to Workspace"; the token stays the same.'],
          [('Open api.slack.com/apps ↗', 'url', SLACK_APPS)], page='Slack', severity='critical'),
    Cause('slack.channel', 'slack', r'channel_not_found|does not find this channel', 'Slack does not find the channel', 'It was deleted, its ID was mistyped, or it is private and the app is not in it.',
          ['Pick the channel again on the Slack page ("Load my channels").', 'For a private channel, first type /invite @your-app-name in that channel.'], page='Slack', severity='critical'),
    Cause('slack.member', 'slack', r'not_in_channel|not a member', 'The app is not in the channel', 'Slack lets an app post only where it was invited.',
          ['In Slack, open the channel and type: /invite @your-app-name'], [('Check again', 'check', 'slack')], page='Slack', severity='critical'),
    Cause('slack.archived', 'slack', r'is_archived|archived', 'The channel is archived', 'Nobody can post in an archived channel.', ['Unarchive it in Slack, or pick another channel on the Slack page.'], page='Slack', severity='critical'),
    Cause('slack.restricted', 'slack', r'restricted_action', 'Posting in this channel is restricted', 'The workspace lets only some people post there.', ['Pick another channel on the Slack page, or ask a Slack admin.'], page='Slack', severity='critical'),
    Cause('slack.rate', 'slack', r'rate_?limit|too many requests|\b429\b', 'Slack asked to slow down', 'Too many messages in a short time.',
          ['Nothing to fix: the pipeline tries again by itself.', 'If it keeps happening, lower "New-incident alerts per hour" on the Slack page.'], page='Slack'),
    Cause('slack.thread', 'slack', r'message_not_found|thread_not_found|cant_update_message|edit_window_closed', 'The first Slack message of the incident is gone', 'Somebody deleted it, so it can no longer be updated or answered.',
          ['Nothing to fix: later incidents are not affected.'], page='Slack'),
    Cause('slack.text', 'slack', r'msg_too_long|too_long|invalid_blocks', 'A Slack message was too long', 'Slack takes up to about 40,000 characters.', ['Copy the diagnostic report and tell whoever maintains the pipeline.'], page='Slack'),

    # ── Wazuh API (blocking) ──
    Cause('wazuh.auth', 'wazuh', r'invalid credentials|unauthori[sz]ed|\b401\b|rejects the api user', 'The Wazuh API rejects the account', 'The API user or password is wrong. It is the API account (usually wazuh-wui), not your dashboard login.',
          ['Type the API user and password again on the Wazuh page and press Save.'], page='Wazuh'),
    Cause('wazuh.down', 'wazuh', NET + r'|does not answer', 'The Wazuh manager does not answer', 'The virtual machine is off, its address changed, or a firewall blocks port 55000.',
          ['Start the Wazuh manager.', 'Check its address on the Wazuh page and press "Test the connection".'], [('Check again', 'check', 'wazuh')], page='Wazuh'),

    # ── threat intel ──
    Cause('ti.key', 'ti', r'key rejected|\b401\b|\b403\b', 'The service rejects its key', 'The key is wrong, expired, or was never filled in. The other services go on without it.',
          ['Get the key again from the service (the Threat intel page has the link) and save it there.'], page='Threat intel'),
    Cause('ti.limit', 'ti', r'\b429\b|too many requests|quota', 'The daily limit of this service is used up', 'Free plans allow a number of lookups per day.',
          ['Nothing to fix: lookups go on tomorrow.', 'Lower "Lookups per day, at most" on the Threat intel page, so the pipeline spreads them.'], page='Threat intel'),
    Cause('ti.geo400', 'ti', r'^http 400$', 'MaxMind has no data on this address', 'That is its answer for test and documentation addresses such as 203.0.113.5. The key works.', ['Nothing to fix.'], page='Threat intel', severity='info'),

    # ── local AI ──
    Cause('ai.model', 'ai', r'model .{0,80}not found|try pulling', 'The AI model is not installed', 'Ollama runs, but the model the pipeline asks for is not there.',
          ['In a terminal:  ollama pull <model name>  (the name is on the AI page).', 'Or pick an installed model on the AI page.'], page='AI'),
    Cause('ai.memory', 'ai', r'more system memory|out of memory|insufficient memory|cannot allocate', 'Too little memory for the AI model', 'The model needs more free memory than the computer has at the moment.',
          ['Close large programs, or pick a smaller model on the AI page.', 'Or give the containers less memory on the Capacity page.'], page='AI'),
    Cause('ai.backlog', 'ai', r'background ai triage dropped|ai backlog', 'Some incidents were not read by the AI', 'Alerts arrived faster than the local model can read them. These incidents were decided by the rules, and the late AI opinion was dropped.',
          ['Normal during an alert flood.', 'If it happens every day: on the AI page pick a smaller model, or "Only the ones worth it".'], page='AI', severity='info'),
    Cause('ai.slow', 'ai', r'time?d? ?out|timeout|etimedout', 'The AI model took too long', 'The computer was busy, or the model was still loading after a restart.',
          ['Nothing to fix if it happened once: the incident was decided without the AI.', 'If it keeps happening, pick a smaller model on the AI page.'], page='AI'),
    Cause('ai.down', 'ai', NET + r'|does not answer|not answering|breaker', 'The local AI (Ollama) does not answer', 'The Ollama app is not running. Incidents are decided by the rules meanwhile.',
          ['Start the Ollama app; it normally starts when you sign in to Windows.'], [('Start Ollama', 'ollama', '')], page='AI'),
    Cause('ai.answer', 'ai', r'invalid|schema|not valid json|unparsable', "The AI's answer could not be used", 'The model answered in the wrong form; its answer is then ignored and the rules decide.',
          ['Once in a while is normal. If it is frequent, use the recommended model (AI page).'], page='AI'),

    # ── alerts from Wazuh into the pipeline ──
    Cause('intake.secret', 'intake', r'\b403\b|secret', 'The webhook secret does not match', 'Wazuh (or the panel) sends another secret than n8n expects, so alerts are refused.',
          ['On the Wazuh page press Generate and Save secret.', 'Paste the new block into ossec.conf on the Wazuh manager and restart it.'], page='Wazuh', severity='critical'),
    Cause('intake.path', 'intake', r'\b404\b|not active|not registered', 'Nothing listens at the webhook address', 'The alert buffer workflow is switched off, or the webhook path was changed.',
          ['Switch the alert buffer on (button below).', 'Compare the webhook address on the Wazuh page with <hook_url> in ossec.conf.'], page='Wazuh', severity='critical'),

    # ── n8n ──
    Cause('n8n.memory', 'any', r'heap out of memory|javascript heap|allocation failed|oomkilled', 'n8n ran out of memory', 'A process needed more memory than its container allows.',
          ['On the Capacity page give the stack more memory ("Best for this computer") and apply.'], page='Capacity', severity='critical'),
    Cause('n8n.runner', 'any', r'task runner|task request timed out|runner.{0,40}(disconnect|crash|unavailable)', 'The helper that runs the Code nodes stopped', "n8n runs the pipeline's code in a separate process, which crashed or was overloaded.",
          ['n8n restarts it by itself.', 'If it keeps happening, give the stack more memory on the Capacity page.'], page='Capacity'),
    Cause('n8n.crashed', 'n8n', r'crashed|last session crashed', 'Runs were cut off when n8n stopped', 'n8n was restarted or stopped while it was working (also when the computer was shut down).',
          ['Nothing to fix: the pipeline repeats unfinished work by itself.', 'To avoid it, use "Restart the stack" on the Capacity page instead of switching the computer off.'], page='Docker', severity='info'),
    Cause('n8n.credential', 'any', r'credentials?.{0,60}(not found|does not exist|not set|missing|could not be decrypted)|encryption key', 'A saved account is missing or unreadable', 'A node points at a credential that was deleted, or the encryption key in .env changed.',
          ['Press "Redeploy the workflows" on the Docker page.', 'Then save the account again on its page.'], [('Redeploy the workflows', 'deploy', '')], page='Docker', severity='critical'),
    Cause('n8n.node', 'n8n', r'could not get parameter|required parameter|parameter .{0,40}required|node .{0,80}(has issues|not found|is not installed)', 'A node of the workflow is incomplete', 'A required field of a node is empty, or a node was changed by hand.',
          ['Press "Redeploy the workflows" on the Docker page; it keeps your settings.'], [('Redeploy the workflows', 'deploy', '')], page='Docker', severity='critical'),

    # ── database, queue ──
    Cause('db.old', 'any', r'(relation|function|column|type) .{0,90}does not exist', 'The pipeline database is older than the workflows', 'Part of the database was not updated together with the workflows.',
          ['Press "Update the database": it applies the files in the folder sql, which can be repeated safely.', 'Then press "Redeploy the workflows" on the Docker page.'], [('Update the database', 'db_update', '')], page='Docker', severity='critical'),
    Cause('db.full', 'any', r'no space left|disk full|could not extend file', 'The disk is full', 'The database cannot write any more.',
          ['Free space on this computer.', 'In Docker Desktop → Settings → Resources, check the disk limit.', 'Keep less history on the Pipeline page.'], page='Docker', severity='critical'),
    Cause('db.connections', 'any', r'too many clients|remaining connection slots|timeout exceeded when trying to connect|connection pool', 'The database has no free connection', 'More work runs at once than the database was sized for.',
          ['On the Capacity page, apply a size again: it sets the matching number of connections.'], page='Capacity', severity='critical'),
    Cause('db.password', 'any', r'password authentication failed', 'The database rejects the password', 'A database password in .env was changed after the database was created.',
          ['Put the old password back into stack/.env (you may have a copy or a backup).', 'Then press "Start / apply settings" on the Docker page.'], page='Docker', severity='critical'),
    Cause('db.starting', 'any', r'starting up|shutting down|terminating connection|connection terminated', 'The database was restarting', 'Work that ran into it is repeated by itself.', ['Nothing to fix if it happened around a restart.'], page='Docker', severity='info'),
    Cause('db.deadlock', 'any', r'deadlock detected|could not serialize', 'Two runs wanted the same record', 'The database stopped one of them; the pipeline repeats it.', ['Nothing to fix.'], severity='info'),
    Cause('redis.full', 'any', r'oom command not allowed|maxmemory', 'The work queue (Redis) is full', 'More runs wait than its memory holds.', ['On the Capacity page give the stack more memory and apply.'], page='Capacity', severity='critical'),
    Cause('redis.auth', 'any', r'noauth|wrongpass', 'The work queue (Redis) rejects the password', 'The containers were started with different settings.', ['Press "Start / apply settings" on the Docker page.'], [('Start / apply', 'compose_up', '')], page='Docker', severity='critical'),

    # ── the network, for every service ──
    Cause('net.dns', 'any', r'enotfound|eai_again|getaddrinfo|name or service not known|name resolution', 'The address was not found on the internet', 'This computer or Docker had no internet (or no DNS) at that moment, or the address is mistyped.',
          ['Check the internet connection, VPN and proxy of this computer.', 'If only Docker is affected, restart Docker Desktop.', 'The pipeline repeats failed calls by itself.']),
    Cause('net.tls', 'any', r'certificate|self.signed|unable to verify|ssl', 'The secure connection was refused', 'A proxy or antivirus inspects the traffic, or the certificate of the service is not trusted.',
          ['Ask whoever runs your network to exempt this service from inspection.']),
    Cause('net.rate', 'any', r'too many requests|\b429\b', 'The service asked to slow down', 'Too many requests in a short time.', ['Nothing to fix: the pipeline tries again by itself.']),
    Cause('net.down', 'any', NET, 'The service could not be reached', 'It did not answer in time: the internet connection, a firewall, or the service itself.',
          ['Check the internet connection, VPN, proxy and firewall of this computer.', 'The pipeline repeats failed calls by itself.']),
    Cause('net.5xx', 'any', r'gateway|unavailable|not able to process|failed to process|internal server error|\b50[0-4]\b', 'The service itself has a problem', 'It answered with a server error.', ['Nothing to fix here: the pipeline tries again by itself. Look at the status page of the service if it lasts.']),
]


def explain(area: str, text: str) -> dict:
    """what this error means; area = jira | slack | wazuh | ti | ai | intake | n8n | db | pipeline | docker | any"""
    t = text or ''
    for c in KB:
        if (area in c.areas or 'any' in c.areas) and c.re.search(t):
            return c.as_dict()
    if area in ('any', ''):                       # a pasted text: the names of the services in it say where it came from
        for word, a in (('jira', 'jira'), ('atlassian', 'jira'), ('slack', 'slack'), ('wazuh', 'wazuh'), ('ollama', 'ai'), ('model', 'ai'), ('webhook', 'intake')):
            if word in t.lower():
                r = explain(a, t)
                if r['known']:
                    return r
        for c in KB:
            if c.re.search(t):
                return c.as_dict()
    return {'id': 'unknown', 'title': 'An error without a known explanation', 'cause': 'This message is not in the list of known errors.',
            'steps': ['If it happened once, nothing needs doing: the pipeline repeats failed work by itself.',
                      'If it keeps happening, copy the diagnostic report on the Troubleshoot page and send it to whoever helps you.'],
            'fixes': [], 'page': AREA_PAGE.get(area), 'severity': 'warning', 'known': False}


# the verdict of a connection check (soar2.check_save) -> which cause of the list above it is
CHECK_CAUSE = {
    'jira': {'auth': 'jira.auth', 'forbidden': 'jira.forbidden', 'wrong_site': 'jira.wrong_site', 'no_permission': 'jira.forbidden', 'type_subtask': 'jira.subtask',
             'required_field': 'jira.required', 'field_not_on_form': 'jira.field', 'no_done_status': 'jira.no_done', 'dns': 'net.dns', 'unreachable': 'net.down',
             'down': 'net.5xx', 'rate_limited': 'net.rate'},
    'slack': {'auth': 'slack.auth', 'scope': 'slack.scope', 'channel_gone': 'slack.channel', 'not_in_channel': 'slack.member', 'archived': 'slack.archived',
              'restricted': 'slack.restricted', 'rate_limited': 'slack.rate', 'unreachable': 'net.down'},
    'wazuh': {'auth': 'wazuh.auth', 'unreachable': 'wazuh.down'}}
BY_ID = {c.id: c for c in KB}


def upper1(s):
    return s[:1].upper() + s[1:] if s and not s.startswith('n8n') else s


def check_problem(service, chk):
    """a failed connection check as a problem: its own words come first, the list of causes adds what it knows"""
    known = BY_ID.get(CHECK_CAUSE.get(service, {}).get(chk.get('code'), ''))
    name = {'jira': 'Jira', 'slack': 'Slack', 'wazuh': 'Wazuh API'}[service]
    title = {'jira': 'Jira tickets cannot be created or updated', 'slack': 'Slack messages cannot be posted', 'wazuh': 'Attackers cannot be blocked (Wazuh API)'}[service]
    steps = ([chk['fix']] if chk.get('fix') else []) or (known.steps if known else [])
    return {'id': service, 'area': service, 'severity': 'warning' if service == 'wazuh' else 'critical', 'title': title,
            'cause': upper1(chk.get('text', '')) + '.' + (' ' + known.cause if known and known.id.split('.')[0] == service else ''),
            'said': chk.get('said', ''), 'who': name, 'steps': steps, 'evidence': [f"{s['label']}: {'✔' if s['state'] == 'ok' else '✖' if s['state'] == 'bad' else '▲'} {s['text']}" for s in chk.get('steps', [])],
            'fixes': [f for f in (known.fixes if known else []) if f[1] == 'url'] + [('Check again', 'check', service)], 'page': name.split()[0], 'since': chk.get('since'), 'confirm': 1}


# ── times ───────────────────────────────────────────────────────────────────
def ts(v):
    """'2026-12-02T01:08:12.03-05:00' -> seconds since 1970, or None"""
    if not v:
        return None
    try:
        t = re.sub(r'\.(\d+)', lambda m: '.' + m.group(1)[:6].ljust(6, '0'), str(v)).replace('Z', '+00:00')       # Python before 3.11 wants 6 digits
        return datetime.fromisoformat(t).timestamp()
    except ValueError:
        return None


def ago(t, now=None):
    if t is None:
        return 'never'
    s = max(0, (now or time.time()) - t)
    return 'just now' if s < 45 else f'{round(s / 60)} min ago' if s < 5400 else f'{round(s / 3600)} h ago' if s < 129600 else f'{round(s / 86400)} days ago'


def clock(t):
    return datetime.fromtimestamp(t).strftime('%Y-%m-%d %H:%M') if t else ''


def plural(n, one, many=None):
    return f'{n:,} {one if n == 1 else many or one + "s"}'


# ── reading the signals ─────────────────────────────────────────────────────
LOG_BAD = re.compile(r'\berror\b|\bfatal\b|\bpanic\b|exception|econn|out of memory|heap|crashed|unhandled|killed|timed out|refused|no space left|noauth|wrongpass', re.I)
LOG_NOISE = re.compile(r'deprecat|will be removed|trace-deprecation|->|last session crashed|0 errors|no errors', re.I)


class Doctor:
    def __init__(self, be: 'S.Backend'):
        self.be = be
        self.log_seen = {}                       # container -> time of the last scan
        self.log_errors = []                     # [(time, container, line)]
        self.lock = threading.Lock()
        self.last_deep = {}

    # each reader returns its part of the picture, or {'error': why}
    def _docker(self, deep):
        rc, out, err = S.run(['docker', 'ps', '-a', '--filter', 'label=com.docker.compose.project=' + S.PROJECT, '--format',
                              '{{.Names}}\t{{.State}}\t{{.Status}}\t{{.Label "com.docker.compose.service"}}'], timeout=20)
        if rc != 0:
            return {'up': False, 'error': S.short((err or out).strip(), 200), 'missing': rc == 127, 'hangs': rc == 124}
        cont = {}
        for line in out.splitlines():
            p = line.split('\t')
            if len(p) >= 4:
                cont[p[0]] = {'name': p[0], 'state': p[1], 'status': p[2], 'service': p[3]}
        if cont:
            rc, out, err = S.run(['docker', 'inspect', '--format', '{{.Name}}\t{{.RestartCount}}\t{{.State.OOMKilled}}\t{{.State.StartedAt}}\t{{.State.ExitCode}}\t'
                                  '{{.State.FinishedAt}}\t{{if .State.Health}}{{.State.Health.Status}}{{end}}\t{{.HostConfig.Memory}}', *cont], timeout=20)
            for line in out.splitlines():
                p = line.split('\t')
                c = cont.get(p[0].lstrip('/')) if len(p) >= 8 else None
                if c:
                    c.update(restarts=int(p[1] or 0), oom=p[2] == 'true', started=ts(p[3]), exit=int(p[4] or 0), finished=ts(p[5]), health=p[6], mem_limit=int(p[7] or 0))
        if deep:
            rc, out, err = S.run(['docker', 'stats', '--no-stream', '--format', '{{.Name}}\t{{.MemPerc}}\t{{.CPUPerc}}'], timeout=30)
            for line in out.splitlines():
                p = line.split('\t')
                if len(p) >= 3 and p[0] in cont:
                    try:
                        cont[p[0]].update(mem_pct=float(p[1].rstrip('%')), cpu_pct=float(p[2].rstrip('%')))
                    except ValueError:
                        pass
        self.be.env.load()
        queue = self.be.env.get('N8N_EXECUTIONS_MODE') == 'queue'
        want = {'n8n': 1, 'postgres': 1}
        if queue:
            want.update({'redis': 1, 'n8n-worker': int(self.be.env.get('N8N_WORKERS') or 0)})
        return {'up': True, 'containers': cont, 'want': want, 'queue': queue}

    def _n8n(self):
        out = {'base': self.be.n8n_base, 'key': bool(self.be.api_key())}
        code, body = S.http('GET', self.be.n8n_base + '/healthz', timeout=6, retries=0)
        out['up'] = code == 200
        if code != 200:
            out['error'] = str(body)[:200] if code == 0 else f'HTTP {code}'
            return out
        if out['key']:
            st, js = self.be.n8n.call('GET', '/workflows?limit=250', timeout=15)
            out['api'] = st
            if st == 200 and isinstance(js, dict):
                out['workflows'] = {w['id']: {'name': w['name'], 'active': bool(w.get('active'))} for w in js.get('data', [])}
        return out

    def _db(self):
        try:
            r = self.be.db.rows(f"SELECT soar2.health() AS h, soar2.ticket_counts() AS t, soar2.buffer_status() AS b, to_regprocedure('{S.NEWEST}') IS NULL AS behind")[0]
            return {'up': True, 'h': r['h'], 't': r['t'], 'b': r['b'], 'behind': r['behind']}
        except S.UserError as e:
            old = re.search(r'soar2\.health|does not exist', str(e))
            return {'up': bool(old), 'old': bool(old), 'error': str(e)}

    def _deep(self, look):
        """the slower questions: the webhook secret, the saved accounts, Ollama, failed runs, logs, disk, who reads the secrets"""
        be, d = self.be, {'at': time.time()}

        def part(name, fn):
            try:
                d[name] = fn()
            except S.UserError as e:
                d[name] = {'error': str(e)}
            except Exception as e:                                       # noqa: BLE001 (one broken probe must not hide the rest)
                d[name] = {'error': f'{type(e).__name__}: {e}'}

        def setup():
            wf = be.core()
            creds = be.n8n.credentials()
            return {'webhook': be.check_webhook(), 'creds': {k: be.cred_state(k, wf, creds) for k in S.CREDS},
                    'ti': be.ti_status(wf, creds)}

        def ollama():
            ai = be.ai_state()
            base = ai['models'][0]['base_url'] if ai['models'] else ''
            want = sorted({m['model'] for m in ai['models'] if m['enabled']})
            return {'on': ai['triage_on'], 'want': want, 'base': base, 'have': be.ollama_models(base) if base else []}
        jobs = [threading.Thread(target=part, args=('open_files', be.open_files))]
        if look['n8n'].get('up') and look['n8n'].get('api') == 200 and look['db'].get('up'):
            jobs += [threading.Thread(target=part, args=('setup', setup)), threading.Thread(target=part, args=('runs', self.failed_runs))]
        if look['db'].get('up'):
            jobs.append(threading.Thread(target=part, args=('ollama', ollama)))
        if look['docker'].get('up'):
            jobs.append(threading.Thread(target=part, args=('logs', lambda: self.scan_logs(look['docker']['containers']))))
        for j in jobs:
            j.start()
        for j in jobs:
            j.join(60)
        try:
            u = shutil.disk_usage(str(Path.home()))
            d['disk'] = {'free_gb': round(u.free / 2 ** 30, 1), 'total_gb': round(u.total / 2 ** 30)}
        except OSError:
            pass
        return d

    def failed_runs(self, hours=24):
        """n8n runs that failed or were cut off: [{id, workflow, status, at, node, error}]"""
        out, since = [], time.time() - hours * 3600
        for status in ('error', 'crashed'):
            js = self.be.n8n.must('GET', f'/executions?status={status}&limit=50', what='list the failed runs')
            for e in js.get('data', []):
                t = ts(e.get('stoppedAt') or e.get('startedAt'))
                if not t or t < since:
                    continue
                row = {'id': str(e.get('id')), 'workflow': e.get('workflowId'), 'status': status, 'at': t, 'node': '', 'error': 'the run crashed' if status == 'crashed' else ''}
                if status == 'error' and len([x for x in out if x['status'] == 'error']) < 15:
                    st, full = self.be.n8n.call('GET', f"/executions/{row['id']}?includeData=true", timeout=20)
                    rd = (((full or {}).get('data') or {}).get('resultData') or {}) if st == 200 and isinstance(full, dict) else {}
                    er = rd.get('error') or {}
                    row['node'] = ((er.get('node') or {}).get('name') if isinstance(er.get('node'), dict) else '') or rd.get('lastNodeExecuted') or ''
                    row['error'] = ': '.join(x for x in (str(er.get('message') or ''), str(er.get('description') or '')) if x)[:500]
                out.append(row)
        return out

    def scan_logs(self, containers):
        """error lines of the container logs since the last scan (the first time: the last hour); kept for 24 hours"""
        now = time.time()
        for name, c in containers.items():
            since = max(1, int(now - self.log_seen.get(name, now - 3600)) + 1)
            rc, out, err = S.run(['docker', 'logs', '--since', f'{since}s', '--tail', '4000', name], timeout=40)
            self.log_seen[name] = now
            for line in (out + '\n' + err).splitlines():
                if LOG_BAD.search(line) and not LOG_NOISE.search(line):
                    with self.lock:
                        self.log_errors.append((now, name, line.strip()[:500]))
        with self.lock:
            self.log_errors = [x for x in self.log_errors if x[0] > now - 86400][-2000:]
            return list(self.log_errors)

    def look(self, deep=False):
        """a picture of the whole installation; deep = also the slower questions (their answers are kept for the quick looks)"""
        out = {'at': time.time(), 'deep': deep}
        res = {}

        def part(name, fn):
            try:
                res[name] = fn()
            except Exception as e:                                       # noqa: BLE001
                res[name] = {'up': False, 'error': S.friendly(e)}
        out['docker'] = self._docker(deep)
        if out['docker']['up']:
            jobs = [threading.Thread(target=part, args=('n8n', self._n8n)), threading.Thread(target=part, args=('db', self._db))]
            for j in jobs:
                j.start()
            for j in jobs:
                j.join(60)
        out['n8n'] = {'key': bool(self.be.api_key()), **(res.get('n8n') or {'up': False, 'error': 'not asked'})}     # the key: installed here, or a new computer
        out['db'] = res.get('db') or {'up': False, 'error': 'not asked'}
        try:
            out['ids'] = self.be.workflow_ids() if out['db'].get('up') else (self.be._ids or (None, None))
        except S.UserError as e:
            out['ids'] = (None, None)
            out['ids_error'] = str(e)
        out['side'] = self.be.side_ids() if out['db'].get('up') else {}
        if deep:
            self.last_deep = self._deep(out)
        out['more'] = dict(self.last_deep)
        out['env'] = {k: self.be.env.get(k) for k in ('SOAR_HOUSEKEEPING_MINUTES', 'SOAR_MODEL_HEALTH_MINUTES', 'N8N_WORKERS', 'N8N_EXECUTIONS_MODE')}
        return out

    # ── test one connection, step by step ──
    def test(self, what):
        """-> (state, one line, steps); what = jira | slack | wazuh | intake | ti | ai. Creates and posts nothing."""
        if what in ('jira', 'slack', 'wazuh'):
            r = self.be.run_check(what)['result']
            steps = [dict(x) for x in r.get('steps', [])] or [{'state': r.get('state', 'off'), 'title': 'Wazuh API', 'text': r.get('text', ''), 'fix': r.get('fix', '')}]
            page = {'jira': 'Jira', 'slack': 'Slack', 'wazuh': 'Wazuh'}[what]
            for x in steps:
                if x['state'] in ('bad', 'off', 'warn'):
                    known = BY_ID.get(CHECK_CAUSE.get(what, {}).get(x.get('code', ''), ''))
                    x['fixes'] = [f for f in (known.fixes if known else []) if f[1] == 'url'] + [(f'Open the {page} page', 'page', page)]
            return r.get('state', 'unknown'), S.upper1(r.get('text', '')) + '.', steps
        return {'intake': self.test_intake, 'ti': self.test_ti, 'ai': self.test_ai}[what]()

    @staticmethod
    def _sum(steps, fine):
        bad = next((x for x in steps if x['state'] == 'bad'), None)
        warn = next((x for x in steps if x['state'] in ('warn', 'off')), None)
        w = bad or warn
        return (w['state'] if w else 'ok', S.upper1(w['text']) if w else fine, steps)

    def test_intake(self):
        """from the Wazuh manager into the pipeline"""
        steps, be = [], self.be

        def add(state, title, text, fix='', fixes=()):
            steps.append({'state': state, 'title': title, 'text': text, 'fix': fix, 'fixes': list(fixes)})
        code, body = S.http('GET', be.n8n_base + '/healthz', timeout=6)
        add('ok' if code == 200 else 'bad', 'n8n answers', 'yes' if code == 200 else 'no: ' + S.short(str(body), 150), 'Look at the Health page: it says what is wrong with n8n.', [] if code == 200 else [('Open Health', 'page', 'Health')])
        if code != 200:
            return self._sum(steps, '')
        side, wid = be.side_id('buffer'), be.workflow_ids()[0]
        on = {w['id'] for w in be.n8n.workflows() if w.get('active')}
        if not side:
            add('bad', 'Alert buffer', 'is missing: alerts go straight to the pipeline, and a flood can overload it', 'Redeploy the workflows.', [('Redeploy the workflows', 'deploy', '')])
        else:
            add('ok' if side in on else 'bad', 'Alert buffer', 'is on' if side in on else 'is switched off, so alerts are refused', 'Switch it on.', [] if side in on else [('Switch it on', 'activate', side)])
        add('ok' if wid in on else 'bad', 'Main workflow', 'is on' if wid in on else 'is switched off: alerts are stored, but nobody handles them', 'Switch it on.', [] if wid in on else [('Switch it on', 'activate', wid)])
        code, msg = be.check_webhook()
        add('ok' if code == 200 else 'bad', 'Webhook secret', 'the secret in .env is the one n8n expects' if code == 200 else msg, 'Generate and save a new secret on the Wazuh page, then paste the new block into ossec.conf.',
            [] if code == 200 else [('Open the Wazuh page', 'page', 'Wazuh')])
        h, b = be.health(), be.buffer_state()
        if b['fails']:
            add('bad', 'From the buffer to the pipeline', f"{plural(b['waiting'], 'alert')} {'waits' if b['waiting'] == 1 else 'wait'}: {b['error'] or 'the pipeline does not take them'}", 'Redeploy the workflows: that puts the address, the secret and the workflows right. Nothing is lost meanwhile.',
                [('Redeploy the workflows', 'deploy', '')])
        elif not b['on']:
            add('warn', 'From the buffer to the pipeline', f"paused; {plural(b['waiting'], 'alert')} stored and waiting", 'Press "Go on".', [('Go on', 'buffer_on', '')])
        else:
            add('ok', 'From the buffer to the pipeline', f"{b['waiting']:,} waiting" + (f"; the last batch took {b['ms'] / 1000:.1f} s" if b.get('ms') else ''))
        last = max(filter(None, (ts(h['alerts'].get('last')), ts(b.get('last')))), default=None)
        age = time.time() - last if last else None
        ips = [ip for ip in S.local_ipv4s() if ip != 'localhost']
        fresh = age is not None and age < 86400
        if be.env.get('N8N_BIND') in S.NEAR:
            add('ok' if fresh else 'warn', 'Other machines', 'n8n answers only this computer' + (', which is enough here' if fresh else ''), 'If Wazuh runs on another machine or in a VM: Wazuh page → "Let other machines reach n8n".',
                [] if fresh else [('Open the Wazuh page', 'page', 'Wazuh')])
        add('ok' if fresh else 'warn', 'Alerts arriving', (f"the last alert arrived {ago(last)}; {h['alerts']['last_day']:,} in 24 hours" if last else 'no alert has arrived yet'),
            'Check the Wazuh manager: the <integration> block in /var/ossec/etc/ossec.conf must hold this address: ' + be.webhook_url(ips[0] if ips else 'this-computer') + ' and the secret; then restart wazuh-manager. Its log is /var/ossec/logs/integrations.log.',
            [] if fresh else [('Open the Wazuh page', 'page', 'Wazuh')])
        return self._sum(steps, 'Wazuh can reach the pipeline, and its alerts are accepted.')

    def test_ti(self):
        steps = []
        for t in self.be.ti_status():
            steps.append({'state': {'ok': 'ok', 'bad': 'bad', 'off': 'off', 'unknown': 'wait'}[t['health']], 'title': t['title'], 'text': t['text'], 'fix': 'Get the key again from the service and save it on the Threat intel page.' if t['health'] == 'bad' else '',
                          'fixes': [('Open the Threat intel page', 'page', 'Threat intel')] if t['health'] in ('bad', 'off') else []})
        for prov, title, url in (('kev', 'CISA KEV (no key)', 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json'), ('epss', 'FIRST EPSS (no key)', 'https://api.first.org/data/v1/epss?limit=1')):
            code, body = S.http('GET', url, timeout=25)
            w = explain('ti', str(body)) if code == 0 else None
            steps.append({'state': 'ok' if code == 200 else 'warn', 'title': title, 'text': 'answers' if code == 200 else (w['title'] if w else f'answered HTTP {code}'), 'fix': '' if code == 200 else (w['steps'][0] if w else 'Try again later.')})
        used = [x for x in steps if x['state'] == 'ok']
        bad = [x for x in steps if x['state'] == 'bad']
        return ('bad' if bad else 'ok' if used else 'off', f"{len(used)} of {len(steps)} services work" + ('; rejected: ' + ', '.join(x['title'] for x in bad) if bad else '') + '.', steps)

    def test_ai(self):
        steps, be = [], self.be
        ai = be.ai_state()
        steps.append({'state': 'ok' if ai['triage_on'] else 'off', 'title': 'AI triage', 'text': 'is on' if ai['triage_on'] else 'is switched off (AI page); the rules decide alone', 'fixes': [] if ai['triage_on'] else [('Open the AI page', 'page', 'AI')]})
        m = next((x for x in ai['models'] if x['role'] == 'triage'), None) or (ai['models'] or [None])[0]
        if not m:
            steps.append({'state': 'bad', 'title': 'Model', 'text': 'no model is set', 'fixes': [('Open the AI page', 'page', 'AI')]})
            return self._sum(steps, '')
        base = be.host_view(m['base_url']).rstrip('/')
        try:
            have = be.ollama_models(m['base_url'])
        except S.UserError as e:
            steps.append({'state': 'bad', 'title': 'Ollama answers', 'text': 'no', 'said': str(e), 'fix': 'Start the Ollama app; it normally starts when you sign in to Windows.', 'fixes': [('Start Ollama', 'ollama', '')]})
            return self._sum(steps, '')
        steps.append({'state': 'ok', 'title': 'Ollama answers', 'text': 'yes, at ' + base})
        ok = m['model'] in have
        steps.append({'state': 'ok' if ok else 'bad', 'title': 'Model installed', 'text': m['model'] if ok else m['model'] + ' is not installed', 'fix': 'In a terminal:  ollama pull ' + m['model'], 'fixes': [] if ok else [('Open the AI page', 'page', 'AI')]})
        if ok:
            t0 = time.time()
            code, js = S.http('POST', base + '/api/generate', json_body={'model': m['model'], 'prompt': 'Answer with the single word OK.', 'stream': False, 'think': False, 'options': {'num_predict': 12, 'temperature': 0}}, timeout=240, retries=0)
            sec = time.time() - t0
            if code == 200 and isinstance(js, dict):
                load = (js.get('load_duration') or 0) / 1e9
                steps.append({'state': 'ok', 'title': 'A short question', 'text': f'answered in {sec:.0f} seconds' + (f' ({load:.0f} of them to load the model)' if load > 2 else '') + '. Reading a whole incident takes longer.'})
            else:
                w = explain('ai', str(js.get('error') if isinstance(js, dict) else js))
                steps.append({'state': 'bad', 'title': 'A short question', 'text': w['title'], 'said': S.short(js.get('error') if isinstance(js, dict) else str(js), 300), 'fix': w['steps'][0], 'fixes': w['fixes']})
        hb = (be.health().get('heartbeats') or {}).get('model:triage') or {}
        steps.append({'state': 'ok' if hb.get('ok') else 'warn', 'title': 'The pipeline reaches it', 'text': f"yes, last looked {ago(ts(hb.get('at')))}" if hb.get('ok') else f"not at the last look, {ago(ts(hb.get('at')))}",
                      'fix': 'The pipeline looks again every few minutes. If it stays like this, the Ollama address on the AI page must be http://host.docker.internal:11434.'})
        return self._sum(steps, f"The model {m['model']} works and the pipeline reaches it.")

    # ── what went wrong lately ──
    def errors(self, hours=24):
        """[{area, source, title, text, count, first, last, ref, why}] newest first, one line per cause and place"""
        rows = []
        h = f"interval '{int(hours)} hours'"
        for r in self.be.db.rows(
                "SELECT j.stage, count(*) AS n, count(*) FILTER (WHERE j.status = 'dead') AS dead, count(*) FILTER (WHERE j.status = 'queued') AS waiting, "
                "min(j.updated_at) AS first, max(j.updated_at) AS last, (array_agg(j.last_error ORDER BY j.updated_at DESC))[1] AS text, "
                "(array_agg('INC-' || i.ref ORDER BY j.updated_at DESC) FILTER (WHERE i.ref IS NOT NULL))[1] AS ref "
                f"FROM soar2.job j LEFT JOIN soar2.incident i ON i.incident_id = j.incident_id WHERE j.last_error IS NOT NULL AND j.updated_at > now() - {h} "
                "GROUP BY j.stage, regexp_replace(j.last_error, '[0-9]+', 'N', 'g')"):
            now_is = 'given up' if r['dead'] else 'being repeated' if r['waiting'] else 'repeated, fine now'
            rows.append({'area': STAGE_AREA.get(r['stage'], 'pipeline'), 'source': 'Pipeline: ' + STAGE_NAMES.get(r['stage'], r['stage']), 'text': r['text'], 'count': r['n'],
                         'first': ts(r['first']), 'last': ts(r['last']), 'ref': r['ref'] or '', 'state': now_is, 'stage': r['stage'], 'dead': r['dead']})
        latest = self.be.health().get('ti') or {}
        for r in self.be.db.rows("SELECT provider, count(*) AS n, min(checked_at) AS first, max(checked_at) AS last, data->>'error' AS text FROM soar2.ioc "
                                 f"WHERE verdict = 'error' AND checked_at > now() - {h} GROUP BY provider, data->>'error'"):
            now_ok = (latest.get(r['provider']) or {}).get('verdict') != 'error' or (r['provider'] == 'geoip' and (latest['geoip'].get('error') == 'HTTP 400'))
            rows.append({'area': 'ti', 'source': 'Threat intel: ' + TI_NAMES.get(r['provider'], r['provider']), 'text': r['text'] or '', 'count': r['n'], 'first': ts(r['first']), 'last': ts(r['last']), 'ref': '',
                         'state': 'works now' if now_ok else 'looked up again later'})
        for r in self.be.db.rows("SELECT status, count(*) AS n, min(ts) AS first, max(ts) AS last, COALESCE((array_agg(error ORDER BY ts DESC))[1], status) AS text FROM soar2.ai_call "
                                 f"WHERE status <> 'ok' AND ts > now() - {h} GROUP BY status, left(error, 60)"):
            rows.append({'area': 'ai', 'source': 'Local AI model', 'text': r['text'] or r['status'], 'count': r['n'], 'first': ts(r['first']), 'last': ts(r['last']), 'ref': '', 'state': 'decided by the rules'})
        for r in self.be.db.rows("SELECT count(*) AS n, min(a.executed_at) AS first, max(a.executed_at) AS last, (array_agg('INC-' || i.ref ORDER BY a.executed_at DESC))[1] AS ref, "
                                 "(array_agg(a.result::text ORDER BY a.executed_at DESC))[1] AS text FROM soar2.action a LEFT JOIN soar2.incident i USING (incident_id) "
                                 f"WHERE a.state = 'failed' AND a.executed_at > now() - {h} HAVING count(*) > 0"):
            rows.append({'area': 'wazuh', 'source': 'Blocking', 'text': S.short(r['text'] or '', 300), 'count': r['n'], 'first': ts(r['first']), 'last': ts(r['last']), 'ref': r['ref'] or '', 'state': 'block by hand if needed'})
        groups = {}
        for e in (self.failed_runs(hours) if self.be.api_key() else []):
            k = (e['status'], e['node'], re.sub(r'\d+', 'N', e['error']))
            g = groups.setdefault(k, {'area': 'n8n', 'source': 'n8n run' + (': ' + e['node'] if e['node'] else ''), 'text': e['error'], 'count': 0, 'first': e['at'], 'last': 0, 'ref': '',
                                      'state': 'cut off' if e['status'] == 'crashed' else 'failed', 'url': f"/workflow/{e['workflow']}/executions/{e['id']}"})
            g['count'] += 1
            g['first'], g['last'] = min(g['first'], e['at']), max(g['last'], e['at'])
        rows += groups.values()
        groups = {}
        with self.lock:
            lines = [x for x in self.log_errors if x[0] > time.time() - hours * 3600]
        for t, name, line in lines:
            svc = 'db' if 'postgres' in name else 'n8n'
            k = (svc, name if svc == 'db' else 'n8n', re.sub(r'[0-9a-f]{8,}|\d+', 'N', line))
            g = groups.setdefault(k, {'area': svc, 'source': 'Log of ' + name, 'text': line, 'count': 0, 'first': t, 'last': t, 'ref': '', 'state': ''})
            g['count'] += 1
            g['last'] = max(g['last'], t)
        rows += groups.values()
        for r in rows:
            r['why'] = explain(r['area'], r['text'])
        return sorted(rows, key=lambda r: -(r['last'] or 0))

    # ── one incident's story ──
    def trace(self, ref):
        """{ref, title, steps: [{state, title, text, at, fixes}]}; ref = INC-12, 12, a ticket key (KAN-5) or an IP address"""
        q = (ref or '').strip()
        if not q:
            raise S.UserError('Type an incident number (INC-12), a ticket key (KAN-5) or an IP address.')
        m = re.fullmatch(r'(?:inc[- ]?)?(\d+)', q, re.I)
        where = f'i.ref = {int(m.group(1))}' if m else f"upper(i.jira_key) = upper({S.lit(q)}) OR i.entities->'ips' ? {S.lit(q)} OR i.entities->'agents' ? {S.lit(q)}"
        rows = self.be.db.rows(
            "SELECT to_jsonb(i) AS inc, (SELECT COALESCE(json_agg(json_build_object('stage', j.stage, 'status', j.status, 'attempts', j.attempts, 'max', j.max_attempts, 'error', j.last_error, "
            "'run_after', j.run_after, 'updated', j.updated_at) ORDER BY j.job_id), '[]') FROM soar2.job j WHERE j.incident_id = i.incident_id) AS jobs, "
            "(SELECT COALESCE(json_agg(json_build_object('type', e.type, 'actor', e.actor, 'at', e.ts, 'notify', e.notify, 'data', e.data) ORDER BY e.event_id), '[]') "
            "FROM soar2.event e WHERE e.incident_id = i.incident_id) AS events, "
            "(SELECT COALESCE(json_agg(json_build_object('state', a.state, 'target', a.target, 'at', COALESCE(a.executed_at, a.decided_at, a.requested_at)) ORDER BY a.id), '[]') "
            "FROM soar2.action a WHERE a.incident_id = i.incident_id) AS actions "
            f'FROM soar2.incident i WHERE {where} ORDER BY i.last_seen DESC LIMIT 1')
        if not rows:
            raise S.UserError(f'No incident found for "{q}".')
        h = self.be.health()
        site = ((h.get('checks') or {}).get('jira') or {}).get('site') or ''
        return story(rows[0], self.be.cfg(['ticket_info_band', 'v2_ai_mode']), h, site)

    # ── a text for somebody who helps ──
    def report(self, look, parts, problems, errors=None):
        be, L = self.be, []
        h = (look['db'].get('h') or {})
        L += ['SOAR pipeline: diagnostic report', f'Made {clock(time.time())} by the SOAR Control Panel. It contains no passwords, tokens or keys.', '']
        L += ['PARTS'] + [f"  {p['state']:7} {p['title']:28} {p['text']}" for p in parts] + ['']
        L += [f'PROBLEMS ({len(problems)})']
        for p in problems:
            L += [f"  [{p['severity']}] {p['title']}", f"      why:   {p['cause']}"] + ([f"      said:  {p['said']}"] if p.get('said') else []) + [f'      seen:  {e}' for e in p.get('evidence', [])[:8]]
        L += ['', 'WORK QUEUE'] + [f"  {s:12} waiting {x['queued']:>5}  due {x['due']:>5}  running {x['running']:>3}  repeating {x['retrying']:>4}  given up (24 h) {x['dead']:>4}  done (24 h) {x['done']:>6}"
                                   + ('' if x['enabled'] else '  (off)') + ('  RECORD ONLY' if x['dry_run'] and x['enabled'] else '') for s, x in sorted((h.get('stages') or {}).items()) if s != 'buffer']
        b = look['db'].get('b')
        if b:
            L += ['', 'ALERT BUFFER', f"  {'on' if b['on'] else 'PAUSED'}: {b['waiting']:,} waiting ({b['behind_sec']:.0f} s behind, {b['trouble']} in trouble), today {b['received_today']:,} received, {b['done_today']:,} processed ({b['repeats_today']:,} repeats), {b['failed']:,} unreadable"]
            L += [f"  {b['fails']} failed tries in a row: {b['error']}"] if b['fails'] else []
        L += ['', 'CONTAINERS'] + [f"  {c['name']:22} {c['state']:10} {c['status']:32} restarts {c.get('restarts', '?')}{'  OUT OF MEMORY' if c.get('oom') else ''}" for c in (look['docker'].get('containers') or {}).values()]
        for svc, c in (h.get('checks') or {}).items():
            if c:
                L += ['', f'CONNECTION CHECK {svc} ({c.get("state")}, {c.get("at", "")[:16]})'] + [f"  {s['state']:5} {s['label']}: {s['text']}" + (f" | answer: {s['said']}" if s.get('said') else '') for s in c.get('steps', [])]
        if errors:
            L += ['', 'ERRORS OF THE LAST 24 HOURS'] + [f"  {r['count']:>5}x  {clock(r['last'])}  {r['source']}: {S.short(r['text'], 220)}  → {r['why']['title']}" for r in errors[:40]]
        wf = look['n8n'].get('workflows') or {}
        L += ['', 'VERSIONS', f"  n8n image {be.env.get('N8N_IMAGE')}, database image {be.env.get('PG_IMAGE')}, mode {be.env.get('N8N_EXECUTIONS_MODE') or 'regular'}, "
              f"workers {be.env.get('N8N_WORKERS') or 0}, Python {sys.version.split()[0]}, {sys.platform}"] + [f"  workflow {w['name']}: {'on' if w['active'] else 'OFF'}" for w in wf.values()]
        return S.hide('\n'.join(L), be.known_secrets())


# ── the judgement: parts and problems ───────────────────────────────────────
PARTS = (('docker', 'Docker'), ('n8n', 'n8n and its workflows'), ('db', 'Database'), ('intake', 'Alerts from Wazuh'), ('pipeline', 'Work queue'), ('slack', 'Slack'), ('jira', 'Jira'), ('ti', 'Threat intel'), ('ai', 'AI triage'), ('wazuh', 'Blocking'))


def judge(look, boot_grace=240):
    """(parts, problems). parts: [{id, title, state: ok|warn|bad|off|unknown, text, short, page}], problems: most serious first"""
    now, dk, n8, db, more = look['at'], look['docker'], look['n8n'], look['db'], look.get('more') or {}
    parts, probs = [], []

    def part(id, title, state, text, page, short=''):
        parts.append({'id': id, 'title': title, 'state': state, 'text': text, 'short': short, 'page': page})

    def problem(id, area, severity, title, cause, steps=(), evidence=(), fixes=(), page=None, said='', confirm=1, since=None):
        probs.append({'id': id, 'area': area, 'severity': severity, 'title': title, 'cause': cause, 'steps': list(steps), 'evidence': [e for e in evidence if e], 'fixes': list(fixes),
                      'page': page or AREA_PAGE.get(area), 'said': said, 'who': '', 'confirm': confirm, 'since': since})

    def done():
        worst = {}
        for p in probs:
            worst[p['area']] = min(worst.get(p['area'], 9), RANK[p['severity']])
        for x in parts:
            w = worst.get(x['id'], 9)
            if w == 0 and x['state'] != 'bad':
                x['state'] = 'bad'
            elif w == 1 and x['state'] in ('ok', 'off'):
                x['state'] = 'warn'
        probs.sort(key=lambda p: RANK[p['severity']])
        return parts, probs

    # 0. nothing was deployed here yet
    if not n8.get('key') and not dk.get('containers'):
        problem('deploy', 'docker', 'warning', 'The SOAR is not deployed on this computer yet', 'There are no containers, and no account in n8n.', ['Press "Deploy": one button on that page does everything.'], fixes=[('Deploy', 'page', 'Deploy')], page='Deploy')
        for id, title in PARTS:
            part(id, title, 'off' if id == 'docker' else 'unknown', 'not deployed yet' if id != 'docker' else 'not installed' if dk.get('missing') else 'no containers yet' if dk['up'] else 'not running', AREA_PAGE[id])
        return done()

    # 1. Docker itself
    if not dk['up']:
        missing, hangs = dk.get('missing'), dk.get('hangs')
        problem('docker', 'docker', 'critical', 'Docker is not installed' if missing else 'Docker does not answer' if hangs else 'Docker is not running',
                'n8n, its workers and the database all run in Docker. Until it is back, no alert is received or handled.',
                ['Press "Set up Docker": the page Deploy installs what is missing.'] if missing
                else ['It is running, but hangs. Press "Restart Docker Desktop"; that takes two or three minutes.', 'Your data stays, and the containers start again by themselves.',
                      'If that does not help either, restart the computer.'] if hangs
                else ['Start Docker Desktop and wait until it says "running" (about a minute).', 'The containers then start by themselves.'],
                [dk.get('error')], [('Set up Docker', 'page', 'Deploy')] if missing else [('Restart Docker Desktop', 'docker_restart', '')] if hangs else [('Start Docker Desktop', 'docker_desktop', '')], confirm=2)
        for id, title in PARTS:
            part(id, title, 'bad' if id == 'docker' else 'unknown', ('does not answer' if hangs else 'not running') if id == 'docker' else 'waiting for Docker', AREA_PAGE[id])
        return done()

    # 2. the containers
    cont = dk['containers']
    by = {}
    for c in cont.values():
        by.setdefault(c['service'], []).append(c)
    names = {'n8n': 'n8n', 'postgres': 'the database', 'redis': 'the work queue (Redis)', 'n8n-worker': 'a worker'}
    young = False
    running = 0
    for svc, want in dk['want'].items():
        have = by.get(svc, [])
        up = [c for c in have if c['state'] == 'running']
        running += len(up)
        if svc in ('n8n', 'postgres') and any(c.get('started') and now - c['started'] < boot_grace for c in up):
            young = True
        down = [c for c in have if c['state'] != 'running']
        if len(up) >= want and not down:
            continue
        if not have:
            problem(f'docker:{svc}', 'docker', 'critical', f'{upper1(names.get(svc, svc))} is missing', 'Its container does not exist (any more).', ['Press "Start / apply": it creates what is missing and keeps all data.'],
                    fixes=[('Start / apply', 'compose_up', '')])
            continue
        c = (down or have)[0]
        oom = any(x.get('oom') for x in down) or any(x.get('exit') == 137 for x in down)
        some = svc == 'n8n-worker' and up
        title = (f'{len(down) or want - len(up)} of {want} workers {"is" if (len(down) or want - len(up)) == 1 else "are"} not running' if svc == 'n8n-worker' else f'{upper1(names.get(svc, svc))} is not running')
        problem(f'docker:{svc}', 'docker', 'warning' if some else 'critical', title,
                ('It was stopped because it needed more memory than it may use.' if oom else 'It keeps restarting: it stops with an error right after it starts.' if c['state'] == 'restarting'
                 else 'Somebody paused it.' if c['state'] == 'paused' else 'It was stopped, or it stopped with an error.') + (' The other workers do its work, more slowly.' if some else ''),
                (['On the Capacity page choose "Best for this computer" and apply.'] if oom else []) + ['Press "Start / apply".', 'If it stops again, look at the last lines of its log.'],
                [f"{x['name']}: {x['status']}, exit code {x.get('exit')}, restarted {x.get('restarts', 0)} times" for x in (down or have)[:4]],
                [('Start / apply', 'compose_up', ''), ('Show its log', 'logs', c['name'])] + ([('Open Capacity', 'page', 'Capacity')] if oom else []), confirm=1 if c['state'] == 'exited' and not young else 2)
    for c in cont.values():
        if c['state'] == 'running' and c.get('restarts', 0) >= 3 and c.get('started') and now - c['started'] < 600:
            problem(f"docker:loop:{c['name']}", 'docker', 'warning', f"{c['name']} keeps restarting", 'Docker had to start it again and again; it stops with an error each time.', ['Look at the last lines of its log.'],
                    [f"restarted {c['restarts']} times, last {ago(c['started'], now)}"], [('Show its log', 'logs', c['name'])])
        if c.get('mem_pct', 0) >= 93:
            problem(f"docker:mem:{c['name']}", 'docker', 'warning', f"{c['name']} has almost no memory left", 'When it needs more than it may use, it is stopped and restarted.',
                    ['On the Capacity page give the stack more memory, or use fewer workers.'], [f"uses {c['mem_pct']:.0f}% of its {c.get('mem_limit', 0) / 2 ** 20:.0f} MiB"], [('Open Capacity', 'page', 'Capacity')], page='Capacity', confirm=2)
    disk = more.get('disk') or {}
    if disk and disk['free_gb'] < 5:
        problem('docker:disk', 'docker', 'critical' if disk['free_gb'] < 1 else 'warning', f"This computer has only {disk['free_gb']} GB of free disk space", 'When the disk is full, the database stops and alerts are lost.',
                ['Free some space on this computer.', 'Docker Desktop → Troubleshoot → "Clean / Purge data" deletes everything: do not use it. Remove unused images instead:  docker image prune'], [f"{disk['free_gb']} of {disk['total_gb']} GB free"])
    loose = more.get('open_files')
    if isinstance(loose, list) and loose:
        one = len(loose) == 1
        problem('files', 'docker', 'warning', 'Other accounts on this computer can read your secrets',
                f'{" and ".join(loose)} in the folder stack {"holds" if one else "hold"} passwords and keys, and {"has" if one else "have"} the rights of the folder: whoever signs in to this computer with another account can read and change {"it" if one else "them"}.',
                ['Press "Only for me": then only you, the system and the administrators can read ' + ('it' if one else 'them') + '. Nothing else changes.'], fixes=[('Only for me', 'close_files', '')])
    part('docker', 'Docker', 'ok', f'{running} of {sum(dk["want"].values())} containers run' + (f'; started {ago(min(c["started"] for c in cont.values() if c.get("started")), now)}' if young else ''), 'Docker')

    # 3. n8n
    n8n_runs = any(c['state'] == 'running' for c in by.get('n8n', []))
    wfs = n8.get('workflows') or {}
    core_id, ai_id = look.get('ids') or (None, None)
    if not n8.get('up'):
        if n8n_runs and not young:
            problem('n8n', 'n8n', 'critical', 'n8n does not answer', 'Its container runs, but the program inside does not respond. Alerts are not received.', ['Restart n8n; all data is kept.', 'If it does not come back, look at its log.'],
                    [f"{n8['base']}: {n8.get('error', '')}"], [('Restart n8n', 'restart', S.N8N_CONTAINER), ('Show its log', 'logs', S.N8N_CONTAINER)], confirm=2)
        part('n8n', 'n8n and its workflows', 'unknown' if young else 'bad', 'starting…' if young else 'does not answer', 'Docker')
    elif not n8.get('key'):
        problem('n8n:key', 'n8n', 'warning', 'This app has no key for n8n yet', 'Without it the app cannot see or change the workflows.', ['Press "Deploy": that page makes the key, and does what else is missing.'], fixes=[('Deploy', 'page', 'Deploy')], page='Deploy')
        part('n8n', 'n8n and its workflows', 'warn', 'answers; this app has no key for it', 'Deploy')
    elif n8.get('api') == 401:
        problem('n8n:key', 'n8n', 'warning', 'n8n no longer accepts the API key of this app', 'The key was deleted or has expired. The pipeline itself goes on; only this app cannot see or change the workflows.',
                ['Press "Make a new one", and "Repair" on that page: you sign in to n8n once, and the app makes its key.', 'Or make one in n8n (Settings → n8n API) and paste it on the Docker page.'], fixes=[('Make a new one', 'page', 'Deploy')], page='Deploy')
        part('n8n', 'n8n and its workflows', 'warn', 'answers, but refuses the API key', 'Docker')
    else:
        off = []
        side = look.get('side') or {}
        rep = side.get('report') if ((db.get('h') or {}).get('stages') or {}).get('report', {}).get('enabled') else None
        for wid, label, sev in (*([(side.get('buffer'), 'alert buffer', 'critical')] if db.get('b') else []), (core_id, 'main', 'critical'), (ai_id, 'AI', 'warning'), *([(rep, 'report', 'warning')] if rep else [])):
            w = wfs.get(wid)
            if not w:
                if wfs:
                    problem(f'n8n:wf:{label}', 'n8n', sev, f'The {label} workflow is missing in n8n', 'It was deleted or never deployed.' + (' Alerts are refused, or go straight to the pipeline, which a flood can overload.' if label == 'alert buffer' else ''),
                            ['Press "Redeploy the workflows"; your settings and accounts are kept.'], fixes=[('Redeploy the workflows', 'deploy', '')])
                    off.append(label)
            elif not w['active']:
                problem(f'n8n:wf:{label}', 'n8n', sev, f'The {label} workflow is switched off', {'alert buffer': 'Alerts from Wazuh are refused while it is off.', 'main': 'Alerts are stored, but nobody handles them while it is off.', 'AI': 'The AI does not read incidents while it is off; the rules decide alone.', 'report': 'No SOC report is made while it is off.'}[label],
                        ['Press "Switch it on".', 'If n8n refuses, press "Redeploy the workflows".'], [w['name']], [('Switch it on', 'activate', wid), ('Redeploy the workflows', 'deploy', '')], confirm=2)
                off.append(label)
        n_work = len([c for c in by.get('n8n-worker', []) if c['state'] == 'running'])
        part('n8n', 'n8n and its workflows', 'ok', ('the workflows are on' if not off else 'off: ' + ', '.join(off)) + (f'; {plural(n_work, "worker")} {"runs" if n_work == 1 else "run"} the work' if dk['queue'] else ''), 'Docker')

    # 4. the database
    h = db.get('h') or {}
    if not db.get('up'):
        if any(c['state'] == 'running' for c in by.get('postgres', [])) and not young:
            why = explain('db', db.get('error', ''))
            problem('db', 'db', 'critical', 'The pipeline database does not answer', why['cause'] if why['known'] else 'Its container runs, but the database does not respond.', why['steps'] if why['known'] else ['Restart the database container; all data is kept.'],
                    [S.short(db.get('error', ''), 250)], [('Restart the database', 'restart', S.PG_CONTAINER), ('Show its log', 'logs', S.PG_CONTAINER)], confirm=2)
        part('db', 'Database', 'unknown' if young else 'bad', 'starting…' if young else 'does not answer', 'Docker')
    elif db.get('old'):
        problem('db:old', 'db', 'warning', 'The pipeline database is older than this app', 'The live view, the connection checks and the automatic diagnosis need the newest database part.',
                ['Press "Update the database": it applies the files in the folder sql, which can be repeated safely.', 'Then press "Redeploy the workflows".'], fixes=[('Update the database', 'db_update', ''), ('Redeploy the workflows', 'deploy', '')])
        part('db', 'Database', 'warn', 'answers; needs an update', 'Docker')
    else:
        d = h.get('db', {})
        use = d.get('connections', 0) / max(1, d.get('max_connections', 1))
        if use > 0.9:
            problem('db:conn', 'db', 'warning', 'The database has almost no free connection', 'More work runs at once than the database was sized for; new work may fail.', ['On the Capacity page apply a size again: it sets the matching number of connections.'],
                    [f"{d['connections']} of {d['max_connections']} connections in use"], [('Open Capacity', 'page', 'Capacity')], page='Capacity', confirm=2)
        if db.get('behind'):
            problem('db:old', 'db', 'warning', 'The pipeline database is older than this app', 'The app was updated, the database was not yet. The pipeline goes on as before; what is new in this version does not work until then.',
                    ['Press "Update the database": it applies the files in the folder sql, which can be repeated safely.', 'Then press "Redeploy the workflows".'], fixes=[('Update the database', 'db_update', ''), ('Redeploy the workflows', 'deploy', '')])
        part('db', 'Database', 'ok', f"answers; {d.get('size_mb', 0):,} MB, {d.get('connections', 0)} of {d.get('max_connections', 0)} connections", 'Docker')

    if not h:
        for id, title in (('intake', 'Alerts from Wazuh'), ('pipeline', 'Work queue'), ('slack', 'Slack'), ('jira', 'Jira'), ('ti', 'Threat intel'), ('ai', 'AI triage'), ('wazuh', 'Blocking')):
            part(id, title, 'unknown', 'waiting for the database', AREA_PAGE[id])
        return done()

    st, inc, checks = h['stages'], h['incidents'], h.get('checks') or {}
    opened = {o['problem']: o for o in h.get('open') or []}
    storm = bool((h.get('storm') or {}).get('active'))
    setup = more.get('setup') or {}

    # 5. alerts coming in
    b = db.get('b') or {}
    last = max(filter(None, (ts(h['alerts'].get('last')), ts(b.get('last')))), default=None)
    hook = setup.get('webhook')
    if hook and hook[0] in (403, 404) and n8.get('up') and not young:
        why = explain('intake', str(hook[0]))
        way = (look.get('side') or {}).get('buffer')
        problem('intake', 'intake', 'critical', 'Wazuh alerts are refused', why['cause'], why['steps'], [hook[1]], [('Switch the alert buffer on', 'activate', way)] if hook[0] == 404 and way else [], page='Wazuh', confirm=2)
    # the alert buffer: what is stored must reach the pipeline (the pipeline watches this too and says it in Slack: soar2.health_problems)
    wait = b.get('waiting', 0)
    if b and not b['on']:
        problem('buffer:paused', 'intake', 'warning' if wait else 'info', 'Alerts are stored, but not handled: sending is paused' if wait else 'Handing alerts to the pipeline is paused', 'Somebody paused the alert buffer. Alerts are taken and kept, nothing is lost.', ['Press "Go on": the stored alerts are then worked off, a batch at a time.'],
                [f"{plural(wait, 'alert')} {'waits' if wait == 1 else 'wait'}, the oldest since {clock(ts(b.get('oldest')))}" if wait else ''], [('Go on', 'buffer_on', '')], page='Wazuh')
    elif b.get('fails', 0) >= 3 and wait and n8.get('up') and not young:
        core_off = b.get('status') == 404 and core_id and not (wfs.get(core_id) or {}).get('active', True)
        problem('buffer', 'intake', 'critical', f"{plural(wait, 'alert')} {'waits' if wait == 1 else 'wait'}: the pipeline does not take them", upper1(b.get('error') or 'the pipeline does not answer') + '. They are stored and worked off as soon as it takes alerts again.',
                ['Switch the main workflow on.'] if core_off else ['Press "Redeploy the workflows": that puts the address, the secret and the workflows right.', 'If it goes on, restart n8n.'],
                [f"tried {b['fails']} times in a row since {clock(ts(b.get('since')))}", f"the oldest alert has waited {ago(ts(b.get('oldest')), now).replace(' ago', '')}" if b.get('oldest') else ''],
                [('Switch the main workflow on', 'activate', core_id)] if core_off else [('Redeploy the workflows', 'deploy', ''), ('Restart n8n', 'restart', S.N8N_CONTAINER)], page='Wazuh', since=b.get('since'), confirm=2)
    elif b.get('behind_sec', 0) > 1800:
        problem('buffer', 'intake', 'warning', f"The pipeline is {round(b['behind_sec'] / 60)} minutes behind", 'Alerts arrive faster than they are handled. They are stored and worked off in batches, critical ones first; nothing is lost.',
                ['A flood settles by itself.', 'If this happens every day, give the stack more memory on the Capacity page, or raise <level> in ossec.conf on the Wazuh manager.'], [f"{plural(wait, 'alert')} waiting, {b['last_minute']:,} arrived in the last minute"], [('Open Capacity', 'page', 'Capacity')], page='Wazuh', confirm=2)
    if b.get('failed'):
        problem('buffer:failed', 'intake', 'warning', f"{plural(b['failed'], 'message')} from Wazuh could not be processed", 'The last reason: ' + (b.get('failed_why') or 'unknown') + '. The texts are kept, nothing is lost.', ['Look at them on the Wazuh page: there you can try them again or delete them.'], page='Wazuh',
                fixes=[('Try again', 'buffer_retry', '')])
    if 'silence' in opened:
        o = opened['silence']
        problem('silence', 'intake', 'warning', o['title'], o['detail'] + ' Either nothing happened on your hosts, or Wazuh no longer sends.',
                ['Check that the Wazuh manager is running.', 'Check that its <integration> block points at this computer (Wazuh page) and restart the manager.',
                 'Testing without Wazuh? Set health_silence_hours to 0 on the All settings page.'], page='Wazuh', since=o['opened_at'])
    part('intake', 'Alerts from Wazuh', 'ok', (f"last alert {ago(last, now)}; {h['alerts']['last_hour']:,} in the last hour, {h['alerts']['last_day']:,} in 24 hours" if last else 'no alert received yet') + (f'; {wait:,} waiting in the buffer' if wait else '') + ('; ALERT STORM' if storm else ''), 'Wazuh',
         f'{wait:,} waiting in the buffer' if wait > 50 else 'Alert storm: ' + f"{h['alerts']['last_hour']:,} in the last hour" if storm else f"{h['alerts']['last_day']:,} alerts in 24 h, the last one {ago(last, now)}" if last else 'No alert yet')

    # 6. the work queue
    beats = h.get('heartbeats') or {}
    if beats.get('dispatch:core'):                                       # it looks for work every 15 seconds and notes that once a minute
        hk, every, limit = ts(beats['dispatch:core'].get('at')), 60, 200
    else:
        hk, every = ts((beats.get('housekeeping') or {}).get('at')), float(look['env'].get('SOAR_HOUSEKEEPING_MINUTES') or 5) * 60
        limit = every * 2 + 180
    n8n_up_for = min([now - c['started'] for c in by.get('n8n', []) if c['state'] == 'running' and c.get('started')] or [0])
    core_on = bool((wfs.get(core_id) or {}).get('active'))
    if core_on and n8.get('up') and n8n_up_for > every + 180 and (hk is None or now - hk > limit):
        problem('engine', 'pipeline', 'critical', 'n8n has stopped doing its scheduled work', 'The main workflow is on, but its timers have not run for a while. Alerts may still arrive, yet nobody handles what is waiting.',
                ['Restart n8n; all data is kept and the waiting work goes on.', 'With workers: check on the Docker page that Redis and the workers run.'], [f'it last looked for work {ago(hk, now)}; normally it does that every few seconds'],
                [('Restart n8n', 'restart', S.N8N_CONTAINER)], page='Docker', confirm=2)
    stuck = [(s, x) for s, x in st.items() if x['enabled'] and x['max_inflight'] > 0 and s not in ('triage', 'investigate') and not (s == 'report' and x['running']) and not (storm and x['held_by_storm']) and x['due'] and (x['oldest_due_sec'] or 0) > 240]
    if stuck and not young and 'engine' not in [p['id'] for p in probs]:
        idle = all(not x['running'] for _, x in st.items())
        s0, x0 = max(stuck, key=lambda i: i[1]['oldest_due_sec'])
        problem('queue', 'pipeline', 'critical' if idle else 'warning', 'Work is waiting and nothing runs' if idle else 'Work waits longer than it should',
                'Jobs are due, but no worker picks them up.' if idle else 'Alerts arrive faster than they are handled.',
                ['Restart n8n; the waiting work goes on.'] if idle else ['If it lasts, give the stack more memory on the Capacity page.', 'A short wait during an alert flood is normal.'],
                [f"{STAGE_NAMES.get(s, s)}: {x['due']:,} due, the oldest for {x['oldest_due_sec'] / 60:.0f} min, {x['running']} running" for s, x in stuck], [('Restart n8n', 'restart', S.N8N_CONTAINER)] if idle else [('Open Capacity', 'page', 'Capacity')],
                page='Docker' if idle else 'Capacity', confirm=2)

    # 7. the connections, as the pipeline's own checks see them
    for svc in ('slack', 'jira', 'wazuh'):
        c = checks.get(svc) or {}
        if c.get('state') == 'bad':
            probs.append(dict(check_problem(svc, c), since=(opened.get(svc) or {}).get('opened_at') or c.get('since')))
    waiting = {s: x['retrying'] for s, x in st.items() if x['retrying']}

    # work that was given up or keeps failing although the connection answers
    for s, x in st.items():
        svc = {'notify': 'slack', 'case': 'jira', 'respond': 'wazuh'}.get(s)
        if s == 'check' or not (x['dead'] or x['retrying']) or ((checks.get(svc) or {}).get('state') == 'bad'):
            continue
        area = STAGE_AREA.get(s, 'pipeline')
        why = explain(area, x['last_error'] or '')
        n = x['dead'] or x['retrying']
        if why['id'] in ('n8n.lease', 'db.starting') and not x['dead']:
            continue                                                     # repeated by itself after a restart
        problem(f'jobs:{s}', area, ('critical' if s in ('notify', 'case', 'decide') else 'warning') if x['dead'] else 'warning',
                f"{upper1(STAGE_NAMES.get(s, s))}: {plural(n, 'job')} {'given up' if x['dead'] else 'failed and ' + ('is' if n == 1 else 'are') + ' being repeated'}", why['title'] + '. ' + why['cause'], why['steps'],
                [f"last error {ago(ts(x['last_error_at']), now)}: {S.short(x['last_error'] or '', 260)}"], [('Try again now', 'requeue', s)] + ([('Open Tickets', 'page', 'Tickets')] if s == 'case' else [('Open Reports', 'page', 'Reports')] if s == 'report' else []) + [f for f in why['fixes'] if f[1] != 'requeue'], page='Tickets' if s == 'case' and not why['known'] else why['page'],
                since=(opened.get(f'jobs:{s}') or {}).get('opened_at'), confirm=1 if x['dead'] else 2)

    # Slack
    sc, sx = checks.get('slack') or {}, st.get('notify', {})
    if sc.get('state') == 'bad':
        part('slack', 'Slack', 'bad', sc.get('text', ''), 'Slack')
    elif not sc:
        part('slack', 'Slack', 'unknown', 'not checked yet', 'Slack')
    elif sc.get('state') == 'off':
        if sc.get('user'):
            problem('slack:setup', 'slack', 'warning', 'Slack messages are off: no channel is picked', 'The bot token works, but the pipeline does not know where to post, so it only writes down what it would post.', ['On the Slack page press "Load my channels", pick one and press "Save channels".'], page='Slack')
        part('slack', 'Slack', 'off', 'no channel is picked, so nothing is posted' if sc.get('user') else 'not set up yet', 'Slack', 'No channel picked' if sc.get('user') else 'Not set up yet')
    else:
        part('slack', 'Slack', 'warn' if sx.get('dry_run') else 'ok', 'switched to "record only" on the Pipeline page' if sx.get('dry_run') else f"posts in {sc.get('channel', '')}; " + (f"last incident posted {ago(ts(inc.get('last_thread_at')), now)}" if inc.get('last_thread_at') else 'no incident posted yet')
             + (f"; {waiting['notify']} waiting" if waiting.get('notify') else ''), 'Slack', 'Record only' if sx.get('dry_run') else 'Posts in ' + (sc.get('channel') or 'your channel'))

    # Jira
    jc, jx = checks.get('jira') or {}, st.get('case', {})
    if jc.get('state') == 'bad':
        part('jira', 'Jira', 'bad', jc.get('text', ''), 'Jira')
    elif not jc:
        part('jira', 'Jira', 'unknown', 'not checked yet', 'Jira')
    elif jc.get('state') == 'off' or jc.get('code') == 'no_site':
        if jc.get('user') or jc.get('code') == 'no_site':
            dry = (h.get('dry_runs') or {}).get('case_dry_run') or {}
            problem('jira:setup', 'jira', 'warning', 'No Jira tickets are created: the space key is missing',
                    'Your Jira account works, but the pipeline does not know in which space (project) to create tickets, so it only writes down the tickets it would create. A transition ID is not needed: it is found on each ticket when it closes.',
                    ['On the Jira page type the space key (the letters in front of your ticket numbers, like KAN in KAN-12) or pick the space from the list.', 'Pick the issue type, for example Incident, and press "Save and check".'],
                    [f"account: {jc.get('user')} at {jc.get('site', '').replace('https://', '')}" if jc.get('user') else '', f"{plural(dry['n'], 'ticket change')} only written down in the last 24 hours" if dry.get('n') else '',
                     f"{plural(inc['no_ticket'], 'open incident')} without a ticket" if inc['no_ticket'] else ''], page='Jira')
        part('jira', 'Jira', 'off', 'no space (project) is set, so no tickets are created' if jc.get('user') else 'the site address is not known yet' if jc.get('code') == 'no_site' else 'not set up yet', 'Jira', 'No space key set' if jc.get('user') else 'Not set up yet')
    else:
        if inc['no_ticket'] and not inc['deferred'] and not jx.get('dry_run') and not jx.get('queued'):
            problem('jira:catch_up', 'jira', 'info', f"{plural(inc['no_ticket'], 'open incident')} {'has' if inc['no_ticket'] == 1 else 'have'} no ticket", 'They were handled before Jira was set up. New and changed incidents get their ticket by themselves.',
                    ['On the Tickets page press "Re-sync tickets" and pick which ones to create, or leave them as they are.'], [f"last activity of these incidents: {clock(ts(inc.get('no_ticket_last')))}", f"{inc['no_ticket_24h']} of them were active in the last 24 hours"], page='Tickets')
        tk = db.get('t') or {}
        if tk.get('gone_open'):
            problem('jira:gone', 'jira', 'info', 'The ticket of an open incident was deleted in Jira' if tk['gone_open'] == 1 else f"{tk['gone_open']:,} tickets of open incidents were deleted in Jira", 'The incident is still open, but its ticket is no longer there. The pipeline does not create it again by itself, because somebody may have deleted it on purpose.',
                    ['On the Tickets page press "Re-sync tickets" to create them again, or leave them as they are.'], page='Tickets')
        if tk.get('left_open'):
            problem('jira:left', 'jira', 'info', f"{plural(tk['left_open'], 'ticket')} {'is' if tk['left_open'] == 1 else 'are'} still open in Jira although the incident is closed", 'Closing the ticket did not work when the incident closed, or somebody opened it again.',
                    ['On the Tickets page press "Re-sync tickets" to close them, or leave them as they are.'], page='Tickets')
        part('jira', 'Jira', 'warn' if jx.get('dry_run') or jc.get('state') == 'warn' else 'ok', 'switched to "record only" on the Pipeline page' if jx.get('dry_run') else upper1(jc.get('text', '')) if jc.get('state') == 'warn'
             else f"tickets go to {jc.get('project', '')} as {jc.get('issue_type', '')}; last one " + (f"{inc['last_ticket_key']}, {ago(ts(inc.get('last_ticket_at')), now)}" if inc.get('last_ticket_key') else 'not yet')
             + (f"; {waiting['case']} waiting" if waiting.get('case') else ''), 'Jira', 'Record only' if jx.get('dry_run') else 'Tickets in ' + (jc.get('project') or 'your space'))
        if jc.get('state') == 'warn' and jc.get('code') != 'no_site':
            problem('jira:warn', 'jira', 'info', 'Jira works, with one remark', upper1(jc.get('text', '')) + '.', [jc.get('fix', '')] if jc.get('fix') else [], [jc.get('said', '')], [('Check again', 'check', 'jira')], page='Jira')

    # threat intel
    ti = [t for t in (setup.get('ti') or []) if isinstance(t, dict)]
    good, bad, off = [t['title'] for t in ti if t['health'] == 'ok'], [t for t in ti if t['health'] == 'bad'], [t['title'] for t in ti if t['health'] == 'off']
    for t in bad:
        why = explain('ti', 'key rejected')
        problem(f"ti:{t['key']}", 'ti', 'warning', f"{t['title']} rejects its key", why['cause'], why['steps'], [t['text']], [('Try it again now', 'unpark', t['key'])], page='Threat intel')
    part('ti', 'Threat intel', 'ok' if good else 'off' if ti else 'unknown', ('working: ' + ', '.join(good) if good else 'no service set up' if off and len(off) == len(ti) else 'no lookup yet') + (f"; rejected: {', '.join(t['title'] for t in bad)}" if bad else '')
         if ti else 'not checked yet', 'Threat intel', (f"{len(good)} of {len(ti)} services work" + (f', {len(bad)} rejected' if bad else '') if good or bad else 'No service set up') if ti else '')

    # the local AI model
    tri, hb = st.get('triage', {}), (h.get('heartbeats') or {}).get('model:triage') or {}
    ol = more.get('ollama') or {}
    on = ol.get('on', tri.get('enabled', False)) and tri.get('enabled', False)
    beat = ts(hb.get('at'))
    ping = float(look['env'].get('SOAR_MODEL_HEALTH_MINUTES') or 2) * 60
    if on:
        dead = hb.get('ok') is False
        if dead or ol.get('error'):
            why = BY_ID['ai.down']
            problem('ai', 'ai', 'warning', 'AI triage is paused: the local model does not answer', why.cause, why.steps, [S.short(ol.get('error') or ((h.get('breakers') or {}).get('triage') or {}).get('last_error') or '', 200)], why.fixes,
                    confirm=2, since=(opened.get('ai') or {}).get('opened_at'))
        elif ol.get('have') is not None and [m for m in ol.get('want', []) if m not in ol['have']] and not ol.get('error'):
            miss = [m for m in ol['want'] if m not in ol['have']]
            problem('ai:model', 'ai', 'warning', 'The AI model is not installed: ' + ', '.join(miss), BY_ID['ai.model'].cause, [f'In a terminal:  ollama pull {miss[0]}', 'Or pick an installed model on the AI page.'], ['installed: ' + (', '.join(ol['have']) or 'none')])
        a = h.get('ai') or {}
        if a.get('calls_24h', 0) >= 6 and a['bad_24h'] > a['calls_24h'] * 0.4:
            why = explain('ai', a.get('last_error') or '')
            problem('ai:errors', 'ai', 'warning', 'The AI often gives no usable answer', why['title'] + '. ' + why['cause'], why['steps'], [f"{a['bad_24h']} of {a['calls_24h']} questions failed in the last 24 hours", S.short(a.get('last_error') or '', 200)], page='AI')
        part('ai', 'AI triage', 'ok', ('paused' if dead or ol.get('error') else f"{', '.join(ol.get('want') or []) or 'the model'} {'answer' if len(ol.get('want') or []) > 1 else 'answers'}") + (f"; about {a['avg_sec']:g} s per incident" if a.get('avg_sec') else '') + (f"; {tri['queued']:,} waiting" if tri.get('queued') else ''), 'AI',
             'Paused, the model does not answer' if dead or ol.get('error') else ('Model ready' + (f", about {a['avg_sec']:.0f} s each" if a.get('avg_sec') else '') + (f", {tri['queued']:,} waiting" if tri.get('queued') else '')))
        if beat and now - beat > ping * 3 + 300 and (wfs.get(ai_id) or {}).get('active') and not young:
            problem('ai:watch', 'ai', 'warning', 'The AI model is no longer watched', 'The AI workflow is on, but its timers have not run for a while.', ['Restart n8n.'], [f'last look {ago(beat, now)}'], [('Restart n8n', 'restart', S.N8N_CONTAINER)], confirm=2)
    else:
        part('ai', 'AI triage', 'off', 'switched off; the rules decide alone', 'AI', 'Off, the rules decide')

    # blocking
    wc = checks.get('wazuh') or {}
    if h.get('blocks_failed'):
        problem('blocks', 'wazuh', 'critical', f"{plural(h['blocks_failed'], 'block')} failed in the last 24 hours", 'An approved block was not carried out on the host.', ['Block the address by hand if it is still needed.', 'Press "Check again" to see whether the Wazuh manager answers.'], fixes=[('Check again', 'check', 'wazuh')], page='Wazuh')
    part('wazuh', 'Blocking', {'ok': 'ok', 'bad': 'bad', 'off': 'off', 'warn': 'warn'}.get(wc.get('state'), 'unknown'), 'optional, not set up: blocks are only proposed' if wc.get('state') == 'off' else wc.get('text') or 'not checked yet', 'Wazuh',
         'Optional, only proposed' if wc.get('state') == 'off' else 'After approval in Slack' if wc.get('state') == 'ok' else '')

    q, r, dd = sum(x['queued'] for s, x in st.items() if s != 'triage'), sum(x['running'] for x in st.values()), sum(x['dead'] for x in st.values())
    parts.insert([p['id'] for p in parts].index('intake') + 1, {'id': 'pipeline', 'title': 'Work queue', 'state': 'ok', 'page': 'Pipeline', 'short': f"{q:,} waiting, {r} running" + (f', {dd} given up' if dd else ''),
                 'text': f"{q:,} waiting, {r} running, {sum(x['done'] for x in st.values()):,} done in 24 hours" + (f', {dd} given up' if dd else '') + f"; {inc['open']:,} open incidents"})
    return done()


# ── the story of one incident ───────────────────────────────────────────────
def story(row, cfg, h, site):
    i, jobs, events, actions = row['inc'], row['jobs'], row['events'], row['actions']
    f = i.get('flags') or {}
    steps = []
    last = lambda *types: next((e for e in reversed(events) if e['type'] in types), None)
    job = lambda stage: next((j for j in reversed(jobs) if j['stage'] == stage), None)

    def add(state, title, text, at=None, fixes=()):
        steps.append({'state': state, 'title': title, 'text': text, 'at': ts(at) if isinstance(at, str) else at, 'fixes': list(fixes)})

    def failing(stage, title):
        """this step is stuck or failed: say why"""
        j = job(stage)
        if not j or j['status'] in ('done', 'cancelled') or not j['error']:
            return False
        why = explain(STAGE_AREA.get(stage, 'pipeline'), j['error'])
        nxt = f"tried {j['attempts']} of {j['max']} times, next try {clock(ts(j['run_after']))[-5:]}" if j['status'] != 'dead' else f"given up after {j['attempts']} tries"
        add('bad', title, f"{why['title']} ({nxt}). {' '.join(why['steps'][:1])} The error was: {S.short(j['error'], 220)}", j['updated'], [('Try again now', 'requeue', stage)] + [x for x in why['fixes'] if x[1] != 'requeue'])
        return True

    def pending(stage):
        j = job(stage)
        return j and j['status'] in ('queued', 'running')

    ent = i.get('entities') or {}
    who = ', '.join((ent.get('agents') or [])[:2]) or 'unknown host'
    src = ', '.join((ent.get('ips') or [])[:2])
    add('ok', 'Alerts received', f"{plural(i['alert_count'] + (i.get('dup_count') or 0), 'alert')} about {who}" + (f' from {src}' if src else '') + f", category {i['category']}, severity {i['severity']}", i['first_seen'])

    sc = last('scored')
    if not failing('enrich', 'Threat intel and score'):
        if sc:
            tis = f.get('ti_status') or ''
            add('warn' if tis == 'error' else 'ok', 'Threat intel and score', f"risk {i.get('risk_det') if i.get('risk_det') is not None else '?'} of 100" + ('; the lookups failed, so reputation is missing from the score' if tis == 'error'
                else f"; reputation {i.get('ti_verdict') or 'unknown'}"), sc['at'])
        else:
            add('wait' if pending('enrich') else 'warn', 'Threat intel and score', 'waiting for its turn' if pending('enrich') else 'not done')

    ai = last('triaged')
    tj = job('triage')
    if ai:
        add('ok', 'AI opinion', f"{str(ai['data'].get('verdict', '')).replace('_', ' ')}, {ai['data'].get('confidence', '?')}% sure ({ai['data'].get('model', 'local model')})." + (' It only advises: the rules decide.' if cfg.get('v2_ai_mode') == 'shadow' else ''), ai['at'])
    elif tj and tj['status'] == 'cancelled':
        add('off', 'AI opinion', 'none: ' + explain('ai', tj['error'] or '')['title'].lower(), tj['updated'])
    elif pending('triage'):
        add('wait', 'AI opinion', 'waiting for its turn; the incident is decided without it if that takes too long')

    de = last('decided', 'escalated')
    band = i.get('band')
    if not failing('decide', 'Decision'):
        if de:
            add('ok', 'Decision', f"{band}: risk {i.get('risk_final')} of 100" + ({'BLOCK': ' (the most serious)', 'REVIEW': ' (a person should look)', 'INFO': ' (low risk: recorded only)'}.get(band, '')), de['at'])
        else:
            add('wait' if pending('decide') else 'warn', 'Decision', 'waiting for its turn' if pending('decide') else 'not decided yet')

    # Slack
    sup = [e for e in events if e['type'] in ('decided', 'escalated') and (e['data'] or {}).get('suppressed')]
    dry = last('notify_dry_run')
    if not failing('notify', 'Slack message'):
        if i.get('slack_ts'):
            pg = next((e for e in events if e['notify'] == 'page'), None)
            add('ok', 'Slack message', 'posted; updates follow in its thread', pg['at'] if pg else None)
        elif dry:
            add('warn', 'Slack message', f"only written down, not posted: {(dry['data'] or {}).get('why') or 'Slack was a dry run then'}. It posts if the incident becomes more serious.", dry['at'])
        elif pending('notify'):
            add('wait', 'Slack message', 'waiting for its turn')
        elif band == 'INFO':
            add('off', 'Slack message', 'none on purpose: low-risk incidents (INFO) are only recorded')
        elif sup:
            why = sup[-1]['data']['suppressed']
            add('off', 'Slack message', 'none on purpose: ' + {'storm mode': 'an alert storm was on, so only the most serious incidents were posted', 'hourly page budget': 'the limit of new-incident alerts per hour was reached (Slack page)'}.get(why, why), sup[-1]['at'])
        elif de:
            add('off', 'Slack message', 'none')

    # Jira
    cdry, dfr = last('case_dry_run'), last('ticket_deferred')
    open_ = i['status'] == 'OPEN'
    ready = ((h.get('checks') or {}).get('jira') or {}).get('state') in ('ok', 'warn') and ((h.get('checks') or {}).get('jira') or {}).get('set_up')
    now_btn = [('Create the ticket now', 'ticket_now', i['incident_id'])] if open_ and ready and band in ('BLOCK', 'REVIEW') else []
    if not failing('case', 'Jira ticket'):
        if i.get('jira_key') and f.get('ticket_gone'):
            add('warn' if open_ else 'off', 'Jira ticket', f"{i['jira_key']} was deleted in Jira", f.get('ticket_gone'), [('Create it again', 'ticket_now', i['incident_id'])] if now_btn else [])
        elif i.get('jira_key'):
            t = last('ticketed')
            add('ok', 'Jira ticket', i['jira_key'] + (' (closed with the incident)' if not open_ and f.get('case_closed') else ''), t['at'] if t else None, [('Open it ↗', 'url', f"{site}/browse/{i['jira_key']}")] if site else [])
        elif pending('case'):
            add('wait', 'Jira ticket', 'waiting for its turn')
        elif band == 'INFO' and str(cfg.get('ticket_info_band', 'false')).lower() not in ('true', '1'):
            add('off', 'Jira ticket', 'none on purpose: low-risk incidents (INFO) get no ticket (Jira page → Ticket rules)')
        elif f.get('ticket_deferred') or (dfr and not cdry):
            add('warn', 'Jira ticket', 'held back: the limit of new tickets per hour was reached (Jira page → Ticket rules)' + ('. It is created as soon as there is room.' if open_ else ', and the incident closed before there was room.'), dfr['at'] if dfr else None, now_btn)
        elif cdry:
            add('warn', 'Jira ticket', f"only written down, not created: {(cdry['data'] or {}).get('why') or 'Jira was a dry run then'}." + ('' if ready else ' Set the space key on the Jira page.'), cdry['at'], now_btn or ([] if ready else [('Open the Jira page', 'page', 'Jira')]))
        elif de:
            add('warn' if open_ else 'off', 'Jira ticket', 'none' + ('' if open_ else ': the incident closed first'), None, now_btn)

    # blocking
    for a in actions:
        txt = {'proposed': 'proposed only: blocking is not set up', 'awaiting_approval': 'waiting for an answer in Slack', 'approved': 'approved', 'denied': 'declined, or nobody answered in time', 'expired': 'nobody answered in time',
               'succeeded': 'done', 'failed': 'FAILED: block it by hand if it is still needed'}.get(a['state'], a['state'])
        add({'succeeded': 'ok', 'failed': 'bad', 'awaiting_approval': 'wait'}.get(a['state'], 'off'), f"Block {a['target']}", txt, a['at'])
    sk = last('block_skipped')
    if sk and not actions:
        add('off', 'Block the attacker', 'not proposed: ' + str((sk['data'] or {}).get('reason', '')), sk['at'])
    fb = last('feedback')
    if fb:
        d = fb['data'] or {}
        add('ok', 'Verdict', str(d.get('verdict', '')).replace('_', ' ') + (f", by {d['analyst']}" if d.get('analyst') else '') + (f": {d['notes']}" if d.get('notes') else ''), fb['at'])
    if not open_:
        add('ok', 'Closed', i.get('closed_reason') or i['status'].lower(), i.get('closed_at'))
    return {'ref': f"INC-{i['ref']}", 'id': i['incident_id'], 'title': f"INC-{i['ref']}: {i['category'].replace('_', ' ')} on {who}" + (f' from {src}' if src else ''), 'status': i['status'], 'steps': steps}


# ── which problems are new, which are fixed ─────────────────────────────────
class AlertBook:
    """remembers open problems and their history (a small file in your own folder, soar_paths.state_dir), so an alert is raised once; also how you want to be told"""

    def __init__(self, path: Path | None):
        self.path, self.open, self.log, self.seen, self.gone, self.prefs = path, {}, [], {}, {}, {'every': 30, 'desktop': True, 'theme': 'dark', 'sidebar': 'wide'}
        try:
            if path and path.exists():
                d = json.loads(path.read_text(encoding='utf-8'))
                self.open, self.log = d.get('open', {}), d.get('log', [])
                self.prefs.update(d.get('prefs', {}))
        except (OSError, ValueError):
            pass

    def save(self):
        if not self.path:
            return
        try:
            tmp = self.path.with_name(self.path.name + '.tmp')
            tmp.write_text(json.dumps({'prefs': self.prefs, 'open': self.open, 'log': self.log[-300:]}, ensure_ascii=False, indent=1), encoding='utf-8')
            os.replace(tmp, self.path)
        except OSError:
            pass

    def update(self, problems, now=None):
        """-> (new problems, fixed ones [{id, title, severity, since, fixed}]). "info" items are advice, not alerts. A problem has
        to be seen `confirm` times in a row before it is raised, and to be gone twice in a row before it counts as fixed."""
        now = now or time.time()
        cur = {p['id']: p for p in problems if p['severity'] != 'info'}
        new, fixed = [], []
        for id, p in cur.items():
            self.seen[id] = self.seen.get(id, 0) + 1
            self.gone.pop(id, None)
            if id in self.open:
                self.open[id].update(title=p['title'], severity=p['severity'])
            elif self.seen[id] >= p.get('confirm', 1):
                since = min(now, ts(p.get('since')) or now)
                self.open[id] = {'id': id, 'title': p['title'], 'severity': p['severity'], 'since': since}
                self.log.append({'id': id, 'title': p['title'], 'severity': p['severity'], 'since': since, 'cause': S.short(p['cause'], 300), 'fixed': None})
                new.append(p)
        for id in [x for x in self.seen if x not in cur]:
            del self.seen[id]
        for id in [x for x in self.open if x not in cur]:
            self.gone[id] = self.gone.get(id, 0) + 1
            if self.gone[id] >= 2:
                o = self.open.pop(id)
                self.gone.pop(id)
                o['fixed'] = now
                fixed.append(o)
                for e in reversed(self.log):
                    if e['id'] == id and not e.get('fixed'):
                        e['fixed'] = now
                        break
        if new or fixed:
            self.save()
        return new, fixed
