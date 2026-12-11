#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Tests of the Control Panel's diagnosis (soar_health.py) with simulated failures: no Docker, n8n, Jira or Slack needed.
    python v2/tests/health-test.py
"""
import copy
import os
import shutil
import subprocess
import sys
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / 'control-panel'))
import soar_core as S  # noqa: E402
import soar_health as H  # noqa: E402

NOW = time.time()
iso = lambda sec_ago=0: (datetime.fromtimestamp(NOW, timezone.utc) - timedelta(seconds=sec_ago)).isoformat()


def container(name, service, **kw):
    return dict({'name': name, 'service': service, 'state': 'running', 'status': 'Up 2 hours', 'restarts': 0, 'oom': False, 'started': NOW - 7200, 'exit': 0, 'mem_limit': 2 ** 30}, **kw)


def stage(**kw):
    return dict({'enabled': True, 'dry_run': False, 'max_inflight': 4, 'held_by_storm': False, 'queued': 0, 'due': 0, 'oldest_due_sec': None, 'running': 0, 'retrying': 0, 'dead': 0, 'done': 10,
                 'last_done': iso(60), 'last_error': None, 'last_error_at': None}, **kw)


def buffer(**kw):
    """soar2.buffer_status()"""
    return dict({'on': True, 'batch_size': 200, 'waiting': 0, 'trouble': 0, 'oldest': None, 'behind_sec': 0, 'received_today': 80, 'done_today': 80, 'repeats_today': 9, 'failed_today': 0, 'failed': 0, 'failed_why': None, 'last': iso(120),
                 'last_minute': 0, 'sending': False, 'fails': 0, 'error': None, 'status': None, 'since': None, 'next_try': None, 'last_ok': iso(120), 'batch': 1, 'ms': 700, 'size_mb': 1}, **kw)


def healthy():
    """a picture of an installation where everything works"""
    c = [container('soar-n8n', 'n8n'), container('soar-postgres', 'postgres'), container('soar-redis', 'redis')] + [container(f'soar-n8n-worker-{i}', 'n8n-worker') for i in (1, 2)]
    return {'at': NOW, 'deep': True, 'ids': ('core', 'ai'), 'side': {'buffer': 'buf', 'report': 'rep'}, 'env': {'SOAR_HOUSEKEEPING_MINUTES': '5', 'SOAR_MODEL_HEALTH_MINUTES': '2'},
            'docker': {'up': True, 'queue': True, 'want': {'n8n': 1, 'postgres': 1, 'redis': 1, 'n8n-worker': 2}, 'containers': {x['name']: x for x in c}},
            'n8n': {'up': True, 'key': True, 'api': 200, 'base': 'http://127.0.0.1:5678', 'workflows': {'core': {'name': 'Wazuh SOAR Pipeline', 'active': True}, 'ai': {'name': 'AI', 'active': True}, 'buf': {'name': 'Alert Buffer', 'active': True}, 'rep': {'name': 'Report', 'active': True}}},
            'db': {'up': True, 'b': buffer(), 'h': {
                'now': iso(), 'open': [], 'storm': None, 'breakers': {}, 'dry_runs': {}, 'ti': {}, 'ti_parked': [], 'blocks_failed': 0,
                'checks': {'jira': {'state': 'ok', 'set_up': True, 'user': 'Sam', 'site': 'https://x.atlassian.net', 'project': 'ai-project (KAN)', 'issue_type': 'Incident', 'text': 'works', 'steps': [], 'at': iso(60)},
                           'slack': {'state': 'ok', 'set_up': True, 'user': 'soar', 'channel': '#soc', 'text': 'works', 'steps': [], 'at': iso(60)}, 'wazuh': {'state': 'off', 'code': 'not_picked', 'text': 'not set up', 'steps': []}},
                'stages': {s: stage() for s in ('enrich', 'decide', 'notify', 'case', 'respond', 'triage', 'check')},
                'heartbeats': {'housekeeping': {'at': iso(100)}, 'dispatch:core': {'at': iso(30)}, 'dispatch:ai': {'at': iso(30)}, 'model:triage': {'at': iso(40), 'ok': True}},
                'alerts': {'last': iso(120), 'last_hour': 5, 'last_day': 80}, 'ai': {'calls_24h': 20, 'bad_24h': 1, 'avg_sec': 40},
                'incidents': {'open': 3, 'no_ticket': 0, 'no_ticket_24h': 0, 'no_ticket_last': None, 'deferred': 0, 'last_ticket_key': 'KAN-4', 'last_ticket_at': iso(500), 'last_thread_at': iso(500)},
                'db': {'size_mb': 30, 'connections': 20, 'max_connections': 130, 'started': iso(9000)}}},
            'more': {'setup': {'webhook': (200, 'fine'), 'creds': {}, 'ti': [{'key': 'otx', 'title': 'OTX', 'health': 'ok', 'text': 'working'}]}, 'runs': [], 'logs': [],
                     'ollama': {'on': True, 'want': ['qwen3:8b'], 'have': ['qwen3:8b'], 'base': 'x'}, 'disk': {'free_gb': 90.0, 'total_gb': 400}}}


def look(change=None):
    x = copy.deepcopy(healthy())
    if change:
        change(x, x['db']['h'])
    return x


def problems(change=None):
    parts, probs = H.judge(look(change))
    return {p['id']: p for p in probs}, {p['id']: p for p in parts}, probs


class Judge(unittest.TestCase):
    def only(self, change, id, severity, words, part=None, fix=None):
        probs, parts, order = problems(change)
        self.assertIn(id, probs, f'got {list(probs)}')
        p = probs[id]
        self.assertEqual(p['severity'], severity)
        text = ' '.join([p['title'], p['cause'], p['said'], *p['steps'], *p['evidence']])
        for w in words:
            self.assertIn(w, text)
        self.assertTrue(p['cause'] and p['steps'], 'every problem says why and what to do')
        if part:
            self.assertEqual(parts[part]['state'], 'bad' if severity == 'critical' else 'warn')
        if fix:
            self.assertIn(fix, [f[1] for f in p['fixes']])
        self.assertEqual([H.RANK[x['severity']] for x in order], sorted(H.RANK[x['severity']] for x in order), 'most serious first')
        return p

    def test_healthy(self):
        probs, parts, _ = problems()
        self.assertEqual(probs, {})
        self.assertEqual({p['state'] for k, p in parts.items() if k != 'wazuh'}, {'ok'})
        self.assertEqual(list(parts), ['docker', 'n8n', 'db', 'intake', 'pipeline', 'slack', 'jira', 'ti', 'ai', 'wazuh'])

    def test_docker_down(self):
        def f(x, h):
            x['docker'] = {'up': False, 'error': 'cannot connect to the Docker daemon', 'missing': False}
            x['n8n'], x['db'] = {'up': False, 'key': True, 'error': 'not asked'}, {'up': False, 'error': 'not asked'}
        probs, parts, _ = problems(f)
        self.assertEqual(list(probs), ['docker'], 'one cause, not ten symptoms')
        self.assertIn('docker_desktop', [y[1] for y in probs['docker']['fixes']])
        self.assertEqual(parts['jira']['state'], 'unknown')

    def test_docker_hangs_or_is_gone(self):
        """the SOAR is installed here (this app has its key): Docker is the problem, not a setup that never happened"""
        for dk, fix in (({'hangs': True}, ('Restart Docker Desktop', 'docker_restart', '')), ({'missing': True}, ('Set up Docker', 'page', 'Deploy'))):
            def f(x, h, dk=dk):
                x['docker'] = dict({'up': False, 'error': 'x'}, **dk)
                x['n8n'], x['db'] = {'up': False, 'key': True, 'error': 'not asked'}, {'up': False, 'error': 'not asked'}
            with self.subTest(dk):
                probs, parts, _ = problems(f)
                self.assertEqual(list(probs), ['docker'])
                self.assertEqual((probs['docker']['severity'], probs['docker']['fixes']), ('critical', [fix]))
                self.assertEqual(parts['docker']['state'], 'bad')

    def test_not_deployed_yet(self):
        """a new computer: one problem, and it leads to the page Deploy"""
        for text, dk in (('not installed', {'up': False, 'missing': True, 'error': 'docker: not found'}),
                         ('not running', {'up': False, 'missing': False, 'error': 'cannot connect to the Docker daemon'}),
                         ('no containers yet', {'up': True, 'want': {}, 'containers': {}})):
            def f(x, h, dk=dk):
                x['docker'], x['n8n'], x['db'] = dk, {'up': False, 'key': False, 'error': 'not asked'}, {'up': False, 'error': 'not asked'}
            with self.subTest(text):
                probs, parts, _ = problems(f)
                self.assertEqual(list(probs), ['deploy'])
                p = probs['deploy']
                self.assertEqual((p['severity'], p['page'], p['fixes']), ('warning', 'Deploy', [('Deploy', 'page', 'Deploy')]))
                self.assertEqual((parts['docker']['state'], parts['docker']['text']), ('warn', text))
                self.assertEqual({(y['state'], y['text']) for k, y in parts.items() if k != 'docker'}, {('unknown', 'not deployed yet')})

    def test_worker_out_of_memory(self):
        def f(x, h):
            x['docker']['containers']['soar-n8n-worker-2'].update(state='exited', status='Exited (137)', exit=137, oom=True)
        self.only(f, 'docker:n8n-worker', 'warning', ['1 of 2 workers is not running', 'more memory', 'Capacity'], 'docker', 'compose_up')

    def test_database_stopped(self):
        def f(x, h):
            x['docker']['containers']['soar-postgres'].update(state='exited', status='Exited (1)', exit=1)
            x['db'] = {'up': False, 'error': 'The database container is not running'}
        probs, parts, _ = problems(f)
        self.assertEqual(list(probs), ['docker:postgres'])
        self.assertEqual(parts['jira']['state'], 'unknown')

    def test_redis_missing(self):
        self.only(lambda x, h: x['docker']['containers'].pop('soar-redis'), 'docker:redis', 'critical', ['work queue', 'missing'], 'docker', 'compose_up')

    def test_n8n_hangs(self):
        self.only(lambda x, h: x.update(n8n={'up': False, 'base': 'http://127.0.0.1:5678', 'key': True, 'error': 'timed out'}), 'n8n', 'critical', ['does not answer'], 'n8n', 'restart')

    def test_starting_is_not_a_failure(self):
        def f(x, h):
            for n in ('soar-n8n', 'soar-postgres'):
                x['docker']['containers'][n]['started'] = NOW - 40
            x['n8n'], x['db'] = {'up': False, 'base': '', 'key': True}, {'up': False, 'error': 'starting up'}
        probs, parts, _ = problems(f)
        self.assertEqual(probs, {})
        self.assertIn('starting', parts['n8n']['text'])

    def test_workflow_off(self):
        p = self.only(lambda x, h: x['n8n']['workflows']['core'].update(active=False), 'n8n:wf:main', 'critical', ['switched off'], 'n8n', 'activate')
        self.assertEqual(p['confirm'], 2, 'it is off for a second whenever a setting is saved')

    def test_api_key(self):
        p = self.only(lambda x, h: x['n8n'].update(api=401, workflows=None), 'n8n:key', 'warning', ['API key', 'The pipeline itself goes on'], 'n8n')
        self.assertEqual((p['page'], p['fixes']), ('Deploy', [('Make a new one', 'page', 'Deploy')]))
        p = self.only(lambda x, h: x['n8n'].update(key=False, api=None, workflows=None), 'n8n:key', 'warning', ['no key'], 'n8n')     # the containers are there, the key not
        self.assertEqual((p['page'], p['fixes']), ('Deploy', [('Deploy', 'page', 'Deploy')]))

    def test_old_database(self):
        self.only(lambda x, h: x.update(db={'up': True, 'old': True, 'error': 'function soar2.health() does not exist'}), 'db:old', 'warning', ['older than this app'], 'db', 'db_update')

    def test_database_from_before_the_last_update(self):
        p = self.only(lambda x, h: x['db'].update(behind=True), 'db:old', 'warning', ['older than this app'], 'db', 'db_update')
        self.assertNotIn('live view', p['cause'], 'the live view works')
        self.assertEqual(problems(lambda x, h: x['db'].update(behind=True))[1]['jira']['state'], 'ok', 'everything else is still looked at')

    def test_engine_stopped(self):
        def f(x, h):
            h['heartbeats']['dispatch:core']['at'] = iso(400)
            h['stages']['notify'].update(queued=4, due=4, oldest_due_sec=380)
        probs, _, _ = problems(f)
        self.assertIn('engine', probs)
        self.assertNotIn('queue', probs, 'the waiting work is a symptom of it')

    def test_queue_stuck_and_slow(self):
        self.only(lambda x, h: h['stages']['notify'].update(queued=4, due=4, oldest_due_sec=400), 'queue', 'critical', ['nothing runs', 'Slack messages: 4 due'], 'pipeline', 'restart')

        def slow(x, h):
            h['stages']['enrich'].update(queued=900, due=900, oldest_due_sec=700, running=11)
        self.only(slow, 'queue', 'warning', ['longer than it should'], 'pipeline', 'page')

        def held(x, h):
            h['storm'] = {'active': True}
            h['stages']['triage'].update(queued=900, due=900, oldest_due_sec=7000)
            h['stages']['case'].update(queued=90, due=90, oldest_due_sec=7000, held_by_storm=True)
        self.assertEqual(problems(held)[0], {}, 'a storm holds work back on purpose, and the AI keeps its own pace')

    def test_jira_space_missing(self):
        def f(x, h):
            h['checks']['jira'] = {'state': 'off', 'code': 'not_picked', 'user': 'Sam', 'site': 'https://x.atlassian.net', 'text': 'not set yet', 'steps': []}
            h['incidents']['no_ticket'] = 151
            h['dry_runs'] = {'case_dry_run': {'n': 62, 'why': 'Jira is not set up yet'}}
        p = self.only(f, 'jira:setup', 'warning', ['space key is missing', 'A transition ID is not needed', '151 open incidents', '62 ticket changes'], 'jira')
        self.assertEqual(p['page'], 'Jira')

    def test_jira_never_set_up_is_no_problem(self):
        probs, parts, _ = problems(lambda x, h: h['checks'].update(jira={'state': 'off', 'code': 'auth', 'text': 'Jira does not accept the saved account', 'steps': []}))
        self.assertEqual(probs, {})
        self.assertEqual((parts['jira']['state'], parts['jira']['text']), ('off', 'not set up yet'))

    def test_jira_refuses(self):
        def f(x, h):
            h['checks']['jira'] = {'state': 'bad', 'code': 'required_field', 'set_up': True, 'user': 'Sam', 'since': iso(600), 'said': 'customfield_10050: Customer impact is required.',
                                   'text': 'this issue type has a required field the pipeline does not fill in: Customer impact', 'fix': 'Make "Customer impact" optional.',
                                   'steps': [{'id': 'signin', 'label': 'Sign in to Jira', 'state': 'ok', 'text': 'signed in'}, {'id': 'rehearsal', 'label': 'Rehearse a ticket', 'state': 'bad', 'text': 'refused'}]}
            h['stages']['case'].update(retrying=3, dead=1, last_error='Jira create INC-9: Bad request - please check your parameters', last_error_at=iso(50))
            h['open'] = [{'problem': 'jira', 'opened_at': iso(900), 'title': 't', 'detail': 'd'}]
        p = self.only(f, 'jira', 'critical', ['Customer impact', 'Make "Customer impact" optional.', 'Rehearse a ticket: ✖ refused'], 'jira', 'check')
        self.assertIn('is required', p['said'])
        self.assertAlmostEqual(H.ts(p['since']), NOW - 900, delta=2, msg='known since before the panel was opened')
        self.assertNotIn('jobs:case', problems(f)[0], 'one problem, not two')

    def test_jira_token_expired(self):
        f = lambda x, h: h['checks'].update(jira={'state': 'bad', 'code': 'auth', 'set_up': True, 'said': 'Client must be authenticated', 'text': 'Jira does not accept the saved e-mail and API token', 'fix': '', 'steps': []})
        p = self.only(f, 'jira', 'critical', ['expired', 'with scopes', 'press Connect'], 'jira', 'url')
        self.assertEqual(p['page'], 'Jira')

    def test_jobs_given_up_although_jira_answers(self):
        f = lambda x, h: h['stages']['case'].update(dead=2, last_error='Jira close KAN-3: no transition into a "done" status on KAN-3 (it is "Open"; available: Start)', last_error_at=iso(50))
        self.only(f, 'jobs:case', 'critical', ['2 jobs given up', 'cannot be closed', 'Workflows', 'available: Start'], 'jira', 'requeue')
        g = lambda x, h: h['stages']['enrich'].update(retrying=2, last_error='lease expired (worker crashed or timed out)', last_error_at=iso(50))
        self.assertEqual(problems(g)[0], {}, 'repeated by itself after a restart')

    def test_open_incidents_without_ticket(self):
        def f(x, h):
            h['incidents'].update(no_ticket=151, no_ticket_24h=0, no_ticket_last=iso(90000))
        probs, parts, _ = problems(f)
        self.assertEqual(probs['jira:catch_up']['severity'], 'info')
        self.assertEqual(parts['jira']['state'], 'ok', 'advice, not a failure')

    def test_slack(self):
        f = lambda x, h: h['checks'].update(slack={'state': 'bad', 'code': 'not_in_channel', 'set_up': True, 'user': 'soar', 'said': 'not_in_channel', 'text': '#soc: the app is not a member of this channel', 'fix': 'In Slack, open the channel and type: /invite @your-app-name', 'steps': []})
        self.only(f, 'slack', 'critical', ['/invite', 'not a member'], 'slack', 'check')
        g = lambda x, h: h['checks'].update(slack={'state': 'off', 'code': 'not_picked', 'user': 'soar', 'text': 'not picked', 'steps': []})
        self.only(g, 'slack:setup', 'warning', ['no channel is picked'], 'slack')
        self.assertIn('record only', problems(lambda x, h: h['stages']['notify'].update(dry_run=True))[1]['slack']['text'])

    def test_wazuh_webhook(self):
        self.only(lambda x, h: x['more']['setup'].update(webhook=(403, 'The secret does not match')), 'intake', 'critical', ['refused', 'secret', 'ossec.conf'], 'intake')
        self.only(lambda x, h: x['more']['setup'].update(webhook=(404, 'The webhook is not active')), 'intake', 'critical', ['switched off', 'hook_url'], 'intake', 'activate')

    def test_buffer(self):
        """the alert buffer: missing, switched off, paused, refused by the pipeline, behind, unreadable messages"""
        self.only(lambda x, h: x['side'].pop('buffer'), 'n8n:wf:alert buffer', 'critical', ['missing', 'Redeploy', 'flood'], 'n8n', 'deploy')
        self.only(lambda x, h: x['n8n']['workflows']['buf'].update(active=False), 'n8n:wf:alert buffer', 'critical', ['switched off', 'refused'], 'n8n', 'activate')
        b = lambda **kw: lambda x, h: x['db'].update(b=buffer(**kw))
        self.only(b(on=False, waiting=1200, oldest=iso(900), behind_sec=900), 'buffer:paused', 'warning', ['paused', '1,200 alerts', 'Go on'], 'intake', 'buffer_on')
        self.assertEqual(problems(b(on=False))[0]['buffer:paused']['severity'], 'info', 'paused with nothing waiting is no alarm')
        wait = dict(waiting=4000, oldest=iso(700), behind_sec=700, fails=5, since=iso(600), last_ok=iso(700))
        self.only(b(status=403, error='the pipeline refuses the secret (403)', **wait), 'buffer', 'critical', ['4,000 alerts', 'refuses the secret', 'tried 5 times', 'stored'], 'intake', 'deploy')

        def off(x, h):
            x['n8n']['workflows']['core']['active'] = False
            x['db']['b'] = buffer(status=404, error='the pipeline does not listen at its address (404)', **wait)
        probs, parts, _ = problems(off)
        self.assertEqual(probs['buffer']['fixes'], [('Switch the main workflow on', 'activate', 'core')])
        self.assertIn('4,000 waiting', parts['intake']['text'])
        self.assertEqual(problems(b(**dict(wait, fails=2, error='x')))[0], {}, 'a short pause while the workflows are redeployed is normal')
        self.only(b(waiting=90000, oldest=iso(3000), behind_sec=3000, last_minute=2500), 'buffer', 'warning', ['50 minutes behind', '90,000 alerts waiting', 'nothing is lost'], 'intake', 'page')
        self.only(b(failed=2, failed_why='this is not a Wazuh alert: it has no "rule"'), 'buffer:failed', 'warning', ['2 messages', 'no "rule"', 'Wazuh page'], 'intake', 'buffer_retry')
        self.assertEqual(problems(b(waiting=1, trouble=1))[0], {}, 'one alert that is tried again on its own is no alarm')

        def fresh(x, h):                                         # nothing went through yet, the buffer alone knows when the last alert came
            h['alerts'] = {'last': None, 'last_hour': 0, 'last_day': 0}
        self.assertIn('last alert 2 min ago', problems(fresh)[1]['intake']['text'])

    def test_silence(self):
        f = lambda x, h: h.update(open=[{'problem': 'silence', 'title': 'Wazuh has sent no alerts for 25 hours', 'detail': 'The last one arrived yesterday.', 'opened_at': iso(60)}])
        self.only(f, 'silence', 'warning', ['25 hours', 'health_silence_hours'], 'intake')

    def test_ai(self):
        def down(x, h):
            h['heartbeats']['model:triage']['ok'] = False
            x['more']['ollama'] = {'error': 'Ollama is not answering at http://127.0.0.1:11434/api/tags.'}
        self.only(down, 'ai', 'warning', ['paused', 'Start the Ollama app'], 'ai', 'ollama')
        self.only(lambda x, h: x['more']['ollama'].update(have=['llama3']), 'ai:model', 'warning', ['ollama pull qwen3:8b', 'installed: llama3'], 'ai')
        self.only(lambda x, h: h['ai'].update(bad_24h=15, last_error='timeout of 240000ms exceeded'), 'ai:errors', 'warning', ['15 of 20', 'too long'], 'ai')

        def off(x, h):
            h['stages']['triage']['enabled'] = False
            x['more']['ollama'] = {'on': False, 'want': ['qwen3:8b'], 'have': []}
            h['heartbeats']['model:triage']['ok'] = False
        self.assertEqual(problems(off)[0], {}, 'AI switched off: no problem')

    def test_threat_intel_key(self):
        f = lambda x, h: x['more']['setup'].update(ti=[{'key': 'geoip', 'title': 'MaxMind GeoLite', 'health': 'bad', 'text': 'the key was rejected'}, {'key': 'otx', 'title': 'OTX', 'health': 'ok', 'text': ''}])
        self.only(f, 'ti:geoip', 'warning', ['MaxMind GeoLite rejects its key'], 'ti', 'unpark')

    def test_disk_and_memory(self):
        self.only(lambda x, h: x['more'].update(disk={'free_gb': 0.6, 'total_gb': 400}), 'docker:disk', 'critical', ['0.6 GB'], 'docker')
        self.only(lambda x, h: x['docker']['containers']['soar-n8n-worker-1'].update(mem_pct=97.0), 'docker:mem:soar-n8n-worker-1', 'warning', ['97%'], 'docker', 'page')

    def test_files_that_others_can_read(self):
        self.only(lambda x, h: x['more'].update(open_files=['.env', '.n8n-api-key']), 'files', 'warning', ['.env', '.n8n-api-key', 'account', 'Only for me'], 'docker', 'close_files')
        for fine in ([], {'error': 'icacls is missing'}):
            self.assertEqual(problems(lambda x, h: x['more'].update(open_files=fine))[0], {})

    def test_failed_block(self):
        self.only(lambda x, h: h.update(blocks_failed=1), 'blocks', 'critical', ['Block the address by hand'], 'wazuh', 'check')

    def test_report_has_no_secrets(self):
        KNOWN, JWT = 'q1w2e3r4t5y6u7i8', 'ey' + 'JhbGciOiJIUzI1NiJ9.ey' + 'JzdWIiOiIxIn0.c2lnbmF0dXJl'          # made up, and in pieces: GitHub refuses a push with what looks like a token

        class Be:
            env = type('E', (), {'get': staticmethod(lambda k, d='': {'N8N_IMAGE': 'n8n:x'}.get(k, d))})()
            known_secrets = staticmethod(lambda: [KNOWN, ''])
        x = look()
        parts, probs = H.judge(x)
        d = H.Doctor.__new__(H.Doctor)
        d.be = Be()
        line = lambda text: {'count': 2, 'last': NOW, 'source': 'Log of soar-n8n', 'text': text, 'why': {'title': 'Something'}}
        said = ['connection to redis://default:' + KNOWN + '@redis:6379 refused', 'Authorization: Bearer ' + JWT, 'GET https://api.example/x?apikey=ab12cd34ef56&ip=203.0.113.9 timed out', 'invalid token xox' + 'b-1234567890-abcdefABCDEF1234', 'postgres://n8n:h4nter-two@postgres:5432/n8n',
                '{"password": "correct-horse-9"}', 'X-N8N-API-KEY ' + JWT, 'ATA' + 'TT3xFfGF0abc_def-123=ABCD']
        t = H.Doctor.report(d, x, parts, probs, [line(s) for s in said])
        self.assertIn('PARTS', t)
        self.assertIn('soar-n8n-worker-2', t)
        for s in (KNOWN, JWT, 'ab12cd34ef56', 'xoxb-1', 'h4nter', 'correct-horse', 'ATATT3'):
            self.assertNotIn(s, t)
        for s in ('redis:6379 refused', 'ip=203.0.113.9 timed out', 'postgres:5432/n8n', 'invalid token'):                  # what helps stays
            self.assertIn(s, t)
        for s in ('The token has expired (401)', 'password authentication failed for user "n8n"', 'the secret: not accepted', 'token: expired', 'INC-12 KAN-5 203.0.113.9 rule 5710'):
            self.assertEqual(S.hide(s, ['']), s)


class Explain(unittest.TestCase):
    CASES = [
        ('jira', 'Jira create INC-12: Authorization failed - please check your credentials', 'jira.auth'),
        ('jira', 'Jira create INC-12: Bad request - please check your parameters', 'jira.refused'),
        ('jira', 'Jira close KAN-3: Bad request - please check your parameters', 'jira.close_form'),
        ('jira', 'Jira comment KAN-3: The resource you are requesting could not be found', 'jira.ticket_gone'),
        ('jira', 'Jira create INC-1: The resource you are requesting could not be found', 'jira.wrong_site'),
        ('jira', 'Jira close KAN-3: no transition into a "done" status on KAN-3 (available: Start)', 'jira.no_done'),
        ('jira', "Transition id '99' is not valid for this issue.", 'jira.transition'),
        ('jira', 'Jira priority KAN-3: Bad request - please check your parameters', 'jira.priority'),
        ('jira', 'Jira create INC-1: The service is receiving too many requests from you', 'net.rate'),
        ('jira', 'Jira create INC-1: getaddrinfo ENOTFOUND x.atlassian.net', 'net.dns'),
        ('jira', 'Jira create INC-1: The connection was aborted, perhaps the server is offline', 'net.down'),
        ('jira', 'Jira create INC-1: Bad gateway - the service failed to handle your request', 'net.5xx'),
        ('jira', 'You must define a Parent Issue Key when Issue type is sub-task', 'jira.subtask'),
        ('slack', 'Slack post: "invalid_auth"', 'slack.auth'),
        ('slack', 'Slack post: Slack error response: "not_in_channel"', 'slack.member'),
        ('slack', 'Slack reply: {"error":"channel_not_found"}', 'slack.channel'),
        ('slack', 'Slack post: "missing_scope"', 'slack.scope'),
        ('slack', 'Slack update: "message_not_found"', 'slack.thread'),
        ('slack', 'Slack post: "is_archived"', 'slack.archived'),
        ('ti', "key rejected (HTTP 401): set this provider's credential in n8n", 'ti.key'),
        ('ti', 'HTTP 400', 'ti.geo400'),
        ('ti', 'getaddrinfo ENOTFOUND www.cisa.gov', 'net.dns'),
        ('ai', 'background AI triage dropped: older than ai_background_max_age_min (AI backlog)', 'ai.backlog'),
        ('ai', 'timeout of 240000ms exceeded', 'ai.slow'),
        ('ai', 'connect ECONNREFUSED 192.168.65.254:11434', 'ai.down'),
        ('ai', "model 'qwen3:8b' not found, try pulling it first", 'ai.model'),
        ('ai', 'model requires more system memory (9.1 GiB) than is available (4.2 GiB)', 'ai.memory'),
        ('pipeline', 'lease expired (worker crashed or timed out)', 'n8n.lease'),
        ('wazuh', 'lease expired (worker crashed or timed out)', 'n8n.lease'),
        ('ai', 'lease expired (worker crashed or timed out)', 'n8n.lease'),
        ('n8n', 'the run crashed', 'n8n.crashed'),
        ('n8n', 'FATAL ERROR: Reached heap limit Allocation failed - JavaScript heap out of memory', 'n8n.memory'),
        ('n8n', 'Task request timed out after 60 seconds', 'n8n.runner'),
        ('db', 'ERROR:  function soar2.check_save(jsonb) does not exist', 'db.old'),
        ('db', 'FATAL:  sorry, too many clients already', 'db.connections'),
        ('db', 'could not extend file "base/16384/2619": No space left on device', 'db.full'),
        ('db', 'FATAL:  password authentication failed for user "soar"', 'db.password'),
        ('wazuh', 'Unauthorized: Invalid credentials', 'wazuh.auth'),
        ('wazuh', 'connect ETIMEDOUT 192.168.56.10:55000', 'wazuh.down'),
        ('intake', '403', 'intake.secret'),
        ('any', 'Jira said: Client must be authenticated to access this resource.', 'jira.auth'),
        ('any', 'slack: channel_not_found', 'slack.channel'),
        ('any', 'OOM command not allowed when used memory > maxmemory', 'redis.full'),
    ]

    def test_known_errors(self):
        for area, text, want in self.CASES:
            with self.subTest(text=text):
                r = H.explain(area, text)
                self.assertEqual(r['id'], want)
                self.assertTrue(r['title'] and r['cause'] and r['steps'])

    def test_unknown(self):
        r = H.explain('jira', 'the flux capacitor is empty')
        self.assertFalse(r['known'])
        self.assertTrue(r['steps'])

    def test_every_cause_is_complete(self):
        pages = {'Health', 'Troubleshoot', 'Overview', 'Wazuh', 'Slack', 'Jira', 'Threat intel', 'Networks', 'AI', 'Pipeline', 'All settings', 'Capacity', 'Docker', 'Deploy', None}
        self.assertEqual(len({c.id for c in H.KB}), len(H.KB), 'ids are unique')
        for c in H.KB:
            with self.subTest(id=c.id):
                self.assertTrue(c.steps and c.cause and c.page in pages and c.severity in H.RANK)
                for label, action, arg in c.fixes:
                    self.assertIn(action, {'url', 'check', 'ollama', 'deploy', 'db_update', 'compose_up', 'page', 'restart', 'requeue', 'logs'})
        for svc, m in H.CHECK_CAUSE.items():
            for code, id in m.items():
                self.assertIn(id, H.BY_ID, (svc, code))


class Alerts(unittest.TestCase):
    P = lambda self, **kw: dict({'id': 'jira', 'title': 'Jira fails', 'severity': 'critical', 'cause': 'x', 'confirm': 1}, **kw)

    def test_new_once_fixed_once(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / 'alerts.json'
            b = H.AlertBook(f)
            new, fixed = b.update([self.P()], NOW)
            self.assertEqual((len(new), len(fixed)), (1, 0))
            self.assertEqual(b.update([self.P(title='Jira fails (2)')], NOW + 30), ([], []), 'raised once')
            again = H.AlertBook(f)                                             # the panel was closed and opened again
            self.assertEqual(again.update([self.P()], NOW + 60), ([], []), 'not raised again after a restart of the app')
            self.assertEqual(again.update([], NOW + 90), ([], []), 'gone once can be a hiccup')
            new, fixed = again.update([], NOW + 120)
            self.assertEqual((len(new), [x['id'] for x in fixed]), (0, ['jira']))
            self.assertAlmostEqual(again.log[-1]['fixed'] - again.log[-1]['since'], 120, delta=1)
            self.assertEqual(len(again.update([self.P()], NOW + 150)[0]), 1, 'a new failure later is a new alert')

    def test_confirm_and_info(self):
        b = H.AlertBook(None)
        self.assertEqual(b.update([self.P(confirm=2)], NOW)[0], [])
        self.assertEqual(b.update([], NOW + 30)[0], [])
        self.assertEqual(b.update([self.P(confirm=2)], NOW + 60)[0], [], 'it has to be seen twice in a row')
        self.assertEqual(len(b.update([self.P(confirm=2)], NOW + 90)[0]), 1)
        self.assertEqual(b.update([self.P(id='tip', severity='info')], NOW)[0], [], 'advice is no alert')


class Story(unittest.TestCase):
    def row(self, events=(), jobs=(), actions=(), **inc):
        i = dict({'ref': 7, 'incident_id': 'x', 'alert_count': 4, 'dup_count': 0, 'category': 'authentication', 'severity': 'medium', 'status': 'OPEN', 'band': 'REVIEW', 'risk_final': 60, 'risk_det': 60, 'flags': {},
                  'entities': {'agents': ['web-01'], 'ips': ['203.0.113.9']}, 'first_seen': iso(500), 'jira_key': None, 'slack_ts': None, 'ti_verdict': 'clean'}, **inc)
        ev = [{'type': 'scored', 'actor': 'enrich', 'at': iso(400), 'notify': 'none', 'data': {}}, {'type': 'decided', 'actor': 'decide', 'at': iso(300), 'notify': 'none', 'data': {'band': i['band']}}, *events]
        return {'inc': i, 'jobs': list(jobs), 'events': ev, 'actions': list(actions)}

    def tell(self, row, jira_ready=True, cfg=None):
        h = {'checks': {'jira': {'state': 'ok' if jira_ready else 'off', 'set_up': jira_ready}}}
        return {s['title']: s for s in H.story(row, cfg or {'ticket_info_band': 'false', 'v2_ai_mode': 'shadow'}, h, 'https://x.atlassian.net')['steps']}

    def test_all_fine(self):
        s = self.tell(self.row(jira_key='KAN-4', slack_ts='1.2'))
        self.assertEqual((s['Jira ticket']['state'], s['Jira ticket']['text']), ('ok', 'KAN-4'))
        self.assertEqual(s['Jira ticket']['fixes'][0][2], 'https://x.atlassian.net/browse/KAN-4')
        self.assertEqual(s['Slack message']['state'], 'ok')

    def test_no_ticket_because_jira_was_not_set_up(self):
        ev = [{'type': 'case_dry_run', 'actor': 'case', 'at': iso(200), 'notify': 'none', 'data': {'why': 'Jira is not set up yet'}}]
        s = self.tell(self.row(ev), jira_ready=True)['Jira ticket']
        self.assertIn('Jira is not set up yet', s['text'])
        self.assertEqual(s['fixes'][0][1], 'ticket_now')
        self.assertEqual(self.tell(self.row(ev), jira_ready=False)['Jira ticket']['fixes'][0][1:], ('page', 'Jira'))

    def test_low_risk_on_purpose(self):
        s = self.tell(self.row(band='INFO', risk_final=20))
        self.assertIn('on purpose', s['Jira ticket']['text'])
        self.assertIn('on purpose', s['Slack message']['text'])

    def test_failing_ticket_is_explained(self):
        j = {'stage': 'case', 'status': 'queued', 'attempts': 3, 'max': 5, 'error': 'Jira create INC-7: Authorization failed - please check your credentials', 'run_after': iso(-300), 'updated': iso(60)}
        s = self.tell(self.row(jobs=[j]))['Jira ticket']
        self.assertEqual(s['state'], 'bad')
        self.assertIn('does not accept the saved account', s['text'])
        self.assertIn('tried 3 of 5 times', s['text'])
        self.assertEqual(s['fixes'][0][1], 'requeue')

    def test_verdict_of_a_person(self):
        ev = [{'type': 'feedback', 'actor': 'analyst', 'at': iso(50), 'notify': 'thread', 'data': {'verdict': 'false_positive', 'analyst': 'Ana', 'notes': 'our own scanner'}}]
        s = self.tell(self.row(ev))['Verdict']
        self.assertEqual((s['state'], s['text']), ('ok', 'false positive, by Ana: our own scanner'))
        ev[0]['data'] = {'verdict': 'reopen'}
        self.assertEqual(self.tell(self.row(ev))['Verdict']['text'], 'reopen')

    def test_storm_and_budget(self):
        r = self.row()
        r['events'][1]['data']['suppressed'] = 'storm mode'
        self.assertIn('alert storm', self.tell(r)['Slack message']['text'])
        self.assertIn('tickets per hour', self.tell(self.row(flags={'ticket_deferred': True}))['Jira ticket']['text'])


class Secrets(unittest.TestCase):
    """the files with passwords and keys are for their owner only"""

    def setUp(self):
        self.v2 = Path(tempfile.mkdtemp(prefix='soar secrets '))
        self.addCleanup(shutil.rmtree, self.v2, True)
        self.stack = self.v2 / 'stack'
        self.stack.mkdir()
        if S.IS_WIN:                                                       # like a folder outside your own: every account of the computer has rights to new files
            subprocess.run(['icacls', str(self.stack), '/grant', '*S-1-5-11:(OI)(CI)M'], stdout=subprocess.DEVNULL, check=True)
        self.env, self.key = self.stack / '.env', self.stack / '.n8n-api-key'
        for f, t in ((self.env, 'N8N_PORT=5678\nREDIS_PASSWORD=q1w2e3r4t5y6\n'), (self.key, 'old-api-key\n')):
            f.write_text(t, encoding='utf-8')
            if not S.IS_WIN:
                os.chmod(f, 0o666)
        self.be = S.Backend(self.v2)

    def test_found_and_closed(self):
        self.assertEqual(self.be.open_files(), ['.env', '.n8n-api-key'])
        self.assertIn('Only you', self.be.close_files())
        self.assertEqual(self.be.open_files(), [])
        self.assertEqual((self.env.read_text(encoding='utf-8'), self.be.api_key()), ('N8N_PORT=5678\nREDIS_PASSWORD=q1w2e3r4t5y6\n', 'old-api-key'))
        self.key.unlink()
        self.assertEqual(self.be.open_files(), [], 'a file that is not there yet is no problem')

    def test_docker_down_is_no_new_computer(self):
        """n8n is not asked then; the key in this folder still says that the SOAR was installed here"""
        with mock.patch.object(S, 'run', lambda *a, **k: (1, '', 'Cannot connect to the Docker daemon')):
            for key in (True, False):
                if not key:
                    self.key.unlink()
                d = H.Doctor(self.be).look()
                self.assertEqual(d['n8n']['key'], key)
                self.assertEqual([p['id'] for p in H.judge(d)[1]], ['docker' if key else 'deploy'])

    def test_a_disk_that_knows_no_rights(self):
        """FAT, exFAT, some network drives: the rights do not stick, and the user hears why. (On Linux a new file is the owner's from the start: only what the disk says counts)"""
        with mock.patch.object(S, 'own_only', lambda f: False), mock.patch.object(S, 'others_of', lambda f: ['others']), self.assertRaises(S.UserError) as e:
            self.be.close_files()
        self.assertIn('disk', str(e.exception))

    def test_closed_when_they_are_written(self):
        self.be.env.set('N8N_PORT', '5679')
        self.be.env.save()
        self.assertEqual((S.others_of(self.env), self.env.read_text(encoding='utf-8')), ([], 'N8N_PORT=5679\nREDIS_PASSWORD=q1w2e3r4t5y6\n'))
        with mock.patch.object(S.N8n, 'call', lambda *a, **k: (200, {})):
            self.be.save_api_key(' new ')
        self.assertEqual((S.others_of(self.key), self.be.api_key()), ([], 'new'))
        self.assertEqual(sorted(f.name for f in self.stack.iterdir()), ['.env', '.n8n-api-key'], 'nothing else stays behind')

    def test_the_rights_come_first_then_the_secrets(self):
        seen = []
        with mock.patch.object(S, 'own_only', lambda f: seen.append((Path(f).name != '.env', Path(f).read_text(encoding='utf-8'))) or True):
            S.write_private(self.env, 'SECRET=1\n')
        self.assertEqual((seen, self.env.read_text(encoding='utf-8')), ([(True, '')], 'SECRET=1\n'))

    def test_another_program_has_it_open(self):
        with open(self.env, encoding='utf-8'):
            self.be.env.set('N8N_PORT', '5680')
            self.be.env.save()
        self.assertEqual((S.others_of(self.env), S.EnvFile(self.env).get('N8N_PORT')), ([], '5680'))
        self.assertEqual(sorted(f.name for f in self.stack.iterdir()), ['.env', '.n8n-api-key'])

    def test_names_of_temporary_files_are_kept_out_of_git(self):
        home = Path(__file__).resolve().parents[1]
        text = '\n'.join((d / '.gitignore').read_text(encoding='utf-8') for d in (home, home.parent) if (d / '.gitignore').exists())
        for line in ('.env.*', '.n8n-api-key*'):
            self.assertIn('\n' + line + '\n', text)

    def test_other_machines_reach_n8n_only_after_the_account_exists(self):
        ups = []
        with mock.patch.object(S.Backend, 'compose_up', lambda *a, **k: ups.append(1) or (True, 'started')):
            with mock.patch.object(S.N8n, 'call', lambda *a, **k: (401, {})), self.assertRaises(S.UserError) as e:
                self.be.open_to_network()
            self.assertIn('account', str(e.exception))
            self.assertEqual((ups, S.EnvFile(self.env).get('N8N_BIND')), ([], ''))
            with mock.patch.object(S.N8n, 'call', lambda *a, **k: (200, {})):
                ok, text = self.be.open_to_network()
        self.assertEqual((ok, ups, S.EnvFile(self.env).get('N8N_BIND')), (True, [1], '0.0.0.0'))

    def test_who_looks_for_missing_alerts_hears_that_n8n_answers_only_this_computer(self):
        on, ago = [{'id': 'buf', 'active': True}, {'id': 'core', 'active': True}], {'s': 60}
        with mock.patch.multiple(S.Backend, webhook_url=lambda *a: 'http://x/webhook/y', side_id=lambda *a: 'buf', workflow_ids=lambda *a: ('core', 'ai'), buffer_state=lambda *a: buffer(last=iso(ago['s'])),
                                 health=lambda *a: {'alerts': {'last': None, 'last_day': 5}}, n8n=mock.Mock(workflows=lambda: on)), mock.patch.object(S, 'http', lambda *a, **k: (200, {})):
            for bind, sec, want in (('0.0.0.0', 99999, None), ('127.0.0.1', 99999, 'warn'), ('127.0.0.1', 60, 'ok')):
                self.env.write_text(f'N8N_BIND={bind}\nWAZUH_WEBHOOK_SECRET=s3cret\n', encoding='utf-8')
                ago['s'] = sec
                steps = {x['title']: x for x in H.Doctor(self.be).test_intake()[2]}
                self.assertEqual(steps.get('Other machines', {}).get('state'), want, (bind, sec))
                self.assertEqual('let it in' in self.be.check_webhook()[1], bind == '127.0.0.1')
                if want == 'warn':
                    self.assertIn('Let other machines reach n8n', steps['Other machines']['fix'])
                    self.assertEqual(steps['Other machines']['fixes'][0][1:], ('page', 'Wazuh'))

    def test_the_secrets_the_report_hides(self):
        self.assertEqual(sorted(self.be.known_secrets()), ['old-api-key', 'q1w2e3r4t5y6'])

    def test_every_setting_of_env_explains_itself(self):
        d = S.EnvDocs(Path(S.__file__).resolve().parents[1] / 'stack' / '.env.example')
        for k in ('N8N_BIND', 'PG_BIND', 'N8N_PORT'):
            self.assertRegex(d.doc[k], r'^[A-Z]', k)
        self.assertIn('0.0.0.0', d.doc['N8N_BIND'])


class Typed(unittest.TestCase):
    def test_name_of_a_word_file(self):
        fine = 'SOC-report_2026-12-01-0800_to_2026-12-02-0800.docx'
        for name, want in ((fine, fine), ('..\\..\\Startup\\x.bat', 'x.bat.docx'), ('/etc/cron.d/x', 'x.docx'), ('C:evil.lnk', 'evil.lnk.docx'), ('a.docx:hidden', 'hidden.docx'), ('..', 'SOC-report.docx'), ('', 'SOC-report.docx'), (None, 'SOC-report.docx'),
                           ('Übersicht <1>.DOCX', 'Übersicht-1.docx'), ('x' * 300, 'x' * 100 + '.docx')):
            self.assertEqual(S.doc_name(name), want, name)

    def test_space_key(self):
        for t in ('KAN', 'kan', 'KAN-12', 'ai-project (KAN)', 'https://x.atlassian.net/jira/software/projects/KAN/boards/1', 'https://x.atlassian.net/browse/KAN-7'):
            self.assertEqual(S.jira_key_of(t), 'KAN', t)
        for t in ('', 'my project', '12', 'a b-1'):
            with self.assertRaises(S.UserError, msg=t):
                S.jira_key_of(t)

    def test_site(self):
        for t in ('my-team', 'my-team.atlassian.net', 'http://my-team.atlassian.net/', 'https://my-team.atlassian.net/jira/software/projects/KAN/boards/1?x=1'):
            self.assertEqual(S.jira_site(t), 'https://my-team.atlassian.net', t)
        self.assertEqual(S.jira_site('https://jira.corp.example/jira'), 'https://jira.corp.example/jira')
        for t in ('', 'me@example.com'):
            with self.assertRaises(S.UserError, msg=t):
                S.jira_site(t)


if __name__ == '__main__':
    unittest.main(verbosity=1)
