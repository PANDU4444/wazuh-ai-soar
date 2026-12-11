#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Tests of the Control Panel's window: the real pages and buttons, with a made-up installation behind them. Needs no Docker, n8n, Jira
or Slack, shows no window and changes nothing.
    python v2/tests/panel-test.py
    python v2/tests/panel-test.py --pictures      draws the pictures of the README again, with made-up data
"""
import ast
import copy
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path
from unittest import mock

HERE = Path(__file__).resolve().parent
PANEL = HERE.parent / 'control-panel'
sys.path.insert(0, str(PANEL))
os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

try:
    from PySide6.QtCore import QDate, QDateTime, QEvent, QEventLoop, QObject, QPoint, Qt, QTime
except ImportError:                                                        # the environment the app made for itself on its first start
    import soar_control_panel as C
    env = C.Prepared()
    if not env.ready():
        sys.exit('This test needs the window toolkit. Start the Control Panel once (it gets it by itself), or: pip install PySide6-Essentials')
    sys.exit(subprocess.call([str(env.exe()), __file__, *sys.argv[1:]]))

STATE = tempfile.mkdtemp(prefix='soar-panel-test-')                         # only now: above, the test starts itself again
os.environ['SOAR_STATE_DIR'] = STATE
import soar_core as S  # noqa: E402
import soar_health as H  # noqa: E402
import soar_paths as P  # noqa: E402
import soar_setup as U  # noqa: E402
from PySide6 import QtGui  # noqa: E402
from PySide6.QtTest import QTest  # noqa: E402
from window import frame, kit, monitor, reports as R, setup  # noqa: E402
from window.app import _app, pages  # noqa: E402

spec = importlib.util.spec_from_file_location('health_test', HERE / 'health-test.py')
pictures = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pictures)                                          # its simulated installations
iso = pictures.iso
spec = importlib.util.spec_from_file_location('made_up', HERE / 'setup-test.py')
M = importlib.util.module_from_spec(spec)
sys.modules['made_up'] = M
spec.loader.exec_module(M)                                                 # its made-up computer: before anything here takes the place of soar_core.Backend
app = _app()


# ── a made-up installation ───────────────────────────────────────────────────
def ticket(ref, state, **kw):
    return dict({'incident_id': f'id-{ref}', 'ref': ref, 'status': 'OPEN', 'band': 'REVIEW', 'severity': 'medium', 'category': 'authentication', 'risk_final': 55, 'alert_count': 3, 'last_seen': iso(600), 'closed_at': None, 'jira_key': None, 'host': f'host-{ref}',
                 'src_ip': '203.0.113.9', 'jira_status': None, 'left_open': False, 'error': None, 'error_at': None, 'attempts': None, 'max_attempts': None, 'next_try': None, 'ticket': state}, **kw)


ROWS = [ticket(1, 'failed', error='Jira create INC-1: Customer impact is required.', attempts=5, max_attempts=5, error_at=iso(300)), ticket(2, 'retrying', error='Service unavailable', attempts=2, max_attempts=5, next_try=iso(-300)),
        ticket(3, 'missing', band='BLOCK'), ticket(4, 'gone', jira_key='KAN-4'), ticket(5, 'ok', jira_key='KAN-5', jira_status='To Do'), ticket(6, 'ok', jira_key='KAN-6', status='CLOSED', left_open=True)]
COUNTS = {'failed': 1, 'retrying': 1, 'missing': 1, 'gone': 1, 'ok': 2, 'left_open': 1, 'missing_24h': 1, 'gone_open': 1}
JIRA = {'ready': True, 'site': 'https://x.atlassian.net', 'project': 'ai-project (KAN)', 'issue_type': 'Incident', 'state': 'ok', 'why': ''}
CMP = {'at': iso(5), 'error': '', 'in_jira': 3, 'found_again': 0, 'gone': 1, 'left_open': 1, 'duplicates': [], 'without_incident': 0}
CFG = {'notify_budget_per_hour': '150', 'ticket_budget_per_hour': '150', 'ticket_info_band': 'false', 'jira_done_transition_name': '', 'wazuh_ar_command': '!firewall-drop', 'containment_approval_wait_min': '60', 'learn_agent_ips': 'true',
       'lab_testnets_public': 'false', 'internal_domains': 'local, lan', 'v2_ai_mode': 'shadow', 'ai_triage_scope': 'all', 'v2_ai_max_wait_sec': '300', 'ai_background_max_age_min': '120', 'health_notify': 'true', 'storm_per_min': '8', 'storm_end_at': '4', 'flood_category_at': '25',
       'flood_spike_at': '100', 'correlation_mode': 'attacker', 'correlation_window_min': '120', 'dedup_ttl_min': '60', 'v2_reopen_window_hours': '24', 'closure_max_per_run': '25', 'retention_alert_days': '90', 'retention_closed_days': '180',
       'abuse_daily_cap': '950', 'otx_daily_cap': '2000', 'geoip_daily_cap': '900', 'abusech_daily_cap': '3000'}
SET = {'state': 'set', 'text': 'saved in n8n'}
KAN = {'id': '10001', 'key': 'KAN', 'name': 'ai-project', 'types': [{'id': '1', 'name': 'Task'}, {'id': '2', 'name': 'Incident'}], 'may_create': True}
OPS = {'id': '10002', 'key': 'OPS', 'name': 'operations', 'types': [{'id': '7', 'name': 'Bug'}, {'id': '8', 'name': 'Task'}], 'may_create': True}


def activity(span='24h'):
    n = {'24h': 24, '7d': 28, '30d': 30}[span]
    return {'span': span, 'step': 'hour', 'bars': [{'at': int(time.time()) - (n - i) * 3600, 'block': i % 3, 'review': i % 5, 'info': i % 2, 'open': 0} for i in range(n)], 'incidents': [1] * n, 'alerts': 99, 'alerts_before': 50, 'incidents_new': 24,
            'open_now': {'open': 6, 'block': 1, 'review': 5, 'info': 0}, 'decide': {'median': 2.7, 'p90': 60, 'n': 24}, 'ai': {'median': 50, 'n': 5}, 'tickets': COUNTS}


def tickets(p=None):
    f = (p or {}).get('filter', 'all')
    keep = {'all': ROWS, 'failed': ROWS[:2], 'missing': ROWS[2:3], 'gone': ROWS[3:4], 'ok': ROWS[4:]}[f]
    q = (p or {}).get('q', '').lower()
    rows = [r for r in keep if not q or q in f"inc-{r['ref']} {r['jira_key']}".lower()]
    return {'counts': COUNTS, 'total': len(rows), 'compared': CMP, 'rows': rows, 'jira': JIRA}


PLAN = {'mode': 'workers', 'workers': 5, 'parallel': 65, 'alertsPerMin': 813, 'total': 13000, 'budget': 14500, 'spare': 1500, 'invariantOk': True, 'warnings': [], 'v': {'N8N_WORKERS': '5', 'PG_CPUS': '11'}, 'stages': {'case': {'max_inflight': 4, 'batch_size': 10}},
        'containers': [{'name': 'n8n main', 'count': 1, 'mem': 1700, 'node': 768, 'runner': 384, 'heapPct': 67, 'conc': None, 'cpus': 6}, {'name': 'database', 'count': 1, 'mem': 2800, 'cpus': 11}]}


REAL = S.Backend


def report_row(i, status='ok', **kw):
    return dict({'id': i, 'type': 'on_demand', 'status': status, 'from': time.time() - 90000, 'to': time.time() - 3600, 'hours': 24, 'by': 'Ana', 'source': 'panel', 'created': time.time() - 900, 'started': time.time() - 890, 'finished': time.time() - 600, 'progress': {'step': 'done'},
                 'model': 'small:4b', 'error': None, 'delivery': {'state': 'sent', 'channel': 'C1'}, 'headline': 'Somebody guessed a password on web-01.', 'rating': {'level': 'high', 'word': 'Serious'}, 'alerts': 412, 'has_file': True, 'job': {'status': 'done'}}, **kw)


REPORT = {'kind': 'SOC report', 'by': 'Ana', 'period': {'label': 'Tue 1 Dec, 08:00 to Wed 2 Dec 2026, 08:00', 'hours_text': '24 hours'}, 'rating': {'level': 'high', 'word': 'Serious', 'why': '2 incidents rated BLOCK are still open'},
          'verdict': {'state': 'suspected', 'text': 'Signs that an attack may have worked', 'why': '1 incident to check: INC-7 (login after failed attempts).'}, 'headline': 'Somebody guessed the password of deploy on web-01 and logged in.',
          'summary': 'Password guessing against SSH dominated the night. One login worked after 37 failed attempts. The vulnerability alerts are a known backlog and no emergency.',
          'figures': [['Alerts', '412', '+12 % against the period before (368)'], ['Incidents', '31', '2 BLOCK, 9 REVIEW, 20 INFO'], ['Still open', '4', '2 BLOCK, 2 REVIEW'], ['Hosts with alerts', '14', 'from 22 addresses'], ['Tickets created', '11', ''], ['Addresses blocked', '1', '']],
          'findings': [{'id': 'F-01', 'severity': 'critical', 'title': 'SSH password guessing, then a login that worked', 'meaning': 'An address from outside tried 37 passwords and then got in as deploy on web-01. Treat this account as taken over until somebody has checked it.',
                        'proof': '38 alerts on 1 host (web-01) from 1 address (203.0.113.9); rules 5710, 5715; 1 incident: 1 BLOCK (INC-7); Wed 2 Dec, 02:11 to 02:19.', 'action': 'End the sessions of deploy on web-01, change the password and check what was done after 02:19.'},
                       {'id': 'F-02', 'severity': 'high', 'title': 'Web scanner looked for secrets on the customer portal', 'meaning': 'Two addresses asked for files such as /.env and /secrets/aws.json. All requests were refused.',
                        'proof': '133 alerts on 2 hosts (portal-01, portal-02) from 2 addresses (198.51.100.7, 198.51.100.8); rule 31151; 2 incidents: 2 REVIEW.', 'action': 'Check that no such file is reachable on portal-01 and portal-02, and block both addresses.'},
                       {'id': 'F-03', 'severity': 'medium', 'title': 'Known vulnerabilities in openssl on five hosts', 'meaning': 'The scan after the last update still finds an old version. None of them is known to be exploited.', 'proof': '96 alerts on 5 hosts (db-01, db-02 and 3 more); 24 CVEs; rule 23505.', 'action': 'Update openssl on db-01 and db-02 in the next maintenance window.'}],
          'steps': [{'when': 'Now', 'step': 'End the sessions of deploy on web-01 and change the password.', 'ref': 'F-01'}, {'when': 'Today', 'step': 'Block 198.51.100.7 and 198.51.100.8.', 'ref': 'F-02'}], 'watch': ['More logins from 203.0.113.9.'],
          'limits': ['The report is based on alerts, not on raw logs or network traffic.'], 'tune': [], 'written': 'The AI (small:4b) read all 412 alerts in 2 parts and wrote the text. All figures are counted by the pipeline.'}
RSET = {'ready': True, 'id': 'rep', 'active': True, 'daily': {'on': True, 'times': ['07:00']}, 'shift': {'on': False, 'times': ['07:00', '19:00']}, 'channel': '', 'form': 'http://localhost:5678/form/x', 'api': 'http://localhost:5678/webhook/y', 'indexer': '', 'indexer_cred': {'state': 'placeholder', 'text': 'not set yet'}}
RUN = []                                                                   # reports that are being made
BUF = {}                                                                   # what is different in the alert buffer
ODD = [{'id': 7, 'at': '2026-12-02 11:04:10', 'error': 'this is not a Wazuh alert: it has no rule', 'text': '{"hello": "world"}'}, {'id': 5, 'at': '2026-12-02 10:58:41', 'error': 'the pipeline breaks on it: the pipeline answered with an error (500)', 'text': '{"rule": {"id": "5710"}}'}]


def reports(limit=30):
    return {'rows': RUN + [report_row(3), report_row(2, type='daily_24h', source='schedule', by='', rating={'level': 'low', 'word': 'Calm'}, headline='Nothing in this period needs action.', delivery={'state': 'failed', 'error': 'not_in_channel'}),
                           report_row(1, 'failed', headline=None, rating=None, error='the model does not answer', delivery={}, has_file=False)], 'total': 3 + len(RUN), 'enabled': True, 'dry_run': False, 'workflow_id': 'rep', 'beat': time.time(), 'asks': {},
            'slack': {'channel': '#ai-project', 'scopes': ['channels:history', 'files:write', 'chat:write'], 'state': 'ok'}, 'cfg': {'report_ask_in_slack': 'true', 'report_attach_file': 'true'}}


class Fake:
    """answers like soar_core.Backend; everything that is asked is written down"""

    def __init__(self, home):
        self.v2, self.stack = Path(home), Path(home) / 'stack'
        self.env, self.key_file, self._ids, self.calls = S.EnvFile(self.stack / '.env'), self.stack / '.n8n-api-key', ('core', 'ai'), []
        self.docker = type('D', (), {'restart': lambda _, n: self.note('restart', n) or (0, n, ''), 'logs': lambda _, n: (0, 'line one\nline two', '')})()
        self.db = type('R', (), {'rows': lambda _, sql: []})()
        self.say = {
            'api_key': 'k', 'activity': activity, 'tickets': tickets, 'ticket_compare': CMP, 'cfg': lambda names: {n: CFG[n] for n in names}, 'set_cfg': lambda v: CFG.update(v) or f'Saved {len(v)} setting.',
            'latest_incidents': lambda n=12: [{'ref': 'INC-1', 'incident_id': 'id-1', 'band': 'BLOCK', 'category': 'authentication', 'severity': 'high', 'status': 'OPEN', 'risk': 70, 'alerts': 3, 'jira_key': 'KAN-5', 'host': 'web-01', 'ip': '203.0.113.9', 'at': time.time() - 60}],
            'ticket_sync': lambda p: {'failed': 2, 'missing': 1, 'gone': 1, 'close': 1, 'refresh': 0, 'total': len(p.get('ids') or [1] * 5), 'jobs': [11, 12]}, 'ticket_progress': lambda jobs: {'total': 2, 'done': 2, 'left': 0, 'failed': [], 'keys': ['KAN-9']},
            'checklist': {'items': [{'state': 'ok', 'title': 'Docker', 'detail': 'runs', 'page': 'Docker'}, {'state': 'todo', 'title': 'Jira space', 'detail': 'the space key is not set yet', 'page': 'Jira'}], 'now': ''}, 'save_api_key': 'The API key works and is saved.',
            'wazuh_state': lambda: {'path': 'wazuh-alerts-v2', 'port': '5678', 'ips': ['192.168.56.1', '10.0.0.5'], 'hook_cred': SET, 'api_cred': {'state': 'placeholder', 'text': 'not set yet'}, 'manager': '', 'cfg': CFG, 'buffer': pictures.buffer(**BUF), 'bind': '0.0.0.0'},
            'buffer_state': lambda: pictures.buffer(**BUF), 'buffer_switch': lambda on: BUF.update(on=on) or ('Handed on again.' if on else 'Paused.'), 'buffer_batch': lambda n: BUF.update(batch_size=n) or f'Up to {n} alerts.',
            'buffer_failed': lambda limit=200: ODD[:BUF.get('failed', 0)], 'buffer_message': lambda i: next(x['text'] for x in ODD if x['id'] == i), 'buffer_retry': lambda: BUF.update(failed=0) or '2 messages tried again.', 'buffer_forget': lambda ids: BUF.update(failed=0) or '2 deleted.',
            'save_webhook_secret': (True, 'Saved in n8n and in .env.'),
            'save_wazuh': 'Manager address saved.', 'slack_state': {'cred': SET, 'channel': '#ai-project  (C1)', 'approve': '', 'cfg': CFG}, 'slack_channels': [{'id': 'C1', 'name': 'ai-project', 'member': True}, {'id': 'C2', 'name': 'soc', 'member': False}], 'save_slack': 'Channel settings saved in the workflow.',
            'jira_state': lambda: {'cred': SET, 'project_id': '10001', 'project': 'ai-project (KAN)', 'type_id': '2', 'issue_type': 'Incident', 'site': 'https://x.atlassian.net', 'check': {'state': 'ok', 'user': 'Sam', 'steps': [{'id': 'signin', 'state': 'ok', 'label': 'Sign in', 'text': 'as Sam'}]},
                                   'spaces': [KAN], 'no_ticket': {'n': 1, 'day': 1, 'last': None}, 'cfg': CFG}, 'jira_space': OPS, 'save_jira_space': (True, {'state': 'ok', 'steps': [{'id': 'x', 'state': 'ok', 'label': 'Rehearse', 'text': 'fine'}]}),
            'run_check': {'result': {'state': 'ok', 'text': 'works', 'steps': []}, 'list': None}, 'ti_status': [{'key': k, 'title': k, 'health': 'ok', 'text': 'working'} for k in ('abuseipdb', 'otx', 'geoip', 'abusech')], 'ti_save': 'Saved.',
            'verdict': 'INC-1 closed as false positive.', 'open_to_network': (True, 'Other machines reach n8n now.'), 'close_files': 'Only you, the system and the administrators can read them now.', 'networks_state': {'internal': [{'cidr': f'10.0.{i}.0/24', 'note': 'n', 'source': 'manual', 'last_seen': ''} for i in range(12)], 'allow': [{'ip': '203.0.113.10/32', 'reason': 'scanner'}], 'assets': [{'prefix': 'db', 'weight': 16, 'note': ''}], 'cfg': CFG},
            'add_network': lambda c, n: S.parse_net(c) + ' added as an internal network.', 'remove_networks': 'Removed 1.', 'ai_state': {'models': [{'role': r, 'provider': 'ollama', 'base_url': 'http://host.docker.internal:11434', 'model': 'qwen3:8b', 'enabled': True} for r in ('triage', 'deep', 'embed')],
                                                                                                               'cfg': CFG, 'triage_on': True}, 'ollama_models': ['qwen3:8b', 'small:1b'], 'save_ai': 'AI settings saved.', 'stages': [{'stage': s, 'enabled': True, 'dry_run': False, 'note': ''} for s in ('notify', 'case', 'respond')],
            'set_dry_run': 'Saved.', 'config_all': lambda: [{'name': k, 'value': v, 'note': 'what it does', 'updated': 'today'} for k, v in sorted(CFG.items())] + [{'name': 'zz_json', 'value': '{"a": 1}', 'note': '', 'updated': ''}],
            'capacity_init': {'detected': {'host': {'mem': 32000, 'cpus': 22}, 'docker': {'mem': 15600, 'cpus': 22}, 'ollama': 8600}, 'fitted': 14600, 'auto_budget': 14500, 'current': {'N8N_WORKERS': '4', 'PG_CPUS': '11', '_stages': {}}, 'inputs': {'gib': 14.2, 'cpus': 22, 'mode': 'auto', 'workers': 'auto'}, 'running': []},
            'capacity_plan': PLAN, 'capacity_apply': (True, 'done'), 'image_present': True, 'redis_image': 'redis:7', 'docker_state': {'docker': True, 'version': '29', 'containers': [{'name': 'soar-n8n', 'state': 'running', 'status': 'Up 2 hours', 'image': 'n8n'}], 'workflows': [{'id': 'core', 'name': 'Wazuh SOAR Pipeline', 'active': True}], 'has_key': True},
            'env_rows': [('Network and ports', [('N8N_PORT', '5678', 'Port of the n8n editor.', 'edit'), ('TZ', 'UTC', 'Time zone.', 'edit')]), ('Passwords and keys (locked)', [('REDIS_PASSWORD', None, 'Locked: x', 'locked')])], 'save_env': ('Saved 1 change to .env.', False, False), 'deploy': (True, 'deployed'),
            'export_settings': {'config': {}}, 'requeue': '2 jobs started again.', 'send_test_incident': (True, 'Sent 4 test alerts.'),
            'reports': reports, 'report_setup': dict(RSET), 'report_preview': {'alerts': 4154, 'incidents': 1336, 'minutes': 5}, 'report_ask': {'ok': True, 'report_id': 9, 'message': 'on its way'}, 'report_get': lambda i: dict(report_row(i), report=REPORT),
            'report_file': ('SOC-report.docx', b'PK'), 'report_cancel': 'Cancelled.', 'report_again': {'ok': True, 'report_id': 9, 'message': 'It is being made again.'}, 'save_report_setup': 'Saved in the report workflow.', 'set_reports': 'SOC reports are on.',
            'indexer_test': (True, 'Connected: it stored 12,431 alerts in the last 24 hours.'), 'save_indexer': 'Address saved. Wazuh Indexer account saved in n8n.'}

    def note(self, *a):
        self.calls.append(a)

    def health(self):
        return pictures.healthy()['db']['h']

    def __getattr__(self, name):
        if name.startswith('__') or not hasattr(REAL, name):               # what soar_core does not have cannot be asked for here either
            raise AttributeError(name)

        def f(*a, **k):
            self.note(name, *a, *([k] if k else []))
            r = self.say.get(name, 'Done.')
            r = r(*a, **k) if callable(r) else r
            if isinstance(r, Exception):
                raise r
            return copy.deepcopy(r)
        return f

    def did(self, name):
        return [c[1:] for c in self.calls if c[0] == name]


class FakeDoctor:
    def __init__(self, be):
        self.be, self.change, self.counts = be, None, COUNTS

    def look(self, deep=False):
        x = pictures.look(self.change)
        x['at'], x['db']['t'] = time.time(), self.counts
        return x

    def scan_logs(self, c):
        return []

    def errors(self, hours=24):
        return [{'area': 'jira', 'source': 'Pipeline: Jira tickets', 'text': 'Customer impact is required.', 'count': 3, 'first': time.time() - 900, 'last': time.time() - 60, 'ref': 'INC-1', 'state': 'given up', 'stage': 'case', 'dead': 1, 'why': H.explain('jira', 'Customer impact is required.')}]

    def trace(self, ref):
        if 'INC-404' in ref:
            raise S.UserError(f'No incident found for "{ref}".')
        return {'ref': 'INC-1', 'id': 'id-1', 'title': 'INC-1: authentication on web-01', 'status': 'OPEN', 'steps': [{'state': 'bad', 'title': 'Jira ticket', 'text': 'it failed', 'at': time.time(), 'fixes': [('Try again now', 'requeue', 'case')]}]}

    def test(self, what):
        return 'ok', f'{what} works.', [{'state': 'ok', 'title': 'Sign in', 'text': 'yes'}]

    def report(self, *a):
        return 'SOAR pipeline: diagnostic report\nline two'


class FakeSetup(U.Setup):
    """the page Deploy with the made-up installation: everything is there"""

    def look(self):
        return {'steps': [{'id': i, 'title': t, 'about': a, 'text': 'there', 'state': 'ok'} for i, t, a, _ in U.STEPS], 'done': True, 'update': False, 'new': not self.be.api_key(), 'before': False, 'stop': None, 'noted': self.noted()}

    def seed(self):
        return {'triage': 'qwen3:8b', 'fast': 'qwen3.5:4b', 'deep': 'qwen3.5:4b'}

    def next_steps(self):
        return [{'page': 'Slack', 'title': 'Connect Slack', 'text': 'Until then, messages are only written down, not sent.', 'done': False}]


def broken_jira(x, h):
    h['checks']['jira'] = {'state': 'bad', 'code': 'auth', 'text': 'Jira does not accept the account', 'fix': 'Make a new API token.', 'said': 'Unauthorized', 'user': '', 'site': 'https://x.atlassian.net', 'steps': [], 'set_up': True, 'at': iso(10), 'since': iso(10)}


class Strays(QObject):
    """anything that shows up as a window of its own although it belongs into the page (it would flash up on the screen)"""

    def __init__(self):
        super().__init__()
        self.seen = []
        app.installEventFilter(self)

    def eventFilter(self, o, e):
        if e.type() == QEvent.Show and o.isWidgetType() and o.isWindow() and not isinstance(o, frame.Window) and type(o).__module__.startswith('window.'):
            self.seen.append(f'{type(o).__name__} {getattr(o, "text", lambda: "")() if callable(getattr(o, "text", None)) else ""}'[:90])
        return False


# ── the tests ────────────────────────────────────────────────────────────────
def installation():
    """an empty project folder in a place with spaces in its name"""
    d = Path(tempfile.mkdtemp(prefix='soar test ')) / 'my project' / 'v2'
    for f, t in (('stack/docker-compose.yml', 'name: soar\n'), ('workflows/deploy.js', ''), ('stack/.env', 'N8N_PORT=5678\nTZ=UTC\n')):
        (d / f).parent.mkdir(parents=True, exist_ok=True)
        (d / f).write_text(t, encoding='utf-8')
    return d


class Hands:
    """what a person does in the window"""

    def window(self, home):
        w = frame.Window(home, pages(), quiet=True)
        w.resize(1300, 900)
        w.show()
        self.be = w.be
        return w

    def until(self, ok, sec=8, what=''):
        t = time.time()
        while time.time() - t < sec:
            app.processEvents(QEventLoop.AllEvents, 20)
            if ok():
                for _ in range(4):                                         # what was just made is shown a moment later
                    app.processEvents(QEventLoop.AllEvents, 10)
                return
            time.sleep(.005)
        self.fail('waited too long' + (' for ' + what if what else ''))

    def go(self, name, **kw):
        self.w.show(name, **kw)
        p = self.w.page
        self.until(lambda: not p.reading and (p.data is not None or not p.loads() or p.bare), what=name)
        return p

    def btn(self, where, text, nth=0):
        bs = [b for b in where.findChildren(kit.Btn) if b.text().startswith(text) and b.isVisibleTo(self.w)]
        self.assertGreater(len(bs), nth, f'no button "{text}" among {[b.text() for b in where.findChildren(kit.Btn) if b.isVisibleTo(self.w)]}')
        return bs[nth]

    def press(self, where, text, nth=0):
        b = self.btn(where, text, nth)
        self.assertTrue(b.isEnabled(), f'"{text}" cannot be pressed')
        QTest.mouseClick(b, Qt.LeftButton, pos=QPoint(8, 8))
        return b

    def said(self):
        return [t.t.text() + ' ' + t.m.text() for t in self.w.toasts.list]

    def texts(self, where):
        return '\n'.join([x.text() for x in where.findChildren(kit.Text) if x.isVisibleTo(self.w)] + [x.text for x in where.findChildren(kit.Elide) if x.isVisibleTo(self.w)])


class PanelTest(Hands, unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.home = installation()
        cls.was = S.Backend, H.Doctor, U.Setup
        S.Backend, H.Doctor, U.Setup = Fake, FakeDoctor, FakeSetup

    @classmethod
    def tearDownClass(cls):
        S.Backend, H.Doctor, U.Setup = cls.was
        shutil.rmtree(cls.home.parents[1], ignore_errors=True)

    def setUp(self):
        self.asked, self.answer, self.strays = [], True, Strays()
        ask = lambda w, *a: self.asked.append(a) or self.answer
        kit.confirm = frame.confirm = monitor.confirm = ask
        BUF.clear()
        self.cfg = dict(CFG)
        self.w = self.window(self.home)

    def tearDown(self):
        CFG.clear()
        CFG.update(self.cfg)
        BUF.clear()
        app.removeEventFilter(self.strays)
        self.assertEqual(self.strays.seen, [], 'these showed up as windows of their own')
        self.assertEqual(self.w.errors, [])
        self.w.close()
        self.w.deleteLater()
        app.sendPostedEvents(None, QEvent.DeferredDelete)                  # really gone: every further window would give them all its style again

    def test_every_page_is_built_and_filled(self):
        for p in frame.PAGES:
            pg = self.go(p[0])
            self.assertFalse(pg.trouble.isVisible(), p[0] + ': ' + pg.why.text())
            self.assertTrue(pg.main.isVisible(), p[0])
        for t in ('light', 'system', 'dark'):
            self.w.set_theme(t, False)
        self.w.side.set(True)
        self.w.grab()

    def test_health_shows_what_is_wrong_and_says_it_once(self):
        h = self.go('Health')
        self.w.watch()
        self.until(lambda: self.w.look, what='the first look')
        self.assertEqual(h.head.text(), 'Everything works')
        self.assertEqual(self.w.side.items['Tickets'].count, 2)                                # one failed, one is repeated
        self.go('Docker')
        self.w.doctor.change = broken_jira
        self.w.watch()
        self.until(lambda: self.w.problems and self.w.problems[0]['id'] == 'jira')
        self.assertTrue(any('Jira tickets cannot be created' in x for x in self.said()), self.said())
        self.assertEqual(self.w.side.items['Health'].count, 1)
        self.press(self.w.toasts.list[-1], 'Show me')
        self.assertEqual(self.w.page.name, 'Health')
        self.until(lambda: not h.reading)
        card = h.cards.layout().itemAt(0).widget()
        self.assertIn('Make a new API token.', self.texts(card))
        self.press(card, 'Open Jira')
        self.assertEqual(self.w.page.name, 'Jira')
        self.w.doctor.change = None
        for _ in range(2):                                                                     # gone twice in a row = fixed
            self.w.watch()
            self.until(lambda: not self.w.watching)
        self.until(lambda: any('Works again' in x for x in self.said()), what='"works again"')

    def test_tickets_list_filter_and_retry(self):
        p = self.go('Tickets')
        t = self.texts(p)
        for x in ('Customer impact is required.', 'given up after 5 tries', '2 tickets could not be created or updated', 'Tickets go to ai-project (KAN) as Incident.'):
            self.assertIn(x, t)
        self.assertEqual(len(p.table.list), 6)
        e = next(x for x in p.table.findChildren(kit.Elide) if x.text.startswith('Jira create INC-1'))
        self.assertGreaterEqual(e.height(), len(e._lines(e.width())) * e._lh(), 'the reason is cut off')
        self.press(p, 'Failed')
        self.until(lambda: len(p.table.list) == 2)
        self.press(p.table, 'Retry to create')
        self.until(lambda: any('INC-1 → KAN-9' in x for x in self.said()), what='the result of the retry')
        self.assertEqual(self.be.did('ticket_sync'), [({'failed': True, 'ids': ['id-1']},)])
        self.assertEqual(self.asked, [])                                                       # trying again needs no question
        p = self.go('Tickets', filter='gone')
        self.until(lambda: len(p.table.list) == 1)
        self.press(p.table, 'Recreate')
        self.until(lambda: len(self.be.did('ticket_sync')) == 2)
        self.assertIn('Create KAN-4 again?', self.asked[0][0])
        self.assertEqual(self.be.did('ticket_sync')[1], ({'gone': True, 'ids': ['id-4']},))
        p.q.setText('kan-6')
        p.pick('all')
        self.until(lambda: len(p.table.list) == 1 and 'Still open' in p.table.findChildren(kit.Pill)[0].t)
        self.be.say['ticket_progress'] = {'total': 1, 'done': 0, 'left': 0, 'failed': [{'ref': 'INC-6', 'error': 'no transition into a "done" status', 'again': False}], 'keys': []}
        self.press(p.table, 'Close it')
        self.until(lambda: any('INC-6: it did not work' in x and 'transition' in x for x in self.said()), what='the reason')

    def dialog(self, p):
        self.press(p, 'Re-sync tickets')
        s = [c for c in self.w.children() if isinstance(c, monitor.TicketSync) and c.isVisible()][-1]
        self.until(lambda: s.go.isVisible() or s.again.isVisible(), what='the plan')
        return s

    def test_resync_compares_first_then_does_what_is_ticked(self):
        p = self.go('Tickets')
        s = self.dialog(p)
        self.assertEqual(len(self.be.did('ticket_compare')), 1)
        self.assertEqual(self.be.did('ticket_sync'), [])                                       # nothing happens before you say so
        self.assertEqual([k for k, o in s.o.items() if o.on()], ['failed', 'missing', 'gone', 'close'])
        self.assertIn('Creates 2 real tickets in ai-project (KAN)', self.texts(s))
        QTest.mouseClick(s.o['close'], Qt.LeftButton)
        self.assertEqual(s.go.text(), 'Re-sync 4 tickets')
        seq = [{'total': 5, 'done': 1, 'left': 4, 'failed': [], 'keys': ['KAN-8']}, {'total': 5, 'done': 4, 'left': 0, 'failed': [{'ref': 'INC-1', 'error': 'Customer impact is required.', 'again': True}], 'keys': ['KAN-8', 'KAN-9']}]
        self.be.say['ticket_progress'] = lambda jobs: seq.pop(0) if len(seq) > 1 else seq[0]
        self.press(s, 'Re-sync')
        self.until(lambda: s.sub.text() == 'Finished.', 12, 'the end')
        self.assertEqual(self.be.did('ticket_sync'), [({'failed': True, 'missing': True, 'gone': True, 'close': False, 'refresh': False, 'hours': None},)])
        t = self.texts(s)
        self.assertIn('4 done, 1 did not work', t)
        self.assertIn('Customer impact is required.', t)
        self.btn(s, 'KAN-9')
        self.press(s, 'Close')
        self.assertFalse([c for c in self.w.children() if isinstance(c, monitor.TicketSync) and c.isVisible()])

    def test_resync_asks_before_many_and_survives_jira_being_away(self):
        many = dict(COUNTS, missing=150, missing_24h=40)
        self.be.say['tickets'] = lambda p=None: dict(tickets(p), counts=many)
        s = self.dialog(self.go('Tickets'))
        self.assertFalse(s.o['missing'].on())                                                  # many old ones are offered, not ticked
        QTest.mouseClick(s.o['missing'], Qt.LeftButton)
        self.assertEqual(s.new, 41)                                                            # only those of the last 24 hours, and the deleted one
        self.answer = False
        self.press(s, 'Re-sync')
        self.assertIn('Create 41 real tickets?', self.asked[0][0])
        self.assertEqual(self.be.did('ticket_sync'), [])
        self.answer = True
        self.press(s, 'Re-sync')
        self.until(lambda: self.be.did('ticket_sync'))
        self.assertEqual(self.be.did('ticket_sync')[0][0]['hours'], 24)
        s.dismiss()
        self.be.say['ticket_compare'] = S.UserError('The check did not finish: Jira is away')
        s = self.dialog(self.w.page)
        self.assertIn('Jira is away', self.texts(s))
        s.dismiss()

    def test_reports_are_ordered_followed_and_read(self):
        RUN.clear()
        p = self.go('Reports')
        self.until(lambda: '4,154 alerts in 1,336 incidents. Takes about 5 minutes. Posted in #ai-project.' in self.texts(p), what='how many alerts that is')
        t = self.texts(p)
        for x in ('asked for by Ana from this app', 'Somebody guessed a password on web-01.', 'the model does not answer', 'Anybody in #ai-project writes "report yesterday"'):
            self.assertIn(x, t)
        self.assertEqual([x.t for x in p.table.findChildren(kit.Pill)], ['Serious', 'Posted', 'Calm', 'Not posted', 'Failed'])
        self.assertEqual(len(p.table.list), 3)
        # the last 24 hours, then a period of your own
        p.who.setText('Ana')
        self.press(p, 'Create report')
        self.until(lambda: self.be.did('report_ask'), what='the order')
        self.assertEqual(self.be.did('report_ask')[0], ({'hours': 24, 'type': 'on_demand', 'by': 'Ana'},))
        p.span.set('own')
        p.pick()
        self.assertTrue(p.own.isVisible())
        p.a.setDateTime(QDateTime(QDate(2026, 12, 1), QTime(8, 0)))
        p.b.setDateTime(QDateTime(QDate(2026, 12, 1), QTime(17, 30)))
        self.until(lambda: self.be.did('report_preview')[-1] == ('2026-12-01 08:00', '2026-12-01 17:30'), what='the number of alerts in that period')
        p.kind.set('shift_handover')
        self.press(p, 'Create report')
        self.until(lambda: len(self.be.did('report_ask')) == 2)
        self.assertEqual(self.be.did('report_ask')[1], ({'from': '2026-12-01 08:00', 'to': '2026-12-01 17:30', 'type': 'shift_handover', 'by': 'Ana'},))
        # it is being made: how far it is, and the result when it is there
        RUN[:] = [report_row(9, 'running', started=time.time() - 65, finished=None, headline=None, rating=None, delivery={}, progress={'step': 'read', 'part': 2, 'of': 4, 'model': 'small:4b'}, job={'status': 'running'})]
        p.reload()
        self.until(lambda: 'The AI reads part 2 of 4' in self.texts(p.run), what='the progress')
        self.assertIn('small:4b', self.texts(p.run))
        self.press(p.run, 'Cancel')
        self.until(lambda: self.be.did('report_cancel') == [(9,)], what='cancelling')
        p.seen.add(9)
        RUN[:] = [report_row(9)]
        p.reload()
        self.until(lambda: any('The report is ready and posted in Slack' in x for x in self.said()), what='the message that it is ready')
        self.until(lambda: not p.run.isVisible())
        # read it
        self.press(p.table, 'Read')
        sheet = lambda: [c for c in self.w.children() if isinstance(c, R.ReportSheet) and c.isVisible()]
        self.until(sheet, what='the report')
        t = self.texts(sheet()[-1])
        for x in ('Somebody guessed the password of deploy', 'Signs that an attack may have worked. 1 incident to check', '412', 'F-01', '38 alerts on 1 host', 'Now: End the sessions of deploy', 'The AI (small:4b) read all 412 alerts in 2 parts'):
            self.assertIn(x, t)
        self.press(sheet()[-1], 'Post in Slack again')
        self.until(lambda: self.be.did('report_again') == [(9, 'send', 'Ana')], what='posting it again')
        self.assertIn('Post this report in Slack again?', self.asked[-1][0])
        self.press(p.table, 'Try again')
        self.until(lambda: self.be.did('report_again')[-1] == (1, 'make', 'Ana'))
        # the times
        self.assertEqual((p.d_at.get(), p.s_on.on(), p.keep.isEnabled()), ('07:00', False, False))
        p.s_on.sw.toggle()
        p.s_at.setText('6, 18.30')
        self.assertTrue(p.keep.isEnabled())
        p.k_on.sw.toggle()
        p.keep.click()
        self.until(lambda: self.be.did('save_report_setup'), what='saving the times')
        self.assertEqual(self.be.did('save_report_setup')[0], (None, {'on': True, 'times': ['06:00', '18:30']}, None))
        self.until(lambda: self.be.did('set_cfg') == [({'report_ask_in_slack': 'false'},)])
        p.s_at.setText('noon')
        p.keep.click()
        self.until(lambda: any('"noon" is not a time of day' in x for x in self.said()))
        # the Wazuh Indexer
        self.assertFalse(p.i_save.isEnabled() or p.i_test.isEnabled())
        p.i_at.setText('192.168.56.10')
        p.i_user.setText('admin')
        p.i_pw.setText('x')
        self.press(p, 'Test the connection')
        self.until(lambda: '12,431 alerts in the last 24 hours' in self.texts(p.idx), what='the answer of the indexer')
        p.i_save.click()
        self.until(lambda: self.be.did('save_indexer') == [('192.168.56.10', 'admin', 'x')])
        self.until(lambda: not p.i_pw.text(), what='the password is gone from the window')
        self.assertEqual([S.indexer_url(x) for x in ('192.168.56.10', 'https://idx.local:9300/', '')], ['https://192.168.56.10:9200/wazuh-alerts-*/_search', 'https://idx.local:9300/wazuh-alerts-*/_search', S.NO_INDEXER])
        RUN.clear()

    def test_alert_buffer(self):
        p = self.go('Wazuh')
        c, now = p.buf, lambda: self.texts(p.buf)
        again = lambda: (c.read(), self.until(lambda: not c.reading, what='the next look'))
        self.assertTrue(c.isVisible())
        self.assertEqual((c.pill.t, c.hold.text(), c.f_in.value.text(), c.f_out.value.text(), c.per.value()), ('Nothing waits', 'Pause', '80', '80', 200))
        for x in ('Everything is handed over', 'The last one 2 min ago', '9 repeats among them', 'The last batch: 1 alert in 0.7 s.'):
            self.assertIn(x, now())
        self.assertFalse(c.note.isVisible() or c.odd.isVisible() or c.show_b.isVisible())
        # a flood: what waits, how fast it goes, and what is typed meanwhile stays
        p.path.setText('another-path')
        BUF.update(waiting=7400, oldest=iso(95), behind_sec=95, received_today=9000, done_today=1600, repeats_today=120, last_minute=2100, batch=200, ms=1900)
        again()
        self.assertEqual((c.pill.t, c.f_wait.value.text(), c.f_in.value.text()), ('Working them off', '7,400', '9,000'))
        self.assertIn('The oldest for 2 min', now())
        self.assertIn('2,100 of them in the last minute', now())
        c.before = (time.time() - 4, 1600)
        BUF.update(waiting=7000, done_today=2000)
        again()
        self.assertRegex(now(), r'\d+ a second')
        self.assertIn('all done in about', now())
        self.assertEqual(p.path.get(), 'another-path')
        # the pipeline does not take them
        BUF.update(fails=3, error='n8n did not answer', next_try=iso(-20), trouble=1)
        again()
        self.assertEqual(c.pill.t, 'Trying again')
        self.assertNotIn('a second', now())
        self.assertRegex(c.note.t.text(), r'^n8n did not answer\. The alerts stay here and are tried again at \d\d:\d\d:\d\d\.$')
        self.assertIn('1 alert on which the pipeline broke waits behind the others', c.odd.t.text())
        BUF.update(fails=0, error=None, next_try=None, trouble=0, waiting=0, oldest=None)
        # pause and go on
        self.answer = False
        self.press(c, 'Pause')
        self.assertEqual((self.asked[-1][0], self.be.did('buffer_switch')), ('Pause handing alerts to the pipeline?', []))
        self.answer = True
        self.press(c, 'Pause')
        self.until(lambda: c.hold.text() == 'Go on' and c.hold.isEnabled(), what='the pause')
        self.assertEqual((c.pill.t, self.be.did('buffer_switch')), ('Paused', [(False,)]))
        self.assertIn('nobody handles them until you press "Go on"', c.note.t.text())
        n = len(self.asked)
        self.press(c, 'Go on')
        self.until(lambda: c.hold.text() == 'Pause' and c.hold.isEnabled())
        self.assertEqual((len(self.asked), self.be.did('buffer_switch')), (n, [(False,), (True,)]))
        # how many at a time
        c.per.setCurrentIndex(c.per.values.index(50))
        c.per.activated.emit(c.per.currentIndex())
        self.until(lambda: self.be.did('buffer_batch') == [(50,)])
        BUF.update(batch_size=350)                                                             # set by hand in the database
        self.until(lambda: not c.reading)
        again()
        self.assertEqual((c.per.value(), c.per.currentText()), (350, '350 per batch'))
        # what could not be processed
        BUF.update(failed=2, failed_why='x')
        again()
        sheet = lambda: [x for x in self.w.children() if isinstance(x, setup.Unreadable) and x.isVisible()]
        QTest.mouseClick(c.show_b, Qt.LeftButton)
        self.until(sheet, what='the list')
        t = self.texts(sheet()[-1])
        for x in ('2 messages, kept as they arrived.', 'it has no rule', '{"hello": "world"}', 'answered with an error (500)'):
            self.assertIn(x, t)
        self.press(sheet()[-1], 'Try them again')
        self.until(lambda: not sheet() and any('2 messages tried again.' in x for x in self.said()))
        self.until(lambda: not c.show_b.isVisible(), what='the list is empty')
        BUF.update(failed=2)
        again()
        QTest.mouseClick(c.show_b, Qt.LeftButton)
        self.until(sheet)
        self.press(sheet()[-1], 'Delete them')
        self.assertEqual(self.asked[-1][0], 'Delete 2 messages?')
        self.until(lambda: self.be.did('buffer_forget') == [([7, 5],)] and not sheet())
        # an installation from before the buffer
        state = self.be.say['wazuh_state']
        self.be.say['wazuh_state'] = lambda: dict(state(), buffer=None)
        p.reload()
        self.until(lambda: not c.isVisible(), what='no card without a buffer')

    def test_jira_space_is_looked_up_and_saved(self):
        p = self.go('Jira')
        self.assertEqual((p.space.get(), p.type.get()), ('KAN  ·  ai-project', 'Incident'))
        p.space.put('ops-12')
        self.press(p, 'Find')
        self.until(lambda: p.space.get() == 'OPS  ·  operations')
        self.assertEqual(p.type.get(), 'Task')
        self.press(p, 'Save and check')
        self.until(lambda: self.be.did('save_jira_space'))
        sp, ty = self.be.did('save_jira_space')[0]
        self.assertEqual((sp['key'], ty), ('OPS', {'id': '8', 'name': 'Task'}))
        self.until(lambda: p.n2.t.text().startswith('Saved.'))
        self.be.say['save_jira_space'] = (False, {'state': 'bad', 'text': 'Jira insists on Customer impact', 'fix': 'Pick another type.', 'steps': []})
        self.press(p, 'Save and check')
        self.until(lambda: 'Not saved: Jira insists on Customer impact. Pick another type.' in p.n2.t.text())
        self.press(p, 'Re-sync tickets')
        self.until(lambda: any(isinstance(c, monitor.TicketSync) for c in self.w.children()))

    def test_slack_channels(self):
        p = self.go('Slack')
        self.assertFalse(p.save_b.isEnabled())
        self.press(p, 'Load my channels')
        self.until(lambda: len(p.listed) == 2)
        p.channel.put('#soc   (app not invited yet)')
        QTest.mouseClick(p.same, Qt.LeftButton)
        p.appr.put('#approvals')
        self.press(p, 'Save channels')
        self.until(lambda: self.be.did('save_slack'))
        self.assertEqual(self.be.did('save_slack'), [({'channel_text': '', 'listed': {'id': 'C2', 'name': 'soc', 'member': False}, 'approve': ('#approvals', None)},)])

    def test_settings_forms_save_only_what_changed(self):
        p = self.go('Pipeline')
        s = p.s[0]
        self.assertFalse(s.save_.isEnabled())
        w = s.form.w['storm_per_min']
        w.setText('many')
        self.assertFalse(s.save_.isEnabled())
        self.assertIn('Type a whole number.', self.texts(s))
        w.setText('30')
        self.go('Docker')
        self.go('Pipeline')
        self.assertEqual(w.get(), '30')                                                        # still there after looking at another page
        self.press(s, 'Save')
        self.until(lambda: self.be.did('set_cfg'))
        self.assertEqual(self.be.did('set_cfg'), [({'storm_per_min': '30'},)])
        self.until(lambda: not s.save_.isEnabled())
        QTest.mouseClick(p.dry['case'], Qt.LeftButton)
        self.press(p.d, 'Save')
        self.until(lambda: self.be.did('set_dry_run'))
        self.assertEqual(self.be.did('set_dry_run'), [({'notify': False, 'case': True, 'respond': False},)])

    def test_all_settings(self):
        p = self.go('All settings')
        p.q.setText('zz_')
        self.assertEqual(p.n.text(), f'1 of {len(CFG) + 1}')
        p.pick('zz_json')
        p.big.setPlainText('{"a": 2')
        self.press(p, 'Save')
        self.assertIn('Not saved', p.value.t.text())
        self.assertEqual(self.be.did('set_cfg'), [])
        p.big.setPlainText('{"a": 2}')
        self.press(p, 'Save')
        self.until(lambda: self.be.did('set_cfg') == [({'zz_json': '{"a": 2}'},)])
        p.q.setText('')
        p.pick('learn_agent_ips')
        self.assertIs(p.ed, p.yes)

    def test_networks_ai_and_capacity(self):
        p = self.go('Networks')
        self.assertEqual(len(p.nets.table.list), 8)
        self.press(p.nets, 'Show all 12')
        self.assertEqual(len(p.nets.table.list), 12)
        p.nets.w[0][0].setText('nonsense')
        self.press(p.nets, 'Add')
        self.until(lambda: 'not an IP address' in p.nets.bad.text())
        self.assertEqual(p.opt.form.w['internal_domains'].get(), 'local, lan')
        p.opt.form.w['internal_domains'].setText('local, lan, mycompany.com')
        self.press(p.opt, 'Save')
        self.until(lambda: self.be.did('set_cfg') == [({'internal_domains': 'local, lan, mycompany.com'},)])
        p.nets.ticks['10.0.3.0/24'].click()
        self.press(p.nets, 'Remove 1')
        self.until(lambda: self.be.did('remove_networks') == [(['10.0.3.0/24'],)])
        a = self.go('AI')
        self.until(lambda: a.have)
        a.w['deep'][0].put('missing:7b')
        a.touch()
        self.assertIn('ollama pull missing:7b', self.texts(a.w['deep'][2]))
        self.press(a.m, 'Save')
        self.until(lambda: self.be.did('save_ai'))
        on, models, cfg = self.be.did('save_ai')[0]
        self.assertEqual((on, cfg, [(m['role'], m['model']) for m in models]), (True, {}, [('triage', 'qwen3:8b'), ('deep', 'missing:7b')]))
        c = self.go('Capacity')
        self.until(lambda: c.plan)
        self.assertIn('Number of workers', self.texts(c.d))
        self.assertNotIn('Database: CPU cores', self.texts(c.d))
        self.press(c, 'Apply and restart')
        self.until(lambda: self.be.did('capacity_apply'))
        self.assertEqual(self.be.did('capacity_apply')[0][0], {'gib': 14.2, 'cpus': 22, 'mode': 'auto', 'workers': 'auto'})

    def test_docker_page(self):
        p = self.go('Docker')
        self.press(p.ct, 'Log')
        self.until(lambda: p.l.isVisible())
        self.assertIn('line two', p.log_t.toPlainText())
        self.press(p.ct, 'Restart')
        self.until(lambda: ('restart', 'soar-n8n') in self.be.calls)
        p.env['N8N_PORT'].setText('5679')
        self.press(p, 'Save .env')
        self.until(lambda: self.be.did('save_env') == [({'N8N_PORT': '5679'},)])
        self.assertNotIn('REDIS_PASSWORD', p.env)

    def test_troubleshoot(self):
        p = self.go('Troubleshoot', test='jira')
        self.until(lambda: p.t_note.text() == 'jira works.')
        p = self.go('Troubleshoot', tab='incident', ref='INC-1')
        self.until(lambda: p.s.isVisible())
        self.press(p.s_steps, 'Try again now')
        self.until(lambda: self.be.did('requeue') == [('case',)])
        p.ref.put('INC-404')
        self.press(p, 'Tell its story')
        self.until(lambda: 'No incident found' in p.s_note.t.text())
        p.tabs.set('errors')
        p.tab('errors')
        self.until(lambda: p.rows_)
        self.press(p.e_why, 'Try the 1 again now')
        p.tab('explain')
        p.err.setPlainText('Jira: The resource you are requesting could not be found')
        self.press(p, 'Explain it')
        self.assertTrue(p.x.isVisible())

    def test_a_person_gives_the_verdict(self):
        p = self.go('Troubleshoot', tab='incident', ref='INC-1')
        self.until(lambda: p.s.isVisible())
        sheet = lambda: [c for c in self.w.children() if isinstance(c, monitor.Verdict) and c.isVisible()]
        self.press(p.s, 'Give a verdict')
        s = sheet()[-1]
        self.assertIn('INC-1: authentication on web-01', self.texts(s))
        self.assertEqual([v for v in s.what.values if v], ['false_positive', 'benign', 'true_positive', 'escalate'])          # it is open: nothing to reopen
        self.assertFalse(s.go.isEnabled(), 'nothing is picked for you')
        s.what.setCurrentIndex(s.what.values.index('false_positive'))
        self.assertIn('is closed', self.texts(s))
        self.assertFalse(s.go.isEnabled(), 'it needs a name')
        s.who.setText('Ana')
        s.notes.setPlainText('our own scanner')
        n = len(self.be.did('verdict'))
        self.press(s, 'Save the verdict')
        self.until(lambda: len(self.be.did('verdict')) > n and not sheet(), what='the verdict')
        self.assertEqual(self.be.did('verdict'), [('id-1', 'false_positive', 'Ana', 'our own scanner')])
        self.until(lambda: any('INC-1 closed as false positive.' in x for x in self.said()))
        self.assertEqual(self.w.book.prefs.get('name'), 'Ana')                                 # the next time it stands there already
        # a refusal stays in the dialog, with what was typed
        self.be.say['verdict'] = S.UserError('A newer open incident exists for the same activity; give feedback on that one.')
        trace = self.w.doctor.trace
        self.w.doctor.trace = lambda ref: dict(trace(ref), status='CLOSED')
        p.tell()
        self.until(lambda: p.s_pill.t == 'Closed')
        self.press(p.s, 'Give a verdict')
        s = sheet()[-1]
        self.assertEqual(([v for v in s.what.values if v], s.who.get()), (['reopen', 'false_positive', 'benign', 'true_positive'], 'Ana'))
        s.what.setCurrentIndex(s.what.values.index('reopen'))
        self.press(s, 'Save the verdict')
        self.until(lambda: 'A newer open incident exists' in self.texts(s), what='the reason')
        self.assertTrue(s.isVisible())
        s.dismiss()

    # ── what comes from outside ──
    EVIL = '<img src="file://203.0.113.66/share/x.png"> login as <b>root</b> &amp; more text than fits here'

    def test_tooltips_show_foreign_text_as_it_is(self):
        """a tooltip of Qt reads HTML: a picture in a log line would make Windows sign in at the attacker's computer as soon as the mouse is over the line"""
        def seen(tip):
            d = QtGui.QTextDocument()
            d.setHtml(tip) if QtGui.Qt.mightBeRichText(tip) else d.setPlainText(tip)
            return d.toPlainText()
        self.assertNotEqual(seen(self.EVIL), self.EVIL, 'the test sees HTML that is not escaped')
        e = kit.Elide(self.EVIL)
        e.resize(60, 20)
        e.grab()
        self.assertEqual(seen(e.toolTip()), self.EVIL)
        e.show_('<i>another</i> text that is too long for it')
        e.grab()
        self.assertEqual(seen(e.toolTip()), e.text, 'the tooltip belongs to the text that is shown')
        e.show_('x')
        e.grab()
        self.assertEqual(e.toolTip(), '')
        for w in (kit.Text('x', tip=self.EVIL), kit.Btn('x', tip=self.EVIL), kit.Ico('info', tip=self.EVIL)):
            self.assertEqual(seen(w.toolTip()), self.EVIL, type(w).__name__)
        self.assertEqual(kit.Btn('x', tip='Two words').toolTip(), 'Two words')                 # for screen readers: no HTML where none is needed
        for w in (kit.Text(self.EVIL), kit.Link(self.EVIL)):
            self.assertEqual(w.textFormat(), Qt.PlainText, type(w).__name__)

    def test_no_other_place_reads_html(self):
        """in the source: every tooltip goes through set_tip() or tip_now(), and nothing else of Qt that reads HTML is used"""
        html, loose, seen = {'setToolTip', 'showText', 'setHtml', 'insertHtml', 'appendHtml', 'setMarkdown', 'insertMarkdown', 'setWhatsThis', 'setStatusTip', 'setOpenExternalLinks', 'QMessageBox', 'QTextBrowser', 'QTextEdit', 'QLabel'}, [], 0
        for f in sorted((PANEL / 'window').glob('*.py')):
            tree = ast.parse(f.read_text(encoding='utf-8'))
            helpers = {id(n) for d in tree.body if f.name == 'kit.py' and isinstance(d, ast.FunctionDef) and d.name in ('set_tip', 'tip_now') for n in ast.walk(d)}
            for n in ast.walk(tree):
                what = isinstance(n, ast.Call) and (n.func.attr if isinstance(n.func, ast.Attribute) else getattr(n.func, 'id', ''))
                if what in html and id(n) in helpers:
                    seen += 1
                elif what in html and not ast.unparse(n.func).startswith('self.tray.'):                                        # that tooltip belongs to the system, and its text is ours
                    loose.append(f'{f.name}:{n.lineno} {what}')
        self.assertEqual((seen, loose), (2, []))

    def test_only_web_addresses_are_opened(self):
        went, was = [], frame.QDesktopServices
        frame.QDesktopServices = type('Desk', (), {'openUrl': staticmethod(lambda u: went.append(u.toString()))})
        self.addCleanup(setattr, frame, 'QDesktopServices', was)
        for u in ('/workflow/abc', 'https://x.atlassian.net/browse/KAN-5', 'HTTP://x.example/'):
            self.w.open_url(u)
        self.assertEqual(went, ['http://localhost:5678/workflow/abc', 'https://x.atlassian.net/browse/KAN-5', 'http://x.example/'])
        del went[:]
        for u in ('file:///C:/Windows/System32/calc.exe', 'file://203.0.113.66/share/x', 'ms-settings:', 'javascript:alert(1)', '\\\\203.0.113.66\\share\\x', 'C:\\x.bat', 'https://', ''):
            self.w.open_url(u)
        self.assertEqual(went, [])
        self.assertTrue(any('not a web address' in x for x in self.said()), self.said())

    def test_other_machines_reach_n8n_only_when_you_say_so(self):
        p = self.go('Wazuh')
        self.assertFalse(p.near.isVisible(), 'it is open already')
        state = self.be.say['wazuh_state']
        self.be.say['wazuh_state'] = lambda: dict(state(), bind='127.0.0.1')
        p.reload()
        self.until(lambda: p.near.isVisible(), what='the notice')
        self.assertIn('only this computer', self.texts(p.near))
        self.answer = False
        with mock.patch.object(S, 'docker_past_firewall', lambda: False):   # Windows and macOS: the firewall of the computer counts
            self.press(p.near, 'Let other machines reach n8n')
        self.assertIn('firewall', self.asked[-1][1])
        self.assertNotIn('ufw', self.asked[-1][1])
        with mock.patch.object(S, 'docker_past_firewall', lambda: True):    # Linux: Docker opens the port past ufw
            self.press(p.near, 'Let other machines reach n8n')
        self.assertIn('past the firewall (ufw)', self.asked[-1][1])
        self.assertNotIn('allow its port only', self.asked[-1][1])
        self.assertEqual(self.be.did('open_to_network'), [])
        self.answer = True
        self.be.say['open_to_network'] = S.UserError('First create your account in n8n.')
        self.press(p.near, 'Let other machines reach n8n')
        self.until(lambda: any('First create your account' in x for x in self.said()) or 'First create your account' in self.texts(p), what='the reason')
        self.be.say['open_to_network'] = lambda: self.be.say.update(wazuh_state=state) or (True, 'Other machines reach n8n now.')
        self.press(p.near, 'Let other machines reach n8n')
        self.until(lambda: not p.near.isVisible() and any('Other machines reach n8n now.' in x for x in self.said()), what='the new state')

    def test_files_others_can_read_are_closed_with_one_click(self):
        h = self.go('Health')
        self.w.doctor.change = lambda x, _: x['more'].update(open_files=['.env'])
        self.w.watch()
        self.until(lambda: self.w.problems and self.w.problems[0]['id'] == 'files')
        self.until(lambda: not h.reading)
        self.press(h.cards.layout().itemAt(0).widget(), 'Only for me')
        self.until(lambda: self.be.did('close_files') == [()], what='closing them')
        self.until(lambda: any('Only you' in x for x in self.said()))

    def test_search(self):
        self.w.search()
        s = next(c for c in self.w.children() if isinstance(c, frame.Search))
        s.q.setText('KAN-5')
        self.assertIn('Tell the story of KAN-5', s.list[0][1])
        s.q.setText('workers')
        self.assertEqual(s.list[0][1], 'Capacity')
        QTest.keyClick(s.q, Qt.Key_Return)
        self.assertEqual(self.w.page.name, 'Capacity')

    def test_a_page_that_cannot_be_read_says_why(self):
        self.be.say['wazuh_state'] = S.UserError('The database container is not running.')
        self.w.show('Wazuh')
        p = self.w.page
        self.until(lambda: p.trouble.isVisible())
        self.assertIn('not running', p.why.text())
        self.be.say['wazuh_state'] = Fake(self.home).say['wazuh_state']
        self.press(p.trouble, 'Try again')
        self.until(lambda: p.main.isVisible() and not p.trouble.isVisible())

    def test_before_it_is_deployed(self):
        """the first setup has not finished yet: every page that needs the SOAR points to Deploy and asks nothing, and comes back by itself afterwards"""
        f = Path(STATE) / 'deploy.json'
        f.write_text(json.dumps({str(self.home): {'running': True, 'first': True}}), encoding='utf-8')
        self.addCleanup(f.unlink, True)
        self.w.close()
        self.w.deleteLater()
        self.w = self.window(self.home)
        self.assertEqual((self.w.page.name, self.w.fresh(), self.w.status.t, self.w.n8n_btn.isVisibleTo(self.w)), ('Deploy', True, 'Not deployed yet', False))
        self.w.watch()
        self.until(lambda: self.w.look, what='a look')
        self.assertEqual({n: x.state for n, x in self.w.side.items.items() if x.state}, {'Deploy': 'info'}, 'no part is judged yet')
        self.w.be.calls.clear()
        for name in ('Overview', 'Wazuh', 'Slack', 'Jira', 'Threat intel', 'Tickets', 'Reports', 'Troubleshoot', 'Networks', 'AI', 'Pipeline', 'All settings', 'Capacity'):
            p = self.go(name)
            self.assertTrue(p.first.isVisible() and not p.main.isVisible() and not p.trouble.isVisible() and not p.wait.isVisible(), name)
            self.assertEqual(p.first.title.text(), 'The SOAR is not deployed on this computer yet')
            self.assertEqual([b.text() for b in p.findChildren(kit.Btn) if b.isVisibleTo(self.w)], ['Open Deploy'], name)
            self.assertFalse(p.pill.isVisibleTo(self.w), name)
        self.go('Tickets', sync=True)
        self.go('Troubleshoot', tab='incident', ref='INC-1', test='jira')
        self.go('Reports', report=3)
        app.processEvents(QEventLoop.AllEvents, 100)
        self.assertEqual([c[0] for c in self.w.be.calls], [], 'nothing was asked')
        self.assertFalse(any(isinstance(c, (monitor.TicketSync, R.ReportSheet)) and c.isVisible() for c in self.w.children()))
        # the pages that have something to show
        d = self.go('Docker')
        self.assertTrue(d.first.isVisible() and d.c.isVisible())
        self.assertIn('Until then, this page shows only the containers', d.first.about.text())
        for x in (d.w, d.k, d.e, d.up_b):
            self.assertFalse(x.isVisibleTo(self.w))
        h = self.go('Health')
        self.assertEqual(h.head.text(), 'The SOAR is not deployed on this computer yet')
        self.assertFalse(h.all.isVisibleTo(self.w))
        self.press(self.go('Overview'), 'Open Deploy')
        self.assertEqual(self.w.page.name, 'Deploy')
        # search: nothing to find, check, redeploy or open yet
        self.w.search()
        s = next(c for c in self.w.children() if isinstance(c, frame.Search))
        for q, gone in (('INC-12', 'Tell the story'), ('check', 'Check everything now'), ('redeploy', 'Redeploy the workflows'), ('n8n', 'Open n8n')):
            s.q.setText(q)
            self.assertEqual([e[1] for e in s.list if e[1].startswith(gone)], [], q)
        s.q.setText('slack')
        self.assertEqual(s.list[0][1], 'Slack')
        s.close_()
        self.assertEqual(self.said(), [], 'nothing to be alarmed about')
        # the setup ends: the page that is open comes back by itself
        p = self.go('Slack')
        f.write_text(json.dumps({str(self.home): {'done': '2026-12-05T10:00:00'}}), encoding='utf-8')
        self.w.works(None)
        self.until(lambda: p.main.isVisible() and not p.first.isVisible(), what='Slack after the setup')
        self.assertTrue(self.btn(p, 'Test step by step').isVisible())
        self.assertFalse(self.w.fresh())
        self.until(lambda: self.w.side.items['Slack'].state, what='the parts judged again')
        self.assertTrue(self.w.n8n_btn.isVisibleTo(self.w))
        self.assertNotEqual(self.w.status.t, 'Not deployed yet')
        d = self.go('Docker')
        self.assertFalse(d.first.isVisible())
        self.assertTrue(d.w.isVisible() and d.up_b.isVisible())

    def test_any_folder(self):
        """the installation is found wherever it is, can be picked, and nothing about it is written into the project"""
        os.environ.pop('SOAR_HOME', None)
        self.assertEqual(P.find_home(), HERE.parent)                                           # next to the app
        other = installation()
        self.addCleanup(shutil.rmtree, other.parents[1], True)
        p = self.go('This computer')
        p.set_home(str(other.parents[1]))
        self.assertIn('not a SOAR installation', p.n1.t.text())
        p.set_home(str(other.parent))                                                          # the folder above v2 is fine too
        self.assertEqual(self.w.be.v2, other.resolve())
        self.assertEqual((P.find_home(), P.how_found(other.resolve())), (other.resolve(), 'picked'))
        self.until(lambda: not p.reading and p.path.text() == str(other.resolve()))
        self.press(p, 'Find it by itself')
        self.assertEqual(P.find_home(), HERE.parent)
        self.assertEqual(sorted(x.name for x in other.rglob('*') if x.is_file()), ['.env', 'deploy.js', 'docker-compose.yml'])

    def test_no_installation(self):
        self.w.close()
        self.w = self.window(None)
        self.assertEqual(self.w.page.name, 'This computer')
        self.assertEqual(self.w.status.t, 'Not installed')
        self.w.show('Tickets')
        p = self.w.page
        self.until(lambda: p.trouble.isVisible())
        self.assertIn('This computer', p.why.text())
        self.w.show('Health')
        self.assertEqual(self.w.page.head.text(), 'The installation was not found')


class PageRun(M.Run):
    """the real engine on the made-up computer of setup-test.py, as the page starts it: in a thread of its own"""

    def __init__(self, be, want=None, tell=None):
        self.w = be.w
        super(M.Run, self).__init__(be, want, tell)                          # the engine's own

    def wait(self, seconds):
        if self.halt.wait(.002 if seconds else 0):                         # a little real time, so that the window keeps up
            raise U.Halted()
        self.w.pass_(seconds)

    def next_steps(self):                                                  # asks more of n8n than the made-up computer knows: PanelTest and the real installation do it
        return [{'page': 'Slack', 'title': 'Connect Slack', 'text': 'Until then, messages are only written down, not sent.', 'done': False}]


class NoDoctor:
    """nobody looks at the pipeline here"""

    def __init__(self, be):
        pass

    def look(self, deep=False):
        raise S.UserError('not looked at in this test')


class DeployTest(Hands, unittest.TestCase):
    """the page Deploy and the rest of the window with the real engine, on the made-up computer of setup-test.py"""

    @classmethod
    def setUpClass(cls):
        cls.was = S.Backend, H.Doctor, U.Setup, os.environ['SOAR_STATE_DIR']
        M.setUpModule()
        S.Backend, H.Doctor, U.Setup = type('Backend', (REAL,), {'__new__': lambda c, home: cls.computer_.be}), NoDoctor, PageRun

    @classmethod
    def tearDownClass(cls):
        S.Backend, H.Doctor, U.Setup, os.environ['SOAR_STATE_DIR'] = cls.was
        M.tearDownModule()

    def setUp(self):
        self.asked, self.strays, self.w = [], Strays(), None
        kit.confirm = frame.confirm = monitor.confirm = lambda w, *a: self.asked.append(a) or True

    def tearDown(self):
        try:
            if self.w and self.w.deploying:
                self.w.deploying.halt.set()
                self.until(lambda: not self.w.deploying, 30, 'the stop')
            app.removeEventFilter(self.strays)
            self.assertEqual(self.strays.seen, [], 'these showed up as windows of their own')
            self.assertEqual(self.w.errors if self.w else [], [])
        finally:
            if self.w:
                self.close()

    def close(self):
        self.w.close()
        self.w.deleteLater()
        app.sendPostedEvents(None, QEvent.DeferredDelete)

    def computer(self, before=None, **k):
        """the made-up computer, then the app on it"""
        w = M.World(**k)
        cm = w.on()
        cm.__enter__()
        self.addCleanup(cm.__exit__, None, None, None)
        if before:
            before(w)
        type(self).computer_ = w
        self.w = self.window(M.HERE)
        p = self.w.page
        self.assertEqual(p.name, 'Deploy')
        self.until(lambda: not p.reading and p.data, 30, 'the first look')
        return w, p

    def fill_in(self, p, password=True):
        if not p.form.account.mail.get():
            p.form.account.mail.setText(M.ME['email'])
        if password:
            p.form.account.word.setText(M.ME['password'])
        if p.form.terms.isVisibleTo(self.w) and not p.form.terms.on():
            p.form.terms.sw.click()

    def the_end(self, p):
        self.until(lambda: not self.w.deploying and p.after, 120, 'the end')
        self.assertEqual((p.after, p.stop), ('done', None), getattr(p.stop, 'said', ''))
        self.until(lambda: not p.reading, 30, 'the last look')
        self.assertTrue(p.data['done'])
        self.assertIn('The SOAR is ready', self.texts(p.state))

    def test_a_new_computer_from_the_first_look_to_the_end(self):
        w, p = self.computer(new=True)
        self.assertTrue(p.form.isVisible() and p.form.t.isVisible(), 'and Docker Desktop has terms')
        self.assertEqual((self.w.status.t, self.w.n8n_btn.isVisibleTo(self.w)), ('Not deployed yet', False))
        self.press(p.form, 'Deploy everything')                            # nothing typed yet
        self.assertIsNone(self.w.deploying)
        self.fill_in(p)
        self.press(p.form, 'Deploy everything')
        self.assertTrue(self.w.deploying)
        self.assertEqual(self.w.status.t, 'Deploying…')
        self.assertTrue(p.now.isVisible() and not p.form.isVisible())
        # another page meanwhile
        s = self.go('Slack')
        s.load, s.fill = lambda: {}, lambda d: None                        # what it reads is not the point here
        self.assertEqual((s.first.isVisible(), s.main.isVisible(), s.first.title.text()), (True, False, 'The setup is still running'))
        self.until(lambda: not self.w.deploying, 120, 'the end')
        self.until(lambda: s.main.isVisible() and not s.first.isVisible(), what='Slack after the setup')
        self.assertTrue(any('The SOAR is ready' in x for x in self.said()), self.said())
        self.assertEqual((self.w.fresh(), self.w.n8n_btn.isVisibleTo(self.w)), (False, True))
        self.the_end(self.go('Deploy'))
        self.assertEqual((w.data['owner']['email'], len(w.data['flows']), w.models), (M.ME['email'], 4, set(M.MODELS)))
        self.assertEqual(p.form.account.word.text(), '', 'the password is not kept')

    def test_it_promises_to_keep_the_computer_awake_only_where_it_can(self):
        for system, tools, promise in (('win', set(), True), ('linux', set(), False), ('linux', {'systemd-inhibit'}, True)):
            w, p = self.computer(lambda w: w.tools.update(tools), system=system)
            self.assertEqual('stays awake' in p.now.hint_.text(), promise, (system, tools))

    def test_it_needs_you_and_goes_on(self):
        w, p = self.computer(new=True)
        w.wsl, w.facts = None, dict(M.FACTS, hyper=False, firmware=True, part=2)
        self.fill_in(p)
        self.press(p.form, 'Deploy everything')
        self.until(lambda: p.stop, 60, 'the question')
        self.assertTrue(p.problem.isVisible() and not p.form.isVisible())
        self.assertIn('Windows needs one more part for Docker', self.texts(p.problem))
        self.assertEqual(p.lines[p.stop.step].state, 'you')
        w.wsl, w.facts = (2, 7, 8), dict(M.FACTS)
        self.press(p.problem, 'Switch it on')
        self.the_end(p)

    def test_stop_and_go_on_after_the_app_was_closed(self):
        w, p = self.computer(new=True)
        pulling, go_on, pull = threading.Event(), threading.Event(), w.docker_pull
        w.docker_pull = lambda a, stdin: (pulling.set(), go_on.wait(30), pull(a, stdin))[2]       # the first image takes until you have pressed Stop
        self.fill_in(p)
        self.press(p.form, 'Deploy everything')
        self.until(pulling.is_set, 60, 'the images')
        try:
            self.until(lambda: p.at == 'images', 10, 'the page to say so')
            self.press(p.now, 'Stop')
        finally:
            go_on.set()
        self.until(lambda: not self.w.deploying, 30, 'the stop')
        w.docker_pull = pull
        self.assertEqual(p.after, 'stopped')
        self.close()
        self.w = self.window(M.HERE)                                       # the app is started again
        p = self.w.page
        self.until(lambda: not p.reading and p.data, 30, 'the first look')
        self.assertEqual((p.form.title.text(), p.form.btn.text(), p.form.account.mail.get(), p.form.account.word.text()), ('Go on with the setup', 'Go on', M.ME['email'], ''))
        self.assertIn('Type your password again', p.form.about.text())
        self.fill_in(p)
        self.press(p.form, 'Go on')
        self.the_end(p)
        self.assertEqual(len(w.did('docker desktop installer.exe install')), 1, 'what was done stays done')

    def test_a_soar_from_before(self):
        def before(w):
            self.assertIsNone(w.run())
            w.data['ai']['triage'] = 'llama3.1:8b'
            w.models.add('llama3.1:8b')
            for f in ('.env', '.n8n-api-key'):
                (M.HERE / 'stack' / f).unlink()
            w.boxes = {}
            w.restart_app()
        w, p = self.computer(before)
        self.assertEqual((p.form.title.text(), p.form.btn.text(), p.form.models.isVisibleTo(self.w)), ('Use the SOAR that is on this computer', 'Go on', False))
        self.fill_in(p)
        self.press(p.form, 'Go on')
        self.the_end(p)
        self.assertEqual(w.data['ai']['triage'], 'llama3.1:8b', 'its own model stays')


def draw_pictures(folder):
    """the pictures of the README: a made-up installation, so nobody's host names or channels are in them"""
    S.Backend, H.Doctor = Fake, FakeDoctor
    folder.mkdir(parents=True, exist_ok=True)
    day, night = [9, 14, 22, 31, 38, 35, 41, 47, 39, 28, 21, 15], [8, 5, 4, 3, 3, 2, 4, 6, 11, 17, 24, 33]
    bars = [{'at': int(time.time()) // 3600 * 3600 - (23 - i) * 3600, 'block': (0, 1, 0, 2, 0, 0, 4, 1)[i % 8], 'review': n // 4, 'info': n, 'open': 0} for i, n in enumerate(day + night)]
    alerts = sum(b['block'] + b['review'] + b['info'] for b in bars)
    kinds = [('REVIEW', 'authentication', 'web-01', 'KAN-41'), ('INFO', 'web', 'web-02', None), ('BLOCK', 'malware', 'files-01', 'KAN-40'), ('REVIEW', 'fim', 'db-01', 'KAN-39'), ('INFO', 'authentication', 'vpn-01', None), ('INFO', 'cve', 'app-03', None),
             ('REVIEW', 'privilege', 'app-01', 'KAN-38'), ('INFO', 'web', 'web-01', None), ('BLOCK', 'authentication', 'dc-01', 'KAN-37')]
    rows = [ticket(212 - i, 'ok', band=b, category=c, host=h, jira_key=k, jira_status=('To Do', 'In Progress', 'Done')[i % 3], risk_final=72 if b == 'BLOCK' else 48, last_seen=iso(i * 2500 + 300)) for i, (b, c, h, k) in enumerate(kinds) if k]
    w = frame.Window(installation(), pages(), quiet=True)
    n = {'ok': 41, 'failed': 1, 'retrying': 1, 'missing': 1, 'gone': 1, 'left_open': 1, 'missing_24h': 1, 'gone_open': 1}
    w.be.say.update({
        'activity': lambda span='24h': dict(activity(span), bars=bars, incidents=[b['review'] // 2 + b['block'] for b in bars], alerts=alerts, alerts_before=round(alerts * 1.18), incidents_new=64, open_now={'open': 9, 'block': 2, 'review': 7, 'info': 0},
                                            decide={'median': 3.1, 'p90': 74, 'n': 64}, tickets={'ok': 41}),
        'latest_incidents': [{'ref': f'INC-{212 - i}', 'incident_id': str(i), 'band': b, 'category': c, 'severity': '', 'status': 'OPEN', 'risk': 50, 'alerts': 3, 'jira_key': k, 'host': h, 'ip': None, 'at': time.time() - i * 1500 - 200} for i, (b, c, h, k) in enumerate(kinds)],
        'tickets': lambda p=None: {'counts': n, 'total': 45, 'compared': dict(CMP, in_jira=42), 'rows': [ROWS[0], ROWS[1], ROWS[2], ROWS[3], *rows], 'jira': JIRA}})

    def settle(sec=1.2):
        t = time.time()
        while time.time() - t < sec:
            app.processEvents(QEventLoop.AllEvents, 20)
    def lively(x, h):
        h['alerts'].update(last_day=alerts, last_hour=44)
        x['more']['setup']['ti'] = [{'key': k, 'title': k, 'health': 'ok', 'text': 'working'} for k in 'abcd']
    w.doctor.change, w.doctor.counts = lively, {'ok': 41}
    w.resize(1360, 1010)
    w.show()
    w.watch()
    settle()
    w.tickets = {}
    w.show_state()
    w.grab().save(str(folder / 'health.png'))
    w.resize(1360, 800)
    w.show('Tickets')
    settle()
    w.grab().save(str(folder / 'tickets.png'))
    w.page.resync()
    settle()
    w.grab().save(str(folder / 'resync.png'))
    for c in w.children():
        if isinstance(c, monitor.TicketSync):
            c.dismiss()
    RUN[:] = [report_row(9, 'running', started=time.time() - 95, finished=None, headline=None, rating=None, delivery={}, progress={'step': 'read', 'part': 3, 'of': 4, 'model': 'qwen3.5:4b'}, job={'status': 'running'}, by='SOC manager')]
    w.resize(1360, 1010)
    w.show('Reports')
    settle()
    w.grab().save(str(folder / 'reports.png'))
    w.page.read(3)
    settle()
    w.grab().save(str(folder / 'report.png'))
    for c in w.children():
        if isinstance(c, R.ReportSheet):
            c.dismiss()
    BUF.update(waiting=5210, oldest=iso(64), behind_sec=64, received_today=9412, done_today=4201, repeats_today=388, failed_today=1, failed=1, last_minute=3120, last=iso(1), batch=200, ms=1840, size_mb=41)
    w.show('Wazuh')
    settle(.4)
    w.page.buf.before = (time.time() - 8, 4201 - 8 * 92)
    w.page.buf.read()
    settle(.5)
    w.grab().save(str(folder / 'wazuh.png'))
    print('drawn in', folder)


def tearDownModule():
    shutil.rmtree(STATE, ignore_errors=True)
    shutil.rmtree(M.TMP, ignore_errors=True)


if __name__ == '__main__':
    if '--pictures' in sys.argv:
        draw_pictures(PANEL / 'docs')
        os._exit(0)
    unittest.main()
