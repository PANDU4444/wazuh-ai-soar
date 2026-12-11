#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Tests of "Deploy everything" (control-panel/soar_setup.py) on a made-up computer: no Docker, no n8n, no internet, and nothing is installed.
    python v2/tests/setup-test.py

World is that computer. It answers like the real programs do (in their own words, where the engine reads them), remembers what a run did to it, and every part of it can
be broken. Its time is made up, too: an installation of twenty minutes takes a blink. Everywhere cuts the power and breaks something at every single point of the way.
"""
import contextlib
import hashlib
import http.server
import io
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
import unittest
import zipfile
from pathlib import Path
from unittest import mock

V2 = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(V2 / 'control-panel'))
import soar_core as S  # noqa: E402
import soar_paths as P  # noqa: E402
import soar_setup as U  # noqa: E402

TMP = Path(tempfile.mkdtemp(prefix='soar-setup-'))
HERE = TMP / 'v2'
ME = {'email': 'sam@example.com', 'password': 'Correct-Horse-7'}
REAL = {'fetch': U.fetch, 'port_free': U.port_free, 'signed_by': U.signed_by, 'run_elevated': U.run_elevated}


def setUpModule():
    os.environ['SOAR_STATE_DIR'] = str(TMP / 'state')
    shutil.copytree(V2 / 'stack' / 'initdb', HERE / 'stack' / 'initdb')
    for f in ('docker-compose.yml', '.env.example'):                            # never the .env or the key of the real one
        shutil.copy(V2 / 'stack' / f, HERE / 'stack' / f)
    shutil.copytree(V2 / 'sql', HERE / 'sql')
    (HERE / 'workflows' / 'lib').mkdir(parents=True)
    shutil.copy(V2 / 'workflows' / 'deploy.js', HERE / 'workflows' / 'deploy.js')


def tearDownModule():
    shutil.rmtree(TMP, ignore_errors=True)


class PowerCut(BaseException):
    """the computer is off, in the middle of something"""


OFF = 'failed to connect to the docker API at npipe:////./pipe/dockerDesktopLinuxEngine; check if the path is correct and if the daemon is running: open //./pipe/dockerDesktopLinuxEngine: The system cannot find the file specified.'
SAYS = {'off': (1, '', OFF), 'paused': (1, '', 'Error response from daemon: Docker Desktop is manually paused. Unpause it through the Whale menu or Dashboard.'),
        'forbidden': (1, '', 'permission denied while trying to connect to the docker API at unix:///var/run/docker.sock')}
PULL = {'reset': 'failed to copy: read tcp 192.168.65.3:40112->104.16.98.215:443: read: connection reset by peer', 'tls': 'Error response from daemon: Get "https://registry-1.docker.io/v2/": net/http: TLS handshake timeout',
        'limit': 'Error response from daemon: toomanyrequests: You have reached your unauthenticated pull rate limit. https://www.docker.com/increase-rate-limit',
        'disk': 'failed to register layer: write /usr/local/lib/node_modules/n8n/dist/x.js: no space left on device', 'name': 'Error response from daemon: manifest for n8nio/n8n:2.49.8 not found: manifest unknown: manifest unknown'}
FACTS = {'build': 26100, 'server': False, 'arm': False, 'hyper': True, 'firmware': False, 'part': 1}
MODELS = {'qwen3:8b': 5.23e9, 'qwen3.5:4b': 3.32e9}
NAMES = {'buffer': 'Wazuh SOAR Alert Buffer', 'enrich': 'Wazuh SOAR Pipeline', 'triage': 'Wazuh SOAR Pipeline (AI)', 'report': 'SOC Report Engine'}


class Process:
    """a program whose output is read line by line"""
    pid = 0

    def __init__(self, rc, text):
        self.rc, self.stdout = rc, io.StringIO(''.join(x + '\n' for x in text.splitlines()))

    def wait(self, timeout=None):
        return self.rc

    def kill(self):
        pass


def outside(kind):
    """something outside the app is asked: here the power can go, or this one answer can be a failure"""
    broken = {'run': lambda: (1, '', 'unexpected EOF'), 'http': lambda: (0, 'connection reset by peer'), 'door': lambda: (0, {'message': 'connection reset by peer'}), 'db': None}

    def wrap(f):
        def g(self, *a, **k):
            w = self if isinstance(self, World) else self.w
            w.n += 1
            n = w.n
            if n == w.cut or w.dark:
                w.dark = True                                                   # whatever still runs in this process happens no more
                raise PowerCut(f'{n}: {f.__name__} {a[0] if a else ""}')
            if n == w.broken:
                w.what_broke = f'{kind} {a[0] if a else ""} {a[1] if len(a) > 1 else ""}'[:160]
                if kind == 'db':
                    raise S.UserError('Database: server closed the connection unexpectedly')
                return broken[kind]()
            r = f(self, *a, **k)
            if n == w.cut_after:
                w.dark = True
                raise PowerCut(f'after {n}: {f.__name__} {a[0] if a else ""}')
            return r
        return g
    return wrap


class World:
    """new=True: nothing but Windows (or macOS, or Linux); otherwise Docker, Node.js and Ollama are here, but no SOAR"""

    def __init__(self, system='win', new=False):
        for f in (HERE / 'stack' / '.env', HERE / 'stack' / '.n8n-api-key'):
            f.unlink(missing_ok=True)
        for f in (HERE / 'stack').glob('.*before-*'):
            f.unlink()
        shutil.rmtree(P.state_dir(), ignore_errors=True)
        shutil.copy(V2 / 'stack' / 'initdb' / '01-roles.sh', HERE / 'stack' / 'initdb' / '01-roles.sh')
        P.forget()
        U._GB.clear()
        self.system, self.now, self.later, self.commands, self.told, self.gets = system, 1000.0, [], [], [], []
        self.n, self.cut, self.cut_after, self.broken, self.what_broke, self.dark = 0, 0, 0, 0, '', False      # n: how often something outside the app was asked
        self.ran = 0                                                            # … by the first run
        self.have = set() if new else {'docker', 'docker_app', 'node', 'ollama_app'} - ({'docker_app'} if system == 'linux' else set())
        self.node, self.ram, self.ports, self.users = 'v24.11.1', 32.0, set(), {}
        self.room = {'docker': 300.0, 'models': 300.0, 'own': 300.0}
        self.facts, self.wsl, self.uac, self.signature, self.quiet, self.boot = dict(FACTS), (2, 7, 8), [], '', True, time.time() - 86400
        self.docker, self.compose, self.where, self.mem, self.cpus, self.starts = 'ok', '2.40.3', 'npipe:////./pipe/dockerDesktopLinuxEngine', 16 * 2 ** 30, 8, 40
        self.images, self.boxes, self.data, self.pulls, self.foreign, self.n8n_takes = set(), {}, None, [], {}, 20
        self.deploys, self.rates, self.slack = [], True, ''
        self.split = True                                                       # test addresses count as private, as on every new installation: one incident per kind of alert
        self.tools = set()                                                      # what is found on the PATH by name: curl, apt-get, systemd-inhibit
        self.ollama, self.models, self.ollama_pulls, self.reach, self.answers, self.ollama_version = not new, set(), [], True, {}, '0.40.21'
        self.sees = None                                                        # what you do when the page waits for you: f(world, stop)
        self.be = None
        self.restart_app()

    # ── the app ──
    def restart_app(self):
        self.be = Be(self)

    def hear(self, what, **d):
        self.told.append((what, d))
        if what == 'hold' and d['stop']:
            assert self.sees, 'it waits for you: ' + str(d['stop'])
            self.sees(self, d['stop'])

    def run(self, **want):
        """one run -> None = everything is there, or the Stop"""
        self.setup = Run(self, dict(ME, ai='both', licence=True, **want) if not want.get('bare') else {k: v for k, v in want.items() if k != 'bare'})
        try:
            self.setup.go()
        except U.Stop as e:
            return e
        finally:
            self.ran = self.ran or self.n

    def press(self, stop, label, **want):
        """a button of the Stop"""
        yes = dict(stop.answers)[label]
        return self.run(yes=(yes,) if yes else (), **want)

    def states(self):
        return {d['id']: d['state'] for what, d in self.told if what == 'step'}

    def texts(self, what='at'):
        return [d['text'] for w, d in self.told if w == what]

    def did(self, *words):
        return [c for c in self.commands if all(w in c for w in words)]

    # ── time ──
    def pass_(self, s):
        self.now += max(s, 0.01)
        assert self.now < 1e6, 'it would wait for good'
        for x in [x for x in self.later if x[0] <= self.now]:
            self.later.remove(x)
            x[1]()

    def after(self, s, do):
        self.later.append((self.now + s, do))

    def power_on(self):
        """after a power cut: the programs are closed, what was written stays"""
        self.cut = self.cut_after = self.broken = 0
        self.later, self.told, self.dark = [], [], False
        if 'docker_app' in self.have:
            self.docker = 'off'
        for b in self.boxes.values():
            b['since'] = 1e9
        self.restart_app()

    def move_away(self):
        """the SOAR that runs here belongs to another folder -> that one"""
        other = TMP / 'other' / 'stack'
        shutil.rmtree(other.parent, ignore_errors=True)
        other.mkdir(parents=True)
        for f in ('.env', '.n8n-api-key', 'docker-compose.yml'):
            (shutil.copy if f[0] == 'd' else shutil.move)(str(HERE / 'stack' / f), str(other / f))
        for b in self.boxes.values():
            b['folder'] = str(other)
        self.boxes['soar-postgres']['hash'] = 'made with the files of the other folder'
        self.restart_app()
        return other

    def docker_starts(self, after=None):
        def ready():
            self.docker = 'ok'
            for b in self.boxes.values():
                b['since'] = self.now
        self.after(self.starts if after is None else after, ready)

    def port_free(self, port):
        """our own containers have theirs, too"""
        return int(port) not in self.ports and not any(b['state'] == 'running' and b['env'][k] == str(port) for b in self.boxes.values() for s, k in (('postgres', 'PG_PORT'), ('n8n', 'N8N_PORT')) if b['service'] == s)

    # ── programs ──
    def path(self, name):
        return f'/made-up/{name}' if name in self.have else None

    def env(self):
        return {k: v for k, _, v in (x.partition('=') for x in (HERE / 'stack' / '.env').read_text(encoding='utf-8').splitlines()) if k and not k.startswith('#')} if (HERE / 'stack' / '.env').exists() else {}

    def set_env(self, **kw):
        S.write_private(HERE / 'stack' / '.env', '\n'.join(f'{k}={v}' for k, v in dict(self.env(), **kw).items()) + '\n')

    def start(self, cmd, cwd=None, **pipes):
        rc, out, err = self.run_(cmd, cwd)
        if rc == 127:
            raise FileNotFoundError(err)
        return Process(rc, out + '\n' + err)

    @outside('run')
    def run_(self, cmd, cwd=None, input_text=None, timeout=120):
        cmd = [str(c) for c in cmd]
        exe = re.split(r'[\\/]', cmd[0])[-1].lower()
        self.commands.append(' '.join([exe, *cmd[1:]])[:300])
        self.pass_(0.2)
        if exe in ('docker', 'node'):
            if exe not in self.have:
                return 127, '', f'"{exe}" was not found on this computer. Is it installed?'
            return getattr(self, exe + '_')(cmd[1:], input_text, timeout)
        if exe == 'docker desktop installer.exe':
            self.pass_(200)
            if not self.quiet:
                return 3, '', ''
            self.have |= {'docker', 'docker_app'}
            self.docker = 'off'
            return 0, '', ''
        if exe == 'ollamasetup.exe':
            self.pass_(60)
            if not self.quiet:
                return 1, '', ''
            self.have.add('ollama_app')
            self.ollama, self.ollama_version = True, '0.50.0'
            return 0, '', ''
        return 0, '', ''                                                        # icacls, shutdown, …

    def node_(self, a, stdin, timeout):
        if a[0] == '--version':
            return 0, self.node + '\n', ''
        name = re.split(r'[\\/]', a[0])[-1]
        if name == 'make-env.js':
            s = lambda what: hashlib.sha256(f'{what}{self.now}'.encode()).hexdigest()[:32]
            port = lambda p: next(x for x in range(p, p + 100) if self.port_free(x))
            S.write_private(HERE / 'stack' / '.env', '# made\n' + ''.join(f'{k}={s(k)}\n' for k in (*U.Setup.SECRETS, 'REDIS_PASSWORD')) + f'TZ=Europe/Paris\nN8N_HOST=localhost\nN8N_PORT={port(5678)}\nWEBHOOK_URL=http://localhost:{port(5678)}/\nPG_PORT={port(5432)}\n')
            return 0, '.env created (secrets not shown).\n', ''
        if name == 'tune.js' and a[1:] != ['--feed']:
            self.pass_(3)
            if self.mem < 2.5 * 2 ** 30:
                return 1, '', 'Docker has only 2.0 GiB of memory.\n'
            sizes = dict(re.findall(r'^(?:# )?([A-Z][A-Z0-9_]+)=(\S+)', (HERE / 'stack' / '.env.example').read_text(encoding='utf-8'), re.M))
            for k in [k for k in sizes if 'PASSWORD' in k or k == 'N8N_ENCRYPTION_KEY']:
                sizes.pop(k)
            self.set_env(**{**sizes, **self.env(), **({} if a[1:] == ['--again'] else {'SOAR_CAPACITY_BUDGET_MB': str(self.mem * 6 // 10 >> 20), 'SOAR_CAPACITY_CPUS': str(self.cpus), 'SOAR_CAPACITY_MODE': 'auto', 'PG_CPUS': str(self.cpus // 2), 'N8N_CPUS': str(self.cpus // 2)}),
                            'N8N_EXECUTIONS_MODE': 'queue', 'COMPOSE_PROFILES': 'queue', 'N8N_WORKERS': '2'})
            return 0, 'saved\n', ''
        if name == 'tune.js':
            return 0, 'pipeline feed saved\n', ''
        if name == 'deploy.js':
            self.pass_(20)
            return self.deploy()
        raise AssertionError('node ' + ' '.join(a))

    def deploy(self):
        if self.deploys:
            return 1, 'reading n8n …', 'DEPLOY FAILED: ' + self.deploys.pop(0)
        key = HERE / 'stack' / '.n8n-api-key'
        if not key.exists() or key.read_text().strip() not in self.data['keys'] or self.n8n_state() != 'ok':
            return 1, '', 'DEPLOY FAILED: n8n rejects the API key'
        if self.data['tables'] != 'new':
            return 1, '', 'DEPLOY FAILED: the database is empty'
        d = self.data
        if not self.env().get('WAZUH_WEBHOOK_SECRET'):
            self.set_env(WAZUH_WEBHOOK_SECRET='wh-' + hashlib.sha256(str(self.now).encode()).hexdigest()[:30])
        for id, name, data in (('c1', 'SOAR Postgres', {'password': self.env()['SOAR_DB_PASSWORD']}), ('c2', 'SOAR webhook auth', {'name': 'X-Wazuh-Secret', 'value': self.env()['WAZUH_WEBHOOK_SECRET']})):
            d['creds'].setdefault(id, {'id': id, 'name': name, 'data': data})       # an existing one is kept
        first = not any(d['stages'].values())
        for stage, name in NAMES.items():
            id = d['stages'].get(stage) or 'w-' + stage
            d['flows'][id] = {'id': id, 'name': name, 'active': True}
            d['stages'][stage] = id
        if first and d['ai'].get('triage') in self.models and self.ollama:
            d['triage'] = True
        return 0, 'Wazuh SOAR Pipeline   w-enrich  published\n', ''

    # ── Docker ──
    def docker_(self, a, stdin, timeout):
        two = ' '.join(a[:2])
        if two == 'compose version':
            return (0, self.compose + '\n', '') if self.compose else (1, '', "docker: unknown command: docker compose\n\nRun 'docker --help' for more information")
        if two == 'context inspect':
            return 0, self.where + '\n', ''
        if two == 'desktop engine':
            self.docker = 'ok' if self.docker == 'windows' else self.docker
            return 0, '', ''
        if self.docker == 'hangs':
            self.pass_(timeout)
            return 124, '', f'"docker {two}" took longer than {timeout} s'
        if self.docker in SAYS:
            return SAYS[self.docker]
        if a[0] == 'version':
            return (0, 'windows 28.5.1\n', '') if self.docker == 'windows' else (0, 'linux 29.0.1\n', '')
        f = getattr(self, 'docker_' + a[0], None)
        assert f, 'docker ' + ' '.join(a)
        return f(a[1:], stdin)

    def docker_info(self, a, stdin):
        return 0, f'{self.mem} {self.cpus}\n', ''

    def docker_ps(self, a, stdin):
        assert 'label=com.docker.compose.project=soar' in a
        return 0, ''.join('\t'.join((n, b['state'], 'Up' if b['state'] == 'running' else 'Exited (0)', b['service'], b['hash'], b['folder'])) + '\n' for n, b in self.boxes.items()), ''

    def docker_volume(self, a, stdin):
        return 0, 'soar_soar_pg\nsoar_soar_n8n\nsoar_soar_redis\n' if self.data else '', ''

    def docker_network(self, a, stdin):
        return 0, '172.17.0.1\n', ''

    def docker_image(self, a, stdin):
        return (0, 'sha256:1\n', '') if a[-1] in self.images else (1, '', 'Error response from daemon: No such image: ' + a[-1])

    def docker_pull(self, a, stdin):
        self.pass_(90)
        name, tag = a[-1].rsplit(':', 1)
        out = f'{tag}: Pulling from {name}\n2d429b9e73a6: Pulling fs layer\n7d98d813d54f: Pulling fs layer\n2d429b9e73a6: Download complete\n2d429b9e73a6: Pull complete\n'
        if self.pulls:
            why = self.pulls.pop(0)
            if why:
                return 1, out, PULL[why]
        self.images.add(a[-1])
        return 0, out + f'7d98d813d54f: Pull complete\nDigest: sha256:5\nStatus: Downloaded newer image for {a[-1]}\ndocker.io/{a[-1]}\n', ''

    def docker_compose(self, a, stdin):
        env, file = self.env(), (HERE / 'stack' / 'docker-compose.yml').read_text(encoding='utf-8')
        lack = [k for k in re.findall(r'\$\{([A-Z0-9_]+):\?', file) if not env.get(k)]
        if lack:
            return 1, '', f'error while interpolating services.n8n.environment.[]: required variable {lack[0]} is missing a value: run node tune.js'
        queue = env.get('COMPOSE_PROFILES') == 'queue'
        if a == ['config', '--images']:
            return 0, '\n'.join([env['PG_IMAGE'], env['N8N_IMAGE']] + ([env['REDIS_IMAGE'], env['N8N_IMAGE']] if queue else [])) + '\n', ''
        used = re.findall(r'\$\{([A-Z0-9_]+)', file)
        mine = lambda s: [k for k in used if s != 'postgres' or re.match('PG_|POSTGRES|N8N_DB_P|SOAR_DB|TZ', k)]
        want = {s: hashlib.sha256((s + (str(HERE) if s == 'postgres' else '') + ''.join(f'{k}={env.get(k)};' for k in mine(s)) + (file if s == 'n8n' else '')).encode()).hexdigest() for s in ['postgres', 'n8n'] + (['redis', 'n8n-worker'] if queue else [])}
        if a == ['config', '--hash', '*']:
            return 0, ''.join(f'{s} {h}\n' for s, h in want.items()), ''
        assert a == ['up', '-d'], a
        out = []
        assert not {env['PG_IMAGE'], env['N8N_IMAGE']} - self.images, 'the images were not downloaded before the start'
        for s in ['postgres'] + (['redis'] if queue else []) + ['n8n'] + (['n8n-worker'] if queue else []):
            for name in [f'soar-{s}'] if s != 'n8n-worker' else [f'soar-n8n-worker-{i + 1}' for i in range(int(env['N8N_WORKERS']))]:
                if name in self.foreign:
                    return 1, '\n'.join(out), f'Error response from daemon: Conflict. The container name "/{name}" is already in use by container "4f1e". You have to remove (or rename) that container to be able to reuse that name.'
                b = self.boxes.get(name)
                if b and b['hash'] == want[s] and b['state'] == 'running' and b['folder'] == str(HERE / 'stack'):
                    continue
                if not self.data:
                    crlf = b'\r\n' in (HERE / 'stack' / 'initdb' / '01-roles.sh').read_bytes()
                    self.data = {'roles': {} if crlf else {'n8n': env['N8N_DB_PASSWORD'], 'soar': env['SOAR_DB_PASSWORD']}, 'key': '', 'owner': None, 'keys': set(), 'flows': {}, 'creds': {}, 'tables': '', 'stages': {}, 'state': {}, 'incidents': [],
                                 'real': None, 'triage': False, 'ai': {}, 'alerts': 0}
                port = {'postgres': env['PG_PORT'], 'n8n': env['N8N_PORT']}.get(s)
                self.boxes[name] = b = {'service': s, 'state': 'created', 'hash': want[s], 'folder': str(HERE / 'stack'), 'env': env, 'since': self.now}
                out.append(f' Container {name}  Creating\n Container {name}  Created\n Container {name}  Starting')
                if port and int(port) in self.ports:
                    return 1, '\n'.join(out), f'Error response from daemon: failed to set up container networking: driver failed programming external connectivity on endpoint {name} (a1b2): Bind for 127.0.0.1:{port} failed: port is already allocated'
                b['state'] = 'running'
                out.append(f' Container {name}  Started')
        self.pass_(12)
        return 0, '', '\n'.join(out)

    def n8n_state(self):
        b, d = self.boxes.get('soar-n8n'), self.data
        if self.docker != 'ok' or not b or b['state'] != 'running':
            return 'off'
        if d['key'] and d['key'] != b['env']['N8N_ENCRYPTION_KEY']:
            return 'key'
        if d['roles'].get('n8n') != b['env']['N8N_DB_PASSWORD']:
            return 'roles'
        if self.now < b['since'] + self.n8n_takes:
            return 'starting'
        d['key'] = b['env']['N8N_ENCRYPTION_KEY']
        return 'ok'

    def docker_logs(self, a, stdin):
        """as the real one: what a container writes as an error comes on the second output"""
        err = {'key': 'Error: Failed to load command "start"\nUserError: Mismatching encryption keys. The encryption key in the settings file /home/node/.n8n/config does not match the N8N_ENCRYPTION_KEY env var.',
               'roles': 'There was an error initializing DB\npassword authentication failed for user "n8n"' if (self.data or {}).get('roles') else 'There was an error initializing DB\nrole "n8n" does not exist'}.get(self.n8n_state(), '')
        return 0, 'Initializing n8n process' if err else 'n8n ready on ::, port 5678', err

    def docker_inspect(self, a, stdin):
        """only what the setup asks: the ports a container was given"""
        assert a[:2] == ['--format', '{{json .HostConfig.PortBindings}}'], a
        b = self.boxes.get(a[-1])
        if not b:
            return 1, '', f'Error: No such object: {a[-1]}'
        inside, name = {'postgres': ('5432/tcp', 'PG'), 'n8n': ('5678/tcp', 'N8N')}.get(b['service'], ('', ''))
        return 0, json.dumps({inside: [{'HostIp': b['env'].get(name + '_BIND', ''), 'HostPort': b['env'][name + '_PORT']}]} if inside else {}) + '\n', ''

    def docker_cp(self, a, stdin):
        return 0, 'config\0\0\x000000600\0' + json.dumps({'encryptionKey': self.data['key']}, indent=1) + '\0' * 40, ''

    def docker_restart(self, a, stdin):
        self.boxes[a[-1]]['since'] = self.now
        return 0, a[-1] + '\n', ''

    def docker_stop(self, a, stdin):
        self.foreign[a[0]] = 'exited'
        return 0, a[0] + '\n', ''

    def docker_rename(self, a, stdin):
        self.foreign[a[1]] = self.foreign.pop(a[0])
        return 0, '', ''

    def docker_exec(self, a, stdin):
        if 'user-management:reset' in a:
            self.data['owner'], self.data['keys'] = None, set()
            return 0, 'Successfully reset the database to default user state.\n', ''
        if 'psql' in a:
            assert a[:7] == ['-i', 'soar-postgres', 'psql', '-X', '-q', '-U', 'postgres'], a
            for role, tag, pw in re.findall(r'ALTER ROLE (n8n|soar) LOGIN PASSWORD \$(q\w+)\$(.+?)\$\2\$', stdin):
                self.data['roles'][role] = pw
            return 0, '', ''
        assert a[1] == 'node', a
        return (0, '', '') if self.reach and self.ollama else (4, '', 'Error: connect ECONNREFUSED 192.168.65.254:11434')

    # ── n8n, Ollama, the internet ──
    @outside('http')
    def http(self, method, url, headers=None, json_body=None, form=None, basic=None, timeout=20, insecure=False, retries=1):
        self.pass_(0.05)
        port = self.env().get('N8N_PORT', '5678')
        if url.startswith('http://127.0.0.1:11434'):
            return self.ollama_(url[22:], json_body)
        if url.startswith(f'http://127.0.0.1:{port}/'):
            return self.n8n_(method, url.split(port, 1)[1], headers or {}, json_body)
        m = re.match(re.escape(U.OLLAMA_REGISTRY) + r'library/([\w.]+)/manifests/(\w+)', url)
        if m:
            size = MODELS.get(f'{m.group(1)}:{m.group(2)}')
            return (200, {'layers': [{'size': size}]}) if size else (404, '')
        if url == U.NODE_SITE + '/index.json':
            every = ['win-x64-zip', 'win-arm64-zip', 'osx-x64-tar', 'osx-arm64-tar', 'linux-x64', 'linux-arm64']
            return 200, [{'version': 'v26.1.0', 'lts': False, 'files': every}, {'version': 'v24.11.1', 'lts': 'Krypton', 'files': every}]
        if url.endswith('/SHASUMS256.txt'):
            return 200, ''.join(f'{"ab" * 32}  node-v24.11.1-{x}\n' for x in ('win-x64.zip', 'win-arm64.zip', 'darwin-x64.tar.gz', 'darwin-arm64.tar.gz', 'linux-x64.tar.gz', 'linux-arm64.tar.gz'))
        raise AssertionError(f'{method} {url}')

    def n8n_(self, method, path, head, body):
        if self.n8n_state() != 'ok':
            return 0, '[WinError 10061] No connection could be made because the target machine actively refused it'
        d = self.data
        if path == '/healthz/readiness':
            return 200, {'status': 'ok'}
        if path.startswith('/webhook/'):
            if not (d['flows'].get(d['stages'].get('buffer')) or {}).get('active'):
                return 404, {'message': 'The requested webhook is not registered.'}
            if head.get('X-Wazuh-Secret') != d['creds']['c2']['data']['value']:
                return 403, 'Authorization data is wrong!'
            if d['creds']['c1']['data']['password'] != d['roles'].get('soar'):
                return 500, {'message': 'Error in workflow'}
            if body:
                d['alerts'] += 1
                if self.rates:                                                  # one after the other, and the last one when the incident was rated already
                    self.after(5 if body['rule']['id'] == '5710' else 12, lambda: self.incident(body['data']['srcip'], body['rule']['id']))
            return 200, ''
        assert path.startswith('/api/v1/'), path
        if head.get('X-N8N-API-KEY') not in d['keys']:
            return 401, {'message': 'unauthorized'}
        path = path[7:]
        if path.startswith('/workflows?'):
            return 200, {'data': list(d['flows'].values())}
        if path.startswith('/workflows/'):
            return 200, dict(d['flows'][path.split('/')[2]], nodes=[{'name': S.N_SLACK_POST, 'parameters': {'channelId': {'__rl': True, 'mode': 'id', 'value': self.slack}}}, {'name': S.N_JIRA_CREATE, 'parameters': {'project': ''}}])
        if path.startswith('/credentials?'):
            return 200, {'data': [{'id': c['id'], 'name': c['name']} for c in d['creds'].values()]}
        assert method == 'PATCH' and body['isPartialData'], (method, path, body)
        d['creds'][path.split('/')[2]]['data'].update(body['data'])
        return 200, {}

    def incident(self, ip, rule=''):
        """an alert has come out of the buffer: one incident per address, or per kind of alert where test addresses are private"""
        kind = rule == '5712' if self.split else None
        i = next((i for i in self.data['incidents'] if (i['ip'], i['kind']) == (ip, kind)), None)
        if i:
            i['alerts'] += 1
            return
        self.data['refs'] = self.data.get('refs', 0) + 1
        i = {'ref': f'INC-{self.data["refs"]}', 'stage': 'new', 'band': None, 'risk': None, 'alerts': 1, 'ip': ip, 'kind': kind}
        self.data['incidents'].append(i)
        self.after(3, lambda: i.update(stage='decided', band='INFO' if kind is False else 'REVIEW', risk=20 if kind is False else 55))

    @outside('door')
    def door(self, me, method, path, body=None, timeout=60):
        self.pass_(0.1)
        assert str(me.port) == self.env().get('N8N_PORT')
        if self.n8n_state() != 'ok':
            return 0, {'message': 'connection refused'}
        d = self.data
        if path == '/settings':
            return 200, {'data': {'userManagement': {'showSetupOnFirstLoad': not d['owner']}}}
        if path == '/owner/setup':
            assert not d['owner'] and body['firstName'] and body['lastName'] and not U.password_problem(body['password']) and not U.mail_problem(body['email']), body
            d['owner'], me.in_ = {'email': body['email'], 'password': body['password'], 'mfa': ''}, True
            return 200, {'data': {'id': 'u1'}}
        if path == '/login':
            if not d['owner'] or (body['emailOrLdapLoginId'], body['password']) != (d['owner']['email'], d['owner']['password']):
                return 401, {'code': 401, 'message': 'Wrong username or password. Do you have caps lock on?'}
            if d['owner']['mfa'] and body.get('mfaCode') != d['owner']['mfa']:
                return 401, {'code': 998, 'message': 'MFA Error'}
            me.in_ = True
            return 200, {'data': {'id': 'u1'}}
        assert me.in_, 'not signed in: ' + path
        if path == '/api-keys/scopes':
            return 200, {'data': ['workflow:create', 'workflow:read', 'execution:read', 'credential:create', 'credential:update', 'tag:read', 'user:delete', 'securityAudit:generate']}
        if path == '/api-keys':
            assert body['expiresAt'] is None and 'workflow:read' in body['scopes'] and 'user:delete' not in body['scopes'], body
            key = 'eyJhbGciOiJIUzI1NiJ9.' + hashlib.sha256(str(self.now).encode()).hexdigest()
            d['keys'].add(key)
            return 200, {'data': {'rawApiKey': key}}
        assert path == '/logout', path
        return 200, {'data': {'loggedOut': True}}

    def ollama_(self, path, body):
        if not self.ollama:
            return 0, 'connection refused'
        if path == '/api/version':
            return 200, {'version': self.ollama_version}
        if path == '/api/tags':
            return 200, {'models': [{'name': m} for m in sorted(self.models)]}
        assert path == '/api/generate' and body['model'] in self.models, (path, body)
        self.pass_(20)
        why = self.answers.get(body['model'])
        return (500, {'error': why}) if why else (200, {'response': '1 2 3', 'eval_count': 60, 'eval_duration': int(2e9)})

    def ollama_stream(self, path, body):
        assert path == '/api/pull', path
        name, size = body['model'], int(MODELS.get(body['model'], 0))
        yield {'status': 'pulling manifest'}
        why = self.ollama_pulls.pop(0) if self.ollama_pulls else ''
        if not size:
            why = 'pull model manifest: file does not exist'
        if why == 'old' and self.ollama_version < '0.50':
            self.ollama_pulls.insert(0, why)
            yield {'error': 'pull model manifest: 412: \n\nThe model you are attempting to pull requires a newer version of Ollama.'}
            return
        for i in range(1, 11):
            self.pass_(20)
            yield {'status': 'pulling 6a0746a1ec1a', 'digest': 'sha256:6a', 'total': size, 'completed': size * i // 10}
            if i == 4 and why == 'reset':
                raise ConnectionResetError('An existing connection was forcibly closed by the remote host')
            if i == 4 and why and why != 'old':
                yield {'error': why}
                return
        self.models.add(name)
        yield {'status': 'success'}

    def fetch(self, url, file, sha256='', tell=lambda done, total: None, wait=time.sleep, tries=6, opener=None):
        self.gets.append(url)
        wait(1)
        self.pass_(60)
        for i in range(3):
            tell(i * 10 ** 8, 2 * 10 ** 8)
        file = Path(file)
        file.parent.mkdir(parents=True, exist_ok=True)
        if 'node-v' in file.name:
            self.have.add('node')                                               # unpacking it is tested apart from this
            self.node = 'v24.11.1'
            (zip_of if file.suffix == '.zip' else tar_of)(file)
        else:
            file.write_bytes(b'MZ')
        return file

    def elevated(self, exe, args, verb='runas', limit=1800):
        self.commands.append('administrator: ' + ' '.join(args))
        return self.uac.pop(0)(self) if self.uac else None

    @contextlib.contextmanager
    def on(self):
        """the app runs on this computer"""
        win, mac = self.system == 'win', self.system == 'mac'
        with contextlib.ExitStack() as s:
            for where, what, how in ((U, 'IS_WIN', win), (U, 'IS_MAC', mac), (S, 'run', self.run_), (S, 'start', self.start), (S, 'end', lambda p: None), (S, 'http', self.http), (P, 'detect', self.path),
                                     (U.Door, 'call', lambda me, *a, **k: self.door(me, *a, **k)), (U, 'fetch', self.fetch), (U, 'signed_by', lambda f, maker: self.signature), (U, 'run_elevated', self.elevated),
                                     (U, 'windows_facts', lambda: dict(self.facts)), (U, 'wsl_version', lambda: self.wsl), (U, 'started', lambda: self.boot), (U, 'port_free', self.port_free), (U, 'port_user', lambda p: self.users.get(int(p), '')),
                                     (U, 'memory', lambda: self.ram * 2 ** 30), (U, 'free', lambda what: self.room[what]), (U, 'awake', lambda: lambda: None), (U.Setup, 'open_after_restart', staticmethod(lambda: self.commands.append('opens after the restart'))),
                                     (S.time, 'sleep', lambda x: None), (shutil, 'which', lambda n, *a, **k: f'/usr/bin/{n}' if n in self.tools else None),
                                     (U, 'inhibit_allowed', lambda: 'systemd-inhibit' in self.tools)):
                s.enter_context(mock.patch.object(where, what, how))
            yield self


class Db:
    """the pipeline's database, as far as the installation asks it"""

    def __init__(self, w):
        self.w = w

    def data(self):
        b = self.w.boxes.get('soar-postgres')
        if self.w.docker != 'ok' or not b or b['state'] != 'running':
            raise S.UserError('The database container (soar-postgres) is not running. Start it on the Docker page.')
        if not self.w.data['roles']:
            raise S.UserError('Database: psql: error: FATAL:  role "soar" does not exist')
        return self.w.data

    @outside('db')
    def rows(self, sql):
        d = self.data()
        for words, answer in (('to_regprocedure', lambda: {'x': d['tables'] == 'new'}), ("to_regclass('soar2.stage')", lambda: {'x': bool(d['tables'])}), ("stage = 'decided' AND NOT", lambda: {'last': d['real'], 'proof': d['state'].get('deploy:proof', {}).get('text')}),
                              ('max(received_at)', lambda: {'at': d['real']})):
            if words in sql:
                return [answer()]
        if 'FROM soar2.stage WHERE stage IN' in sql:
            return [{'stage': s, 'id': i, 'workflow_id': i} for s, i in d['stages'].items() if f"'{s}'" in sql]
        if 'sum(alert_count)' in sql:                                          # what the test alerts of one address became
            mine = sorted((i for i in d['incidents'] if re.search(r'\$' + re.escape(i['ip']) + r'\$', sql)), key=lambda i: int(i['ref'][4:]))
            top = max(mine, key=lambda i: i['risk'] or -1) if mine else {}
            return [{'n': len(mine), 'ref': ', '.join(i['ref'] for i in mine) or None, 'decided': all(i['stage'] == 'decided' for i in mine) if mine else None, 'band': top.get('band'),
                     'risk': top.get('risk'), 'alerts': sum(i['alerts'] for i in mine) or None}]
        if 'FROM soar2.job' in sql:
            return [{'stage': 'enrich', 'error': 'connect ETIMEDOUT'}]
        raise AssertionError('a question nobody expected: ' + sql)

    @outside('db')
    def run(self, sql):
        m = re.search(r"state_set\('(deploy:proof)', \$(q\w+)\$(.+)\$\2\$::jsonb\)", sql)
        assert m, sql
        self.data()['state'][m.group(1)] = json.loads(m.group(3))


class Be(S.Backend):
    """the part of the app that asks the pipeline's database more, and that opens programs"""

    def __init__(self, w):
        super().__init__(HERE)
        self.w, self.db = w, Db(w)

    @outside('db')
    def db_update(self, say=None):
        d = self.db.data()
        for n, f in enumerate(sorted((HERE / 'sql').glob('0*.sql')), 1):
            say(n, 16, f.name)
        if not d['tables']:
            d['stages'], d['ai'] = dict.fromkeys(NAMES, ''), {'triage': 'qwen3:8b', 'fast': 'qwen3.5:4b', 'deep': 'qwen3.5:4b'}
        d['tables'] = 'new'
        self.note_files('sql')
        return 'up to date'

    def note_files(self, what):
        self.db.data()['state']['files:' + what] = self.files_of(what)

    def files_newer(self, what):
        was = self.db.data()['state'].get('files:' + what)
        return bool(was) and was != self.files_of(what)

    def webhook_url(self, host='127.0.0.1'):
        return f"http://{host}:{self.env.get('N8N_PORT')}/webhook/wazuh-alerts-v2"

    def buffer_state(self):
        return {'on': True, 'waiting': 4, 'error': None}

    @outside('db')
    def remove_test_incidents(self):
        self.db.data()['incidents'].clear()
        return 'Removed 1 test incident from the pipeline.'

    def save_webhook_secret(self, secret):
        self.w.data['creds']['c2']['data']['value'] = secret
        self.w.set_env(WAZUH_WEBHOOK_SECRET=secret)
        return True, 'Saved in n8n and in .env.'

    @outside('db')
    def ai_state(self):
        d = self.db.data()
        return {'models': [{'role': r, 'provider': 'ollama', 'base_url': 'http://host.docker.internal:11434', 'model': m, 'enabled': True} for r, m in d['ai'].items()], 'cfg': {}, 'triage_on': d['triage']}

    @outside('db')
    def save_ai(self, on, models, cfg_values):
        d = self.db.data()
        d['triage'], d['ai'] = on, {**d['ai'], **{m['role']: m['model'] for m in models}}
        return 'AI settings saved.'

    def start_docker_desktop(self):
        assert 'docker_app' in self.w.have
        self.w.commands.append('Docker Desktop is opened')
        if self.w.docker == 'off' and self.w.starts:
            self.w.docker_starts()
        return 'Docker Desktop is starting.'

    def restart_docker_desktop(self):
        self.w.commands.append('Docker Desktop is restarted')
        self.w.docker = 'off'
        self.w.docker_starts()
        return 'Docker Desktop was restarted.'

    def start_ollama(self):
        if 'ollama_app' not in self.w.have or self.w.ollama is None:
            raise S.UserError('Ollama was started but does not answer yet.')
        self.w.ollama = True
        return 'Ollama is running.'

    def open_app(self, path):
        self.w.commands.append('opened: ' + Path(path).name)


class Run(U.Setup):
    def __init__(self, w, want):
        self.w = w
        super().__init__(w.be, want, w.hear)

    def clock(self):
        return self.w.now

    def wait(self, seconds):
        super().wait(0)
        self.w.pass_(seconds)

    def ollama_stream(self, path, body, timeout=180):
        for x in self.w.ollama_stream(path, body):
            self.wait(0)
            yield x


def zip_of(file, name='node-v24.11.1-win-x64', what=b'MZ node'):
    with zipfile.ZipFile(file, 'w') as z:
        z.writestr(name + '/README.md', 'x')
        z.writestr(name + '/node.exe', what)
    return file


def tar_of(file, name=None, what=b'\x7fELF node'):
    name = name or Path(file).name[:-7]
    with tarfile.open(file, 'w:gz') as t:
        for n, b in ((name + '/README.md', b'x'), (name + '/bin/node', what)):
            i = tarfile.TarInfo(n)
            i.size = len(b)
            t.addfile(i, io.BytesIO(b))
    return file


class Way(unittest.TestCase):
    """whole installations"""

    def world(self, *a, **k):
        w = World(*a, **k)
        cm = w.on()
        cm.__enter__()
        self.addCleanup(cm.__exit__, None, None, None)
        return w

    def finished(self, w, stop=None, skip=()):
        self.assertIsNone(stop, f'{stop}\n{getattr(stop, "said", "")}\n' + '\n'.join(w.texts('log')[-30:]))
        self.assertEqual({k: v for k, v in w.states().items() if v != 'ok'}, {k: 'skip' for k in skip})
        self.assertEqual(w.n8n_state(), 'ok')
        self.assertEqual(w.data['incidents'], [])
        self.assertIsNone(w.setup.noted('running'))
        self.assertTrue(w.setup.noted('done'))
        self.quiet(w)

    def quiet(self, w):
        """nothing that opens a door stands in what the app writes or shows"""
        e = w.env()
        secret = [ME['password'], *(e[k] for k in (*U.Setup.SECRETS, 'REDIS_PASSWORD', 'WAZUH_WEBHOOK_SECRET') if e.get(k)), *(w.data or {}).get('keys', ())]
        log = (P.state_dir() / 'deploy.log').read_text(encoding='utf-8') + (P.state_dir() / 'deploy.json').read_text(encoding='utf-8') + json.dumps([[a, {k: str(v) for k, v in b.items()}] for a, b in w.told])
        for x in secret:
            self.assertNotIn(x, log)

    def stops(self, stop, title, *words):
        self.assertIsInstance(stop, U.Stop, title)
        self.assertIn(title, stop.title)
        self.assertTrue(stop.step)
        everything = ' '.join([stop.text, *stop.do, stop.command, *stop.link, stop.said, *(a[0] for a in stop.answers)])
        for x in words:
            self.assertIn(x, everything)
        return stop

    def test_a_computer_with_nothing(self):
        w = self.world(new=True)
        self.finished(w, w.run())
        self.assertEqual(len(w.did('docker pull')), 3)
        self.assertTrue(w.did('docker desktop installer.exe install --user --quiet --accept-license'))
        self.assertEqual(w.models, set(MODELS))
        self.assertTrue(w.data['triage'])
        self.assertEqual(w.data['owner']['email'], ME['email'])
        self.assertIn('4 test alerts became 2 incidents (INC-1, INC-2), rated REVIEW', dict(w.told[-1][1] if w.told[-1][0] == 'step' else {}, **w.data['state']['deploy:proof'])['text'])
        self.assertEqual([x.name for x in (P.state_dir() / 'downloads').iterdir() if x.suffix != '.gz'], [], 'the installers are deleted again')
        self.assertTrue(any('of 2 parts' in x for x in w.texts()))
        self.assertTrue(any(re.match(r'Downloading the AI model qwen3:8b: 523 MB of 5\.2 GB', x) for x in w.texts()), w.texts()[-40:])
        # and once more: it looks, and changes nothing
        w.commands, w.gets, w.told = [], [], []
        self.finished(w, w.run())
        for word in ('pull', ' up ', 'make-env', 'tune.js', 'deploy.js', 'installer', 'restart', 'psql'):
            self.assertEqual(w.did(word), [], word)
        self.assertEqual(w.gets, [])
        d = w.setup.look()
        self.assertTrue(d['done'] and not d['update'] and not d['new'])
        self.assertEqual([s['id'] for s in d['steps']], [s[0] for s in U.STEPS])
        self.assertEqual(w.setup.downloads('both'), [])

    def test_looking_changes_nothing(self):
        w = self.world(new=True)
        s = Run(w, {})
        d = s.look()
        self.assertEqual([(x['id'], x['state']) for x in d['steps']][:5], [('programs', 'todo'), ('docker', 'wait'), ('keys', 'todo'), ('size', 'todo'), ('images', 'wait')])
        self.assertTrue(d['new'] and not d['done'])
        self.assertIn('Docker Desktop and Node.js are missing', d['steps'][0]['text'])
        self.assertEqual([x[0] for x in s.downloads('both')], ['Docker Desktop', 'Node.js', 'the containers', 'Ollama', 'the model qwen3.5:4b', 'the model qwen3:8b'])
        self.assertEqual([x[0] for x in s.downloads('none')], ['Docker Desktop', 'Node.js', 'the containers'])
        self.assertAlmostEqual(dict(s.downloads('both'))['the model qwen3:8b'], 5.23, 2)
        self.assertFalse((HERE / 'stack' / '.env').exists())
        self.assertEqual([c for c in w.commands if not re.match('node --version|docker (version|compose version|context|ps|volume ls)', c)], [])

    # ── Windows ──
    def test_windows_gets_its_linux_part(self):
        w = self.world(new=True)
        w.wsl, w.facts = None, dict(FACTS, hyper=False, firmware=True, part=2)
        s = self.stops(w.run(), 'Windows needs one more part for Docker', 'Switch it on', 'It runs "wsl --install --no-distribution"')
        self.assertEqual(w.did('administrator'), [], 'not without asking')
        s = self.stops(w.press(s, 'Switch it on'), 'Windows did not get the permission', 'Ask again')

        def agrees(w):
            w.facts['part'] = 1
            return 3010
        w.uac = [agrees]
        s = self.stops(w.press(s, 'Ask again'), 'Windows has to restart once', 'Restart now')
        self.assertEqual(w.did('shutdown'), [])
        s = self.stops(w.press(s, 'Restart now'), 'Windows restarts in a few seconds')
        self.assertTrue(w.did('shutdown.exe /r /t 10') and w.did('opens after the restart'))
        self.assertTrue(w.setup.noted('running'))
        self.stops(w.run(), 'Windows has to restart once')                       # "try again" does not help before that
        self.assertEqual(len(w.did('administrator')), 2)
        w.wsl, w.facts, w.boot = (2, 7, 8), dict(FACTS), time.time() + 1
        w.restart_app()
        self.finished(w, w.run())
        self.assertIsNone(w.setup.noted('wsl_on'))

    def test_only_the_part_from_the_store_is_missing(self):
        w = self.world(new=True)
        w.wsl = None

        def agrees(w):
            w.wsl = (2, 7, 8)
            return 0
        w.uac = [agrees]
        self.finished(w, w.run(yes=('wsl',)))                                    # no restart for that

    def test_windows_still_lacks_it_after_the_restart(self):
        w = self.world(new=True)
        w.wsl, w.facts = None, dict(FACTS, hyper=False, firmware=True, part=2)
        Run(w, {}).note(wsl_on=time.time() - 600)
        w.boot = time.time() - 60
        w.uac = [lambda w: 0, lambda w: 1]
        s = self.stops(w.run(yes=('wsl',)), 'Windows could not switch on WSL', 'still not there after the restart')
        self.stops(w.press(s, 'Try again'), 'Windows could not switch on WSL', 'code 1')

    def test_windows_with_an_old_linux_part(self):
        w = self.world(new=True)
        w.wsl = (2, 0, 9)
        s = self.stops(w.run(), 'Windows needs one more part', 'too old', 'Update it', 'wsl --update')

        def agrees(w):
            w.wsl = (2, 7, 8)
            return 0
        w.uac = [agrees]
        self.finished(w, w.press(s, 'Update it'))

    def test_it_is_switched_on_but_windows_was_not_restarted(self):
        w = self.world(new=True)
        w.facts = dict(FACTS, hyper=False, firmware=True, part=1)
        self.stops(w.run(), 'Windows has to restart once')
        self.assertEqual(w.did('administrator'), [])
        w.boot = time.time() + 1                                                # restarted, and it still does not run: now it is switched on from here
        self.stops(w.run(), 'Windows needs one more part')

    def test_computers_that_cannot(self):
        for facts, title in ((dict(FACTS, hyper=False, firmware=False), 'Virtualization is switched off'), (dict(FACTS, server=True), 'does not run on Windows Server'), (dict(FACTS, build=17763), 'This Windows is too old')):
            w = self.world(new=True)
            w.facts = facts
            self.stops(w.run(), title)
            self.assertEqual([x for x in w.gets if 'docker' in x], [])
        w = self.world(new=True)
        w.facts = dict.fromkeys(FACTS, None)
        w.facts.update(build=26100, server=False)                               # Windows says nothing about itself: try
        self.finished(w, w.run())
        w = self.world(new=True)
        w.facts = dict(FACTS, arm=True)
        self.finished(w, w.run())
        self.assertTrue([x for x in w.gets if '/arm64/' in x])
        w = self.world(new=True)
        w.room['docker'] = 3.0
        self.stops(w.run(), 'Not enough free space', 'Docker Desktop needs about 8 GB')

    def test_docker_desktop_wants_its_own_window(self):
        w = self.world(new=True)
        w.quiet = False

        def you(w, stop):
            if 'Docker' in stop.title:
                w.after(120, lambda: (w.have.update({'docker', 'docker_app'}), setattr(w, 'docker', 'off')))
            else:
                self.assertIn('Go on without AI', dict(stop.answers))
                w.after(60, lambda: (w.have.add('ollama_app'), setattr(w, 'ollama', True)))
        w.sees = you
        self.finished(w, w.run())
        self.assertEqual(w.did('opened: '), ['opened: Docker Desktop Installer.exe', 'opened: OllamaSetup.exe'])
        self.assertEqual([bool(d['stop']) for what, d in w.told if what == 'hold'], [True, False, True, False])

    def test_a_download_that_is_not_from_its_maker(self):
        w = self.world(new=True)
        w.signature = 'its signature is HashMismatch'
        self.stops(w.run(), 'The download is not what Docker published', 'HashMismatch')
        self.assertEqual(w.did('installer'), [])
        self.assertEqual(list((P.state_dir() / 'downloads').glob('*.exe')), [])

    def test_without_the_licence_the_installer_asks_itself(self):
        w = self.world(new=True)
        self.finished(w, w.run(bare=True, ai='none', **ME), skip=('ai',))
        self.assertTrue(w.did('installer.exe install --user --quiet'))
        self.assertEqual(w.did('--accept-license'), [])

    # ── Docker ──
    def test_docker_is_started(self):
        w = self.world()
        w.docker = 'off'
        self.finished(w, w.run())
        self.assertTrue(w.did('Docker Desktop is opened'))

    def test_docker_never_gets_ready(self):
        w = self.world()
        w.docker, w.starts = 'off', 0
        s = self.stops(w.run(), 'Docker Desktop does not get ready', 'nested virtualization')
        w.starts = 40
        self.finished(w, w.press(s, 'Restart Docker Desktop'))

    def test_docker_hangs(self):
        w = self.world()
        w.docker = 'hangs'
        s = self.stops(w.run(), 'Docker does not answer', 'Restart Docker Desktop')
        self.assertEqual(w.did('is restarted'), [], 'not without asking: other projects run in it, too')
        self.finished(w, w.press(s, 'Restart Docker Desktop'))
        w = self.world()
        w.docker = 'hangs'
        w.after(50, lambda: setattr(w, 'docker', 'ok'))                         # it was only busy
        self.finished(w, w.run())
        self.assertEqual(w.did('is restarted'), [])

    def test_docker_hangs_in_the_middle(self):
        """the containers run: that nobody can say so is no reason to give them other ports"""
        for ask in ('there_start', 'do_start', 'find_ports'):
            w = self.world()
            self.finished(w, w.run())
            w.boxes['soar-n8n']['state'] = 'exited'
            real, once = getattr(Run, ask), []

            def hangs(me, *a):
                if not once:
                    once.append(1)
                    w.docker = 'hangs'
                    w.after(80, lambda: setattr(w, 'docker', 'ok'))
                return real(me, *a)
            w.restart_app()
            with mock.patch.object(Run, ask, hangs):
                self.finished(w, w.run(bare=True))
            self.assertEqual((w.env()['N8N_PORT'], w.env()['PG_PORT']), ('5678', '5432'), ask)

    def test_a_look_does_not_wait_for_a_docker_that_hangs(self):
        w = self.world()
        self.finished(w, w.run())
        w.docker, t0 = 'hangs', w.now
        d = Run(w, {}).look()
        self.assertEqual([x['state'] for x in d['steps']][:5], ['ok', 'todo', 'ok', 'ok', 'wait'])
        self.assertLess(w.now - t0, 30)

    def test_docker_is_paused(self):
        w = self.world()
        w.docker = 'paused'
        w.sees = lambda w, stop: w.after(30, lambda: setattr(w, 'docker', 'ok'))
        self.finished(w, w.run())

    def test_docker_with_windows_containers(self):
        w = self.world()
        w.docker = 'windows'
        self.finished(w, w.run())
        self.assertTrue(w.did('docker desktop engine use linux'))

    def test_docker_of_somebody_else(self):
        w = self.world()
        w.docker = 'forbidden'
        self.stops(w.run(), 'This user may not use Docker yet', 'net localgroup docker-users')
        w = self.world('linux')
        w.docker = 'forbidden'
        self.stops(w.run(), 'This user may not use Docker yet', 'sudo usermod -aG docker $USER')

    def test_docker_on_another_computer(self):
        for where, name in (('ssh://me@build.example.com', 'build.example.com'), ('tcp://10.0.0.9:2375', '10.0.0.9:2375')):
            w = self.world()
            w.where = where
            self.stops(w.run(), 'Docker is set to another computer', name, 'docker context use desktop-linux')
            self.assertEqual(w.did('compose up'), [])
        for where in ('unix:///var/run/docker.sock', 'tcp://localhost:2375', 'tcp://127.0.0.1:2375'):
            w = self.world()
            w.where = where
            self.finished(w, w.run())

    def test_docker_is_old(self):
        w = self.world()
        w.compose = '2.17.3'
        self.stops(w.run(), 'This Docker is too old', '2.17.3', '2.20.2')
        w = self.world('linux')
        w.compose = ''
        self.stops(w.run(), 'Docker Compose is missing', 'apt install docker-compose')

    # ── sizes, downloads, ports ──
    def test_too_little_memory(self):
        w = self.world()
        w.mem = 2 * 2 ** 30
        self.stops(w.run(), 'This computer could not be measured', 'only 2.0 GiB')

    def test_the_project_moved_to_a_smaller_computer(self):
        w = self.world()
        self.finished(w, w.run())
        w.mem, w.cpus, w.told = 8 * 2 ** 30, 4, []
        self.assertIn('made for a bigger computer', next(x['text'] for x in Run(w, {}).look()['steps'] if x['id'] == 'size'))
        self.finished(w, w.run(bare=True))
        self.assertEqual(w.env()['N8N_CPUS'], '2')

    def test_a_newer_version_needs_more_settings(self):
        w = self.world()
        self.finished(w, w.run())
        e = w.env()
        before = e.pop('N8N_PAYLOAD_SIZE_MAX_MB')
        S.write_private(HERE / 'stack' / '.env', '\n'.join(f'{k}={v}' for k, v in e.items()))
        w.commands = []
        self.finished(w, w.run(bare=True))
        self.assertEqual(w.did('tune.js'), ['node tune.js --again'])
        self.assertEqual(w.env()['N8N_PAYLOAD_SIZE_MAX_MB'], before)

    def test_downloads_that_break_off(self):
        w = self.world()
        w.pulls = ['reset', 'tls', '', 'reset']
        self.finished(w, w.run())
        self.assertTrue(any('Next try in 5 s; what has arrived stays' in x for x in w.texts()))
        w = self.world()
        w.pulls = ['tls'] * 50
        s = self.stops(w.run(), 'Docker does not reach its download server', 'TLS handshake timeout')
        w.pulls = []
        self.finished(w, w.press(s, 'Try again'))

    def test_downloads_that_cannot_work(self):
        for why, title in (('limit', 'Docker Hub gives this connection nothing more'), ('disk', 'The disk is full'), ('name', 'Docker Hub does not know this version')):
            w = self.world()
            w.pulls = [why] * 3
            self.stops(w.run(), title)
            self.assertEqual(len(w.did('docker pull')), 1, 'trying again does not help')
        w = self.world()
        w.room['docker'] = 2.0
        self.stops(w.run(), 'Not enough free space', 'What the containers are made of')

    def test_taken_ports(self):
        w = self.world()
        w.ports = {5678, 5679, 5432}
        self.finished(w, w.run())
        self.assertEqual((w.env()['N8N_PORT'], w.env()['PG_PORT'], w.env()['WEBHOOK_URL']), ('5680', '5433', 'http://localhost:5680/'))
        # free when the passwords were made, taken when the containers start
        w = self.world()
        Run(w, {}).do_keys()
        w.ports, w.users = {5678}, {5678: 'node'}
        self.finished(w, w.run())
        self.assertEqual((w.env()['N8N_PORT'], w.env()['WEBHOOK_URL']), ('5679', 'http://localhost:5679/'))
        self.assertTrue(any('port 5678 is in use by "node": n8n gets 5679' in x for x in w.texts('log')))

    def test_a_port_only_docker_knows_about(self):
        w = self.world()
        w.ports = {5678}
        with mock.patch.object(U, 'port_free', lambda p: True):
            Run(w, {}).do_keys()
            w.set_env(N8N_PORT='5678', WEBHOOK_URL='http://localhost:5678/')
            self.finished(w, w.run())
        self.assertEqual((w.env()['N8N_PORT'], w.env()['PG_PORT']), ('5679', '5432'))

    def test_the_port_wazuh_knows_is_not_changed_without_asking(self):
        w = self.world()
        self.finished(w, w.run())
        w.boxes['soar-n8n']['state'] = 'exited'
        w.ports, w.users = {5678}, {5678: 'com.docker.backend'}
        s = self.stops(w.run(bare=True), 'n8n cannot use its port 5678', 'by another program', 'Wazuh', 'Use 5679')
        self.assertEqual(w.env()['N8N_PORT'], '5678')
        self.finished(w, w.press(s, 'Use 5679', bare=True))
        self.assertEqual(w.env()['N8N_PORT'], '5679')

    def test_somebody_elses_container_has_our_name(self):
        w = self.world()
        w.foreign = {'soar-n8n': 'running'}
        s = self.stops(w.run(), 'Another container is called soar-n8n', 'Nothing is deleted')
        self.assertEqual(w.foreign, {'soar-n8n': 'running'})
        self.finished(w, w.press(s, 'Put it aside'))
        self.assertRegex(' '.join(w.foreign), r'^soar-n8n-old-\d+$')

    def test_windows_line_endings(self):
        w = self.world()
        f = HERE / 'stack' / 'initdb' / '01-roles.sh'
        f.write_bytes(f.read_bytes().replace(b'\r\n', b'\n').replace(b'\n', b'\r\n'))
        self.finished(w, w.run())
        self.assertNotIn(b'\r', f.read_bytes())

    def test_a_first_start_that_was_cut_short(self):
        """the database was made without its users: an empty volume gets them only once"""
        w = self.world()
        self.finished(w, w.run())
        w.data.update(roles={}, key='', owner=None, keys=set(), flows={}, creds={}, tables='', stages={}, state={})
        (HERE / 'stack' / '.n8n-api-key').unlink()
        w.boxes['soar-n8n']['state'] = 'exited'
        self.finished(w, w.run())
        self.assertTrue(w.did('psql -X -q -U postgres'))

    def test_n8n_does_not_start(self):
        w = self.world()
        w.n8n_takes = 1e5
        self.stops(w.run(), 'n8n does not start', 'n8n ready on')

    # ── an installation from before ──
    def test_old_data_and_new_passwords(self):
        """the folder was cloned again, and the data of the last time is still in Docker"""
        w = self.world()
        self.finished(w, w.run())
        key = w.data['key']
        for f in ('.env', '.n8n-api-key'):
            (HERE / 'stack' / f).unlink()
        w.boxes = {}
        w.data['real'] = '2026-12-01 10:00'
        w.restart_app()
        self.finished(w, w.run())
        self.assertEqual(w.env()['N8N_ENCRYPTION_KEY'], key, 'the saved accounts in n8n can only be read with the old one')
        self.assertEqual(w.data['roles']['soar'], w.env()['SOAR_DB_PASSWORD'])
        self.assertEqual(w.data['creds']['c1']['data']['password'], w.env()['SOAR_DB_PASSWORD'], 'the workflows know it, too')
        self.assertEqual(len(w.data['flows']), 4)

    def test_cloned_again_while_its_containers_run(self):
        """the folder was cloned again, and the containers of the last time still run: they keep their port and address, as Wazuh sends to them"""
        w = self.world()
        w.ports = {5678}                                                        # another program had it at the first installation
        self.finished(w, w.run())
        w.set_env(N8N_BIND='0.0.0.0')                                           # Wazuh runs on another machine
        self.finished(w, w.run(bare=True))
        self.assertEqual((w.boxes['soar-n8n']['env']['N8N_PORT'], w.boxes['soar-n8n']['env']['N8N_BIND']), ('5679', '0.0.0.0'))
        w.ports = set()                                                         # that program is gone now: 5678 is free again
        for f in ('.env', '.n8n-api-key'):
            (HERE / 'stack' / f).unlink()
        w.data['real'] = '2026-12-01 10:00'
        w.restart_app()
        self.finished(w, w.run())
        e = w.env()
        self.assertEqual((e['N8N_PORT'], e['N8N_BIND'], e['WEBHOOK_URL'], e['PG_PORT'], e['PG_BIND']), ('5679', '0.0.0.0', 'http://localhost:5679/', '5432', '127.0.0.1'))
        self.assertEqual(w.boxes['soar-n8n']['env']['N8N_PORT'], '5679')
        self.assertTrue(any('keep their ports: N8N_BIND=0.0.0.0, N8N_PORT=5679, PG_BIND=127.0.0.1, PG_PORT=5432' in x for x in w.texts('log')), w.texts('log'))

    def test_old_data_without_a_real_alert(self):
        w = self.world()
        self.finished(w, w.run())
        for f in ('.env', '.n8n-api-key'):
            (HERE / 'stack' / f).unlink()
        w.boxes = {}
        w.data['state'].pop('deploy:proof')
        w.restart_app()
        s = self.stops(w.run(), 'The secret for Wazuh is another one in n8n', 'Make a new one')
        self.finished(w, w.press(s, 'Make a new one'))
        self.assertTrue(w.setup.noted('new_secret'))

    def test_it_already_runs_from_another_folder(self):
        w = self.world()
        self.finished(w, w.run())
        other = w.move_away()
        s = self.stops(w.run(), 'There is already a SOAR on this computer', str(other), 'Move it here')
        self.assertFalse((HERE / 'stack' / '.env').exists())
        self.finished(w, w.press(s, 'Move it here'))
        self.assertEqual((HERE / 'stack' / '.env').read_text(), (other / '.env').read_text())
        self.assertEqual(w.boxes['soar-postgres']['folder'], str(HERE / 'stack'), 'the old folder can be deleted now')
        self.assertEqual(len(w.data['keys']), 1, 'the key moved, too')

    # ── the account ──
    def test_what_n8n_would_not_take(self):
        for me, words in (({'email': 'sam', 'password': ME['password']}, 'e-mail'), ({'email': ME['email'], 'password': 'short'}, '8 characters'), ({'email': '', 'password': ''}, 'e-mail')):
            w = self.world()
            s = self.stops(w.run(bare=True, ai='none', **me), 'Your account in n8n', words)
            self.assertEqual(s.ask, 'account')
            self.assertIsNone(w.data['owner'])
        self.finished(w, w.run(bare=True, ai='none', **ME), skip=('ai',))

    def test_an_account_that_is_already_there(self):
        w = self.world()
        self.finished(w, w.run())
        (HERE / 'stack' / '.n8n-api-key').unlink()
        w.restart_app()
        s = self.stops(w.run(bare=True), 'Sign in to n8n once', 'I forgot the password')
        self.assertEqual(s.ask, 'signin')
        s = self.stops(w.run(bare=True, email=ME['email'], password='Wrong-Password-1'), 'n8n did not accept this')
        w.data['owner']['mfa'] = '123456'
        s = self.stops(w.run(bare=True, **ME), 'The code of your second factor')
        self.assertEqual(s.ask, 'code')
        self.stops(w.run(bare=True, code='999999', **ME), 'The code of your second factor', 'did not accept this code')
        self.finished(w, w.run(bare=True, code='123 456', **ME))

    def test_a_forgotten_password(self):
        w = self.world()
        self.finished(w, w.run())
        (HERE / 'stack' / '.n8n-api-key').unlink()
        s = self.stops(w.run(bare=True), 'Sign in to n8n once')
        s = self.stops(w.press(s, 'I forgot the password', bare=True), 'Set a new e-mail and password', 'Workflows, saved accounts and settings stay')
        self.assertEqual(s.ask, 'account')
        self.assertTrue(w.data['owner'])
        s = self.stops(w.press(s, 'Set the new account', bare=True, email='kim@example.com', password='weak'), 'Set a new e-mail and password', '8 characters')
        self.assertTrue(w.data['owner'], 'nothing is emptied before the new one can be made')
        self.finished(w, w.press(s, 'Set the new account', bare=True, email='kim@example.com', password='Another-Horse-8'))
        self.assertEqual(w.data['owner']['email'], 'kim@example.com')
        self.assertEqual(len(w.data['flows']), 4)

    # ── workflows and the proof ──
    def test_building_the_workflows_fails(self):
        w = self.world()
        w.deploys = ['n8n answered 503']
        self.finished(w, w.run())
        w = self.world()
        w.deploys = ['n8n answered 503'] * 2
        s = self.stops(w.run(), 'The workflows could not be built in n8n', 'n8n answered 503')
        self.assertEqual(s.page, 'Docker')
        self.finished(w, w.press(s, 'Try again'))

    def test_a_secret_in_what_a_program_says(self):
        w = self.world()
        Run(w, {}).do_keys()
        w.deploys = ['connect as soar with ' + w.env()['SOAR_DB_PASSWORD']] * 2
        s = self.stops(w.run(), 'The workflows could not be built in n8n', '(hidden)')
        self.assertNotIn(w.env()['SOAR_DB_PASSWORD'], s.said)
        self.quiet(w)

    def test_the_test_alerts_do_not_come_through(self):
        w = self.world()
        w.rates = False
        s = self.stops(w.run(), 'The test alerts did not come through', 'enrich: connect ETIMEDOUT')
        self.assertEqual(s.page, 'Health')
        w.rates = True
        self.finished(w, w.press(s, 'Try again'))

    def test_no_test_where_it_would_be_heard(self):
        w = self.world()
        w.slack = 'C0123456789'
        self.finished(w, w.run(), skip=('proof',))
        self.assertEqual(w.data['alerts'], 0)
        w.data['real'] = '2026-12-01 10:00'
        w.told = []
        self.finished(w, w.run())

    def test_files_that_are_newer(self):
        """after "git pull\""""
        w = self.world()
        self.finished(w, w.run())
        f, g, c = HERE / 'sql' / '016_buffer.sql', HERE / 'workflows' / 'deploy.js', HERE / 'stack' / 'docker-compose.yml'
        before = {x: x.read_bytes() for x in (f, g, c)}
        self.addCleanup(lambda: [x.write_bytes(b) for x, b in before.items()])
        f.write_bytes(before[f].replace(b'\r\n', b'\n').replace(b'\n', b'\r\n'))
        self.assertFalse(Run(w, {}).look()['update'], 'other line endings are no other file')
        f.write_bytes(before[f] + b'\n-- new\n')
        g.write_bytes(before[g] + b'\n// new\n')
        c.write_bytes(before[c] + b'\n# new\n')
        d = Run(w, {}).look()
        self.assertEqual([x['id'] for x in d['steps'] if x['state'] == 'old'], ['start', 'database', 'workflows'])
        self.assertTrue(d['done'] and d['update'])
        w.commands = []
        self.finished(w, w.run(bare=True))
        self.assertTrue(w.did('compose up -d') and w.did('deploy.js'))
        self.assertFalse(Run(w, {}).look()['update'])

    # ── the AI ──
    def test_one_small_model(self):
        w = self.world()
        self.finished(w, w.run(bare=True, ai='small', **ME))
        self.assertEqual(w.models, {'qwen3.5:4b'})
        self.assertEqual(set(w.data['ai'].values()), {'qwen3.5:4b'})
        w.told = []
        self.finished(w, w.run(bare=True))                                      # it stays with what was chosen
        self.assertEqual(w.models, {'qwen3.5:4b'})
        self.finished(w, w.run())
        self.assertEqual(w.data['ai']['triage'], 'qwen3:8b')

    def test_without_ai(self):
        w = self.world()
        w.ollama = False
        self.finished(w, w.run(bare=True, ai='none', **ME), skip=('ai',))
        self.assertEqual(w.did('ollamasetup'), [])
        self.assertFalse(w.data['triage'] or w.ollama)
        w = self.world()
        w.models = set(MODELS)                                                  # the models are here from something else, so the pipeline switches it on by itself
        self.finished(w, w.run(bare=True, ai='none', **ME), skip=('ai',))
        self.assertFalse(w.data['triage'])

    def test_a_model_that_arrives_in_pieces(self):
        w = self.world()
        w.ollama_pulls = ['reset', 'reset', 'max retries exceeded: unexpected EOF', '', 'reset']
        self.finished(w, w.run())
        w = self.world()
        w.ollama_pulls = ['Get "https://registry.ollama.ai/v2/": dial tcp: lookup registry.ollama.ai: no such host'] * 99
        with mock.patch.object(w, 'ollama_stream', lambda path, body: iter([{'error': w.ollama_pulls[0]}])):
            s = self.stops(w.run(), 'The AI model could not be downloaded', 'no such host')
        self.finished(w, w.press(s, 'Go on without AI'), skip=('ai',))
        self.assertFalse(w.data['triage'])

    def test_ollama_is_old(self):
        w = self.world()
        w.ollama_pulls = ['old']
        s = self.stops(w.run(), 'Your Ollama is too old for this model', 'Update Ollama')
        self.assertEqual(w.did('ollamasetup'), [])
        self.finished(w, w.press(s, 'Update Ollama'))
        self.assertTrue(w.did('ollamasetup.exe /VERYSILENT'))

    def test_the_containers_do_not_reach_ollama(self):
        w = self.world()
        w.reach = False
        s = self.stops(w.run(), 'The containers do not reach Ollama', 'ECONNREFUSED', 'firewall')
        self.finished(w, w.press(s, 'Go on without AI'), skip=('ai',))
        w = self.world('linux')
        w.reach = False
        s = self.stops(w.run(), 'The containers do not reach Ollama', 'ListenStream=172.17.0.1:11434', 'the network still does not reach Ollama')
        w.reach = True
        self.finished(w, w.press(s, 'Try again'))

    def test_ollama_and_its_models_are_here_already(self):
        """the first deploy of the workflows switches the AI on by itself then. Whether n8n reaches Ollama from inside its container is still checked, once:
        on Linux it does not by itself"""
        w = self.world('linux')
        w.models.update(MODELS)
        w.reach = False
        s = self.stops(w.run(), 'The containers do not reach Ollama', 'ListenStream=172.17.0.1:11434')
        self.assertTrue(w.data['triage'], 'the deploy had switched it on')
        w.reach = True
        self.finished(w, w.press(s, 'Try again'))
        self.assertTrue(w.setup.noted('ai_speed'))
        w.reach = False
        self.assertEqual({x['id']: x['state'] for x in Run(w, {}).look()['steps']}['ai'], 'ok', 'after the first run, what was checked counts')

    def test_a_model_that_is_too_big(self):
        w = self.world()
        w.answers = {'qwen3:8b': 'model requires more system memory (6.1 GiB) than is available (3.2 GiB)'}
        s = self.stops(w.run(), 'The model qwen3:8b does not work here', 'too little free memory', 'Use the small model')
        self.assertFalse(w.data['triage'], 'it is not switched on before it works')
        self.finished(w, w.press(s, 'Use the small model'))
        self.assertEqual(set(w.data['ai'].values()), {'qwen3.5:4b'})

    def test_ollama_is_closed(self):
        w = self.world()
        self.finished(w, w.run())
        w.ollama, w.told = False, []
        self.finished(w, w.run(bare=True))
        self.assertTrue(w.ollama)
        w.ollama, w.told = None, []                                             # and does not start
        s = self.stops(w.run(bare=True), 'Ollama does not start')
        self.finished(w, w.press(s, 'Go on without AI', bare=True), skip=('ai',))
        self.assertTrue(w.data['triage'], 'it stays switched on for the day Ollama is back')

    def test_no_room_for_the_models(self):
        w = self.world()
        w.room['models'] = 4.0
        self.assertIn('AI models', self.stops(w.run(), 'Not enough free space').text)

    # ── the other systems ──
    def test_mac(self):
        w = self.world('mac', new=True)

        def you(w, stop):
            if 'Docker' in stop.title:
                w.after(300, lambda: (w.have.update({'docker', 'docker_app'}), setattr(w, 'docker', 'off'), w.docker_starts(60)))
            else:
                w.after(60, lambda: (w.have.add('ollama_app'), setattr(w, 'ollama', True)))
        w.sees = you
        with mock.patch.object(U.platform, 'machine', lambda: 'arm64'):
            self.finished(w, w.run())
        self.assertTrue([x for x in w.gets if x.endswith('node-v24.11.1-darwin-arm64.tar.gz')])
        self.assertEqual(w.did('sudo'), [])

    def test_linux(self):
        w = self.world('linux', new=True)
        seen = []

        def you(w, stop):
            seen.append(stop.command.split(' ')[0] + ' ' + stop.title)
            if 'Install Docker' in stop.title:
                w.after(300, lambda: (w.have.add('docker'), setattr(w, 'docker', 'forbidden')))
            elif 'Start Docker' in stop.title:
                w.after(10, lambda: setattr(w, 'docker', 'ok'))
            else:
                w.after(60, lambda: (w.have.add('ollama_app'), setattr(w, 'ollama', True)))
        w.sees = you
        with mock.patch.object(U.platform, 'machine', lambda: 'x86_64'):
            s = self.stops(w.run(), 'This user may not use Docker yet', 'Then sign out of the computer and in again')
            w.docker = 'off'
            self.finished(w, w.press(s, 'Try again'))
        self.assertEqual(seen, ['curl Install Docker', 'sudo Start Docker', 'curl Install Ollama'])

    def test_linux_without_curl(self):
        """a new Ubuntu desktop may have no curl, and the installers of Docker and Ollama need it: it is installed first, once"""
        w = self.world('linux', new=True)
        w.tools = {'apt-get'}
        seen = []

        def you(w, stop):
            seen.append(stop.command)
            if 'Install Docker' in stop.title:
                w.after(300, lambda: (w.have.add('docker'), w.tools.add('curl')))
            else:
                w.after(60, lambda: (w.have.add('ollama_app'), setattr(w, 'ollama', True)))
        w.sees = you
        with mock.patch.object(U.platform, 'machine', lambda: 'x86_64'):
            self.finished(w, w.run())
        self.assertEqual(seen, ['sudo apt-get install -y curl && curl -fsSL https://get.docker.com | sudo sh && sudo usermod -aG docker $USER', 'curl -fsSL https://ollama.com/install.sh | sh'])
        w.tools = set()
        self.assertEqual(U.with_curl('curl x | sh'), 'curl x | sh', 'without a package manager it is up to you')

    # ── the way it runs ──
    def test_stop_in_the_middle(self):
        for word in ('docker pull', 'compose up', 'deploy.js', 'docker version'):
            w = self.world()
            real = w.run_

            def run(cmd, *a, **k):
                if word in ' '.join(re.split(r'[\\/]', str(c))[-1] for c in cmd):
                    w.setup.halt.set()
                return real(cmd, *a, **k)
            with mock.patch.object(S, 'run', run), mock.patch.object(w, 'run_', run), self.assertRaises(U.Halted):
                w.run()
            self.assertEqual(w.told[-1][1]['text'], 'stopped by you')
            self.assertTrue(w.setup.noted('running'), 'the next start of the app offers to go on')
            w.told = []
            self.finished(w, w.run())

    def test_stop_during_the_test_alerts(self):
        w = self.world()
        real = Db.rows

        def rows(me, sql):
            if 'sum(alert_count)' in sql and w.data['incidents']:
                w.setup.halt.set()
            return real(me, sql)
        with mock.patch.object(Db, 'rows', rows), self.assertRaises(U.Halted):
            w.run()
        self.assertEqual(w.data['incidents'], [], 'they are removed all the same')
        self.assertNotIn('deploy:proof', w.data['state'])
        w.told = []
        self.finished(w, w.run())

    def test_the_test_alerts_become_one_or_two_incidents(self):
        """two where test addresses count as private (a new installation), one where they count as public: the test waits for all of them"""
        for split, n in ((True, 2), (False, 1)):
            w = self.world()
            w.split = split
            self.finished(w, w.run())
            text, refs = w.data['state']['deploy:proof']['text'], r'INC-\d+, INC-\d+' if n == 2 else r'INC-\d+'
            self.assertRegex(text, rf"^4 test alerts became {'2 incidents' if n == 2 else 'one incident'} \({refs}\), rated REVIEW after \d+ s\. They are removed again$")
            self.assertLess(int(re.search(r'after (\d+) s', text).group(1)), 30, 'it did not wait for one that never comes')

    def test_one_test_alert_is_not_accepted(self):
        """the others are: the second try comes from another address. Else it would count their alerts as its own, end too early, and the late ones would stay as an incident"""
        w = self.world()
        n8n_, refused, sent = w.n8n_, [], []

        def first_refused(method, path, head, body):
            if path.startswith('/webhook/') and body and not refused:
                refused.append(body['data']['srcip'])
                return 0, 'connection reset by peer'
            if path.startswith('/webhook/') and body:
                sent.append(body['data']['srcip'])
            return n8n_(method, path, head, body)
        w.n8n_ = first_refused
        with mock.patch.object(S.random, 'choice', lambda seq: seq[0]):        # the first address that is left
            self.finished(w, w.run())
        self.assertEqual((refused, sorted(set(sent))), (['203.0.113.100'], ['203.0.113.100', '203.0.113.101']))

    def test_a_mistake_of_its_own(self):
        w = self.world()
        with mock.patch.object(Run, 'do_size', lambda self: {}['x']):
            s = self.stops(w.run(), 'Something unexpected happened', "KeyError: 'x'")
        self.assertEqual(s.step, 'size')
        self.assertIn('Traceback', (P.state_dir() / 'deploy.log').read_text(encoding='utf-8'))
        self.finished(w, w.press(s, 'Try again'))

    def test_a_step_that_says_it_worked(self):
        w = self.world()
        with mock.patch.object(Run, 'do_size', lambda self: None):
            self.stops(w.run(), 'This step ended, but its result is not there', 'Not measured yet')

    # ── together with the rest of the app ──
    def test_one_thing_at_a_time(self):
        """the setup and the buttons of the other pages never change the containers, the database or the workflows at the same time"""
        w = self.world()
        held, let_go = threading.Event(), threading.Event()

        def busy():
            with w.be.at_work('The workflows are still being built'):
                held.set()
                let_go.wait(20)
        t = threading.Thread(target=busy)
        t.start()
        try:
            held.wait(20)
            with self.assertRaises(S.UserError) as e:
                w.run()
            self.assertEqual(str(e.exception), 'The workflows are still being built. Wait until that is done, then try again.')
            self.assertEqual((w.commands, w.told), ([], []), 'it did not begin')
        finally:
            let_go.set()
            t.join()
        # the other way round: while the setup runs, a button of another page has to wait
        said = []

        def other():
            try:
                w.be.restart('soar-n8n')
            except S.UserError as x:
                said.append(str(x))

        def press():
            t = threading.Thread(target=other)
            t.start()
            t.join(20)
        w.after(5, press)
        self.finished(w, w.run())
        self.assertEqual(said, ['The setup is still running. Wait until that is done, then try again.'])
        self.assertEqual(w.did('docker restart'), [])
        self.assertEqual(w.be.works_on, '')
        self.assertTrue(w.be.work.acquire(blocking=False), 'free again')
        w.be.work.release()

    def test_a_model_somebody_chose_stays(self):
        """the page AI chose another one: running the setup again does not take it back, as long as the AI is on"""
        w = self.world()
        self.finished(w, w.run())
        w.data['ai']['triage'] = 'llama3.1:8b'
        w.models.add('llama3.1:8b')
        for want in ({}, {'bare': True}):
            w.told = []
            self.finished(w, w.run(**want))
            self.assertEqual(w.data['ai']['triage'], 'llama3.1:8b', want)
        w.data['triage'] = False                                                # switched off: the setup sets it up again, as it would at first
        self.finished(w, w.run())
        self.assertEqual((w.data['triage'], w.data['ai']['triage']), (True, 'qwen3:8b'))

    def test_a_soar_from_before(self):
        """Docker still has the data of one, and this folder has no key for it: the page asks you to sign in, and keeps what that one has"""
        w = self.world()
        self.assertFalse(Run(w, {}).look()['before'], 'nothing there')
        self.finished(w, w.run())
        self.assertFalse(Run(w, {}).look()['before'], 'it is this one')
        w.data['ai']['triage'] = 'llama3.1:8b'
        w.models.add('llama3.1:8b')
        for f in ('.env', '.n8n-api-key'):
            (HERE / 'stack' / f).unlink()
        w.boxes = {}
        w.restart_app()
        d = Run(w, {}).look()
        self.assertTrue(d['before'] and d['new'])
        self.finished(w, w.run(bare=True, ai='', **ME))                         # what the page sends then
        self.assertEqual(w.data['ai']['triage'], 'llama3.1:8b')
        self.assertFalse(Run(w, {}).look()['before'])

    def test_the_first_run_is_noted_until_it_is_done(self):
        """until then the other pages of the app wait for it, even when the key for n8n is already there"""
        w = self.world()
        w.deploys = ['n8n answered 503'] * 2
        s = self.stops(w.run(), 'The workflows could not be built in n8n')
        self.assertTrue(w.be.api_key() and w.setup.noted('first'))
        w.restart_app()                                                         # the app was closed meanwhile
        self.finished(w, w.press(s, 'Try again'))
        self.assertIsNone(w.setup.noted('first'))
        # an update that stops is no first run
        js = HERE / 'workflows' / 'deploy.js'
        was = js.read_bytes()
        try:
            js.write_bytes(was + b'\n// new\n')
            w.restart_app()
            w.deploys = ['n8n answered 503'] * 2
            self.stops(w.run(bare=True), 'The workflows could not be built in n8n')
            self.assertIsNone(w.setup.noted('first'))
        finally:
            js.write_bytes(was)


class Everywhere(unittest.TestCase):
    """it does not matter where the last run ended, or why"""

    @contextlib.contextmanager
    def computer(self, how):
        """new: with nothing on it; update: the SOAR runs there, and the files of the project are newer; elsewhere: the one that runs there belongs to another folder"""
        files = {HERE / f: (HERE / f).read_bytes() for f in (('sql/016_buffer.sql', 'workflows/deploy.js', 'stack/docker-compose.yml') if how == 'update' else ())}
        try:
            with World(new=True).on() as w:
                w.sees, w.wants = self.you, {}
                if how != 'new':
                    self.assertIsNone(w.run())
                    for f, x in files.items():
                        f.write_bytes(x + b'\n-- new\n' if f.suffix == '.sql' else x + b'\n// new\n' if f.suffix == '.js' else x + b'\n# new\n')
                    w.move_away() if how == 'elsewhere' else w.restart_app()
                    w.n, w.ran, w.commands, w.told, w.wants = 0, 0, [], [], {'bare': True}
                yield w
        finally:
            for f, x in files.items():
                f.write_bytes(x)

    def every(self, how, computer, try_):
        """one such computer for every point of the way"""
        with self.computer(computer) as w:
            try_(w)
            all_ = w.ran
        self.assertGreater(all_, 4 if computer == 'elsewhere' else 30)
        for n in range(1, all_ + 1):
            with self.subTest(how=how, computer=computer, at=n), self.computer(computer) as w:
                setattr(w, how, n)
                try_(w)

    @staticmethod
    def you(w, stop):
        """you follow the window that was opened"""
        if 'Docker' in stop.title:
            w.after(60, lambda: (w.have.update({'docker', 'docker_app'}), setattr(w, 'docker', 'off' if w.docker == 'ok' and not w.boxes else w.docker)))
        else:
            assert 'Ollama' in stop.title, stop
            w.after(60, lambda: (w.have.add('ollama_app'), setattr(w, 'ollama', True)))

    def again(self, w, where):
        stop = w.run(**w.wants)
        self.assertIsNone(stop, f'{where} {w.what_broke}: {stop}\n{getattr(stop, "said", "")}')
        self.assertEqual((w.n8n_state(), w.data['incidents'], w.data['triage'], len(w.data['flows'])), ('ok', [], True, 4))
        self.assertEqual((w.env()['N8N_PORT'], w.env()['PG_PORT']), ('5678', '5432'), f'{where} {w.what_broke}: nobody else has them')
        self.assertEqual(w.models, set(MODELS))
        self.assertFalse(Run(w, {}).look()['update'])

    def the_power_goes(self, w):
        if not w.cut and not w.cut_after:                                       # only to count
            return self.again(w, '')
        with self.assertRaises(PowerCut) as e:
            w.run(**w.wants)
        w.power_on()
        self.again(w, e.exception)

    def test_the_power_goes(self):
        self.every('cut', 'new', self.the_power_goes)
        self.every('cut_after', 'new', self.the_power_goes)

    def test_the_power_goes_during_an_update(self):
        self.every('cut', 'update', self.the_power_goes)
        self.every('cut_after', 'update', self.the_power_goes)

    def test_one_answer_is_a_failure(self):
        """and you do not even hear of it"""
        for computer in ('new', 'update'):
            self.every('broken', computer, lambda w: (self.again(w, w.what_broke), self.assertEqual(bool(w.broken), bool(w.what_broke))))

    def test_the_soar_of_another_folder_is_never_touched(self):
        """not even when the question whether there is one gets no answer"""
        def try_(w):
            boxes = json.dumps(w.boxes, sort_keys=True)
            stop = w.run(**w.wants)
            self.assertIsInstance(stop, U.Stop, w.what_broke)
            self.assertIn('There is already a SOAR on this computer', stop.title, w.what_broke)
            self.assertEqual((json.dumps(w.boxes, sort_keys=True), (HERE / 'stack' / '.env').exists(), w.did(' up ')), (boxes, False, []), w.what_broke)
            # this folder has one from before, and that does not change it
            S.write_private(HERE / 'stack' / '.env', (TMP / 'other' / 'stack' / '.env').read_bytes())
            w.restart_app()
            self.assertIn('There is already a SOAR', w.run(**w.wants).title)
            self.assertEqual((json.dumps(w.boxes, sort_keys=True), w.did(' up ')), (boxes, []))
        self.every('broken', 'elsewhere', try_)


class Small(unittest.TestCase):
    def test_awake_on_linux(self):
        """systemd-inhibit holds off sleep while the setup works, and ends with this app at the latest. Where logind says no (SSH, WSL), nothing is promised"""
        started, ended, asked, logind = [], [], [], {'yes': True}

        def probe(cmd, **k):
            asked.append(cmd)
            return subprocess.CompletedProcess(cmd, 0 if logind['yes'] else 1)
        with contextlib.ExitStack() as s:
            for where, what, how in ((U, 'IS_WIN', False), (U, 'IS_MAC', False), (shutil, 'which', lambda n, *a, **k: '/usr/bin/' + n if n == 'systemd-inhibit' else None),
                                     (U.subprocess, 'run', probe), (S, 'start', lambda cmd, cwd=None, **k: started.append(cmd) or 'the process'), (S, 'end', ended.append)):
                s.enter_context(mock.patch.object(where, what, how))
            self.assertTrue(U.keeps_awake())
            self.assertEqual(asked[-1], ['systemd-inhibit', '--what=sleep:idle', '--who=SOAR Control Panel', '--why=Checking', '--mode=block', 'true'], 'logind is asked')
            done = U.awake()
            self.assertEqual(started[0][:6], ['systemd-inhibit', '--what=sleep:idle', '--who=SOAR Control Panel', '--why=Deploying the SOAR', '--mode=block', 'sh'])
            self.assertIn(f'kill -0 {os.getpid()}', started[0][-1], 'it ends with this app')
            self.assertEqual(ended, [])
            done()
            self.assertEqual(ended, ['the process'])
            logind['yes'] = False                                               # a session without a seat: SSH, WSL
            self.assertFalse(U.keeps_awake())
            U.awake()()
            self.assertEqual(len(started), 1, 'where logind says no, nothing is started')
            s.enter_context(mock.patch.object(shutil, 'which', lambda n, *a, **k: None))
            logind['yes'] = True
            self.assertFalse(U.keeps_awake())
            U.awake()()
            self.assertEqual(len(started), 1, 'without systemd-inhibit nothing is started')

    def test_letting_other_machines_in_on_linux(self):
        """Docker opens the port past ufw there: the app does not say that a firewall rule keeps others out"""
        be = S.Backend(HERE)
        for linux, words in ((True, 'past the firewall (ufw)'), (False, 'as far as the firewall of this computer lets them')):
            with contextlib.ExitStack() as s:
                for where, what, how in ((S, 'docker_past_firewall', lambda: linux), (be, 'api_key', lambda: 'k'), (S.N8n, 'call', lambda me, *a, **k: (200, {})), (be, 'save_env', lambda v: None),
                                         (be, 'compose_up', lambda *a, **k: (True, ''))):
                    s.enter_context(mock.patch.object(where, what, how))
                ok, said = be.open_to_network()
            self.assertTrue(ok)
            self.assertIn(words, said)

    def test_passwords_and_addresses(self):
        for p, ok in (('Abcdefg1', True), ('', False), ('Abcdef1', False), ('abcdefg1', False), ('Abcdefgh', False), ('A1' + 'x' * 62, True), ('A1' + 'x' * 63, False)):
            self.assertEqual(not U.password_problem(p), ok, p)
        for m, ok in (('sam@example.com', True), (' sam@example.com ', True), ('sam+x@mail.example.co.uk', True), ('sam', False), ('sam@example', False), ('a b@example.com', False), ('', False), (None, False), ('a@b@c.com', False), ('sam@example..com', False)):
            self.assertEqual(not U.mail_problem(m), ok, m)
        made = {U.new_password() for _ in range(50)}
        self.assertEqual(len(made), 50)
        self.assertFalse([p for p in made if U.password_problem(p) or re.search('[Il1O0]', p)])

    def test_which_ai(self):
        for ram, room, want in ((32, 100, 'both'), (32, 20, 'small'), (32, 10, 'none'), (16, 100, 'small'), (15.4, 30, 'small'), (8, 100, 'none')):
            self.assertEqual(U.best_ai(ram, room), want, (ram, room))
        self.assertIn(U.best_ai(), ('both', 'small', 'none'))

    def test_numbers_as_people_say_them(self):
        self.assertEqual([U.size_of(x) for x in (0.04, 0.6, 1.5, 5.23)], ['40 MB', '600 MB', '1.5 GB', '5.2 GB'])
        self.assertEqual([U.for_how_long(x) for x in (0.4, 59.9, 60, 3725)], ['0 s', '59 s', '1 min 00 s', '62 min 05 s'])

    def test_what_docker_says(self):
        for said, title in (
                ('Error response from daemon: Get "https://registry-1.docker.io/v2/": dial tcp: lookup registry-1.docker.io on 192.168.65.7:53: no such host', 'does not reach its download server'),
                ('failed to copy: httpReadSeeker: failed open: failed to do request: Get "https://production.cloudflare.docker.com/registry-v2/x": EOF', 'does not reach its download server'),
                ('error pulling image: received unexpected HTTP status: 503 Service Unavailable', 'does not reach its download server'),
                ('toomanyrequests: You have reached your unauthenticated pull rate limit. https://www.docker.com/increase-rate-limit', 'nothing more for now'),
                ('failed to solve: write /var/lib/desktop-containerd/daemon/x: no space left on device', 'The disk is full'),
                ('no matching manifest for linux/arm/v7 in the manifest list entries', 'no version of it for this kind of processor'),
                ('pull access denied for n8nio/nn, repository does not exist or may require \'docker login\'', 'does not know this version'),
                ('tls: failed to verify certificate: x509: certificate signed by unknown authority', 'does not trust the connection'),
                ('Mounts denied: \nThe path /opt/soar/v2/stack/initdb is not shared from the host and is not known to Docker.', 'may not read the project folder'),
                ('could not find an available, non-overlapping IPv4 address pool among the defaults to assign to the network', 'has no network left'),
                ('Error response from daemon: all predefined address pools have been fully subnetted', 'has no network left'),
                ('error getting credentials - err: exit status 1, out: ``', 'cannot read its saved sign-in'),
                ('error getting credentials - err: exec: "docker-credential-desktop.exe": executable file not found in %PATH%, out: ``', 'cannot read its saved sign-in'),
                ('Error response from daemon: failed to create task for container: failed to create shim task: input/output error', 'Docker itself has a problem')):
            with mock.patch.object(P, 'detect', lambda n: None):
                e = U.explain('some line before\n' + said)
            self.assertIsNotNone(e, said)
            self.assertIn(title, e.title, said)
            self.assertIn(said.splitlines()[-1], e.said)
        self.assertIsNone(U.explain('Container soar-n8n  Started'))

    def test_ports(self):
        s = socket.socket()
        s.bind(('127.0.0.1', 0))
        s.listen(1)
        port = s.getsockname()[1]
        self.assertFalse(U.port_free(port))
        self.assertGreater(U.next_port(port), port)
        s.close()
        self.assertTrue(U.port_free(port))
        self.assertFalse(U.port_free('x') or U.port_free(99999))

    def test_who_signed_it(self):
        of = lambda status, *who: lambda text, timeout=60: (0, '\r\n'.join([status, *who]) + '\r\n', '')
        good = ('CN=Docker Inc', 'O=Docker Inc', 'L=Palo Alto', 'S=California', 'C=US')
        for answer, ok in ((of('Valid', *good), True), (of('Valid', 'CN="Docker, Inc."', 'O="Docker, Inc."', 'C=US'), True), (of('NotSigned'), False), (of('HashMismatch', *good), False), (of('Valid', 'CN=Docker Inc', 'O=Evil Ltd'), False),
                           (of('Valid', 'CN=x, O=Docker Inc', 'O=Evil Ltd'), False), (of('Valid', 'O=Docker Inc', 'O=Evil Ltd'), False), (lambda t, timeout=60: (1, '', 'boom'), False)):
            with mock.patch.object(U, 'powershell', answer):
                self.assertEqual(U.signed_by("C:/x/O'Neil/setup.exe", 'Docker Inc') == '', ok)

    @unittest.skipUnless(U.IS_WIN, 'Windows only')
    def test_a_program_with_other_rights(self):
        """"open" instead of "runas": the same way, without the window that asks"""
        self.assertEqual(REAL['run_elevated'](sys.executable, ['-c', 'import sys; sys.exit(7)'], 'open', 60), 7)
        self.assertIsNone(REAL['run_elevated'](str(TMP / 'nothing.exe'), [], 'open', 5))

    @unittest.skipUnless(U.IS_WIN, 'Windows only')
    def test_what_windows_says(self):
        f = U.windows_facts()
        self.assertEqual(set(f), set(FACTS))
        self.assertGreater(f['build'], 10000)
        self.assertFalse(REAL['signed_by'](__file__, 'Docker Inc') == '')

    def test_a_program_that_is_stopped(self):
        class Quiet(U.Setup):
            def __init__(self):
                self.be, self.tell, self.want, self.yes, self.halt, self.now, self.facts = S.Backend(HERE), lambda *a, **k: None, dict(U.WANT), set(), threading.Event(), 'x', {}
        x = Quiet()
        t0 = time.monotonic()
        ok, said = x.stream([sys.executable, '-u', '-c', 'import time; print("one"); time.sleep(60)'], quiet=1)
        self.assertFalse(ok)
        self.assertIn('one', said)
        self.assertIn('said nothing for 1 s', said)
        heard = []

        def line(t):
            heard.append(t)
            x.halt.set()
        with self.assertRaises(U.Halted):                                       # also while it talks without a pause
            x.stream([sys.executable, '-u', '-c', 'import itertools\nfor i in itertools.count(): print("line", i)'], line)
        self.assertLess(time.monotonic() - t0, 30)
        self.assertTrue(heard)
        x.halt.clear()
        self.assertEqual(x.stream([sys.executable, '-c', 'print("\\x1b[32mgreen\\x1b[0m"); raise SystemExit(3)']), (False, 'green'))
        self.assertFalse(x.stream([str(TMP / 'nothing.exe')])[0])
        self.assertIn('was not done after', x.installing('it', [sys.executable, '-c', 'import time; time.sleep(60)'], limit=0))
        self.assertIn('code 4', x.installing('it', [sys.executable, '-c', 'raise SystemExit(4)']))
        self.assertEqual(x.installing('it', [sys.executable, '-c', 'pass']), '')

    def test_a_node_of_its_own(self):
        for system, machine, pack, name in (('win', 'AMD64', zip_of, 'node-v24.11.1-win-x64'), ('mac', 'arm64', tar_of, 'node-v24.11.1-darwin-arm64'), ('linux', 'x86_64', tar_of, 'node-v24.11.1-linux-x64')):
            with World(system, new=True).on() as w, mock.patch.object(U.platform, 'machine', lambda: machine):
                asked = []

                def fetch(url, file, sha256='', *a, **k):
                    asked.append((url, sha256))
                    file.parent.mkdir(parents=True, exist_ok=True)
                    w.have.add('node')
                    return pack(file, name)
                with mock.patch.object(U, 'fetch', fetch):
                    s = Run(w, {})
                    s.get_node()
                self.assertTrue(asked[0][0].startswith(f'https://nodejs.org/dist/v24.11.1/{name}.'), asked)
                self.assertEqual(asked[0][1], 'ab' * 32)
                exe = P.state_dir() / 'node' / 'v24.11.1' / ('node.exe' if system == 'win' else 'node')
                self.assertIn(b' node', exe.read_bytes())
                self.assertEqual(list((P.state_dir() / 'downloads').iterdir()), [])
                with mock.patch.object(P, 'IS_WIN', system == 'win'):
                    self.assertEqual(P.own_node(), str(exe))
        with World('win', new=True).on() as w, mock.patch.object(U.platform, 'machine', lambda: 'riscv64'), self.assertRaises(U.Stop) as e:
            Run(w, {}).get_node()
        self.assertIn('by hand', str(e.exception))


class FirstStart(unittest.TestCase):
    """the start of the app on Linux, before the page Deploy: a screen to show the window on, and what Qt needs for it"""

    def setUp(self):
        import soar_control_panel as C
        self.C = C
        for p in (mock.patch.object(S, 'IS_WIN', False), mock.patch.object(S, 'IS_MAC', False)):
            p.start()
            self.addCleanup(p.stop)

    def test_a_computer_without_a_screen(self):
        C = self.C
        with mock.patch.dict(os.environ) as env:
            for k in ('DISPLAY', 'WAYLAND_DISPLAY', 'QT_QPA_PLATFORM'):
                env.pop(k, None)
            self.assertTrue(C.no_screen())
            with mock.patch.object(sys, 'argv', ['soar_control_panel.py']), mock.patch.object(C, 'with_qt', lambda *a, **k: self.fail('nothing is downloaded for it')), self.assertRaises(SystemExit) as e:
                C.main()
            self.assertIn('--health', str(e.exception.code))
            env['WAYLAND_DISPLAY'] = 'wayland-0'
            self.assertFalse(C.no_screen())
        with mock.patch.object(S, 'IS_WIN', True):
            self.assertFalse(C.no_screen())

    def test_an_environment_left_without_pip(self):
        """Ubuntu without python3-venv: venv leaves Python but no pip. Once python3-venv is there, the next start makes it anew"""
        C = self.C
        for whole in (False, True):
            with tempfile.TemporaryDirectory() as d, mock.patch.dict(os.environ, {'SOAR_STATE_DIR': d}):
                env = C.Prepared()
                env.exe().parent.mkdir(parents=True)
                env.exe().write_text('')
                if whole:
                    (env.exe().parent / 'pip').write_text('')
                ran = []

                class Done:
                    def __init__(self, cmd, **k):
                        ran.append([str(c) for c in cmd])
                        self.stdout, self.returncode = iter(()), 0

                    def wait(self):
                        return 0
                with mock.patch.object(C.subprocess, 'Popen', Done), mock.patch.object(C.subprocess, 'run', lambda *a, **k: subprocess.CompletedProcess(a[0], 0, '', '')):
                    self.assertEqual(env.make(lambda t: None), '')
                self.assertEqual([r[1:3] for r in ran], ([['-m', 'pip']] if whole else [['-m', 'venv'], ['-m', 'pip']]), whole)
                if not whole:
                    self.assertIn('--clear', ran[0])
                self.assertTrue(env.ready())

    def test_qt_lacking_several_libraries_for_x11(self):
        """a system without a desktop of its own (WSL, a server with one added later) lacks more than libxcb-cursor0: ldd names them all"""
        said = ('qt.qpa.plugin: From 6.5.0, xcb-cursor0 or libxcb-cursor0 is needed to load the Qt xcb platform plugin.\n'
                'qt.qpa.plugin: Could not load the Qt platform plugin "xcb" in "" even though it was found.')
        ldd = ('\tlinux-vdso.so.1 (0x00007ffd5e1f2000)\n\tlibxcb-cursor.so.0 => not found\n\tlibxcb-icccm.so.4 => not found\n'
               '\tlibxkbcommon-x11.so.0 => not found\n\tlibxcb-icccm.so.4 => not found\n\tlibc.so.6 => /lib/x86_64-linux-gnu/libc.so.6 (0x00007f1c2a000000)\n')
        with tempfile.TemporaryDirectory() as d:
            plugin = Path(d, 'lib', 'python3.12', 'site-packages', 'PySide6', 'Qt', 'plugins', 'platforms', 'libqxcb.so')
            plugin.parent.mkdir(parents=True)
            plugin.write_text('')

            def run(cmd, **k):
                return subprocess.CompletedProcess(cmd, 0, ldd, '') if cmd[0] == 'ldd' else subprocess.CompletedProcess(cmd, -6, '', said)
            with mock.patch.object(self.C.subprocess, 'run', run):
                why = self.C.window_problem(Path(d, 'bin', 'python3'))
        self.assertIn('does not have: libxcb-cursor.so.0, libxcb-icccm.so.4, libxkbcommon-x11.so.0.', why)
        self.assertIn('sudo apt install libxcb-cursor0 libxcb-icccm4 libxkbcommon-x11-0', why)
        self.assertEqual([self.C.debian_package(s) for s in ('libxcb-render-util.so.0', 'libX11-xcb.so.1', 'libEGL.so.1', 'libdbus-1.so.3')],
                         ['libxcb-render-util0', 'libx11-xcb1', 'libegl1', 'libdbus-1-3'])

    def test_qt_without_a_library_of_the_system(self):
        said = ('qt.qpa.plugin: From 6.5.0, xcb-cursor0 or libxcb-cursor0 is needed to load the Qt xcb platform plugin.\n'
                'qt.qpa.plugin: Could not load the Qt platform plugin "xcb" in "" even though it was found.\nThis application failed to start because no Qt platform plugin could be initialized.')
        for rc, err, want in ((-6, said, 'sudo apt install libxcb-cursor0   (Fedora'), (-6, 'Aborted', 'libxkbcommon-x11-0'), (0, '', ''),
                              (-6, 'qt.qpa.xcb: could not connect to display localhost:10.0\nqt.qpa.plugin: Could not load the Qt platform plugin "xcb"', 'No screen answers')):
            with mock.patch.object(self.C.subprocess, 'run', lambda *a, **k: subprocess.CompletedProcess(a[0], rc, '', err)):
                why = self.C.window_problem('/made-up/python3')
            if want:
                self.assertIn(want, why)
            else:
                self.assertEqual(why, '')


# ── servers on this computer, for what goes through the network ──
@contextlib.contextmanager
def server(answer):
    """answer(handler) writes the answer itself"""
    class H(http.server.BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def do_GET(self):
            answer(self)
        do_POST = do_GET

        def handle(self):
            with contextlib.suppress(ConnectionResetError, ConnectionAbortedError):      # the other side may hang up once it has what it wants, as the setup does after Ollama's "success"
                super().handle()

        def finish(self):
            """closes when the other side has read everything: Windows can hold back the rest of an answer for 19 seconds when its sender closes at once"""
            with contextlib.suppress(OSError):
                self.wfile.flush()
                self.connection.settimeout(0.3 if getattr(self, 'breaks_off', False) else 10)
                while self.connection.recv(1 << 16):
                    pass
            super().finish()

        def log_message(self, *a):
            pass
    s = http.server.ThreadingHTTPServer(('127.0.0.1', 0), H)
    s.daemon_threads = True
    threading.Thread(target=s.serve_forever, daemon=True).start()
    try:
        yield s.server_port
    finally:
        s.shutdown()
        s.server_close()


class Download(unittest.TestCase):
    DATA = bytes(range(256)) * 12000                                            # 3 MB

    def setUp(self):
        self.file = TMP / 'downloads' / self.id().split('.')[-1] / 'x.bin'
        self.asked, self.waits = [], []

    def get(self, port, **k):
        return U.fetch(f'http://127.0.0.1:{port}/x.bin', self.file, wait=lambda s: self.waits.append(s) if s else None, **k)

    def serve(self, breaks=(), tag='"v1"', ranges=True, data=None):
        """a server that breaks off after so many bytes, one number per request"""
        breaks, data = list(breaks), data if data is not None else self.DATA

        def answer(h):
            t = tag() if callable(tag) else tag
            r = re.match(r'bytes=(\d+)-', h.headers.get('Range') or '')
            self.asked.append((h.headers.get('Range'), h.headers.get('If-Range')))
            start = int(r.group(1)) if r and ranges and h.headers.get('If-Range') == t else 0
            body = data[start:]
            h.send_response(206 if start else 200)
            if start:
                h.send_header('Content-Range', f'bytes {start}-{len(data) - 1}/{len(data)}')
            if t:
                h.send_header('ETag', t)
            h.send_header('Content-Length', str(len(body)))
            h.end_headers()
            n = breaks.pop(0) if breaks else None
            with contextlib.suppress(OSError):
                h.wfile.write(body[:n] if n is not None else body)
            if n is not None:
                h.breaks_off = h.close_connection = True
        return server(answer)

    def whole(self):
        self.assertEqual(self.file.read_bytes(), self.DATA)
        self.assertEqual([x.name for x in self.file.parent.iterdir()], ['x.bin'])

    def test_it_goes_on_where_it_broke_off(self):
        told = []
        with self.serve([1_500_000, 0, 700_000]) as port:
            self.get(port, sha256=hashlib.sha256(self.DATA).hexdigest(), tell=lambda d, t: told.append((d, t)))
        self.whole()
        self.assertEqual(self.asked[0], (None, None))
        self.assertTrue(all(r and i == '"v1"' for r, i in self.asked[1:]), self.asked)
        self.assertEqual(len(self.asked), 4)
        self.assertEqual(told[-1], (len(self.DATA),) * 2)
        self.assertEqual(sorted(told), told)

    def test_the_file_changed_in_between(self):
        tags = iter(['"v1"', '"v2"', '"v2"', '"v2"'])
        with self.serve([1_500_000], tag=lambda: next(tags)) as port:
            self.get(port)
        self.whole()

    def test_a_server_that_cannot_go_on(self):
        for kw in ({'ranges': False}, {'tag': ''}, {'tag': 'W/"weak"'}):
            self.asked = []
            with self.serve([1_500_000], **kw) as port:
                self.get(port)
            self.whole()
            self.file.unlink()

    def test_yesterdays_rest(self):
        with self.serve([1_500_000] + [0] * 99) as port:
            with self.assertRaisesRegex(S.UserError, 'It goes on where it stopped'):
                self.get(port)
        self.assertFalse(self.file.exists())
        self.assertEqual(self.waits[:6], list(U.WAITS))
        part = next(self.file.parent.glob('*.part'))
        self.assertGreater(part.stat().st_size, 1_000_000)
        memo = json.loads((self.file.parent / 'x.bin.part.json').read_text())
        with self.serve() as port:
            (self.file.parent / 'x.bin.part.json').write_text(json.dumps(dict(memo, url=f'http://127.0.0.1:{port}/x.bin')))
            self.asked = []
            self.get(port)
        self.assertTrue(self.asked[0][0])
        self.whole()

    def test_a_rest_of_something_else(self):
        self.file.parent.mkdir(parents=True)
        (self.file.parent / 'x.bin.part').write_bytes(b'other' * 1000)
        (self.file.parent / 'x.bin.part.json').write_text('{"url": "http://elsewhere/", "tag": "x"}')
        with self.serve() as port:
            self.get(port)
        self.assertEqual(self.asked, [(None, None)])
        self.whole()
        self.file.unlink()
        (self.file.parent / 'x.bin.part').write_bytes(b'other')
        (self.file.parent / 'x.bin.part.json').write_text('[]')
        with self.serve() as port:
            self.get(port)
        self.whole()

    def test_it_was_complete_already(self):
        self.file.parent.mkdir(parents=True)
        (self.file.parent / 'x.bin.part').write_bytes(self.DATA)

        def answer(h):
            h.send_response(416)
            h.send_header('Content-Range', f'bytes */{len(self.DATA)}')
            h.send_header('Content-Length', '0')
            h.end_headers()
        with server(answer) as port:
            (self.file.parent / 'x.bin.part.json').write_text(json.dumps({'url': f'http://127.0.0.1:{port}/x.bin', 'tag': '"v1"'}))
            self.get(port)
        self.whole()

    def test_a_wrong_checksum(self):
        with self.serve() as port, self.assertRaisesRegex(S.UserError, 'checksum differs'):
            self.get(port, sha256='0' * 64)
        self.assertEqual([x.name for x in self.file.parent.iterdir()], ['x.bin.part.json'])

    def test_it_is_not_there(self):
        def answer(h):
            self.asked.append(1)
            h.send_response(404)
            h.send_header('Content-Length', '0')
            h.end_headers()
        with server(answer) as port, self.assertRaisesRegex(S.UserError, '404'):
            self.get(port)
        self.assertEqual(len(self.asked), 1)

    def test_nobody_answers(self):
        with server(lambda h: None) as port:
            pass
        with self.assertRaisesRegex(S.UserError, 'does not get through'):
            self.get(port, tries=2)
        self.assertEqual(self.waits, [2, 5])

    def test_stop(self):
        class Enough(Exception):
            pass
        n = []

        def wait(s):
            n.append(s)
            if len(n) > 3:
                raise Enough()
        with self.serve() as port, self.assertRaises(Enough):
            U.fetch(f'http://127.0.0.1:{port}/x.bin', self.file, wait=wait)
        self.assertFalse(self.file.exists())
        self.assertTrue((self.file.parent / 'x.bin.part').exists(), 'the next time goes on from here')


class Doors(unittest.TestCase):
    def test_the_way_into_n8n(self):
        seen = []

        def answer(h):
            body = h.rfile.read(int(h.headers.get('Content-Length') or 0))
            seen.append((h.command, h.path, h.headers.get('browser-id'), h.headers.get('Cookie'), body))
            code, out = (200, b'{"data": {"id": "1"}}') if h.path == '/rest/login' else (502, b'<html>bad gateway</html>') if h.path == '/rest/broken' else (200, b'{"data": []}')
            h.send_response(code)
            if h.path == '/rest/login':
                h.send_header('Set-Cookie', 'other=1; Path=/')
                h.send_header('Set-Cookie', 'n8n-auth=abc.def; Max-Age=604800; Path=/; HttpOnly; SameSite=Lax')
            h.send_header('Content-Length', str(len(out)))
            h.end_headers()
            h.wfile.write(out)
        with server(answer) as port:
            d = U.Door(port)
            self.assertEqual(d.call('POST', '/login', {'a': 'ü'}), (200, {'data': {'id': '1'}}))
            self.assertEqual(d.call('GET', '/api-keys/scopes'), (200, {'data': []}))
            self.assertEqual(d.call('GET', '/broken'), (502, {'message': '<html>bad gateway</html>'}))
        self.assertEqual(d.call('GET', '/settings', timeout=3)[0], 0)
        self.assertEqual([(x[0], x[1], x[3]) for x in seen], [('POST', '/rest/login', None), ('GET', '/rest/api-keys/scopes', 'n8n-auth=abc.def'), ('GET', '/rest/broken', 'n8n-auth=abc.def')])
        self.assertEqual(len({x[2] for x in seen}), 1, 'n8n ties the sign-in to this number')
        self.assertEqual(json.loads(seen[0][4]), {'a': 'ü'})

    def test_what_ollama_streams(self):
        def answer(h):
            h.rfile.read(int(h.headers.get('Content-Length') or 0))
            h.send_response(200)
            h.send_header('Transfer-Encoding', 'chunked')
            h.end_headers()
            for x in ({'status': 'pulling manifest'}, {'status': 'x', 'digest': 'd', 'total': 10, 'completed': 5}, {'status': 'success'}):
                b = json.dumps(x).encode() + b'\n'
                h.wfile.write(f'{len(b):x}\r\n'.encode() + b + b'\r\n')
                h.wfile.flush()
            h.wfile.write(b'0\r\n\r\n')
        with server(answer) as port, mock.patch.object(U, 'OLLAMA', f'http://127.0.0.1:{port}'):
            s = U.Setup(S.Backend(HERE), {})
            self.assertEqual([x['status'] for x in s.ollama_stream('/api/pull', {'model': 'x'})], ['pulling manifest', 'x', 'success'])
            s.pull_model('x')


if __name__ == '__main__':
    unittest.main(verbosity=1)
