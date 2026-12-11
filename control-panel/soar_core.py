# -*- coding: utf-8 -*-
"""
soar_core.py: everything the SOAR Control Panel does, without the window.

It talks to the parts of the installation that hold the pipeline's settings (found by soar_paths.py, wherever it is):
  * n8n               through n8n's own API (key in stack/.n8n-api-key): credentials, and the fields you fill in
                      on the Slack, Jira and Wazuh nodes of the "Wazuh SOAR Pipeline" workflow
  * pipeline database through `docker exec soar-postgres psql`: internal networks, allowlist, AI models, settings
  * Docker            through `docker` / `docker compose` in stack/: .env, containers, restarts, logs
  * deploy            `node workflows/deploy.js` (rebuilds the workflows and keeps your settings)

Secrets you type go straight into n8n's encrypted credential store (and WAZUH_WEBHOOK_SECRET into .env, which the
tests use). They are never read back, logged or written anywhere else, and the files with secrets are for their owner
only (write_private). Python 3.8+ standard library only.
"""
from __future__ import annotations

import base64
import contextlib
import functools
import hashlib
import ipaddress
import math
import json
import os
import random
import re
import secrets
import shutil
import signal
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from http.client import HTTPConnection, HTTPException
from pathlib import Path

import soar_paths as P

IS_WIN, IS_MAC = P.IS_WIN, P.IS_MAC
NO_WINDOW = 0x08000000 if IS_WIN else 0          # no console window flashing up for docker/node calls

PG_CONTAINER = os.environ.get('SOAR_PG_CONTAINER', 'soar-postgres')
N8N_CONTAINER = os.environ.get('SOAR_N8N_CONTAINER', 'soar-n8n')
PROJECT = os.environ.get('SOAR_PROJECT', 'soar')     # the name of the installation in Docker: "name:" in stack/docker-compose.yml
PG_USER = os.environ.get('SOAR_PG_USER', 'soar')
PG_DB = os.environ.get('SOAR_PG_DB', 'soar')

# The workflow's own node names (v2/workflows/deploy.js): the places in the n8n flow that hold what you fill in.
N_WEBHOOK = 'Alerts from Wazuh'                   # in the alert buffer: the address Wazuh uses
N_INTAKE = 'Wazuh alerts'                         # in the main workflow: takes the batches of the alert buffer
N_SLACK_POST = 'Slack: post message'
N_SLACK_APPROVE = 'Slack: approve block?'
N_JIRA_CREATE = 'Jira: create issue'
N_WAZUH_TOKEN = 'Wazuh: get token'
TEST_AGENT = 'soar-test-agent'

# each credential: the node that carries it and its n8n credential type
CREDS = {
    'webhook':   {'node': N_WEBHOOK,        'type': 'httpHeaderAuth',       'title': 'Wazuh webhook secret'},
    'slack':     {'node': N_SLACK_POST,     'type': 'slackApi',             'title': 'Slack bot token'},
    'jira':      {'node': N_JIRA_CREATE,    'type': 'jiraSoftwareCloudApi', 'title': 'Jira Cloud account'},
    'wazuh':     {'node': N_WAZUH_TOKEN,    'type': 'httpBasicAuth',        'title': 'Wazuh API account'},
    'abuseipdb': {'node': 'AbuseIPDB',      'type': 'httpHeaderAuth',       'title': 'AbuseIPDB'},
    'otx':       {'node': 'AlienVault OTX', 'type': 'alienVaultApi',        'title': 'AlienVault OTX'},
    'geoip':     {'node': 'MaxMind GeoIP',  'type': 'httpBasicAuth',        'title': 'MaxMind GeoLite'},
    'abusech':   {'node': 'ThreatFox',      'type': 'httpHeaderAuth',       'title': 'abuse.ch'},
    'indexer':   {'node': 'Wazuh Indexer Search', 'type': 'httpBasicAuth',  'title': 'Wazuh Indexer account'},        # in the report workflow
}

# threat-intel services: their key fields (n8n credential data), sign-up page, and the providers they feed
TI_SPECS = [
    {'key': 'abuseipdb', 'title': 'AbuseIPDB', 'providers': ['abuseipdb'], 'caps': ['abuse_daily_cap'],
     'what': 'Reputation of attacker IP addresses (abuse confidence score, reports).',
     'signup': 'https://www.abuseipdb.com/account/api',
     'fields': [('value', 'API key', True)], 'data': lambda f: {'name': 'Key', 'value': f['value']}},
    {'key': 'otx', 'title': 'AlienVault OTX', 'providers': ['otx'], 'caps': ['otx_daily_cap'],
     'what': 'Threat pulses for IP addresses, domains, URLs and file hashes.',
     'signup': 'https://otx.alienvault.com/api',
     'fields': [('accessToken', 'OTX key', True)], 'data': lambda f: {'accessToken': f['accessToken']}},
    {'key': 'geoip', 'title': 'MaxMind GeoLite', 'providers': ['geoip'], 'caps': ['geoip_daily_cap'],
     'what': 'Country, city and network owner of an IP address.',
     'signup': 'https://www.maxmind.com/en/geolite2/signup',
     'fields': [('user', 'Account ID', False), ('password', 'License key', True)],
     'data': lambda f: {k: v for k, v in (('user', f.get('user')), ('password', f.get('password'))) if v}},
    {'key': 'abusech', 'title': 'abuse.ch (ThreatFox + URLhaus)', 'providers': ['threatfox', 'urlhaus'], 'caps': ['abusech_daily_cap'],
     'what': 'Known malware servers, malicious URLs and file hashes.',
     'signup': 'https://auth.abuse.ch/',
     'fields': [('value', 'Auth-Key', True)], 'data': lambda f: {'name': 'Auth-Key', 'value': f['value']}},
]

ENV_LOCKED = {
    'POSTGRES_SUPERUSER_PASSWORD': 'database administrator password',
    'N8N_DB_PASSWORD': "n8n's database password",
    'SOAR_DB_PASSWORD': "the pipeline's database password",
    'N8N_ENCRYPTION_KEY': "the key that encrypts n8n's saved credentials",
    'REDIS_PASSWORD': "the password of the queue between n8n main and its workers",
}
ENV_MANAGED = {'WAZUH_WEBHOOK_SECRET': 'set on the Wazuh page (it must match the n8n credential)'}
ENV_HELP = {
    'TZ': 'Time zone for n8n and the database, for example America/New_York.',
    'N8N_HOST': 'Host name n8n uses for its own links (usually localhost).',
    'N8N_BIND': 'Who reaches n8n: 127.0.0.1 = this computer only; 0.0.0.0 = other machines too, which Wazuh needs when it runs elsewhere. Create your account in n8n first: until then, whoever opens it first owns it.',
    'N8N_PORT': 'Port of the n8n editor and of the webhooks on this computer.',
    'WEBHOOK_URL': 'Address n8n shows for its webhooks and uses in the feedback links in Slack and Jira.',
    'PG_BIND': 'Where the database port is reachable: 127.0.0.1 = this computer only (recommended).',
    'PG_PORT': 'Database port on this computer.',
    'PG_IMAGE': 'Database software version. Change only to upgrade, then Apply.',
    'N8N_IMAGE': 'n8n version. Change only to upgrade, then Apply.',
    'N8N_PAYLOAD_SIZE_MAX_MB': 'Largest request n8n accepts, in MB.',
    'N8N_UPLOAD_SIZE_MAX_MB': 'Files somebody may send to a form or webhook of this n8n, in MB. The SOAR needs none: keep 0, because its forms have no sign-in.',
    'N8N_EXECUTIONS_MAX_AGE_HOURS': 'How long n8n keeps its execution history, in hours.',
    'N8N_EXECUTIONS_MAX_COUNT': 'Most executions n8n keeps in its history.',
    'SOAR_HOUSEKEEPING_MINUTES': 'How often idle incidents are closed and storms ended, in minutes.',
    'SOAR_MODEL_HEALTH_MINUTES': 'How often the AI models are checked, in minutes.',
    'SOAR_EXECUTION_TIMEOUT_CORE_SEC': 'Longest a run of the main workflow may take, in seconds.',
    'SOAR_EXECUTION_TIMEOUT_AI_SEC': 'Longest a run of the AI workflow may take, in seconds.',
}
ENV_GROUP_TITLES = {'secrets': 'Passwords and keys (locked)', 'images': 'Software versions', 'network': 'Network and ports',
                    'n8n housekeeping': 'n8n execution history', 'pipeline': 'Pipeline timing',
                    'capacity': 'Memory, CPU and workers (set on the Capacity page)'}


NEAR = ('127.0.0.1', 'localhost', '::1')          # N8N_BIND: only this computer reaches n8n


def docker_past_firewall():
    """Linux: Docker opens the ports it publishes past the firewall (ufw), so a rule there keeps nobody out. Docker Desktop on Windows and macOS does not"""
    return not IS_WIN and not IS_MAC

# the newest part of the database: without it the files in v2/sql have to be applied again
NEWEST = 'soar2.feedback_form(text,text,text,text,text)'


class UserError(Exception):
    """A problem you can fix; the message says how."""


def friendly(e: BaseException) -> str:
    return str(e) if isinstance(e, UserError) else f'{type(e).__name__}: {e}'


def upper1(t: str) -> str:
    return t[:1].upper() + t[1:] if t else t


def short(x, n=300) -> str:
    s = x if isinstance(x, str) else json.dumps(x, ensure_ascii=False)
    return s if len(s) <= n else s[:n] + '…'


# ── processes and HTTP ──────────────────────────────────────────────────────
def start(cmd, cwd=None, **pipes):
    """subprocess.Popen without a window, in a process group of its own (end() needs that). docker and node run from wherever they are installed"""
    env = None
    if cmd[0] in ('docker', 'node'):
        exe, env = P.program(cmd[0]), P.env_with_programs()
        if not exe:
            raise FileNotFoundError(f'{P.PROGRAMS[cmd[0]]["title"]} was not found on this computer. Install it ({P.PROGRAMS[cmd[0]]["get"]}), or point to it on the page "This computer".')
        cmd = [exe, *cmd[1:]]
    try:
        return subprocess.Popen(cmd, cwd=cwd, env=env, **pipes, **({'creationflags': NO_WINDOW} if IS_WIN else {'start_new_session': True}))
    except FileNotFoundError:
        raise FileNotFoundError(f'"{cmd[0]}" was not found on this computer. Is it installed?')


def end(p):
    """ends a program and everything it started. "docker compose" runs as a child of "docker": ended alone, the child would go on and keep the pipe open, so whoever reads it would wait for good"""
    try:
        if IS_WIN:
            subprocess.run([os.path.join(os.environ.get('SystemRoot') or 'C:\\Windows', 'System32', 'taskkill.exe'), '/F', '/T', '/PID', str(p.pid)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, timeout=20, creationflags=NO_WINDOW)
        else:
            os.killpg(p.pid, signal.SIGKILL)
    except (OSError, subprocess.SubprocessError):
        pass
    try:
        p.kill()
    except OSError:
        pass


def run(cmd, cwd=None, input_text=None, timeout=120):
    """(exit code, stdout, stderr); never raises for a missing program (127), one that cannot be started (126) or a timeout (124)"""
    try:
        p = start(cmd, cwd, stdin=subprocess.DEVNULL if input_text is None else subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, encoding='utf-8', errors='replace')
    except FileNotFoundError as e:
        return 127, '', str(e)
    except OSError as e:                                                   # blocked by a policy or a virus scanner, or made for another computer
        return 126, '', f'"{cmd[0]}" could not be started: {e}'
    try:
        out, err = p.communicate(input_text, timeout=timeout)
        return p.returncode, out or '', err or ''
    except subprocess.TimeoutExpired:
        end(p)
        return 124, '', f'"{" ".join(str(c) for c in cmd[:3])}" took longer than {timeout} s'


def _parse(raw):
    t = raw.decode('utf-8', 'replace') if isinstance(raw, bytes) else str(raw)
    try:
        return json.loads(t)
    except ValueError:
        return t


def _is_local(host: str) -> bool:
    if host in ('localhost', 'host.docker.internal'):
        return True
    try:
        ip = ipaddress.ip_address(host)
        return ip.is_private or ip.is_loopback or ip.is_link_local
    except ValueError:
        return False


def _transient(e) -> bool:
    """a dropped or reset connection (worth one more try), not a wrong address"""
    r = getattr(e, 'reason', e)
    if isinstance(r, (ConnectionResetError, ConnectionAbortedError, TimeoutError, socket.timeout)):
        return True
    return any(s in str(r).lower() for s in ('10054', '10053', 'forcibly closed', 'connection reset', 'timed out', 'remote end closed'))


def http(method, url, headers=None, json_body=None, form=None, basic=None, timeout=20, insecure=False, retries=1):
    """(HTTP status, parsed body); status 0 = not reachable (the body is the reason). A dropped connection is retried
    `retries` times (use retries=0 where a repeat would matter, e.g. sending alerts)."""
    for attempt in range(retries + 1):
        code, body = _http_once(method, url, headers, json_body, form, basic, timeout, insecure)
        if code != 0 or attempt == retries or not body.startswith('\x00transient'):
            return code, (body[len('\x00transient'):] if isinstance(body, str) and body.startswith('\x00transient') else body)
        time.sleep(0.6)
    return code, body


def _http_once(method, url, headers, json_body, form, basic, timeout, insecure):
    h = {'User-Agent': 'SOAR-Control-Panel/1.0', 'Accept': 'application/json'}
    h.update(headers or {})
    data = None
    if json_body is not None:
        data = json.dumps(json_body).encode('utf-8')
        h['Content-Type'] = 'application/json'
    elif form is not None:
        data = urllib.parse.urlencode(form).encode('utf-8')
        h['Content-Type'] = 'application/x-www-form-urlencoded'
    if basic:
        h['Authorization'] = 'Basic ' + base64.b64encode(f'{basic[0]}:{basic[1]}'.encode('utf-8')).decode('ascii')
    u = urllib.parse.urlsplit(url)
    if u.scheme == 'http' and _is_local(u.hostname or ''):
        return _http_here(method, u, h, data, timeout)
    handlers = []
    if _is_local(urllib.parse.urlparse(url).hostname or ''):
        handlers.append(urllib.request.ProxyHandler({}))          # never send local calls through a proxy
    if insecure:                                                    # e.g. the Wazuh API's self-signed certificate
        handlers.append(urllib.request.HTTPSHandler(context=ssl._create_unverified_context()))
    opener = urllib.request.build_opener(*handlers)
    try:
        req = urllib.request.Request(url, data=data, method=method, headers=h)
        with opener.open(req, timeout=timeout) as r:
            return r.status, _parse(r.read())
    except urllib.error.HTTPError as e:
        try:
            return e.code, _parse(e.read())
        finally:
            e.close()                                                       # an answer, too: left open, Python warns about it later
    except (urllib.error.URLError, OSError, ValueError) as e:
        return 0, ('\x00transient' if _transient(e) else '') + str(getattr(e, 'reason', e))


def _http_here(method, u, headers, data, timeout):
    """n8n, its webhook and Ollama on this computer. The connection stays open until the whole answer is here: told to close it right
    after answering (as urllib always does), about one large answer in forty hangs in Docker Desktop's port forwarding for 19 seconds."""
    c = HTTPConnection(u.hostname, u.port or 80, timeout=timeout)
    try:
        c.request(method, (u.path or '/') + ('?' + u.query if u.query else ''), body=data, headers=dict(headers, Connection='keep-alive'))
        r = c.getresponse()
        return r.status, _parse(r.read())
    except (OSError, HTTPException, ValueError) as e:
        return 0, ('\x00transient' if _transient(e) else '') + (str(e) or type(e).__name__)
    finally:
        c.close()


# ── files with secrets: .env and the API key ────────────────────────────────
# Only for you, the system and the administrators of this computer. On Windows a new file takes over the rights of its folder, and outside your own user folder these let
# every account of the computer read and change it. stack/secret-file.js does the same for the scripts.
def windows(cmd, *args, timeout=20):
    """a program of Windows itself, with its full path: other programs have the same names (Git has a "whoami", too)"""
    return run([os.path.join(os.environ.get('SystemRoot') or 'C:\\Windows', 'System32', cmd + '.exe'), *args], timeout=timeout)


def _my_sid(known=[]):                                                     # noqa: B006 (asked once)
    if not known:
        known += re.findall(r'S-1-[\d-]+', windows('whoami', '/user', '/fo', 'csv', '/nh')[1])[:1]
    return known[0] if known else ''


def own_only(path):
    """takes the rights away from everybody else; False = not possible here (a disk that knows no rights, for example)"""
    try:
        if IS_WIN:
            return bool(_my_sid()) and windows('icacls', str(path), '/inheritance:r', '/grant:r', f'*{_my_sid()}:F', '*S-1-5-18:F', '*S-1-5-32-544:F')[0] == 0
        os.chmod(path, 0o600)
        return True
    except OSError:
        return False


def others_of(path):
    """who else has rights to it (Windows: their SIDs or the short names of SDDL; elsewhere: "group", "others"); None = cannot be found out"""
    try:
        if not IS_WIN:
            mode = os.stat(path).st_mode
            return [who for who, bits in (('group', 0o070), ('others', 0o007)) if mode & bits]
        if not _my_sid():
            return None
        d = tempfile.mkdtemp(prefix='soar-rights-')
        try:
            out = os.path.join(d, 'list')
            if windows('icacls', str(path), '/save', out)[0] != 0:
                return None
            sddl = Path(out).read_text(encoding='utf-16-le')
        finally:
            shutil.rmtree(d, True)
        return sorted(set(re.findall(r'\(A;[^;]*;[^;]*;[^;]*;[^;]*;([^;)]+)\)', sddl)) - {'BA', 'SY', 'LA', 'OW', _my_sid()})
    except (OSError, ValueError):
        return None


def write_private(path, data):
    """the rights first, then the secrets; and the old file stays until the new one is complete"""
    path, data = Path(path), data.encode('utf-8') if isinstance(data, str) else data
    new = path.with_name(path.name + '.new')
    if new.exists():
        new.unlink()
    os.close(os.open(str(new), os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600))
    own_only(new)
    new.write_bytes(data)
    try:
        os.replace(new, path)
    except OSError:                                                        # another program has it open: write into it as it is
        own_only(path)
        path.write_bytes(data)
        new.unlink()


# what looks like a password, key or token in an error text; a word like "expired" after "token:" is none
_SECRET = [(re.compile(p), r) for p, r in (
    (r'eyJ[\w-]{8,}\.[\w-]+(?:\.[\w-]*)?', '(hidden)'),                                                   # n8n's API keys and other signed tokens
    (r'\b(?:xox[a-z]|xapp|xwfp)-[\w-]{8,}', '(hidden)'),                                                  # Slack
    (r'\bATATT[\w=.-]{8,}', '(hidden)'),                                                                  # Atlassian
    (r'(://[^\s:/@]*):[^\s/@]+@', r'\1:(hidden)@'),                                                       # an address with a password in it
    (r'(?i:\b(bearer|basic)\s+)(?=\S*(?:\d|[a-z][A-Z]|=))[\w+/=.~-]{8,}', r'\1 (hidden)'),
    (r'(?i:((?:password|passwd|pwd|secret|token|api[ _-]?key|auth[ _-]?key|authorization)["\']\s*:\s*["\']))[^"\']+', r'\1(hidden)'),
    (r'(?i:((?:password|passwd|pwd|secret|token|api[ _-]?key|auth[ _-]?key|authorization)\s*[:=]\s*))(?=[^\s"\',;&]*\d)[^\s"\',;&]{6,}', r'\1(hidden)'))]


def hide(text, known=()):
    """the text without passwords, keys and tokens: the known ones, and what looks like one"""
    for v in sorted({v for v in known if len(v or '') >= 8}, key=len, reverse=True):
        text = text.replace(v, '(hidden)')
    for p, r in _SECRET:
        text = p.sub(r, text)
    return text


def doc_name(name):
    """the name of a Word file that was given elsewhere: never a path, never another kind of file"""
    base = re.sub(r'(?i)\.docx$', '', re.split(r'[\\/:]', str(name or ''))[-1])
    return (re.sub(r'[^\w.-]+', '-', base).strip('.-')[:100] or 'SOC-report') + '.docx'


def lit(v) -> str:
    """a SQL literal for any text (dollar-quoted with a tag the text does not contain)"""
    s = '' if v is None else str(v)
    while True:
        tag = 'q' + secrets.token_hex(4)
        if f'${tag}$' not in s:
            return f'${tag}${s}${tag}$'


def local_ipv4s():
    """this computer's IPv4 addresses, the VirtualBox host-only one (192.168.56.x) first"""
    ips = set()
    try:
        for info in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.add(info[4][0])
    except OSError:
        pass
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(('10.255.255.255', 1))
        ips.add(s.getsockname()[0])
        s.close()
    except OSError:
        pass
    ips = {ip for ip in ips if not ip.startswith('127.') and not ip.startswith('169.254.')}
    return sorted(ips, key=lambda ip: (not ip.startswith('192.168.56.'), ip)) or ['localhost']


def when(ts) -> str:
    """'2026-12-01T21:58:59.913Z' -> '2026-12-01 16:58' (local time)"""
    if not ts:
        return ''
    try:
        d = datetime.fromisoformat(str(ts).replace('Z', '+00:00'))
        return d.astimezone().strftime('%Y-%m-%d %H:%M')
    except ValueError:
        return str(ts)[:16]


# ── what the nodes hold (mirrors v2/workflows/lib/sync.lib.js) ───────────────
def rl_value(v) -> str:
    if isinstance(v, dict):
        return str(v.get('value') if v.get('value') is not None else '').strip()
    return str(v if v is not None else '').strip()


def user_value(v) -> str:
    """a value you filled in; '' for an empty field or the deploy's own note ={{ 'pick …' }} / ={{ $json.… }}"""
    s = rl_value(v)
    return '' if re.match(r"^=\{\{\s*('pick |\$json\.)", s) else s


def slack_channel_of(rl) -> str:
    v = user_value(rl)
    if v and isinstance(rl, dict) and rl.get('mode') == 'url':
        m = re.search(r'/([CGD][A-Z0-9]{6,})(?:[/?#]|$)', v)
        return m.group(1) if m else ''
    return v


def slack_label(rl) -> str:
    v = slack_channel_of(rl)
    if not v:
        return ''
    name = rl.get('cachedResultName') if isinstance(rl, dict) else None
    return f"#{str(name).lstrip('#')}  ({v})" if name else v


def slack_rl(text: str, listed: dict | None = None) -> dict:
    """the Slack node's channel field from a channel picked in the list, or typed as a name, ID or link"""
    if listed:
        return {'__rl': True, 'mode': 'list', 'value': listed['id'], 'cachedResultName': listed['name']}
    t = (text or '').strip()
    if not t:
        raise UserError('Pick or type a Slack channel.')
    if re.match(r'^https?://app\.slack\.com/client/.+/[A-Z0-9]{6,}', t):
        return {'__rl': True, 'mode': 'url', 'value': t}
    if re.fullmatch(r'[CGD][A-Z0-9]{8,}', t):
        return {'__rl': True, 'mode': 'id', 'value': t}
    name = t.lstrip('#').strip().lower()
    if not re.fullmatch(r'[a-z0-9][a-z0-9_\-]{0,79}', name):
        raise UserError('"' + t + '" does not look like a Slack channel name (#soc-alerts) or ID (C0123ABC456).')
    return {'__rl': True, 'mode': 'name', 'value': '#' + name}


def wazuh_url(addr: str) -> str:
    """'192.168.56.10' -> 'https://192.168.56.10:55000/security/user/authenticate'"""
    a = (addr or '').strip()
    if not a:
        raise UserError('Type the Wazuh manager address, for example 192.168.56.10.')
    if '://' not in a:
        a = 'https://' + a
    u = urllib.parse.urlparse(a)
    if not u.hostname:
        raise UserError('"' + addr + '" is not a valid address.')
    host = u.hostname if ':' not in u.hostname else f'[{u.hostname}]'
    return f'{u.scheme}://{host}:{u.port or 55000}/security/user/authenticate'


NO_INDEXER = 'https://<your-wazuh-indexer>:9200/wazuh-alerts-*/_search'


def indexer_url(addr: str) -> str:
    """'192.168.56.10' -> 'https://192.168.56.10:9200/wazuh-alerts-*/_search'; empty = the report does without it"""
    a = (addr or '').strip()
    if not a:
        return NO_INDEXER
    u = urllib.parse.urlparse(a if '://' in a else 'https://' + a)
    if not u.hostname or re.search(r'[\s<>]', a):
        raise UserError('"' + addr + '" is not a valid address. Type the host of your Wazuh Indexer, for example 192.168.56.10.')
    host = u.hostname if ':' not in u.hostname else f'[{u.hostname}]'
    return f'{u.scheme}://{host}:{u.port or 9200}/wazuh-alerts-*/_search'


def wazuh_base(url) -> str:
    u = user_value(url)
    if not u or u.startswith('=') or re.search(r'<[^>]*>', u):
        return ''
    return re.sub(r'/security/user/authenticate.*$', '', u, flags=re.I).rstrip('/')


def jira_site(text: str) -> str:
    """'your-team', 'your-team.atlassian.net' or any address copied from the browser -> 'https://your-team.atlassian.net'"""
    t = (text or '').strip().rstrip('/')
    if not t:
        raise UserError('Type your Jira site address, for example https://your-team.atlassian.net.')
    if '://' not in t:
        t = 'https://' + (t if '.' in t else t + '.atlassian.net')
    u = urllib.parse.urlparse(t)
    if not u.hostname or re.search(r'[\s@]', u.netloc):
        raise UserError('"' + text + '" is not a Jira site address. It is the address you open Jira at, for example https://your-team.atlassian.net.')
    if u.hostname.endswith(('.atlassian.net', '.jira.com')):
        return 'https://' + u.hostname                              # whatever page of Jira was open when it was copied
    return f'{u.scheme}://{u.netloc}{u.path}'.rstrip('/')


def jira_key_of(text: str) -> str:
    """the space (project) key in what was typed: 'KAN', 'kan-12', 'ai-project (KAN)', '…/projects/KAN/boards/1', '…/browse/KAN-12' -> 'KAN'"""
    t = (text or '').strip()
    m = (re.search(r'/(?:projects|browse|spaces)/([A-Za-z][A-Za-z0-9_]{0,29})', t) or re.search(r'\(([A-Z][A-Z0-9_]{0,29})\)\s*$', t)
         or re.fullmatch(r'([A-Za-z][A-Za-z0-9_]{0,29})(?:-\d+)?', t))
    if not m:
        raise UserError('"' + t + '" is not a space key. The key is the letters in front of your ticket numbers: KAN in KAN-12. '
                        'In Jira it is shown under space settings → Details.' if t else 'Type the space key, for example KAN.')
    return m.group(1).upper()


def parse_net(text: str) -> str:
    try:
        return str(ipaddress.ip_network(text.strip(), strict=False))
    except ValueError:
        raise UserError('"' + text + '" is not an IP address or network. Examples: 10.0.0.0/8, 192.168.1.0/24, 10.1.2.3')


# ── .env ─────────────────────────────────────────────────────────────────────
class EnvFile:
    KEY = re.compile(r'^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$')

    def __init__(self, path: Path):
        self.path = Path(path)
        self.lines: list[str] = []
        self.lock = threading.RLock()
        self.load()

    def load(self):
        with self.lock:                                                    # never between a change and its saving in another thread: that would lose it
            self.lines = self.path.read_text(encoding='utf-8').splitlines() if self.path.exists() else []

    def _find(self, key):
        for i, l in enumerate(self.lines):
            if l.lstrip().startswith('#'):
                continue
            m = self.KEY.match(l)
            if m and m.group(1) == key:
                return i, m.group(2).strip()
        return -1, None

    def get(self, key, default=''):
        i, v = self._find(key)
        return default if i < 0 else v

    def keys(self):
        out = []
        for l in self.lines:
            m = self.KEY.match(l)
            if m and not l.lstrip().startswith('#'):
                out.append(m.group(1))
        return out

    def set(self, key, value):
        value = str(value).strip()
        if '\n' in value or '\r' in value:
            raise UserError(f'{key}: a value cannot span several lines.')
        i, _ = self._find(key)
        if i >= 0:
            self.lines[i] = f'{key}={value}'
        else:
            self.lines.append(f'{key}={value}')

    def save(self):
        write_private(self.path, '\n'.join(self.lines) + '\n')


class EnvDocs:
    """group and explanation of every .env setting, read from the documented template .env.example"""

    def __init__(self, path: Path):
        self.group: dict[str, str] = {}
        self.doc: dict[str, str] = {}
        self.order: list[str] = []
        group, last = 'other', ''
        lines = Path(path).read_text(encoding='utf-8').splitlines() if Path(path).exists() else []
        for raw in lines:
            line = raw.strip()
            m = re.match(r'^#\s*[─\-]{2,}\s*(.+?)\s*[─\-]{2,}\s*$', line)
            if m:
                group, last = re.sub(r'\s*\(.*$', '', m.group(1)).strip().lower(), ''
                continue
            m = re.match(r'^#\s*([A-Z][A-Z0-9_]+)=\S*\s*(.*)$', line)       # capacity block: "# KEY=example  meaning"
            if m:
                self._add(m.group(1), group, m.group(2))
                continue
            m = re.match(r'^([A-Z][A-Z0-9_]+)=', line)
            if m:
                self._add(m.group(1), group, last)
                last = ''
                continue
            last = line.lstrip('#').strip() if line.startswith('#') else ''

    def _add(self, key, group, doc):
        if key not in self.group:
            self.order.append(key)
            self.group[key] = group
            self.doc[key] = (ENV_HELP.get(key) or doc or '').strip()


# ── Docker ───────────────────────────────────────────────────────────────────
class Docker:
    def __init__(self, stack: Path):
        self.stack = Path(stack)

    def available(self):
        rc, out, err = run(['docker', 'version', '--format', '{{.Server.Version}}'], timeout=25)
        return rc == 0, (out.strip() if rc == 0 else (err.strip() or out.strip()))

    def containers(self):
        rc, out, err = run(['docker', 'ps', '-a', '--filter', 'label=com.docker.compose.project=' + PROJECT,
                            '--format', '{{.Names}}\t{{.State}}\t{{.Status}}\t{{.Image}}'], timeout=25)
        if rc != 0:
            raise UserError('Docker did not answer. Is Docker Desktop running? ' + short(err or out, 200))
        rows = []
        for line in out.splitlines():
            p = line.split('\t')
            if len(p) >= 3:
                rows.append({'name': p[0], 'state': p[1], 'status': p[2], 'image': p[3] if len(p) > 3 else ''})
        return rows

    def compose(self, *args, timeout=900):
        return run(['docker', 'compose', *args], cwd=str(self.stack), timeout=timeout)

    def restart(self, name):
        return run(['docker', 'restart', name], timeout=240)

    def logs(self, name, n=300):
        return run(['docker', 'logs', '--tail', str(n), name], timeout=60)


# ── the pipeline database (soar2 schema) ─────────────────────────────────────
class Db:
    def _psql(self, sql):
        rc, out, err = run(['docker', 'exec', '-i', '-e', 'PGCLIENTENCODING=UTF8', PG_CONTAINER, 'psql', '-X', '-q', '-At',
                            '-v', 'ON_ERROR_STOP=1', '-U', PG_USER, '-d', PG_DB], input_text=sql, timeout=90)
        if rc != 0:
            msg = (err or out).strip()
            if 'No such container' in msg or 'is not running' in msg or 'cannot connect' in msg.lower():
                raise UserError('The database container (' + PG_CONTAINER + ') is not running. Start it on the Docker page.')
            if rc == 127:
                raise UserError(msg)
            raise UserError('Database: ' + short(msg, 500))
        return out

    def rows(self, sql):
        out = self._psql(f"SELECT COALESCE(json_agg(soar_row), '[]'::json) FROM ({sql}) soar_row;")      # a name no query uses for a column
        return json.loads(out.strip() or '[]')

    def run(self, sql):
        self._psql('BEGIN;\n' + sql + '\nCOMMIT;\n')


# ── n8n's API ────────────────────────────────────────────────────────────────
class N8n:
    def __init__(self, base, key):
        self.base, self.key = base.rstrip('/'), key

    def call(self, method, path, body=None, timeout=30):
        if not self.key:
            raise UserError('This app has no key for n8n yet. The page Deploy makes it.')
        return http(method, self.base + '/api/v1' + path, headers={'X-N8N-API-KEY': self.key}, json_body=body, timeout=timeout)

    def must(self, method, path, body=None, what='n8n', timeout=30):
        st, js = self.call(method, path, body, timeout)
        if st == 0:
            raise UserError(f'n8n is not reachable at {self.base}. Is the {N8N_CONTAINER} container running? ({js})')
        if st == 401:
            raise UserError('n8n does not accept the key of this app any more. Press "Repair" on the page Deploy: you sign in to n8n once there, and it makes a new one.')
        if st >= 300:
            raise UserError(f'{what}: n8n answered {st}: {short(js)}')
        return js

    def workflows(self):
        return self.must('GET', '/workflows?limit=250', what='list the workflows').get('data', [])

    def workflow(self, wid):
        return self.must('GET', f'/workflows/{wid}', what='read the workflow')

    def credentials(self):
        return self.must('GET', '/credentials?limit=250', what='list the credentials').get('data', [])

    def save_workflow(self, wf):
        """changed in place: n8n publishes the new version at once, so the addresses of the workflow are never away. Refused = nothing has changed"""
        wid, body = wf['id'], lambda w: {k: w[k] for k in ('name', 'nodes', 'connections', 'settings') if k in w}
        before = self.workflow(wid)
        st, js = self.call('PUT', f'/workflows/{wid}', body(wf))
        if not 0 < st < 300:
            if st:
                self.call('PUT', f'/workflows/{wid}', body(before))       # n8n keeps a refused change as a draft
            raise UserError('Another workflow in n8n already uses this address. Choose another one; nothing was changed.' if st == 409 else f'n8n refused the change ({st}): {short(js)}')
        if isinstance(js, dict) and js.get('active'):
            return
        for _ in range(6):                                                # it was switched off: the pipeline needs it
            st, js = self.call('POST', f'/workflows/{wid}/activate')
            if 0 < st < 300:
                return
            time.sleep(0.8)
        raise UserError(f'The change is saved, but the workflow could not be switched on ({st}): {short(js)}')


# ── the times of a schedule node ─────────────────────────────────────────────
def schedule_times(rule):
    """['07:00', ...] of a node that runs every day at these times; None when it is set to something else in n8n"""
    out = []
    for i in (rule or {}).get('interval') or []:
        if i.get('field') == 'cronExpression':
            m = re.fullmatch(r'\s*(\d{1,2})\s+(\d{1,2}(?:,\d{1,2})*)\s+\*\s+\*\s+\*\s*', i.get('expression') or '')
            if not m:
                return None
            out += [f'{int(h):02}:{int(m.group(1)):02}' for h in m.group(2).split(',')]
        elif i.get('field', 'days') == 'days' and i.get('daysInterval', 1) == 1:
            out.append(f"{int(i.get('triggerAtHour', 0)):02}:{int(i.get('triggerAtMinute', 0)):02}")
        else:
            return None
    return sorted(set(out)) or None


def schedule_rule(times):
    return {'interval': [{'field': 'cronExpression', 'expression': f'{int(t[3:])} {int(t[:2])} * * *'} for t in times]}


def read_times(text):
    """'7:00, 19.30' -> ['07:00', '19:30']"""
    out = []
    for t in re.split(r'[,;\s]+', (text or '').strip()):
        m = re.fullmatch(r'(\d{1,2})(?:[:.](\d{2}))?', t)
        if not m or int(m.group(1)) > 23 or int(m.group(2) or 0) > 59:
            raise UserError(f'"{t}" is not a time of day. Write it like 07:00, several with a comma: 07:00, 19:00')
        out.append(f'{int(m.group(1)):02}:{int(m.group(2) or 0):02}')
    return sorted(set(out))


# ── everything the panel does ────────────────────────────────────────────────
def alone(what):
    """for everything that changes the containers, the database or the workflows: one at a time. what: what is said to whoever comes second"""
    def wrap(f):
        @functools.wraps(f)
        def g(self, *a, **k):
            with self.at_work(what):
                return f(self, *a, **k)
        return g
    return wrap


class Backend:
    def __init__(self, v2: Path):
        self.v2 = Path(v2)
        self.stack = self.v2 / 'stack'
        self.env = EnvFile(self.stack / '.env')
        self.docs = EnvDocs(self.stack / '.env.example')
        self.db = Db()
        self.docker = Docker(self.stack)
        self._ids = None
        self.work, self.works_on = threading.RLock(), ''

    @contextlib.contextmanager
    def at_work(self, what):
        """the same thread may begin more of it: the setup does"""
        if not self.work.acquire(blocking=False):
            raise UserError((self.works_on or 'Something else is still running') + '. Wait until that is done, then try again.')
        first = not self.works_on
        try:
            self.works_on = self.works_on or what
            yield
        finally:
            if first:
                self.works_on = ''
            self.work.release()

    # ── basics ──
    @property
    def n8n_base(self):
        # 127.0.0.1, not localhost: on Windows "localhost" tries IPv6 first and loses ~2 s per call on Docker's IPv4 ports
        return f"http://127.0.0.1:{self.env.get('N8N_PORT') or '5678'}"

    @property
    def key_file(self):
        return self.stack / '.n8n-api-key'

    def api_key(self):
        return self.key_file.read_text(encoding='utf-8').strip() if self.key_file.exists() else ''

    @property
    def n8n(self):
        return N8n(self.n8n_base, self.api_key())

    def save_api_key(self, key):
        key = (key or '').strip()
        if not key:
            raise UserError('Paste the API key first.')
        st, js = N8n(self.n8n_base, key).call('GET', '/workflows?limit=1')
        if st == 0:
            raise UserError(f'n8n is not reachable at {self.n8n_base}; the key was not saved.')
        if st != 200:
            raise UserError(f'n8n did not accept that key (HTTP {st}); it was not saved.')
        write_private(self.key_file, key + '\n')
        return 'The API key works and is saved.'

    # ── who else of this computer reads the secrets ──
    def known_secrets(self):
        """what must never stand in a text that leaves this computer"""
        self.env.load()
        return [v for v in (*(self.env.get(k) for k in (*ENV_LOCKED, *ENV_MANAGED)), self.api_key()) if v]

    def open_files(self):
        """the files with secrets that other accounts of this computer can read or change"""
        return [f.name for f in (self.env.path, self.key_file) if f.exists() and others_of(f)]

    def close_files(self):
        with self.env.lock:
            for f in (self.env.path, self.key_file):
                if f.exists() and others_of(f):
                    write_private(f, f.read_bytes())
        left = self.open_files()
        if left:
            raise UserError(f'It did not work for {" and ".join(left)}. Either another program has the file open, or this disk knows no rights (FAT, exFAT, some network drives): then move the project to a disk that does.')
        return 'Only you, the system and the administrators of this computer can read them now.'

    def workflow_ids(self):
        """(main, AI); the alert buffer and the report engine: side_ids()"""
        if self._ids:
            return self._ids
        core = ai = None
        try:
            ids = {r['stage']: r['workflow_id'] for r in self.db.rows(
                "SELECT stage, workflow_id FROM soar2.stage WHERE stage IN ('enrich', 'triage')")}
            core, ai = ids.get('enrich'), ids.get('triage')
        except UserError:
            pass
        if not core or not ai:
            for w in self.n8n.workflows():
                if w.get('name') == 'Wazuh SOAR Pipeline':
                    core = core or w['id']
                elif w.get('name', '').startswith('Wazuh SOAR Pipeline') and 'AI' in w.get('name', ''):
                    ai = ai or w['id']
        if not core:
            raise UserError('The "Wazuh SOAR Pipeline" workflow was not found in n8n. Deploy it on the Docker page.')
        self._ids = (core, ai)
        return self._ids

    def core(self):
        return self.n8n.workflow(self.workflow_ids()[0])

    def side_ids(self):
        """{'buffer': ID of the alert buffer, 'report': ID of the report engine}; what was not deployed yet is missing"""
        try:
            return {r['stage']: r['id'] for r in self.db.rows("SELECT stage, workflow_id AS id FROM soar2.stage WHERE stage IN ('buffer', 'report') AND workflow_id <> '' "
                                                              "AND workflow_id NOT IN (SELECT workflow_id FROM soar2.stage WHERE stage IN ('enrich', 'triage'))")}
        except UserError:
            return {}

    def side_id(self, stage):
        return self.side_ids().get(stage)

    def side_workflow(self, stage):
        """that workflow, or None"""
        wid = self.side_id(stage)
        if not wid:
            return None
        try:
            return self.n8n.workflow(wid)
        except UserError:
            return None

    def way_in(self):
        """(workflow, node name) of the address Wazuh sends its alerts to: the alert buffer. Before that was deployed it was the main workflow itself"""
        wf = self.side_workflow('buffer')
        return (wf, N_WEBHOOK) if wf and self.node(wf, N_WEBHOOK) else (self.core(), N_INTAKE)

    @staticmethod
    def node(wf, name):
        return next((n for n in wf.get('nodes', []) if n.get('name') == name), None)

    def _node(self, wf, name):
        n = self.node(wf, name)
        if not n:
            raise UserError(f'The node "{name}" is missing from the workflow. Redeploy the workflows on the Docker page.')
        return n

    # ── soar2.config ──
    def cfg(self, names):
        rows = self.db.rows('SELECT name, value FROM soar2.config WHERE name IN (' + ', '.join(lit(n) for n in names) + ')')
        return {r['name']: r['value'] for r in rows}

    def config_all(self):
        return self.db.rows("SELECT name, value, COALESCE(note, '') AS note, to_char(updated_at, 'YYYY-MM-DD HH24:MI') AS updated "
                            "FROM soar2.config ORDER BY name")

    def set_cfg(self, values: dict):
        if not values:
            return 'Nothing changed.'
        missing = set(values) - set(self.cfg(list(values)))
        if missing:
            raise UserError('Unknown setting: ' + ', '.join(sorted(missing)))
        self.db.run('\n'.join(f'UPDATE soar2.config SET value = {lit(v)}, updated_at = now() WHERE name = {lit(k)};'
                              for k, v in values.items()))
        return f'Saved {len(values)} setting{"s" if len(values) != 1 else ""}.'

    # ── credentials ──
    def cred_ref(self, key, wf=None):
        spec = CREDS[key]
        if key == 'webhook':                                        # in the alert buffer, whatever workflow the others are looked up in
            wf, name = self.way_in()
            n = self.node(wf, name) or {}
        else:
            n = self.node(wf or self.core(), spec['node']) or {}
        return (n.get('credentials') or {}).get(spec['type'])

    def cred_state(self, key, wf=None, creds=None):
        ref = self.cred_ref(key, wf)
        if not ref:
            return {'state': 'missing', 'text': 'no credential attached to "' + CREDS[key]['node'] + '"'}
        creds = creds if creds is not None else self.n8n.credentials()
        c = next((x for x in creds if x.get('id') == ref.get('id')), None)
        if not c:
            return {'state': 'missing', 'text': 'the attached credential no longer exists'}
        try:
            fresh = abs((datetime.fromisoformat(c['updatedAt'].replace('Z', '+00:00'))
                         - datetime.fromisoformat(c['createdAt'].replace('Z', '+00:00'))).total_seconds()) < 60
        except (KeyError, ValueError, AttributeError):
            fresh = False
        try:
            changed = datetime.fromisoformat(c['updatedAt'].replace('Z', '+00:00')).timestamp()
        except (KeyError, ValueError, AttributeError):
            changed = 0
        if '(set me)' in c.get('name', '') and fresh:
            return {'state': 'placeholder', 'id': c['id'], 'name': c['name'], 'changed': changed,
                    'text': 'not set yet (still the placeholder)'}
        return {'state': 'set', 'id': c['id'], 'name': c['name'], 'changed': changed,
                'text': 'saved in n8n, last changed ' + when(c.get('updatedAt'))}

    def save_cred(self, key, data, wf=None):
        data = {k: v for k, v in data.items() if v not in (None, '')}
        if not data:
            return 'Nothing to save: the fields are empty (the saved value is kept).'
        ref = self.cred_ref(key, wf)
        if not ref:
            raise UserError(f'"{CREDS[key]["node"]}" has no credential attached. Redeploy the workflows on the Docker page.')
        body = {'data': data, 'isPartialData': True}
        name = ref.get('name') or ''
        if name.endswith(' (set me)'):
            body['name'] = name[: -len(' (set me)')]                # it is a real credential now
        self.n8n.must('PATCH', f"/credentials/{ref['id']}", body, what='save the ' + CREDS[key]['title'])
        return f"{CREDS[key]['title']} saved in n8n."

    def test_saved_cred(self, key):
        ref = self.cred_ref(key)
        if not ref:
            return False, 'No credential is attached.'
        st, js = self.n8n.call('POST', f"/credentials/{ref['id']}/test", timeout=8)
        if st == 200 and isinstance(js, dict):
            return js.get('status') == 'OK', js.get('message') or js.get('status') or ''
        return False, 'no answer in time' if st == 0 else f'n8n could not test it (HTTP {st}): {short(js, 200)}'

    def set_node_params(self, changes, wf=None):
        """changes: [(node name, parameter, value)], saved into the live workflow (the main one, if no other is given)"""
        wf = wf or self.core()
        for name, param, value in changes:
            self._node(wf, name)['parameters'][param] = value
        self.n8n.save_workflow(wf)

    # ── overview ──
    def checklist(self):
        items = []

        def add(state, title, detail, page=None):
            items.append({'state': state, 'title': title, 'detail': detail, 'page': page})

        ok, ver = self.docker.available()
        if not ok:
            add('todo', 'Docker', 'It does not answer. The page Deploy starts it, and what needs it. (' + short(ver, 120) + ')', 'Deploy')
            return {'items': items, 'now': ''}
        cont = {c['name']: c for c in self.docker.containers()}
        for name, what in ((PG_CONTAINER, 'Database container'), (N8N_CONTAINER, 'n8n container')):
            c = cont.get(name)
            add('ok' if c and c['state'] == 'running' else 'todo', what,
                (c['status'] if c else 'not there: the page Deploy makes it'), 'Docker' if c else 'Deploy')
        if not self.api_key():
            add('todo', 'Key for n8n', 'this app has none yet: the page Deploy makes it', 'Deploy')
            return {'items': items, 'now': ''}
        st, js = self.n8n.call('GET', '/workflows?limit=1')
        if st != 200:
            add('todo', 'n8n API', ('n8n is not reachable at ' + self.n8n_base) if st == 0
                else f'n8n refused the key of this app (HTTP {st}): the page Deploy makes a new one', 'Deploy')
            return {'items': items, 'now': ''}
        core_id, ai_id = self.workflow_ids()
        wfs = {w['id']: w for w in self.n8n.workflows()}
        for wid, label in ((self.side_id('buffer'), 'Alert buffer'), (core_id, 'Main workflow'), (ai_id, 'AI workflow')):
            w = wfs.get(wid)
            add('ok' if w and w.get('active') else 'todo', label,
                (w['name'] + (' is running' if w.get('active') else ' is switched off: redeploy it on the Docker page')) if w
                else 'not found in n8n: deploy the workflows on the Docker page', 'Docker')
        wf = self.n8n.workflow(core_id)
        creds = self.n8n.credentials()

        # the rest has nothing to do with each other: asked at the same time, so a slow service does not hold up the list
        def webhook(add):
            code, msg = self.check_webhook()
            add('ok' if code == 200 else 'todo', 'Wazuh → pipeline (webhook secret)', msg, 'Wazuh')

        def slack(add):
            cs = self.cred_state('slack', wf, creds)
            if cs['state'] == 'set':
                good, m = self.test_saved_cred('slack')
                add('ok' if good else 'warn', 'Slack bot token', 'works' if good else 'saved, but Slack says: ' + m, 'Slack')
            else:
                add('todo', 'Slack bot token', cs['text'], 'Slack')
            ch = self.slack_name(self._node(wf, N_SLACK_POST)['parameters'].get('channelId'))
            add('ok' if ch else 'todo', 'Slack alerts channel', ch or 'not picked yet, so Slack is a dry run (nothing is posted)', 'Slack')

        def jira(add):
            cs = self.cred_state('jira', wf, creds)
            if cs['state'] == 'set':
                good, m = self.test_saved_cred('jira')
                add('ok' if good else 'warn', 'Jira account', 'works' if good else 'saved, but Jira says: ' + m, 'Jira')
            else:
                add('todo', 'Jira account', cs['text'], 'Jira')
            jp = self._node(wf, N_JIRA_CREATE)['parameters']
            proj, itype = user_value(jp.get('project')), user_value(jp.get('issueType'))
            add('ok' if proj and itype else 'todo', 'Jira space key and issue type',
                (str(jp['project'].get('cachedResultName') or proj) + ' / ' + str(jp['issueType'].get('cachedResultName') or itype))
                if proj and itype else 'the space key is not set yet, so no tickets are created (dry run)', 'Jira')

        def wazuh(add):
            base = wazuh_base(self._node(wf, N_WAZUH_TOKEN)['parameters'].get('url'))
            ws = self.cred_state('wazuh', wf, creds)
            add('ok' if base and ws['state'] == 'set' else 'optional', 'Blocking through the Wazuh API',
                base + ' (' + ws['text'] + ')' if base else 'optional: not set up, blocks are only proposed', 'Wazuh')

        def intel(add):
            ti = self.ti_status(wf, creds)
            good = [t['title'] for t in ti if t['health'] == 'ok']
            bad = [t['title'] for t in ti if t['health'] == 'bad']
            add('warn' if bad else ('ok' if good else 'optional'), 'Threat-intel keys',
                (('working: ' + ', '.join(good)) if good else 'none set yet (CISA KEV and FIRST EPSS work without a key)')
                + (('; rejected: ' + ', '.join(bad)) if bad else ''), 'Threat intel')

        def model(add):
            try:
                ai = self.ai_state()
                models = self.ollama_models(ai['models'][0]['base_url']) if ai['models'] else []
                want = {m['model'] for m in ai['models'] if m['enabled']}
                miss = sorted(want - set(models))
                if not ai['triage_on']:
                    add('optional', 'AI triage', 'switched off', 'AI')
                else:
                    add('warn' if miss else 'ok', 'AI triage (local model)',
                        ('Ollama is missing ' + ', '.join(miss) + '. In a terminal: ollama pull ' + miss[0]) if miss
                        else 'Ollama answers; models: ' + ', '.join(sorted(want)), 'AI')
            except UserError as e:
                add('warn', 'AI triage (local model)', str(e), 'AI')

        def reports(add):
            s = self.report_setup()
            on = self.db.rows("SELECT enabled FROM soar2.stage WHERE stage = 'report'")
            if not s['ready']:
                return add('optional', 'SOC reports', 'not deployed yet: redeploy the workflows on the Docker page', 'Docker')
            if not s['active'] or not (on and on[0]['enabled']):
                return add('optional', 'SOC reports', 'switched off', 'Reports')
            auto = [f"{name} at {', '.join(s[k]['times'] or ['a time set in n8n'])}" for k, name in (('daily', 'daily'), ('shift', 'shift handover')) if s[k]['on']]
            add('ok', 'SOC reports', 'for any period when somebody asks' + ('; ' + '; '.join(auto) if auto else ''), 'Reports')

        def networks(add):
            nets = self.db.rows("SELECT count(*) FILTER (WHERE source IS DISTINCT FROM 'wazuh-agent') AS manual, count(*) AS total "
                                "FROM soar2.internal_network")[0]
            add('ok' if nets['total'] else 'optional', 'Internal networks',
                f"{nets['total']} known ({nets['manual']} added by you, the rest learned from Wazuh agents)", 'Networks')

        def one(part):
            mine = []
            part(lambda state, title, detail, page=None: mine.append({'state': state, 'title': title, 'detail': detail, 'page': page}))
            return mine
        with ThreadPoolExecutor(8) as pool:
            for mine in pool.map(one, (webhook, slack, jira, wazuh, intel, model, reports, networks)):
                items += mine

        now = self.db.rows(
            "SELECT (SELECT to_char(max(received_at), 'YYYY-MM-DD HH24:MI') FROM soar2.alert) AS last_alert, "
            "(SELECT count(*) FROM soar2.incident WHERE status = 'OPEN') AS open_incidents, "
            "(SELECT count(*) FROM soar2.job WHERE status = 'queued') AS queued, "
            "(SELECT count(*) FROM soar2.job WHERE status = 'running') AS running, "
            "(SELECT count(*) FROM soar2.job WHERE status = 'dead' AND updated_at > now() - interval '24 hours') AS dead, "
            "COALESCE((SELECT (value->>'active')::boolean FROM soar2.state WHERE key = 'storm'), false) AS storm")[0]
        text = (f"Last alert received: {now['last_alert'] or 'never'}      Open incidents: {now['open_incidents']}\n"
                f"Work queue: {now['queued']} waiting, {now['running']} running, {now['dead']} failed in the last 24 h"
                f"      Alert storm: {'yes' if now['storm'] else 'no'}")
        return {'items': items, 'now': text}

    # ── Wazuh ──
    def wazuh_state(self):
        self.env.load()
        wf = self.core()
        creds = self.n8n.credentials()
        way, name = self.way_in()
        url = self._node(wf, N_WAZUH_TOKEN)['parameters'].get('url')
        base = wazuh_base(url)
        return {'path': self._node(way, name)['parameters'].get('path', ''), 'port': self.env.get('N8N_PORT') or '5678', 'bind': self.env.get('N8N_BIND'), 'ips': local_ipv4s(),
                'hook_cred': self.cred_state('webhook', wf, creds), 'api_cred': self.cred_state('wazuh', wf, creds),
                'manager': re.sub(r'^https://', '', base), 'cfg': self.cfg(['wazuh_ar_command', 'containment_approval_wait_min']),
                'buffer': self.buffer_state() if name == N_WEBHOOK else None}

    def open_to_network(self):
        """other machines reach n8n from now on, which Wazuh needs when it runs on another machine or in a VM -> (ok, what happened)"""
        if not self.api_key() or self.n8n.call('GET', '/workflows?limit=1')[0] != 200:
            raise UserError('First make your account in n8n: the page Deploy does that. Until then, whoever opens n8n first owns it.')
        self.save_env({'N8N_BIND': '0.0.0.0'})
        ok, log = self.compose_up()
        if not ok:
            return ok, log
        return ok, ('Other machines reach n8n now. On Linux, Docker opens its port past the firewall (ufw): stack/README.md, "Let other machines reach n8n", has the rule that lets in the Wazuh manager alone.'
                    if docker_past_firewall() else 'Other machines reach n8n now, as far as the firewall of this computer lets them.')

    def webhook_url(self, host='127.0.0.1'):
        wf, name = self.way_in()
        return f"http://{host}:{self.env.get('N8N_PORT') or '5678'}/webhook/{self._node(wf, name)['parameters'].get('path', '')}"

    def check_webhook(self, secret=None):
        """an empty batch with the secret: 200 = accepted, 403 = wrong secret (nothing is stored either way)"""
        self.env.load()
        secret = secret or self.env.get('WAZUH_WEBHOOK_SECRET')
        if not secret:
            return 0, 'No webhook secret yet: set one on the Wazuh page.'
        code, js = http('POST', self.webhook_url(), headers={'X-Wazuh-Secret': secret}, json_body=[], timeout=15)
        return code, {200: 'Wazuh can send alerts: the secret is accepted.' if self.env.get('N8N_BIND') not in NEAR
                      else 'The secret is accepted. Only this computer reaches n8n: if Wazuh runs elsewhere, let it in on the Wazuh page.',
                      403: 'The secret does not match the one n8n expects: save a new secret on the Wazuh page.',
                      404: 'Nothing listens at the address: is the alert buffer workflow on?',
                      0: 'n8n is not reachable: ' + str(js)}.get(code, f'unexpected answer HTTP {code}: {short(js, 150)}')

    # the alert buffer: what Wazuh sends is stored first and then handed to the pipeline in batches (sql/016_buffer.sql)
    def buffer_state(self):
        return self.db.rows('SELECT soar2.buffer_status() AS b')[0]['b']

    def buffer_switch(self, on):
        """on: hand the stored alerts to the pipeline; off: only store them"""
        self.db.run(f"UPDATE soar2.stage SET enabled = {'true' if on else 'false'} WHERE stage = 'buffer';")
        if on:
            self.buffer_start()
        return ('The stored alerts are handed to the pipeline again, a batch at a time.' if on
                else 'Paused: alerts are still taken and stored, but not handed on until you press "Go on".')

    def buffer_start(self):
        """send now, not at the next round: an empty request to the buffer starts it when alerts wait"""
        try:
            self.check_webhook()
        except UserError:
            pass                                                           # it starts by itself within 15 seconds

    def buffer_batch(self, n):
        self.db.run(f"UPDATE soar2.stage SET batch_size = {int(n)} WHERE stage = 'buffer';")
        return f'Up to {int(n)} alerts go to the pipeline at a time.'

    def buffer_retry(self):
        n = self.db.rows('SELECT soar2.buffer_retry() AS n')[0]['n']
        if n:
            self.buffer_start()
        return f"{n:,} message{'s' if n != 1 else ''} tried again." if n else 'There was nothing to try again.'

    def buffer_failed(self, limit=200):
        """what could not be read: [{id, at, error, text}], the newest first; text is only the beginning"""
        return self.db.rows("SELECT id, to_char(received_at, 'YYYY-MM-DD HH24:MI:SS') AS at, error, left(alert::text, 600) AS text FROM soar2.buffer WHERE result = 'failed' "
                            f'ORDER BY id DESC LIMIT {int(limit)}')

    def buffer_message(self, id):
        """one message exactly as it was sent"""
        r = self.db.rows(f'SELECT alert::text AS text FROM soar2.buffer WHERE id = {int(id)}')
        return r[0]['text'] if r else ''

    def buffer_forget(self, ids):
        ids = [int(i) for i in ids]
        if not ids:
            return 'Nothing was chosen.'
        self.db.run(f"DELETE FROM soar2.buffer WHERE result = 'failed' AND id IN ({', '.join(map(str, ids))});")
        return f"{len(ids):,} unreadable message{'s' if len(ids) != 1 else ''} deleted."

    def save_webhook_secret(self, secret):
        secret = (secret or '').strip()
        if len(secret) < 16:
            raise UserError('Use at least 16 characters (press "Generate" for a strong one).')
        if re.search(r'\s', secret):
            raise UserError('The secret cannot contain spaces.')
        self.save_cred('webhook', {'name': 'X-Wazuh-Secret', 'value': secret})
        with self.env.lock:
            self.env.load()
            self.env.set('WAZUH_WEBHOOK_SECRET', secret)
            self.env.save()
        time.sleep(1.0)
        code, msg = self.check_webhook(secret)
        return code == 200, ('Saved in n8n and in .env. ' + msg + ' Now paste the same secret into Wazuh (ossec.conf <api_key>).')

    def set_webhook_path(self, path):
        p = (path or '').strip().strip('/')
        if not re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_\-/]{1,120}', p):
            raise UserError('Use letters, digits, - and _ only, for example wazuh-alerts-v2.')
        wf, name = self.way_in()
        if name == N_WEBHOOK and p == self.cfg(['pipeline_webhook_path']).get('pipeline_webhook_path'):
            raise UserError('The pipeline itself uses this path inside n8n. Choose another one.')
        self.set_node_params([(name, 'path', p)], wf)
        self.set_cfg({'alert_webhook_path': p})
        return 'Webhook path changed. Update the hook_url in Wazuh (ossec.conf) to the new URL.'

    def wazuh_test(self, addr, user, password):
        if not user or not password:
            raise UserError('Type the Wazuh API user and password to test them (they are not read back from n8n).')
        code, js = http('POST', wazuh_url(addr), basic=(user, password), timeout=15, insecure=True)
        if code == 200 and isinstance(js, dict) and (js.get('data') or {}).get('token'):
            return True, 'Connected: the Wazuh API accepted the user and password.'
        if code in (401, 403):
            return False, 'The Wazuh API rejected the user or password.'
        if code == 0:
            return False, 'The Wazuh manager is not reachable at ' + wazuh_url(addr) + ': ' + str(js)
        return False, f'Unexpected answer HTTP {code}: {short(js, 200)}'

    def save_wazuh(self, addr, user, password, cfg_values):
        msgs = []
        if addr.strip():
            self.set_node_params([(N_WAZUH_TOKEN, 'url', wazuh_url(addr))])
            msgs.append('Manager address saved.')
        if user or password:
            msgs.append(self.save_cred('wazuh', {'user': user, 'password': password}))
        msgs.append(self.set_cfg(cfg_values))
        return ' '.join(m for m in msgs if m)

    @staticmethod
    def test_alerts(avoid=()):
        """avoid: addresses not to use, as the alerts of one address become one incident"""
        ip = random.choice([x for x in (f'203.0.113.{n}' for n in range(100, 251)) if x not in avoid])
        t0 = datetime.now(timezone.utc)
        stamp = lambda i: t0.strftime('%Y-%m-%dT%H:%M:%S.') + f'{i * 7:03d}+0000'
        agent = {'id': '000', 'name': TEST_AGENT}
        out = []
        for i, user in enumerate(['admin', 'oracle', 'test']):
            out.append({'timestamp': stamp(i), 'agent': agent, 'manager': {'name': 'wazuh-manager'},
                        'rule': {'level': 5, 'id': '5710', 'description': 'sshd: Attempt to login using a non-existent user',
                                 'mitre': {'id': ['T1110.001'], 'technique': ['Password Guessing']},
                                 'groups': ['syslog', 'sshd', 'authentication_failed', 'invalid_login']},
                        'full_log': f'SOAR control panel test: Failed password for invalid user {user} from {ip} port {51000 + i} ssh2',
                        'data': {'srcip': ip, 'srcport': str(51000 + i), 'dstuser': user}})
        # Wazuh's own brute-force rule: level 10 is rated REVIEW on every installation, so Slack and Jira get something to show
        out.append({'timestamp': stamp(3), 'agent': agent, 'manager': {'name': 'wazuh-manager'},
                    'rule': {'level': 10, 'id': '5712', 'description': 'sshd: brute force trying to get access to the system. Non existent user.',
                             'mitre': {'id': ['T1110'], 'technique': ['Brute Force']}, 'frequency': 8,
                             'groups': ['syslog', 'sshd', 'authentication_failures']},
                    'full_log': f'SOAR control panel test: Failed password for invalid user backup from {ip} port 51300 ssh2',
                    'data': {'srcip': ip, 'srcport': '51300', 'dstuser': 'backup'}})
        return ip, out

    def send_test_incident(self, avoid=()):
        self.env.load()
        secret = self.env.get('WAZUH_WEBHOOK_SECRET')
        if not secret:
            raise UserError('Set the webhook secret on the Wazuh page first.')
        url = self.webhook_url()
        ip, alerts = self.test_alerts(avoid)
        self.test_sent = ip, len(alerts)
        codes = []
        for a in alerts:
            code, _ = http('POST', url, headers={'X-Wazuh-Secret': secret}, json_body=a, timeout=15, retries=0)
            codes.append(code)
            time.sleep(0.4)
        if all(c == 200 for c in codes):
            return True, (f'Sent {len(alerts)} test alerts from {ip} (host "{TEST_AGENT}"). Within a minute the incident shows in '
                          'Slack (if the channel is set) and as a Jira ticket (if the project is set). '
                          'Remove it afterwards with "Remove test incidents".')
        if 403 in codes:
            return False, 'The webhook refused the secret in .env: save the secret again on the Wazuh page.'
        return False, 'The webhook answered ' + ', '.join(str(c) for c in codes) + '. Is the alert buffer workflow on?'

    def remove_test_incidents(self):
        sel = f"SELECT incident_id FROM soar2.incident WHERE entities->'agents' ? {lit(TEST_AGENT)}"
        n = self.db.rows(f'SELECT count(*) AS n FROM ({sel}) s')[0]['n']
        self.db.run(f'DELETE FROM soar2.action WHERE incident_id IN ({sel});\n'
                    f'DELETE FROM soar2.job WHERE incident_id IN ({sel});\n'
                    f"DELETE FROM soar2.incident WHERE entities->'agents' ? {lit(TEST_AGENT)};")
        return f'Removed {n} test incident{"s" if n != 1 else ""} from the pipeline. Tickets already in Jira or messages in Slack stay there.'

    # ── Slack ──
    def slack_state(self):
        wf = self.core()
        p = self._node(wf, N_SLACK_POST)['parameters'].get('channelId')
        a = self._node(wf, N_SLACK_APPROVE)['parameters'].get('channelId')
        return {'cred': self.cred_state('slack', wf), 'channel': self.slack_name(p), 'channel_rl': p,
                'approve': slack_label(a), 'cfg': self.cfg(['notify_budget_per_hour'])}

    def slack_name(self, rl):
        """the channel with its name; n8n only keeps the ID of one that was typed, the last connection check knows the name"""
        label = slack_label(rl)
        if not label or '#' in label:
            return label
        r = self.db.rows("SELECT value->>'channel' AS name FROM soar2.state WHERE key = 'check:slack' AND value->>'state' IN ('ok', 'warn')")
        return f"{r[0]['name']}  ({label})" if r and str(r[0]['name'] or '').startswith('#') else label

    @staticmethod
    def slack_api(token, method, params=None, body=None):
        if not token:
            raise UserError('Type the bot token first (it is not read back from n8n).')
        url = 'https://slack.com/api/' + method + ('?' + urllib.parse.urlencode(params) if params else '')
        code, js = http('POST' if body is not None else 'GET', url, headers={'Authorization': 'Bearer ' + token},
                        json_body=body, timeout=20)
        if code == 0:
            raise UserError('Slack is not reachable from this computer: ' + str(js))
        if not isinstance(js, dict):
            raise UserError(f'Slack answered HTTP {code}: {short(js, 200)}')
        return js

    def slack_test(self, token):
        if not token:
            good, m = self.test_saved_cred('slack')
            return good, ('The saved token works.' if good else 'The saved token does not work: ' + m)
        js = self.slack_api(token, 'auth.test', body={})
        if js.get('ok'):
            return True, f"The token works: app \"{js.get('user')}\" in workspace \"{js.get('team')}\"."
        return False, 'Slack rejected the token: ' + str(js.get('error')) + ('. A bot token starts with xoxb-.' if not token.startswith('xoxb-') else '')

    def slack_channels(self, token):
        """[{id, name, member}] the app can see (needs the channels:read scope); without a typed token the saved one is used, through n8n"""
        if not token:
            r = self.run_check('slack', {'list': True})
            lst = r.get('list') or {}
            if not lst.get('channels'):
                raise UserError('Slack did not list any channels' + (': ' + (lst.get('error') or r['result'].get('text', '')) if lst.get('error') or r['result'].get('state') != 'ok' else '') + '. '
                                'Type the channel name instead (for example #soc-alerts), or add the scope channels:read in Slack and reinstall the app.')
            return lst['channels']
        found, note = [], ''
        for types in ('public_channel,private_channel', 'public_channel'):
            cursor, found, ok = None, [], True
            for _ in range(20):
                params = {'types': types, 'exclude_archived': 'true', 'limit': '1000'}
                if cursor:
                    params['cursor'] = cursor
                js = self.slack_api(token, 'conversations.list', params)
                if not js.get('ok'):
                    ok = False
                    note = js.get('error', '')
                    break
                found += [{'id': c['id'], 'name': c.get('name', c['id']), 'member': bool(c.get('is_member'))}
                          for c in js.get('channels', [])]
                cursor = (js.get('response_metadata') or {}).get('next_cursor')
                if not cursor:
                    break
            if ok:
                return sorted(found, key=lambda c: (not c['member'], c['name']))
        if note == 'missing_scope':
            raise UserError('The Slack app may not list channels (it lacks the channels:read scope). '
                            'Type the channel name instead (for example #soc-alerts), or add the scope in Slack and reinstall the app.')
        raise UserError('Slack refused to list channels: ' + note)

    TEST_TEXT = ':white_check_mark: SOAR control panel test: alerts from the Wazuh SOAR pipeline will appear in this channel.'

    def slack_send_test(self, token, channel_text, listed=None):
        """a real message; without a typed token through n8n, the same way the alerts go out (no channel = the saved one)"""
        ch = ''
        if (channel_text or '').strip() or listed:
            rl = slack_rl(channel_text, listed)
            ch = listed['id'] if listed else (rl['value'] if rl['mode'] != 'url' else slack_channel_of(rl))
        if not token:
            r = self.run_check('slack', {'test_text': self.TEST_TEXT, **({'channel': ch} if ch else {})})['result']
            post = next((x for x in r.get('steps', []) if x['id'] == 'post'), None)
            if post and post['state'] == 'ok':
                return True, 'Test message posted in ' + (r.get('channel') or 'the channel') + ', with the saved token, the same way the alerts go out.'
            why = post or next((x for x in r.get('steps', []) if x['state'] != 'ok'), {'text': r.get('text', 'no answer')})
            return False, upper1(why['text']) + '. ' + (why.get('fix') or '')
        if not ch:
            raise UserError('Pick or type the channel to send the test message to.')
        js = self.slack_api(token, 'chat.postMessage', body={'channel': ch, 'text': self.TEST_TEXT})
        if js.get('ok'):
            return True, 'Test message posted (channel ID ' + str(js.get('channel')) + ').'
        err = js.get('error')
        hint = {'not_in_channel': ' Invite the app into the channel first: /invite @your-app-name.',
                'channel_not_found': ' Check the name, and invite the app into the channel (/invite @your-app-name).'}.get(err, '')
        return False, 'Slack refused: ' + str(err) + '.' + hint

    def save_slack(self, token='', channel_text='', listed=None, approve=None, budget=None):
        """approve: None = unchanged, 'same' = the alerts channel, (text, listed) = another channel"""
        msgs = []
        if token:
            msgs.append(self.save_cred('slack', {'accessToken': token}))
        changes = []
        if (channel_text or '').strip() or listed:
            changes.append((N_SLACK_POST, 'channelId', slack_rl(channel_text, listed)))
        if approve == 'same':
            changes.append((N_SLACK_APPROVE, 'channelId', {'__rl': True, 'mode': 'id', 'value': '={{ $json.request.channel }}'}))
        elif approve:
            changes.append((N_SLACK_APPROVE, 'channelId', slack_rl(approve[0], approve[1])))
        if changes:
            self.set_node_params(changes)
            msgs.append('Channel settings saved in the workflow.')
        if budget:
            msgs.append(self.set_cfg(budget))
        return ' '.join(m for m in msgs if m) or 'Nothing changed.'

    # ── Jira ──
    def jira_state(self):
        wf = self.core()
        p = self._node(wf, N_JIRA_CREATE)['parameters']
        proj, itype = p.get('project'), p.get('issueType')
        kv = {r['key']: r['value'] for r in self.db.rows("SELECT key, value FROM soar2.state WHERE key IN ('jira:site', 'jira:meta', 'check:jira', 'check:jira:list')")}
        n = self.db.rows("SELECT count(*) AS n, count(*) FILTER (WHERE last_seen > now() - interval '24 hours') AS day, to_char(max(last_seen), 'YYYY-MM-DD HH24:MI') AS last "
                         "FROM soar2.incident WHERE status = 'OPEN' AND jira_key IS NULL AND band IN ('BLOCK', 'REVIEW')")[0]
        return {'cred': self.cred_state('jira', wf),
                'project_id': user_value(proj), 'project': (proj.get('cachedResultName') or user_value(proj)) if user_value(proj) else '',
                'type_id': user_value(itype), 'issue_type': (itype.get('cachedResultName') or user_value(itype)) if user_value(itype) else '',
                'site': (kv.get('jira:site') or {}).get('url') or (kv.get('jira:meta') or {}).get('base_url') or '',
                'check': kv.get('check:jira'), 'spaces': (kv.get('check:jira:list') or {}).get('projects') or [], 'no_ticket': n,
                'cfg': self.cfg(['ticket_budget_per_hour', 'ticket_info_band', 'jira_done_transition_name'])}

    @staticmethod
    def jira_signin(base, email, token):
        """the typed account, asked directly; nothing is saved when Jira refuses it"""
        code, info = http('GET', base + '/rest/api/2/serverInfo', timeout=20)
        if code == 0:
            raise UserError('Nothing answers at ' + base + '. Check the address and the internet connection. (' + short(str(info), 120) + ')')
        if not isinstance(info, dict) or 'baseUrl' not in info:
            raise UserError('There is no Jira at ' + base + '. Type the address you open Jira at, for example https://your-team.atlassian.net.')
        code, me = http('GET', base + '/rest/api/2/myself', basic=(email, token), timeout=20)
        if code == 200 and isinstance(me, dict):
            return me.get('displayName') or email
        if code in (401, 403):
            raise UserError('Jira does not accept this e-mail and API token, so nothing was saved.\n\nThe token must belong to the same e-mail, must not be expired, and must be made with the '
                            'plain "Create API token" button (a token "with scopes" does not work here).')
        raise UserError(f'Jira answered HTTP {code}: {short(me, 200)}')

    def jira_connect(self, site, email, token):
        """one step: test what was typed, save it in n8n, sign in through the pipeline with the saved account, list the spaces.
        Empty fields keep what is saved. -> {'result', 'list'}"""
        site, email, token = site.strip(), email.strip(), token.strip()
        saved = self.cred_state('jira')['state'] == 'set'
        base = jira_site(site) if site else ''
        if not saved and not (base and email and token):
            raise UserError('The first time, fill in all three: site address, e-mail and API token.')
        if base and email and token:
            self.jira_signin(base, email, token)
        elif base:
            code, info = http('GET', base + '/rest/api/2/serverInfo', timeout=20)
            if not isinstance(info, dict) or 'baseUrl' not in info:
                raise UserError('There is no Jira at ' + base + '. Type the address you open Jira at, for example https://your-team.atlassian.net.')
        known = (self.db.rows("SELECT value->>'url' AS url FROM soar2.state WHERE key = 'jira:site'") or [{}])[0].get('url')
        if email or token or (base and base != known):
            self.save_cred('jira', {'email': email, 'apiToken': token, 'domain': base})
        if base:
            self.db.run(f"SELECT soar2.state_set('jira:site', jsonb_build_object('url', {lit(base)}, 'at', now()));"
                        + (" DELETE FROM soar2.state WHERE key IN ('jira:meta', 'jira:meta_error', 'check:jira:list');" if base != known else ''))
        return self.run_check('jira', {'list': True})

    def jira_space(self, text):
        """a typed space key -> {id, key, name, types}, looked up in Jira with the saved account"""
        key = jira_key_of(text)
        r = self.run_check('jira', {'key': key})
        lst = r.get('list') or {}
        sp = lst.get('found') if lst.get('key') == key else None
        if not sp:
            res = r['result']
            bad = next((x for x in res.get('steps', []) if x['state'] in ('bad', 'warn') and x['id'] in ('signin', 'site')), None)
            raise UserError(upper1((bad or {}).get('text') or lst.get('key_error') or f'Jira has no space with the key "{key}"') + '. ' + ((bad or {}).get('fix') or 'Check the key: it is the letters in front of your ticket numbers (KAN in KAN-12).'))
        if not sp.get('may_create', True):
            raise UserError(f"The account may see the space {sp['name']} ({key}) but not create tickets in it. Ask a Jira admin to allow it (space settings → Access).")
        if not sp.get('types'):
            raise UserError(f"The space {sp['name']} ({key}) has no issue type (work type) that a ticket can be created with.")
        return sp

    def save_jira_space(self, space, itype):
        """try it first (Jira refuses a ticket without a title only after it checked everything else), then save it in the workflow and check the result"""
        name = f"{space['name']} ({space['key']})"
        probe = self.run_check('jira', {'pick': {'project_id': space['id'], 'project_name': name, 'type_id': itype['id'], 'type_name': itype['name']}})['result']
        if probe.get('state') == 'bad':
            return False, probe
        self.set_node_params([
            (N_JIRA_CREATE, 'project', {'__rl': True, 'mode': 'list', 'value': space['id'], 'cachedResultName': name}),
            (N_JIRA_CREATE, 'issueType', {'__rl': True, 'mode': 'list', 'value': itype['id'], 'cachedResultName': itype['name']})])
        return True, self.run_check('jira')['result']

    # ── tickets: which incident has one, which failed, and getting back in step with Jira (sql/014_tickets.sql) ──
    def tickets(self, p=None):
        """one page of the list: p = {filter, q, limit, offset} -> {counts, total, compared, rows}"""
        return dict(self.db.rows(f'SELECT soar2.tickets({lit(json.dumps(p or {}))}::jsonb) AS t')[0]['t'], **self._ticket_place())

    def _ticket_place(self):
        """where tickets go, whether they can be created now, and the address of Jira for the links"""
        r = self.db.rows("SELECT (SELECT value FROM soar2.state WHERE key = 'check:jira') AS c, (SELECT dry_run FROM soar2.stage WHERE stage = 'case') AS dry, "
                         "soar2.cfg('ticket_budget_per_hour') AS budget")[0]
        c = r['c'] or {}
        ready = bool(c.get('set_up')) and c.get('state') in ('ok', 'warn') and not r['dry']
        return {'jira': {'ready': ready, 'site': c.get('site', ''), 'project': c.get('project', ''), 'issue_type': c.get('issue_type', ''), 'state': c.get('state', ''),
                         'why': '' if ready else 'Jira is switched to "record only" on the Pipeline page.' if r['dry'] else upper1(c.get('text') or 'Jira is not set up yet') + '.'}}

    def ticket_compare(self):
        """ask Jira which of the pipeline's tickets exist (reads only) -> {at, error, in_jira, found_again, gone, left_open, duplicates, without_incident}"""
        return self._wait_check(self.db.rows('SELECT soar2.ticket_compare_request() AS id')[0]['id'], 120)

    def ticket_sync(self, p):
        """get back in step: p = {failed, missing, gone, close, refresh: bool, hours, ids} -> {failed, missing, gone, close, refresh, total, jobs}"""
        place = self._ticket_place()['jira']
        if not place['ready']:
            raise UserError('Tickets cannot be created now. ' + place['why'])
        r = self.db.rows(f'SELECT soar2.ticket_sync({lit(json.dumps(p))}::jsonb) AS t')[0]['t']
        self.kick()
        return r

    def ticket_progress(self, jobs):
        ids = ', '.join(str(int(j)) for j in jobs)
        return self.db.rows(f'SELECT soar2.ticket_sync_progress(ARRAY[{ids}]::bigint[]) AS t')[0]['t']

    def ticket_now(self, incident_id):
        r = self.ticket_sync({'failed': True, 'missing': True, 'gone': True, 'ids': [incident_id]})
        return 'The ticket is being created; it shows up in Jira within a few seconds.' if r['total'] else 'Nothing to do: this incident has its ticket, or is not meant to get one.'

    # ── connection checks: the pipeline asks Jira, Slack or Wazuh with the account saved in n8n (section ⑧, sql/013) ──
    # ── SOC reports (the workflow "SOAR - 24h SOC Report Engine") ──
    def reports(self, limit=30):
        return self.db.rows(f"SELECT soar2.reports('{{\"limit\": {int(limit)}}}'::jsonb) AS r")[0]['r']

    def report_preview(self, start, end):
        """how many alerts and incidents a period has, before a report is asked for"""
        return self.db.rows(f'SELECT soar2.report_preview({lit(start)}, {lit(end)}) AS r')[0]['r']

    def report_ask(self, p):
        """p: from, to (wall-clock times) or hours; type: on_demand | shift_handover; by -> what soar2.report_request says"""
        r = self.db.rows(f"SELECT soar2.report_request({lit(json.dumps(dict(p, source='panel')))}::jsonb) AS r")[0]['r']
        if not r.get('ok'):
            raise UserError(r.get('error') or 'The report could not be ordered.')
        return r

    def report_get(self, rid):
        r = self.db.rows(f'SELECT soar2.report_get({int(rid)}) AS r')
        if not r or not r[0]['r']:
            raise UserError('This report is no longer there.')
        return r[0]['r']

    def report_file(self, rid):
        """-> (file name, the Word file)"""
        r = self.db.rows(f'SELECT soar2.report_get({int(rid)}, true) AS r')[0]['r'] or {}
        if not r.get('document'):
            raise UserError('This report has no Word file.')
        return doc_name(r.get('file_name')), base64.b64decode(r['document'])

    def report_cancel(self, rid):
        r = self.db.rows(f'SELECT soar2.report_cancel({int(rid)}) AS r')[0]['r']
        return 'Cancelled.' if r.get('ok') else r.get('error')

    def report_again(self, rid, what='make', by=''):
        """what: make = the same period once more, send = post the finished report in Slack again"""
        r = self.db.rows(f'SELECT soar2.report_again({int(rid)}, {lit(what)}, {lit(by)}) AS r')[0]['r']
        if not r.get('ok'):
            raise UserError(r.get('error') or 'That did not work.')
        return r

    def report_setup(self):
        """what is set in the nodes of the report workflow"""
        wf = self.side_workflow('report')
        if not wf:
            return {'ready': False}

        def clock(name):
            n = self.node(wf, name) or {}
            return {'on': not n.get('disabled'), 'times': schedule_times((n.get('parameters') or {}).get('rule'))}
        base = (self.env.get('WEBHOOK_URL') or self.n8n_base).rstrip('/')
        form, api, post, idx = (self.node(wf, n) or {'parameters': {}} for n in ('Report form', 'Run Report Now', 'Slack Report', 'Wazuh Indexer Search'))
        url = idx['parameters'].get('url') or ''
        url = '' if re.search(r'<[^>]*>', url) else re.sub(r'/wazuh-alerts-\*/_search$', '', url)
        rl = post['parameters'].get('channelId')
        return {'ready': True, 'id': wf['id'], 'active': bool(wf.get('active')), 'daily': clock('Daily 24h Report'), 'shift': clock('Shift Handover 12h'), 'channel': self.slack_name(rl) if slack_channel_of(rl) else '',
                'form': f"{base}/form/{(form['parameters'].get('options') or {}).get('path', '')}", 'api': f"{base}/webhook/{api['parameters'].get('path', '')}", 'indexer': url, 'indexer_cred': self.cred_state('indexer', wf)}

    def save_report_setup(self, daily=None, shift=None, channel=None):
        """daily, shift: {'on', 'times': ['07:00', ...]}; channel: 'same' = the alerts channel, or (text, listed). None = unchanged"""
        wf = self.side_workflow('report')
        if not wf:
            raise UserError('The report workflow is not in n8n yet. Press "Redeploy the workflows" on the Docker page.')
        for name, want in (('Daily 24h Report', daily), ('Shift Handover 12h', shift)):
            if want is None:
                continue
            n = self._node(wf, name)
            if want['times'] is not None:
                n['parameters']['rule'] = schedule_rule(want['times'])
            n.pop('disabled', None)
            if not want['on']:
                n['disabled'] = True
        if channel == 'same':
            self._node(wf, 'Slack Report')['parameters']['channelId'] = {'__rl': True, 'mode': 'id', 'value': '={{ $json.channel }}'}
        elif channel:
            self._node(wf, 'Slack Report')['parameters']['channelId'] = slack_rl(*channel)
        self.n8n.save_workflow(wf)
        return 'Saved in the report workflow.'

    def indexer_test(self, addr, user, password):
        """asks the Wazuh Indexer how many alerts it stored in the last 24 hours"""
        if not user or not password:
            raise UserError('Type the user and password of the Wazuh Indexer to test them (they are not read back from n8n).')
        url = indexer_url(addr)
        if url == NO_INDEXER:
            raise UserError('Type the address of your Wazuh Indexer first.')
        code, js = http('POST', url, json_body={'size': 0, 'track_total_hits': True, 'query': {'range': {'@timestamp': {'gte': 'now-24h'}}}}, basic=(user, password), timeout=15, insecure=True)
        if code == 200 and isinstance(js, dict) and 'hits' in js:
            t = js['hits'].get('total')
            return True, f"Connected: it stored {(t.get('value') if isinstance(t, dict) else t) or 0:,} alerts in the last 24 hours."
        return False, 'The Wazuh Indexer rejected the user or password.' if code in (401, 403) else f'It is not reachable at {url}: {js}' if code == 0 else f'Unexpected answer HTTP {code}: {short(js, 200)}'

    def save_indexer(self, addr, user, password):
        """an empty address switches it off"""
        wf = self.side_workflow('report')
        if not wf:
            raise UserError('The report workflow is not in n8n yet. Press "Redeploy the workflows" on the Docker page.')
        url, msgs = indexer_url(addr), []
        if self._node(wf, 'Wazuh Indexer Search')['parameters'].get('url') != url:
            self.set_node_params([('Wazuh Indexer Search', 'url', url)], wf)
            msgs.append('Address saved.' if addr.strip() else 'Reports do without the Wazuh Indexer.')
        if user or password:
            msgs.append(self.save_cred('indexer', {'user': user, 'password': password}, wf))
        return ' '.join(msgs) or 'Nothing changed.'

    def set_reports(self, on):
        self.db.run(f"UPDATE soar2.stage SET enabled = {'true' if on else 'false'} WHERE stage = 'report';")
        return 'SOC reports are on.' if on else 'SOC reports are off.'

    def health(self):
        return self.db.rows('SELECT soar2.health() AS h')[0]['h']

    RANGES = {'24h': ('1 hour', 24, 'hour'), '7d': ('6 hours', 28, 'six hours'), '30d': ('1 day', 30, 'day')}

    def activity(self, span='24h'):
        """alerts over time by what became of them, and the numbers above the chart -> {step, bars: [{at, block, review, info, open}], now, before, ...}"""
        step, n, name = self.RANGES.get(span, self.RANGES['24h'])
        first = f"(date_bin('{step}', now(), date_trunc('day', now())) - interval '{step}' * {n - 1})"
        r = self.db.rows(
            f"SELECT (SELECT json_agg(x ORDER BY x.at) FROM (SELECT extract(epoch FROM g)::bigint AS at, COALESCE(a.block, 0) AS block, COALESCE(a.review, 0) AS review, COALESCE(a.info, 0) AS info, COALESCE(a.open, 0) AS open "
            f"  FROM generate_series({first}, now(), interval '{step}') g LEFT JOIN (SELECT date_bin('{step}', a.received_at, date_trunc('day', now())) AS t, count(*) FILTER (WHERE i.band = 'BLOCK') AS block, "
            "    count(*) FILTER (WHERE i.band = 'REVIEW') AS review, count(*) FILTER (WHERE i.band = 'INFO') AS info, count(*) FILTER (WHERE i.band IS NULL) AS open "
            f"    FROM soar2.alert a LEFT JOIN soar2.incident i USING (incident_id) WHERE a.received_at >= {first} GROUP BY 1) a ON a.t = g) x) AS bars, "
            f"  (SELECT json_agg(x.n ORDER BY x.g) FROM (SELECT g, (SELECT count(*) FROM soar2.incident i WHERE i.created_at >= g AND i.created_at < g + interval '{step}') AS n "
            f"    FROM generate_series({first}, now(), interval '{step}') g) x) AS incidents, "
            f"  (SELECT count(*) FROM soar2.alert WHERE received_at >= {first}) AS alerts, "
            f"  (SELECT count(*) FROM soar2.alert WHERE received_at >= {first} - interval '{step}' * {n} AND received_at < {first}) AS alerts_before, "
            f"  (SELECT count(*) FROM soar2.incident WHERE created_at >= {first}) AS incidents_new, "
            "  (SELECT json_build_object('open', count(*), 'block', count(*) FILTER (WHERE band = 'BLOCK'), 'review', count(*) FILTER (WHERE band = 'REVIEW'), 'info', count(*) FILTER (WHERE band = 'INFO')) FROM soar2.incident WHERE status = 'OPEN') AS open_now, "
            "  (SELECT json_build_object('median', percentile_cont(0.5) WITHIN GROUP (ORDER BY d.sec), 'p90', percentile_cont(0.9) WITHIN GROUP (ORDER BY d.sec), 'n', count(*)) FROM ("
            "     SELECT extract(epoch FROM e.ts - i.created_at) AS sec FROM soar2.incident i JOIN LATERAL (SELECT ts FROM soar2.event e WHERE e.incident_id = i.incident_id AND e.type = 'decided' ORDER BY e.event_id LIMIT 1) e ON true "
            f"     WHERE i.created_at >= {first}) d) AS decide, "
            "  (SELECT json_build_object('median', percentile_cont(0.5) WITHIN GROUP (ORDER BY latency_ms / 1000.0), 'n', count(*)) FROM soar2.ai_call WHERE status = 'ok' AND task = 'triage' "
            f"     AND ts >= {first}) AS ai, soar2.ticket_counts() AS tickets")[0]
        try:                                                               # the same alert again is only counted: how often that was
            r['repeats'] = self.db.rows(f"SELECT count(*) AS n FROM soar2.buffer WHERE result = 'duplicate' AND received_at >= {first}" if span == '24h' else
                                        f"SELECT COALESCE(sum(n), 0) AS n FROM soar2.buffer_day WHERE result = 'duplicate' AND day >= ({first})::date")[0]['n']
        except UserError:                                                  # a database from before the alert buffer
            r['repeats'] = 0
        return dict(r, span=span, step=name)

    def latest_incidents(self, n=12):
        return self.db.rows("SELECT 'INC-' || ref AS ref, incident_id, band, category, severity, status, risk_final AS risk, alert_count AS alerts, jira_key, entities->'agents'->>0 AS host, entities->'ips'->>0 AS ip, "
                            f"extract(epoch FROM last_seen) AS at FROM soar2.incident ORDER BY last_seen DESC, ref DESC LIMIT {int(n)}")

    def kick(self):
        """let the pipeline look for waiting work now, not at its next round (an empty batch of alerts creates nothing)"""
        try:
            c = self.cfg(['pipeline_webhook_path', 'alert_webhook_path'])
            self.env.load()
            http('POST', f"{self.n8n_base}/webhook/{c.get('pipeline_webhook_path') or c.get('alert_webhook_path', '')}",
                 headers={'X-Wazuh-Secret': self.env.get('WAZUH_WEBHOOK_SECRET')}, json_body=[], timeout=15)
        except UserError:
            pass

    def run_check(self, service, payload=None, incident=None, timeout=75):
        """-> {'result': {state, code, text, fix, said, steps, ...}, 'list': {...} or None}. Creates and posts nothing (except a
        Slack message when payload has test_text). The secrets stay in n8n."""
        inc = f'{lit(incident)}::uuid' if incident else 'NULL'
        job = self.db.rows(f'SELECT soar2.check_request({lit(service)}, {lit(json.dumps(payload or {}))}::jsonb, {inc}, 0) AS id')[0]['id']
        self._wait_check(job, timeout)
        j = {r['key']: r['value'] for r in self.db.rows(f"SELECT key, value FROM soar2.state WHERE key IN ('check:{service}', 'check:{service}:probe', 'check:{service}:list')")}
        probe = bool((payload or {}).get('pick') or (payload or {}).get('channel'))
        return {'result': j.get(f'check:{service}' + (':probe' if probe else '')) or {}, 'list': j.get(f'check:{service}:list')}

    def _wait_check(self, job, timeout=75):
        """let the pipeline do this check now, and wait for its answer"""
        self.kick()
        t0 = time.time()
        while True:
            time.sleep(1.0)
            r = self.db.rows(f'SELECT status, last_error, attempts, result FROM soar2.job WHERE job_id = {int(job)}')
            j = r[0] if r else {'status': 'cancelled', 'last_error': 'the check was removed', 'attempts': 0}
            if j['status'] == 'done':
                return j['result']
            if j['status'] in ('dead', 'cancelled'):
                raise UserError('The check did not finish: ' + (j['last_error'] or j['status']))
            if time.time() - t0 > timeout:
                self.db.run(f"UPDATE soar2.job SET status = 'cancelled', done_at = now() WHERE job_id = {int(job)} AND status = 'queued';")
                if j['attempts']:
                    raise UserError('n8n started the check but has not answered within ' + str(timeout) + ' seconds. Look at the Health page, then try again.')
                raise UserError('The pipeline did not pick up the check. Look at the Health page: n8n must answer and the main workflow must be on. '
                                'If both are fine, press "Redeploy the workflows" on the Docker page (the workflow may be older than this app).')

    # ── what the one-click fixes do ──
    def requeue(self, stage):
        n = self.db.rows(f"SELECT soar2.requeue({lit(stage)}, 48) AS n")[0]['n']
        self.kick()
        return f'{n} job{"s" if n != 1 else ""} started again.' if n else 'Nothing was waiting.'

    def verdict(self, incident_id, what, by, notes=''):
        """what a person says the incident was: it is closed or kept open accordingly, and that is written in its Slack thread and its ticket"""
        r = self.db.rows(f"SELECT soar2.feedback_apply({lit(incident_id)}, {lit(what)}, {lit(by)}, {lit(notes)}, 'panel') AS r")[0]['r']
        if not r.get('ok'):
            raise UserError(str(r.get('error') or 'The database refused it') + '.')
        self.kick()
        return r['message'] + '.'

    def activate_workflow(self, wid):
        st, js = self.n8n.call('POST', f'/workflows/{wid}/activate')
        if not 0 < st < 300:
            raise UserError(f'n8n could not switch the workflow on ({st}): {short(js, 300)}\n\nPress "Redeploy the workflows" on the Docker page.')
        return 'The workflow is on.'

    @alone('The database is still being updated')
    def db_update(self, say=None):
        """apply v2/sql (repeatable; the seed file only on an empty database, so nothing you removed comes back). say(number, of how many, file name)"""
        have = bool(self.db.rows("SELECT 1 AS x FROM information_schema.tables WHERE table_schema = 'soar2' AND table_name = 'tenant'"))
        files = [f for f in sorted((self.v2 / 'sql').glob('0*.sql')) if not (have and f.name.startswith('003'))]
        if not files:
            raise UserError('The files in the folder sql are missing.')
        for n, f in enumerate(files, 1):
            if say:
                say(n, len(files), f.name)
            self.db._psql(f.read_text(encoding='utf-8'))
        self.note_files('sql')
        return f'The pipeline database is up to date ({len(files)} files applied; your settings and incidents are kept).'

    # ── is what runs as new as the files? (after "git pull", for example) ──
    def files_of(self, what):
        """a fingerprint of the files in sql or workflows: the same on every computer, whatever line endings git gave them"""
        d = self.v2 / what
        files = sorted(d.glob('0*.sql')) if what == 'sql' else sorted([*d.glob('*.js'), *(d / 'lib').glob('*.js')])
        h = hashlib.sha256()
        for f in files:
            h.update(f.relative_to(d).as_posix().encode('utf-8') + b'\0' + f.read_bytes().replace(b'\r\n', b'\n') + b'\0')
        return h.hexdigest()[:32]

    def note_files(self, what):
        self.db.run(f"SELECT soar2.state_set({lit('files:' + what)}, to_jsonb({lit(self.files_of(what))}::text));")

    def files_newer(self, what):
        """False also when nobody has noted yet which files were used"""
        was = self.db.rows(f"SELECT soar2.state_get({lit('files:' + what)}) #>> '{{}}' AS x")[0]['x']
        return bool(was) and was != self.files_of(what)

    @staticmethod
    def open_app(path):
        """start a desktop app so that it keeps running on its own after this app closes"""
        if IS_WIN:
            subprocess.Popen(['explorer.exe', str(path)])
        elif str(path).endswith('.app'):
            subprocess.Popen(['open', str(path)])
        else:
            subprocess.Popen([str(path)], start_new_session=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL)

    def start_ollama(self):
        exe = P.program('ollama_app')
        if not exe:
            raise UserError('Ollama was not found on this computer. Install it from ' + P.PROGRAMS['ollama_app']['get'] + ', or point to it on the page "This computer".')
        if os.path.basename(exe).lower() in ('ollama', 'ollama.exe'):       # the command, not the app: it needs to be told to serve
            subprocess.Popen([exe, 'serve'], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, **({'creationflags': NO_WINDOW} if IS_WIN else {'start_new_session': True}))
        else:
            self.open_app(exe)
        for _ in range(30):
            time.sleep(2)
            if http('GET', 'http://127.0.0.1:11434/api/version', timeout=3, retries=0)[0] == 200:
                return 'Ollama is running. The pipeline notices within a few minutes.'
        raise UserError('Ollama was started but does not answer yet. Give it a minute, then look at the Health page again.')

    def start_docker_desktop(self):
        exe = P.program('docker_app')
        if not exe:
            raise UserError('Docker Desktop was not found on this computer. Start it by hand, or point to it on the page "This computer".')
        self.open_app(exe)
        return 'Docker Desktop is starting. That takes about a minute; the containers then start by themselves.'

    def restart_docker_desktop(self):
        """it is open but answers nothing any more. Its own restart if it still listens to that; else it is ended, with its Linux, and started again"""
        exe = P.program('docker_app')
        if not exe:
            raise UserError('Docker Desktop was not found on this computer. Restart Docker by hand, or point to Docker Desktop on the page "This computer".')
        if run(['docker', 'desktop', 'status'], timeout=10)[0] == 0 and run(['docker', 'desktop', 'restart'], timeout=180)[0] == 0:
            return 'Docker Desktop was restarted. The containers start by themselves.'
        if IS_WIN:
            for name in ('Docker Desktop.exe', 'com.docker.backend.exe', 'com.docker.build.exe'):
                windows('taskkill', '/F', '/T', '/IM', name)
            if windows('wsl', '--terminate', 'docker-desktop', timeout=60)[0] == 124:
                raise UserError('Windows itself (WSL, the part that runs Docker) does not answer either. Restart the computer; everything starts again by itself.')
        elif IS_MAC:
            run(['pkill', '-9', '-f', '/Applications/Docker.app/'], timeout=20)
        else:
            run(['systemctl', '--user', 'stop', 'docker-desktop'], timeout=60)
        time.sleep(3)
        self.open_app(exe)
        return 'Docker Desktop was ended and started again. That takes about a minute; the containers then start by themselves.'

    @alone('Docker is still being restarted')
    def docker_back(self, limit=300):
        """restart_docker_desktop(), and then wait until it answers"""
        text, t0 = self.restart_docker_desktop(), time.time()
        while time.time() - t0 < limit:
            if run(['docker', 'version', '--format', '{{.Server.Version}}'], timeout=10)[0] == 0:
                return 'Docker answers again. The containers start by themselves; n8n is back within a minute.'
            time.sleep(3)
        raise UserError(text + f' It does not answer after {limit // 60} minutes, though. Look at its window: it may be asking you something. If it shows nothing, restart the computer.')

    # ── threat intel ──
    def ti_settings(self):
        raw = self.cfg(['ti_settings']).get('ti_settings') or '{}'
        return json.loads(raw)

    def ti_status(self, wf=None, creds=None):
        wf = wf or self.core()
        creds = creds if creds is not None else self.n8n.credentials()
        last = {r['provider']: r for r in self.db.rows(
            "SELECT DISTINCT ON (provider) provider, verdict, data->>'error' AS error, extract(epoch FROM checked_at) AS epoch, "
            "to_char(checked_at, 'YYYY-MM-DD HH24:MI') AS at FROM soar2.ioc ORDER BY provider, checked_at DESC")}
        parked = {r['provider']: r['until'] for r in self.db.rows(
            "SELECT substr(key, 9) AS provider, to_char(expires_at, 'HH24:MI') AS until FROM soar2.counter "
            "WHERE key LIKE 'ti\\_auth:%' AND expires_at > now()")}
        st = self.ti_settings().get('providers', {})
        out = []
        for spec in TI_SPECS:
            cs = self.cred_state(spec['key'], wf, creds)
            # lookups older than the last change of the key say nothing about the key you saved since
            rows = [last[p] for p in spec['providers'] if p in last and float(last[p]['epoch'] or 0) >= cs.get('changed', 0)]
            park = [parked[p] for p in spec['providers'] if p in parked]
            for r in rows:                                          # MaxMind has no data on test addresses: the key works
                if r['provider'] == 'geoip' and r['error'] == 'HTTP 400':
                    r['verdict'] = 'info'
            rejected = [r for r in rows if r['verdict'] == 'error' and 'rejected' in (r['error'] or '')]
            if cs['state'] == 'set' and not rows and any(p in last for p in spec['providers']) and not park:
                health, text = 'unknown', cs['text'] + '; waiting for the next lookup to confirm it works'
            elif park or rejected:
                health = 'bad'
                text = 'the key was rejected' + (f'; tried again after {park[0]}' if park else '') + '. Check the key and save it again.'
            elif cs['state'] != 'set':
                health, text = 'off', cs['text']
            elif rows and any(r['verdict'] != 'error' for r in rows):
                health = 'ok'
                text = 'working; last lookup ' + max(r['at'] for r in rows)
            else:
                health = 'unknown'
                text = cs['text'] + ('; no lookup yet' if not rows else '; last lookup failed: ' + str(rows[0]['error'] or ''))
            caps = sorted({st.get(p, {}).get('cap_key') for p in spec['providers'] if st.get(p, {}).get('cap_key')})
            out.append({'key': spec['key'], 'title': spec['title'], 'health': health, 'text': text, 'cap_keys': caps})
        return out

    def ti_test(self, key, f):
        st = self.ti_settings().get('providers', {})
        if key == 'abuseipdb':
            if not f.get('value'):
                raise UserError('Type the key to test it.')
            code, js = http('GET', st['abuseipdb']['url'].replace('{value}', '8.8.8.8'), headers={'Key': f['value']})
        elif key == 'otx':
            if not f.get('accessToken'):
                raise UserError('Type the key to test it.')
            code, js = http('GET', 'https://otx.alienvault.com/api/v1/users/me', headers={'X-OTX-API-KEY': f['accessToken']})
        elif key == 'geoip':
            if not (f.get('user') and f.get('password')):
                raise UserError('Type the account ID and the license key to test them.')
            code, js = http('GET', st['geoip']['url'].replace('{value}', '8.8.8.8'), basic=(f['user'], f['password']))
        else:
            if not f.get('value'):
                raise UserError('Type the key to test it.')
            code, js = http('POST', st['threatfox']['url'], headers={'Auth-Key': f['value']}, json_body={'query': 'get_iocs', 'days': 1})
        if code == 200:
            return True, 'The key works.'
        if code in (401, 403):
            return False, f'The key was rejected (HTTP {code}).'
        if code == 0:
            return False, 'The service is not reachable from this computer: ' + str(js)
        return False, f'Unexpected answer HTTP {code}: {short(js, 200)}'

    def ti_unpark(self, providers=None):
        if providers:
            self.db.run('\n'.join(f"DELETE FROM soar2.counter WHERE key = {lit('ti_auth:' + p)};" for p in providers))
        else:
            self.db.run("DELETE FROM soar2.counter WHERE key LIKE 'ti\\_auth:%';")
        return 'It will be used again from the next lookup.'

    def ti_save(self, key, fields, caps):
        spec = next(s for s in TI_SPECS if s['key'] == key)
        msgs = []
        if any(v for v in fields.values()):
            if key == 'geoip' and bool(fields.get('user')) != bool(fields.get('password')) and not self.cred_state(key)['state'] == 'set':
                raise UserError('Type both the account ID and the license key.')
            msgs.append(self.save_cred(key, spec['data'](fields)))
            msgs.append(self.ti_unpark(spec['providers']))       # a fixed key is tried at once, not after the parking time
        if caps:
            msgs.append(self.set_cfg(caps))
        return ' '.join(msgs) or 'Nothing changed.'

    # ── networks ──
    def networks_state(self):
        return {
            'internal': self.db.rows("SELECT cidr::text AS cidr, COALESCE(note, '') AS note, COALESCE(source, '') AS source, "
                                     "COALESCE(to_char(last_seen, 'YYYY-MM-DD HH24:MI'), '') AS last_seen "
                                     "FROM soar2.internal_network ORDER BY (source = 'wazuh-agent'), cidr"),
            'allow': self.db.rows("SELECT ip::text AS ip, COALESCE(reason, '') AS reason FROM soar2.ip_allowlist ORDER BY ip"),
            'assets': self.db.rows("SELECT prefix, weight, COALESCE(note, '') AS note FROM soar2.asset_criticality "
                                   "ORDER BY weight DESC, prefix"),
            'cfg': self.cfg(['internal_domains', 'learn_agent_ips', 'lab_testnets_public'])}

    def add_network(self, cidr, note):
        net = parse_net(cidr)
        self.db.run(f"INSERT INTO soar2.internal_network (cidr, note, source) VALUES ({lit(net)}::cidr, {lit(note)}, 'manual') "
                    "ON CONFLICT (cidr) DO UPDATE SET note = EXCLUDED.note, source = 'manual';")
        return f'{net} added as an internal network.'

    def remove_networks(self, cidrs):
        self.db.run('\n'.join(f'DELETE FROM soar2.internal_network WHERE cidr = {lit(c)}::cidr;' for c in cidrs))
        return f'Removed {len(cidrs)}.'

    def add_allow(self, ip, reason):
        net = parse_net(ip)
        self.db.run(f'INSERT INTO soar2.ip_allowlist (ip, reason) VALUES ({lit(net)}::cidr, {lit(reason)}) '
                    'ON CONFLICT (ip) DO UPDATE SET reason = EXCLUDED.reason;')
        return f'{net} will never be blocked.'

    def remove_allow(self, ips):
        self.db.run('\n'.join(f'DELETE FROM soar2.ip_allowlist WHERE ip = {lit(i)}::cidr;' for i in ips))
        return f'Removed {len(ips)}.'

    def add_asset(self, prefix, weight, note):
        p = (prefix or '').strip().lower()
        if not re.fullmatch(r'[a-z0-9][a-z0-9_.\-]{0,62}', p):
            raise UserError('Type the start of a host name, for example db, prod or dc01.')
        try:
            w = int(str(weight).strip())
        except ValueError:
            raise UserError('The weight is a whole number from 0 to 30.')
        if not 0 <= w <= 30:
            raise UserError('The weight is a whole number from 0 to 30.')
        self.db.run(f'INSERT INTO soar2.asset_criticality (prefix, weight, note) VALUES ({lit(p)}, {w}, {lit(note)}) '
                    'ON CONFLICT (prefix) DO UPDATE SET weight = EXCLUDED.weight, note = EXCLUDED.note;')
        return f'Hosts starting with "{p}" now weigh {w}.'

    def remove_assets(self, prefixes):
        self.db.run('\n'.join(f'DELETE FROM soar2.asset_criticality WHERE prefix = {lit(p)};' for p in prefixes))
        return f'Removed {len(prefixes)}.'

    # ── AI ──
    def ai_state(self):
        models = self.db.rows('SELECT role, provider, base_url, model, enabled FROM soar2.ai_model ORDER BY role')
        stage = self.db.rows("SELECT enabled FROM soar2.stage WHERE stage = 'triage'")
        cfg = self.cfg(['ai_enabled', 'v2_ai_mode', 'ai_triage_scope', 'v2_ai_max_wait_sec', 'ai_background_max_age_min'])
        return {'models': models, 'cfg': cfg,
                'triage_on': bool(stage and stage[0]['enabled']) and str(cfg.get('ai_enabled', '')).lower() in ('true', '1')}

    @staticmethod
    def host_view(url):
        return (url or '').replace('host.docker.internal', '127.0.0.1').replace('//localhost', '//127.0.0.1')

    def ollama_models(self, base_url):
        url = self.host_view(base_url).rstrip('/') + '/api/tags'
        code, js = http('GET', url, timeout=8)
        if code == 0:
            raise UserError('Ollama is not answering at ' + url + '. Start the Ollama app on this computer.')
        if code != 200 or not isinstance(js, dict):
            raise UserError(f'Ollama answered HTTP {code}.')
        return sorted(m.get('name', '') for m in js.get('models', []) if m.get('name'))

    def save_ai(self, on, models, cfg_values):
        sql = [f"UPDATE soar2.stage SET enabled = {'true' if on else 'false'} WHERE stage = 'triage';"]
        for m in models:
            if not m['model'].strip():
                raise UserError(f"Pick a model for the {m['role']} role.")
            if not re.match(r'^https?://', m['base_url'].strip()):
                raise UserError('The Ollama address starts with http://, for example http://host.docker.internal:11434')
            sql.append(f"UPDATE soar2.ai_model SET model = {lit(m['model'].strip())}, base_url = {lit(m['base_url'].strip())}, "
                       f"enabled = {'true' if m['enabled'] else 'false'}, updated_at = now() WHERE role = {lit(m['role'])};")
        self.db.run('\n'.join(sql))
        cfg_values = dict(cfg_values)
        cfg_values['ai_enabled'] = 'true' if on else 'false'
        cur = self.cfg(list(cfg_values))
        self.set_cfg({k: v for k, v in cfg_values.items() if cur.get(k) != v})
        return 'AI settings saved.'

    # ── pipeline ──
    def stages(self):
        return self.db.rows('SELECT stage, enabled, dry_run, COALESCE(note, \'\') AS note FROM soar2.stage ORDER BY stage')

    def set_dry_run(self, flags: dict):
        if flags:
            self.db.run('\n'.join(f"UPDATE soar2.stage SET dry_run = {'true' if v else 'false'} WHERE stage = {lit(k)};"
                                  for k, v in flags.items()))
        return 'Saved.'

    # ── Docker, .env, workflows ──
    def docker_state(self):
        ok, ver = self.docker.available()
        conts = self.docker.containers() if ok else []
        wfs = []
        try:
            if self.api_key():
                wfs = [{'id': w['id'], 'name': w['name'], 'active': w.get('active')} for w in self.n8n.workflows()]
        except UserError:
            pass
        self.env.load()
        return {'docker': ok, 'version': ver, 'containers': conts, 'workflows': wfs, 'has_key': bool(self.api_key())}

    def env_rows(self):
        """[(group title, [(key, value or None when locked, doc, kind)])] for the .env editor"""
        self.env.load()
        keys = self.env.keys()
        groups: dict[str, list] = {}
        for k in [k for k in self.docs.order if k in keys] + [k for k in keys if k not in self.docs.group]:
            g = self.docs.group.get(k, 'secrets' if k in ENV_MANAGED or k in ENV_LOCKED else 'other')
            sized = g == 'capacity' or k.startswith('SOAR_CAPACITY_') or k == 'COMPOSE_PROFILES'
            if k in ENV_LOCKED:
                kind, val = 'locked', None
            elif k in ENV_MANAGED or sized:
                kind, val = 'managed', None
            else:
                kind, val = 'edit', self.env.get(k)
            doc = self.docs.doc.get(k) or ENV_HELP.get(k, '')
            if kind == 'locked':
                doc = f'{ENV_LOCKED[k]}. Locked: changing it here would lock you out of the existing data.'
            elif kind == 'managed' and k in ENV_MANAGED:
                doc = ENV_MANAGED[k][0].upper() + ENV_MANAGED[k][1:] + '.'
            elif kind == 'managed':
                doc = (doc + ' ' if doc else '') + 'Set on the Capacity page, which keeps the safe memory limits.'
                g = 'capacity'
            groups.setdefault(g, []).append((k, val, doc, kind))
        order = ['network', 'pipeline', 'n8n housekeeping', 'capacity', 'images', 'secrets', 'other']
        return [(ENV_GROUP_TITLES.get(g, g.capitalize()), groups[g]) for g in order + [g for g in groups if g not in order] if g in groups]

    def save_env(self, values: dict):
        """-> (message, needs_restart, needs_redeploy)"""
        bad = [k for k in values if k in ENV_LOCKED or k in ENV_MANAGED or self.docs.group.get(k) == 'capacity'
               or k.startswith('SOAR_CAPACITY_') or k == 'COMPOSE_PROFILES']
        if bad:
            raise UserError('These are not changed here: ' + ', '.join(bad))
        with self.env.lock:
            self.env.load()
            changed = {k: v for k, v in values.items() if self.env.get(k) != str(v).strip()}
            old = self.env.get('N8N_PORT')
            if 'N8N_PORT' in changed and 'WEBHOOK_URL' not in changed and f':{old}/' in self.env.get('WEBHOOK_URL') + '/':      # the links in Slack and Jira follow the port
                changed['WEBHOOK_URL'] = self.env.get('WEBHOOK_URL').replace(f':{old}', f":{str(changed['N8N_PORT']).strip()}")
            for k, v in changed.items():
                if not str(v).strip():
                    raise UserError(f'{k} cannot be empty.')
                self.env.set(k, v)
            if changed:
                self.env.save()
        redeploy = any(self.docs.group.get(k) == 'pipeline' or k in ('WEBHOOK_URL', 'N8N_HOST', 'N8N_PORT') for k in changed)
        restart = any(self.docs.group.get(k) != 'pipeline' for k in changed)
        return (f'Saved {len(changed)} change{"s" if len(changed) != 1 else ""} to .env.' if changed else 'Nothing changed.'), restart, redeploy

    def node_available(self):
        rc, out, err = run(['node', '--version'], timeout=20)
        return rc == 0

    # ── the workflows ──
    @alone('The workflows are still being built')
    def deploy(self):
        if not self.node_available():
            raise UserError('Node.js is needed to redeploy the workflows, and was not found. The page Deploy gets it.')
        rc, out, err = run(['node', str(self.v2 / 'workflows' / 'deploy.js')], cwd=str(self.v2.parent), timeout=900)
        self._ids = None
        if rc == 0:
            self.deployed()
        return rc == 0, (out + ('\n' + err if err else '')).strip()

    def deployed(self):
        """deploy.js went through: the IDs can be new, and these are the files that run now"""
        self._ids = None
        try:
            self.note_files('workflows')
        except UserError:
            pass                                                           # only a note

    @alone('The containers are still being started')
    def compose_up(self, timeout=900):
        rc, out, err = self.docker.compose('up', '-d', timeout=timeout)
        return rc == 0, (out + ('\n' + err if err else '')).strip() or 'Done.'

    @alone('A container is still being restarted')
    def restart(self, name):
        return self.docker.restart(name)

    # ── capacity: one size in, every container's limits, parallel executions and workers out (v2/stack/tune.js) ──
    def _tune_json(self, extra):
        if not self.node_available():
            raise UserError('Node.js is needed to size the stack, and was not found. The page Deploy gets it.')
        rc, out, err = run(['node', 'tune.js', '--json', *extra], cwd=str(self.stack), timeout=120)
        try:
            plan = json.loads(out.strip().splitlines()[-1])
        except (ValueError, IndexError):
            raise UserError('Sizing failed: ' + short(err or out, 300))
        if plan.get('error'):
            raise UserError(plan['error'])
        return plan

    @staticmethod
    def _cap_args(inputs, det):
        a = [f"--budget={int(round(float(inputs['gib']) * 1024))}", f"--cpus={int(inputs['cpus'])}",
             f"--mode={inputs['mode']}", f"--docker-mem={det['docker']['mem']}", f"--host-mem={det['host']['mem']}",
             f"--ollama={det['ollama']}", f"--ssd={1 if det.get('ssd') else 0}"]
        if inputs.get('workers') not in (None, '', 'auto'):
            a.append(f"--workers={int(inputs['workers'])}")
        return a

    def capacity_init(self):
        """what this computer has, what is set now, and the inputs that produced it"""
        auto = self._tune_json([])                                  # detects Docker, host RAM, the local model, the disk
        self.env.load()
        cur = {k: self.env.get(k) for k in auto['v']}
        cur['_stages'] = {r['stage']: r for r in self.db.rows(
            "SELECT stage, max_inflight, batch_size FROM soar2.stage WHERE stage IN ('enrich', 'decide', 'notify', 'case')")}
        given = cur.get('SOAR_CAPACITY_BUDGET_MB')
        inputs = {'gib': math.floor((int(given) if given else auto['budget']) / 1024 * 10) / 10,   # down: never more than fits
                  'cpus': int(cur.get('SOAR_CAPACITY_CPUS') or auto['cpus']),
                  'mode': cur.get('SOAR_CAPACITY_MODE') or 'auto', 'workers': cur.get('SOAR_CAPACITY_WORKERS') or 'auto'}
        if not given and self.env.get('N8N_MEM_LIMIT'):              # sized by the earlier tune.js: one container
            inputs['mode'] = 'single'
        return {'detected': auto['detected'], 'fitted': auto['fitted'], 'auto_budget': auto['budget'],
                'current': cur, 'inputs': inputs, 'running': self.capacity_running()}

    def capacity_plan(self, inputs, det):
        return self._tune_json(self._cap_args(inputs, det))

    def capacity_running(self):
        rc, out, err = run(['docker', 'ps', '-a', '--filter', 'label=com.docker.compose.project=' + PROJECT, '--format',
                            '{{.Names}}\t{{.State}}\t{{.Label "com.docker.compose.service"}}'], timeout=30)
        rows = [l.split('\t') for l in out.splitlines() if l.count('\t') >= 2]
        if not rows:
            return []
        rc, ins, err = run(['docker', 'inspect', '--format', '{{.Name}}\t{{.HostConfig.Memory}}\t{{.HostConfig.NanoCpus}}',
                            *[r[0] for r in rows]], timeout=30)
        mem = {}
        for line in ins.splitlines():
            p = line.split('\t')
            if len(p) >= 3:
                mem[p[0].lstrip('/')] = (int(p[1] or 0) // (1024 * 1024), (int(p[2] or 0) / 1e9) or None)
        return [{'name': r[0], 'state': r[1], 'service': r[2], 'mem': mem.get(r[0], (0, None))[0], 'cpus': mem.get(r[0], (0, None))[1]}
                for r in rows]

    def redis_image(self):
        self.env.load()
        img = self.env.get('REDIS_IMAGE')
        if not img:
            ex = EnvFile(self.stack / '.env.example')
            img = ex.get('REDIS_IMAGE')
        return img

    def image_present(self, image):
        rc, out, err = run(['docker', 'image', 'inspect', '--format', '{{.Id}}', image], timeout=30)
        return rc == 0

    @alone('The sizes are still being changed')
    def capacity_apply(self, inputs, det, restart=True):
        """write the sizes (.env capacity block + pipeline feed), then recreate the changed containers; volumes are kept"""
        rc, out, err = run(['node', 'tune.js', *self._cap_args(inputs, det)], cwd=str(self.stack), timeout=180)
        log = [out.strip()] + ([err.strip()] if err.strip() else [])
        if rc != 0:
            raise UserError('Sizing failed: ' + short(err or out, 400))
        self.env.load()
        if not restart:
            return True, '\n'.join(log) + '\n\nSaved. The containers keep their old sizes until you restart them.'
        queue = self.env.get('N8N_EXECUTIONS_MODE') == 'queue'
        if not queue:                       # back to one container: stop the workers and Redis (their volume stays)
            rc, o, e = self.docker.compose('--profile', 'queue', 'rm', '-s', '-f', 'n8n-worker', 'redis', timeout=300)
            log.append((o + e).strip())
        rc, o, e = self.docker.compose('up', '-d', timeout=900)
        log.append((o + e).strip())
        if rc != 0:
            return False, '\n'.join(x for x in log if x) + '\n\nDocker could not start the stack (see above). Your data is untouched.'
        t0 = time.time()
        up = False
        while time.time() - t0 < 240:       # n8n answers again (it re-activates the workflows on its own)
            code, _ = http('GET', self.n8n_base + '/healthz', timeout=5, retries=0)
            if code == 200:
                up = True
                break
            time.sleep(3)
        running = self.capacity_running()
        want_workers = int(self.env.get('N8N_WORKERS') or 0) if queue else 0
        have_workers = sum(1 for r in running if r['service'] == 'n8n-worker' and r['state'] == 'running')
        n8n = next((r for r in running if r['service'] == 'n8n'), None)
        lines = [f"n8n {'answers' if up else 'did NOT answer within 4 minutes'} at {self.n8n_base}",
                 f"n8n container: {n8n['mem'] if n8n else '?'} MiB limit ({self.env.get('N8N_MEM_LIMIT')} planned)",
                 f"workers running: {have_workers} of {want_workers}"]
        ok = up and have_workers == want_workers and (not n8n or f"{n8n['mem']}m" == self.env.get('N8N_MEM_LIMIT'))
        self._ids = None
        return ok, '\n'.join(x for x in log if x) + '\n\n' + '\n'.join(lines) + (
            '\n\nDone: the stack runs with the new sizes. Nothing was deleted.' if ok else '\n\nCheck the lines above; nothing was deleted.')

    @alone('The containers are still being restarted')
    def restart_stack(self):
        """restart every container of the stack, keeping all data (no volume is touched)"""
        rc, o, e = self.docker.compose('restart', timeout=600)
        return rc == 0, (o + e).strip() or 'Restarted.'

    # ── backup ──
    def export_settings(self):
        wf = self.core()
        g = lambda n, p: self._node(wf, n)['parameters'].get(p)
        way, name = self.way_in()
        return {
            'exported_at': datetime.now().isoformat(timespec='seconds'),
            'note': 'Settings of the Wazuh SOAR pipeline. Secrets (credentials, passwords, keys) are not included.',
            'workflow': {'slack_channel': g(N_SLACK_POST, 'channelId'), 'slack_approval_channel': g(N_SLACK_APPROVE, 'channelId'),
                         'jira_project': g(N_JIRA_CREATE, 'project'), 'jira_issue_type': g(N_JIRA_CREATE, 'issueType'),
                         'wazuh_api_url': g(N_WAZUH_TOKEN, 'url'), 'webhook_path': self._node(way, name)['parameters'].get('path')},
            'config': {r['name']: r['value'] for r in self.config_all()},
            'ai_models': self.db.rows('SELECT role, provider, base_url, model, enabled FROM soar2.ai_model ORDER BY role'),
            'stages': self.stages(),
            'internal_networks': self.db.rows("SELECT cidr::text AS cidr, note FROM soar2.internal_network "
                                              "WHERE source IS DISTINCT FROM 'wazuh-agent' ORDER BY cidr"),
            'never_block': self.db.rows('SELECT ip::text AS ip, reason FROM soar2.ip_allowlist ORDER BY ip'),
            'important_hosts': self.db.rows('SELECT prefix, weight, note FROM soar2.asset_criticality ORDER BY prefix'),
            'env': {k: self.env.get(k) for k in self.env.keys() if k not in ENV_LOCKED and k not in ENV_MANAGED},
        }
