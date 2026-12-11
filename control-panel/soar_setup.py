# -*- coding: utf-8 -*-
"""
soar_setup.py: puts the complete SOAR on a computer with one button, and repairs or updates it later.

A run goes through STEPS in order. Each step has a look (there_…: is its result already here?) and, if it is not, the work (do_…) and a second look. So it does not
matter where the last run ended, or why: the next one goes on from there and does nothing twice. A step that cannot go on without you (a password, a restart of
Windows, a program that only you may install) ends the run with a Stop: what is wrong, what to do, and the buttons that start the run again.

What it downloads comes from the makers themselves and is checked before it runs: Node.js by its checksum, Docker Desktop and Ollama by their signature, the containers
and the AI models by Docker and Ollama. Your n8n password is used once, for your account, and is never written down.

No window in here: the page "Deploy" (window/deploy.py) shows what this file tells it. Standard library only, Python 3.8 or newer.
"""
from __future__ import annotations

import ctypes
import errno
import hashlib
import json
import os
import platform
import queue
import re
import secrets
import shutil
import socket
import subprocess
import sys
import tarfile
import threading
import time
import traceback
import urllib.error
import urllib.request
import zipfile
from datetime import datetime
from http.client import HTTPConnection, HTTPException
from pathlib import Path

import soar_core as S
import soar_paths as P

IS_WIN, IS_MAC = P.IS_WIN, P.IS_MAC
GB = 1e9
NODE_MIN, COMPOSE_MIN, WSL_MIN = 18, (2, 20, 2), (2, 1, 5)
NODE_SITE = 'https://nodejs.org/dist'
DOCKER_SITE = 'https://desktop.docker.com/win/main/{}/Docker%20Desktop%20Installer.exe'
DOCKER_TERMS = 'https://www.docker.com/legal/docker-subscription-service-agreement'
OLLAMA_SITE = 'https://ollama.com/download/OllamaSetup.exe'
OLLAMA = 'http://127.0.0.1:11434'
OLLAMA_REGISTRY = 'https://registry.ollama.ai/v2/'
SIZE = {'docker': 0.6, 'node': 0.04, 'images': 1.5, 'ollama': 2.0}              # downloads in GB, for the list on the page
ROOM = {'Docker Desktop': (8, 'docker'), 'the containers': (6, 'docker'), 'Ollama': (7, 'own'), 'Node.js': (0.2, 'own')}      # GB on the disk, and which disk
MODEL_ROLES = ('triage', 'fast', 'deep')
AGAIN = (3, 10)                                                                 # seconds until a step that failed is tried again

STEPS = [  # id, title, what it is, the steps whose result it needs
    ('programs', 'Docker and Node.js', 'The programs everything runs with. What is missing is downloaded from its maker and installed.', ()),
    ('docker', 'Starting Docker', 'Starts it if it is off, and waits until it answers.', ('programs',)),
    ('keys', 'Passwords and keys', 'Random passwords for the database, n8n and the queue. Nobody needs to know them, and they stay on this computer.', ()),
    ('size', 'Size for this computer', 'Measures this computer and gives every container its share of the memory.', ()),
    ('images', 'Downloading the containers', 'n8n, PostgreSQL and Redis, about 1.5 GB.', ('docker', 'keys', 'size')),
    ('start', 'Starting the containers', 'The database first, then n8n and its workers.', ('images',)),
    ('account', 'Your n8n account', 'Your account in n8n, and the key this app works with.', ('start',)),
    ('database', 'Pipeline database', 'The tables and functions of the pipeline.', ('start',)),
    ('workflows', 'Workflows', 'Builds the four workflows in n8n and switches them on.', ('account', 'database')),
    ('proof', 'Test with an alert', 'Made-up alerts go the whole way through, and are removed again.', ('workflows',)),
    ('ai', 'AI triage', 'Ollama and its models on this computer, checked from inside the pipeline.', ('workflows',)),
]
TITLE = {s[0]: s[1] for s in STEPS}

# what you choose on the page. ai: both, small (one small model for everything), none, '' = leave it as it is; yes: what you allowed with a button
WANT = {'ai': '', 'email': '', 'password': '', 'code': '', 'licence': False, 'yes': ()}
KEPT = ('ai', 'email', 'licence')                                               # what is remembered until it is done, so that you need not type it again. Never the password


class Stop(S.UserError):
    """it cannot go on without you. do: what to do, one line each; answers: the buttons, (label, permission): they start the run again with that permission ('' = just again);
    ask: the fields to fill in (account, signin, code); command: to copy; link: (label, address); page: the page that helps; said: what the program itself said;
    passing: it may be over in a moment, so the step is tried again by itself before you hear of it"""

    def __init__(self, title, text='', do=(), answers=(('Try again', ''),), ask='', command='', link=(), page='', said='', passing=False):
        super().__init__(title + ('. ' + text if text else ''))
        self.title, self.text, self.do, self.answers, self.ask, self.command, self.link, self.page, self.said = title, text, list(do), list(answers), ask, command, link, page, said
        self.passing, self.step = passing, ''


class Halted(Exception):
    """you pressed Stop"""


# ── this computer ────────────────────────────────────────────────────────────
def memory():
    """bytes of memory, 0 = unknown"""
    try:
        if IS_WIN:
            class Status(ctypes.Structure):
                _fields_ = [('length', ctypes.c_ulong), ('load', ctypes.c_ulong)] + [(n, ctypes.c_ulonglong) for n in ('total', 'free', 'page', 'page_free', 'virtual', 'virtual_free', 'extended')]
            s = Status(length=ctypes.sizeof(Status))
            return s.total if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(s)) else 0
        return os.sysconf('SC_PAGE_SIZE') * os.sysconf('SC_PHYS_PAGES')
    except (OSError, ValueError, AttributeError):
        return 0


def home_of(what):
    """the folder whose disk takes it: docker (its containers), models (of Ollama), own (programs and downloads of this app)"""
    home = Path.home()
    if what == 'docker':
        return Path(os.environ.get('LOCALAPPDATA') or home) if IS_WIN else home if IS_MAC else Path('/var/lib')
    if what == 'models':
        return Path(os.environ.get('OLLAMA_MODELS') or home / '.ollama')
    return P.state_dir()


def disk_of(what):
    """home_of(what), or the nearest folder above it that is already there"""
    d = home_of(what)
    while not d.exists() and d != d.parent:
        d = d.parent
    return d


def free(what):
    """free GB on the disk of home_of(what)"""
    try:
        return shutil.disk_usage(str(disk_of(what))).free / GB
    except OSError:
        return 999.0


def short_of(loads):
    """loads: [(what, GB)], see Setup.downloads -> a sentence when a disk is too small for them, '' = there is room"""
    disks = {}
    for what, gb in loads:
        need, where = ROOM.get(what, (gb, 'models'))
        d = disk_of(where)
        x = disks.setdefault(d.stat().st_dev, [d, 0.0, free(where)])
        x[1] += need
    return ' '.join(f'The disk of "{d.anchor if IS_WIN else d}" needs about {need + 2:.0f} GB of free space for this, and has {have:.1f} GB.' for d, need, have in disks.values() if have < need + 2)


def size_of(gb):
    return f'{gb:.1f} GB' if gb >= 1 else f'{gb * 1000:.0f} MB'


def for_how_long(sec):
    return f'{int(sec)} s' if sec < 60 else f'{int(sec // 60)} min {int(sec % 60):02d} s'


def became(i):
    """what the test alerts became: incident INC-7, or incidents INC-7, INC-8"""
    return ('incident ' if i['n'] == 1 else 'incidents ') + i['ref']


def best_ai(ram=None, room=None):
    """which models this computer can carry: both, small or none"""
    ram, room = memory() / 2 ** 30 if ram is None else ram, free('models') if room is None else room
    return 'both' if ram >= 22 and room >= 25 else 'small' if ram >= 11 and room >= 15 else 'none'


def password_problem(p):
    """what n8n would say about this password; '' = fine"""
    return ('Type a password, or press "Generate".' if not p else 'It needs at least 8 characters.' if len(p) < 8 else 'n8n takes at most 64 characters.' if len(p) > 64
            else 'It needs a number.' if not re.search(r'\d', p) else 'It needs a capital letter.' if not re.search('[A-Z]', p) else '')


def mail_problem(m):
    return '' if re.fullmatch(r'[^@\s"<>(),;:]+@[^@\s.]+(\.[^@\s.]+)+', (m or '').strip()) else 'Type an e-mail address, for example you@example.com.'


def new_password():
    """20 characters that nobody confuses, with a capital letter and a number"""
    while True:
        p = ''.join(secrets.choice('abcdefghijkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789') for _ in range(20))
        if not password_problem(p):
            return p


def powershell(text, timeout=60):
    exe = os.path.join(os.environ.get('SystemRoot') or 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe')
    return S.run([exe, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-Command', '[Console]::OutputEncoding = [Text.Encoding]::UTF8; ' + text], timeout=timeout)


def windows_facts():
    """what decides whether Docker can run here. hyper: the virtual machines of Windows are on; firmware: the processor's part of it is on (counts only while hyper is off);
    part: the Windows feature they need (1 = on, 2 = off, 3 = not there); None = Windows does not say"""
    v = sys.getwindowsversion()
    f = {'build': v.build, 'server': v.product_type != 1, 'arm': False, 'hyper': None, 'firmware': None, 'part': None}
    rc, out, _ = powershell("$p = @(Get-CimInstance Win32_Processor)[0]; $f = Get-CimInstance Win32_OptionalFeature -Filter \"Name='VirtualMachinePlatform'\"; "
                            '@{hyper = (Get-CimInstance Win32_ComputerSystem).HypervisorPresent; firmware = $p.VirtualizationFirmwareEnabled; arm = ($p.Architecture -eq 12); part = $f.InstallState} | ConvertTo-Json -Compress')
    try:
        f.update({k: v for k, v in json.loads(out).items() if k in f})
    except ValueError:
        pass
    return f


def wsl_version():
    """(2, 7, 8), or None: the Linux part of Windows is not there, or only its first version"""
    os.environ.setdefault('WSL_UTF8', '1')
    rc, out, _ = S.windows('wsl', '--version')
    m = re.search(r'(\d+)\.(\d+)\.(\d+)', out.replace('\0', ''))
    return tuple(map(int, m.groups())) if rc == 0 and m else None


def started():
    """when this Windows was started for the last time. Shutting down and switching on again does not count: that only puts it to sleep"""
    f = ctypes.windll.kernel32.GetTickCount64
    f.restype = ctypes.c_ulonglong
    return time.time() - f() / 1000


def run_elevated(exe, args, verb='runas', limit=1800):
    """a program with the rights of an administrator: Windows asks you first -> its exit code; None = you (or a rule of your company) said no"""
    class Info(ctypes.Structure):
        _fields_ = [('size', ctypes.c_ulong), ('mask', ctypes.c_ulong), ('window', ctypes.c_void_p), ('verb', ctypes.c_wchar_p), ('file', ctypes.c_wchar_p), ('args', ctypes.c_wchar_p),
                    ('folder', ctypes.c_wchar_p), ('show', ctypes.c_int), ('instance', ctypes.c_void_p), ('list', ctypes.c_void_p), ('name', ctypes.c_wchar_p), ('key', ctypes.c_void_p),
                    ('hotkey', ctypes.c_ulong), ('icon', ctypes.c_void_p), ('process', ctypes.c_void_p)]
    shell, kernel = ctypes.WinDLL('shell32', use_last_error=True), ctypes.WinDLL('kernel32', use_last_error=True)
    kernel.WaitForSingleObject.argtypes, kernel.GetExitCodeProcess.argtypes, kernel.CloseHandle.argtypes = [ctypes.c_void_p, ctypes.c_ulong], [ctypes.c_void_p, ctypes.POINTER(ctypes.c_ulong)], [ctypes.c_void_p]
    i = Info(size=ctypes.sizeof(Info), mask=0x40 | 0x100 | 0x400, verb=verb, file=str(exe), args=subprocess.list2cmdline([str(a) for a in args]), show=0)      # its handle; wait for it; no error windows
    if not shell.ShellExecuteExW(ctypes.byref(i)) or not i.process:
        return None
    code = ctypes.c_ulong(0)
    try:
        if kernel.WaitForSingleObject(i.process, int(limit * 1000)) != 0:
            return 124
        kernel.GetExitCodeProcess(i.process, ctypes.byref(code))
        return code.value
    finally:
        kernel.CloseHandle(i.process)


def signed_by(file, maker):
    """is this program signed by its maker, and does Windows accept the signature? -> '' or what is wrong"""
    path = str(file).replace("'", "''")
    rc, out, err = powershell(f"$s = Get-AuthenticodeSignature -LiteralPath '{path}'; \"$($s.Status)\"; $s.SignerCertificate.SubjectName.Format($true)", 180)
    status, *who = [x.strip() for x in out.strip().splitlines()] or ['']       # one attribute per line: a name with commas in it cannot pass for another attribute
    if status != 'Valid':
        return 'its signature is ' + (status or 'unreadable' + (': ' + S.short(err.strip(), 120) if err.strip() else ''))
    owner = [re.sub(r'[.,"]', '', x[2:]).lower() for x in who if x.startswith('O=')]
    return '' if owner == [maker.lower()] else 'it is signed by somebody else: ' + S.short(', '.join(x for x in who if x), 120)


def awake():
    """the computer does not fall asleep while it works; call the result when it is done"""
    if IS_WIN:
        f = ctypes.windll.kernel32.SetThreadExecutionState
        f.argtypes, f.restype = [ctypes.c_ulong], ctypes.c_ulong
        f(0x80000001)
        return lambda: f(0x80000000)
    if IS_MAC:
        try:
            p = subprocess.Popen(['caffeinate', '-i', '-w', str(os.getpid())], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return p.terminate
        except OSError:
            pass
    if inhibit_allowed():                                                   # Linux: until it is done, and no longer than this app runs. Closing the lid still sends it to sleep
        try:
            p = S.start(['systemd-inhibit', '--what=sleep:idle', '--who=SOAR Control Panel', '--why=Deploying the SOAR', '--mode=block',
                         'sh', '-c', f'while kill -0 {os.getpid()} 2>/dev/null; do sleep 10; done'], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            return lambda: S.end(p)
        except OSError:
            pass
    return lambda: None


def inhibit_allowed():
    """Linux: may this user hold off sleep? logind says yes on a desktop, and no over SSH or in WSL (a session without a seat)"""
    if not shutil.which('systemd-inhibit'):
        return False
    try:
        return subprocess.run(['systemd-inhibit', '--what=sleep:idle', '--who=SOAR Control Panel', '--why=Checking', '--mode=block', 'true'],
                              stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=15).returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


def keeps_awake():
    """can awake() keep this computer from sleeping?"""
    return IS_WIN or IS_MAC or inhibit_allowed()


CURL = (('apt-get', 'sudo apt-get install -y curl'), ('dnf', 'sudo dnf install -y curl'), ('zypper', 'sudo zypper --non-interactive install curl'), ('pacman', 'sudo pacman -S --needed --noconfirm curl'))


def with_curl(command):
    """the installers of Docker and Ollama come with curl and need it themselves, and a new Ubuntu desktop may have none: then it is installed first"""
    if IS_WIN or IS_MAC or shutil.which('curl'):
        return command
    first = next((how for tool, how in CURL if shutil.which(tool)), '')
    return f'{first} && {command}' if first else command


def port_free(port):
    """does nobody on this computer listen at this port? (neither on all its addresses nor on its own one alone)"""
    for host in ('0.0.0.0', '127.0.0.1'):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            if IS_WIN:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            s.bind((host, int(port)))
            s.listen(1)
        except (OSError, OverflowError, ValueError):
            return False
        finally:
            s.close()
    return True


def port_user(port):
    """the program that has this port, if this computer tells"""
    if IS_WIN:
        rc, out, _ = powershell(f'(Get-NetTCPConnection -State Listen -LocalPort {int(port)} | Select-Object -First 1 | ForEach-Object {{ (Get-Process -Id $_.OwningProcess).ProcessName }})', 30)
        return out.strip() if rc == 0 else ''
    rc, out, _ = S.run(['lsof', '-nP', f'-iTCP:{int(port)}', '-sTCP:LISTEN'], timeout=20)
    return out.splitlines()[1].split()[0] if rc == 0 and len(out.splitlines()) > 1 else ''


def next_port(port):
    return next((p for p in range(int(port) + 1, int(port) + 200) if port_free(p)), None)


# ── downloads ────────────────────────────────────────────────────────────────
WAITS = (2, 5, 10, 20, 30, 60)                                                  # seconds between two tries of a download


def fetch(url, file, sha256='', tell=lambda done, total: None, wait=time.sleep, tries=len(WAITS), opener=None):
    """downloads url to file -> the path. A connection that breaks is taken up again, and so is a download that was stopped yesterday, as long as the server still has the
    same file. wait(seconds) may raise to stop it. A wrong checksum deletes the file: what arrives here is whole, or nothing arrives"""
    file = Path(file)
    part, memo = file.with_name(file.name + '.part'), file.with_name(file.name + '.part.json')
    file.parent.mkdir(parents=True, exist_ok=True)
    open_ = (opener or urllib.request.build_opener()).open
    failed, why = 0, ''
    while True:
        have, known = 0, {}
        try:
            known = json.loads(memo.read_text(encoding='utf-8'))
            have = part.stat().st_size if known.get('url') == url and known.get('tag') else 0
        except (OSError, ValueError, AttributeError):
            pass
        head = {'User-Agent': 'SOAR-Control-Panel/1.0', 'Accept-Encoding': 'identity'}
        if have:
            head.update({'Range': f'bytes={have}-', 'If-Range': known['tag']})
        start = have
        try:
            with open_(urllib.request.Request(url, headers=head), timeout=60) as r:
                if have and not re.match(rf'bytes {have}-', r.headers.get('Content-Range') or ''):      # from the beginning: the server has another file now, or cannot go on
                    have = start = 0
                    if r.status == 206:
                        part.unlink()
                        raise ConnectionError('the server went on at the wrong place')
                tag = r.headers.get('ETag') or ''
                tag = tag if tag and not tag.startswith('W/') else r.headers.get('Last-Modified') or ''
                left = r.headers.get('Content-Length')
                total = have + int(left) if left and left.isdigit() else 0
                memo.write_text(json.dumps({'url': url, 'tag': tag}), encoding='utf-8')
                with open(part, 'ab' if have else 'wb') as out:
                    while True:
                        wait(0)
                        block = r.read(1 << 18)
                        if not block:
                            break
                        out.write(block)
                        have += len(block)
                        tell(have, total)
            if total and have < total:
                raise ConnectionError('the connection broke off')
            break
        except urllib.error.HTTPError as e:
            e.close()                                                           # what came with it is not read
            if e.code == 416:                                                   # nothing is left to send: it was complete, or it is another file now
                total = re.search(r'/(\d+)\s*$', e.headers.get('Content-Range') or '')
                if total and int(total.group(1)) == have:
                    break
                part.unlink()
            elif e.code < 500 and e.code not in (408, 429):
                raise S.UserError(f'{url} answers {e.code} {e.reason}')
            why = f'the server answers {e.code}'
        except OSError as e:                                                    # URLError, resets, time limits and a full disk are all of this kind
            if e.errno == errno.ENOSPC:
                raise S.UserError(f'The disk is full: "{file.parent}" cannot take the rest of the download.')
            why = str(getattr(e, 'reason', e)) or type(e).__name__
        except HTTPException as e:
            why = str(e) or type(e).__name__
        failed = 1 if have - start > 1 << 20 else failed + 1                    # it moved on: that counts as a good try
        if failed > tries:
            raise S.UserError(f'The download does not get through ({S.short(why, 200)}). It goes on where it stopped when you try again.')
        wait(WAITS[min(failed, len(WAITS)) - 1])
    if sha256:
        h = hashlib.sha256()
        with open(part, 'rb') as f:
            for block in iter(lambda: f.read(1 << 20), b''):
                h.update(block)
        if h.hexdigest() != sha256:
            part.unlink()
            raise S.UserError('What arrived is not the file its maker published (the checksum differs). It was deleted. Something between you and the server changed it, such as a proxy; try again, or try another network.')
    os.replace(part, file)
    memo.unlink()
    return file


# ── n8n's own sign-in ────────────────────────────────────────────────────────
class Door:
    """what the sign-in page of n8n does: used once, to make the key of this app"""

    def __init__(self, port):
        self.port, self.cookie, self.me = int(port), '', secrets.token_hex(16)

    def call(self, method, path, body=None, timeout=60):
        c = HTTPConnection('127.0.0.1', self.port, timeout=timeout)
        head = {'Accept': 'application/json', 'Content-Type': 'application/json', 'browser-id': self.me, 'Connection': 'keep-alive', **({'Cookie': self.cookie} if self.cookie else {})}
        try:
            c.request(method, '/rest' + path, None if body is None else json.dumps(body), head)
            r = c.getresponse()
            for x in r.headers.get_all('Set-Cookie') or []:
                if x.startswith('n8n-auth='):
                    self.cookie = x.split(';')[0]
            js = S._parse(r.read())
            return r.status, js if isinstance(js, dict) else {'message': S.short(str(js), 300)}
        except (OSError, HTTPException, ValueError) as e:
            return 0, {'message': str(e) or type(e).__name__}
        finally:
            c.close()


# ── what Docker says, in words that help ─────────────────────────────────────
NETWORK = r'no such host|i/o timeout|TLS handshake timeout|connection refused|connection reset|connection was forcibly closed|unexpected EOF|: EOF|context deadline exceeded|temporary failure|network is unreachable|Client\.Timeout|wsarecv|5\d\d (?:Bad Gateway|Service Unavailable|Gateway|Internal Server)'
PORTS = r'port is already allocated|address already in use|ports are not available|forbidden by its access permissions|failed to bind host port'


def explain(said):
    """a Stop for what Docker said, or None: nothing known"""
    has = lambda p: re.search(p, said, re.I)
    tail = '\n'.join(said.strip().splitlines()[-6:])
    if has(r'toomanyrequests|rate limit'):
        return Stop('Docker Hub gives this connection nothing more for now', 'It limits the downloads per hour for everybody who is not signed in, and your network has used them up.',
                    ['Wait an hour and press "Try again". What is already here stays.', 'Or sign in to a free Docker account in Docker Desktop: then you have a limit of your own.'], said=tail)
    if has(r'no space left|not enough space|disk is full|disk quota'):
        return Stop('The disk is full', f'Docker cannot store its containers: {free("docker"):.1f} GB are free.', ['Free some space on the disk Docker uses, at least 6 GB.',
                    'Docker keeps old containers of other projects: "docker system df" shows how much, and Docker Desktop removes them on its page "Images".'], said=tail)
    if has(r'no matching manifest|exec format error'):
        return Stop('There is no version of it for this kind of processor', f'Your processor: {platform.machine()}. The SOAR needs a 64-bit one (x64 or ARM64).', said=tail)
    if has(r'manifest unknown|manifest for \S+ not found|not found: manifest|pull access denied|repository does not exist'):
        return Stop('Docker Hub does not know this version', 'The names of the containers are in the file stack/.env (PG_IMAGE, N8N_IMAGE, REDIS_IMAGE).', ['Compare them with the ones in stack/.env.example and correct the wrong one.'], said=tail)
    if has(r'x509|certificate (?:signed by unknown|has expired|is not)'):
        return Stop('Docker does not trust the connection', 'Something in your network opens encrypted connections, such as a company proxy or a virus scanner, or the clock of this computer is wrong.',
                    ['Check the date and time of this computer.', 'Try another network, or ask whoever runs this one to let Docker Hub through.'], said=tail)
    if has(r'mounts denied|is not shared from the host|drive is not shared|not shared'):
        return Stop('Docker may not read the project folder', 'Docker Desktop has a list of the folders it may use, and this one is not on it.',
                    ['Docker Desktop → Settings → Resources → File sharing: add the project folder, then "Apply".', 'Or move the project into your own user folder.'], said=tail)
    if has(r'non-overlapping|address pools have been fully subnetted'):
        return Stop('Docker has no network left', 'Other projects have used up its private networks.', ['This removes the ones nobody uses any more; it touches no containers and no data.'], command='docker network prune', said=tail)
    if has(r'error getting credentials|credential helper|docker-credential'):
        return Stop('Docker cannot read its saved sign-in', '', ['Sign out of Docker Hub with this command. The SOAR needs no sign-in.'], command='docker logout', said=tail)
    if has(r'input/output error|read-only file system|driver failed programming|failed to create shim|failed to set up container networking'):
        return Stop('Docker itself has a problem', 'A restart of Docker usually solves it. Your data stays.', answers=[('Restart Docker Desktop', 'restart_docker'), ('Try again', '')] if P.program('docker_app') else [('Try again', '')], said=tail)
    if has(NETWORK):
        return Stop('Docker does not reach its download server', 'The connection to Docker Hub (registry-1.docker.io) does not work, or breaks off again and again.',
                    ['Check that this computer is online. A VPN or a company network may block it.', 'Press "Try again": what has arrived stays, and it goes on from there.'], said=tail)
    return None


# ── one run ──────────────────────────────────────────────────────────────────
class Setup:
    """be: soar_core.Backend. tell(what, **data) hears everything, from the thread of the run: step (id, state, text, took), at (id, text, done, total), hold (id, stop) and log (text)"""

    def __init__(self, be, want=None, tell=None):
        self.be, self.tell = be, tell or (lambda what, **data: None)
        self.want = dict(WANT, **{k: v for k, v in (want or {}).items() if v is not None})
        self.yes = set(self.want['yes'])
        self.halt, self.now, self.facts, self.new_docker, self.works = threading.Event(), '', {}, False, False
        self.sent = []                  # where the test alerts of this run came from: a second try takes another address, or it would count the alerts of the first as its own
        if 'skip_ai' in self.yes:
            self.want['ai'] = 'none'
        if 'small_ai' in self.yes:
            self.want['ai'] = 'small'

    # ── time ──
    clock = staticmethod(time.monotonic)

    def wait(self, seconds):
        if self.halt.wait(seconds):
            raise Halted()

    def until(self, ask, limit, say=None, every=3.0):
        """asks again and again -> the first answer that counts, or None when the time is over"""
        t0 = self.clock()
        while True:
            x = ask()
            if x:
                return x
            t = self.clock() - t0
            if t > limit:
                return None
            if say:
                self.at(say(t) if callable(say) else f'{say} ({for_how_long(t)})')
            self.wait(every)

    def hold(self, stop, ask):
        """something only you can do, outside this app: shown until it is done, then the run goes on by itself"""
        self.sign(stop)
        self.log('waits for you: ' + str(stop))
        self.tell('hold', id=self.now, stop=stop)
        while not ask():
            self.wait(4)
        self.tell('hold', id=self.now, stop=None)

    # ── what it tells ──
    def hidden(self, text):
        return S.hide(str(text), [*self.fact('secrets', self.be.known_secrets), self.want['password']])

    def sign(self, stop):
        """which step it belongs to; and what a program said may hold a password"""
        stop.step, stop.text, stop.said = self.now, self.hidden(stop.text), self.hidden(stop.said)
        return stop

    def at(self, text='', done=None, total=None):
        self.tell('at', id=self.now, text=self.hidden(text), done=done, total=total)

    def log(self, text):
        for line in self.hidden(text).rstrip().splitlines():
            line = f'{datetime.now():%H:%M:%S}  {line}'
            self.tell('log', text=line)
            try:
                with open(self.log_file(), 'a', encoding='utf-8') as f:
                    f.write(line + '\n')
            except OSError:
                pass

    @staticmethod
    def log_file():
        return P.state_dir() / 'deploy.log'

    # what this app remembers about this installation between two runs
    def noted(self, name=None):
        try:
            d = json.loads((P.state_dir() / 'deploy.json').read_text(encoding='utf-8')).get(str(self.be.v2), {})
        except (OSError, ValueError, AttributeError):
            d = {}
        return d if name is None else d.get(name)

    def note(self, **values):
        f = P.state_dir() / 'deploy.json'
        try:
            all_ = json.loads(f.read_text(encoding='utf-8'))
        except (OSError, ValueError):
            all_ = {}
        all_ = all_ if isinstance(all_, dict) else {}
        all_[str(self.be.v2)] = {k: v for k, v in dict(self.noted(), **values).items() if v is not None}
        try:
            f.write_text(json.dumps(all_, indent=1), encoding='utf-8')
        except OSError:
            pass

    # ── programs ──
    def fact(self, name, ask):
        if name not in self.facts:
            self.facts[name] = ask()
        return self.facts[name]

    def run(self, *cmd, timeout=60, cwd=None, input_text=None):
        """(worked?, what it said)"""
        rc, out, err = S.run(list(cmd), cwd=cwd, timeout=timeout, input_text=input_text)
        return rc == 0, (out if rc == 0 else (out + '\n' + err)).strip()

    @staticmethod
    def logs(name, *how):
        """what a container said, on both of its outputs: n8n writes its errors to the second one, PostgreSQL its whole log"""
        rc, out, err = S.run(['docker', 'logs', *how, name], timeout=30)
        return (out + '\n' + err).strip()

    def stream(self, cmd, line=None, cwd=None, quiet=900, finish=False):
        """runs a program and hands on every line when it comes -> (worked?, everything it said). "Stop" ends it, with all it started; finish = it is let finish first.
        So does a silence of `quiet` seconds: then it hangs"""
        self.log('> ' + ' '.join(str(c) for c in cmd))
        try:
            p = S.start([str(c) for c in cmd], cwd, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding='utf-8', errors='replace')
        except OSError as e:                                                    # not there, blocked, or it wants to be an administrator
            self.log(str(e))
            return False, str(e)
        q, said, last = queue.Queue(), [], self.clock()

        def read():
            try:
                for x in p.stdout:
                    q.put(x)
            finally:
                q.put(None)
                p.stdout.close()
        threading.Thread(target=read, daemon=True).start()
        while True:
            if self.halt.is_set() and not finish:
                S.end(p)
                raise Halted()
            try:
                x = q.get(timeout=0.3)
            except queue.Empty:
                if self.clock() - last > quiet:
                    S.end(p)
                    said.append(f'It said nothing for {for_how_long(quiet)} and was ended.')
                    self.log(said[-1])
                    return False, '\n'.join(said)
                continue
            if x is None:
                break
            x, last = re.sub(r'\x1b\[[0-9;?]*[A-Za-z]', '', x).rstrip(), self.clock()
            if x.strip():
                said.append(x)
                self.log(x)
                if line:
                    line(x.strip())
        return p.wait() == 0, '\n'.join(said)

    def get(self, url, name, what, sha256=''):
        """downloads a file into this app's own folder, with its progress"""
        self.log(f'downloading {what}: {url}')
        last = [0.0, 0.0, 0]

        def tell(done, total):
            now = time.monotonic()
            if now - last[0] >= 0.4 or done == total:
                speed = (done - last[2]) / (now - last[0]) if last[2] else 0
                last[1] = speed if not last[1] else last[1] * 0.8 + speed * 0.2
                last[0], last[2] = now, done
                left = (total - done) / last[1] if last[1] > 1 and total else 0
                self.at(f'Downloading {what}: {size_of(done / GB)}' + (f' of {size_of(total / GB)}' if total else '') + (f', about {for_how_long(left)} left' if left > 5 else ''), done, total)
        try:
            return fetch(url, P.state_dir() / 'downloads' / name, sha256, tell, self.wait)
        except S.UserError as e:
            raise Stop(f'{what} could not be downloaded', str(e), ['Check that this computer is online. A VPN, a company network or a virus scanner may block the download.',
                       'Press "Try again": what has arrived stays, and it goes on from there.'], link=('Open the download page', self.by_hand(what)))

    @staticmethod
    def by_hand(what):
        return P.PROGRAMS[{'Node.js': 'node', 'Ollama': 'ollama_app'}.get(what, 'docker_app')]['get']

    def room(self, need, where, what):
        have = free(where)
        if have < need:
            raise Stop('Not enough free space', f'{what} needs about {need:.0f} GB on the disk of "{home_of(where)}", and {have:.1f} GB are free.', ['Free some space: the recycle bin, old downloads and unused programs are a good start.'])

    # ── 1. Docker and Node.js ──
    def node_version(self):
        ok, said = self.run('node', '--version', timeout=30)
        m = re.match(r'v(\d+)\.(\d+)\.(\d+)', said) if ok else None
        return tuple(map(int, m.groups())) if m else None

    def there_programs(self):
        v, docker = self.fact('node', self.node_version), P.program('docker')
        lack = ([] if docker else ['Docker Desktop' if IS_WIN or IS_MAC else 'Docker']) + ([] if v and v[0] >= NODE_MIN else [f'Node.js ({v[0]} is too old)' if v else 'Node.js'])
        return (not lack), (f'both are here (Node.js {v[0]}.{v[1]})' if not lack else ' and '.join(lack) + (' are' if len(lack) > 1 else ' is') + ' missing')

    def do_programs(self):
        v = self.node_version()
        if not v or v[0] < NODE_MIN:
            self.get_node()
        if not P.program('docker'):
            (self.get_docker_windows if IS_WIN else self.wait_for_docker)()

    def get_node(self):
        """a copy for this app alone: one program in its own folder. No installer, no administrator, and a Node.js you have is not touched"""
        cpu = {'amd64': 'x64', 'x86_64': 'x64', 'arm64': 'arm64', 'aarch64': 'arm64'}.get(platform.machine().lower(), '')
        system, end, offer = ('win', 'zip', f'win-{cpu}-zip') if IS_WIN else ('darwin', 'tar.gz', f'osx-{cpu}-tar') if IS_MAC else ('linux', 'tar.gz', f'linux-{cpu}')
        by_hand = Stop('Node.js has to be installed by hand here', f'There is no ready copy for this computer ({platform.system()} {platform.machine()}).', [f'Install Node.js {NODE_MIN} or newer, then press "Try again".'], link=('Open nodejs.org', 'https://nodejs.org'))
        if not cpu:
            raise by_hand
        st, all_ = S.http('GET', NODE_SITE + '/index.json', timeout=30)
        v = next((x['version'] for x in all_ if x.get('lts') and offer in x.get('files', []) and re.fullmatch(r'v\d+\.\d+\.\d+', x.get('version', ''))), '') if st == 200 and isinstance(all_, list) else ''
        name = f'node-{v}-{system}-{cpu}'
        st2, sums = S.http('GET', f'{NODE_SITE}/{v}/SHASUMS256.txt', timeout=30) if v else (st, '')
        m = re.search(r'^([0-9a-f]{64})\s+' + re.escape(f'{name}.{end}') + r'\s*$', sums, re.M) if isinstance(sums, str) else None
        if not m:
            raise Stop('nodejs.org does not answer', 'The download of Node.js comes from there.', ['Check that this computer is online. A VPN or a company network may block it.', f'Or install Node.js {NODE_MIN} or newer by hand.'],
                       link=('Open nodejs.org', 'https://nodejs.org'), said=S.short(str(all_), 200) if st != 200 else '', passing=True)
        f = self.get(f'{NODE_SITE}/{v}/{name}.{end}', f'{name}.{end}', 'Node.js', m.group(1))
        self.at('Unpacking Node.js…')
        to = P.state_dir() / 'node' / v / ('node.exe' if IS_WIN else 'node')
        to.parent.mkdir(parents=True, exist_ok=True)
        with (zipfile.ZipFile(f) if IS_WIN else tarfile.open(f)) as z:
            with (z.open(name + '/node.exe') if IS_WIN else z.extractfile(name + '/bin/node')) as src, open(str(to) + '.new', 'wb') as out:
                shutil.copyfileobj(src, out, 1 << 20)
        os.chmod(str(to) + '.new', 0o755)
        os.replace(str(to) + '.new', to)
        f.unlink()
        if P.load().get('programs', {}).get('node'):
            P.set_program('node', '')                                           # one was picked by hand, and that one is missing or too old
        P.forget()
        have = self.node_version()
        if not have or have[0] < NODE_MIN:
            shutil.rmtree(to.parent, ignore_errors=True)
            P.forget()
            by_hand.passing = True
            raise by_hand
        self.log(f'Node.js {v} is in {to.parent}, for this app alone')

    def get_docker_windows(self):
        w = windows_facts()
        self.log(f'Windows: {w}, WSL {wsl_version()}')
        if w['server']:
            raise Stop('Docker Desktop does not run on Windows Server', 'Use a computer with Windows 10 or 11, or Linux.')
        if w['build'] < 19045:
            raise Stop('This Windows is too old for Docker', f'Docker needs Windows 10 version 22H2 or Windows 11 version 23H2. This is build {w["build"]}.', ['Settings → Windows Update: install everything it offers, restart, and press "Try again".'])
        if w['hyper'] is False and w['firmware'] is False:
            raise Stop('Virtualization is switched off in this computer', 'Docker needs it. It is a setting of the computer itself (BIOS or UEFI), so this app cannot switch it on.',
                       ['Windows Settings → System → Recovery → Advanced startup → "Restart now".', 'Then Troubleshoot → Advanced options → UEFI Firmware Settings → Restart.',
                        'Find "Intel Virtualization Technology (VT-x)" or, with an AMD processor, "SVM Mode", switch it on, save and leave.', 'Open this app again and press "Try again".'],
                       link=('How to find it', 'https://support.microsoft.com/windows/experience/enable-virtualization-on-windows'))
        self.get_wsl(w)
        self.room(*ROOM['Docker Desktop'], 'Docker Desktop')
        f = self.get(DOCKER_SITE.format('arm64' if w['arm'] else 'amd64'), 'Docker Desktop Installer.exe', 'Docker Desktop')
        self.at('Checking that it really comes from Docker…')
        wrong = signed_by(f, 'Docker Inc')
        if wrong:
            f.unlink()
            raise Stop('The download is not what Docker published', f'It was not opened and is deleted again: {wrong}.', ['Try another network.', 'Or install Docker Desktop by hand.'], link=('Open docker.com', self.by_hand('Docker Desktop')))
        said = self.installing('Docker Desktop', [f, 'install', '--user', '--quiet', *(['--accept-license'] if self.want['licence'] else [])])
        P.forget()
        if not P.program('docker'):
            # its own window can do what it cannot do quietly, and says what is in the way
            self.be.open_app(f)
            self.hold(Stop('Docker Desktop wants to be installed with its own window', 'It could not be installed quietly.' + (' Your Windows 11 is older than version 23H2; an update of Windows may be needed first.' if 22000 <= w['build'] < 22631 else ''),
                           ['Its window is open: follow it, and leave the settings as they are.', 'This page goes on by itself when Docker Desktop is there.'], answers=[], said=(said + '\n' + self.install_log()).strip()), lambda: (P.forget(), P.program('docker'))[1])
        f.unlink()
        self.new_docker = True
        self.log('Docker Desktop is installed')

    @staticmethod
    def install_log():
        for f in (Path(os.environ.get('LOCALAPPDATA') or '.') / 'Docker' / 'install-log.txt', Path(os.environ.get('ProgramData') or '.') / 'DockerDesktop' / 'install-log.txt'):
            try:
                return '\n'.join(f.read_text(encoding='utf-8', errors='replace').strip().splitlines()[-6:])
            except OSError:
                pass
        return ''

    def installing(self, what, cmd, limit=2400):
        """runs an installer to its end, whatever you press: a half-installed program is worse than a late stop -> '' or what went wrong.
        Its output is not read: the program it installs and starts would keep that pipe open for as long as it runs"""
        self.log('> ' + ' '.join(str(c) for c in cmd))
        try:
            p = S.start([str(c) for c in cmd], stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError as e:                                                    # blocked, or it wants to be an administrator
            self.log(str(e))
            return str(e)
        t0 = time.monotonic()
        while True:
            try:
                rc = p.wait(1)
                self.log(f'{what}: its installer ended with the code {rc}')
                return '' if rc == 0 else f'Its installer ended with the code {rc}.'
            except subprocess.TimeoutExpired:
                t = time.monotonic() - t0
                if t > limit:
                    S.end(p)
                    return f'Its installer was not done after {for_how_long(limit)}.'
                self.at(f'Installing {what} ({for_how_long(t)})' + ('. It stops when this is done' if self.halt.is_set() else ''))

    def get_wsl(self, w):
        """the Linux part of Windows that Docker runs in. Only an administrator can switch it on, once per computer"""
        v, since = wsl_version(), self.noted('wsl_on')                          # since: when it was switched on from here
        new = lambda: bool(v and v >= WSL_MIN)
        on = w['part'] in (None, 1) and w['hyper'] is not False                 # what Windows itself has to bring along
        if since and started() < since:
            self.restart_windows()
        if new() and on:
            return self.note(wsl_on=None)
        if new() and w['part'] == 1 and not since:                              # somebody else switched it on, and Windows has not been restarted since
            self.restart_windows()
        only_old = bool(v) and w['part'] in (None, 1)
        command = 'wsl --update' if only_old else 'wsl --install --no-distribution'
        if 'wsl' not in self.yes:
            raise Stop('Windows needs one more part for Docker', ('Its Linux part (WSL) is too old.' if only_old else 'It is called WSL 2, comes from Microsoft, and is switched on once per computer.') + ' Windows asks for the permission of an administrator.',
                       [f'Press the button and answer "Yes" in the window of Windows. It runs "{command}".', 'Windows may have to restart afterwards. This app says so, and goes on from there.'], answers=[('Update it' if only_old else 'Switch it on', 'wsl')])
        self.yes.discard('wsl')
        self.at('Windows asks you for its permission. Look for its window; it may be behind this one.')
        rc = run_elevated(os.path.join(os.environ.get('SystemRoot') or 'C:\\Windows', 'System32', 'wsl.exe'), command.split()[1:])
        self.log(f'{command} as administrator: {"refused" if rc is None else rc}')
        if rc is None:
            raise Stop('Windows did not get the permission', 'WSL can only be switched on by an administrator of this computer.', ['Press "Ask again" and answer "Yes" in the window of Windows.',
                       'You are no administrator here? Ask one to run this command once in a terminal "as administrator".'], answers=[('Ask again', 'wsl')], command=command)
        v = wsl_version()
        if new() and on:                                                        # only the part that comes from the Store was missing or old
            return
        if rc not in (0, 1641, 3010) or since:
            raise Stop('Windows could not switch on WSL', f'It answered with the code {rc}.' if rc else 'It is still not there after the restart.', ['Install the updates Windows offers (Settings → Windows Update), restart, and press "Try again".',
                       'Or run this command in a terminal "as administrator": it says what is in the way.'], answers=[('Try again', 'wsl')], command=command)
        self.restart_windows()

    def restart_windows(self):
        if not self.noted('wsl_on'):
            self.note(wsl_on=time.time())
        if 'reboot' in self.yes:
            self.open_after_restart()
            S.windows('shutdown', '/r', '/t', '10', '/c', 'Restart for the installation of the SOAR. The Control Panel opens again by itself.')
            raise Stop('Windows restarts in a few seconds', 'This app opens again by itself. Then press "Go on".', answers=[])
        raise Stop('Windows has to restart once', 'WSL is switched on, and works after a restart.', ['Save what you are working on in other programs.', 'After the restart this app opens again by itself. Then press "Go on".'], answers=[('Restart now', 'reboot')])

    @staticmethod
    def open_after_restart():
        """once, after the next sign-in"""
        try:
            import winreg
            exe = Path(sys.executable).with_name('pythonw.exe')
            with winreg.CreateKey(winreg.HKEY_CURRENT_USER, 'Software\\Microsoft\\Windows\\CurrentVersion\\RunOnce') as k:
                winreg.SetValueEx(k, P.NAME, 0, winreg.REG_SZ, f'"{exe if exe.exists() else sys.executable}" "{P.APP_DIR / "soar_control_panel.py"}"')
        except (ImportError, OSError):
            pass                                                                # then you open it yourself

    def wait_for_docker(self):
        """macOS and Linux: Docker is installed by you, because it needs your password"""
        if IS_MAC:
            stop = Stop('Install Docker Desktop', 'It needs your password, so you install it yourself.', ['Download it, open the file and move Docker into "Applications".', 'Open Docker once and accept what it asks.', 'This page goes on by itself.'],
                        answers=[], link=('Open docker.com', self.by_hand('Docker Desktop')), command='brew install --cask docker-desktop' if shutil.which('brew') else '')
        else:
            stop = Stop('Install Docker', 'It needs the rights of an administrator, so you install it yourself.', ['Open a terminal and run this command. It is the installer of Docker for all common distributions, and lets you use Docker afterwards.',
                        'This page goes on by itself.'], answers=[], link=('What the command does', 'https://docs.docker.com/engine/install/'), command=with_curl('curl -fsSL https://get.docker.com | sudo sh && sudo usermod -aG docker $USER'))
        self.hold(stop, lambda: (P.forget(), P.program('docker'))[1])
        self.new_docker = True

    # ── 2. Docker is running ──
    def docker_says(self, timeout=20):
        """(ok, off, hangs, paused, windows, forbidden or missing; its version or what it said)"""
        rc, out, err = S.run(['docker', 'version', '--format', '{{.Server.Os}} {{.Server.Version}}'], timeout=timeout)
        said = (err or out).strip()
        if rc == 0:
            return ('windows' if out.startswith('windows') else 'ok'), (out.split() or ['unknown'])[-1]
        return ('missing' if rc == 127 else 'hangs' if rc == 124 else 'forbidden' if re.search(r'permission denied|access is denied', said, re.I) else 'paused' if 'paused' in said.lower() else 'off'), said

    def compose_version(self):
        ok, said = self.run('docker', 'compose', 'version', '--short', timeout=30)
        m = re.search(r'(\d+)\.(\d+)\.(\d+)', said) if ok else None
        return tuple(map(int, m.groups())) if m else None

    def far_away(self):
        """the other computer the commands of Docker go to, if they do"""
        ok, where = self.run('docker', 'context', 'inspect', '--format', '{{.Endpoints.docker.Host}}', timeout=30)
        m = re.match(r'(?:ssh|tcp|https?)://(?:[^/@]*@)?(?!localhost|127\.|\[::1\])([^/]+)', where) if ok else None
        return m.group(1) if m else ''

    def there_docker(self):
        how, said = self.fact('docker', self.docker_says)
        if how != 'ok':
            return False, {'off': 'it is not running', 'hangs': 'it is running, but does not answer', 'paused': 'it is paused', 'windows': 'it is set to Windows containers', 'forbidden': 'this user may not use it yet',
                           'missing': 'it is not installed'}[how]
        if self.fact('far', self.far_away):
            return False, 'it is set to another computer: ' + self.facts['far']
        v = self.fact('compose', self.compose_version)
        if not v or v < COMPOSE_MIN:
            return False, 'Docker Compose is missing' if not v else 'this Docker is too old (its Compose is version ' + '.'.join(map(str, v)) + ')'
        return True, 'version ' + said

    def do_docker(self):
        how, said = self.docker_says(30)
        app = P.program('docker_app')
        if how == 'hangs' and 'restart_docker' not in self.yes:
            # it may only be busy, or still starting
            if not self.until(lambda: self.docker_says(15)[0] != 'hangs', 60, 'Docker does not answer yet'):
                raise Stop('Docker does not answer', 'It is running, but it hangs. A restart of Docker Desktop solves that; containers of other projects stop for a moment, too, and nothing is deleted.' if app else 'It is running, but it hangs.',
                           [] if app else ['Restart the Docker service with this command.'], answers=[('Restart Docker Desktop', 'restart_docker'), ('Try again', '')] if app else [('Try again', '')], command='' if app else 'sudo systemctl restart docker')
            how, said = self.docker_says(30)
        if 'restart_docker' in self.yes and app:
            self.yes.discard('restart_docker')
            self.at('Restarting Docker Desktop…')
            self.log(self.be.restart_docker_desktop())
            how = 'off'
        elif how == 'off' and app:
            self.at('Starting Docker Desktop…')
            self.log(self.be.start_docker_desktop())
        elif how == 'off':
            self.hold(Stop('Start Docker', 'That needs the rights of an administrator.', ['Run this command in a terminal. Docker then also starts with the computer.', 'This page goes on by itself.'], answers=[], command='sudo systemctl enable --now docker'),
                      lambda: self.docker_says(15)[0] != 'off')
            how, said = self.docker_says(30)
        if how == 'off':
            limit, hint = (1200, ' It may show a window with its terms: accept them there.') if self.new_docker else (360, '')
            x = self.until(lambda: next((r for r in [self.docker_says(15)] if r[0] not in ('off', 'hangs')), None), limit, lambda t: f'Docker is starting ({for_how_long(t)}).' + (hint if t > 20 else ' This takes about a minute.'))
            how, said = x or self.docker_says(15)
        if how in ('off', 'hangs'):
            raise Stop('Docker Desktop does not get ready', 'It was started, but its engine does not answer.', ['Look at the window of Docker Desktop: it may ask you something, or say what is wrong.',
                       'Restart the computer and press "Try again".', 'Is this computer itself a virtual machine? Then the program it runs in has to allow "nested virtualization".'], answers=[('Try again', ''), ('Restart Docker Desktop', 'restart_docker')], said=S.short(said, 400))
        if how == 'paused':
            self.hold(Stop('Docker Desktop is paused', '', ['Click the whale of Docker in the corner of the screen and choose "Resume".', 'This page goes on by itself.'], answers=[]), lambda: self.docker_says(15)[0] != 'paused')
        if how == 'forbidden':
            raise Stop('This user may not use Docker yet', '', ['Run this command in a terminal.', 'Then sign out of the computer and in again. Without that it does not count.', 'Open this app and press "Try again".'], command='sudo usermod -aG docker $USER') if not IS_WIN else \
                Stop('This user may not use Docker yet', 'Docker Desktop was installed by another user of this computer.', ['An administrator runs this command once in a terminal "as administrator".', 'Then sign out of Windows and in again, and press "Try again".'],
                     command=f'net localgroup docker-users "{os.environ.get("USERNAME", "")}" /add')
        if how == 'windows':
            self.at('Switching Docker to Linux containers…')
            ok, said = self.run('docker', 'desktop', 'engine', 'use', 'linux', timeout=180)
            if not ok or self.docker_says(30)[0] == 'windows':
                raise Stop('Docker is set to Windows containers', 'The SOAR needs Linux containers.', ['Right-click the whale of Docker in the corner of the screen and choose "Switch to Linux containers…".', 'Then press "Try again".'], said=S.short(said, 300))
        far = self.far_away()
        if far:
            raise Stop('Docker is set to another computer', f'Its commands go to {far}. The SOAR has to run on this one.', ['Switch back with this command, then press "Try again".',
                       'If the variable DOCKER_HOST is set on this computer, remove it.'], command='docker context use ' + ('desktop-linux' if app else 'default'))
        v = self.compose_version()
        if not v:
            raise Stop('Docker Compose is missing', 'It is the part of Docker that starts several containers together.', ['Install it with this command (Debian, Ubuntu), or install Docker again from docker.com.'], command='sudo apt install docker-compose-plugin || sudo apt install docker-compose-v2',
                       link=('Other systems', 'https://docs.docker.com/compose/install/linux/'), passing=True)
        if v < COMPOSE_MIN:
            raise Stop('This Docker is too old', f'Its Compose is version {".".join(map(str, v))}; {".".join(map(str, COMPOSE_MIN))} or newer is needed.', ['Docker Desktop → Settings → Software updates → "Check for updates".' if app else 'Update Docker with your package manager.', 'Then press "Try again".'],
                       link=('Open docker.com', self.by_hand('Docker Desktop')))

    # ── what Docker has of this installation ──
    def ask_docker(self, *what):
        """the lines it says. While it works, no answer must not pass for "there is nothing": it would take the ports and the passwords of a SOAR that runs. A look does without"""
        if not self.works and self.fact('docker', self.docker_says)[0] != 'ok':
            return []                                                           # it would take its time to say that again
        ok, said = self.run('docker', *what, timeout=30)
        if not ok and self.works:
            raise Stop('Docker does not answer', 'It did a moment ago.', said=S.short(said, 300), passing=True)
        return said.splitlines() if ok else []

    def containers(self):
        return self.fact('containers', lambda: [dict(zip(('name', 'state', 'status', 'service', 'hash', 'folder'), x.split('\t'))) for x in self.ask_docker(
            'ps', '-a', '--no-trunc', '--filter', 'label=com.docker.compose.project=' + S.PROJECT, '--format',
            '{{.Names}}\t{{.State}}\t{{.Status}}\t{{.Label "com.docker.compose.service"}}\t{{.Label "com.docker.compose.config-hash"}}\t{{.Label "com.docker.compose.project.working_dir"}}') if x.count('\t') == 5])

    def volumes(self):
        return self.fact('volumes', lambda: self.ask_docker('volume', 'ls', '-q', '--filter', 'label=com.docker.compose.project=' + S.PROJECT))

    def elsewhere(self):
        """the folder of the installation that already runs on this computer, if it is another one than this and still there"""
        folder = next((c['folder'] for c in sorted(self.containers(), key=lambda c: c['service'] != 'postgres') if c['folder']), '')      # the one with the data decides
        same = lambda p: os.path.normcase(os.path.realpath(str(p)))
        if not folder or same(folder) == same(self.be.stack) or folder == self.noted('moved'):
            return ''
        return folder if all(os.path.isfile(os.path.join(folder, f)) for f in ('.env', 'docker-compose.yml')) else ''

    def already_there(self):
        other = self.elsewhere()
        return other and Stop('There is already a SOAR on this computer', f'It belongs to the folder "{other}". Two of them cannot run side by side.',
                              ['To go on with the one that is there, close this app and start the one in that folder.', 'To continue it from this folder, press "Move it here": the containers, incidents, settings and accounts stay, and this folder takes over its passwords.'],
                              answers=[('Move it here', 'take_over')])

    # ── 3. passwords and keys ──
    SECRETS = ('POSTGRES_SUPERUSER_PASSWORD', 'N8N_DB_PASSWORD', 'SOAR_DB_PASSWORD', 'N8N_ENCRYPTION_KEY')

    def there_keys(self):
        self.be.env.load()
        if self.elsewhere():
            return False, f'the SOAR of this computer belongs to another folder: {self.elsewhere()}'
        lack = [k for k in self.SECRETS if not self.be.env.get(k)]
        return (not lack), 'not made yet' if len(lack) == len(self.SECRETS) else f'{len(lack)} of them are missing in stack/.env' if lack else 'made, in stack/.env. They stay on this computer'

    def ports_before(self):
        """the ports and addresses the containers of this SOAR were given the last time, running or not: {'N8N_PORT': '5679', 'N8N_BIND': '0.0.0.0', …}"""
        keep, here = {}, {c['name'] for c in self.containers()}
        for box, inside, name in ((S.N8N_CONTAINER, '5678/tcp', 'N8N'), (S.PG_CONTAINER, '5432/tcp', 'PG')):
            if box not in here:
                continue
            ok, said = self.run('docker', 'inspect', '--format', '{{json .HostConfig.PortBindings}}', box, timeout=30)
            try:
                b = json.loads(said)[inside][0] if ok else {}
                port, ip = str(b.get('HostPort') or ''), str(b.get('HostIp') or '')
            except (ValueError, TypeError, AttributeError, KeyError, IndexError):
                port, ip = '', ''
            if port.isdigit():
                keep[name + '_PORT'] = port
            if port.isdigit() and ip:
                keep[name + '_BIND'] = ip
        return keep

    def do_keys(self):
        other, env = self.elsewhere(), self.be.stack / '.env'
        if other:
            if 'take_over' not in self.yes:
                raise self.already_there()
            self.yes.discard('take_over')
            self.want['ai'] = ''                                                # it has its own models already
            for name in ('.env', '.n8n-api-key'):
                src, dst = Path(other) / name, self.be.stack / name
                if src.is_file():
                    if dst.exists():
                        S.write_private(dst.with_name(f'{name}.before-{datetime.now():%Y%m%d-%H%M%S}'), dst.read_bytes())
                    S.write_private(dst, src.read_bytes())
            self.note(moved=other)
            self.log(f'taken over from {other}')
        if not env.exists():
            ok, said = self.stream(['node', 'make-env.js'], cwd=str(self.be.stack), quiet=120, finish=True)
            if not ok:
                raise Stop('The passwords could not be written', f'They belong into "{env}".', ['Check that you may write into that folder. A folder of the system or a read-only drive does not work.'], said=S.short(said, 400), passing=True)
            if self.volumes():
                self.note(new_keys=True)                                        # a database from before is still in Docker: it knows other passwords
            before = self.ports_before()
            if before:                                                          # its containers are still there: they keep their ports, as Wazuh sends to that of n8n
                self.be.save_env(before)
                self.log('the containers of before keep their ports: ' + ', '.join(f'{k}={v}' for k, v in sorted(before.items())))
        with self.be.env.lock:
            self.be.env.load()
            for k in self.SECRETS:
                if not self.be.env.get(k):
                    self.be.env.set(k, secrets.token_urlsafe(32 if k == 'N8N_ENCRYPTION_KEY' else 24))
                    self.note(new_keys=True)
                    self.be.env.save()

    # ── 4. the size ──
    def docker_size(self):
        """(MiB of memory, processors) Docker has here; zeros = it does not say"""
        m = re.fullmatch(r'(\d+) (\d+)', ''.join(self.ask_docker('info', '--format', '{{.MemTotal}} {{.NCPU}}')))
        return (int(m.group(1)) >> 20, int(m.group(2))) if m else (0, 0)

    def lacking_settings(self):
        return {k for k in re.findall(r'\$\{([A-Z0-9_]+):\?', (self.be.stack / 'docker-compose.yml').read_text(encoding='utf-8')) if not self.be.env.get(k)}

    def there_size(self):
        self.be.env.load()
        env = self.be.env.get
        if not env('N8N_MEM_LIMIT'):
            return False, 'not measured yet'
        lack = self.lacking_settings()
        if lack:
            return False, f'this version needs {len(lack)} more setting{"s" if len(lack) > 1 else ""}: ' + ', '.join(sorted(lack)[:3]) + ('…' if len(lack) > 3 else '')
        mem, cpus = self.fact('docker_size', self.docker_size)
        want = int(env('SOAR_CAPACITY_BUDGET_MB') or 0)
        if mem and (want > mem or max(float(env(k) or 0) for k in ('N8N_CPUS', 'PG_CPUS')) > cpus):
            return False, f'made for a bigger computer: Docker has {mem / 1024:.1f} GB and {cpus} processors here'
        how = f"n8n with {env('N8N_WORKERS')} workers" if env('N8N_EXECUTIONS_MODE') == 'queue' else 'one n8n container'
        return True, f'{how}, {want / 1024:.1f} GB for the containers'

    def do_size(self):
        if self.be.env.get('N8N_MEM_LIMIT') and self.lacking_settings():        # a newer version needs more settings: the sizes stay
            how = ['--again']
        elif self.want['ai']:                                                   # the models are not here yet, but will need their memory
            how = [f"--ollama={int(sum(self.model_gb(m) for m in set(self.models().values())) * 1.25 * GB / 2 ** 20)}"]
        else:
            how = []
        ok, said = self.stream(['node', 'tune.js', *how], cwd=str(self.be.stack), quiet=240, finish=True)
        if not ok:
            raise Stop('This computer could not be measured', 'stack/tune.js works out the size.', ['Give Docker more memory if it has less than 3 GB: Docker Desktop → Settings → Resources.'], said=S.short(said, 600), passing=True)

    # ── 5. the containers ──
    def images(self):
        ok, said = self.compose('config', '--images', timeout=60)
        if not ok:
            raise Stop('The file with the settings is not complete', 'Docker Compose cannot read stack/docker-compose.yml together with stack/.env.', said=S.short(said, 500), passing=True)
        return sorted({x.strip() for x in said.splitlines() if x.strip()})

    def compose(self, *args, timeout=120):
        return self.run('docker', 'compose', *args, cwd=str(self.be.stack), timeout=timeout)

    def lacking_images(self):
        return [i for i in self.images() if not self.run('docker', 'image', 'inspect', '--format', '{{.Id}}', i, timeout=30)[0]]

    def there_images(self):
        lack = self.fact('images', self.lacking_images)
        return (not lack), 'they are here' if not lack else f'{len(lack)} of {len(self.images())} are missing'

    def do_images(self):
        lack = self.lacking_images()
        self.room(*ROOM['the containers'], 'What the containers are made of')
        for n, image in enumerate(lack, 1):
            parts, nth = {}, f' ({n} of {len(lack)})' if len(lack) > 1 else ''
            short = image.split('/')[-1]

            def line(x):
                m = re.match(r'([0-9a-f]{12}): (.+)', x)
                if m:
                    parts[m.group(1)] = max(parts.get(m.group(1), 0), 2 if re.match('Pull complete|Already exists', m.group(2)) else 1 if re.match('Download complete|Verifying|Extracting', m.group(2)) else 0)
                    self.at(f'Downloading {short}{nth}: {sum(v > 0 for v in parts.values())} of {len(parts)} parts', n - 1 + sum(parts.values()) / (2 * len(parts)), len(lack))
            for t in range(len(WAITS)):
                self.at(f'Downloading {short}{nth}…')
                ok, said = self.stream(['docker', 'pull', image], line, quiet=3600)      # a large part says nothing until it is here
                if ok:
                    break
                if t == len(WAITS) - 1 or not re.search(NETWORK, said, re.I) or re.search('toomanyrequests', said):
                    raise explain(said) or Stop(f'Docker could not download {short}', '', said='\n'.join(said.splitlines()[-6:]))
                self.at(f'The connection broke off. Next try in {WAITS[t]} s; what has arrived stays.')
                self.wait(WAITS[t])

    # ── 6. starting them ──
    def ready(self, timeout=5):
        return S.http('GET', self.be.n8n_base + '/healthz/readiness', timeout=timeout, retries=0)[0] == 200

    def wanted(self):
        """{service: the fingerprint of its settings}"""
        ok, said = self.compose('config', '--hash', '*', timeout=60)
        return dict(x.split() for x in said.splitlines() if len(x.split()) == 2) if ok else {}

    def there_start(self):
        want, have = self.fact('wanted', self.wanted), self.containers()
        up = lambda s: [c for c in have if c['service'] == s and c['state'] == 'running']
        lack = [s for s in want if len(up(s)) < (int(self.be.env.get('N8N_WORKERS') or 1) if s == 'n8n-worker' else 1)]
        if not want or not have or len(lack) == len(want):
            return False, 'not started yet' if not have else 'they are stopped'
        if lack:
            return False, ', '.join(lack) + (' is' if len(lack) == 1 else ' are') + ' not running'
        if not self.ready():
            return False, 'they are running, but n8n does not answer'
        old = sorted({c['service'] for c in have if c['hash'] and want.get(c['service']) not in (None, c['hash'])})
        if old and not self.facts.get('started'):
            return None, 'running, but with older settings: ' + ', '.join(old)
        return True, 'n8n answers at ' + self.be.n8n_base.replace('127.0.0.1', 'localhost')

    def do_start(self):
        script = self.be.stack / 'initdb' / '01-roles.sh'
        if b'\r\n' in script.read_bytes():                                      # Windows line endings: the container could not run it, and the database would stay empty
            script.write_bytes(script.read_bytes().replace(b'\r\n', b'\n'))
            self.log('stack/initdb/01-roles.sh had Windows line endings; corrected')
        self.find_ports()
        tried, repair = [], {'key': self.key_from_volume, 'roles': self.renew_roles, 'size': lambda: self.stream(['node', 'tune.js'], cwd=str(self.be.stack), quiet=240, finish=True)}
        while True:
            self.forget()
            ok, said = self.stream(['docker', 'compose', 'up', '-d'], self.container_line, cwd=str(self.be.stack), quiet=900)
            why = self.n8n_ready() if ok else self.why_not(said)
            if not why:
                self.facts['started'] = True                                    # what "docker compose up" has just done is by definition the newest
                return
            if why == 'late' or why in tried:                                   # nothing known, or it was repaired and that did not help
                break
            tried.append(why)
            self.log('can be repaired: ' + why)
            what, _, of = why.partition(' ')
            if what == 'port':
                self.find_ports(of)
            elif what in repair:
                repair[what]()
        if not ok:
            raise self.no_start(said)
        log = self.logs(S.N8N_CONTAINER, '--tail', '12')
        raise Stop('n8n does not start', 'Its container was started, but n8n does not answer.', ['Press "Try again": on a slow computer the first start can take long.', 'The page Docker shows the whole log of n8n.'], page='Docker', said='\n'.join(log.splitlines()[-8:]))

    def container_line(self, x):
        m = re.match(r'Container (\S+)\s+(Creat|Recreat|Start|Wait|Healthy)', x)
        if m:
            self.at({'Creat': 'Making', 'Recreat': 'Making', 'Start': 'Starting', 'Wait': 'Waiting for', 'Healthy': 'Ready:'}[m.group(2)] + ' ' + m.group(1) + ('…' if m.group(2) != 'Healthy' else ''))

    def why_not(self, said):
        """"docker compose up" failed -> what can be repaired (port …, size) or was repaired just now (aside …), else a Stop"""
        if re.search(PORTS, said, re.I):
            ours = {self.be.env.get('N8N_PORT') or '5678', self.be.env.get('PG_PORT') or '5432'}
            return 'port ' + next((p for p in re.findall(r'(?:\d+\.\d+\.\d+\.\d+|\[::\]|::1?):(\d+)', said) if p in ours), '')
        if re.search(r'range of CPUs is from', said, re.I):
            return 'size'
        m = re.search(r'container name "?/?([\w.-]+)"? is already in use', said)
        if m:
            if 'aside' in self.yes:
                new = f'{m.group(1)}-old-{datetime.now():%Y%m%d%H%M}'
                self.run('docker', 'stop', m.group(1), timeout=120)
                ok, why = self.run('docker', 'rename', m.group(1), new)
                if ok:
                    self.log(f'the container {m.group(1)} was stopped and is called {new} now')
                    return 'aside ' + m.group(1)
            raise Stop(f'Another container is called {m.group(1)}', 'It does not belong to this installation, so this app does not touch it without asking.', ['"Put it aside" stops it and gives it another name. Nothing is deleted.'], answers=[('Put it aside', 'aside'), ('Try again', '')])
        if re.search(r'is unhealthy|dependency failed to start|exited \(', said):
            self.why_database()
        raise self.no_start(said)

    @staticmethod
    def no_start(said):
        stop = explain(said) or Stop('Docker could not start the containers', '', page='Docker', said='\n'.join(said.splitlines()[-8:]))
        stop.passing = True
        return stop

    def why_database(self):
        log = self.logs(S.PG_CONTAINER, '--tail', '40')
        if re.search(r'incompatible with server|initialized by PostgreSQL version', log):
            raise Stop('The data was made by another version of PostgreSQL', 'An installation from before is still in Docker, and this version cannot read its files.', ['In stack/.env, set PG_IMAGE back to the version it was made with, and press "Try again".',
                       'You do not need the old data? The page Docker and the file stack/README.md say how to remove it.'], page='Docker', said=S.short(log[-500:], 500))
        if re.search(r'no space left', log, re.I):
            raise explain(log)

    def n8n_ready(self, limit=600):
        """waits until n8n answers -> '' or why it cannot: key, roles, late"""
        t0 = self.clock()
        while not self.ready():
            t = self.clock() - t0
            log = self.logs(S.N8N_CONTAINER, '--tail', '50', '--since', f'{int(t) + 1}s') if t > 8 else ''      # not what it said before
            if re.search(r'Mismatching encryption keys', log):
                return 'key'
            if re.search(r'password authentication failed for user|role "\w+" does not exist|database "\w+" does not exist', log):
                return 'roles'
            if re.search(r'no space left on device|ENOSPC', log):
                raise explain('no space left on device')
            if t > limit:
                return 'late'
            self.at(f'n8n is starting ({for_how_long(t)}). The first start takes a minute or two.')
            self.wait(3)
        return ''

    def key_from_volume(self):
        """n8n's data is from an earlier installation and can only be read with its own key, which n8n keeps beside it"""
        ok, said = self.run('docker', 'cp', f'{S.N8N_CONTAINER}:/home/node/.n8n/config', '-', timeout=60)
        m = re.search(r'"encryptionKey"\s*:\s*"([^"\s]+)"', said) if ok else None
        if not m:
            raise Stop('n8n cannot read its saved data', 'An earlier installation is still in Docker, and the key that opens its saved accounts is not in stack/.env.', ['Do you still have the old stack/.env? Copy the line N8N_ENCRYPTION_KEY from it into the new one, and press "Try again".'])
        with self.be.env.lock:
            self.be.env.load()
            self.be.env.set('N8N_ENCRYPTION_KEY', m.group(1))
            self.be.env.save()

    def renew_roles(self):
        """the database is from an earlier installation and knows other passwords, or its first start was cut short: it gets what stack/.env says. Nothing in it is deleted"""
        self.be.env.load()
        pw = lambda k: S.lit(self.be.env.get(k))
        sql = ("\\set ON_ERROR_STOP on\n"
               "SELECT format('CREATE ROLE %I LOGIN', r) FROM unnest(ARRAY['n8n', 'soar']) r WHERE NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = r) \\gexec\n"
               f"ALTER ROLE n8n LOGIN PASSWORD {pw('N8N_DB_PASSWORD')};\nALTER ROLE soar LOGIN PASSWORD {pw('SOAR_DB_PASSWORD')};\nALTER ROLE postgres PASSWORD {pw('POSTGRES_SUPERUSER_PASSWORD')};\n"
               "SELECT format('CREATE DATABASE %I OWNER %I', d, d) FROM unnest(ARRAY['n8n', 'soar']) d WHERE NOT EXISTS (SELECT 1 FROM pg_database WHERE datname = d) \\gexec\n"
               '\\connect soar\nCREATE EXTENSION IF NOT EXISTS vector;\n')
        ok, said = self.run('docker', 'exec', '-i', S.PG_CONTAINER, 'psql', '-X', '-q', '-U', 'postgres', '-d', 'postgres', input_text=sql, timeout=120)
        if not ok:
            raise Stop('The database does not accept its new passwords', 'It is from an earlier installation.', ['Do you still have the old stack/.env? Put it back, and press "Try again".'], said=S.short(said, 400), passing=True)
        self.note(new_keys=True)
        self.run('docker', 'restart', S.N8N_CONTAINER, timeout=240)             # it would try again by itself, but later and later

    def find_ports(self, taken=''):
        """are the two ports free? (taken: Docker has just said that this one is not.) A new installation takes the next free ones; an existing one asks first, because Wazuh knows the port of n8n"""
        self.be.env.load()
        running = {c['service'] for c in self.containers() if c['state'] == 'running'}
        new = not self.be.api_key()                                             # without it there are no workflows yet, so nobody sends anything either
        for service, name in (('postgres', 'PG_PORT'), ('n8n', 'N8N_PORT')):
            port = self.be.env.get(name) or {'PG_PORT': '5432', 'N8N_PORT': '5678'}[name]
            if port != taken and (service in running or port_free(port)):
                continue
            other, who = next_port(port), port_user(port)
            who = f' by "{who}"' if who and not re.match(r'com\.docker|docker|wslrelay', who) else ' by another program'
            if not other:
                raise Stop(f'The port {port} is in use{who}', 'No other one near it is free.', [f'End that program, or write a free port into stack/.env ({name}).'])
            if service == 'n8n' and not new and 'port' not in self.yes:
                raise Stop(f'n8n cannot use its port {port}', f'It is in use{who}. Wazuh sends its alerts to this port, so it should stay the same.', ['Best: end that program, or give it another port, and press "Try again".',
                           f'Or press "Use {other}": then change the address in Wazuh, too. The page Wazuh shows it.'], answers=[('Try again', ''), (f'Use {other}', 'port')])
            self.be.save_env({name: str(other)})
            self.log(f'port {port} is in use{who}: {"n8n" if service == "n8n" else "the database"} gets {other}')

    # ── 7. your account ──
    def there_account(self):
        if not self.be.api_key():
            return False, 'not made yet'
        return (True, 'n8n accepts the key of this app') if self.key_works() else (False, 'n8n does not accept the key of this app any more')

    def key_works(self):
        """n8n itself says yes or no; that it does not answer says nothing about the key"""
        st, js = self.be.n8n.call('GET', '/workflows?limit=1')
        if st not in (200, 401, 403):
            raise Stop('n8n does not answer', S.short(str(js), 200), passing=True)
        return st == 200

    def knock(self, door, *a):
        st, js = door.call(*a)
        if st == 0 or st > 500:
            raise Stop('n8n does not answer', S.short(str(js.get('message', '')), 200), passing=True)
        return st, js

    def do_account(self):
        port = self.be.env.get('N8N_PORT') or '5678'
        d, w = Door(port), self.want
        if self.be.api_key() and not self.yes & {'forgot', 'reset_account'} and self.key_works():
            return                                                              # it was only busy
        st, js = self.knock(d, 'GET', '/settings')
        new = lambda js: bool(((js.get('data') or {}).get('userManagement') or {}).get('showSetupOnFirstLoad'))
        wrong = mail_problem(w['email']) or password_problem(w['password'])
        if not new(js) and ('forgot' in self.yes or 'reset_account' in self.yes and wrong):
            raise Stop('Set a new e-mail and password', ('' if 'forgot' in self.yes else wrong + ' ') + 'The account in n8n is emptied, and you make it new here. Workflows, saved accounts and settings stay. If other people have accounts in this n8n, theirs are removed.',
                       ask='account', answers=[('Set the new account', 'reset_account')])
        if not new(js) and 'reset_account' in self.yes:
            self.yes.discard('reset_account')
            self.at('Making room for a new account…')
            ok, said = self.run('docker', 'exec', S.N8N_CONTAINER, 'n8n', 'user-management:reset', timeout=180)
            self.log(said)
            if not ok or not self.run('docker', 'restart', S.N8N_CONTAINER, timeout=240)[0] or self.n8n_ready():
                self.yes.add('reset_account')
                raise Stop('The account could not be reset', '', page='Docker', said=S.short(said, 400), passing=True)
            d = Door(port)
            st, js = self.knock(d, 'GET', '/settings')
        if new(js):
            if wrong:
                raise Stop('Your account in n8n', wrong, ask='account', answers=[('Create it', '')])
            self.at('Creating your account in n8n…')
            st, js = self.knock(d, 'POST', '/owner/setup', {'email': w['email'].strip(), 'firstName': 'SOAR', 'lastName': 'Admin', 'password': w['password']})
            if st != 200:
                raise Stop('n8n did not accept the account', S.short(js.get('message', ''), 300), ask='account', answers=[('Create it', '')])
            self.log('your account in n8n is there')
        else:
            if not w['email'].strip() or not w['password']:
                raise Stop('Sign in to n8n once', 'This n8n already has an account. The app needs a key from it, and makes that by itself when you sign in here. Your password is used once and not kept.', ask='signin', answers=[('Sign in', ''), ('I forgot the password', 'forgot')])
            self.at('Signing in to n8n…')
            st, js = self.knock(d, 'POST', '/login', {'emailOrLdapLoginId': w['email'].strip(), 'password': w['password'], **({'mfaCode': re.sub(r'\s', '', w['code'])} if w['code'] else {})})
            if st != 200:
                if js.get('code') == 998 or 'mfa' in str(js.get('message', '')).lower():
                    raise Stop('The code of your second factor', 'This account is protected with an authenticator app.' if not w['code'] else 'n8n did not accept this code. Codes change every 30 seconds.', ask='code', answers=[('Sign in', '')])
                if st == 429:
                    raise Stop('Too many tries', 'n8n lets nobody sign in for a moment.', ['Wait a minute, then try again.'], ask='signin', answers=[('Sign in', ''), ('I forgot the password', 'forgot')])
                raise Stop('n8n did not accept this', 'This n8n already has an account, with another e-mail or password.' if st == 401 else S.short(js.get('message', ''), 300), ask='signin', answers=[('Sign in', ''), ('I forgot the password', 'forgot')])
        self.at('Making the key of this app…')
        st, js = self.knock(d, 'GET', '/api-keys/scopes')
        all_ = [x for x in js.get('data') or [] if isinstance(x, str)]
        mine = [x for x in all_ if x.split(':')[0] in ('workflow', 'workflowTags', 'execution', 'executionTags', 'credential', 'tag')] or all_
        st, js = self.knock(d, 'POST', '/api-keys', {'label': f'{P.NAME} {datetime.now():%Y-%m-%d %H:%M:%S}', 'expiresAt': None, 'scopes': mine})
        key = (js.get('data') or {}).get('rawApiKey')
        d.call('POST', '/logout', {})
        if not key:
            raise Stop('n8n did not make a key for this app', S.short(js.get('message', ''), 300) if st != 403 else 'Your account may not make API keys. Sign in as the owner of this n8n.', ask='signin', answers=[('Sign in', '')])
        self.be.save_api_key(key)

    # ── 8. the database ──
    def there_database(self):
        if not self.be.db.rows(f"SELECT to_regprocedure('{S.NEWEST}') IS NOT NULL AS x")[0]['x']:
            new = not self.be.db.rows("SELECT to_regclass('soar2.stage') IS NOT NULL AS x")[0]['x']
            return False, 'empty' if new else 'older than the files in the folder sql'
        return (None, 'it works, but the files in the folder sql are newer') if self.be.files_newer('sql') else (True, 'up to date')

    def do_database(self):
        new = not self.be.db.rows("SELECT to_regclass('soar2.stage') IS NOT NULL AS x")[0]['x']
        self.log(self.be.db_update(lambda n, of, name: self.at(f'{name} ({n} of {of})', n - 1, of)))
        if new:
            self.stream(['node', 'tune.js', '--feed'], cwd=str(self.be.stack), quiet=120, finish=True)      # how much the pipeline does at once, for the size measured before

    # ── 9. the workflows ──
    def there_workflows(self):
        self.be._ids = None
        have = {w['id']: w for w in self.be.n8n.workflows() if not w.get('isArchived')}
        known = {r['stage']: r['id'] for r in self.be.db.rows("SELECT stage, workflow_id AS id FROM soar2.stage WHERE stage IN ('enrich', 'triage', 'buffer', 'report')")}
        lack = [name for stage, name in (('buffer', 'the alert buffer'), ('enrich', 'the pipeline'), ('triage', 'the AI triage'), ('report', 'the SOC reports')) if known.get(stage) not in have or stage != 'enrich' and known[stage] == known.get('enrich')]
        if lack:
            return False, 'not in n8n yet' if len(lack) == 4 else ', '.join(lack) + (' is' if len(lack) == 1 else ' are') + ' missing in n8n'
        off = [name for stage, name in (('buffer', 'the alert buffer'), ('enrich', 'the pipeline')) if not have[known[stage]].get('active')]
        if off:
            return False, ' and '.join(off) + (' is' if len(off) == 1 else ' are') + ' switched off'
        if self.noted('new_keys'):
            return False, 'they have to learn the new password of the database'
        return (None, 'they run, but the files in the folder workflows are newer') if self.be.files_newer('workflows') else (True, 'four workflows, switched on')

    def do_workflows(self):
        for t in (1, 2):
            ok, said = self.stream(['node', str(self.be.v2 / 'workflows' / 'deploy.js')], lambda x: self.at(S.short(x, 110)), cwd=str(self.be.v2.parent), quiet=300, finish=True)
            if ok:
                break
            if t == 2:
                m = re.search(r'DEPLOY FAILED: (.+)', said, re.S)
                raise Stop('The workflows could not be built in n8n', '', ['Press "Try again". If it stays like this, the page Docker shows the log of n8n.'], page='Docker', said=S.hide(S.short((m.group(1) if m else said[-600:]).strip(), 600), self.be.known_secrets()))
            self.at('That did not work. One more try in 15 s.')
            self.wait(15)
        self.be.deployed()
        if self.noted('new_keys'):
            self.teach_password()

    def teach_password(self):
        """the workflows from before have the old password of the database: theirs is renewed, too"""
        c = next((x for x in self.be.n8n.credentials() if x.get('name') == 'SOAR Postgres'), None)
        if c:
            self.be.env.load()
            self.be.n8n.must('PATCH', f"/credentials/{c['id']}", {'data': {'password': self.be.env.get('SOAR_DB_PASSWORD')}, 'isPartialData': True}, what='renew the password of the database')
        self.note(new_keys=None)

    # ── 10. does it work? ──
    def live(self):
        """what a test would really reach: Slack, Jira"""
        wf = self.be.core()
        slack = S.slack_channel_of(self.be._node(wf, S.N_SLACK_POST)['parameters'].get('channelId'))
        jira = S.user_value(self.be._node(wf, S.N_JIRA_CREATE)['parameters'].get('project'))
        return [n for n, v in (('Slack', slack), ('Jira', jira)) if v]

    def there_proof(self):
        r = self.be.db.rows("SELECT (SELECT to_char(max(last_seen), 'YYYY-MM-DD HH24:MI') FROM soar2.incident WHERE stage = 'decided' AND NOT COALESCE(entities->'agents', '[]'::jsonb) ? " + S.lit(S.TEST_AGENT)
                            + ") AS last, soar2.state_get('deploy:proof')->>'text' AS proof")[0]
        if r['last']:
            return True, 'real alerts go through; the last one was rated at ' + r['last']
        if r['proof']:
            return True, r['proof']
        live = self.live()
        return ('skip', f'left out, because {" and ".join(live)} would really get it. "Send a test incident" on the page Overview does it') if live else (False, 'not tried yet')

    def test_incident(self, ip):
        """what the test alerts of this address became: one incident where test addresses count as public, else one per kind of alert (a new installation)"""
        x = self.be.db.rows("SELECT count(*) AS n, string_agg('INC-' || ref, ', ' ORDER BY ref) AS ref, bool_and(stage = 'decided') AS decided, (array_agg(band ORDER BY risk_final DESC NULLS LAST))[1] AS band, "
                            "max(risk_final) AS risk, sum(alert_count) AS alerts FROM soar2.incident WHERE entities->'agents' ? " + S.lit(S.TEST_AGENT) + " AND entities->'ips' ? " + S.lit(ip))
        return x[0] if x and x[0]['n'] else None

    def sure(self, do, *a):
        """asks the database again when it did not answer"""
        for t in AGAIN:
            try:
                return do(*a)
            except S.UserError as e:
                self.log(str(e))
                self.wait(t)
        return do(*a)

    def do_proof(self):
        if 'secret' in self.yes:
            self.yes.discard('secret')
            self.log(self.be.save_webhook_secret(secrets.token_urlsafe(32))[1])
            self.note(new_secret=True)
        code, said = self.until(lambda: next((r for r in [self.be.check_webhook()] if r[0] in (200, 403)), None), 60, 'Waiting for the address of the alerts') or self.be.check_webhook()
        if code == 403:
            raise Stop('The secret for Wazuh is another one in n8n', 'An earlier installation is still there. This app does not know its secret, and cannot read it from n8n.', ['"Make a new one" saves a new secret in n8n and here. Then copy it from the page Wazuh into your Wazuh manager.'],
                       answers=[('Make a new one', 'secret')], page='Wazuh')
        if code != 200:
            raise Stop('n8n takes no alerts yet', said, page='Health')
        self.sure(self.be.remove_test_incidents)                                # what a run that was cut short left behind must not count for this one
        ok, said = self.be.send_test_incident(avoid=self.sent)
        self.sent.append(self.be.test_sent[0])
        self.log(said)
        if not ok:
            raise Stop('The test alerts were not accepted', said, page='Health', passing=True)
        (ip, sent), t0, done = self.be.test_sent, self.clock(), []

        def rated():
            try:
                i = self.facts['incident'] = self.test_incident(ip)
            except S.UserError:                                                 # busy: the next look will tell
                return None
            if not i or not i['decided']:
                return None
            done.append(self.clock())
            return i if i['alerts'] >= sent or self.clock() - done[0] > 30 else None       # all of them have to be in, or one that comes late would open another incident
        i = None
        try:
            i = self.until(rated, 300, lambda t: ('The test alerts are on their way' if not self.facts.get('incident') else f"They became {became(self.facts['incident'])}, which {'is' if self.facts['incident']['n'] == 1 else 'are'} being rated")
                           + f' ({for_how_long(t)})', 2.0)
            why = '' if i else self.where_it_hangs()
        finally:
            try:                                                                # also when you press Stop
                self.log(self.be.remove_test_incidents() if self.halt.is_set() else self.sure(self.be.remove_test_incidents))
            except S.UserError as e:
                self.log(str(e))
        if not i:
            raise Stop('The test alerts did not come through', 'n8n took them, but within five minutes no rated incident came out.', ['Press "Try again": right after the start n8n can still be busy.', 'The page Health looks at every part and says what is wrong.'],
                       page='Health', said=why)
        text = f"{i['alerts']} test alert{'s' if i['alerts'] != 1 else ''} became {'one incident' if i['n'] == 1 else str(i['n']) + ' incidents'} ({i['ref']}), rated {i['band']} after {for_how_long(self.clock() - t0)}. They are removed again"
        self.sure(self.be.db.run, f"SELECT soar2.state_set('deploy:proof', {S.lit(json.dumps({'text': text, 'at': datetime.now().isoformat(timespec='seconds')}))}::jsonb);")

    def where_it_hangs(self):
        bad = self.be.db.rows("SELECT stage, left(last_error, 300) AS error FROM soar2.job WHERE last_error <> '' ORDER BY updated_at DESC LIMIT 2")
        if bad:
            return '\n'.join(f"{b['stage']}: {b['error']}" for b in bad)
        b = self.be.buffer_state()
        return f"the alert buffer is {'on' if b['on'] else 'off'}, {b['waiting']} alerts wait in it" + (', its last error: ' + S.short(str(b['error']), 300) if b.get('error') else '')

    # ── 11. the AI ──
    def seed(self):
        """{role: model} as the project comes: from the file that fills a new database"""
        out = {}
        for f in sorted((self.be.v2 / 'sql').glob('003*.sql')):
            for role, model in re.findall(r"\('(\w+)',\s*'ollama',\s*'[^']+',\s*'([^']+)'", f.read_text(encoding='utf-8')):
                out[role] = model
        return {r: out[r] for r in MODEL_ROLES if r in out}

    def models(self, ai=None):
        """{role: model} for the choice made on the page; {} = none"""
        ai, seed = self.want['ai'] if ai is None else ai, self.seed()
        return {} if ai not in ('both', 'small') else seed if ai == 'both' else {r: seed.get('fast', '') for r in seed}

    def chosen(self, s):
        """what this run sets: {role: model}. When somebody has chosen other models on the page AI, they stay as long as the AI is on"""
        seed, now = self.seed(), {m['role']: m['model'] for m in s['models']}
        own = s['triage_on'] and 'small_ai' not in self.yes and any(now.get(r) not in (m, seed.get('fast')) for r, m in seed.items())
        return {} if own else self.models()

    @staticmethod
    def model_gb(name):
        """how big a model is, from Ollama's own list; without a connection from the number in its name"""
        if not name:
            return 0.0
        if name not in _GB:
            base, _, tag = name.partition(':')
            st, js = S.http('GET', f"{OLLAMA_REGISTRY}{base if '/' in base else 'library/' + base}/manifests/{tag or 'latest'}", headers={'Accept': 'application/vnd.docker.distribution.manifest.v2+json'}, timeout=10, retries=0) if base.count('/') < 2 else (0, '')
            got = sum(x.get('size', 0) for x in js.get('layers', [])) / GB if st == 200 and isinstance(js, dict) else 0
            n = re.search(r'(\d+(?:\.\d+)?)b\b', tag.lower())
            if not got:
                return float(n.group(1)) * 0.7 + 0.5 if n else 5.0
            _GB[name] = got
        return _GB[name]

    def ollama_has(self):
        """the models Ollama has; None = it does not answer"""
        st, js = S.http('GET', OLLAMA + '/api/tags', timeout=6, retries=0)
        return {m.get('name') for m in js.get('models', [])} if st == 200 and isinstance(js, dict) else None

    def there_ai(self):
        s = self.be.ai_state()
        want, now = self.chosen(s), {m['role']: m['model'] for m in s['models'] if m['role'] in MODEL_ROLES}
        broken = (lambda why: ('skip', why + '. Until it is back, incidents are rated without it')) if self.want['ai'] == 'none' else (lambda why: (False, why))
        if not s['triage_on']:
            return ('skip', 'switched off: rules and threat intelligence rate the incidents. The page AI switches it on later') if not want else (False, 'not set up yet')
        if self.want['ai'] == 'none' and 'skip_ai' not in self.yes:
            return False, 'it is switched on, and you chose to go without it'
        here = [m for m in s['models'] if m['enabled'] and m['role'] in MODEL_ROLES and S.Backend.host_view(m['base_url']).rstrip('/') == OLLAMA]
        if here:
            have = self.fact('ollama', self.ollama_has)
            if have is None:
                return broken('switched on, but Ollama is not running')
            lack = sorted({m['model'] for m in here} - have - {x.replace(':latest', '') for x in have})
            if lack:
                return broken('switched on, but the model is missing: ' + ', '.join(lack))
        if want and any(now.get(r) != m for r, m in want.items()):
            return False, 'another model is chosen now'
        if self.noted('first') and self.noted('ai_speed') is None:            # switched on by the first deploy, as Ollama had the models: does n8n reach it?
            return False, 'not checked from inside n8n yet'
        names, speed = sorted(set(now.values())), self.noted('ai_speed') or 99
        return True, (f'incidents and SOC reports are read by {names[0]}' if len(names) == 1 else f"incidents are read by {now['triage']}, SOC reports are written by {now['fast']}") \
            + (f'. It is slow on this computer (about {speed:.0f} words a second): an incident takes some minutes' if speed < 5 else '')

    def do_ai(self):
        if self.want['ai'] == 'none':
            self.log(self.be.save_ai(False, [], {}))
            return
        s = self.be.ai_state()
        roles = {m['role']: dict(m) for m in s['models'] if m['role'] in MODEL_ROLES}
        for r, m in self.chosen(s).items():
            if r in roles:
                roles[r].update(model=m, enabled=True)
        names = sorted({m['model'] for m in roles.values() if m['enabled']}, key=lambda n: n != roles['triage']['model'])
        self.get_ollama()
        have = self.ollama_has() or set()
        lack = [n for n in names if n not in have and n + ':latest' not in have]
        if lack:
            self.room(sum(self.model_gb(n) for n in lack) + 2, 'models', 'The AI model' if len(lack) == 1 else 'The AI models')
        for n in lack:
            self.pull_model(n)
        self.reach_ollama()
        speed = self.ask_model(roles['triage']['model'])
        self.log(self.be.save_ai(True, list(roles.values()), {}))
        self.note(ai_speed=round(speed, 1))

    def get_ollama(self, update=False):
        st = lambda: S.http('GET', OLLAMA + '/api/version', timeout=4, retries=0)[0] == 200
        if st() and not update:
            return
        P.forget()
        if P.program('ollama_app') and not update:
            self.at('Starting Ollama…')
            try:
                self.log(self.be.start_ollama())
                return
            except S.UserError as e:
                self.log(str(e))
                raise Stop('Ollama does not start', 'It is installed, but does not answer.', ['Open Ollama by hand, or restart the computer, and press "Try again".'], answers=[('Try again', ''), ('Go on without AI', 'skip_ai')])
        if not IS_WIN:
            cmd = 'brew install --cask ollama-app' if IS_MAC and shutil.which('brew') else '' if IS_MAC else with_curl('curl -fsSL https://ollama.com/install.sh | sh')
            return self.hold(Stop('Update Ollama' if update else 'Install Ollama', 'It runs the AI models on this computer. Nothing is sent to a cloud.', ['Download it, open the file, and start Ollama once.' if IS_MAC else 'Run this command in a terminal. It asks for your password.',
                             'This page goes on by itself.'], answers=[('Go on without AI', 'skip_ai')], link=('Open ollama.com', self.by_hand('Ollama')), command=cmd), st)
        self.room(*ROOM['Ollama'], 'Ollama')
        f = self.get(OLLAMA_SITE, 'OllamaSetup.exe', 'Ollama')
        self.at('Checking that it really comes from Ollama…')
        wrong = signed_by(f, 'Ollama Inc')
        if wrong:
            f.unlink()
            raise Stop('The download is not what Ollama published', f'It was not opened and is deleted again: {wrong}.', ['Try another network, or install Ollama by hand.'], link=('Open ollama.com', self.by_hand('Ollama')), answers=[('Try again', ''), ('Go on without AI', 'skip_ai')])
        said = self.installing('Ollama', [f, '/VERYSILENT', '/SUPPRESSMSGBOXES', '/NORESTART'])
        P.forget()
        if not self.until(st, 60, 'Ollama is starting') and P.program('ollama_app'):
            self.be.start_ollama()
        if not st():
            self.be.open_app(f)
            self.hold(Stop('Ollama wants to be installed with its own window', 'It could not be installed quietly.', ['Its window is open: press "Install".', 'This page goes on by itself.'], answers=[('Go on without AI', 'skip_ai')], said=S.short(said, 300)), st)
        f.unlink()
        self.log('Ollama is installed')

    def pull_model(self, name):
        """Ollama downloads it and goes on where it broke off"""
        self.log(f'downloading the AI model {name}')
        why, failed, last = '', 0, 0.0
        while True:
            parts = {}
            try:
                for x in self.ollama_stream('/api/pull', {'model': name, 'stream': True}):
                    if x.get('error'):
                        why = str(x['error'])
                        break
                    if x.get('status') == 'success':
                        return
                    if x.get('total'):
                        if x['digest'] not in parts:
                            parts[x['digest']] = [0, x['total']]
                        if x.get('completed', 0) > parts[x['digest']][0]:
                            parts[x['digest']][0], failed = x['completed'], 0
                        done, total = (sum(p[i] for p in parts.values()) for i in (0, 1))
                        if time.monotonic() - last > 0.4:
                            last = time.monotonic()
                            self.at(f'Downloading the AI model {name}: {size_of(done / GB)} of {size_of(max(total / GB, self.model_gb(name)))}', done, max(total, self.model_gb(name) * GB))
                    else:
                        self.at(f'{name}: {x.get("status", "")}')
                else:
                    why = 'the connection broke off'
            except (OSError, HTTPException, ValueError) as e:
                why = str(e) or type(e).__name__
            self.log(f'{name}: {why}')
            if re.search(r'newer version of Ollama|412', why):
                if 'update_ollama' in self.yes:
                    self.yes.discard('update_ollama')
                    self.get_ollama(update=True)
                    continue
                raise Stop('Your Ollama is too old for this model', '', ['"Update Ollama" downloads its newest version (about 2 GB) and installs it. Your models stay.'], answers=[('Update Ollama', 'update_ollama'), ('Go on without AI', 'skip_ai')], said=why)
            if re.search(r'file does not exist|not found', why):
                raise Stop(f'Ollama does not know the model {name}', '', ['The page AI lets you choose another one.'], answers=[('Go on without AI', 'skip_ai')], page='AI', said=why)
            if re.search(r'no space|not enough space', why, re.I):
                raise Stop('The disk is full', f'{free("models"):.1f} GB are free where Ollama keeps its models.', ['Free some space, then press "Try again". What has arrived stays.'], answers=[('Try again', ''), ('Go on without AI', 'skip_ai')], said=why)
            failed += 1
            if failed > len(WAITS):
                raise Stop('The AI model could not be downloaded', 'The connection to ollama.com does not work, or breaks off again and again.', ['Press "Try again": what has arrived stays, and it goes on from there.', 'Or go on without AI: everything else works, and you can switch it on later.'],
                           answers=[('Try again', ''), ('Go on without AI', 'skip_ai')], said=S.short(why, 300))
            self.at(f'The connection broke off. Next try in {WAITS[failed - 1]} s; what has arrived stays.')
            self.wait(WAITS[failed - 1])

    def ollama_stream(self, path, body, timeout=180):
        """the lines of a long answer, as they come"""
        c = HTTPConnection(OLLAMA.split('//')[1], timeout=timeout)
        try:
            c.request('POST', path, json.dumps(body), {'Content-Type': 'application/json'})
            r = c.getresponse()
            for line in r:
                self.wait(0)
                if line.strip():
                    yield json.loads(line)
        finally:
            c.close()

    def reach_ollama(self):
        """n8n calls Ollama from inside its container: does it get through?"""
        self.at('Checking that n8n reaches Ollama…')
        url = next((m['base_url'] for m in self.be.ai_state()['models'] if m['role'] == 'triage'), 'http://host.docker.internal:11434').rstrip('/')
        ok, said = self.run('docker', 'exec', S.N8N_CONTAINER, 'node', '-e', "fetch(process.argv[1] + '/api/version', { signal: AbortSignal.timeout(8000) }).then((r) => process.exit(r.ok ? 0 : 3), (e) => { console.error(String(e.cause || e)); process.exit(4); })", url, timeout=40)
        if ok:
            return
        if not IS_WIN and not IS_MAC:
            ok, gate = self.run('docker', 'network', 'inspect', 'bridge', '--format', '{{(index .IPAM.Config 0).Gateway}}', timeout=30)
            gate = gate if ok and re.fullmatch(r'[\d.]+', gate) else '172.17.0.1'
            raise Stop('The containers do not reach Ollama', 'On Linux, Ollama answers only this computer, and containers count as other computers.',
                       ['Run this command in a terminal. It adds a small door for the containers alone; the network still does not reach Ollama.', 'With a firewall (ufw): sudo ufw allow from 172.16.0.0/12 to any port 11434 proto tcp', 'Then press "Try again".'], answers=[('Try again', ''), ('Go on without AI', 'skip_ai')],
                       command=(f"printf '[Socket]\\nListenStream={gate}:11434\\nFreeBind=true\\n[Install]\\nWantedBy=sockets.target\\n' | sudo tee /etc/systemd/system/ollama-docker.socket >/dev/null"
                                " && printf '[Service]\\nExecStart=/usr/lib/systemd/systemd-socket-proxyd 127.0.0.1:11434\\n' | sudo tee /etc/systemd/system/ollama-docker.service >/dev/null"
                                ' && sudo systemctl daemon-reload && sudo systemctl enable --now ollama-docker.socket'), said=S.short(said, 300), passing=True)
        raise Stop('The containers do not reach Ollama', f'n8n calls it at {url}, and gets no answer.', ['A firewall or virus scanner may block it: allow Ollama (port 11434) for this computer.', 'A VPN can be in the way, too: switch it off and press "Try again".'],
                   answers=[('Try again', ''), ('Go on without AI', 'skip_ai')], said=S.short(said, 300), passing=True)

    def ask_model(self, name):
        """one short question: does it load, and how fast is it? -> tokens per second, which are words, roughly"""
        self.at(f'{name} reads its first question. Loading it can take a minute or two.')
        st, js = S.http('POST', OLLAMA + '/api/generate', json_body={'model': name, 'prompt': 'Count from 1 to 20 in digits.', 'stream': False, 'think': False, 'keep_alive': '10m', 'options': {'num_predict': 60, 'num_ctx': 8192}}, timeout=900, retries=0)
        if st != 200 or not isinstance(js, dict):
            why = str(js.get('error') if isinstance(js, dict) else js)
            big = re.search(r'memory|allocat', why, re.I)
            raise Stop(f'The model {name} does not work here', 'This computer has too little free memory for it.' if big else '', ['Close other programs and press "Try again".'] if big else [],
                       answers=[('Use the small model', 'small_ai'), ('Try again', ''), ('Go on without AI', 'skip_ai')] if name != self.seed().get('fast') else [('Try again', ''), ('Go on without AI', 'skip_ai')],
                       said=S.short(why, 300), passing=st == 0)
        speed = js.get('eval_count', 0) / max(js.get('eval_duration', 0) / 1e9, 1e-3)
        self.log(f'{name} answers, {speed:.0f} words per second')
        return speed

    # ── the way through ──
    def forget(self):
        """everything may be different now"""
        keep = self.facts.get('started')
        self.facts = {'started': keep} if keep else {}

    def there(self, id, again=AGAIN):
        """a look that fails says nothing about what is there, so it is repeated first"""
        for t in (*again, None):
            try:
                return getattr(self, 'there_' + id)()
            except S.UserError as e:
                if t is None:
                    return False, str(e)
                self.wait(t)

    def look(self):
        """how it is now; changes nothing -> {'steps': [{id, title, about, text, state}], done, update, new (this app has no key for n8n yet), before (but Docker has the data of a SOAR),
        stop (what stands in the way from the start), noted}.
        state: ok, skip, todo, old (works, but the files are newer), wait (for a step before it)"""
        out, state = [], {}
        for id, title, about, needs in STEPS:
            if any(state[n] in ('todo', 'wait') for n in needs):
                state[id], text = 'wait', about
            else:
                ok, text = self.there(id, (1,))
                state[id] = {True: 'ok', False: 'todo', None: 'old', 'skip': 'skip'}[ok]
            out.append({'id': id, 'title': title, 'about': about, 'text': text, 'state': state[id]})
        return {'steps': out, 'done': not {'todo', 'wait'} & set(state.values()), 'update': 'old' in state.values(), 'new': not self.be.api_key(), 'before': not self.be.api_key() and bool(self.volumes()),
                'stop': self.already_there() or None, 'noted': self.noted()}

    def go(self):
        """the whole way. Returns when everything is there; Stop = it needs you; Halted = you stopped it"""
        with self.be.at_work('The setup is still running'):
            self.all_steps()

    def all_steps(self):
        try:
            if self.log_file().stat().st_size > 2_000_000:
                self.log_file().unlink()
        except OSError:
            pass
        self.log(f'──── {datetime.now():%Y-%m-%d} ──── {platform.platform()}, Python {platform.python_version()}, {memory() / 2 ** 30:.0f} GB of memory, AI: {self.want["ai"] or "as it is"}')
        self.note(running=True, first=not self.be.api_key() or self.noted('first') or None,           # the first one: until it is done, the other pages wait for it
                  chosen=dict(self.noted('chosen') or {}, **{k: self.want[k] for k in KEPT if self.want[k]}) or None)
        sleepless = awake()
        try:
            for id, title, _, needs in STEPS:
                self.now, self.works = id, id not in ('programs', 'docker')     # from there on Docker answers
                self.step(id, title)
            self.note(running=None, first=None, chosen=None, done=datetime.now().isoformat(timespec='seconds'))
            self.log('everything is there')
        except Halted:
            self.log('stopped by you')
            self.tell('step', id=self.now, state='todo', text='stopped by you', took=0)
            raise
        except Stop as e:
            self.sign(e)
            self.log('needs you: ' + str(e) + ('\n' + e.said if e.said else ''))
            raise
        except S.UserError as e:
            self.log('needs you: ' + str(e))
            raise self.sign(Stop('This step did not work', str(e))) from e
        except Exception as e:                                                  # noqa: BLE001 (a mistake in this file must still be a sentence with a button)
            self.log(traceback.format_exc())
            raise self.sign(Stop('Something unexpected happened', 'Press "Try again". If it stays like this, the record below says where.', said=f'{type(e).__name__}: {S.short(str(e), 300)}')) from e
        finally:
            sleepless()

    def step(self, id, title):
        t0 = self.clock()
        self.tell('step', id=id, state='run', text='Looking…', took=0)
        for t in (*AGAIN, None):
            ok, text = self.there(id)
            if ok in (True, 'skip'):
                break
            self.log(f'── {title}: {text}')
            try:
                getattr(self, 'do_' + id)()
                self.forget()
                ok, text = self.there(id)
                if ok is False:
                    raise Stop('This step ended, but its result is not there', S.upper1(text) + '.', passing=True)
                self.log(f'{title}: {text}')
                break
            except S.UserError as e:
                if t is None or isinstance(e, Stop) and not e.passing:
                    raise
                self.log(str(e) + ('\n' + e.said if getattr(e, 'said', '') else ''))
                self.at(f'That did not work yet. Once more in {t} s.')
                self.wait(t)
                self.forget()
        self.wait(0)
        self.tell('step', id=id, state='skip' if ok == 'skip' else 'ok', text=text, took=self.clock() - t0)

    # ── for the page ──
    def downloads(self, ai):
        """[(what, GB)] that a run with this choice would download"""
        out = []
        if not P.program('docker') and IS_WIN:
            out.append(('Docker Desktop', SIZE['docker']))
        v = self.fact('node', self.node_version)
        if not v or v[0] < NODE_MIN:
            out.append(('Node.js', SIZE['node']))
        if any(self.there(x, ())[0] is not True for x in ('docker', 'size', 'images')):
            out.append(('the containers', SIZE['images']))
        want = set(self.models(ai).values())
        if want:
            have = self.ollama_has()
            if have is None and not P.program('ollama_app'):
                out.append(('Ollama', SIZE['ollama']))
            out += [('the model ' + n, self.model_gb(n)) for n in sorted(want) if n not in (have or set())]
        return out

    def next_steps(self):
        """what is left for you after the installation: [{page, title, text, done}]"""
        wf, creds = self.be.core(), self.be.n8n.credentials()
        self.be.env.load()
        live, way = self.live(), self.be.env.get('N8N_BIND') not in S.NEAR
        seen = self.be.db.rows("SELECT to_char(max(received_at), 'YYYY-MM-DD HH24:MI') AS at FROM soar2.alert")[0]['at']
        ti = [t['title'] for t in S.TI_SPECS if self.be.cred_state(t['key'], wf, creds)['state'] == 'set']
        return [
            {'page': 'Wazuh', 'title': 'Let Wazuh send its alerts', 'done': bool(seen), 'text': f'The last alert came at {seen}.' if seen else 'Copy the address and the secret into your Wazuh manager.' + ('' if way else ' If it runs on another machine, let it in first: the page has a button for that.')},
            {'page': 'Slack', 'title': 'Connect Slack', 'done': 'Slack' in live, 'text': 'Incidents are posted in your channel.' if 'Slack' in live else 'Until then, messages are only written down, not sent.'},
            {'page': 'Jira', 'title': 'Connect Jira', 'done': 'Jira' in live, 'text': 'Incidents become tickets.' if 'Jira' in live else 'Until then, tickets are only written down, not created.'},
            {'page': 'Threat intel', 'title': 'Add keys for threat intelligence', 'done': bool(ti), 'text': 'Connected: ' + ', '.join(ti) + '.' if ti else 'Free keys from AbuseIPDB, OTX and others make the ratings much better.'},
        ]


_GB: dict = {}                                                                  # sizes of models that were already asked for


def starts_with_windows():
    """does Docker Desktop start when you sign in? None = unknown"""
    f = Path(os.environ.get('APPDATA') or '.') / 'Docker' / 'settings-store.json' if IS_WIN else Path.home() / 'Library' / 'Group Containers' / 'group.com.docker' / 'settings-store.json'
    try:
        return bool(json.loads(f.read_text(encoding='utf-8')).get('AutoStart', False))
    except (OSError, ValueError, AttributeError):
        return None
