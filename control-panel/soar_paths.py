# -*- coding: utf-8 -*-
"""
soar_paths.py: finds the SOAR installation and the programs it needs, on any computer and in any folder.

No folder is written down anywhere in this project. The installation is found next to this app, wherever it was cloned or
copied to; a folder or program you pick yourself is remembered on this computer only (state_dir(), outside the repository).

  find_home()      the folder that holds stack/docker-compose.yml and workflows/deploy.js
  program(name)    docker, node, the Docker Desktop and Ollama apps

Standard library only, Python 3.8 or newer.
"""
from __future__ import annotations

import glob
import json
import os
import re
import shutil
import sys
import threading
from pathlib import Path

IS_WIN = os.name == 'nt'
IS_MAC = sys.platform == 'darwin'
APP_DIR = Path(__file__).resolve().parent
NAME = 'SOAR Control Panel'
_lock = threading.RLock()


# ── this app's own memory, per user and per computer ─────────────────────────
def state_dir() -> Path:
    if os.environ.get('SOAR_STATE_DIR'):
        d = Path(os.environ['SOAR_STATE_DIR'])
    elif IS_WIN:
        d = Path(os.environ.get('LOCALAPPDATA') or Path.home() / 'AppData' / 'Local') / NAME
    elif IS_MAC:
        d = Path.home() / 'Library' / 'Application Support' / NAME
    else:
        d = Path(os.environ.get('XDG_STATE_HOME') or Path.home() / '.local' / 'state') / 'soar-control-panel'
    d.mkdir(parents=True, exist_ok=True)
    return d


def adopt(name):
    """a file of an earlier version that lived next to the app moves to your own folder"""
    old, new = APP_DIR / name, state_dir() / name
    try:
        if old.is_file():
            if new.exists():
                old.unlink()
            else:
                shutil.move(str(old), str(new))
    except OSError:
        pass


def _file() -> Path:
    return state_dir() / 'paths.json'


def load() -> dict:
    try:
        d = json.loads(_file().read_text(encoding='utf-8'))
        return d if isinstance(d, dict) else {}
    except (OSError, ValueError):
        return {}


def _save(d: dict):
    tmp = _file().with_name('paths.json.tmp')
    tmp.write_text(json.dumps(d, indent=1, ensure_ascii=False), encoding='utf-8')
    os.replace(tmp, _file())


# ── the installation ─────────────────────────────────────────────────────────
def is_home(p) -> bool:
    try:
        p = Path(p)
        return (p / 'stack' / 'docker-compose.yml').is_file() and (p / 'workflows' / 'deploy.js').is_file()
    except OSError:
        return False


def home_in(p) -> Path | None:
    """the installation at this folder, or in the v2 folder inside it"""
    for cand in (Path(p), Path(p) / 'v2'):
        if is_home(cand):
            return cand.resolve()
    return None


def find_home(given=None) -> Path | None:
    """--home or SOAR_HOME, then the folder you picked for this copy of the app, then the folders around this app, then any
    folder you ever picked"""
    for p in (given, os.environ.get('SOAR_HOME')):
        if p:
            h = home_in(Path(p).expanduser())
            if h:
                return h
    picked = load().get('homes', {})
    if picked.get(str(APP_DIR)):
        h = home_in(picked[str(APP_DIR)])
        if h:
            return h
    for p in (APP_DIR, *APP_DIR.parents):
        h = home_in(p)
        if h:
            return h
    for p in picked.values():
        h = home_in(p)
        if h:
            return h
    return None


def how_found(home) -> str:
    if home is None:
        return 'missing'
    if os.environ.get('SOAR_HOME') and home_in(Path(os.environ['SOAR_HOME']).expanduser()) == home:
        return 'environment'
    p = load().get('homes', {}).get(str(APP_DIR))
    return 'picked' if p and home_in(p) == home else 'next to this app'


def set_home(path) -> Path:
    """remember an installation for this copy of the app; an empty path goes back to finding it by itself"""
    with _lock:
        d = load()
        homes = d.setdefault('homes', {})
        if not str(path or '').strip():
            homes.pop(str(APP_DIR), None)
            _save(d)
            h = find_home()
            if not h:
                raise ValueError('No installation was found around this app.')
            return h
        h = home_in(Path(str(path).strip().strip('"')).expanduser())
        if not h:
            raise ValueError('That folder is not a SOAR installation. It must contain stack/docker-compose.yml and workflows/deploy.js (or a v2 folder that does).')
        homes[str(APP_DIR)] = str(h)
        _save(d)
        return h


# ── programs ─────────────────────────────────────────────────────────────────
PROGRAMS = {
    'docker': {'title': 'Docker command', 'needed': True, 'names': ['docker'],
               'what': 'Runs the containers. It comes with Docker Desktop.' if IS_WIN or IS_MAC else 'Runs the containers: Docker Engine, which the page Deploy installs.',
               'get': 'https://www.docker.com/products/docker-desktop/' if IS_WIN or IS_MAC else 'https://docs.docker.com/engine/install/'},
    'node': {'title': 'Node.js', 'needed': True, 'names': ['node'], 'what': 'Deploys the workflows and works out the container sizes.', 'get': 'https://nodejs.org'},
    'docker_app': {'title': 'Docker Desktop app', 'needed': False, 'names': [], 'what': 'So this app can start it when it is not running.', 'get': 'https://www.docker.com/products/docker-desktop/'},
    'ollama_app': {'title': 'Ollama app', 'needed': False, 'names': ['ollama'], 'what': 'The local AI. So this app can start it when it is not running.', 'get': 'https://ollama.com/download'},
}
WIN_APP_PATHS = {'docker_app': ['Docker Desktop.exe'], 'ollama_app': ['ollama app.exe'], 'node': ['node.exe']}


def _win_dirs():
    out = []
    for v in ('ProgramFiles', 'ProgramW6432', 'ProgramFiles(x86)', 'LOCALAPPDATA', 'ProgramData'):
        p = os.environ.get(v)
        if p and p not in out:
            out.append(p)
    return out


def _app_path(exe):
    """where Windows itself says a program is installed (the "App Paths" of the registry)"""
    try:
        import winreg
        for root in (winreg.HKEY_CURRENT_USER, winreg.HKEY_LOCAL_MACHINE):
            try:
                with winreg.OpenKey(root, 'SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\App Paths\\' + exe) as k:
                    v = os.path.expandvars(str(winreg.QueryValueEx(k, '')[0])).strip('"')
                    if os.path.isfile(v):
                        return v
            except OSError:
                continue
    except ImportError:
        pass
    return None


def _usual_places(name):
    """folders these programs are normally installed to, built from what this computer says about itself"""
    home = str(Path.home())
    if IS_WIN:
        tails = {'docker': [r'Docker\Docker\resources\bin\docker.exe', r'Programs\DockerDesktop\resources\bin\docker.exe'],      # for all users, or only for you
                 'docker_app': [r'Docker\Docker\Docker Desktop.exe', r'Programs\DockerDesktop\Docker Desktop.exe'],
                 'node': [r'nodejs\node.exe', r'Programs\nodejs\node.exe', r'Volta\bin\node.exe', r'fnm_multishells\*\node.exe'],
                 'ollama_app': [r'Programs\Ollama\ollama app.exe', r'Ollama\ollama app.exe']}
        out = [os.path.join(d, t) for t in tails[name] for d in _win_dirs()]
        if name == 'node' and os.environ.get('NVM_SYMLINK'):
            out.insert(0, os.path.join(os.environ['NVM_SYMLINK'], 'node.exe'))
        return out
    if IS_MAC:
        return {'docker': ['/usr/local/bin/docker', '/opt/homebrew/bin/docker', '/Applications/Docker.app/Contents/Resources/bin/docker'], 'docker_app': ['/Applications/Docker.app'],
                'node': ['/usr/local/bin/node', '/opt/homebrew/bin/node', home + '/.nvm/versions/node/*/bin/node', home + '/.volta/bin/node'], 'ollama_app': ['/Applications/Ollama.app']}[name]
    return {'docker': ['/usr/bin/docker', '/usr/local/bin/docker', '/snap/bin/docker'], 'docker_app': ['/opt/docker-desktop/bin/docker-desktop'],
            'node': ['/usr/bin/node', '/usr/local/bin/node', '/snap/bin/node', home + '/.nvm/versions/node/*/bin/node', home + '/.volta/bin/node', home + '/.local/share/fnm/aliases/default/bin/node'],
            'ollama_app': ['/usr/local/bin/ollama', '/usr/bin/ollama']}[name]


def own_node() -> str | None:
    """the Node.js this app got for itself (soar_setup.py) because the computer had none, or a very old one; the newest version first"""
    have = glob.glob(os.path.join(glob.escape(str(state_dir())), 'node', 'v*', 'node.exe' if IS_WIN else 'node'))
    return max(have, key=lambda p: [int(n) for n in re.findall(r'\d+', os.path.basename(os.path.dirname(p)))], default=None)


def detect(name) -> str | None:
    if name == 'node' and own_node():
        return own_node()
    if name == 'ollama_app' and IS_WIN:
        cli = shutil.which('ollama')                                   # the app sits next to the command
        if cli and os.path.isfile(os.path.join(os.path.dirname(cli), 'ollama app.exe')):
            return os.path.join(os.path.dirname(cli), 'ollama app.exe')
    else:
        for n in PROGRAMS[name]['names']:
            p = shutil.which(n)
            if p:
                return p
    if IS_WIN:
        for exe in WIN_APP_PATHS.get(name, []):
            p = _app_path(exe)
            if p:
                return p
    for pat in _usual_places(name):
        for p in sorted(glob.glob(pat), reverse=True) if '*' in pat else [pat]:     # the newest version first
            if os.path.exists(p):
                return p
    return None


_found: dict = {}


def program(name) -> str | None:
    """the program you picked for this computer, else the one found"""
    if name not in PROGRAMS:
        return None
    own = load().get('programs', {}).get(name)
    if own and os.path.exists(own):
        return own
    with _lock:
        if not _found.get(name) or not os.path.exists(_found[name]):
            _found[name] = detect(name)
        return _found[name]


def forget():
    """look for every program again"""
    with _lock:
        _found.clear()


def set_program(name, path):
    if name not in PROGRAMS:
        raise ValueError('Unknown program.')
    path = str(path or '').strip().strip('"')
    if path and not os.path.exists(path):
        raise ValueError('There is nothing at ' + path)
    if path and os.path.isdir(path) and not path.endswith('.app'):
        raise ValueError('Pick the program itself, not its folder.')
    with _lock:
        d = load()
        pr = d.setdefault('programs', {})
        if path:
            pr[name] = path
        else:
            pr.pop(name, None)
        _save(d)
        _found.pop(name, None)


def programs() -> list:
    own = load().get('programs', {})
    return [{'name': n, 'title': s['title'], 'what': s['what'], 'get': s['get'], 'needed': s['needed'], 'path': program(n) or '', 'picked': bool(own.get(n)) and own.get(n) == program(n)} for n, s in PROGRAMS.items()]


def env_with_programs() -> dict:
    """the environment for the tools this app starts: the folders of the programs found here come first on the PATH, so deploy.js
    and tune.js find docker too when it is not on the PATH of a double-clicked app"""
    env = dict(os.environ)
    dirs = []
    for n in ('docker', 'node'):
        p = program(n)
        if p and os.path.dirname(p) not in dirs:
            dirs.append(os.path.dirname(p))
    env['PATH'] = os.pathsep.join(dirs + [env.get('PATH', '')])
    return env
