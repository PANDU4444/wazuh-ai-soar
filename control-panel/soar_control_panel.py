#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
SOAR Control Panel
==================
One window to set up, watch and repair the Wazuh SOAR pipeline: the Wazuh webhook, Slack, Jira and its tickets, threat-intel
keys, internal networks, the local AI, pipeline settings, Docker and the n8n workflows. No code, SQL or n8n knowledge needed.

Start it on the computer where the pipeline (n8n + database in Docker) is installed, from any folder:
    Windows:        double-click "Start SOAR Control Panel.bat"
    Linux / macOS:  ./start-control-panel.sh   (or: python3 soar_control_panel.py)

The first start gets the window toolkit (Qt, about 80 MB) into a folder of its own for this user. Nothing else on the
computer changes, and no browser or web page is involved.

    --home FOLDER   the installation, when it is not the folder this app is in
    --health        without a window: is everything working, what is wrong, how to fix it (--json for other tools;
                    exit code 0 = fine, 1 = have a look, 2 = broken)
    --selftest      without a window: the setup checklist, then every page is built and filled once (nothing is changed)

Python 3.9 or newer. --health needs nothing but Python.
"""
from __future__ import annotations

import argparse
import json
import os
import queue
import subprocess
import sys
import threading
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import soar_core as S  # noqa: E402
import soar_health as H  # noqa: E402
import soar_paths as P  # noqa: E402

TITLE = 'SOAR Control Panel'
NEEDS = P.APP_DIR / 'requirements.txt'
NO_SCREEN = ('The SOAR Control Panel is a window, and this computer has no screen to show it on (a server, or a terminal over SSH).\n'
             '  Is everything working?        python3 soar_control_panel.py --health\n'
             '  To install the SOAR without it: the steps by hand in stack/README.md, "First start"')
NOT_FOUND = ('The SOAR installation was not found. Keep this app in the control-panel folder of the project (next to stack and workflows), '
             'start it with --home FOLDER, or start its window and choose the folder there.')


# ── the first start: the window toolkit ──────────────────────────────────────
def no_screen():
    """Linux and the like: no desktop to show a window on"""
    return not S.IS_WIN and not S.IS_MAC and not any(os.environ.get(k) for k in ('DISPLAY', 'WAYLAND_DISPLAY', 'QT_QPA_PLATFORM'))


def debian_package(so):
    """libxcb-icccm.so.4 -> libxcb-icccm4, libxkbcommon-x11.so.0 -> libxkbcommon-x11-0: Debian's names for library packages"""
    base, _, n = so.partition('.so.')
    base = base.lower()
    return base + ('-' if base[-1:].isdigit() else '') + n.split('.')[0]


def lacking_for_x11(exe):
    """the libraries of the system that Qt's X11 plugin does not find, as ldd lists them: ['libxcb-cursor.so.0', …]"""
    plugin = next(iter(sorted(Path(exe).parent.parent.glob('lib*/python3*/site-packages/PySide6/Qt/plugins/platforms/libqxcb.so'))), None)
    if not plugin:
        return []
    try:
        out = subprocess.run(['ldd', str(plugin)], capture_output=True, text=True, errors='replace', timeout=30).stdout
    except (OSError, subprocess.TimeoutExpired):
        return []
    lacking = []
    for ln in out.splitlines():
        name = ln.strip().split(' ')[0]
        if 'not found' in ln and name not in lacking:
            lacking.append(name)
    return lacking


def window_problem(exe):
    """Linux: does Qt open its windows here? On Wayland (Ubuntu's own desktop) nothing more is needed; on X11 Qt 6.5 and later need libxcb-cursor0, which a new Ubuntu lacks. '' = they do, else what to do"""
    try:
        r = subprocess.run([str(exe), '-c', 'import os; from PySide6.QtWidgets import QApplication; a = QApplication([]); os._exit(0)'],    # gone before Qt tidies up: that is no test of windows
                           capture_output=True, text=True, errors='replace', timeout=60)
    except (OSError, subprocess.TimeoutExpired):
        return ''                                                           # it cannot tell: the real start shows what happens
    if r.returncode == 0:
        return ''
    said = ((r.stderr or '') + (r.stdout or '')).strip()
    lacking = lacking_for_x11(exe) if 'xcb' in said else []
    if lacking:
        return ("Qt's windows need libraries of the system that this computer does not have: " + ', '.join(lacking) + '.\n\n'
                'On Debian and Ubuntu:  sudo apt install ' + ' '.join(debian_package(x) for x in lacking) + '\nThen start again.')
    if 'xcb-cursor' in said:
        return 'Qt needs one more library of the system for its windows. On Debian and Ubuntu:  sudo apt install libxcb-cursor0   (Fedora: sudo dnf install xcb-util-cursor). Then start again.'
    if 'connect to display' in said:
        return f"No screen answers at DISPLAY={os.environ.get('DISPLAY') or '(not set)'}. Start the app on the desktop of this computer, or over SSH with the screen forwarded (ssh -X)."
    return (S.short(said, 500) or 'Qt does not open a window.') + '\n\nOn Linux the windows of Qt need some libraries of the system. On Debian and Ubuntu:  sudo apt install libxcb-cursor0 libxkbcommon-x11-0 libegl1'


def has_qt():
    try:
        import PySide6.QtWidgets  # noqa: F401
        return True
    except ImportError:
        return False


class Prepared:
    """a Python environment of this app's own (per user, outside the project), with what requirements.txt asks for"""

    def __init__(self):
        self.dir = P.state_dir() / f'python-{sys.version_info[0]}.{sys.version_info[1]}'
        self.note = self.dir / 'ready.txt'
        self.want = NEEDS.read_text(encoding='utf-8') if NEEDS.exists() else 'PySide6-Essentials'

    def exe(self, console=True):
        if S.IS_WIN:
            return self.dir / 'Scripts' / ('python.exe' if console else 'pythonw.exe')
        return self.dir / 'bin' / 'python3'

    def ready(self):
        try:
            return self.exe().exists() and self.note.read_text(encoding='utf-8') == self.want
        except OSError:
            return False

    def made(self):
        """is the environment whole? Without python3-venv, Debian and Ubuntu leave one with Python but without pip"""
        return self.exe().exists() and (self.exe().parent / ('pip.exe' if S.IS_WIN else 'pip')).exists()

    def make(self, say):
        """-> '' or why it did not work"""
        def step(cmd, hint):
            p = subprocess.Popen([str(c) for c in cmd], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL, text=True, encoding='utf-8', errors='replace', creationflags=S.NO_WINDOW)
            last = []
            for ln in p.stdout:
                ln = ln.strip()
                if ln:
                    last = (last + [ln])[-12:]
                    if ln.startswith(('Collecting', 'Downloading', 'Installing')):
                        say(hint + '\n' + S.short(ln, 110))
            return '' if p.wait() == 0 else '\n'.join(last) or f'exit code {p.returncode}'
        if not self.made():                                                 # with --clear: a half-made one is made anew
            say('Preparing a Python environment of its own…')
            why = step([sys.executable.replace('pythonw.exe', 'python.exe'), '-m', 'venv', '--clear', self.dir], 'Preparing…')
            if why:
                return why + ('\n\nOn Debian and Ubuntu this helps:  sudo apt install python3-venv   Then start again: the environment is made anew.' if not S.IS_WIN else '')
        say('Getting the window toolkit (Qt, about 80 MB)…')
        why = step([self.exe(), '-m', 'pip', 'install', '--disable-pip-version-check', '--no-input', '--only-binary', ':all:', '-r', NEEDS], 'Getting the window toolkit (Qt, about 80 MB)…')
        if why:
            return why + ('\n\nQt has no version for this Python (' + sys.version.split()[0] + '). Install a current 64-bit Python from python.org and start again.' if 'No matching distribution' in why or 'not find a version' in why else '')
        code = subprocess.run([str(self.exe()), '-c', 'import PySide6.QtWidgets'], capture_output=True, text=True, creationflags=S.NO_WINDOW)
        if code.returncode:
            return (code.stderr.strip().splitlines() or ['Qt does not start.'])[-1] + ('' if S.IS_WIN else '\n\nOn Linux it needs some system libraries:  sudo apt install libxcb-cursor0 libegl1')
        if not S.IS_WIN and not S.IS_MAC:
            why = window_problem(self.exe())
            if why:
                return why
        self.note.write_text(self.want, encoding='utf-8')
        return ''


def prepare(env: Prepared) -> bool:
    """with a small window that says what happens (Tk, part of most Pythons), else in the terminal -> whether it worked"""
    try:
        import tkinter as tk
        root = tk.Tk()
    except Exception:                                                      # noqa: BLE001 (no Tk, or no screen)
        why = env.make(lambda t: print(t.replace('\n', '  '), flush=True))
        if why:
            print('The window could not be prepared:\n' + why)
        return not why
    bg, card, fg, dim, blue = '#0a0c10', '#1e232d', '#e9ecf2', '#969eae', '#3987e5'
    root.title(TITLE)
    root.configure(bg=bg)
    root.geometry(f'540x250+{(root.winfo_screenwidth() - 540) // 2}+{(root.winfo_screenheight() - 300) // 2}')
    root.resizable(False, False)
    tk.Label(root, text=TITLE, bg=bg, fg=fg, font=('Segoe UI', 15, 'bold'), anchor='w').pack(fill='x', padx=30, pady=(26, 2))
    tk.Label(root, text='The first start prepares the window. This happens once.', bg=bg, fg=dim, font=('Segoe UI', 10), anchor='w').pack(fill='x', padx=30)
    bar = tk.Canvas(root, height=6, bg=card, highlightthickness=0)
    bar.pack(fill='x', padx=30, pady=(24, 12))
    mark = bar.create_rectangle(0, 0, 0, 6, fill=blue, width=0)
    text = tk.Label(root, text='…', bg=bg, fg=dim, font=('Segoe UI', 9), anchor='nw', justify='left', wraplength=480, height=4)
    text.pack(fill='x', padx=30)
    foot = tk.Frame(root, bg=bg)
    q, st = queue.Queue(), {'x': 0, 'ok': None}

    def work():
        try:
            why = env.make(lambda t: q.put(('say', t)))
        except Exception as e:                                             # noqa: BLE001 (shown below)
            why = f'{type(e).__name__}: {e}'
        q.put(('end', why))

    def start():
        st['ok'] = None
        foot.pack_forget()
        root.geometry('540x250')
        text.configure(height=4, fg=dim)
        threading.Thread(target=work, daemon=True).start()

    def tick():
        while not q.empty():
            k, v = q.get()
            if k == 'say':
                text.configure(text=v)
            elif not v:
                st['ok'] = True
                return root.destroy()
            else:
                st['ok'] = False
                root.geometry('540x430')
                text.configure(text='That did not work:\n\n' + S.short(v, 900), fg='#ee5d61', height=15)
                foot.pack(fill='x', padx=30, pady=(4, 18))
        if st['ok'] is None:
            w = bar.winfo_width()
            st['x'] = (st['x'] + 7) % (w + 150)
            bar.coords(mark, st['x'] - 150, 0, st['x'], 6)
        root.after(30, tick)
    for t, f in (('Close', root.destroy), ('Try again', start)):
        tk.Button(foot, text=t, command=f, bg=card, fg=fg, relief='flat', padx=16, pady=5, font=('Segoe UI', 10)).pack(side='right', padx=(8, 0))
    start()
    tick()
    root.mainloop()
    return bool(st['ok'])


def with_qt(args, wait=False):
    """go on in the environment that has Qt; made on the first start"""
    if os.environ.get('SOAR_PANEL_STARTED'):
        sys.exit('The window toolkit (PySide6) cannot be loaded. Delete this folder and start again: ' + str(Prepared().dir))
    env = Prepared()
    if not env.ready() and not prepare(env):
        sys.exit(1)
    e = dict(os.environ, SOAR_PANEL_STARTED='1')
    cmd = [str(env.exe(console=wait or bool(sys.stdout and sys.stdout.isatty()))), str(P.APP_DIR / 'soar_control_panel.py'), *args]
    if wait:
        sys.exit(subprocess.call(cmd, env=e))
    if S.IS_WIN:
        subprocess.Popen(cmd, env=e, creationflags=S.NO_WINDOW)
        sys.exit(0)
    os.execve(cmd[0], cmd, e)


# ── without a window ─────────────────────────────────────────────────────────
def health_cli(home, as_json=False):
    """one look at everything; exit code 0 = fine, 1 = something to look at, 2 = something is broken"""
    look = H.Doctor(S.Backend(home)).look(True)
    parts, probs = H.judge(look)
    if as_json:
        print(json.dumps({'at': H.clock(look['at']), 'parts': parts, 'problems': probs}, ensure_ascii=False, indent=2))
    else:
        sym = {'ok': '[ok]  ', 'warn': '[look]', 'bad': '[BAD] ', 'off': '[off] ', 'unknown': '[?]   '}
        for p in parts:
            print(f"{sym.get(p['state'], '?')} {p['title']:26} {p['text']}")
        for p in probs:
            print(f"\n[{p['severity'].upper()}] {p['title']}\n  Why: {p['cause']}" + (f"\n  Answer: {p['said']}" if p['said'] else '') + ''.join(f'\n  {i}. {t}' for i, t in enumerate(p['steps'], 1)))
        if not probs:
            print('\nEverything works.')
    worst = {p['severity'] for p in probs}
    return 2 if 'critical' in worst else 1 if 'warning' in worst else 0


def selftest(home):
    from window.app import try_pages
    from window.frame import VERSION
    print(f'{TITLE} {VERSION}: self-test (reads only; nothing is changed)\n  installation: {home} ({P.how_found(home)})')
    for x in P.programs():
        print(f"  {x['title']:26} {x['path'] or 'not found'}")
    t0 = time.time()
    for it in S.Backend(home).checklist()['items']:
        print(f"  {it['state']:9} {it['title']:36} {it['detail'][:100]}")
    print(f'  checklist took {time.time() - t0:.1f}s', flush=True)
    bad = try_pages(home)
    print('  every page could be built and filled' if not bad else f'  {bad} pages FAILED')
    return 1 if bad else 0


def main():
    if sys.stdout is None or sys.stderr is None:                         # started without a console (pythonw)
        log = P.state_dir() / 'panel.log'
        if log.exists() and log.stat().st_size > 1_000_000:
            log.unlink()
        sys.stdout = sys.stderr = open(log, 'a', encoding='utf-8', buffering=1)
    for f in (sys.stdout, sys.stderr):
        if hasattr(f, 'reconfigure'):
            f.reconfigure(encoding='utf-8', errors='replace')           # the texts have ✔ and ·; old Windows consoles do not
    ap = argparse.ArgumentParser(prog='soar_control_panel.py', description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter, usage=argparse.SUPPRESS)
    ap.add_argument('--home', help=argparse.SUPPRESS)
    for flag in ('--health', '--json', '--selftest'):
        ap.add_argument(flag, action='store_true', help=argparse.SUPPRESS)
    a = ap.parse_args()
    home = P.find_home(a.home)
    if a.home and (not home or P.home_in(Path(a.home).expanduser()) != home):
        ap.exit(2, f'{a.home} is not a SOAR installation (it has no stack/docker-compose.yml and workflows/deploy.js).\n')
    if (a.health or a.selftest) and not home:
        print(NOT_FOUND)
        sys.exit(2)
    if a.health:
        sys.exit(health_cli(home, a.json))
    if no_screen():
        sys.exit(NO_SCREEN)
    if not has_qt():
        with_qt(sys.argv[1:], wait=a.selftest)
    if a.selftest:
        sys.exit(selftest(home))
    from window.app import run
    sys.exit(run(home))


if __name__ == '__main__':
    main()
