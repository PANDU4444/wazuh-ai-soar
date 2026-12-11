# -*- coding: utf-8 -*-
"""
app.py: starts the window. A second start brings the open window to the front instead of opening another one.
"""
from __future__ import annotations

import ctypes
import getpass
import hashlib
import sys
import time
import traceback

from PySide6.QtCore import QEventLoop, Qt
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import QApplication

import soar_core as S
import soar_paths as P

from .frame import PAGES, TITLE, Window
from .look import app_icon, load_fonts


def pages():
    from . import deploy, monitor, reports, setup, system, tune
    out = {}
    for m in (monitor, reports, deploy, setup, tune, system):
        for n in m.__all__:
            k = getattr(m, n)
            if getattr(k, 'name', ''):
                out[k.name] = k
    assert set(out) == {p[0] for p in PAGES}, set(out) ^ {p[0] for p in PAGES}
    return out


def _app():
    if S.IS_WIN:
        try:
            ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID('SOAR.ControlPanel')      # its own icon in the taskbar, not Python's
        except (AttributeError, OSError):
            pass
    a = QApplication.instance() or QApplication([TITLE])
    a.setApplicationName(TITLE)
    a.setApplicationDisplayName(TITLE)
    a.setStyle('Fusion')                                                   # the same base on every system; look.py does the rest
    a.setQuitOnLastWindowClosed(False)
    a.setWindowIcon(app_icon())
    load_fonts()
    return a


def run(home) -> int:
    name = 'soar-panel-' + hashlib.sha256(f'{getpass.getuser()}|{P.APP_DIR}'.encode()).hexdigest()[:16]
    app = _app()
    s = QLocalSocket()
    s.connectToServer(name)
    if s.waitForConnected(700):                                            # it is open already: show that window
        if S.IS_WIN:
            try:
                ctypes.windll.user32.AllowSetForegroundWindow(-1)
            except (AttributeError, OSError):
                pass
        s.write(b'show')
        s.waitForBytesWritten(1000)
        return 0
    QLocalServer.removeServer(name)                                        # left over from a crash
    server = QLocalServer()
    server.setSocketOptions(QLocalServer.UserAccessOption)
    server.listen(name)
    w = Window(home, pages())

    def failed(kind, value, tb):
        text = ''.join(traceback.format_exception(kind, value, tb))
        print(time.strftime('%Y-%m-%d %H:%M:%S'), text, file=sys.stderr, flush=True)
        w.toast('Something went wrong in the window', 'bad', f'{kind.__name__}: {value}', 15)
    sys.excepthook = failed

    def asked():
        c = server.nextPendingConnection()
        if c:
            c.disconnected.connect(c.deleteLater)
            w.to_front()
    server.newConnection.connect(asked)
    w.show()
    return app.exec()


def try_pages(home) -> int:
    """build and fill every page without showing a window -> how many failed (nothing is changed)"""
    app = _app()
    w = Window(home, pages(), quiet=True)
    w.setAttribute(Qt.WA_DontShowOnScreen)
    w.show()
    sys.excepthook = lambda k, v, tb: w.errors.append(''.join(traceback.format_exception(k, v, tb)))

    def wait(done, sec):
        t = time.time()
        while time.time() - t < sec:
            app.processEvents(QEventLoop.AllEvents, 30)
            if done():
                return True
            time.sleep(.01)
        return False
    w.watch(True)
    wait(lambda: w.look is not None, 60)
    bad = 0
    for p in PAGES:
        n, t = len(w.errors), time.time()
        w.show(p[0])
        pg = w.page
        ok = wait(lambda: not pg.reading, 90)
        wait(lambda: False, .25)
        why = 'still reading after 90 seconds' if not ok else pg.why.text() if pg.trouble.isVisible() else w.errors[n].strip().splitlines()[-1] if len(w.errors) > n else ''
        bad += bool(why)
        print(f"  page {p[0]:14} {'FAILED: ' + why if why else 'ok'} ({time.time() - t:.1f}s)", flush=True)
    for e in w.errors:
        print(e)
    w.close()
    return bad
