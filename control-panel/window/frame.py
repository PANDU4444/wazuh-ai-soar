# -*- coding: utf-8 -*-
"""
frame.py: the window itself: navigation, top bar, search (Ctrl+K), work in the background, and the eye on the pipeline.

Everything that asks n8n, the database or Docker runs in a thread of its own, so the window never freezes. Every half minute it
looks at every part of the pipeline (soar_health.py); what breaks is said in the window and on the desktop.
"""
from __future__ import annotations

import re
import sys
import threading
import time
import traceback
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QByteArray, QEventLoop, QObject, QRect, QRectF, QSize, Qt, QTimer, QUrl, Signal, Slot
from PySide6.QtGui import QCursor, QDesktopServices, QFontMetrics, QGuiApplication, QKeySequence, QPainter, QPen, QShortcut
from PySide6.QtWidgets import QAbstractButton, QApplication, QFileDialog, QFrame, QScrollArea, QSizePolicy, QStackedWidget, QSystemTrayIcon, QWidget

import soar_core as S
import soar_health as H
import soar_paths as P
import soar_setup as U

from .kit import (Btn, Elide, Fixes, Ico, Line, Pill, Row, Section, Sheet, Text, Toasts, box, clear, confirm, copy_text, dot, draw_icon, hbox, menu, set_tip, state_of, vbox, vis)
from .look import app_icon, font, logo, look

VERSION = '3.0'
TITLE = 'SOAR Control Panel'
# (name, group, icon, the part of the pipeline whose state is shown next to it, what it is for, other words to find it with)
PAGES = [
    ('Health', 'Monitor', 'activity', '', 'Is everything working, what is wrong, and how to fix it', 'dashboard status problems alerts chart'),
    ('Tickets', 'Monitor', 'ticket-check', '', 'Jira tickets: what failed, what is missing, re-sync', 'jira retry recreate sync failed missing'),
    ('Reports', 'Monitor', 'file-text', '', 'A SOC report for any period, posted in Slack', 'soc report daily shift handover word manager time range from to'),
    ('Troubleshoot', 'Monitor', 'stethoscope', '', 'Find out why something did not happen', 'test error explain incident story log report'),
    ('Deploy', 'Set up', 'rocket', '', 'One button puts the complete SOAR on this computer, repairs it or updates it', 'install installation first start new computer setup wizard one click docker node ollama update repair'),
    ('Overview', 'Set up', 'book-open-check', '', 'Everything the pipeline needs, checked live', 'checklist backup test incident'),
    ('Wazuh', 'Set up', 'radar', 'intake', 'How alerts arrive, and blocking attackers', 'webhook secret ossec.conf active response'),
    ('Slack', 'Set up', 'hash', 'slack', 'Where incidents and approvals are posted', 'channel bot token'),
    ('Jira', 'Set up', 'ticket', 'jira', 'The account, the space key and the ticket rules', 'project space issue type api token transition'),
    ('Threat intel', 'Set up', 'siren', 'ti', 'Keys of the reputation services', 'abuseipdb otx alienvault maxmind abuse.ch threatfox urlhaus'),
    ('Networks', 'Tune', 'network', '', 'Your networks, never-block list, important hosts', 'allowlist internal ip cidr hosts'),
    ('AI', 'Tune', 'brain-circuit', 'ai', 'The local model that reads every incident', 'ollama model triage'),
    ('Pipeline', 'Tune', 'sliders-horizontal', 'pipeline', 'Storms, grouping, history, record only', 'dry run flood dedup correlation retention'),
    ('All settings', 'Tune', 'list-tree', '', 'Every setting with its meaning', 'config json advanced'),
    ('Capacity', 'System', 'gauge', '', 'Memory, CPU cores and workers', 'size scale workers redis memory'),
    ('Docker', 'System', 'container', 'docker', 'Containers, logs, workflows, .env', 'n8n restart deploy database api key env'),
    ('This computer', 'System', 'hard-drive', '', 'The installation folder and the programs it uses', 'path folder location node docker ollama'),
]
ICON = {p[0]: p[2] for p in PAGES}


def day(t, seconds=False):
    """'2 Dec 11:06', with the year only when it is another one"""
    if not t:
        return ''
    d = datetime.fromtimestamp(t)
    return f'{d.day} ' + d.strftime(('%b ' if d.year == datetime.now().year else '%b %Y ') + ('%H:%M:%S' if seconds else '%H:%M'))


def lasted(s):
    """2.7 s, 41 s, 6 min, 3 h 12 min, 2 days"""
    if s is None:
        return '–'
    if s < 90:
        return f'{s:.1f} s' if s < 10 else f'{s:.0f} s'
    m = round(s / 60)
    return f'{m} min' if m < 90 else f'{m // 60} h' + (f' {m % 60} min' if m % 60 else '') if m < 2160 else f'{round(m / 1440)} days'


# ── a page ───────────────────────────────────────────────────────────────────
class Tile(QWidget):
    """the icon in front of a page's title"""

    def __init__(self, name):
        super().__init__()
        self.name = name
        self.setFixedSize(42, 42)

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setBrush(look.q('card'))
        p.setPen(QPen(look.q('border2'), 1))
        p.drawRoundedRect(QRectF(.5, .5, 41, 41), 10, 10)
        draw_icon(p, self.name, 11, 11, 20, 'brand')


class Page(QScrollArea):
    """build() makes the widgets once; load() reads in the background, fill(what it read) shows it; open(...) = you came here"""
    name, about, wide, live, early, alone = '', '', False, False, False, False      # live: read again after every look; early: shown before its data is there; alone: it has something to show before the SOAR is deployed
    until = 'After that, there is something to see here.'

    def __init__(self, app):
        super().__init__()
        self.app, self.data, self.reading, self.actions = app, None, False, hbox(gap=8)
        self.setWidgetResizable(True)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.setFrameShape(QFrame.NoFrame)
        body, self.col = QWidget(), QWidget()
        self.col.setMaximumWidth(1380 if self.wide else 1020)
        self.lay = vbox(gap=18, parent=self.col)
        h = hbox(gap=0, pad=(28, 24, 28, 30), parent=body)
        h.addStretch(1)
        h.addWidget(self.col, 2000)
        h.addStretch(1)
        self.setWidget(body)
        self.header()
        # shown until there is something to show
        self.wait = Section()
        w = Ico('loader-circle', 18, 'wait')
        w.set(turn=True)
        self.wait.add(hbox(w, Text('Reading…', 'muted', wrap=False), None, gap=10))
        self.trouble = Section(hint='The Health page says what is wrong and how to fix it.', actions=(Btn('Open Health', on=lambda: app.show('Health')), Btn('Try again', 'rotate-cw', 'primary', on=self.reload)))
        self.why = Text('', 'muted', select=True)
        i = Ico(size=20).state('bad')
        self.trouble.add(hbox(vbox(i, None, gap=0), (vbox(Text('This page could not be read', 'strong'), self.why, gap=4), 1), gap=12))
        # shown instead while the SOAR is not deployed here yet
        self.first, self.bare, self.hid = Section(' ', ' ', aside=(Btn('Open Deploy', 'rocket', 'primary', on=lambda: app.show('Deploy')),)), False, []
        self.main = QWidget()
        self.mlay = vbox(gap=18, parent=self.main)
        for x in (self.first, self.wait, self.trouble, self.main):
            self.lay.addWidget(x)
        self.lay.addStretch(1)
        self.trouble.hide()
        self.first.hide()
        self.build()
        vis(self.main, self.early or not self.loads())
        vis(self.wait, self.loads() and not self.early)

    def header(self):
        self.title, self.sub, self.pill = Text(self.name, 'h1', wrap=False), Text(self.about, 'muted'), Pill('off', '')
        c = vbox(hbox(self.title, self.pill, None, gap=12), self.sub, gap=4)
        h = hbox(vbox(1, Tile(ICON.get(self.name, 'info')), None, gap=0), (c, 1), vbox(2, self.actions, None, gap=0), gap=15)
        self.lay.addLayout(h)
        self.pill.hide()

    def loads(self):
        return type(self).load is not Page.load

    # what a page says about itself
    def build(self):
        pass

    def load(self):
        return None

    def fill(self, d):
        pass

    def mark(self):
        """the state of this page's part of the pipeline, next to its title"""
        part = self.app.part(next((p[3] for p in PAGES if p[0] == self.name), ''))
        if part and not self.app.fresh():
            self.pill.set(part['state'])                                   # shows it
        else:
            self.pill.hide()

    def looked(self):
        """the pipeline was looked at again"""
        self.mark()
        if self.live and self.isVisible():
            self.reload()

    def open(self, **params):
        self.verticalScrollBar().setValue(0)
        self.mark()
        self.reload()

    # helpers
    @property
    def be(self) -> 'S.Backend':
        return self.app.backend()

    def add(self, *widgets):
        for w in widgets:
            self.mlay.addWidget(w)
        return widgets[0]

    def task(self, fn, done=None, fail=None, btn=None, busy=''):
        self.app.task(fn, done, fail, btn, busy)

    def first_say(self):
        run = self.app.deploying
        self.first.title.show_('The setup is still running' if run else 'The SOAR is not deployed on this computer yet')
        self.first.about.show_(('The page Deploy shows how far it is. ' if run else 'One button on the page Deploy does it: the programs it needs, the containers, the database, your n8n account, the workflows and the AI. ') + self.until)

    def reload(self):
        bare = self.app.fresh() and not self.alone
        if bare != self.bare:                                              # deployed meanwhile
            self.bare = bare
            if bare:
                self.hid = [w for w in (self.actions.itemAt(i).widget() for i in range(self.actions.count())) if w and not w.isHidden()]
            for w in self.hid:
                vis(w, not bare)
            vis(self.first, bare)
            vis(self.main, not bare and (self.early or not self.loads() or self.data is not None))
            vis(self.wait, not bare and self.loads() and not self.early and self.data is None)
            self.trouble.hide()
        if bare:
            return self.first_say()
        if not self.loads() or self.reading:
            return
        self.reading = True

        def got(d):
            self.reading = False
            if self.bare:                                                  # not deployed any more
                return
            self.data = d
            self.wait.hide()
            self.trouble.hide()
            self.main.show()
            self.fill(d)

        def failed(m):
            self.reading = False
            if self.bare:
                return
            self.wait.hide()
            if self.data is None:
                self.why.show_(m)
                self.trouble.show()
            elif self.isVisible() and not self.live:
                self.app.toast('Could not read it again', 'warn', m)
        self.app.task(self.load, got, failed)

    def ask(self, title, text='', action='OK', danger=False):
        return confirm(self.app, title, text, action, danger)


# ── navigation ───────────────────────────────────────────────────────────────
class Nav(QAbstractButton):
    def __init__(self, name, ic, side):
        super().__init__()
        self.name, self.ic, self.side, self.on, self.state, self.count, self.tone = name, ic, side, False, '', 0, 'bad'
        self.setCursor(Qt.PointingHandCursor)
        self.setFixedHeight(35)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.setAccessibleName(name)
        self.setFocusPolicy(Qt.TabFocus)

    def sizeHint(self):
        return QSize(200, 35)

    def enterEvent(self, e):
        self.update()

    def leaveEvent(self, e):
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        narrow, over = self.side.narrow, self.underMouse()
        r = QRectF(0, 1, self.width(), 33)
        p.setPen(QPen(look.q('ring'), 1.5) if self.hasFocus() else Qt.NoPen)
        if self.on or over or self.hasFocus():
            p.setBrush(look.q('select') if self.on else look.q('hover', .6))
            p.drawRoundedRect(r.adjusted(1, 1, -1, -1) if self.hasFocus() else r, 7, 7)
        if self.on:
            p.setPen(Qt.NoPen)
            p.setBrush(look.q('brand'))
            p.drawRoundedRect(QRectF(-10 + 8.5, 10, 3, 15), 1.5, 1.5)
        x = (self.width() - 17) / 2 if narrow else 11
        draw_icon(p, self.ic, x, 9, 17, 'brand' if self.on else 'text' if over else 'muted')
        if not narrow:
            p.setFont(font(13, 500 if self.on else 400))
            p.setPen(look.q('text' if self.on or over else 'muted'))
            p.drawText(QRect(38, 0, self.width() - 62, 35), Qt.AlignVCenter, self.name)
        if self.count:
            t = '99+' if self.count > 99 else str(self.count)
            p.setFont(font(11, 600))
            w = max(18, QFontMetrics(p.font()).horizontalAdvance(t) + 10)
            b = QRectF(self.width() - w - (2 if narrow else 9), 2 if narrow else 8.5, w, 18)
            p.setPen(Qt.NoPen)
            p.setBrush(look.q(self.tone))
            p.drawRoundedRect(b, 9, 9)
            p.setPen(look.q('#ffffff' if self.tone == 'bad' or not look.dark else '#1b1300'))
            p.drawText(b, Qt.AlignCenter, t)
        elif self.state:
            dot(p, self.state, self.width() - (9 if narrow else 17), 10 if narrow else 17.5, 3.2, False)


class Caption(QWidget):
    def __init__(self, text, side):
        super().__init__()
        self.t, self.side = text.upper(), side
        self.setFixedHeight(28)

    def paintEvent(self, e):
        p = QPainter(self)
        if self.side.narrow:
            p.fillRect(QRectF(10, 16, self.width() - 20, 1), look.q('border'))
            return
        p.setFont(font(11, 500, spacing=.7))
        p.setPen(look.q('dim'))
        p.drawText(QRect(11, 6, self.width(), 18), Qt.AlignVCenter, self.t)


class Brand(QWidget):
    def __init__(self, side):
        super().__init__()
        self.side = side
        self.setFixedHeight(56)

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.SmoothPixmapTransform)
        n = self.side.narrow
        p.drawPixmap((self.width() - 28) // 2 if n else 17, 14, logo(28))
        p.fillRect(QRectF(0, 55, self.width(), 1), look.q('border'))
        if n:
            return
        p.setFont(font(14, 600))
        p.setPen(look.q('text'))
        p.drawText(QRect(56, 11, 140, 18), Qt.AlignVCenter, 'SOAR')
        p.setFont(font(11))
        p.setPen(look.q('muted'))
        p.drawText(QRect(56, 28, 140, 16), Qt.AlignVCenter, 'Control Panel')


class Side(QFrame):
    def __init__(self, app):
        super().__init__()
        self.app, self.narrow, self.forced, self.items = app, False, False, {}
        self.setProperty('kind', 'side')
        lay = vbox(gap=0, parent=self)
        lay.addWidget(Brand(self))
        inner = vbox(gap=0, pad=(10, 4, 10, 8))
        group = ''
        for name, g, ic, part, about, words in PAGES:
            if g != group:
                inner.addWidget(Caption(g, self))
                group = g
            n = self.items[name] = Nav(name, ic, self)
            n.clicked.connect(lambda *_, x=name: app.show(x))
            inner.addWidget(n)
        holder = QWidget()
        holder.setLayout(inner)
        inner.addStretch(1)
        sc = QScrollArea()
        sc.setWidgetResizable(True)
        sc.setFrameShape(QFrame.NoFrame)
        sc.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        sc.setWidget(holder)
        lay.addWidget(sc, 1)
        self.say = Text('Your secrets go straight into n8n and are never shown again.', 'tiny')
        self.ver = Text('Version ' + VERSION, 'tiny', wrap=False)
        self.fold = Btn(icon='panel-left', kind='ghost', size='xs', tip='Make the menu narrow or wide', on=lambda: self.set(not self.narrow, True))
        lay.addLayout(vbox(self.say, hbox(self.ver, None, self.fold, gap=0), gap=6, pad=(18, 6, 14, 12)))
        self.set(False)

    def set(self, narrow, save=False):
        self.narrow = narrow
        self.setFixedWidth(62 if narrow else 230)
        vis(self.say, not narrow)
        vis(self.ver, not narrow)
        for n in self.items.values():
            set_tip(n, n.name if narrow else '')
        self.update()
        if save:
            self.app.set_pref('sidebar', 'narrow' if narrow else 'wide')


class Status(QAbstractButton):
    """how it stands, in a few words; leads to Health"""

    def __init__(self, on):
        super().__init__()
        self.s, self.t, self.f = 'unknown', 'Looking…', font(12, 500)
        self.setCursor(Qt.PointingHandCursor)
        self.clicked.connect(lambda *_: on())
        self.set('unknown', 'Looking…')

    def set(self, s, t):
        self.s, self.t = s, t
        self.setFixedSize(QFontMetrics(self.f).horizontalAdvance(t) + 41, 32)
        self.setAccessibleName(t)
        self.update()

    def enterEvent(self, e):
        self.update()

    leaveEvent = enterEvent

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setBrush(look.q('hover' if self.underMouse() else 'card'))
        p.setPen(QPen(look.q('border2'), 1))
        p.drawRoundedRect(QRectF(self.rect()).adjusted(.5, .5, -.5, -.5), 15.5, 15.5)
        dot(p, self.s, 18, 16)
        p.setFont(self.f)
        p.setPen(look.q('text'))
        p.drawText(QRect(29, 0, self.width(), 32), Qt.AlignVCenter, self.t)


class Finder(QAbstractButton):
    """looks like a search field, opens the search"""

    def __init__(self, on):
        super().__init__()
        self.setFixedSize(248, 32)
        self.setCursor(Qt.PointingHandCursor)
        self.setAccessibleName('Search')
        self.clicked.connect(lambda *_: on())

    def enterEvent(self, e):
        self.update()

    leaveEvent = enterEvent

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setBrush(look.q('card'))
        p.setPen(QPen(look.q('dim' if self.underMouse() else 'border2'), 1))
        p.drawRoundedRect(QRectF(self.rect()).adjusted(.5, .5, -.5, -.5), 7, 7)
        draw_icon(p, 'search', 11, 9, 14, 'dim')
        p.setFont(font(12))
        p.setPen(look.q('muted'))
        p.drawText(QRect(33, 0, 150, 32), Qt.AlignVCenter, 'Search or jump to…')
        key = '⌘ K' if sys.platform == 'darwin' else 'Ctrl K'
        p.setFont(font(11, mono=True))
        w = QFontMetrics(p.font()).horizontalAdvance(key) + 12
        r = QRectF(self.width() - w - 8, 7, w, 18)
        p.setBrush(look.q('raised'))
        p.setPen(QPen(look.q('border'), 1))
        p.drawRoundedRect(r, 4, 4)
        p.setPen(look.q('muted'))
        p.drawText(r, Qt.AlignCenter, key)


class Search(Sheet):
    """Ctrl+K: a page, an action, or an incident"""

    def __init__(self, app):
        super().__init__(app, 620, top=True)
        self.app, self.rows, self.at = app, [], 0
        self.q = Line(hint='A page, an action, or an incident like INC-12 or KAN-5', on=lambda t: self.find(), enter=self.go)
        self.q.setProperty('bare', True)
        self.q.installEventFilter(self)
        top = QFrame()
        top.setProperty('kind', 'bar')
        hbox(Ico('search', 17, 'dim'), (self.q, 1), gap=8, pad=(18, 2, 14, 2), parent=top)
        self.res = vbox(gap=1, pad=(8, 8, 8, 10))
        self.lay.addWidget(top)
        self.lay.addLayout(self.res)
        self.find()

    def entries(self):
        a, t = self.app, self.q.get()
        out = []
        ref = not a.fresh() and re.fullmatch(r'(inc[- ]?\d+|\d{1,7}|[a-z][a-z0-9_]+-\d+|\d{1,3}(\.\d{1,3}){3})', t, re.I)
        if ref:
            out += [('user-search', f'Tell the story of {t.upper()}', 'Why it got its message and its ticket, or why not', lambda: a.show('Troubleshoot', tab='incident', ref=t)),
                    ('ticket-check', f'Find {t.upper()} in the tickets', '', lambda: a.show('Tickets', q=t))]
        do = [('refresh-cw', 'Check everything now', 'Signs in everywhere and looks at every part', a.check_all, 'test health look'),
              ('file-text', 'Create a SOC report', 'For any period, posted in Slack', lambda: a.show('Reports', new=True), 'soc report daily shift handover'),
              ('ticket-check', 'Re-sync tickets with Jira', 'Try failed ones again, create missing ones', lambda: a.show('Tickets', sync=True), 'retry recreate failed'),
              ('clipboard-list', 'Copy a diagnostic report', 'For somebody who helps you', a.copy_report, 'help support'), ('file-down', 'Save a diagnostic report', '', a.save_report, 'help file'),
              ('workflow', 'Redeploy the workflows', 'Takes about a minute', lambda: a.fix('deploy', ''), 'n8n update'), ('power', 'Restart n8n', '', lambda: a.fix('restart', S.N8N_CONTAINER), ''),
              ('arrow-up-right', 'Open n8n', 'In your browser', lambda: a.open_url('/'), 'editor')]
        if a.fresh():
            do = [x for x in do if x[3] in (a.copy_report, a.save_report)]
        ws = t.lower().split()
        hit = lambda *x: all(w in ' '.join(x).lower() for w in ws)
        out += [(p[2], p[0], p[4], lambda n=p[0]: a.show(n)) for p in PAGES if hit(p[0], p[4], p[5])]
        out += [x[:4] for x in do if hit(x[1], x[2], x[4])] if t else []
        if t:
            out.sort(key=lambda e: not e[1].lower().startswith(t.lower()) and not (ref and e[0] in ('user-search', 'ticket-check')))
        return out[:9]

    def find(self):
        self.setUpdatesEnabled(False)
        clear(self.res)
        self.list, self.rows, self.at = self.entries(), [], 0
        for i, (ic, title, about, fn) in enumerate(self.list):
            r = Row(plain=True)
            t = Text(title, 'strong', wrap=False)
            hbox(Ico(ic, 16, 'muted'), t, (Elide(about, 'dim', 12), 1), gap=12, pad=(12, 9, 12, 9), parent=r)
            r.click(lambda i=i: self.go(i))
            self.rows.append(r)
            self.res.addWidget(r)
        if not self.list:
            self.res.addWidget(box(Text('Nothing found.', 'muted'), pad=(12, 14, 12, 14)))
        self.mark()
        self.setUpdatesEnabled(True)

    def mark(self):
        for i, r in enumerate(self.rows):
            r.setStyleSheet(f"QFrame[kind=\"plainrow\"] {{ background: {look['pick']}; }}" if i == self.at else '')

    def go(self, i=None):
        i = self.at if i is None else i
        if 0 <= i < len(self.list):
            fn = self.list[i][3]
            self.close_()
            fn()

    def eventFilter(self, o, e):
        if o is self.q and e.type() == e.Type.KeyPress and e.key() in (Qt.Key_Down, Qt.Key_Up):
            self.at = (self.at + (1 if e.key() == Qt.Key_Down else -1)) % max(1, len(self.rows))
            self.mark()
            return True
        return super().eventFilter(o, e)

    def open_(self):
        super().open_()
        self.q.setFocus()
        return self


# ── work in the background ───────────────────────────────────────────────────
class Bus(QObject):
    """what a thread found out is shown by the window's own thread"""
    call = Signal(object)

    def __init__(self):
        super().__init__()
        self.call.connect(self.go, Qt.QueuedConnection)

    @Slot(object)
    def go(self, f):
        f()


ASK = {'ticket_now': lambda a: ('Create the ticket now?', 'This creates a real Jira ticket for this incident.', 'Create ticket'),
       'restart': lambda a: (f'Restart {a}?', 'It is away for about half a minute. All data is kept. Alerts of that time wait on the Wazuh manager and are sent afterwards.', 'Restart'),
       'deploy': lambda a: ('Redeploy the workflows?', 'Takes about a minute. Your settings, channels and accounts are kept.', 'Redeploy'),
       'db_update': lambda a: ('Update the pipeline database?', 'Applies the files in the sql folder. They can be repeated safely; your settings and incidents are kept.', 'Update'),
       'docker_restart': lambda a: ('Restart Docker Desktop?', 'It is ended and started again, which takes two or three minutes. Containers of other projects stop for that time, too. Nothing is deleted.', 'Restart it')}
BUSY = {'requeue': 'Trying it again…', 'ticket_now': 'Creating the ticket…', 'compose_up': 'Starting the containers…', 'activate': 'Switching the workflow on…', 'restart': 'Restarting…', 'deploy': 'Redeploying the workflows (about a minute)…',
        'db_update': 'Updating the database…', 'unpark': 'Trying it again…', 'ollama': 'Starting Ollama…', 'docker_desktop': 'Starting Docker Desktop…', 'docker_restart': 'Restarting Docker Desktop (two or three minutes)…', 'check': 'Checking with the saved account…',
        'buffer_on': 'Going on…', 'buffer_retry': 'Trying them again…', 'close_files': 'Taking the rights away…'}


class Window(QWidget):
    def __init__(self, home, pages, quiet=False):
        """quiet: for tests and pictures: no watching, no tray icon, nothing remembered"""
        super().__init__()
        self.setObjectName('window')
        self.setWindowTitle(TITLE)
        self.setWindowIcon(app_icon())
        self.setMinimumSize(860, 560)
        self.resize(1440, 940)
        self.kinds, self.quiet, self.pages, self.page, self.bus, self.errors = pages, quiet, {}, None, Bus(), []
        if not quiet:
            P.adopt('panel-state.json')
        self.book = H.AlertBook(None if quiet else P.state_dir() / 'panel-state.json')
        self.look, self.parts, self.problems, self.tickets = None, [], [], {}
        self.watching, self.deep_at, self.want_deep, self.running, self.be, self.doctor = False, 0.0, True, [], None, None
        self.toasts, self.said = Toasts(self), {}
        self.deploying, self.needs_you, self.unfinished = None, False, False     # the run of the page Deploy, while there is one; does it wait for you? Has the first one not finished yet?

        self.side = Side(self)
        self.group, self.here = Text('', 'muted', wrap=False), Text('', 'strong', wrap=False)
        self.status = Status(lambda: self.show('Deploy' if self.deploying or self.fresh() else 'Health'))
        self.theme_btn = Btn(icon='moon', kind='ghost', tip='Dark or light', on=self.theme_menu)
        self.n8n_btn = Btn('n8n', kind='ghost', out=True, tip='Open n8n in your browser', on=lambda: self.open_url('/'))
        top = QFrame()
        top.setProperty('kind', 'top')
        top.setFixedHeight(56)
        hbox(self.group, Text('/', 'dim', wrap=False), self.here, None, Finder(self.search), self.status, self.n8n_btn, self.theme_btn, gap=10, pad=(28, 0, 16, 0), parent=top)
        self.stack = QStackedWidget()
        hbox(self.side, (vbox(top, (self.stack, 1), gap=0), 1), gap=0, parent=self)

        self.clock = QTimer(self, singleShot=True)
        self.clock.timeout.connect(self.watch)
        for keys, fn in (('Ctrl+K', self.search), ('F5', lambda: self.page and self.page.reload()), ('Ctrl+Q', self.close)):
            QShortcut(QKeySequence(keys), self, activated=fn)
        p = self.book.prefs
        self.side.set(p.get('sidebar') == 'narrow')
        self.set_theme(p.get('theme', 'dark'), False)
        if not quiet and not (p.get('place') and self.restoreGeometry(QByteArray.fromBase64(p['place'].encode())) and self.fits()):
            self.fit()
        self.tray = None
        if not quiet and QSystemTrayIcon.isSystemTrayAvailable():
            self.tray = QSystemTrayIcon(app_icon(), self)
            self.tray.setToolTip(TITLE)
            self.tray.activated.connect(lambda r: self.to_front() if r != QSystemTrayIcon.Context else None)
            self.tray.messageClicked.connect(lambda: (self.to_front(), self.show(self.told_of)))
            self.told_of = 'Health'
            from PySide6.QtWidgets import QMenu
            self.tray_menu = QMenu()
            self.tray_menu.addAction('Open the Control Panel', self.to_front)
            self.tray_menu.addAction('Quit', self.quit)
            self.tray.setContextMenu(self.tray_menu)
            self.tray.show()
        self.use(home)
        self.show('This computer' if not home else 'Deploy' if self.fresh() or U.Setup(self.be).noted('running') else 'Health')

    # ── size and place ──
    def fits(self):
        """the remembered place is still on a screen (one may be gone, or have another size or scaling)"""
        s = QGuiApplication.screenAt(self.geometry().center())
        return bool(s) and (self.isMaximized() or s.availableGeometry().adjusted(-30, -30, 30, 30).contains(self.geometry()))

    def fit(self):
        """in the middle of the screen you are on, and never larger than it"""
        a = (QGuiApplication.screenAt(QCursor.pos()) or QGuiApplication.primaryScreen()).availableGeometry()
        w, h = min(1440, round(a.width() * .94)), min(940, round(a.height() * .9))
        self.setMinimumSize(min(860, w), min(560, h))
        self.setGeometry(a.x() + (a.width() - w) // 2, a.y() + (a.height() - h) // 2 + 12, w, h)

    # ── the installation ──
    def use(self, home):
        self.be = S.Backend(home) if home else None
        self.doctor = H.Doctor(self.be) if home else None
        self.unfinished = bool(home) and bool(U.Setup(self.be).noted('first'))
        self.look, self.parts, self.problems, self.want_deep = None, [], [], True
        for name in [n for n in self.pages if n != 'This computer']:
            w = self.pages.pop(name)
            self.stack.removeWidget(w)
            w.deleteLater()
        self.show_state()
        if home and not self.quiet:
            self.watch()

    def backend(self):
        if not self.be:
            raise S.UserError('The installation was not found. Pick its folder on the page "This computer".')
        return self.be

    def fresh(self):
        """nothing was deployed here yet, or the first setup has not finished: there is nothing to watch, and nothing to be alarmed about"""
        return bool(self.be) and (self.unfinished or not self.be.api_key())

    def works(self, setup):
        """the page Deploy has begun a run, or ended it (None). Nobody keeps watch meanwhile: everything is being changed"""
        text = 'The setup is not finished. If you close the app it stops, and goes on from there the next time.'
        if bool(setup) != (text in self.running):
            (self.running.append if setup else self.running.remove)(text)
        self.unfinished = self.fresh() if setup else bool(U.Setup(self.be).noted('first'))      # the first one: until it is done, even when the key for n8n is there
        self.deploying = setup
        self.show_state()
        if not setup:
            if self.page and self.page.name != 'Deploy':
                self.page.reload()
            self.watch(True)

    # ── where you are ──
    def show(self, name=None, **params):
        if name is None:                                                   # QWidget.show()
            return super().show()
        new = name not in self.pages
        if new:
            self.pages[name] = self.kinds[name](self)
            self.stack.addWidget(self.pages[name])
        self.page = self.pages[name]
        self.stack.setCurrentWidget(self.page)
        self.group.show_(next(p[1] for p in PAGES if p[0] == name))
        self.here.show_(name)
        for n, w in self.side.items.items():
            if w.on != (n == name):
                w.on = n == name
                w.update()
        self.page.open(**params)

    def search(self):
        if not any(isinstance(c, Sheet) and c.isVisible() for c in self.children()):
            Search(self).open_()

    def open_url(self, url):
        """web addresses only. Some come from Jira, n8n or an error text, and the desktop would open anything: a program, or a share on somebody else's computer"""
        url = str(url or '')
        if url.startswith('/'):
            url = f"http://localhost:{(self.be.env.get('N8N_PORT') if self.be else '') or '5678'}{url}"
        u = QUrl(url)
        if u.scheme() not in ('http', 'https') or not u.host():
            return self.toast('This is not a web address', 'bad', S.short(url, 200) or 'It is empty: save the settings of that service again.', 10)
        QDesktopServices.openUrl(u)

    def part(self, id):
        return next((p for p in self.parts if p['id'] == id), None)

    # ── how it looks ──
    def set_theme(self, t, save=True):
        look.set(t)
        self.theme_btn.i = {'dark': 'moon', 'light': 'sun'}.get(t, 'monitor')
        self.theme_btn.update()
        if save:
            self.set_pref('theme', t)

    def theme_menu(self):
        now = self.book.prefs.get('theme', 'dark')
        menu(self.theme_btn, [(label + ('   ✓' if t == now else ''), ic, lambda t=t: self.set_theme(t)) for t, label, ic in (('dark', 'Dark', 'moon'), ('light', 'Light', 'sun'), ('system', 'Like this computer', 'monitor'))]
             + [None, ('Quit the app', 'power', self.quit)])

    def set_pref(self, key, value):
        self.book.prefs[key] = value
        self.book.save()
        if key == 'every':
            self.watch()

    # ── work in the background ──
    def task(self, fn, done=None, fail=None, btn=None, busy=''):
        """run fn without freezing the window; done(result) or fail(message) afterwards. busy = what is said while it takes long"""
        note = self.toast(busy, 'wait', secs=0) if busy else None
        if btn:
            btn.set_busy(True)
        if busy:
            self.running.append(busy)

        def end(res, err, tb):
            try:
                if btn:
                    btn.set_busy(False)
            except RuntimeError:                                           # the page was closed meanwhile
                pass
            if note:
                self.toasts.drop(note)
                self.running.remove(busy)
            try:
                if err is None:
                    if done:
                        done(res)
                elif fail:
                    fail(S.friendly(err))
                else:
                    self.toast('That did not work', 'bad', S.friendly(err), 15)
                if tb and not isinstance(err, (S.UserError, ValueError)):
                    self.errors.append(tb)
                    print(tb, file=sys.stderr)
            except RuntimeError as e:
                if 'already deleted' not in str(e):
                    raise

        def work():
            try:
                r, e, tb = fn(), None, ''
            except BaseException as x:                                     # noqa: BLE001 (shown to the user)
                r, e, tb = None, x, traceback.format_exc()
            self.bus.call.emit(lambda: end(r, e, tb))
        threading.Thread(target=work, daemon=True).start()

    def toast(self, text, state='ok', more='', secs=6, button=None):
        return self.toasts.add(text, state, more, secs, button)

    def copy(self, text, msg='Copied'):
        copy_text(text)
        self.toast(msg, 'ok', secs=3)

    # ── keeping an eye on the pipeline ──
    def watch(self, deep=False):
        """look at everything now; a deep look (also the slower questions) at least every 5 minutes"""
        self.want_deep = self.want_deep or deep
        if self.watching or not self.be or self.deploying:
            return
        self.watching, be = True, self.be
        deep = bool(self.look) and (self.want_deep or time.time() - self.deep_at > 300)     # the very first look is a quick one, so the window shows something at once
        if deep:
            self.deep_at, self.want_deep = time.time(), False

        def failed(m):
            self.watching = False
            self.clock.start(20000)
        self.task(lambda: self.doctor.look(deep), lambda r: self.looked(r) if be is self.be else setattr(self, 'watching', False), failed)

    def looked(self, r):
        self.watching = False
        self.clock.stop()
        if self.deploying:                                                 # it began meanwhile; when it ends, everything is looked at again
            return
        every = self.book.prefs.get('every', 30)
        if not self.quiet and (self.want_deep or every):
            self.clock.start(50 if self.want_deep else every * 1000)
        self.look = r
        self.parts, self.problems = H.judge(r)
        self.tickets = (r.get('db') or {}).get('t') or {}
        new, fixed = ([], []) if self.fresh() else self.book.update(self.problems)
        self.show_state()
        if self.page:
            self.page.looked()
        if new or fixed:
            self.tell(new, fixed)

    def count(self):
        return sum(p['severity'] == 'critical' for p in self.problems), sum(p['severity'] == 'warning' for p in self.problems)

    def show_state(self):
        fresh = self.fresh()
        bad, warn = (0, 0) if fresh or self.deploying else self.count()
        self.status.set(*(('bad', 'Not installed') if not self.be else ('warn', 'The setup needs you') if self.deploying and self.needs_you else ('wait', 'Deploying…') if self.deploying else ('info', 'Not deployed yet') if self.fresh()
                          else ('unknown', 'Looking…') if not self.look else ('bad', H.plural(bad, 'problem') + (f', {warn} to look at' if warn else '')) if bad
                          else ('warn', H.plural(warn, 'thing') + ' to look at') if warn else ('ok', 'Everything works')))
        self.setWindowTitle((f'({bad + warn}) ' if bad + warn else '') + TITLE)
        vis(self.n8n_btn, bool(self.be) and not self.fresh())
        for name, _, _, part, _, _ in PAGES:
            n = self.side.items[name]
            n.state = ('warn' if self.needs_you else 'wait' if self.deploying else 'info' if fresh else '') if name == 'Deploy' else (self.part(part) or {}).get('state', '') if part and not fresh else ''
            n.count, n.tone = (bad + warn, 'bad' if bad else 'warn') if name == 'Health' else ((self.tickets.get('failed') or 0) + (self.tickets.get('retrying') or 0), 'bad') if name == 'Tickets' else (0, 'bad')
            n.update()
        if self.tray:
            self.tray.setToolTip(f'{TITLE}: {self.status.t}')

    def tell(self, new, fixed):
        """something broke, or works again: a message in the window and a notification on the desktop"""
        new = sorted(new, key=lambda x: H.RANK[x['severity']])
        for x in fixed:
            if x['id'] in self.said:
                self.toasts.drop(self.said.pop(x['id']))
        there = self.page is self.pages.get('Health')                      # the page itself shows it
        if not there:
            for p in new[:3]:
                self.said[p['id']] = self.toast(p['title'], p['severity'], p['cause'], 0 if p['severity'] == 'critical' else 14, ('Show me', lambda: self.show('Health')))
            if fixed and not new:
                self.toast('Works again', 'ok', '; '.join(x['title'] for x in fixed), 10)
        if not self.tray or not self.book.prefs.get('desktop', True):
            return
        away, self.told_of = self.away(), 'Health'
        if new and (new[0]['severity'] == 'critical' or away):
            self.tray.showMessage(new[0]['title'], S.short(new[0]['cause'], 220) + (f' (And {len(new) - 1} more.)' if len(new) > 1 else ''), QSystemTrayIcon.Critical if new[0]['severity'] == 'critical' else QSystemTrayIcon.Warning, 12000)
        elif fixed and not new and away:
            self.tray.showMessage('Works again', '; '.join(x['title'] for x in fixed), QSystemTrayIcon.Information, 8000)

    def away(self):
        """you are looking at something else"""
        return not self.isActiveWindow() or self.isMinimized() or not self.isVisible()

    def notify(self, title, text, state):
        """the setup has something to say: in the window when you are on another page, on the desktop when you are in another program"""
        if self.page is not self.pages.get('Deploy'):
            self.toast(title, state, text, 14, ('Show me', lambda: self.show('Deploy')))
        if self.tray and self.book.prefs.get('desktop', True) and self.away():
            self.told_of = 'Deploy'
            self.tray.showMessage(title, S.short(text, 220), QSystemTrayIcon.Warning if state == 'warn' else QSystemTrayIcon.Information, 15000)

    def check_all(self, btn=None, done=None):
        """the pipeline's own checks of the saved accounts, then a look at every part"""
        def work():
            for svc in ('jira', 'slack', 'wazuh'):
                try:
                    self.backend().run_check(svc, timeout=60)
                except S.UserError:
                    pass                                                   # the look below says what is wrong
            self.deep_at = time.time()
            return self.doctor.look(True)
        self.task(work, lambda r: (self.looked(r), done and done()), btn=btn, busy='' if btn else 'Checking every part and connection (about 20 seconds)…')

    # ── reports ──
    def _report(self):
        r = self.look if self.look and self.look.get('more') else self.doctor.look(True)
        parts, probs = H.judge(r)
        try:
            errors = self.doctor.errors(24)
        except S.UserError:
            errors = None
        return self.doctor.report(r, parts, probs, errors)

    def copy_report(self):
        self.backend()
        self.task(self._report, lambda t: (copy_text(t), self.toast('The diagnostic report is on the clipboard', 'ok', f'{len(t.splitlines())} lines. It contains no passwords, tokens or keys.')), busy='Writing the report…')

    def save_report(self):
        path, _ = QFileDialog.getSaveFileName(self, 'Save the diagnostic report', str(Path.home() / f'soar-report-{datetime.now():%Y%m%d-%H%M}.txt'), 'Text (*.txt)')
        if path:
            self.task(lambda: Path(path).write_text(self._report(), encoding='utf-8'), lambda _: self.toast('Saved', 'ok', path), busy='Writing the report…')

    # ── the one-click fixes ──
    def fix(self, action, arg='', btn=None, done=None):
        if action == 'page':
            return self.show(arg)
        if action == 'url':
            return self.open_url(arg)
        if action == 'story':
            return self.show('Troubleshoot', tab='incident', ref=arg)
        if action == 'logs':
            return self.show('Docker', log=arg)
        if action in ASK and not confirm(self, *ASK[action](arg)):
            return
        be = self.backend()
        todo = {'requeue': lambda: be.requeue(arg), 'ticket_now': lambda: be.ticket_now(arg), 'compose_up': be.compose_up, 'activate': lambda: be.activate_workflow(arg), 'restart': lambda: be.restart(arg), 'deploy': be.deploy,
                'db_update': be.db_update, 'unpark': lambda: be.ti_unpark(next((x['providers'] for x in S.TI_SPECS if x['key'] == arg), None)), 'ollama': be.start_ollama, 'docker_desktop': be.start_docker_desktop, 'docker_restart': be.docker_back,
                'check': lambda: be.run_check(arg)['result'], 'buffer_on': lambda: be.buffer_switch(True), 'buffer_retry': be.buffer_retry, 'close_files': be.close_files}[action]

        def after(r):
            ok, text = True, str(r or 'Done.')
            if isinstance(r, dict):                                        # a connection check
                ok, text = r.get('state') != 'bad', ('Works: ' if r.get('state') == 'ok' else 'Not yet: ' if r.get('state') == 'bad' else '') + S.upper1(r.get('text', '')) + '.'
            elif isinstance(r, tuple):                                     # (ok, text) or (exit code, out, err)
                ok = r[0] is True or (r[0] == 0 and r[0] is not False)
                text = 'Done.' if ok else S.short((str(r[-1]) or str(r[1])).strip(), 700)
            self.toast(text if ok else 'That did not work', 'ok' if ok else 'bad', '' if ok else text, 6 if ok else 20)
            self.watch(True)
            if done and ok:
                done()
        self.task(todo, after, btn=btn, busy=BUSY.get(action, 'Working…'))

    # ── in front, away, closed ──
    def to_front(self):
        self.setWindowState(self.windowState() & ~Qt.WindowMinimized)
        self.show()
        self.raise_()
        self.activateWindow()

    def resizeEvent(self, e):
        self.toasts.place()
        small = self.width() < 1040                                        # little room: only the icons of the menu
        if small != self.side.forced:
            self.side.forced = small
            self.side.set(small or self.book.prefs.get('sidebar') == 'narrow')

    def quit(self):
        self.book.prefs['tray_now'] = False
        self.close()

    def closeEvent(self, e):
        if self.quiet:
            return e.accept()
        stay = self.book.prefs.get('tray') and self.tray and self.book.prefs.pop('tray_now', True)
        self.book.prefs['place'] = bytes(self.saveGeometry().toBase64()).decode()
        self.book.save()
        if stay:
            e.ignore()
            self.hide()
            if not self.book.prefs.get('tray_said'):
                self.set_pref('tray_said', True)
                self.tray.showMessage('Still watching', 'The Control Panel goes on in the corner of the taskbar and tells you when something breaks. Quit it there.', app_icon(), 8000)
            return
        if self.running and not confirm(self, 'Something is still running', self.running[0] + '\n\nClose the app anyway?', 'Close anyway', True):
            return e.ignore()
        if self.deploying:                                                 # the programs it started end with it
            self.deploying.halt.set()
            t = time.time()
            while self.deploying and time.time() - t < 6:
                QApplication.processEvents(QEventLoop.AllEvents, 50)
                time.sleep(.01)
        if self.tray:
            self.tray.hide()
        e.accept()
        QApplication.instance().quit()


__all__ = ['PAGES', 'Page', 'Window', 'day', 'lasted', 'TITLE', 'VERSION', 'Fixes', 'state_of']
