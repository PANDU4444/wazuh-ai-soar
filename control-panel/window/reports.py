# -*- coding: utf-8 -*-
"""
reports.py: the page Reports. A SOC report for any period, made by the workflow "SOAR - 24h SOC Report Engine" and posted in Slack.

  New report        choose the time it covers, see how many alerts that is, and order it; follow it while it is made
  Reports           the finished ones: read them here, open them in Word, post them in Slack again
  Automatic         the daily report and the shift handover, asking in Slack, where reports go
  Wazuh Indexer     optional: also count the alerts that never reach the pipeline

The work is done in n8n (workflows/report.workflow.js) and in the database (sql/015_reports.sql).
"""
from __future__ import annotations

import re
import time
from datetime import datetime, timedelta
from pathlib import Path

from PySide6.QtCore import QDate, QDateTime, QLocale, Qt, QTime, QTimer, QUrl
from PySide6.QtGui import QColor, QDesktopServices, QPainter, QTextCharFormat
from PySide6.QtWidgets import QCalendarWidget, QDateTimeEdit, QFileDialog, QFrame, QScrollArea, QToolButton, QWidget

import soar_core as S
import soar_health as H
import soar_paths as P

from .frame import Page
from .kit import (Bar, Btn, Combo, Elide, Empty, Field, Grid, Ico, Line, Link, Note, Pill, Secret, Section, Segments, Sheet, Table, Text, Tint, Toggle, box, clear, copy_text, draw_icon, hbox, line, menu, set_tip, state_icon, vbox, vis)
from .look import icon, look

KIND = {'daily_24h': 'Daily report', 'shift_handover': 'Shift handover', 'on_demand': 'SOC report'}
FROM = {'schedule': 'by schedule', 'panel': 'from this app', 'form': 'with the form', 'api': 'through the API', 'slack': 'in Slack'}
RATE = {'critical': 'bad', 'high': 'warn', 'medium': 'wait', 'low': 'ok'}                    # the rating of a period
TONE = {'critical': 'bad', 'high': '#f97316', 'medium': 'review', 'low': 'ok', 'info': 'off'}  # the severity of a finding
STEP = {'queued': ('Waits for its turn', .02), 'collect': ('Counts and packs the alerts', .06), 'read': ('The AI reads the alerts', .1), 'write': ('The AI writes the report', .78), 'send': ('Posts it in Slack', .96), 'retry': ('Tries again', .05)}


def span(a, b):
    """'Tue 1 Dec, 08:00 – 17:00' for two times"""
    x, y = datetime.fromtimestamp(a), datetime.fromtimestamp(b)
    d = lambda t, year: f'{t:%a} {t.day} {t:%b}' + (f' {t:%Y}' if year else '') + f', {t:%H:%M}'
    year = y.year != datetime.now().year
    return d(x, year) + ' – ' + (f'{y:%H:%M}' if x.date() == y.date() else d(y, year))


def hbox_w(*items, **kw):
    return box(*items, across=True, **kw)


class When(QDateTimeEdit):
    """a date and a time; the arrow opens a calendar"""

    def __init__(self, value, on=None):
        super().__init__(value)
        self.setLocale(QLocale(QLocale.English, QLocale.UnitedStates))
        self.setDisplayFormat('ddd d MMM yyyy,  HH:mm')
        self.setCalendarPopup(True)
        self.setMaximumDate(QDate.currentDate())
        c = QCalendarWidget()
        c.setLocale(self.locale())
        c.setFirstDayOfWeek(Qt.Monday)
        c.setVerticalHeaderFormat(QCalendarWidget.NoVerticalHeader)
        f = QTextCharFormat()
        f.setForeground(QColor(look['text']))
        for d in (Qt.Saturday, Qt.Sunday):                                # Qt paints weekends red
            c.setWeekdayTextFormat(d, f)
        for side, ic in (('prev', 'chevron-left'), ('next', 'chevron-right')):
            b = c.findChild(QToolButton, f'qt_calendar_{side}month')
            if b:
                b.setIcon(icon(ic, 'muted', 16))
        self.setCalendarWidget(c)
        if on:
            self.dateTimeChanged.connect(lambda *_: on())

    def get(self):
        return self.dateTime().toString('yyyy-MM-dd HH:mm')

    def wheelEvent(self, e):
        e.ignore()                                                         # scrolling the page must not change a date

    def paintEvent(self, e):
        super().paintEvent(e)
        draw_icon(QPainter(self), 'chevron-down', self.width() - 25, (self.height() - 15) / 2, 15, 'dim')


class Making(QWidget):
    """a report that is being made, and how far it is"""

    def __init__(self, page):
        super().__init__()
        self.page, self.id, self.began = page, 0, 0
        self.title, self.step, self.bar = Text('', 'strong'), Text('', 'small'), Bar('brand')
        self.stop = Btn('Cancel', kind='ghost', size='xs', on=lambda: page.cancel(self.id, self.stop))
        i = Ico('loader-circle', 18, 'wait')
        i.set(turn=True)
        hbox(vbox(2, i, None, gap=0), (vbox(self.title, self.step, 3, self.bar, gap=4), 1), vbox(self.stop, None, gap=0), gap=13, parent=self)

    def show_(self, r):
        self.id, p = r['id'], r['progress'] or {}
        job, step = r.get('job') or {}, p.get('step') or 'queued'
        text, part = STEP.get(step, ('Being made', .1))
        if step == 'read' and p.get('of'):
            text, part = f"The AI reads part {p['part']} of {p['of']}", .1 + .66 * (p['part'] - 1) / p['of']
        if step == 'queued' and job.get('error'):
            text = 'Tried again ' + H.ago(job.get('next') or 0) + ': ' + S.short(job['error'], 160)
        elif step == 'retry':
            text = 'Something failed, it is tried again: ' + S.short(p.get('text') or job.get('error') or '', 160)
        sec = time.time() - r['started'] if r.get('started') else 0
        self.title.show_(f"{KIND.get(r['type'], 'Report')}: {span(r['from'], r['to'])}")
        self.step.show_(text + (f"  ·  {p['model']}" if p.get('model') and step in ('read', 'write') else '') + (f'  ·  {int(sec // 60)}:{int(sec % 60):02}' if sec else ''))
        self.bar.set(part)


class Severity(QWidget):
    """a coloured mark with the word"""

    def __init__(self, level):
        super().__init__()
        self.c, self.t = TONE.get(level, 'off'), {'critical': 'Critical', 'high': 'High', 'medium': 'Medium', 'low': 'Low'}.get(level, 'Info')
        self.setFixedSize(78, 22)

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setPen(Qt.NoPen)
        p.setBrush(look.q(self.c, .16) if self.c != 'off' else look.q('hover'))
        p.drawRoundedRect(self.rect(), 6, 6)
        p.setBrush(look.q(self.c if self.c != 'off' else 'dim'))
        p.drawEllipse(9, 8, 6, 6)
        p.setPen(look.q('text'))
        p.drawText(self.rect().adjusted(21, 0, 0, 0), Qt.AlignVCenter, self.t)


class ReportSheet(Sheet):
    """one report to read"""

    def __init__(self, page, d):
        super().__init__(page.app, min(920, page.app.width() - 60))
        r, a = d['report'] or {}, page.app
        p = r.get('period') or {}
        head = QFrame()
        head.setProperty('kind', 'bar')
        rate = r.get('rating') or {}
        hbox((vbox(Text(f"{r.get('kind', 'SOC report')}", 'h1', wrap=False), Text(f"{p.get('label', '')}  ·  {p.get('hours_text', '')}" + (f"  ·  asked for by {r['by']}" if r.get('by') and not r['by'].startswith('<@') else ''), 'muted'), gap=3), 1),
             vbox(3, Pill(RATE.get(rate.get('level'), 'off'), rate.get('word', '')), None, gap=0), vbox(Btn(icon='x', kind='ghost', size='xs', tip='Close', on=self.dismiss), None, gap=0), gap=14, pad=(24, 18, 16, 15), parent=head)
        body = QWidget()
        c = vbox(gap=18, pad=(24, 18, 24, 24), parent=body)
        c.addWidget(Text(r.get('headline', ''), 'h2', select=True))
        v = r.get('verdict') or {}
        c.addWidget(Note(f"{v.get('text', '')}. {v.get('why', '')}", {'suspected': 'warn', 'confirmed': 'bad', 'none': 'ok'}.get(v.get('state'), 'info')))
        c.addWidget(Text(r.get('summary', ''), select=True))
        if r.get('figures'):
            g = Grid(cols=3, gap=(12, 12), least=200)
            for k, n, more in r['figures']:
                f = QFrame()
                f.setProperty('kind', 'inner')
                vbox(Text(k, 'small'), Text(n, 'h2'), Text(more or ' ', 'small'), gap=2, pad=(14, 10, 12, 10), parent=f)
                g.add(f)
            c.addWidget(g)
        if r.get('findings'):
            c.addWidget(Text('Findings', 'h2'))
        for x in r.get('findings') or []:
            f = QFrame()
            f.setProperty('kind', 'inner')
            t = Text(f"{x['id']}   {x['title']}", 'strong', select=True)
            rows = [hbox((t, 1), vbox(Severity(x['severity']), None, gap=0), gap=12), Text(x['meaning'], select=True), Text(x.get('proof', ''), 'small', select=True)]
            if x.get('action'):
                rows.append(hbox(vbox(2, Ico('arrow-right', 14, 'brand'), None, gap=0), (Text(x['action'], 'smalltext', select=True), 1), gap=8))
            vbox(*rows, gap=8, pad=(16, 13, 14, 14), parent=f)
            c.addWidget(f)
        for title, items in (('Next steps', [f"{s['when']}: {s['step']}" + (f"  ({s['ref']})" if s.get('ref') else '') for s in r.get('steps') or []]), ('Keep an eye on', r.get('watch') or []), ('Good to know', (r.get('limits') or []) + [t['text'] for t in r.get('tune') or []])):
            if items:
                c.addLayout(vbox(Text(title, 'h2'), *[hbox(Text('•', 'dim', wrap=False), (Text(i, 'muted', select=True), 1), gap=8) for i in items], gap=6))
        c.addWidget(Text(r.get('written', ''), 'small'))
        sc = QScrollArea()
        sc.setWidgetResizable(True)
        sc.setFrameShape(QFrame.NoFrame)
        sc.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        sc.setWidget(body)
        sc.setMinimumHeight(min(560, page.app.height() - 260))
        foot = QFrame()
        foot.setProperty('kind', 'foot')
        hbox(Btn('Post in Slack again', 'send', on=lambda: (self.dismiss(), page.again(d, 'send'))), None, Btn('Save as…', 'download', on=lambda: page.save(d)), Btn('Open in Word', 'file-text', 'primary', on=lambda: page.word(d)), pad=(16, 11, 16, 12), parent=foot)
        self.lay.addWidget(head)
        self.lay.addWidget(sc, 1)
        self.lay.addWidget(foot)
        self.sc = sc

    def place(self):
        self.sc.setFixedHeight(max(240, min(self.sc.widget().sizeHint().height() if not self.sc.widget().hasHeightForWidth() else self.sc.widget().heightForWidth(self.card.width() - 12), self.height() - 210)))
        super().place()


class ReportsPage(Page):
    name, wide, live = 'Reports', True, True
    about = 'A SOC report for any period: the local AI reads the alerts, every figure is counted, and the result is posted in Slack with the full report as a Word file.'
    SPANS = [('1h', '1 hour'), ('8h', '8 hours'), ('12h', '12 hours'), ('24h', '24 hours'), ('7d', '7 days'), ('day', 'Yesterday'), ('own', 'From … to …')]
    HOURS = {'1h': 1, '8h': 8, '12h': 12, '24h': 24, '7d': 168}

    def build(self):
        self.setup, self.setup_at, self.drawn, self.making, self.seen = None, 0.0, None, [], set()
        self.fast = QTimer(self, interval=2500)
        self.fast.timeout.connect(lambda: self.isVisible() and self.reload())
        # new
        self.off = Tint('warn', 12)
        self.off_t, self.off_b = Text('', 'strong'), Btn('Switch on', 'power', 'primary', on=self.switch_on)
        hbox(state_icon('warn', 20), (self.off_t, 1), self.off_b, gap=14, pad=(18, 12, 16, 12), parent=self.off)
        now = QDateTime.currentDateTime()
        self.span = Segments(self.SPANS, '24h', on=lambda v: self.pick())
        self.a, self.b = When(QDateTime(now.date().addDays(-1), QTime(8, 0)), self.pick), When(QDateTime(now.date(), QTime(now.time().hour(), 0)), self.pick)
        self.own = hbox_w((Field('From', self.a), 1), (Field('To', self.b), 1), gap=18)
        self.own.hide()
        self.kind = Segments([('on_demand', 'SOC report', 'file-text'), ('shift_handover', 'Shift handover', 'list-checks')], on=lambda v: None)
        self.who = Line(self.app.book.prefs.get('name', ''), hint='for example Ana, SOC manager')
        self.go = Btn('Create report', 'send', 'primary', size='md', on=self.create)
        self.new = Section('New report', 'Choose the time it covers.', hint=' ', actions=(self.go,))
        self.new.add(hbox(self.span, None), self.own, hbox(vbox(Text('Kind', 'label', wrap=False), self.kind, None, gap=6), (Field('Asked for by', self.who, 'Shown in the report. Optional.'), 1), gap=24))
        self.ask_wait = QTimer(self, singleShot=True)
        self.ask_wait.timeout.connect(self.count)
        self.run = Section('Being made')
        self.run.hide()
        # the list
        self.table = Table([('Period', 3.4), ('Rating', 112), ('What it says', 3.6), ('Slack', 112), ('>Made', 92), ('>', 116)])
        self.none = box()
        self.card = Section('Reports', hint=' ', pad=False)
        self.card.add(box(gap=0, pad=(0, 12, 0, 0)), self.table, self.none)
        # by itself
        self.d_on, self.d_at = Toggle('Daily report', 'The last 24 hours.', change=lambda v: self.touch()), Line(hint='07:00', on=lambda t: self.touch())
        self.s_on, self.s_at = Toggle('Shift handover', 'The last 12 hours, with what is still open first.', change=lambda v: self.touch()), Line(hint='07:00, 19:00', on=lambda t: self.touch())
        self.k_on, self.k_say = Toggle('Asked for in Slack', '', change=lambda v: self.touch()), Text('', 'small')
        self.f_on = Toggle('Word file in the thread', '', change=lambda v: self.touch())
        self.ch = Combo([('', 'The alerts channel')], on=self.touch)
        self.form, self.copy = Link('Open the form', lambda: self.app.open_url(self.setup['form'])), Btn('Copy its address', 'copy', size='xs', on=lambda: (copy_text(self.setup['form']), self.app.toast('Copied', 'ok', self.setup['form'])))
        self.keep = Btn('Save', kind='primary', on=self.store)
        self.form_say = Text('', 'small')
        self.auto = Section('Automatic, and for others', 'So that colleagues without this app get their report too.', hint='Saved in the report workflow in n8n.', actions=(self.keep,))
        left = vbox(hbox((self.d_on, 1), self.d_at, gap=14), line(), hbox((self.s_on, 1), self.s_at, gap=14), None, gap=14)
        right = vbox(self.k_on, line(), self.f_on, None, gap=14)
        for x in (self.d_at, self.s_at):
            x.setFixedWidth(124)
        lw, rw = QWidget(), QWidget()
        lw.setLayout(left)
        rw.setLayout(right)
        self.auto.add(Grid(lw, rw, gap=(34, 18), least=360), line(), hbox((vbox(Field('Post reports in', self.ch), None, gap=0), 1), (vbox(Text('Request form', 'label', wrap=False), hbox(self.form, self.copy, None, gap=12), self.form_say, None, gap=7), 1), gap=34))
        # everything Wazuh stores
        self.i_at, self.i_user, self.i_pw, self.i_note, self.i_pill = Line(hint='192.168.56.10', on=lambda t: self.touch_i()), Line(hint='keeps the saved one', on=lambda t: self.touch_i()), Secret(on=lambda t: self.touch_i()), Note(), Pill()
        self.i_test, self.i_save = Btn('Test the connection', 'plug-zap', on=self.test_indexer), Btn('Save', kind='primary', on=self.save_indexer)
        self.idx = Section('Wazuh Indexer (optional)', 'It holds every alert, also the ones below the level that is sent to the pipeline. With it, a report also says how many there were and from which agents.', aside=(self.i_pill,), hint=' ', actions=(self.i_test, self.i_save))
        self.idx.add(Field('Address', self.i_at, 'Port 9200 is used when you type none. Empty: reports do without it.'), Grid(Field('User', self.i_user), Field('Password', self.i_pw), gap=(18, 14)), self.i_note)
        self.nodeploy = Note('The report workflow is not in n8n yet. Press "Redeploy the workflows" on the Docker page.', 'warn')
        self.nodeploy.hide()
        self.add(self.off, self.new, self.run, self.card, self.nodeploy, self.auto, self.idx)
        self.off.hide()

    # ── what is there ──
    def load(self):
        d = {'r': self.be.reports(40)}
        if self.setup is None or time.time() - self.setup_at > 90:
            d['s'] = self.be.report_setup()
            d['channels'] = (self.be.db.rows("SELECT value->'channels' AS c FROM soar2.state WHERE key = 'check:slack:list'") or [{}])[0].get('c') or []
        return d

    def open(self, new=False, report=0, **_):
        super().open()
        if self.bare:
            return
        self.count()
        if report:
            self.read(report)

    def fill(self, d):
        r = d['r']
        if 's' in d:
            self.setup, self.setup_at, self.listed = d['s'], time.time(), d['channels']
            self.settings(r)
        on = r['enabled'] and self.setup['ready'] and self.setup['active']
        vis(self.nodeploy, not self.setup['ready'])
        vis(self.auto, self.setup['ready'])
        vis(self.idx, self.setup['ready'])
        vis(self.off, self.setup['ready'] and not on)
        self.off_t.show_('SOC reports are switched off.' if not r['enabled'] else 'The report workflow is switched off in n8n, so nothing is made.')
        self.go.setEnabled(bool(on))
        # being made
        busy = [x for x in r['rows'] if x['status'] in ('queued', 'running') or (x['status'] in ('ok', 'degraded') and (x['progress'] or {}).get('step') == 'send' and (x.get('job') or {}).get('status') in ('queued', 'running'))]
        busy.reverse()
        while len(self.making) < len(busy):
            m = Making(self)
            self.making.append(m)
            self.run.add(m)
        for m, x in zip(self.making, busy):
            m.show_(x)
        for i, m in enumerate(self.making):
            vis(m, i < len(busy))
        vis(self.run, bool(busy))
        (self.fast.start if busy else self.fast.stop)()
        for x in r['rows']:                                                # one that was being made a moment ago
            if x['id'] in self.seen and x['status'] in ('ok', 'degraded', 'failed') and x not in busy:
                self.seen.discard(x['id'])
                self.tell(x)
        self.seen |= {x['id'] for x in busy}
        # the list
        rows = [x for x in r['rows'] if x not in busy]
        sig = str([(x['id'], x['status'], x['delivery'], x['headline'], H.ago(x['created'])) for x in rows])
        self.card.hint('Click one to read it.' + (f" The last {len(rows)} of {r['total']}." if r['total'] > len(r['rows']) else '') + ('  Record only: nothing is posted in Slack (page Pipeline).' if r['dry_run'] else ''))
        if sig == self.drawn:
            return
        self.drawn = sig
        self.table.fill([self.row(x) for x in rows], click=lambda i: self.read(rows[i]['id']) if rows[i]['headline'] else None, v=9)
        clear(self.none.layout())
        if not rows:
            self.none.layout().addWidget(Empty('file-text', 'No reports yet', 'Choose a period above and press "Create report".'))

    def switch_on(self):
        on, wid = self.data['r']['enabled'], self.setup['id']
        self.task((lambda: self.be.activate_workflow(wid)) if on else (lambda: self.be.set_reports(True)), lambda m: (self.app.toast(m, 'ok'), self.again_all()), btn=self.off_b)

    def row(self, x):
        rate, slack = x['rating'] or {}, x['delivery'] or {}
        made = {'failed': ('bad', 'Failed'), 'cancelled': ('off', 'Cancelled')}.get(x['status'])
        who = x['by'] if x['by'] and not x['by'].startswith('<@') else ''
        first = vbox(Elide(span(x['from'], x['to']), 'text', weight=500), Elide(KIND.get(x['type'], '') + '  ·  ' + (f'asked for by {who} ' if who else '') + FROM.get(x['source'], ''), 'muted', 12), gap=0)
        w = QWidget()
        w.setLayout(first)
        text = x['headline'] or x['error'] or ('Cancelled.' if x['status'] == 'cancelled' else '')
        if x['status'] == 'degraded':
            text += '  (written without the AI: ' + S.short(x['error'] or '', 90) + ')'
        s = {'sent': ('ok', 'Posted'), 'failed': ('bad', 'Not posted'), 'dry_run': ('off', 'Not sent')}.get(slack.get('state'))
        p = Pill(*s) if s else Text('', 'small')
        set_tip(p, slack.get('error'))
        more = Btn(icon='ellipsis', kind='ghost', size='xs', tip='More')
        done = bool(x['headline'])
        more.clicked.connect(lambda *_: menu(more, [('Read it', 'book-open-text', lambda: self.read(x['id']), done), ('Open in Word', 'file-text', lambda: self.word(x), x['has_file']), ('Save as…', 'download', lambda: self.save(x), x['has_file']),
                                                    ('Post in Slack again', 'send', lambda: self.again(x, 'send'), done), ('Make it again', 'rotate-cw', lambda: self.again(x, 'make'))]))
        b = Btn('Read', size='xs', on=lambda: self.read(x['id'])) if done else Btn('Try again', size='xs', on=lambda: self.again(x, 'make'))
        return [w, hbox_w(Pill(*made) if made else Pill(RATE.get(rate.get('level'), 'off'), rate.get('word', '')), None), Elide(text, 'muted', lines=2), hbox_w(p, None), Elide(H.ago(x['finished'] or x['created']), 'muted', 12, right=True), hbox_w(None, b, more, gap=5)]

    def tell(self, x):
        s = (x['delivery'] or {}).get('state')
        if x['status'] == 'failed':
            return self.app.toast('The report could not be made', 'bad', x['error'] or '', 20)
        self.app.toast('The report is ready' + (' and posted in Slack' if s == 'sent' else ''), 'ok' if s != 'failed' else 'warn', (x['headline'] or '') + ('  Slack: ' + (x['delivery'].get('error') or '') if s == 'failed' else ''), 14, ('Read it', lambda: self.read(x['id'])))

    # ── asking for one ──
    def period(self):
        v = self.span.v
        if v == 'own':
            return {'from': self.a.get(), 'to': self.b.get()}
        return {'from': 'yesterday', 'to': 'today'} if v == 'day' else {'hours': self.HOURS[v]}

    def pick(self):
        vis(self.own, self.span.v == 'own')
        self.ask_wait.start(250)

    def count(self):
        p = self.period()
        a, b = p.get('from') or (datetime.now() - timedelta(hours=p['hours'])).strftime('%Y-%m-%d %H:%M'), p.get('to') or ''
        if self.span.v == 'own' and a >= b:
            return self.new.hint('The start must be before the end.', True)

        def done(d):
            if p != self.period():
                return
            slack = ((self.data or {}).get('r') or {}).get('slack') or {}
            where = (self.setup or {}).get('channel') or slack.get('channel') or ''
            self.new.hint((f"{d['alerts']:,} alerts in {H.plural(d['incidents'], 'incident')}." if d['alerts'] else 'No alerts in this time.') + ('' if not d['alerts'] else f" Takes about {H.plural(d['minutes'], 'minute')}." if d.get('minutes') else ' Takes a few minutes.')
                          + (f' Posted in {where}.' if where and not ((self.data or {}).get('r') or {}).get('dry_run') else ''))
        self.task(lambda: self.be.report_preview(a, b), done, lambda m: None)

    def create(self):
        q = dict(self.period(), type=self.kind.v, by=self.who.get())
        self.app.set_pref('name', self.who.get())

        def done(r):
            self.seen.add(r['report_id'])
            self.app.toast('The report is being made' if not r.get('again') else 'This report is already being made', 'ok', 'You can go on working; it is posted in Slack when it is ready.')
            self.reload()
        self.task(lambda: self.be.report_ask(q), done, btn=self.go)

    def cancel(self, rid, btn):
        if self.ask('Cancel this report?', 'What the AI has read so far is thrown away.', 'Cancel the report', True):
            self.task(lambda: self.be.report_cancel(rid), lambda m: (self.seen.discard(rid), self.app.toast(m), self.reload()), btn=btn)

    def again(self, x, what):
        if what == 'send' and not self.ask('Post this report in Slack again?', f"{span(x['from'], x['to'])}. It is posted as a new message.", 'Post it'):
            return
        self.task(lambda: self.be.report_again(x['id'], what, self.who.get()), lambda r: (self.seen.add(r['report_id']), self.app.toast(r['message'], 'ok'), self.reload()), busy='One moment…')

    # ── reading one ──
    def read(self, rid):
        self.task(lambda: self.be.report_get(rid), lambda d: ReportSheet(self, d).open_() if d['report'] else None, busy='Opening the report…')

    def word(self, x):
        def work():
            name, data = self.be.report_file(x['id'])
            f = P.state_dir() / 'reports' / name
            f.parent.mkdir(parents=True, exist_ok=True)
            try:
                f.write_bytes(data)
            except PermissionError:                                        # it is open in Word: that is the same report
                pass
            return f
        self.task(work, lambda f: QDesktopServices.openUrl(QUrl.fromLocalFile(str(f))), busy='Opening the Word file…')

    def save(self, x):
        def done(r):
            path, _ = QFileDialog.getSaveFileName(self.app, 'Save the report', str(Path.home() / r[0]), 'Word file (*.docx)')
            if path:
                self.task(lambda: Path(path).write_bytes(r[1]), lambda _: self.app.toast('Saved', 'ok', path))
        self.task(lambda: self.be.report_file(x['id']), done)

    # ── by itself, and for others ──
    def settings(self, r):
        s, scopes, cfg = self.setup, r['slack'].get('scopes') or [], r['cfg'] or {}
        if not s['ready']:
            return
        on = lambda k: str(cfg.get(k, 'true')).lower() in ('true', '1')
        for t, x, v in ((self.d_on, self.d_at, s['daily']), (self.s_on, self.s_at, s['shift'])):
            t.set(v['on'])
            x.setText(', '.join(v['times'] or []) if v['times'] else '')
            x.setPlaceholderText('set in n8n' if v['times'] is None else '07:00')
        self.k_on.set(on('report_ask_in_slack'))
        self.f_on.set(on('report_attach_file'))
        read, files, where = bool({'channels:history', 'groups:history'} & set(scopes)), 'files:write' in scopes, r['slack'].get('channel') or 'your alerts channel'
        err = (r.get('asks') or {}).get('error')
        self.k_on.hint(f'Anybody in {where} writes "report yesterday", "report last 8 hours" or "report 2026-12-01 08:00 to 17:00".' if read and not err else 'Slack refuses to show the channel to the app: ' + S.short(err, 120) if err
                       else 'Needs the permission channels:history for your Slack app (api.slack.com/apps → OAuth & Permissions), then reinstall the app.')
        self.f_on.hint('The full report, to forward or print.' if files else 'Needs the permission files:write for your Slack app, then reinstall the app.')
        self.form_say.show_('For a browser on this computer. Colleagues elsewhere ask in Slack, or set WEBHOOK_URL on the Docker page to this computer\'s address.' if re.match(r'https?://(localhost|127\.)', s['form']) else 'Colleagues open it in a browser and choose the period.')
        names = [(c['id'], '#' + c['name']) for c in self.listed if c.get('member')]
        self.ch.options([('', f'The alerts channel ({where})')] + names + ([(s['channel'], s['channel'])] if s['channel'] and not any(s['channel'].startswith(n) for _, n in names) else []))
        self.ch.set(next((i for i, n in names if s['channel'].startswith(n)), s['channel']))
        self.was = self.state()
        self.touch()
        if self.i_at.get() in ('', getattr(self, 'i_was', '')):            # what you typed meanwhile stays
            self.i_at.setText(s['indexer'])
        self.i_was = s['indexer']
        up = bool(s['indexer']) and s['indexer_cred']['state'] == 'set'
        self.i_pill.set('ok' if up else 'off', 'In use' if up else 'Not used')
        self.idx.hint('' if not s['indexer'] else f"Account: {s['indexer_cred']['text']}." )
        self.touch_i()

    def state(self):
        return {'d': (self.d_on.on(), self.d_at.get()), 's': (self.s_on.on(), self.s_at.get()), 'k': self.k_on.on(), 'f': self.f_on.on(), 'c': self.ch.value()}

    def touch(self):
        if getattr(self, 'was', None):
            n = self.state() != self.was
            self.keep.setEnabled(n)
            self.auto.hint('Unsaved changes' if n else 'Saved in the report workflow in n8n.', n)
            for t, x in ((self.d_on, self.d_at), (self.s_on, self.s_at)):
                x.setEnabled(t.on())

    def store(self):
        now, was = self.state(), self.was
        try:
            clock = {k: None if now[k] == was[k] else {'on': now[k][0], 'times': S.read_times(now[k][1]) if now[k][1] else None} for k in ('d', 's')}
        except S.UserError as e:
            return self.app.toast('The times are not saved', 'warn', str(e))
        ch = None if now['c'] == was['c'] else 'same' if not now['c'] else next(((('#' + c['name']), c) for c in self.listed if c['id'] == now['c']), (now['c'], None))
        cfg = {k: 'true' if v else 'false' for k, v, o in (('report_ask_in_slack', now['k'], was['k']), ('report_attach_file', now['f'], was['f'])) if v != o}

        def work():
            if clock['d'] or clock['s'] or ch:
                self.be.save_report_setup(clock['d'], clock['s'], ch)
            return self.be.set_cfg(cfg) if cfg else 'Saved.'
        self.task(work, lambda m: (self.app.toast('Saved', 'ok'), self.again_all()), btn=self.keep)

    def touch_i(self):
        self.i_save.setEnabled(self.i_at.get() != getattr(self, 'i_was', '') or bool(self.i_user.get() or self.i_pw.get()))
        self.i_test.setEnabled(bool(self.i_at.get() and self.i_user.get() and self.i_pw.get()))

    def test_indexer(self):
        a = (self.i_at.get(), self.i_user.get(), self.i_pw.get())
        self.task(lambda: self.be.indexer_test(*a), lambda r: self.i_note.show_(r[1], 'ok' if r[0] else 'bad'), lambda m: self.i_note.show_(m, 'bad'), self.i_test)

    def save_indexer(self):
        a = (self.i_at.get(), self.i_user.get(), self.i_pw.get())

        def done(m):
            self.i_was = a[0]
            self.i_user.clear()
            self.i_pw.clear()
            self.app.toast('Saved', 'ok', m)
            self.again_all()
        self.task(lambda: self.be.save_indexer(*a), done, btn=self.i_save)

    def again_all(self):
        self.setup_at = 0.0
        self.reload()
        self.app.watch(True)


__all__ = ['ReportsPage']
