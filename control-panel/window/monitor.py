# -*- coding: utf-8 -*-
"""
monitor.py: the pages that keep an eye on the pipeline.

  Health        is everything working? The live map, open problems with their cause, steps and one-click fixes, alerts over time
  Tickets       which incident has its Jira ticket, which one failed and why; Re-sync tickets gets them back in step
  Troubleshoot  test a connection step by step, the story of one incident, what went wrong lately, what an error means

The looking and judging is done in soar_health.py, the work on the tickets by the pipeline (sql/014_tickets.sql).
"""
from __future__ import annotations

import json
import time

from PySide6.QtCore import QRectF, Qt, QTimer
from PySide6.QtGui import QPainter, QPen
from PySide6.QtWidgets import QFrame, QScrollArea, QWidget

import soar_core as S
import soar_health as H

from .frame import Page, day, lasted
from .kit import (Band, Bar, Btn, Check, Combo, Dot, Editor, Elide, Empty, Field, Fixes, Grid, Head, Ico, Line, Link, Note, Numbered, Pill, Row, Section, Segments, Sheet, Split, Steps, Table, Text, Tint, Toggle, box,
                  clear, confirm, draw_icon, flow, hbox, line, menu, restyle, set_tip, state_icon, state_of, vbox, vis)
from .live import Chart, FlowMap, Kpi, Legend, Spark, bar_name, total
from .look import look

EVERY = [(30, 'every 30 seconds'), (60, 'every minute'), (300, 'every 5 minutes'), (0, 'only when I ask')]
words = lambda s: (s or '').replace('_', ' ')


# ── Health ───────────────────────────────────────────────────────────────────
class Orb(QWidget):
    """how it stands, as one big sign"""

    def __init__(self):
        super().__init__()
        self.s = 'unknown'
        self.setFixedSize(50, 50)

    def set(self, s):
        self.s = s
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        n, c, _ = state_of(self.s)
        p.setBrush(look.q(c, .12))
        p.setPen(QPen(look.q(c, .38), 1))
        p.drawEllipse(QRectF(.5, .5, 49, 49))
        draw_icon(p, n, 13, 13, 24, c)


class ProblemCard(QFrame):
    def __init__(self, app, p):
        super().__init__()
        self.sev = p['severity']
        self.setProperty('kind', 'card')
        since = H.ts(p.get('since')) or (app.book.open.get(p['id']) or {}).get('since')
        left = vbox(gap=7)
        head = vbox(Text(p['title'], 'h2'), gap=1)
        if since and self.sev != 'info':
            head.addWidget(Text(f'since {day(since)} ({H.ago(since)})', 'dim'))
        left.addLayout(hbox(vbox(2, state_icon(self.sev, 18), None, gap=0), (head, 1), gap=10))
        more = vbox(Text(p['cause'], 'muted'), gap=9, pad=(28, 0, 0, 0))
        if p.get('said'):
            more.addWidget(Text(f"{p.get('who') or 'The service'} answered: {p['said']}", 'said', select=True))
        if p.get('evidence'):
            seen = Text('\n'.join(p['evidence'][:8]), 'small', select=True)
            seen.hide()
            link = Btn('What was seen', kind='plain', size='xs', menu=True, on=lambda: vis(seen, not seen.isVisible()))
            more.addLayout(hbox(link, None))
            more.addWidget(seen)
        left.addLayout(more)
        left.addStretch(1)
        right = vbox(Text('What to do', 'dim'), Numbered(p['steps']), gap=6)
        fixes = list(p['fixes'])
        if p.get('page') and not any(f[1] == 'page' for f in fixes):
            o = (f"Open {p['page']}", 'page', p['page'])
            fixes = [o] + fixes if not fixes or fixes[0][1] in ('url', 'check') else fixes + [o]
        right.addSpacing(6)
        right.addWidget(Fixes(app, fixes, accent=self.sev != 'info'))
        right.addStretch(1)
        a, b = QWidget(), QWidget()
        a.setLayout(left)
        b.setLayout(right)
        vbox(Grid(a, b, least=380, gap=(34, 14)), pad=(20, 16, 20, 17), parent=self)

    def paintEvent(self, e):
        super().paintEvent(e)
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        c = state_of(self.sev)[1]
        p.setBrush(Qt.NoBrush)
        p.setPen(QPen(look.q(c, .45 if self.sev != 'info' else .28), 1))
        p.drawRoundedRect(QRectF(self.rect()).adjusted(.5, .5, -.5, -.5), 12, 12)
        p.setPen(Qt.NoPen)
        p.setBrush(look.q(c))
        p.drawRoundedRect(QRectF(0, 16, 3.5, self.height() - 32), 1.7, 1.7)


class AlertOptions(Sheet):
    def __init__(self, app, slack):
        super().__init__(app, 470)
        p = app.book.prefs
        every = Combo(EVERY, on=lambda: app.set_pref('every', every.value()))
        every.set(p.get('every', 30))
        desk = Toggle('Tell me on the desktop', 'When something breaks, as long as this app is open. Also when its window is not in front.', p.get('desktop', True), lambda v: app.set_pref('desktop', v))
        tray = Toggle('Keep watching when I close the window', 'The app goes on in the corner of the taskbar. A click on its icon brings the window back.', p.get('tray', False), lambda v: app.set_pref('tray', v))
        sl = Toggle('Announce it in Slack too', 'The pipeline checks its own connections day and night, also while this app is closed.', slack,
                    lambda v: app.task(lambda: app.backend().set_cfg({'health_notify': str(v).lower()}), lambda m: app.toast('Saved', 'ok', secs=3)))
        from .kit import Field
        self.lay.addLayout(vbox(hbox(Text('Alerts', 'h2'), None, Btn(icon='x', kind='ghost', size='xs', tip='Close', on=self.close_)), Field('Look at the pipeline', every), line(), desk, tray, sl, gap=16, pad=(22, 18, 18, 24)))


class HealthPage(Page):
    name, about, wide, live, early, alone = 'Health', '', True, True, True, True

    def header(self):
        a = self.app
        self.orb, self.head, self.sub, self.pill = Orb(), Text('Looking at every part of the pipeline…', 'h0', wrap=False), Text('This takes a few seconds.', 'muted'), Pill('off', '')
        self.all = Btn('Check everything now', 'refresh-cw', 'primary', on=self.check)
        rep = Btn('Report', 'clipboard-list', menu=True, on=lambda: menu(rep, [('Copy a diagnostic report', 'clipboard-list', a.copy_report), ('Save it as a file…', 'file-down', a.save_report)]))
        al = Btn('Alerts', 'bell-ring', on=lambda: AlertOptions(a, self.slack).open_())
        self.slack = True
        self.lay.addLayout(hbox(self.orb, (vbox(self.head, self.sub, gap=2), 1), al, rep, self.all, gap=9))
        self.lay.itemAt(0).layout().insertSpacing(1, 7)
        self.pill.setParent(self)
        self.pill.hide()

    def build(self):
        self.drawn = None
        self.cards = box(gap=14)
        self.map = FlowMap()
        self.map.picked.connect(self.app.show)
        self.s1, self.s2 = Spark(), Spark()
        self.k1, self.k2, self.k3, self.k4 = Kpi('Alerts received', self.s1), Kpi('Incidents made of them', self.s2), Kpi('Time to a decision'), Kpi('Jira tickets')
        self.k4.click(self.to_tickets)
        self.span = Segments([('24h', '24 hours'), ('7d', '7 days'), ('30d', '30 days')], on=lambda v: self.reload(), small=True)
        self.legend, self.chart, self.asked = Legend(), Chart(), ''
        self.as_table = Btn('Table', 'table-2', 'ghost', 'xs', on=self.flip)
        self.c = Section('Alerts per hour', 'By what became of them', aside=(self.span,), pad=False)
        self.numbers = Table([('When', 2.0), ('>Block', 1.0), ('>Review', 1.0), ('>Info', 1.0), ('>All', 1.0)], 'No alerts in this time.')
        self.nbox = QScrollArea()
        self.nbox.setWidgetResizable(True)
        self.nbox.setFixedHeight(276)
        self.nbox.setWidget(box(self.numbers, None))
        self.nbox.hide()
        self.c.add(vbox(hbox((self.legend, 1), self.as_table, gap=8, pad=(20, 12, 14, 4)), hbox((self.chart, 1), pad=(14, 0, 14, 12)), self.nbox, gap=0))
        self.inc = Section('Latest incidents', 'Click one for its story', pad=False)
        self.list = vbox(gap=0, pad=(10, 8, 10, 10))
        self.inc.add(self.list)
        self.hist = Table([('', 12), ('What', 3.0), ('Since', 130), ('Works again', 220)], 'Nothing broke so far.')
        h = Section('What broke, and when it worked again', 'Seen by this app while it was open, and by the pipeline itself at any time', pad=False)
        h.add(8, self.hist)
        self.add(self.cards, self.map, Grid(self.k1, self.k2, self.k3, self.k4, cols=4, least=215, gap=(14, 14), even=True), Split(self.c, self.inc, 1.75, 1.0, 900), h)
        self.cards.hide()

    def check(self):
        self.head.show_('Checking everything…')
        self.sub.show_('Signs in to Jira, Slack and the Wazuh API with the saved accounts, and looks at every part. Takes about 20 seconds.')
        self.app.check_all(self.all)

    def flip(self):
        on = self.nbox.isHidden()
        vis(self.nbox, on)
        vis(self.chart, not on)
        self.as_table.setText('Chart' if on else 'Table')
        self.as_table.i = 'chart-column-stacked' if on else 'table-2'
        self.as_table.updateGeometry()

    def to_tickets(self):
        t = self.app.tickets
        self.app.show('Tickets', filter='failed' if (t.get('failed') or 0) + (t.get('retrying') or 0) else 'missing' if t.get('missing') or t.get('held') else 'all')

    # what the watcher saw
    def mark(self):
        a = self.app
        bad, warn = (0, 0) if a.fresh() or a.deploying else a.count()
        vis(self.all, not a.fresh())                                       # nothing to check yet
        if a.deploying or a.fresh():
            self.orb.set('off')
            self.head.show_('The setup is still running' if a.deploying else 'The SOAR is not deployed on this computer yet')
            self.sub.show_('Everything is looked at again when it is done. The page Deploy shows how far it is.' if a.deploying else 'One button on the page Deploy does it. After that, this page watches every part.')
        elif a.look and not self.all.busy:
            self.orb.set('bad' if bad else 'warn' if warn else 'ok')
            self.head.show_(('One thing is broken' if bad == 1 else f'{bad} things are broken') if bad else f"The pipeline runs; {'one thing needs' if warn == 1 else f'{warn} things need'} a look" if warn else 'Everything works')
            every = a.book.prefs.get('every', 30)
            self.sub.show_(f"Last look {time.strftime('%H:%M:%S', time.localtime(a.look['at']))}. " + (f"The next one within {f'{every} seconds' if every < 60 else H.plural(every // 60, 'minute')}." if every else 'Automatic looking is off.'))
        elif not a.be:
            self.head.show_('The installation was not found')
            self.sub.show_('Pick its folder on the page "This computer".')
        self.map.set(a.parts, 'bad' if bad else 'warn' if warn else 'ok' if a.look and not a.fresh() and not a.deploying else 'off')
        sig = json.dumps([[p['id'], p['title'], p['cause'], p['said'], p['severity'], p['steps']] for p in a.problems])
        if sig != self.drawn:                                              # only drawn again when something changed, so nothing jumps while you read
            self.drawn = sig
            clear(self.cards.layout())
            for p in a.problems:
                self.cards.layout().addWidget(ProblemCard(a, p))
            vis(self.cards, bool(a.problems))

    # numbers, chart and lists
    def load(self):
        be, out = self.be, {'span': self.span.v}

        def part(k, fn):
            try:
                out[k] = fn()
            except S.UserError:
                out[k] = None                                              # the problem above says why
        part('act', lambda: be.activity(out['span']))
        part('latest', lambda: be.latest_incidents(9))
        part('slack', lambda: be.cfg(['health_notify']).get('health_notify', 'true'))
        out['past'] = self.past()
        return out

    def past(self):
        """what broke and when it worked again: this app's own log and the pipeline's (soar2.health_log), without doubles"""
        rows = [{'id': e['id'], 'title': e['title'], 'since': e['since'], 'fixed': e.get('fixed'), 'sev': e.get('severity', 'warning')} for e in self.app.book.log]
        try:
            for r in self.be.db.rows('SELECT problem, title, extract(epoch FROM opened_at) AS o, extract(epoch FROM fixed_at) AS f FROM soar2.health_log ORDER BY id DESC LIMIT 60'):
                o, fx = float(r['o']), float(r['f']) if r['f'] else None
                if not any(x['id'] == r['problem'] and abs(x['since'] - o) < 900 for x in rows):
                    rows.append({'id': r['problem'], 'title': r['title'], 'since': o, 'fixed': fx, 'sev': 'warning'})
        except S.UserError:
            pass
        return sorted(rows, key=lambda x: -x['since'])[:12]

    def fill(self, d):
        if d['span'] != self.span.v:                                       # another range was picked meanwhile
            return QTimer.singleShot(0, self.reload)
        a = d['act']
        self.slack = str(d.get('slack') or 'true').lower() in ('true', '1')
        if a:
            self.c.title.show_('Alerts per ' + a['step'])
            self.chart.set(a)
            self.legend.set(a)
            self.numbers.fill([[bar_name(a['span'], b['at']), *(Elide(f'{v:,}', 'text', right=True) for v in (b['block'], b['review'], b['info'], total(b)))] for b in reversed(a['bars']) if total(b)], v=6)
            self.s1.set([total(b) for b in a['bars']])
            self.s2.set(a['incidents'])
            before = {'24h': 'the 24 hours before', '7d': 'the week before', '30d': 'the 30 days before'}[a['span']]
            diff = round((a['alerts'] - a['alerts_before']) / a['alerts_before'] * 100) if a['alerts_before'] else None
            diff = -99 if diff == -100 and a['alerts'] else diff
            self.k1.set(f"{a['alerts']:,}", ('None in ' + before if diff is None else f"{'▲ ' if diff > 0 else '▼ ' if diff < 0 else ''}{abs(diff):,}% {'more' if diff >= 0 else 'fewer'} than {before}")
                        + (f". {H.plural(a['repeats'], 'repeat')} on top, only counted" if a.get('repeats') else ''))
            o, dc, t = a['open_now'], a['decide'], a['tickets']
            self.k2.set(f"{a['incidents_new']:,}", f"{o['open']:,} open now: {o['block']:,} block, {o['review']:,} review")
            self.k3.set(lasted(dc['median']), 'No decision in this time' if not dc['n'] else 'One decision in this time' if dc['n'] == 1 else f"The middle one of {dc['n']} decisions" if dc['n'] < 10 else f"Half of the {dc['n']:,} decisions were faster. 9 of 10 within {lasted(dc['p90'])}.")
            fail, none = (t.get('failed') or 0) + (t.get('retrying') or 0), (t.get('missing') or 0) + (t.get('held') or 0)
            self.k4.set(f"{t.get('ok') or 0:,}", f"{H.plural(fail, 'ticket')} could not be created or updated" if fail else f"In step. {H.plural(none, 'open incident')} {'has' if none == 1 else 'have'} none" if none else 'In step with Jira')
        sig = json.dumps(d['latest'])
        if d['latest'] is not None and sig != self.asked:
            self.asked = sig
            clear(self.list)
            for i in d['latest']:
                r = Row(plain=True)
                key = [Elide(i['jira_key'], 'muted', 11, right=True)] if i['jira_key'] else []
                for k in key:
                    k.setFixedWidth(52)
                when = Elide(H.ago(i['at']).replace(' ago', ''), 'dim', 12, right=True)
                when.setFixedWidth(52)
                num = Elide(i['ref'], 'text', weight=500)
                num.setFixedWidth(66)
                hbox(Band(i['band']), num, (Elide(words(i['category']) + (' on ' + i['host'] if i['host'] else ''), 'muted'), 1), *key, when, gap=8, pad=(10, 8, 10, 8), parent=r)
                r.click(lambda ref=i['ref']: self.app.show('Troubleshoot', tab='incident', ref=ref))
                self.list.addWidget(r)
            if not d['latest']:
                self.list.addWidget(Empty('siren', 'No incidents yet', 'They appear here as soon as Wazuh sends alerts.'))
            self.list.addStretch(1)
        self.hist.fill([[Dot('ok' if r['fixed'] else 'bad' if r['sev'] == 'critical' else 'warn', False), Elide(r['title'], 'text'), day(r['since']),
                         f"{day(r['fixed'])}, after {lasted(r['fixed'] - r['since'])}" if r['fixed'] else Elide('not yet', 'text')] for r in d['past']])


# ── Tickets ──────────────────────────────────────────────────────────────────
def compared(c):
    """what Jira said, as (state, text)"""
    if not c:
        return 'info', ''
    if c.get('error'):
        return 'bad', 'Jira could not be asked: ' + c['error']
    more = [x for x in (c['found_again'] and f"{H.plural(c['found_again'], 'lost ticket')} found again, so {'it is' if c['found_again'] == 1 else 'they are'} not created twice", c['gone'] and f"{H.plural(c['gone'], 'ticket')} deleted in Jira",
                        c['left_open'] and f"{c['left_open']:,} still open although the incident is closed",
                        c['duplicates'] and 'two tickets for ' + ', '.join(f"{d['ref']} ({', '.join(d['keys'])})" for d in c['duplicates'][:3]),
                        c['without_incident'] and f"{c['without_incident']:,} of incidents that are no longer kept here") if x]
    return 'warn' if c['gone'] or c['left_open'] or c['duplicates'] else 'ok', f"Compared with Jira: {H.plural(c['in_jira'], 'ticket')} of this pipeline there" + ('; ' + '; '.join(more) if more else ', all in step') + '.'


class Option(Tint):
    """one thing a re-sync can do, with how many tickets it is about"""

    def __init__(self, title, text, n, on, change, extra=None):
        super().__init__('info' if on and n else 'off')
        self.c, self.n, self.extra = Check(on and n > 0), n, extra
        self.count = Text(f'{n:,}', 'strong', wrap=False)
        v = vbox(hbox((Text(title, 'strong'), 1), self.count), Text(text, 'small'), gap=3)
        if extra:
            v.addSpacing(5)
            v.addWidget(extra)
            vis(extra, on and n > 0)
        hbox(vbox(1, self.c, None, gap=0), (v, 1), gap=12, pad=(13, 11, 14, 12), parent=self)
        self.setEnabled(n > 0)
        self.setCursor(Qt.PointingHandCursor if n else Qt.ArrowCursor)

        def flip(v):
            self.tint('info' if v else 'off')
            if extra:
                vis(extra, v)
            change()
        self.c.toggled.connect(flip)

    def mouseReleaseEvent(self, e):
        if self.n:
            self.c.toggle()

    def on(self):
        return self.n > 0 and self.c.isChecked()


class TicketSync(Sheet):
    """Re-sync: compare with Jira first, show what would be done, do what is ticked, and follow it to the end"""

    def __init__(self, page):
        super().__init__(page.app, 610)
        self.page, self.app, self.jobs, self.t, self.alive = page, page.app, [], None, True
        self.sub = Text('', 'muted')
        head = QFrame()
        head.setProperty('kind', 'bar')
        hbox(vbox(1, Ico('ticket-check', 20, 'brand'), None, gap=0), (vbox(Text('Re-sync tickets with Jira', 'h2'), self.sub, gap=3), 1), gap=12, pad=(22, 17, 20, 15), parent=head)
        self.body = box(gap=10, pad=(22, 18, 22, 18))
        foot = QFrame()
        foot.setProperty('kind', 'foot')
        self.left = Text('', 'small')
        self.again, self.no, self.go = Btn('Compare again', 'refresh-cw', on=self.compare), Btn('Cancel', on=self.dismiss), Btn('Re-sync', 'ticket-check', 'primary', on=self.start)
        hbox((self.left, 1), self.again, self.no, self.go, pad=(22, 12, 16, 13), parent=foot)
        for x in (head, self.body, foot):
            self.lay.addWidget(x)
        self.clock = QTimer(self, singleShot=True)
        self.clock.timeout.connect(self.tick)
        self.compare()

    def show_(self, *widgets):
        clear(self.body.layout())
        for w in widgets:
            self.body.layout().addWidget(w)
        QTimer.singleShot(0, self.place)

    def buttons(self, again=False, no='Cancel', go=False):
        vis(self.again, again)
        self.no.setText(no)
        self.no.updateGeometry()
        vis(self.go, go)

    def dismiss(self):
        self.alive = False
        self.close_()
        self.page.reload()

    def wait(self, text):
        i = Ico('loader-circle', 22, 'wait')
        i.set(turn=True)
        return box(hbox(None, i, Text(text, 'muted', wrap=False), None, gap=12), pad=(0, 34, 0, 36))

    # 1. ask Jira
    def compare(self):
        self.sub.show_('First the pipeline asks Jira which of its tickets exist. Nothing is changed.')
        self.left.show_('')
        self.buttons()
        self.show_(self.wait('Comparing with Jira…'))
        be = self.page.be

        def work():
            why = ''
            try:
                be.ticket_compare()
            except S.UserError as e:
                why = str(e)
            return be.tickets({'limit': 1}), why

        def failed(m):
            if self.alive:
                self.sub.show_('That did not work.')
                self.show_(Note(m, 'bad'))
                self.buttons(True, 'Close')
        self.app.task(work, lambda r: self.alive and self.plan(*r), failed)

    # 2. what would be done
    def plan(self, t, why=''):
        self.t, c = t, t['counts']
        fail, miss, day_, gone, left, ok = (c.get('failed') or 0) + (c.get('retrying') or 0), (c.get('missing') or 0) + (c.get('held') or 0), c['missing_24h'], c['gone_open'], c['left_open'], c.get('ok') or 0
        self.sub.show_('Tick what should be done.')
        self.hours = None
        if 0 < day_ < miss:
            self.hours = Combo([(24, f'Only those active in the last 24 hours ({day_:,})'), (0, f'All of them ({miss:,})')], on=self.sum, small=True)
        self.n_miss, self.n_day = miss, day_
        # many missing ones are usually old: they are offered, not ticked
        self.o = {'failed': Option('Try the failed ones again', 'Creating or updating them did not work. They start again with fresh tries.', fail, True, self.sum),
                  'missing': Option('Create the missing ones', 'Open REVIEW and BLOCK incidents that have no ticket, for example from before Jira was set up.', miss, miss <= 25, self.sum, self.hours),
                  'gone': Option('Create the deleted ones again', 'Somebody deleted the ticket in Jira, but the incident is still open. It gets a new ticket.', gone, True, self.sum),
                  'close': Option('Close the leftovers', 'The incident is closed, its ticket is still open.', left, True, self.sum),
                  'refresh': Option('Send the latest details again', 'Title, description, priority and labels of the existing tickets, as the pipeline has them now.', ok, False, self.sum)}
        notes = []
        if not t['jira']['ready']:
            notes.append(Note('Tickets cannot be created now. ' + t['jira']['why'], 'bad'))
        if why:
            notes.append(Note(why, 'bad'))
        elif t['compared']:
            s, text = compared(t['compared'])
            notes.append(Note(text, s))
        if not (fail or miss or gone or left):
            notes.append(Note('Nothing needs doing: every ticket is there and up to date. You can still send the latest details again.', 'ok'))
        self.show_(*notes, *self.o.values())
        self.buttons(go=True)
        self.sum()

    def sum(self):
        if not self.t or not hasattr(self, 'o'):
            return
        n = {k: o.n if o.on() else 0 for k, o in self.o.items()}
        if n['missing'] and self.hours and self.hours.value() == 24:
            n['missing'] = self.n_day
        self.new = n['missing'] + n['gone']
        all_ = sum(n.values())
        self.left.show_(f"Creates {H.plural(self.new, 'real ticket')} in {self.t['jira']['project']}" if self.new else 'Creates no new tickets, except for failed ones that never got theirs' if n['failed'] else '')
        self.go.setText(f"Re-sync {H.plural(all_, 'ticket')}" if all_ else 'Re-sync')
        self.go.updateGeometry()
        self.go.setEnabled(all_ > 0 and self.t['jira']['ready'])
        QTimer.singleShot(0, self.place)

    def start(self):
        if self.new > 25 and not confirm(self.app, f'Create {self.new:,} real tickets?', f"They go to {self.t['jira']['project']}. This cannot be undone here: to remove tickets, delete them in Jira.", f'Create {self.new:,} tickets'):
            return
        p = {k: o.on() for k, o in self.o.items()}
        p['hours'] = 24 if self.hours and self.hours.value() == 24 else None
        self.app.task(lambda: self.page.be.ticket_sync(p), self.begun, lambda m: self.alive and self.show_(Note(m, 'bad')), self.go)

    # 3. follow it
    def begun(self, r):
        if not self.alive:
            return
        if not r['total']:
            self.show_(Note('Nothing was left to do: somebody or the pipeline itself was faster.', 'info'))
            return self.buttons(True, 'Close')
        self.jobs, self.seen = r['jobs'], None
        self.sub.show_('The pipeline works through them, the most serious first.')
        self.left.show_('')
        self.buttons(no='Go on in the background')
        self.head_, self.pct, self.bar, self.keys, self.bad = Text(f"0 of {r['total']:,}", 'strong', wrap=False), Text('0%', 'muted', wrap=False), Bar(), box(gap=6), box(gap=7)
        self.show_(hbox_w(self.head_, None, self.pct), self.bar, self.keys, self.bad)
        self.tick()

    def tick(self):
        self.app.task(lambda: self.page.be.ticket_progress(self.jobs), self.progress, lambda m: self.alive and self.clock.start(4000))

    def progress(self, g):
        if not self.alive:
            return
        done, end = g['total'] - g['left'], g['left'] == 0
        self.bar.set(done / max(1, g['total']), 'ok' if end and not g['failed'] else 'primary')
        self.pct.show_(f"{round(done / max(1, g['total']) * 100)}%")
        self.head_.show_((f"{g['done']:,} done, {len(g['failed']):,} did not work" if g['failed'] else f"All {g['total']:,} done") if end else f"{done:,} of {g['total']:,}")
        sig = json.dumps([g['keys'], g['failed']])
        if sig != self.seen:
            self.seen = sig
            clear(self.keys.layout())
            if g['keys']:
                site, shown = self.t['jira']['site'], g['keys'][:40]
                self.keys.layout().addWidget(Text('Tickets', 'small'))
                self.keys.layout().addWidget(flow(*[Btn(k, 'circle-check', size='xs', on=lambda k=k: self.app.open_url(f'{site}/browse/{k}')) for k in shown], *([Text(f"and {len(g['keys']) - 40} more", 'small', wrap=False)] if len(g['keys']) > 40 else []), gap=6))
            clear(self.bad.layout())
            if g['failed']:
                self.bad.layout().addWidget(Text('Did not work', 'small'))
                for f in g['failed'][:6]:
                    t = Tint('bad')
                    vbox(hbox(Text(f['ref'], 'strong', wrap=False), None, Text('tried again by itself later' if f['again'] else 'given up', 'small', wrap=False)), Text(f['error'], 'small', select=True), gap=3, pad=(12, 9, 12, 10), parent=t)
                    self.bad.layout().addWidget(t)
                if len(g['failed']) > 6:
                    self.bad.layout().addWidget(Text(f"and {len(g['failed']) - 6} more: see the list on the Tickets page", 'small'))
            QTimer.singleShot(0, self.place)
        if end:
            self.sub.show_('Finished.')
            self.buttons(True, 'Close')
            self.page.reload()
            self.app.watch(True)
        else:
            self.clock.start(1500)


def hbox_w(*items, **kw):
    return box(*items, across=True, **kw)


# what a ticket's state looks like: (state, label, explanation)
def ticket_look(r):
    s = r['ticket']
    if s == 'failed':
        return 'bad', 'Failed', (r['error'] or '') + (f" (given up after {H.plural(r['attempts'], 'try', 'tries')}{', ' + H.ago(H.ts(r['error_at'])) if r['error_at'] else ''})" if r['attempts'] else '')
    if s == 'retrying':
        return 'warn', 'Trying again', f"{r['error'] or ''} (tried {r['attempts']} of {r['max_attempts']} times" + (f", next try {time.strftime('%H:%M', time.localtime(H.ts(r['next_try'])))}" if r['next_try'] else '') + ')'
    if s == 'gone':
        return 'warn', 'Deleted in Jira', 'The incident is still open. Recreate it, or leave it' if r['status'] == 'OPEN' else 'The incident is closed, so nothing is needed'
    if s == 'ok':
        return ('warn', 'Still open in Jira', 'The incident is closed, its ticket is not') if r['left_open'] else ('ok', r['jira_status'] or 'In Jira', '')
    return {'waiting': ('wait', 'Being created', 'Waiting for its turn'), 'missing': ('off', 'No ticket', ''),
            'held': ('wait', 'Held back', 'The limit of new tickets per hour was reached; it is created when there is room')}.get(s, ('off', s, ''))


class TicketsPage(Page):
    name, wide, live = 'Tickets', True, True
    about = 'Every incident that has a Jira ticket or should have one. What failed can be tried again, and what was deleted or never created can be made again.'
    SIZE = 25
    FILTERS = [('all', 'All'), ('failed', 'Failed'), ('missing', 'No ticket'), ('gone', 'Deleted in Jira'), ('ok', 'In Jira')]

    def build(self):
        self.filter, self.at, self.drawn, self.want = 'all', 0, '', False
        self.jira = Btn('Open Jira', out=True, on=lambda: self.app.open_url(self.data['jira']['site']))
        self.sync = Btn('Re-sync tickets', 'refresh-cw', 'primary', on=self.resync)
        self.actions.addWidget(self.jira)
        self.actions.addWidget(self.sync)
        self.jira.hide()
        self.off = Note()
        self.off_go = Btn('Open Jira settings', on=lambda: self.app.show('Pipeline' if 'Pipeline' in self.data['jira']['why'] else 'Jira'))
        self.fail = Tint('bad', 12)
        self.f_title = Text('', 'strong')
        hbox(state_icon('bad', 20), (vbox(self.f_title, Text('The reason is next to each one. When it is fixed, try them all again.', 'muted'), gap=2), 1), Btn('Retry failed tickets', 'rotate-cw', 'primary', on=self.resync), gap=14, pad=(18, 13, 16, 13), parent=self.fail)
        self.cmp = Note()
        self.tabs = {v: Btn(label, kind='ghost', on=lambda v=v: self.pick(v)) for v, label in self.FILTERS}
        self.q = Line(hint='Number, ticket key, host, address, error…', small=True, search=True, on=lambda t: self.typed.start(300))
        self.q.setMinimumWidth(130)
        self.q.setMaximumWidth(300)
        self.typed = QTimer(self, singleShot=True)
        self.typed.timeout.connect(lambda: (setattr(self, 'at', 0), self.reload()))
        self.say = Text('Open REVIEW and BLOCK incidents that were handled while Jira was not set up, or only recorded. New and changed incidents get their ticket by themselves. Create them one by one, or several at once with "Re-sync tickets".', 'small')
        self.table = Table([('Incident', 2.6), ('Outcome', 112), ('Ticket', 3.6), ('>Last activity', 92), ('>', 172)])
        self.none = box()
        self.pos, self.prev, self.next = Text('', 'small', wrap=False), Btn(icon='chevron-left', tip='Previous page', on=lambda: self.turn(-1)), Btn(icon='chevron-right', tip='Next page', on=lambda: self.turn(1))
        bar = QFrame()
        bar.setProperty('kind', 'bar')
        hbox(*self.tabs.values(), (QWidget(), 1), (self.q, 3), gap=3, pad=(13, 11, 14, 11), parent=bar)
        self.card = Section(hint=' ', actions=(self.pos, self.prev, self.next), pad=False)
        self.card.add(bar, box(self.say, pad=(20, 11, 20, 11)), self.table, self.none)
        self.add(hbox_w((self.off, 1), self.off_go), self.fail, self.cmp, self.card)

    def open(self, filter='', q='', sync=False, **_):
        if filter:
            self.filter, self.at = filter, 0
        if q or filter:
            self.q.blockSignals(True)
            self.q.setText(q)
            self.q.blockSignals(False)
        super().open()
        if sync and not self.bare:
            QTimer.singleShot(50, self.resync)

    def pick(self, v):
        self.filter, self.at = v, 0
        self.reload()

    def turn(self, by):
        self.at = max(0, self.at + by * self.SIZE)
        self.verticalScrollBar().setValue(0)
        self.reload()

    def resync(self):
        if not any(isinstance(c, TicketSync) and c.isVisible() for c in self.app.children()):
            TicketSync(self).open_()

    def reload(self):
        self.want = self.reading                                           # something else was picked while it was reading: read once more
        super().reload()

    def load(self):
        q = {'filter': self.filter, 'q': self.q.get(), 'limit': self.SIZE, 'offset': self.at}
        return dict(self.be.tickets(q), asked=q)

    def fill(self, d):
        if self.want:
            self.want = False
            if d['asked'] != {'filter': self.filter, 'q': self.q.get(), 'limit': self.SIZE, 'offset': self.at}:
                return self.reload()
        c, j = d['counts'], d['jira']
        fail, miss = (c.get('failed') or 0) + (c.get('retrying') or 0), (c.get('missing') or 0) + (c.get('held') or 0) + (c.get('waiting') or 0)
        n = {'all': fail + miss + (c.get('gone') or 0) + (c.get('ok') or 0), 'failed': fail, 'missing': miss, 'gone': c.get('gone') or 0, 'ok': c.get('ok') or 0}
        for v, label in self.FILTERS:
            b = self.tabs[v]
            b.setText(f'{label}   {n[v]:,}')
            b.kind = 'outline' if v == self.filter else 'ghost'
            b.updateGeometry()
            b.update()
        vis(self.jira, bool(j['site']))
        self.off.show_('' if j['ready'] else 'Tickets cannot be created now. ' + j['why'], 'warn')
        vis(self.off.parentWidget(), not j['ready'])
        vis(self.fail, fail > 0 and j['ready'])
        self.f_title.show_(f"{H.plural(fail, 'ticket')} could not be created or updated")
        s, text = compared(d['compared'])
        self.cmp.show_(text if s in ('bad', 'warn') else '', s)
        vis(self.say.parentWidget(), self.filter == 'missing' and bool(d['rows']))
        self.card.hint(f"Tickets go to {j['project'] or 'no space yet'}" + (f" as {j['issue_type']}" if j['issue_type'] else '') + '. ' + (f"Last compared with Jira {H.ago(H.ts(d['compared']['at']))}." if d['compared'] else 'Not compared with Jira yet.'))
        many = d['total'] > self.SIZE
        self.pos.show_(f"{self.at + 1:,}–{min(self.at + self.SIZE, d['total']):,} of {d['total']:,}" if d['total'] else '')
        for b, ok in ((self.prev, self.at > 0), (self.next, self.at + self.SIZE < d['total'])):
            vis(b, many)
            b.setEnabled(ok)
        sig = json.dumps([d['rows'], j, d['asked']])
        if sig == self.drawn:
            return
        self.drawn = sig
        self.table.fill([self.row(r, j) for r in d['rows']], v=8)
        clear(self.none.layout())
        if not d['rows']:
            self.none.layout().addWidget(Empty('ticket-check', 'Nothing found', 'Try fewer letters, or another filter.') if d['asked']['q'] else
                                         Empty('ticket-check', {'failed': 'No ticket has failed', 'gone': 'None was deleted', 'missing': 'Every open incident has its ticket'}.get(self.filter, 'No tickets yet'),
                                               'REVIEW and BLOCK incidents get one by themselves.' if self.filter == 'all' else ''))

    def row(self, r, j):
        app, ref, site, key = self.app, f"INC-{r['ref']}", j['site'], r['jira_key']
        who = Row(plain=True)
        hbox((vbox(Elide(ref + ('   closed' if r['status'] != 'OPEN' else ''), 'text', weight=500), Elide(words(r['category']) + (' on ' + r['host'] if r['host'] else '') + (' from ' + r['src_ip'] if r['src_ip'] else ''), 'muted', 12), gap=0), 1), parent=who)
        set_tip(who.click(lambda: app.show('Troubleshoot', tab='incident', ref=ref)), 'Its story, step by step')
        s, label, text = ticket_look(r)
        top = hbox(Pill(s, label), gap=9)
        if key:
            if r['ticket'] == 'gone' or not site:
                e = Elide(key, 'dim', strike=True)
                e.setFixedWidth(90)
                top.addWidget(e)
            else:
                top.addWidget(Link(key + ' ↗', lambda: app.open_url(f'{site}/browse/{key}')))
        top.addStretch(1)
        t = QWidget()
        vbox(top, *([Elide(text, 'text' if r['ticket'] == 'failed' else 'muted', 12, lines=2)] if text else []), gap=4, parent=t)
        act = {'failed': ('Retry' if key else 'Retry to create', 'rotate-cw', 'failed', 'trying again…'), 'retrying': ('Retry now', 'rotate-cw', 'failed', 'trying again…'), 'missing': ('Create', 'ticket-plus', 'missing', 'creating the ticket…'),
               'held': ('Create now', 'ticket-plus', 'missing', 'creating the ticket…'), 'gone': ('Recreate', 'ticket-plus', 'gone', 'creating a new ticket…') if r['status'] == 'OPEN' else None,
               'ok': ('Close it', 'circle-check', 'close', 'closing the ticket…') if r['left_open'] else None}.get(r['ticket'])
        more = Btn(icon='ellipsis', kind='ghost', size='xs', tip='More')
        items = [('Its story, step by step', 'book-open-text', lambda: app.show('Troubleshoot', tab='incident', ref=ref))]
        if r['ticket'] == 'ok':
            items.append(('Send the latest details again', 'refresh-cw', lambda: self.one(r, 'refresh', 'sending the latest details…', more), j['ready']))
        if key and r['ticket'] != 'gone' and site:
            items.append((f'Open {key} in Jira', 'arrow-up-right', lambda: app.open_url(f'{site}/browse/{key}')))
        more.clicked.connect(lambda *_: menu(more, items))
        btn = []
        if act:
            b = Btn(act[0], act[1], size='xs')
            b.setEnabled(j['ready'])
            b.clicked.connect(lambda *_: self.one(r, act[2], act[3], b))
            btn = [b]
        return [who, Band(r['band'], r['risk_final'] if r['risk_final'] is not None else '–'), t, Elide(H.ago(H.ts(r['last_seen'])), 'muted', 12, right=True), hbox_w(None, *btn, more, gap=5)]

    def one(self, r, what, doing, btn):
        """one ticket: send it, follow it for a moment, say what became of it"""
        ref, be, site, space = f"INC-{r['ref']}", self.be, self.data['jira']['site'], self.data['jira']['project']
        if what == 'missing' and not self.ask(f'Create a ticket for {ref}?', f'This creates a real ticket in {space}.', 'Create ticket'):
            return
        if what == 'gone' and not self.ask(f"Create {r['jira_key']} again?", f'It was deleted in Jira. {ref} gets a new ticket with a new number in {space}.', 'Recreate ticket'):
            return

        def work():
            x = be.ticket_sync({what: True, 'ids': [r['incident_id']]})
            if not x['total']:
                return 'info', f'{ref}: nothing was left to do', '', ''
            for _ in range(32):
                time.sleep(1.2)
                p = be.ticket_progress(x['jobs'])
                if p['failed']:
                    return 'bad', f'{ref}: it did not work', p['failed'][0]['error'] + (' It is tried again by itself.' if p['failed'][0]['again'] else ''), ''
                if not p['left']:
                    return 'ok', f"{ref} → {p['keys'][0]}" if p['keys'] else f'{ref}: done', '', (p['keys'] or [''])[0]
            return 'info', f'{ref} is still waiting for its turn', 'It goes on by itself; this page shows it when it is done.', ''

        def done(x):
            s, text, more, key = x
            self.app.toast(text, s, more, 20 if s == 'bad' else 8, ('Open ' + key, lambda: self.app.open_url(f'{site}/browse/{key}')) if key and site else None)
            self.drawn = ''
            self.reload()
            self.app.watch(True)
        self.task(work, done, btn=btn, busy=f'{ref}: {doing}')


# ── Troubleshoot ─────────────────────────────────────────────────────────────
class Explained(QWidget):
    """what an error means, what to do, and the error itself"""

    def __init__(self, app):
        super().__init__()
        self.app, self.lay = app, vbox(gap=14, parent=self)

    def show_(self, why, fixes, text='', seen=''):
        clear(self.lay)
        self.lay.addLayout(hbox(vbox(2, state_icon(why['severity'], 18), None, gap=0), (vbox(Text(why['title'], 'h2'), Text(why['cause'], 'muted'), gap=5), 1), gap=10))
        c = vbox(Text('What to do', 'dim'), Numbered(why['steps']), gap=6, pad=(28, 0, 0, 0))
        if fixes:
            c.addSpacing(5)
            c.addWidget(Fixes(self.app, fixes))
        if text:
            c.addSpacing(8)
            c.addWidget(Text('The error', 'dim'))
            c.addWidget(Text(S.short(text, 1200), 'said', select=True))
            if seen:
                c.addWidget(Text(seen, 'small'))
        self.lay.addLayout(c)


class Choice(Row):
    """a connection that can be tested"""

    def __init__(self, title, what, ic):
        super().__init__()
        self.setProperty('kind', 'card')
        self.dot, self.i = Dot(), Ico(ic, 17, 'brand')
        tile = QFrame()
        tile.setProperty('kind', 'inner')
        tile.setFixedSize(38, 38)
        hbox(None, self.i, None, gap=0, parent=tile)
        hbox(vbox(tile, None, gap=0), (vbox(hbox((Text(title, 'strong'), 1), self.dot), Text(what, 'small'), None, gap=2), 1), gap=13, pad=(15, 13, 13, 14), parent=self)


class Verdict(Sheet):
    """what an incident was, said by a person. The links in Slack and Jira open a form of n8n for the same"""
    WHAT = {'false_positive': ('False positive: nothing happened', 'The rule was wrong. The incident is closed.'), 'benign': ('Benign: it happened, and it is allowed', 'Your own scanner, an administrator, a test. The incident is closed.'),
            'true_positive': ('True positive: it was real', 'It is noted, and an open incident no longer closes by itself.'), 'escalate': ('Escalate: it is more serious', 'The incident becomes BLOCK, the most serious, and that is said in Slack.'),
            'reopen': ('Reopen: it goes on', 'The incident is open again and no longer closes by itself.')}

    def __init__(self, page, r):
        super().__init__(page.app, 520)
        self.page, self.r = page, r
        head, foot = QFrame(), QFrame()
        head.setProperty('kind', 'bar')
        foot.setProperty('kind', 'foot')
        hbox(vbox(1, Ico('scale', 20, 'brand'), None, gap=0), (vbox(Text('What was it?', 'h2'), Text(r['title'], 'muted'), gap=3), 1), gap=12, pad=(22, 17, 20, 15), parent=head)
        self.what = Combo([('', 'Pick one…')] + [(k, self.WHAT[k][0]) for k in (('false_positive', 'benign', 'true_positive', 'escalate') if r['status'] == 'OPEN' else ('reopen', 'false_positive', 'benign', 'true_positive'))], on=self.touch)
        self.who, self.notes, self.bad = Line(page.app.book.prefs.get('name', ''), hint='for example Ana', on=lambda t: self.touch()), Editor(3, 'For example: our own scanner, every night at 2', self.save), Note()
        self.notes.setFixedHeight(82)
        self.f = Field('Your verdict', self.what, ' ')
        self.go = Btn('Save the verdict', 'scale', 'primary', on=self.save)
        hbox((Text('Also written in its Slack thread and its ticket.', 'small'), 1), Btn('Cancel', on=self.dismiss), self.go, pad=(22, 12, 16, 13), parent=foot)
        for x in (head, box(self.f, Field('Your name', self.who), Field('Why', self.notes, 'Optional. The next person who sees something like it reads this.'), self.bad, gap=16, pad=(22, 18, 22, 18)), foot):
            self.lay.addWidget(x)
        self.touch()

    def touch(self):
        v = self.what.value()
        self.f.hint(self.WHAT[v][1] if v else ' ')
        self.go.setEnabled(bool(v and self.who.get()))

    def save(self):
        v, who, notes, app = self.what.value(), self.who.get(), self.notes.toPlainText().strip(), self.page.app
        if not v or not who:
            return
        app.set_pref('name', who)

        def done(m):
            app.toast(m)
            self.page.tell()
            self.dismiss()
        self.page.task(lambda: self.page.be.verdict(self.r['id'], v, who, notes), done, lambda m: self.bad.show_(m, 'bad'), self.go)


class TroubleshootPage(Page):
    name, wide = 'Troubleshoot', True
    about = 'Find out why something did not happen. Every test uses the accounts saved in n8n; nothing is created or posted.'
    TESTS = [('jira', 'jira', 'Jira', 'Signs in, finds the space and the issue type, rehearses a ticket without creating one', 'ticket'), ('slack', 'slack', 'Slack', 'Signs in, checks what the app may do and whether it is in the channel', 'hash'),
             ('intake', 'intake', 'Alerts from Wazuh', 'The webhook, its secret, the alert buffer, and when the last alert arrived', 'radar'), ('wazuh', 'wazuh', 'Blocking', 'Signs in to the Wazuh API with the saved account', 'shield-ban'),
             ('ti', 'ti', 'Threat intel', 'Every reputation service and its key', 'siren'), ('ai', 'ai', 'AI model', 'Asks the local model a short question; that can take a minute', 'brain-circuit')]

    def build(self):
        a = self.app
        self.actions.addWidget(Btn('Save report', 'file-down', on=a.save_report))
        self.actions.addWidget(Btn('Copy report', 'clipboard-list', on=a.copy_report))
        self.tabs = Segments([('test', 'Test a connection', 'plug-zap'), ('incident', 'One incident', 'user-search'), ('errors', 'What went wrong', 'list-x'), ('explain', 'Explain an error', 'circle-question-mark')], on=self.tab)
        self.p = {'test': box(gap=16), 'incident': box(gap=16), 'errors': box(gap=16), 'explain': box(gap=16)}
        self.add(hbox_w(self.tabs, None), *self.p.values())

        # 1. test a connection
        self.tests, self.on_, self.testing = {}, '', False
        g = Grid(cols=3, least=300, gap=(14, 14), even=True)
        for id, part, title, what, ic in self.TESTS:
            self.tests[id] = g.add(Choice(title, what, ic))
            self.tests[id].click(lambda id=id: self.test(id))
        self.t_pill, self.t_again = Pill('off', ''), Btn('Test again', 'refresh-cw', on=lambda: self.test(self.on_))
        self.t = Section(' ', aside=(self.t_pill,), hint='The test uses the accounts saved in n8n. Nothing was created or posted.', actions=(self.t_again,))
        self.t_note, self.t_steps = Text(''), Steps(a)
        self.t.add(self.t_note, self.t_steps)
        self.t.hide()
        fill_(self.p['test'], g, self.t)

        # 2. one incident
        self.ref = Combo(edit=True, hint='INC-12, KAN-5, 203.0.113.7 or a host name', enter=self.tell, pick=lambda i: self.tell())
        self.tell_b = Btn('Tell its story', 'user-search', 'primary', 'md', on=self.tell)
        s = Section('Why did this incident get no ticket, or no message?', 'Type an incident number (INC-12), a ticket key (KAN-5), an address or a host name, or pick one of the latest.')
        s.add(hbox((self.ref, 1), self.tell_b))
        self.s_note, self.s_pill, self.s_steps, self.refs = Note(), Pill('off', ''), Steps(a), []
        self.told = None
        self.s = Section(' ', aside=(self.s_pill,), hint='Each step as it happened. A step that failed says why, and what helps.',
                         actions=(Btn('Read it again', 'refresh-cw', on=self.tell), Btn('Give a verdict', 'scale', on=lambda: Verdict(self, self.told).open_())))
        self.s.add(self.s_steps)
        self.s.hide()
        self.s_empty = Section()
        self.s_empty.add(Empty('user-search', 'Pick an incident', 'You see every step it went through: the lookups, the AI, the decision, the Slack message and the ticket, and why one of them did not happen.'))
        fill_(self.p['incident'], s, self.s_note, self.s, self.s_empty)

        # 3. what went wrong
        self.hours = Combo([(1, 'the last hour'), (24, 'the last 24 hours'), (168, 'the last 7 days')], on=self.errors, small=True)
        self.hours.set(24)
        self.hours.setFixedWidth(160)
        self.e_b = Btn('Refresh', 'refresh-cw', on=self.errors)
        self.e = Section('What went wrong', 'Every error the pipeline, n8n, the services and the containers report, grouped.', aside=(self.hours, self.e_b), pad=False)
        self.e_table = Table([('', 18), ('What it means', 3.0), ('>Times', 50), ('Last time', 92), ('Now', 1.1)], 'Nothing went wrong.')
        self.e.add(8, self.e_table)
        self.e_why, self.rows_ = Explained(a), None
        self.e_card = Section()
        self.e_card.add(self.e_why)
        fill_(self.p['errors'], Split(box(self.e, None), box(self.e_card, None), 1.3, 1.0, 960))

        # 4. explain an error
        self.err = Editor(6, 'For example: The resource you are requesting could not be found', self.explain)
        x = Section('What does this error mean?', 'Paste any error message: from n8n, Slack, Jira, Wazuh or a log. It stays on this computer.', hint='Ctrl+Enter explains it, too.',
                    actions=(Btn('Clear', kind='ghost', on=lambda: (self.err.clear(), self.x.hide())), Btn('Explain it', 'circle-question-mark', 'primary', on=self.explain)))
        x.add(self.err)
        self.x_why = Explained(a)
        self.x = Section()
        self.x.add(self.x_why)
        self.x.hide()
        fill_(self.p['explain'], x, self.x)
        self.tab('test')

    def open(self, tab='', ref='', test='', **_):
        super().open()
        if self.bare:
            return
        if tab:
            self.tabs.set(tab)
            self.tab(tab)
        if ref:
            self.ref.put(ref)
            self.tell()
        if test:
            self.test(test)

    def mark(self):
        super().mark()
        for id, part, *_ in self.TESTS:
            self.tests[id].dot.set((self.app.part(part) or {}).get('state', 'unknown'))

    def tab(self, v):
        for k, w in self.p.items():
            vis(w, k == v)
        if v == 'incident' and not self.refs:
            self.task(lambda: self.be.latest_incidents(25), self.latest, lambda m: None)
        if v == 'errors' and self.rows_ is None:
            self.errors()
        if v == 'explain':
            self.err.setFocus()

    # 1
    def test(self, id):
        if self.testing:
            return
        self.testing, self.on_, w = True, id, self.tests[id]
        name = w.findChild(Text).text()
        w.i.set('loader-circle', turn=True)
        for k, x in self.tests.items():
            restyle(x, on=k == id)
        self.t.title.show_(f'Testing {name}…')
        self.t_pill.hide()
        self.t_note.show_('Going through it step by step, the way the pipeline does…')
        self.t_steps.show_([])
        self.t.foot.hide()
        self.t.show()

        def end(state, text, steps):
            self.testing = False
            w.i.set(next(x[4] for x in self.TESTS if x[0] == id), turn=False)
            self.t.title.show_(name)
            self.t_pill.set(state)
            self.t_note.show_(text)
            self.t_steps.show_(steps, lambda: self.test(id))
            self.t.foot.show()
            self.app.watch()
        self.task(lambda: (self.be, self.app.doctor.test(id))[1], lambda r: end(*r), lambda m: end('bad', m, []))

    # 2
    def latest(self, rows):
        self.refs = [r['ref'] for r in rows]
        self.ref.options([f"{r['ref']}   ·   {words(r['category'])}{' on ' + r['host'] if r['host'] else ''}   ·   {r['band'] or 'new'}{'   ·   ' + r['jira_key'] if r['jira_key'] else ''}   ·   {H.ago(r['at'])}" for r in rows])

    def tell(self):
        ref = self.ref.get().split('·')[0].strip()
        if not ref:
            return

        def done(r):
            self.told = r
            self.s_note.show_('')
            self.s_empty.hide()
            self.s.title.show_(r['title'])
            self.s_pill.set('wait' if r['status'] == 'OPEN' else 'ok', 'Open' if r['status'] == 'OPEN' else words(r['status']).capitalize())
            self.s_steps.show_(r['steps'], lambda: QTimer.singleShot(4000, self.tell), day)
            self.s.show()

        def fail(m):
            self.s.hide()
            self.s_note.show_(m, 'bad')
        self.task(lambda: (self.be, self.app.doctor.trace(ref))[1], done, fail, self.tell_b)

    # 3
    def errors(self):
        hours, a = self.hours.value(), self.app

        def work():
            self.be                                                        # noqa: B018 (says so when there is no installation)
            if a.look and a.look['docker'].get('containers'):
                a.doctor.scan_logs(a.look['docker']['containers'])
            return a.doctor.errors(hours)

        def done(rows):
            self.rows_ = rows
            self.e.about.show_(f"{H.plural(len(rows), 'different error')}, {sum(r['count'] for r in rows):,} in all. Click one to see what it means." if rows else 'Every error the pipeline, n8n, the services and the containers report, grouped.')
            cells = []
            for r in rows:
                quiet = r['why']['severity'] == 'info'
                w = QWidget()
                vbox(Elide(r['why']['title'], 'muted' if quiet else 'text', weight=400 if quiet else 500), Elide(r['source'], 'dim', 12), gap=0, parent=w)
                cells.append([state_icon(r['why']['severity']), w, Elide(f"{r['count']:,}", 'text', right=True), Elide(day(r['last']), 'muted', 12), Elide(r['state'], 'muted', 12, lines=2)])
            self.e_table.fill(cells, self.pick, 8)
            vis(self.e_card, bool(rows))
            if rows:
                self.pick(0)
        self.task(work, done, btn=self.e_b)

    def pick(self, i):
        for k, w in enumerate(self.e_table.list):
            w.on(k == i)
        r = self.rows_[i]
        fixes = ([(f"Try the {r['dead']} again now", 'requeue', r['stage'])] if r.get('stage') and r.get('dead') else []) + list(r['why']['fixes'])
        fixes += ([('Open the run in n8n', 'url', r['url'])] if r.get('url') else []) + ([(f"Story of {r['ref']}", 'story', r['ref'])] if r.get('ref') else []) + ([(f"Open {r['why']['page']}", 'page', r['why']['page'])] if r['why'].get('page') else [])
        self.e_why.show_(r['why'], fixes, r['text'], f"{H.plural(r['count'], 'time')}, first {day(r['first'])}, last {day(r['last'])}. {r['source']}.")

    # 4
    def explain(self):
        t = self.err.toPlainText().strip()
        if t:
            why = H.explain('any', t)
            self.x_why.show_(why, list(why['fixes']) + ([(f"Open {why['page']}", 'page', why['page'])] if why.get('page') else []))
            self.x.show()


def fill_(w, *items):
    for i in items:
        w.layout().addWidget(i)


__all__ = ['HealthPage', 'TicketsPage', 'TroubleshootPage', 'Head']
