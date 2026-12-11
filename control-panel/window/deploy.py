# -*- coding: utf-8 -*-
"""
deploy.py: the page "Deploy": one button puts the complete SOAR on this computer, and later repairs or updates it.

The work is done by soar_setup.py. This page asks for what only you know, shows how far it is, and says what it needs you for. A run goes on while you look at other pages.
"""
from __future__ import annotations

import threading
import time
from collections import deque

from PySide6.QtCore import QPoint, QRect, QRectF, Qt, QTimer
from PySide6.QtGui import QPainter, QPen
from PySide6.QtWidgets import QSizePolicy, QWidget

import soar_core as S
import soar_health as H
import soar_paths as P
import soar_setup as U

from .frame import Page, lasted
from .kit import (Bar, Btn, Console, Field, Grid, Head, Ico, Line, Link, Note, Numbered, Options, Row, Secret, Section, Text, Tint, Toggle, clear, copy_text, draw_icon, flow, hbox, line, spin, state_icon, vbox, vis)
from .look import font, look

TAKES = {'programs': 20, 'docker': 40, 'keys': 2, 'size': 5, 'images': 20, 'start': 60, 'account': 5, 'database': 8, 'workflows': 60, 'proof': 45, 'ai': 40}      # seconds, besides the downloads
PER_GB = 80                                                                # seconds for 1 GB with 100 Mbit/s
BY = {'Docker Desktop': 'programs', 'Node.js': 'programs', 'the containers': 'images'}      # the step that downloads it; everything else belongs to the AI
DOES = {'start': 'The containers are made new with the newest settings. n8n is away for about a minute; alerts wait in Wazuh meanwhile.',
        'database': 'The files in the folder sql are applied again. Your incidents and settings stay.',
        'workflows': 'The workflows are built anew from the files in this project. Your channels, spaces, accounts and settings stay.'}


class Inbox:
    """a run says things many times a second, from its own thread; they are shown ten times a second"""

    def __init__(self, bus, show):
        self.bus, self.show, self.lock, self.new = bus, show, threading.Lock(), []
        self.clock = QTimer(singleShot=True, interval=100)
        self.clock.timeout.connect(self.empty)

    def put(self, what, **data):
        with self.lock:
            first = not self.new
            if what == 'at' and self.new and self.new[-1][0] == 'at':       # only the newest counts
                self.new.pop()
            self.new.append((what, data))
        if first:
            self.bus.call.emit(self.clock.start)

    def empty(self):
        with self.lock:
            new, self.new = self.new, []
        for x in new:
            self.show(*x)


# ── the steps ────────────────────────────────────────────────────────────────
class Mark(QWidget):
    """the number of a step, or how it stands, and the line to the next one"""
    HOW = {'ok': ('check', 'ok'), 'run': ('loader-circle', 'brand'), 'you': ('triangle-alert', 'warn'), 'old': ('refresh-cw', 'brand'), 'lack': ('x', 'bad')}

    def __init__(self, n, last):
        super().__init__()
        self.n, self.last, self.s = n, last, 'wait'
        self.setFixedWidth(24)
        self.setMinimumHeight(24)
        self.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Expanding)

    def set(self, state):
        self.s = state
        spin().set(self, state == 'run')
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        name, c = self.HOW.get(self.s, ('', 'dim'))
        if not self.last:
            p.setPen(QPen(look.q('ok', .5) if self.s == 'ok' else look.q('border2'), 1))
            p.drawLine(QPoint(12, 29), QPoint(12, self.height()))
        p.setBrush(look.q(c, .12))
        p.setPen(QPen(look.q(c, .5), 1))
        p.drawEllipse(QRectF(.5, .5, 23, 23))
        if name:
            return draw_icon(p, name, 5, 5, 14, c, self.s == 'run')
        p.setPen(QPen(look.q(c), 1.6))
        if self.s == 'skip':
            return p.drawLine(QPoint(8, 12), QPoint(16, 12))
        p.setFont(font(12, 600))
        p.drawText(QRect(0, 0, 24, 24), Qt.AlignCenter, str(self.n))


class StepLine(QWidget):
    WORD = {'ok': 'done', 'run': 'being done', 'you': 'needs you', 'old': 'can be updated', 'lack': 'missing', 'skip': 'left out', 'wait': 'not done yet'}

    def __init__(self, n, title, about, last):
        super().__init__()
        self.about, self.state, self.mark = about, '', Mark(n, last)
        self.title, self.text, self.took = Text(title, 'strong'), Text(about, 'muted', select=True), Text('', 'dim', wrap=False)
        self.title.setFixedWidth(196)
        hbox(self.mark, vbox(3, self.title, None, gap=0), (vbox(3, self.text, 2 if last else 15, None, gap=0), 1), vbox(4, self.took, None, gap=0), gap=14, parent=self)
        self.show_('wait')

    def show_(self, state, text='', took=0):
        self.state = state
        self.mark.set(state)
        self.title.show_(self.title.text(), 'muted' if state == 'wait' else 'strong')
        self.text.show_(H.upper1(text) or self.about)
        self.took.show_(lasted(took) if took >= 1 else '')
        self.setAccessibleName(f'{self.title.text()}: {self.WORD[state]}')


# ── what only you know ───────────────────────────────────────────────────────
class Account(QWidget):
    """e-mail and password of n8n. new: of an account that is made now, not of one that is there"""

    def __init__(self, page, new, enter):
        super().__init__()
        self.page, self.new, self.tried = page, new, False
        self.mail, self.word = Line(page.want['email'], 'you@example.com', on=self.typed, enter=enter), Secret('Password', on=self.typed, enter=enter)
        self.m = Field('E-mail', self.mail, 'You sign in to n8n with it. It stays on this computer.' if new else '')
        self.p = Field('Password', self.word, 'At least 8 characters, with a capital letter and a number.' if new else 'It is used once and not kept.',
                       *((Btn('Generate', on=self.generate), Btn(icon='copy', tip='Copy the password', on=self.copy)) if new else ()))
        if new:
            self.word.setText(page.want['password'])
        vbox(Grid(self.m, self.p), parent=self)

    def generate(self):
        self.word.setText(U.new_password())
        self.word.reveal(True)
        self.p.hint('Save it now, for example in your password manager. This app does not keep it.', 'smalltext')

    def copy(self):
        if self.word.text():
            self.page.app.copy(self.word.text(), 'Password copied')

    def typed(self, _=''):
        if self.tried:
            self.check()

    def check(self):
        self.tried, p = True, self.word.text()
        bad = {self.m: U.mail_problem(self.mail.get()), self.p: U.password_problem(p) if self.new else '' if p else 'Type your password.'}
        for f, why in bad.items():
            f.w.bad(bool(why))
            f.hint(why or None, 'bad')
        return not any(bad.values())

    def values(self):
        return {'email': self.mail.get(), 'password': self.word.text()}

    def begin(self):
        (self.word if self.mail.get() else self.mail).setFocus()

    def empty(self):
        """the password was used, and is not needed any more"""
        self.tried = False
        self.word.clear()
        self.word.reveal(False)
        self.p.hint()


class Code(Field):
    """the second factor of an account"""

    def __init__(self, enter):
        self.line = Line(hint='123456', mono=True, enter=enter)
        super().__init__('Code from your authenticator app', self.line)
        self.setMaximumWidth(300)

    def check(self):
        ok = sum(c.isdigit() for c in self.line.get()) == 6
        self.line.bad(not ok)
        self.hint(None if ok else 'It has six digits.', 'bad')
        return ok

    def values(self):
        return {'code': self.line.get()}

    def begin(self):
        self.line.setFocus()


class Form(Section):
    """your account, the AI, and the terms of Docker: then one button"""

    def __init__(self, page):
        self.page, self.chosen, self.before = page, False, False
        self.back, self.btn = Btn('Not now', kind='ghost', on=lambda: page.add_ai(False)), Btn('Deploy everything', 'rocket', 'primary', 'md', on=page.deploy)
        super().__init__('Deploy the SOAR on this computer', ' ', hint=' ', actions=(self.back, self.btn))
        self.account = Account(page, True, page.deploy)
        self.a = QWidget()
        vbox(Head('Your account in n8n', 'n8n is the program the workflows run in. This app makes the account for you, on this computer only, and works with a key of its own afterwards. Is there an account already? Then type that one.'),
             self.account, line(), gap=14, parent=self.a)
        self.ram, self.models = Text('', 'small'), QWidget()
        self.ai = Options([('both', 'Two models', ' '), ('small', 'One small model', ' '), ('none', 'Without AI', ' ')], on=lambda v: self.size())
        self.warn = Note()
        self.terms = Toggle('I accept the terms of Docker Desktop', 'It is free for personal use, for education, and for companies with fewer than 250 people and less than 10 million dollars of revenue a year; others need a subscription. '
                                                                    'Without this, Docker Desktop asks you itself when it starts for the first time.')
        self.t = QWidget()
        vbox(line(), Head('Docker Desktop', 'The program the containers run in. It is not on this computer yet, so it is downloaded from Docker and installed.'), self.terms,
             hbox(46, Link('Read the terms', lambda: page.app.open_url(U.DOCKER_TERMS)), None, gap=0), gap=14, parent=self.t)
        vbox(vbox(Text('AI triage', 'strong'), self.ram, gap=2), self.ai, gap=14, parent=self.models)
        self.add(self.a, self.models, self.warn, self.t)
        self.warn.show_('')

    def fill(self, d):
        new, kept, seed, again = d['new'], d['noted'].get('chosen') or {}, d['seed'], bool(d['noted'].get('running'))
        self.before = d['before'] and not again
        self.title.show_('Add AI triage' if not new else 'Go on with the setup' if again else 'Use the SOAR that is on this computer' if self.before else 'Deploy the SOAR on this computer')
        self.about.show_('What is missing is downloaded and switched on. Everything else stays as it is.' if not new
                         else 'It was not finished. What is done stays, and it goes on from there.' + (' Type your password again: it is never written down.' if not self.account.word.text() else '') if again
                         else 'Docker still has the data of one from before: its incidents, settings and accounts stay. Sign in with your n8n account, and the button does the rest.' if self.before
                         else 'Fill this in and press the button. The rest happens by itself: it takes 15 to 40 minutes, mostly for the downloads, and asks you only when this computer needs your permission.')
        self.btn.setText('Add it' if not new else 'Go on' if again or self.before else 'Deploy everything')
        vis(self.a, new)
        vis(self.models, not self.before)                                  # it has its own models
        vis(self.t, new and d['docker'])
        vis(self.back, not new)
        vis(self.ai.o[2], new)
        self.ram.show_(f"A model on this computer reads the incidents that need a look; nothing goes to a cloud. This computer has {d['ram']:.0f} GB of memory.")
        for o, about in zip(self.ai.o, (f"{seed['triage']} reads the incidents, and {seed['fast']} writes the SOC reports. The best results. For computers with 24 GB of memory or more.",
                                        f"{seed['fast']} does both. It is lighter and quicker, and understands a little less. From 12 GB of memory on.",
                                        'Rules and threat intelligence rate the incidents. You can add the AI here at any time.')):
            gb = sum(g for w, g in d['loads'].get(o.value, ()) if w not in BY)
            o.show_(about + (f' {U.size_of(gb)} to download.' if gb else ''), 'Best for this computer' if o.value == d['best'] else '')
        if not self.chosen or not new and self.ai.get() == 'none':         # later looks leave alone what you chose and typed
            self.chosen = True
            self.ai.set(new and kept.get('ai') or (d['best'] if new or d['best'] != 'none' else 'small'))
            self.terms.set(bool(kept.get('licence')))
            if kept.get('email') and not self.account.mail.get():
                self.account.mail.setText(kept['email'])
        self.size()

    def size(self):
        """what your choice downloads, and whether this computer can carry it"""
        d, ai = self.page.data, 'none' if self.before else self.ai.get()
        if not d or ai not in d['loads']:
            return
        loads, short, order = d['loads'][ai], d['short'][ai], ('none', 'small', 'both')
        gb, models = sum(g for _, g in loads), sum(g for w, g in loads if w.startswith('the model'))
        what = [f'{w} {U.size_of(g)}' for w, g in loads if not w.startswith('the model')] + ([f'the AI {U.size_of(models)}'] if models else [])
        self.hint(f'{U.size_of(gb)} to download ({", ".join(what)}): about {H.plural(max(1, round(gb * PER_GB / 60)), "minute")} with 100 Mbit/s.' if loads else 'Nothing has to be downloaded.')
        self.warn.show_(short + (' Free some space first.' if ai == 'none' else ' Free some space first, or choose less.') if short else 'This computer is small for that: the model may be very slow, or not start at all.' if order.index(ai) > order.index(d['best']) else '', 'warn')

    def values(self):
        return dict(self.account.values() if self.page.data['new'] else {}, ai='' if self.before else self.ai.get(), licence=self.terms.on())


# ── it needs you ─────────────────────────────────────────────────────────────
class Problem(Tint):
    """what is wrong, what to do, the fields to fill in, and the buttons that go on"""

    def __init__(self, page):
        super().__init__('warn', 12)
        self.page, self.stop, self.fields, self.lay = page, None, None, vbox(gap=14, pad=(20, 17, 22, 19), parent=self)

    def show_(self, stop, waits=False):
        """-> is it another one than before? What you are typing stays"""
        if stop is self.stop:
            return False
        self.stop, self.fields, app = stop, None, self.page.app
        clear(self.lay)
        self.lay.addLayout(hbox(vbox(1, state_icon('warn', 20), None, gap=0), (vbox(Text(stop.title, 'h2', select=True), *([Text(stop.text, 'muted', select=True)] if stop.text else []), gap=4), 1), gap=12))
        body = vbox(gap=14, pad=(32, 0, 0, 0))
        if stop.do:
            body.addWidget(Numbered(stop.do))
        if stop.command:
            body.addLayout(hbox((Text(stop.command, 'said', select=True), 1), vbox(Btn('Copy', 'copy', on=lambda: app.copy(stop.command, 'Command copied')), None, gap=0), gap=8))
        if stop.ask:
            first = lambda: self.answer(stop.answers[0][1])
            self.fields = Code(first) if stop.ask == 'code' else Account(self.page, stop.ask == 'account', first)
            body.addWidget(self.fields)
        if stop.said:
            body.addLayout(vbox(Text('What it said:', 'small'), Text(stop.said, 'said', select=True), gap=5))
        bs = [Btn(label, kind='outline' if i else 'primary', on=lambda y=yes: self.answer(y)) for i, (label, yes) in enumerate(stop.answers)]
        bs += [Btn(stop.link[0], out=True, on=lambda: app.open_url(stop.link[1]))] if stop.link else []
        bs += [Btn(f'Open the page {stop.page}', 'arrow-right', on=lambda: app.show(stop.page))] if stop.page else []
        if bs:
            body.addWidget(flow(*bs))
        if waits:
            i = Ico('loader-circle', 15, 'wait')
            i.set(turn=True)
            body.addLayout(hbox(i, (Text('Waiting for that. It goes on by itself.', 'muted'), 1), gap=9))
        self.lay.addLayout(body)
        return True

    def answer(self, yes):
        if self.fields and yes != 'forgot':
            if not self.fields.check():
                return
            self.page.want.update(self.fields.values())
        self.page.start(yes)


# ── the page ─────────────────────────────────────────────────────────────────
class DeployPage(Page):
    name, early, alone = 'Deploy', True, True
    about = 'One button puts the complete SOAR on this computer: the programs it needs, the containers, the database, your n8n account, the workflows and the AI. Press it again at any time: it repairs or updates what is not right, and leaves the rest alone.'

    def build(self):
        self.want = {'email': '', 'password': '', 'code': '', 'ai': '', 'licence': False}
        self.run, self.stop, self.held, self.after, self.next, self.adding = None, None, None, '', None, False      # stop: what ended it, held: what it waits for, after: done or stopped, next: the answer it starts again with
        self.record, self.spent, self.took, self.t0, self.at, self.since, self.cost, self.gb, self.done, self.part = deque(maxlen=4000), 0.0, 0.0, 0.0, '', 0.0, {}, {}, set(), [0.0, 0.0, 0.0]      # spent: with the stops on the way
        self.inbox = Inbox(self.app.bus, self.heard)
        self.again = Btn('Check again', 'refresh-cw', on=self.look_again)
        self.actions.addWidget(self.again)
        # while it works
        self.halt_b, self.bar, self.live, self.clock = Btn('Stop', 'circle-stop', on=self.halt), Bar('brand'), Text(' '), Text('', 'dim', wrap=False)
        self.now = Section('Deploying the SOAR', ' ', aside=(self.halt_b,), hint='You can do something else meanwhile, also on other pages of this app.' + (' The computer stays awake until this is done.' if U.keeps_awake() else ''))
        self.now.add(vbox(self.bar, hbox((self.live, 1), vbox(self.clock, None, gap=0), gap=14), gap=11))
        self.tick = QTimer(self, interval=1000)
        self.tick.timeout.connect(self.count)
        # when it does not
        self.problem, self.form = Problem(self), Form(self)
        self.state, self.icon, self.st, self.sa = Section(), Ico(size=26), Text('', 'h2'), Text('', 'muted')
        self.n8n, self.ai_b, self.go = Btn('Open n8n', out=True, on=lambda: self.app.open_url('/')), Btn('Add AI triage', 'brain-circuit', on=self.add_ai), Btn('Repair', 'play', 'primary', 'md', on=self.repair)
        self.state.add(hbox(vbox(1, self.icon, None, gap=0), (vbox(self.st, self.sa, gap=4), 1), vbox(hbox(self.n8n, self.ai_b, self.go), None, gap=0), gap=15))
        self.rest, self.rows, self.asleep = Section('What comes next', 'The SOAR runs. These parts need something that only you have.', pad=False), vbox(gap=0), Note()
        self.rest.add(12, self.rows)
        # the steps
        self.show_b, self.copy_b = Btn('Show the record', 'square-terminal', 'ghost', on=self.show_record), Btn('Copy it', 'copy', 'ghost', on=self.copy_record)
        self.way = Section('Step by step', ' ', hint=f'Everything it does is written down, without passwords: {U.Setup.log_file()}', actions=(self.show_b, self.copy_b))
        self.lines = {id: StepLine(i + 1, title, about, i == len(U.STEPS) - 1) for i, (id, title, about, _) in enumerate(U.STEPS)}
        self.console = Console(15)
        self.console.setMaximumBlockCount(4000)
        self.way.add(vbox(*self.lines.values(), gap=0), self.console)
        self.console.hide()
        self.add(self.now, self.problem, self.form, self.state, self.asleep, self.rest, self.way)
        self.draw()

    # ── how it is ──
    def load(self):
        s = U.Setup(self.be)
        d = s.look()
        state = {x['id']: x['state'] for x in d['steps']}
        d.update(seed=s.seed(), best=U.best_ai(), ram=U.memory() / 2 ** 30, docker=U.IS_WIN and not P.program('docker'), asleep=U.starts_with_windows() is False, loads={}, short={}, next=[])
        if d['new'] or state['ai'] == 'skip':
            d['loads'] = {ai: s.downloads(ai) for ai in ('both', 'small', 'none')}
            d['short'] = {ai: U.short_of(x) for ai, x in d['loads'].items()}
        if state['workflows'] in ('ok', 'old'):
            try:
                d['next'] = s.next_steps()
            except S.UserError:                                            # busy: it is only a list of hints
                pass
        return d

    def reload(self):
        if not self.app.deploying:
            super().reload()

    def look_again(self):
        self.stop, self.after = None, ''
        self.reload()

    def fill(self, d):
        self.data = d
        if not self.app.deploying:                                         # it can have been started meanwhile
            for x in d['steps']:
                self.lines[x['id']].show_({'todo': 'wait' if d['new'] else 'lack'}.get(x['state'], x['state']), x['text'])
            self.draw()

    def draw(self):
        """the one card on top that fits, and what belongs to it"""
        d, run = self.data, self.app.deploying
        ask = self.held or self.stop or (d['stop'] if d and not run else None)
        form = bool(d) and not run and not ask and (d['new'] or self.adding)
        rest = bool(d) and not run and not ask and not form
        other = bool(ask) and self.problem.show_(ask, bool(self.held))
        if self.stop and self.stop.step:
            self.lines[self.stop.step].show_('you', self.stop.title)
        if form:
            self.form.fill(d)
        for w, on in ((self.now, run), (self.problem, ask), (self.form, form), (self.state, not run and not ask and not form), (self.again, not run)):
            vis(w, bool(on))
        if not run and not ask and not form:
            self.summary(d)
        vis(self.rest, rest and d['done'] and bool(d['next']) and (self.after == 'done' or not all(x['done'] for x in d['next'])))
        self.asleep.show_('Docker Desktop does not start by itself when you sign in to this computer, and without it the SOAR does not run. Switch it on there: Settings → General → "Start Docker Desktop when you sign in to your computer".'
                          if rest and d['done'] and d['asleep'] else '')
        self.tally()
        if other:
            self.verticalScrollBar().setValue(0)
            if self.problem.fields and self.isVisible():
                self.problem.fields.begin()
        self.app.needs_you = bool(ask)
        self.app.show_state()

    def tally(self):
        n = sum(x.state in ('ok', 'skip', 'old') for x in self.lines.values())
        self.way.about.show_(f'{n} of {len(U.STEPS)} are done.' + ('' if n == len(U.STEPS) else ' What is already there is left as it is.'))

    def summary(self, d):
        """a word about the installation, and the button that makes it whole"""
        for b in (self.n8n, self.ai_b, self.go):
            vis(b, False)
        if not d:
            self.icon.set('loader-circle', 'wait', True)
            self.st.show_('Looking at this computer…')
            return self.sa.show_('This takes a few seconds and changes nothing.')
        old, lack, begun = d['update'], not d['done'], self.after == 'stopped' or bool(d['noted'].get('running'))
        self.icon.state('warn' if lack else 'info' if old else 'ok')
        if lack:
            self.st.show_('Stopped' if self.after == 'stopped' else 'The setup is not finished yet' if begun else 'Something is missing, or does not run')
            self.sa.show_('What is done stays, and it goes on from there.' if begun else 'The button does what is missing, and leaves the rest as it is.')
        elif old:
            self.st.show_('An update is ready')
            self.sa.show_('The files of this project are newer than what runs here. Your data and settings stay.')
        elif self.after == 'done':
            self.st.show_('The SOAR is ready')
            self.sa.show_((f'It took {lasted(round(self.took))}. ' if self.took > 5 else '') + 'Everything is in place and runs. You need n8n itself only to look at the workflows: sign in there with your e-mail and password.')
        else:
            self.st.show_('The SOAR is complete on this computer')
            self.sa.show_('Everything is in place and runs.')
        self.go.setText('Go on' if lack and begun else 'Repair' if lack else 'Update now')
        self.go.i = 'play' if lack else 'refresh-cw'
        vis(self.go, lack or old)
        vis(self.ai_b, not lack and bool(d['loads']))
        vis(self.n8n, not lack)
        clear(self.rows)
        for i, x in enumerate(d['next']):
            r, t, first = Row(i == len(d['next']) - 1), Text(x['title'], 'strong'), all(y['done'] for y in d['next'][:i])
            t.setFixedWidth(228)
            hbox(state_icon('ok' if x['done'] else 'optional', 18), t, (Text(x['text'], 'muted'), 1), Btn('Open' if x['done'] else 'Set up', kind='ghost' if x['done'] else 'primary' if first else 'outline', size='xs', on=lambda p=x['page']: self.app.show(p)),
                 gap=13, pad=(20, 11, 16, 11), parent=r)
            self.rows.addWidget(r)

    # ── the buttons ──
    def add_ai(self, on=True):
        self.adding = on
        self.draw()

    def deploy(self):
        """the button of the form"""
        if self.app.deploying or self.data['new'] and not self.form.account.check():
            return
        v = self.form.values()
        short = self.data['short'].get(v['ai'] or 'none')
        if short and not self.ask('There is not enough space on the disk', short + ' It would stop in the middle and ask you to free some.', 'Try it anyway'):
            return
        self.want.update(v)
        self.start('', 'Deploying the SOAR' if self.data['new'] else 'Adding AI triage')

    def repair(self):
        d = self.data
        old = [DOES[x['id']] for x in d['steps'] if x['state'] == 'old' and x['id'] in DOES]
        if not old or self.ask('Update the SOAR now?', '\n\n'.join(old), 'Update now'):
            self.want['ai'] = ''                                           # the models stay as they are
            self.start('', 'Updating the SOAR' if d['done'] else 'Repairing the SOAR')

    def halt(self):
        if self.app.deploying:
            self.halt_b.set_busy(True)
            self.live.show_('Stopping…')
            self.app.deploying.halt.set()

    # ── a run ──
    def start(self, yes='', title=''):
        """yes: what you have just allowed"""
        if self.app.deploying:                                             # it waits for you: that run ends, and the next one starts with your answer
            self.next = yes
            return self.app.deploying.halt.set()
        if yes in ('take_over', 'small_ai'):                               # an installation from before has its own models
            self.want['ai'] = 'small' if yes == 'small_ai' else ''
        if title or yes == 'take_over':
            self.now.title.show_(title or 'Moving the SOAR to this folder')
        setup = self.run = U.Setup(self.be, dict(self.want, yes=(yes,) if yes else ()), self.inbox.put)
        self.stop, self.held, self.after, self.next, self.t0, self.since, self.at, self.done = None, None, '', None, time.time(), time.time(), '', set()
        state, self.gb = {x['id']: x['state'] for x in self.data['steps']}, {}
        for what, gb in self.data['loads'].get(self.want['ai'] or 'none', ()):
            self.gb[BY.get(what, 'ai')] = self.gb.get(BY.get(what, 'ai'), 0) + gb
        self.cost = {id: 1 if state[id] in ('ok', 'skip') else TAKES[id] + self.gb.get(id, 0) * PER_GB for id in self.lines}
        self.bar.set(0)
        self.live.show_('Looking…')
        self.halt_b.set_busy(False)
        for x in self.lines.values():
            x.show_('wait')

        def work():
            try:
                setup.go()
                return 'done'
            except U.Halted:
                return 'stopped'
            except U.Stop as e:
                return e
            except S.UserError as e:                                       # something else is being changed just now
                return U.Stop('It cannot begin yet', str(e))
        self.app.works(setup)
        self.tick.start()
        self.count()
        self.draw()
        self.verticalScrollBar().setValue(0)
        self.app.task(work, self.ended, lambda m: self.ended(U.Stop('Something unexpected happened', m)))

    def heard(self, what, d):
        """what the run says"""
        if what == 'log':
            self.record.append(d['text'])
            if not self.console.isHidden():
                self.console.appendPlainText(d['text'])
        elif what == 'step':
            run = d['state'] == 'run'
            self.lines[d['id']].show_({'todo': 'wait'}.get(d['state'], d['state']), '' if run else d['text'], d['took'])
            if run:
                self.at, self.since, self.part = d['id'], time.time(), [0.0, 0.0, 0.0]      # part: what the files before this one had, what this one has, how far the step is
                self.now.about.show_(f'Step {list(self.lines).index(self.at) + 1} of {len(self.lines)}: {U.TITLE[self.at]}')
                self.live.show_(d['text'])
            elif d['state'] in ('ok', 'skip'):
                self.done.add(d['id'])
            self.tally()
            self.move()
        elif what == 'at':
            if not self.halt_b.busy:
                self.live.show_(d['text'])
            if d['total']:
                before, last, _ = self.part
                if d['done'] < last:                                       # the next file of this step
                    before += last
                self.part = [before, d['done'], min(1.0, (before + d['done']) / max(d['total'], self.gb.get(self.at, 0) * U.GB if self.at in ('programs', 'ai') else 0))]
                self.move()
        elif what == 'hold':
            self.held = d['stop']
            self.lines[d['id']].show_(*(('you', self.held.title) if self.held else ('run',)))
            if self.held:
                self.live.show_('It waits for you.')
                self.app.notify('The setup needs you', self.held.title, 'warn')
            self.draw()

    def move(self):
        """the bar: a step counts as much as it takes"""
        here = self.cost.get(self.at, 0) * self.part[2] if self.at not in self.done else 0
        self.bar.set(max(self.bar.v, (sum(self.cost[x] for x in self.done) + here) / max(1, sum(self.cost.values()))))

    def count(self):
        """every second"""
        self.clock.show_(U.for_how_long(self.spent + time.time() - self.t0))
        if self.at and not self.part[1]:                                   # this step does not say how far it is
            self.part[2] = min(.9, (time.time() - self.since) / self.cost[self.at])
            self.move()

    def ended(self, r):
        self.inbox.empty()
        self.tick.stop()
        self.spent += time.time() - self.t0
        self.halt_b.set_busy(False)
        self.held, self.want['code'] = None, ''
        if r == 'stopped' and self.next is not None:
            self.app.deploying = None
            return self.start(self.next)
        self.after, self.stop = (r, None) if isinstance(r, str) else ('', r)
        d = self.data                                                      # until the next look is ready
        d.update(new=not self.be.api_key(), before=False, noted=self.run.noted(), stop=None)
        if r == 'done':
            d.update(done=True, update=False, steps=[dict(x, state=self.lines[x['id']].state) for x in d['steps']])
            self.adding, self.took, self.spent = False, self.spent, 0.0
            self.want.update(password='', ai='')
            self.form.account.empty()
            self.app.notify('The SOAR is ready', 'Everything is in place and runs.', 'ok')
        elif self.stop:
            self.app.notify('The setup needs you', self.stop.title, 'warn')
        self.app.works(None)
        self.draw()
        self.reload()

    # ── the record ──
    def show_record(self):
        on = self.console.isHidden()
        if on:
            self.console.setPlainText('\n'.join(self.record or self.from_file().splitlines()[-600:]) or 'Nothing yet.')
            b = self.console.verticalScrollBar()
            b.setValue(b.maximum())
        vis(self.console, on)
        self.show_b.setText('Hide the record' if on else 'Show the record')

    @staticmethod
    def from_file():
        try:
            return U.Setup.log_file().read_text(encoding='utf-8', errors='replace')
        except OSError:
            return ''

    def copy_record(self):
        t = self.from_file()
        if t:
            copy_text(t)
        self.app.toast(*(('The record is on the clipboard', 'ok', 'It contains no passwords and no keys.', 5) if t else ('There is no record yet', 'info')))


__all__ = ['DeployPage']
