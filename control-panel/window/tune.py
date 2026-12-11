# -*- coding: utf-8 -*-
"""
tune.py: what you tune once the pipeline runs: Networks, AI, Pipeline, All settings.
"""
from __future__ import annotations

import json
import re

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QFrame, QScrollArea, QWidget

from .frame import Page
from .kit import (Btn, CfgForm, CfgSection, Check, Combo, Editor, Elide, Empty, Field, Grid, Line, Note, Pill, Row, Section, Split, Table, Text, Toggle, box, clear, hbox, line, vbox, vis)


# ── Networks ─────────────────────────────────────────────────────────────────
class Editable(Section):
    """a list with a tick in front of every line, a button that removes the ticked ones, and a line that adds one"""
    SHORT = 8

    def __init__(self, page, title, about, cols, fields, add, remove, empty, hint='', find=False):
        self.page, self.cols, self.add_, self.remove_, self.rows, self.on_, self.full, self.ticks = page, cols, add, remove, [], set(), False, {}
        self.rm = Btn('Remove', 'trash-2', on=self.drop)
        self.q = Line(hint='Find…', small=True, search=True, on=lambda t: self.draw())
        self.q.setFixedWidth(190)
        super().__init__(title, about, aside=(self.q, self.rm), pad=False)
        self.table = Table([('', 18)] + [(c[1], c[2]) for c in cols], empty, rounded=False)
        self.more = Btn('', kind='ghost', size='xs', on=self.flip)
        foot = QFrame()
        foot.setProperty('kind', 'foot')
        self.w, parts = [], []
        for label, ph, width, start in fields:
            w = Line(start, ph, enter=self.put)
            f = Field(label, w)
            if width:
                f.setFixedWidth(width)
            self.w.append((w, start))
            parts.append(f if width else (f, 1))
        self.plus = Btn('Add', 'plus', 'primary', 'md', on=self.put)
        self.bad = Text(hint, 'small')
        self.base = hint
        vis(self.bad, bool(hint))
        vbox(hbox(*parts, vbox(None, self.plus, gap=0), gap=12), self.bad, gap=8, pad=(20, 13, 16, 15), parent=foot)
        self.add(10, self.table, hbox(None, self.more, None, pad=(0, 5, 0, 5)), foot)
        self.find_ = find
        self.rm.hide()

    def show_(self, rows):
        self.rows = rows
        self.on_ &= {r[0] for r in rows}
        self.draw()

    def draw(self):
        q = self.q.get().lower()
        hit = [r for r in self.rows if not q or q in ' '.join(map(str, r)).lower()]
        self.ticks = {}
        cells = []
        for r in hit if self.full else hit[:self.SHORT]:
            c = self.ticks[r[0]] = Check(r[0] in self.on_)
            c.setAccessibleName('Select ' + str(r[0]))
            c.toggled.connect(lambda v, k=r[0]: self.tick(k, v))
            cells.append([c, Elide(r[0], 'text', 12, mono=True), *(Elide(x, 'muted') for x in r[1:])])
        self.table.fill(cells, v=6)
        vis(self.more, len(hit) > self.SHORT)
        self.more.setText('Show fewer' if self.full else f'Show all {len(hit):,}')
        self.more.updateGeometry()
        vis(self.q, self.find_ and len(self.rows) > self.SHORT)
        self.tick()

    def flip(self):
        self.full = not self.full
        self.draw()

    def tick(self, k=None, v=False):
        if k is not None:
            self.on_.add(k) if v else self.on_.discard(k)
        vis(self.rm, bool(self.on_))
        self.rm.setText(f'Remove {len(self.on_)}')
        self.rm.updateGeometry()

    def drop(self):
        ids = sorted(self.on_)
        if self.page.ask(f'Remove {ids[0]}?' if len(ids) == 1 else f'Remove {len(ids)} entries?', '', 'Remove', True):
            self.page.task(lambda: self.remove_(ids), lambda m: (self.on_.clear(), self.page.app.toast(m), self.page.reload()), btn=self.rm)

    def put(self):
        v = [w.get() for w, _ in self.w]
        if not v[0]:
            return self.w[0][0].setFocus()

        def done(m):
            for w, start in self.w:
                w.setText(start)
            self.say(self.base, 'small')
            self.page.app.toast(m)
            self.page.reload()
        self.page.task(lambda: self.add_(*v), done, lambda m: self.say(m, 'bad'), self.plus)

    def say(self, t, kind):
        self.bad.show_(t, kind)
        vis(self.bad, bool(t))


class NetworksPage(Page):
    name = 'Networks'
    about = 'Which addresses are yours, which may never be blocked, and which hosts matter most.'

    def build(self):
        be = self.be
        self.nets = Editable(self, 'Your internal networks', 'Treated as yours: never sent to threat-intel services and never proposed for blocking. The addresses of the Wazuh agents are learned by themselves.',
                             [('cidr', 'Network', 1.3), ('note', 'Note', 1.8), ('source', 'Source', 1.0), ('seen', 'Last seen', 130)], [('Network', '192.168.1.0/24', 210, ''), ('Note', 'office LAN', 0, '')],
                             be.add_network, be.remove_networks, 'None yet.', 'Examples: 10.0.0.0/8, 192.168.1.0/24, or a single address like 10.1.2.3', True)
        self.allow = Editable(self, 'Never block these', 'Your own scanners, gateways, VPN exits or partners: the pipeline never proposes blocking them.', [('ip', 'Address or network', 1.0), ('reason', 'Why', 2.4)],
                              [('Address', '203.0.113.10', 210, ''), ('Why', 'vulnerability scanner', 0, '')], be.add_allow, be.remove_allow, 'Nobody is on this list.')
        self.hosts = Editable(self, 'Important hosts', 'Hosts whose name starts with one of these words get extra risk points, so incidents on them reach Slack and Jira sooner.', [('prefix', 'Name starts with', 1.0), ('weight', 'Extra risk', 90), ('note', 'Note', 2.0)],
                              [('Name starts with', 'db', 180, ''), ('Extra risk (0–20)', '', 130, '10'), ('Note', 'customer database', 0, '')], be.add_asset, be.remove_assets, 'No host is more important than the others.')
        self.opt = CfgSection(self, 'Options', [{'key': 'internal_domains', 'label': 'Your own domain names', 'wide': True, 'hint': 'Names that end like one of these are yours: threat-intel services are never asked about them. Add your own, separated by commas, for example mycompany.com.'},
                                                {'key': 'learn_agent_ips', 'label': "Learn each Wazuh agent's address as internal", 'kind': 'bool'},
                                                {'key': 'lab_testnets_public', 'label': 'Lab mode: treat the documentation test ranges as public', 'kind': 'bool', 'hint': '192.0.2.0/24, 198.51.100.0/24 and 203.0.113.0/24. Only for testing with simulated alerts; switch it off for real use.'}])
        self.add(self.nets, self.allow, self.hosts, self.opt)

    def load(self):
        return self.be.networks_state()

    def fill(self, d):
        self.nets.show_([(r['cidr'], r['note'], 'learned from Wazuh' if r['source'] == 'wazuh-agent' else 'added by you', r['last_seen']) for r in d['internal']])
        self.allow.show_([(r['ip'], r['reason']) for r in d['allow']])
        self.hosts.show_([(r['prefix'], r['weight'], r['note']) for r in d['assets']])
        self.opt.form.load(d['cfg'])


# ── AI ───────────────────────────────────────────────────────────────────────
class AiPage(Page):
    name = 'AI'
    about = 'The local AI model that reads every incident and gives its opinion. Everything stays on this computer.'
    ROLES = [('triage', 'Triage model', 'Reads every incident and gives the verdict.'), ('fast', 'Report reader', 'Reads the alerts of a SOC report, part by part. A small, quick model is right: it does this several times per report.'), ('deep', 'Report writer', 'Writes the SOC report from the notes of the reader.')]

    def build(self):
        self.have = None
        self.p, self.on_ = Pill(), Toggle('Let the AI read incidents', 'Switched off, the rules decide alone, and faster.', change=lambda v: self.touch())
        self.form = CfgForm([
            {'key': 'v2_ai_mode', 'label': 'What the AI may do', 'kind': 'choice', 'wide': True, 'choices': [('shadow', 'Advise only: it records its verdict and never changes a decision'), ('escalate', 'Escalate: it may raise an incident to a higher band'),
                                                                                                            ('earned', 'Earned: it may also lower bands for rules where it proved reliable')]},
            {'key': 'ai_triage_scope', 'label': 'Which incidents', 'kind': 'choice', 'wide': True, 'choices': [('all', 'Every incident, low-risk ones in the background'), ('worthy', 'Only the ones worth it: higher risk, privileges, system changes')]},
            {'key': 'v2_ai_max_wait_sec', 'label': 'Wait for the AI', 'kind': 'int', 'min': 10, 'max': 3600, 'unit': 'seconds at most', 'hint': 'After this an incident is decided without the AI, which finishes in the background.'},
            {'key': 'ai_background_max_age_min', 'label': 'Drop background work older than', 'kind': 'int', 'min': 5, 'max': 10080, 'unit': 'minutes'}])
        self.form.changed.connect(self.touch)
        self.save1 = Btn('Save', kind='primary', on=lambda: self.save(self.save1))
        self.a = Section('AI triage', aside=(self.p,), hint='Used from the next incident on.', actions=(self.save1,))
        self.a.add(self.on_, line(), self.form)
        self.url, self.n = Line(mono=True, on=lambda t: self.touch()), Note()
        self.list_b, self.start_b, self.save2 = Btn('Test and list models', 'list-checks', size='md', on=self.models), Btn('Start Ollama', 'play', on=lambda: self.app.fix('ollama', '', self.start_b, self.models)), Btn('Save', kind='primary', on=lambda: self.save(self.save2))
        self.m = Section('The model', 'Ollama runs on this computer, outside Docker. n8n reaches it at host.docker.internal.', hint='A model needs about its own size in free memory.',
                         actions=(Btn('Get more models', out=True, on=lambda: self.app.open_url('https://ollama.com/library')), self.save2))
        self.m.add(Field('Ollama address, as n8n sees it', self.url, '', self.list_b))
        self.w = {}
        for role, label, hint in self.ROLES:
            c, t = Combo(edit=True, on=self.touch), Toggle('In use', on=True, change=lambda v: self.touch())
            f = Field(label, c, hint)
            t.setFixedWidth(110)
            r = box(line(), hbox((f, 1), vbox(25, t, None, gap=0), gap=22), gap=16)
            self.w[role] = (c, t, f, r)
            self.m.add(r)
        self.m.add(self.n, hbox(self.start_b, None))
        self.start_b.hide()
        self.add(self.a, self.m)

    def load(self):
        return self.be.ai_state()

    def fill(self, d):
        self.p.set('ok' if d['triage_on'] else 'off', 'On' if d['triage_on'] else 'Off')
        self.on_.set(d['triage_on'])
        self.form.load(d['cfg'])
        self.url.setText(d['models'][0]['base_url'] if d['models'] else 'http://host.docker.internal:11434')
        rows = {m['role']: m for m in d['models']}
        for role, (c, t, f, r) in self.w.items():
            vis(r, role in rows)
            if role in rows:
                c.put(rows[role]['model'])
                t.set(rows[role]['enabled'])
        self.touch()
        if self.have is None:
            self.have = []
            self.models()

    def now(self):
        return [{'role': m['role'], 'model': self.w[m['role']][0].get(), 'enabled': self.w[m['role']][1].on(), 'base_url': self.url.get()} for m in self.data['models'] if m['role'] in self.w]

    def touch(self):
        if not self.data:
            return
        d = self.data
        one = self.on_.on() != d['triage_on'] or bool(self.form.changes())
        two = any(n['model'] != m['model'] or n['enabled'] != bool(m['enabled']) or n['base_url'] != m['base_url'] for n, m in zip(self.now(), [x for x in d['models'] if x['role'] in self.w]))
        self.save1.setEnabled(one and getattr(self.form, 'ok', True))
        self.save2.setEnabled(two)
        self.a.hint('Unsaved changes' if one else 'Used from the next incident on.', one)
        self.m.hint('Unsaved changes' if two else 'A model needs about its own size in free memory.', two)
        for role, (c, t, f, _) in self.w.items():
            miss = bool(self.have) and t.on() and c.get() and c.get() not in self.have
            f.hint(f'Not installed. In a terminal:  ollama pull {c.get()}' if miss else None, 'warn')

    def models(self):
        url = self.url.get()

        def done(names):
            self.have = names
            for c, *_ in self.w.values():
                c.options(names)
            self.start_b.hide()
            miss = sorted({n['model'] for n in self.now() if n['enabled'] and n['model'] and n['model'] not in names}) if self.data else []
            self.n.show_(f"Not installed: {', '.join(miss)}. In a terminal:  ollama pull {miss[0]}" if miss else f"Ollama answers. Installed: {', '.join(names) or 'none'}.", 'warn' if miss else 'ok')
            self.touch()
        self.task(lambda: self.be.ollama_models(url), done, lambda m: (self.n.show_(m, 'bad'), self.start_b.show()), self.list_b)

    def save(self, btn):
        on, cfg, now = self.on_.on(), self.form.changes(), self.now()
        self.task(lambda: self.be.save_ai(on, now, cfg), lambda m: (self.form.load(dict(self.form.saved, **cfg)), self.app.toast(m), self.reload(), self.app.watch(True)), btn=btn)


# ── Pipeline ─────────────────────────────────────────────────────────────────
class PipelinePage(Page):
    name = 'Pipeline'
    about = 'How alerts become incidents, how storms are handled, and how long history is kept.'
    GROUPS = [
        ('Alert floods and storms', 'When many alerts arrive at once, the pipeline switches to storm mode: only the most serious incidents are posted until it calms down.', [
            {'key': 'storm_per_min', 'label': 'A storm starts at', 'kind': 'int', 'min': 1, 'max': 1000000, 'unit': 'alerts a minute'}, {'key': 'storm_end_at', 'label': 'It ends below', 'kind': 'int', 'min': 0, 'max': 1000000, 'unit': 'alerts a minute'},
            {'key': 'flood_category_at', 'label': 'One source counts as a flood at', 'kind': 'int', 'min': 1, 'max': 1000000, 'unit': 'alerts in 5 minutes'}, {'key': 'flood_spike_at', 'label': 'And as critical at', 'kind': 'int', 'min': 1, 'max': 1000000, 'unit': 'alerts in 5 minutes'}]),
        ('Grouping alerts into incidents', '', [
            {'key': 'correlation_mode', 'label': 'Group alerts by', 'kind': 'choice', 'wide': True, 'choices': [('attacker', 'Attacker: one incident per attack campaign'), ('legacy', 'Host: one incident per Wazuh agent')]},
            {'key': 'correlation_window_min', 'label': 'Start a new incident after', 'kind': 'int', 'min': 1, 'max': 100000, 'unit': 'idle minutes'}, {'key': 'dedup_ttl_min', 'label': 'Merge identical alerts within', 'kind': 'int', 'min': 1, 'max': 100000, 'unit': 'minutes'},
            {'key': 'v2_reopen_window_hours', 'label': 'Reopen a closed incident within', 'kind': 'int', 'min': 0, 'max': 10000, 'unit': 'hours'}]),
        ('Housekeeping and history', '', [
            {'key': 'closure_max_per_run', 'label': 'Idle incidents closed per run', 'kind': 'int', 'min': 1, 'max': 100000}, {'key': 'retention_alert_days', 'label': 'Keep alerts for', 'kind': 'int', 'min': 1, 'max': 36500, 'unit': 'days'},
            {'key': 'retention_closed_days', 'label': 'Keep closed incidents for', 'kind': 'int', 'min': 1, 'max': 36500, 'unit': 'days'}])]
    STAGES = [('notify', 'Slack'), ('case', 'Jira'), ('respond', 'Blocking')]

    def build(self):
        self.s = [self.add(CfgSection(self, t, f, a)) for t, a, f in self.GROUPS]
        self.dry = {k: Toggle(label, 'Acts for real', change=lambda v: self.touch()) for k, label in self.STAGES}
        self.save_b = Btn('Save', kind='primary', on=self.save)
        self.d = Section('Record only', "Each section acts as soon as it is set up. Switch one to record only and it just writes what it would do into the incident's timeline, for example while you watch it for a day.", hint=' ', actions=(self.save_b,))
        self.d.add(Grid(*[box(t, kind='inner', pad=(15, 12, 13, 13)) for t in self.dry.values()], cols=3, least=230, gap=(14, 12)))
        self.add(self.d)

    def load(self):
        stages = {s['stage']: bool(s['dry_run']) for s in self.be.stages()}
        return {'cfg': self.be.cfg([f['key'] for _, _, fs in self.GROUPS for f in fs]), 'dry': {k: stages.get(k, False) for k, _ in self.STAGES}}

    def fill(self, d):
        for s in self.s:
            s.form.load(d['cfg'])
        for k, t in self.dry.items():
            t.set(d['dry'][k])
        self.touch()

    def touch(self):
        ch = any(t.on() != self.data['dry'][k] for k, t in self.dry.items())
        for t in self.dry.values():
            t.hint('Only recorded, nothing is sent' if t.on() else 'Acts for real')
        self.save_b.setEnabled(ch)
        self.d.hint('Unsaved changes' if ch else ' ', ch)

    def save(self):
        v = {k: t.on() for k, t in self.dry.items()}
        self.task(lambda: self.be.set_dry_run(v), lambda m: (self.app.toast(m), self.reload(), self.app.watch(True)), btn=self.save_b)


# ── All settings ─────────────────────────────────────────────────────────────
class AllSettingsPage(Page):
    name, wide = 'All settings', True
    about = 'Every pipeline setting, with what it does. The other pages cover the common ones; change these only when you know what they do. Each one is checked before it is saved.'
    WHAT = {'json': 'JSON', 'bool': 'true or false', 'int': 'a whole number', 'number': 'a number', 'text': 'text'}

    def build(self):
        self.cur, self.lines, self.keep = None, {}, ''
        self.q, self.n = Line(hint='Find a setting, a value or a word in its description', small=True, search=True, on=lambda t: self.find()), Text('', 'small', wrap=False)
        self.q.setFixedWidth(380)
        bar = QFrame()
        bar.setProperty('kind', 'bar')
        hbox(self.q, None, self.n, pad=(14, 11, 18, 11), parent=bar)
        self.list = vbox(gap=0)
        holder = QWidget()
        holder.setLayout(self.list)
        self.sc = QScrollArea()
        self.sc.setWidgetResizable(True)
        self.sc.setWidget(holder)
        self.sc.setMinimumHeight(420)
        self.none = Empty('search', 'Nothing found')
        self.none.hide()
        left = Section(pad=False)
        left.add(bar, self.sc, self.none)
        self.value, self.big, self.small, self.yes = Note(), Editor(16), Line(mono=True, on=lambda t: self.touch(), enter=self.save), Combo([('true', 'true'), ('false', 'false')], on=self.touch)
        self.big.textChanged.connect(self.touch)
        self.tidy_b, self.undo_b, self.save_b = Btn('Tidy up', 'braces', size='xs', on=self.tidy), Btn('Undo', 'undo-2', 'ghost', on=lambda: self.pick(self.cur['name'])), Btn('Save', kind='primary', on=self.save)
        self.c = Section(' ', ' ', hint=' ', actions=(self.undo_b, self.save_b))
        self.c.title.setProperty('kind', 'mono')
        self.c.add(self.yes, self.small, self.big, hbox(self.tidy_b, None), self.value)
        self.add(Split(left, box(self.c, None), 1.35, 1.0, 900))

    def resizeEvent(self, e):
        super().resizeEvent(e)
        self.sc.setFixedHeight(max(380, self.height() - 225))

    def load(self):
        return self.be.config_all()

    @staticmethod
    def kind(v):
        s = v.strip()
        return 'json' if s.startswith(('{', '[')) else 'bool' if s.lower() in ('true', 'false') else 'int' if re.fullmatch(r'-?\d+', s) else 'number' if re.fullmatch(r'-?\d+\.\d+', s) else 'text'

    def fill(self, rows):
        names = [r['name'] for r in rows]
        if list(self.lines) != names:
            clear(self.list)
            self.lines = {}
            for r in rows:
                w = Row()
                a, v = QWidget(), Elide('', 'muted', 12, mono=True, right=True)
                vbox(Elide(r['name'], 'text', 12, mono=True), Elide(r['note'], 'dim', 12), gap=1, parent=a)
                a.setSizePolicy(v.sizePolicy())
                hbox((a, 130), (v, 80), gap=18, pad=(20, 7, 20, 8), parent=w)
                w.click(lambda n=r['name']: self.pick(n))
                self.lines[r['name']] = (w, v)
                self.list.addWidget(w)
            self.list.addStretch(1)
        for r in rows:
            self.lines[r['name']][1].show_(' '.join(r['value'].split()) or 'empty')
        self.find()
        cur = self.cur['name'] if self.cur and self.cur['name'] in names else names[0] if names else None
        if cur and not (self.cur and self.dirty()):
            self.pick(cur)

    def find(self):
        q, n = self.q.get().lower(), 0
        for r in self.data or []:
            hit = not q or q in r['name'].lower() or q in r['note'].lower() or q in r['value'].lower()
            vis(self.lines[r['name']][0], hit)
            n += hit
        self.n.show_(f'{n} of {len(self.data or [])}')
        vis(self.none, n == 0)
        vis(self.sc, n > 0)

    def pick(self, name):
        self.cur = next(r for r in self.data if r['name'] == name)
        for k, (w, _) in self.lines.items():
            w.on(k == name)
        v, k = self.cur['value'], self.kind(self.cur['value'])
        self.k, self.ed = k, self.yes if k == 'bool' else self.big if k == 'json' or len(v) > 60 else self.small
        for w in (self.yes, self.small, self.big):
            vis(w, w is self.ed)
        vis(self.tidy_b, k == 'json')
        self.yes.set(v.strip().lower()) if k == 'bool' else self.big.setPlainText(v) if self.ed is self.big else self.small.setText(v)
        self.c.title.show_(name)
        self.c.about.show_(self.cur['note'] or 'No description.')
        self.value.show_('')
        self.touch()

    def get(self):
        return self.yes.value() if self.ed is self.yes else self.big.toPlainText() if self.ed is self.big else self.small.text()

    def dirty(self):
        return self.get() != (self.cur['value'].strip().lower() if self.k == 'bool' else self.cur['value'])

    def touch(self):
        if self.cur:
            ch = self.dirty()
            vis(self.undo_b, ch)
            self.save_b.setEnabled(ch)
            self.c.hint('Unsaved change' if ch else f"{self.WHAT[self.k].capitalize() if self.k != 'json' else 'JSON'}. Last changed {self.cur.get('updated') or '?'}.", ch)

    def tidy(self):
        try:
            self.big.setPlainText(json.dumps(json.loads(self.big.toPlainText()), indent=2, ensure_ascii=False))
            self.value.show_('')
        except ValueError as e:
            self.value.show_(f'Not valid JSON: {e}', 'bad')

    def save(self):
        v, k, name = self.get(), self.k, self.cur['name']
        if not self.dirty():
            return
        try:
            if k == 'json':
                json.loads(v)
            elif k == 'int':
                int(v.strip())
            elif k == 'number':
                float(v.strip())
        except ValueError as e:
            return self.value.show_('Not saved: ' + ('type a whole number' if k == 'int' else 'type a number' if k == 'number' else str(e)), 'bad')
        v = v if k == 'json' else v.strip()

        def done(m):
            self.cur = dict(self.cur, value=v)
            self.app.toast(f'{name} saved')
            self.touch()
            self.reload()
        self.task(lambda: self.be.set_cfg({name: v}), done, lambda m: self.value.show_(m, 'bad'), self.save_b)


__all__ = ['NetworksPage', 'AiPage', 'PipelinePage', 'AllSettingsPage']
assert QTimer
