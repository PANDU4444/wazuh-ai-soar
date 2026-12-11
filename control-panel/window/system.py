# -*- coding: utf-8 -*-
"""
system.py: what the pipeline runs on.

  Capacity       one number in (how much memory), every container's size out
  Docker         containers, logs, the workflows, the database, the stack settings (.env)
  This computer  where the installation is and which programs the app uses: found by itself, or picked by you
"""
from __future__ import annotations

import os
import platform
import sys
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import QTimer, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QFileDialog, QWidget

import soar_core as S
import soar_paths as P

from .frame import VERSION, Page
from .kit import (Btn, Combo, Console, Dot, Elide, Field, Grid, Line, Note, Pill, Secret, Section, Segments, Table, Text, box, clear, flow, hbox, line, state_icon, vbox, vis)

CAP_LABELS = {
    'N8N_EXECUTIONS_MODE': 'Shape (regular = one container, queue = with workers)', 'N8N_WORKERS': 'Number of workers', 'COMPOSE_PROFILES': 'Docker profile (queue = start Redis and workers)', 'N8N_BINARY_DATA_MODE': 'Where n8n keeps files',
    'N8N_MEM_LIMIT': 'n8n (main): memory', 'N8N_CPUS': 'n8n (main): CPU cores', 'N8N_NODE_HEAP_MB': 'n8n (main): heap, MiB', 'N8N_RUNNERS_HEAP_MB': 'n8n (main): Code-node heap, MiB', 'N8N_CONCURRENCY': 'n8n (main): executions at once',
    'N8N_DB_POOL_SIZE': 'n8n (main): database connections', 'N8N_WORKER_MEM_LIMIT': 'Each worker: memory', 'N8N_WORKER_CPUS': 'Each worker: CPU cores', 'N8N_WORKER_NODE_HEAP_MB': 'Each worker: heap, MiB',
    'N8N_WORKER_RUNNERS_HEAP_MB': 'Each worker: Code-node heap, MiB', 'N8N_WORKER_CONCURRENCY': 'Each worker: executions at once', 'N8N_WORKER_DB_POOL_SIZE': 'Each worker: database connections', 'REDIS_MEM_LIMIT': 'Queue (Redis): memory',
    'REDIS_MAXMEMORY': 'Queue (Redis): data limit', 'PG_MEM_LIMIT': 'Database: memory', 'PG_CPUS': 'Database: CPU cores', 'PG_SHM_SIZE': 'Database: shared memory', 'PG_SHARED_BUFFERS': 'Database: cache',
    'PG_EFFECTIVE_CACHE_SIZE': 'Database: cache it may count on', 'PG_MAINTENANCE_WORK_MEM': 'Database: maintenance memory', 'PG_WORK_MEM': 'Database: memory per sort', 'PG_MAX_CONNECTIONS': 'Database: connections',
    'PG_MAX_WAL_SIZE': 'Database: write-ahead log', 'PG_RANDOM_PAGE_COST': 'Database: disk read cost (SSD 1.1, HDD 4)', 'PG_EFFECTIVE_IO_CONCURRENCY': 'Database: parallel disk reads'}
INPUTS = {'SOAR_CAPACITY_BUDGET_MB', 'SOAR_CAPACITY_CPUS', 'SOAR_CAPACITY_MODE', 'SOAR_CAPACITY_WORKERS', 'SOAR_CAPACITY_GIVEN'}
PRESETS = [('Small office', 4), ('Team', 8), ('Company', 16), ('Enterprise', 32)]
FEED = {'enrich': 'threat intel', 'decide': 'decide', 'notify': 'Slack', 'case': 'Jira'}
gb = lambda mib: f'{mib / 1024:.1f} GB'


# ── Capacity ─────────────────────────────────────────────────────────────────
class CapacityPage(Page):
    name = 'Capacity'
    about = ("Give the pipeline a size: how much memory it may use. The panel works out every container's memory, how many executions run at once and how many n8n workers to start, "
             'and keeps every n8n process inside its safe memory limit.')

    def build(self):
        self.det = self.plan = None
        self.cur, self.asking = {}, 0
        self.wait_ = QTimer(self, singleShot=True)
        self.wait_.timeout.connect(self.preview)
        self.seen = Note()
        self.mem, self.cpu = Line(on=lambda t: self.later()), Line(on=lambda t: self.later())
        self.mode = Combo([('auto', 'Automatic: workers when it is big enough'), ('single', 'One n8n container'), ('workers', 'n8n main and workers')], on=self.later)
        self.work = Combo([('auto', 'Automatic')] + [(i, str(i)) for i in range(1, 33)], on=self.later)
        a = Section('How big', 'Everything the pipeline runs in Docker shares this memory: n8n, its workers, the database and the queue.', 1)
        a.add(self.seen, flow(Btn('Best for this computer', 'cpu', 'primary', on=self.best), *[Btn(f'{n}  ·  {g} GB', on=lambda g=g: self.preset(g)) for n, g in PRESETS]),
              Grid(Field('Memory for the stack  (GB)', self.mem, 'It has to fit in what Docker has.'), Field('CPU cores to use', self.cpu, 'About one worker for every two cores.'), Field('Shape', self.mode), Field('Workers', self.work, 'Only with workers.')))
        self.b = Section('The plan', ' ', 2, pad=False)
        self.t = Table([('Container', 1.3), ('>How many', 74), ('>Memory each', 96), ('n8n heaps: main + Code nodes', 1.6), ('>Of its memory', 100), ('>Runs at once', 92), ('>Cores each', 84)])
        self.sum, self.feed, self.warn = Note(), Text('', 'small'), Note()
        self.b.add(12, self.t, box(self.sum, self.warn, self.feed, gap=10, pad=(20, 14, 20, 18)))
        self.only = Segments([('changed', 'What changes'), ('all', 'Every size')], on=lambda v: self.diff(), small=True)
        self.c = Section('What changes', 'Now, and after applying the plan.', 3, aside=(self.only,), pad=False)
        self.d = Table([('Setting', 2.2), ('Now', 1.0), ('After', 1.0)], 'Nothing: the stack already has this size.')
        self.c.add(10, self.d)
        self.go, self.keep, self.re = Btn('Apply and restart', 'check', 'primary', on=lambda: self.apply(True)), Btn('Save only, restart later', on=lambda: self.apply(False)), Btn('Restart the stack', 'rotate-cw', on=self.restart)
        self.e = Section('Apply', 'Applying saves the sizes, then recreates only the containers whose settings changed. Your data stays: workflows, credentials, incidents and queued work live in Docker volumes, and none is removed. '
                         'The pipeline is unreachable for about a minute while n8n restarts. Alerts of that time wait on the Wazuh manager and are sent afterwards.', 4, actions=(self.re, self.keep, self.go), hint=' ')
        self.said, self.out = Note(), Console(11)
        self.e.add(self.said, self.out)
        self.out.hide()
        self.add(a, self.b, self.c, self.e)

    def load(self):
        return self.be.capacity_init()

    def fill(self, r):
        first = self.det is None
        self.det, self.cur, self.fitted = r['detected'], r['current'], r['fitted']
        d = self.det
        self.seen.show_(f"This computer has {gb(d['host']['mem'])} of memory and {d['host']['cpus']} CPU cores. Docker may use {gb(d['docker']['mem'])} and {d['docker']['cpus']} cores. The local AI model needs about {gb(d['ollama'])} outside Docker. "
                        f"The best fit for the stack here is {gb(max(r['fitted'], 0))}.", 'info')
        if first:
            i = r['inputs']
            self.put(i['gib'], i['cpus'], i['mode'], 'auto' if str(i['workers']) == 'auto' else int(i['workers']))
        self.preview()

    def put(self, gib, cpus, mode='auto', workers='auto'):
        for w in (self.mem, self.cpu):
            w.blockSignals(True)
        self.mem.setText(f'{gib:g}')
        self.cpu.setText(str(cpus))
        self.mode.set(mode)
        self.work.set(workers)
        for w in (self.mem, self.cpu):
            w.blockSignals(False)

    def preset(self, g):
        self.put(g, self.cpu.get() or self.det['docker']['cpus'])
        self.preview()

    def best(self):
        if self.det:
            self.put(max(1.5, int(self.fitted / 1024 * 10) / 10), self.det['docker']['cpus'])      # down: never more than fits
            self.preview()

    def later(self):
        self.wait_.start(450)

    def inputs(self):
        try:
            return {'gib': float(self.mem.get().replace(',', '.')), 'cpus': int(float(self.cpu.get())), 'mode': self.mode.value(), 'workers': self.work.value()}
        except ValueError:
            raise S.UserError('Type the memory in GB (for example 8) and the number of CPU cores.')

    def preview(self):
        if not self.det:
            return
        self.work.setEnabled(self.mode.value() != 'single')
        try:
            i = self.inputs()
        except S.UserError as e:
            self.plan = None
            self.go.setEnabled(False)
            return self.b.about.show_(str(e))
        self.asking += 1
        my, det = self.asking, self.det

        def failed(m):
            if my == self.asking:
                self.plan = None
                self.go.setEnabled(False)
                self.b.about.show_(m)
        self.task(lambda: self.be.capacity_plan(i, det), lambda p: my == self.asking and self.show_plan(p), failed)

    def show_plan(self, p):
        self.plan = p
        shape = f"n8n main and {p['workers']} worker{'s' if p['workers'] != 1 else ''}" if p['mode'] == 'workers' else 'One n8n container'
        self.b.title.show_(shape)
        self.b.about.show_(f"{p['parallel']} executions at once, about {p['alertsPerMin']:,} alerts a minute")
        rows = []
        for c in p['containers']:
            h = c.get('heapPct')
            rows.append([Elide(c['name'], 'text', weight=500), Elide(c['count'], right=True), Elide(gb(c['mem']) if c['mem'] >= 1024 else f"{c['mem']} MiB", 'text', right=True), Elide(f"{c['node']} + {c['runner']} MiB" if h is not None else '–', 'muted'),
                         Elide(f'{h}%' if h is not None else '–', 'bad' if h is not None and h > 70 else 'ok' if h is not None else 'muted', right=True), Elide(c.get('conc') or '–', right=True), Elide(c.get('cpus') or '–', right=True)])
        self.t.fill(rows, v=7)
        self.sum.show_(f"Uses {gb(p['total'])} of {gb(p['budget'])}; {p['spare']} MiB stay free for Docker itself and bursts. Every n8n process keeps its heaps within 70% of its memory, so it is never stopped for using too much.", 'ok' if p['invariantOk'] else 'bad')
        self.warn.show_('\n'.join(p['warnings']), 'warn')
        self.feed.show_('Work handed out at once (batches × alerts per batch): ' + ', '.join(f"{FEED.get(s, s)} {x['max_inflight']} × {x['batch_size']}" for s, x in p['stages'].items()) + '. The AI keeps its own pace.')
        self.diff()
        self.go.setEnabled(p['invariantOk'])
        self.keep.setEnabled(p['invariantOk'])

    def diff(self):
        if not self.plan:
            return
        rows = [(CAP_LABELS.get(k, k), self.cur.get(k) or '', v or '') for k, v in self.plan['v'].items() if k not in INPUTS]
        for s, x in self.plan['stages'].items():
            st = (self.cur.get('_stages') or {}).get(s) or {}
            rows.append((f'Work at once: {FEED.get(s, s)}', f"{st.get('max_inflight', '?')} × {st.get('batch_size', '?')}", f"{x['max_inflight']} × {x['batch_size']}"))
        ch = [r for r in rows if r[1] != r[2]]
        self.c.about.show_(f'{len(ch)} of {len(rows)} sizes change.' if ch else 'The stack already has this size.')
        show = ch if self.only.v == 'changed' else rows
        self.d.fill([[Elide(a, 'text' if b != c else 'muted'), Elide(b or 'not set', 'muted', 12, mono=True), Elide(c or 'empty', 'brand' if b != c else 'muted', 12, mono=True)] for a, b, c in show], v=6)

    def apply(self, restart):
        p, det, i = self.plan, self.det, self.inputs()
        be = self.be

        def ask(present):
            shape = f"n8n main and {p['workers']} workers" if p['mode'] == 'workers' else 'One n8n container'
            t = f"{shape}, {p['parallel']} executions at once, {gb(p['budget'])} for the stack.\n\n" + ('The changed containers restart now (about a minute); all data is kept.' if restart else 'The sizes are saved; the containers keep their old sizes until the next restart.')
            if restart and p['mode'] == 'workers' and not present:
                t += '\n\nWorkers need Redis, about 15 MB. Docker downloads it from Docker Hub now.'
            if not self.ask('Apply this size?', t, 'Apply' if restart else 'Save'):
                return

            def done(r):
                ok, log = r
                self.out.show()
                self.out.write(log, f'{datetime.now():%H:%M:%S}')
                self.said.show_(('Applied: the stack runs with the new sizes. Nothing was deleted.' if restart else 'Saved.') if ok else 'Something needs a look: see the lines below. Nothing was deleted.', 'ok' if ok else 'bad')
                self.reload()
                self.app.watch(True)
            self.task(lambda: be.capacity_apply(i, det, restart), done, lambda m: self.said.show_(m, 'bad'), self.go if restart else self.keep, 'Applying the sizes (about a minute)…' if restart else 'Saving the sizes…')
        self.task(lambda: be.image_present(be.redis_image()), ask)

    def restart(self):
        if self.ask('Restart every container of the stack?', 'Takes about a minute; all data is kept. Alerts of that time wait on the Wazuh manager and are sent afterwards.', 'Restart'):
            self.task(self.be.restart_stack, lambda r: (self.said.show_('Restarted.' if r[0] else r[1], 'ok' if r[0] else 'bad'), self.app.watch(True)), btn=self.re, busy='Restarting the stack (about a minute)…')


# ── Docker ───────────────────────────────────────────────────────────────────
class DockerPage(Page):
    name, alone = 'Docker', True                                           # the setup sends you here to read a log
    until = 'Until then, this page shows only the containers, and what they say.'
    about = 'The containers that run n8n and the database, the two n8n workflows, and the stack settings (.env).'

    def build(self):
        self.env, self.orig, self.logs_of = {}, {}, ''
        self.up_b = Btn('Start / apply settings', 'play', 'primary', on=self.up)
        self.c = Section('Containers', ' ', aside=(Btn('Refresh', 'refresh-cw', on=self.reload), self.up_b), pad=False)
        self.ct = Table([('', 16), ('Container', 1.4), ('State', 1.6), ('Software', 1.5), ('>', 186)], 'No containers yet. Press "Start / apply settings".')
        self.c.add(10, self.ct)
        self.log_b, self.log_t = Btn('Read again', 'refresh-cw', on=lambda: self.log(self.logs_of)), Console(17)
        self.l = Section('Log', 'Its last 300 lines', aside=(Btn('Copy', 'copy', on=lambda: self.app.copy(self.log_t.toPlainText(), 'The log is on the clipboard')), self.log_b, Btn(icon='x', tip='Close', on=lambda: self.l.hide())))
        self.l.add(self.log_t)
        self.l.hide()
        self.dep_b, self.db_b = Btn('Redeploy the workflows', 'workflow', 'primary', on=self.deploy), Btn('Update the database', 'database', on=self.db)
        self.w = Section('Workflows and database', 'Redeploying rebuilds the workflows from the files of this project. It keeps your channel, space, Wazuh address, webhook path and accounts.', actions=(self.db_b, self.dep_b), hint='Needed after changing "Pipeline timing" below, and after getting a newer version of the project.', pad=False)
        self.wt = Table([('', 16), ('Workflow', 2.2), ('ID', 1.2), ('State', 90), ('>', 74)], 'n8n shows no workflows. Is the API key below right?')
        self.w.add(10, self.wt)
        self.out = Console(14)
        self.o = Section('What happened', aside=(Btn('Close', kind='ghost', on=lambda: (self.out.clear(), self.o.hide())),))
        self.o.add(self.out)
        self.o.hide()
        self.key, self.kn, self.kp, self.key_b = Secret('Paste a new API key here', on=lambda t: self.key_b.setEnabled(bool(t.strip())), enter=self.save_key), Note(), Pill(), Btn('Save key', kind='primary', on=self.save_key)
        self.k = Section('n8n API key', 'This app talks to n8n through its API. Create a key once in n8n: Settings → n8n API → Create an API key (any label, no expiry), then paste it here.', aside=(self.kp,),
                         actions=(Btn('Open n8n settings', out=True, on=lambda: self.app.open_url('/settings/api')), self.key_b), hint='Saved on this computer only, next to .env.')
        self.k.add(self.key, self.kn)
        self.key_b.setEnabled(False)
        self.save_b, self.undo_b, self.ebox, self.er = Btn('Save .env', kind='primary', on=self.save_env), Btn('Undo', kind='ghost', on=lambda: self.draw_env(self.data['env'])), vbox(gap=18), Note()
        self.e = Section('Stack settings (.env)', 'Docker reads them when the containers start. Passwords and keys are locked on purpose.', aside=(Btn('Memory and workers', 'gauge', on=lambda: self.app.show('Capacity')),), hint=' ', actions=(self.undo_b, self.save_b))
        self.e.add(self.ebox, self.er)
        self.add(self.c, self.l, self.o, self.w, self.k, self.e)

    def open(self, log='', **_):
        super().open()
        if log:
            self.log(log)

    def load(self):
        return dict(self.be.docker_state(), env=self.be.env_rows())

    def fill(self, d):
        cs, fresh = d['containers'], self.app.fresh()
        up = sum(c['state'] == 'running' for c in cs)
        self.c.about.show_(f'{up} of {len(cs)} run. Docker {d["version"]}.' if d['docker'] else 'Docker is not there yet, or it does not run. The page Deploy takes care of it.' if fresh
                           else 'Docker is not running: start Docker Desktop. ' + S.short(d['version'], 140))
        self.first_say()
        for w, on in ((self.first, fresh), (self.up_b, not fresh), (self.w, not fresh), (self.k, not fresh), (self.e, not fresh)):
            vis(w, on)
        self.ct.empty_ = 'No containers yet.' if fresh else 'No containers yet. Press "Start / apply settings".'
        rows = []
        order = {'soar-n8n': 0, 'soar-redis': 2, 'soar-postgres': 3}
        for c in sorted(cs, key=lambda c: (order.get(c['name'], 1), c['name'])):
            lg, rs = Btn('Log', 'file-text', size='xs', on=lambda n=c['name']: self.log(n)), Btn('Restart', 'rotate-cw', size='xs')
            rs.clicked.connect(lambda *_, n=c['name'], b=rs: self.app.fix('restart', n, b, lambda: QTimer.singleShot(1500, self.reload)))
            rows.append([Dot('ok' if c['state'] == 'running' and 'unhealthy' not in c['status'] else 'bad', False), Elide(c['name'], 'text', weight=500), c['status'], Elide(c['image'], 'dim', 12), box(None, lg, rs, across=True, gap=6)])
        self.ct.fill(rows, v=6)
        self.wt.fill([[Dot('ok' if w['active'] else 'off', False), Elide(w['name'], 'text', weight=500), Elide(w['id'], 'dim', 12, mono=True), Elide('on' if w['active'] else 'off', 'muted'),
                       box(None, Btn('Open', size='xs', out=True, on=lambda i=w['id']: self.app.open_url('/workflow/' + i)), across=True)] for w in d['workflows']], v=6)
        good = bool(d['workflows'])
        self.kp.set('ok' if good else 'todo' if not d['has_key'] else 'bad', 'Works' if good else 'Needed' if not d['has_key'] else 'Not accepted')
        if d['env'] != getattr(self, 'drawn', None) and not self.changes():
            self.draw_env(d['env'])

    # .env
    def draw_env(self, groups):
        self.drawn, self.env, self.orig = groups, {}, {}
        clear(self.ebox)
        for title, rows in groups:
            edit = [r for r in rows if r[3] == 'edit']
            lock = [r for r in rows if r[3] != 'edit']
            g = vbox(Text(title, 'strong'), gap=11)
            if edit:
                grid = Grid(least=330)
                for k, v, doc, _ in edit:
                    w = self.env[k] = Line(v or '', mono=True, on=lambda t: self.touch())
                    self.orig[k] = v or ''
                    grid.add(Field(k, w, S.upper1(doc)))
                g.addWidget(grid)
            if lock:
                names = ', '.join(r[0] for r in lock) if len(lock) < 12 else f'{len(lock)} values'
                g.addLayout(hbox(vbox(1, state_icon('off', 15), None, gap=0), (Text(f"{names}. " + ('Set on the Capacity page, which keeps the safe memory limits.' if 'Capacity' in lock[0][2] else 'Locked: changing them here would lock you out of the existing data.' if lock[0][3] == 'locked' else lock[0][2]), 'small'), 1), gap=8))
            if self.ebox.count():
                self.ebox.addWidget(line())
            self.ebox.addLayout(g)
        self.touch()

    def changes(self):
        return {k: w.get() for k, w in self.env.items() if w.get() != self.orig[k].strip()}

    def touch(self):
        n = len(self.changes())
        self.save_b.setEnabled(n > 0)
        vis(self.undo_b, n > 0)
        self.e.hint((f'{n} unsaved changes' if n > 1 else 'One unsaved change') if n else 'After saving, the app offers to apply them.', n > 0)

    def save_env(self):
        v = self.changes()
        if not self.ask('Save these .env changes?', '\n'.join(f'{k} = {x}' for k, x in v.items()), 'Save'):
            return

        def done(r):
            msg, restart, redeploy = r
            self.orig.update(v)
            self.touch()
            self.app.toast(msg)
            self.reload()
            if restart and self.ask('Apply them now?', 'The containers whose settings changed restart, which takes about a minute. Alerts of that time wait on the Wazuh manager and are sent afterwards.', 'Apply'):
                self.up()
            if redeploy and self.ask('Redeploy the workflows now?', 'Pipeline timing changed. The workflows read it when they are deployed.', 'Redeploy'):
                self.run(self.be.deploy, 'Redeploying the workflows (about a minute)…', self.dep_b, 'Workflows redeployed')
        self.task(lambda: self.be.save_env(v), done, lambda m: self.er.show_(m, 'bad'), self.save_b)

    # what the buttons do
    def run(self, fn, busy, btn, good):
        def done(r):
            ok, text = r if isinstance(r, tuple) else (True, r)
            self.o.show()
            self.out.write(text, f'{datetime.now():%H:%M:%S}')
            self.app.toast(good if ok else 'That did not work', 'ok' if ok else 'bad', '' if ok else 'The lines on the Docker page say why.')
            self.reload()
            self.app.watch(True)
        self.task(fn, done, btn=btn, busy=busy)

    def up(self):
        self.run(self.be.compose_up, 'Starting the containers…', self.up_b, 'The stack runs')

    def deploy(self):
        if self.ask('Redeploy the workflows?', 'Takes about a minute. Your settings, channels and accounts are kept.', 'Redeploy'):
            self.run(self.be.deploy, 'Redeploying the workflows (about a minute)…', self.dep_b, 'Workflows redeployed')

    def db(self):
        if self.ask('Update the pipeline database?', 'Applies the files in the sql folder. They can be repeated safely; your settings and incidents are kept.', 'Update'):
            self.run(self.be.db_update, 'Updating the pipeline database…', self.db_b, 'The database is up to date')

    def save_key(self):
        k = self.key.get()
        if k:
            self.task(lambda: self.be.save_api_key(k), lambda m: (self.key.clear(), self.kn.show_(m, 'ok'), self.reload(), self.app.watch(True)), lambda m: self.kn.show_(m, 'bad'), self.key_b)

    def to_log(self):
        self.ensureWidgetVisible(self.l, 0, 20)

    def log(self, name):
        self.logs_of = name
        self.l.title.show_('Log of ' + name)

        def done(r):
            self.log_t.setPlainText((r[1] + r[2]).strip() or 'It is empty.')
            self.l.show()
            b = self.log_t.verticalScrollBar()
            b.setValue(b.maximum())
            QTimer.singleShot(60, self.to_log)
        self.task(lambda: self.be.docker.logs(name), done, btn=self.log_b, busy='Reading the log…')


# ── This computer ────────────────────────────────────────────────────────────
class ComputerPage(Page):
    name, alone = 'This computer', True
    about = 'Where the installation is, and which programs the app uses. Both are found by themselves, in any folder and for any user; pick them here only when that does not work.'

    def build(self):
        self.p1, self.path, self.how, self.n1 = Pill(), Line(mono=True), Text('', 'small'), Note()
        self.auto, self.show_b, self.pick_b = Btn('Find it by itself', 'search', on=lambda: self.set_home('')), Btn('Open the folder', 'folder-open', on=lambda: self.reveal(self.data['home'])), Btn('Choose folder…', 'folder', 'primary', on=self.pick_home)
        self.path.setReadOnly(True)
        self.a = Section('Installation folder', 'The project folder: the one that holds stack and workflows. Move or copy it wherever you like; the app finds it next to itself.', aside=(self.p1,), hint=' ', actions=(self.auto, self.show_b, self.pick_b))
        self.a.add(self.path, self.n1)
        self.b = Section('Programs', 'Found where they are normally installed, or on the PATH.', aside=(Btn('Look again', 'refresh-cw', on=self.again),), pad=False)
        self.t = Table([('', 18), ('Program', 1.0), ('Where', 2.0), ('>', 208)])
        self.b.add(10, self.t)
        self.c = Section('This app', 'What it remembers on this computer: the folder and programs you picked, how you like the window, and the history of what broke. Never a password, token or key.')
        self.about_ = Grid(least=330, gap=(24, 12))
        self.c.add(self.about_)
        self.add(self.a, self.b, self.c)
        self.pairs = {}

    def load(self):
        be = self.app.be
        return {'home': str(be.v2) if be else '', 'how': P.how_found(be.v2 if be else None), 'programs': P.programs()}

    def fill(self, d):
        ok = bool(d['home'])
        self.p1.set('ok' if ok else 'todo', 'Found' if ok else 'Not found')
        self.path.setText(d['home'])
        self.path.setCursorPosition(0)
        self.path.setPlaceholderText('Choose the folder of the project')
        self.a.hint({'next to this app': 'Found next to this app. Nothing is written down: after moving the project it is found again.', 'picked': 'You picked this folder. It is remembered on this computer only, not in the project.',
                     'environment': 'Given by the environment variable SOAR_HOME.'}.get(d['how'], 'Keep this app in the control-panel folder of the project, or choose the folder here.'))
        vis(self.auto, d['how'] == 'picked')
        vis(self.show_b, ok)
        rows = []
        for p in d['programs']:
            w = QWidget()
            vbox(Text(p['title'], 'strong'), Text(p['what'], 'small'), gap=2, parent=w)
            bs = [Btn('Get it', size='xs', out=True, on=lambda u=p['get']: self.app.open_url(u))] if not p['path'] else []
            bs += [Btn('Find it', size='xs', tip='Forget what you picked and find it again', on=lambda n=p['name']: self.set_program(n, ''))] if p['picked'] else []
            where = QWidget()
            vbox(Text(p['path'] or ('Not found' if p['needed'] else 'Not found (optional)'), 'mono' if p['path'] else 'muted', select=True), *([Text('picked by you', 'dim')] if p['picked'] else []), gap=2, parent=where)
            rows.append([state_icon('ok' if p['path'] else 'todo' if p['needed'] else 'optional', 17), w, where, box(None, *bs, Btn('Choose…', 'folder', size='xs', on=lambda n=p['name'], t=p['title'], x=p['path']: self.pick_program(n, t, x)), across=True, gap=6)])
        self.t.fill(rows, v=10)
        from PySide6.QtCore import qVersion
        for k, v in (('Version', VERSION), ('This app is in', str(P.APP_DIR)), ('It remembers things in', str(P.state_dir())), ('Runs with', f'Python {platform.python_version()}, Qt {qVersion()}, {platform.system()} {platform.release()}')):
            if k not in self.pairs:
                t = self.pairs[k] = Text('', 'mono', select=True)
                self.about_.add(box(Text(k, 'small'), t, gap=2))
            self.pairs[k].show_(v)

    def set_home(self, path):
        if self.app.deploying:
            return self.n1.show_('The setup is still running for this folder. Stop it on the page Deploy first.', 'warn')
        try:
            h = P.set_home(path)
        except ValueError as e:
            return self.n1.show_(str(e), 'bad')
        self.n1.show_('The app now works with this folder.', 'ok')
        self.app.use(h)
        self.reload()

    def pick_home(self):
        path = QFileDialog.getExistingDirectory(self, 'Choose the project folder', self.data['home'] or str(Path.home()))
        if path:
            self.set_home(path)

    def set_program(self, name, path):
        try:
            P.set_program(name, path)
        except ValueError as e:
            return self.app.toast('That did not work', 'bad', str(e))
        self.reload()
        self.app.watch(True)

    def pick_program(self, name, title, now):
        path, _ = QFileDialog.getOpenFileName(self, 'Choose: ' + title, os.path.dirname(now) if now else str(Path.home()), 'Programs (*.exe *.cmd *.bat);;All files (*)' if S.IS_WIN else 'All files (*)')
        if path:
            self.set_program(name, path)

    def again(self):
        P.forget()
        self.reload()

    @staticmethod
    def reveal(path):
        QDesktopServices.openUrl(QUrl.fromLocalFile(path))


__all__ = ['CapacityPage', 'DockerPage', 'ComputerPage']
assert sys
