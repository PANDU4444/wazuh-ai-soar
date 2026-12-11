# -*- coding: utf-8 -*-
"""
setup.py: the pages that connect the pipeline: Overview, Wazuh, Slack, Jira, Threat intel. (The installation itself is the page Deploy, deploy.py.)

Secrets you type go straight into n8n's encrypted store (and the webhook secret into .env); they are never read back or shown.
"""
from __future__ import annotations

import json
import re
import secrets
import time
from datetime import datetime
from pathlib import Path

from PySide6.QtCore import Qt, QTimer
from PySide6.QtWidgets import QFileDialog, QFrame, QScrollArea, QWidget

import soar_core as S
import soar_health as H

from .frame import Page, lasted
from .kit import (Bar, Btn, CfgForm, CfgSection, Combo, Elide, Field, Grid, Line, Link, Note, Numbered, Pill, Row, Secret, Section, Sheet, Steps, Table, Text, Tint, Toggle, box, clear, hbox, line, set_tip, state_icon, vbox, vis)


# ── Overview ─────────────────────────────────────────────────────────────────
class OverviewPage(Page):
    name = 'Overview'
    about = 'Everything the pipeline needs, checked live. Work down the list: each line says what is missing, and takes you to the page that fixes it. Nothing here needs code, SQL or n8n knowledge.'

    def build(self):
        self.actions.addWidget(Btn('Open n8n', out=True, on=lambda: self.app.open_url('/')))
        self.again = Btn('Check again', 'refresh-cw', on=self.reload)
        self.c = Section('Setup checklist', ' ', aside=(self.again,), pad=False)
        self.bar, self.n, self.items = Bar(), Text('', 'small', wrap=False), vbox(gap=0)
        self.c.add(hbox((self.bar, 1), self.n, gap=12, pad=(20, 14, 20, 14)), line(), self.items)
        self.t_note = Note()
        self.send_b, self.rm_b = Btn('Send a test incident', 'flask-conical', 'primary', on=self.send), Btn('Remove test incidents', 'trash-2', on=self.remove)
        self.t = Section('Try it end to end', f'Sends a labelled test attack through the real pipeline: failed SSH logins and a brute-force alert, on the host {S.TEST_AGENT}. With Slack and Jira set up, a real Slack alert and a real ticket arrive within a minute.', actions=(self.rm_b, self.send_b), hint=' ')
        self.t.add(self.t_note)
        self.t_note.show_('')
        self.save_b = Btn('Save a backup…', 'download', on=self.backup)
        self.b = Section('Back up the settings', 'Channels, spaces, thresholds, networks, hosts, AI models and the stack settings in one file. Passwords, tokens and keys are not in it.', actions=(self.save_b,), hint="Incidents, tickets and n8n's own data live in Docker volumes. They survive restarts, updates and a change of size.")
        self.add(self.c, self.t, self.b)

    def load(self):
        return {'items': self.be.checklist()['items']}

    def fill(self, d):
        self.data, items = d, d['items']
        vis(self.c, bool(items))
        ok, todo = sum(i['state'] == 'ok' for i in items), sum(i['state'] == 'todo' for i in items)
        self.c.about.show_(f"{todo} {'thing is' if todo == 1 else 'things are'} needed for that part to work." if todo else 'Everything that is needed is done.')
        need = sum(i['state'] != 'optional' for i in items)
        self.bar.set(ok / max(1, need), 'primary' if todo else 'ok')
        self.n.show_(f'{ok} of {need}')
        clear(self.items)
        for k, i in enumerate(items):
            r, t = Row(k == len(items) - 1), Text(i['title'], 'strong')
            t.setFixedWidth(250)
            b = Btn('Set up' if i['state'] == 'todo' else 'Open', kind='primary' if i['state'] == 'todo' else 'ghost', size='xs', on=lambda p=i['page']: self.app.show(p))
            hbox(state_icon(i['state'], 18), t, (Text(i['detail'], 'muted'), 1), b, gap=13, pad=(20, 11, 16, 11), parent=r)
            self.items.addWidget(r)

    def send(self):
        if self.ask('Send a test attack?', 'If Slack and Jira are set up, this posts a real Slack alert and creates a real Jira ticket, clearly marked as a test.', 'Send it'):
            self.task(self.be.send_test_incident, lambda r: (self.t_note.show_(r[1], 'ok' if r[0] else 'bad'), self.app.watch()), btn=self.send_b)

    def remove(self):
        if self.ask('Remove the test incidents?', f'Every incident of the host {S.TEST_AGENT} is removed from the pipeline. Tickets already in Jira and messages in Slack stay there.', 'Remove', True):
            self.task(self.be.remove_test_incidents, lambda m: self.t_note.show_(m, 'ok'), btn=self.rm_b)

    def backup(self):
        path, _ = QFileDialog.getSaveFileName(self, 'Back up the pipeline settings', str(Path.home() / f'soar-settings-{datetime.now():%Y%m%d-%H%M}.json'), 'Settings backup (*.json)')
        if path:
            self.task(lambda: Path(path).write_text(json.dumps(self.be.export_settings(), indent=2, ensure_ascii=False), encoding='utf-8'), lambda _: self.app.toast('Saved', 'ok', path), btn=self.save_b)


# ── Wazuh ────────────────────────────────────────────────────────────────────
class Figure(QWidget):
    """one number inside a card, what it is above it and more about it below"""

    def __init__(self, label, below=None):
        super().__init__()
        self.value, self.sub = Text('–', 'num', wrap=False), Text(' ', 'small')
        vbox(Text(label, 'small', wrap=False), self.value, self.sub, *([hbox(below, None)] if below else []), gap=2, parent=self)

    def set(self, value, sub=''):
        self.value.show_(f'{value:,}')
        self.sub.show_(sub or ' ')


class Unreadable(Sheet):
    """messages from Wazuh that the pipeline could not process, with the reason"""

    def __init__(self, card, rows):
        super().__init__(card.page.app, min(940, card.page.app.width() - 60))
        n = card.b['failed']
        head = QFrame()
        head.setProperty('kind', 'bar')
        hbox((vbox(Text('Messages that could not be processed', 'h2'), Text(f"{H.plural(n, 'message')}, kept as they arrived" + (f'. The newest {len(rows)} are shown.' if n > len(rows) else '.'), 'muted'), gap=3), 1),
             vbox(Btn(icon='x', kind='ghost', size='xs', tip='Close', on=self.dismiss), None, gap=0), gap=14, pad=(22, 17, 16, 14), parent=head)
        t = Table([('Arrived', 132), ('Why', 1.0), ('The message', 1.5), ('', 26)], 'There are none any more.', pad=22)
        t.fill([[r['at'], Elide(r['error'] or 'unknown', 'text', lines=3), Elide(r['text'], 'muted', 12, lines=3, mono=True), Btn(icon='copy', kind='ghost', size='xs', tip='Copy the message', on=lambda r=r: card.copy(r['id']))] for r in rows])
        self.sc = QScrollArea()
        self.sc.setWidgetResizable(True)
        self.sc.setFrameShape(QFrame.NoFrame)
        self.sc.setHorizontalScrollBarPolicy(Qt.ScrollBarAlwaysOff)
        self.sc.setWidget(box(t, None))
        foot = QFrame()
        foot.setProperty('kind', 'foot')
        self.drop, self.again = Btn('Delete them', 'trash-2', on=lambda: card.forget(self, rows)), Btn('Try them again', 'rotate-cw', 'primary', on=lambda: card.retry(self))
        hbox((Text('Trying again helps after an update of the workflows.', 'small'), 1), self.drop, self.again, pad=(22, 11, 16, 12), parent=foot)
        self.lay.addWidget(head)
        self.lay.addWidget(self.sc, 1)
        self.lay.addWidget(foot)

    def place(self):
        self.sc.setFixedHeight(max(150, min(self.sc.widget().heightForWidth(self.card.width() - 12) if self.sc.widget().hasHeightForWidth() else self.sc.widget().sizeHint().height(), self.height() - 230)))
        super().place()


class BufferCard(Section):
    """the alerts between Wazuh and the pipeline (sql/016_buffer.sql); read again every few seconds while it is on the screen"""
    SIZES = (25, 50, 100, 200, 300, 500)

    def __init__(self, page):
        self.page, self.b, self.reading, self.stale, self.before, self.speed = page, None, False, False, None, 0.0
        self.pill = Pill()
        self.per, self.hold = Combo([(n, f'{n} per batch') for n in self.SIZES], small=True, pick=lambda i: self.batch()), Btn('Pause', 'pause', on=self.switch)
        self.per.setMinimumContentsLength(13)
        super().__init__('Alert buffer', 'Every alert is stored in the database first and then handed to the pipeline in batches. A flood of alerts only makes the line longer: the pipeline keeps its pace, and no alert is lost.',
                         aside=(self.pill,), hint=' ', actions=(self.per, self.hold))
        self.show_b = Link('Show them', self.open_list)
        self.f_wait, self.f_in, self.f_out, self.f_bad = Figure('Waiting'), Figure('Received today'), Figure('Processed today'), Figure('Could not be processed', self.show_b)
        self.note, self.odd = Note(), Note()
        self.add(Grid(self.f_wait, self.f_in, self.f_out, self.f_bad, cols=4, least=190, gap=(24, 18)), self.note, self.odd)
        self.clock = QTimer(self, singleShot=True)
        self.clock.timeout.connect(self.read)

    # what is there
    def showEvent(self, e):
        super().showEvent(e)
        self.clock.start(1500)

    def read(self):
        if self.reading or not self.isVisible():
            return
        if self.window().isMinimized():
            return self.clock.start(5000)
        self.reading = True

        def got(b):
            self.reading = False
            if self.stale:                                                 # something was changed while this was being read
                self.stale = False
                return self.read()
            self.show_(b)

        def lost(m):
            self.reading = False
            self.pill.set('unknown', 'Not known')
            self.clock.start(8000)
        self.page.task(self.page.be.buffer_state, got, lost)

    def show_(self, b):
        """b = soar2.buffer_status(); None = this installation has no buffer yet"""
        vis(self, b is not None)
        self.b = b
        if b is None:
            return
        now, n, done = time.time(), b['waiting'], b['done_today'] + b['failed_today']
        was, self.before = self.before, (now, done)
        if was and was[1] <= done and now - was[0] < 30:                   # how fast it goes, seen from here
            self.speed = (done - was[1]) / max(now - was[0], .1) if not self.speed else self.speed * .6 + .4 * (done - was[1]) / max(now - was[0], .1)
        stuck, fresh = b['on'] and b['fails'] > 0 and n > 0, b['last_minute']
        rate = self.speed if n and self.speed >= .5 and b['on'] and not stuck else 0
        self.pill.set(*(('warn' if n else 'off', 'Paused') if not b['on'] else ('bad', 'Trying again') if stuck else ('wait', 'Working them off') if n else ('ok', 'Nothing waits')))
        self.f_wait.set(n, 'The oldest for ' + lasted(b['behind_sec']) + (f', all done in about {lasted(max(1, round(n / rate)))}' if rate else '') if n and b['oldest'] else 'Tried again on their own' if n else 'Everything is handed over')
        self.f_in.set(b['received_today'], (f'{fresh:,} of them in the last minute' if fresh else 'The last one ' + H.ago(H.ts(b['last']))) if b['last'] else 'None so far')
        self.f_out.set(b['done_today'], ' · '.join(x for x in (f'{rate:,.0f} a second' if rate else '', f"{H.plural(b['repeats_today'], 'repeat')} among them" if b['repeats_today'] else '') if x))
        self.f_bad.set(b['failed'], '' if b['failed'] else 'None')
        vis(self.f_bad.sub, not b['failed'])
        vis(self.show_b, b['failed'] > 0)
        at = H.ts(b['next_try'])
        if not b['on']:
            self.note.show_('Paused. Alerts from Wazuh are taken and stored, but nobody handles them until you press "Go on": no incidents, no messages, no tickets.', 'warn')
        elif stuck:
            self.note.show_(H.upper1(b['error'] or 'the pipeline does not answer') + '. The alerts stay here and are tried again' + (f" at {time.strftime('%H:%M:%S', time.localtime(at))}." if at and at > now else ' in a moment.'), 'bad')
        else:
            self.note.show_('')
        k = b['trouble']
        self.odd.show_(f"{H.plural(k, 'alert')} on which the pipeline broke {'waits' if k == 1 else 'wait'} behind the others and {'is' if k == 1 else 'are'} tried again on {'its' if k == 1 else 'their'} own." if k else '', 'warn')
        if b['batch_size'] not in self.per.values:
            self.per.options([(x, f'{x} per batch') for x in sorted({*self.SIZES, b['batch_size']})])
        self.per.set(b['batch_size'])
        self.hold.setText('Pause' if b['on'] else 'Go on')
        self.hold.i, self.hold.kind = ('pause', 'outline') if b['on'] else ('play', 'primary')
        self.hold.updateGeometry()
        self.hold.update()
        last = f"The last batch: {H.plural(b['batch'], 'alert')} in {b['ms'] / 1000:.1f} s. " if b.get('batch') and b.get('ms') else ''
        self.hint(last + f"The buffer takes {max(1, int(b['size_mb'] or 0)):,} MB in the database.")
        self.clock.start(2000 if n or fresh else 8000)

    # what you can do
    def again(self, m='', state='ok'):
        if m:
            self.page.app.toast(m, state)
        self.before, self.speed, self.stale = None, 0.0, self.reading
        self.read()
        self.page.app.watch()

    def switch(self):
        on = not self.b['on']
        if on or self.page.ask('Pause handing alerts to the pipeline?', 'Wazuh can go on sending: every alert is stored. But nobody handles them until you press "Go on": no incidents, no Slack messages, no tickets.', 'Pause'):
            self.page.task(lambda: self.page.be.buffer_switch(on), self.again, btn=self.hold)

    def batch(self):
        n = self.per.value()
        if n and n != self.b['batch_size']:
            self.page.task(lambda: self.page.be.buffer_batch(n), self.again)

    def open_list(self):
        self.page.task(lambda: self.page.be.buffer_failed(100), lambda rows: Unreadable(self, rows).open_())

    def copy(self, id):
        self.page.task(lambda: self.page.be.buffer_message(id), lambda t: self.page.app.copy(t, 'The message is on the clipboard'))

    def retry(self, sheet):
        self.page.task(self.page.be.buffer_retry, lambda m: (sheet.dismiss(), self.again(m)), btn=sheet.again)

    def forget(self, sheet, rows):
        if self.page.ask(f"Delete {H.plural(len(rows), 'message')}?", 'Their texts are gone then. Nothing else keeps them.', 'Delete', True):
            self.page.task(lambda: self.page.be.buffer_forget([r['id'] for r in rows]), lambda m: (sheet.dismiss(), self.again(m)), btn=sheet.drop)


class WazuhPage(Page):
    name = 'Wazuh'
    about = 'How Wazuh sends its alerts to the pipeline and, if you want, how the pipeline blocks an attacker through the Wazuh API.'

    def build(self):
        self.actions.addWidget(Btn('Test the way in', 'plug-zap', on=lambda: self.app.show('Troubleshoot', tab='test', test='intake')))
        self.buf = BufferCard(self)
        # a new installation answers only this computer: other machines are let in when you say so, and not before n8n has an owner
        self.near, self.near_b = Tint(), Btn('Let other machines reach n8n', 'network', on=self.let_in)
        hbox(vbox(1, state_icon('info', 18), None, gap=0), (vbox(Text('n8n answers only this computer', 'strong'), Text('That is enough when Wazuh runs on this computer, too. If it runs on another machine or in a VM, no alert arrives until you let other machines in.', 'muted'), gap=3), 1),
             vbox(2, self.near_b, None, gap=0), gap=13, pad=(16, 13, 14, 14), parent=self.near)
        # 1. the address and the secret
        self.ip = Combo(edit=True, hint='192.168.56.1', on=self.draw)
        self.path = Line(mono=True, on=lambda t: self.draw())
        self.path_b = Btn('Change', size='md', on=self.change_path)
        self.secret = Secret(on=lambda t: self.draw())
        self.check_b, self.save_b, self.n1 = Btn('Check the saved secret', 'plug-zap', on=self.check), Btn('Save secret', 'shield-check', 'primary', on=self.save), Note()
        self.s1 = Section('The address and the secret', 'Wazuh posts every alert to this address together with a shared secret. The app saves the secret in n8n and in .env, and writes the block for the Wazuh manager.', 1, hint=' ', actions=(self.check_b, self.save_b))
        g = Grid(Field('This computer, as Wazuh sees it', self.ip, 'Its address on the network the Wazuh manager is on. A VirtualBox host-only network is usually 192.168.56.1.'),
                 Field('Webhook path', self.path, 'Change it only for a reason: Wazuh must then use the new address.', self.path_b))
        g.add(Field('Webhook secret', self.secret, 'Type a new one or generate a strong one, then save it. Wazuh must send the same.', Btn('Generate', 'key-round', size='md', on=lambda: (self.secret.setText(secrets.token_urlsafe(32)), self.secret.reveal(True)))), True)
        self.s1.add(g, self.n1)
        # 2. the block
        self.block = Text('', 'said', select=True)
        s2 = Section('The block for the Wazuh manager', 'Paste it inside <ossec_config> of /var/ossec/etc/ossec.conf, then run:  sudo systemctl restart wazuh-manager', 2, aside=(Btn('Copy the block', 'copy', on=lambda: self.app.copy(self.text, 'The Wazuh block is on the clipboard')),),
                     hint='It calls the script stack/wazuh/custom-soar of this project, which keeps every alert on the Wazuh manager until it has arrived here. The README next to it says where it goes.')
        s2.add(self.block)
        # 3. blocking
        self.addr, self.user, self.pw, self.n3 = Line(hint='192.168.56.10', on=lambda t: self.touch()), Line(hint='keeps the saved one', on=lambda t: self.touch()), Secret(on=lambda t: self.touch()), Note()
        self.form = CfgForm([{'key': 'wazuh_ar_command', 'label': 'Active-response command', 'hint': 'The Wazuh command that blocks the address on that agent. Normally !firewall-drop.'},
                             {'key': 'containment_approval_wait_min', 'label': 'Approval waits', 'kind': 'int', 'min': 1, 'max': 1440, 'unit': 'minutes', 'hint': 'No answer in Slack within this time means no block.'}])
        self.form.changed.connect(self.touch)
        self.test_b, self.api_b, self.p3 = Btn('Test the connection', 'plug-zap', on=self.test), Btn('Save', kind='primary', on=self.save_api), Pill()
        self.s3 = Section('Blocking an attacker (optional)', 'For a BLOCK incident the pipeline asks for approval in Slack, then runs a Wazuh active response on that agent. Leave it empty if you do not want that: blocks are then only proposed.', 3, aside=(self.p3,), hint=' ', actions=(self.test_b, self.api_b))
        self.s3.add(Grid((Field('Wazuh manager address', self.addr, 'For example 192.168.56.10. Port 55000 is used if you leave it out.'), True), Field('Wazuh API user', self.user, 'Usually wazuh-wui.'),
                         Field('Wazuh API password', self.pw, 'Leave both empty to keep the saved account.')), line(), self.form, self.n3)
        self.add(self.buf, self.near, self.s1, s2, self.s3)
        self.buf.hide()
        self.near.hide()

    def load(self):
        return self.be.wazuh_state()

    def fill(self, d):
        self.buf.show_(d.get('buffer'))
        vis(self.near, d.get('bind') in S.NEAR)
        self.ip.options(d['ips'])
        if not self.ip.get():
            self.ip.put(d['ips'][0])
        self.path.setText(d['path'])
        self.addr.setText(d['manager'])
        self.s1.hint(f"Saved secret: {d['hook_cred']['text']}.")
        up = d['api_cred']['state'] == 'set' and bool(d['manager'])
        self.p3.set('ok' if up else 'optional', 'Account saved' if up else 'Not set up')
        self.s3.hint(f"Wazuh API account: {d['api_cred']['text']}.")
        self.form.load(d['cfg'])
        self.draw()
        self.touch()

    def draw(self):
        d = self.data or {}
        url = f"http://{self.ip.get() or 'localhost'}:{d.get('port', '5678')}/webhook/{self.path.get().strip('/')}"
        self.text = ('<integration>\n  <name>custom-soar</name>\n  <hook_url>' + url + '</hook_url>\n  <api_key>' + (self.secret.get() or 'PASTE-THE-WEBHOOK-SECRET-HERE') + '</api_key>\n  <level>3</level>\n  <alert_format>json</alert_format>\n</integration>')
        self.block.setText(self.text)
        self.path_b.setEnabled(bool(self.path.get()) and self.path.get() != d.get('path'))
        self.save_b.setEnabled(bool(self.secret.get()))
        self.check_b.setText('Check this secret' if self.secret.get() else 'Check the saved secret')
        self.check_b.updateGeometry()

    def save(self):
        s = self.secret.get()
        if self.ask('Save this webhook secret?', 'Afterwards Wazuh must send the same secret: paste the block below into ossec.conf on the Wazuh manager and restart it.', 'Save secret'):
            self.task(lambda: self.be.save_webhook_secret(s), lambda r: (self.n1.show_(r[1], 'ok' if r[0] else 'bad'), self.reload(), self.app.watch(True)), lambda m: self.n1.show_(m, 'bad'), self.save_b)

    def check(self):
        s = self.secret.get() or None
        self.task(lambda: self.be.check_webhook(s), lambda r: self.n1.show_(r[1], 'ok' if r[0] == 200 else 'bad'), lambda m: self.n1.show_(m, 'bad'), self.check_b)

    def let_in(self):
        def done(r):
            self.app.toast(r[1] if r[0] else 'That did not work', 'ok' if r[0] else 'bad', '' if r[0] else S.short(r[1], 700), 10 if r[0] else 20)
            self.reload()
            self.app.watch(True)
        wall = (' On Linux, Docker opens its port past the firewall (ufw), so a rule there keeps nobody out: stack/README.md, "Let other machines reach n8n", has the rule that lets in the Wazuh manager alone.'
                if S.docker_past_firewall() else ' In the firewall of this computer, allow its port only for the address of the Wazuh manager.')
        if self.ask('Let other machines reach n8n?', 'n8n then answers in every network this computer is in: its page, the webhooks and the forms.' + wall + '\n\n'
                    'n8n restarts, which takes about a minute. To close it again, set N8N_BIND to 127.0.0.1 on the Docker page.', 'Let them in'):
            self.task(self.be.open_to_network, done, btn=self.near_b, busy='n8n restarts (about a minute)…')

    def change_path(self):
        p = self.path.get()
        if self.ask(f'Change the path to "{p}"?', 'Wazuh must then send its alerts to the new address. Alerts sent to the old one are no longer received.', 'Change path'):
            self.task(lambda: self.be.set_webhook_path(p), lambda m: (self.n1.show_(m, 'ok'), self.reload(), self.app.watch(True)), lambda m: self.n1.show_(m, 'bad'), self.path_b)

    def touch(self):
        d = self.data or {}
        a, u, p = self.addr.get(), self.user.get(), self.pw.get()
        self.api_b.setEnabled((a != d.get('manager', '') or bool(u or p) or bool(self.form.changes())) and getattr(self.form, 'ok', True))
        self.test_b.setEnabled(bool(a and u and p))
        set_tip(self.test_b, '' if u and p else 'Type the user and the password to test them')

    def test(self):
        a, u, p = self.addr.get(), self.user.get(), self.pw.get()
        self.task(lambda: self.be.wazuh_test(a, u, p), lambda r: self.n3.show_(r[1], 'ok' if r[0] else 'bad'), lambda m: self.n3.show_(m, 'bad'), self.test_b)

    def save_api(self):
        a, u, p, cfg = self.addr.get(), self.user.get(), self.pw.get(), self.form.changes()
        a = '' if a == self.data['manager'] else a                          # unchanged: leave the workflow alone

        def done(m):
            self.user.clear()
            self.pw.clear()
            self.form.load(dict(self.form.saved, **cfg))
            self.n3.show_(m, 'ok')
            self.reload()
            self.app.watch(True)
        self.task(lambda: self.be.save_wazuh(a, u, p, cfg), done, lambda m: self.n3.show_(m, 'bad'), self.api_b)


# ── Slack ────────────────────────────────────────────────────────────────────
class SlackPage(Page):
    name = 'Slack'
    about = 'Where new incidents, their updates and block approvals are posted.'

    def build(self):
        self.actions.addWidget(Btn('Test step by step', 'plug-zap', on=lambda: self.app.show('Troubleshoot', tab='test', test='slack')))
        self.listed = {}
        # 1. the app
        self.token, self.n1, self.p1 = Secret(on=lambda t: self.touch()), Note(), Pill()
        self.ttest_b, self.token_b = Btn('Test the saved token', 'plug-zap', on=self.test_token), Btn('Save token', kind='primary', on=self.save_token)
        self.s1 = Section('The Slack app', 'Once per workspace. The bot token lets the pipeline post messages.', 1, aside=(self.p1,), hint=' ', actions=(self.ttest_b, self.token_b))
        how = box(Numbered(['At api.slack.com/apps press "Create New App", then "From scratch".', 'Under "OAuth & Permissions" add the bot token scopes chat:write and channels:read.', 'Press "Install to Workspace" and copy the "Bot User OAuth Token".']),
                  hbox(Btn('Open api.slack.com/apps', out=True, on=lambda: self.app.open_url('https://api.slack.com/apps')), None), gap=11)
        self.s1.add(Grid(how, box(Field('Bot token', self.token, 'It starts with xoxb-. Leave it empty to keep the saved one.'), self.n1, gap=12), least=340, gap=(34, 18)))
        # 2. the channels
        self.channel, self.same, self.appr = Combo(edit=True, hint='#soc-alerts', on=self.touch), Toggle('Block approvals go to the same channel', 'Switch it off to send them somewhere only a few people can answer.', True, lambda v: self.touch()), Combo(edit=True, hint='#soc-approvals', on=self.touch)
        self.load_b, self.test_b, self.save_b = Btn('Load my channels', 'list-filter', size='md', on=self.channels), Btn('Send a test message', 'send', on=self.send), Btn('Save channels', kind='primary', on=self.save)
        self.af, self.n2, self.p2 = Field('Approvals channel', self.appr), Note(), Pill()
        self.s2 = Section('The channels', 'New incidents are posted here, and each one gets its own thread for updates. First invite the app: open the channel in Slack and type  /invite @your-app-name', 2, aside=(self.p2,), hint=' ', actions=(self.test_b, self.save_b))
        self.s2.add(Field('Alerts channel', self.channel, 'Pick from the list, or type the name (#soc-alerts) or the ID (C0123ABC456).', self.load_b), self.same, self.af, self.n2)
        # 3. how many
        self.s3 = CfgSection(self, 'How many alerts', [{'key': 'notify_budget_per_hour', 'label': 'New-incident alerts per hour', 'kind': 'int', 'min': 1, 'max': 10000, 'unit': 'at most', 'hint': 'BLOCK escalations always get through.'}], n=3)
        self.add(self.s1, self.s2, self.s3)

    def load(self):
        return self.be.slack_state()

    def fill(self, d):
        ok = d['cred']['state'] == 'set'
        self.p1.set('ok' if ok else 'todo', 'Token saved' if ok else 'Token needed')
        self.s1.hint(f"Saved token: {d['cred']['text']}.")
        self.p2.set('ok' if d['channel'] else 'todo', 'Posting' if d['channel'] else 'No channel yet')
        self.s2.hint(f"Alerts go to {d['channel']}" + (f", approvals to {d['approve']}" if d['approve'] else '') + '.' if d['channel'] else 'Without a channel, Slack only records what it would post.')
        self.channel.lineEdit().setPlaceholderText(d['channel'] or '#soc-alerts')
        self.same.set(not d['approve'])
        self.appr.put(d['approve'])
        self.s3.form.load(d['cfg'])
        self.touch()

    def touch(self):
        d = self.data or {'approve': ''}
        t = self.token.get()
        self.token_b.setEnabled(bool(t))
        self.ttest_b.setText('Test this token' if t else 'Test the saved token')
        self.ttest_b.updateGeometry()
        vis(self.af, not self.same.on())
        self.save_b.setEnabled(bool(self.channel.get()) or (bool(d['approve']) if self.same.on() else self.appr.get() != d['approve']))

    def pick(self, w):
        """(what was typed, or the channel of the list)"""
        t = w.get()
        c = self.listed.get(t)
        return ('' if c else t), c

    def save_token(self):
        t = self.token.get()
        if not t.startswith('xoxb-') and not self.ask('Save this token anyway?', 'A bot token normally starts with xoxb-. The one you typed does not.', 'Save it'):
            return
        self.task(lambda: self.be.save_slack(token=t), lambda m: (self.token.clear(), self.n1.show_(m, 'ok'), self.reload(), self.app.watch(True)), lambda m: self.n1.show_(m, 'bad'), self.token_b)

    def test_token(self):
        t = self.token.get()
        self.task(lambda: self.be.slack_test(t), lambda r: self.n1.show_(r[1], 'ok' if r[0] else 'bad'), lambda m: self.n1.show_(m, 'bad'), self.ttest_b)

    def channels(self):
        t = self.token.get()

        def done(cs):
            self.listed = {'#' + c['name'] + ('' if c['member'] else '   (app not invited yet)'): c for c in cs}
            for w in (self.channel, self.appr):
                w.options(list(self.listed))
            self.n2.show_(f'{len(cs)} channels found: pick one. Channels marked "app not invited yet" need  /invite @your-app-name  first.', 'info')
            self.channel.showPopup()
        self.task(lambda: self.be.slack_channels(t), done, lambda m: self.n2.show_(m, 'bad'), self.load_b)

    def save(self):
        text, listed = self.pick(self.channel)
        if self.same.on():
            approve = 'same' if self.data['approve'] else None
        else:
            at, al = self.pick(self.appr)
            if not at and not al:
                return self.n2.show_('Type or pick the approvals channel, or let approvals go to the same channel.', 'bad')
            approve = None if at == self.data['approve'] else (at, al)
        self.task(lambda: self.be.save_slack(channel_text=text, listed=listed, approve=approve), lambda m: (self.channel.put(''), self.n2.show_(m, 'ok'), self.reload(), self.app.watch(True)), lambda m: self.n2.show_(m, 'bad'), self.save_b)

    def send(self):
        t, (text, listed) = self.token.get(), self.pick(self.channel)
        where = '#' + listed['name'] if listed else text or (self.data or {}).get('channel')
        if not where:
            return self.n2.show_('Pick or type the channel to send the test message to.', 'bad')
        if self.ask('Post a test message?', f'It appears in {where}.', 'Post it'):
            self.task(lambda: self.be.slack_send_test(t, text, listed), lambda r: self.n2.show_(r[1], 'ok' if r[0] else 'bad'), lambda m: self.n2.show_(m, 'bad'), self.test_b)


# ── Jira ─────────────────────────────────────────────────────────────────────
def best_type(sp, keep=''):
    """the type in use, then Incident, then Task"""
    names = [t['name'] for t in (sp or {}).get('types', [])]
    return keep if keep in names else next((n for n in names if re.search('incident', n, re.I)), None) or next((n for n in names if n.lower() == 'task'), None) or (names[0] if names else keep)


class JiraPage(Page):
    name = 'Jira'
    about = 'Tickets for REVIEW and BLOCK incidents: created, updated as the incident changes, and closed when it closes.'

    def build(self):
        self.spaces, self.asked = {}, False
        self.jira_b = Btn('Open Jira', out=True, on=lambda: self.app.open_url(self.data['site']))
        self.actions.addWidget(self.jira_b)
        # 1. the account
        self.site, self.email, self.token = Line(hint='https://your-team.atlassian.net'), Line(hint='keeps the saved one'), Secret(enter=self.connect)
        self.p1, self.n1, self.con_b = Pill(), Note(), Btn('Connect', 'plug-zap', 'primary', on=self.connect)
        self.s1 = Section('Your Jira account', 'Type the site address, your e-mail and an API token, and press Connect: the app tests them, saves them in n8n and lists your spaces.', 1, aside=(self.p1,), hint=' ', actions=(Btn('Create an API token', out=True, on=lambda: self.app.open_url(H.TOKEN_URL)), self.con_b))
        self.s1.add(Grid((Field('Site address', self.site, 'The address you open Jira at. Any Jira page copied from the browser works too.'), True), Field('E-mail', self.email, 'Leave the e-mail and the token empty to keep the saved account.'),
                         Field('API token', self.token, 'Made with the plain "Create API token" button. A token "with scopes" does not work here.')), self.n1)
        # 2. where tickets go
        self.space, self.type = Combo(edit=True, hint='KAN', enter=self.find, pick=lambda i: self.picked()), Combo()
        self.find_b, self.check_b, self.save_b = Btn('Find', 'search', size='md', on=self.find), Btn('Check only', on=self.check), Btn('Save and check', kind='primary', on=self.save)
        self.p2, self.n2, self.steps = Pill(), Note(), Steps(self.app)
        self.s2 = Section('Where tickets go', 'The space key says in which Jira space the tickets are created. Jira used to call a space a project.', 2, aside=(self.p2,), hint='Jira is asked first whether it accepts such a ticket. Nothing is created by that.', actions=(self.check_b, self.save_b))
        self.s2.add(Grid(Field('Space key', self.space, 'The letters in front of your ticket numbers: KAN in KAN-12. Pick it from the list, or type it and press Find.', self.find_b), Field('Issue type', self.type, 'What kind of ticket to create. Jira also calls it work type.')), self.n2, self.steps)
        # the tickets
        self.sync_b = Btn('Re-sync tickets', 'refresh-cw', 'primary', on=lambda: self.app.show('Tickets', sync=True))
        self.s3 = Section('The tickets', ' ', hint='Try failed tickets again, create missing ones, or make deleted ones again.', actions=(Btn('See all tickets', 'ticket-check', on=lambda: self.app.show('Tickets')), self.sync_b))
        self.s4 = CfgSection(self, 'Ticket rules', [
            {'key': 'ticket_budget_per_hour', 'label': 'New tickets per hour', 'kind': 'int', 'min': 1, 'max': 10000, 'unit': 'at most', 'hint': 'The others follow when there is room. BLOCK and critical incidents always get one.'},
            {'key': 'jira_done_transition_name', 'label': 'Closing status (optional)', 'hint': 'Leave it empty. There is no transition ID to fill in: the pipeline looks up the one that leads to a "done" status on each ticket. Type a name, like Resolved, only to prefer that one.'},
            {'key': 'ticket_info_band', 'label': 'Low-risk incidents get a ticket too', 'kind': 'bool', 'hint': 'The INFO band. Normally these are only recorded.'}], n=3, hint='Used from the next ticket on.')
        self.add(self.s1, self.s2, self.s3, self.s4)

    def load(self):
        return self.be.jira_state()

    def fill(self, d):
        chk = d['check'] or {}
        signed, ready = d['cred']['state'] == 'set' and bool(chk.get('user')), bool(d['project']) and chk.get('state') in ('ok', 'warn')
        vis(self.jira_b, bool(d['site']))
        if d['site'] and not self.site.get():
            self.site.setText(d['site'])
        self.p1.set('ok' if signed else 'todo', 'Connected as ' + chk['user'] if signed else 'Not connected')
        self.s1.hint('Already connected: leave the fields as they are.' if signed else f"Account: {d['cred']['text']}.")
        self.put(d['spaces'])
        self.p2.set('ok' if ready else 'warn' if d['project'] else 'todo', f"{d['project']} as {d['issue_type']}" if d['project'] else 'Space key needed')
        if d['project'] and not self.space.get():
            self.space.put(next((k for k, x in self.spaces.items() if x['id'] == d['project_id']), d['project']))
            self.picked(d['issue_type'])
        if not d['project'] and not self.n2.isVisible():
            self.n2.show_('No space is set, so no tickets are created: the pipeline only writes down the ones it would create. Set the space key and the issue type, then press "Save and check".', 'bad')
            self.suggest()
        if chk.get('steps') and not self.steps.lay.count():
            self.steps.show_(chk['steps'], self.check)
        self.check_b.setEnabled(bool(d['project']))
        n = d['no_ticket']['n']
        self.s3.about.show_(f"{H.plural(n, 'open incident')} {'has' if n == 1 else 'have'} no ticket. New and changed incidents get theirs by themselves." if n else 'Every open REVIEW and BLOCK incident has its ticket.')
        self.s3.about.show()
        self.sync_b.setEnabled(ready)
        self.s4.form.load(d['cfg'])
        if d['cred']['state'] == 'set' and not d['spaces'] and not self.asked:      # connected, but the spaces were never listed: do it now
            self.asked = True
            self.task(lambda: self.be.run_check('jira', {'list': True}), self.got, lambda m: self.n1.show_(m, 'bad'), self.find_b)

    # spaces: {text in the list: space}
    def put(self, spaces):
        if spaces:
            self.spaces = {f"{x['key']}  ·  {x['name']}": x for x in spaces}
            self.space.options(list(self.spaces))

    def chosen(self):
        t = self.space.get()
        if t in self.spaces:
            return self.spaces[t]
        try:
            key = S.jira_key_of(t)
        except S.UserError:
            return None
        return next((x for x in self.spaces.values() if x['key'] == key), None)

    def picked(self, keep=''):
        sp = self.chosen()
        self.type.options([t['name'] for t in (sp or {}).get('types', [])] or ([keep] if keep else []))
        self.type.set(best_type(sp, keep))

    def suggest(self):
        """nothing chosen yet: offer the only real space, so it is one click"""
        real = [t for t, x in self.spaces.items() if not x['name'].startswith('(Example)')]
        if len(real) == 1 and not self.space.get() and not (self.data or {}).get('project'):
            self.space.put(real[0])
            self.picked()
            self.n2.show_(f'No tickets are created yet: the space key is not set. Suggested: {real[0]} as {self.type.get()}. Press "Save and check" to use it, or choose another.', 'warn')

    def got(self, r):
        lst, res = r.get('list') or {}, r['result']
        self.put(lst.get('projects') or [])
        if res.get('code') == 'no_site' or (res.get('steps') and res['steps'][0]['state'] == 'bad'):
            return self.n1.show_(S.upper1(res.get('text', '')) + '. ' + res.get('fix', ''), 'bad')
        n = len(lst.get('projects') or [])
        self.n1.show_(f"Connected to {res.get('site', '').replace('https://', '')} as {res.get('user', '')}. " + (f"{H.plural(n, 'space')} to choose from." if n else 'This account may not create tickets in any space. Ask a Jira admin for access to one, or create a space in Jira first.'), 'ok' if n else 'bad')
        self.suggest()

    def connect(self):
        site, email, tok = self.site.get(), self.email.get(), self.token.get()
        self.n1.show_('Connecting…', 'wait')

        def done(r):
            self.token.clear()
            self.email.clear()
            self.got(r)
            self.reload()
            self.app.watch(True)
        self.task(lambda: self.be.jira_connect(site, email, tok), done, lambda m: self.n1.show_(m, 'bad'), self.con_b)

    def find(self, then=None):
        """look a typed key up in Jira"""
        if not self.space.get():
            return self.n2.show_('Type the space key first (the letters in front of your ticket numbers), or pick it from the list.', 'bad')
        if self.chosen():
            self.picked(self.type.get())
            return then and then()
        t = self.space.get()
        self.n2.show_('Looking it up in Jira…', 'wait')

        def done(sp):
            self.put(sorted([x for x in self.spaces.values() if x['id'] != sp['id']] + [sp], key=lambda x: x['key']))
            self.space.put(next(k for k, x in self.spaces.items() if x['id'] == sp['id']))
            self.picked(self.type.get())
            self.n2.show_(f"Found: {sp['name']} ({sp['key']}). Pick the issue type and press \"Save and check\".", 'ok')
            if then:
                then()
        self.task(lambda: self.be.jira_space(t), done, lambda m: self.n2.show_(m, 'bad'), self.find_b)

    def save(self):
        sp = self.chosen()
        if not sp:
            return self.find(self.save)
        ty = next((x for x in sp['types'] if x['name'] == self.type.get()), None) or next((x for x in sp['types'] if x['name'] == best_type(sp)), None)
        if not ty:
            return self.n2.show_('Pick the issue type.', 'bad')
        self.n2.show_('Asking Jira whether it accepts such a ticket (none is created), then saving. About 10 seconds…', 'wait')
        self.steps.show_([])

        def done(r):
            saved, res = r
            self.steps.show_(res.get('steps', []), self.check)
            if not saved:
                return self.n2.show_(f"Not saved: {res.get('text', '')}. {res.get('fix', '')}", 'bad')
            self.n2.show_(f"Saved. From now on every new REVIEW and BLOCK incident gets a ticket in {sp['name']} ({sp['key']}) as {ty['name']}." + ('' if res.get('state') == 'ok' else ' ' + S.upper1(res.get('text', '')) + '.'), 'ok' if res.get('state') in ('ok', 'warn') else 'warn')
            self.reload()
            self.app.watch(True)
        self.task(lambda: self.be.save_jira_space(sp, ty), done, lambda m: self.n2.show_(m, 'bad'), self.save_b)

    def check(self):
        self.steps.show_([])
        self.n2.show_('Checking with the saved account. Nothing is created…', 'wait')

        def done(r):
            res = r['result']
            self.steps.show_(res.get('steps', []), self.check)
            self.n2.show_(S.upper1(res.get('text', '')) + '.', {'ok': 'ok', 'bad': 'bad'}.get(res.get('state'), 'warn'))
            self.app.watch()
        self.task(lambda: self.be.run_check('jira'), done, lambda m: self.n2.show_(m, 'bad'), self.check_b)


# ── Threat intel ─────────────────────────────────────────────────────────────
class Service(Section):
    def __init__(self, page, spec):
        self.page, self.spec, self.cap = page, spec, spec['caps'][0]
        self.p, self.n = Pill(), Note()
        self.get, self.test_b, self.save_b = Btn('Get a free key', kind='ghost', out=True, on=lambda: page.app.open_url(spec['signup'])), Btn('Test', on=self.test), Btn('Save', kind='primary', on=self.save)
        super().__init__(spec['title'], spec['what'], aside=(self.p,), hint=' ', actions=(self.get, self.test_b, self.save_b))
        self.w = {k: Secret(on=lambda t: self.touch()) if secret else Line(hint='keeps the saved one', on=lambda t: self.touch()) for k, _, secret in spec['fields']}
        self.form = CfgForm([{'key': self.cap, 'label': 'Lookups per day', 'kind': 'int', 'min': 0, 'max': 10 ** 7, 'unit': 'at most', 'hint': 'Keeps you inside the free plan.'}], cols=1)
        self.form.changed.connect(self.touch)
        g = Grid(cols=len(spec['fields']) + 1, least=230)
        for i, (k, label, _) in enumerate(spec['fields']):
            g.add(Field(label, self.w[k], 'Leave empty to keep the saved value.' if i == len(spec['fields']) - 1 else ''))
        g.add(self.form)
        self.add(g, self.n)

    def typed(self):
        return {k: w.get() for k, w in self.w.items()}

    def touch(self):
        self.save_b.setEnabled((any(self.typed().values()) or bool(self.form.changes())) and getattr(self.form, 'ok', True))

    def show_(self, st, caps):
        self.p.set(st['health'] if st['health'] != 'unknown' else 'wait', {'ok': 'Working', 'bad': 'Key rejected', 'off': 'No key yet', 'unknown': 'Not confirmed yet'}[st['health']])
        self.hint(S.upper1(st['text']))
        vis(self.get, st['health'] != 'ok')
        self.form.load(caps)
        self.touch()

    def test(self):
        f, be, key = self.typed(), self.page.be, self.spec['key']
        if any(f.values()):
            return self.page.task(lambda: be.ti_test(key, f), lambda r: self.n.show_(r[1], 'ok' if r[0] else 'bad'), lambda m: self.n.show_(m, 'bad'), self.test_b)
        self.page.task(lambda: be.test_saved_cred(key), lambda r: self.n.show_('The saved key works.' if r[0] else 'n8n could not confirm the saved key: ' + r[1], 'ok' if r[0] else 'warn'), lambda m: self.n.show_(m, 'bad'), self.test_b)

    def save(self):
        f, caps, be = self.typed(), self.form.changes(), self.page.be

        def done(m):
            for w in self.w.values():
                w.clear()
            self.form.load(dict(self.form.saved, **caps))
            self.n.show_(m, 'ok')
            self.page.reload()
            self.page.app.watch(True)
        self.page.task(lambda: be.ti_save(self.spec['key'], f, caps), done, lambda m: self.n.show_(m, 'bad'), self.save_b)


class ThreatIntelPage(Page):
    name = 'Threat intel'
    about = 'Reputation and context for attacker addresses, domains, URLs and file hashes. Each service is used as soon as its key works. CISA KEV and FIRST EPSS need no key.'

    def build(self):
        self.retry = Btn('Retry rejected services', 'rotate-cw', tip='A service whose key was rejected is skipped for an hour. This tries all of them again at once.', on=self.unpark)
        self.actions.addWidget(self.retry)
        self.s = {x['key']: Service(self, x) for x in S.TI_SPECS}
        self.add(*self.s.values())

    def load(self):
        return self.be.ti_status(), self.be.cfg([k for s in S.TI_SPECS for k in s['caps']])

    def fill(self, d):
        for st in d[0]:
            self.s[st['key']].show_(st, d[1])

    def unpark(self):
        self.task(self.be.ti_unpark, lambda m: (self.app.toast(m, 'ok'), self.reload(), self.app.watch(True)), btn=self.retry)


__all__ = ['OverviewPage', 'WazuhPage', 'SlackPage', 'JiraPage', 'ThreatIntelPage']
assert QTimer
