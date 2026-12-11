# -*- coding: utf-8 -*-
"""
live.py: the pictures of the Health page: the live map of the pipeline, alerts over time, and the numbers above them.
"""
from __future__ import annotations

import math
from datetime import datetime

from PySide6.QtCore import QPointF, QRect, QRectF, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QFontMetrics, QPainter, QPainterPath, QPen, QPixmap, QRadialGradient, QRegion
from PySide6.QtWidgets import QSizePolicy, QWidget

from soar_core import upper1

from .kit import Row, Text, dot, draw_icon, rounded, state_of, tip_now, vbox
from .look import font, look

PATH = [('intake', 'Wazuh', 'radar'), ('ti', 'Threat intel', 'siren'), ('ai', 'AI triage', 'brain-circuit'), ('pipeline', 'Decision', 'scale')]
OUT = [('slack', 'Slack', 'hash'), ('jira', 'Jira', 'ticket'), ('wazuh', 'Blocking', 'shield-ban')]
BASE = [('docker', 'Docker', 'container'), ('n8n', 'n8n', 'boxes'), ('db', 'Database', 'database')]


def wrap2(text, f, width, lines=2):
    """the text in at most some lines, the last one cut with …"""
    fm, out, words = QFontMetrics(f), [], text.split()
    while words and len(out) < lines:
        cur = words.pop(0)
        while words and fm.horizontalAdvance(cur + ' ' + words[0]) <= width:
            cur += ' ' + words.pop(0)
        if len(out) == lines - 1 and words:
            cur = fm.elidedText(cur + ' ' + ' '.join(words), Qt.ElideRight, width)
            words = []
        out.append(fm.elidedText(cur, Qt.ElideRight, width))
    return out


class FlowMap(QWidget):
    """the way an alert takes through the pipeline, with the state of every part on it; a click opens its page"""
    picked = Signal(str)
    STRIP = 42

    def __init__(self):
        super().__init__()
        self.parts, self.worst, self.over, self.base, self.phase = {}, 'off', '', None, 0.0
        self.setMouseTracking(True)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)
        self.timer = QTimer(self)
        self.timer.setInterval(45)
        self.timer.timeout.connect(self.tick)
        look.changed.connect(self.redraw)

    def set(self, parts, worst):
        new = {p['id']: p for p in parts}
        if new != self.parts or worst != self.worst:
            self.parts, self.worst = new, worst
            self.redraw()

    def redraw(self):
        self.base = None
        self.update()

    def small(self):
        return self.width() < 940

    def sizeHint(self):
        return QSize(900, (368 if self.small() else 278) + self.STRIP)

    def resizeEvent(self, e):
        self.setFixedHeight(self.sizeHint().height())
        self.redraw()

    def showEvent(self, e):
        self.timer.start()

    def hideEvent(self, e):
        self.timer.stop()

    def tick(self):
        if not self.window().isActiveWindow() and not self.property('always'):
            return                                                         # nobody looks: nothing has to move
        self.phase = (self.phase - 1.15) % 32
        self.update(self.zone)

    # ── where everything is ──
    def rects(self):
        w, n, o = self.width(), {}, {}
        if self.small():
            g = 26
            nw = (w - 40 - 3 * g) / 4
            for i, x in enumerate(PATH):
                n[x[0]] = QRectF(20 + i * (nw + g), 22, nw, 132)
            ow = (w - 40 - 2 * 14) / 3
            for i, x in enumerate(OUT):
                o[x[0]] = QRectF(20 + i * (ow + 14), 270 - 2, ow, 76)
            return n, o
        g, fan = 36, 66
        ow = max(236, w * .205)
        nw = (w - 40 - ow - fan - 3 * g) / 4
        for i, x in enumerate(PATH):
            n[x[0]] = QRectF(20 + i * (nw + g), 73, nw, 132)
        for i, x in enumerate(OUT):
            o[x[0]] = QRectF(w - 20 - ow, 22 + i * 82, ow, 70)
        return n, o

    def wires(self):
        """[(path, the part it leads to)]"""
        n, o = self.rects()
        ids, out = [x[0] for x in PATH], []
        for a, b in zip(ids, ids[1:]):
            q = QPainterPath(QPointF(n[a].right(), n[a].center().y()))
            q.lineTo(n[b].left(), n[b].center().y())
            out.append((q, b))
        s = n['pipeline']
        for id, r in o.items():
            if self.small():
                y = (s.bottom() + r.top()) / 2
                q = QPainterPath(QPointF(s.center().x(), s.bottom()))
                e = QPointF(r.center().x(), r.top())
                q.cubicTo(QPointF(s.center().x(), y + 12), QPointF(e.x(), y - 12), e)
            else:
                q = QPainterPath(QPointF(s.right(), s.center().y()))
                d = (r.left() - s.right()) * .55
                q.cubicTo(QPointF(s.right() + d, s.center().y()), QPointF(r.left() - d, r.center().y()), QPointF(r.left(), r.center().y()))
            out.append((q, id))
        return out

    def strip(self):
        y, w = self.height() - self.STRIP, self.width() / 3
        return {x[0]: QRectF(i * w, y, w, self.STRIP) for i, x in enumerate(BASE)}

    # ── drawing: what does not move is kept as a picture ──
    def picture(self):
        dpr = self.devicePixelRatioF()
        pm = QPixmap(round(self.width() * dpr), round(self.height() * dpr))
        pm.setDevicePixelRatio(dpr)
        pm.fill(Qt.transparent)
        p = QPainter(pm)
        p.setRenderHint(QPainter.Antialiasing)
        full = QRectF(0, 0, self.width(), self.height()).adjusted(.5, .5, -.5, -.5)
        shape = QPainterPath()
        shape.addRoundedRect(full, 12, 12)
        p.fillPath(shape, look.q('card'))
        p.save()
        p.setClipPath(shape)
        g = QRadialGradient(QPointF(self.width() * .08, -40), self.width() * .62)
        g.setColorAt(0, look.q(state_of(self.worst)[1], .07 if look.dark else .06))
        g.setColorAt(1, look.q(state_of(self.worst)[1], 0))
        p.fillRect(full, g)
        p.setPen(Qt.NoPen)
        p.setBrush(look.q('text', .07 if look.dark else .09))
        h = self.height() - self.STRIP
        for y in range(10, int(h), 18):
            for x in range(10, self.width(), 18):
                p.drawEllipse(QPointF(x, y), .9, .9)
        p.fillRect(QRectF(0, h, self.width(), self.STRIP), look.q('raised'))
        p.setPen(QPen(look.q('border'), 1))
        p.drawLine(QPointF(0, h + .5), QPointF(self.width(), h + .5))
        n, o = self.rects()
        for id, title, ic in PATH:
            self.node(p, id, title, ic, n[id], False)
        for id, title, ic in OUT:
            self.node(p, id, title, ic, o[id], True)
        for i, (id, title, ic) in enumerate(BASE):
            r, part = self.strip()[id], self.parts.get(id)
            if i:
                p.setPen(QPen(look.q('border'), 1))
                p.drawLine(QPointF(r.x() + .5, r.y()), QPointF(r.x() + .5, r.bottom()))
            if self.over == id:
                p.fillRect(r.adjusted(1, 1, 0, 0), look.q('hover', .6))
            dot(p, (part or {}).get('state', 'unknown'), r.x() + 24, r.center().y(), 3.6)
            draw_icon(p, ic, r.x() + 37, r.center().y() - 7, 14, 'dim')
            p.setFont(font(12, 500))
            p.setPen(look.q('text'))
            x = r.x() + 59
            p.drawText(QRectF(x, r.y(), 90, r.height()), Qt.AlignVCenter, title)
            x += QFontMetrics(p.font()).horizontalAdvance(title) + 10
            p.setFont(font(12))
            p.setPen(look.q('muted'))
            t = (part or {}).get('text', 'Looking…')
            p.drawText(QRectF(x, r.y(), r.right() - x - 10, r.height()), Qt.AlignVCenter, QFontMetrics(p.font()).elidedText(t, Qt.ElideRight, int(r.right() - x - 12)))
        p.restore()
        p.setBrush(Qt.NoBrush)
        p.setPen(QPen(look.q('border'), 1))
        p.drawRoundedRect(full, 12, 12)
        p.end()
        return pm

    def node(self, p, id, title, ic, r, row):
        part = self.parts.get(id) or {}
        s = part.get('state', 'unknown')
        edge = look.q('bad', .6) if s == 'bad' else look.q('warn', .55) if s == 'warn' else look.q('dim') if self.over == id else look.q('border2')
        p.setBrush(look.q('hover') if self.over == id else look.q('raised'))
        p.setPen(QPen(edge, 1))
        p.drawRoundedRect(r, 10, 10)
        ix, iy = r.x() + 13, r.y() + (r.height() / 2 - 17 if row else 13)
        p.setBrush(look.q('card'))
        p.setPen(QPen(look.q('border2'), 1))
        p.drawRoundedRect(QRectF(ix + .5, iy + .5, 33, 33), 8, 8)
        draw_icon(p, ic, ix + 9, iy + 9, 16, {'ok': 'brand', 'bad': 'bad', 'warn': 'warn'}.get(s, 'dim'))
        dot(p, s, r.right() - 18, r.y() + (19 if row else 30), 3.8)
        x = ix + 46 if row else r.x() + 14
        y = r.y() + (13 if row else 57)
        w = int(r.right() - x - (28 if row else 12))
        p.setFont(font(13, 500))
        p.setPen(look.q('text'))
        p.drawText(QRectF(x, y, w, 18), Qt.AlignVCenter, title)
        f = font(12)
        p.setFont(f)
        p.setPen(look.q('muted'))
        for i, t in enumerate(wrap2(upper1(part.get('short') or part.get('text') or 'Looking…'), f, int(r.right() - x - 12), 2)):
            p.drawText(QRectF(x, y + 20 + i * 16, r.right() - x - 8, 16), Qt.AlignVCenter, t)

    def paintEvent(self, e):
        if self.base is None:
            self.base = self.picture()
            self.lines = self.wires()
            z = QRegion()
            for q, _ in self.lines:
                z += q.boundingRect().adjusted(-3, -3, 3, 3).toAlignedRect()
            self.zone = z
        p = QPainter(self)
        p.drawPixmap(0, 0, self.base)
        p.setRenderHint(QPainter.Antialiasing)
        p.setBrush(Qt.NoBrush)
        for q, id in self.lines:
            s = (self.parts.get(id) or {}).get('state', 'unknown')
            if s in ('ok', 'warn'):
                p.setPen(QPen(look.q('border2'), 1.5))
                p.drawPath(q)
                pen = QPen(look.q('brand'), 2, Qt.CustomDashLine, Qt.RoundCap)
                pen.setDashPattern([4, 28])
                pen.setDashOffset(self.phase)
                p.setPen(pen)
            else:
                pen = QPen(look.q('bad') if s == 'bad' else look.q('border2'), 1.5, Qt.CustomDashLine)
                pen.setDashPattern([3, 3])
                p.setPen(pen)
            p.drawPath(q)

    # ── the mouse ──
    def at(self, pos):
        n, o = self.rects()
        return next((id for id, r in {**n, **o, **self.strip()}.items() if r.contains(pos)), '')

    def mouseMoveEvent(self, e):
        id = self.at(e.position())
        if id != self.over:
            self.over = id
            self.setCursor(Qt.PointingHandCursor if id else Qt.ArrowCursor)
            self.redraw()
            part = self.parts.get(id)
            tip_now(self, f"{part['title']}: {upper1(part['text'])}" if part else '', e.globalPosition().toPoint())

    def leaveEvent(self, e):
        self.over = ''
        self.redraw()

    def mouseReleaseEvent(self, e):
        part = self.parts.get(self.at(e.position()))
        if part:
            self.picked.emit(part['page'])


# ── alerts over time, by what became of them ─────────────────────────────────
SERIES = [('block', 'Block', 'the most serious', 'block'), ('review', 'Review', 'a person should look', 'review'), ('info', 'Info', 'low risk, recorded only', 'low'), ('open', 'Not decided yet', 'still being worked on', 'open')]
STEP = {'24h': 3600, '7d': 21600, '30d': 86400}
total = lambda b: b['block'] + b['review'] + b['info'] + b['open']


def bar_name(span, t):
    a = datetime.fromtimestamp(t)
    return a.strftime('%a ') + f'{a.day} ' + a.strftime('%b') + ('' if span == '30d' else a.strftime(', %H:%M – ') + datetime.fromtimestamp(t + STEP[span]).strftime('%H:%M'))


class Chart(QWidget):
    L, R, TOP, B = 46, 8, 10, 24

    def __init__(self, height=276):
        super().__init__()
        self.a, self.over = None, None
        self.setMouseTracking(True)
        self.setFixedHeight(height)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Fixed)

    def set(self, a):
        self.a, self.over = a, None
        self.setAccessibleName(f"Alerts per {a['step']}: {a['alerts']:,} in all. The button Table shows the numbers.")
        self.update()

    def geo(self):
        n = len(self.a['bars'])
        step = (self.width() - self.L - self.R) / max(1, n)
        return n, step, max(3.0, min(24.0, step * .64)), self.height() - self.TOP - self.B

    @staticmethod
    def ticks(top):
        if top <= 4:
            return list(range(int(top) + 1)) if top else [0, 1]
        raw = top / 4
        e = 10 ** math.floor(math.log10(raw))
        s = max(1, int(next(m * e for m in (1, 2, 2.5, 5, 10) if m * e >= raw)))
        return [i * s for i in range(math.ceil(top / s) + 1)]

    def paintEvent(self, e):
        if not self.a:
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        bars, (n, step, bw, ph) = self.a['bars'], self.geo()
        ts = self.ticks(max(map(total, bars)))
        top, span = ts[-1], self.a['span']
        y = lambda v: self.TOP + ph - v / top * ph
        p.setFont(font(11))
        for t in ts:
            p.setPen(QPen(look.q('border2' if t == 0 else 'grid'), 1))
            p.drawLine(QPointF(self.L, round(y(t)) + .5), QPointF(self.width() - self.R, round(y(t)) + .5))
            p.setPen(look.q('dim'))
            p.drawText(QRectF(0, y(t) - 8, self.L - 10, 16), Qt.AlignRight | Qt.AlignVCenter, f'{t / 1000:g}k' if t >= 10000 else f'{t:,}')
        if self.over is not None:
            p.fillRect(QRectF(self.L + step * self.over, self.TOP, step, ph), look.q('text', .05))
        for i, b in enumerate(bars):
            x, base = self.L + step * i + (step - bw) / 2, self.TOP + ph
            parts = [(k, c) for k, _, _, c in SERIES if b[k]]
            p.setPen(Qt.NoPen)
            for j, (k, c) in enumerate(parts):
                full = max(2.0, b[k] / top * ph)
                h = max(1.5, full - (2 if j else 0))
                base -= full
                p.setBrush(look.q(c))
                r = QRectF(x, base, bw, h)
                p.drawPath(rounded(p, r, min(4, h, bw / 2))) if j == len(parts) - 1 else p.drawRect(r)
            d = datetime.fromtimestamp(b['at'])
            if (d.hour < 6) if span == '7d' else (n - 1 - i) % (4 if span == '24h' else 5) == 0:
                p.setPen(look.q('dim'))
                p.setFont(font(11))
                p.drawText(QRectF(x + bw / 2 - 40, self.height() - 19, 80, 16), Qt.AlignCenter, d.strftime('%H:%M') if span == '24h' else d.strftime('%a ') + str(d.day) if span == '7d' else f'{d.day} ' + d.strftime('%b'))
        if not any(map(total, bars)):
            p.setFont(font(13))
            p.setPen(look.q('muted'))
            p.drawText(QRectF(self.L, 0, self.width() - self.L, self.height() - 30), Qt.AlignCenter, 'No alerts in this time.')
        if self.over is not None:
            self.tip(p, bars[self.over], self.L + step * self.over + step / 2, self.over > n / 2)

    def tip(self, p, b, x, left):
        rows = [s for s in SERIES if s[0] != 'open' or any(q['open'] for q in self.a['bars'])]
        w, h = 214, 40 + 19 * len(rows) + 26
        r = QRectF(max(2, min(self.width() - w - 2, x - w - 12 if left else x + 12)), 4, w, h)
        p.setBrush(look.q('popover'))
        p.setPen(QPen(look.q('border2'), 1))
        p.drawRoundedRect(r, 9, 9)
        p.setFont(font(12, 500))
        p.setPen(look.q('text'))
        p.drawText(QRectF(r.x() + 12, r.y() + 9, w, 18), Qt.AlignVCenter, bar_name(self.a['span'], b['at']))
        yy = r.y() + 33
        for k, label, _, c in rows:
            p.setPen(Qt.NoPen)
            p.setBrush(look.q(c))
            p.drawRoundedRect(QRectF(r.x() + 12, yy + 3, 4, 12), 2, 2)
            p.setFont(font(12))
            p.setPen(look.q('muted'))
            p.drawText(QRectF(r.x() + 24, yy, 120, 18), Qt.AlignVCenter, label)
            p.setPen(look.q('text'))
            p.drawText(QRectF(r.x(), yy, w - 12, 18), Qt.AlignVCenter | Qt.AlignRight, f'{b[k]:,}')
            yy += 19
        p.setPen(QPen(look.q('border'), 1))
        p.drawLine(QPointF(r.x() + 12, yy + 3.5), QPointF(r.right() - 12, yy + 3.5))
        p.setFont(font(12, 500))
        p.setPen(look.q('text'))
        p.drawText(QRectF(r.x() + 12, yy + 6, 120, 20), Qt.AlignVCenter, 'All alerts')
        p.drawText(QRectF(r.x(), yy + 6, w - 12, 20), Qt.AlignVCenter | Qt.AlignRight, f'{total(b):,}')

    def mouseMoveEvent(self, e):
        if self.a:
            n, step, _, _ = self.geo()
            i = int((e.position().x() - self.L) // step)
            i = i if 0 <= i < n else None
            if i != self.over:
                self.over = i
                self.update()

    def leaveEvent(self, e):
        self.over = None
        self.update()


class Legend(QWidget):
    """what the colours mean, with the sums"""

    def __init__(self):
        super().__init__()
        self.a = None
        self.setFixedHeight(22)

    def set(self, a):
        self.a = a
        self.update()

    def paintEvent(self, e):
        if not self.a:
            return
        p, x = QPainter(self), 0
        p.setRenderHint(QPainter.Antialiasing)
        for k, label, _, c in SERIES:
            n = sum(b[k] for b in self.a['bars'])
            if k == 'open' and not n:
                continue
            p.setPen(Qt.NoPen)
            p.setBrush(look.q(c))
            p.drawRoundedRect(QRectF(x, 6, 10, 10), 3, 3)
            x += 17
            for t, w, col in ((label, 400, 'muted'), (f'{n:,}', 500, 'text')):
                p.setFont(font(12, w))
                p.setPen(look.q(col))
                p.drawText(QRect(int(x), 0, 200, 22), Qt.AlignVCenter, t)
                x += QFontMetrics(p.font()).horizontalAdvance(t) + (7 if col == 'muted' else 20)


class Spark(QWidget):
    def __init__(self, values=()):
        super().__init__()
        self.v = list(values)
        self.setFixedSize(108, 36)

    def set(self, v):
        self.v = list(v)
        self.update()

    def paintEvent(self, e):
        if len(self.v) < 2:
            return
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        w, h, m = self.width(), self.height(), max(1, max(self.v))
        pts = [QPointF(2 + i / (len(self.v) - 1) * (w - 8), h - 4 - v / m * (h - 10)) for i, v in enumerate(self.v)]
        q = QPainterPath(pts[0])
        for x in pts[1:]:
            q.lineTo(x)
        a = QPainterPath(q)
        a.lineTo(pts[-1].x(), h - 2)
        a.lineTo(2, h - 2)
        a.closeSubpath()
        p.fillPath(a, look.q('low', .13))
        p.setPen(QPen(look.q('low'), 1.7, Qt.SolidLine, Qt.RoundCap, Qt.RoundJoin))
        p.drawPath(q)
        p.setPen(QPen(look.q('card'), 1.5))
        p.setBrush(look.q('low'))
        p.drawEllipse(pts[-1], 3, 3)


class Kpi(Row):
    """one number that matters"""

    def __init__(self, label, side=None):
        super().__init__()
        self.setProperty('kind', 'card')
        self.label, self.value, self.sub, self.side = Text(label, 'small', wrap=False), Text('–', 'num', wrap=False), Text('', 'small'), side
        from .kit import hbox
        v = hbox((self.value, 1), *([side] if side else []), gap=6)
        vbox(self.label, v, self.sub, None, gap=3, pad=(17, 13, 17, 13), parent=self)
        self.setSizePolicy(QSizePolicy.Expanding, QSizePolicy.Preferred)

    def set(self, value, sub):
        self.value.show_(value)
        self.sub.show_(sub)
