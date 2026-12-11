# -*- coding: utf-8 -*-
"""
kit.py: the building blocks of every page: cards, buttons, fields, notes, step lists, tables, small dialogs.

Nothing here knows the pipeline. A state is always shown with a shape and a word, never with a colour alone.
"""
from __future__ import annotations

import html
import re

from PySide6.QtCore import QEasingCurve, QEvent, QEventLoop, QPoint, QPropertyAnimation, QRect, QRectF, QSize, Qt, QTimer, Signal
from PySide6.QtGui import QAction, QFontMetrics, QGuiApplication, QPainter, QPainterPath, QPen, QTextLayout, QTextOption
from PySide6.QtWidgets import (QAbstractButton, QApplication, QComboBox, QCompleter, QFrame, QGraphicsDropShadowEffect, QGraphicsOpacityEffect, QGridLayout, QHBoxLayout, QLabel, QLayout, QLineEdit, QListView,
                               QMenu, QPlainTextEdit, QPushButton, QSizePolicy, QToolTip, QVBoxLayout, QWidget)

from .look import font, icon, look, pix

# state -> (icon, colour, word)
STATES = {'ok': ('circle-check', 'ok', 'Works'), 'warn': ('triangle-alert', 'warn', 'Have a look'), 'bad': ('circle-x', 'bad', 'Broken'), 'todo': ('circle-x', 'bad', 'Needed'),
          'off': ('circle-minus', 'off', 'Off'), 'optional': ('circle-minus', 'off', 'Optional'), 'unknown': ('circle-dashed', 'off', 'Not known yet'), 'wait': ('clock-3', 'wait', 'Waiting'),
          'info': ('info', 'info', 'For your information')}
STATES['critical'], STATES['warning'] = STATES['bad'], STATES['warn']
state_of = lambda s: STATES.get(s, STATES['unknown'])


# ── layouts in one line ──────────────────────────────────────────────────────
def fill(lay, items):
    """widgets, layouts, numbers (a gap), None (what is left over) or (widget, stretch)"""
    for x in items:
        if x is None:
            lay.addStretch(1)
        elif isinstance(x, int):
            lay.addSpacing(x)
        elif isinstance(x, tuple):
            (lay.addLayout if isinstance(x[0], QLayout) else lay.addWidget)(x[0], x[1])
        elif isinstance(x, QLayout):
            lay.addLayout(x)
        else:
            lay.addWidget(x)
    return lay


def vbox(*items, gap=8, pad=(0, 0, 0, 0), parent=None):
    lay = QVBoxLayout(parent)
    lay.setContentsMargins(*pad)
    lay.setSpacing(gap)
    return fill(lay, items)


def hbox(*items, gap=8, pad=(0, 0, 0, 0), parent=None, top=False):
    lay = QHBoxLayout(parent)
    lay.setContentsMargins(*pad)
    lay.setSpacing(gap)
    fill(lay, items)
    if top:
        for i in range(lay.count()):
            if lay.itemAt(i).widget():
                lay.setAlignment(lay.itemAt(i).widget(), Qt.AlignTop)
    return lay


def box(*items, gap=8, pad=(0, 0, 0, 0), kind='', across=False):
    """the same as a widget of its own"""
    w = QFrame() if kind else QWidget()
    if kind:
        w.setProperty('kind', kind)
    (hbox if across else vbox)(*items, gap=gap, pad=pad, parent=w)
    return w


def line(kind='line'):
    f = QFrame()
    f.setProperty('kind', kind)
    return f


def clear(lay):
    while lay.count():
        it = lay.takeAt(0)
        w, sub = it.widget(), it.layout()
        if w:
            w.hide()
            w.setParent(None)
            w.deleteLater()
        elif sub:
            clear(sub)


def any_shown(lay):
    for i in range(lay.count()):
        it = lay.itemAt(i)
        if it.widget() and not it.widget().isHidden() or it.layout() and any_shown(it.layout()):
            return True
    return False


def vis(w, on):
    """show or hide it; something that has no place in the window yet must not become a little window of its own"""
    if on and w.parentWidget() is None:
        w.setAttribute(Qt.WA_WState_ExplicitShowHide, False)               # as if it was just made: it appears together with its page
    elif not on or w.isHidden():
        w.setVisible(bool(on))


def restyle(w, **props):
    """change what the style sheet looks at"""
    for k, v in props.items():
        w.setProperty(k, v)
    w.style().unpolish(w)
    w.style().polish(w)


# ── text ─────────────────────────────────────────────────────────────────────
def breakable(t):
    """long paths and keys may wrap"""
    return re.sub(r'\S{34,}', lambda m: re.sub(r'([/\\._:=&?,-])', '\\1\u200b', m.group(0)), t or '')


def plain(t):
    """the text for a tooltip. A tooltip reads HTML, and what stands in an alert or a log must be shown as it is: a picture in it would be fetched from wherever it says as
    soon as the mouse is over the text, and Windows signs in there with your account"""
    t = str(t or '')
    return f'<qt><p style="white-space: pre-wrap">{html.escape(t, False)}</p></qt>' if re.search('[<&]', t) else t


def set_tip(w, text):
    if plain(text) != w.toolTip():
        w.setToolTip(plain(text))


class Text(QLabel):
    def __init__(self, text='', kind='', wrap=True, select=False, tip=''):
        super().__init__()
        self.setTextFormat(Qt.PlainText)
        if kind:
            self.setProperty('kind', kind)
        self.setWordWrap(wrap)
        if wrap:
            p = QSizePolicy(QSizePolicy.Preferred, QSizePolicy.Preferred)
            p.setHeightForWidth(True)
            self.setSizePolicy(p)
        if select:
            self.setTextInteractionFlags(Qt.TextSelectableByMouse)
        set_tip(self, tip)
        self.show_(text)

    def show_(self, text, kind=None):
        self.setText(breakable(str(text)) if self.wordWrap() else str(text))
        if kind is not None and kind != self.property('kind'):
            restyle(self, kind=kind)


class Elide(QWidget):
    """text that is cut with … after some lines; the whole of it is in the tooltip"""

    def __init__(self, text='', color='text', size=13, weight=400, lines=1, mono=False, right=False, strike=False):
        super().__init__()
        self.color, self.f, self.lines, self.right = color, font(size, weight, mono), lines, right
        self.f.setStrikeOut(strike)
        p = QSizePolicy(QSizePolicy.Ignored, QSizePolicy.Preferred if lines > 1 else QSizePolicy.Fixed)
        p.setHeightForWidth(lines > 1)
        self.setSizePolicy(p)
        self.text = ''
        self.show_(text)

    def show_(self, text, color=None):
        self.text, self.color = re.sub(r'\s+', ' ', str(text or '')).strip(), color or self.color
        self.updateGeometry()
        self.update()

    def setFixedWidth(self, w):
        p = self.sizePolicy()
        p.setHorizontalPolicy(QSizePolicy.Fixed)
        self.setSizePolicy(p)
        super().setFixedWidth(w)

    def _lines(self, width):
        fm = QFontMetrics(self.f)
        if self.lines == 1:
            return [fm.elidedText(self.text, Qt.ElideRight, width)]
        lay, out, o = QTextLayout(breakable(self.text), self.f), [], QTextOption()
        o.setWrapMode(QTextOption.WrapAtWordBoundaryOrAnywhere)
        lay.setTextOption(o)
        lay.beginLayout()
        while len(out) < self.lines:
            ln = lay.createLine()
            if not ln.isValid():
                break
            ln.setLineWidth(max(20, width))
            s, n = ln.textStart(), ln.textLength()
            rest = lay.text()[s:]
            out.append(fm.elidedText(rest, Qt.ElideRight, width) if len(out) == self.lines - 1 and len(rest) > n else rest[:n].rstrip())
        lay.endLayout()
        return out or ['']

    def hasHeightForWidth(self):
        return self.lines > 1

    def heightForWidth(self, w):
        return len(self._lines(w)) * self._lh()

    def _lh(self):
        return QFontMetrics(self.f).height() + (1 if self.lines > 1 else 2)

    def sizeHint(self):
        return QSize(min(600, QFontMetrics(self.f).horizontalAdvance(self.text) + 2), self._lh() * (1 if self.lines == 1 else max(1, len(self._lines(max(80, self.width()))))))

    def minimumSizeHint(self):
        return QSize(20, self._lh())

    def paintEvent(self, e):
        p = QPainter(self)
        p.setFont(self.f)
        p.setPen(look.q(self.color))
        y, cut = 0, False
        rows = self._lines(self.width())
        for r in rows:
            p.drawText(QRect(0, y, self.width(), self._lh()), (Qt.AlignRight if self.right else Qt.AlignLeft) | Qt.AlignVCenter, r)
            y += self._lh()
            cut = cut or r.endswith('…')
        if not self.property('tip'):
            set_tip(self, self.text if cut else '')


# ── icons, dots, pills ───────────────────────────────────────────────────────
class _Spin(QTimer):
    """one clock for everything that turns"""

    def __init__(self):
        super().__init__()
        self.who, self.angle = [], 0
        self.setInterval(40)
        self.timeout.connect(self.step)

    def step(self):
        self.angle = (self.angle + 14) % 360
        for w in list(self.who):
            try:
                if w.isVisible():
                    w.update()
            except RuntimeError:                                           # the widget is gone
                self.who.remove(w)
        if not self.who:
            self.stop()

    def set(self, w, on):
        if on and w not in self.who:
            self.who.append(w)
            self.start()
        elif not on and w in self.who:
            self.who.remove(w)


_spin = None


def spin():
    global _spin
    _spin = _spin or _Spin()
    return _spin


def draw_icon(p, name, x, y, size, color, turn=False):
    if turn:
        p.save()
        p.setRenderHint(QPainter.SmoothPixmapTransform)
        p.translate(x + size / 2, y + size / 2)
        p.rotate(spin().angle)
        p.drawPixmap(QPoint(round(-size / 2), round(-size / 2)), pix(name, size, color))
        p.restore()
    else:
        p.drawPixmap(QPoint(round(x), round(y)), pix(name, size, color))


class Ico(QWidget):
    def __init__(self, name='', size=16, color='muted', tip=''):
        super().__init__()
        self.name, self.px, self.color, self.turning = name, size, color, False
        self.setFixedSize(size, size)
        set_tip(self, tip)
        self.setAttribute(Qt.WA_TransparentForMouseEvents, not tip)

    def set(self, name=None, color=None, turn=None):
        self.name, self.color = name or self.name, color or self.color
        if turn is not None:
            self.turning = turn
            spin().set(self, turn)
        self.update()

    def state(self, s):
        n, c, w = state_of(s)
        self.setAccessibleName(w)
        self.set(n, c, False)
        return self

    def paintEvent(self, e):
        draw_icon(QPainter(self), self.name, 0, 0, self.px, self.color, self.turning)


def state_icon(state, size=16):
    return Ico(size=size).state(state)


def dot(p, state, cx, cy, r=3.6, halo=True):
    """a small round light; hollow when it is off or not known"""
    c = state_of(state)[1]
    p.setRenderHint(QPainter.Antialiasing)
    if state in ('off', 'optional', 'unknown'):
        p.setBrush(Qt.NoBrush)
        p.setPen(QPen(look.q('dim'), 1.4))
        p.drawEllipse(QRectF(cx - r + .7, cy - r + .7, 2 * r - 1.4, 2 * r - 1.4))
        return
    p.setPen(Qt.NoPen)
    if halo:
        p.setBrush(look.q(c, .2))
        p.drawEllipse(QRectF(cx - r - 2.8, cy - r - 2.8, 2 * r + 5.6, 2 * r + 5.6))
    p.setBrush(look.q(c))
    p.drawEllipse(QRectF(cx - r, cy - r, 2 * r, 2 * r))


class Dot(QWidget):
    def __init__(self, state='unknown', halo=True):
        super().__init__()
        self.s, self.halo = state, halo
        self.setFixedSize(16, 16)

    def set(self, state):
        self.s = state
        set_tip(self, state_of(state)[2])
        self.update()

    def paintEvent(self, e):
        dot(QPainter(self), self.s, 8, 8, 3.6, self.halo)


class Pill(QWidget):
    def __init__(self, state='off', text=''):
        super().__init__()
        self.f = font(12, 500)
        self.setFixedHeight(24)
        self.set(state, text)

    def set(self, state, text=None):
        self.s = state
        self.t = state_of(state)[2] if text is None else text
        self.setFixedWidth(QFontMetrics(self.f).horizontalAdvance(self.t) + 37)
        vis(self, bool(self.t))
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        name, c, _ = state_of(self.s)
        quiet = c == 'off'
        p.setBrush(look.q('raised') if quiet else look.q(c, .09))
        p.setPen(QPen(look.q('border2') if quiet else look.q(c, .32), 1))
        p.drawRoundedRect(QRectF(self.rect()).adjusted(.5, .5, -.5, -.5), 11.5, 11.5)
        draw_icon(p, name, 8, 5, 14, c)
        p.setPen(look.q('text'))
        p.setFont(self.f)
        p.drawText(QRect(27, 0, self.width(), self.height()), Qt.AlignVCenter, self.t)


BANDS = {'BLOCK': ('block', 'the most serious'), 'REVIEW': ('review', 'a person should look'), 'INFO': ('low', 'low risk, recorded only')}


class Band(QWidget):
    def __init__(self, band, extra=''):
        super().__init__()
        self.b, self.extra = band, str(extra)
        self.setFixedSize(108 if extra else 70, 18)
        set_tip(self, f'{band}: {BANDS[band][1]}' + (f', risk {extra} of 100' if extra else '') if band in BANDS else 'Not decided yet')

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setPen(Qt.NoPen)
        p.setBrush(look.q(BANDS.get(self.b, ('open',))[0]))
        p.drawRoundedRect(QRectF(0, 3, 4, 12), 2, 2)
        p.setFont(font(11, 600, spacing=.3))
        p.setPen(look.q('muted'))
        p.drawText(QRect(11, 0, 60, 18), Qt.AlignVCenter, self.b or 'NEW')
        if self.extra:
            p.setFont(font(12))
            p.drawText(QRect(74, 0, 34, 18), Qt.AlignVCenter, self.extra)


class Tint(QFrame):
    """a frame in the colour of a state"""

    def __init__(self, state='info', radius=9):
        super().__init__()
        self.s, self.radius = state, radius

    def tint(self, state):
        self.s = state
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        c = state_of(self.s)[1]
        p.setBrush(look.q('raised') if c == 'off' else look.q(c, .08))
        p.setPen(QPen(look.q('border') if c == 'off' else look.q(c, .3), 1))
        p.drawRoundedRect(QRectF(self.rect()).adjusted(.5, .5, -.5, -.5), self.radius, self.radius)


class Note(Tint):
    """a line that says how something went; empty = not there"""

    def __init__(self, text='', state='info'):
        super().__init__(state)
        self.i, self.t = state_icon(state), Text('', select=True)
        hbox(vbox(1, self.i, None, gap=0), (self.t, 1), gap=10, pad=(12, 9, 12, 10), parent=self)
        self.show_(text, state)

    def show_(self, text, state='info'):
        self.tint(state)
        if text and state == 'wait':
            self.i.set('loader-circle', 'wait', True)
        else:
            self.i.state(state)
        self.t.show_(text or '')
        vis(self, bool(text))


# ── buttons ──────────────────────────────────────────────────────────────────
class Btn(QPushButton):
    """kind: primary | outline | ghost | danger | plain (only its text); size: xs | sm | md; out = it opens the browser"""
    H = {'xs': 26, 'sm': 31, 'md': 34}

    def __init__(self, text='', icon='', kind='outline', size='sm', on=None, tip='', out=False, menu=False):
        super().__init__(text)
        self.i, self.kind, self.sz, self.out, self.drop, self.busy, self.ring = icon, kind, size, out, menu, False, False
        self.f = font(12 if size == 'xs' else 13, 500)
        self.setCursor(Qt.PointingHandCursor)
        set_tip(self, tip)
        if not text:
            self.setAccessibleName(tip)
        self.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Fixed)
        if on:
            self.clicked.connect(lambda *_: on())

    def set_busy(self, on):
        if on == self.busy:
            return
        self.busy = on
        spin().set(self, on)
        self.setEnabled(not on)
        self.updateGeometry()
        self.update()

    def _parts(self):
        s = 13 if self.sz == 'xs' else 15
        left = ('loader-circle' if self.busy else self.i) if self.i or self.busy else ''
        right = 'arrow-up-right' if self.out else 'chevron-down' if self.drop else ''
        return s, left, right

    def sizeHint(self):
        s, left, right = self._parts()
        h = self.H[self.sz]
        if not self.text():
            return QSize(h, h)
        w = QFontMetrics(self.f).horizontalAdvance(self.text()) + (0 if self.kind == 'plain' else 9 if self.sz == 'xs' else 12) * 2 + (s + 7 if left else 0) + (s + 5 if right else 0)
        return QSize(w + 1, h)

    minimumSizeHint = sizeHint

    def focusInEvent(self, e):
        self.ring = e.reason() in (Qt.TabFocusReason, Qt.BacktabFocusReason)
        super().focusInEvent(e)

    def focusOutEvent(self, e):
        self.ring = False
        super().focusOutEvent(e)

    def enterEvent(self, e):
        self.update()

    def leaveEvent(self, e):
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        over, down = self.underMouse() and self.isEnabled(), self.isDown()
        p.setOpacity(1 if self.isEnabled() else .75 if self.busy else .42)
        r = QRectF(self.rect()).adjusted(.5, .5, -.5, -.5)
        fg, sub = 'text', 'muted'
        if self.kind in ('primary', 'danger'):
            c = self.kind
            p.setBrush(look.q(c + '2' if over else c))
            p.setPen(QPen(look.q(c + '2'), 1))
            fg = sub = 'on_primary'
        elif self.kind in ('ghost', 'plain'):
            p.setBrush(look.q('hover') if (over or down) and self.kind == 'ghost' else Qt.NoBrush)
            p.setPen(Qt.NoPen)
            fg = 'text' if over else 'muted'
        else:
            p.setBrush(look.q('hover' if over or down else 'raised'))
            p.setPen(QPen(look.q('border2'), 1))
        p.drawRoundedRect(r, 7, 7)
        if self.ring:
            p.setBrush(Qt.NoBrush)
            p.setPen(QPen(look.q('ring'), 2))
            p.drawRoundedRect(r.adjusted(.5, .5, -.5, -.5), 7, 7)
        s, left, right = self._parts()
        tw = QFontMetrics(self.f).horizontalAdvance(self.text())
        w = tw + (s + 7 if left and tw else s if left else 0) + (s + 5 if right else 0)
        x, y = (self.width() - w) / 2, (self.height() - s) / 2
        if left:
            draw_icon(p, left, x, y, s, fg if self.kind != 'outline' or self.busy else 'text', self.busy)
            x += s + 7
        if tw:
            p.setFont(self.f)
            p.setPen(look.q(fg))
            p.drawText(QRectF(x, 0, tw + 4, self.height()), Qt.AlignVCenter, self.text())
            x += tw + 5
        if right:
            draw_icon(p, right, x, y, s, sub)


class Link(QLabel):
    """a word you can click inside a text"""
    clicked = Signal()

    def __init__(self, text, on=None):
        super().__init__()
        self.setTextFormat(Qt.PlainText)
        self.setText(text)
        self.setProperty('kind', 'link')
        self.setCursor(Qt.PointingHandCursor)
        if on:
            self.clicked.connect(on)

    def mouseReleaseEvent(self, e):
        self.clicked.emit()


def menu(btn, entries):
    """entries: (text, icon, function[, enabled]) or None for a line; opened under the button"""
    m = QMenu(btn)
    m.setWindowFlags(m.windowFlags() | Qt.FramelessWindowHint | Qt.NoDropShadowWindowHint)
    m.setAttribute(Qt.WA_TranslucentBackground)
    for e in entries:
        if e is None:
            m.addSeparator()
            continue
        a = QAction(icon(e[1], 'muted'), e[0], m)
        a.setEnabled(len(e) < 4 or bool(e[3]))
        a.triggered.connect(lambda *_, f=e[2]: f())
        m.addAction(a)
    m.popup(btn.mapToGlobal(QPoint(btn.width() - m.sizeHint().width(), btn.height() + 4)))
    return m


# ── cards ────────────────────────────────────────────────────────────────────
class Number(QWidget):
    def __init__(self, n):
        super().__init__()
        self.n = str(n)
        self.setFixedSize(22, 22)

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setBrush(look.q('brand', .1))
        p.setPen(QPen(look.q('brand', .4), 1))
        p.drawEllipse(QRectF(self.rect()).adjusted(.5, .5, -.5, -.5))
        p.setFont(font(12, 600))
        p.setPen(look.q('brand'))
        p.drawText(self.rect(), Qt.AlignCenter, self.n)


class Section(QFrame):
    """a card: title, explanation, what belongs to it on the right, the content, and a footer with a hint and the buttons"""

    def __init__(self, title='', about='', n=None, aside=(), hint='', actions=(), pad=True):
        super().__init__()
        self.setProperty('kind', 'card')
        self.all = vbox(gap=0, parent=self)
        self.title, self.about = Text(title, 'h2'), Text(about, 'muted')
        vis(self.about, bool(about))
        self.aside = hbox(*aside, gap=8)
        if title or aside:
            head = hbox(gap=11, pad=(20, 16, 20 if pad else 16, 0))
            if n is not None:
                head.addWidget(Number(n), 0, Qt.AlignTop)
            head.addLayout(vbox(self.title, self.about, gap=3), 1)
            head.addLayout(self.aside)
            head.setAlignment(self.aside, Qt.AlignTop)
            self.all.addLayout(head)
        self.pad, self.body = pad, vbox(gap=16 if pad else 0, pad=(20, 0, 20, 15) if pad else (0, 0, 0, 0))
        self.all.addLayout(self.body)
        self.foot = QFrame()
        self.foot.setProperty('kind', 'foot')
        self.hint_ = Text(hint, 'small')
        self.actions = hbox(*actions, gap=8)
        hbox((self.hint_, 1), self.actions, gap=16, pad=(20, 10, 16, 10), parent=self.foot)
        self.all.addWidget(self.foot)
        vis(self.foot, bool(hint or actions))

    def add(self, *items):
        fill(self.body, items)
        self._room()
        return items[0] if items else None

    def _room(self):
        """no empty space under the title while there is nothing to show"""
        if self.pad:
            m = (20, 14, 20, 18) if any_shown(self.body) else (20, 0, 20, 15)
            if m != getattr(self, 'm', None):
                self.m = m
                self.body.setContentsMargins(*m)

    def event(self, e):
        if e.type() == QEvent.LayoutRequest:
            self._room()
        return super().event(e)

    def hint(self, text, strong=False):
        self.hint_.show_(text, 'smalltext' if strong else 'small')
        vis(self.foot, bool(text) or self.actions.count() > 0)


class Head(QWidget):
    """a small heading inside a card"""

    def __init__(self, text, about=''):
        super().__init__()
        t = Text(text, 'strong')
        vbox(t, *([Text(about, 'small')] if about else []), gap=2, parent=self)


class Grid(QWidget):
    """fields side by side, below each other when there is little room"""

    def __init__(self, *items, cols=2, gap=(24, 18), least=300, even=False):
        super().__init__()
        self.cols, self.least, self.items, self.now, self.align = cols, least, [], 0, Qt.Alignment() if even else Qt.AlignTop
        self.g = QGridLayout(self)
        self.g.setContentsMargins(0, 0, 0, 0)
        self.g.setHorizontalSpacing(gap[0])
        self.g.setVerticalSpacing(gap[1])
        for x in items:
            self.add(*x) if isinstance(x, tuple) else self.add(x)

    def add(self, w, wide=False):
        self.items.append((w, wide))
        self._put(self.now or self.cols)
        return w

    def _put(self, cols):
        self.now = cols
        for w, _ in self.items:
            self.g.removeWidget(w)
        r = c = 0
        for w, wide in self.items:
            if wide and c:
                r, c = r + 1, 0
            self.g.addWidget(w, r, c, 1, cols if wide else 1, self.align)
            c += cols if wide else 1
            if c >= cols:
                r, c = r + 1, 0
        for i in range(self.cols):
            self.g.setColumnStretch(i, 1 if i < cols else 0)
            self.g.setColumnMinimumWidth(i, 0)

    def resizeEvent(self, e):
        cols = max(1, min(self.cols, (self.width() + self.g.horizontalSpacing()) // (self.least + self.g.horizontalSpacing())))
        cols = 2 if (self.cols, cols) == (4, 3) else cols                    # four tiles: never three and one
        if cols != self.now:
            self._put(cols)
        super().resizeEvent(e)

    def minimumSizeHint(self):
        s = super().minimumSizeHint()
        return QSize(min(s.width(), self.least), s.height())


class Split(QWidget):
    """two parts side by side (a : b), below each other when there is little room"""

    def __init__(self, left, right, a=1.7, b=1.0, least=900, gap=18):
        super().__init__()
        self.x, self.ab, self.least, self.wide = (left, right), (round(a * 100), round(b * 100)), least, None
        self.g = QGridLayout(self)
        self.g.setContentsMargins(0, 0, 0, 0)
        self.g.setSpacing(gap)
        self._put(True)

    def _put(self, wide):
        self.wide = wide
        for w in self.x:
            self.g.removeWidget(w)
        self.g.addWidget(self.x[0], 0, 0)
        self.g.addWidget(self.x[1], *((0, 1) if wide else (1, 0)))
        self.g.setColumnStretch(0, self.ab[0])
        self.g.setColumnStretch(1, self.ab[1] if wide else 0)
        for w in self.x:
            p = w.sizePolicy()
            p.setHorizontalPolicy(QSizePolicy.Ignored)
            p.setVerticalPolicy(QSizePolicy.Preferred)                      # both end at the same line
            w.setSizePolicy(p)

    def resizeEvent(self, e):
        if (self.width() >= self.least) != self.wide:
            self._put(self.width() >= self.least)
        super().resizeEvent(e)


# ── fields ───────────────────────────────────────────────────────────────────
class Line(QLineEdit):
    def __init__(self, text='', hint='', mono=False, small=False, on=None, enter=None, search=False):
        super().__init__(text)
        self.setPlaceholderText(hint)
        self.setProperty('mono', mono)
        self.setProperty('small', small)
        if on:
            self.textChanged.connect(lambda t: on(t))
        if enter:
            self.returnPressed.connect(lambda: enter())
        if search:
            self._s = self.addAction(icon('search', 'dim', 14), QLineEdit.LeadingPosition)

    def get(self):
        return self.text().strip()

    def bad(self, on):
        if bool(self.property('bad')) != on:
            restyle(self, bad=on)


class Secret(QLineEdit):
    """a password field; what is saved is never shown again"""

    def __init__(self, hint='••••••••   saved values are never shown', on=None, enter=None):
        super().__init__()
        self.setPlaceholderText(hint)
        self.setProperty('mono', True)
        self.setEchoMode(QLineEdit.Password)
        self.eye = self.addAction(icon('eye', 'dim'), QLineEdit.TrailingPosition)
        set_tip(self.eye, 'Show what you typed')
        self.eye.triggered.connect(lambda *_: self.reveal(self.echoMode() == QLineEdit.Password))
        if on:
            self.textChanged.connect(lambda t: on(t))
        if enter:
            self.returnPressed.connect(lambda: enter())

    def reveal(self, on):
        self.setEchoMode(QLineEdit.Normal if on else QLineEdit.Password)
        self.eye.setIcon(icon('eye-off' if on else 'eye', 'dim'))

    get, bad = Line.get, Line.bad


class Combo(QComboBox):
    """a list to pick from; edit=True: something that is not in the list may be typed too"""

    def __init__(self, options=(), edit=False, hint='', on=None, small=False, enter=None, pick=None):
        super().__init__()
        self.values = []
        self.setProperty('small', small)
        self.setView(QListView())
        self.view().window().setWindowFlags(Qt.Popup | Qt.FramelessWindowHint | Qt.NoDropShadowWindowHint)
        self.view().window().setAttribute(Qt.WA_TranslucentBackground)
        self.setMaxVisibleItems(12)
        self.setSizeAdjustPolicy(QComboBox.AdjustToMinimumContentsLengthWithIcon)
        self.setMinimumContentsLength(6)
        self.setFocusPolicy(Qt.StrongFocus)
        if edit:
            self.setEditable(True)
            self.setInsertPolicy(QComboBox.NoInsert)
            self.lineEdit().setPlaceholderText(hint)
            c = QCompleter(self.model(), self)
            c.setFilterMode(Qt.MatchContains)
            c.setCaseSensitivity(Qt.CaseInsensitive)
            c.setCompletionMode(QCompleter.PopupCompletion)
            c.popup().setObjectName('completer')
            self.setCompleter(c)
            if enter:
                self.lineEdit().returnPressed.connect(lambda: enter())
        self.options(options)
        if on:
            (self.editTextChanged if edit else self.currentIndexChanged).connect(lambda *_: on())
        if pick:
            self.activated.connect(lambda i: pick(i))

    def options(self, options):
        """[(value, label)] or [text]; what is chosen or typed stays"""
        was, self_edit = (self.currentText() if self.isEditable() else self.value()), self.isEditable()
        self.blockSignals(True)
        self.clear()
        self.values = [o[0] if isinstance(o, (tuple, list)) else o for o in options]
        self.addItems([str(o[1]) if isinstance(o, (tuple, list)) else str(o) for o in options])
        if self_edit:
            self.setCurrentIndex(-1)
            self.setEditText(was or '')
        else:
            self.set(was)
        self.blockSignals(False)

    def value(self):
        i = self.currentIndex()
        return self.values[i] if 0 <= i < len(self.values) else None

    def set(self, value):
        """chosen by the app, not by you: nobody is told"""
        was = self.blockSignals(True)
        if value in self.values:
            self.setCurrentIndex(self.values.index(value))
        elif self.values and not self.isEditable():
            self.setCurrentIndex(0)
        self.blockSignals(was)
        self.update()

    def get(self):
        return self.currentText().strip()

    def put(self, text):
        self.setCurrentIndex(self.findText(text))
        self.setEditText(text)

    def wheelEvent(self, e):
        e.ignore()                                                         # scrolling the page must not change a setting

    def paintEvent(self, e):
        super().paintEvent(e)
        draw_icon(QPainter(self), 'chevrons-up-down' if self.isEditable() else 'chevron-down', self.width() - 25, (self.height() - 15) / 2, 15, 'dim')


class Switch(QAbstractButton):
    def __init__(self, on=False):
        super().__init__()
        self.setCheckable(True)
        self.setChecked(on)
        self.setFixedSize(34, 20)
        self.setCursor(Qt.PointingHandCursor)

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setOpacity(1 if self.isEnabled() else .45)
        p.setPen(QPen(look.q('ring'), 1.5) if self.hasFocus() else Qt.NoPen)
        p.setBrush(look.q('primary' if self.isChecked() else 'border2'))
        p.drawRoundedRect(QRectF(1, 1, 32, 18), 9, 9)
        p.setPen(Qt.NoPen)
        p.setBrush(look.q('#ffffff'))
        p.drawEllipse(QRectF(17 if self.isChecked() else 3, 3, 14, 14))


class Check(QAbstractButton):
    def __init__(self, on=False):
        super().__init__()
        self.setCheckable(True)
        self.setChecked(on)
        self.setFixedSize(18, 18)
        self.setCursor(Qt.PointingHandCursor)

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setOpacity(1 if self.isEnabled() else .4)
        on = self.isChecked()
        p.setBrush(look.q('primary') if on else look.q('field'))
        p.setPen(QPen(look.q('ring') if self.hasFocus() else look.q('primary') if on else look.q('border2'), 1.2))
        p.drawRoundedRect(QRectF(1, 1, 16, 16), 4.5, 4.5)
        if on:
            draw_icon(p, 'check', 3, 3, 12, 'on_primary')


class Toggle(QWidget):
    """a switch with its meaning"""
    toggled = Signal(bool)

    def __init__(self, label, hint='', on=False, change=None):
        super().__init__()
        self.sw = Switch(on)
        self.label, self.hint_ = Text(label, 'strong'), Text(hint, 'small')
        vis(self.hint_, bool(hint))
        hbox(vbox(1, self.sw, None, gap=0), (vbox(self.label, self.hint_, gap=3), 1), gap=12, parent=self)
        self.sw.toggled.connect(self.toggled)
        if change:
            self.toggled.connect(change)
        self.setCursor(Qt.PointingHandCursor)

    def mouseReleaseEvent(self, e):
        if self.sw.isEnabled():
            self.sw.toggle()

    def on(self):
        return self.sw.isChecked()

    def set(self, on):
        self.sw.blockSignals(True)
        self.sw.setChecked(bool(on))
        self.sw.blockSignals(False)
        self.sw.update()

    def hint(self, t):
        self.hint_.show_(t)
        vis(self.hint_, bool(t))


class Field(QWidget):
    def __init__(self, label, widget, hint='', *more):
        """label above, hint below; more = buttons next to the field"""
        super().__init__()
        self.w, self.base = widget, hint
        self.label, self.hint_ = Text(label, 'label', wrap=False), Text(hint, 'small')
        vis(self.hint_, bool(hint))
        self.label.setBuddy(widget)
        vbox(self.label, hbox((widget, 1), *more, gap=8), self.hint_, gap=6, parent=self)

    def hint(self, text=None, kind='small'):
        t = self.base if text is None else text
        self.hint_.show_(t, 'small' if text is None else kind)
        vis(self.hint_, bool(t))


class Segments(QWidget):
    """a few choices next to each other, one of them is on: [(value, label[, icon])]"""
    picked = Signal(str)

    def __init__(self, options, value='', on=None, small=False):
        super().__init__()
        self.o, self.v, self.over, self.h = [tuple(x) + ('',) * (3 - len(x)) for x in options], value or options[0][0], -1, 30 if small else 36
        self.f = font(12 if small else 13, 500)
        self.setMouseTracking(True)
        self.setCursor(Qt.PointingHandCursor)
        self.setFocusPolicy(Qt.TabFocus)
        self.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Fixed)
        if on:
            self.picked.connect(on)

    def _rects(self):
        x, out, fm = 4, [], QFontMetrics(self.f)
        for _, label, ic in self.o:
            w = fm.horizontalAdvance(label) + (22 if ic else 0) + 24
            out.append(QRectF(x, 4, w, self.h - 8))
            x += w + 2
        return out

    def sizeHint(self):
        return QSize(int(self._rects()[-1].right()) + 5, self.h)

    minimumSizeHint = sizeHint

    def set(self, v):
        self.v = v
        self.update()

    def _at(self, pos):
        return next((i for i, r in enumerate(self._rects()) if r.contains(pos)), -1)

    def mouseMoveEvent(self, e):
        self.over = self._at(e.position())
        self.update()

    def leaveEvent(self, e):
        self.over = -1
        self.update()

    def mousePressEvent(self, e):
        i = self._at(e.position())
        if i >= 0 and self.o[i][0] != self.v:
            self.set(self.o[i][0])
            self.picked.emit(self.v)

    def keyPressEvent(self, e):
        vs = [x[0] for x in self.o]
        if e.key() in (Qt.Key_Left, Qt.Key_Right):
            self.set(vs[(vs.index(self.v) + (1 if e.key() == Qt.Key_Right else -1)) % len(vs)])
            self.picked.emit(self.v)
        else:
            super().keyPressEvent(e)

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setBrush(look.q('raised'))
        p.setPen(QPen(look.q('ring') if self.hasFocus() else look.q('border'), 1))
        p.drawRoundedRect(QRectF(self.rect()).adjusted(.5, .5, -.5, -.5), 9, 9)
        p.setFont(self.f)
        for i, ((v, label, ic), r) in enumerate(zip(self.o, self._rects())):
            on = v == self.v
            if on:
                p.setBrush(look.q('select' if look.dark else 'card'))
                p.setPen(QPen(look.q('border2'), 1))
                p.drawRoundedRect(r.adjusted(.5, .5, -.5, -.5), 6, 6)
            x = r.x() + 12
            if ic:
                draw_icon(p, ic, x, r.y() + (r.height() - 15) / 2, 15, 'brand' if on else 'muted')
                x += 22
            p.setPen(look.q('text' if on or i == self.over else 'muted'))
            p.drawText(QRectF(x, r.y(), r.width(), r.height()), Qt.AlignVCenter, label)


# ── a form of pipeline settings (soar2.config): only what you changed is saved, after a check ──
class Option(QAbstractButton):
    """one of a few, with what it means"""

    def __init__(self, value, title, text, tag=''):
        super().__init__()
        self.value, self.title, self.about, self.tag = value, Text(title, 'strong', wrap=False), Text(text, 'small'), Pill('ok', tag)
        self.setCheckable(True)
        self.setAutoExclusive(True)
        self.setCursor(Qt.PointingHandCursor)
        self.setAccessibleName(title)
        self.setAccessibleDescription(text)
        vbox(hbox(self.title, self.tag, None, gap=10), self.about, gap=3, pad=(44, 11, 16, 13), parent=self)
        p = QSizePolicy(QSizePolicy.Preferred, QSizePolicy.Preferred)
        p.setHeightForWidth(True)
        self.setSizePolicy(p)

    def show_(self, text, tag=''):
        self.about.show_(text)
        self.setAccessibleDescription(text)
        self.tag.set('ok', tag)

    def enterEvent(self, e):
        self.update()

    leaveEvent = enterEvent

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        on = self.isChecked()
        p.setBrush(look.q('brand', .07) if on else look.q('hover', .5) if self.underMouse() else look.q('raised'))
        p.setPen(QPen(look.q('ring') if self.hasFocus() else look.q('brand') if on else look.q('border2'), 1.5 if on or self.hasFocus() else 1))
        p.drawRoundedRect(QRectF(self.rect()).adjusted(1, 1, -1, -1), 9, 9)
        p.setBrush(look.q('field'))
        p.setPen(QPen(look.q('brand' if on else 'dim'), 1.4))
        p.drawEllipse(QRectF(16, 13, 16, 16))
        if on:
            p.setPen(Qt.NoPen)
            p.setBrush(look.q('brand'))
            p.drawEllipse(QRectF(20, 17, 8, 8))


class Options(QWidget):
    """[(value, title, text)], below each other; one of them is on"""

    def __init__(self, options, value='', on=None):
        super().__init__()
        self.o = [Option(*x) for x in options]
        vbox(*self.o, gap=8, parent=self)
        for o in self.o:
            o.toggled.connect(lambda yes, v=o.value: on(v) if yes and on else None)
        self.set(value)

    def get(self):
        return next((o.value for o in self.o if o.isChecked()), '')

    def set(self, value):
        for o in self.o:
            if o.value == value:
                o.setChecked(True)


class CfgForm(QWidget):
    """fields: [{key, label, kind: text|int|bool|choice, hint, min, max, unit, choices: [(value, label)], wide}]"""
    changed = Signal()

    def __init__(self, fields, cols=2):
        super().__init__()
        self.fields, self.saved, self.w, self.f = fields, {}, {}, {}
        g = self.grid = Grid(cols=cols, least=300 if cols > 1 else 120)
        for f in fields:
            k, kind = f['key'], f.get('kind', 'text')
            if kind == 'bool':
                w = Toggle(f['label'], f.get('hint', ''), change=lambda *_: self._touch())
                g.add(w, f.get('wide', True))
            else:
                w = Combo(f['choices'], on=self._touch) if kind == 'choice' else Line(on=lambda *_: self._touch())
                label = f['label'] + (f"  ({f['unit']})" if f.get('unit') else '')
                self.f[k] = g.add(Field(label, w, f.get('hint', '')), f.get('wide', False))
            self.w[k] = w
        vbox(g, parent=self)

    @staticmethod
    def _on(v):
        return str(v or '').lower() in ('true', '1')

    def _get(self, f):
        w = self.w[f['key']]
        return ('true' if w.on() else 'false') if f.get('kind') == 'bool' else w.value() if f.get('kind') == 'choice' else w.get()

    def _same(self, f, v):
        s = self.saved.get(f['key'], '')
        return self._on(s) == self._on(v) if f.get('kind') == 'bool' else str(s).strip() == str(v or '').strip()

    def load(self, values):
        """new saved values; what you typed meanwhile stays"""
        mine = {f['key']: self._get(f) for f in self.fields if self.saved and not self._same(f, self._get(f))}
        self.saved = {f['key']: values.get(f['key'], '') for f in self.fields}
        for f in self.fields:
            v, w = mine.get(f['key'], self.saved[f['key']]), self.w[f['key']]
            w.blockSignals(True)
            w.set(self._on(v)) if f.get('kind') == 'bool' else w.set(v) if f.get('kind') == 'choice' else w.setText(str(v))
            w.blockSignals(False)
        self._touch()

    def undo(self):
        s, self.saved = self.saved, {}
        self.load(s)

    def changes(self):
        return {f['key']: str(self._get(f)) for f in self.fields if self.saved and not self._same(f, self._get(f))}

    def check(self):
        """every field that cannot be saved as it is says so -> whether all are fine"""
        ok = True
        for f in self.fields:
            if f.get('kind') != 'int':
                continue
            v, why = self._get(f), ''
            if not self._same(f, v):
                if not re.fullmatch(r'-?\d+', v):
                    why = 'Type a whole number.'
                elif not f.get('min', -10 ** 9) <= int(v) <= f.get('max', 10 ** 12):
                    why = f"Use a number from {f.get('min', 0):,} to {f.get('max', 0):,}."
            self.w[f['key']].bad(bool(why))
            self.f[f['key']].hint(why or None, 'bad')
            ok = ok and not why
        return ok

    def _touch(self):
        self.ok = self.check()
        self.changed.emit()


class CfgSection(Section):
    """a card with such a form and its own Save button"""

    def __init__(self, page, title, fields, about='', n=None, hint='Used from the next alert on. No restart needed.', saved=None):
        self.base = hint
        self.undo_, self.save_ = Btn('Undo', kind='ghost'), Btn('Save', kind='primary')
        super().__init__(title, about, n, hint=hint, actions=(self.undo_, self.save_))
        self.page, self.form, self.after = page, CfgForm(fields), saved
        self.add(self.form)
        self.form.changed.connect(self.touch)
        self.undo_.clicked.connect(lambda *_: self.form.undo())
        self.save_.clicked.connect(lambda *_: self.save())
        self.touch()

    def touch(self):
        n = len(self.form.changes())
        vis(self.undo_, n > 0)
        self.save_.setEnabled(n > 0 and self.form.ok if hasattr(self.form, 'ok') else False)
        self.hint((f'{n} unsaved changes' if n > 1 else 'One unsaved change') if n else self.base, n > 0)

    def save(self):
        v = self.form.changes()

        def done(m):
            self.form.load(dict(self.form.saved, **v))
            self.page.app.toast(m, 'ok')
            if self.after:
                self.after()
        self.page.task(lambda: self.page.be.set_cfg(v), done, btn=self.save_)


# ── step by step ─────────────────────────────────────────────────────────────
class _Mark(QWidget):
    """the icon of a step and the line to the next one"""

    def __init__(self, state, last):
        super().__init__()
        self.s, self.last = state, last
        self.setFixedWidth(20)
        self.setSizePolicy(QSizePolicy.Fixed, QSizePolicy.Expanding)

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        if not self.last:
            p.setPen(QPen(look.q('border2'), 1))
            p.drawLine(QPoint(9, 23), QPoint(9, self.height()))
        draw_icon(p, state_of(self.s)[0], 0, 1, 18, state_of(self.s)[1])


class Steps(QWidget):
    """a connection test, the story of an incident, an explained error: [{state, title|label, text, at, said, fix, fixes}]"""

    def __init__(self, app):
        super().__init__()
        self.app, self.lay = app, vbox(gap=0, parent=self)

    def show_(self, steps, done=None, clock=None):
        self.setUpdatesEnabled(False)
        clear(self.lay)
        for i, x in enumerate(steps):
            last = i == len(steps) - 1
            c = vbox(gap=4, pad=(0, 0, 0, 0 if last else 16))
            top = hbox(Text(x.get('title') or x.get('label', ''), 'strong', wrap=False), gap=10)
            if x.get('at') and clock:
                top.addWidget(Text(clock(x['at']), 'dim', wrap=False))
            top.addStretch(1)
            c.addLayout(top)
            if x.get('text'):
                c.addWidget(Text(x['text'], 'muted', select=True))
            if x.get('said'):
                c.addWidget(Text((x['said_label'] + ': ' if x.get('said_label') else '') + x['said'], 'said', select=True))
            if x.get('fix') and x['state'] != 'ok':
                c.addWidget(Text('→  ' + x['fix']))
            if x.get('fixes'):
                c.addSpacing(4)
                c.addWidget(Fixes(self.app, x['fixes'], done=done))
            w = QWidget()
            hbox(_Mark(x['state'], last), (c, 1), gap=13, parent=w)
            self.lay.addWidget(w)
        vis(self, bool(steps))
        self.setUpdatesEnabled(True)


class Flow(QLayout):
    """things in a row that go on in the next line when there is no room"""

    def __init__(self, gap=8, parent=None):
        super().__init__(parent)
        self.it, self.gap = [], gap
        self.setContentsMargins(0, 0, 0, 0)

    def addItem(self, i):
        self.it.append(i)

    def count(self):
        return len(self.it)

    def itemAt(self, i):
        return self.it[i] if 0 <= i < len(self.it) else None

    def takeAt(self, i):
        return self.it.pop(i) if 0 <= i < len(self.it) else None

    def expandingDirections(self):
        return Qt.Orientations(0)

    def hasHeightForWidth(self):
        return True

    def heightForWidth(self, w):
        return self._do(QRect(0, 0, w, 0), False)

    def setGeometry(self, r):
        super().setGeometry(r)
        self._do(r, True)

    def sizeHint(self):
        w = sum(i.sizeHint().width() for i in self.it) + self.gap * max(0, len(self.it) - 1)
        return QSize(w, max([i.sizeHint().height() for i in self.it] or [0]))

    def minimumSize(self):
        return QSize(max([i.minimumSize().width() for i in self.it] or [0]), max([i.minimumSize().height() for i in self.it] or [0]))

    def _do(self, r, move):
        x, y, h = r.x(), r.y(), 0
        for i in self.it:
            s = i.sizeHint()
            if x > r.x() and x + s.width() > r.right() + 1:
                x, y, h = r.x(), y + h + self.gap, 0
            if move:
                i.setGeometry(QRect(QPoint(x, y), s))
            x, h = x + s.width() + self.gap, max(h, s.height())
        return y + h - r.y()


def flow(*items, gap=8):
    w = QWidget()
    lay = Flow(gap, w)
    for i in items:
        lay.addWidget(i)
    p = QSizePolicy(QSizePolicy.Preferred, QSizePolicy.Preferred)
    p.setHeightForWidth(True)
    w.setSizePolicy(p)
    return w


class Fixes(QWidget):
    """the one-click fixes of a problem: [(label, action, arg)]"""

    def __init__(self, app, fixes, accent=False, done=None):
        super().__init__()
        lay = Flow(8, self)
        p = QSizePolicy(QSizePolicy.Preferred, QSizePolicy.Preferred)
        p.setHeightForWidth(True)
        self.setSizePolicy(p)
        for i, (label, action, arg) in enumerate(fixes):
            b = Btn(re.sub(r' ?↗$', '', label), kind='primary' if accent and i == 0 else 'outline', out=action == 'url')
            b.clicked.connect(lambda *_, a=action, g=arg, x=b: app.fix(a, g, x, done))
            lay.addWidget(b)


class Numbered(QWidget):
    """instructions, one per line"""

    def __init__(self, steps):
        super().__init__()
        lay = vbox(gap=6, parent=self)
        if len(steps) < 2:
            lay.addWidget(Text(steps[0] if steps else 'Nothing: it repairs itself.'))
            return
        for i, s in enumerate(steps, 1):
            n = Text(str(i), 'dim', wrap=False)
            n.setFixedWidth(14)
            n.setAlignment(Qt.AlignRight | Qt.AlignTop)
            lay.addLayout(hbox(n, (Text(s), 1), gap=9))


# ── tables ───────────────────────────────────────────────────────────────────
class Row(QFrame):
    """one line of a table; clicks anywhere on it count"""
    clicked = Signal()

    def __init__(self, last=False, plain=False):
        super().__init__()
        self.setProperty('kind', 'plainrow' if plain else 'lastrow' if last else 'row')
        self.press = False

    def click(self, fn):
        self.setCursor(Qt.PointingHandCursor)
        self.clicked.connect(fn)
        return self

    def on(self, on):
        if bool(self.property('on')) != on:
            restyle(self, on=on)

    def mousePressEvent(self, e):
        self.press = e.button() == Qt.LeftButton

    def mouseReleaseEvent(self, e):
        if self.press and self.rect().contains(e.position().toPoint()):
            self.clicked.emit()
        self.press = False


class Table(QWidget):
    """cols: [(title, width)]; a width in pixels, or a part of what is left as a float (2.0 = twice as wide as 1.0)"""

    def __init__(self, cols, empty='', pad=20, rounded=True, head=True):
        super().__init__()
        self.cols, self.pad, self.rounded, self.empty_ = cols, pad, rounded, empty
        self.all = vbox(gap=0, parent=self)
        if head:
            h = QFrame()
            h.setProperty('kind', 'bar')
            lay = hbox(gap=14, pad=(pad, 7, pad, 8), parent=h)
            for t, w in cols:
                x = Text(t.lstrip('>'), 'small', wrap=False)
                if t.startswith('>'):
                    x.setAlignment(Qt.AlignRight)
                self._cell(lay, x, w)
            self.all.addWidget(h)
        self.rows_ = vbox(gap=0)
        self.all.addLayout(self.rows_)
        self.list = []

    @staticmethod
    def _cell(lay, w, width):
        if isinstance(width, float):
            lay.addWidget(w, round(width * 100))
            w.setSizePolicy(QSizePolicy.Ignored, w.sizePolicy().verticalPolicy())
            if isinstance(w, Text) and w.wordWrap() or getattr(w, 'lines', 1) > 1:
                p = w.sizePolicy()
                p.setHeightForWidth(True)
                w.setSizePolicy(p)
        else:
            w.setSizePolicy(QSizePolicy.Fixed, w.sizePolicy().verticalPolicy())
            w.setFixedWidth(width)
            lay.addWidget(w)

    def fill(self, rows, click=None, v=9):
        """rows: lists of widgets or texts; click(i) when a line is clicked"""
        self.setUpdatesEnabled(False)
        clear(self.rows_)
        self.list = []
        for i, cells in enumerate(rows):
            r = Row(self.rounded and i == len(rows) - 1)
            lay = hbox(gap=14, pad=(self.pad, v, self.pad, v), parent=r)
            for c, (t, w) in zip(cells, self.cols):
                if not isinstance(c, QWidget):
                    c = Elide(c, 'text' if not self.list and False else 'muted', right=t.startswith('>'))
                self._cell(lay, c, w)
            if click:
                r.click(lambda i=i: click(i))
            self.rows_.addWidget(r)
            self.list.append(r)
        if not rows and self.empty_:
            t = Text(self.empty_, 'muted')
            t.setAlignment(Qt.AlignCenter)
            self.rows_.addWidget(box(t, pad=(20, 20, 20, 22)))
        self.setUpdatesEnabled(True)


class Empty(QWidget):
    def __init__(self, name, title, text=''):
        super().__init__()
        self.name = name
        a, b = Text(title, 'strong'), Text(text, 'muted')
        for x in (a, b):
            x.setAlignment(Qt.AlignCenter)
        vis(b, bool(text))
        b.setMaximumWidth(460)
        lay = vbox(70, a, gap=4, pad=(24, 30, 24, 34), parent=self)
        lay.addWidget(b, 0, Qt.AlignHCenter)

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        c = self.width() / 2
        p.setBrush(look.q('raised'))
        p.setPen(QPen(look.q('border2'), 1))
        p.drawEllipse(QRectF(c - 22, 36, 44, 44))
        draw_icon(p, self.name, c - 10, 48, 20, 'muted')


class Console(QPlainTextEdit):
    """the output of a command"""

    def __init__(self, lines=14):
        super().__init__()
        self.setReadOnly(True)
        self.setProperty('console', True)
        self.setLineWrapMode(QPlainTextEdit.WidgetWidth)
        self.setFixedHeight(lines * 17 + 18)

    def write(self, text, head=''):
        self.appendPlainText((f'── {head} ──\n' if head else '') + text.rstrip() + '\n')
        b = self.verticalScrollBar()
        b.setValue(b.maximum())


class Editor(QPlainTextEdit):
    def __init__(self, lines=6, hint='', enter=None):
        super().__init__()
        self.enter = enter
        self.setPlaceholderText(hint)
        self.setMinimumHeight(lines * 17 + 18)
        self.setTabChangesFocus(True)

    def keyPressEvent(self, e):
        if self.enter and e.key() in (Qt.Key_Return, Qt.Key_Enter) and e.modifiers() & Qt.ControlModifier:
            return self.enter()
        super().keyPressEvent(e)


class Bar(QWidget):
    """how far something is, 0 to 1"""

    def __init__(self, color='primary'):
        super().__init__()
        self.v, self.color = 0.0, color
        self.setFixedHeight(6)

    def set(self, v, color=None):
        self.v, self.color = max(0.0, min(1.0, v)), color or self.color
        self.update()

    def paintEvent(self, e):
        p = QPainter(self)
        p.setRenderHint(QPainter.Antialiasing)
        p.setPen(Qt.NoPen)
        p.setBrush(look.q('hover'))
        p.drawRoundedRect(QRectF(self.rect()), 3, 3)
        if self.v > 0:
            p.setBrush(look.q(self.color))
            p.drawRoundedRect(QRectF(0, 0, max(6, self.width() * self.v), 6), 3, 3)


# ── in front of the window: dialogs and messages ─────────────────────────────
class Sheet(QWidget):
    """a card in the middle with everything behind it dimmed; run() waits until close(result)"""

    def __init__(self, parent, width=460, top=False):
        super().__init__(parent)
        self.result, self.loop, self.at_top = None, None, top
        self.card = QFrame(self)
        self.card.setProperty('kind', 'pop')
        self.card.setFixedWidth(width)
        fx = QGraphicsDropShadowEffect(self.card)
        fx.setBlurRadius(46)
        fx.setOffset(0, 14)
        fx.setColor(look.q('shadow', .55 if look.dark else .28))
        self.card.setGraphicsEffect(fx)
        self.lay = vbox(gap=0, parent=self.card)
        parent.installEventFilter(self)
        self.setGeometry(parent.rect())
        self.setFocusPolicy(Qt.StrongFocus)

    def eventFilter(self, o, e):
        if o is self.parent() and e.type() == QEvent.Resize:
            self.setGeometry(o.rect())
        return False

    def place(self):
        self.card.adjustSize()
        w = self.card.width()
        h = self.card.heightForWidth(w) if self.card.hasHeightForWidth() else self.card.sizeHint().height()
        h = min(h, self.height() - 40)
        self.card.setGeometry((self.width() - w) // 2, 84 if self.at_top else max(20, (self.height() - h) // 2), w, h)

    def resizeEvent(self, e):
        self.place()

    def event(self, e):
        if e.type() == QEvent.LayoutRequest:
            self.place()
        return super().event(e)

    def paintEvent(self, e):
        QPainter(self).fillRect(self.rect(), look.q('#04060a' if look.dark else '#1b2430', .62 if look.dark else .38))

    def mousePressEvent(self, e):
        if not self.card.geometry().contains(e.position().toPoint()):
            self.dismiss()

    def keyPressEvent(self, e):
        if e.key() == Qt.Key_Escape:
            self.dismiss()
        else:
            super().keyPressEvent(e)

    def dismiss(self):
        self.close_(None)

    def open_(self):
        self.show()
        self.raise_()
        self.place()
        self.setFocus()
        return self

    def run(self):
        self.open_()
        self.loop = QEventLoop()
        self.loop.exec()
        return self.result

    def close_(self, result=None):
        self.result = result
        self.parent().removeEventFilter(self)
        self.hide()
        if self.loop:
            self.loop.quit()
        self.deleteLater()


def confirm(window, title, text='', action='OK', danger=False):
    """-> True when you pressed the button"""
    s = Sheet(window, 450)
    no, yes = Btn('Cancel', on=lambda: s.close_(False)), Btn(action, kind='danger' if danger else 'primary', on=lambda: s.close_(True))
    t = Text(text, 'muted')
    vis(t, bool(text))
    s.lay.addLayout(vbox(Text(title, 'h2'), t, gap=8, pad=(22, 20, 22, 20)))
    f = QFrame()
    f.setProperty('kind', 'foot')
    hbox(None, no, yes, pad=(16, 11, 16, 12), parent=f)
    s.lay.addWidget(f)
    yes.setDefault(True)
    QTimer.singleShot(0, yes.setFocus)
    s.keyPressEvent = lambda e: s.close_(True) if e.key() in (Qt.Key_Return, Qt.Key_Enter) else Sheet.keyPressEvent(s, e)
    return bool(s.run())


class Toast(QFrame):
    def __init__(self, host, text, state, more, secs, button):
        super().__init__(host.window_)
        self.host = host
        self.setProperty('kind', 'pop')
        self.setFixedWidth(388)
        self.i, self.t, self.m = Ico(size=18), Text(text, 'strong'), Text(more, 'small')
        x = Btn(icon='x', kind='ghost', size='xs', tip='Close', on=self.away)
        c = vbox(self.t, self.m, gap=3)
        if button:
            c.addSpacing(5)
            c.addLayout(hbox(Btn(button[0], size='xs', on=lambda: (self.away(), button[1]())), None))
        hbox(vbox(1, self.i, None, gap=0), (c, 1), vbox(x, None, gap=0), gap=11, pad=(14, 12, 9, 13), parent=self)
        self.timer = QTimer(self, singleShot=True)
        self.timer.timeout.connect(self.away)
        self.say(text, state, more, secs)

    def say(self, text, state, more='', secs=6):
        self.i.set('loader-circle', 'wait', True) if state == 'wait' else self.i.state(state)
        self.t.show_(text)
        self.m.show_(more)
        vis(self.m, bool(more))
        self.timer.start(int(secs * 1000)) if secs else self.timer.stop()
        self.host.place()

    def away(self):
        self.host.drop(self)


class Toasts:
    """short messages in the lower right corner"""

    def __init__(self, window):
        self.window_, self.list = window, []

    def add(self, text, state='ok', more='', secs=6, button=None):
        for t in list(self.list):                                          # the same message twice is one message
            if t.t.text() == breakable(text) and t.m.text() == breakable(more):
                self.drop(t)
        t = Toast(self, text, state, more, secs, button)
        self.list.append(t)
        for old in self.list[:-4]:
            self.drop(old)
        t.show()
        t.raise_()
        self.place()
        fx = QGraphicsOpacityEffect(t)
        t.setGraphicsEffect(fx)
        a = QPropertyAnimation(fx, b'opacity', t)
        a.setDuration(180)
        a.setStartValue(0.0)
        a.setEndValue(1.0)
        a.setEasingCurve(QEasingCurve.OutCubic)
        a.finished.connect(lambda: t.setGraphicsEffect(None))
        a.start()
        return t

    def drop(self, t):
        if t in self.list:
            self.list.remove(t)
            t.hide()
            t.deleteLater()
            self.place()

    def place(self):
        y = self.window_.height() - 18
        for t in reversed(self.list):
            h = t.heightForWidth(t.width()) if t.hasHeightForWidth() else t.sizeHint().height()
            y -= h
            t.setGeometry(self.window_.width() - t.width() - 18, y, t.width(), h)
            y -= 10


def copy_text(text):
    QGuiApplication.clipboard().setText(text)


def tip_now(widget, text, at=None):
    """at once, not when the mouse has rested for a moment; no text = it goes away"""
    QToolTip.showText(at or widget.mapToGlobal(QPoint(0, widget.height())), plain(text), widget)


def rounded(p, r, radius, top=True):
    """a path with round corners only at the top"""
    path = QPainterPath()
    path.moveTo(r.left(), r.bottom())
    path.lineTo(r.left(), r.top() + radius)
    path.quadTo(r.left(), r.top(), r.left() + radius, r.top())
    path.lineTo(r.right() - radius, r.top())
    path.quadTo(r.right(), r.top(), r.right(), r.top() + radius)
    path.lineTo(r.right(), r.bottom())
    path.closeSubpath()
    return path


__all__ = [n for n in globals() if not n.startswith('_')]
assert QApplication                                                        # used by whoever imports everything from here
