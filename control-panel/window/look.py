# -*- coding: utf-8 -*-
"""
look.py: how the window looks: colours (dark and light), fonts, icons and the style sheet.

The design follows the component style of 21st.dev / shadcn: near-black surfaces, thin borders, one blue accent, and status
colours that are only ever used for a status, always together with a shape and a word. The fonts (Geist) and the icons
(Lucide) are shipped in assets/, so the window looks the same on every computer and loads nothing from the internet.
"""
from __future__ import annotations

import json
from pathlib import Path

from PySide6.QtCore import QByteArray, QObject, QRectF, Qt, Signal
from PySide6.QtGui import QColor, QFont, QFontDatabase, QGuiApplication, QIcon, QPainter, QPixmap
from PySide6.QtSvg import QSvgRenderer

ASSETS = Path(__file__).resolve().parent / 'assets'

DARK = {
    'bg': '#0a0c10', 'side': '#0c0e13', 'card': '#10131a', 'raised': '#141821', 'popover': '#151922', 'field': '#0b0d12', 'hover': '#1a1f29', 'select': '#1b212c', 'pick': '#232b39',
    'text': '#e9ecf2', 'muted': '#969eae', 'dim': '#697283', 'border': '#1e232d', 'border2': '#2f3744', 'shine': '#262c38', 'input': '#2a313d',
    'primary': '#2a74d6', 'primary2': '#3a84e6', 'on_primary': '#ffffff', 'brand': '#6aa9f7', 'ring': '#3987e5', 'danger': '#c93f45', 'danger2': '#da5056',
    'ok': '#2bb661', 'warn': '#eaa823', 'bad': '#ee5d61', 'off': '#697283', 'wait': '#6aa9f7', 'info': '#6aa9f7',
    'block': '#d03b3b', 'review': '#c98500', 'low': '#3987e5', 'open': '#5d6779', 'grid': '#1a1f28', 'console': '#07090c', 'console_text': '#c3cad6', 'shadow': '#000000',
}
LIGHT = {
    'bg': '#f5f6f8', 'side': '#fbfcfd', 'card': '#ffffff', 'raised': '#f7f8fa', 'popover': '#ffffff', 'field': '#ffffff', 'hover': '#eef1f5', 'select': '#e9eef6', 'pick': '#e9eef6',
    'text': '#10151e', 'muted': '#5a6474', 'dim': '#858e9d', 'border': '#e3e6eb', 'border2': '#c9cfd9', 'shine': '#e3e6eb', 'input': '#d3d8e0',
    'primary': '#2467c4', 'primary2': '#1d5ab0', 'on_primary': '#ffffff', 'brand': '#1f63c0', 'ring': '#5a9bea', 'danger': '#cf3339', 'danger2': '#b82a30',
    'ok': '#12873d', 'warn': '#b57406', 'bad': '#cf3339', 'off': '#858e9d', 'wait': '#1f63c0', 'info': '#1f63c0',
    'block': '#e34948', 'review': '#eda100', 'low': '#2a78d6', 'open': '#9aa3b2', 'grid': '#eceff3', 'console': '#10141b', 'console_text': '#c3cad6', 'shadow': '#1b2430',
}


class Look(QObject):
    """look['card'] is a colour of the current theme; look.changed tells the painted widgets to draw themselves again"""
    changed = Signal()

    def __init__(self):
        super().__init__()
        self.theme, self.c, self.sans, self.mono = 'dark', DARK, 'Geist', 'Geist Mono'

    def __getitem__(self, name) -> str:
        return self.c[name]

    def q(self, name, alpha=1.0) -> QColor:
        c = QColor(self.c.get(name, name))
        c.setAlphaF(alpha)
        return c

    @property
    def dark(self):
        return self.c is DARK

    def set(self, theme, app=None):
        self.theme = theme
        hints = QGuiApplication.styleHints()
        dark = theme == 'dark' or (theme == 'system' and (not hasattr(hints, 'colorScheme') or hints.colorScheme() != Qt.ColorScheme.Light))
        if hasattr(hints, 'setColorScheme'):                                # also the title bar (Qt 6.8 and newer)
            hints.setColorScheme(Qt.ColorScheme.Unknown if theme == 'system' else Qt.ColorScheme.Dark if dark else Qt.ColorScheme.Light)
        self.c = DARK if dark else LIGHT
        _pix.clear()
        (app or QGuiApplication.instance()).setStyleSheet(sheet())
        self.changed.emit()


look = Look()


# ── fonts ────────────────────────────────────────────────────────────────────
def load_fonts():
    found = set()
    for f in sorted((ASSETS / 'fonts').glob('*.ttf')):
        i = QFontDatabase.addApplicationFont(str(f))
        found |= set(QFontDatabase.applicationFontFamilies(i)) if i >= 0 else set()
    if 'Geist' not in found:
        look.sans = next((x for x in ('Segoe UI Variable Text', 'Segoe UI', 'SF Pro Text', 'Inter', 'Noto Sans') if QFontDatabase.hasFamily(x)), 'Sans Serif')
    if 'Geist Mono' not in found:
        look.mono = QFontDatabase.systemFont(QFontDatabase.FixedFont).family()


def font(size=13, weight=400, mono=False, spacing=0.0) -> QFont:
    f = QFont(look.mono if mono else look.sans)
    f.setPixelSize(size)
    f.setWeight(QFont.Weight(weight))
    f.setHintingPreference(QFont.PreferNoHinting)
    if spacing:
        f.setLetterSpacing(QFont.AbsoluteSpacing, spacing)
    return f


# ── icons ────────────────────────────────────────────────────────────────────
try:
    _svg = json.loads((ASSETS / 'icons.json').read_text(encoding='utf-8'))
except (OSError, ValueError):
    _svg = {}
_pix: dict = {}


def pix(name, size=16, color='muted', stroke=1.9, dpr=None) -> QPixmap:
    """an icon in a colour of the theme (or any #colour), sharp on every screen"""
    color = look.c.get(color, color)
    dpr = dpr or (QGuiApplication.instance().devicePixelRatio() if QGuiApplication.instance() else 1.0)
    k = (name, size, color, stroke, dpr)
    if k not in _pix:
        p = QPixmap(round(size * dpr), round(size * dpr))
        p.fill(Qt.transparent)
        svg = (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 24 24" fill="none" stroke="{color}" stroke-width="{stroke}" stroke-linecap="round" stroke-linejoin="round">'
               f'{_svg.get(name, "")}</svg>')
        q = QPainter(p)
        QSvgRenderer(QByteArray(svg.encode())).render(q, QRectF(0, 0, p.width(), p.height()))
        q.end()
        p.setDevicePixelRatio(dpr)
        _pix[k] = p
    return _pix[k]


def icon(name, color='muted', size=16) -> QIcon:
    i = QIcon(pix(name, size, color))
    i.addPixmap(pix(name, size, 'dim'), QIcon.Disabled)
    return i


def logo(size, dpr=None) -> QPixmap:
    dpr = dpr or (QGuiApplication.instance().devicePixelRatio() if QGuiApplication.instance() else 1.0)
    p = QPixmap(round(size * dpr), round(size * dpr))
    p.fill(Qt.transparent)
    q = QPainter(p)
    QSvgRenderer(str(ASSETS / 'icon.svg')).render(q, QRectF(0, 0, p.width(), p.height()))
    q.end()
    p.setDevicePixelRatio(dpr)
    return p


def app_icon() -> QIcon:
    i = QIcon()
    for s in (16, 20, 24, 32, 48, 64, 128, 256):
        i.addPixmap(logo(s, 1.0))
    return i


# ── the style sheet ──────────────────────────────────────────────────────────
def sheet() -> str:
    c = dict(look.c, sans=look.sans, mono=look.mono)
    return '''
* { font-family: "%(sans)s"; font-size: 13px; color: %(text)s; outline: none; }
QWidget#window, QDialog { background: %(bg)s; }
QScrollArea, QScrollArea > QWidget > QWidget, QStackedWidget { background: transparent; border: none; }
QLabel { background: transparent; border: none; }
QToolTip { background: %(popover)s; color: %(text)s; border: 1px solid %(border2)s; padding: 5px 8px; font-size: 12px; }

QLabel[kind="h0"] { font-size: 22px; font-weight: 600; }
QLabel[kind="h1"] { font-size: 20px; font-weight: 600; }
QLabel[kind="h2"] { font-size: 15px; font-weight: 600; }
QLabel[kind="strong"] { font-weight: 500; }
QLabel[kind="label"] { font-size: 13px; font-weight: 500; }
QLabel[kind="muted"] { color: %(muted)s; }
QLabel[kind="small"] { color: %(muted)s; font-size: 12px; }
QLabel[kind="smalltext"] { color: %(text)s; font-size: 12px; }
QLabel[kind="tiny"] { color: %(dim)s; font-size: 11px; }
QLabel[kind="dim"] { color: %(dim)s; font-size: 12px; }
QLabel[kind="bad"] { color: %(bad)s; font-size: 12px; }
QLabel[kind="warn"] { color: %(warn)s; font-size: 12px; }
QLabel[kind="num"] { font-size: 27px; font-weight: 600; }
QLabel[kind="mono"] { font-family: "%(mono)s"; font-size: 12px; }
QLabel[kind="monomuted"] { font-family: "%(mono)s"; font-size: 12px; color: %(muted)s; }
QLabel[kind="said"] { font-family: "%(mono)s"; font-size: 12px; color: %(console_text)s; background: %(console)s; border: 1px solid %(border)s; border-radius: 7px; padding: 8px 11px; }
QLabel[kind="link"] { color: %(brand)s; font-weight: 500; }
QLabel:disabled, QLabel[kind]:disabled { color: %(dim)s; }
QLabel[kind="key"] { font-family: "%(mono)s"; font-size: 11px; color: %(muted)s; background: %(hover)s; border: 1px solid %(border)s; border-radius: 4px; padding: 1px 5px; }

QFrame[kind="card"] { background: %(card)s; border: 1px solid %(border)s; border-top-color: %(shine)s; border-radius: 12px; }
QFrame[kind="foot"] { background: %(raised)s; border: none; border-top: 1px solid %(border)s; border-bottom-left-radius: 11px; border-bottom-right-radius: 11px; }
QFrame[kind="bar"] { background: transparent; border: none; border-bottom: 1px solid %(border)s; }
QFrame[kind="strip"] { background: %(raised)s; border: none; border-top: 1px solid %(border)s; }
QFrame[kind="line"] { background: %(border)s; border: none; max-height: 1px; min-height: 1px; }
QFrame[kind="vline"] { background: %(border)s; border: none; max-width: 1px; min-width: 1px; }
QFrame[kind="inner"] { background: %(raised)s; border: 1px solid %(border)s; border-radius: 9px; }
QFrame[kind="row"] { background: transparent; border: none; border-bottom: 1px solid %(border)s; }
QFrame[kind="row"]:hover { background: %(raised)s; }
QFrame[kind="row"][on="true"] { background: %(select)s; }
QFrame[kind="lastrow"] { background: transparent; border: none; border-bottom-left-radius: 11px; border-bottom-right-radius: 11px; }
QFrame[kind="lastrow"]:hover { background: %(raised)s; }
QFrame[kind="lastrow"][on="true"] { background: %(select)s; }
QFrame[kind="plainrow"] { background: transparent; border: none; border-radius: 7px; }
QFrame[kind="plainrow"]:hover { background: %(raised)s; }
QFrame[kind="side"] { background: %(side)s; border: none; border-right: 1px solid %(border)s; }
QFrame[kind="top"] { background: %(bg)s; border: none; border-bottom: 1px solid %(border)s; }
QFrame[kind="pop"] { background: %(popover)s; border: 1px solid %(border2)s; border-radius: 12px; }

QLineEdit, QPlainTextEdit, QComboBox, QDateTimeEdit { background: %(field)s; border: 1px solid %(input)s; border-radius: 7px; selection-background-color: %(primary)s; selection-color: white; }
QLineEdit { padding: 0 10px; min-height: 32px; }
QLineEdit:hover, QPlainTextEdit:hover, QComboBox:hover, QDateTimeEdit:hover { border-color: %(border2)s; }
QLineEdit:focus, QPlainTextEdit:focus, QComboBox:focus, QDateTimeEdit:focus { border-color: %(ring)s; }
QLineEdit:disabled, QComboBox:disabled { color: %(dim)s; background: %(raised)s; }
QLineEdit[bad="true"] { border-color: %(bad)s; }
QLineEdit[mono="true"] { font-family: "%(mono)s"; font-size: 12px; }
QLineEdit[small="true"] { min-height: 28px; font-size: 12px; }
QLineEdit[bare="true"] { background: transparent; border: none; border-radius: 0; font-size: 15px; min-height: 48px; }
QPlainTextEdit { padding: 7px 8px; font-family: "%(mono)s"; font-size: 12px; }
QPlainTextEdit[console="true"] { background: %(console)s; color: %(console_text)s; border-color: %(border)s; }
QComboBox { padding: 0 10px; min-height: 32px; }
QComboBox:editable { padding-left: 5px; }
QComboBox[small="true"] { min-height: 28px; font-size: 12px; }
QComboBox QLineEdit { border: none; background: transparent; padding: 0; min-height: 28px; }
QComboBox::drop-down { border: none; width: 28px; }
QComboBox::down-arrow { image: none; }
QDateTimeEdit { padding: 0 10px; min-height: 32px; }
QDateTimeEdit::drop-down { border: none; width: 28px; }
QDateTimeEdit::down-arrow { image: none; }
QCalendarWidget { background: %(popover)s; }
QCalendarWidget QWidget { background: %(popover)s; color: %(text)s; alternate-background-color: %(popover)s; }
QCalendarWidget QToolButton { background: transparent; color: %(text)s; border: none; border-radius: 6px; padding: 5px 9px; margin: 4px 2px; font-weight: 500; }
QCalendarWidget QToolButton:hover { background: %(hover)s; }
QCalendarWidget QToolButton::menu-indicator { image: none; }
QCalendarWidget QSpinBox { background: %(field)s; border: 1px solid %(input)s; border-radius: 6px; padding: 2px 6px; }
QCalendarWidget QAbstractItemView { border: none; outline: none; selection-background-color: %(primary)s; selection-color: white; }
QCalendarWidget QAbstractItemView:disabled { color: %(dim)s; }
QComboBox QAbstractItemView { background: %(popover)s; border: 1px solid %(border2)s; border-radius: 8px; padding: 4px; selection-background-color: %(pick)s; selection-color: %(text)s; outline: none; }
QComboBox QAbstractItemView::item { min-height: 30px; padding: 0 8px; border-radius: 5px; }
QAbstractItemView#completer { background: %(popover)s; border: 1px solid %(border2)s; padding: 4px; selection-background-color: %(pick)s; selection-color: %(text)s; outline: none; }
QAbstractItemView#completer::item { min-height: 30px; padding: 0 8px; border-radius: 5px; }

QMenu { background: %(popover)s; border: 1px solid %(border2)s; border-radius: 9px; padding: 5px; }
QMenu::item { padding: 7px 26px 7px 10px; border-radius: 6px; background: transparent; }
QMenu::item:selected { background: %(pick)s; }
QMenu::item:disabled { color: %(dim)s; }
QMenu::icon { padding-left: 8px; }
QMenu::separator { height: 1px; background: %(border)s; margin: 5px 4px; }

QScrollBar:vertical { background: transparent; width: 11px; margin: 2px 2px 2px 0; }
QScrollBar:horizontal { background: transparent; height: 11px; margin: 0 2px 2px 2px; }
QScrollBar::handle { background: %(border2)s; border-radius: 4px; min-height: 36px; min-width: 36px; }
QScrollBar::handle:hover { background: %(dim)s; }
QScrollBar::add-line, QScrollBar::sub-line, QScrollBar::add-page, QScrollBar::sub-page { background: transparent; border: none; width: 0; height: 0; }
''' % c
