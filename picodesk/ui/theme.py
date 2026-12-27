from __future__ import annotations

from pathlib import Path

from PySide6.QtGui import QColor, QPalette

BG, SIDE, CARD, FIELD, LINE = "#15171c", "#101216", "#1d2027", "#282c35", "#333844"
TEXT, MUTED = "#e8eaef", "#9aa1b0"
ACCENT, ACCENT_HI, OK, WARN, BAD = "#4c7df0", "#6a94f7", "#3fb27f", "#e0a33a", "#e5625e"
ICONS = (Path(__file__).parent / "icons").as_posix()

QSS = f"""
* {{ font-family: "Segoe UI", "Inter", "Noto Sans", sans-serif; font-size: 10pt; color: {TEXT}; }}
QMainWindow, QDialog, QWidget#page, QStackedWidget {{ background: {BG}; }}
QToolTip {{ background: {FIELD}; color: {TEXT}; border: 1px solid {LINE}; padding: 6px 8px; }}
QWidget#side {{ background: {SIDE}; }}
QLabel {{ background: transparent; }}
QLabel#title {{ font-size: 17pt; font-weight: 600; }}
QLabel#brand {{ font-size: 14pt; font-weight: 600; }}
QLabel#cardTitle {{ font-size: 11.5pt; font-weight: 600; }}
QLabel#muted {{ color: {MUTED}; }}
QFrame#card {{ background: {CARD}; border-radius: 10px; }}
QScrollArea, QScrollArea > QWidget > QWidget {{ background: transparent; border: none; }}

QPushButton {{ background: {FIELD}; border: 1px solid {LINE}; border-radius: 7px; padding: 7px 14px; }}
QPushButton:hover {{ background: #323743; }}
QPushButton:pressed {{ background: #22262e; }}
QPushButton:focus {{ border-color: {ACCENT}; }}
QPushButton:disabled {{ color: #666d7b; background: #20232a; border-color: #282c35; }}
QPushButton[kind="primary"] {{ background: {ACCENT}; border-color: {ACCENT}; color: white; font-weight: 600; }}
QPushButton[kind="primary"]:hover {{ background: {ACCENT_HI}; }}
QPushButton[kind="danger"] {{ color: #ff9a96; border-color: #6d3a3c; background: #2c2024; }}
QPushButton[kind="danger"]:hover {{ background: #45282c; }}
QPushButton[kind]:disabled {{ color: #666d7b; background: #20232a; border-color: #282c35; }}
QPushButton[kind="nav"] {{ text-align: left; border: none; background: transparent; padding: 8px 12px; border-radius: 7px; }}
QPushButton[kind="nav"]:hover {{ background: #1b1e25; }}
QPushButton[kind="nav"]:checked {{ background: #232834; font-weight: 600; }}
QPushButton[kind="nav"][sub="true"] {{ color: {MUTED}; padding: 6px 12px 6px 34px; }}
QPushButton[kind="nav"][sub="true"]:checked {{ color: {TEXT}; }}
QPushButton[kind="nav"]:focus {{ border: 1px solid {ACCENT}; }}

QLineEdit, QPlainTextEdit, QSpinBox, QComboBox, QDateTimeEdit {{
  background: {FIELD}; border: 1px solid {LINE}; border-radius: 7px; padding: 6px 9px; selection-background-color: {ACCENT}; }}
QLineEdit:focus, QPlainTextEdit:focus, QSpinBox:focus, QComboBox:focus, QDateTimeEdit:focus {{ border-color: {ACCENT}; }}
QLineEdit:disabled, QSpinBox:disabled, QComboBox:disabled, QPlainTextEdit:disabled {{ color: #666d7b; background: #20232a; }}
QComboBox::drop-down {{ border: none; width: 24px; }}
QComboBox::down-arrow {{ image: url({ICONS}/down.svg); width: 12px; height: 12px; }}
QComboBox QAbstractItemView {{ background: {FIELD}; border: 1px solid {LINE}; selection-background-color: {ACCENT}; outline: none; }}
QSpinBox::up-button, QSpinBox::down-button, QDateTimeEdit::up-button, QDateTimeEdit::down-button {{ width: 20px; border: none; }}
QSpinBox::up-arrow, QDateTimeEdit::up-arrow {{ image: url({ICONS}/up.svg); width: 10px; height: 10px; }}
QSpinBox::down-arrow, QDateTimeEdit::down-arrow {{ image: url({ICONS}/down.svg); width: 10px; height: 10px; }}
QCheckBox {{ spacing: 9px; background: transparent; }}
QCheckBox::indicator {{ width: 17px; height: 17px; border: 1px solid #596172; border-radius: 5px; background: {FIELD}; }}
QCheckBox::indicator:checked {{ background: {ACCENT}; border-color: {ACCENT}; image: url({ICONS}/check.svg); }}
QCheckBox::indicator:focus {{ border-color: {ACCENT_HI}; }}
QCheckBox::indicator:disabled {{ background: #20232a; border-color: #333844; }}
QRadioButton::indicator {{ width: 15px; height: 15px; border: 1px solid #596172; border-radius: 8px; background: {FIELD}; }}
QRadioButton::indicator:checked {{ border: 5px solid {ACCENT}; border-radius: 8px; width: 7px; height: 7px; background: white; }}
QCheckBox:disabled {{ color: #666d7b; }}

QTableWidget, QTreeWidget, QListWidget {{ background: {CARD}; alternate-background-color: #20242c; border: 1px solid {LINE};
  border-radius: 8px; gridline-color: transparent; outline: none; }}
QTableWidget::item, QTreeWidget::item, QListWidget::item {{ padding: 5px 6px; }}
QTableWidget::item:selected, QTreeWidget::item:selected, QListWidget::item:selected {{ background: #2b3a5e; color: {TEXT}; }}
QTreeWidget::branch:selected {{ background: #2b3a5e; }}
QTreeWidget::branch:has-children:closed {{ image: url({ICONS}/right.svg); }}
QTreeWidget::branch:has-children:open {{ image: url({ICONS}/down.svg); }}
QHeaderView::section {{ background: {CARD}; color: {MUTED}; border: none; border-bottom: 1px solid {LINE}; padding: 7px 6px; }}
QTableCornerButton::section {{ background: {CARD}; border: none; }}
QTabWidget::pane {{ border: none; }}
QTabBar::tab {{ background: transparent; color: {MUTED}; padding: 8px 16px; border-bottom: 2px solid transparent; }}
QTabBar::tab:selected {{ color: {TEXT}; border-bottom-color: {ACCENT}; }}
QTabBar::tab:hover {{ color: {TEXT}; }}
QProgressBar {{ background: {FIELD}; border: none; border-radius: 5px; height: 10px; text-align: center; }}
QProgressBar::chunk {{ background: {ACCENT}; border-radius: 5px; }}
QScrollBar:vertical {{ background: transparent; width: 11px; margin: 2px; }}
QScrollBar:horizontal {{ background: transparent; height: 11px; margin: 2px; }}
QScrollBar::handle {{ background: #3b414e; border-radius: 3px; min-height: 28px; min-width: 28px; }}
QScrollBar::handle:hover {{ background: #4d5567; }}
QScrollBar::add-line, QScrollBar::sub-line, QScrollBar::add-page, QScrollBar::sub-page {{ background: none; border: none; width: 0; height: 0; }}
QSplitter::handle {{ background: transparent; }}
QFrame#banner {{ background: #3a2f16; border: 1px solid {WARN}; border-radius: 8px; }}
QFrame#toast {{ background: #1f3a2f; border: 1px solid {OK}; border-radius: 8px; }}
QFrame#toastError {{ background: #3b2023; border: 1px solid {BAD}; border-radius: 8px; }}
"""


def palette() -> QPalette:
    p = QPalette()
    for role, c in ((QPalette.Window, BG), (QPalette.Base, FIELD), (QPalette.AlternateBase, CARD), (QPalette.Button, FIELD),
                    (QPalette.WindowText, TEXT), (QPalette.Text, TEXT), (QPalette.ButtonText, TEXT), (QPalette.ToolTipBase, FIELD),
                    (QPalette.ToolTipText, TEXT), (QPalette.PlaceholderText, "#747c8c"), (QPalette.Highlight, ACCENT)):
        p.setColor(role, QColor(c))
    return p
