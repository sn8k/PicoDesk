"""Briques communes : cartes, champs, dialogues de saisie et de confirmation."""
from __future__ import annotations

from pathlib import Path
from typing import Any, Callable, Iterable

from PySide6.QtCore import QDateTime, Qt
from PySide6.QtWidgets import (QAbstractItemView, QCheckBox, QComboBox, QDateTimeEdit, QDialog, QFileDialog, QFormLayout,
                               QFrame, QGridLayout, QHBoxLayout, QHeaderView, QLabel, QLineEdit, QPlainTextEdit, QPushButton,
                               QScrollArea, QSpinBox, QTableWidget, QTableWidgetItem, QVBoxLayout, QWidget)

from . import theme, tips


def label(text: str = "", name: str = "", wrap: bool = False, select: bool = False) -> QLabel:
    w = QLabel(text)
    w.setTextFormat(Qt.PlainText)
    if name:
        w.setObjectName(name)
    w.setWordWrap(wrap)
    if select:
        w.setTextInteractionFlags(Qt.TextSelectableByMouse)
    return w


def muted(text: str, wrap: bool = True) -> QLabel:
    return label(text, "muted", wrap)


def button(text: str, on: Callable[[], Any] | None = None, kind: str = "") -> QPushButton:
    b = QPushButton(text)
    if kind:
        b.setProperty("kind", kind)
    if on:
        b.clicked.connect(lambda *_: on())
    b.setCursor(Qt.PointingHandCursor)
    b.setAutoDefault(False)
    return b


def row(*items, stretch: bool = True) -> QHBoxLayout:
    h = QHBoxLayout()
    h.setSpacing(8)
    for i in items:
        if isinstance(i, QWidget):
            h.addWidget(i)
        elif i is None:
            h.addStretch(1)
        else:
            h.addLayout(i)
    if stretch:
        h.addStretch(1)
    return h


class Card(QFrame):
    def __init__(self, title: str = "", note: str = ""):
        super().__init__()
        self.setObjectName("card")
        self.box = QVBoxLayout(self)
        self.box.setContentsMargins(18, 15, 18, 17)
        self.box.setSpacing(11)
        if title:
            self.box.addWidget(label(title, "cardTitle"))
        if note:
            self.box.addWidget(muted(note))

    def add(self, *items) -> "Card":
        for i in items:
            self.box.addWidget(i) if isinstance(i, QWidget) else self.box.addLayout(i)
        return self


class Facts(QGridLayout):
    """Paires intitulé / valeur sur plusieurs colonnes."""

    def __init__(self, names: Iterable[str], columns: int = 2):
        super().__init__()
        self.setHorizontalSpacing(28)
        self.setVerticalSpacing(10)
        self.values: dict[str, QLabel] = {}
        for i, n in enumerate(names):
            box = QVBoxLayout()
            box.setSpacing(1)
            v = label("—", select=True, wrap=True)
            box.addWidget(muted(n, False))
            box.addWidget(v)
            self.values[n] = v
            self.addLayout(box, i // columns, i % columns)
        for c in range(columns):
            self.setColumnStretch(c, 1)

    def set(self, name: str, value: Any, color: str = "") -> None:
        v = self.values[name]
        v.setText("—" if value in (None, "") else str(value))
        v.setStyleSheet(f"color: {color};" if color else "")

    def clear_values(self) -> None:
        for n in self.values:
            self.set(n, "")


def table(headers: list[str], stretch: int | tuple = 0, multi: bool = True) -> QTableWidget:
    t = QTableWidget(0, len(headers))
    t.setHorizontalHeaderLabels(headers)
    t.verticalHeader().hide()
    t.verticalHeader().setDefaultSectionSize(34)
    t.setShowGrid(False)
    t.setAlternatingRowColors(True)
    t.setEditTriggers(QAbstractItemView.NoEditTriggers)
    t.setSelectionBehavior(QAbstractItemView.SelectRows)
    t.setSelectionMode(QAbstractItemView.ExtendedSelection if multi else QAbstractItemView.SingleSelection)
    h = t.horizontalHeader()
    h.setDefaultAlignment(Qt.AlignLeft | Qt.AlignVCenter)
    h.setHighlightSections(False)
    for i in range(len(headers)):
        h.setSectionResizeMode(i, QHeaderView.Stretch if i in ((stretch,) if isinstance(stretch, int) else stretch) else QHeaderView.ResizeToContents)
    t.setMinimumHeight(220)
    return t


def fill(t: QTableWidget, rows: list[list[str]], data: list[Any]) -> None:
    t.setRowCount(len(rows))
    for r, (cells, d) in enumerate(zip(rows, data)):
        for c, text in enumerate(cells):
            it = QTableWidgetItem(str(text))
            it.setToolTip(tips.bubble(str(text)))  # un site choisit certains de ces textes : Qt ne doit pas y lire du HTML
            it.setData(Qt.UserRole, d)
            t.setItem(r, c, it)


def selected(t: QTableWidget) -> list[Any]:
    rows = sorted({i.row() for i in t.selectedIndexes() if not t.isRowHidden(i.row())})
    return [t.item(r, 0).data(Qt.UserRole) for r in rows]


def scroll(widget: QWidget) -> QScrollArea:
    a = QScrollArea()
    a.setWidgetResizable(True)
    a.setWidget(widget)
    a.setFrameShape(QFrame.NoFrame)
    a.setHorizontalScrollBarPolicy(Qt.ScrollBarAsNeeded)
    return a


class PathField(QWidget):
    def __init__(self, save: bool = False, pattern: str = "Tous les fichiers (*)", many: bool = False):
        super().__init__()
        h = QHBoxLayout(self)
        h.setContentsMargins(0, 0, 0, 0)
        self.edit = QLineEdit()
        self.save, self.pattern, self.many = save, pattern, many
        h.addWidget(self.edit, 1)
        b = button("Parcourir…", self.browse)
        b.setToolTip(tips.find("*", "Parcourir…"))
        h.addWidget(b)

    def browse(self) -> None:
        if self.save:
            p, _ = QFileDialog.getSaveFileName(self, "Enregistrer sous", self.edit.text(), self.pattern)
        elif self.many:
            ps, _ = QFileDialog.getOpenFileNames(self, "Choisir des fichiers", "", self.pattern)
            p = ";".join(ps)
        else:
            p, _ = QFileDialog.getOpenFileName(self, "Choisir un fichier", "", self.pattern)
        if p:
            self.edit.setText(p)


class Form(QDialog):
    """Dialogue construit depuis une liste (nom, intitulé, type, valeur ou options)."""

    def __init__(self, parent, title: str, fields: list[tuple], note: str = "", ok: str = "Valider", danger: bool = False,
                 typed: str = "", check: Callable[[dict], str | None] | None = None):
        super().__init__(parent)
        self.setWindowTitle(title)
        self.setMinimumWidth(470)
        self.check, self.typed = check, typed
        self.widgets: dict[str, tuple[str, QWidget]] = {}
        v = QVBoxLayout(self)
        v.setContentsMargins(22, 20, 22, 18)
        v.setSpacing(13)
        v.addWidget(label(title, "cardTitle", True))
        if note:
            v.addWidget(muted(note))
        form = QFormLayout()
        form.setSpacing(10)
        form.setLabelAlignment(Qt.AlignLeft | Qt.AlignVCenter)
        for name, text, kind, *arg in fields:
            w = self._make(kind, arg[0] if arg else None)
            self.widgets[name] = (kind, w)
            form.addRow("" if kind == "check" else text, w)
            if kind == "check":
                w.setText(text)
            tips.field(form, form.rowCount() - 1, tips.FIELDS.get(text, ""))
        if typed:
            self.confirm = QLineEdit()
            form.addRow(f"Tapez {typed}", self.confirm)
        v.addLayout(form)
        self.error = label("", wrap=True)
        self.error.setStyleSheet(f"color: {theme.BAD};")
        self.error.hide()
        v.addWidget(self.error)
        self.ok = button(ok, self._submit, "danger" if danger else "primary")
        self.ok.setDefault(not danger)
        v.addLayout(row(None, button("Annuler", self.reject), self.ok, stretch=False))
        if typed:
            self.ok.setEnabled(False)
            self.confirm.textChanged.connect(lambda s: self.ok.setEnabled(s.strip() == typed))

    @staticmethod
    def _make(kind: str, arg) -> QWidget:
        if kind in ("text", "password", "hex"):
            w = QLineEdit(arg or "")
            if kind == "password":
                w.setEchoMode(QLineEdit.Password)
            elif kind == "hex":
                w.setPlaceholderText("hexadécimal")
        elif kind == "int":
            w = QSpinBox()
            lo, hi, val = arg
            w.setRange(lo, hi)
            w.setValue(val)
        elif kind == "combo":
            w = QComboBox()
            w.addItems([str(a) for a in arg])
        elif kind == "check":
            w = QCheckBox()
            w.setChecked(bool(arg))
        elif kind == "area":
            w = QPlainTextEdit(arg or "")
            w.setMinimumHeight(110)
        elif kind == "date":
            w = QDateTimeEdit(QDateTime.currentDateTime().addMonths(1))
            w.setCalendarPopup(True)
            w.setMinimumDateTime(QDateTime.currentDateTime())
            w.setDisplayFormat("dd/MM/yyyy HH:mm")
        elif kind in ("open", "openmany", "save"):
            w = PathField(kind == "save", arg or "Tous les fichiers (*)", kind == "openmany")
        else:
            raise ValueError(kind)
        return w

    def data(self) -> dict:
        out: dict[str, Any] = {}
        for name, (kind, w) in self.widgets.items():
            if kind in ("text", "password"):
                out[name] = w.text() if kind == "password" else w.text().strip()
            elif kind == "hex":
                try:
                    out[name] = bytes.fromhex(w.text().replace(":", ""))
                except ValueError:
                    raise ValueError("Valeur hexadécimale invalide.") from None
            elif kind == "int":
                out[name] = w.value()
            elif kind == "combo":
                out[name] = w.currentText()
            elif kind == "check":
                out[name] = w.isChecked()
            elif kind == "area":
                out[name] = w.toPlainText()
            elif kind == "date":
                out[name] = w.dateTime().toPython()
            else:
                out[name] = w.edit.text().strip()
        return out

    def _submit(self) -> None:
        try:
            self.result_data = self.data()
            problem = self.check(self.result_data) if self.check else None
            for name, (kind, _) in self.widgets.items():
                if kind == "open" and self.result_data[name] and not Path(self.result_data[name]).is_file():
                    problem = "Fichier introuvable."
        except ValueError as e:
            problem = str(e)
        if problem:
            self.error.setText(problem)
            self.error.show()
        else:
            self.accept()


def ask(parent, title: str, fields: list[tuple], **kw) -> dict | None:
    d = Form(parent, title, fields, **kw)
    return d.result_data if d.exec() == QDialog.Accepted else None


def confirm(parent, title: str, note: str, ok: str = "Continuer", danger: bool = True, typed: str = "") -> bool:
    return ask(parent, title, [], note=note, ok=ok, danger=danger, typed=typed) is not None


def same(a: str, b: str, what: str = "Les deux saisies diffèrent.") -> Callable[[dict], str | None]:
    return lambda d: None if d[a] == d[b] else what


def show_text(parent, title: str, text: str, note: str = "") -> None:
    d = QDialog(parent)
    d.setWindowTitle(title)
    d.resize(640, 420)
    v = QVBoxLayout(d)
    v.setContentsMargins(22, 20, 22, 18)
    v.addWidget(label(title, "cardTitle"))
    if note:
        v.addWidget(muted(note))
    t = QPlainTextEdit(text)
    t.setReadOnly(True)
    t.setStyleSheet('font-family: "Cascadia Mono", Consolas, monospace;')
    v.addWidget(t, 1)
    v.addLayout(row(None, button("Fermer", d.accept, "primary"), stretch=False))
    d.exec()


def save_bytes(parent, title: str, name: str, data: bytes, pattern: str = "Tous les fichiers (*)") -> str | None:
    p, _ = QFileDialog.getSaveFileName(parent, title, name, pattern)
    if p:
        Path(p).write_bytes(data)
    return p or None
