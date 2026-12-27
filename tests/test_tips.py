"""Infobulles : aucune ne manque, et aucune ne parle d'un intitulé disparu."""
import os
import time
from pathlib import Path

import pytest
from PySide6.QtCore import QSettings
from PySide6.QtWidgets import QApplication, QCheckBox, QFormLayout, QLabel, QMenu, QPushButton, QRadioButton

os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
UI = Path(__file__).parents[1] / "picodesk/ui"


@pytest.fixture
def win(tmp_path, monkeypatch):
    from picodesk.session import Worker
    from picodesk.ui import window
    monkeypatch.setenv("PICODESK_DATA", str(tmp_path))
    monkeypatch.setenv("APPDATA", str(tmp_path))
    monkeypatch.setattr(Worker, "start", lambda self: None)  # aucune clé n'est ouverte
    QApplication.instance() or QApplication([])
    w = window.Window(QSettings(str(tmp_path / "s.ini"), QSettings.IniFormat))
    yield w
    w.close()


def missing(root) -> list[str]:
    out = [w.text() for kind in (QPushButton, QCheckBox, QRadioButton) for w in root.findChildren(kind) if w.text() and not w.toolTip()]
    for f in root.findChildren(QFormLayout):
        for i in range(f.rowCount()):
            it = f.itemAt(i, QFormLayout.LabelRole)
            if it and isinstance(it.widget(), QLabel) and it.widget().text() and not it.widget().toolTip():
                out.append(it.widget().text())
    return out + [a.text() for m in root.findChildren(QMenu) for a in m.actions() if a.text() in (None, "") or a.toolTip() in ("", a.text().replace("…", ""))]


def test_everything_has_a_tip(win):
    from picodesk.ui import tips
    assert set(tips.NAV) == set(win.pages)
    assert {k: m for k, p in win.pages.items() if (m := missing(p))} == {}


def test_hsm_panels(win):
    from types import SimpleNamespace as N

    from picodesk import hsm
    from picodesk.ui import tips
    p = win.pages["hsm"]
    key = N(label="k", id=1, type_name="AES", bits=256, domain=0, counter=None, x509=None, cvc=N(chr="x"), public_key=object(), curve="secp256r1", allowed=None, kind="EC")
    panels = [p._show_domain(hsm.Domain(1, False)), p._show_domain(N(index=1, exists=True, shares=1, missing=1, kcv="")),
              p._show_domain(N(index=1, exists=True, shares=1, missing=0, kcv="")), p._show_key(key), p._show_certs(None),
              p._show_cert(N(label="c", x509=None, cvc=None, raw=b"", fid=1)), p._show_objects(None), p._show_data(N(label="d", private=False, size=1))]
    for x in panels:
        tips.apply("hsm", x)
        assert missing(x) == []


def test_no_stale_tip():
    from picodesk.ui import tips
    source = "\n".join(p.read_text("utf-8") for p in UI.glob("*.py") if p.name != "tips.py")
    texts = {t for page in tips.TIPS.values() for t in page} | set(tips.FIELDS)
    assert {t for t in texts if f'"{t}"' not in source} == set()


def test_long_tips_wrap():
    from picodesk.ui import tips
    assert tips.bubble("a < b") == "<p>a &lt; b</p>" and tips.bubble("") == ""


def test_table_tips_show_plain_text(win):
    """Un site choisit le nom du compte : une image distante ferait contacter son serveur par Windows au simple survol."""
    from PySide6.QtGui import QTextDocument

    from picodesk.ui.widgets import fill, table
    evil = '<img src="//127.0.0.1/x">'
    t = table(["Utilisateur"])
    fill(t, [[evil]], [None])
    doc = QTextDocument()
    doc.setHtml(t.item(0, 0).toolTip())
    assert t.item(0, 0).text() == doc.toPlainText() == evil


def test_tips_can_be_turned_off(win, tmp_path):
    from PySide6.QtCore import QEvent, QPoint
    from PySide6.QtGui import QHelpEvent
    from PySide6.QtWidgets import QToolTip

    from picodesk.ui import window
    win.show()

    def hover(w) -> bool:
        QToolTip.hideText()
        end = time.time() + 3
        while QToolTip.text() and time.time() < end:  # Qt l'efface après un court délai
            QApplication.processEvents()
        assert not QToolTip.text()
        QApplication.sendEvent(w, QHelpEvent(QEvent.ToolTip, QPoint(1, 1), w.mapToGlobal(QPoint(1, 1))))
        return QToolTip.text() == w.toolTip()
    b, box = win.buttons["home"], win.pages["app"].tips
    assert box.isChecked() and hover(b)
    box.click()
    assert not hover(b) and win.settings.value("tips", True, bool) is False
    again = window.Window(win.settings)  # le choix est retenu
    assert not again.pages["app"].tips.isChecked() and not hover(b)
    again.close()
    box.click()
    assert hover(b)
