"""Oubli des codes, et petites protections de l'interface, sans clé ni émulateur."""
import csv
import io
import time
from types import SimpleNamespace

import pytest
from PySide6.QtCore import QEvent, QPointF, Qt, QTimer
from PySide6.QtGui import QMouseEvent
from PySide6.QtWidgets import QApplication
from test_tips import win  # noqa: F401

from picodesk.ui import widgets


class Device:
    def __init__(self, *names):
        self.secrets = dict.fromkeys(names, "code")

    def lock(self, name):
        del self.secrets[name]


@pytest.fixture
def idle(win, monkeypatch):  # noqa: F811
    """Fenêtre ouverte avec des codes en mémoire. Les tâches s'exécutent aussitôt."""
    d = win.worker.device = Device("hsm", "pgp")
    monkeypatch.setattr(win.worker, "submit", lambda fn, ok, fail, needs=True: ok(fn(d)))
    win.fido_pin = "1234"
    win.pages["pgp"].admin = win.pages["hsm"].open = True

    def wait(minutes):
        win.gestures.at = time.monotonic() - minutes * 60
        win._tick()
        return win.fido_pin is None and not d.secrets
    yield SimpleNamespace(win=win, d=d, wait=wait)
    win.worker.device = None


def test_codes_are_forgotten(idle):
    w = idle.win
    assert not idle.wait(4.9) and w.fido_pin == "1234" and len(idle.d.secrets) == 2
    assert idle.wait(5.1) and not w.pages["pgp"].admin and not w.pages["hsm"].open


def test_choice_and_long_operation(idle):
    w = idle.win
    box = w.pages["app"].autolock
    assert box.currentData() == 5
    box.setCurrentIndex(box.findData(0))
    assert not idle.wait(10000)
    box.setCurrentIndex(box.findData(15))
    assert w.settings.value("autolock", 5, int) == 15 and not idle.wait(14)
    w._busy(1)
    assert not idle.wait(20)
    w._busy(-1)  # le compte repart à la fin de l'opération
    w._tick()
    assert w.fido_pin and idle.wait(16)


def test_a_gesture_counts(idle):
    w = idle.win
    w.show()
    w.gestures.follow(w.windowHandle())
    w.gestures.at = 0
    p = QPointF(5, 5)
    QApplication.sendEvent(w.windowHandle(), QMouseEvent(QEvent.MouseMove, p, p, Qt.NoButton, Qt.NoButton, Qt.NoModifier))
    assert time.monotonic() - w.gestures.at < 5


def test_open_form_is_closed_but_not_the_words(idle):
    seen = []

    def later():
        idle.wait(6)
        seen.append(type(QApplication.activeModalWidget()).__name__)
        if m := QApplication.activeModalWidget():
            m.accept()
    QTimer.singleShot(50, later)
    assert widgets.ask(idle.win, "PIN", [("p", "PIN", "password", "1234")]) is None
    idle.win.fido_pin = "1234"
    QTimer.singleShot(50, later)
    widgets.show_text(idle.win, "Vos 24 mots", "abandon")
    assert seen[1] == "QDialog"


def test_iv_is_used_once(idle, monkeypatch):
    p, sent = idle.win.pages["hsm"], []
    idle.d.hsm = SimpleNamespace(cipher=lambda k, a, data, iv, aad, enc: sent.append(iv) or data)
    p.inv.keys = [SimpleNamespace(id=i, kind="AES", label=f"k{i}", type_name="AES 256", bits=256, curve="") for i in (1, 2)]
    p._key_choices()
    p.c_op.setCurrentText("Chiffrer")
    p._random_iv()
    p.run_cipher()
    p.run_cipher()
    assert len(sent) == 1 and "déjà servi" in idle.win.toast_text.text()
    p.c_op.setCurrentText("Déchiffrer")
    p.run_cipher()
    p.c_op.setCurrentText("Chiffrer")
    p._random_iv()
    p.run_cipher()
    p.c_key.setCurrentIndex(1)
    p.c_op.setCurrentText("Chiffrer")
    p.run_cipher()  # une autre clé peut prendre le même IV
    assert len(sent) == 4


def test_csv_has_no_formula():
    from picodesk.ui.fido_pages import csv_text
    rows = [{"user_name": "=HYPERLINK(1)", "protect": None}, {"user_name": "alice", "protect": 3}, {"user_name": "@x", "protect": 1}]
    assert [r["user_name"] for r in csv.DictReader(io.StringIO(csv_text(rows)))] == ["'=HYPERLINK(1)", "alice", "'@x"]


def test_download_folder_is_private_and_removed(idle, monkeypatch, tmp_path):
    from picodesk import firmware
    p, seen = idle.win.pages["firmware"], []
    monkeypatch.setattr(firmware, "download", lambda a, folder: (folder / "f.uf2").write_bytes(b"x") and folder / "f.uf2")
    monkeypatch.setattr(firmware, "flash_uf2", lambda path, *a: seen.append((path.parent, path.exists())))
    monkeypatch.setattr("picodesk.ui.general.confirm", lambda *a, **k: True)
    p.platform.setCurrentText("RP2040")
    p.asset.addItem("v", SimpleNamespace(name="f.uf2"))
    p.asset.setCurrentIndex(0)
    for _ in range(2):
        p.target.addItem("X", tmp_path)  # la liste est relue après chaque installation
        p.target.setCurrentIndex(p.target.count() - 1)
        p.install()
    (a, there), (b, _) = seen
    assert there and a != b and not a.exists() and not b.exists()
