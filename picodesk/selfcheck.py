"""Rôle caché de l'exécutable : vérifier que rien n'a été oublié à la fabrication."""
from __future__ import annotations

import os
import traceback


def _modules() -> str:
    from importlib import import_module
    names = ("cryptography.hazmat.bindings._rust", "fido2.ctap2", "smartcard.System", "ykman.piv", "picodesk.authority", "picodesk.enroll",
             "picodesk.pgpkeys", "picodesk.ssh", "picodesk.espcard", "picodesk.repair", "picodesk.pending")
    for name in names:
        import_module(name)
    return "ok"


def _usb() -> str:
    import usb.core

    from .transport import _usb_backend
    return f"{len(list(usb.core.find(find_all=True, backend=_usb_backend())))} appareils visibles"


def _files() -> str:
    from PySide6.QtGui import QIcon

    from . import mnemonic
    from .ui import theme
    mnemonic.encode(bytes(32))
    for name in ("app", "check", "down", "right", "up"):
        assert not QIcon(f"{theme.ICONS}/{name}.svg").pixmap(32, 32).isNull(), name
    return "ok"


def _window() -> str:
    import tempfile

    from PySide6.QtCore import QSettings

    from .ui.window import Window
    with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as d:
        os.environ["PICODESK_DATA"] = d
        os.environ["PICODESK_EMU"] = "127.0.0.1:1"  # ne pas toucher à une clé branchée
        w = Window(QSettings(d + "/s.ini", QSettings.IniFormat))
        n = len(w.pages)
        for key in w.pages:
            w.show_page(key)
        w.close()
    return f"{n} pages"


def _esptool() -> str:
    """Charge tout ce qui sert à programmer un ESP32, jusqu'au port, qui n'existe pas."""
    from esptool import __version__
    from esptool.loader import StubFlasher
    from esptool.targets import ESP32S2ROM, ESP32S3ROM

    from .espcard import board
    from .transport import DeviceError
    for chip in (ESP32S2ROM, ESP32S3ROM):
        StubFlasher(chip)
    seen: list[str] = []
    try:
        with board("COM250" if os.name == "nt" else "/dev/absent", "ESP32-S3", seen.append):
            raise AssertionError("une carte a répondu")
    except DeviceError:
        assert seen, "journal d'esptool muet"
    return __version__


def _https() -> str:
    import ssl
    n = len(ssl.create_default_context().get_ca_certs())
    assert n, "aucun certificat racine"
    return f"{n} certificats racine"


def run(report: str) -> int:
    """Écrit le résultat de chaque vérification dans le fichier `report`. Rien n'est envoyé ni écrit sur une clé."""
    os.environ["QT_QPA_PLATFORM"] = "offscreen"
    from PySide6.QtWidgets import QApplication
    app = QApplication([])
    bad = 0
    with open(report, "w", encoding="utf-8") as f:
        for check in (_modules, _files, _usb, _esptool, _https, _window):
            try:
                f.write(f"OK     {check.__name__[1:]} : {check()}\n")
            except Exception:
                bad += 1
                f.write(f"ÉCHEC  {check.__name__[1:]}\n{traceback.format_exc()}\n")
    app.quit()
    return bad
