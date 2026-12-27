import getpass
import logging
import os
import sys
import time

from PySide6.QtCore import QDir, QLockFile, QSettings
from PySide6.QtGui import QIcon
from PySide6.QtNetwork import QLocalServer, QLocalSocket
from PySide6.QtWidgets import QApplication

from . import APP_NAME, __version__, selfcheck


def already_open(name: str) -> bool:
    """Demande au PicoDesk déjà lancé de montrer sa fenêtre : deux à la fois se disputeraient la clé."""
    s = QLocalSocket()
    s.connectToServer(name)
    if not s.waitForConnected(500):
        return False
    if sys.platform == "win32":
        import ctypes
        ctypes.windll.user32.AllowSetForegroundWindow(-1)  # sinon Windows laisse l'autre fenêtre derrière
    s.write(b"ouvrir")
    s.waitForBytesWritten(500)
    s.disconnectFromServer()
    return True


def only_one(name: str, patience: float = 15) -> QLockFile | None:
    """Verrou du seul PicoDesk permis par utilisateur, ou None si un autre est ouvert et a montré sa fenêtre.

    Le verrou est pris dès le départ : deux lancements simultanés ne passent pas. Windows le libère même après un plantage."""
    lock = QLockFile(QDir.temp().filePath(f"{name}.lock"))
    lock.setStaleLockTime(0)  # seul un programme disparu perd son verrou, jamais un programme ouvert depuis longtemps
    end = time.monotonic() + patience
    while not lock.tryLock(100):
        if lock.error() != QLockFile.LockFailedError:
            return lock  # dossier temporaire inutilisable : mieux vaut s'ouvrir sans protection que pas du tout
        if already_open(name) or time.monotonic() > end:  # l'autre est peut-être encore en train de démarrer
            return None
    return lock


def listen(name: str, on_open) -> QLocalServer:
    server = QLocalServer()
    server.setSocketOptions(QLocalServer.UserAccessOption)
    QLocalServer.removeServer(name)  # reste d'un arrêt brutal, hors Windows

    def came() -> None:
        while c := server.nextPendingConnection():
            c.disconnected.connect(c.deleteLater)
            on_open()
    server.newConnection.connect(came)
    server.listen(name)
    return server


def main() -> int:
    if sys.argv[1:2] == ["--verifier"]:
        return selfcheck.run(sys.argv[2])
    from .ui import theme
    from .ui.general import LOG
    logging.basicConfig(level=logging.WARNING)
    logging.getLogger("picodesk").setLevel(logging.INFO)
    logging.getLogger("picodesk").addHandler(LOG)
    if sys.platform == "win32":
        import ctypes
        ctypes.windll.shell32.SetCurrentProcessExplicitAppUserModelID(APP_NAME)
    app = QApplication(sys.argv)
    app.setApplicationName(APP_NAME)
    app.setApplicationVersion(__version__)
    app.setStyle("Fusion")
    app.setPalette(theme.palette())
    app.setStyleSheet(theme.QSS)
    app.setWindowIcon(QIcon(f"{theme.ICONS}/app.svg"))
    settings = QSettings(QSettings.IniFormat, QSettings.UserScope, APP_NAME, APP_NAME)
    if ids := settings.value("usb_ids", ""):
        os.environ.setdefault("PICODESK_USB_IDS", ids)
    name = f"PicoDesk-{getpass.getuser()}"
    app.lock = only_one(name)
    if app.lock is None:
        return 0
    from .ui.window import Window
    app.setQuitOnLastWindowClosed(False)  # la fenêtre peut rester en arrière-plan
    win = Window(settings)
    win.show()
    app.server = listen(name, win.open)  # gardé en vie avec l'application
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
