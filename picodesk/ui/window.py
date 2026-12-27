"""Fenêtre principale : navigation, bandeaux d'état et accès au fil de la clé."""
from __future__ import annotations

import logging
import time
from datetime import timedelta
from typing import Any, Callable

from PySide6.QtCore import QEvent, QObject, QSettings, Qt, QTimer
from PySide6.QtWidgets import (QApplication, QFrame, QHBoxLayout, QMainWindow, QMenu, QStackedWidget, QSystemTrayIcon, QVBoxLayout,
                               QWidget)

from .. import APP_NAME, events, firmware
from ..session import DeviceState, UiRelay, Worker, human
from . import theme
from .widgets import Form, button, label, muted, scroll

log = logging.getLogger("picodesk.ui")
AUTOLOCK = 5  # minutes sans geste avant d'oublier les codes, sauf autre choix dans la page Application


class Page(QWidget):
    title = ""
    needs: str | None = None  # applet nécessaire
    scrollable = True

    def __init__(self, win: "Window"):
        super().__init__()
        self.setObjectName("page")
        self.win = win
        self.box = QVBoxLayout(self)
        self.box.setContentsMargins(28, 22, 28, 24)
        self.box.setSpacing(16)
        self.box.addWidget(label(self.title, "title"))
        self.build()
        if self.scrollable:
            self.box.addStretch(1)

    def build(self) -> None: ...

    def refresh(self) -> None:
        """Appelée quand la page devient visible, et à chaque nouvelle connexion."""

    def reset(self) -> None:
        """Appelée quand la clé disparaît."""

    @property
    def state(self) -> DeviceState | None:
        return self.win.state

    def run(self, fn: Callable, ok: Callable[[Any], None] | None = None, done: str = "", **kw) -> None:
        self.win.run(fn, ok, done, **kw)


class Gestures(QObject):
    """Heure du dernier geste dans PicoDesk. Écoute les fenêtres, et non l'application entière : bien moins d'événements passent par ici."""
    KINDS = {QEvent.KeyPress, QEvent.MouseMove, QEvent.MouseButtonPress, QEvent.Wheel, QEvent.TouchBegin}

    def __init__(self, parent: QObject):
        super().__init__(parent)
        self.at = time.monotonic()
        QApplication.instance().focusWindowChanged.connect(self.follow)

    def follow(self, w) -> None:
        if w:
            w.installEventFilter(self)  # sans effet double si cette fenêtre est déjà suivie

    def eventFilter(self, w, e) -> bool:
        if e.type() in self.KINDS:
            self.at = time.monotonic()
        return False


class Window(QMainWindow):
    def __init__(self, settings: QSettings):
        super().__init__()
        self.settings = settings
        self.state: DeviceState | None = None
        self.busy = 0
        self.gestures = Gestures(self)
        self.fido_pin: str | None = None
        self.setWindowTitle(APP_NAME)
        self.resize(1180, 800)
        self.setMinimumSize(900, 600)

        from . import enroll_page, fido_pages as f, general as g, help_page, hsm_pages as h, pgp_pages as p, ssh_page, tips
        self.nav = [
            ("home", g.Home, 0, None), ("config", g.Configuration, 0, None), ("security", g.Security, 0, None),
            ("dash", f.Dashboard, 0, "FIDO"), ("fidoinit", f.Initialize, 1, None), ("passkeys", f.Passkeys, 1, None),
            ("vault", f.Vault, 1, None), ("slots", f.Slots, 1, None), ("accounts", f.Accounts, 1, None),
            ("backup", f.Backup, 1, None), ("ssh", ssh_page.Ssh, 1, None),
            ("hsm", h.Management, 0, "HSM"), ("hsminit", h.Initialize, 1, None),
            ("pgp", p.OpenPgp, 0, "OpenPGP"), ("piv", p.Piv, 0, "PIV"),
            ("enroll", enroll_page.Enroll, 0, None), ("firmware", g.Firmware, 0, None), ("app", g.Settings, 0, None), ("help", help_page.Help, 0, None), ("about", g.About, 0, None),
        ]
        root = QWidget()
        self.setCentralWidget(root)
        h_ = QHBoxLayout(root)
        h_.setContentsMargins(0, 0, 0, 0)
        h_.setSpacing(0)

        side = QWidget()
        side.setObjectName("side")
        side.setFixedWidth(226)
        sv = QVBoxLayout(side)
        sv.setContentsMargins(12, 18, 12, 16)
        sv.setSpacing(3)
        brand = label(APP_NAME, "brand")
        brand.setContentsMargins(12, 0, 0, 12)
        sv.addWidget(brand)
        self.stack = QStackedWidget()
        self.pages: dict[str, Page] = {}
        self.buttons: dict[str, Any] = {}
        self.wrappers: dict[str, QWidget] = {}
        for key, cls, level, text in self.nav:
            page = cls(self)
            self.pages[key] = page
            tips.apply(key, page)
            b = button(text or page.title, lambda k=key: self.show_page(k), "nav")
            b.setCheckable(True)
            b.setProperty("sub", "true" if level else "false")
            b.setToolTip(tips.bubble(tips.NAV[key]))
            self.buttons[key] = b
            sv.addWidget(b)
            w = scroll(page) if page.scrollable else page
            self.wrappers[key] = w
            self.stack.addWidget(w)
        sv.addStretch(1)
        self.status = label("Aucune clé", wrap=True)
        self.status.setContentsMargins(12, 0, 0, 0)
        self.clock = muted("")
        self.clock.setToolTip(tips.bubble("Heure de la clé, en temps universel (UTC). Elle sert à l'expiration des passkeys."))
        self.clock.setContentsMargins(12, 0, 0, 0)
        sv.addWidget(self.status)
        sv.addWidget(self.clock)
        h_.addWidget(side)

        main = QWidget()
        mv = QVBoxLayout(main)
        mv.setContentsMargins(0, 0, 0, 0)
        mv.setSpacing(0)
        mv.addWidget(self.stack, 1)
        self.shield = QWidget(main)  # absorbe les clics pendant une tâche, sans griser la page
        self.shield.hide()
        self.banner, self.banner_text = self._strip("banner")
        self.banner_text.setText("La clé travaille ou attend une confirmation : si sa LED clignote, appuyez sur son bouton.")
        self.toast, self.toast_text = self._strip("toast")
        for s in (self.banner, self.toast):
            holder = QVBoxLayout()
            holder.setContentsMargins(28, 0, 28, 12)
            holder.addWidget(s)
            mv.addLayout(holder)
        h_.addWidget(main, 1)

        self.toast_timer = QTimer(self, singleShot=True)
        self.toast_timer.timeout.connect(self.toast.hide)
        tips.enable(settings.value("tips", True, bool))
        self.tick = QTimer(self)
        self.tick.timeout.connect(self._tick)
        self.tick.start(1000)

        self.quitting = False
        self.tray = QSystemTrayIcon(QApplication.windowIcon(), self)
        self.tray.setToolTip(APP_NAME)
        self.menu = QMenu()
        self.menu.addAction("Ouvrir PicoDesk", self.open)
        self.menu.addAction("Quitter", self.quit)
        self.tray.setContextMenu(self.menu)
        self.tray.activated.connect(lambda why: self.open() if why != QSystemTrayIcon.Context else None)
        self.tray.messageClicked.connect(self.open)
        self.update_tray()

        self.relay = UiRelay()
        self.worker = Worker(settings.value("transport", "auto"))
        self.worker.call_ui.connect(self.relay.run)
        self.worker.connected.connect(self._connected)
        self.worker.disconnected.connect(self._disconnected)
        self.worker.waiting.connect(self._waiting)
        self.worker.event.connect(self._event)
        self.worker.endpoints.connect(lambda e: self.pages["app"].show_endpoints(e))
        self._update_nav()
        self.show_page("home")
        self.worker.start()

    def _strip(self, name: str):
        f = QFrame()
        f.setObjectName(name)
        t = label("", wrap=True)
        h = QHBoxLayout(f)
        h.setContentsMargins(14, 9, 8, 9)
        h.addWidget(t, 1)
        if name == "toast":
            close = button("Fermer", f.hide)
            h.addWidget(close)
        f.hide()
        return f, t

    # --- navigation ------------------------------------------------------------
    def show_page(self, key: str) -> None:
        self.current = key
        for k, b in self.buttons.items():
            b.setChecked(k == key)
        self.stack.setCurrentWidget(self.wrappers[key])
        self.pages[key].refresh()

    def _update_nav(self) -> None:
        apps = self.state.apps if self.state else set()
        for key, page in self.pages.items():
            if page.needs:
                self.buttons[key].setVisible(page.needs in apps)
        known = bool(self.state and self.state.info)
        self.buttons["config"].setVisible(bool(self.state and self.state.phy is not None))
        self.buttons["security"].setVisible(known and self.state.secure is not None)
        if not self.buttons[self.current if hasattr(self, "current") else "home"].isVisibleTo(self):
            self.show_page("home")

    # --- exécution ---------------------------------------------------------------
    def run(self, fn: Callable, ok: Callable[[Any], None] | None = None, done: str = "", fail: Callable | None = None,
            needs_device: bool = True, quiet: bool = False, background: bool = False) -> None:
        step = 0 if background else 1
        self._busy(step)

        def success(res):
            self._busy(-step)
            if done:
                self.notify(done)
            if ok:
                ok(res)

        def failure(e):
            self._busy(-step)
            if not quiet:
                self.notify(human(e), error=True)
            if fail:
                fail(e)
        self.worker.submit(fn, success, failure, needs_device)

    def _busy(self, d: int) -> None:
        if not d:
            return
        self.busy += d
        if self.busy == 1 and d > 0:
            QApplication.setOverrideCursor(Qt.BusyCursor)
            self.shield.setGeometry(self.stack.geometry())
            self.shield.show()
            self.shield.raise_()
        elif self.busy == 0:
            self.gestures.at = time.monotonic()  # une longue opération n'est pas une absence
            QApplication.restoreOverrideCursor()
            self.shield.hide()

    def rescan(self) -> None:
        self.worker.submit(lambda d: self.worker.rescan(), lambda r: None, lambda e: None, False)

    def notify(self, text: str, error: bool = False) -> None:
        self.toast.setObjectName("toastError" if error else "toast")
        self.toast.style().unpolish(self.toast)
        self.toast.style().polish(self.toast)
        self.toast_text.setText(text)
        self.toast.show()
        self.toast_timer.stop()
        if not error:
            self.toast_timer.start(5000)

    # --- état de la clé --------------------------------------------------------------
    def _connected(self, st: DeviceState) -> None:
        self.state = st
        self.toast.hide()
        self._update_nav()
        self._tick()
        if self.settings.value("sync_time", False, bool) and st.info and st.clock is None:
            self.sync_time(quiet=True)
        self.pages[self.current].refresh()

    def _disconnected(self, reason: str) -> None:
        had = self.state is not None
        self.state = None
        self.banner.hide()
        for p in self.pages.values():
            p.reset()
        self._update_nav()
        self._tick()
        if reason and not had:
            self.notify(reason, error=True)

    def _waiting(self, on: bool) -> None:
        self.banner.setVisible(on)

    def _autolock(self) -> None:
        """Oublie les codes après un temps sans geste, y compris fenêtre fermée en arrière-plan."""
        minutes, d = self.settings.value("autolock", AUTOLOCK, int), self.worker.device
        if not minutes or self.busy or time.monotonic() - self.gestures.at < minutes * 60 or not (self.fido_pin or d and d.secrets):
            return
        self.gestures.at = time.monotonic()
        self.fido_pin = None
        for key in ("passkeys", "hsm", "pgp", "piv", "accounts"):
            self.pages[key].reset()
        # Un formulaire ouvert peut contenir un code. Un simple affichage reste : ce sont peut-être les 24 mots, en cours de copie sur papier.
        if isinstance(form := QApplication.activeModalWidget(), Form):
            form.reject()

        def forget(d):
            for name in list(d.secrets):
                d.lock(name)
        self.run(forget, lambda _: self.pages[self.current].refresh(), background=True, quiet=True)
        self.notify("Clé verrouillée : PicoDesk a oublié vos codes après un temps sans activité.")

    def _tick(self) -> None:
        self._autolock()
        st = self.state
        if st:
            name = st.info.product_name if st.info else "Clé connectée"
            self.status.setText(f"● {name}")
            self.status.setStyleSheet(f"color: {theme.OK};")
            if st.clock:
                now = st.clock + timedelta(seconds=time.monotonic() - st.read_at)
                self.clock.setText(f"Horloge {now:%d/%m/%Y %H:%M} UTC")
            else:
                self.clock.setText("Horloge non réglée" if st.info else "")
        else:
            boot = firmware.bootsel_drives() if self.current in ("home", "firmware") else []
            self.status.setText("● Carte en mode BOOTSEL" if boot else "○ Aucune clé")
            self.status.setStyleSheet(f"color: {theme.WARN if boot else theme.MUTED};")
            self.clock.setText("")

    def reload_state(self, done: str = "") -> None:
        def ok(st):
            self.state = st
            self._update_nav()
            self._tick()
            self.pages[self.current].refresh()
        self.run(lambda d: d.snapshot(), ok, done)

    def sync_time(self, quiet: bool = False) -> None:
        def job(d):
            d.rescue.set_time()
            return d.snapshot()

        def ok(st):
            self.state = st
            self._tick()
        self.run(job, ok, "" if quiet else "Horloge de la clé réglée.", quiet=quiet)

    # --- notifications et arrière-plan ---------------------------------------------------
    def update_tray(self) -> None:
        on = any(self.settings.value(k, d, bool) for k, d in (("notify", True), ("background", False)))
        self.tray.setVisible(on and QSystemTrayIcon.isSystemTrayAvailable())

    def open(self) -> None:
        self.showNormal()
        self.raise_()
        self.activateWindow()

    def quit(self) -> None:
        self.quitting = True
        self.close()
        QApplication.quit()

    def _event(self, e: events.Event) -> None:
        self.pages["dash"].on_event(e)
        if not self.settings.value("notify", True, bool):
            return
        if self.isActiveWindow():
            self.notify(f"{e.title} : {e.text}", error=e.ok is False)
        elif self.tray.isVisible():
            icon = QSystemTrayIcon.Warning if e.ok is False else QSystemTrayIcon.Information
            self.tray.showMessage(e.title, e.text, icon, 15000 if e.op == events.PRESENCE else 5000)

    def closeEvent(self, e) -> None:
        if not self.quitting and self.settings.value("background", False, bool) and self.tray.isVisible():
            self.hide()
            if not self.settings.value("background_told", False, bool):
                self.settings.setValue("background_told", True)
                self.tray.showMessage(APP_NAME, "PicoDesk reste actif près de l'horloge. Pour le quitter : clic droit sur son icône.")
            e.ignore()
            return
        self.tray.hide()
        self.worker.stop()
        e.accept()
        QApplication.quit()
