"""Fil unique qui parle à la clé : détection, sélection d'applet et reprise des PIN."""
from __future__ import annotations

import logging
import queue
import time
from dataclasses import dataclass, field
from datetime import datetime
from typing import Any, Callable

from fido2.ctap import CtapError
from PySide6.QtCore import QObject, QThread, Signal, Slot
from yubikit.core import ApplicationNotAvailableError, CommandError, InvalidPinError, NotSupportedError
from yubikit.core.smartcard import ApduError

from . import events, fido, hsm, otp, pgp, rescue
from .transport import (AID_FIDO, AID_HSM, AID_OATH, AID_OTP, AID_PGP, AID_PIV, Card, DeviceError, Endpoint, LinkLost, SwError,
                        list_endpoints)

log = logging.getLogger("picodesk.session")


def human(e: BaseException) -> str:
    if isinstance(e, DeviceError):
        return str(e)
    if isinstance(e, CtapError):
        return fido.describe(e)
    if isinstance(e, InvalidPinError):
        return f"Code incorrect : {e.attempts_remaining} essai(s) restant(s)."
    if isinstance(e, ApduError):
        return str(SwError(e.sw))
    if isinstance(e, ApplicationNotAvailableError):
        return "Cette application est absente du firmware."
    if isinstance(e, NotSupportedError):
        return f"Non pris en charge par ce firmware ({e})."
    if isinstance(e, (ValueError, OSError)) and str(e):
        return str(e)
    return f"Erreur inattendue : {type(e).__name__} {e}"


@dataclass
class DeviceState:
    endpoint: Endpoint
    info: rescue.DeviceInfo | None = None
    flash: rescue.Flash | None = None
    phy: rescue.Phy | None = None
    secure: tuple[bool, bool, int] | None = None
    clock: datetime | None = None
    read_at: float = field(default_factory=time.monotonic)
    apps: set[str] = field(default_factory=set)

    @property
    def sends_events(self) -> bool:
        """Pico FIDO annonce ses opérations depuis la version 8.2, sur l'interface USB directe."""
        i = self.info
        return bool(self.endpoint.kind == "usb" and i and i.product == 2 and (i.major, i.minor) >= (8, 2))


APPS = {"fido": AID_FIDO, "otp": AID_OTP, "oath": AID_OATH, "hsm": AID_HSM, "pgp": AID_PGP, "piv": AID_PIV}


class Device:
    """Vue de la clé donnée aux tâches. Changer d'applet ferme la session de la précédente :
    les codes saisis (gardés en mémoire vive seulement) servent à la rouvrir."""

    def __init__(self, card: Card, endpoint: Endpoint):
        self.card, self.endpoint = card, endpoint
        self.secrets: dict[str, Any] = {}
        self._name = ""
        self._obj: Any = None

    def _open(self, name: str) -> Any:
        c = self.card
        if name == "rescue":
            return rescue.Rescue(c)
        if name == "fido":
            return fido.Fido(c)
        if name == "otp":
            return otp.Otp(c)
        if name == "hsm":
            return hsm.Hsm(c)
        if name == "pgp":
            return pgp.Pgp(c)
        if name == "oath":
            from yubikit.oath import OathSession
            return OathSession(c)
        from yubikit.piv import PivSession
        return PivSession(c)

    def _unlock(self, name: str, obj: Any) -> None:
        secret = self.secrets.get(name)
        if secret is None:
            return
        try:
            if name == "hsm":
                obj.verify(secret)
            elif name == "pgp":
                who, pin = secret
                obj.s.verify_admin(pin) if who == "admin" else obj.s.verify_pin(pin, extended=True)
            elif name == "piv":
                obj.authenticate(secret)
            elif name == "oath" and obj.locked:
                obj.validate(secret)
        except LinkLost:
            raise
        except Exception:
            del self.secrets[name]  # ne jamais rejouer un code refusé
            raise

    def app(self, name: str, fresh: bool = False) -> Any:
        if fresh or self._name != name:
            self._name = ""
            obj = self._open(name)
            self._unlock(name, obj)
            self._name, self._obj = name, obj
        return self._obj

    def unlock(self, name: str, secret: Any) -> Any:
        self.secrets[name] = secret
        return self.app(name, fresh=True)

    def lock(self, name: str) -> None:
        self.secrets.pop(name, None)
        self._name = ""
        self.card.apdu(0, 0xA4, 4, 0, rescue.AID_RESCUE)

    rescue = property(lambda s: s.app("rescue"))
    fido = property(lambda s: s.app("fido"))
    otp = property(lambda s: s.app("otp"))
    oath = property(lambda s: s.app("oath"))
    hsm = property(lambda s: s.app("hsm"))
    pgp = property(lambda s: s.app("pgp"))
    piv = property(lambda s: s.app("piv"))

    def snapshot(self) -> DeviceState:
        st = DeviceState(self.endpoint)
        try:
            r = self.app("rescue", fresh=True)
            st.info, st.flash, st.secure, st.clock = r.info, r.flash(), r.secure_boot(), r.time()
            st.read_at = time.monotonic()
            try:
                st.phy = r.phy()
            except (SwError, ValueError):
                pass
        except (SwError, ValueError):
            log.info("applet rescue absent")
        self._name = ""
        st.apps = {n for n, aid in APPS.items() if self.card.has(aid)}
        return st


RETRY = 5  # secondes entre deux essais de connexion


class Worker(QThread):
    call_ui = Signal(object)
    connected = Signal(object)
    disconnected = Signal(str)
    waiting = Signal(bool)
    endpoints = Signal(list)
    event = Signal(object)

    def __init__(self, prefer: str = "auto"):
        super().__init__()
        self.jobs: queue.Queue = queue.Queue()
        self.prefer = prefer
        self.chosen: str | None = None
        self.device: Device | None = None
        self._failed: str | None = None
        self._retry_at = float("inf")
        self._stop = False
        self._seen: list[Endpoint] = []
        self._listens = False

    def submit(self, fn: Callable[[Device], Any], ok: Callable[[Any], None], fail: Callable[[BaseException], None],
               needs_device: bool = True) -> None:
        self.jobs.put((fn, ok, fail, needs_device))

    def stop(self) -> None:
        self._stop = True
        self.jobs.put(None)
        self.wait(20000)

    def drop(self, reason: str = "") -> None:
        if self.device:
            self.device.card.close()
            self.device = None
            self.disconnected.emit(reason)

    def rescan(self) -> None:
        self._failed = None
        self.drop()

    def _poll(self) -> None:
        found = list_endpoints(self.prefer)
        if found != self._seen:
            self._seen = found
            self.endpoints.emit(found)
        if self.device:
            if self.device.endpoint not in found:
                self.drop("Clé débranchée.")
            return
        ep = next((e for e in found if e.uid == self.chosen), found[0] if found else None)
        if ep is None:
            self._failed = None
            return
        again = ep.uid == self._failed
        if again and time.monotonic() < self._retry_at:
            return
        opened = False
        try:
            card = Card.open(ep)
            opened = True
            card.link.on_wait = self.waiting.emit
            card.link.on_event = self._event
            self.device = Device(card, ep)
            state = self.device.snapshot()
            self._listens = state.sends_events
            self._failed = None
            self.connected.emit(state)
        except Exception as e:
            # Clé muette ou prise par un autre programme : cela peut s'arranger seul. Toute autre erreur se répéterait.
            retry = not opened or isinstance(e, LinkLost)
            self._failed, self._retry_at = ep.uid, time.monotonic() + RETRY if retry else float("inf")
            if not again:
                log.warning("connexion à %s%s", ep.label, f" : {e} Nouvel essai toutes les {RETRY} s." if retry else "", exc_info=not retry)
            if self.device:
                self.device.card.close()
                self.device = None
            if not again:
                self.disconnected.emit(human(e) + (" PicoDesk réessaie tout seul." if retry else ""))

    def _event(self, raw: bytes) -> None:
        if e := events.parse(raw):
            self.event.emit(e)

    def _listen(self) -> None:
        try:
            self.device.card.link.listen()
        except LinkLost as e:
            self.drop(str(e))

    def run(self) -> None:
        last = 0.0
        while not self._stop:
            if time.monotonic() - last > 1.5:
                try:
                    self._poll()
                except Exception:
                    log.exception("détection")
                last = time.monotonic()
            try:
                job = self.jobs.get(timeout=0.4)
            except queue.Empty:
                if self._listens and self.device:
                    self._listen()
                continue
            if job is None:
                break
            fn, ok, fail, needs = job
            try:
                if needs and self.device is None:
                    raise LinkLost("Aucune clé connectée.")
                res = fn(self.device)
            except BaseException as e:
                if not isinstance(e, (DeviceError, CtapError, CommandError)):
                    log.exception("tâche")
                if isinstance(e, LinkLost):
                    self.drop(str(e))
                self.call_ui.emit(lambda f=fail, e=e: f(e))
            else:
                self.call_ui.emit(lambda f=ok, r=res: f(r))
        if self.device:
            self.device.card.close()


class UiRelay(QObject):
    """Vit dans le fil graphique : Qt y livre les rappels émis par le fil de la clé."""

    @Slot(object)
    def run(self, fn: Callable[[], None]) -> None:
        fn()
