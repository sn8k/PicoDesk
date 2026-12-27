"""Accès à la clé : USB direct (WCID/WinUSB), PC/SC, ou firmware émulé en TCP.

Les trois liens transportent les mêmes APDU ISO 7816. `Card` ajoute le chaînage,
et sert aussi de `SmartCardConnection` à la bibliothèque yubikit.
"""
from __future__ import annotations

import logging
import os
import socket
import struct
from dataclasses import dataclass
from typing import Callable

from yubikit.core import TRANSPORT
from yubikit.core.smartcard import SmartCardConnection

log = logging.getLogger("picodesk.transport")

AID_RESCUE = bytes.fromhex("A0583FC19B7E4F21")
AID_FIDO = bytes.fromhex("A0000006472F0001")
AID_OTP = bytes.fromhex("A0000005272001")
AID_OATH = bytes.fromhex("A0000005272101")
AID_HSM = bytes.fromhex("E82B0601040181C31F0201")
AID_PGP = bytes.fromhex("D27600012401")
AID_PIV = bytes.fromhex("A000000308")

# Tampon USB du firmware : 2048 octets, en-tête CCID compris.
MAX_BLOCK = 2038
MAX_DATA = 1900
MAX_REPLY = 0x10002  # données d'une APDU étendue, et SW
MAX_CHAINED = 1 << 20  # réponse en plusieurs morceaux : bien plus que la mémoire d'une clé ne rend d'un coup
EVENT = 0x7F  # message envoyé par la clé sans qu'on lui demande rien

SW_TEXT = {
    0x6300: "vérification refusée",
    0x6400: "erreur d'exécution",
    0x6581: "échec d'écriture mémoire",
    0x6600: "bouton non pressé à temps, ou opération refusée",
    0x6700: "longueur invalide",
    0x6982: "authentification requise (PIN)",
    0x6983: "PIN bloqué",
    0x6984: "données invalides",
    0x6985: "conditions non remplies",
    0x6986: "commande non autorisée",
    0x6A80: "données incorrectes",
    0x6A81: "fonction non prise en charge",
    0x6A82: "élément introuvable",
    0x6A84: "mémoire pleine",
    0x6A86: "paramètres incorrects",
    0x6A88: "référence introuvable",
    0x6A89: "l'élément existe déjà ou contient encore des clés",
    0x6B00: "paramètres incorrects",
    0x6D00: "commande absente de ce firmware",
    0x6E00: "classe de commande non prise en charge",
    0x6F00: "erreur interne de la clé",
}


class DeviceError(Exception):
    """Erreur présentable telle quelle à l'utilisateur."""


class LinkLost(DeviceError):
    """La liaison avec la clé est rompue."""


class SwError(DeviceError):
    def __init__(self, sw: int, data: bytes = b""):
        self.sw, self.data = sw, data
        if sw & 0xFFF0 == 0x63C0:
            text = f"code refusé, {sw & 0xF} essai(s) restant(s)"
        else:
            text = SW_TEXT.get(sw, "erreur renvoyée par la clé")
        super().__init__(f"{text[0].upper()}{text[1:]} (SW {sw:04X})")


@dataclass(frozen=True)
class Endpoint:
    """Une clé détectée. `uid` identifie le branchement."""
    kind: str  # "usb" | "pcsc" | "tcp"
    uid: str
    label: str


class UsbLink:
    """CCID encapsulé sur l'interface USB vendeur (WCID, pilote WinUSB)."""

    def __init__(self, uid: str):
        import usb.util
        self._usb = usb
        self.dev = next((d for d in _usb_devices() if _usb_uid(d) == uid), None)
        if self.dev is None:
            raise LinkLost("La clé n'est plus branchée.")
        self.seq = 0
        self.on_wait: Callable[[bool], None] = lambda waiting: None
        self.on_event: Callable[[bytes], None] = lambda payload: None
        try:
            itf = _vendor_interface(self.dev)
            self.itf = itf.bInterfaceNumber
            usb.util.claim_interface(self.dev, self.itf)
            self.out = next(e for e in itf if not e.bEndpointAddress & 0x80)
            self.inp = next(e for e in itf if e.bEndpointAddress & 0x80)
            self.atr = self._power_on()
        except usb.core.USBError as e:
            self.close()
            if e.errno in (13, 16):
                raise DeviceError("La clé est utilisée par une autre application, ou l'accès USB est refusé.") from e
            raise LinkLost(f"Ouverture USB impossible : {e}") from e
        except BaseException:
            self.close()
            raise

    def _power_on(self) -> bytes:
        """La clé répond tout de suite à ce premier message, mais il peut se perdre, par exemple si un autre programme vient de la quitter."""
        for left in (2, 1, 0):
            try:
                return self._exchange(0x62, b"", 2500)
            except LinkLost as e:
                if not left or not isinstance(e.__cause__, self._usb.core.USBTimeoutError):
                    raise
                log.info("pas de réponse au premier message, nouvel essai")

    def _exchange(self, kind: int, data: bytes, patience: int = 15000) -> bytes:
        usb = self._usb
        self.seq = (self.seq + 1) & 0xFF
        waited = False
        try:
            self.out.write(struct.pack("<BIBBBH", kind, len(data), 0, self.seq, 0, 0) + data, 5000)
            while True:
                buf = bytes(self.inp.read(4096, patience))
                if len(buf) < 10:
                    continue
                size = struct.unpack_from("<I", buf, 1)[0]
                if size > MAX_REPLY:
                    raise LinkLost("La clé annonce une réponse trop longue. Est-ce bien une clé Pico ?")
                while len(buf) < 10 + size:
                    buf += bytes(self.inp.read(4096, 5000))
                if buf[0] == EVENT:
                    self.on_event(buf[10:10 + size])
                    continue
                # Réponse tardive d'une commande précédente.
                if buf[0] not in (0x80, 0x81) or buf[6] != self.seq:
                    continue
                status = buf[7] & 0xC0
                if status == 0x80:  # la clé demande du temps : calcul long ou appui attendu
                    if not waited:
                        waited = True
                        self.on_wait(True)
                    continue
                if status == 0x40:
                    raise DeviceError(f"La clé a rejeté le message USB (erreur {buf[8]:02X}).")
                return buf[10:10 + size]
        except usb.core.USBTimeoutError as e:
            raise LinkLost("La clé ne répond pas.") from e
        except usb.core.USBError as e:
            raise LinkLost(f"Liaison USB interrompue : {e}") from e
        finally:
            if waited:
                self.on_wait(False)

    def transmit(self, apdu: bytes) -> bytes:
        return self._exchange(0x6F, apdu)

    def listen(self, ms: int = 30) -> None:
        """Relève un événement en attente, entre deux commandes."""
        usb = self._usb
        try:
            buf = bytes(self.inp.read(4096, ms))
        except usb.core.USBTimeoutError:
            return
        except usb.core.USBError as e:
            raise LinkLost(f"Liaison USB interrompue : {e}") from e
        if len(buf) >= 10 and buf[0] == EVENT:
            self.on_event(buf[10:10 + struct.unpack_from("<I", buf, 1)[0]])

    def close(self) -> None:
        try:
            self._usb.util.dispose_resources(self.dev)
        except Exception:  # la clé a pu être débranchée
            log.debug("fermeture USB", exc_info=True)


class PcscLink:
    def __init__(self, uid: str):
        from smartcard.Exceptions import SmartcardException
        from smartcard.System import readers
        self.on_wait: Callable[[bool], None] = lambda waiting: None
        try:
            reader = next((r for r in readers() if str(r) == uid), None)
            if reader is None:
                raise LinkLost("Le lecteur PC/SC n'est plus disponible.")
            self.conn = reader.createConnection()
            self.conn.connect()
        except SmartcardException as e:
            raise DeviceError(f"Connexion PC/SC impossible : {e}") from e
        self.atr = bytes(self.conn.getATR())

    def transmit(self, apdu: bytes) -> bytes:
        from smartcard.Exceptions import SmartcardException
        try:
            data, sw1, sw2 = self.conn.transmit(list(apdu))
        except SmartcardException as e:
            raise LinkLost(f"Liaison PC/SC interrompue : {e}") from e
        return bytes(data) + bytes([sw1, sw2])

    def close(self) -> None:
        try:
            self.conn.disconnect()
        except Exception:
            log.debug("fermeture PC/SC", exc_info=True)


class TcpLink:
    """Firmware compilé en mode émulation (voir tests/emulator)."""

    def __init__(self, uid: str, reset: bool = False):
        host, port = uid.rsplit(":", 1)
        self.on_wait: Callable[[bool], None] = lambda waiting: None
        try:
            self.sock = socket.create_connection((host, int(port)), 5)
            self.sock.settimeout(120)
            self.sock.sendall(b"RESET" if reset else b"START")
            if self._recv(5) != b"READY":
                raise LinkLost("Émulateur indisponible.")
            self.sock.sendall(b"\x00\x01\x04")
            self.atr = self._read()
        except OSError as e:
            raise LinkLost(f"Émulateur injoignable : {e}") from e

    def _recv(self, n: int) -> bytes:
        buf = b""
        while len(buf) < n:
            part = self.sock.recv(n - len(buf))
            if not part:
                raise LinkLost("L'émulateur a coupé la liaison.")
            buf += part
        return buf

    def _read(self) -> bytes:
        return self._recv(int.from_bytes(self._recv(2), "big"))

    def transmit(self, apdu: bytes) -> bytes:
        try:
            self.sock.sendall(len(apdu).to_bytes(2, "big") + apdu)
            return self._read()
        except OSError as e:
            raise LinkLost(f"Émulateur injoignable : {e}") from e

    def close(self) -> None:
        self.sock.close()


def _usb_backend():
    import libusb_package
    return libusb_package.get_libusb1_backend()


def _vendor_interface(dev):
    """Lit les descripteurs mis en cache, sans ouvrir la clé : WinUSB n'accepte qu'une ouverture à la fois,
    et la détection tourne pendant que la session est ouverte."""
    import usb.core
    try:
        return next((itf for cfg in dev for itf in cfg if itf.bInterfaceClass == 0xFF and itf.bNumEndpoints >= 2), None)
    except (usb.core.USBError, NotImplementedError):
        return None


# VID:PID proposés par les préréglages du firmware ; une identité personnalisée
# s'ajoute via la variable PICODESK_USB_IDS (« vid:pid,vid:pid » en hexadécimal).
USB_IDS = {
    (0x20A0, 0x4230), (0x20A0, 0x42B1), (0x20A0, 0x4211), (0x20A0, 0x4108), (0x20A0, 0x42B2),
    (0x1050, 0x0407), (0x1050, 0x0116), (0x1050, 0x0030), (0x234B, 0x0000), (0x1209, 0x2440),
    (0xFEFF, 0xFCFD),  # anciens firmwares
}


def _usb_devices():
    import usb.core
    backend = _usb_backend()
    if backend is None:
        return []
    ids = set(USB_IDS)
    for item in filter(None, os.environ.get("PICODESK_USB_IDS", "").split(",")):
        try:
            v, p = item.split(":")
            ids.add((int(v, 16), int(p, 16)))
        except ValueError:
            log.warning("PICODESK_USB_IDS ignoré : %s", item)
    found = usb.core.find(find_all=True, backend=backend,
                          custom_match=lambda d: d.idVendor == 0x2E8A or (d.idVendor, d.idProduct) in ids)
    return [d for d in found if _vendor_interface(d) is not None]


def _usb_uid(d) -> str:
    return f"{d.idVendor:04x}:{d.idProduct:04x}@{d.bus}.{d.address}"


def list_endpoints(prefer: str = "auto") -> list[Endpoint]:
    """Clés présentes. `prefer` : "auto", "usb" (rescue seul) ou "pcsc"."""
    emu = os.environ.get("PICODESK_EMU")
    if emu:
        return [Endpoint("tcp", emu, f"Émulateur {emu}")]
    out: list[Endpoint] = []
    if prefer != "pcsc":
        try:
            for d in _usb_devices():
                out.append(Endpoint("usb", _usb_uid(d), f"USB direct {d.idVendor:04X}:{d.idProduct:04X}"))
        except Exception:
            log.warning("énumération USB", exc_info=True)
    if prefer == "pcsc" or (prefer == "auto" and not out):
        try:
            from smartcard.System import readers
            out += [Endpoint("pcsc", str(r), f"PC/SC {r}") for r in readers()]
        except Exception as e:  # service carte à puce arrêté : cas normal sous Windows
            log.debug("PC/SC indisponible : %s", e)
    return out


class Card(SmartCardConnection):
    """Envoi d'APDU avec chaînage dans les deux sens."""

    def __init__(self, link):
        self.link = link

    @classmethod
    def open(cls, ep: Endpoint, reset: bool = False) -> "Card":
        if ep.kind == "usb":
            return cls(UsbLink(ep.uid))
        if ep.kind == "pcsc":
            return cls(PcscLink(ep.uid))
        return cls(TcpLink(ep.uid, reset))

    @property
    def transport(self) -> TRANSPORT:
        return TRANSPORT.USB

    def close(self) -> None:
        self.link.close()

    def _raw(self, apdu: bytes) -> tuple[bytes, int]:
        resp = self.link.transmit(apdu)
        if len(resp) < 2:
            raise LinkLost("Réponse vide de la clé.")
        return resp[:-2], int.from_bytes(resp[-2:], "big")

    # Interface attendue par yubikit
    def send_and_receive(self, apdu: bytes) -> tuple[bytes, int]:
        if len(apdu) <= MAX_BLOCK:
            return self._raw(apdu)
        if apdu[4] != 0:
            raise DeviceError("Commande trop longue pour la clé.")
        n = int.from_bytes(apdu[5:7], "big")
        return self._chained(apdu[:4], apdu[7:7 + n], apdu[7 + n:])

    def _chained(self, head: bytes, data: bytes, le: bytes) -> tuple[bytes, int]:
        while len(data) > MAX_DATA:
            part, data = data[:MAX_DATA], data[MAX_DATA:]
            resp, sw = self._raw(bytes([head[0] | 0x10]) + head[1:] + b"\0" + len(part).to_bytes(2, "big") + part)
            if sw != 0x9000:
                return resp, sw
        return self._raw(head + b"\0" + len(data).to_bytes(2, "big") + data + (le or b"\0\0"))

    def apdu(self, cla: int, ins: int, p1: int = 0, p2: int = 0, data: bytes = b"", ne: int = 0) -> tuple[bytes, int]:
        """Renvoie (données, SW) après avoir rassemblé les réponses 61xx."""
        head = bytes([cla, ins, p1, p2])
        if len(data) <= 255 and ne <= 256:
            resp, sw = self._raw(head + (bytes([len(data)]) + data if data else b"") + bytes([ne & 0xFF]))
        else:
            le = (ne or 1024).to_bytes(2, "big")
            if data:
                resp, sw = self._chained(head, data, le)
            else:
                resp, sw = self._raw(head + b"\0" + le)
        out = resp
        while sw >> 8 == 0x61:
            resp, sw = self._raw(bytes([0, 0xC0, 0, 0, sw & 0xFF]))
            out += resp
            if not resp or len(out) > MAX_CHAINED:
                raise LinkLost("La réponse de la clé ne se termine pas. Est-ce bien une clé Pico ?")
        return out, sw

    def send(self, cla: int, ins: int, p1: int = 0, p2: int = 0, data: bytes = b"", ne: int = 0) -> bytes:
        out, sw = self.apdu(cla, ins, p1, p2, data, ne)
        if sw != 0x9000:
            raise SwError(sw, out)
        return out

    def select(self, aid: bytes) -> bytes:
        return self.send(0x00, 0xA4, 0x04, 0x00, aid)

    def has(self, aid: bytes) -> bool:
        return self.apdu(0x00, 0xA4, 0x04, 0x00, aid)[1] == 0x9000
