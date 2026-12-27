"""Applet « rescue » commun à tous les firmwares : identité, PHY, horloge, sécurité."""
from __future__ import annotations

import struct
from dataclasses import dataclass, field
from datetime import datetime

from .transport import AID_RESCUE, Card

MCUS = {0: "RP2040", 1: "RP2350", 2: "ESP32-S3", 3: "Émulation", 4: "ESP32-S2"}
PRODUCTS = {0: "Pico Keys", 1: "Pico HSM", 2: "Pico FIDO", 3: "Pico OpenPGP"}

OPT_WCID, OPT_DIMM, OPT_NO_POWER_RESET, OPT_LED_STEADY, OPT_VAULT = 1, 2, 4, 8, 0x10
ITF_CCID, ITF_WCID, ITF_HID, ITF_KB, ITF_LWIP = 1, 2, 4, 8, 0x10
ITF_ALL = 0x1F  # avec l’interface réseau (0x10), que PicoDesk laisse telle quelle
CURVE_SECP256K1 = 0x8

T_VIDPID, T_LED_GPIO, T_BRIGHT, T_OPTS, T_PRESENCE = 0x00, 0x04, 0x05, 0x06, 0x08
T_PRODUCT, T_CURVES, T_ITF, T_LED_DRIVER = 0x09, 0x0A, 0x0B, 0x0C

LED_DRIVERS = {1: "LED simple", 2: "Pimoroni", 3: "WS2812", 4: "CYW43 (Pico W)", 5: "NeoPixel (ESP32)", 0xFF: "Aucune"}

LED_ORDERS = {0: "RGB", 1: "RBG", 2: "GRB", 3: "GBR", 4: "BRG", 5: "BGR"}

# Mêmes préréglages que le SDK Pico Keys (picokeys_sdk_import.cmake).
VENDORS = [
    ("Pico HSM", 0x2E8A, 0x10FD), ("Pico FIDO", 0x2E8A, 0x10FE), ("Pico OpenPGP", 0x2E8A, 0x10FF),
    ("Nitrokey HSM", 0x20A0, 0x4230), ("Nitrokey FIDO2", 0x20A0, 0x42B1), ("Nitrokey Start", 0x20A0, 0x4211),
    ("Nitrokey Pro", 0x20A0, 0x4108), ("Nitrokey 3", 0x20A0, 0x42B2), ("YubiKey 5", 0x1050, 0x0407),
    ("YubiKey NEO", 0x1050, 0x0116), ("YubiHSM", 0x1050, 0x0030), ("Gnuk", 0x234B, 0x0000), ("GnuPG", 0x1209, 0x2440),
]


@dataclass
class DeviceInfo:
    mcu: int
    product: int
    major: int
    minor: int
    serial: str
    build: int | None = None

    @property
    def mcu_name(self) -> str:
        return MCUS.get(self.mcu, f"Inconnue ({self.mcu})")

    @property
    def product_name(self) -> str:
        return PRODUCTS.get(self.product, f"Inconnu ({self.product})")

    @property
    def version(self) -> str:
        return f"{self.major}.{self.minor}" + (f" (build {self.build})" if self.build else "")

    @property
    def is_rp(self) -> bool:
        return self.mcu in (0, 1)

    @property
    def is_esp(self) -> bool:
        return self.mcu in (2, 4)


@dataclass
class Flash:
    free: int
    used: int
    total: int
    files: int
    size: int
    firmware: int | None = None


@dataclass
class Phy:
    """Réglages matériels. L'écriture remplace tout le bloc : on garde donc chaque
    TLV lu, y compris ceux que cette version ne connaît pas."""
    fields: dict[int, bytes] = field(default_factory=dict)

    @classmethod
    def parse(cls, raw: bytes) -> "Phy":
        out, i = {}, 0
        while i + 2 <= len(raw):
            tag, n = raw[i], raw[i + 1]
            if i + 2 + n > len(raw):
                raise ValueError("Bloc PHY tronqué")
            out[tag] = raw[i + 2:i + 2 + n]
            i += 2 + n
        return cls(out)

    def encode(self) -> bytes:
        return b"".join(bytes([t, len(v)]) + v for t, v in sorted(self.fields.items()))

    def _int(self, tag: int) -> int | None:
        v = self.fields.get(tag)
        return int.from_bytes(v, "big") if v else None

    def _set(self, tag: int, value: int | None, size: int) -> None:
        if value is None:
            self.fields.pop(tag, None)
        else:
            self.fields[tag] = value.to_bytes(size, "big")

    vidpid = property(lambda s: s._int(T_VIDPID), lambda s, v: s._set(T_VIDPID, v, 4))
    led_gpio = property(lambda s: s._int(T_LED_GPIO), lambda s, v: s._set(T_LED_GPIO, v, 1))
    brightness = property(lambda s: s._int(T_BRIGHT), lambda s, v: s._set(T_BRIGHT, v, 1))
    opts = property(lambda s: s._int(T_OPTS) or 0, lambda s, v: s._set(T_OPTS, v, 2))
    presence = property(lambda s: s._int(T_PRESENCE), lambda s, v: s._set(T_PRESENCE, v, 1))
    curves = property(lambda s: s._int(T_CURVES), lambda s, v: s._set(T_CURVES, v, 4))

    @property
    def interfaces(self) -> int:
        v = self._int(T_ITF)
        return ITF_ALL if v is None else v

    @interfaces.setter
    def interfaces(self, v: int) -> None:
        if not v & (ITF_CCID | ITF_WCID):
            raise ValueError("Il faut garder au moins une interface de gestion (CCID ou WCID).")
        self._set(T_ITF, v, 1)

    @property
    def led_driver(self) -> int | None:
        v = self.fields.get(T_LED_DRIVER)
        return v[0] if v else None

    @led_driver.setter
    def led_driver(self, v: int | None) -> None:
        if v is None:
            self.fields.pop(T_LED_DRIVER, None)
        else:
            self.fields[T_LED_DRIVER] = bytes([v]) + self.fields.get(T_LED_DRIVER, b"")[1:]

    @property
    def led_order(self) -> int | None:
        v = self.fields.get(T_LED_DRIVER, b"")
        return v[1] if len(v) > 1 else None

    @led_order.setter
    def led_order(self, v: int | None) -> None:
        cur = self.fields.get(T_LED_DRIVER, b"")
        if v is not None and not cur:
            raise ValueError("Choisissez d'abord le type de LED.")
        if cur:
            self.fields[T_LED_DRIVER] = cur[:1] + (b"" if v is None else bytes([v])) + cur[2:]

    @property
    def usb_product(self) -> str:
        return self.fields.get(T_PRODUCT, b"").split(b"\0")[0].decode("utf-8", "replace")

    @usb_product.setter
    def usb_product(self, s: str) -> None:
        raw = s.encode()
        if len(raw) > 31:
            raise ValueError("Le nom USB est limité à 31 octets.")
        if raw:
            self.fields[T_PRODUCT] = raw + b"\0"
        else:
            self.fields.pop(T_PRODUCT, None)


class Rescue:
    def __init__(self, card: Card):
        self.card = card
        r = card.select(AID_RESCUE)
        if len(r) < 12:
            raise ValueError("Réponse rescue inattendue")
        self.info = DeviceInfo(r[0], r[1], r[2], r[3], r[4:12].hex().upper(),
                               int.from_bytes(r[12:16], "big") if len(r) >= 16 else None)

    def _optional(self, p1: int, p2: int = 0) -> bytes | None:
        data, sw = self.card.apdu(0x80, 0x1E, p1, p2)
        return data if sw == 0x9000 else None

    def flash(self) -> Flash | None:
        r = self._optional(2)
        if not r or len(r) < 20:
            return None
        return Flash(*struct.unpack(f">{len(r) // 4}I", r[:len(r) // 4 * 4])[:6])

    def phy(self) -> Phy:
        return Phy.parse(self.card.send(0x80, 0x1E, 1, 0))

    def write_phy(self, phy: Phy) -> None:
        phy.interfaces = phy.interfaces if T_ITF in phy.fields else ITF_ALL
        self.card.send(0x80, 0x1C, 1, 0, phy.encode())

    def secure_boot(self) -> tuple[bool, bool, int] | None:
        r = self._optional(3)
        return (bool(r[0]), bool(r[1]), r[2]) if r and len(r) >= 3 else None

    def enable_secure_boot(self, bootkey: int = 0, lock: bool = False) -> None:
        self.card.send(0x80, 0x1D, bootkey, int(lock))

    def last_error(self) -> str | None:
        """Dernière erreur notée par le firmware, s'il en garde la trace."""
        r = self._optional(5)
        return r.decode("utf-8", "replace").strip("\0 ") or None if r else None

    def time(self) -> datetime | None:
        r = self._optional(4, 1)
        if not r or len(r) < 8:
            return None
        try:
            return datetime(int.from_bytes(r[:2], "big"), r[2] + 1, r[3], r[5], r[6], r[7])
        except ValueError:
            return None

    def set_time(self, when: datetime | None = None) -> None:
        """Horloge en UTC, comme le font les outils officiels."""
        from datetime import timezone
        w = when or datetime.now(timezone.utc)
        self.card.send(0x80, 0x1C, 2, 1, w.year.to_bytes(2, "big") + bytes(
            [w.month - 1, w.day, (w.weekday() + 1) % 7, w.hour, w.minute, w.second]))

    def reboot(self, bootsel: bool = False) -> None:
        self.card.send(0x80, 0x1F, int(bootsel), 0)
