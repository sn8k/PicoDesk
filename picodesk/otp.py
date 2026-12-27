"""Emplacements OTP (compatibles Yubico, 4 emplacements)."""
from __future__ import annotations

import struct
from dataclasses import dataclass

from yubikit.core.otp import calculate_crc, modhex_decode, modhex_encode

from .tlv import parse
from .transport import AID_OTP, Card, DeviceError, SwError

SLOTS = 4
CONFIG_SIZE = 52
NO_CODE = b"\0" * 6

# ticket
TKT_APPEND_CR, TKT_CHAL_RESP, TKT_OATH_HOTP = 0x20, 0x40, 0x40
# config
CFG_SHORT_TICKET, CFG_STATIC_TICKET = 0x02, 0x20
CFG_CHAL_YUBICO, CFG_CHAL_HMAC, CFG_HMAC_LT64, CFG_CHAL_BTN = 0x20, 0x22, 0x04, 0x08
CFG_OATH_HOTP8 = 0x02
# étendus
EXT_SERIAL_API, EXT_ALLOW_UPDATE = 0x04, 0x20


@dataclass
class Slot:
    index: int
    kind: str  # "" si vide
    detail: str = ""


def _config(fixed=b"", uid=b"", key=b"", acc=NO_CODE, ext=0, tkt=0, cfg=0) -> bytes:
    body = (fixed.ljust(16, b"\0") + uid.ljust(6, b"\0") + key.ljust(16, b"\0") + acc
            + struct.pack("<BBBB", len(fixed), ext, tkt, cfg) + b"\0\0")
    return body + struct.pack("<H", 0xFFFF & ~calculate_crc(body))


def _secret20(key: bytes) -> tuple[bytes, bytes]:
    """Secret HMAC : 16 octets dans le champ clé, 4 dans l'UID."""
    if not key:
        raise DeviceError("Le secret est vide.")
    if len(key) > 20:
        import hashlib
        if len(key) <= 64:
            raise DeviceError("Le secret HMAC-SHA1 est limité à 20 octets.")
        key = hashlib.sha1(key).digest()
    key = key.ljust(20, b"\0")
    return key[:16], key[16:]


def challenge_response(secret: bytes, touch: bool) -> bytes:
    key, uid = _secret20(secret)
    return _config(uid=uid, key=key, ext=EXT_SERIAL_API | EXT_ALLOW_UPDATE, tkt=TKT_CHAL_RESP,
                   cfg=CFG_CHAL_HMAC | CFG_HMAC_LT64 | (CFG_CHAL_BTN if touch else 0))


def hotp(secret: bytes, digits: int, enter: bool, counter: int = 0) -> bytes:
    if not 0 <= counter <= 0xFFFF:
        raise DeviceError("Le compteur initial va de 0 à 65535.")
    key, uid = _secret20(secret)
    return _config(uid=uid + counter.to_bytes(2, "big"), key=key, ext=EXT_SERIAL_API | EXT_ALLOW_UPDATE,
                   tkt=TKT_OATH_HOTP | (TKT_APPEND_CR if enter else 0), cfg=CFG_OATH_HOTP8 if digits == 8 else 0)


def yubico_otp(public_id: str, private_id: bytes, key: bytes, enter: bool) -> bytes:
    fixed = modhex_decode(public_id.lower())
    if len(fixed) > 16 or len(private_id) != 6 or len(key) != 16:
        raise DeviceError("ID public : 16 octets maximum ; ID privé : 6 octets ; clé : 16 octets.")
    return _config(fixed, private_id, key, ext=EXT_SERIAL_API | EXT_ALLOW_UPDATE, tkt=TKT_APPEND_CR if enter else 0)


def static_password(password: str, layout: str, enter: bool) -> bytes:
    codes = scancodes(password, layout)
    if not 0 < len(codes) <= 38:
        raise DeviceError("Le mot de passe doit faire de 1 à 38 caractères.")
    fixed, uid, key = codes[:16], codes[16:22], codes[22:]
    return _config(fixed, uid, key, ext=EXT_SERIAL_API | EXT_ALLOW_UPDATE, tkt=TKT_APPEND_CR if enter else 0,
                   cfg=CFG_SHORT_TICKET)


# --- dispositions clavier : code HID, +0x80 avec Maj -------------------------
_US = {" ": 0x2C, "-": 0x2D, "=": 0x2E, "[": 0x2F, "]": 0x30, "\\": 0x31, ";": 0x33, "'": 0x34, "`": 0x35, ",": 0x36,
       ".": 0x37, "/": 0x38, "\t": 0x2B, "\n": 0x28,
       "!": 0x9E, "@": 0x9F, "#": 0xA0, "$": 0xA1, "%": 0xA2, "^": 0xA3, "&": 0xA4, "*": 0xA5, "(": 0xA6, ")": 0xA7,
       "_": 0xAD, "+": 0xAE, "{": 0xAF, "}": 0xB0, "|": 0xB1, ":": 0xB3, '"': 0xB4, "~": 0xB5, "<": 0xB6, ">": 0xB7, "?": 0xB8}
_US |= {str(d): 0x1E + (d - 1) % 10 for d in range(10)}
_US |= {chr(97 + i): 4 + i for i in range(26)} | {chr(65 + i): 0x84 + i for i in range(26)}

_FR = {c: v for c, v in _US.items() if c.isalpha() or c in " \t\n"}
for _a, _b in (("a", "q"), ("z", "w")):
    for _x, _y in ((_a, _b), (_a.upper(), _b.upper())):
        _FR[_x], _FR[_y] = _US[_y], _US[_x]
_FR |= {"m": 0x33, "M": 0xB3}
_FR |= dict(zip("&é\"'(-è_çà", range(0x1E, 0x28))) | dict(zip("1234567890", range(0x9E, 0xA8)))
_FR |= {")": 0x2D, "°": 0xAD, "=": 0x2E, "+": 0xAE, "$": 0x30, "£": 0xB0, "*": 0x31, "µ": 0xB1, "ù": 0x34, "%": 0xB4,
        "²": 0x35, ",": 0x10, "?": 0x90, ";": 0x36, ".": 0xB6, ":": 0x37, "/": 0xB7, "!": 0x38, "§": 0xB8,
        "<": 0x64, ">": 0xE4}

_DE = {c: v for c, v in _US.items() if c.isalnum() or c in " \t\n,.!$%"}
for _x, _y in (("y", "z"), ("Y", "Z")):
    _DE[_x], _DE[_y] = _US[_y], _US[_x]
_DE |= {"ß": 0x2D, "?": 0xAD, "ü": 0x2F, "Ü": 0xAF, "+": 0x30, "*": 0xB0, "#": 0x31, "'": 0xB1, "ö": 0x33, "Ö": 0xB3,
        "ä": 0x34, "Ä": 0xB4, ";": 0xB6, ":": 0xB7, "-": 0x38, "_": 0xB8, '"': 0x9F, "§": 0xA0, "&": 0xA3, "/": 0xA4,
        "(": 0xA5, ")": 0xA6, "=": 0xA7, "<": 0x64, ">": 0xE4, "°": 0xB5}

LAYOUTS = {"Français (AZERTY)": _FR, "Américain (QWERTY)": _US, "Allemand (QWERTZ)": _DE}


def scancodes(text: str, layout: str) -> bytes:
    table = LAYOUTS[layout]
    bad = sorted({c for c in text if c not in table})
    if bad:
        raise DeviceError(f"Caractères non saisissables avec cette disposition : {' '.join(bad)}")
    return bytes(table[c] for c in text)


class Otp:
    def __init__(self, card: Card):
        self.card = card
        self.status = card.select(AID_OTP)

    def slots(self) -> list[Slot]:
        out = [Slot(i, "") for i in range(SLOTS)]
        data, sw = self.card.apdu(0, 0x01, 0x14, 0)
        if sw != 0x9000:
            raise DeviceError("Ce firmware ne sait pas décrire ses emplacements OTP.")
        for tag, value in parse(data):
            if not 0xB0 <= tag < 0xB0 + SLOTS:
                continue
            sub = dict(parse(value))
            flags = sub.get(0xA0, b"\0\0")
            out[tag - 0xB0] = self._describe(tag - 0xB0, flags[0], flags[1], sub.get(0xC0, b""))
        return out

    @staticmethod
    def _describe(i: int, tkt: int, cfg: int, public: bytes) -> Slot:
        enter = " · Entrée ajoutée" if tkt & TKT_APPEND_CR else ""
        if tkt & TKT_CHAL_RESP and cfg & CFG_CHAL_YUBICO:
            mode = "HMAC-SHA1" if cfg & 0x02 else "Yubico"
            return Slot(i, "Challenge-réponse", mode + (" · appui requis" if cfg & CFG_CHAL_BTN else " · sans appui"))
        if tkt & TKT_OATH_HOTP:
            return Slot(i, "HOTP", ("8" if cfg & CFG_OATH_HOTP8 else "6") + " chiffres" + enter)
        if cfg & (CFG_SHORT_TICKET | CFG_STATIC_TICKET):
            return Slot(i, "Mot de passe statique", enter.lstrip(" ·"))
        return Slot(i, "Yubico OTP", (f"ID public {modhex_encode(public)}" if public else "") + enter)

    def write(self, slot: int, config: bytes, access: bytes = NO_CODE) -> None:
        try:
            self.card.send(0, 0x01, 0x01, slot, config + access)
        except SwError as e:
            if e.sw == 0x6581:
                raise DeviceError("La clé n'a pas pu enregistrer cet emplacement. Certains firmwares n'acceptent que trois "
                                  "emplacements différents : réutilisez un emplacement déjà employé.") from e
            raise

    def delete(self, slot: int, access: bytes = NO_CODE) -> None:
        self.card.send(0, 0x01, 0x01, slot, b"\0" * CONFIG_SIZE + access)

    def swap(self, a: int, b: int) -> None:
        a, b = sorted((a, b))
        # Le premier octet part de l'emplacement 1, le second de l'emplacement 2.
        self.card.send(0, 0x01, 0x06, 0, bytes([a, b - 1]))

    def calculate(self, slot: int, challenge: bytes) -> bytes:
        if len(challenge) > 63:
            raise DeviceError("Le défi est limité à 63 octets.")
        # Le firmware retire le bourrage final : il doit différer du dernier octet utile.
        pad = b"\x01" if challenge.endswith(b"\0") else b"\0"
        return self.card.send(0, 0x01, 0x30, slot, challenge.ljust(64, pad))
