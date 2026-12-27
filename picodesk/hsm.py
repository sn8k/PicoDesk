"""Client Pico HSM (jeu de commandes SmartCard-HSM et extensions Pico)."""
from __future__ import annotations

import base64
import hashlib
import os
import secrets
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone

from cryptography import x509
from cryptography.hazmat.primitives import cmac, hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa, x448, x25519
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat, pkcs12

from .tlv import find, parse, tlv
from .transport import AID_HSM, MAX_DATA, Card, DeviceError, SwError

OPT_RRC, OPT_TRANSPORT, OPT_REPLACE_PKA, OPT_COMBINED, OPT_RRC_ONLY = 1, 2, 8, 0x10, 0x20
OPT_BUTTON, OPT_COUNTER_ALL, OPT_SECURE_LOCK = 0x100, 0x200, 0x400

PRKD, CD, DCOD, CA_CERT, KEY, PROT_DATA, EE_CERT, DATA = 0xC4, 0xC8, 0xC9, 0xCA, 0xCC, 0xCD, 0xCE, 0xCF
EF_TERMCA = 0x2F02

OID_TA = bytes.fromhex("04007F000702020202")  # id-TA-ECDSA
OID_TA_RSA = bytes.fromhex("04007F000702020201")
OID_ECDSA_SHA256 = OID_TA + b"\x03"
OID_RSA_SHA256 = OID_TA_RSA + b"\x02"

# --- courbes -----------------------------------------------------------------
_P = {
    "secp192r1": (2**192 - 2**64 - 1),
    "secp256r1": 2**256 - 2**224 + 2**192 + 2**96 - 1,
    "secp384r1": 2**384 - 2**128 - 2**96 + 2**32 - 1,
    "secp521r1": 2**521 - 1,
    "secp256k1": 2**256 - 2**32 - 977,
    "brainpoolP256r1": 0xA9FB57DBA1EEA9BC3E660A909D838D726E3BF623D52620282013481D1F6E5377,
    "brainpoolP384r1": 0x8CB91E82A3386D280F5D6F7E50E641DF152F7109ED5456B412B1DA197FB71123ACD3A729901D1A71874700133107EC53,
    "brainpoolP512r1": 0xAADD9DB8DBE9C48B3FD4E6AE33C9FC07CB308DB3B3C9D20ED6639CCA703308717D4D9B009BC66842AECDA12AE6A380E62881FF2F2D82C68528AA6056583A48F3,
}
_EC = {"secp192r1": ec.SECP192R1, "secp256r1": ec.SECP256R1, "secp384r1": ec.SECP384R1, "secp521r1": ec.SECP521R1,
       "secp256k1": ec.SECP256K1, "brainpoolP256r1": ec.BrainpoolP256R1, "brainpoolP384r1": ec.BrainpoolP384R1,
       "brainpoolP512r1": ec.BrainpoolP512R1}
P25519 = (2**255 - 19).to_bytes(32, "big")
P448 = (2**448 - 2**224 - 1).to_bytes(56, "big")
G_X25519 = b"\x09" + b"\0" * 31
G_ED25519 = bytes.fromhex("5866666666666666666666666666666666666666666666666666666666666666")
G_X448 = b"\x05" + b"\0" * 55
G_ED448 = b"\x01" * 57
EDWARDS = {"ed25519": (P25519, G_ED25519), "x25519": (P25519, G_X25519), "ed448": (P448, G_ED448), "x448": (P448, G_X448)}
CURVES = [*_EC, *EDWARDS]


def _prime(curve: str) -> bytes:
    if curve in EDWARDS:
        return EDWARDS[curve][0]
    p = _P[curve]
    return p.to_bytes((p.bit_length() + 7) // 8, "big")


# --- algorithmes --------------------------------------------------------------
_H = ["SHA1", "SHA224", "SHA256", "SHA384", "SHA512"]
SIGN_RSA = {"RSA-RAW": 0x20, "RSA-PKCS1": 0x30, "RSA-PSS": 0x40} \
    | {f"RSA-PKCS1-{h}": 0x31 + i for i, h in enumerate(_H)} | {f"RSA-PSS-{h}": 0x41 + i for i, h in enumerate(_H)}
SIGN_EC = {"EC-RAW": 0x70} | {f"EC-{h}": 0x71 + i for i, h in enumerate(_H)}
DECRYPT_RSA = {"RSA-RAW": 0x21, "RSA-PKCS1": 0x22, "RSA-OAEP": 0x23}
AES_MODES = ["AES-CBC", "AES-ECB", "AES-CTR", "AES-GCM", "AES-CCM", "AES-CFB", "AES-OFB", "AES-XTS", "CHACHAPOLY"]
AEAD = {"AES-GCM", "AES-CCM", "CHACHAPOLY"}
MACS = ["CMAC"] + [f"HMAC-{h}" for h in _H]
KDFS = [f"HKDF-{h}" for h in _H[2:]] + [f"PBKDF2-{h}" for h in _H] + [f"X963-{h}" for h in _H]
AES_GEN = {128: 0xB0, 192: 0xB1, 256: 0xB2, 512: 0xB3}

PURPOSES = {
    "Signer": {"RSA": [0x20, *range(0x30, 0x36), *range(0x40, 0x46)], "EC": [*range(0x70, 0x76)], "AES": [0x18]},
    "Chiffrer / déchiffrer": {"RSA": [0x21, 0x22, 0x23], "EC": [], "AES": [0x10, 0x11, 0x51, 0x52]},
    "Dériver": {"RSA": [], "EC": [0x80, 0x98], "AES": [0x99]},
    "Exporter (wrap)": {"RSA": [0x92, 0x93], "EC": [0x92, 0x93], "AES": [0x92, 0x93]},
}

_NIST = bytes.fromhex("6086480165030401")
_DIGEST = bytes.fromhex("2A864886F70D02")
_SMIME = bytes.fromhex("2A864886F70D01091003")
_OID_PBKDF2 = bytes.fromhex("2A864886F70D01050C")
_OID_X963 = bytes.fromhex("2B81051086483F")
_XTS = bytes.fromhex("2B6F028C53000001")
_AES_IDX = {"AES-ECB": 1, "AES-CBC": 2, "AES-OFB": 3, "AES-CFB": 4, "AES-GCM": 6, "AES-CCM": 7, "AES-CTR": 9}
_DIGEST_INFO = {
    "SHA1": "3021300906052b0e03021a05000414", "SHA224": "302d300d06096086480165030402040500041c",
    "SHA256": "3031300d060960864801650304020105000420", "SHA384": "3041300d060960864801650304020205000430",
    "SHA512": "3051300d060960864801650304020305000440"}


# --- certificats CVC ------------------------------------------------------------
@dataclass
class Cvc:
    chr: str = ""
    car: str = ""
    public_key: object = None
    curve: str = ""


def parse_cvc(raw: bytes) -> Cvc | None:
    """Certificat ou demande CVC (BSI TR-03110) tel que renvoyé par la clé."""
    try:
        body = find(raw, 0x67, 0x7F21, 0x7F4E) or find(raw, 0x7F21, 0x7F4E)
        if body is None:
            return None
        out = Cvc((find(body, 0x5F20) or b"").decode("latin1"), (find(body, 0x42) or b"").decode("latin1"))
        pub = dict(parse(find(body, 0x7F49) or b""))
        oid = pub.get(0x06, b"")
        if oid.startswith(OID_TA_RSA):
            out.public_key = rsa.RSAPublicNumbers(int.from_bytes(pub[0x82], "big"), int.from_bytes(pub[0x81], "big")).public_key()
        elif pub.get(0x81) in (P25519, P448):
            # Edwards / Montgomery : générateur en 83, clé publique en 84 ; seul 83 distingue les deux.
            size = 25519 if pub[0x81] == P25519 else 448
            mont = pub.get(0x83, b"")[:1] == (b"\x09" if size == 25519 else b"\x05") and len(pub[0x83]) in (32, 56)
            out.curve = f"{'x' if mont else 'ed'}{size}"
            cls = {"x25519": x25519.X25519PublicKey, "ed25519": ed25519.Ed25519PublicKey,
                   "x448": x448.X448PublicKey, "ed448": ed448.Ed448PublicKey}[out.curve]
            out.public_key = cls.from_public_bytes(pub[0x84])
        elif 0x86 in pub:
            p = int.from_bytes(pub.get(0x81, b""), "big")
            out.curve = next((n for n, v in _P.items() if v == p), "")
            if out.curve:
                out.public_key = ec.EllipticCurvePublicKey.from_encoded_point(_EC[out.curve](), pub[0x86])
        return out
    except (ValueError, KeyError):
        return None


def public_cvc(key, name: str) -> bytes:
    """Enveloppe CVC minimale pour enregistrer une clé publique d'authentification."""
    if isinstance(key, ec.EllipticCurvePublicKey) and (curve := next((n for n, c in _EC.items() if c.name == key.curve.name), "")):
        pub = tlv(0x06, OID_ECDSA_SHA256) + tlv(0x81, _prime(curve)) + tlv(0x86, key.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint))
    else:
        raise DeviceError("Il faut une clé sur courbe elliptique (NIST, secp256k1 ou Brainpool) : le firmware refuse les signatures RSA ici.")
    if not 1 <= len(name) <= 16 or not name.isascii() or not name.isalnum():
        raise DeviceError("Nom : de 1 à 16 lettres sans accent ou chiffres.")
    holder = name.encode()
    body = tlv(0x5F29, b"\0") + tlv(0x42, holder) + tlv(0x7F49, pub) + tlv(0x5F20, holder)
    # Le HSM ne vérifie pas cette signature : seule la clé publique lui sert.
    return tlv(0x7F21, tlv(0x7F4E, body) + tlv(0x5F37, bytes(64)))


# --- X.509 signé par le HSM --------------------------------------------------------
_ALG_X509 = {"RSA": "300d06092a864886f70d01010b0500", "EC": "300a06082a8648ce3d040302", "ed25519": "300506032b6570", "ed448": "300506032b6571"}


def _bits(b: bytes) -> bytes:
    return tlv(0x03, b"\0" + b)


# --- DKEK -------------------------------------------------------------------------
DKEK_ITERATIONS = 10_000_000


def _pbe_key(password: str | bytes, salt: bytes) -> tuple[bytes, bytes]:
    """EVP_BytesToKey(AES-256-CBC, MD5, 10 000 000 tours), comme sc-hsm-tool."""
    md5, pw = hashlib.md5, password.encode() if isinstance(password, str) else password
    out = prev = b""
    while len(out) < 48:
        d = md5(prev + pw + salt).digest()
        for _ in range(DKEK_ITERATIONS - 1):
            d = md5(d).digest()
        prev = d
        out += d
    return out[:32], out[32:48]


def create_dkek_share(password: str | bytes, share: bytes | None = None) -> bytes:
    if not password:
        raise DeviceError("Un mot de passe est nécessaire pour protéger la part DKEK.")
    salt = os.urandom(8)
    key, iv = _pbe_key(password, salt)
    enc = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    return b"Salted__" + salt + enc.update((share or os.urandom(32)) + b"\x10" * 16) + enc.finalize()


def open_dkek_share(blob: bytes, password: str | bytes) -> bytes:
    if blob[:4] == b"U2Fs":  # version imprimable, en base64
        try:
            blob = base64.b64decode(b"".join(blob.split()), validate=True)
        except ValueError:
            pass
    if len(blob) != 64 or blob[:8] != b"Salted__":
        raise DeviceError("Ce fichier n'est pas une part DKEK (.pbe).")
    key, iv = _pbe_key(password, blob[8:16])
    dec = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
    plain = dec.update(blob[16:]) + dec.finalize()
    if plain[32:] != b"\x10" * 16:
        raise DeviceError("Mot de passe de la part DKEK incorrect.")
    return plain[:32]


@dataclass(frozen=True)
class Custodian:
    """Fragment du mot de passe d'une part DKEK, tel que sc-hsm-tool l'affiche."""
    prime: int
    id: int
    value: int

    def text(self, need: int, total: int) -> str:
        return (f"Fragment {self.id} sur {total} ({need} nécessaires)\n"
                f"Prime       : {self.prime:x}\nShare ID    : {self.id}\nShare value : {self.value:x}\n")

    @classmethod
    def parse(cls, text: str) -> list["Custodian"]:
        """Retrouve tous les fragments d'un texte collé."""
        out, cur = [], {}
        for line in text.splitlines():
            name, _, v = line.partition(":")
            key, v = "".join(name.lower().split()), v.strip().replace(":", "")
            if key not in ("prime", "shareid", "sharevalue"):
                continue
            try:
                cur[key] = int(v, 10 if key == "shareid" else 16)
            except ValueError:
                raise DeviceError(f"Valeur illisible : « {line.strip()} »") from None
            if len(cur) == 3:
                out.append(cls(cur["prime"], cur["shareid"], cur["sharevalue"]))
                cur = {}
        return out


def split_password(need: int, total: int) -> tuple[bytes, list[Custodian]]:
    """Mot de passe aléatoire de 8 octets, partagé entre `total` personnes (Shamir, comme sc-hsm-tool)."""
    if not 2 <= need <= total <= 16:
        raise DeviceError("Il faut de 2 à 16 fragments, et un minimum qui ne dépasse pas leur nombre.")
    prime = _random_prime()
    # Premier octet non nul : sc-hsm-tool perdrait un zéro de tête.
    secret = secrets.randbelow(prime - (1 << 56)) + (1 << 56)
    poly = [secret] + [secrets.randbelow(prime) for _ in range(need - 1)]
    parts = [Custodian(prime, x, sum(c * pow(x, i, prime) for i, c in enumerate(poly)) % prime) for x in range(1, total + 1)]
    return secret.to_bytes(8, "big"), parts


def join_password(parts: list[Custodian]) -> bytes:
    parts = list({c.id: c for c in parts}.values())
    if len(parts) < 2 or len({c.prime for c in parts}) != 1:
        raise DeviceError("Il faut au moins deux fragments différents issus de la même part DKEK.")
    p, secret = parts[0].prime, 0
    for a in parts:
        num = den = 1
        for b in parts:
            if a is not b:
                num, den = num * b.id % p, den * (b.id - a.id) % p
        try:
            secret += a.value * num * pow(den, -1, p)
        except ValueError:
            raise DeviceError("Fragments incohérents.") from None
    return _be(secret % p)


def _random_prime() -> int:
    """Nombre premier aléatoire de 64 bits (Miller-Rabin, bases suffisantes sous 2^64)."""
    while True:
        n = secrets.randbits(64) | 1 << 63 | 1
        d, s = n - 1, 0
        while not d & 1:
            d, s = d >> 1, s + 1
        for a in (2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37):
            x = pow(a, d, n)
            if x in (1, n - 1):
                continue
            for _ in range(s - 1):
                x = x * x % n
                if x == n - 1:
                    break
            else:
                break
        else:
            return n


def combine_shares(shares: list[bytes]) -> bytes:
    out = bytes(32)
    for s in shares:
        out = bytes(a ^ b for a, b in zip(out, s))
    return out


def dkek_kcv(dkek: bytes) -> bytes:
    return hashlib.sha256(dkek).digest()[:8]


def _lv(b: bytes) -> bytes:
    return len(b).to_bytes(2, "big") + b


def _be(n: int) -> bytes:
    return n.to_bytes((n.bit_length() + 7) // 8 or 1, "big")


def wrap_with_dkek(dkek: bytes, key, allowed: bytes = b"") -> bytes:
    """Prépare sur l'ordinateur une clé privée pour l'import chiffré dans le HSM."""
    if isinstance(key, bytes):
        kind, oid, kb = 15, bytes.fromhex("6086480165030401"), _lv(key)
    elif isinstance(key, rsa.RSAPrivateKey):
        n = key.private_numbers()
        kind, oid = 5, bytes.fromhex("04007F00070202020102")
        kb = key.key_size.to_bytes(2, "big") + _lv(_be(n.d)) + _lv(_be(n.public_numbers.n)) + _lv(_be(n.public_numbers.e))
    elif isinstance(key, ec.EllipticCurvePrivateKey):
        name = next((n for n, c in _EC.items() if c.name == key.curve.name), None)
        if name is None:
            raise DeviceError(f"Courbe {key.curve.name} non prise en charge.")
        kind, oid = 12, bytes.fromhex("04007F00070202020203")
        prime = _prime(name)
        size = (key.key_size + 7) // 8
        point = key.public_key().public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        # A, B, N et G servent d'information : le HSM ne se fie qu'au nombre premier.
        kb = ((len(prime) * 8).to_bytes(2, "big") + _lv(b"") + _lv(b"") + _lv(prime) + _lv(b"") + _lv(b"\x04")
              + _lv(key.private_numbers().private_value.to_bytes(size, "big")) + _lv(point))
    else:
        raise DeviceError("Type de clé non pris en charge à l'import (RSA, EC ou AES).")
    head = dkek_kcv(dkek) + bytes([kind]) + _lv(oid) + _lv(allowed) + _lv(b"") + _lv(b"")
    plain = os.urandom(8) + kb
    if len(plain) % 16:
        plain += b"\x80"
        plain += b"\0" * (-len(plain) % 16)
    kenc = hashlib.sha256(dkek + b"\0\0\0\x01").digest()
    kmac = hashlib.sha256(dkek + b"\0\0\0\x02").digest()
    enc = Cipher(algorithms.AES(kenc), modes.CBC(bytes(16))).encryptor()
    body = head + enc.update(plain) + enc.finalize()
    mac = cmac.CMAC(algorithms.AES(kmac))
    mac.update(body)
    return body + mac.finalize()


# --- descripteurs -------------------------------------------------------------------
def build_prkd(kind: str, bits: int, label: str, key_id: bytes) -> bytes:
    first, usage = {"EC": (0xA0, b"\x07\x20\x80"), "RSA": (0x30, b"\x02\x74"), "AES": (0xA8, b"\x07\xC0\x10")}[kind]
    size = tlv(0x02, bits.to_bytes(2, "big"))
    out = tlv(0x30, tlv(0x0C, label.encode())) + tlv(0x30, tlv(0x04, key_id) + tlv(0x03, usage))
    if kind == "AES":
        out += tlv(0xA0, tlv(0x30, size)) + tlv(0xA1, tlv(0x30, tlv(0x30, tlv(0x04))))
    else:
        out += tlv(0xA1, tlv(0x30, tlv(0x30, tlv(0x04)) + size))
    return tlv(first, out)


def _edwards_name(key) -> str:
    return next((n for n, c in (("ed25519", ed25519.Ed25519PublicKey), ("ed448", ed448.Ed448PublicKey), ("x25519", x25519.X25519PublicKey),
                                ("x448", x448.X448PublicKey)) if isinstance(key, c)), "")


@dataclass
class Key:
    id: int
    kind: str  # RSA, EC, AES
    bits: int
    label: str
    key_id: bytes
    curve: str = ""
    domain: int | None = None
    counter: int | None = None
    allowed: bytes | None = None
    cvc: Cvc | None = None
    x509: x509.Certificate | None = None
    prkd: bytes = b""

    @property
    def type_name(self) -> str:
        return f"{self.curve}" if self.kind == "EC" and self.curve else f"{self.kind} {self.bits}"

    @property
    def public_key(self):
        if self.x509:
            return self.x509.public_key()
        return self.cvc.public_key if self.cvc else None

    def allows(self, algo: int) -> bool:
        return self.allowed is None or algo in self.allowed


@dataclass
class Domain:
    index: int
    exists: bool
    shares: int = 0
    missing: int = 0
    kcv: str = ""
    xkek: str = ""


@dataclass
class PukStatus:
    total: int
    missing: int  # encore à enregistrer
    needed: int
    done: int
    names: list[tuple[str, bool] | None]  # (nom, authentifiée)


@dataclass
class DataObject:
    id: int
    private: bool
    label: str
    size: int


@dataclass
class Certificate:
    fid: int
    label: str
    raw: bytes
    cvc: Cvc | None = None
    x509: x509.Certificate | None = None


@dataclass
class Inventory:
    keys: list[Key] = field(default_factory=list)
    domains: list[Domain] = field(default_factory=list)
    certs: list[Certificate] = field(default_factory=list)
    data: list[DataObject] = field(default_factory=list)


def load_x509(raw: bytes) -> x509.Certificate:
    try:
        return x509.load_pem_x509_certificate(raw) if b"-----BEGIN" in raw else x509.load_der_x509_certificate(raw)
    except ValueError as e:
        raise DeviceError("Certificat illisible.") from e


def _load_x509(raw: bytes) -> x509.Certificate | None:
    try:
        return x509.load_der_x509_certificate(raw)
    except ValueError:
        return None


def _utf8_label(desc: bytes, default: str) -> str:
    try:
        inner = parse(desc)[0][1]
        text = dict(parse(parse(inner)[0][1])).get(0x0C, b"")
        return text.decode("utf-8", "replace") or default
    except (ValueError, IndexError):
        return default


class Hsm:
    def __init__(self, card: Card):
        self.card = card
        r = card.select(AID_HSM)
        info = find(r, 0x6F, 0x85) or find(r, 0x62, 0x85) or b""
        self.options = int.from_bytes(info[:2], "big") if len(info) >= 5 else 0
        self.version = f"{info[3]}.{info[4]}" if len(info) >= 5 else "?"

    # --- PIN --------------------------------------------------------------------
    def pin_state(self, so: bool = False) -> tuple[bool, int | None]:
        """(initialisé, essais restants) ; None si la session est déjà ouverte."""
        _, sw = self.card.apdu(0, 0x20, 0, 0x88 if so else 0x81)
        if sw == 0x9000:
            return True, None
        if sw & 0xFFF0 == 0x63C0:
            return True, sw & 0xF
        if sw == 0x6983:
            return True, 0
        return False, None

    def verify(self, pin: str, so: bool = False) -> None:
        self.card.send(0, 0x20, 0, 0x88 if so else 0x81, pin.encode())

    def change_pin(self, old: str, new: str, so: bool = False) -> None:
        self._check_pin(new)
        self.card.send(0, 0x24, 0, 0x88 if so else 0x81, old.encode() + new.encode())

    def unblock_pin(self, so_pin: str, new: str | None) -> None:
        """Débloque avec le SO-PIN ; `new` à None ne remet à zéro que le compteur."""
        if new is None:
            self.card.send(0, 0x2C, 1, 0x81, so_pin.encode())
        else:
            self._check_pin(new)
            self.card.send(0, 0x2C, 0, 0x81, so_pin.encode() + new.encode())

    @staticmethod
    def _check_pin(pin: str) -> None:
        if not 6 <= len(pin.encode()) <= 16:
            raise DeviceError("Le PIN doit faire de 6 à 16 caractères.")

    # --- initialisation -----------------------------------------------------------
    def initialize(self, pin: str, so_pin: str, retries: int = 3, options: int = OPT_RRC, dkek: int | None = None,
                   puk: tuple[int, int] | None = None, domains: int | None = None) -> None:
        self._check_pin(pin)
        if len(so_pin) != 16 or any(c not in "0123456789abcdefABCDEF" for c in so_pin):
            raise DeviceError("Le SO-PIN doit faire 16 chiffres hexadécimaux.")
        data = tlv(0x80, options.to_bytes(2, "big")) + tlv(0x81, pin.encode()) + tlv(0x82, so_pin.encode()) + tlv(0x91, bytes([retries]))
        if domains:
            data += tlv(0x97, bytes([domains]))
        elif dkek is not None:
            data += tlv(0x92, bytes([dkek]))
        if puk:
            data += tlv(0x93, bytes(puk))
        self.card.send(0x80, 0x50, 0, 0, data)

    # --- fichiers -------------------------------------------------------------------
    def read(self, fid: int) -> bytes:
        out = b""
        while True:
            data, sw = self.card.apdu(0, 0xB1, fid >> 8, fid & 0xFF, tlv(0x54, len(out).to_bytes(2, "big")), 1024)
            if sw == 0x6282:
                return out + data
            if sw != 0x9000:
                raise SwError(sw, data)
            out += data
            if len(data) < 1024:
                return out

    def _try_read(self, fid: int) -> bytes:
        try:
            return self.read(fid)
        except SwError:
            return b""

    def write(self, fid: int, data: bytes) -> None:
        for off in range(0, len(data) or 1, 1000):
            self.card.send(0, 0xD7, fid >> 8, fid & 0xFF,
                           tlv(0x54, off.to_bytes(2, "big")) + tlv(0x53, data[off:off + 1000]))

    def delete(self, fid: int) -> None:
        self.card.send(0, 0xE4, 2, 0, fid.to_bytes(2, "big"))

    def _delete_if_present(self, fid: int) -> None:
        _, sw = self.card.apdu(0, 0xE4, 2, 0, fid.to_bytes(2, "big"))
        if sw not in (0x9000, 0x6A82):
            raise SwError(sw)

    def fids(self) -> list[int]:
        r = self.card.send(0x80, 0x58, ne=1024)
        out = [int.from_bytes(r[i:i + 2], "big") for i in range(0, len(r) - 1, 2)]
        return list(dict.fromkeys(f for f in out if f))

    # --- inventaire -------------------------------------------------------------------
    def inventory(self) -> Inventory:
        fids = self.fids()
        inv = Inventory(domains=self.domains())
        for fid in fids:
            hi, lo = fid >> 8, fid & 0xFF
            if hi == KEY and lo:
                inv.keys.append(self.key(lo))
            elif hi in (CD, CA_CERT) and lo:
                raw = self._try_read(CA_CERT << 8 | lo)
                if raw and not any(c.fid & 0xFF == lo for c in inv.certs):
                    cvc, crt = parse_cvc(raw), _load_x509(raw)
                    name = _utf8_label(self._try_read(CD << 8 | lo), f"Certificat {lo}")
                    inv.certs.append(Certificate(CA_CERT << 8 | lo, name, raw, cvc, crt))
            elif hi == DCOD:
                for prefix, private in ((DATA, False), (PROT_DATA, True)):
                    raw = self._try_read(prefix << 8 | lo)
                    if raw:
                        inv.data.append(DataObject(lo, private, _utf8_label(self._try_read(fid), f"Objet {lo}"), len(raw)))
        dev = self._try_read(EF_TERMCA)
        for i, (tag, val) in enumerate(self._concatenated(dev)):
            raw = tlv(tag, val)
            inv.certs.insert(i, Certificate(EF_TERMCA, "Appareil" if i == 0 else "Autorité DVCA", raw, parse_cvc(raw)))
        inv.keys.sort(key=lambda k: k.id)
        return inv

    @staticmethod
    def _concatenated(raw: bytes) -> list[tuple[int, bytes]]:
        try:
            return [(t, v) for t, v in parse(raw) if t in (0x7F21, 0x67)]
        except ValueError:
            return []

    def key(self, kid: int) -> Key:
        prkd = self._try_read(PRKD << 8 | kid)
        kind, bits, label, key_id = "?", 0, f"Clé {kid}", bytes([kid])
        try:
            tag, body = parse(prkd)[0]
            kind = {0x30: "RSA", 0xA0: "EC", 0xA8: "AES"}.get(tag, "?")
            seqs = parse(body)
            label = _utf8_label(prkd, label)
            key_id = dict(parse(seqs[1][1])).get(0x04, key_id)
            size = find(dict(seqs).get(0xA0, b""), 0x30, 0x02) if kind == "AES" else find(dict(seqs).get(0xA1, b""), 0x30, 0x02)
            bits = int.from_bytes(size or b"", "big")
        except (ValueError, IndexError):
            pass
        k = Key(kid, kind, bits, label, key_id, prkd=prkd)
        fci, sw = self.card.apdu(0, 0xA4, 0, 0, bytes([KEY, kid]))
        if sw == 0x9000:
            try:
                meta = dict(parse(find(fci, 0x62, 0xA5) or b""))
            except ValueError:
                meta = {}
            if 0x90 in meta:
                k.counter = int.from_bytes(meta[0x90], "big")
            k.allowed = meta.get(0x91)
            k.domain = meta[0x92][0] if meta.get(0x92) else 0
        raw = self._try_read(EE_CERT << 8 | kid)
        if raw:
            k.cvc, k.x509 = parse_cvc(raw), _load_x509(raw)
        if k.cvc:
            k.curve = k.cvc.curve
        if k.x509 and isinstance(k.public_key, ec.EllipticCurvePublicKey):
            k.curve = next((n for n, c in _EC.items() if c.name == k.public_key.curve.name), "")
        elif k.x509 and k.kind == "EC":
            k.curve = _edwards_name(k.public_key)
        return k

    def free_id(self) -> int:
        used = {f & 0xFF for f in self.fids() if f >> 8 in (KEY, PRKD)}
        for i in range(1, 256):
            if i not in used:
                return i
        raise DeviceError("Plus aucun identifiant de clé libre (255 au maximum).")

    # --- domaines de clés ---------------------------------------------------------------
    def _domain(self, idx: int, p1: int, data: bytes = b"") -> tuple[bytes, int]:
        return self.card.apdu(0x80, 0x52, p1, idx, data)

    def domains(self) -> list[Domain]:
        out = []
        for i in range(16):
            r, sw = self._domain(i, 0)
            if sw == 0x6A88:
                out.append(Domain(i, False))
            elif sw == 0x9000 and len(r) >= 10:
                out.append(Domain(i, r[0] != 0xFF, r[0], r[1], r[2:10].hex().upper(), r[10:].hex().upper()))
            else:
                break
        return out

    def setup_domain(self, idx: int, shares: int) -> None:
        _, sw = self._domain(idx, 1, bytes([shares]))
        if sw != 0x9000:
            raise SwError(sw)

    def import_share(self, idx: int, share: bytes) -> None:
        _, sw = self._domain(idx, 0, share)
        if sw != 0x9000:
            raise SwError(sw)

    def clear_domain(self, idx: int) -> None:
        _, sw = self._domain(idx, 4)
        if sw != 0x9000:
            raise SwError(sw)

    def delete_domain(self, idx: int) -> None:
        _, sw = self._domain(idx, 3)
        if sw not in (0x9000, 0x6A88):  # 6A88 = le domaine n'existe plus : succès
            raise SwError(sw)

    # --- clés ----------------------------------------------------------------------------
    @staticmethod
    def _policy(domain: int, counter: int | None, allowed: list[int] | None) -> bytes:
        out = b""
        if counter is not None:
            out += tlv(0x90, counter.to_bytes(4, "big"))
        if allowed:
            out += tlv(0x91, bytes(sorted(set(allowed))))
        return out + tlv(0x92, bytes([domain]))

    def generate(self, kind: str, param, label: str, domain: int = 0, counter: int | None = None,
                 allowed: list[int] | None = None) -> int:
        """`param` : taille en bits (RSA, AES) ou nom de courbe (EC)."""
        kid = self.free_id()
        policy = self._policy(domain, counter, allowed)
        if kind == "AES":
            self.card.send(0, 0x48, kid, AES_GEN[param], policy)
        else:
            car = tlv(0x5F29, b"\0") + tlv(0x42, b"UTCA00001")
            if kind == "RSA":
                pub = tlv(0x06, OID_RSA_SHA256) + tlv(0x82, b"\x01\x00\x01") + tlv(0x02, param.to_bytes(2, "big"))
            else:
                pub = tlv(0x06, OID_ECDSA_SHA256) + tlv(0x81, _prime(param))
                if param in EDWARDS:
                    pub += tlv(0x83, EDWARDS[param][1])
            cvc = self.card.send(0, 0x46, kid, 0, car + tlv(0x7F49, pub) + tlv(0x5F20, b"UTDUMMY00001") + policy, 2048)
            self.write(EE_CERT << 8 | kid, cvc)
        self.set_label(kid, label)
        return kid

    def set_label(self, kid: int, label: str) -> None:
        k = self.key(kid)
        if k.kind not in ("RSA", "EC", "AES"):
            raise DeviceError("Descripteur de clé illisible : étiquette non modifiée.")
        self.write(PRKD << 8 | kid, build_prkd(k.kind, k.bits, label, k.key_id))

    def delete_key(self, kid: int) -> None:
        self.delete(KEY << 8 | kid)
        for prefix in (PRKD, EE_CERT):
            self._delete_if_present(prefix << 8 | kid)

    def wrap(self, kid: int) -> bytes:
        """Clé chiffrée par la DKEK, au format de fichier de sc-hsm-tool."""
        blob = self.card.send(0x80, 0x72, kid, 0x92, ne=2048)
        return tlv(0x30, tlv(0x04, blob) + self._try_read(PRKD << 8 | kid) + self._try_read(EE_CERT << 8 | kid))

    def unwrap(self, package: bytes, domain: int | None = None, label: str | None = None) -> int:
        prkd = cert = b""
        blob = package
        if package[:1] == b"\x30":
            try:
                items = parse(parse(package)[0][1])
                blob = items[0][1]
                prkd = tlv(*items[1]) if len(items) > 1 else b""
                cert = tlv(*items[2]) if len(items) > 2 else b""
            except (ValueError, IndexError):
                raise DeviceError("Fichier de clé chiffrée illisible.") from None
        kid = self.free_id()
        try:
            cvc = self.card.send(0x80, 0x74, kid, 0x93, blob, 2048)
        except SwError as e:
            if e.sw == 0x6400 or e.sw == 0x6F00:
                raise DeviceError("Import refusé : aucun domaine du HSM ne contient la DKEK qui protège cette clé.") from e
            raise
        if prkd:
            self.write(PRKD << 8 | kid, prkd)
        if cert or cvc:
            self.write(EE_CERT << 8 | kid, cert or cvc)
        if label:
            self.set_label(kid, label)
        return kid

    def import_plain(self, key, dkek: bytes, domain: Domain, label: str, cert: x509.Certificate | None = None) -> int:
        if dkek_kcv(dkek).hex().upper() != domain.kcv:
            raise DeviceError("Ces parts DKEK ne correspondent pas au domaine choisi (KCV différente).")
        kid = self.unwrap(wrap_with_dkek(dkek, key))
        if cert:
            self.write(EE_CERT << 8 | kid, cert.public_bytes(Encoding.DER))
        self.set_label(kid, label)
        return kid

    # --- certificats X.509 des clés ------------------------------------------------------------
    def _sign_x509(self, key: Key, tbs: bytes) -> bytes:
        kind = key.curve if key.curve in ("ed25519", "ed448") else key.kind
        algo = {"RSA": "RSA-PKCS1-SHA256", "EC": "EC-SHA256"}.get(kind, "EDDSA")
        if key.curve in ("x25519", "x448") or kind not in _ALG_X509:
            raise DeviceError("Ce type de clé ne sait pas signer.")
        return tlv(0x30, tbs + bytes.fromhex(_ALG_X509[kind]) + _bits(self.sign(key, algo, tbs)))

    def csr(self, key: Key, subject: x509.Name) -> bytes:
        """Demande de certificat PKCS#10 (DER) signée par la clé du HSM."""
        if key.public_key is None:
            raise DeviceError("La clé publique de cette clé est introuvable.")
        spki = key.public_key.public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
        raw = self._sign_x509(key, tlv(0x30, b"\x02\x01\x00" + subject.public_bytes() + spki + tlv(0xA0)))
        if not x509.load_der_x509_csr(raw).is_signature_valid:
            raise DeviceError("La signature rendue par le HSM ne correspond pas à la clé publique.")
        return raw

    def self_signed(self, key: Key, subject: x509.Name, days: int) -> x509.Certificate:
        if key.public_key is None:
            raise DeviceError("La clé publique de cette clé est introuvable.")
        now = datetime.now(timezone.utc)
        b = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key)
             .serial_number(x509.random_serial_number()).not_valid_before(now - timedelta(minutes=5)).not_valid_after(now + timedelta(days=days))
             .add_extension(x509.BasicConstraints(False, None), True)
             .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key), False))
        # Une clé jetable du même type fixe l'algorithme ; sa signature est ensuite remplacée par celle du HSM.
        if key.kind == "RSA":
            tmp, h = rsa.generate_private_key(65537, 2048), hashes.SHA256()
        elif key.curve in ("ed25519", "ed448"):
            tmp, h = (ed25519.Ed25519PrivateKey if key.curve == "ed25519" else ed448.Ed448PrivateKey).generate(), None
        else:
            tmp, h = ec.generate_private_key(ec.SECP256R1()), hashes.SHA256()
        cert = x509.load_der_x509_certificate(self._sign_x509(key, b.sign(tmp, h).tbs_certificate_bytes))
        cert.verify_directly_issued_by(cert)
        return cert

    def attach_certificate(self, key: Key, cert: x509.Certificate) -> None:
        if key.public_key is not None and key.public_key != cert.public_key():
            raise DeviceError("Ce certificat ne correspond pas à cette clé.")
        self.write(EE_CERT << 8 | key.id, cert.public_bytes(Encoding.DER))

    # --- authentification par clé publique -----------------------------------------------------
    def puk_status(self) -> "PukStatus | None":
        """None si le HSM a été initialisé sans clés d'authentification."""
        r, sw = self.card.apdu(0x80, 0x54)
        if sw != 0x9000 or len(r) < 4:
            return None
        names = []
        for i in range(r[0]):
            name, sw = self.card.apdu(0x80, 0x54, 2, i)
            names.append((name.decode("latin1"), bool(sw & 0xFF)) if sw >> 8 == 0x90 else None)
        return PukStatus(r[0], r[1], r[2], r[3], names)

    def register_puk(self, key, name: str, replace: int | None = None) -> None:
        cvc = public_cvc(key, name)
        st = self.puk_status()
        if st is None:
            raise DeviceError("Ce HSM a été initialisé sans clés d'authentification.")
        # Le firmware compare les noms sur leur début : l'un ne doit pas commencer comme l'autre.
        if any(n and i != replace and (n[0].startswith(name) or name.startswith(n[0])) for i, n in enumerate(st.names)):
            raise DeviceError("Ce nom ressemble trop à celui d'une clé déjà enregistrée.")
        self.card.send(0x80, 0x54, 0 if replace is None else 1, replace or 0, cvc)

    def puk_challenge(self) -> bytes:
        """Message à signer (SHA-256). Un nouveau défi annule les authentifications précédentes."""
        cert = self._concatenated(self._try_read(EF_TERMCA))
        device = parse_cvc(tlv(*cert[0])) if cert else None
        if device is None:
            raise DeviceError("Le certificat de l'appareil est illisible.")
        return device.chr.encode("latin1") + self.card.send(0, 0x84, ne=8)

    def puk_authenticate(self, name: str, signature: bytes) -> None:
        self.card.send(0, 0x22, 0x81, 0xA4, tlv(0x83, name.encode("latin1")))
        if signature[:1] == b"\x30":  # ECDSA en DER : le HSM attend r puis s
            r, s = decode_dss_signature(signature)
            n = (max(r.bit_length(), s.bit_length()) + 7) // 8
            signature = r.to_bytes(n, "big") + s.to_bytes(n, "big")
        self.card.send(0, 0x82, 0, 0, signature)

    # --- certificats et objets ---------------------------------------------------------------
    def import_certificate(self, raw: bytes, label: str) -> int:
        cert = load_x509(raw)
        used = {f & 0xFF for f in self.fids() if f >> 8 == CD}
        cid = next(i for i in range(1, 256) if i not in used)
        self.write(CA_CERT << 8 | cid, cert.public_bytes(Encoding.DER))
        path = tlv(0xA1, tlv(0x30, tlv(0x30, tlv(0x04, bytes([CA_CERT, cid])))))
        self.write(CD << 8 | cid, tlv(0x30, tlv(0x30, tlv(0x0C, label.encode())) + tlv(0x30, tlv(0x04, bytes([cid]))) + path))
        return cid

    def delete_certificate(self, fid: int) -> None:
        self.delete(fid)
        self._delete_if_present(CD << 8 | fid & 0xFF)

    def import_data(self, data: bytes, label: str, private: bool) -> int:
        if not data:
            raise DeviceError("L'objet est vide.")
        used = {f & 0xFF for f in self.fids() if f >> 8 == DCOD}
        did = next(i for i in range(1, 256) if i not in used)
        prefix = PROT_DATA if private else DATA
        self.write(prefix << 8 | did, data)
        flags = tlv(0x03, b"\x07\x80") if private else b""
        path = tlv(0xA1, tlv(0x30, tlv(0x30, tlv(0x04, bytes([prefix, did])))))
        self.write(DCOD << 8 | did, tlv(0x30, tlv(0x30, tlv(0x0C, label.encode()) + flags) + tlv(0x30, tlv(0x0C, b"PicoDesk")) + path))
        return did

    def read_data(self, obj: DataObject) -> bytes:
        return self.read((PROT_DATA if obj.private else DATA) << 8 | obj.id)

    def delete_data(self, obj: DataObject) -> None:
        self.delete((PROT_DATA if obj.private else DATA) << 8 | obj.id)
        self._delete_if_present(DCOD << 8 | obj.id)

    # --- opérations ---------------------------------------------------------------------------
    @staticmethod
    def _limit(data: bytes, limit: int = MAX_DATA) -> None:
        if len(data) > limit:
            raise DeviceError(f"Données trop longues pour cet algorithme ({len(data)} octets, {limit} au maximum).")

    def sign(self, key: Key, algorithm: str, data: bytes) -> bytes:
        algo = (SIGN_RSA | SIGN_EC | {"EDDSA": 0x70})[algorithm]
        name = algorithm.rsplit("-", 1)[-1]
        if name in _H and len(data) > 1024:
            # Au-delà d'une APDU, l'empreinte est calculée ici et la clé signe l'empreinte.
            digest = hashlib.new(name.lower(), data).digest()
            if algorithm.startswith("EC-"):
                algo, data = 0x70, digest
            elif algorithm.startswith("RSA-PSS"):
                algo, data = 0x40, digest
            else:
                # Bourrage PKCS#1 fait ici : des firmwares récents refusent un DigestInfo déjà prêt (0x30).
                info = bytes.fromhex(_DIGEST_INFO[name]) + digest
                algo, data = 0x20, b"\0\1" + b"\xff" * (key.bits // 8 - len(info) - 3) + b"\0" + info
            if not key.allows(algo):
                raise DeviceError("Fichier trop long pour une empreinte calculée par la clé, et cette clé interdit "
                                  "de signer une empreinte déjà calculée.")
        self._limit(data)
        return self.card.send(0, 0x68, key.id, algo, data, 1024)

    def decrypt_rsa(self, key: Key, algorithm: str, data: bytes) -> bytes:
        return self.card.send(0, 0x62, key.id, DECRYPT_RSA[algorithm], data, 1024)

    def ecdh(self, key: Key, peer: bytes) -> bytes:
        return self.card.send(0, 0x62, key.id, 0x80, peer, 1024)

    def _ext(self, key: Key, oid: bytes, data: bytes, iv: bytes, aad: bytes, encrypt: bool, ne: int = 2048) -> bytes:
        body = tlv(0x06, oid) + tlv(0x81, data)
        if iv:
            body += tlv(0x82, iv)
        if aad:
            body += tlv(0x83, aad)
        self._limit(body)
        return self.card.send(0x80, 0x78, key.id, 0x51 if encrypt else 0x52, body, ne)

    def cipher(self, key: Key, algorithm: str, data: bytes, iv: bytes, aad: bytes, encrypt: bool) -> bytes:
        if algorithm in AEAD:
            if not iv:
                raise DeviceError(f"{algorithm} exige un IV / nonce.")
            if algorithm == "CHACHAPOLY":
                return self._ext(key, _SMIME + b"\x12", data, iv, aad, encrypt)
            return self._ext(key, self._aes_oid(key, algorithm), data, iv, aad, encrypt)
        if algorithm == "AES-XTS":
            if key.bits not in (256, 512):
                raise DeviceError("AES-XTS exige une clé AES de 256 ou 512 bits.")
            return self._ext(key, _XTS + (b"\x01" if key.bits == 256 else b"\x02"), data, iv, b"", encrypt)
        oid = self._aes_oid(key, algorithm)
        if algorithm in ("AES-ECB", "AES-CBC") and len(data) % 16:
            raise DeviceError("La longueur doit être un multiple de 16 octets pour ce mode.")
        if algorithm != "AES-ECB" and len(iv) not in (0, 16):
            raise DeviceError("L'IV doit faire 16 octets.")
        # Découpage : la clé traite des morceaux, l'état du mode est repris ici.
        step = 16 if algorithm == "AES-ECB" else 1024
        state, out = iv or bytes(16), b""
        for off in range(0, len(data), step):
            part = data[off:off + step]
            res = self._ext(key, oid, part, b"" if algorithm == "AES-ECB" else state, b"", encrypt)
            if algorithm in ("AES-CBC", "AES-CFB"):
                state = (res if encrypt else part)[-16:]
            elif algorithm == "AES-OFB":
                state = bytes(a ^ b for a, b in zip(res[-16:], part[-16:]))
            elif algorithm == "AES-CTR":
                state = ((int.from_bytes(state, "big") + step // 16) % (1 << 128)).to_bytes(16, "big")
            out += res
        return out

    @staticmethod
    def _aes_oid(key: Key, algorithm: str) -> bytes:
        if key.bits not in (128, 192, 256):
            raise DeviceError(f"{algorithm} exige une clé AES de 128, 192 ou 256 bits.")
        return _NIST + bytes([_AES_IDX[algorithm] + {128: 0, 192: 20, 256: 40}[key.bits]])

    def mac(self, key: Key, algorithm: str, data: bytes) -> bytes:
        self._limit(data, 1800)
        if algorithm == "CMAC":
            return self.card.send(0x80, 0x78, key.id, 0x18, data)
        return self._ext(key, _DIGEST + bytes([7 + _H.index(algorithm[5:])]), data, b"", b"", True)

    def kdf(self, key: Key, algorithm: str, info: bytes, salt: bytes, length: int, iterations: int = 0) -> bytes:
        """`info` : info HKDF ou information partagée X9.63 ; `salt` : sel HKDF ou PBKDF2."""
        if not 1 <= length <= 1024:
            raise DeviceError("La longueur de sortie doit être comprise entre 1 et 1024 octets.")
        family, h = algorithm.split("-")
        i = _H.index(h)
        if family == "HKDF":
            return self._ext(key, _SMIME + bytes([0x1D + i - 2]), info, salt, b"", True, length)
        prf = _DIGEST + bytes([7 + i])
        if family == "X963":
            return self._ext(key, _OID_X963, prf, b"", info, True, length)
        if not 1 <= iterations <= 1_000_000:
            raise DeviceError("PBKDF2 : de 1 à 1 000 000 d'itérations.")

        def integer(n: int) -> bytes:
            b = _be(n)
            return tlv(0x02, (b"\0" if b[0] & 0x80 else b"") + b)
        params = tlv(0x04, salt) + integer(iterations) + integer(length) + tlv(0x30, tlv(0x06, prf) + tlv(0x05))
        # Le firmware attend le contenu de la SEQUENCE, sans son en-tête.
        return self._ext(key, _OID_PBKDF2, params, b"", b"", True, length)

    # --- BIP32 / SLIP ---------------------------------------------------------------------------
    HD_CURVES = {"secp256k1": 1, "secp256r1": 2, "Symétrique (SLIP-21)": 3}

    def hd_init(self, master: int, curve: str, seed: bytes = b"") -> None:
        if not 0 <= master <= 9:
            raise DeviceError("L'identifiant maître va de 0 à 9 avec ce firmware.")
        if len(seed) > 64:
            raise DeviceError("La graine est limitée à 64 octets.")
        self.card.send(0, 0x4A, self.HD_CURVES[curve], master, seed)

    @staticmethod
    def hd_path(master: int, path: str) -> bytes:
        parts = path.strip().split("/")
        if parts[0].lower() != "m":
            raise DeviceError("Le chemin doit commencer par « m », par exemple m/44h/0h/0h/0/0.")
        out = tlv(0x02, bytes([master]))
        for p in parts[1:]:
            hard = p[-1:] in ("h", "H", "'")
            num = p[:-1] if hard else p
            if num.isascii() and num.isdigit() and int(num) < 1 << 31:
                out += tlv(0x02, (int(num) | (0x80000000 if hard else 0)).to_bytes(4, "big"))
            elif p.startswith('"') and p.endswith('"') and len(p) > 2:
                out += tlv(0x04, p[1:-1].encode())  # étiquette SLIP-21
            else:
                raise DeviceError(f"Élément de chemin invalide : « {p} »")
        return out

    def hd_derive(self, master: int, path: str) -> str:
        r = self.card.send(0, 0x4A, 0x0A, 0, self.hd_path(master, path))
        return b58check(r)

    def hd_sign(self, master: int, path: str, digest: bytes) -> bytes:
        if len(digest) != 32:
            raise DeviceError("BIP32 signe une empreinte de 32 octets.")
        self.card.send(0, 0x4A, 0x10, 0, self.hd_path(master, path))
        return self.card.send(0, 0x68, 0, 0xA0, digest)

    def set_time(self, w: datetime) -> None:
        self.card.send(0x80, 0x64, 0x0A, 0, w.year.to_bytes(2, "big") + bytes(
            [w.month, w.day, (w.weekday() + 1) % 7, w.hour, w.minute, w.second]))


# --- xpub ---------------------------------------------------------------------------------------
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _sum(b: bytes) -> bytes:
    return hashlib.sha256(hashlib.sha256(b).digest()).digest()[:4]


def b58check(raw: bytes) -> str:
    raw += _sum(raw)
    n, out = int.from_bytes(raw, "big"), ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    return "1" * (len(raw) - len(raw.lstrip(b"\0"))) + out


def decode_xpub(text: str) -> dict:
    n = 0
    for c in text.strip():
        if c not in _B58:
            raise DeviceError("Caractère invalide dans l'xpub.")
        n = n * 58 + _B58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    raw = raw.rjust(82, b"\0")
    if len(raw) != 82 or _sum(raw[:-4]) != raw[-4:]:
        raise DeviceError("Xpub invalide (longueur ou somme de contrôle).")
    child = int.from_bytes(raw[9:13], "big")
    return {"version": raw[:4].hex(), "depth": raw[4], "fingerprint": raw[5:9].hex(),
            "child": f"{child & 0x7FFFFFFF}h" if child >> 31 else str(child), "chain": raw[13:45].hex(), "public": raw[45:78].hex()}


# --- P12 / PEM -------------------------------------------------------------------------------------
def load_private(raw: bytes, password: str) -> tuple[object, x509.Certificate | None, str]:
    """Clé privée, certificat et nom depuis un P12, un PKCS#8 ou un PEM."""
    pw = password.encode() if password else None
    try:
        if b"-----BEGIN" in raw:
            return serialization.load_pem_private_key(raw, pw), None, ""
        try:
            p = pkcs12.load_pkcs12(raw, pw)
        except ValueError:
            return serialization.load_der_private_key(raw, pw), None, ""
    except (ValueError, TypeError) as e:
        raise DeviceError("Clé illisible : mauvais mot de passe ou format non reconnu (P12, PKCS#8, PEM).") from e
    if p.key is None:
        raise DeviceError("Ce fichier P12 ne contient pas de clé privée.")
    cert = p.cert
    name = (cert.friendly_name or b"").decode("utf-8", "replace") if cert else ""
    return p.key, cert.certificate if cert else None, name


def sign_challenge(key, message: bytes) -> bytes:
    """Signature d'un défi d'authentification avec une clé privée tenue sur l'ordinateur."""
    if isinstance(key, ec.EllipticCurvePrivateKey):
        return key.sign(message, ec.ECDSA(hashes.SHA256()))
    raise DeviceError("La clé d'authentification doit être sur courbe elliptique.")


def load_public(raw: bytes) -> object:
    """Clé publique depuis un PEM, un certificat X.509 ou une demande CVC."""
    if (c := parse_cvc(raw)) and c.public_key is not None:
        return c.public_key
    try:
        if b"-----BEGIN PUBLIC" in raw:
            return serialization.load_pem_public_key(raw)
        return (x509.load_pem_x509_certificate(raw) if b"-----BEGIN" in raw else x509.load_der_x509_certificate(raw)).public_key()
    except ValueError as e:
        raise DeviceError("Clé publique illisible : il faut un PEM, un certificat ou une demande CVC.") from e


def common_name(text: str) -> x509.Name:
    """Sujet X.509 : « Alice », ou une forme complète « CN=Alice,O=Exemple »."""
    try:
        return x509.Name.from_rfc4514_string(text) if "=" in text else x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, text)])
    except ValueError as e:
        raise DeviceError(f"Sujet invalide : {e}") from e


def public_pem(key) -> bytes:
    return key.public_bytes(Encoding.PEM, PublicFormat.SubjectPublicKeyInfo)
