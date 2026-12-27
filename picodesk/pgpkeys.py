"""Lecture des clés privées OpenPGP exportées par GnuPG (RFC 4880 et 9580, clés de version 4)."""
from __future__ import annotations

import base64
import hashlib
from dataclasses import dataclass

from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, x25519
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms
from yubikit.openpgp import OID

from .transport import DeviceError

try:  # le mode CFB quitte peu à peu le module principal de cryptography
    from cryptography.hazmat.decrepit.ciphers.modes import CFB
except ImportError:
    from cryptography.hazmat.primitives.ciphers.modes import CFB

_CURVES = {bytes(OID.SECP256R1.value): ec.SECP256R1, bytes(OID.SECP384R1.value): ec.SECP384R1, bytes(OID.SECP521R1.value): ec.SECP521R1,
           bytes(OID.SECP256K1.value): ec.SECP256K1, bytes(OID.BrainpoolP256R1.value): ec.BrainpoolP256R1,
           bytes(OID.BrainpoolP384R1.value): ec.BrainpoolP384R1, bytes(OID.BrainpoolP512R1.value): ec.BrainpoolP512R1}
_AES = {7: 16, 8: 24, 9: 32}
_HASH = {2: "sha1", 8: "sha256", 9: "sha384", 10: "sha512", 11: "sha224"}


@dataclass
class SecretKey:
    body: bytes  # partie publique du paquet : base de l'empreinte
    created: int
    key: object
    primary: bool
    usage: int = 0  # 1 certifier, 2 signer, 0C chiffrer, 20 authentifier

    @property
    def fingerprint(self) -> bytes:
        return hashlib.sha1(b"\x99" + len(self.body).to_bytes(2, "big") + self.body).digest()

    @property
    def algorithm(self) -> str:
        k = self.key
        if isinstance(k, rsa.RSAPrivateKey):
            return f"RSA {k.key_size}"
        return "Ed25519" if isinstance(k, ed25519.Ed25519PrivateKey) else "X25519" if isinstance(k, x25519.X25519PrivateKey) else k.curve.name

    @property
    def label(self) -> str:
        uses = [t for b, t in ((2, "signature"), (0x0C, "chiffrement"), (0x20, "authentification")) if self.usage & b]
        return f"{self.fingerprint[-8:].hex().upper()} · {self.algorithm} · {', '.join(uses) or 'certification'}"


class _Reader:
    def __init__(self, data: bytes):
        self.data, self.at = data, 0

    def take(self, n: int) -> bytes:
        if self.at + n > len(self.data):
            raise DeviceError("Fichier OpenPGP tronqué.")
        self.at += n
        return self.data[self.at - n:self.at]

    def num(self, n: int) -> int:
        return int.from_bytes(self.take(n), "big")

    def mpi(self) -> bytes:
        return self.take((self.num(2) + 7) // 8)


def dearmor(raw: bytes) -> bytes:
    if b"-----BEGIN PGP" not in raw:
        return raw
    if b"PRIVATE KEY BLOCK" not in raw:
        raise DeviceError("Ce fichier contient une clé publique, pas une clé privée.")
    lines = raw.split(b"-----BEGIN PGP PRIVATE KEY BLOCK-----", 1)[1].split(b"-----END")[0].replace(b"\r", b"").split(b"\n")
    body = lines[lines.index(b"", 1) + 1:] if b"" in lines[1:] else []
    try:
        return base64.b64decode(b"".join(x for x in body if not x.startswith(b"=")), validate=True)
    except ValueError as e:
        raise DeviceError("Fichier OpenPGP illisible.") from e


def _packets(raw: bytes):
    r = _Reader(raw)
    while r.at < len(raw):
        head = r.num(1)
        if not head & 0x80:
            raise DeviceError("Ce n'est pas un fichier de clé OpenPGP.")
        if head & 0x40:
            tag, n = head & 0x3F, r.num(1)
            if 192 <= n < 224:
                n = (n - 192 << 8) + r.num(1) + 192
            elif n == 255:
                n = r.num(4)
            elif n >= 224:
                raise DeviceError("Format de paquet OpenPGP non pris en charge.")
        else:
            tag, size = head >> 2 & 15, head & 3
            n = len(raw) - r.at if size == 3 else r.num(1 << size)
        yield tag, r.take(n)


def _usage(sig: bytes) -> int | None:
    """Usages déclarés (sous-paquet 27) dans une signature de version 4."""
    r = _Reader(sig)
    if r.num(1) != 4:
        return None
    r.take(3)
    sub = _Reader(r.take(r.num(2)))
    while sub.at < len(sub.data):
        n = sub.num(1)
        if n == 255:
            n = sub.num(4)
        elif n >= 192:
            n = (n - 192 << 8) + sub.num(1) + 192
        part = sub.take(n)
        if part and part[0] & 0x7F == 27 and len(part) > 1:
            return part[1]
    return None


def _s2k(r: _Reader, password: str, size: int) -> bytes:
    kind, algo = r.num(1), r.num(1)
    if kind == 101:
        raise DeviceError("Ce fichier ne contient pas la clé privée : elle est restée sur une carte ou a été retirée.")
    if kind not in (0, 1, 3) or algo not in _HASH:
        raise DeviceError("Protection par mot de passe non prise en charge.")
    data = (r.take(8) if kind else b"") + password.encode()
    total = len(data)
    if kind == 3:
        c = r.num(1)
        total = max(total, (16 + (c & 15)) << (c >> 4) + 6)
    if not data:
        raise DeviceError("Mot de passe OpenPGP nécessaire.")
    out, i = b"", 0
    while len(out) < size:
        h = hashlib.new(_HASH[algo], bytes(i))
        block = data * (65536 // len(data) + 1)
        left = total
        while left > 0:
            h.update(block[:left])
            left -= min(left, len(block))
        out, i = out + h.digest(), i + 1
    return out[:size]


def _secret(packet: bytes, password: str, primary: bool) -> SecretKey | None:
    r = _Reader(packet)
    if r.num(1) != 4:
        raise DeviceError("Seules les clés OpenPGP de version 4 sont prises en charge.")
    created, algo = r.num(4), r.num(1)
    curve = b""
    n = e = 0
    if algo in (1, 2, 3):
        n, e = int.from_bytes(r.mpi(), "big"), int.from_bytes(r.mpi(), "big")
    elif algo in (18, 19, 22):
        curve = r.take(r.num(1))
        r.mpi()
        if algo == 18:
            r.take(r.num(1))
    elif algo in (25, 27):
        r.take(32)
    else:
        return None  # DSA, ElGamal, Ed448… : la carte ne sait pas les utiliser
    body = packet[:r.at]
    mode = r.num(1)
    if mode == 0:
        plain = packet[r.at:-2]
        if sum(plain) & 0xFFFF != int.from_bytes(packet[-2:], "big"):
            raise DeviceError("Clé privée abîmée (somme de contrôle).")
    elif mode in (254, 255):
        cipher = r.num(1)
        if cipher not in _AES:
            raise DeviceError("Chiffrement du fichier non pris en charge (AES attendu).")
        key = _s2k(r, password, _AES[cipher])
        dec = Cipher(algorithms.AES(key), CFB(r.take(16))).decryptor()
        clear = dec.update(packet[r.at:]) + dec.finalize()
        size = 20 if mode == 254 else 2
        plain, check = clear[:-size], clear[-size:]
        good = hashlib.sha1(plain).digest() if mode == 254 else (sum(plain) & 0xFFFF).to_bytes(2, "big")
        if check != good:
            raise DeviceError("Mot de passe OpenPGP incorrect.")
    else:
        raise DeviceError("Protection de clé trop récente pour PicoDesk. Exportez-la avec « gpg --export-secret-keys ».")
    s = _Reader(plain)
    if algo in (1, 2, 3):
        d, p, q = (int.from_bytes(s.mpi(), "big") for _ in range(3))
        key = rsa.RSAPrivateNumbers(p, q, d, rsa.rsa_crt_dmp1(d, p), rsa.rsa_crt_dmq1(d, q), rsa.rsa_crt_iqmp(p, q),
                                    rsa.RSAPublicNumbers(e, n)).private_key()
    elif algo == 27:
        key = ed25519.Ed25519PrivateKey.from_private_bytes(s.take(32))
    elif algo == 25:
        key = x25519.X25519PrivateKey.from_private_bytes(s.take(32))
    elif algo == 22 and curve == bytes(OID.Ed25519.value):
        key = ed25519.Ed25519PrivateKey.from_private_bytes(s.mpi().rjust(32, b"\0"))
    elif algo == 18 and curve == bytes(OID.X25519.value):
        key = x25519.X25519PrivateKey.from_private_bytes(s.mpi().rjust(32, b"\0")[::-1])  # rangée à l'envers
    elif curve in _CURVES:
        key = ec.derive_private_key(int.from_bytes(s.mpi(), "big"), _CURVES[curve]())
    else:
        return None
    return SecretKey(body, created, key, primary, 0x0C if algo in (18, 25) else 0)


def load(raw: bytes, password: str) -> tuple[list[SecretKey], str]:
    """(clés utilisables par la carte, première identité)"""
    out: list[SecretKey] = []
    uid, last = "", None
    for tag, body in _packets(dearmor(raw)):
        if tag in (5, 7):
            if tag == 5 and out:
                break  # une seule clé principale à la fois
            last = _secret(body, password, tag == 5)
            if last:
                out.append(last)
        elif tag == 13 and not uid:
            uid = body.decode("utf-8", "replace")
        elif tag == 2 and last and (u := _usage(body)) is not None:
            last.usage = u
        elif tag == 6:
            raise DeviceError("Ce fichier contient une clé publique, pas une clé privée.")
    if not out:
        raise DeviceError("Aucune clé privée utilisable dans ce fichier.")
    return out, uid
