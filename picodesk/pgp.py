"""OpenPGP : état de la carte, génération et export de clés publiques au format .asc."""
from __future__ import annotations

import base64
import hashlib
import struct
import time
from dataclasses import dataclass, field, replace

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa, x25519
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from yubikit.core.smartcard import ApduError
from yubikit.openpgp import (DO, KEY_REF, KEY_STATUS, OID, PIN_POLICY, PW, UIF, KdfIterSaltedS2k, KdfNone, OpenPgpSession, RsaAttributes)

from .pgpkeys import SecretKey
from .tlv import parse, tlv
from .transport import Card, DeviceError

ALGORITHMS = {
    "Ed25519": OID.Ed25519, "X25519": OID.X25519, "P-256": OID.SECP256R1, "P-384": OID.SECP384R1, "P-521": OID.SECP521R1,
    "secp256k1": OID.SECP256K1, "brainpoolP256r1": OID.BrainpoolP256R1, "brainpoolP384r1": OID.BrainpoolP384R1,
    "brainpoolP512r1": OID.BrainpoolP512R1, "RSA 2048": 2048, "RSA 3072": 3072, "RSA 4096": 4096,
}
REFS = [(KEY_REF.SIG, "Signature (SIG)"), (KEY_REF.DEC, "Déchiffrement (DEC)"), (KEY_REF.AUT, "Authentification (AUT)")]


def algorithms_for(ref: KEY_REF) -> list[str]:
    hide = "Ed25519" if ref == KEY_REF.DEC else "X25519"
    return [a for a in ALGORITHMS if a != hide]


@dataclass
class KeySlot:
    ref: KEY_REF
    algorithm: str
    present: bool
    origin: str
    created: int
    fingerprint: str
    touch: bool | None


@dataclass
class CardStatus:
    aid: str
    serial: str
    version: str
    counter: int
    pin_each_sign: bool
    kdf: bool
    name: str
    lang: str
    url: str
    login: str
    retries: tuple[int, int, int]
    slots: list[KeySlot] = field(default_factory=list)


def _attr_name(attr) -> str:
    if isinstance(attr, RsaAttributes):
        return f"RSA {attr.n_len}"
    return next((n for n, v in ALGORITHMS.items() if not isinstance(v, int) and v == attr.oid), str(attr.oid))


class PicoPgpSession(OpenPgpSession):
    """Pico OpenPGP renvoie les objets composés sans leur en-tête, que yubikit attend."""

    def get_data(self, do: DO) -> bytes:
        data = super().get_data(do)
        if do in (DO.APPLICATION_RELATED_DATA, DO.CARDHOLDER_RELATED_DATA, DO.SECURITY_SUPPORT_TEMPLATE,
                  DO.ALGORITHM_INFORMATION) and data[:1] != bytes([do]):
            return tlv(do, data)
        return data

    def set_algorithm_attributes(self, key_ref, attributes) -> None:
        # Sans les corrections propres aux YubiKey : la clé vérifie elle-même l'algorithme.
        if isinstance(attributes, RsaAttributes):  # le firmware annonce des exposants de 32 bits
            attributes = replace(attributes, e_len=32)
        self.put_data(key_ref.algorithm_attributes_do, attributes)


class Pgp:
    def __init__(self, card: Card):
        self.s = PicoPgpSession(card)

    def _get(self, do: DO) -> bytes:
        try:
            return self.s.get_data(do)
        except ApduError:
            return b""

    def status(self) -> CardStatus:
        s = self.s
        app = s.get_application_related_data()
        d = app.discretionary
        holder = dict(parse(self._get(DO.CARDHOLDER_RELATED_DATA)[2:]))
        name, lang = holder.get(0x5B, b""), holder.get(0x5F2D, b"")
        try:
            kdf = not isinstance(s.get_kdf(), KdfNone)
        except Exception:
            kdf = False
        pw = d.pw_status
        info = d.key_information
        slots = []
        for ref, _ in REFS:
            st = info.get(ref, KEY_STATUS.NONE)
            fpr = d.fingerprints.get(ref, b"")
            present = st != KEY_STATUS.NONE or any(fpr)
            uif = d.get_uif(ref)
            slots.append(KeySlot(ref, _attr_name(d.get_algorithm_attributes(ref)), present,
                                 {KEY_STATUS.GENERATED: "Générée", KEY_STATUS.IMPORTED: "Importée"}.get(st, ""),
                                 d.generation_times.get(ref, 0), fpr.hex().upper() if any(fpr) else "",
                                 None if uif is None else uif != UIF.OFF))
        return CardStatus(bytes(app.aid).hex().upper(), f"{bytes(app.aid)[10:14].hex().upper()}", ".".join(map(str, app.aid.version)),
                          s.get_signature_counter(), pw.pin_policy_user == PIN_POLICY.ALWAYS, kdf,
                          self._text(name).replace("<<", " ").replace("<", " ").strip(), self._text(lang),
                          self._text(self._get(DO.URL)), self._text(self._get(DO.LOGIN_DATA)),
                          (pw.attempts_user, pw.attempts_reset, pw.attempts_admin), slots)

    @staticmethod
    def _text(b) -> str:
        return b if isinstance(b, str) else bytes(b).decode("utf-8", "replace")

    def set_field(self, what: str, value: str) -> None:
        # yubikit donne 0xEF2D pour la langue ; la norme et le firmware disent 5F2D.
        do = {"name": DO.NAME, "lang": 0x5F2D, "url": DO.URL, "login": DO.LOGIN_DATA}[what]
        if what == "name" and len(value.encode()) > 39:
            raise DeviceError("Le nom est limité à 39 octets.")
        if what == "lang" and (len(value) > 8 or len(value) % 2 or not (value.isascii() and value.isalpha() or not value)):
            raise DeviceError("Langues : codes de deux lettres accolés, par exemple « fr » ou « fren ».")
        self.s.protocol.send_apdu(0, 0xDA, do >> 8, do & 0xFF, value.encode())

    def set_kdf(self, on: bool, user: str = "123456", admin: str = "12345678") -> None:
        """N'est possible que sans clé ; les PIN reprennent leurs valeurs d'usine."""
        from yubikit.openpgp import HASH_ALGORITHM
        self.s.set_kdf(KdfIterSaltedS2k.create(HASH_ALGORITHM.SHA256, 0x780000) if on else KdfNone())

    def wipe(self, admin_pin: str) -> None:
        """Réinitialise la carte avec le PIN administrateur. La méthode habituelle (épuiser les essais, puis
        effacer) est à proscrire : Pico OpenPGP 5 garde les compteurs, et les nouveaux PIN naîtraient bloqués."""
        self.s.verify_admin(admin_pin)
        self.s.protocol.send_apdu(0, 0xE6, 0, 0)
        self.s.protocol.send_apdu(0, 0x44, 0, 0)

    # --- clés -------------------------------------------------------------------
    def generate(self, ref: KEY_REF, algorithm: str) -> None:
        kind = ALGORITHMS[algorithm]
        if isinstance(kind, int):
            pub = self.s.generate_rsa_key(ref, kind)
        else:
            for left in (2, 1, 0):  # le firmware rate environ une clé Ed25519 sur 250 ; l'essai suivant réussit
                try:
                    pub = self.s.generate_ec_key(ref, kind)
                    break
                except ApduError as e:
                    if e.sw != 0x6400 or not left:
                        raise
        when = int(time.time())
        self.s.set_generation_time(ref, when)
        self.s.set_fingerprint(ref, fingerprint(pub, when, ref))

    def import_key(self, ref: KEY_REF, k: SecretKey) -> None:
        self.s.put_key(ref, k.key)
        self.s.set_generation_time(ref, k.created)
        self.s.set_fingerprint(ref, k.fingerprint)

    def remove_admin(self, admin_pin: str) -> None:
        """Mode sans administrateur : effacer PW3, comme sur Gnuk ; le PIN utilisateur (8 caractères
        ou plus) le remplace à son prochain changement."""
        self.s.protocol.send_apdu(0, 0x24, 0, 0x83, self.s._process_pin(self.s.get_kdf(), PW.ADMIN, admin_pin))

    def export(self, refs: list[KEY_REF], user_id: str, sign_pin: str) -> str:
        """Clé publique OpenPGP armée. La clé SIG de la carte signe l'identité et les sous-clés."""
        st = {k.ref: k for k in self.status().slots if k.present}
        refs = [r for r in refs if r in st]
        if not refs:
            raise DeviceError("Aucune clé à exporter.")
        if KEY_REF.SIG not in st:
            raise DeviceError("Une clé de signature est nécessaire pour certifier l'export.")
        packets = {r: _key_body(self.s.get_public_key(r), st[r].created, r) for r in st}
        primary = packets[KEY_REF.SIG]
        now = int(time.time())
        key_id = _fpr(primary)[-8:]
        algo = primary[5]

        def signature(kind: int, subject: bytes, flags: int) -> bytes:
            hashed = b"".join([
                _sub(2, struct.pack(">I", now)), _sub(33, b"\x04" + _fpr(primary)), _sub(27, bytes([flags])),
                _sub(11, bytes([9, 7])) + _sub(21, bytes([8, 10])) + _sub(25, b"\x01") if kind == 0x13 else b""])
            head = bytes([4, kind, algo, 8]) + struct.pack(">H", len(hashed)) + hashed
            payload = b"\x99" + struct.pack(">H", len(primary)) + primary + subject + head
            payload += b"\x04\xff" + struct.pack(">I", len(head))
            self.s.verify_pin(sign_pin)
            digest = hashlib.sha256(payload).digest()
            if algo == 22:  # EdDSA : la carte signe l'empreinte elle-même
                raw = _pso_sign(self.s, digest)
                mpis = _mpi(raw[:32]) + _mpi(raw[32:])
            else:
                sig = self.s.sign(payload, hashes.SHA256())
                if algo == 1:
                    mpis = _mpi(sig)
                else:
                    from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
                    r, s = decode_dss_signature(sig)
                    mpis = _mpi_int(r) + _mpi_int(s)
            un = _sub(16, key_id)
            return _packet(2, head + struct.pack(">H", len(un)) + un + digest[:2] + mpis)

        uid = user_id.encode()
        out = _packet(6, primary) + _packet(13, uid) + signature(0x13, b"\xb4" + struct.pack(">I", len(uid)) + uid, 0x03)
        for ref, flags in ((KEY_REF.DEC, 0x0C), (KEY_REF.AUT, 0x20)):
            if ref in refs:
                body = packets[ref]
                out += _packet(14, body) + signature(0x18, b"\x99" + struct.pack(">H", len(body)) + body, flags)
        return armor(out)


def _pso_sign(s: OpenPgpSession, data: bytes) -> bytes:
    return s.protocol.send_apdu(0, 0x2A, 0x9E, 0x9A, data)


# --- paquets OpenPGP (RFC 4880) ----------------------------------------------------
def _mpi(b: bytes) -> bytes:
    b = bytes(b).lstrip(b"\0")
    return struct.pack(">H", len(b) * 8 - (8 - b[0].bit_length()) if b else 0) + b


def _mpi_int(n: int) -> bytes:
    return _mpi(n.to_bytes((n.bit_length() + 7) // 8 or 1, "big"))


def _length(n: int) -> bytes:
    if n < 192:
        return bytes([n])
    if n < 8384:
        n -= 192
        return bytes([192 + (n >> 8), n & 0xFF])
    return b"\xff" + struct.pack(">I", n)


def _packet(tag: int, body: bytes) -> bytes:
    return bytes([0xC0 | tag]) + _length(len(body)) + body


def _sub(kind: int, body: bytes) -> bytes:
    return _length(len(body) + 1) + bytes([kind]) + body


_KDF = {256: b"\x03\x01\x08\x07", 384: b"\x03\x01\x09\x08", 512: b"\x03\x01\x0a\x09", 521: b"\x03\x01\x0a\x09"}


def _oid(o: OID) -> bytes:
    b = bytes(o.value)
    return bytes([len(b)]) + b


def _key_body(pub, when: int, ref: KEY_REF) -> bytes:
    head = b"\x04" + struct.pack(">I", when)
    if isinstance(pub, rsa.RSAPublicKey):
        n = pub.public_numbers()
        return head + b"\x01" + _mpi_int(n.n) + _mpi_int(n.e)
    if isinstance(pub, ed25519.Ed25519PublicKey):
        raw = pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
        return head + b"\x16" + _oid(OID.Ed25519) + _mpi(b"\x40" + raw)
    if isinstance(pub, x25519.X25519PublicKey):
        raw = pub.public_bytes(Encoding.Raw, PublicFormat.Raw)
        return head + b"\x12" + _oid(OID.X25519) + _mpi(b"\x40" + raw) + _KDF[256]
    if isinstance(pub, ec.EllipticCurvePublicKey):
        oid = next(v for v in ALGORITHMS.values() if not isinstance(v, int) and getattr(v, "name", "").lower() == pub.curve.name.lower())
        point = pub.public_bytes(Encoding.X962, PublicFormat.UncompressedPoint)
        dec = ref == KEY_REF.DEC
        return head + (b"\x12" if dec else b"\x13") + _oid(oid) + _mpi(point) + (_KDF[pub.curve.key_size] if dec else b"")
    raise DeviceError("Type de clé non exportable au format OpenPGP.")


def _fpr(body: bytes) -> bytes:
    return hashlib.sha1(b"\x99" + struct.pack(">H", len(body)) + body).digest()


def fingerprint(pub, when: int, ref: KEY_REF) -> bytes:
    return _fpr(_key_body(pub, when, ref))


def armor(data: bytes) -> str:
    crc = 0xB704CE
    for b in data:
        crc ^= b << 16
        for _ in range(8):
            crc = (crc << 1) ^ (0x1864CFB if crc & 0x800000 else 0)
    crc &= 0xFFFFFF
    b64 = base64.b64encode(data).decode()
    lines = "\n".join(b64[i:i + 64] for i in range(0, len(b64), 64))
    return ("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n" + lines + "\n=" + base64.b64encode(crc.to_bytes(3, "big")).decode()
            + "\n-----END PGP PUBLIC KEY BLOCK-----\n")
