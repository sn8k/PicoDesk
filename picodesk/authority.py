"""Autorité personnelle : signe les certificats de coffre à la place de Pico Keys.

Une clé n'accepte ces certificats que si son firmware contient cette autorité. `patch_esp` la met dans une image
ESP32 officielle, à la place de celle de l'éditeur, et autorise la courbe X448. Le code n'est pas modifié.

Elle signe en ECDSA P-256 et non en Ed448 comme Pico Keys : les images ESP32 publiées sont compilées sans Ed448.
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import secrets
import struct
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, x448
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, load_der_private_key
from cryptography.x509.oid import NameOID

from . import enroll
from .transport import DeviceError

AAD = b"PicoDesk Vault authority v1"
SIZE = 495  # taille du certificat de Pico Keys dans les firmwares : le nôtre doit prendre exactement sa place
FILLER = "picodesk"  # Pico FIDO 8.0 saute le premier nom du certificat : ce n'est donc jamais un numéro de série
START = datetime(2000, 1, 1, tzinfo=timezone.utc)  # une clé sans horloge ne doit pas juger le certificat trop récent


def path() -> Path:
    return enroll.folder() / "picodesk.authority"


def make_certificate(key: ec.EllipticCurvePrivateKey) -> x509.Certificate:
    end = datetime.now(timezone.utc).replace(microsecond=0) + timedelta(days=20 * 365)
    ski = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
    fill = secrets.token_hex(32)
    for serial_size in (20, 19) * 8:  # chaque caractère du nom compte double, et la signature varie d'un octet ou deux
        number = int.from_bytes(b"\x40" + os.urandom(serial_size - 1), "big")
        for n in range(20, 64):
            name = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, fill[:n]), x509.NameAttribute(NameOID.COMMON_NAME, "PicoDesk Vault CA")])
            crt = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(number)
                   .not_valid_before(START).not_valid_after(end).add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(ski), False)
                   .add_extension(x509.BasicConstraints(True, 0), True)
                   .add_extension(x509.KeyUsage(False, False, False, False, False, True, True, False, False), True)
                   .add_extension(ski, False).sign(key, hashes.SHA256()))
            if len(crt.public_bytes(Encoding.DER)) == SIZE:
                return crt
    raise DeviceError("Certificat d'autorité impossible à dimensionner.")


@dataclass
class Authority:
    certificate: x509.Certificate
    sealed: dict

    @property
    def der(self) -> bytes:
        return self.certificate.public_bytes(Encoding.DER)

    @property
    def id(self) -> str:
        return hashlib.sha256(self.der).hexdigest()

    @classmethod
    def load(cls, p: Path | None = None) -> "Authority | None":
        """La partie publique, lisible sans phrase secrète."""
        p = p or path()
        if not p.exists():
            return None
        try:
            v = json.loads(p.read_text("utf-8"))
            for k in ("salt", "nonce", "ciphertext"):
                base64.b64decode(v[k], validate=True)
            return cls(x509.load_der_x509_certificate(base64.b64decode(v["certificate"])), v)
        except (OSError, ValueError, KeyError, TypeError) as e:
            raise DeviceError(f"{p.name} n'est pas un fichier d'autorité PicoDesk.") from e

    @classmethod
    def create(cls, passphrase: str, p: Path | None = None, key: ec.EllipticCurvePrivateKey | None = None) -> "Authority":
        p = p or path()
        key = key or ec.generate_private_key(ec.SECP256R1())
        crt, salt, nonce = make_certificate(key), os.urandom(16), os.urandom(12)
        raw = key.private_bytes(Encoding.DER, PrivateFormat.PKCS8, NoEncryption())
        sealed = AESGCM(enroll.derive(passphrase, salt)).encrypt(nonce, raw, AAD)
        v = {"version": 1, "type": "picodesk-authority"} | {k: base64.b64encode(b).decode() for k, b in (
            ("certificate", crt.public_bytes(Encoding.DER)), ("salt", salt), ("nonce", nonce), ("ciphertext", sealed))}
        p.parent.mkdir(parents=True, exist_ok=True)
        try:
            fd = os.open(p, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)  # ne jamais écraser une autorité : ses clés en dépendent
        except FileExistsError:
            raise DeviceError("Une autorité existe déjà.") from None
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(v, f, indent=2)
        return cls(crt, v)

    def signed(self, crt: x509.Certificate | None) -> bool:
        try:
            crt.verify_directly_issued_by(self.certificate)
            return True
        except Exception:
            return False

    def unseal(self, passphrase: str) -> ec.EllipticCurvePrivateKey:
        """Clé privée, après avoir vérifié que le certificat, modifiable sans la phrase, est bien le sien."""
        b = {k: base64.b64decode(self.sealed[k]) for k in ("salt", "nonce", "ciphertext")}
        try:
            raw = AESGCM(enroll.derive(passphrase, b["salt"])).decrypt(b["nonce"], b["ciphertext"], AAD)
        except InvalidTag:
            raise DeviceError("Phrase secrète de l'autorité incorrecte, ou fichier abîmé.") from None
        key = load_der_private_key(raw, None)
        if key.public_key() != self.certificate.public_key():
            raise DeviceError("Le certificat de ce fichier n'est pas celui de votre autorité : le fichier a été modifié. Reprenez votre copie de sauvegarde.")
        return key

    def issue(self, passphrase: str, public: x448.X448PublicKey, serials: list[str]) -> x509.Certificate:
        key = self.unseal(passphrase)
        return (x509.CertificateBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PicoKeys Vault")]))
                .issuer_name(self.certificate.subject).public_key(public).serial_number(x509.random_serial_number())
                .not_valid_before(START).not_valid_after(self.certificate.not_valid_after_utc)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName(s) for s in (FILLER, *serials)]), False).sign(key, hashes.SHA256()))

    def certify(self, env: "enroll.Envelope", passphrase: str, serial: str) -> None:
        """Ajoute une clé au certificat de l'enveloppe. Seules les clés déjà couvertes par cette autorité sont reprises."""
        known = [s for s in env.boards() if s != FILLER] if self.signed(env.certificate) else []
        crt = self.issue(passphrase, env.private.public_key(), list(dict.fromkeys([*known, serial])))
        old, env.certificate = env.certificate, crt
        try:
            env.save()
        except BaseException:
            env.certificate = old
            raise


# --- image ESP32 -------------------------------------------------------------------

# Exigences par défaut de Mbed-TLS envers un certificat (empreintes, clés, courbes, taille RSA). La version standard,
# celle des images ESP32, n'y admet pas X448 : elle lit bien la clé d'une enveloppe, puis la refuse.
STRICT = struct.pack("<4I", 0x70700, 0xFFFFFFF, 0xFC, 2048)
WITH_X448 = struct.pack("<4I", 0x70700, 0xFFFFFFF, 0xFC | 1 << 12, 2048)


def find_authority(raw: bytes) -> tuple[int, x509.Certificate]:
    """Position et contenu de l'unique autorité de coffre d'un firmware."""
    found = []
    for m in re.finditer(rb"(?=\x30\x82(..)\x30\x82)", raw, re.S):
        i, n = m.start(), 4 + int.from_bytes(m[1], "big")
        try:
            crt = x509.load_der_x509_certificate(raw[i:i + n])
            cn = crt.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        except ValueError:
            continue
        if cn and str(cn[0].value).endswith("Vault CA"):
            found.append((i, crt))
    if len(found) != 1:
        raise DeviceError("Ce firmware ne contient pas d'autorité de coffre reconnaissable : il est trop ancien, ou trop différent.")
    return found[0]


def _seal_offsets(raw: bytes, base: int) -> tuple[int, bool]:
    """Position de la somme de contrôle d'une image ESP, et présence d'une empreinte SHA-256 juste après."""
    if raw[base] != 0xE9:
        raise DeviceError("Image ESP32 inattendue.")
    pos = base + 24
    for _ in range(raw[base + 1]):
        pos += 8 + struct.unpack_from("<I", raw, pos + 4)[0]
    return base + ((pos - base) | 15), raw[base + 23] == 1


def _seals(raw: bytes, base: int) -> tuple[int, int, bytes | None]:
    end, hashed = _seal_offsets(raw, base)
    x, pos = 0xEF, base + 24
    for _ in range(raw[base + 1]):
        n = struct.unpack_from("<I", raw, pos + 4)[0]
        for b in raw[pos + 8:pos + 8 + n]:
            x ^= b
        pos += 8 + n
    return end, x, hashlib.sha256(raw[base:end] + bytes([x])).digest() if hashed else None


def patch_esp(raw: bytes, der: bytes) -> bytes:
    """Remplace l'autorité d'une image ESP32 complète et y admet X448, puis refait la somme de contrôle et l'empreinte de l'application."""
    where, current = find_authority(raw)
    if len(current.public_bytes(Encoding.DER)) != len(der):
        raise DeviceError("L'autorité de ce firmware n'a pas la taille attendue : PicoDesk ne peut pas la remplacer.")
    apps = [struct.unpack_from("<II", raw, o + 4) for o in range(0x8000, 0x8C00, 32) if raw[o:o + 2] == b"\xaa\x50" and raw[o + 2] == 0]
    base = next((o for o, size in apps if o <= where < o + size), None)
    if base is None:
        raise DeviceError("L'autorité n'est pas dans l'application de ce firmware.")
    if bytes.fromhex("2b656f") not in raw[:where] + raw[where + len(der):]:  # X448, la clé que porte le certificat d'une enveloppe
        raise DeviceError("Cette version du firmware ne sait pas lire les certificats de coffre. Prenez une version plus récente que la 8.0.")
    end, check, digest = _seals(raw, base)
    if not where + len(der) <= end or raw[end] != check or (digest and raw[end + 1:end + 33] != digest):
        raise DeviceError("Ce firmware est abîmé : sa somme de contrôle est fausse.")
    if raw[end + (33 if digest else 1):].strip(b"\xff\0"):
        raise DeviceError("Ce firmware est signé : le modifier le rendrait inutilisable.")
    out = bytearray(raw)
    out[where:where + len(der)] = der
    app = bytes(out[base:end])
    if app.count(STRICT) + app.count(WITH_X448) != 1:
        raise DeviceError("PicoDesk ne sait pas faire accepter les certificats de coffre à cette version du firmware.")
    out[base:end] = app.replace(STRICT, WITH_X448)
    end, check, digest = _seals(bytes(out), base)
    out[end] = check
    if digest:
        out[end + 1:end + 33] = digest
    return bytes(out)
