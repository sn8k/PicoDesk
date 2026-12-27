"""Rattachement d'une clé à un coffre Pico Vault.

Les fichiers et les échanges sont ceux de pico-vault-enroller (© Pol Henarejos, GNU AGPL v3) : une enveloppe
créée par l'un s'ouvre avec l'autre.
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import re
import struct
import urllib.error
import urllib.request
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path

from cryptography import x509
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ed448, x448
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.x509.oid import NameOID, ObjectIdentifier

from .appvault import AppVault
from .transport import DeviceError, SwError

BACKEND = "https://www.picokeys.com/pico/picokeyapp/vault-cert/"
AAD = b"PicoKeys Kvault envelope v1"
KEY_OID = ObjectIdentifier("1.3.6.1.4.1.55555.1.2")
LABEL_MAX = 64
WINDOW = 60  # secondes après le branchement pendant lesquelles la clé accepte l'appui long
APPS = {"FIDO": "fido", "OpenPGP": "pgp", "PIV": "piv"}
SECRETS = {"fido": "PIN FIDO", "pgp": "PIN administrateur OpenPGP", "piv": "PIN PIV"}


def _raw(key: x448.X448PublicKey) -> bytes:
    return key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)


def vault_id(kvault: bytes) -> str:
    return hashlib.sha256(b"PicoKeys Vault ID v1" + kvault).hexdigest()


def folder() -> Path:
    """Dossier de pico-vault-enroller."""
    base = os.environ.get("APPDATA") if os.name == "nt" else os.environ.get("XDG_CONFIG_HOME")
    return Path(base or Path.home() / ".config") / "PicoKeys" / "vault"


# --- enveloppe -------------------------------------------------------------------

def derive(passphrase: str, salt: bytes) -> bytes:
    return Argon2id(salt=salt, length=32, iterations=3, lanes=4, memory_cost=64 * 1024).derive(passphrase.encode())


@dataclass
class Listed:
    """Ce qu'une enveloppe montre sans sa phrase secrète."""
    path: Path
    label: str
    id: str


def describe(path: Path) -> Listed:
    try:
        v = json.loads(path.read_text("utf-8"))
        for k in ("salt", "nonce", "ciphertext"):
            base64.b64decode(v[k], validate=True)
        return Listed(path, str(v.get("label") or ""), str(v["vault_id"]))
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise DeviceError(f"{path.name} n'est pas une enveloppe de coffre.") from e


def listing() -> list[Listed]:
    out = []
    for p in sorted(folder().glob("*.json")):
        try:
            out.append(describe(p))
        except DeviceError:
            pass
    return out


@dataclass
class Envelope:
    path: Path
    passphrase: str
    kvault: bytes
    private: x448.X448PrivateKey
    label: str = ""
    certificate: x509.Certificate | None = None

    @property
    def id(self) -> str:
        return vault_id(self.kvault)

    @classmethod
    def create(cls, passphrase: str, label: str = "", directory: Path | None = None) -> "Envelope":
        label = label.strip()
        if len(label.encode()) > LABEL_MAX:
            raise DeviceError(f"Nom trop long : {LABEL_MAX} octets au plus.")
        kvault = os.urandom(32)
        slug = re.sub(r"[^A-Za-z0-9._-]+", "_", label).strip("._-")[:40]
        name = f"enrollment-{vault_id(kvault)[:12]}{'-' + slug if slug else ''}.json"
        env = cls((directory or folder()) / name, passphrase, kvault, x448.X448PrivateKey.generate(), label)
        env.save()
        return env

    @classmethod
    def open(cls, path: Path, passphrase: str) -> "Envelope":
        describe(path)
        v = json.loads(path.read_text("utf-8"))
        b64 = base64.b64decode
        try:
            s = json.loads(AESGCM(derive(passphrase, b64(v["salt"]))).decrypt(b64(v["nonce"]), b64(v["ciphertext"]), AAD))
        except InvalidTag:
            raise DeviceError("Phrase secrète incorrecte, ou enveloppe abîmée.") from None
        kvault = b64(s["kvault"])
        if len(kvault) != 32 or vault_id(kvault) != s["vault_id"]:
            raise DeviceError("Enveloppe incohérente : son identifiant ne correspond pas à son contenu.")
        crt = b64(s.get("certificate") or "")
        return cls(path, passphrase, kvault, x448.X448PrivateKey.from_private_bytes(b64(s["x448_private"])),
                   str(s.get("label") or v.get("label") or ""), x509.load_der_x509_certificate(crt) if crt else None)

    def save(self) -> None:
        def b64(b: bytes) -> str:
            return base64.b64encode(b).decode()
        raw = self.private.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw, serialization.NoEncryption())
        crt = self.certificate.public_bytes(serialization.Encoding.DER) if self.certificate else b""
        plain = json.dumps({"version": 1, "label": self.label, "kvault": b64(self.kvault), "x448_private": b64(raw), "certificate": b64(crt),
                            "vault_id": self.id}, separators=(",", ":")).encode()
        salt, nonce = os.urandom(16), os.urandom(12)
        sealed = AESGCM(derive(self.passphrase, salt)).encrypt(nonce, plain, AAD)
        text = json.dumps({"version": 1, "label": self.label, "vault_id": self.id, "salt": b64(salt), "nonce": b64(nonce), "ciphertext": b64(sealed),
                           "public_key": b64(_raw(self.private.public_key()))}, indent=2)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(text)
        os.replace(tmp, self.path)  # une coupure ne doit jamais laisser une enveloppe à moitié écrite

    # --- certificat ---------------------------------------------------------------
    def request_certificate(self, license_file: Path) -> None:
        """Demande un certificat pour les cartes de la licence, puis enregistre l'enveloppe.
        Un certificat déjà présent est remplacé, avec une nouvelle paire de clés ; le coffre reste le même."""
        private = x448.X448PrivateKey.generate() if self.certificate else self.private
        crt = fetch_certificate(private, license_file)
        old = self.private, self.certificate
        self.private, self.certificate = private, crt
        try:
            self.save()
        except BaseException:
            self.private, self.certificate = old
            raise

    def certificate_pem(self) -> bytes:
        if not self.certificate:
            raise DeviceError("Cette enveloppe n'a pas encore de certificat.")
        return self.certificate.public_bytes(serialization.Encoding.PEM)

    def boards(self) -> list[str]:
        """Numéros de série couverts par le certificat."""
        try:
            san = self.certificate.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        except (AttributeError, x509.ExtensionNotFound):
            return []
        return san.get_values_for_type(x509.DNSName) + san.get_values_for_type(x509.UniformResourceIdentifier)

    def check_board(self, serial: str) -> None:
        """Signale avant la manipulation ce que la clé refuserait sans explication."""
        if not self.certificate:
            raise DeviceError("Cette enveloppe n'a pas encore de certificat.")
        if self.certificate.not_valid_after_utc < datetime.now(timezone.utc):
            raise DeviceError("Le certificat de cette enveloppe a expiré : renouvelez-le.")
        if serial and serial not in self.boards():
            raise DeviceError(f"Le certificat ne couvre pas cette clé ({serial}). Ajoutez-la à votre licence, puis renouvelez le certificat.")


def fetch_certificate(private: x448.X448PrivateKey, license_file: Path) -> x509.Certificate:
    try:
        lic = license_file.read_bytes()
    except OSError as e:
        raise DeviceError("Fichier de licence illisible.") from e
    if not lic or len(lic) > 1 << 20:
        raise DeviceError("Ce fichier ne ressemble pas à une licence (vide, ou plus de 1 Mo).")
    # X448 ne signe pas : la demande est signée par une clé jetable et porte la vraie clé dans une extension.
    csr = (x509.CertificateSigningRequestBuilder().subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "PicoKeys Vault")]))
           .add_extension(x509.UnrecognizedExtension(KEY_OID, _raw(private.public_key())), critical=False)
           .sign(ed448.Ed448PrivateKey.generate(), None).public_bytes(serialization.Encoding.PEM))
    body = json.dumps({"csr": csr.decode(), "license": base64.b64encode(lic).decode()}).encode()
    req = urllib.request.Request(BACKEND, body, {"Content-Type": "application/json", "Accept": "application/json", "User-Agent": "PicoDesk"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=30) as r:
            answer = json.loads(r.read(1 << 20))
    except urllib.error.HTTPError as e:
        raise DeviceError(f"Le serveur Pico Keys a refusé la demande ({e.code}) : {e.read(400).decode(errors='replace').strip() or 'sans explication'}") from e
    except (OSError, ValueError) as e:
        raise DeviceError(f"Serveur Pico Keys injoignable, ou réponse illisible : {e}") from e
    try:
        crt = x509.load_pem_x509_certificate(answer["certificate"].encode())
        good = _raw(crt.public_key()) == _raw(private.public_key())
    except (KeyError, TypeError, AttributeError, ValueError) as e:
        raise DeviceError(f"Le serveur Pico Keys n'a pas rendu de certificat : {str(answer)[:300]}") from e
    if not good:
        raise DeviceError("Le certificat reçu ne correspond pas à la clé demandée : il n'a pas été enregistré.")
    return crt


# --- paquet de rattachement --------------------------------------------------------

def _extract(suite: bytes, salt: bytes, name: bytes, ikm: bytes) -> bytes:
    return hmac.digest(salt or bytes(64), b"HPKE-v1" + suite + name + ikm, "sha512")


def _expand(suite: bytes, prk: bytes, name: bytes, info: bytes, n: int) -> bytes:
    # n ≤ 64 : un seul bloc de HKDF-SHA512 suffit
    return hmac.digest(prk, struct.pack(">H", n) + b"HPKE-v1" + suite + name + info + b"\x01", "sha512")[:n]


def _seal_v2(sender: x448.X448PrivateKey, board: bytes, challenge: bytes, aad: bytes, plain: bytes) -> bytes:
    """HPKE authentifié (RFC 9180) : X448, HKDF-SHA512, AES-256-GCM."""
    kem, suite = b"KEM\x00\x21", b"HPKE\x00\x21\x00\x03\x00\x02"
    eph, peer = x448.X448PrivateKey.generate(), x448.X448PublicKey.from_public_bytes(board)
    enc = _raw(eph.public_key())
    prk = _extract(kem, b"", b"eae_prk", eph.exchange(peer) + sender.exchange(peer))
    shared = _expand(kem, prk, b"shared_secret", enc + board + _raw(sender.public_key()), 64)
    context = b"\x02" + _extract(suite, b"", b"psk_id_hash", b"") + _extract(suite, b"", b"info_hash", b"PicoKeys Vault enrollment v2" + challenge)
    secret = _extract(suite, shared, b"secret", b"")
    return enc + AESGCM(_expand(suite, secret, b"key", context, 32)).encrypt(_expand(suite, secret, b"base_nonce", context, 12), plain, aad)


def _seal_v1(sender: x448.X448PrivateKey, board: bytes, challenge: bytes, plain: bytes) -> bytes:
    info = b"PicoKeys Vault enrollment v1" + challenge + _raw(sender.public_key()) + board
    key = HKDF(hashes.SHA256(), 32, None, info).derive(sender.exchange(x448.X448PublicKey.from_public_bytes(board)))
    nonce = os.urandom(12)
    return nonce + AESGCM(key).encrypt(nonce, plain, info)


def packet(env: Envelope, board: bytes, challenge: bytes, protocol: int) -> bytes:
    if len(board) != 56 or len(challenge) != 32:
        raise DeviceError("La clé a envoyé un défi de rattachement inattendu.")
    crt = env.certificate.public_bytes(serialization.Encoding.DER)
    if _raw(env.certificate.public_key()) != _raw(env.private.public_key()):
        raise DeviceError("Le certificat de l'enveloppe ne correspond pas à sa clé : renouvelez-le.")
    name = env.label.encode()
    if len(name) > LABEL_MAX:
        raise DeviceError(f"Nom de coffre trop long : {LABEL_MAX} octets au plus.")
    plain = env.kvault + bytes([len(name)]) + name
    if protocol == 2:
        sealed = _seal_v2(env.private, board, challenge, crt, plain)
    elif protocol == 1:
        sealed = _seal_v1(env.private, board, challenge, plain)
    else:
        raise DeviceError(f"Ce firmware utilise une version du rattachement que PicoDesk ne connaît pas ({protocol}).")
    return struct.pack(">H", len(crt)) + crt + sealed


# --- échanges avec la clé -------------------------------------------------------------

def status(d, app: str) -> dict:
    """État du coffre, sans code : l'appui long est-il fait, depuis combien de temps la clé est-elle branchée."""
    st = d.fido.vault_status() if app == "fido" else (d.app(app), AppVault(d.card).status())[1]
    if st is None:
        raise DeviceError("Le coffre n'est pas disponible : firmware trop ancien, ou option « Coffre » désactivée dans Configuration.")
    return st


def unlock(d, app: str, pin: str) -> dict:
    """Vérifie le code et rend l'état du coffre, avec l'identifiant de celui auquel l'application est déjà rattachée."""
    if app == "fido":
        d.fido.refresh()
        if not d.fido.has_pin:
            raise DeviceError("Définissez d'abord un PIN FIDO : la clé l'exige pour le rattachement.")
        d.fido.check_pin(pin)
    elif app == "pgp":
        d.app("pgp", fresh=True).s.verify_admin(pin)
    else:
        d.app("piv", fresh=True).verify_pin(pin)
    return status(d, app)


def attach(d, app: str, pin: str, env: Envelope) -> str:
    """À appeler une fois l'appui long détecté. Rend l'identifiant du coffre."""
    st = unlock(d, app, pin)
    try:
        if app == "fido":
            got = d.fido.vault_enroll(pin, lambda pub, chal: packet(env, pub, chal, st["protocol"]))
        else:
            got = AppVault(d.card).enroll(lambda pub, chal: packet(env, pub, chal, st["protocol"]))
    except SwError as e:
        if e.sw != 0x6984:
            raise
        raise _refused(d) from e
    except Exception as e:
        if getattr(e, "code", None) != 0x3D:  # CTAP2_ERR_INTEGRITY_FAILURE
            raise
        raise _refused(d) from e
    if got.hex() != env.id:
        raise DeviceError("La clé annonce un autre coffre que celui de l'enveloppe. Détachez-la, puis recommencez.")
    return env.id


def _refused(d) -> DeviceError:
    try:
        why = d.rescue.last_error()
    except Exception:
        why = None
    return DeviceError("La clé a refusé le certificat ou le secret du coffre. Son firmware attend peut-être une autre autorité (Pico Keys ou la vôtre)." + (f" Détail du firmware : {why}" if why else ""))
