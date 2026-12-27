"""FIDO2 : CTAP2 transporté par APDU, plus les commandes propres à Pico FIDO."""
from __future__ import annotations

import hashlib
import json
import os
import struct
import time
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from fido2 import cbor
from fido2.ctap import CtapDevice, CtapError
from fido2.ctap2 import Ctap2
from fido2.ctap2.blob import LargeBlobs
from fido2.ctap2.config import Config
from fido2.ctap2.credman import CredentialManagement
from fido2.ctap2.pin import ClientPin
from fido2.hid import CAPABILITY, CTAPHID

from . import mnemonic
from .transport import AID_FIDO, Card, DeviceError, SwError

VENDOR_CBOR = 0x41
CMD_BACKUP, CMD_MSE, CMD_UNLOCK, CMD_VAULT = 1, 2, 3, 5

CFG_LOCK_OFF = 0x0001A40F04A25ED9
CFG_LOCK_ON = 0x00043F56B34285E2
CFG_EA_UPLOAD = 0x0002A674C29A8DCF
CFG_MCUV = 0x000377913E17951F
CFG_EXPIRE = 0x0004E532E1FEB2FD
CFG_NORK = 0x00052B41F53590D3
CFG_REVOKE = 0x0005961ECBA040F9
CFG_BUTTON = 0x0005ABC39033A930
CFG_PIN_POLICY = 0x0007D70FE96C3897

LOCK_FIXED = 0x0804  # avant Pico FIDO 8.4, poser le verrou abîme la graine et la clé refuse ensuite son propre code

PIN_POLICIES = [("Aucune", 0), ("Majuscules", 1), ("Minuscules", 2), ("Majuscules et minuscules", 3),
                ("Chiffres", 4), ("Lettres et chiffres", 7), ("Lettres, chiffres et symboles", 15)]
VAULT_ALGOS = [("ChaCha20-Poly1305", 1), ("AES-GCM", 2), ("ChaCha20-Poly1305 + AES-GCM", 3), ("AES-GCM + ChaCha20-Poly1305", 4)]
ALGOS = {-7: "ES256", -8: "EdDSA", -35: "ES384", -36: "ES512", -47: "ES256K", -9: "ESP256", -51: "ESP384", -52: "ESP512",
         -19: "Ed25519", -53: "Ed448", -48: "ML-DSA-44", -49: "ML-DSA-65", -50: "ML-DSA-87", -257: "RS256"}
CURVES = {1: "P-256", 2: "P-384", 3: "P-521", 6: "Ed25519", 7: "Ed448", 8: "secp256k1"}
CRED_PROTECT = {1: "Facultative", 2: "Facultative avec liste d'ID", 3: "Obligatoire"}

ERRORS = {
    CtapError.ERR.PIN_INVALID: "PIN incorrect.",
    CtapError.ERR.PIN_BLOCKED: "PIN bloqué : seule une réinitialisation FIDO débloquera la clé.",
    CtapError.ERR.PIN_AUTH_BLOCKED: "Trop d'essais : débranchez puis rebranchez la clé avant de réessayer.",
    CtapError.ERR.PIN_AUTH_INVALID: "Authentification PIN refusée.",
    CtapError.ERR.PIN_NOT_SET: "Aucun PIN FIDO n'est défini.",
    CtapError.ERR.PIN_POLICY_VIOLATION: "Ce PIN ne respecte pas la politique de la clé (longueur ou complexité).",
    CtapError.ERR.PUAT_REQUIRED: "Cette opération exige le PIN FIDO.",
    CtapError.ERR.NOT_ALLOWED: "Opération refusée par la clé. Pour une réinitialisation, elle doit suivre de près le branchement.",
    CtapError.ERR.OPERATION_DENIED: "Opération refusée (bouton non pressé).",
    CtapError.ERR.USER_ACTION_TIMEOUT: "Bouton non pressé à temps.",
    CtapError.ERR.NO_CREDENTIALS: "Aucune passkey.",
    CtapError.ERR.KEY_STORE_FULL: "Mémoire de passkeys pleine.",
    CtapError.ERR.INVALID_COMMAND: "Ce firmware ne propose pas cette fonction, ou elle est désactivée.",
    CtapError.ERR.UNSUPPORTED_OPTION: "Option non prise en charge par ce firmware.",
    CtapError.ERR.LARGE_BLOB_STORAGE_FULL: "Espace largeBlob plein.",
}


def describe(e: CtapError) -> str:
    return ERRORS.get(e.code) or f"Erreur FIDO : {e.code!r}"


class ApduCtap(CtapDevice):
    """CTAP2 par APDU : sous Windows, l'accès HID direct exigerait des droits administrateur."""

    def __init__(self, card: Card):
        self.card = card
        card.select(AID_FIDO)

    @property
    def capabilities(self) -> int:
        return CAPABILITY.CBOR

    @classmethod
    def list_devices(cls):
        return iter(())

    def call(self, cmd, data=b"", event=None, on_keepalive=None) -> bytes:
        if cmd != CTAPHID.CBOR:
            raise CtapError(CtapError.ERR.INVALID_COMMAND)
        return self.exchange(0x10, data)

    def exchange(self, ins: int, data: bytes) -> bytes:
        resp, sw = self.card.apdu(0x80, ins, 0, 0, data, 1024 if len(data) > 255 else 0)
        if sw >> 8 == 0x64 and sw & 0xFF:
            return bytes([sw & 0xFF])
        if sw != 0x9000:
            raise SwError(sw, resp)
        return resp


@dataclass
class Passkey:
    rp_id: str
    rp_name: str
    user_id: str
    user_name: str
    display_name: str
    cred_id: str
    algorithm: str
    curve: str
    protect: int | None
    large_blob_key: bytes | None
    descriptor: dict
    user: dict

    def export(self) -> dict:
        d = asdict(self)
        for k in ("large_blob_key", "descriptor", "user"):
            d.pop(k)
        return d


def load_attestation_chain(*paths: str) -> bytes:
    """Certificats PEM ou DER -> tableau CBOR de DER attendu par la clé."""
    from cryptography import x509
    from cryptography.hazmat.primitives.serialization import Encoding
    certs = []
    for p in paths:
        raw = Path(p).read_bytes()
        certs += x509.load_pem_x509_certificates(raw) if b"-----BEGIN" in raw else [x509.load_der_x509_certificate(raw)]
    return cbor.encode([c.public_bytes(Encoding.DER) for c in certs])


class Fido:
    def __init__(self, card: Card):
        self.dev = ApduCtap(card)
        self.ctap = Ctap2(self.dev, strict_cbor=False)
        self.info = self.ctap.info

    # --- état ---------------------------------------------------------------
    def refresh(self):
        self.info = self.ctap.get_info()
        self.ctap._info = self.info
        return self.info

    @property
    def has_pin(self) -> bool:
        return bool(self.info.options.get("clientPin"))

    def vendor_configs(self) -> list[int]:
        return list(self.info.vendor_prototype_config_commands or [])

    def retries(self) -> int | None:
        return ClientPin(self.ctap).get_pin_retries()[0] if self.has_pin else None

    def blob_usage(self) -> tuple[int, int, int] | None:
        """(entrées, octets utilisés, capacité)"""
        if not LargeBlobs.is_supported(self.info):
            return None
        lb = LargeBlobs(self.ctap)
        raw, off = b"", 0
        while True:
            frag = self.ctap.large_blobs(off, get=lb.max_fragment_length)[1]
            raw += frag
            off += len(frag)
            if len(frag) < lb.max_fragment_length:
                break
        try:
            count = len(cbor.decode(raw[:-16]))
        except Exception:
            count = 0
        return count, len(raw), self.info.max_large_blob or 0

    # --- PIN ----------------------------------------------------------------
    def _try_pin(self, fn) -> None:
        """Un PIN faux coûte un essai : dire combien il en reste."""
        try:
            fn()
        except CtapError as e:
            if e.code != CtapError.ERR.PIN_INVALID:
                raise
            raise DeviceError(f"PIN incorrect. Essais restants avant blocage définitif : {self.retries()}.") from e

    def set_pin(self, new: str, old: str | None = None) -> None:
        cp = ClientPin(self.ctap)
        if self.has_pin:
            self._try_pin(lambda: cp.change_pin(old or "", new))
        else:
            cp.set_pin(new)
        self.refresh()

    def _token(self, pin: str | None, perm: ClientPin.PERMISSION, rp: str | None = None):
        if not self.has_pin:
            return None, None
        if not pin:
            raise DeviceError("Cette opération exige le PIN FIDO.")
        cp = ClientPin(self.ctap)
        return cp.protocol, cp.get_pin_token(pin, perm, rp)

    def check_pin(self, pin: str) -> None:
        self._try_pin(lambda: self._token(pin, ClientPin.PERMISSION.CREDENTIAL_MGMT))

    def reset(self) -> None:
        self.ctap.reset()
        self.refresh()

    # --- passkeys -----------------------------------------------------------
    def _credman(self, pin) -> CredentialManagement:
        proto, token = self._token(pin, ClientPin.PERMISSION.CREDENTIAL_MGMT)
        if token is None:
            raise DeviceError("Définissez d'abord un PIN FIDO : la clé l'exige pour lister les passkeys.")
        return CredentialManagement(self.ctap, proto, token)

    def passkeys(self, pin: str) -> tuple[list[Passkey], int, int]:
        """(passkeys, nombre, places restantes)"""
        cm = self._credman(pin)
        R = CredentialManagement.RESULT
        meta = cm.get_metadata()
        used, free = meta[R.EXISTING_CRED_COUNT], meta[R.MAX_REMAINING_COUNT]
        out: list[Passkey] = []
        if used:
            for rp in cm.enumerate_rps():
                ent = rp[R.RP]
                for c in cm.enumerate_creds(rp[R.RP_ID_HASH]):
                    user, pub, desc = c[R.USER], c[R.PUBLIC_KEY], c[R.CREDENTIAL_ID]
                    out.append(Passkey(
                        ent.get("id", ""), ent.get("name", ""), bytes(user.get("id", b"")).hex(),
                        user.get("name", ""), user.get("displayName", ""), bytes(desc["id"]).hex(),
                        ALGOS.get(pub.get(3), str(pub.get(3))), CURVES.get(pub.get(-1), str(pub.get(-1, ""))),
                        c.get(R.CRED_PROTECT), c.get(R.LARGE_BLOB_KEY), dict(desc), dict(user)))
        return out, used, free

    def delete_passkeys(self, pin: str, creds: list[Passkey]) -> None:
        cm = self._credman(pin)
        for c in creds:
            cm.delete_cred(c.descriptor)

    def rename_user(self, pin: str, cred: Passkey, name: str, display: str) -> None:
        user = {"id": cred.user["id"]}
        if name:
            user["name"] = name
        if display:
            user["displayName"] = display
        self._credman(pin).update_user_info(cred.descriptor, user)

    def read_blob(self, cred: Passkey) -> bytes | None:
        return LargeBlobs(self.ctap).get_blob(cred.large_blob_key)

    def write_blob(self, pin: str, cred: Passkey, data: bytes | None) -> None:
        proto, token = self._token(pin, ClientPin.PERMISSION.LARGE_BLOB_WRITE)
        LargeBlobs(self.ctap, proto, token).put_blob(cred.large_blob_key, data)

    # --- configuration ------------------------------------------------------
    def _config(self, pin) -> Config:
        return Config(self.ctap, *self._token(pin, ClientPin.PERMISSION.AUTHENTICATOR_CFG))

    def _vendor_config(self, pin, command: int, **params) -> None:
        if command not in self.vendor_configs():
            raise DeviceError("Ce firmware ne propose pas cette fonction.")
        keys = {"data": 2, "number": 3, "text": 4, "flag": 5}
        body = {1: command} | {keys[k]: v for k, v in params.items() if v is not None}
        self._config(pin)._call(Config.CMD.VENDOR_PROTOTYPE, body)

    def toggle_always_uv(self, pin) -> None:
        self._config(pin).toggle_always_uv()
        self.refresh()

    def enable_enterprise(self, pin) -> None:
        self._config(pin).enable_enterprise_attestation()
        self.refresh()

    def set_min_pin(self, pin, length: int | None, rp_ids: list[str] | None, force_change: bool = False) -> None:
        self._config(pin).set_min_pin_length(length, rp_ids, force_change)
        self.refresh()

    def set_pin_policy(self, pin, policy: int, url: str = "") -> None:
        self._vendor_config(pin, CFG_PIN_POLICY, number=policy, data=url.encode() if url else None)
        self.refresh()

    def toggle_make_cred_uv(self, pin) -> None:
        self._vendor_config(pin, CFG_MCUV)
        self.refresh()

    def toggle_resident_keys(self, pin) -> None:
        self._vendor_config(pin, CFG_NORK)
        self.refresh()

    def expire(self, pin, cred: Passkey, when: datetime) -> None:
        self._vendor_config(pin, CFG_EXPIRE, data=bytes.fromhex(cred.cred_id), number=int(when.timestamp()))

    def revoke(self, pin, cred: Passkey) -> None:
        self._vendor_config(pin, CFG_REVOKE, data=bytes.fromhex(cred.cred_id))

    def require_button(self, pin, cred: Passkey, on: bool) -> None:
        self._vendor_config(pin, CFG_BUTTON, data=bytes.fromhex(cred.cred_id), flag=on)

    def attestation_csr(self) -> bytes:
        """Demande de certificat (DER) pour l'attestation d'entreprise."""
        return bytes(self._vendor(4, 1)[1])

    def upload_attestation(self, pin, chain: bytes) -> None:
        self._vendor_config(pin, CFG_EA_UPLOAD, data=chain)

    # --- graine et verrou -------------------------------------------------------
    def _secure(self, plain: bytes) -> bytes:
        """Chiffre un secret pour la clé, avec un accord ECDH à usage unique."""
        host = ec.generate_private_key(ec.SECP256R1())
        n = host.public_key().public_numbers()
        x, y = n.x.to_bytes(32, "big"), n.y.to_bytes(32, "big")
        params = {2: {1: 2, 3: -25, -1: 1, -2: x, -3: y}}
        try:
            r = self._vendor(CMD_MSE, 1, params)
        except CtapError as e:
            if e.code != CtapError.ERR.NOT_ALLOWED:
                raise
            r = self._vendor(CMD_MSE, 1, params)  # la clé vient d'oublier un accord resté inutilisé
        peer = ec.EllipticCurvePublicNumbers(int.from_bytes(r[1][-2], "big"), int.from_bytes(r[1][-3], "big"), ec.SECP256R1()).public_key()
        point = b"\x04" + x + y
        k = HKDF(hashes.SHA256(), 44, None, point).derive(host.exchange(ec.ECDH(), peer))
        return ChaCha20Poly1305(k[12:]).encrypt(k[:12], plain, point)

    def lock_state(self) -> str:
        """"off" : pas de verrou ; "open" : verrou posé mais ouvert ; "locked"."""
        try:
            self._vendor(CMD_BACKUP, 1)
            return "open"
        except CtapError as e:
            if e.code != CtapError.ERR.PIN_AUTH_INVALID:
                raise
        try:
            # Une clé au hasard n'ouvre rien, mais l'erreur dit si un verrou existe.
            self.unlock(os.urandom(32))
        except CtapError as e:
            if e.code == CtapError.ERR.INTEGRITY_FAILURE:
                return "off"
            if e.code != CtapError.ERR.INVALID_PARAMETER:
                raise
        return "locked"

    @property
    def lock_safe(self) -> bool:
        return (self.info.firmware_version or 0) >= LOCK_FIXED

    def _need_safe_lock(self) -> None:
        if not self.lock_safe:
            raise DeviceError("Refusé pour protéger la clé : avant Pico FIDO 8.4, le verrou du firmware abîme la graine. Rien n'a été modifié.")

    def lock(self, pin, key: bytes) -> None:
        self._need_safe_lock()
        self._token(pin, ClientPin.PERMISSION.AUTHENTICATOR_CFG)  # un PIN faux doit échouer avant l'accord ECDH
        self._vendor_config(pin, CFG_LOCK_ON, data=self._secure(key))

    def unlock(self, key: bytes) -> None:
        self._vendor(CMD_UNLOCK, 1, {1: self._secure(key)})

    def remove_lock(self, pin) -> None:
        self._need_safe_lock()
        self._vendor_config(pin, CFG_LOCK_OFF)

    def _read_seed(self, key: bytes) -> bytes:
        blob = bytes(self._vendor(CMD_BACKUP, 1)[1])
        return ChaCha20Poly1305(key).decrypt(blob[:12], blob[12:], None)

    def _need_pin(self, pin) -> None:
        if not self.has_pin:
            raise DeviceError("Définissez d'abord un PIN FIDO : la clé l'exige pour toucher à sa graine.")
        if CFG_LOCK_ON not in self.vendor_configs():
            raise DeviceError("Ce firmware ne propose pas cette fonction.")
        self._need_safe_lock()
        self.check_pin(pin)

    def backup_seed(self, pin, recovery: Path) -> str:
        """Graine de la clé en 24 mots. Le firmware ne la livre que verrouillée : on pose un verrou
        temporaire, dont la clé reste dans `recovery` tant qu'il n'est pas retiré."""
        self._need_pin(pin)
        if self.lock_state() != "off":
            raise DeviceError("Retirez d'abord le verrou de cette clé.")
        key = os.urandom(32)
        recovery.parent.mkdir(parents=True, exist_ok=True)
        with open(recovery, "w", encoding="utf-8") as f:
            f.write(mnemonic.encode(key))
            f.flush()
            os.fsync(f.fileno())
        try:
            self.lock(pin, key)
        except (CtapError, SwError):
            recovery.unlink()  # la clé a refusé : aucun verrou posé
            raise
        self.unlock(key)
        seed = self._read_seed(key)
        self.remove_lock(pin)
        recovery.unlink()
        return mnemonic.encode(seed)

    def restore_seed(self, pin, words: str) -> None:
        """Remplace la graine. Le verrou temporaire découle des mots : après une coupure, il suffit de recommencer."""
        seed = mnemonic.decode(words)
        self._need_pin(pin)
        key = hashlib.sha256(b"PicoDesk seed restore" + seed).digest()
        nonce = os.urandom(12)
        self._vendor(CMD_BACKUP, 2, {1: nonce + ChaCha20Poly1305(key).encrypt(nonce, seed, None)}, pin)
        self.unlock(key)
        if self._read_seed(key) != seed:
            raise DeviceError("La clé n'a pas rendu la graine attendue après la restauration.")
        self.remove_lock(pin)

    # --- coffre (Pico Vault) --------------------------------------------------
    def _vendor(self, cmd: int, sub: int, params: dict | None = None, pin: str | None = None) -> dict:
        body: dict = {1: sub}
        if params is not None:
            body[2] = params
        if pin and self.has_pin:
            proto, token = self._token(pin, ClientPin.PERMISSION.AUTHENTICATOR_CFG)
            msg = b"\xff" * 32 + b"\x0d" + struct.pack("<B", sub) + (cbor.encode(params) if params is not None else b"")
            body[3], body[4] = proto.VERSION, proto.authenticate(token, msg)
        resp = self.dev.exchange(VENDOR_CBOR, bytes([cmd]) + cbor.encode(body))
        if resp[0]:
            raise CtapError(resp[0])
        return dict(cbor.decode(resp[1:])) if len(resp) > 1 else {}

    def vault_status(self) -> dict | None:
        """None si le firmware n'a pas de coffre ou s'il est désactivé."""
        try:
            r = self._vendor(CMD_VAULT, 1)
        except (CtapError, SwError):
            return None
        vid = r.get(1)
        return {"id": bytes(vid).hex() if vid and any(vid) else None, "label": r.get(5) or "", "stored": r.get(4),
                "ready": bool(r.get(2)), "uptime": r.get(3, 0) / 1000, "protocol": r.get(6, 1)}

    def vault_enroll(self, pin, make) -> bytes:
        """`make(clé publique, défi)` construit le paquet chiffré. Rend l'identifiant du coffre."""
        r = self._vendor(CMD_VAULT, 2, None, pin)
        return bytes(self._vendor(CMD_VAULT, 3, {1: make(bytes(r[1]), bytes(r[2]))}, pin)[1])

    def vault_export(self, pin, cred: Passkey, algo: int, vault_id: str, serial: str) -> dict:
        r = self._vendor(CMD_VAULT, 4, {1: bytes.fromhex(cred.cred_id), 3: algo}, pin)
        return {"vault": vault_id, "serial": serial, "package": bytes(r[1]).hex(), "saved": int(time.time()),
                **cred.export()}

    def vault_import(self, pin, record: dict) -> None:
        self._vendor(CMD_VAULT, 5, {1: bytes.fromhex(record["package"])}, pin)

    def vault_unenroll(self, pin) -> None:
        self._vendor(CMD_VAULT, 6, None, pin)


class VaultStore:
    """Coffre local : un fichier JSON de paquets déjà chiffrés par la clé."""

    def __init__(self, path: Path):
        self.path = path

    def load(self) -> list[dict]:
        if not self.path.exists():
            return []
        return json.loads(self.path.read_text("utf-8"))

    def save(self, records: list[dict]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        tmp = self.path.with_suffix(".tmp")
        tmp.write_text(json.dumps(records, ensure_ascii=False, indent=1), "utf-8")
        os.replace(tmp, self.path)

    def add(self, record: dict) -> bool:
        records = self.load()
        if any(r["vault"] == record["vault"] and r["cred_id"] == record["cred_id"] for r in records):
            return False
        self.save(records + [record])
        return True

    def remove(self, packages: set[str]) -> None:
        self.save([r for r in self.load() if r["package"] not in packages])
