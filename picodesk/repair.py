"""Remise en état d'une clé Pico FIDO verrouillée par un firmware défectueux.

Avant la version 8.4, poser le verrou perd la fin de la graine chiffrée : la clé refuse ensuite son propre code. Rien d'utile ne manque
pourtant. La partie perdue n'est qu'une étiquette de contrôle, qui se recalcule avec le PIN et les clés de la puce. Ce module lit la mémoire
de la carte, reconstitue l'enregistrement d'origine, le vérifie, puis le remet à sa place.
"""
from __future__ import annotations

import hashlib
import hmac
import os
import time
from pathlib import Path
from typing import Callable

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import espcard, mnemonic, pending
from .transport import DeviceError

SEED, SEED_LOCKED, CERT, PIN = 0xCC00, 0xCC01, 0xCE00, 0x1080
SECTOR = 0x1000


class WrongCode(DeviceError):
    """Ce code n'est pas celui du verrou de la clé."""


class Files:
    """Fichiers d'une zone de données Pico Keys : une liste chaînée, qui part de la fin de la zone."""

    def __init__(self, zone: bytes, word: int = 4, sector: int = SECTOR):
        self.zone, self.word, self.at = bytearray(zone), word, {}
        rom = len(zone) - (word + 4) - 4
        data = rom - 4 * sector - (word + 4)
        for start in (rom, data):
            above, base = start, self._int(start, word)
            while base:
                if not 0 < base < above:
                    raise DeviceError("La mémoire de cette carte n'a pas la forme attendue. Rien n'a été écrit.")
                fid = self._int(base + 2 * word, 2)
                if self._int(base + 2 * word + 2, 2) != 0xFFFF:  # les fichiers de plus de 64 Ko ne nous concernent pas
                    self.at[fid] = (base + 2 * word + 4, above)
                above, base = base, self._int(base, word)

    def _int(self, at: int, n: int) -> int:
        return int.from_bytes(self.zone[at:at + n], "little")

    def get(self, fid: int) -> bytes:
        if fid not in self.at:
            return b""
        at = self.at[fid][0]
        return bytes(self.zone[at:at + self._int(at - 2, 2)])

    def put(self, fid: int, data: bytes) -> None:
        at, end = self.at[fid]
        if at + len(data) > end:
            raise DeviceError("La place de la graine a été réutilisée par la clé. Rien n'a été écrit.")
        self.zone[at - 2:at + len(data)] = len(data).to_bytes(2, "little") + data


def _hkdf(key: bytes, salt: bytes, info: bytes) -> bytes:
    return HKDF(hashes.SHA256(), 32, salt, info).derive(key)


def rebuild(files: Files, chip_key: bytes, serial: bytes, pin: str, code: bytes) -> None:
    """Remplace, dans `files`, la graine verrouillée par l'enregistrement d'avant le verrou."""
    lost, stored = files.get(SEED_LOCKED), files.get(PIN)
    if not lost:
        raise DeviceError("Cette clé n'est pas verrouillée : il n'y a rien à réparer.")
    if len(lost) != 60 or len(stored) != 35 or stored[2] != 1:
        raise DeviceError("Les données de cette clé n'ont pas la forme attendue. Rien n'a été écrit.")
    salt = hashlib.sha256(serial).digest()
    root = _hkdf(chip_key, salt, b"DEVICE/ROOT\0")
    k = hmac.digest(root, hashlib.sha256(pin.encode()).digest()[:16], "sha256")
    if not hmac.compare_digest(_hkdf(k, salt, b"PIN/VERIFY"), stored[3:]):
        raise DeviceError("PIN incorrect. Cet essai n'est pas compté par la clé. Rien n'a été écrit.")
    old = Cipher(algorithms.ChaCha20(code, (1).to_bytes(4, "little") + lost[:12]), None).decryptor().update(lost[12:])
    nonce, body, tag = old[1:13], old[13:45], old[45:]  # il ne reste que 3 octets de l'étiquette
    kenc = _hkdf(root + _hkdf(k, salt, b"PIN/TOKEN"), salt, b"PIN/ENC2")
    wrapped = Cipher(algorithms.AES(kenc), modes.CTR(nonce + (2).to_bytes(4, "big"))).decryptor().update(body)
    again = AESGCM(kenc).encrypt(nonce, wrapped, salt)
    if old[0] != 3 or again[:32] != body or again[32:35] != tag:
        raise WrongCode("Le code gardé par PicoDesk n'est pas celui de cette clé. Rien n'a été écrit.")
    seed = Cipher(algorithms.AES(root), modes.CBC(salt[:16])).decryptor().update(wrapped)
    public = ec.derive_private_key(int.from_bytes(seed, "big"), ec.SECP256R1()).public_key()
    if x509.load_der_x509_certificate(files.get(CERT)).public_key() != public:
        raise DeviceError("La graine retrouvée ne correspond pas au certificat de la clé. Rien n'a été écrit.")
    files.put(SEED, old[:13] + again)
    files.put(SEED_LOCKED, b"")


def _match(recoveries: list[Path], files: Files, *chip) -> tuple[Path, str]:
    """Répare `files` avec le premier code qui convient, et rend son fichier et ses mots."""
    for path in recoveries:
        if code := pending.read(path):
            try:
                rebuild(files, *chip, code)
                return path, mnemonic.encode(code)
            except WrongCode:
                pass
    raise WrongCode("Aucun code gardé par PicoDesk n'est celui de cette clé. Rien n'a été écrit.")


def repair(recoveries: list[Path], port: str, platform: str, pin: str, passphrase: str, log: Callable[[str], None],
           progress: Callable[[int], None] = lambda p: None) -> Path:
    """Répare la carte en mode BOOT. Rend la copie faite avant l'écriture : `passphrase` la chiffre, avec le code du verrou dedans."""
    with espcard.board(port, platform, log, progress) as b:
        flash = b.read()
        zone = next(((at, n) for kind, at, n in espcard.partitions(flash) if kind == 0x40 and at + n <= len(flash)), None)
        if not zone:
            raise DeviceError("Cette carte ne contient pas de firmware Pico Keys. Rien n'a été écrit.")
        at, n = zone
        files = Files(flash[at:at + n])
        recovery, words = _match(recoveries, files, b.fuses(0x9C + 32 * 3, 32), b.fuses(0x44, 8), pin)
        # Tout est vérifié. La copie de la carte part sur le disque avant la première écriture.
        copy = recovery.with_name(time.strftime("avant-reparation-%Y%m%d-%H%M%S.picodesk-carte"))
        info = {"chip": platform, "mac": b.mac, "size": b.size, "saved": int(time.time()), "code": words}
        with open(copy, "xb") as f:
            f.write(espcard.seal(info, flash, passphrase))
            f.flush()
            os.fsync(f.fileno())
        if espcard.unseal(copy.read_bytes(), passphrase) != (info, flash):
            raise DeviceError("La copie de la carte est illisible sur ce disque. Rien n'a été écrit.")
        new = bytes(files.zone)
        # Le secteur qui rend la graine passe d'abord : une coupure entre deux laisse les deux enregistrements, jamais aucun.
        first = files.at[SEED][0] // SECTOR
        dirty = sorted((i for i in range(n // SECTOR) if new[i * SECTOR:][:SECTOR] != flash[at + i * SECTOR:][:SECTOR]), key=lambda i: i != first)
        for i in dirty:
            b.patch(at + i * SECTOR, new[i * SECTOR:(i + 1) * SECTOR])
        if b.read() != flash[:at] + new + flash[at + n:]:
            raise DeviceError(f"La carte relue n'est pas conforme. Une copie d'avant l'opération est ici : {copy}")
    recovery.unlink()  # la clé ne s'en sert plus ; la copie chiffrée le garde
    return copy
