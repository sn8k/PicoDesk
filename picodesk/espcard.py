"""Cartes ESP32 en mode BOOT : contrôle de la puce, installation, copie intégrale chiffrée et restauration."""
from __future__ import annotations

import hashlib
import json
import os
import time
import zlib
from contextlib import contextmanager
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable

from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import padding, rsa, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .enroll import derive
from .transport import DeviceError

MAGIC = b"PICODESK-CARTE-1\n"
TABLE = 0x8000
MAX_FLASH = 128 << 20  # la plus grande mémoire que connaît esptool
Log = Callable[[str], None]
Progress = Callable[[int], None]


def check_image(raw: bytes, platform: str) -> None:
    if len(raw) < TABLE + 0x20 or raw[0] != 0xE9 or raw[TABLE:TABLE + 2] != b"\xaa\x50":
        raise DeviceError("Ce fichier n'est pas une image ESP32 complète (chargeur et table de partitions).")
    chip = {2: "ESP32-S2", 9: "ESP32-S3"}.get(int.from_bytes(raw[12:14], "little"), "autre puce")
    if chip != platform:
        raise DeviceError(f"Ce firmware vise un {chip}, mais la carte est un {platform}.")


def partitions(raw: bytes) -> list[tuple[int, int, int]]:
    """(type, adresse, taille) de chaque partition."""
    out = []
    for i in range(TABLE, TABLE + 0xC00, 32):
        if raw[i:i + 2] != b"\xaa\x50":
            break
        out.append((raw[i + 2], int.from_bytes(raw[i + 4:i + 8], "little"), int.from_bytes(raw[i + 8:i + 12], "little")))
    return out


def _signed(block: bytes, digest: bytes) -> bool:
    """Vérifie un bloc de signature comme la puce : RSA-3072 PSS, seul type que lisent l'ESP32-S2 et l'ESP32-S3. Les nombres y sont petit-boutistes."""
    if len(block) != 1216 or block[:2] != b"\xe7\x02" or block[4:36] != digest or zlib.crc32(block[:1196]) != int.from_bytes(block[1196:1200], "little"):
        return False
    n, e = int.from_bytes(block[36:420], "little"), int.from_bytes(block[420:424], "little")
    try:
        rsa.RSAPublicNumbers(e, n).public_key().verify(block[812:1196][::-1], digest, padding.PSS(padding.MGF1(hashes.SHA256()), 32), utils.Prehashed(hashes.SHA256()))
    except (InvalidSignature, ValueError):
        return False
    return True


def signers(part: bytes) -> set[bytes]:
    """Empreintes des clés qui ont signé cette partie d'image (Secure Boot V2). Une partie modifiée après signature n'en a aucune."""
    for o in range(0x1000, len(part), 0x1000):
        blocks = [part[b:b + 1216] for b in range(o, o + 3 * 1216, 1216)]
        if any(b[:1] == b"\xe7" for b in blocks):
            digest = hashlib.sha256(part[:o]).digest()
            if keys := {hashlib.sha256(b[36:812]).digest() for b in blocks if _signed(b, digest)}:
                return keys
    return set()


def trusted(raw: bytes, digests: set[bytes]) -> bool:
    """Vrai si une puce verrouillée sur ces empreintes acceptera le chargeur et l'application."""
    apps = [raw[a:a + n] for t, a, n in partitions(raw) if t == 0 and a < len(raw)]
    return bool(apps) and all(signers(p) & digests for p in (raw[:TABLE], *apps))


def _relay(log: Log, progress: Progress):
    """Journal d'esptool rendu à PicoDesk, au lieu d'une console qui n'existe pas dans l'exécutable."""
    from esptool.logger import TemplateLogger

    class Relay(TemplateLogger):
        def print(self, *args, **kwargs):
            for line in " ".join(map(str, args)).splitlines():
                if line.strip():
                    log(line.rstrip())

        note = warning = error = print

        def stage(self, finish=False):
            pass

        def progress_bar(self, cur_iter, total_iters, prefix="", suffix="", bar_length=30):
            progress(cur_iter * 100 // max(total_iters, 1))

        def set_verbosity(self, verbosity):
            pass
    return Relay()


def _fuses(esp, at: int, n: int) -> bytes:
    return b"".join(esp.read_reg(esp.EFUSE_BASE + at + i).to_bytes(4, "little") for i in range(0, n, 4))


@dataclass
class Board:
    """Carte ouverte, dont l'état a été lu avant toute écriture."""
    esp: Any
    platform: str
    mac: str
    size: int
    secure_boot: bool
    digests: set[bytes]

    def check(self, raw: bytes, patched: bool = False) -> None:
        """Refuse, avant d'écrire, une image que cette carte ne pourrait pas faire démarrer."""
        end = max([len(raw), *(a + n for _, a, n in partitions(raw))])
        if end > self.size:
            raise DeviceError(f"Ce firmware demande {end / (1 << 20):.0f} Mo de mémoire, mais la carte n'en a que {self.size >> 20}. Rien n'a été écrit.")
        if self.secure_boot and (patched or not trusted(raw, self.digests)):
            raise DeviceError("Le démarrage sécurisé est actif sur cette carte, et ce firmware n'est pas signé par la clé qu'elle attend : elle ne démarrerait "
                              "plus. Rien n'a été écrit.")

    def write(self, raw: bytes, wipe: bool) -> None:
        from esptool.cmds import write_flash
        write_flash(self.esp, [(0, raw)], erase_all=wipe)

    def read(self) -> bytes:
        from esptool.cmds import read_flash
        return read_flash(self.esp, 0, self.size)

    def patch(self, at: int, data: bytes) -> None:
        """Réécrit quelques secteurs entiers, sans toucher au reste."""
        from esptool.cmds import write_flash
        write_flash(self.esp, [(at, data)])

    def fuses(self, at: int, n: int) -> bytes:
        return _fuses(self.esp, at, n)


@contextmanager
def board(port: str, platform: str, log: Log = lambda s: None, progress: Progress = lambda p: None, stay: bool = False):
    """Ouvre la carte en une seule connexion. `stay` la laisse en mode BOOT à la fin."""
    from esptool.cmds import attach_flash, connect_esp, detect_flash_size, reset_chip, run_stub
    from esptool.logger import EspLog, log as tool_log
    from esptool.util import FatalError, flash_size_bytes
    old, esp, ready = EspLog.instance, None, False
    tool_log.set_logger(_relay(log, progress))
    try:
        esp = connect_esp(port, platform.lower().replace("-", ""))
        info = esp.get_security_info()
        flags = info["parsed_flags"]
        if esp.secure_download_mode or bin(info["flash_crypt_cnt"]).count("1") % 2:
            raise DeviceError("La mémoire de cette carte est chiffrée ou verrouillée par sa puce. PicoDesk ne sait pas la gérer. Rien n'a été écrit.")
        digests = set()
        for i, purpose in enumerate(info["key_purposes"][:6]):
            if purpose in (9, 10, 11) and not flags[f"SECURE_BOOT_KEY_REVOKE{purpose - 9}"]:
                digests.add(_fuses(esp, 0x9C + 32 * i, 32))
        mac = bytes(esp.read_mac("BASE_MAC")).hex(":")
        esp = run_stub(esp)
        if "://" not in port and not (esp.uses_usb_jtag_serial() or esp.uses_usb_otg()):
            esp.change_baud(460800)  # carte reliée par un convertisseur série, trop lent sinon
        attach_flash(esp)
        size = flash_size_bytes(detect_flash_size(esp))
        if not size:
            raise DeviceError("La taille de la mémoire de cette carte est inconnue. Rien n'a été écrit.")
        ready = True
        yield Board(esp, platform, mac, size, flags["SECURE_BOOT_EN"], digests)
        reset_chip(esp, "no-reset" if stay else "hard-reset")
    except (FatalError, OSError) as e:
        log(f"Erreur : {e}")
        raise DeviceError("L'échange avec la carte s'est interrompu. Remettez-la en mode BOOT et recommencez l'opération : tant qu'elle n'est pas terminée, la carte "
                          "peut ne pas démarrer." if ready and not stay else
                          "La carte n'a pas répondu jusqu'au bout. Rien n'a été écrit. Est-elle bien en mode BOOT, et sur ce port ?") from e
    finally:
        EspLog.instance = old
        if esp is not None:
            try:
                esp._port.close()
            except Exception:
                pass


def install(path: Path, port: str, platform: str, wipe: bool, log: Log, progress: Progress = lambda p: None, patched: bool = False) -> None:
    raw = path.read_bytes()
    check_image(raw, platform)
    with board(port, platform, log, progress) as b:
        b.check(raw, patched)
        b.write(raw, wipe)


# --- copie intégrale ------------------------------------------------------------------
def seal(info: dict, flash: bytes, passphrase: str) -> bytes:
    salt, nonce = os.urandom(16), os.urandom(12)
    head = MAGIC + salt + nonce
    return head + AESGCM(derive(passphrase, salt)).encrypt(nonce, json.dumps(info).encode() + b"\n" + zlib.compress(flash), head)


def unseal(blob: bytes, passphrase: str) -> tuple[dict, bytes]:
    n = len(MAGIC)
    if not blob.startswith(MAGIC):
        raise DeviceError("Ce fichier n'est pas une copie de carte faite par PicoDesk.")
    try:
        plain = AESGCM(derive(passphrase, blob[n:n + 16])).decrypt(blob[n + 16:n + 28], blob[n + 28:], blob[:n + 28])
    except (InvalidTag, ValueError) as e:
        raise DeviceError("Phrase secrète incorrecte, ou copie abîmée.") from e
    head, _, body = plain.partition(b"\n")
    unzip = zlib.decompressobj()
    try:
        info = json.loads(head)
        size = info["size"]
        # Le contenu doit avoir exactement la taille annoncée : quelques Ko peuvent sinon se décompresser en plusieurs Go.
        flash = unzip.decompress(body, size + 1) if type(size) is int and 0 < size <= MAX_FLASH else b""
    except (ValueError, KeyError, TypeError, zlib.error) as e:
        raise DeviceError("Cette copie de carte est abîmée. Rien n'a été écrit.") from e
    if not flash or len(flash) != size or not unzip.eof:
        raise DeviceError("Le contenu de cette copie n'a pas la taille annoncée. Rien n'a été écrit.")
    return info, flash


def backup(path: Path, port: str, platform: str, passphrase: str, log: Log, progress: Progress = lambda p: None) -> None:
    """Le contenu lu n'est jamais écrit en clair sur le disque."""
    with board(port, platform, log, progress, stay=True) as b:
        flash = b.read()
    info = {"chip": platform, "mac": b.mac, "size": b.size, "saved": int(time.time())}
    tmp = path.with_name(path.name + ".tmp")
    try:
        tmp.write_bytes(seal(info, flash, passphrase))
        if unseal(tmp.read_bytes(), passphrase) != (info, flash):
            raise DeviceError("La copie relue ne correspond pas à la carte. Elle n'a pas été gardée.")
        tmp.replace(path)
    finally:
        tmp.unlink(missing_ok=True)


def restore(path: Path, port: str, platform: str, passphrase: str, log: Log, progress: Progress = lambda p: None) -> dict:
    """Rend la description rangée dans la copie."""
    if path.stat().st_size > MAX_FLASH + (1 << 20):
        raise DeviceError("Ce fichier est trop gros pour être une copie de carte. Rien n'a été écrit.")
    info, flash = unseal(path.read_bytes(), passphrase)
    if info["chip"] != platform:
        raise DeviceError(f"Cette copie vient d'un {info['chip']}, mais la carte choisie est un {platform}.")
    with board(port, platform, log, progress) as b:
        if (b.mac, b.size) != (info["mac"], info["size"]):
            raise DeviceError("Cette copie vient d'une autre carte. Ses données sont liées à la puce d'origine et seraient illisibles ici. Rien n'a été écrit.")
        if b.secure_boot and not trusted(flash, b.digests):
            raise DeviceError("Le démarrage sécurisé a été activé depuis cette copie, qui n'est pas signée : la carte ne démarrerait plus. Rien n'a été écrit.")
        b.write(flash, False)
    return info
