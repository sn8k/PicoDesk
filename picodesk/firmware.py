"""Mises à jour : versions publiées sur GitHub, copie UF2 (RP2040/RP2350)."""
from __future__ import annotations

import hashlib
import json
import os
import re
import shutil
import string
import struct
import sys
import time
import urllib.request
from dataclasses import dataclass
from pathlib import Path
from typing import Callable

from .transport import DeviceError

REPOS = {"Pico FIDO": "pico-fido", "Pico HSM": "pico-hsm", "Pico OpenPGP": "pico-openpgp"}
PLATFORMS = {"RP2040": ("_pico-", "_pico."), "RP2350": ("_pico2-", "_pico2."),
             "ESP32-S2": ("esp32-s2", "esp32s2"), "ESP32-S3": ("esp32-s3", "esp32s3")}
UF2_MAGIC = b"UF2\n\x57\x51\x5D\x9E"
FAMILIES = {0xE48BFF56: "RP2040", 0xE48BFF57: "RP2350", 0xE48BFF59: "RP2350", 0xE48BFF5A: "RP2350", 0xE48BFF5B: "RP2350"}


@dataclass
class Asset:
    version: str
    name: str
    url: str
    size: int
    sha256: str
    stable: bool
    date: str

    def __str__(self) -> str:
        return f"{self.version} · {self.name}" + ("" if self.stable else "  (préversion)")


def _get(url: str):
    if not url.startswith("https://"):
        raise DeviceError("Adresse de téléchargement refusée (HTTPS exigé).")
    return urllib.request.urlopen(urllib.request.Request(url, headers={"User-Agent": "PicoDesk"}), timeout=20)


def releases(product: str, platform: str) -> list[Asset]:
    try:
        with _get(f"https://api.github.com/repos/polhenarejos/{REPOS[product]}/releases?per_page=15") as r:
            data = json.load(r)
    except (OSError, ValueError) as e:
        raise DeviceError(f"Liste des versions inaccessible : {e}") from e
    out = []
    for rel in data:
        for a in rel["assets"]:
            if any(p in a["name"] for p in PLATFORMS[platform]):
                digest = a.get("digest") or ""
                out.append(Asset(rel["name"] or rel["tag_name"], a["name"], a["browser_download_url"], a["size"],
                                 digest.removeprefix("sha256:"), not rel["prerelease"], a["updated_at"][:10]))
    return sorted(out, key=lambda a: (not a.stable, [-int(x) for x in re.findall(r"\d+", a.version)] or [0]))


def download(asset: Asset, folder: Path, progress: Callable[[int], None] = lambda p: None) -> Path:
    if not re.fullmatch(r"[0-9a-f]{64}", asset.sha256):
        raise DeviceError("GitHub ne donne pas d'empreinte SHA-256 pour ce fichier : PicoDesk ne peut pas le vérifier et ne l'installe pas. Choisissez une autre version.")
    folder.mkdir(parents=True, exist_ok=True)
    path = folder / Path(asset.name).name
    h, done = hashlib.sha256(), 0
    try:
        with _get(asset.url) as r, open(path, "wb") as f:
            while chunk := r.read(65536):
                f.write(chunk)
                h.update(chunk)
                done += len(chunk)
                progress(done * 100 // max(asset.size, 1))
    except OSError as e:
        path.unlink(missing_ok=True)
        raise DeviceError(f"Téléchargement interrompu : {e}") from e
    if done != asset.size:
        path.unlink()
        raise DeviceError(f"Téléchargement incomplet ({done} octets sur {asset.size}) : le fichier a été supprimé. Recommencez.")
    if h.hexdigest() != asset.sha256:
        path.unlink()
        raise DeviceError("Le fichier téléchargé ne correspond pas à son empreinte SHA-256 : il a été supprimé.")
    return path


# --- RP2040 / RP2350 --------------------------------------------------------------
def bootsel_drives() -> list[tuple[Path, str]]:
    """Lecteurs USB du chargeur BOOTSEL : (racine, puce)."""
    if sys.platform == "win32":
        import ctypes
        mask = ctypes.windll.kernel32.GetLogicalDrives()
        roots = [Path(f"{c}:\\") for i, c in enumerate(string.ascii_uppercase) if mask >> i & 1
                 and ctypes.windll.kernel32.GetDriveTypeW(f"{c}:\\") == 2]
    else:
        roots = [p for base in ("/media", "/run/media", "/Volumes") if os.path.isdir(base)
                 for p in [*Path(base).glob("*"), *Path(base).glob("*/*")]]
    out = []
    for root in roots:
        try:
            info = (root / "INFO_UF2.TXT").read_text("ascii", "replace")
        except OSError:
            continue
        out.append((root, "RP2350" if "RP2350" in info else "RP2040"))
    return out


def uf2_platform(path: Path) -> str:
    with open(path, "rb") as f:
        while len(block := f.read(512)) == 512:
            if block[:8] != UF2_MAGIC:
                raise DeviceError("Ce fichier n'est pas un firmware UF2 valide.")
            family = int.from_bytes(block[28:32], "little")
            if family in FAMILIES:
                return FAMILIES[family]
    raise DeviceError("Ce fichier UF2 ne vise ni un RP2040 ni un RP2350.")


def flash_uf2(path: Path, drive: Path, platform: str) -> None:
    target = uf2_platform(path)
    if target != platform:
        raise DeviceError(f"Ce firmware vise un {target}, mais la carte est un {platform}.")
    if (drive, platform) not in bootsel_drives():  # la liste a pu changer depuis le choix, ou contenir une carte d'un autre type
        raise DeviceError(f"Le lecteur {drive} n'est pas un {platform} en mode BOOTSEL. Rien n'a été écrit.")
    try:
        shutil.copyfile(path, drive / path.name)
    except OSError as e:
        # La carte redémarre dès le dernier bloc reçu : le lecteur peut disparaître pendant la fermeture.
        if drive.exists():
            raise DeviceError(f"Copie impossible : {e}") from e


def _blank(family: int, size: int, progress: Callable[[int], None], first: int, total: int):
    """UF2 qui remplit la flash de 0xFF : le chargeur efface chaque secteur avant de l'écrire."""
    n = size // 256
    for i in range(n):
        yield struct.pack("<8I", 0x0A324655, 0x9E5D5157, 0x2000, 0x10000000 + i * 256, 256, i, n, family) + b"\xff" * 256 + bytes(220) + b"\x30\x6f\xb1\x0a"
        if not i % 256:
            progress((first + i) * 100 // total)


def _until(test: Callable[[], bool], seconds: float) -> bool:
    end = time.monotonic() + seconds
    while not test():
        if time.monotonic() > end:
            return False
        time.sleep(0.1)
    return True


def wipe_uf2(drive: Path, platform: str, size: int, progress: Callable[[int], None] = lambda p: None) -> None:
    """Efface la flash d'un RP2040 ou d'un RP2350 en mode BOOTSEL.

    La table de partitions de Pico Keys interdit au chargeur du RP2350 d'écrire dans la zone de données. On efface donc d'abord
    le début de la flash, où est cette table ; la carte redémarre sans elle, et on efface alors tout.
    La carte ne redémarre que si chaque bloc a été écrit, et revient alors seule en mode BOOTSEL : c'est la preuve de la réussite.
    """
    family = {"RP2040": 0xE48BFF56, "RP2350": 0xE48BFF57}[platform]  # 57 : adresses absolues, sans passer par les partitions
    steps = [size] if platform == "RP2040" else [0x10000, size]
    total, done = sum(steps) // 256, 0
    unsure = "La carte n'a pas confirmé l'effacement : considérez que ses données sont encore là. Remettez-la en mode BOOTSEL, puis recommencez."
    for n in steps:
        sent = False
        try:
            with open(drive / "EFFACER.UF2", "wb") as f:
                for block in _blank(family, n, progress, done, total):
                    f.write(block)
                f.flush()
                sent = True
                os.fsync(f.fileno())
        except OSError as e:
            if not sent:  # ensuite, la carte redémarre et le lecteur peut disparaître avant la fermeture du fichier
                raise DeviceError(f"Effacement interrompu ({e}). {unsure}") from e
        if not _until(lambda: not (drive / "INFO_UF2.TXT").exists(), 60):
            raise DeviceError(unsure)
        back: list[Path] = []
        if not _until(lambda: bool(back.extend(r for r, chip in bootsel_drives() if chip == platform) or back), 30):
            raise DeviceError(unsure)
        if len(back) > 1:
            raise DeviceError("Plusieurs cartes sont en mode BOOTSEL : n'en laissez qu'une, puis recommencez.")
        drive = back[0]
        done += n // 256
    progress(100)


def with_authority(path: Path, platform: str, passphrase: str) -> Path:
    """Copie de l'image où l'autorité personnelle remplace celle de Pico Keys."""
    from .authority import Authority, patch_esp
    from .espcard import check_image
    a = Authority.load()
    if a is None:
        raise DeviceError("Créez d'abord votre autorité, page Rattachement Vault.")
    a.unseal(passphrase)  # un certificat substitué dans le fichier ne doit pas finir dans une clé
    raw = path.read_bytes()
    check_image(raw, platform)
    out = path.with_name(f"{path.stem}-autorite.bin")
    out.write_bytes(patch_esp(raw, a.der))
    return out


# --- ESP32 --------------------------------------------------------------------------
def serial_ports() -> list[tuple[str, str]]:
    try:
        from serial.tools.list_ports import comports
    except ImportError:
        return []
    return [(p.device, p.description) for p in comports()]
