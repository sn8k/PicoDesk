"""Codes des verrous temporaires, gardés le temps d'une sauvegarde pour rouvrir la clé après une coupure.

Un fichier par sauvegarde, au nom de la clé, et jamais réécrit : perdre un de ces codes, c'est perdre la graine d'une clé restée verrouillée.
"""
from __future__ import annotations

import os
import re
import secrets
import subprocess
import sys
from pathlib import Path

from . import mnemonic
from .transport import DeviceError

OLD = "verrou-temporaire.txt"  # avant la 0.5.2 : un seul fichier, sans le nom de la clé
UNKNOWN = "inconnue"


def _name(serial: str) -> str:
    return re.sub(r"[^0-9a-z]", "", serial.lower())[:64] or UNKNOWN


def new(base: Path, serial: str = "") -> Path:
    """Fichier à créer pour la clé de ce numéro de série."""
    return base / "reprise" / f"verrou-{_name(serial)}-{secrets.token_hex(4)}.txt"


def write(path: Path, words: str) -> None:
    """Refuse d'écraser un fichier. Le dossier n'est ouvert qu'à l'utilisateur, aux administrateurs et au système."""
    folder = path.parent
    if not folder.exists():
        folder.parent.mkdir(parents=True, exist_ok=True)
        folder.mkdir(mode=0o700, exist_ok=True)
        if sys.platform == "win32":  # créé en mode administrateur, le dossier serait fermé à l'utilisateur lui-même
            user = f"{os.environ.get('USERDOMAIN', '.')}\\{os.environ.get('USERNAME', '')}"
            subprocess.run(["icacls", str(folder), "/grant", f"{user}:(OI)(CI)F"], capture_output=True, creationflags=subprocess.CREATE_NO_WINDOW)
    with open(os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w", encoding="utf-8") as f:
        f.write(words)
        f.flush()
        os.fsync(f.fileno())


def read(path: Path) -> bytes | None:
    """None si le fichier a disparu ou est abîmé : un autre peut convenir."""
    try:
        return mnemonic.decode(path.read_text("utf-8"))
    except (OSError, ValueError, DeviceError):
        return None


def found(base: Path, serial: str | None = None) -> list[Path]:
    """Codes gardés, sauf ceux qui portent le nom d'une autre clé que `serial`. Sans numéro de série, tous."""
    mine = _name(serial or "")
    out = [p for p in sorted((base / "reprise").glob("verrou-*.txt")) if mine == UNKNOWN or p.name.split("-")[1] in (mine, UNKNOWN)]
    out.sort(key=lambda p: p.name.split("-")[1] != mine)  # ceux de cette clé d'abord
    return out + [p for p in [base / OLD] if p.exists()]
