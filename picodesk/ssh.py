"""Clés SSH et signatures Git adossées à la clé FIDO, avec les outils OpenSSH déjà installés."""
from __future__ import annotations

import os
import re
import shutil
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path

from .transport import DeviceError

TYPES = {"Ed25519 (conseillé)": "ed25519-sk", "ECDSA P-256": "ecdsa-sk"}


def folder() -> Path:
    return Path(os.environ.get("PICODESK_SSH_DIR") or Path.home() / ".ssh")


@dataclass
class PublicKey:
    path: Path
    kind: str
    comment: str
    line: str


def keys() -> list[PublicKey]:
    out = []
    for p in sorted(folder().glob("*.pub")) if folder().is_dir() else []:
        try:
            parts = p.read_text("utf-8").strip().split(None, 2)
        except (OSError, UnicodeDecodeError):
            continue
        if len(parts) > 1 and parts[0].startswith("sk-"):
            out.append(PublicKey(p, "Ed25519" if "ed25519" in parts[0] else "ECDSA P-256", parts[2] if len(parts) > 2 else "", " ".join(parts)))
    return out


def keygen(kind: str, name: str, comment: str, resident: bool, pin: bool) -> list[str]:
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,40}", name):
        raise DeviceError("Nom : lettres sans accent, chiffres, point, tiret ou souligné.")
    if re.search(r'["%&|<>^\r\n]', comment):  # la commande passe par cmd.exe
        raise DeviceError("Le commentaire ne peut pas contenir de guillemet ni les signes % & | < > ^.")
    path = folder() / f"id_{TYPES[kind].replace('-', '_')}_{name}"
    if path.exists():
        raise DeviceError(f"Le fichier {path.name} existe déjà : choisissez un autre nom.")
    cmd = ["ssh-keygen", "-t", TYPES[kind], "-f", str(path), "-C", comment or name, "-O", f"application=ssh:{name}"]
    if resident:
        cmd += ["-O", "resident", "-O", f"user={name}"]
    if pin:
        cmd += ["-O", "verify-required"]
    return cmd


def recover() -> list[str]:
    """Retrouve sur un nouvel ordinateur les clés enregistrées dans la clé FIDO."""
    return ["ssh-keygen", "-K"]


def command_line(cmd: list[str]) -> str:
    """Commande pour cmd.exe : list2cmdline ne protège pas un nom de dossier comme « A&B »."""
    return " ".join(f'"{a}"' if re.search(r"[&|<>^()]", a) and " " not in a else subprocess.list2cmdline([a]) for a in cmd)


def in_terminal(cmd: list[str]) -> None:
    """ssh-keygen pose des questions (appui, PIN, phrase secrète) : il lui faut une vraie console."""
    if not shutil.which(cmd[0]):
        raise DeviceError("ssh-keygen est introuvable. Sous Windows, ajoutez le composant facultatif « Client OpenSSH ».")
    folder().mkdir(mode=0o700, exist_ok=True)
    if sys.platform != "win32":
        raise DeviceError("Copiez la commande et lancez-la dans un terminal.")
    subprocess.Popen(f'cmd /s /k "{command_line(cmd)}"', cwd=folder(), creationflags=subprocess.CREATE_NEW_CONSOLE)


def git_commands(key: PublicKey, everything: bool) -> list[list[str]]:
    base = ["git", "config", "--global"]
    out = [[*base, "gpg.format", "ssh"], [*base, "user.signingkey", key.path.as_posix()],
           [*base, "gpg.ssh.allowedSignersFile", (folder() / "allowed_signers").as_posix()]]
    return out + ([[*base, "commit.gpgsign", "true"], [*base, "tag.gpgsign", "true"]] if everything else [])


def setup_git(key: PublicKey, email: str, everything: bool) -> None:
    if not re.fullmatch(r"[^\s@,*?!]+@[^\s@,*?!]+", email):
        raise DeviceError("Indiquez l'adresse e-mail de vos commits.")
    if not shutil.which("git"):
        raise DeviceError("Git est introuvable sur cet ordinateur.")
    signers = folder() / "allowed_signers"
    line = f'{email} namespaces="git" ' + " ".join(key.line.split()[:2])
    old = signers.read_text("utf-8") if signers.exists() else ""
    if line not in old.splitlines():
        signers.write_text(old + ("\n" if old and not old.endswith("\n") else "") + line + "\n", "utf-8", newline="\n")
    for cmd in git_commands(key, everything):
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=20, stdin=subprocess.DEVNULL,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        if r.returncode:
            raise DeviceError(f"Git a refusé un réglage : {r.stderr.strip()}")


def host_entry(key: PublicKey, host: str, user: str) -> str:
    return (f"Host {host}\n    HostName {host}\n    User {user}\n    IdentityFile \"{key.path.with_suffix('').as_posix()}\"\n"
            "    IdentitiesOnly yes\n")
