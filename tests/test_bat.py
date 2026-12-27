"""Chaque fichier .bat a un numéro de version et une aide, et les affiche sans rien lancer."""
import re
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
pytestmark = pytest.mark.skipif(sys.platform != "win32", reason="Windows seulement")


def run(bat, *args):
    r = subprocess.run(["cmd", "/d", "/c", str(bat), *args], capture_output=True, stdin=subprocess.DEVNULL, timeout=20, cwd=ROOT.parent)
    return r.returncode, (r.stdout + r.stderr).decode("ascii", "replace")


@pytest.mark.parametrize("bat", sorted(ROOT.glob("*.bat")), ids=lambda p: p.name)
def test_help_and_version(bat):
    raw = bat.read_bytes()
    assert raw.isascii() and raw.count(b"\n") == raw.count(b"\r\n")  # accents et fins de ligne Unix trompent cmd.exe
    version = re.search(r'set "VERSION=(\d+\.\d+\.\d+)"', raw.decode())[1]
    for word in ("version", "-v", "--VERSION"):
        assert run(bat, word) == (0, f"{bat.name} {version}\r\n")
    code, text = run(bat, "help")
    assert code == 0 and text.startswith(f" {bat.name} {version}") and all(s in text for s in ("Utilite :", "Syntaxe :", "Commandes :", "help ", "version "))
    assert all(run(bat, word) == (0, text) for word in ("/?", "-h", "--help", "HELP"))


@pytest.mark.parametrize("name", ["PicoDesk.bat", "CreerExe.bat"])
def test_unknown_option(name):
    code, text = run(ROOT / name, "hlep")
    assert code == 2 and "Option inconnue : hlep" in text
