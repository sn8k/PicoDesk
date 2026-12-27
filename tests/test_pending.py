"""Codes gardés pendant une sauvegarde : jamais écrasés, jamais mélangés entre deux clés, lisibles par l'utilisateur seul."""
import os
import subprocess
import sys

import pytest

from picodesk import mnemonic, pending

A, B = "aabb01", "AABB02"


def test_one_file_per_backup(tmp_path):
    base, words = tmp_path / "data", mnemonic.encode(bytes(32))
    first, again, other = pending.new(base, A), pending.new(base, A), pending.new(base, B)
    for p in (first, again, other):
        pending.write(p, words)
    with pytest.raises(FileExistsError):
        pending.write(first, "autre")
    assert pending.read(first) == bytes(32)
    assert set(pending.found(base, A)) == {first, again} and pending.found(base, B.lower()) == [other]
    assert set(pending.found(base)) == {first, again, other}  # clé sans numéro de série, ou carte en mode BOOT

    unnamed, old = pending.new(base), base / pending.OLD
    pending.write(unnamed, "abîmé")
    old.write_text(words, "utf-8")
    assert pending.found(base, B) == [other, unnamed, old] and pending.read(unnamed) is None and pending.read(base / "absent") is None
    assert pending.new(base, "../../x").parent == base / "reprise"


def test_nobody_else_can_read(tmp_path):
    shared = tmp_path / "data"
    shared.mkdir()
    if sys.platform == "win32":
        subprocess.run(["icacls", str(shared), "/grant", "*S-1-1-0:(OI)(CI)R"], check=True, capture_output=True)  # « Tout le monde », hérité
    p = pending.new(shared, A)
    pending.write(p, "x")
    if sys.platform != "win32":
        assert p.stat().st_mode & 0o77 == 0 and p.parent.stat().st_mode & 0o77 == 0
        return
    if sys.version_info < (3, 13):
        pytest.skip("Python n'applique ces droits que depuis ses versions récentes")
    out = subprocess.run(["powershell", "-NoProfile", "-Command", "(Get-Acl -LiteralPath $env:F).Access.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value"],
                         env=os.environ | {"F": str(p)}, capture_output=True, text=True, timeout=30, check=True).stdout.split()
    me = subprocess.run(["whoami", "/user", "/fo", "csv", "/nh"], capture_output=True, text=True, timeout=30, check=True).stdout.strip().split('"')[3]
    assert me in out and set(out) <= {"S-1-5-18", "S-1-5-32-544", "S-1-3-4", me} and p.read_text() == "x"  # système, administrateurs, propriétaire
