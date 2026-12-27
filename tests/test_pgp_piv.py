import re
import shutil
import subprocess

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from yubikit.core.smartcard import ApduError
from yubikit.openpgp import KEY_REF, PIN_POLICY, UIF

from picodesk.pgp import Pgp
from picodesk.transport import DeviceError

FIRMWARE = "pgp"
USER, ADMIN = "123456", "12345678"


def _posix(path):
    """gpg de Git attend /c/… et non C:/…"""
    s = path.as_posix()
    return f"/{s[0].lower()}{s[2:]}" if s[1:2] == ":" else s


def _gpg():
    return shutil.which("gpg") or shutil.which("gpg", path=r"C:\Program Files\Git\usr\bin")


@pytest.mark.parametrize("algos", [("Ed25519", "X25519", "Ed25519"), ("P-256", "P-256", "P-256"), ("RSA 2048", "RSA 2048", "RSA 2048")])
def test_generate_export(card, algos, tmp_path):
    p = Pgp(card)
    p.s.verify_admin(ADMIN)
    for ref, a in zip((KEY_REF.SIG, KEY_REF.DEC, KEY_REF.AUT), algos):
        p.generate(ref, a)
    st = p.status()
    assert [k.algorithm for k in st.slots] == list(algos) and all(k.present and k.created for k in st.slots)
    asc = p.export([KEY_REF.SIG, KEY_REF.DEC, KEY_REF.AUT], "Test <test@example.org>", USER)
    gpg = _gpg()
    if not gpg:
        pytest.skip("gpg absent")
    f = tmp_path / "k.asc"
    f.write_text(asc)
    env = {"GNUPGHOME": _posix(tmp_path), "PATH": r"C:\Program Files\Git\usr\bin", "SYSTEMROOT": r"C:\Windows"}
    out = subprocess.run([gpg, "--batch", "--import", _posix(f)], capture_output=True, text=True, env=env)
    assert "imported: 1" in out.stderr, out.stderr
    out = subprocess.run([gpg, "--batch", "--with-colons", "--fingerprint", "--fingerprint", "--check-sigs"], capture_output=True, text=True, env=env)
    assert re.findall(r"^fpr:+([0-9A-F]{40}):", out.stdout, re.M)[:3] == [k.fingerprint for k in st.slots]
    assert len(re.findall(r"^sig:!", out.stdout, re.M)) == 3, out.stdout


def test_settings(card):
    p = Pgp(card)
    p.s.verify_admin(ADMIN)
    for k, v in (("name", "Dupont<<Jean"), ("lang", "fr"), ("url", "https://example.org/k.asc"), ("login", "jean")):
        p.set_field(k, v)
    st = p.status()
    assert (st.name, st.lang, st.url, st.login) == ("Dupont Jean", "fr", "https://example.org/k.asc", "jean")
    p.s.set_signature_pin_policy(PIN_POLICY.ONCE)
    assert not p.status().pin_each_sign
    p.s.set_uif(KEY_REF.SIG, UIF.ON)
    assert p.status().slots[0].touch
    p.s.set_uif(KEY_REF.SIG, UIF.OFF)
    p.s.change_pin(USER, "654321")
    p.s.verify_admin(ADMIN)
    p.s.reset_pin(USER)
    p.s.verify_pin(USER)


def test_piv(card):
    from yubikit.piv import (DEFAULT_MANAGEMENT_KEY, KEY_TYPE, PIN_POLICY, SLOT, TOUCH_POLICY, PivSession)
    s = PivSession(card)
    s.authenticate(DEFAULT_MANAGEMENT_KEY)
    s.generate_key(SLOT.AUTHENTICATION, KEY_TYPE.ECCP256, PIN_POLICY.ONCE, TOUCH_POLICY.NEVER)
    md = s.get_slot_metadata(SLOT.AUTHENTICATION)
    assert md.generated and md.key_type == KEY_TYPE.ECCP256
    s.verify_pin(USER)
    sig = s.sign(SLOT.AUTHENTICATION, KEY_TYPE.ECCP256, b"m", hashes.SHA256())
    md.public_key.verify(sig, b"m", ec.ECDSA(hashes.SHA256()))
    k = ec.generate_private_key(ec.SECP384R1())
    s.put_key(SLOT.SIGNATURE, k, PIN_POLICY.ALWAYS, TOUCH_POLICY.NEVER)
    assert not s.get_slot_metadata(SLOT.SIGNATURE).generated
    s.move_key(SLOT.SIGNATURE, SLOT.RETIRED1)
    assert s.get_slot_metadata(SLOT.RETIRED1).public_key == k.public_key()
    with pytest.raises(ApduError):
        s.get_slot_metadata(SLOT.SIGNATURE)
    s.delete_key(SLOT.RETIRED1)
    from picodesk.ui.pgp_pages import attestation_certificate
    s.generate_key(SLOT.SIGNATURE, KEY_TYPE.ECCP256)
    s.attest_key(SLOT.SIGNATURE).verify_directly_issued_by(attestation_certificate(s))
    assert s.get_pin_metadata().default_value


def test_pgp_reset(card):
    p = Pgp(card)
    p.wipe(ADMIN)
    p = Pgp(card)
    assert not any(k.present for k in p.status().slots)
    p.s.verify_pin(USER)  # les PIN d'usine doivent servir aussitôt
    p.s.verify_admin(ADMIN)


@pytest.mark.parametrize("name", ["ed25519", "rsa2048", "nistp256"])
def test_import_gnupg_keys(card, name):
    from pathlib import Path

    from picodesk import pgpkeys
    from picodesk.pgp import REFS
    keys, _ = pgpkeys.load((Path(__file__).parent / "data" / f"{name}.asc").read_bytes(), "secret")
    p = Pgp(card)
    p.wipe("12345678")
    p = Pgp(card)
    p.s.verify_admin("12345678")
    for (ref, _), k in zip(REFS, keys):
        p.import_key(ref, k)
        assert p.s.get_public_key(ref) == k.key.public_key()
    assert [s.fingerprint for s in p.status().slots] == [k.fingerprint.hex().upper() for k in keys]
    assert "PGP PUBLIC KEY" in p.export([r for r, _ in REFS], "Alice", "123456")


def test_without_admin(card):
    p = Pgp(card)
    p.wipe("12345678")
    p = Pgp(card)
    p.remove_admin("12345678")
    p.s.change_pin("123456", "motdepasse")
    p = Pgp(card)
    p.s.verify_pin("motdepasse")
    p.set_field("name", "Alice")  # le PIN utilisateur administre
    p.s.change_admin("motdepasse", "autrecode")
    p = Pgp(card)
    p.s.verify_pin("motdepasse")
    with pytest.raises(Exception):
        p.set_field("name", "Bob")
    p.wipe("autrecode")
    p = Pgp(card)
    p.s.verify_pin("123456")
    p.s.verify_admin("12345678")
    assert not p.status().name and p.status().retries[::2] == (3, 3)


def test_vault_without_enrollment(card):
    from picodesk.appvault import AppVault
    p = Pgp(card)
    p.s.verify_admin("12345678")
    v = AppVault(card)
    assert v.status()["id"] is None and v.status()["label"] == ""
    with pytest.raises(DeviceError, match="rattachée"):
        v.export("openpgp", {1: "Signature"}, "00")


def test_failed_generation_is_repeated(card, monkeypatch):
    p, real, calls = Pgp(card), type(Pgp(card).s).generate_ec_key, []
    p.s.verify_admin(ADMIN)

    def flaky(self, ref, curve):
        calls.append(ref)
        if len(calls) == 1:
            raise ApduError(b"", 0x6400)
        return real(self, ref, curve)
    monkeypatch.setattr(type(p.s), "generate_ec_key", flaky)
    p.generate(KEY_REF.SIG, "Ed25519")
    assert len(calls) == 2 and p.status().slots[0].present
