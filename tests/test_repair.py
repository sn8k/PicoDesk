"""Réparation d'une clé verrouillée par le défaut de Pico FIDO d'avant la version 8.4."""
import contextlib
import datetime
import hashlib
import hmac
import os
import subprocess

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305
from fido2.ctap import CtapError
from test_espcard import CHIP, PHRASE, card, make, quiet  # noqa: F401

from picodesk import espcard, fido, mnemonic, repair
from picodesk.fido import Fido
from picodesk.transport import Card, DeviceError, Endpoint, LinkLost

PIN = "1234é6"
SERIAL, KEY = bytes(range(1, 9)), hashlib.sha256(b"puce").digest()


def zone(files: dict[int, bytes], size=0x80000, word=4, sector=0x1000) -> bytes:
    """Écrit une zone de données comme le fait le firmware."""
    z, above = bytearray(b"\xff" * size), size - (word + 4) - 4 - 4 * sector - (word + 4)
    for start in (size - (word + 4) - 4, above):
        z[start:start + 2 * word + 4] = bytes(2 * word + 4)
    for fid, data in files.items():
        base = above - 2 * word - 4 - len(data)
        z[base:above] = bytes(word) + above.to_bytes(word, "little") + fid.to_bytes(2, "little") + len(data).to_bytes(2, "little") + data
        z[above:above + word] = base.to_bytes(word, "little")
        above = base
    return bytes(z)


def broken():
    """(zone d'avant le verrou, zone abîmée par le verrou, code du verrou)"""
    salt = hashlib.sha256(SERIAL).digest()
    root = repair._hkdf(KEY, salt, b"DEVICE/ROOT\0")
    k = hmac.digest(root, hashlib.sha256(PIN.encode()).digest()[:16], "sha256")
    seed = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([])
    now = datetime.datetime(2026, 1, 1)
    cert = x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(seed.public_key()).serial_number(1).not_valid_before(now).not_valid_after(
        now + datetime.timedelta(9)).sign(seed, hashes.SHA256()).public_bytes(serialization.Encoding.DER)
    wrapped = Cipher(algorithms.AES(root), modes.CBC(salt[:16])).encryptor().update(seed.private_numbers().private_value.to_bytes(32, "big"))
    nonce, lock, code = os.urandom(12), os.urandom(12), os.urandom(32)
    record = b"\x03" + nonce + AESGCM(repair._hkdf(root + repair._hkdf(k, salt, b"PIN/TOKEN"), salt, b"PIN/ENC2")).encrypt(nonce, wrapped, salt)
    pin = bytes([8, len(PIN), 1]) + repair._hkdf(k, salt, b"PIN/VERIFY")
    good = {1: b"autre", repair.CERT: cert, repair.SEED: record, 0xCF00: os.urandom(9000), repair.PIN: pin}
    z = repair.Files(zone(good | {repair.SEED_LOCKED: b""}))
    before = bytes(z.zone)
    z = repair.Files(zone(good | {repair.SEED_LOCKED: (lock + ChaCha20Poly1305(code).encrypt(lock, record, None))[:60]}))
    z.put(repair.SEED, bytes(61))
    z.put(repair.SEED, b"")
    return before, bytes(z.zone), code


def test_rebuild_and_refusals():
    before, bad, code = broken()

    def refused(why, chip=KEY, pin=PIN, code=code, zone=bad):
        f = repair.Files(zone)
        with pytest.raises(DeviceError, match=why):
            repair.rebuild(f, chip, SERIAL, pin, code)
        assert f.zone == zone
    refused("PIN incorrect", pin="000000")
    refused("PIN incorrect", chip=bytes(32))
    refused("n'est pas celui", code=bytes(32))
    refused("rien à réparer", zone=before)
    f = repair.Files(bad)
    repair.rebuild(f, KEY, SERIAL, PIN, code)
    old = repair.Files(before)
    assert all(f.get(i) == old.get(i) for i in old.at) and f.get(repair.SEED_LOCKED) == b""
    repaired = bytes(f.zone)
    refused("rien à réparer", zone=repaired)


def test_repair_on_board(card, tmp_path):  # noqa: F811
    before, bad, code = broken()
    raw = bytearray(make(b"\xe9" + os.urandom(0x7000)).ljust(2 << 20, b"\xff"))
    raw[0x100000:0x180000] = bad
    flash, words = tmp_path / "flash", tmp_path / "data" / "verrou-temporaire.txt"
    flash.write_bytes(raw)
    words.parent.mkdir()
    words.write_text(mnemonic.encode(code), "utf-8")
    port = card(flash, serial=SERIAL, key3=KEY)
    with pytest.raises(DeviceError, match="PIN incorrect"):
        repair.repair([words], port, CHIP, "0000", PHRASE, quiet["log"])
    assert flash.read_bytes() == raw and words.exists() and len(list(words.parent.iterdir())) == 1
    with espcard.board(port, CHIP, stay=True) as b:
        assert (b.fuses(0x44, 8), b.fuses(0xFC, 32)) == (SERIAL, KEY)
    copy = repair.repair([words], port, CHIP, PIN, PHRASE, quiet["log"])
    now = flash.read_bytes()
    assert now[:0x100000] == raw[:0x100000] and now[0x180000:] == raw[0x180000:]
    old, new = repair.Files(before), repair.Files(now[0x100000:0x180000])
    assert all(new.get(i) == old.get(i) for i in old.at)
    assert not words.exists() and espcard.unseal(copy.read_bytes(), PHRASE)[1] == raw


def test_copy_does_not_give_its_code_away(tmp_path, monkeypatch):
    """Même réparation, sur une carte simulée : après elle, le code du verrou ne traîne plus en clair sur le disque."""
    before, bad, code = broken()
    raw = bytearray(make(b"\xe9" + os.urandom(0x7000)).ljust(2 << 20, b"\xff"))
    raw[0x100000:0x180000] = bad

    class Fake:
        mac, size, secure_boot, digests, broken = "aa", len(raw), False, set(), False

        def read(self):
            return bytes(raw)

        def fuses(self, at, n):
            return SERIAL if at == 0x44 else KEY

        def patch(self, at, data):
            if self.broken:
                raise DeviceError("coupure")
            raw[at:at + len(data)] = data

        def write(self, flash, wipe):
            raw[:] = flash
    b = Fake()
    monkeypatch.setattr(espcard, "board", lambda *a, **k: contextlib.nullcontext(b))
    old, words = bytes(raw), tmp_path / "verrou-temporaire.txt"
    text = mnemonic.encode(code)
    words.write_text(text, "utf-8")
    b.broken = True
    with pytest.raises(DeviceError, match="coupure"):
        repair.repair([words], "COM1", CHIP, PIN, PHRASE, quiet["log"])
    assert words.read_text("utf-8") == text  # une réparation interrompue garde le code pour recommencer
    for p in tmp_path.glob("*.picodesk-carte"):
        p.unlink()
    b.broken = False
    other, torn = tmp_path / "autre-cle", tmp_path / "abime"
    other.write_text(mnemonic.encode(bytes(32)), "utf-8")
    torn.write_text("mot", "utf-8")
    with pytest.raises(DeviceError, match="Aucun code"):
        repair.repair([other, torn], "COM1", CHIP, PIN, PHRASE, quiet["log"])
    assert bytes(raw) == old
    copy = repair.repair([other, torn, words], "COM1", CHIP, PIN, PHRASE, quiet["log"])
    assert other.exists() and torn.exists()  # seul le code de cette clé s'en va
    other.unlink()
    torn.unlink()
    assert repair.Files(bytes(raw[0x100000:0x180000])).get(repair.SEED) == repair.Files(before).get(repair.SEED)
    assert list(tmp_path.iterdir()) == [copy] and text.encode() not in copy.read_bytes()
    with pytest.raises(DeviceError, match="incorrecte"):
        espcard.unseal(copy.read_bytes(), text)
    assert espcard.restore(copy, "COM1", CHIP, PHRASE, **quiet)["code"] == text and raw == old


def test_real_firmware(tmp_path, monkeypatch):
    """Reproduit la panne avec le vrai code de Pico FIDO 8.0, puis vérifie que la clé réparée signe comme avant."""
    from test_fido import make_credential
    box = "picodesk-pico-fido-v8:/data/memory.flash"

    def docker(*a):
        subprocess.run(["docker", *a], check=True, capture_output=True, timeout=60)

    def connect(reset):
        try:
            return Card.open(Endpoint("tcp", "127.0.0.1:9105", "v8"), reset=reset)
        except (LinkLost, OSError):
            pytest.skip("Émulateurs arrêtés : lancer tests/emulator/start.ps1")
    c = connect(True)
    f = Fido(c)
    f.set_pin(PIN)
    make_credential(f, "a.example", "alice", PIN)
    recovery = tmp_path / "verrou.txt"
    with pytest.raises(DeviceError, match="8.4"):
        f.backup_seed(PIN, recovery)
    assert not recovery.exists() and f.lock_state() == "off"
    docker("cp", box, str(tmp_path / "avant"))
    monkeypatch.setattr(fido, "LOCK_FIXED", 0)
    with pytest.raises(CtapError) as e:
        f.backup_seed(PIN, recovery)
    assert e.value.code == CtapError.ERR.INVALID_PARAMETER and recovery.exists() and f.lock_state() == "locked"
    c.close()
    docker("cp", box, str(tmp_path / "flash"))
    z = repair.Files((tmp_path / "flash").read_bytes(), 8, 0x4000)
    # Sous Linux, le firmware émulé prend un numéro de série nul de 16 octets ; un ESP32 en a 8.
    repair.rebuild(z, b"\xac" * 32, bytes(16), PIN, mnemonic.decode(recovery.read_text("utf-8")))
    assert z.get(repair.SEED) == repair.Files((tmp_path / "avant").read_bytes(), 8, 0x4000).get(repair.SEED)
    (tmp_path / "flash").write_bytes(z.zone)
    docker("cp", str(tmp_path / "flash"), box)
    c = connect(False)
    f = Fido(c)
    assert f.lock_state() == "off" and [p.rp_id for p in f.passkeys(PIN)[0]] == ["a.example"]
    c.close()
