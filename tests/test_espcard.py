"""Cartes ESP32. Les essais d'écriture demandent l'émulateur d'Espressif : PICODESK_QEMU=chemin de qemu-system-xtensa."""
import os
import random
import socket
import subprocess
import sys
import time
import zlib
from pathlib import Path

import pytest

from picodesk import espcard
from picodesk.transport import DeviceError

QEMU = os.environ.get("PICODESK_QEMU")
PHRASE = "une phrase assez longue"
CHIP = "ESP32-S3"
SIZE = 2 << 20
quiet = {"log": lambda s: None}


def make(app: bytes, apart: int = 0x100000) -> bytearray:
    """Image complète : chargeur, table de partitions, une application et une zone de données."""
    raw = bytearray(b"\xff" * 0x20000)
    raw[:16] = b"\xe9\x01\x02\x00" + bytes(8) + b"\x09\0\0\0"
    raw[0x8000:0x8040] = b"".join(b"\xaa\x50" + bytes([t, 0]) + a.to_bytes(4, "little") + n.to_bytes(4, "little") + bytes(20)
                                  for t, a, n in ((0, 0x20000, 0x40000), (64, apart, 0x80000)))
    return raw + app.ljust(-(-len(app) // 4096) * 4096, b"\xff")


@pytest.fixture(scope="module")
def signed(tmp_path_factory):
    """(image non signée, image signée, empreinte de la clé)"""
    d = tmp_path_factory.mktemp("sig")
    raw = make(b"\xe9" + random.Random(2).randbytes(0x7000))

    def tool(*a):
        subprocess.run([sys.executable, "-m", "espsecure", *map(str, a)], check=True, capture_output=True, timeout=60)
    tool("generate-signing-key", "--version", "2", d / "k.pem")
    out = bytearray(raw)
    for at, end in ((0, 0x4000), (0x20000, len(raw))):
        (d / "in").write_bytes(raw[at:end])
        tool("sign-data", "--version", "2", "--keyfile", d / "k.pem", "--output", d / f"out{at}", d / "in")
        s = (d / f"out{at}").read_bytes()
        out[at:at + len(s)] = s
    tool("digest-sbv2-public-key", "--keyfile", d / "k.pem", "--output", d / "digest")
    return bytes(raw), bytes(out), (d / "digest").read_bytes()


def test_signatures(signed):
    raw, good, digest = signed
    assert espcard.trusted(good, {digest}) and not espcard.trusted(good, {bytes(32)}) and not espcard.trusted(raw, {digest})
    for at in (0x100, 0x20100):  # chargeur ou application modifiés après la signature
        bad = bytearray(good)
        bad[at] ^= 1
        assert not espcard.trusted(bytes(bad), {digest})
    for block in (0x4000, len(raw)):  # signature du chargeur ou de l'application abîmée, avec une somme de contrôle juste
        bad = bytearray(good)
        assert bad[block:block + 2] == b"\xe7\x02"
        bad[block + 900] ^= 1
        bad[block + 1196:block + 1200] = zlib.crc32(bad[block:block + 1196]).to_bytes(4, "little")
        assert not espcard.trusted(bytes(bad), {digest})


def test_sealed_copy():
    info = {"mac": "aa", "size": 6000}
    blob = espcard.seal(info, b"secret" * 1000, PHRASE)
    assert b"secret" not in blob and espcard.unseal(blob, PHRASE) == (info, b"secret" * 1000)
    for bad, phrase in ((blob, "autre"), (blob[:-1], PHRASE), (blob[:20] + bytes([blob[20] ^ 1]) + blob[21:], PHRASE), (blob[:18], PHRASE)):
        with pytest.raises(DeviceError, match="incorrecte"):
            espcard.unseal(bad, phrase)
    with pytest.raises(DeviceError, match="pas une copie"):
        espcard.unseal(b"autre chose", PHRASE)


def test_copy_has_the_announced_size(tmp_path, monkeypatch):
    """Une copie préparée par un tiers ne doit ni remplir la mémoire du PC, ni s'écrire si elle ne couvre pas exactement la carte."""
    import tracemalloc
    bomb = espcard.seal({"chip": CHIP, "mac": "aa", "size": SIZE}, bytes(64 << 20), PHRASE)
    assert len(bomb) < 100_000
    tracemalloc.start()
    with pytest.raises(DeviceError, match="taille annoncée"):
        espcard.unseal(bomb, PHRASE)
    assert tracemalloc.get_traced_memory()[1] < 3 * SIZE
    tracemalloc.stop()
    monkeypatch.setattr(espcard, "board", lambda *a, **k: pytest.fail("la carte ne doit pas être ouverte"))
    f = tmp_path / "copie"
    for size in (SIZE + 1, SIZE - 1, 0, -1, None, "2", 1 << 40, True):
        f.write_bytes(espcard.seal({"chip": CHIP, "mac": "aa", "size": size}, bytes(SIZE), PHRASE))
        with pytest.raises(DeviceError, match="Rien n'a été écrit"):
            espcard.restore(f, "COM1", CHIP, PHRASE, **quiet)
    f.write_bytes(espcard.seal([], b"x", PHRASE))
    with pytest.raises(DeviceError, match="abîmée"):
        espcard.restore(f, "COM1", CHIP, PHRASE, **quiet)
    monkeypatch.setattr(espcard, "MAX_FLASH", -(1 << 20))
    with pytest.raises(DeviceError, match="trop gros"):
        espcard.restore(f, "COM1", CHIP, PHRASE, **quiet)


def test_no_board():
    seen = []
    with pytest.raises(DeviceError, match="Rien n'a été écrit"):
        with espcard.board("socket://127.0.0.1:1", CHIP, seen.append):
            pass
    assert seen


@pytest.fixture
def card(tmp_path):
    """Lance un ESP32-S3 émulé en mode BOOT, avec la mémoire et les fusibles demandés."""
    if not QEMU:
        pytest.skip("PICODESK_QEMU n'est pas défini")
    running = []

    def start(flash: Path, mac=1, secure=b"", crypt=False, serial=b"", key3=b""):
        fuses = bytearray(1024)  # le fichier commence au registre 0x2C
        fuses[0x18] = mac
        fuses[0x18:0x18 + len(serial)] = serial
        fuses[0xD0:0xD0 + len(key3)] = key3
        if crypt:
            fuses[0x0A] |= 0b100
        if secure:
            fuses[0x0B] |= 9  # KEY0 : SECURE_BOOT_DIGEST0
            fuses[0x0E] |= 0x10
            fuses[0x70:0x90] = secure
        ef = tmp_path / f"efuse{len(running)}"
        ef.write_bytes(fuses)
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0))
            port = s.getsockname()[1]
        root = Path(QEMU).parents[1] / "share/qemu"
        p = subprocess.Popen([QEMU, "-M", "esp32s3", "-nographic", "-L", str(root), "-monitor", "none", "-drive", f"file={flash},if=mtd,format=raw",
                              "-drive", f"file={ef},if=none,format=raw,id=efuse", "-global", "driver=nvram.esp32s3.efuse,property=drive,value=efuse",
                              "-global", "driver=esp32s3.gpio,property=strap_mode,value=0x07", "-serial", f"tcp:127.0.0.1:{port},server,nowait"],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        running.append(p)
        time.sleep(2)
        return f"socket://127.0.0.1:{port}"
    yield start
    for p in running:
        p.kill()
        p.wait()


@pytest.fixture
def flash(tmp_path):
    f = tmp_path / "flash"
    f.write_bytes((make(random.Random(3).randbytes(0x9000)) + random.Random(4).randbytes(0x30000)).ljust(SIZE, b"\xff"))
    return f


def test_copy_install_restore(card, flash, tmp_path, signed):
    before, copy, fw = flash.read_bytes(), tmp_path / "copie", tmp_path / "fw"
    port, steps = card(flash), []
    espcard.backup(copy, port, CHIP, PHRASE, quiet["log"], steps.append)
    assert steps == sorted(steps) and steps[-1] == 100
    info, data = espcard.unseal(copy.read_bytes(), PHRASE)
    assert data == before and (info["mac"][-2:], info["size"]) == ("01", SIZE)
    fw.write_bytes(signed[0])
    espcard.install(fw, port, CHIP, False, **quiet)  # la carte est restée en mode BOOT
    now = flash.read_bytes()
    assert now[:len(signed[0])] == signed[0] and now[len(signed[0]):] == before[len(signed[0]):]
    espcard.install(fw, port, CHIP, True, **quiet)
    assert flash.read_bytes() == signed[0].ljust(SIZE, b"\xff")
    with pytest.raises(DeviceError, match="incorrecte"):
        espcard.restore(copy, port, CHIP, "autre", **quiet)
    espcard.restore(copy, port, CHIP, PHRASE, **quiet)
    assert flash.read_bytes() == before


def test_refusals(card, flash, tmp_path, signed):
    raw, good, digest = signed
    before, fw, copy = flash.read_bytes(), tmp_path / "fw", tmp_path / "copie"

    def refused(why, fn, *a, **k):
        with pytest.raises(DeviceError, match=why):
            fn(*a, **quiet, **k)
        assert flash.read_bytes() == before
    port = card(flash)
    fw.write_bytes(make(b"x", apart=0x200000))
    refused("n'en a que 2", espcard.install, fw, port, CHIP, True)
    refused("vise un ESP32-S3", espcard.install, fw, port, "ESP32-S2", True)
    for mac, chip, why in (("de:ad", CHIP, "autre carte"), ("de:ad", "ESP32-S2", "vient d'un ESP32-S2")):
        copy.write_bytes(espcard.seal({"chip": chip, "mac": mac, "size": SIZE}, before, PHRASE))
        refused(why, espcard.restore, copy, port, CHIP, PHRASE)


def test_secure_boot(card, flash, tmp_path, signed):
    raw, good, digest = signed
    before, fw, copy = flash.read_bytes(), tmp_path / "fw", tmp_path / "copie"
    port = card(flash, secure=digest)
    for data, patched in ((raw, False), (good, True)):
        fw.write_bytes(data)
        with pytest.raises(DeviceError, match="démarrage sécurisé"):
            espcard.install(fw, port, CHIP, True, patched=patched, **quiet)
    with espcard.board(port, CHIP, stay=True) as b:
        info = {"chip": CHIP, "mac": b.mac, "size": b.size}
        assert b.secure_boot and b.digests == {digest}
    copy.write_bytes(espcard.seal(info, before, PHRASE))
    with pytest.raises(DeviceError, match="pas signée"):
        espcard.restore(copy, port, CHIP, PHRASE, **quiet)
    assert flash.read_bytes() == before
    fw.write_bytes(good)
    espcard.install(fw, port, CHIP, False, **quiet)
    assert flash.read_bytes()[:len(good)] == good


def test_encrypted(card, flash, tmp_path):
    with pytest.raises(DeviceError, match="chiffrée"):
        espcard.backup(tmp_path / "copie", card(flash, crypt=True), CHIP, PHRASE, **quiet)
    assert not (tmp_path / "copie").exists()
