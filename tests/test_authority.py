"""Autorité personnelle : certificats signés sur place, et remplacement de l'autorité dans une image ESP32."""
import hashlib
import json
import os
import struct
from pathlib import Path

import pytest
from conftest import open_card

from picodesk import authority, enroll, firmware
from picodesk.authority import SIZE, Authority, find_authority, patch_esp
from picodesk.enroll import Envelope
from picodesk.session import Device
from picodesk.transport import DeviceError

TEST = Path(__file__).parent / "data/test.authority"  # autorité que contiennent les firmwares émulés
PHRASE = "phrase autorite test"


def image(der: bytes) -> bytes:
    """Petite image ESP32-S3 complète : chargeur, table de partitions, application avec somme et empreinte."""
    seg = os.urandom(200) + b"\x2b\x65\x6f" + der + authority.STRICT + os.urandom(133)
    seg += bytes(-len(seg) % 4)
    app = bytes([0xE9, 1]) + bytes(10) + b"\x09" + bytes(10) + b"\x01" + struct.pack("<II", 0x3C000000, len(seg)) + seg
    x = 0xEF
    for b in seg:
        x ^= b
    app += bytes(15 - len(app) % 16) + bytes([x])
    app += hashlib.sha256(app).digest()
    raw = bytearray(b"\xff" * 0x20000)
    raw[:32] = app[:24] + bytes(8)
    raw[0x8000:0x8020] = b"\xaa\x50\x00\x00" + struct.pack("<II", 0x20000, 0x100000) + bytes(20)
    return bytes(raw) + app


def test_authority_file(tmp_path):
    p = tmp_path / "a.authority"
    assert Authority.load(p) is None
    a = Authority.create("une bonne phrase", p)
    assert len(a.der) == SIZE and Authority.load(p).id == a.id
    with pytest.raises(DeviceError, match="existe déjà"):
        Authority.create("une bonne phrase", p)
    e = Envelope.create("une bonne phrase", "", tmp_path)
    with pytest.raises(DeviceError, match="Phrase secrète"):
        a.certify(e, "autre phrase", "AA")
    assert e.certificate is None
    a.certify(e, "une bonne phrase", "AA")
    a.certify(e, "une bonne phrase", "BB")
    e = Envelope.open(e.path, "une bonne phrase")
    assert e.boards() == [authority.FILLER, "AA", "BB"] and a.signed(e.certificate)
    other = Authority.create("une bonne phrase", tmp_path / "b.authority")
    assert not other.signed(e.certificate)
    other.certify(e, "une bonne phrase", "CC")  # les cartes d'une autre autorité ne sont pas reprises
    assert e.boards() == [authority.FILLER, "CC"]
    p.write_text("{}")
    with pytest.raises(DeviceError, match="pas un fichier"):
        Authority.load(p)


def test_every_authority_has_the_right_size():
    from cryptography.hazmat.primitives.asymmetric import ec
    for _ in range(5):
        assert len(authority.make_certificate(ec.generate_private_key(ec.SECP256R1())).public_bytes(authority.Encoding.DER)) == SIZE


def test_patch_image(tmp_path, monkeypatch):
    old, new = Authority.create("p" * 12, tmp_path / "a"), Authority.create("p" * 12, tmp_path / "b")
    raw = image(old.der)
    out = patch_esp(raw, new.der)
    assert find_authority(out)[1] == new.certificate and len(out) == len(raw)
    assert authority.WITH_X448 in out and authority.STRICT not in out
    back = patch_esp(out, old.der)
    assert back == patch_esp(raw, old.der) and sum(x != y for x, y in zip(back, raw)) <= 34  # la courbe, la somme et l'empreinte
    app = out[0x20000:]
    assert hashlib.sha256(app[:-32]).digest() == app[-32:]
    bad = bytearray(raw)
    bad[0x20050] ^= 1
    for broken, why in ((bytes(bad), "abîmé"), (raw + b"\xe7signature", "signé"), (image(b"rien"), "pas d'autorité"), (image(old.der + new.der), "pas d'autorité")):
        with pytest.raises(DeviceError, match=why):
            patch_esp(broken, new.der)
    with pytest.raises(DeviceError, match="plus récente"):
        patch_esp(raw.replace(b"\x2b\x65\x6f", b"\0\0\0"), new.der)
    with pytest.raises(DeviceError, match="ne sait pas"):
        monkeypatch.setattr(authority, "STRICT", b"absent")
        patch_esp(raw, new.der)
    monkeypatch.undo()
    monkeypatch.setattr(authority, "path", lambda: tmp_path / "b")
    f = tmp_path / "fw.bin"
    f.write_bytes(raw)
    assert firmware.with_authority(f, "ESP32-S3", "p" * 12).read_bytes() == out and f.read_bytes() == raw


def test_swapped_certificate_is_refused(tmp_path, monkeypatch):
    """Le certificat se lit et se modifie sans la phrase : celui d'un autre ne doit ni signer, ni finir dans un firmware."""
    mine, other = tmp_path / "a", tmp_path / "b"
    raw = image(Authority.create("p" * 12, mine).der)
    v = json.loads(mine.read_text("utf-8")) | {"certificate": json.loads((Authority.create("q" * 12, other), other.read_text("utf-8"))[1])["certificate"]}
    mine.write_text(json.dumps(v), "utf-8")
    monkeypatch.setattr(authority, "path", lambda: mine)
    f = tmp_path / "fw.bin"
    f.write_bytes(raw)
    with pytest.raises(DeviceError, match="modifié"):
        firmware.with_authority(f, "ESP32-S3", "p" * 12)
    with pytest.raises(DeviceError, match="modifié"):
        Authority.load(mine).unseal("p" * 12)
    assert not (tmp_path / "fw-autorite.bin").exists()


@pytest.mark.parametrize("name", ["plain", "fido"])
def test_attach_with_own_authority(tmp_path, name):
    """« plain » est compilé sans Ed448, comme les images publiées pour ESP32, et modifié comme le fait `patch_esp`."""
    c = open_card(name)
    try:
        d = Device(c, None)
        serial = d.rescue.info.serial
        d.fido.set_pin("123456")
        a, e = Authority.load(TEST), Envelope.create("une bonne phrase", "Maison", tmp_path)
        a.certify(e, PHRASE, serial)
        e.check_board(serial)
        assert enroll.attach(d, "fido", "123456", e) == e.id
        st = d.fido.vault_status()
        assert (st["id"], st["label"]) == (e.id, "Maison")
        d.fido.vault_unenroll("123456")
        assert d.fido.vault_status()["id"] is None
    finally:
        c.close()
