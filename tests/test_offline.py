"""Vérifications sans clé ni émulateur."""
import hashlib
import io
import struct
import subprocess
import sys
from pathlib import Path

import pytest

from picodesk import events, firmware, hsm, mnemonic, otp, pgpkeys, ssh
from picodesk.rescue import Phy
from picodesk.transport import DeviceError, UsbLink

DATA = Path(__file__).parent / "data"


def event(op, rc, **fields):
    tags = {"rp": 1, "user": 2, "display": 3, "error": 6}
    body = b"".join(bytes([tags[k], len(v)]) + v for k, v in fields.items())
    return bytes([op, rc, 3 + len(body)]) + body


def test_events():
    e = events.parse(event(2, 1, rp=b"github.com", user=b"alice"))
    assert (e.title, e.text) == ("Connexion réussie", "github.com · alice")
    assert events.parse(event(1, 2, rp=b"a", error=b"\x27")).title == "Inscription sur un site refusée"
    assert events.parse(event(3, 0)).title == "Appuyez sur la clé"
    assert "\n" not in events.parse(event(2, 1, rp=b"a\nb")).text
    for bad in (b"", b"\x02\x01", b"\x09\x01\x03", b"\x02\x01\xff", b"\x02\x01\x05\x01\xff"):
        events.parse(bad)


def test_usb_events_between_and_during_commands():
    """Un événement ne doit ni se perdre, ni passer pour la réponse à une commande."""
    def frame(kind, seq, data, status=0):
        return struct.pack("<BIBBBH", kind, len(data), 0, seq, status, 0) + data
    import usb.core
    queue = [frame(0x7F, 0, event(3, 0)), frame(0x80, 1, b"", 0x80), frame(0x7F, 0, event(2, 1)), frame(0x80, 1, b"\x90\x00")]

    class In:
        def read(self, size, timeout):
            if not queue:
                raise usb.core.USBTimeoutError("vide")
            return queue.pop(0)

    class Out:
        def write(self, data, timeout): ...
    link = UsbLink.__new__(UsbLink)
    link._usb, link.seq, link.inp, link.out = usb, 0, In(), Out()
    link.on_wait = lambda on: None
    seen = []
    link.on_event = lambda raw: seen.append(events.parse(raw).op)
    assert link.transmit(b"\0") == b"\x90\x00" and seen == [3, 2]
    link.listen()
    queue.append(frame(0x7F, 0, event(1, 1)))
    link.listen()
    assert seen == [3, 2, 1]


def test_mnemonic():
    assert mnemonic.encode(bytes(32)) == "abandon " * 23 + "art"  # vecteurs officiels BIP-39
    assert mnemonic.encode(b"\xff" * 32) == "zoo " * 23 + "vote"
    key = bytes(range(32))
    words = mnemonic.encode(key)
    assert mnemonic.decode(words.upper()) == key
    for bad in (words + " zoo", words.replace(words.split()[0], "xyz", 1), " ".join(reversed(words.split()))):
        with pytest.raises(DeviceError):
            mnemonic.decode(bad)


def test_split_password():
    pw, parts = hsm.split_password(3, 5)
    text = "\n".join(p.text(3, 5) for p in parts[2:])
    assert len(pw) == 8 and hsm.join_password(hsm.Custodian.parse(text)) == pw
    assert hsm.join_password([parts[0], parts[4], parts[2]]) == pw
    assert hsm.join_password(parts[:2]) != pw
    with pytest.raises(DeviceError):
        hsm.join_password(parts[:1])


@pytest.mark.parametrize("name, fpr", [("ed25519", "E6929BBA94ADCFAACCC8DFE1E8FE344B9C01E4C9"), ("rsa2048", "2F25D84108269797CD352BA712FE5F40F296AE37"),
                                       ("nistp256", "DA9E0A309BD2F38143943F31BB7154AC3EF03D3C")])
def test_gnupg_keys(name, fpr):
    raw = (DATA / f"{name}.asc").read_bytes()
    keys, uid = pgpkeys.load(raw, "secret")
    assert uid == f"Alice {name} <a@{name}.org>" and keys[0].fingerprint.hex().upper() == fpr
    assert [bool(k.usage & u) for k, u in zip(keys, (2, 0x0C, 0x20))] == [True] * 3
    with pytest.raises(DeviceError, match="incorrect"):
        pgpkeys.load(raw, "faux")


def test_led_order_and_hotp_counter():
    p = Phy.parse(bytes.fromhex("0c0105"))
    p.led_order = 2
    assert p.encode() == bytes.fromhex("0c020502") and p.led_driver == 5
    p.led_order = None
    assert p.encode() == bytes.fromhex("0c0105")
    assert otp.hotp(b"k" * 20, 6, False, 258)[16:22] == b"kkkk\x01\x02"


def test_ssh(tmp_path, monkeypatch):
    monkeypatch.setenv("PICODESK_SSH_DIR", str(tmp_path / "ssh"))
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(tmp_path / "gitconfig"))
    assert ssh.keys() == []
    cmd = ssh.keygen("Ed25519 (conseillé)", "github", "", True, True)
    assert cmd[:3] == ["ssh-keygen", "-t", "ed25519-sk"] and "application=ssh:github" in cmd and "verify-required" in cmd
    for name, comment in (("a b", ""), ("../x", ""), ("-f", ""), ("ok", 'x" & calc'), ("ok", "a&whoami"), ("ok", "a|b"), ("ok", "a^b")):
        with pytest.raises(DeviceError):
            ssh.keygen("ECDSA P-256", name, comment, False, False)
    (tmp_path / "ssh").mkdir()
    (tmp_path / "ssh/id_x.pub").write_text("sk-ssh-ed25519@openssh.com AAAA moi\n")
    (tmp_path / "ssh/autre.pub").write_text("ssh-ed25519 BBBB x\n")
    k, = ssh.keys()
    ssh.setup_git(k, "a@example.org", True)
    ssh.setup_git(k, "a@example.org", True)
    assert (tmp_path / "ssh/allowed_signers").read_text() == 'a@example.org namespaces="git" sk-ssh-ed25519@openssh.com AAAA\n'
    assert "id_x.pub" in (tmp_path / "gitconfig").read_text()
    assert 'IdentityFile "' in ssh.host_entry(k, "github.com", "git")


@pytest.mark.skipif(sys.platform != "win32", reason="cmd.exe")
def test_command_line_runs_nothing_else():
    args = ["C:\\A&whoami\\x", "C:\\A & B\\y", "a^b", "(c)", "simple"]
    line = ssh.command_line([sys.executable, "-c", "import sys; print(sys.argv[1:])", *args])
    r = subprocess.run(f'cmd /d /s /c "{line}"', capture_output=True, text=True, timeout=20)
    assert r.stdout.strip() == repr(args), r


def test_exe_lock_covers_every_dependency():
    import re
    import tomllib

    from packaging.requirements import Requirement
    root = Path(__file__).parents[1]
    p = tomllib.loads((root / "pyproject.toml").read_text("utf-8"))["project"]
    text = (root / "requirements-exe.txt").read_text("utf-8")
    locked = {n.lower().replace("_", "-"): v for n, v in re.findall(r"^([\w.-]+)==([\w.]+)", text, re.M)}
    for r in map(Requirement, [*p["dependencies"], *p["optional-dependencies"]["exe"]]):
        assert r.specifier.contains(locked[r.name.lower().replace("_", "-")]), r
    blocks = re.split(r"^(?=[\w.-]+==)", text, flags=re.M)[1:]
    assert len(blocks) == len(locked) and all("--hash=sha256:" in b for b in blocks)


def test_first_message_is_repeated():
    import usb.core
    sent, lost = [], 2

    class Pipe:
        def write(self, data, timeout):
            sent.append(data[6])

        def read(self, size, timeout):
            if len(sent) <= lost:
                raise usb.core.USBTimeoutError("vide")
            return struct.pack("<BIBBBH", 0x80, 1, 0, sent[-1], 0, 0) + b"\x3b"
    link = UsbLink.__new__(UsbLink)
    link._usb, link.seq, link.inp, link.out = usb, 0, Pipe(), Pipe()
    assert link._power_on() == b"\x3b" and sent == [1, 2, 3]
    sent.clear()
    lost = 9
    with pytest.raises(DeviceError, match="ne répond pas"):
        link._power_on()


def test_connection_is_retried(monkeypatch):
    from picodesk import session
    from picodesk.transport import Endpoint, LinkLost
    ep, tries, state = Endpoint("usb", "u", "clé"), [], type("S", (), {"sends_events": False})()
    monkeypatch.setattr(session, "list_endpoints", lambda prefer: [ep])
    monkeypatch.setattr(session, "RETRY", 0)

    def fail_twice(e):
        tries.append(e)
        if len(tries) < 3:
            raise LinkLost("La clé ne répond pas.")
        return type("C", (), {"link": type("L", (), {})(), "close": lambda self: None})()
    monkeypatch.setattr(session.Card, "open", staticmethod(fail_twice))
    monkeypatch.setattr(session.Device, "snapshot", lambda self: state)
    w, said, up = session.Worker(), [], []
    w.disconnected.connect(said.append)
    w.connected.connect(up.append)
    for _ in range(4):
        w._poll()
    assert len(tries) == 3 and up == [state] and said == ["La clé ne répond pas. PicoDesk réessaie tout seul."]  # un seul message

    tries.clear()  # une erreur qui se répéterait n'est pas retentée
    w.device = w._failed = None
    monkeypatch.setattr(session.Card, "open", staticmethod(lambda e: tries.append(e) or type("C", (), {"link": type("L", (), {})(), "close": lambda self: None})()))
    monkeypatch.setattr(session.Device, "snapshot", lambda self: 1 / 0)
    for _ in range(3):
        w._poll()
    assert len(tries) == 1


def test_download_is_always_checked(tmp_path, monkeypatch):
    good = b"firmware" * 100
    sha = hashlib.sha256(good).hexdigest()
    asked = []

    def get(data, sha=sha, size=len(good)):
        monkeypatch.setattr(firmware, "_get", lambda url: asked.append(url) or io.BytesIO(data))
        return firmware.download(firmware.Asset("8.4", "f.uf2", "https://example.org/f.uf2", size, sha, True, ""), tmp_path)
    assert get(good).read_bytes() == good
    (tmp_path / "f.uf2").unlink()
    asked.clear()
    for bad in ("", "sha512:" + "0" * 128, sha[:-1]):
        with pytest.raises(DeviceError, match="empreinte"):
            get(good, bad)
    assert not asked  # refusé avant tout téléchargement
    with pytest.raises(DeviceError, match="incomplet"):
        get(good[:-1])
    with pytest.raises(DeviceError, match="ne correspond pas"):
        get(good[:-1] + b"x")

    class Cut(io.BytesIO):
        def read(self, n=-1):
            raise OSError("coupure")
    monkeypatch.setattr(firmware, "_get", lambda url: Cut())
    with pytest.raises(DeviceError, match="interrompu"):
        firmware.download(firmware.Asset("8.4", "f.uf2", "https://example.org/f.uf2", len(good), sha, True, ""), tmp_path)
    assert list(tmp_path.iterdir()) == []


def test_changelog_is_up_to_date():
    import re
    import tomllib
    from pathlib import Path

    from picodesk import __version__
    root = Path(__file__).parents[1]
    versions = re.findall(r"^## \[(\d+\.\d+\.\d+)\] - \d{4}-\d\d-\d\d$", (root / "CHANGELOG.md").read_text("utf-8"), re.M)
    assert versions[0] == __version__ == tomllib.loads((root / "pyproject.toml").read_text("utf-8"))["project"]["version"]
    assert versions == sorted(set(versions), key=lambda v: tuple(map(int, v.split("."))), reverse=True)


def test_endless_replies_are_refused():
    """Un périphérique qui se fait passer pour une clé ne doit pas pouvoir remplir la mémoire."""
    import usb.core

    from picodesk.transport import Card, LinkLost
    reads = []

    class Pipe:
        def write(self, data, timeout):
            self.seq = data[6]

        def read(self, size, timeout):
            reads.append(size)
            assert len(reads) < 5
            return struct.pack("<BIBBBH", self.kind, 0xFFFFFFF0, 0, self.seq, 0, 0) + bytes(100)
    link = UsbLink.__new__(UsbLink)
    link._usb, link.seq, link.inp = usb, 0, Pipe()
    link.out = link.inp
    for kind in (0x80, 0x7F, 0x12):
        reads.clear()
        link.inp.kind = kind
        with pytest.raises(LinkLost, match="trop longue"):
            link.transmit(b"x")
        assert len(reads) == 1

    class Chain:
        def transmit(self, apdu):
            reads.append(1)
            assert len(reads) < 5000
            return self.part + b"\x61\x00"
    for part in (b"", bytes(256)):
        reads.clear()
        c = Card(Chain())
        c.link.part = part
        with pytest.raises(LinkLost, match="ne se termine pas"):
            c.send(0, 0xCB)


def test_uf2_goes_to_the_right_board(tmp_path, monkeypatch):
    from picodesk import firmware
    fw, drive, other = tmp_path / "f.uf2", tmp_path / "d", tmp_path / "e"
    fw.write_bytes(next(firmware._blank(0xE48BFF56, 256, lambda p: None, 0, 1)))
    drive.mkdir()
    other.mkdir()
    for drives in ([], [(drive, "RP2350")], [(other, "RP2040")]):
        monkeypatch.setattr(firmware, "bootsel_drives", lambda d=drives: d)
        with pytest.raises(DeviceError, match="Rien n'a été écrit"):
            firmware.flash_uf2(fw, drive, "RP2040")
        assert not list(drive.iterdir())
    monkeypatch.setattr(firmware, "bootsel_drives", lambda: [(drive, "RP2040")])
    firmware.flash_uf2(fw, drive, "RP2040")
    assert (drive / "f.uf2").read_bytes() == fw.read_bytes()
