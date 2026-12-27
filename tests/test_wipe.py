"""Effacement des RP2040/RP2350, contre un faux lecteur BOOTSEL qui applique les règles du chargeur de Raspberry Pi."""
import struct
import threading
import time

import pytest

from picodesk import firmware
from picodesk.transport import DeviceError

SIZE = 2 << 20


class Board(threading.Thread):
    """Lecteur BOOTSEL : lit le fichier copié et ne redémarre que si tous ses blocs ont été acceptés."""

    def __init__(self, root, chip, protected=None, broken=False, unplugged=False):
        super().__init__(daemon=True)
        self.root, self.chip, self.protected, self.broken = root, chip, protected, broken
        self.flash = bytearray(b"\x55" * SIZE)
        self.boots, self.unplugged = 0, unplugged
        self.stop = False
        self.mount()

    def mount(self):
        self.root.mkdir()
        (self.root / "INFO_UF2.TXT").write_text(f"Board-ID: {self.chip}")

    def accept(self, raw) -> bool:
        blocks = [raw[i:i + 512] for i in range(0, len(raw), 512)]
        for i, b in enumerate(blocks):
            m0, m1, flags, addr, size, no, count, family = struct.unpack("<8I", b[:32])
            assert (m0, m1, flags, size, no, count) == (0x0A324655, 0x9E5D5157, 0x2000, 256, i, len(blocks)) and b[508:] == b"\x30\x6f\xb1\x0a"
            assert family == {"RP2040": 0xE48BFF56, "RP2350": 0xE48BFF57}[self.chip]
            at = addr - 0x10000000
            if self.broken or self.protected and at >= self.protected:
                return False
            self.flash[at:at + 256] = b[32:288]
        return True

    def run(self):
        f, last = self.root / "EFFACER.UF2", -1
        while not self.stop:
            time.sleep(0.05)
            size = f.stat().st_size if f.exists() else 0
            if not size or size != last or size % 512 or size != 512 * struct.unpack_from("<I", f.read_bytes(), 24)[0]:
                last = size
                continue
            if self.accept(f.read_bytes()):
                for p in self.root.iterdir():
                    p.unlink()
                self.root.rmdir()
                if self.unplugged:
                    return
                self.boots += 1
                self.protected = None if self.flash[:4096] == b"\xff" * 4096 else self.protected
                time.sleep(0.4)
                self.mount()
            last = -1
            if self.broken:
                return


@pytest.fixture
def board(tmp_path, monkeypatch):
    made = []

    def make(*a, **k):
        b = Board(tmp_path / "RPI", *a, **k)
        monkeypatch.setattr(firmware, "bootsel_drives", lambda: [(b.root, b.chip)] if (b.root / "INFO_UF2.TXT").exists() else [])
        b.start()
        made.append(b)
        return b
    yield make
    for b in made:
        b.stop = True
        b.join(5)


@pytest.mark.parametrize("chip,protected,boots", [("RP2040", None, 1), ("RP2350", 0x102000, 2)])
def test_wipe(board, chip, protected, boots):
    b, seen = board(chip, protected), []
    firmware.wipe_uf2(b.root, chip, SIZE, seen.append)
    assert b.flash == b"\xff" * SIZE and b.boots == boots
    assert seen == sorted(seen) and seen[-1] == 100


@pytest.mark.parametrize("how", ["broken", "unplugged"])
def test_wipe_reports_failure(board, monkeypatch, how):
    b = board("RP2040", **{how: True})
    real = firmware._until
    monkeypatch.setattr(firmware, "_until", lambda test, seconds: real(test, 1))
    with pytest.raises(DeviceError, match="pas confirmé"):
        firmware.wipe_uf2(b.root, "RP2040", SIZE)
