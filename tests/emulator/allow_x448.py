"""Même modification du binaire que `picodesk.authority.patch_esp` : admettre X448 dans le profil par défaut de Mbed-TLS."""
import struct
import sys

strict, wide = (struct.pack("<4I", 0x70700, 0xFFFFFFF, curves, 2048) for curves in (0xFC, 0x10FC))
raw = open(sys.argv[1], "rb").read()
assert raw.count(strict) == 1, "profil Mbed-TLS introuvable"
open(sys.argv[1], "wb").write(raw.replace(strict, wide))
