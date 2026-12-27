"""Clé de 32 octets écrite en 24 mots (BIP-39, liste anglaise)."""
from __future__ import annotations

import hashlib
from functools import cache
from pathlib import Path

from .transport import DeviceError


@cache
def words() -> list[str]:
    return (Path(__file__).parent / "bip39.txt").read_text("ascii").split()


def encode(key: bytes) -> str:
    if len(key) != 32:
        raise ValueError("32 octets attendus")
    n = int.from_bytes(key + hashlib.sha256(key).digest()[:1], "big")
    return " ".join(words()[n >> 11 * i & 2047] for i in reversed(range(24)))


def decode(text: str) -> bytes:
    given = text.lower().split()
    if len(given) != 24:
        raise DeviceError(f"Il faut 24 mots, vous en avez saisi {len(given)}.")
    n = 0
    for i, w in enumerate(given, 1):
        if w not in words():
            raise DeviceError(f"Le mot {i} (« {w} ») n'est pas dans la liste.")
        n = n << 11 | words().index(w)
    raw = n.to_bytes(33, "big")
    if hashlib.sha256(raw[:32]).digest()[0] != raw[32]:
        raise DeviceError("Ces mots ne vont pas ensemble : vérifiez leur orthographe et leur ordre.")
    return raw[:32]
