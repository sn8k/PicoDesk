"""Encodage / décodage BER-TLV minimal."""


def tlv(tag: int, value: bytes = b"") -> bytes:
    t = tag.to_bytes((tag.bit_length() + 7) // 8 or 1, "big")
    n = len(value)
    if n < 0x80:
        ln = bytes([n])
    elif n < 0x100:
        ln = bytes([0x81, n])
    else:
        ln = b"\x82" + n.to_bytes(2, "big")
    return t + ln + value


def parse(data: bytes) -> list[tuple[int, bytes]]:
    """Liste des (tag, valeur) d'un seul niveau ; lève ValueError si tronqué."""
    out, i = [], 0
    try:
        while i < len(data):
            tag = data[i]
            i += 1
            if tag & 0x1F == 0x1F:
                while True:
                    tag = tag << 8 | data[i]
                    i += 1
                    if not data[i - 1] & 0x80:
                        break
            n = data[i]
            i += 1
            if n & 0x80:
                k = n & 0x7F
                n = int.from_bytes(data[i:i + k], "big")
                i += k
            if i + n > len(data):
                raise ValueError("TLV tronqué")
            out.append((tag, data[i:i + n]))
            i += n
    except IndexError:
        raise ValueError("TLV tronqué") from None
    return out


def find(data: bytes, *path: int) -> bytes | None:
    """Suit un chemin de tags imbriqués et renvoie la première valeur trouvée."""
    for tag in path:
        for t, v in parse(data):
            if t == tag:
                data = v
                break
        else:
            return None
    return data
