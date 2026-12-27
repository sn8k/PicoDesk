"""Événements envoyés d'eux-mêmes par Pico FIDO 8.2 et suivants, sur l'interface USB directe."""
from __future__ import annotations

import time
from dataclasses import dataclass, field

CREATE, LOGIN, PRESENCE = 1, 2, 3
_TEXT = {1: "rp", 2: "user", 3: "display"}
_NUMBER = {4: "algorithm", 5: "flags", 6: "error", 7: "count", 8: "operation"}


@dataclass
class Event:
    op: int
    ok: bool | None  # None : opération en cours
    rp: str = ""
    user: str = ""
    display: str = ""
    error: int = 0
    operation: int = 0
    at: float = field(default_factory=time.time)

    @property
    def title(self) -> str:
        if self.op == PRESENCE:
            return "Appuyez sur la clé"
        # La clé ne dit pas si l'identifiant a été rangé dans sa mémoire : ne pas parler de passkey.
        what = "Inscription sur un site" if self.op == CREATE else "Connexion"
        return f"{what} {'refusée' if self.ok is False else 'réussie'}"

    @property
    def text(self) -> str:
        who = self.user or self.display
        out = " · ".join(x for x in (self.rp, who) if x) or "Site non précisé"
        return out + (f" (erreur {self.error:02X})" if self.error else "")


def parse(raw: bytes) -> Event | None:
    """Opération, résultat, longueur totale, puis des champs type / longueur / valeur."""
    if len(raw) < 3 or raw[0] not in (CREATE, LOGIN, PRESENCE) or not 3 <= raw[2] <= len(raw):
        return None
    e = Event(raw[0], {1: True, 2: False}.get(raw[1]))
    i, end = 3, raw[2]
    while i + 2 <= end:
        kind, value = raw[i], raw[i + 2:i + 2 + raw[i + 1]]
        i += 2 + raw[i + 1]
        if i > end:
            break
        if kind in _TEXT:
            # Un site peut choisir ces textes : pas de saut de ligne ni de caractère de contrôle à l'écran.
            text = value.decode("utf-8", "replace")
            setattr(e, _TEXT[kind], "".join(c if c.isprintable() else " " for c in text)[:120])
        elif _NUMBER.get(kind) in ("error", "operation"):
            setattr(e, _NUMBER[kind], int.from_bytes(value, "big"))
    return e
