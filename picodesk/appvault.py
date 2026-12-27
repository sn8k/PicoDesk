"""Coffre Pico Vault des applications OpenPGP et PIV (Pico OpenPGP 5)."""
from __future__ import annotations

import time

from .transport import Card, DeviceError, SwError

PGP_HANDLES = {1: "Signature", 2: "Déchiffrement", 3: "Authentification", 4: "Clé AES"}


class AppVault:
    """À utiliser une fois l'application choisie et ouverte : PIN administrateur pour OpenPGP, PIN pour PIV."""

    def __init__(self, card: Card):
        self.card = card

    def status(self) -> dict | None:
        """None si le firmware n'a pas de coffre."""
        r, sw = self.card.apdu(0, 0xF2, 1)
        if sw != 0x9000 or len(r) < 38:
            return None
        n = r[36]
        return {"id": r[4:36].hex() if r[3] else None, "label": r[37:37 + n].decode("utf-8", "replace"),
                "ready": bool(r[2]), "uptime": None, "protocol": r[37 + n] if len(r) > 37 + n else 1}

    def enroll(self, make) -> bytes:
        """`make(clé publique, défi)` construit le paquet chiffré. Rend l'identifiant du coffre."""
        r = self.card.send(0, 0xF2, 2, ne=256)
        return self.card.send(0, 0xF2, 3, data=make(r[:56], r[56:]), ne=256)

    def _enrolled(self) -> str:
        st = self.status()
        if st is None:
            raise DeviceError("Ce firmware ne propose pas de coffre pour cette application.")
        if not st["id"]:
            raise DeviceError("Cette application n'est pas rattachée à un coffre. Rattachez-la d'abord, page Rattachement Vault.")
        return st["id"]

    def export(self, app: str, handles: dict[int, str], serial: str, algorithm: int = 1) -> list[dict]:
        """Copie chiffrée de chaque clé demandée ; `handles` : {emplacement: description}."""
        vault, out = self._enrolled(), []
        for h, what in handles.items():
            blob = self.card.send(0, 0xF2, 4, h, bytes([algorithm]), 2048)
            out.append({"vault": vault, "app": app, "handle": h, "what": what, "serial": serial, "package": blob.hex(),
                        "cred_id": f"{app}-{serial}-{h}-{int(time.time())}", "saved": int(time.time())})
        return out

    def restore(self, record: dict) -> None:
        if self._enrolled() != record["vault"]:
            raise DeviceError("Cette copie appartient à un autre coffre.")
        try:
            self.card.send(0, 0xF2, 5, record["handle"], bytes.fromhex(record["package"]))
        except SwError as e:
            if e.sw == 0x6984:
                raise DeviceError("La clé a refusé cette copie : elle ne vient pas de ce coffre, ou elle est abîmée.") from e
            raise

    def leave(self) -> None:
        _, sw = self.card.apdu(0, 0xF2, 6)
        if sw == 0x6400:  # défaut de Pico OpenPGP 5 : l'effacement échoue dès que deux applications sont rattachées
            raise DeviceError("Le firmware n'a pas pu détacher cette application. Les versions actuelles de Pico OpenPGP échouent quand OpenPGP et PIV sont tous "
                              "les deux rattachés. Pour retirer ce coffre de la clé, rattachez l'application à une autre enveloppe : le secret sera remplacé.")
        if sw != 0x9000:
            raise SwError(sw)
