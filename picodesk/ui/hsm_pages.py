"""Pages Pico HSM : clés, chiffrement, BIP32 et initialisation."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

from cryptography.hazmat.primitives.serialization import Encoding
from PySide6.QtCore import Qt
from PySide6.QtWidgets import (QCheckBox, QComboBox, QFormLayout, QLineEdit, QPlainTextEdit, QRadioButton, QSpinBox, QSplitter, QTabWidget,
                               QTreeWidget, QTreeWidgetItem, QVBoxLayout, QWidget)

from .. import hsm
from ..transport import DeviceError
from . import theme, tips
from .widgets import Card, Facts, PathField, ask, button, confirm, label, muted, row, same, save_bytes, scroll, show_text
from .window import Page

PBE = "Part DKEK (*.pbe)"


def algo_name(a: int) -> str:
    names = {v: k for k, v in (hsm.SIGN_RSA | hsm.SIGN_EC).items()} | {0x21: "Déchiffrement RSA brut", 0x22: "Déchiffrement RSA PKCS#1",
             0x23: "Déchiffrement RSA OAEP", 0x80: "ECDH", 0x98: "Dérivation EC", 0x92: "Export", 0x93: "Import", 0x10: "AES-CBC chiffrer",
             0x11: "AES-CBC déchiffrer", 0x18: "CMAC", 0x51: "Chiffrement étendu", 0x52: "Déchiffrement étendu", 0x99: "Dérivation AES"}
    return names.get(a, f"{a:02X}")


class Management(Page):
    title = "HSM"
    needs = "hsm"
    scrollable = False

    def build(self) -> None:
        self.lockcard = Card("Session verrouillée")
        self.pinstate = muted("")
        self.b_unlock = button("Déverrouiller…", self.unlock, "primary")
        self.b_unblock = button("Débloquer le PIN…", self.unblock)
        self.lockcard.add(self.pinstate, row(self.b_unlock, self.b_unblock))
        self.pka = Card("Authentification par clé publique")
        self.pka_text = label("", wrap=True)
        self.b_login = button("S'authentifier…", self.pka_login, "primary")
        self.b_reg = button("Enregistrer une clé…", self.pka_register)
        self.pka.add(self.pka_text, row(self.b_login, self.b_reg))
        self.box.addWidget(self.lockcard)
        self.box.addWidget(self.pka)
        self.challenge = b""
        self.puk = None
        self.used_ivs: set[tuple[int, bytes]] = set()
        self.tabs = QTabWidget()
        self.tabs.addTab(self._keys(), "Clés")
        self.tabs.addTab(scroll(self._cipher()), "Chiffrement")
        self.tabs.addTab(scroll(self._bip()), "BIP32")
        self.box.addWidget(self.tabs, 1)
        self.tail = self.box.count()
        self.box.addStretch(0)
        self.inv = hsm.Inventory()
        self.open = False
        self._locked(True)

    def _locked(self, on: bool) -> None:
        self.lockcard.setVisible(on)
        self.tabs.setVisible(not on)
        if on:
            self.pka.hide()
        self.box.setStretch(self.tail, 1 if on else 0)

    def reset(self) -> None:
        self.open = False
        self.inv = hsm.Inventory()
        self.tree.clear()
        self._locked(True)

    def refresh(self) -> None:
        if self.state and not self.open:
            self.run(lambda d: d.app("hsm", fresh=True).pin_state(), self._pin)
        elif self.state:
            self.load()

    def _pin(self, st) -> None:
        ready, left = st
        self.pinstate.setText("Le HSM n'est pas encore initialisé : ouvrez la page Initialisation HSM." if not ready else
                              "Le PIN utilisateur est bloqué. Le SO-PIN permet de le débloquer." if left == 0 else
                              f"Le PIN utilisateur est nécessaire. {left} essai(s) restant(s)." if left else "Le PIN utilisateur est nécessaire.")
        self.b_unlock.setEnabled(ready and left != 0)
        self.b_unblock.setEnabled(ready)

    def unlock(self) -> None:
        r = ask(self, "PIN utilisateur du HSM", [("p", "PIN", "password")], ok="Déverrouiller")
        if r:
            self.run(lambda d: (d.unlock("hsm", r["p"]).inventory(), d.hsm.puk_status()), self.show_all, fail=lambda e: self.refresh())

    def unblock(self) -> None:
        r = ask(self, "Débloquer le PIN", [("so", "SO-PIN", "password"), ("n", "Nouveau PIN (facultatif)", "password"), ("c", "Confirmation", "password")],
                check=same("n", "c"), note="Sans nouveau PIN, seul le compteur d'essais est remis à zéro. Le HSM doit l'autoriser dans ses options.")
        if r:
            self.run(lambda d: d.app("hsm", fresh=True).unblock_pin(r["so"], r["n"] or None), lambda _: self.refresh(), "PIN débloqué.")

    def change_pin(self) -> None:
        r = ask(self, "Changer un PIN du HSM", [("w", "Code", "combo", ["PIN utilisateur", "SO-PIN"]), ("o", "Actuel", "password"), ("n", "Nouveau", "password"),
                                                  ("c", "Confirmation", "password")], check=same("n", "c"))
        if r:
            so = r["w"] == "SO-PIN"

            def job(d):
                d.hsm.change_pin(r["o"], r["n"], so)
                if not so:
                    d.secrets["hsm"] = r["n"]
            self.run(job, done="Code changé.")

    def lock(self) -> None:
        self.run(lambda d: d.lock("hsm"), lambda _: (self.reset(), self.refresh()))

    def load(self) -> None:
        self.run(lambda d: (d.hsm.inventory(), d.hsm.puk_status()), self.show_all)

    # --- clés d'authentification -------------------------------------------------------------
    def show_all(self, res) -> None:
        self.show_inv(res[0])
        p = self.puk = res[1]
        self.pka.setVisible(p is not None)
        if p:
            names = ", ".join(f"{n[0]}{' ✓' if n[1] else ''}" for n in p.names if n) or "aucune"
            left = p.needed - p.done
            self.pka_text.setText(f"Ce HSM exige {p.needed} clé(s) en plus du PIN. Enregistrées : {names} ({p.missing} place(s) libre(s)). "
                                  + (f"Il manque {left} authentification(s) pour utiliser les clés." if left > 0 else "Le nombre exigé est atteint."))
            self.b_login.setEnabled(left > 0 and any(n and not n[1] for n in p.names))
            self.b_reg.setEnabled(p.missing > 0)

    def pka_register(self) -> None:
        r = ask(self, "Enregistrer une clé d'authentification", [("f", "Clé publique", "open", "Clés publiques (*.pem *.crt *.cer *.cvreq *.der)"), ("n", "Nom", "text")],
                check=lambda d: None if d["f"] and d["n"] else "Le fichier et le nom sont nécessaires.",
                note="Clé sur courbe elliptique seulement, par exemple la clé publique exportée d'un second HSM. Elle ne pourra être ni retirée, ni remplacée "
                     "sauf si le HSM l'autorise depuis son initialisation.")
        if r:
            self.run(lambda d: d.hsm.register_puk(hsm.load_public(Path(r["f"]).read_bytes()), r["n"]), lambda _: self.load(), "Clé enregistrée.")

    def pka_login(self) -> None:
        names = [n[0] for n in self.puk.names if n and not n[1]]
        way = ["Avec un fichier de clé privée", "Avec un autre HSM"]
        r = ask(self, "S'authentifier par clé", [("n", "Clé", "combo", names), ("w", "Signature", "combo", way)], ok="Continuer")
        if not r:
            return

        def ready(message):
            self.challenge = message
            if r["w"] == way[0]:
                q = ask(self, f"Clé privée de {r['n']}", [("f", "Fichier", "open", "Clés (*.pem *.key *.p8 *.der *.p12 *.pfx)"), ("p", "Mot de passe", "password")],
                        check=lambda d: None if d["f"] else "Choisissez un fichier.", note="La clé signe le défi sur cet ordinateur ; elle n'est pas conservée.")
                if q:
                    self._pka_send(r["n"], lambda: hsm.sign_challenge(hsm.load_private(Path(q["f"]).read_bytes(), q["p"])[0], message))
            elif save_bytes(self, "Enregistrer le défi à signer", "defi-hsm.bin", message):
                q = ask(self, "Signature du défi", [("f", "Fichier de signature", "open")], check=lambda d: None if d["f"] else "Choisissez un fichier.",
                        note="Signez defi-hsm.bin avec l'autre HSM (onglet Chiffrement, EC-SHA256), sans débrancher celui-ci, puis donnez ici le fichier obtenu.")
                if q:
                    self._pka_send(r["n"], lambda: Path(q["f"]).read_bytes())
        # Toutes les clés signent le même défi : en demander un nouveau annulerait les précédentes.
        self.run(lambda d: self.challenge if self.puk.done and self.challenge else d.hsm.puk_challenge(), ready)

    def _pka_send(self, name: str, make) -> None:
        self.run(lambda d: d.hsm.puk_authenticate(name, make()), lambda _: self.load(), "Clé acceptée.", fail=lambda e: self.state and self.load())

    # --- onglet Clés --------------------------------------------------------------------
    def _keys(self) -> QWidget:
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(0, 12, 0, 0)
        v.addLayout(row(button("Actualiser", self.load), button("Changer un PIN…", self.change_pin), button("Verrouiller", self.lock),
                        None, button("Créer une part DKEK…", self.new_share), stretch=False))
        sp = QSplitter()
        self.tree = QTreeWidget()
        self.tree.setHeaderHidden(True)
        self.tree.itemSelectionChanged.connect(self._select)
        self.detail = QWidget()
        self.dv = QVBoxLayout(self.detail)
        self.dv.setContentsMargins(10, 0, 0, 0)
        sp.addWidget(self.tree)
        sp.addWidget(scroll(self.detail))
        sp.setSizes([290, 570])
        sp.setChildrenCollapsible(False)
        v.addWidget(sp, 1)
        return w

    def show_inv(self, inv: hsm.Inventory) -> None:
        self.open = True
        self.inv = inv
        self._locked(False)
        old = self.tree.currentItem()
        old_id = old.data(0, Qt.UserRole + 1) if old else ""
        self.tree.blockSignals(True)
        self.tree.clear()
        found = None

        def node(parent, text, kind, obj, ident):
            nonlocal found
            it = QTreeWidgetItem([text])
            it.setData(0, Qt.UserRole, (kind, obj))
            it.setData(0, Qt.UserRole + 1, ident)
            parent.addChild(it) if isinstance(parent, QTreeWidgetItem) else parent.addTopLevelItem(it)
            it.setExpanded(True)
            if ident == old_id:
                found = it
            return it
        domains = inv.domains or [hsm.Domain(0, False)]
        known = set()
        for d in domains:
            known.add(d.index)
            state = "non créé" if not d.exists else "sans DKEK" if d.shares == 0 else f"{d.missing} part(s) DKEK manquante(s)" if d.missing else "prêt"
            n = node(self.tree, f"Domaine {d.index} ({state})", "domain", d, f"d{d.index}")
            for k in inv.keys:
                if (k.domain or 0) == d.index:
                    node(n, f"{k.label}   {k.type_name}", "key", k, f"k{k.id}")
        for k in inv.keys:
            if (k.domain or 0) not in known:
                node(self.tree, f"{k.label}   {k.type_name}", "key", k, f"k{k.id}")
        c = node(self.tree, "Certificats", "certs", None, "certs")
        for i, x in enumerate(inv.certs):
            node(c, x.label, "cert", x, f"c{x.fid}-{i}")
        o = node(self.tree, "Objets de données", "objects", None, "objects")
        for x in inv.data:
            node(o, f"{x.label}   {'privé' if x.private else 'public'}", "data", x, f"o{x.private}{x.id}")
        self.tree.blockSignals(False)
        self.tree.setCurrentItem(found or self.tree.topLevelItem(0))
        self._select()
        self._key_choices()

    def _select(self) -> None:
        while self.dv.count():
            i = self.dv.takeAt(0)
            if i.widget():
                i.widget().deleteLater()
        it = self.tree.currentItem()
        if it:
            kind, obj = it.data(0, Qt.UserRole)
            panel = getattr(self, f"_show_{kind}")(obj)
            tips.apply("hsm", panel)
            self.dv.addWidget(panel)
        self.dv.addStretch(1)

    def _show_domain(self, d: hsm.Domain) -> QWidget:
        c = Card(f"Domaine de clés {d.index}")
        if not d.exists:
            return c.add(muted("Ce domaine n'est pas encore créé. Une DKEK, formée d'une ou plusieurs parts, y chiffrera les clés exportées."),
                         row(button("Créer le domaine…", lambda: self.setup_domain(d), "primary")))
        f = Facts(["Parts DKEK", "Parts manquantes", "KCV", "Clés"])
        f.set("Parts DKEK", d.shares)
        f.set("Parts manquantes", d.missing, theme.WARN if d.missing else "")
        f.set("KCV", d.kcv if d.shares and not d.missing else "")
        f.set("Clés", sum((k.domain or 0) == d.index for k in self.inv.keys))
        c.add(f)
        if d.missing:
            c.add(row(button("Importer une part DKEK…", lambda: self.import_share(d), "primary")))
        else:
            c.add(row(button("Générer une clé…", lambda: self.generate(d), "primary")))
            c.add(row(*([button("Importer une clé chiffrée…", self.unwrap), button("Importer un P12 ou PEM…", lambda: self.import_plain(d))] if d.shares else [])))
        if not d.shares:
            c.add(muted("Sans DKEK, les clés de ce domaine ne peuvent ni être exportées ni être importées."))
        if d.index or d.shares:
            c.add(row(button("Effacer la DKEK…", lambda: self.clear_domain(d), "danger"), button("Supprimer le domaine…", lambda: self.delete_domain(d), "danger")))
        return c

    def _show_key(self, k: hsm.Key) -> QWidget:
        c = Card(k.label)
        f = Facts(["Identifiant", "Type", "Taille", "Domaine", "Utilisations restantes", "Certificat"])
        f.set("Identifiant", k.id)
        f.set("Type", k.type_name)
        f.set("Taille", f"{k.bits} bits" if k.bits else "")
        f.set("Domaine", k.domain)
        f.set("Utilisations restantes", "Illimité" if k.counter in (None, 0xFFFFFFFF) else k.counter)
        f.set("Certificat", k.x509.subject.rfc4514_string() if k.x509 else (f"{k.cvc.chr} (demande CVC)" if k.cvc and k.cvc.chr else k.cvc and "Demande CVC"))
        c.add(f, muted("Usages permis"), label(", ".join(map(algo_name, k.allowed)) if k.allowed else "Tous", wrap=True))
        b = [button("Changer l'étiquette…", lambda: self.relabel(k))]
        if k.public_key:
            b.append(button("Exporter la clé publique…", lambda: self.save(f"{k.label}.pem", hsm.public_pem(k.public_key), "PEM (*.pem)")))
        if k.x509 or k.cvc:
            b.append(button("Exporter le certificat…", lambda: self.export_key_cert(k)))
        c.add(row(*b))
        if k.public_key and k.curve not in ("x25519", "x448"):
            c.add(row(button("Demander un certificat (CSR)…", lambda: self.csr(k)), button("Certificat autosigné…", lambda: self.self_signed(k)),
                      button("Installer un certificat…", lambda: self.attach(k))))
        c.add(row(button("Exporter chiffrée (wrap)…", lambda: self.wrap(k)), button("Supprimer…", lambda: self.delete_key(k), "danger")))
        return c

    def _show_certs(self, _) -> QWidget:
        return Card("Certificats", "Certificats de confiance rangés dans le HSM.").add(row(button("Importer un certificat…", self.import_cert, "primary")))

    def _show_cert(self, x: hsm.Certificate) -> QWidget:
        c = Card(x.label)
        if x.x509:
            f = Facts(["Sujet", "Émetteur", "Valable jusqu'au", "Numéro de série"])
            f.set("Sujet", x.x509.subject.rfc4514_string())
            f.set("Émetteur", x.x509.issuer.rfc4514_string())
            f.set("Valable jusqu'au", f"{x.x509.not_valid_after_utc:%d/%m/%Y}")
            f.set("Numéro de série", f"{x.x509.serial_number:x}")
        else:
            f = Facts(["Titulaire (CHR)", "Autorité (CAR)"])
            f.set("Titulaire (CHR)", x.cvc.chr if x.cvc else "")
            f.set("Autorité (CAR)", x.cvc.car if x.cvc else "")
        b = [button("Exporter…", lambda: self.save(f"{x.label}.{'crt' if x.x509 else 'cvcert'}", x.raw))]
        if x.fid != hsm.EF_TERMCA:
            b.append(button("Supprimer…", lambda: self.delete_cert(x), "danger"))
        return c.add(f, row(*b))

    def _show_objects(self, _) -> QWidget:
        return Card("Objets de données", "Un objet public se lit sans PIN ; un objet privé exige le PIN.").add(
            row(button("Importer un fichier…", lambda: self.import_data(False), "primary"), button("Saisir en hexadécimal…", lambda: self.import_data(True))))

    def _show_data(self, x: hsm.DataObject) -> QWidget:
        c = Card(x.label)
        f = Facts(["Accès", "Taille"])
        f.set("Accès", "Privé" if x.private else "Public")
        f.set("Taille", f"{x.size} octets")
        return c.add(f, row(button("Exporter…", lambda: self.run(lambda d: d.hsm.read_data(x), lambda b: self.save(x.label, b))),
                            button("Supprimer…", lambda: self.delete_data(x), "danger")))

    def save(self, name: str, data: bytes, pattern: str = "Tous les fichiers (*)") -> None:
        safe = "".join("_" if ch in '\\/:*?"<>|' else ch for ch in name)
        if save_bytes(self, "Enregistrer", safe, data, pattern):
            self.win.notify("Fichier enregistré.")

    def act(self, fn, done: str) -> None:
        self.run(lambda d: (fn(d.hsm), d.hsm.inventory(), d.hsm.puk_status())[1:], self.show_all, done, fail=lambda e: self.state and self.load())

    # domaines
    def setup_domain(self, d) -> None:
        r = ask(self, f"Créer le domaine {d.index}", [("n", "Nombre de parts DKEK", "int", (1, 10, 1))],
                note="Toutes les parts seront nécessaires pour recomposer la DKEK. Une seule suffit pour un usage personnel.")
        if r:
            self.act(lambda h: h.setup_domain(d.index, r["n"]), "Domaine créé. Importez maintenant ses parts DKEK.")

    def new_share(self) -> None:
        def check(d):
            if not d["f"]:
                return "Choisissez un fichier."
            if d["n"]:
                return "Laissez le mot de passe vide : il sera tiré au hasard et partagé." if d["p"] else \
                    None if 2 <= d["k"] <= d["n"] else "Le minimum doit aller de 2 au nombre de personnes."
            return "Un mot de passe est nécessaire." if not d["p"] else same("p", "q")(d)
        r = ask(self, "Créer une part DKEK", [("f", "Fichier", "save", PBE), ("p", "Mot de passe", "password"), ("q", "Confirmation", "password"),
                ("n", "Ou partager entre (personnes)", "int", (0, 16, 0)), ("k", "Personnes nécessaires", "int", (2, 16, 2))], check=check,
                note="Gardez ce fichier et son mot de passe à l'abri : sans eux, les clés exportées seront perdues. Le calcul prend une dizaine de secondes.")
        if r:
            pw, parts = hsm.split_password(r["k"], r["n"]) if r["n"] else (r["p"], [])

            def ok(_):
                if parts:
                    show_text(self, "Fragments du mot de passe", "\n".join(p.text(r["k"], r["n"]) for p in parts),
                              "Remettez un fragment à chaque personne, puis fermez. PicoDesk n'en garde aucune copie. Format commun avec sc-hsm-tool.")
            self.run(lambda d: Path(r["f"]).write_bytes(hsm.create_dkek_share(pw)), ok, done="Part DKEK enregistrée.")

    def import_share(self, d) -> None:
        r = ask(self, f"Importer une part DKEK (domaine {d.index})", [("f", "Fichier", "open", PBE), ("p", "Mot de passe", "password"), ("s", "Ou fragments", "area")],
                check=lambda x: None if x["f"] else "Choisissez un fichier.", note="Si le mot de passe a été partagé, collez les fragments les uns sous les autres. "
                "Le déchiffrement prend une dizaine de secondes.")
        if r:
            self.act(lambda h: h.import_share(d.index, hsm.open_dkek_share(
                Path(r["f"]).read_bytes(), hsm.join_password(hsm.Custodian.parse(r["s"])) if r["s"].strip() else r["p"])), "Part DKEK importée.")

    def clear_domain(self, d) -> None:
        if confirm(self, "Effacer la DKEK ?", "Il faudra réimporter toutes ses parts pour exporter ou importer des clés dans ce domaine.", "Effacer"):
            self.act(lambda h: h.clear_domain(d.index), "DKEK effacée.")

    def delete_domain(self, d) -> None:
        if confirm(self, f"Supprimer le domaine {d.index} ?", "Le domaine doit être vide.", "Supprimer"):
            self.act(lambda h: h.delete_domain(d.index), "Domaine supprimé.")

    # clés
    def generate(self, d) -> None:
        types = [f"EC {c}" for c in hsm.CURVES] + ["RSA 2048", "RSA 3072", "RSA 4096", "RSA 1024"] + [f"AES {b}" for b in hsm.AES_GEN]
        r = ask(self, f"Générer une clé (domaine {d.index})", [("t", "Type", "combo", types), ("l", "Étiquette", "text"),
                ("n", "Utilisations (0 = illimité)", "int", (0, 2_000_000_000, 0)), ("all", "Permettre tous les usages", "check", True)]
                + [(p, p, "check", False) for p in hsm.PURPOSES],
                note="Pour restreindre la clé, décochez « tous les usages » et cochez les usages voulus. Une clé RSA 4096 peut demander plusieurs minutes.",
                check=lambda x: "Donnez une étiquette." if not x["l"] else "Cochez au moins un usage." if not x["all"] and not any(x[p] for p in hsm.PURPOSES) else None)
        if not r:
            return
        kind, param = r["t"].split(" ", 1)
        allowed = None if r["all"] else [a for p, m in hsm.PURPOSES.items() if r[p] for a in m[kind]]
        if allowed == []:
            return self.win.notify("Aucun de ces usages ne s'applique à ce type de clé.", error=True)
        self.act(lambda h: h.generate(kind, param if kind == "EC" else int(param), r["l"], d.index, r["n"] or None, allowed), "Clé générée.")

    def _dkek_fields(self) -> list[tuple]:
        return [("dk", "Parts DKEK du domaine", "openmany", PBE), ("dp", "Mot de passe des parts", "password")]

    def import_plain(self, d) -> None:
        r = ask(self, f"Importer une clé (domaine {d.index})", [("f", "Clé (P12, PKCS#8, PEM)", "open", "Clés (*.p12 *.pfx *.pem *.key *.der *.p8)"),
                ("p", "Mot de passe de la clé", "password"), ("l", "Étiquette", "text"), *self._dkek_fields()],
                check=lambda x: None if x["f"] and x["dk"] else "Le fichier de clé et les parts DKEK sont nécessaires.",
                note="La clé est chiffrée par la DKEK sur cet ordinateur avant d'être envoyée. Comptez une dizaine de secondes par part.")
        if r:
            def job(h):
                key, cert, name = hsm.load_private(Path(r["f"]).read_bytes(), r["p"])
                dkek = hsm.combine_shares([hsm.open_dkek_share(Path(p).read_bytes(), r["dp"]) for p in r["dk"].split(";")])
                h.import_plain(key, dkek, d, r["l"] or name or Path(r["f"]).stem, cert)
            self.act(job, "Clé importée.")

    def unwrap(self) -> None:
        r = ask(self, "Importer une clé chiffrée", [("f", "Fichier", "open"), ("l", "Étiquette (facultative)", "text")],
                check=lambda x: None if x["f"] else "Choisissez un fichier.", note="Fichier produit par l'export chiffré de PicoDesk ou par sc-hsm-tool.")
        if r:
            self.act(lambda h: h.unwrap(Path(r["f"]).read_bytes(), label=r["l"] or None), "Clé importée.")

    def wrap(self, k) -> None:
        self.run(lambda d: d.hsm.wrap(k.id), lambda b: self.save(f"{k.label}.key", b))

    def relabel(self, k) -> None:
        r = ask(self, "Changer l'étiquette", [("l", "Étiquette", "text", k.label)], check=lambda x: None if x["l"] else "L'étiquette est vide.")
        if r:
            self.act(lambda h: h.set_label(k.id, r["l"]), "Étiquette changée.")

    def export_key_cert(self, k) -> None:
        if k.x509:
            self.save(f"{k.label}.crt", k.x509.public_bytes(Encoding.PEM))
        else:
            self.run(lambda d: d.hsm.read(hsm.EE_CERT << 8 | k.id), lambda b: self.save(f"{k.label}.cvreq", b))

    def csr(self, k) -> None:
        r = ask(self, f"Demande de certificat : {k.label}", [("s", "Nom ou sujet complet", "text", k.label)], check=lambda x: None if x["s"] else "Le nom est nécessaire.",
                note="La clé du HSM signe la demande. Sujet complet possible : CN=Alice,O=Exemple.")
        if r:
            self.run(lambda d: d.hsm.csr(k, hsm.common_name(r["s"])), lambda b: self.save(f"{k.label}.csr", b, "Demande DER (*.csr)"))

    def self_signed(self, k) -> None:
        r = ask(self, f"Certificat autosigné : {k.label}", [("s", "Nom ou sujet complet", "text", k.label), ("y", "Validité (années)", "int", (1, 30, 5))],
                check=lambda x: None if x["s"] else "Le nom est nécessaire.", note="Il prendra la place du certificat ou de la demande CVC rangés avec cette clé.")
        if r:
            self.act(lambda h: h.attach_certificate(k, h.self_signed(k, hsm.common_name(r["s"]), 365 * r["y"])), "Certificat créé.")

    def attach(self, k) -> None:
        r = ask(self, f"Installer un certificat : {k.label}", [("f", "Fichier", "open", "Certificats (*.pem *.crt *.cer *.der)")], check=lambda x: None if x["f"] else "Choisissez un fichier.",
                note="Le certificat reçu de votre autorité pour cette clé. Il prendra la place du certificat ou de la demande CVC actuels.")
        if r:
            self.act(lambda h: h.attach_certificate(k, hsm.load_x509(Path(r["f"]).read_bytes())), "Certificat installé.")

    def delete_key(self, k) -> None:
        if confirm(self, f"Supprimer la clé « {k.label} » ?", "Tout ce qui est chiffré ou signé avec elle en dépend. Sans export chiffré, elle sera "
                   "irrécupérable.", "Supprimer", typed="SUPPRIMER"):
            self.act(lambda h: h.delete_key(k.id), "Clé supprimée.")

    # certificats et objets
    def import_cert(self) -> None:
        r = ask(self, "Importer un certificat", [("f", "Fichier", "open", "Certificats (*.pem *.crt *.cer *.der)"), ("l", "Étiquette", "text")],
                check=lambda x: None if x["f"] else "Choisissez un fichier.")
        if r:
            self.act(lambda h: h.import_certificate(Path(r["f"]).read_bytes(), r["l"] or Path(r["f"]).stem), "Certificat importé.")

    def delete_cert(self, x) -> None:
        if confirm(self, f"Supprimer le certificat « {x.label} » ?", "", "Supprimer"):
            self.act(lambda h: h.delete_certificate(x.fid), "Certificat supprimé.")

    def import_data(self, as_hex: bool) -> None:
        first = ("d", "Contenu", "hex") if as_hex else ("d", "Fichier", "open")
        r = ask(self, "Importer un objet", [first, ("l", "Étiquette", "text"), ("p", "Objet privé (protégé par le PIN)", "check")],
                check=lambda x: None if x["d"] and x["l"] else "Le contenu et l'étiquette sont nécessaires.")
        if r:
            self.act(lambda h: h.import_data(r["d"] if as_hex else Path(r["d"]).read_bytes(), r["l"], r["p"]), "Objet importé.")

    def delete_data(self, x) -> None:
        if confirm(self, f"Supprimer l'objet « {x.label} » ?", "", "Supprimer"):
            self.act(lambda h: h.delete_data(x), "Objet supprimé.")

    # --- entrée / sortie commune --------------------------------------------------------------
    def _io(self, name: str) -> tuple[Card, dict]:
        c = Card("Données")
        t, f = QRadioButton("Texte"), QRadioButton("Fichiers")
        t.setChecked(True)
        inp, out = QPlainTextEdit(), QPlainTextEdit()
        for w in (inp, out):
            w.setFixedHeight(92)
        out.setReadOnly(True)
        hexa = QCheckBox("L'entrée est en hexadécimal")
        fi, fo = PathField(), PathField(save=True)
        tw, fw = QWidget(), QWidget()
        tf, ff = QFormLayout(tw), QFormLayout(fw)
        for l in (tf, ff):
            l.setContentsMargins(0, 0, 0, 0)
            l.setSpacing(9)
        tf.addRow("Entrée", inp)
        tf.addRow("", hexa)
        tf.addRow("Résultat", out)
        ff.addRow("Fichier d'entrée", fi)
        ff.addRow("Fichier de sortie", fo)
        fw.hide()
        f.toggled.connect(lambda on: (fw.setVisible(on), tw.setVisible(not on)))
        c.add(row(t, f), tw, fw)
        return c, {"file": f, "in": inp, "out": out, "hex": hexa, "fi": fi, "fo": fo}

    @staticmethod
    def _input(io: dict) -> bytes:
        if io["file"].isChecked():
            p = Path(io["fi"].edit.text())
            if not io["fo"].edit.text().strip():
                raise DeviceError("Choisissez un fichier de sortie.")
            if not p.is_file():
                raise DeviceError("Fichier d'entrée introuvable.")
            return p.read_bytes()
        s = io["in"].toPlainText()
        try:
            return bytes.fromhex(s) if io["hex"].isChecked() else s.encode()
        except ValueError:
            raise DeviceError("L'entrée n'est pas de l'hexadécimal valide.") from None

    def _output(self, io: dict, data: bytes, text: bool = False) -> None:
        if io["file"].isChecked():
            Path(io["fo"].edit.text()).write_bytes(data)
            return self.win.notify(f"{len(data)} octets écrits.")
        shown = data.hex()
        if text:
            try:
                s = data.decode()
                shown = s if s.isprintable() or "\n" in s else shown
            except UnicodeDecodeError:
                pass
        io["out"].setPlainText(shown)

    # --- onglet Chiffrement ------------------------------------------------------------------------
    def _cipher(self) -> QWidget:
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(0, 12, 0, 0)
        v.setSpacing(14)
        c = Card("Opération")
        form = QFormLayout()
        form.setSpacing(10)
        self.c_key, self.c_op, self.c_algo = QComboBox(), QComboBox(), QComboBox()
        self.c_iv, self.c_aad = QLineEdit(), QLineEdit()
        self.c_len, self.c_iter = QSpinBox(), QSpinBox()
        self.c_len.setRange(1, 1024)
        self.c_len.setValue(32)
        self.c_iter.setRange(1, 1_000_000)
        self.c_iter.setValue(10_000)
        self.c_iv.setPlaceholderText("hexadécimal")
        self.c_aad.setPlaceholderText("hexadécimal, facultatif")
        self.c_form = form
        for t, x in (("Clé", self.c_key), ("Opération", self.c_op), ("Algorithme", self.c_algo), ("IV, nonce ou sel", self.c_iv),
                     ("Données authentifiées", self.c_aad), ("Longueur de sortie", self.c_len), ("Itérations PBKDF2", self.c_iter)):
            form.addRow(t, x)
        self.c_rand = button("IV aléatoire", self._random_iv)
        c.add(form, row(self.c_rand))
        self.c_key.currentIndexChanged.connect(self._ops)
        self.c_op.currentIndexChanged.connect(self._algos)
        self.c_algo.currentIndexChanged.connect(self._fields)
        d, self.c_io = self._io("cipher")
        v.addWidget(c)
        v.addWidget(d)
        v.addLayout(row(button("Exécuter", self.run_cipher, "primary")))
        v.addStretch(1)
        return w

    def _key_choices(self) -> None:
        cur = self.c_key.currentData()
        self.c_key.blockSignals(True)
        self.c_key.clear()
        for k in self.inv.keys:
            self.c_key.addItem(f"{k.label} · {k.type_name} · n° {k.id}", k)
            if cur and cur.id == k.id:
                self.c_key.setCurrentIndex(self.c_key.count() - 1)
        self.c_key.blockSignals(False)
        self._ops()

    def _ops(self) -> None:
        k = self.c_key.currentData()
        ops = [] if not k else {"RSA": ["Signer", "Déchiffrer"], "AES": ["Chiffrer", "Déchiffrer", "MAC", "Dériver (KDF)"]}.get(
            k.kind, ["Échange ECDH"] if k.curve in ("x25519", "x448") else ["Signer"] if k.curve in ("ed25519", "ed448") else ["Signer", "Échange ECDH"])
        self.c_op.clear()
        self.c_op.addItems(ops)

    def _algos(self) -> None:
        k, op = self.c_key.currentData(), self.c_op.currentText()
        self.c_algo.clear()
        if not k or not op:
            return
        if op == "Signer":
            a = [n for n, v in hsm.SIGN_RSA.items()] if k.kind == "RSA" else ["EDDSA"] if k.curve.startswith("ed") else list(hsm.SIGN_EC)
        elif op == "Échange ECDH":
            a = ["ECDH"]
        elif k.kind == "RSA":
            a = list(hsm.DECRYPT_RSA)
        else:
            a = hsm.MACS if op == "MAC" else hsm.KDFS if op.startswith("Dériver") else hsm.AES_MODES
        self.c_algo.addItems(a)
        for best in ("EC-SHA256", "RSA-PKCS1-SHA256", "RSA-OAEP", "AES-GCM", "HMAC-SHA256"):
            if best in a:
                self.c_algo.setCurrentText(best)

    def _fields(self) -> None:
        op, a = self.c_op.currentText(), self.c_algo.currentText()
        sym = op in ("Chiffrer", "Déchiffrer") and a in hsm.AES_MODES
        kdf = op.startswith("Dériver")
        show = {self.c_iv: sym and a != "AES-ECB" or kdf and not a.startswith("X963"), self.c_aad: a in hsm.AEAD, self.c_len: kdf, self.c_iter: a.startswith("PBKDF2")}
        for w, on in show.items():
            self.c_form.setRowVisible(w, on)
        self.c_rand.setVisible(show[self.c_iv])

    def _random_iv(self) -> None:
        import os
        self.c_iv.setText(os.urandom(12 if self.c_algo.currentText() in hsm.AEAD else 16).hex())

    def run_cipher(self) -> None:
        k, op, a = self.c_key.currentData(), self.c_op.currentText(), self.c_algo.currentText()
        if not k:
            return self.win.notify("Choisissez une clé.", error=True)
        try:
            data = self._input(self.c_io)
            iv, aad = bytes.fromhex(self.c_iv.text()), bytes.fromhex(self.c_aad.text())
        except (DeviceError, ValueError) as e:
            return self.win.notify(str(e) if isinstance(e, DeviceError) else "L'IV et les données authentifiées doivent être en hexadécimal.", error=True)
        if op == "Chiffrer" and a not in ("AES-ECB",) and not iv:
            return self.win.notify("Donnez un IV, ou cliquez sur « IV aléatoire ». Notez-le : il servira au déchiffrement.", error=True)
        mark = (k.id, iv) if op == "Chiffrer" and iv else None
        if mark in self.used_ivs:
            return self.win.notify("Cet IV a déjà servi avec cette clé : le reprendre pourrait révéler vos données. Notez-le s'il le faut encore, puis cliquez sur « IV aléatoire ».", error=True)
        n, it = self.c_len.value(), self.c_iter.value()

        def job(d):
            h = d.hsm
            if op == "Signer":
                return h.sign(k, a, data)
            if op == "Échange ECDH":
                return h.ecdh(k, data)
            if op == "MAC":
                return h.mac(k, a, data)
            if op.startswith("Dériver"):
                return h.kdf(k, a, data, iv, n, it)
            return h.decrypt_rsa(k, a, data) if k.kind == "RSA" else h.cipher(k, a, data, iv, aad, op == "Chiffrer")

        def ok(r):
            if mark:
                self.used_ivs.add(mark)
            self._output(self.c_io, r, op == "Déchiffrer")
        self.run(job, ok)

    # --- onglet BIP32 ------------------------------------------------------------------------------------
    def _bip(self) -> QWidget:
        w = QWidget()
        v = QVBoxLayout(w)
        v.setContentsMargins(0, 12, 0, 0)
        v.setSpacing(14)
        c = Card("Clé maître et chemin")
        form = QFormLayout()
        form.setSpacing(10)
        self.b_id = QSpinBox()
        self.b_id.setRange(0, 9)
        self.b_path = QLineEdit("m/44h/0h/0h/0/0")
        form.addRow("Clé maître", self.b_id)
        form.addRow("Chemin", self.b_path)
        c.add(form, row(button("Créer la clé maître…", self.hd_init), button("Dériver la clé publique", self.hd_derive, "primary")))
        v.addWidget(c)
        x = Card("Clé publique étendue (xpub)")
        self.b_xpub = QLineEdit()
        self.b_json = QPlainTextEdit()
        self.b_json.setReadOnly(True)
        self.b_json.setFixedHeight(150)
        x.add(self.b_xpub, row(button("Décoder", self.hd_decode)), self.b_json)
        v.addWidget(x)
        d, self.b_io = self._io("bip")
        d.add(muted("L'empreinte SHA-256 des données est signée avec la clé du chemin ci-dessus."), row(button("Signer", self.hd_sign, "primary")))
        v.addWidget(d)
        v.addStretch(1)
        return w

    def hd_init(self) -> None:
        i = self.b_id.value()
        r = ask(self, f"Créer la clé maître {i}", [("c", "Courbe", "combo", hsm.Hsm.HD_CURVES), ("s", "Graine", "hex")], danger=True, ok="Créer",
                note="Laissez la graine vide pour que le HSM en tire une au hasard ; elle ne pourra pas être sauvegardée. "
                     "Une clé maître déjà présente sous ce numéro sera remplacée et ses fonds ou données deviendront inaccessibles.", typed="CRÉER")
        if r:
            self.run(lambda d: d.hsm.hd_init(i, r["c"], r["s"]), done=f"Clé maître {i} créée.")

    def hd_derive(self) -> None:
        i, p = self.b_id.value(), self.b_path.text()
        self.run(lambda d: d.hsm.hd_derive(i, p), lambda s: (self.b_xpub.setText(s), self.hd_decode()))

    def hd_decode(self) -> None:
        try:
            self.b_json.setPlainText(json.dumps(hsm.decode_xpub(self.b_xpub.text()), indent=2))
        except DeviceError as e:
            self.win.notify(str(e), error=True)

    def hd_sign(self) -> None:
        try:
            digest = hashlib.sha256(self._input(self.b_io)).digest()
        except DeviceError as e:
            return self.win.notify(str(e), error=True)
        i, p = self.b_id.value(), self.b_path.text()
        self.run(lambda d: d.hsm.hd_sign(i, p, digest), lambda r: self._output(self.b_io, r))


class Initialize(Page):
    title = "Initialisation HSM"
    needs = "hsm"

    def build(self) -> None:
        self.box.addWidget(Card("Attention", "Initialiser le HSM détruit toutes ses clés, ses certificats, ses objets et ses domaines."))
        c = Card("Codes")
        f = QFormLayout()
        f.setSpacing(10)
        self.pin, self.pin2, self.so, self.retries = QLineEdit(), QLineEdit(), QLineEdit(), QSpinBox()
        for w in (self.pin, self.pin2):
            w.setEchoMode(QLineEdit.Password)
        self.so.setPlaceholderText("16 chiffres hexadécimaux")
        self.so.setMaxLength(16)
        self.retries.setRange(1, 10)
        self.retries.setValue(3)
        for t, w in (("PIN utilisateur (6 à 16)", self.pin), ("Confirmation du PIN", self.pin2), ("SO-PIN", self.so), ("Essais permis", self.retries)):
            f.addRow(t, w)
        c.add(f, row(button("Proposer un SO-PIN aléatoire", self._random)), muted("Notez le SO-PIN et rangez-le à part : il débloque le PIN utilisateur."))
        self.box.addWidget(c)
        k = Card("Sauvegarde des clés")
        self.kind = QComboBox()
        self.kind.addItems(["Domaines de clés indépendants (conseillé)", "DKEK unique partagée en parts", "DKEK aléatoire interne (export limité à ce HSM)",
                            "Aucune DKEK (clés non exportables)"])
        self.number = QSpinBox()
        self.number.setRange(1, 10)
        self.number.setValue(1)
        self.nlabel = label("")
        f = QFormLayout()
        f.setSpacing(10)
        f.addRow("Mode", self.kind)
        f.addRow(self.nlabel, self.number)
        self.kind.currentIndexChanged.connect(self._kind)
        k.add(f)
        self.box.addWidget(k)
        o = Card("Options")
        self.opts = {hsm.OPT_RRC: QCheckBox("Le SO-PIN peut débloquer le PIN et en définir un nouveau"),
                     hsm.OPT_RRC_ONLY: QCheckBox("Le SO-PIN peut aussi remettre le compteur à zéro sans changer le PIN"),
                     hsm.OPT_TRANSPORT: QCheckBox("PIN de transport (à changer avant le premier usage)"),
                     hsm.OPT_BUTTON: QCheckBox("Exiger un appui pour chaque opération"),
                     hsm.OPT_COUNTER_ALL: QCheckBox("Compter les utilisations de toutes les clés"),
                     hsm.OPT_REPLACE_PKA: QCheckBox("Clés d'authentification publiques remplaçables"),
                     hsm.OPT_COMBINED: QCheckBox("Exiger à la fois le PIN et une clé publique")}
        self.opts[hsm.OPT_RRC].setChecked(True)
        o.add(*self.opts.values())
        self.puk, self.pukmin = QSpinBox(), QSpinBox()
        self.puk.setRange(0, 8)
        self.pukmin.setRange(1, 8)
        f = QFormLayout()
        f.setSpacing(10)
        f.addRow("Clés publiques d'authentification", self.puk)
        f.addRow("Nombre minimal exigé", self.pukmin)
        o.add(f, muted("Sans déblocage par SO-PIN, un PIN bloqué oblige à tout réinitialiser."))
        self.box.addWidget(o)
        self.box.addLayout(row(button("Initialiser le HSM…", self.go, "danger")))
        self._kind()

    def reset(self) -> None:
        for w in (self.pin, self.pin2, self.so):
            w.clear()

    def _random(self) -> None:
        import os
        self.so.setText(os.urandom(8).hex())

    def _kind(self) -> None:
        i = self.kind.currentIndex()
        self.nlabel.setText("Nombre de domaines" if i == 0 else "Nombre de parts DKEK")
        for w in (self.nlabel, self.number):
            w.setToolTip(tips.bubble(tips.find("hsminit", self.nlabel.text())))
        self.number.setVisible(i < 2)
        self.nlabel.setVisible(i < 2)

    def go(self) -> None:
        pin, so, mode, n = self.pin.text(), self.so.text(), self.kind.currentIndex(), self.number.value()
        if pin != self.pin2.text():
            return self.win.notify("Les deux saisies du PIN diffèrent.", error=True)
        if not 6 <= len(pin.encode()) <= 16:
            return self.win.notify("Le PIN doit faire de 6 à 16 caractères.", error=True)
        opts = sum(b for b, w in self.opts.items() if w.isChecked())
        if opts & hsm.OPT_RRC_ONLY:
            opts |= hsm.OPT_RRC
        if opts & hsm.OPT_COMBINED and not self.puk.value():
            return self.win.notify("L'authentification combinée exige au moins une clé publique.", error=True)
        puk = (self.puk.value(), self.pukmin.value()) if self.puk.value() else None
        if puk and puk[1] > puk[0]:
            return self.win.notify("Le minimum exigé dépasse le nombre de clés publiques.", error=True)
        if not confirm(self, "Initialiser le HSM ?", "Toutes les clés et données présentes seront détruites. Avez-vous noté le SO-PIN ?", "Initialiser", typed="INITIALISER"):
            return
        retries = self.retries.value()

        def job(d):
            d.secrets.pop("hsm", None)
            d.app("hsm", fresh=True).initialize(pin, so, retries, opts, dkek=n if mode == 1 else 0 if mode == 2 else None, puk=puk,
                                                domains=n if mode == 0 else None)
            return d.snapshot()

        def ok(st):
            self.win.state = st
            self.reset()
            self.win.pages["hsm"].reset()
            self.win.show_page("hsm")
        self.run(job, ok, "HSM initialisé.")
