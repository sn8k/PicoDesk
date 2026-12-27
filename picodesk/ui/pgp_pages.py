"""Pages OpenPGP et PIV."""
from __future__ import annotations

import os
from datetime import datetime, timedelta, timezone
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from PySide6.QtWidgets import QCheckBox
from yubikit.core.smartcard import ApduError
from yubikit.openpgp import UIF
from yubikit.openpgp import PIN_POLICY as PGP_PIN_POLICY
from yubikit.piv import KEY_TYPE, MANAGEMENT_KEY_TYPE, PIN_POLICY, SLOT, TOUCH_POLICY

from ..appvault import PGP_HANDLES, AppVault
from ..hsm import common_name, load_private, public_pem
from ..pgp import REFS, algorithms_for
from ..pgpkeys import load as load_pgp
from ..tlv import find
from . import theme
from .fido_pages import store
from .widgets import Card, Facts, ask, button, confirm, fill, row, same, save_bytes, selected, table
from .window import Page


class VaultMixin:
    """Copies chiffrées des clés de l'application, pour les clés rattachées au même coffre Pico Vault."""
    vault_app = ""

    def vault_card(self) -> Card:
        return Card("Coffre", "Copies chiffrées de ces clés, restaurables seulement sur une clé rattachée au même coffre Pico Vault.").add(
            row(button("Copier dans le coffre…", self.vault_copy), button("Restaurer une copie…", self.vault_restore),
                button("Rattacher…", lambda: self.win.show_page("enroll")), button("Détacher du coffre…", self.vault_leave, "danger")))

    def vault_run(self, fn, ok=None, done: str = "") -> None:
        """Exécute fn(AppVault) une fois l'application ouverte avec le code qu'elle exige."""
        raise NotImplementedError

    def vault_slots(self) -> dict[int, str]:
        raise NotImplementedError

    def vault_copy(self) -> None:
        slots = self.vault_slots()
        if not slots:
            return self.win.notify("Aucune clé à copier.", error=True)
        r = ask(self, "Copier dans le coffre", [(str(h), n, "check", True) for h, n in slots.items()],
                check=lambda d: None if any(d.values()) else "Choisissez au moins une clé.")
        if r:
            serial = self.state.info.serial if self.state.info else ""
            pick = {h: n for h, n in slots.items() if r[str(h)]}
            self.vault_run(lambda v: sum(store().add(x) for x in v.export(self.vault_app, pick, serial)), lambda n: self.win.notify(f"{n} copie(s) enregistrée(s)."))

    def vault_restore(self) -> None:
        names = {f"{x['what']} · {datetime.fromtimestamp(x['saved']):%d/%m/%Y %H:%M} · clé {x['serial']}": x for x in store().load() if x.get("app") == self.vault_app}
        if not names:
            return self.win.notify("Aucune copie de cette application sur cet ordinateur.", error=True)
        r = ask(self, "Restaurer une copie", [("c", "Copie", "combo", names)], danger=True, ok="Restaurer", typed="REMPLACER",
                note="La clé qui occupe aujourd'hui cet emplacement sera remplacée.")
        if r:
            self.vault_run(lambda v: v.restore(names[r["c"]]), lambda _: self.refresh(), "Copie restaurée.")

    def vault_leave(self) -> None:
        if confirm(self, "Détacher cette application du coffre ?", "Elle ne pourra plus copier ni restaurer de clés avant un nouveau rattachement.", "Détacher"):
            self.vault_run(lambda v: v.leave(), done="Application détachée du coffre.")


class OpenPgp(VaultMixin, Page):
    vault_app = "openpgp"
    title = "OpenPGP"
    needs = "pgp"

    def build(self) -> None:
        c = Card("Carte")
        self.facts = Facts(["Numéro de série", "Version", "Signatures effectuées", "Session", "Titulaire", "Langues", "Adresse de la clé publique",
                            "Identifiant de connexion", "Essais PIN / code / administrateur"])
        self.forced = QCheckBox("Demander le PIN à chaque signature")
        self.forced.clicked.connect(self.toggle_forced)
        self.kdf = QCheckBox("Dériver les PIN avant l'envoi (KDF)")
        self.kdf.clicked.connect(self.toggle_kdf)
        self.b_lock = button("Verrouiller", self.lock)
        self.b_unlock = button("Déverrouiller (administrateur)…", self.unlock, "primary")
        c.add(self.facts, self.forced, self.kdf, row(self.b_unlock, self.b_lock, button("Modifier les informations…", self.edit)))
        c.add(row(button("Changer un PIN…", self.change), button("Débloquer le PIN…", self.unblock), button("Code de déblocage…", self.reset_code),
                  button("Réinitialiser…", self.wipe, "danger")))
        self.b_solo = button("Se passer du PIN administrateur…", self.solo)
        c.add(row(self.b_solo))
        self.box.addWidget(c)
        k = Card("Clés", "Générer une clé remplace celle qui occupe la place : ce qu'elle a chiffré deviendra illisible.")
        k.add(row(button("Générer les trois clés…", self.gen_all), button("Importer des clés existantes…", self.import_keys),
                  button("Exporter les clés publiques…", lambda: self.export(None))))
        self.box.addWidget(k)
        self.cards = {}
        for ref, name in REFS:
            s = Card(name)
            f = Facts(["Empreinte", "Algorithme", "Création", "Origine"])
            touch = QCheckBox("Exiger un appui sur la clé")
            touch.clicked.connect(lambda _=False, r=ref: self.toggle_touch(r))
            exp = button("Exporter la clé publique…", lambda r=ref: self.export(r))
            s.add(f, touch, row(button("Générer…", lambda r=ref: self.gen(r)), exp))
            self.box.addWidget(s)
            self.cards[ref] = (f, touch, exp)
        self.vcard = self.vault_card()
        self.box.addWidget(self.vcard)
        self.admin = False
        self.st = None

    def reset(self) -> None:
        self.admin = False
        self.st = None

    @property
    def v5(self) -> bool:
        i = self.state.info if self.state else None
        return bool(i and i.product == 3 and i.major >= 5)

    def vault_slots(self) -> dict[int, str]:
        return {i + 1: PGP_HANDLES[i + 1] for i, s in enumerate(self.st.slots) if s.present} if self.st else {}

    def vault_run(self, fn, ok=None, done: str = "") -> None:
        self.as_admin(lambda: self.run(lambda d: (d.pgp, fn(AppVault(d.card)))[1], ok, done))

    def solo(self) -> None:
        r = ask(self, "Se passer du PIN administrateur", [("a", "PIN administrateur actuel", "password"), ("o", "PIN utilisateur actuel", "password"),
                ("n", "Nouveau PIN utilisateur", "password"), ("c", "Confirmation", "password")], danger=True,
                check=lambda d: "Au moins 8 caractères." if len(d["n"]) < 8 else same("n", "c")(d),
                note="Un seul PIN servira alors à tout, y compris à changer les clés de la carte : pratique pour une carte personnelle, moins sûr si d'autres "
                     "connaissent votre PIN. Pour revenir en arrière, changez le PIN administrateur (l'actuel sera votre PIN utilisateur).")
        if r:
            def job(d):
                d.pgp.s.verify_pin(r["o"])  # un PIN utilisateur faux doit échouer avant tout changement
                d.pgp.remove_admin(r["a"])
                d.pgp.s.change_pin(r["o"], r["n"])
                d.lock("pgp")
            self.run(job, lambda _: self.refresh(), "Le PIN utilisateur administre maintenant la carte.", fail=lambda e: self.refresh())

    def import_keys(self) -> None:
        r = ask(self, "Importer des clés OpenPGP", [("f", "Clés privées", "open", "OpenPGP (*.asc *.gpg *.pgp *.key)"), ("w", "Phrase secrète", "password")],
                check=lambda d: None if d["f"] else "Choisissez un fichier.",
                note="Fichier produit par « gpg --export-secret-keys ». Il est déchiffré sur cet ordinateur, sans passer par Internet.")
        if not r:
            return

        def got(res):
            ks, uid = res
            names = {k.label: k for k in ks}
            rows = []
            for ref, name in REFS:
                fit = [k.label for k in ks if ("X25519" in k.algorithm) <= (ref == REFS[1][0]) and not (ref == REFS[1][0] and k.algorithm == "Ed25519")]
                want = {0: 2, 1: 0x0C, 2: 0x20}[[x for x, _ in REFS].index(ref)]
                best = next((k.label for k in ks if k.usage & want and k.label in fit), "Ne pas toucher")
                rows.append((name, name, "combo", [best] + [x for x in [*fit, "Ne pas toucher"] if x != best]))
            q = ask(self, f"Clés de {uid or 'ce fichier'}", rows, ok="Importer", check=lambda d: None if any(v in names for v in d.values()) else "Choisissez au moins une clé.",
                    note="Chaque clé garde sa date et son empreinte, donc GnuPG la reconnaîtra. Conservez une copie du fichier d'origine : la carte ne rendra pas ces clés.")
            if not q:
                return
            todo = {ref: names[q[n]] for ref, n in REFS if q[n] in names}
            if self._replace(list(todo)):
                self.act(lambda p: [p.import_key(ref, k) for ref, k in todo.items()], "Clés importées.")
        self.run(lambda d: load_pgp(Path(r["f"]).read_bytes(), r["w"]), got, needs_device=False)

    def refresh(self) -> None:
        self.b_solo.setVisible(self.v5)
        self.vcard.setVisible(self.v5)
        if self.state:
            self.run(lambda d: ("pgp" in d.secrets, d.app("pgp", fresh=True).status()), self.show_status)

    def show_status(self, res) -> None:
        self.admin, st = res
        self.st = st
        f = self.facts
        f.set("Numéro de série", st.serial)
        f.set("Version", st.version)
        f.set("Signatures effectuées", st.counter)
        f.set("Session", "Administrateur" if self.admin else "Verrouillée", theme.OK if self.admin else "")
        f.set("Titulaire", st.name)
        f.set("Langues", st.lang)
        f.set("Adresse de la clé publique", st.url)
        f.set("Identifiant de connexion", st.login)
        f.set("Essais PIN / code / administrateur", " / ".join(map(str, st.retries)), theme.BAD if 0 in (st.retries[0], st.retries[2]) else "")
        self.forced.setChecked(st.pin_each_sign)
        self.kdf.setChecked(st.kdf)
        self.b_lock.setVisible(self.admin)
        self.b_unlock.setVisible(not self.admin)
        for s in st.slots:
            g, touch, exp = self.cards[s.ref]
            g.set("Empreinte", " ".join(s.fingerprint[i:i + 4] for i in range(0, 40, 4)) if s.fingerprint else "Aucune clé")
            g.set("Algorithme", s.algorithm)
            g.set("Création", datetime.fromtimestamp(s.created).strftime("%d/%m/%Y %H:%M") if s.created else "")
            g.set("Origine", s.origin)
            touch.setChecked(bool(s.touch))
            touch.setEnabled(s.touch is not None)
            exp.setEnabled(s.present)

    def as_admin(self, then) -> None:
        if self.admin:
            return then()
        r = ask(self, "PIN administrateur OpenPGP", [("p", "PIN administrateur (PW3)", "password")], ok="Déverrouiller",
                note="Trois erreurs de suite bloquent définitivement l'administration de la carte. PIN d'usine : 12345678.")
        if r:
            def ok(_):
                self.admin = True
                then()
            self.run(lambda d: d.unlock("pgp", ("admin", r["p"])), ok, fail=lambda e: self.refresh())

    def unlock(self) -> None:
        self.as_admin(self.refresh)

    def lock(self) -> None:
        self.run(lambda d: d.lock("pgp"), lambda _: self.refresh())

    def act(self, fn, done: str) -> None:
        self.as_admin(lambda: self.run(lambda d: fn(d.pgp), lambda _: self.refresh(), done, fail=lambda e: self.state and self.refresh()))

    def toggle_forced(self) -> None:
        on = self.forced.isChecked()
        self.forced.setChecked(not on)
        self.act(lambda p: p.s.set_signature_pin_policy(PGP_PIN_POLICY.ALWAYS if on else PGP_PIN_POLICY.ONCE), "Réglage enregistré.")

    def toggle_kdf(self) -> None:
        on = self.kdf.isChecked()
        self.kdf.setChecked(not on)
        if confirm(self, ("Activer" if on else "Désactiver") + " la dérivation des PIN ?", "Possible seulement sur une carte sans clé. "
                   "Les PIN reprennent leurs valeurs d'usine : 123456 et 12345678."):
            def job(p):
                p.set_kdf(on)
            self.as_admin(lambda: self.run(lambda d: (job(d.pgp), d.lock("pgp")), lambda _: self.refresh(), "Réglage enregistré.",
                                           fail=lambda e: self.refresh()))

    def toggle_touch(self, ref) -> None:
        box = self.cards[ref][1]
        on = box.isChecked()
        box.setChecked(not on)
        self.act(lambda p: p.s.set_uif(ref, UIF.ON if on else UIF.OFF), "Réglage enregistré.")

    def edit(self) -> None:
        s = self.st
        if not s:
            return
        r = ask(self, "Informations de la carte", [("name", "Titulaire", "text", s.name), ("lang", "Langues", "text", s.lang),
                ("url", "Adresse de la clé publique", "text", s.url), ("login", "Identifiant de connexion", "text", s.login)],
                note="Ces informations se lisent sans PIN. Langues : codes de deux lettres accolés, par exemple « fr ».")
        if r:
            def job(p):
                for k, v in r.items():
                    if v != getattr(s, k):
                        p.set_field(k, v)
            self.act(job, "Informations enregistrées.")

    def change(self) -> None:
        r = ask(self, "Changer un PIN", [("w", "Code", "combo", ["PIN utilisateur (PW1)", "PIN administrateur (PW3)"]), ("o", "Actuel", "password"),
                ("n", "Nouveau", "password"), ("c", "Confirmation", "password")], note="Au moins 6 caractères pour le PIN utilisateur, 8 pour l'administrateur."
                     + ("\n\nAttention : si le PIN administrateur est encore celui d'usine, un PIN utilisateur de 8 caractères ou plus le remplacera aussi. "
                        "Pour garder deux PIN distincts, changez d'abord le PIN administrateur." if self.v5 else ""),
                check=lambda d: "Nouveau PIN trop court." if len(d["n"]) < (6 if "PW1" in d["w"] else 8) else same("n", "c")(d))
        if r:
            user = "PW1" in r["w"]

            def job(d):
                d.pgp.s.change_pin(r["o"], r["n"]) if user else d.pgp.s.change_admin(r["o"], r["n"])
                if not user and "pgp" in d.secrets:
                    d.secrets["pgp"] = ("admin", r["n"])
                elif user:
                    d.secrets.pop("pgp", None)  # sans administrateur distinct, l'ancien code ne vaut plus
            self.run(job, lambda _: self.refresh(), "PIN changé.", fail=lambda e: self.refresh())

    def unblock(self) -> None:
        r = ask(self, "Débloquer le PIN utilisateur", [("c", "Code de déblocage (facultatif)", "password"), ("n", "Nouveau PIN", "password"), ("q", "Confirmation", "password")],
                check=lambda d: "Nouveau PIN trop court (6 au minimum)." if len(d["n"]) < 6 else same("n", "q")(d),
                note="Sans code de déblocage, le PIN administrateur sera demandé.")
        if not r:
            return
        if r["c"]:
            self.run(lambda d: d.pgp.s.reset_pin(r["n"], r["c"]), lambda _: self.refresh(), "PIN débloqué.")
        else:
            self.act(lambda p: p.s.reset_pin(r["n"]), "PIN débloqué.")

    def reset_code(self) -> None:
        r = ask(self, "Définir le code de déblocage", [("n", "Code", "password"), ("q", "Confirmation", "password")],
                check=lambda d: "Huit caractères au minimum." if len(d["n"]) < 8 else same("n", "q")(d))
        if r:
            self.act(lambda p: p.s.set_reset_code(r["n"]), "Code de déblocage enregistré.")

    def wipe(self) -> None:
        r = ask(self, "Réinitialiser OpenPGP ?", [("p", "PIN administrateur", "password")], ok="Tout effacer", danger=True, typed="EFFACER",
                check=lambda d: None if d["p"] else "Le PIN administrateur est nécessaire.",
                note="Les trois clés et tous les réglages seront détruits. Les PIN reprennent leurs valeurs d'usine.\n\nPicoDesk demande le PIN administrateur, car "
                     "l'autre méthode, celle de « gpg --card-edit » (factory-reset), laisse les PIN bloqués avec le firmware Pico OpenPGP actuel.")
        if r:
            def job(d):
                d.secrets.pop("pgp", None)
                d.app("pgp", fresh=True).wipe(r["p"])
                d.lock("pgp")
            self.run(job, lambda _: self.refresh(), "OpenPGP réinitialisé.")

    def _replace(self, refs) -> bool:
        if self.st and any(s.present for s in self.st.slots if s.ref in refs):
            return confirm(self, "Remplacer des clés existantes ?", "Les clés actuelles de ces emplacements seront détruites, sans copie possible.", "Remplacer", typed="REMPLACER")
        return True

    def gen(self, ref) -> None:
        cur = next((s.algorithm for s in self.st.slots if s.ref == ref), "") if self.st else ""
        algos = sorted(algorithms_for(ref), key=lambda a: a != cur)
        r = ask(self, f"Générer : {dict(REFS)[ref]}", [("a", "Algorithme", "combo", algos)], ok="Générer", note="Une clé RSA peut demander plusieurs minutes.")
        if r and self._replace([ref]):
            self.act(lambda p: p.generate(ref, r["a"]), "Clé générée.")

    def gen_all(self) -> None:
        sets = {"Curve25519 (conseillé)": ("Ed25519", "X25519", "Ed25519"), "NIST P-256": ("P-256",) * 3, "NIST P-384": ("P-384",) * 3,
                "RSA 2048": ("RSA 2048",) * 3, "RSA 4096": ("RSA 4096",) * 3}
        r = ask(self, "Générer les trois clés", [("a", "Famille", "combo", sets)], ok="Générer", note="Avec RSA, comptez plusieurs minutes.")
        if r and self._replace([ref for ref, _ in REFS]):
            def job(p):
                for (ref, _), a in zip(REFS, sets[r["a"]]):
                    p.generate(ref, a)
            self.act(job, "Les trois clés sont générées.")

    def export(self, ref) -> None:
        r = ask(self, "Exporter les clés publiques", [("n", "Nom", "text", self.st.name if self.st else ""), ("m", "Adresse e-mail", "text"), ("p", "PIN utilisateur", "password")],
                check=lambda d: None if d["n"] and d["p"] else "Le nom et le PIN sont nécessaires.",
                note="Un fichier OpenPGP doit porter une identité, que la clé de signature de la carte certifie : d'où le PIN. "
                     "Le fichier contiendra toujours la clé de signature, qui est la clé principale.")
        if r:
            uid = r["n"] + (f" <{r['m']}>" if r["m"] else "")
            refs = [ref] if ref else [x for x, _ in REFS]

            def ok(asc):
                if save_bytes(self, "Enregistrer la clé publique", "cle-publique.asc", asc.encode(), "OpenPGP (*.asc)"):
                    self.win.notify("Clé publique enregistrée.")
                self.refresh()
            self.run(lambda d: d.pgp.export(refs, uid, r["p"]), ok, fail=lambda e: self.refresh())


# --- PIV --------------------------------------------------------------------------------------------------
SLOTS = {SLOT.AUTHENTICATION: "Authentification (9A)", SLOT.SIGNATURE: "Signature (9C)", SLOT.KEY_MANAGEMENT: "Chiffrement (9D)",
         SLOT.CARD_AUTH: "Carte sans PIN (9E)"} | {SLOT(0x82 + i): f"Archive {i + 1} ({0x82 + i:02X})" for i in range(20)}
TYPES = {"ECC P-256": KEY_TYPE.ECCP256, "ECC P-384": KEY_TYPE.ECCP384, "Ed25519": KEY_TYPE.ED25519, "X25519": KEY_TYPE.X25519, "RSA 2048": KEY_TYPE.RSA2048,
         "RSA 3072": KEY_TYPE.RSA3072, "RSA 4096": KEY_TYPE.RSA4096, "RSA 1024": KEY_TYPE.RSA1024}
PINS = {"Par défaut": PIN_POLICY.DEFAULT, "Jamais": PIN_POLICY.NEVER, "Une fois par session": PIN_POLICY.ONCE, "À chaque usage": PIN_POLICY.ALWAYS}
TOUCHES = {"Par défaut": TOUCH_POLICY.DEFAULT, "Jamais": TOUCH_POLICY.NEVER, "Toujours": TOUCH_POLICY.ALWAYS, "Mémorisé 15 s": TOUCH_POLICY.CACHED}


def attestation_certificate(piv) -> x509.Certificate:
    """Certificat F9. Le firmware le range sans l'enveloppe 70 / 71 que yubikit attend."""
    raw = find(piv.protocol.send_apdu(0, 0xCB, 0x3F, 0xFF, bytes.fromhex("5C035FFF01")), 0x53) or b""
    if raw[:1] == b"\x70":
        raw = find(raw, 0x70) or b""
    return x509.load_der_x509_certificate(raw)


def _name(table: dict, value) -> str:
    return next((k for k, v in table.items() if v == value), str(value))


class Piv(VaultMixin, Page):
    vault_app = "piv"
    title = "PIV"
    needs = "piv"

    def build(self) -> None:
        c = Card("Carte")
        self.facts = Facts(["Version", "Session", "PIN", "PUK", "Clé de gestion", "Certificats"], 3)
        self.b_unlock = button("Déverrouiller…", self.unlock, "primary")
        self.b_lock = button("Verrouiller", self.lock)
        c.add(self.facts, row(self.b_unlock, self.b_lock, button("Changer le PIN…", lambda: self.change("PIN")), button("Changer le PUK…", lambda: self.change("PUK")),
                              button("Débloquer le PIN…", self.unblock)))
        c.add(row(button("Clé de gestion…", self.mgm), button("Certificat d'attestation (F9)…", self.f9), button("Réinitialiser…", self.wipe, "danger")))
        self.box.addWidget(c)
        s = Card("Emplacements")
        self.table = table(["Emplacement", "Algorithme", "PIN", "Appui", "Origine", "Certificat"], 0, multi=False)
        self.table.setMinimumHeight(330)
        self.table.itemSelectionChanged.connect(self._sel)
        self.archives = QCheckBox("Afficher les archives vides")
        self.archives.toggled.connect(lambda _: self.fill())
        self.b = {n: button(t, f, k) for n, t, f, k in (
            ("gen", "Générer…", self.gen, ""), ("imp", "Importer…", self.imp, ""), ("move", "Déplacer…", self.relocate, ""), ("att", "Attester…", self.attest, ""),
            ("pub", "Clé publique…", self.pub, ""), ("cexp", "Exporter le certificat…", self.cert_export, ""), ("cimp", "Importer un certificat…", self.cert_import, ""),
            ("cself", "Créer un certificat…", self.cert_self, ""), ("csr", "Demander un certificat (CSR)…", self.csr, ""), ("cdel", "Supprimer le certificat…", self.cert_del, "danger"), ("del", "Supprimer la clé…", self.delete, "danger"))}
        s.add(self.archives, self.table, row(*(self.b[n] for n in ("gen", "imp", "move", "att", "pub", "del"))), row(*(self.b[n] for n in ("cself", "csr", "cimp"))), row(*(self.b[n] for n in ("cexp", "cdel"))))
        self.box.addWidget(s)
        self.vcard = self.vault_card()
        self.box.addWidget(self.vcard)
        self.slots, self.unlocked = {}, False

    def reset(self) -> None:
        self.slots, self.unlocked = {}, False
        self.table.setRowCount(0)

    def vault_slots(self) -> dict[int, str]:
        return {int(s): SLOTS[s] for s, (md, _) in self.slots.items() if md}

    def vault_run(self, fn, ok=None, done: str = "") -> None:
        r = ask(self, "PIN PIV", [("p", "PIN", "password")], ok="Continuer")
        if r:
            def job(d):
                d.piv.verify_pin(r["p"])
                return fn(AppVault(d.card))
            self.run(job, ok, done, fail=lambda e: self.state and self.refresh())

    @staticmethod
    def _read(d):
        s = d.app("piv", fresh=True)

        def meta(fn):
            try:
                return fn()
            except Exception:
                return None
        info = {"version": s.version, "pin": meta(s.get_pin_metadata), "puk": meta(s.get_puk_metadata), "mgm": meta(s.get_management_key_metadata),
                "open": "piv" in d.secrets}
        slots = {}
        for slot in SLOTS:
            try:
                md = s.get_slot_metadata(slot)
            except ApduError:
                md = None
            try:
                crt = s.get_certificate(slot)
            except Exception:
                crt = None
            slots[slot] = (md, crt)
        return info, slots

    def refresh(self) -> None:
        i = self.state.info if self.state else None
        self.vcard.setVisible(bool(i and i.product == 3 and i.major >= 5))
        if self.state:
            self.run(self._read, self.show_info)

    def show_info(self, res) -> None:
        i, self.slots = res
        self.unlocked = i["open"]
        f = self.facts
        f.set("Version", str(i["version"]))
        f.set("Session", "Ouverte" if self.unlocked else "Verrouillée", theme.OK if self.unlocked else "")
        for n, k in (("PIN", "pin"), ("PUK", "puk")):
            m = i[k]
            f.set(n, f"{m.attempts_remaining}/{m.total_attempts} essais" + (", valeur d'usine" if m.default_value else "") if m else "",
                  theme.WARN if m and m.default_value else "")
        m = i["mgm"]
        self.mgm_type = m.key_type if m else MANAGEMENT_KEY_TYPE.TDES
        f.set("Clé de gestion", f"{m.key_type.name}" + (", valeur d'usine" if m.default_value else "") if m else "", theme.WARN if m and m.default_value else "")
        f.set("Certificats", sum(c is not None for _, c in self.slots.values()))
        self.b_lock.setVisible(self.unlocked)
        self.b_unlock.setVisible(not self.unlocked)
        self.fill()

    def fill(self) -> None:
        keep = self.slot
        rows, data = [], []
        for slot, (md, crt) in self.slots.items():
            if slot >= 0x82 and slot <= 0x95 and not md and not crt and not self.archives.isChecked():
                continue
            rows.append([SLOTS[slot], _name(TYPES, md.key_type) if md else "Vide", _name(PINS, md.pin_policy) if md else "", _name(TOUCHES, md.touch_policy) if md else "",
                         ("Générée" if md.generated else "Importée") if md else "", self._cn(crt) if crt else "Absent"])
            data.append(slot)
        fill(self.table, rows, data)
        if keep in data:
            self.table.selectRow(data.index(keep))
        self._sel()

    @staticmethod
    def _cn(crt) -> str:
        cn = crt.subject.get_attributes_for_oid(x509.NameOID.COMMON_NAME)
        return cn[0].value if cn else "Présent"

    @property
    def slot(self):
        s = selected(self.table)
        return s[0] if s else None

    def _sel(self) -> None:
        s = self.slot
        md, crt = self.slots.get(s, (None, None)) if s else (None, None)
        on = {"gen": s, "imp": s, "move": md, "att": md and md.generated, "pub": md, "del": md, "cself": md and md.key_type != KEY_TYPE.X25519, "csr": md and md.key_type != KEY_TYPE.X25519, "cimp": s, "cexp": crt, "cdel": crt}
        for k, b in self.b.items():
            b.setEnabled(bool(on[k]))

    def with_key(self, then) -> None:
        if self.unlocked:
            return then()
        r = ask(self, "Clé de gestion PIV", [("d", "Utiliser la valeur d'usine", "check", True), ("k", "Clé de gestion", "hex")], ok="Déverrouiller",
                note="Décochez pour saisir votre propre clé de gestion en hexadécimal.")
        if r:
            from yubikit.piv import DEFAULT_MANAGEMENT_KEY
            key = DEFAULT_MANAGEMENT_KEY if r["d"] else r["k"]

            def ok(_):
                self.unlocked = True
                then()
            self.run(lambda d: d.unlock("piv", key), ok)

    def act(self, fn, done: str) -> None:
        self.with_key(lambda: self.run(lambda d: fn(d.piv), lambda _: self.refresh(), done, fail=lambda e: self.state and self.refresh()))

    def unlock(self) -> None:
        self.with_key(self.refresh)

    def lock(self) -> None:
        self.run(lambda d: d.lock("piv"), lambda _: self.refresh())

    def change(self, what: str) -> None:
        r = ask(self, f"Changer le {what}", [("o", "Actuel", "password"), ("n", "Nouveau", "password"), ("c", "Confirmation", "password")],
                note="De 6 à 8 caractères. Valeur d'usine : " + ("123456." if what == "PIN" else "12345678."),
                check=lambda d: "De 6 à 8 caractères." if not 6 <= len(d["n"]) <= 8 else same("n", "c")(d))
        if r:
            self.run(lambda d: (d.piv.change_pin if what == "PIN" else d.piv.change_puk)(r["o"], r["n"]), lambda _: self.refresh(), f"{what} changé.",
                     fail=lambda e: self.refresh())

    def unblock(self) -> None:
        r = ask(self, "Débloquer le PIN", [("p", "PUK", "password"), ("n", "Nouveau PIN", "password"), ("c", "Confirmation", "password")],
                check=lambda d: "De 6 à 8 caractères." if not 6 <= len(d["n"]) <= 8 else same("n", "c")(d))
        if r:
            self.run(lambda d: d.piv.unblock_pin(r["p"], r["n"]), lambda _: self.refresh(), "PIN débloqué.", fail=lambda e: self.refresh())

    def mgm(self) -> None:
        r = ask(self, "Changer la clé de gestion", [("t", "Type", "combo", ["AES192", "AES256", "AES128", "TDES"]), ("k", "Nouvelle clé", "hex", os.urandom(24).hex()),
                ("touch", "Exiger un appui", "check")], note="Une clé aléatoire est proposée (24 octets pour AES192 et TDES, 16 pour AES128, 32 pour AES256). "
                "Copiez-la en lieu sûr : sans elle, seule une réinitialisation rendra la main.",
                check=lambda d: None if len(d["k"]) == MANAGEMENT_KEY_TYPE[d["t"]].key_len else f"Il faut {MANAGEMENT_KEY_TYPE[d['t']].key_len} octets pour ce type.")
        if r:
            def job(d):
                d.piv.set_management_key(MANAGEMENT_KEY_TYPE[r["t"]], r["k"], r["touch"])
                d.secrets["piv"] = r["k"]
            self.with_key(lambda: self.run(job, lambda _: self.refresh(), "Clé de gestion changée."))

    def wipe(self) -> None:
        if confirm(self, "Réinitialiser PIV ?", "Toutes les clés et tous les certificats PIV seront détruits, archives comprises. PIN, PUK et clé de gestion "
                   "reprennent leurs valeurs d'usine.", "Tout effacer", typed="EFFACER"):
            def job(d):
                d.secrets.pop("piv", None)
                d.app("piv", fresh=True).reset()
                d.lock("piv")
            self.run(job, lambda _: self.refresh(), "PIV réinitialisé.")

    def _free(self, slot) -> bool:
        return not self.slots[slot][0] or confirm(self, f"Remplacer la clé {SLOTS[slot]} ?", "La clé actuelle sera détruite, sans copie possible.", "Remplacer", typed="REMPLACER")

    def gen(self) -> None:
        s = self.slot
        r = ask(self, f"Générer : {SLOTS[s]}", [("t", "Algorithme", "combo", TYPES), ("p", "PIN", "combo", PINS), ("u", "Appui", "combo", TOUCHES)], ok="Générer")
        if r and self._free(s):
            self.act(lambda v: v.generate_key(s, TYPES[r["t"]], PINS[r["p"]], TOUCHES[r["u"]]), "Clé générée.")

    def imp(self) -> None:
        s = self.slot
        r = ask(self, f"Importer : {SLOTS[s]}", [("f", "Clé (PKCS#8, PEM, P12)", "open", "Clés (*.pem *.key *.p8 *.der *.p12 *.pfx)"), ("w", "Mot de passe", "password"),
                ("p", "PIN", "combo", PINS), ("u", "Appui", "combo", TOUCHES)], ok="Importer", check=lambda d: None if d["f"] else "Choisissez un fichier.")
        if r and self._free(s):
            def job(v):
                key, crt, _ = load_private(Path(r["f"]).read_bytes(), r["w"])
                v.put_key(s, key, PINS[r["p"]], TOUCHES[r["u"]])
                if crt:
                    v.put_certificate(s, crt)
            self.act(job, "Clé importée.")

    def relocate(self) -> None:
        s = self.slot
        dest = {n: k for k, n in SLOTS.items() if k != s and not self.slots[k][0]}
        r = ask(self, f"Déplacer : {SLOTS[s]}", [("d", "Vers", "combo", sorted(dest, key=lambda n: not n.startswith("Archive")))], ok="Déplacer",
                note="Seuls les emplacements sans clé sont proposés. Le certificat suit la clé.")
        if r:
            to, crt = dest[r["d"]], self.slots[s][1]

            def job(v):
                v.move_key(s, to)
                if crt:
                    v.put_certificate(to, crt)
                    v.delete_certificate(s)
            self.act(job, "Clé déplacée.")

    def attest(self) -> None:
        s = self.slot
        self.run(lambda d: d.piv.attest_key(s), lambda c: save_bytes(self, "Enregistrer l'attestation", f"attestation-{s:02X}.pem", c.public_bytes(Encoding.PEM), "PEM (*.pem)"))

    def f9(self) -> None:
        def ok(c):
            if confirm(self, "Certificat d'attestation (F9)", f"Sujet : {c.subject.rfc4514_string()}\nÉmetteur : {c.issuer.rfc4514_string()}\n"
                       f"Valable jusqu'au {c.not_valid_after_utc:%d/%m/%Y}\n\nIl signe les attestations de cette clé : c'est lui qu'un tiers doit connaître pour les vérifier.",
                       "Exporter…", danger=False):
                save_bytes(self, "Enregistrer le certificat", "piv-F9.crt", c.public_bytes(Encoding.PEM), "Certificat (*.crt)")
        self.run(lambda d: attestation_certificate(d.piv), ok)

    def csr(self) -> None:
        s = self.slot
        r = ask(self, f"Demande de certificat : {SLOTS[s]}", [("cn", "Nom ou sujet complet", "text"), ("p", "PIN", "password")],
                check=lambda d: None if d["cn"] and d["p"] else "Le nom et le PIN sont nécessaires.",
                note="Envoyez le fichier à votre autorité de certification, puis importez ici le certificat reçu. Sujet complet possible : CN=Alice,O=Exemple.")
        if r:
            md = self.slots[s][0]

            def job(d):
                from ykman.piv import generate_csr
                d.piv.verify_pin(r["p"])
                return generate_csr(d.piv, s, md.public_key, common_name(r["cn"]).rfc4514_string()).public_bytes(Encoding.PEM)
            self.run(job, lambda b: save_bytes(self, "Enregistrer la demande", f"piv-{s:02X}.csr", b, "Demande (*.csr)"), fail=lambda e: self.state and self.refresh())

    def pub(self) -> None:
        s = self.slot
        save_bytes(self, "Enregistrer la clé publique", f"piv-{s:02X}.pem", public_pem(self.slots[s][0].public_key), "PEM (*.pem)")

    def delete(self) -> None:
        s = self.slot
        if confirm(self, f"Supprimer la clé {SLOTS[s]} ?", "Cette clé sera détruite, sans copie possible.", "Supprimer", typed="SUPPRIMER"):
            self.act(lambda v: v.delete_key(s), "Clé supprimée.")

    def cert_export(self) -> None:
        s = self.slot
        save_bytes(self, "Enregistrer le certificat", f"piv-{s:02X}.crt", self.slots[s][1].public_bytes(Encoding.PEM), "Certificat (*.crt)")

    def cert_import(self) -> None:
        s = self.slot
        r = ask(self, f"Importer un certificat : {SLOTS[s]}", [("f", "Fichier", "open", "Certificats (*.pem *.crt *.cer *.der)")], check=lambda d: None if d["f"] else "Choisissez un fichier.")
        if r:
            raw = Path(r["f"]).read_bytes()
            try:
                crt = x509.load_pem_x509_certificate(raw) if b"-----BEGIN" in raw else x509.load_der_x509_certificate(raw)
            except ValueError:
                return self.win.notify("Certificat illisible.", error=True)
            md = self.slots[s][0]
            if md and md.public_key != crt.public_key() and not confirm(self, "Certificat différent de la clé", "Ce certificat ne correspond pas à la clé de l'emplacement."):
                return
            self.act(lambda v: v.put_certificate(s, crt), "Certificat importé.")

    def cert_self(self) -> None:
        s = self.slot
        r = ask(self, f"Certificat autosigné : {SLOTS[s]}", [("cn", "Nom", "text"), ("y", "Validité (années)", "int", (1, 30, 5)), ("p", "PIN", "password")],
                check=lambda d: None if d["cn"] and d["p"] else "Le nom et le PIN sont nécessaires.", note="La clé de l'emplacement signe elle-même ce certificat.")
        if r:
            md = self.slots[s][0]

            def job(v):
                from ykman.piv import generate_self_signed_certificate
                v.verify_pin(r["p"])
                now = datetime.now(timezone.utc)
                name = x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, r["cn"])]).rfc4514_string()
                v.put_certificate(s, generate_self_signed_certificate(v, s, md.public_key, name, now, now + timedelta(days=365 * r["y"])))
            self.act(job, "Certificat créé.")

    def cert_del(self) -> None:
        s = self.slot
        if confirm(self, f"Supprimer le certificat {SLOTS[s]} ?", "La clé privée n'est pas touchée.", "Supprimer"):
            self.act(lambda v: v.delete_certificate(s), "Certificat supprimé.")
