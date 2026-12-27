"""Pages FIDO : tableau de bord, initialisation, passkeys, coffre, emplacements OTP, comptes OATH."""
from __future__ import annotations

import csv
import io
import json
import os
import time
from pathlib import Path

from fido2.ctap import CtapError
from PySide6.QtCore import QStandardPaths, QTimer
from PySide6.QtWidgets import QApplication, QCheckBox, QLineEdit, QMenu, QProgressBar, QTableWidget
from yubikit.core.otp import modhex_encode

from .. import events, mnemonic, otp, pending
from ..fido import (CFG_BUTTON, CFG_EXPIRE, CFG_LOCK_ON, CFG_MCUV, CFG_NORK, CFG_PIN_POLICY, CFG_REVOKE, CRED_PROTECT, PIN_POLICIES, VAULT_ALGOS,
                    Passkey, VaultStore, load_attestation_chain)
from ..rescue import ITF_KB
from ..transport import DeviceError
from . import theme
from .widgets import Card, Facts, ask, button, confirm, fill, label, muted, row, same, save_bytes, selected, show_text, table
from .window import Page

OPTION_NAMES = {
    "rk": "Passkeys enregistrées sur la clé", "up": "Appui demandé", "uv": "Vérification intégrée", "clientPin": "PIN défini",
    "alwaysUv": "PIN toujours exigé", "credMgmt": "Gestion des passkeys", "authnrCfg": "Configuration", "largeBlobs": "Large blobs",
    "ep": "Attestation d'entreprise", "setMinPINLength": "Longueur minimale du PIN", "makeCredUvNotRqd": "Création sans PIN permise",
    "pinUvAuthToken": "Jetons PIN", "credentialMgmtPreview": "Gestion des passkeys (ancienne)", "plat": "Intégrée à l'ordinateur",
    "noMcGaPermissionsWithClientPin": "Jetons limités", "perCredMgmtRO": "Lecture seule persistante",
}


def store() -> VaultStore:
    base = os.environ.get("PICODESK_DATA") or QStandardPaths.writableLocation(QStandardPaths.AppLocalDataLocation)
    return VaultStore(Path(base) / "vault.json")


def csv_text(rows: list[dict]) -> str:
    """Un site choisit certains de ces textes : l'apostrophe empêche un tableur d'y voir une formule."""
    buf = io.StringIO()
    w = csv.DictWriter(buf, rows[0].keys())
    w.writeheader()
    w.writerows({k: f"'{v}" if str(v)[:1] in tuple("=+-@\t\r") else v for k, v in r.items()} for r in rows)
    return buf.getvalue()


class FidoPage(Page):
    needs = "fido"
    has_pin: bool | None = None

    @property
    def pin(self) -> str | None:
        return getattr(self.win, "fido_pin", None)

    @pin.setter
    def pin(self, v: str | None) -> None:
        self.win.fido_pin = v

    def reset(self) -> None:
        self.pin = None

    def with_pin(self, action, needed: bool | None = None) -> None:
        """Vérifie le PIN si la clé en a un, puis appelle action(pin)."""
        if self.pin:
            return action(self.pin)

        def got(tries):
            if tries is None:
                return action(None)
            warn = f"Essais restants avant blocage définitif : {tries}.\n\n" if tries < 8 else ""
            r = ask(self, "PIN FIDO", [("pin", "PIN", "password")], note=warn + "Le PIN reste en mémoire jusqu'au débranchement, au verrouillage ou à un temps d'inactivité.", ok="Déverrouiller")
            if not r:
                return

            def ok(_):
                self.pin = r["pin"]
                action(r["pin"])
            self.run(lambda d: d.fido.check_pin(r["pin"]), ok)
        self.run(lambda d: (d.fido.refresh(), d.fido.retries())[1], got)

    def fido(self, fn, ok=None, done: str = "") -> None:
        """Exécute fn(fido, pin) après déverrouillage."""
        self.with_pin(lambda pin: self.run(lambda d: fn(d.fido, pin), ok, done))


class Dashboard(FidoPage):
    title = "FIDO"

    def build(self) -> None:
        c = Card("Authentificateur")
        self.facts = Facts(["AAGUID", "Protocoles", "PIN", "Longueur minimale du PIN", "Taille maximale credBlob", "Large blobs",
                            "Places libres pour passkeys", "Politique de PIN"])
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(8)
        c.add(self.facts, muted("Espace large blobs"), self.bar)
        c.add(row(button("Définir ou changer le PIN…", self.change_pin, "primary"), button("Verrouiller", self.lock),
                  button("Réinitialiser FIDO…", self.wipe, "danger")))
        self.box.addWidget(c)
        k = Card("Clavier USB", "Les emplacements OTP tapent leur code comme un clavier. Désactivez-le si des appuis involontaires écrivent du texte.")
        self.kb = QCheckBox("Interface clavier active")
        self.kb.clicked.connect(self.keyboard)
        k.add(self.kb)
        self.kcard = k
        self.box.addWidget(k)
        self.live = Card("Activité récente", "Opérations annoncées par la clé depuis son branchement. Cette liste n'est pas enregistrée. "
                         "Une inscription n'ajoute pas toujours une passkey : le site peut demander un simple identifiant, que la clé ne liste pas.")
        self.log = table(["Heure", "Opération", "Site et compte"], 2, multi=False)
        self.log.setMinimumHeight(150)
        self.live.add(self.log)
        self.live.hide()
        self.box.addWidget(self.live)
        self.history: list[events.Event] = []
        o = Card("Options et extensions")
        self.opts = label("", wrap=True, select=True)
        self.ext = label("", wrap=True, select=True)
        o.add(self.opts, muted("Extensions"), self.ext)
        self.box.addWidget(o)

    def refresh(self) -> None:
        self.live.setVisible(bool(self.state and self.state.sends_events))
        phy = self.state.phy if self.state else None
        self.kcard.setVisible(phy is not None)
        if phy:
            self.kb.setChecked(bool(phy.interfaces & ITF_KB))
        if self.state:
            self.run(lambda d: (d.fido.refresh(), d.fido.retries(), d.fido.blob_usage()), self.show_info)

    def on_event(self, e: events.Event) -> None:
        self.history = [e, *self.history[:49]]
        fill(self.log, [[time.strftime("%H:%M:%S", time.localtime(x.at)), x.title, x.text] for x in self.history], self.history)

    def reset(self) -> None:
        super().reset()
        self.history = []
        self.log.setRowCount(0)

    def show_info(self, res) -> None:
        i, retries, blob = res
        f = self.facts
        f.set("AAGUID", str(i.aaguid))
        f.set("Protocoles", ", ".join(i.versions))
        pin = i.options.get("clientPin")
        f.set("PIN", f"Défini, {retries} essais restants" if pin else "Non défini", theme.OK if pin else theme.WARN)
        f.set("Longueur minimale du PIN", i.min_pin_length)
        f.set("Taille maximale credBlob", f"{i.max_cred_blob_length} octets" if i.max_cred_blob_length else "")
        f.set("Places libres pour passkeys", i.remaining_disc_creds)
        f.set("Politique de PIN", "Active" if i.pin_complexity_policy else "Aucune")
        if blob:
            f.set("Large blobs", f"{blob[0]} entrée(s), {blob[1]} sur {blob[2]} octets")
            self.bar.setValue(blob[1] * 100 // blob[2] if blob[2] else 0)
        else:
            f.set("Large blobs", "Non pris en charge")
        self.opts.setText("\n".join(f"{'✓' if v else '✗'}  {OPTION_NAMES.get(k, k)}" for k, v in sorted(i.options.items(), key=lambda x: not x[1])))
        self.ext.setText(", ".join(i.extensions or []) or "Aucune")

    def change_pin(self) -> None:
        def got(i):
            has, low = i.options.get("clientPin"), i.min_pin_length
            fields = ([("old", "PIN actuel", "password")] if has else []) + [("new", "Nouveau PIN", "password"), ("again", "Confirmation", "password")]

            def check(d):
                if len(d["new"]) < low:
                    return f"Le PIN doit faire au moins {low} caractères."
                if len(d["new"].encode()) > 63:
                    return "Le PIN est limité à 63 octets."
                return same("new", "again")(d)
            r = ask(self, "Changer le PIN FIDO" if has else "Définir un PIN FIDO", fields, check=check,
                    note="Un PIN oublié ne se récupère pas : il faudrait réinitialiser FIDO et perdre toutes les passkeys.")
            if r:
                def ok(_):
                    self.pin = None
                    self.refresh()
                self.run(lambda d: d.fido.set_pin(r["new"], r.get("old")), ok, "PIN enregistré.")
        self.run(lambda d: d.fido.refresh(), got)

    def lock(self) -> None:
        self.pin = None
        self.win.notify("PIN FIDO oublié par PicoDesk.")

    def wipe(self) -> None:
        if confirm(self, "Réinitialiser FIDO ?", "Toutes les passkeys et le PIN seront détruits. Les comptes protégés par cette clé vous "
                   "refuseront l'accès si vous n'avez pas d'autre moyen de connexion.\n\nLa clé n'accepte cette commande que peu après son "
                   "branchement : au besoin, débranchez-la, rebranchez-la et recommencez aussitôt.", "Tout effacer", typed="EFFACER"):
            def ok(_):
                self.pin = None
                self.refresh()
            self.run(lambda d: d.fido.reset(), ok, "FIDO réinitialisé.")

    def keyboard(self, on: bool) -> None:
        self.kb.setChecked(not on)  # l'état affiché suit la clé, pas le clic
        if not confirm(self, ("Activer" if on else "Désactiver") + " le clavier USB ?", "La clé demandera un appui sur son bouton, puis devra "
                       "être rebranchée.", danger=False):
            return

        def job(d):
            r = d.rescue
            p = r.phy()
            p.interfaces = p.interfaces | ITF_KB if on else p.interfaces & ~ITF_KB
            r.write_phy(p)
            return d.snapshot()

        def ok(st):
            self.win.state = st
            self.refresh()
        self.run(job, ok, "Réglage écrit. Rebranchez la clé pour l'appliquer.")


class Initialize(FidoPage):
    title = "Initialisation"

    def build(self) -> None:
        self.toggles = Card("Comportement")
        self.always = QCheckBox("Toujours exiger le PIN")
        self.mcuv = QCheckBox("Permettre la création d'identifiants non enregistrés sans PIN")
        self.rk = QCheckBox("Accepter l'enregistrement de passkeys sur la clé")
        self.always.clicked.connect(lambda: self.toggle("alwaysUv", self.always, lambda f, p: f.toggle_always_uv(p)))
        self.mcuv.clicked.connect(lambda: self.toggle("makeCredUvNotRqd", self.mcuv, lambda f, p: f.toggle_make_cred_uv(p)))
        self.rk.clicked.connect(lambda: self.toggle("rk", self.rk, lambda f, p: f.toggle_resident_keys(p)))
        self.toggles.add(self.always, self.mcuv, self.rk)
        self.box.addWidget(self.toggles)

        c = Card("Exigences sur le PIN", "Une longueur minimale ne peut qu'augmenter. Seule une réinitialisation la ramène à sa valeur d'origine.")
        self.minlen = label("")
        c.add(self.minlen, row(button("Longueur minimale et sites informés…", self.min_pin)))
        self.policy = button("Complexité du PIN…", self.set_policy)
        c.add(row(self.policy))
        self.box.addWidget(c)

        a = Card("Attestation d'entreprise", "Permet à un service autorisé d'identifier cette clé précise. Réservé aux parcs gérés : cela réduit votre anonymat.")
        self.ep = label("")
        a.add(self.ep, row(button("Activer…", self.enterprise), button("Exporter la demande (CSR)…", self.csr),
                           button("Installer un certificat…", self.upload)))
        self.box.addWidget(a)

    def refresh(self) -> None:
        if self.state:
            self.run(lambda d: (d.fido.refresh(), d.fido.vendor_configs()), self.show_info)

    def show_info(self, res) -> None:
        i, vendor = res
        o = i.options
        self.always.setChecked(bool(o.get("alwaysUv")))
        self.mcuv.setChecked(bool(o.get("makeCredUvNotRqd")))
        self.rk.setChecked(bool(o.get("rk")))
        self.mcuv.setEnabled(CFG_MCUV in vendor)
        self.rk.setEnabled(CFG_NORK in vendor)
        self.policy.setEnabled(CFG_PIN_POLICY in vendor)
        self.minlen.setText(f"Longueur minimale actuelle : {i.min_pin_length} caractères")
        self.ep.setText("Attestation d'entreprise : " + ("active" if o.get("ep") else "inactive"))

    def toggle(self, name, box, fn) -> None:
        box.setChecked(not box.isChecked())
        self.fido(fn, lambda _: self.refresh(), "Réglage enregistré.")

    def min_pin(self) -> None:
        r = ask(self, "Longueur minimale du PIN", [("len", "Longueur", "int", (4, 63, 6)), ("rps", "Sites informés", "text"),
                                                   ("force", "Exiger un changement de PIN à la prochaine utilisation", "check")],
                note="Sites informés : domaines autorisés à lire cette longueur, séparés par des virgules. Laissez vide pour ne rien changer.")
        if r:
            rps = [x.strip() for x in r["rps"].split(",") if x.strip()] or None
            self.fido(lambda f, p: f.set_min_pin(p, r["len"], rps, r["force"]), lambda _: self.refresh(), "Longueur minimale enregistrée.")

    def set_policy(self) -> None:
        r = ask(self, "Complexité du PIN", [("pol", "Le PIN doit contenir", "combo", [n for n, _ in PIN_POLICIES]), ("url", "Adresse d'aide", "text")],
                note="La règle s'applique au prochain changement de PIN. L'adresse d'aide est facultative.")
        if r:
            self.fido(lambda f, p: f.set_pin_policy(p, dict(PIN_POLICIES)[r["pol"]], r["url"]), lambda _: self.refresh(), "Politique enregistrée.")

    def enterprise(self) -> None:
        if confirm(self, "Activer l'attestation d'entreprise ?", "Seule une réinitialisation FIDO la désactive.", "Activer"):
            self.fido(lambda f, p: f.enable_enterprise(p), lambda _: self.refresh(), "Attestation d'entreprise activée.")

    def csr(self) -> None:
        self.run(lambda d: d.fido.attestation_csr(), lambda b: save_bytes(self, "Enregistrer la demande", "attestation.csr", b, "Demande DER (*.csr)"))

    def upload(self) -> None:
        r = ask(self, "Installer un certificat d'attestation", [("files", "Certificats", "openmany", "Certificats (*.pem *.crt *.cer *.der)")],
                note="Choisissez le certificat signé par votre autorité, suivi de sa chaîne si besoin.",
                check=lambda d: None if d["files"] else "Choisissez au moins un fichier.")
        if r:
            self.fido(lambda f, p: f.upload_attestation(p, load_attestation_chain(*r["files"].split(";"))), done="Certificat installé.")


class Backup(FidoPage):
    title = "Sauvegarde et verrou"

    def build(self) -> None:
        c = Card("Graine de la clé", "Un secret propre à la clé, dont dérivent tous les identifiants qu'elle n'enregistre pas : second facteur classique (U2F), "
                 "clés SSH non récupérables, etc. Vingt-quatre mots suffisent à le recopier sur une autre clé Pico FIDO.")
        c.add(muted("Les passkeys enregistrées sur la clé ne sont pas dans ces 24 mots. Elles se copient par le Coffre, ou en enregistrant une deuxième clé chez chaque site."))
        self.b_save = button("Sauvegarder en 24 mots…", self.backup, "primary")
        self.b_restore = button("Restaurer depuis 24 mots…", self.restore, "danger")
        c.add(row(self.b_save, self.b_restore))
        self.unsafe = label("Bloqué par PicoDesk avec ce firmware : avant Pico FIDO 8.4, le verrou, dont la sauvegarde a besoin, abîme la graine et la clé ne "
                            "se rouvre plus. Installez une version 8.4 ou plus récente. En attendant, enregistrez une deuxième clé chez vos sites importants.")
        self.unsafe.setWordWrap(True)
        self.unsafe.setStyleSheet(f"color: {theme.WARN}")
        self.box.addWidget(self.unsafe)
        self.box.addWidget(c)
        v = Card("Verrou", "Une fois verrouillée, la clé refuse de servir après chaque branchement tant qu'elle n'a pas reçu son code de 24 mots, même à qui connaît le PIN.")
        self.facts = Facts(["État"], 1)
        self.b_on = button("Poser un verrou…", self.lock_on)
        self.b_open = button("Ouvrir le verrou…", self.lock_open, "primary")
        self.b_off = button("Retirer le verrou…", self.lock_off, "danger")
        v.add(self.facts, row(self.b_on, self.b_open, self.b_off))
        self.box.addWidget(v)
        self.cards = (c, v)
        self.none = muted("Ce firmware ne propose ni la sauvegarde de la graine ni le verrou.")
        self.box.addWidget(self.none)

    @staticmethod
    def base() -> Path:
        return store().path.parent

    @property
    def serial(self) -> str:
        return self.state.info.serial if self.state and self.state.info else ""

    def refresh(self) -> None:
        if self.state:
            self.run(lambda d: (d.fido.lock_state() if CFG_LOCK_ON in d.app("fido", fresh=True).vendor_configs() else None, d.fido.lock_safe),
                     lambda r: self.show_lock(*r))

    def show_lock(self, st, safe: bool) -> None:
        self.unsafe.setVisible(st is not None and not safe)
        for b in (self.b_save, self.b_restore, self.b_on, self.b_off):
            b.setEnabled(safe)
        for c in self.cards:
            c.setVisible(st is not None)
        self.none.setVisible(st is None)
        self.facts.set("État", {"off": "Aucun verrou", "open": "Verrou ouvert jusqu'au débranchement", "locked": "Verrouillée"}.get(st), theme.WARN if st == "locked" else "")
        self.b_on.setVisible(st == "off")
        self.b_open.setVisible(st == "locked")
        self.b_off.setVisible(st == "open")
        codes = pending.found(self.base(), self.serial) if st == "locked" else []
        if codes:
            if not safe:
                return self.broken()
            if confirm(self, "Terminer une sauvegarde interrompue ?", "La dernière sauvegarde s'est arrêtée en route et la clé est restée verrouillée. "
                       "PicoDesk a gardé de quoi la déverrouiller.", "Réparer", danger=False):
                def job(f, p):
                    for path, code in [(c, pending.read(c)) for c in codes]:
                        if not code:
                            continue
                        try:
                            f.unlock(code)
                        except CtapError as e:
                            if e.code != CtapError.ERR.INVALID_PARAMETER:
                                raise
                            continue
                        f.remove_lock(p)
                        path.unlink()
                        return True
                    return False

                def ok(done):
                    if not done:
                        return self.broken()
                    self.win.notify("Clé réparée.")
                    self.refresh()
                self.fido(job, ok)

    def broken(self) -> None:
        """La clé ne peut plus s'ouvrir seule : la suite se passe en mode BOOT."""
        if confirm(self, "Clé verrouillée par un défaut du firmware", "La dernière sauvegarde a déclenché un défaut de Pico FIDO, corrigé dans la version 8.4 : "
                   "la clé refuse son propre code.\n\nNe la réinitialisez pas, ne changez pas son PIN et ne restaurez pas de graine. Sur ESP32, PicoDesk sait la "
                   "réparer sans perdre vos comptes : mettez la carte en mode BOOT, puis cliquez sur « Réparer la clé… » dans la page Firmware.",
                   "Ouvrir la page Firmware", danger=False):
            self.win.show_page("firmware")

    def backup(self) -> None:
        if confirm(self, "Sauvegarder la graine ?", "Les 24 mots vont s'afficher à l'écran. Écrivez-les sur papier, sans photo ni fichier : quiconque les lit peut "
                   "imiter cette clé.\n\nNe débranchez pas la clé pendant l'opération.", "Afficher les mots", danger=False):
            def ok(words):
                w = words.split()
                text = "\n".join("   ".join(f"{i + 1:2}. {w[i]:<9}" for i in range(r, 24, 6)) for r in range(6))
                show_text(self, "Vos 24 mots", text, "Lisez colonne par colonne, dans l'ordre des numéros. PicoDesk n'en garde aucune copie.")
                self.refresh()
            recovery = pending.new(self.base(), self.serial)
            self.fido(lambda f, p: f.backup_seed(p, recovery), ok)

    def restore(self) -> None:
        r = ask(self, "Restaurer la graine", [("w", "Les 24 mots", "area")], danger=True, ok="Restaurer", typed="REMPLACER", check=self._words("w"),
                note="La graine actuelle sera remplacée : les identifiants non enregistrés de cette clé cesseront de fonctionner, et ses passkeys deviendront illisibles. "
                     "À faire de préférence sur une clé tout juste réinitialisée, avec un PIN défini. En cas de coupure, recommencez avec les mêmes mots.")
        if r:
            self.fido(lambda f, p: f.restore_seed(p, r["w"]), lambda _: self.refresh(), "Graine restaurée.")

    @staticmethod
    def _words(name: str):
        def check(d):
            try:
                mnemonic.decode(d[name])
            except DeviceError as e:
                return str(e)
        return check

    def lock_on(self) -> None:
        key = os.urandom(32)
        words = mnemonic.encode(key)
        show_text(self, "Code du verrou", words, "Notez ces 24 mots maintenant. Sans eux, une clé verrouillée ne se récupère que par une réinitialisation, qui efface tout. "
                  "La fenêtre suivante vous les redemandera ; vous pourrez encore renoncer.")
        r = ask(self, "Poser le verrou", [("w", "Recopiez les 24 mots", "area")], danger=True, ok="Verrouiller",
                check=lambda d: None if d["w"].lower().split() == words.split() else "Ces mots ne correspondent pas au code affiché.")
        if r:
            self.fido(lambda f, p: f.lock(p, key), lambda _: self.refresh(), "Verrou posé.")

    def lock_open(self) -> None:
        r = ask(self, "Ouvrir le verrou", [("w", "Code (24 mots)", "area")], ok="Ouvrir", check=self._words("w"))
        if r:
            self.run(lambda d: d.fido.unlock(mnemonic.decode(r["w"])), lambda _: self.refresh(), "Verrou ouvert jusqu'au débranchement.")

    def lock_off(self) -> None:
        if confirm(self, "Retirer le verrou ?", "La clé fonctionnera de nouveau dès son branchement, avec son seul PIN.", "Retirer"):
            self.fido(lambda f, p: f.remove_lock(p), lambda _: self.refresh(), "Verrou retiré.")


class Passkeys(FidoPage):
    title = "Passkeys"
    scrollable = False

    def build(self) -> None:
        self.lockcard = Card("Passkeys verrouillées", "Saisissez le PIN FIDO pour afficher les passkeys enregistrées sur la clé.")
        self.lockcard.add(row(button("Déverrouiller", self.load, "primary")))
        self.box.addWidget(self.lockcard)
        self.list = Card()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filtrer par site, utilisateur ou identifiant")
        self.search.textChanged.connect(self.filter)
        self.count = muted("", False)
        self.table = table(["Site", "Utilisateur", "Nom affiché", "Algorithme", "PIN exigé", "Large blob"], (0, 1, 2))
        self.table.itemSelectionChanged.connect(self._sel)
        self.one = [button("Détails…", self.details), button("Modifier l'utilisateur…", self.rename), button("Large blob…", self.blob)]
        self.life = button("Cycle de vie")
        m = QMenu(self.life)
        self.a_expire = m.addAction("Définir une date d'expiration…", self.expire)
        self.a_button = m.addAction("Exiger un appui long…", self.touch)
        self.a_revoke = m.addAction("Révoquer…", self.revoke)
        self.life.setMenu(m)
        self.many = [button("Exporter la liste…", self.export), button("Copier dans le coffre…", self.to_vault), button("Supprimer…", self.delete, "danger")]
        self.list.add(row(self.search, self.count, button("Tout sélectionner", self.table.selectAll), button("Actualiser", self.load),
                          button("Verrouiller", self.lock), stretch=False), self.table)
        self.list.add(row(*self.one, self.life), row(*self.many))
        self.list.add(muted("Un site manque ? Il a sans doute créé un identifiant non enregistré : la clé le recalcule à chaque connexion au lieu de le garder. "
                            "Il fonctionne, mais aucun outil ne peut le lister."))
        self.list.box.setStretch(1, 1)
        self.box.addWidget(self.list, 1)
        self.tail = self.box.count()
        self.box.addStretch(0)
        self.creds: list[Passkey] = []
        self._locked(True)

    def _locked(self, on: bool) -> None:
        self.lockcard.setVisible(on)
        self.list.setVisible(not on)
        self.box.setStretch(self.tail, 1 if on else 0)

    def reset(self) -> None:
        super().reset()
        self.creds = []
        self.table.setRowCount(0)
        self._locked(True)

    def lock(self) -> None:
        self.reset()

    def refresh(self) -> None:
        if self.pin and self.state:
            self.load()
        else:
            self._locked(True)

    def load(self) -> None:
        self.fido(lambda f, p: (f.passkeys(p), f.vendor_configs()), self.show_creds)

    def show_creds(self, res) -> None:
        (creds, used, free), vendor = res
        self.creds = creds
        self.a_expire.setEnabled(CFG_EXPIRE in vendor)
        self.a_button.setEnabled(CFG_BUTTON in vendor)
        self.a_revoke.setEnabled(CFG_REVOKE in vendor)
        self.life.setProperty("available", any(c in vendor for c in (CFG_EXPIRE, CFG_BUTTON, CFG_REVOKE)))
        fill(self.table, [[c.rp_id, c.user_name or "—", c.display_name or "—", c.algorithm, CRED_PROTECT.get(c.protect, "—"),
                           "Possible" if c.large_blob_key else "Non"] for c in creds], creds)
        self.count.setText(f"{used} passkey(s), {free} place(s) libre(s)")
        self._locked(False)
        self.filter()
        self._sel()

    def filter(self) -> None:
        q = self.search.text().lower()
        for r, c in enumerate(self.creds):
            self.table.setRowHidden(r, q not in " ".join((c.rp_id, c.rp_name, c.user_name, c.display_name, c.cred_id, c.algorithm)).lower())
        self._sel()

    def _sel(self) -> None:
        s = selected(self.table)
        for b in self.one:
            b.setEnabled(len(s) == 1)
        self.one[2].setEnabled(len(s) == 1 and bool(s[0].large_blob_key))
        self.life.setEnabled(bool(s) and bool(self.life.property("available")))
        for b in self.many:
            b.setEnabled(bool(s))

    def details(self) -> None:
        c = selected(self.table)[0]
        text = "\n".join(f"{k} : {v}" for k, v in (("Site", c.rp_id), ("Nom du site", c.rp_name), ("Utilisateur", c.user_name),
                         ("Nom affiché", c.display_name), ("ID utilisateur", c.user_id), ("Algorithme", c.algorithm), ("Courbe", c.curve),
                         ("Vérification par PIN", CRED_PROTECT.get(c.protect, "non précisée")), ("ID de la passkey", c.cred_id)))
        show_text(self, c.rp_id, text)

    def rename(self) -> None:
        c = selected(self.table)[0]
        r = ask(self, "Modifier l'utilisateur", [("n", "Nom d'utilisateur", "text", c.user_name), ("d", "Nom affiché", "text", c.display_name)],
                note="Ne change que ce que la clé affiche, pas le compte chez le site.")
        if r:
            self.fido(lambda f, p: f.rename_user(p, c, r["n"], r["d"]), lambda _: self.load(), "Passkey modifiée.")

    def blob(self) -> None:
        c = selected(self.table)[0]

        def got(data):
            text, note = "", "Petite donnée chiffrée attachée à cette passkey. Laissez vide pour l'effacer."
            if data:
                try:
                    text = data.decode()
                except UnicodeDecodeError:
                    note = f"Contenu binaire actuel ({len(data)} octets) : {data.hex()}\n\nEnregistrer du texte le remplacera."
            r = ask(self, f"Large blob de {c.rp_id}", [("t", "Contenu", "area", text)], note=note, ok="Enregistrer")
            if r and r["t"] != text:
                self.fido(lambda f, p: f.write_blob(p, c, r["t"].encode() or None), done="Large blob enregistré.")
        self.run(lambda d: d.fido.read_blob(c), got)

    def _each(self, fn, done) -> None:
        sel = selected(self.table)

        def job(f, p):
            for c in sel:
                fn(f, p, c)
        self.fido(job, lambda _: self.load(), done)

    def expire(self) -> None:
        if not self.state.clock:
            return self.win.notify("Réglez d'abord l'horloge de la clé depuis l'Accueil : elle ne connaît pas l'heure.", error=True)
        n = len(selected(self.table))
        r = ask(self, f"Expiration de {n} passkey(s)", [("when", "Date et heure", "date")], ok="Définir",
                note="Passé cette date, la clé refusera ces passkeys. Le firmware ne sait pas les réactiver et ne permet pas de relire la date.")
        if r:
            self._each(lambda f, p, c: f.expire(p, c, r["when"]), "Expiration enregistrée.")

    def revoke(self) -> None:
        n = len(selected(self.table))
        if confirm(self, f"Révoquer {n} passkey(s) ?", "Elles restent listées mais ne permettront plus jamais de se connecter. "
                   "Pensez à les retirer aussi chez les sites concernés.", "Révoquer"):
            self._each(lambda f, p, c: f.revoke(p, c), "Passkey(s) révoquée(s).")

    def touch(self) -> None:
        r = ask(self, "Exiger un appui sur le bouton", [("on", "Toujours exiger un appui pour ces passkeys", "check", True)])
        if r:
            self._each(lambda f, p, c: f.require_button(p, c, r["on"]), "Réglage enregistré.")

    def export(self) -> None:
        rows = [c.export() for c in selected(self.table)]
        from PySide6.QtWidgets import QFileDialog
        p, _ = QFileDialog.getSaveFileName(self, "Exporter la liste (sans les clés privées)", "passkeys.json", "JSON (*.json);;CSV (*.csv)")
        if p:
            text = "\ufeff" + csv_text(rows) if p.lower().endswith(".csv") else json.dumps(rows, ensure_ascii=False, indent=2)
            Path(p).write_text(text, "utf-8", newline="")
            self.win.notify("Liste exportée.")

    def to_vault(self) -> None:
        sel = selected(self.table)

        def got(st):
            if not st or not st["id"]:
                return self.win.notify("Cette clé n'est pas rattachée à un coffre : voyez la page Coffre.", error=True)
            r = ask(self, f"Copier {len(sel)} passkey(s) dans le coffre", [("a", "Chiffrement", "combo", [n for n, _ in VAULT_ALGOS])],
                    note="Seule une clé rattachée au même coffre pourra les importer.")
            if not r:
                return
            serial = self.state.info.serial if self.state.info else ""

            def job(f, p):
                return sum(store().add(f.vault_export(p, c, dict(VAULT_ALGOS)[r["a"]], st["id"], serial)) for c in sel)
            self.fido(job, lambda n: self.win.notify(f"{n} passkey(s) ajoutée(s) au coffre, {len(sel) - n} déjà présente(s)."))
        self.run(lambda d: d.fido.vault_status(), got)

    def delete(self) -> None:
        sel = selected(self.table)
        names = "\n".join(f"• {c.rp_id} : {c.user_name or c.user_id}" for c in sel[:8]) + ("\n…" if len(sel) > 8 else "")
        if confirm(self, f"Supprimer {len(sel)} passkey(s) ?", names + "\n\nVous ne pourrez plus vous connecter à ces comptes avec cette clé.", "Supprimer"):
            self.fido(lambda f, p: f.delete_passkeys(p, sel), lambda _: self.load(), "Passkey(s) supprimée(s).")


class Vault(FidoPage):
    title = "Coffre"

    def build(self) -> None:
        c = Card("Pico Vault", "Copies chiffrées de passkeys, lisibles seulement par les clés rattachées au même coffre. Pour faire une copie : "
                 "page Passkeys.")
        self.facts = Facts(["État", "Identifiant du coffre", "Nom"], 3)
        self.leave = button("Détacher cette clé…", self.unenroll, "danger")
        c.add(self.facts, row(button("Rattacher…", lambda: self.win.show_page("enroll")), button("Actualiser", self.refresh), self.leave))
        self.box.addWidget(c)
        s = Card("Copies sur cet ordinateur")
        self.table = table(["Site", "Utilisateur", "Algorithme", "Coffre", "Enregistrée le"], 1)
        self.table.itemSelectionChanged.connect(self._sel)
        self.imp = button("Importer dans la clé", self.do_import, "primary")
        self.rm = button("Supprimer les copies…", self.remove, "danger")
        s.add(self.table, row(self.imp, self.rm))
        self.box.addWidget(s)
        self.active = None

    def refresh(self) -> None:
        records = [r for r in store().load() if "app" not in r]  # les copies OpenPGP et PIV ont leur propre page
        fill(self.table, [[r["rp_id"], r["user_name"], r["algorithm"], r["vault"][:16], time.strftime("%d/%m/%Y %H:%M", time.localtime(r["saved"]))]
                          for r in records], records)
        self._sel()
        if self.state:
            self.run(lambda d: d.fido.vault_status(), self.show_status)

    def show_status(self, st) -> None:
        self.active = st["id"] if st else None
        self.facts.set("État", "Indisponible (firmware trop ancien, ou option désactivée dans Configuration)" if st is None else
                       "Clé rattachée" if self.active else "Clé non rattachée")
        self.facts.set("Identifiant du coffre", self.active)
        self.facts.set("Nom", st["label"] if st else "")
        self.leave.setEnabled(bool(self.active))
        self._sel()

    def _sel(self) -> None:
        s = selected(self.table)
        self.rm.setEnabled(bool(s))
        self.imp.setEnabled(bool(s) and bool(self.active) and all(r["vault"] == self.active for r in s))

    def do_import(self) -> None:
        s = selected(self.table)

        def job(f, p):
            for r in s:
                f.vault_import(p, r)
        self.fido(job, done=f"{len(s)} passkey(s) importée(s).")

    def remove(self) -> None:
        s = selected(self.table)
        if confirm(self, f"Supprimer {len(s)} copie(s) ?", "Les passkeys présentes sur vos clés ne sont pas touchées, mais ces copies de secours "
                   "seront perdues.", "Supprimer"):
            store().remove({r["package"] for r in s})
            self.refresh()

    def unenroll(self) -> None:
        if confirm(self, "Détacher cette clé du coffre ?", "Elle ne pourra plus importer ni exporter de copies avant un nouveau rattachement.", "Détacher"):
            self.fido(lambda f, p: f.vault_unenroll(p), lambda _: self.refresh(), "Clé détachée du coffre.")


class Slots(Page):
    title = "Emplacements OTP"
    needs = "otp"

    def build(self) -> None:
        self.box.addWidget(muted("Appuyez une à quatre fois de suite sur le bouton de la clé pour déclencher l'emplacement correspondant. "
                                 "La réponse à un défi, elle, est demandée par un logiciel."))
        self.cards = []
        for i in range(otp.SLOTS):
            c = Card(f"Emplacement {i + 1}")
            kind, detail = label("—"), muted("")
            test = button("Tester", lambda i=i: self.test(i))
            rm = button("Supprimer…", lambda i=i: self.remove(i), "danger")
            conf = button("Configurer")
            m = QMenu(conf)
            m.addAction("Challenge-réponse (HMAC-SHA1)…", lambda i=i: self.chal(i))
            typed = [m.addAction("Mot de passe statique…", lambda i=i: self.static(i)), m.addAction("HOTP…", lambda i=i: self.hotp(i)),
                     m.addAction("Yubico OTP…", lambda i=i: self.yubi(i))]
            conf.setMenu(m)
            c.add(kind, detail, row(conf, test, rm))
            self.box.addWidget(c)
            self.cards.append((kind, detail, test, rm, typed))
        self.box.addLayout(row(button("Échanger deux emplacements…", self.swap)))
        self.used = [False] * otp.SLOTS

    def refresh(self) -> None:
        if self.state:
            self.run(lambda d: d.app("otp", fresh=True).slots(), self.show_slots)

    def show_slots(self, slots) -> None:
        phy = self.state.phy if self.state else None
        kb = not phy or bool(phy.interfaces & ITF_KB)
        for s, (kind, detail, test, rm, typed) in zip(slots, self.cards):
            self.used[s.index] = bool(s.kind)
            kind.setText(s.kind or "Libre")
            kind.setStyleSheet("" if s.kind else f"color: {theme.MUTED};")
            detail.setText(s.detail)
            detail.setVisible(bool(s.detail))
            test.setVisible(s.kind == "Challenge-réponse")
            rm.setVisible(bool(s.kind))
            for a in typed:
                a.setEnabled(kb)

    def write(self, i: int, make) -> None:
        try:
            conf = make()
        except (DeviceError, ValueError) as e:
            return self.win.notify(str(e), error=True)
        if self.used[i] and not confirm(self, f"Remplacer l'emplacement {i + 1} ?", "Sa configuration actuelle sera perdue.", "Remplacer"):
            return
        self.run(lambda d: d.otp.write(i, conf), lambda _: self.refresh(), f"Emplacement {i + 1} configuré.")

    def chal(self, i: int) -> None:
        r = ask(self, f"Emplacement {i + 1} : challenge-réponse", [("key", "Secret (hexadécimal)", "text", os.urandom(20).hex()),
                                                                     ("touch", "Exiger un appui", "check", True)],
                note="Un secret aléatoire est proposé. Gardez-en une copie : KeePassXC, par exemple, en a besoin pour une clé de secours.")
        if r:
            self.write(i, lambda: otp.challenge_response(bytes.fromhex(r["key"]), r["touch"]))

    def static(self, i: int) -> None:
        r = ask(self, f"Emplacement {i + 1} : mot de passe statique", [("pw", "Mot de passe", "password"), ("lay", "Clavier", "combo", otp.LAYOUTS),
                                                                         ("cr", "Ajouter Entrée", "check", True)],
                note="Quiconque tient la clé peut faire taper ce mot de passe. Le clavier choisi doit être celui de l'ordinateur.")
        if r:
            self.write(i, lambda: otp.static_password(r["pw"], r["lay"], r["cr"]))

    def hotp(self, i: int) -> None:
        r = ask(self, f"Emplacement {i + 1} : HOTP", [("key", "Secret (base32)", "text"), ("dig", "Chiffres", "combo", [6, 8]), ("cnt", "Compteur initial", "int", (0, 65535, 0)),
                ("cr", "Ajouter Entrée", "check", True)],
                note="D'après leur code source, les firmwares Pico FIDO jusqu'au 8.2 calculent mal ces codes HOTP tapés au clavier : un serveur risque de les refuser. "
                     "La page Comptes OATH n'a pas ce défaut.")
        if r:
            from yubikit.oath import parse_b32_key
            self.write(i, lambda: otp.hotp(parse_b32_key(r["key"]), int(r["dig"]), r["cr"], r["cnt"]))

    def yubi(self, i: int) -> None:
        serial = bytes.fromhex(self.state.info.serial)[:4] if self.state.info else os.urandom(4)
        r = ask(self, f"Emplacement {i + 1} : Yubico OTP", [("pub", "ID public (modhex)", "text", modhex_encode(b"\xff\0" + serial)),
                ("priv", "ID privé", "hex", os.urandom(6).hex()), ("key", "Clé secrète", "hex", os.urandom(16).hex()), ("cr", "Ajouter Entrée", "check", True)],
                note="Reportez ces trois valeurs dans votre serveur de validation : la clé ne les rendra plus.")
        if r:
            self.write(i, lambda: otp.yubico_otp(r["pub"], r["priv"], r["key"], r["cr"]))

    def test(self, i: int) -> None:
        r = ask(self, "Tester la réponse", [("c", "Défi", "text", "test")], ok="Calculer")
        if r:
            self.run(lambda d: d.otp.calculate(i, r["c"].encode()), lambda b: show_text(self, "Réponse HMAC-SHA1", b.hex()))

    def remove(self, i: int) -> None:
        if confirm(self, f"Supprimer l'emplacement {i + 1} ?", "Son secret sera perdu définitivement.", "Supprimer"):
            self.run(lambda d: d.otp.delete(i), lambda _: self.refresh(), f"Emplacement {i + 1} libéré.")

    def swap(self) -> None:
        r = ask(self, "Échanger deux emplacements", [("a", "Premier", "int", (1, 4, 1)), ("b", "Second", "int", (1, 4, 2))],
                check=lambda d: "Choisissez deux emplacements différents." if d["a"] == d["b"] else None)
        if r:
            self.run(lambda d: d.otp.swap(r["a"] - 1, r["b"] - 1), lambda _: self.refresh(), "Emplacements échangés.")


class Accounts(Page):
    title = "Comptes OATH"
    needs = "oath"
    scrollable = False

    def build(self) -> None:
        self.lockcard = Card("Comptes verrouillés", "Un mot de passe protège les comptes de cette clé.")
        self.lockcard.add(row(button("Déverrouiller…", self.unlock, "primary")))
        self.box.addWidget(self.lockcard)
        c = self.list = Card()
        self.search = QLineEdit()
        self.search.setPlaceholderText("Filtrer les comptes")
        self.search.textChanged.connect(self.filter)
        self.bar = QProgressBar()
        self.bar.setRange(0, 30)
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(6)
        self.table: QTableWidget = table(["Émetteur", "Compte", "Type", "Code"], 1, multi=False)
        self.table.itemSelectionChanged.connect(self._sel)
        self.table.doubleClicked.connect(lambda _: self.copy())
        self.b_copy = button("Copier le code", self.copy, "primary")
        self.b_gen = button("Générer", self.generate)
        self.b_ren = button("Renommer…", self.rename)
        self.b_del = button("Supprimer…", self.delete, "danger")
        c.add(row(self.search, button("Ajouter…", self.add), button("Ajouter un lien otpauth…", self.add_uri), button("Mot de passe…", self.password),
                  stretch=False), self.bar, self.table, row(self.b_copy, self.b_gen, None, self.b_ren, self.b_del, stretch=False))
        c.box.setStretch(2, 1)
        self.box.addWidget(c, 1)
        self.tail = self.box.count()
        self.box.addStretch(0)
        self.creds, self.codes, self.period_end = [], {}, 0.0
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._tick)
        self.timer.start(500)
        self._locked(False)

    def _locked(self, on: bool) -> None:
        self.lockcard.setVisible(on)
        self.list.setVisible(not on)
        self.box.setStretch(self.tail, 1 if on else 0)

    def reset(self) -> None:
        self.creds, self.codes = [], {}
        self.table.setRowCount(0)

    def refresh(self) -> None:
        if self.state:
            self.run(self._read, self.show_codes)

    @staticmethod
    def _read(d):
        s = d.app("oath", fresh=True)
        return None if s.locked else (s.calculate_all(int(time.time())), s.has_key)

    def show_codes(self, res) -> None:
        self._locked(res is None)
        if res is None:
            return
        keep = [c.id for c in self.sel()]
        codes, self.protected = res
        for c, v in codes.items():
            if v is None and c in self.codes and c.oath_type.name == "HOTP":
                codes[c] = self.codes[c]
        self.codes = codes
        self.creds = sorted(codes, key=lambda c: ((c.issuer or "").lower(), c.name.lower()))
        fill(self.table, [[c.issuer or "—", c.name, c.oath_type.name + (f" {c.period} s" if c.oath_type.name == "TOTP" and c.period != 30 else ""),
                           self._code(c)] for c in self.creds], self.creds)
        self.period_end = (int(time.time()) // 30 + 1) * 30
        self.bar.setValue(round(self.period_end - time.time()))
        for r, c in enumerate(self.creds):
            if c.id in keep:
                self.table.selectRow(r)
        self.filter()
        self._sel()

    def _code(self, c) -> str:
        v = self.codes.get(c)
        if v:
            return f"{v.value[:len(v.value) // 2]} {v.value[len(v.value) // 2:]}"
        return "Appui requis" if c.touch_required else "À générer"

    def _tick(self) -> None:
        if not self.isVisible() or not self.creds:
            return
        left = self.period_end - time.time()
        self.bar.setValue(max(0, round(left)))
        if left <= 0 and not self.win.busy:
            self.period_end += 30
            self.run(self._read, self.show_codes, background=True, quiet=True)

    def filter(self) -> None:
        q = self.search.text().lower()
        for r, c in enumerate(self.creds):
            self.table.setRowHidden(r, q not in f"{c.issuer or ''} {c.name}".lower())

    def sel(self) -> list:
        return selected(self.table)

    def _sel(self) -> None:
        s = self.sel()
        for b in (self.b_copy, self.b_ren, self.b_del):
            b.setEnabled(bool(s))
        self.b_copy.setEnabled(bool(s) and bool(self.codes.get(s[0])))
        self.b_gen.setEnabled(bool(s) and (s[0].oath_type.name == "HOTP" or s[0].touch_required or s[0].period != 30))

    def copy(self) -> None:
        s = self.sel()
        if s and (v := self.codes.get(s[0])):
            QApplication.clipboard().setText(v.value)
            self.win.notify("Code copié.")

    def generate(self) -> None:
        c = self.sel()[0]

        def ok(v):
            self.codes[c] = v
            self.table.item(self.creds.index(c), 3).setText(self._code(c))
            self._sel()
        self.run(lambda d: d.oath.calculate_code(c, int(time.time())), ok)

    def _put(self, data, touch: bool) -> None:
        exists = any(c.id == data.get_id() for c in self.creds)
        if exists and not confirm(self, "Remplacer ce compte ?", "Un compte du même nom existe déjà sur la clé.", "Remplacer"):
            return
        self.run(lambda d: d.oath.put_credential(data, touch), lambda _: self.refresh(), "Compte ajouté.")

    def add(self) -> None:
        r = ask(self, "Ajouter un compte", [("iss", "Émetteur", "text"), ("name", "Compte", "text"), ("key", "Secret (base32)", "text"),
                ("type", "Type", "combo", ["TOTP", "HOTP"]), ("algo", "Algorithme", "combo", ["SHA1", "SHA256", "SHA512"]),
                ("dig", "Chiffres", "combo", [6, 7, 8]), ("per", "Période (s)", "int", (15, 300, 30)),
                ("cnt", "Compteur initial (HOTP)", "int", (0, 2_000_000_000, 0)), ("touch", "Exiger un appui", "check")],
                check=lambda d: None if d["name"] and d["key"] else "Le compte et le secret sont obligatoires.")
        if r:
            from yubikit.oath import HASH_ALGORITHM, OATH_TYPE, CredentialData, parse_b32_key
            try:
                data = CredentialData(r["name"], OATH_TYPE[r["type"]], HASH_ALGORITHM[r["algo"]], parse_b32_key(r["key"]), int(r["dig"]),
                                      r["per"], r["cnt"] if r["type"] == "HOTP" else 0, r["iss"] or None)
            except ValueError:
                return self.win.notify("Le secret n'est pas du base32 valide.", error=True)
            self._put(data, r["touch"])

    def add_uri(self) -> None:
        r = ask(self, "Ajouter un lien otpauth", [("uri", "Lien", "text"), ("touch", "Exiger un appui", "check")],
                note="Collez le lien otpauth://… contenu dans le code QR du site.")
        if r:
            from yubikit.oath import CredentialData
            try:
                data = CredentialData.parse_uri(r["uri"])
            except (ValueError, KeyError):
                return self.win.notify("Lien otpauth invalide.", error=True)
            self._put(data, r["touch"])

    def rename(self) -> None:
        c = self.sel()[0]
        r = ask(self, "Renommer le compte", [("iss", "Émetteur", "text", c.issuer or ""), ("name", "Compte", "text", c.name)],
                check=lambda d: None if d["name"] else "Le nom du compte est obligatoire.")
        if r:
            self.run(lambda d: d.oath.rename_credential(c.id, r["name"], r["iss"] or None), lambda _: self.refresh(), "Compte renommé.")

    def delete(self) -> None:
        c = self.sel()[0]
        if confirm(self, f"Supprimer {c.issuer or ''} {c.name} ?", "Vérifiez d'abord que vous pouvez vous connecter sans ce code.", "Supprimer"):
            self.run(lambda d: d.oath.delete_credential(c.id), lambda _: self.refresh(), "Compte supprimé.")

    def unlock(self) -> None:
        r = ask(self, "Mot de passe des comptes", [("p", "Mot de passe", "password")], ok="Déverrouiller")
        if r:
            def job(d):
                key = d.app("oath", fresh=True).derive_key(r["p"])
                d.unlock("oath", key)
            self.run(job, lambda _: self.refresh())

    def password(self) -> None:
        r = ask(self, "Mot de passe des comptes", [("p", "Nouveau mot de passe", "password"), ("q", "Confirmation", "password")],
                check=same("p", "q"), note="Il sera demandé à chaque branchement. Laissez vide pour le retirer.")
        if r:
            def job(d):
                s = d.oath
                if r["p"]:
                    key = s.derive_key(r["p"])
                    s.set_key(key)
                    d.secrets["oath"] = key
                else:
                    s.unset_key()
                    d.secrets.pop("oath", None)
            self.run(job, lambda _: self.refresh(), "Mot de passe enregistré." if r["p"] else "Mot de passe retiré.")
