"""Accueil, configuration matérielle, sécurité, firmware, réglages, à propos."""
from __future__ import annotations

import getpass
import logging
import platform
import tempfile
import time
from pathlib import Path

from PySide6.QtCore import QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import (QCheckBox, QComboBox, QFileDialog, QFormLayout, QLineEdit, QListWidget, QPlainTextEdit, QProgressBar,
                               QSpinBox)

from .. import APP_NAME, __version__, authority, espcard, firmware, repair
from ..rescue import (CURVE_SECP256K1, ITF_CCID, ITF_HID, ITF_KB, ITF_WCID, LED_DRIVERS, LED_ORDERS, OPT_DIMM, OPT_LED_STEADY,
                      OPT_NO_POWER_RESET, OPT_VAULT, VENDORS)
from . import theme, tips
from .fido_pages import Backup
from .widgets import Card, Facts, PathField, ask, button, confirm, label, muted, row, same, save_bytes, show_text
from .window import AUTOLOCK, Page

APP_LABELS = {"fido": "FIDO2 / U2F", "otp": "OTP", "oath": "OATH", "hsm": "SmartCard-HSM", "pgp": "OpenPGP", "piv": "PIV"}


def size(n: int | None) -> str:
    if n is None:
        return "—"
    return f"{n / 1024:,.0f} Kio".replace(",", " ") if n >= 10240 else f"{n:,} octets".replace(",", " ")


class Home(Page):
    title = "Accueil"

    def build(self) -> None:
        self.empty = Card("Aucune clé détectée", "Branchez une clé Pico FIDO, Pico HSM ou Pico OpenPGP. La détection est "
                          "automatique. Une carte neuve ou en mode BOOTSEL se prépare depuis la page Firmware.")
        self.empty.add(row(button("Rechercher à nouveau", self.win.rescan),
                           button("Ouvrir la page Firmware", lambda: self.win.show_page("firmware"))))
        self.dev = Card("Clé")
        self.facts = Facts(["Produit", "Version", "Plateforme", "Numéro de série", "Connexion", "Applications"])
        self.dev.add(self.facts)
        self.bootsel = button("Redémarrer en mode BOOTSEL", self.reboot)
        self.dev.add(row(button("Régler l'horloge", lambda: self.win.sync_time()), button("Actualiser", lambda: self.win.reload_state()),
                         self.bootsel))
        self.mem = Card("Mémoire")
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setFixedHeight(10)
        self.mfacts = Facts(["Utilisée", "Libre", "Total", "Fichiers", "Flash", "Firmware"], 3)
        self.mem.add(self.bar, self.mfacts)
        for w in (self.empty, self.dev, self.mem):
            self.box.addWidget(w)
        self.reset()

    def reset(self) -> None:
        self.empty.show()
        self.dev.hide()
        self.mem.hide()

    def refresh(self) -> None:
        st = self.state
        if not st:
            return self.reset()
        self.empty.hide()
        self.dev.show()
        i = st.info
        f = self.facts
        f.set("Produit", i.product_name if i else "Inconnu (applet rescue absent)")
        f.set("Version", i.version if i else "")
        f.set("Plateforme", i.mcu_name if i else "")
        f.set("Numéro de série", i.serial if i else "")
        f.set("Connexion", st.endpoint.label)
        f.set("Applications", ", ".join(APP_LABELS[a] for a in APP_LABELS if a in st.apps))
        self.bootsel.setVisible(bool(i and i.is_rp))
        self.mem.setVisible(st.flash is not None)
        if fl := st.flash:
            self.bar.setValue(round(fl.used * 100 / fl.total) if fl.total else 0)
            for n, v in (("Utilisée", size(fl.used)), ("Libre", size(fl.free)), ("Total", size(fl.total)), ("Fichiers", fl.files),
                         ("Flash", size(fl.size)), ("Firmware", size(fl.firmware))):
                self.mfacts.set(n, v)

    def reboot(self) -> None:
        if confirm(self, "Redémarrer en mode BOOTSEL ?", "La clé cessera de fonctionner comme clé de sécurité jusqu'à son "
                   "prochain branchement. Ce mode sert à installer un firmware. Un appui sur le bouton sera demandé.", danger=False):
            self.run(lambda d: d.rescue.reboot(True), done="La carte redémarre en mode BOOTSEL.")


class Configuration(Page):
    title = "Configuration"

    def build(self) -> None:
        usb = Card("Identité USB", "Un VID:PID inconnu de PicoDesk peut empêcher la détection : ajoutez-le alors dans Application.")
        form = QFormLayout()
        form.setSpacing(10)
        self.vendor = QComboBox()
        self.vendor.addItem("Personnalisée")
        self.vendor.addItems([f"{n} ({v:04X}:{p:04X})" for n, v, p in VENDORS])
        self.vidpid = QLineEdit()
        self.vidpid.setPlaceholderText("2E8A:10FE")
        self.product = QLineEdit()
        self.product.setPlaceholderText("Nom par défaut du firmware")
        self.product.setMaxLength(31)
        self.vendor.currentIndexChanged.connect(self._preset)
        form.addRow("Préréglage", self.vendor)
        form.addRow("VID:PID", self.vidpid)
        form.addRow("Nom USB", self.product)
        usb.add(form)

        led = Card("LED et bouton")
        form = QFormLayout()
        form.setSpacing(10)
        self.driver = QComboBox()
        self.driver.addItem("Par défaut", None)
        for k, v in LED_DRIVERS.items():
            self.driver.addItem(v, k)
        self.order = QComboBox()
        self.order.addItem("Par défaut", None)
        for k, v in LED_ORDERS.items():
            self.order.addItem(v, k)
        self.gpio, self.bright, self.presence = QSpinBox(), QSpinBox(), QSpinBox()
        self.gpio.setRange(-1, 255)
        self.gpio.setSpecialValueText("Par défaut")
        self.bright.setRange(-1, 15)
        self.bright.setSpecialValueText("Par défaut")
        self.presence.setRange(-1, 255)
        self.presence.setSpecialValueText("Par défaut")
        self.presence.setSuffix(" s")
        self.dimm, self.steady = QCheckBox("Luminosité variable"), QCheckBox("LED fixe (sans clignotement)")
        for t, w in (("Type de LED", self.driver), ("Ordre des couleurs", self.order), ("Broche GPIO", self.gpio), ("Luminosité (0 à 15)", self.bright),
                     ("Délai d'appui", self.presence), ("", self.dimm), ("", self.steady)):
            form.addRow(t, w)
        led.add(form)

        adv = Card("Interfaces et options")
        self.itf = {ITF_CCID: QCheckBox("Carte à puce (CCID, nécessaire à GnuPG, OpenSC et PIV)"),
                    ITF_WCID: QCheckBox("USB direct (WCID, utilisée par PicoDesk)"),
                    ITF_HID: QCheckBox("FIDO (HID, utilisée par les navigateurs)"),
                    ITF_KB: QCheckBox("Clavier (saisie des codes OTP)")}
        self.power = QCheckBox("Réinitialisation FIDO seulement après un branchement")
        self.k1 = QCheckBox("Courbe secp256k1 (peut gêner d'anciens Android)")
        self.vault = QCheckBox("Coffre Pico Vault")
        adv.add(*self.itf.values(), self.power, self.k1, self.vault)
        for c in (usb, led, adv):
            self.box.addWidget(c)
        self.box.addLayout(row(button("Appliquer à la clé", self.apply, "primary"), button("Annuler les changements", self.refresh)))
        self.box.addWidget(muted("Les réglages prennent effet au prochain branchement de la clé."))

    def _preset(self, i: int) -> None:
        if i > 0:
            _, v, p = VENDORS[i - 1]
            self.vidpid.setText(f"{v:04X}:{p:04X}")

    def refresh(self) -> None:
        p = self.state.phy if self.state else None
        if not p:
            return
        self.vendor.setCurrentIndex(0)
        vp = p.vidpid
        self.vidpid.setText(f"{vp >> 16:04X}:{vp & 0xFFFF:04X}" if vp is not None else "")
        for i, (_, v, q) in enumerate(VENDORS):
            if vp == v << 16 | q:
                self.vendor.setCurrentIndex(i + 1)
        self.product.setText(p.usb_product)
        self.driver.setCurrentIndex(max(0, self.driver.findData(p.led_driver)))
        self.order.setCurrentIndex(max(0, self.order.findData(p.led_order)))
        for w, v in ((self.gpio, p.led_gpio), (self.bright, p.brightness), (self.presence, p.presence)):
            w.setValue(-1 if v is None else v)
        self.dimm.setChecked(bool(p.opts & OPT_DIMM))
        self.steady.setChecked(bool(p.opts & OPT_LED_STEADY))
        self.power.setChecked(not p.opts & OPT_NO_POWER_RESET)
        self.vault.setChecked(bool(p.opts & OPT_VAULT))
        self.k1.setChecked(bool((p.curves or 0) & CURVE_SECP256K1))
        for bit, w in self.itf.items():
            w.setChecked(bool(p.interfaces & bit))

    def apply(self) -> None:
        text = self.vidpid.text().strip()
        vp = None
        if text:
            try:
                v, q = (int(x, 16) for x in text.split(":"))
                if not (0 <= v <= 0xFFFF and 0 <= q <= 0xFFFF):
                    raise ValueError
                vp = v << 16 | q
            except ValueError:
                return self.win.notify("VID:PID attendu sous la forme 2E8A:10FE.", error=True)
        itf = sum(bit for bit, w in self.itf.items() if w.isChecked())
        if not itf & ITF_WCID and not itf & ITF_CCID:
            return self.win.notify("Gardez au moins l'interface CCID ou WCID : sans elles, la clé ne serait plus configurable.", error=True)
        opts = {OPT_DIMM: self.dimm.isChecked(), OPT_LED_STEADY: self.steady.isChecked(),
                OPT_NO_POWER_RESET: not self.power.isChecked(), OPT_VAULT: self.vault.isChecked()}
        values = {w: (None if w.value() < 0 else w.value()) for w in (self.gpio, self.bright, self.presence)}
        name, driver, k1 = self.product.text().strip(), self.driver.currentData(), self.k1.isChecked()
        order = self.order.currentData()
        if order is not None and driver is None:
            return self.win.notify("Choisissez le type de LED avant l'ordre des couleurs.", error=True)
        note = "La clé demandera un appui sur son bouton, puis devra être rebranchée."
        if not itf & ITF_WCID:
            note += "\n\nVous désactivez l'interface USB directe : PicoDesk passera alors par le service carte à puce du système."
        if not itf & ITF_HID:
            note += "\n\nVous désactivez l'interface HID : la clé ne servira plus aux connexions FIDO dans les navigateurs."
        if not confirm(self, "Écrire cette configuration dans la clé ?", note, "Écrire", danger=False):
            return

        def job(d):
            r = d.app("rescue", fresh=True)
            p = r.phy()  # relu juste avant : l'écriture remplace tout le bloc
            old_itf = p.interfaces
            if vp is not None or p.vidpid is not None:
                p.vidpid = vp
            p.usb_product, p.led_driver = name, driver
            p.led_order = order
            p.led_gpio, p.brightness, p.presence = values[self.gpio], values[self.bright], values[self.presence]
            o = p.opts
            for bit, on in opts.items():
                o = o | bit if on else o & ~bit
            p.opts = o
            if p.curves is not None or k1:
                c = p.curves or 0
                p.curves = c | CURVE_SECP256K1 if k1 else c & ~CURVE_SECP256K1
            p.interfaces = itf | old_itf & ~sum(self.itf)
            r.write_phy(p)
            return d.snapshot()

        def ok(st):
            self.win.state = st
            self.refresh()
        self.run(job, ok, "Configuration écrite. Rebranchez la clé pour l'appliquer.")


class Security(Page):
    title = "Sécurité"

    def build(self) -> None:
        c = Card("Démarrage sécurisé")
        self.facts = Facts(["Démarrage sécurisé", "Verrouillage", "Clé de démarrage"], 3)
        c.add(self.facts)
        self.box.addWidget(c)
        d = Card("Activer le démarrage sécurisé", "La puce n'acceptera plus que des firmwares signés. Cela se grave dans la puce "
                 "et ne s'annule jamais. Un firmware non signé, compilé par vous par exemple, ne démarrera plus.")
        self.on = button("Activer le démarrage sécurisé…", lambda: self.enable(False), "danger")
        self.lock = button("Activer et verrouiller…", lambda: self.enable(True), "danger")
        self.unsigned = muted("Bloqué par PicoDesk sur ESP32 : les firmwares que Pico Keys publie pour ces cartes ne sont pas signés (vérifié sur 18 images, "
                              "jusqu'à Pico FIDO 8.0). Une fois ce réglage gravé, la carte ne démarrerait plus jamais.")
        self.unsigned.hide()
        d.add(muted("Le verrouillage interdit en plus tout remplacement des clés de démarrage."), self.unsigned, row(self.on, self.lock))
        self.box.addWidget(d)

    def refresh(self) -> None:
        st = self.state
        if not st or not st.secure:
            self.unsigned.hide()
            self.on.setEnabled(False)
            self.lock.setEnabled(False)
            return self.facts.clear_values()
        en, lk, key = st.secure
        self.facts.set("Démarrage sécurisé", "Actif" if en else "Inactif", theme.OK if en else "")
        self.facts.set("Verrouillage", "Verrouillé" if lk else "Non", theme.OK if lk else "")
        self.facts.set("Clé de démarrage", "Aucune" if key == 0xFF else key)
        blocked = bool(st.info and st.info.is_esp) and not en  # déjà actif, la carte a prouvé que son firmware est signé
        self.unsigned.setVisible(blocked)
        can = bool(st.info) and st.info.mcu != 0 and not blocked
        self.on.setEnabled(can and not en)
        self.lock.setEnabled(can and not lk)

    def enable(self, lock: bool) -> None:
        word = "VERROUILLER" if lock else "ACTIVER"
        if confirm(self, "Opération définitive", "Ce réglage est gravé dans la puce. Aucun outil, y compris celui-ci, ne pourra revenir en "
                   "arrière, et une erreur peut rendre la carte inutilisable.\n\nVérifiez d'abord que le firmware installé vient "
                   "d'une version officielle signée. Avec un firmware qui contient votre autorité personnelle, la carte ne démarrerait plus jamais.", "Graver", typed=word):
            self.run(lambda d: d.rescue.enable_secure_boot(0, lock), lambda _: self.win.reload_state(), "Démarrage sécurisé activé.")


class Firmware(Page):
    title = "Firmware"

    def build(self) -> None:
        c = Card("Choisir un firmware", "Versions publiées par le projet Pico Keys sur GitHub. Le téléchargement est vérifié par son empreinte SHA-256.")
        form = QFormLayout()
        form.setSpacing(10)
        self.product, self.platform, self.asset = QComboBox(), QComboBox(), QComboBox()
        self.product.addItems(firmware.REPOS)
        self.platform.addItems(firmware.PLATFORMS)
        self.file = PathField(pattern="Firmware (*.uf2 *.bin)")
        self.file.edit.setPlaceholderText("Facultatif : remplace la version choisie ci-dessus")
        self.asset.setPlaceholderText("Cliquez sur Rechercher")
        form.addRow("Produit", self.product)
        form.addRow("Carte", self.platform)
        form.addRow("Version", self.asset)
        form.addRow("Fichier local", self.file)
        c.add(form, row(button("Rechercher les versions", self.search)))
        self.product.currentIndexChanged.connect(self.asset.clear)
        self.platform.currentIndexChanged.connect(self._platform)

        t = Card("Installer")
        self.help = muted("")
        self.target = QComboBox()
        self.wipe = QCheckBox("Effacer toute la flash (détruit clés, passkeys et réglages)")
        self.mine = QCheckBox("Utiliser mon autorité personnelle pour le coffre (page Rattachement Vault)")
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.hide()
        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setMinimumHeight(140)
        self.log.setStyleSheet('font-family: "Cascadia Mono", Consolas, monospace; font-size: 9pt;')
        self.log.hide()
        form = QFormLayout()
        form.addRow("Carte détectée", self.target)
        self.go = button("Installer le firmware…", self.install, "primary")
        t.add(self.help, form, self.wipe, self.mine, row(self.go, button("Actualiser la liste", self.targets)), self.bar, self.log)
        self.erase = Card("Effacer entièrement la carte", "Détruit le firmware, les clés, les passkeys et les réglages, avant de donner la carte ou de "
                          "repartir de zéro. Le démarrage sécurisé et le verrouillage, gravés dans la puce, restent en place.")
        self.size = QComboBox()
        for mb in (16, 8, 4, 2):
            self.size.addItem(f"{mb} Mo" + (" (en cas de doute)" if mb == 16 else ""), mb << 20)
        form = QFormLayout()
        form.addRow("Mémoire flash", self.size)
        self.erase_go = button("Effacer la carte…", self.wipe_board, "danger")
        self.erase.add(form, row(self.erase_go))
        self.copy = Card("Copie intégrale de la carte", "Enregistre toute la mémoire dans un fichier chiffré : firmware, passkeys, clés et réglages. À faire avant "
                         "une mise à jour, pour pouvoir revenir en arrière. Elle ne sert qu'à cette carte : elle ne remplace ni les 24 mots, ni le coffre.")
        self.copy.add(row(button("Enregistrer une copie…", self.backup), button("Restaurer une copie…", self.restore, "danger")))
        self.fix = Card("Réparer une clé verrouillée", "Une sauvegarde en 24 mots a verrouillé une clé, à cause d'un défaut de Pico FIDO corrigé dans la version 8.4. "
                        "La réparation remet sa graine en place : passkeys, comptes et PIN restent les mêmes. Mettez la carte en mode BOOT et choisissez-la ci-dessus.")
        self.fix.add(row(button("Réparer la clé…", self.repair, "primary")))
        self.box.addWidget(c)
        self.box.addWidget(t)
        self.box.addWidget(self.fix)
        self.box.addWidget(self.copy)
        self.box.addWidget(self.erase)
        self._platform()

    def refresh(self) -> None:
        i = self.state.info if self.state else None
        self._mine()
        if i:
            self.platform.setCurrentText(i.mcu_name)
            self.product.setCurrentText(i.product_name)
        else:
            drives = firmware.bootsel_drives()
            if drives:
                self.platform.setCurrentText(drives[0][1])
        self.targets()

    def _mine(self) -> None:
        self.fix.setVisible(self.esp and Backup.recovery().exists())
        self.mine.setVisible(self.esp and authority.path().exists())
        if self.mine.isHidden():
            self.mine.setChecked(False)

    @property
    def esp(self) -> bool:
        return self.platform.currentText().startswith("ESP")

    def _platform(self) -> None:
        self.asset.clear()
        self.wipe.setVisible(self.esp)
        self.erase.setVisible(not self.esp)
        self.copy.setVisible(self.esp)
        self._mine()
        self.help.setText(
            "Débranchez la carte, maintenez son bouton BOOT, rebranchez-la, puis relâchez. Choisissez ensuite son port série. "
            "Sans effacement complet, la zone où la clé range ses données n'est pas réécrite ; faites tout de même une copie de la carte, plus bas."
            if self.esp else
            "Mettez la carte en mode BOOTSEL (depuis l'Accueil, ou en maintenant son bouton pendant le branchement). "
            "Elle apparaît alors comme un lecteur USB.")
        self.targets()

    def targets(self) -> None:
        self.target.clear()
        if self.esp:
            for port, desc in firmware.serial_ports():
                if "luetooth" not in desc:
                    self.target.addItem(desc, port)
        else:
            for root, chip in firmware.bootsel_drives():
                self.target.addItem(f"{root} ({chip})", root)
        n = self.target.count()
        self.target.setPlaceholderText("Plusieurs possibilités : choisissez" if n else "Aucune carte en mode installation")
        self.target.setCurrentIndex(0 if n == 1 else -1)  # Qt ne choisit rien seul quand il y a un texte d'attente
        self.go.setEnabled(self.target.count() > 0)
        self.erase_go.setEnabled(self.target.count() > 0)

    def search(self) -> None:
        prod, plat = self.product.currentText(), self.platform.currentText()

        def ok(assets):
            self.asset.clear()
            for a in assets:
                self.asset.addItem(str(a), a)
            if assets:
                self.asset.setCurrentIndex(0)
            else:
                self.win.notify(f"Aucune version publiée de {prod} pour {plat}.", error=True)
        self.run(lambda d: firmware.releases(prod, plat), ok, needs_device=False)

    def install(self) -> None:
        local, asset, plat = self.file.edit.text().strip(), self.asset.currentData(), self.platform.currentText()
        target, wipe, esp = self.target.currentData(), self.wipe.isChecked(), self.esp
        mine = esp and self.mine.isChecked()
        if not local and not asset:
            return self.win.notify("Choisissez une version ou un fichier local.", error=True)
        if target is None:
            return self.win.notify("Choisissez la carte à programmer.", error=True)
        what = Path(local).name if local else asset.name
        note = f"{what}\nvers {self.target.currentText()}\n\nNe débranchez pas la carte pendant l'opération. Changer de produit ou " \
               "revenir à une version plus ancienne peut rendre les données existantes illisibles. Pico FIDO 8 et Pico OpenPGP 5 convertissent " \
               "les données des versions précédentes : sauvegardez d'abord ce qui compte."
        if mine:
            note += "\n\nL'autorité de Pico Keys sera remplacée par la vôtre. N'activez jamais le démarrage sécurisé avec ce firmware : il n'est " \
                    "plus signé par l'éditeur, et la carte ne démarrerait plus jamais."
        if not confirm(self, "Installer ce firmware ?", note, "Installer", danger=wipe, typed="EFFACER" if wipe else ""):
            return
        phrase = ""
        if mine:
            r = ask(self, "Mon autorité", [("p", "Phrase secrète de l'autorité", "password")], ok="Continuer",
                    note="Elle prouve que le certificat placé dans le firmware est bien le vôtre, et non celui d'un fichier modifié.")
            if not r:
                return
            phrase = r["p"]
        log, progress = self._start(esp)

        def job(d):
            with tempfile.TemporaryDirectory(prefix="picodesk-", ignore_cleanup_errors=True) as tmp:  # nom imprévisible, accès réservé à l'utilisateur
                path = Path(local) if local else firmware.download(asset, Path(tmp))
                if mine:
                    path = firmware.with_authority(path, plat, phrase)
                if esp:
                    espcard.install(path, target, plat, wipe, log, progress, patched=mine)
                else:
                    firmware.flash_uf2(path, target, plat)
        self.run(job, lambda _: (self.bar.hide(), self.targets()), "Firmware installé. Rebranchez la carte si elle ne redémarre pas seule.",
                 fail=lambda e: self.bar.hide(), needs_device=False)

    def _start(self, log: bool):
        """Prépare la barre et le journal, et rend de quoi les remplir depuis le fil de travail."""
        self.bar.setRange(0, 0)
        self.bar.show()
        self.log.clear()
        self.log.setVisible(log)
        emit = self.win.worker.call_ui.emit
        return (lambda s: emit(lambda: self.log.appendPlainText(s)),
                lambda p: emit(lambda: (self.bar.setRange(0, 100), self.bar.setValue(p))))

    def _copy(self, job, passphrase: str, done: str) -> None:
        port, plat = self.target.currentData(), self.platform.currentText()
        log, progress = self._start(True)
        self.run(lambda d: job(port, plat, passphrase, log, progress), lambda _: (self.bar.hide(), self.targets()), done,
                 fail=lambda e: self.bar.hide(), needs_device=False)

    def backup(self) -> None:
        if self.target.currentData() is None:
            return self.win.notify("Choisissez la carte à copier.", error=True)
        r = ask(self, "Enregistrer une copie de la carte", [("p", "Phrase secrète", "password"), ("q", "Confirmation", "password")], ok="Continuer",
                check=lambda d: "Choisissez au moins 12 caractères." if len(d["p"]) < 12 else same("p", "q")(d),
                note=f"{self.target.currentText()}\n\nLa phrase chiffre le fichier. Sans elle, la copie est perdue. La lecture prend de une à quelques minutes.")
        if not r:
            return
        path, _ = QFileDialog.getSaveFileName(self, "Enregistrer la copie", time.strftime("carte-%Y-%m-%d.picodesk-carte"), COPY)
        if path:
            self._copy(lambda *a: espcard.backup(Path(path), *a), r["p"], "Copie enregistrée et relue. La carte est restée en mode BOOT : vous pouvez installer un firmware.")

    def repair(self) -> None:
        port, plat = self.target.currentData(), self.platform.currentText()
        if port is None:
            return self.win.notify("Mettez la carte en mode BOOT, puis choisissez-la dans la liste.", error=True)
        r = ask(self, "Réparer la clé", [("pin", "PIN FIDO", "password"), ("p", "Phrase secrète", "password"), ("q", "Confirmation", "password")], ok="Réparer",
                check=lambda d: "Choisissez une phrase d'au moins 12 caractères." if len(d["p"]) < 12 else same("p", "q")(d),
                note=f"{self.target.currentText()}\n\nLe PIN sert à recalculer et à vérifier la graine sur cet ordinateur. Une erreur n'use pas les essais de la clé. "
                     "Une copie de la carte est faite avant toute écriture, chiffrée par la phrase secrète que vous choisissez ici. L'opération prend quelques minutes : ne débranchez pas la carte.")
        if not r:
            return
        log, progress = self._start(True)

        def ok(copy):
            self.bar.hide()
            self._mine()
            show_text(self, "Clé réparée", str(copy), "Rebranchez la clé et essayez une connexion. Si tout fonctionne, supprimez ce fichier : c'est la copie "
                      "d'avant la réparation, chiffrée par votre phrase secrète.")
        self.run(lambda d: repair.repair(Backup.recovery(), port, plat, r["pin"], r["p"], log, progress), ok, fail=lambda e: self.bar.hide(), needs_device=False)

    def restore(self) -> None:
        if self.target.currentData() is None:
            return self.win.notify("Choisissez la carte à restaurer.", error=True)
        path, _ = QFileDialog.getOpenFileName(self, "Choisir une copie", "", COPY)
        if not path:
            return
        r = ask(self, "Restaurer cette copie ?", [("p", "Phrase secrète", "password")], ok="Restaurer", danger=True, typed="RESTAURER",
                note=f"{Path(path).name}\nvers {self.target.currentText()}\n\nLa carte reviendra exactement à l'état copié : ce que vous y avez ajouté depuis sera "
                     "perdu, et le PIN redeviendra celui d'alors. Les compteurs de connexion reculent aussi : quelques sites peuvent refuser la clé, "
                     "comme si elle avait été clonée. Ne débranchez pas la carte pendant l'opération.")
        if r:
            def job(*a):
                code = espcard.restore(Path(path), *a).get("code")
                if code and not Backup.recovery().exists():  # copie d'avant une réparation : la clé a de nouveau besoin de son code
                    Backup.recovery().parent.mkdir(parents=True, exist_ok=True)
                    Backup.recovery().write_text(code, "utf-8")
            self._copy(job, r["p"], "Copie restaurée. Rebranchez la carte si elle ne redémarre pas seule.")

    def wipe_board(self) -> None:
        drive, plat, size = self.target.currentData(), self.platform.currentText(), self.size.currentData()
        if not any(d == (drive, plat) for d in firmware.bootsel_drives()):
            self.targets()
            return self.win.notify(f"Choisissez une carte {plat} en mode BOOTSEL.", error=True)
        if not confirm(self, "Effacer toute la carte ?", f"{self.target.currentText()}\n\nTout sera détruit, sans retour possible. Les passkeys et les clés "
                       "sans copie seront perdues. Ne débranchez pas la carte : l'opération peut durer plusieurs minutes, et la carte peut redémarrer "
                       "en cours de route.", "Effacer", typed="EFFACER"):
            return
        self.bar.setRange(0, 100)
        self.bar.setValue(0)
        self.bar.show()
        emit = self.win.worker.call_ui.emit
        self.run(lambda d: firmware.wipe_uf2(drive, plat, size, lambda p: emit(lambda: self.bar.setValue(p))),
                 lambda _: (self.bar.hide(), self.targets()), "Carte effacée. Elle attend un nouveau firmware.",
                 fail=lambda e: (self.bar.hide(), self.targets()), needs_device=False)


COPY = "Copie de carte (*.picodesk-carte)"


class LogBuffer(logging.Handler):
    """Garde les dernières lignes du journal pour la page de diagnostic."""

    def __init__(self):
        super().__init__()
        self.lines: list[str] = []
        self.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(name)s : %(message)s", "%H:%M:%S"))

    def emit(self, record) -> None:
        self.lines = [*self.lines[-400:], self.format(record)]


LOG = LogBuffer()


def report(st) -> str:
    """De quoi décrire un problème, sans numéro de série, ni nom d'utilisateur, ni PIN."""
    out = [f"{APP_NAME} {__version__}", f"{platform.system()} {platform.version()}, Python {platform.python_version()}", ""]
    hide = {str(Path.home()): "~", getpass.getuser(): "[utilisateur]"}
    if st is None:
        out.append("Aucune clé connectée")
    else:
        i = st.info
        if i:
            out.append(f"{i.product_name} {i.version} sur {i.mcu_name}")
            hide |= {i.serial: "[numéro de série]", i.serial.upper(): "[numéro de série]", i.serial.lower(): "[numéro de série]"}
        out.append(f"Connexion : {st.endpoint.kind}")
        out.append("Applications : " + ", ".join(sorted(APP_LABELS.get(a, a) for a in st.apps)))
        if st.secure:
            out.append(f"Démarrage sécurisé : {'actif' if st.secure[0] else 'inactif'}, {'verrouillé' if st.secure[1] else 'non verrouillé'}")
        if st.flash:
            out.append(f"Mémoire : {st.flash.used} octets utilisés sur {st.flash.total}, {st.flash.files} fichiers")
    text = "\n".join([*out, "", "Journal", *(LOG.lines or ["Aucun événement."])]) + "\n"
    for a, b in hide.items():
        if len(a) > 2:
            text = text.replace(a, b)
    return text


class Settings(Page):
    title = "Application"

    def build(self) -> None:
        s = self.win.settings
        c = Card("Connexion", "Le mode automatique parle directement à la clé en USB. Il n'a besoin ni de droits administrateur, ni du "
                 "service carte à puce de Windows.")
        self.mode = QComboBox()
        for t, k in (("Automatique (USB direct, puis PC/SC)", "auto"), ("USB direct seulement", "usb"), ("PC/SC seulement", "pcsc")):
            self.mode.addItem(t, k)
        self.mode.setCurrentIndex(max(0, self.mode.findData(s.value("transport", "auto"))))
        self.mode.currentIndexChanged.connect(self._mode)
        self.list = QListWidget()
        self.list.setMaximumHeight(110)
        self.list.itemActivated.connect(self._choose)
        self.list.itemClicked.connect(self._choose)
        self.ids = QLineEdit(s.value("usb_ids", ""))
        self.ids.setPlaceholderText("VID:PID supplémentaires, séparés par des virgules")
        self.ids.editingFinished.connect(self._ids)
        form = QFormLayout()
        form.setSpacing(10)
        form.addRow("Interface", self.mode)
        form.addRow("Clés trouvées", self.list)
        form.addRow("Identités USB", self.ids)
        c.add(form, row(button("Rechercher à nouveau", self.win.rescan)))
        self.box.addWidget(c)
        n = Card("Notifications", "Pico FIDO 8.2 et plus récent annonce ses opérations : appui attendu, connexion, inscription sur un site. La clé doit être vue en USB direct.")
        for key, text, default in (("notify", "Afficher une notification à chaque opération FIDO", True),
                                   ("background", "Garder PicoDesk dans la zone de notification quand je ferme sa fenêtre", False)):
            w = QCheckBox(text)
            w.setChecked(s.value(key, default, bool))
            w.toggled.connect(lambda v, k=key: (s.setValue(k, v), self.win.update_tray()))
            n.add(w)
        self.box.addWidget(n)
        k = Card("Codes", "Après ce temps sans clavier ni souris dans PicoDesk, les PIN et mots de passe gardés en mémoire sont oubliés.")
        self.autolock = QComboBox()
        for t, m in (("Après 1 minute", 1), ("Après 5 minutes", 5), ("Après 15 minutes", 15), ("Après 1 heure", 60), ("Jamais", 0)):
            self.autolock.addItem(t, m)
        self.autolock.setCurrentIndex(max(0, self.autolock.findData(s.value("autolock", AUTOLOCK, int))))
        self.autolock.currentIndexChanged.connect(lambda _: s.setValue("autolock", self.autolock.currentData()))
        form = QFormLayout()
        form.addRow("Verrouillage automatique", self.autolock)
        k.add(form)
        self.box.addWidget(k)
        a = Card("Affichage")
        self.tips = QCheckBox("Afficher une bulle d'aide au survol des boutons et des réglages")
        self.tips.setChecked(s.value("tips", True, bool))
        self.tips.toggled.connect(lambda v: (s.setValue("tips", v), tips.enable(v)))
        a.add(self.tips)
        self.box.addWidget(a)
        h = Card("Horloge")
        self.sync = QCheckBox("Régler l'horloge de la clé à la connexion si elle ne l'est pas")
        self.sync.setChecked(s.value("sync_time", False, bool))
        self.sync.toggled.connect(lambda v: s.setValue("sync_time", v))
        h.add(self.sync, muted("La clé n'a pas de pile : elle perd l'heure à chaque débranchement. L'heure sert à l'expiration des passkeys."))
        self.box.addWidget(h)
        g = Card("Diagnostic")
        self.logs = QPlainTextEdit()
        self.logs.setReadOnly(True)
        self.logs.setMinimumHeight(170)
        self.logs.setStyleSheet('font-family: "Cascadia Mono", Consolas, monospace; font-size: 9pt;')
        g.add(self.logs, row(button("Actualiser", self.refresh), button("Enregistrer un rapport…", self.report)))
        self.box.addWidget(g)

    def refresh(self) -> None:
        self.logs.setPlainText("\n".join(LOG.lines) or "Aucun événement.")

    def report(self) -> None:
        text = report(self.state)
        if save_bytes(self, "Enregistrer le rapport", "picodesk-rapport.txt", text.encode(), "Texte (*.txt)"):
            self.win.notify("Rapport enregistré. Relisez-le avant de l'envoyer à quelqu'un.")

    def show_endpoints(self, eps) -> None:
        self.list.clear()
        for e in eps:
            self.list.addItem(e.label)
            self.list.item(self.list.count() - 1).setData(256, e.uid)

    def _choose(self, item) -> None:
        w = self.win.worker
        if w.device and w.device.endpoint.uid == item.data(256):
            return
        w.chosen = item.data(256)
        self.win.rescan()

    def _mode(self) -> None:
        w = self.win.worker
        w.prefer = self.mode.currentData()
        self.win.settings.setValue("transport", w.prefer)
        self.win.rescan()

    def _ids(self) -> None:
        import os
        self.win.settings.setValue("usb_ids", self.ids.text())
        os.environ["PICODESK_USB_IDS"] = self.ids.text()


class About(Page):
    title = "À propos"

    def build(self) -> None:
        c = Card(f"{APP_NAME} {__version__}", "Gestionnaire libre pour les clés de sécurité qui utilisent les firmwares ouverts Pico FIDO, "
                 "Pico HSM et Pico OpenPGP.")
        c.add(label("Projet indépendant, sans lien avec l'éditeur de PicoKey App. Aucune licence ni inscription de carte n'est nécessaire, sauf "
                    "pour rattacher une clé au firmware d'origine à un coffre Pico Vault. Une autorité personnelle évite cette licence sur ESP32.\n\n"
                    "Deux pages contactent Internet, seulement à votre demande : Firmware (GitHub) et Rattachement Vault (www.picokeys.com, qui reçoit votre "
                    "fichier de licence si vous demandez un certificat à Pico Keys).", wrap=True))
        c.add(muted("Distribué sous licence GNU AGPL v3. Le rattachement Vault suit le format de pico-vault-enroller, © Pol Henarejos, même licence."))
        c.add(row(button("Firmwares Pico Keys sur GitHub", lambda: QDesktopServices.openUrl(QUrl("https://github.com/polhenarejos")))))
        self.box.addWidget(c)
