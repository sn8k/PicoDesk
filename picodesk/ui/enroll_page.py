"""Page Rattachement Vault : enveloppes de secours, certificats et rattachement guidé de la clé."""
from __future__ import annotations

import shutil
import time
from pathlib import Path

from PySide6.QtCore import QTimer, QUrl
from PySide6.QtGui import QDesktopServices
from PySide6.QtWidgets import QDialog, QFileDialog, QProgressBar, QVBoxLayout

from .. import authority, enroll
from ..authority import Authority
from ..enroll import Envelope
from ..session import human
from ..transport import DeviceError, LinkLost
from . import theme, tips
from .widgets import Card, ask, button, confirm, fill, label, muted, row, same, save_bytes, selected, show_text, table
from .window import Page

SENDS = ("Le fichier de licence et une demande de certificat (clé publique de l'enveloppe) partiront vers www.picokeys.com. "
         "La phrase secrète, le secret du coffre et vos PIN restent ici.")
GAP = 65  # secondes : fenêtre de la clé, plus le temps de la reconnaître


class Ceremony(QDialog):
    """Guide le débranchement, l'appui de 10 secondes, puis envoie le secret du coffre à la clé."""

    def __init__(self, page: Page, app: str, pin: str, env: Envelope, serial: str):
        super().__init__(page)
        self.win, self.app_name, self.pin, self.env, self.serial = page.win, app, pin, env, serial
        self.step, self.pending, self.since = "", False, 0.0
        self.setWindowTitle("Rattacher la clé")
        self.setMinimumWidth(520)
        v = QVBoxLayout(self)
        v.setContentsMargins(22, 20, 22, 18)
        v.setSpacing(12)
        v.addWidget(label("Rattacher la clé", "cardTitle"))
        self.steps = {k: label(t, wrap=True) for k, t in (
            ("unplug", "1.  Débranchez la clé."), ("replug", "2.  Rebranchez-la."),
            ("hold", "3.  Tout de suite après, maintenez son bouton BOOTSEL (BOOT sur ESP32) enfoncé pendant 10 secondes, sans la débrancher."),
            ("send", "4.  Relâchez : PicoDesk envoie le secret du coffre."))}
        for w in self.steps.values():
            v.addWidget(w)
        self.bar = QProgressBar()
        self.bar.setTextVisible(False)
        self.bar.setRange(0, enroll.WINDOW)
        self.note = muted("")
        v.addWidget(self.bar)
        v.addWidget(self.note)
        self.retry = button("Recommencer", lambda: self.go("unplug"), "primary")
        self.cancel = button("Annuler", self.reject)
        v.addLayout(row(None, self.retry, self.cancel, stretch=False))
        self.win.worker.connected.connect(self._plugged)
        self.win.worker.disconnected.connect(self._unplugged)
        self.timer = QTimer(self)
        self.timer.setInterval(500)
        self.timer.timeout.connect(self.poll)
        self.finished.connect(self._over)
        self.go("unplug", "La clé n'accepte ce rattachement que dans la minute qui suit son branchement.")
        self.poll()  # une clé tout juste branchée, bouton déjà tenu, n'a pas besoin d'être rebranchée

    def _over(self) -> None:
        self.timer.stop()
        self.step = "over"
        self.win.worker.connected.disconnect(self._plugged)
        self.win.worker.disconnected.disconnect(self._unplugged)
        self.pin = ""

    def reject(self) -> None:
        if self.step != "send":  # pendant l'envoi, la réponse de la clé doit être lue
            super().reject()

    def go(self, step: str, note: str = "", bad: bool = False) -> None:
        self.step = step
        for k, w in self.steps.items():
            w.setStyleSheet("font-weight: 600;" if k == step else f"color: {theme.MUTED};")
        self.note.setText(note)
        self.note.setStyleSheet(f"color: {theme.BAD};" if bad else "")
        self.note.setVisible(bool(note))
        self.bar.setVisible(step == "hold")
        self.retry.setVisible(step == "failed")
        self.cancel.setEnabled(step != "send")
        self.timer.start() if step == "hold" else self.timer.stop()

    def _unplugged(self, reason: str) -> None:
        if self.step in ("unplug", "hold"):
            self.go("replug")

    def _plugged(self, state) -> None:
        if self.step not in ("replug", "unplug"):
            return
        if state.info and self.serial and state.info.serial != self.serial:
            return self.go("unplug", "Ce n'est pas la clé choisie au départ. Débranchez-la et branchez la bonne.", True)
        self.since = time.monotonic()
        self.go("hold")
        self.poll()

    def poll(self) -> None:
        if self.pending or self.step not in ("unplug", "hold"):
            return
        self.pending = True
        self.win.run(lambda d: enroll.status(d, self.app_name), self._status, fail=self._poll_failed, background=True, quiet=True)

    def _status(self, st: dict) -> None:
        self.pending = False
        if self.step not in ("unplug", "hold"):
            return
        if st["ready"]:
            self.go("send", "Ne débranchez pas la clé.")
            self.win.run(lambda d: enroll.attach(d, self.app_name, self.pin, self.env), lambda _: self.accept(), fail=self._failed, background=True, quiet=True)
        elif self.step == "hold":
            spent = st["uptime"] if st["uptime"] is not None else time.monotonic() - self.since
            limit = enroll.WINDOW if st["uptime"] is not None else GAP
            if spent >= limit:
                return self.go("unplug", "Délai dépassé. Reprenez depuis le début, en appuyant dès que la clé est rebranchée.", True)
            self.bar.setValue(max(0, int(limit - spent)))
            self.note.setText(f"Encore {max(0, int(limit - spent))} s pour terminer l'appui.")
            self.note.show()

    def _poll_failed(self, e: BaseException) -> None:
        self.pending = False
        if not isinstance(e, LinkLost) and self.step in ("unplug", "hold"):
            self._failed(e)

    def _failed(self, e: BaseException) -> None:
        if self.step != "over":
            self.go("failed", human(e), True)


class Enroll(Page):
    title = "Rattachement Vault"

    def build(self) -> None:
        self.box.addWidget(Card("Comment ça marche", "Un coffre Pico Vault est un secret partagé par plusieurs clés : une passkey ou une clé copiée depuis l'une se restaure "
                                "sur une autre.").add(
            label("1.  Créez une enveloppe : elle garde ce secret, chiffré par une phrase que vous choisissez.\n"
                  "2.  Rattachez chaque clé avec cette enveloppe. Il faut un certificat : soit de Pico Keys, avec votre fichier de licence, "
                  "soit de votre autorité personnelle, si vous l'avez mise dans le firmware de la clé.\n"
                  "3.  Faites ensuite vos copies dans les pages Passkeys, OpenPGP et PIV.", wrap=True)))
        c = Card("Enveloppes", "Gardez une copie du fichier et la phrase dans deux endroits différents. Sans l'un des deux, le coffre ne se rattache plus à une nouvelle clé.")
        self.table = table(["Nom", "Coffre", "Fichier", "Modifiée le"], 2, multi=False)
        self.table.itemSelectionChanged.connect(self._sel)
        self.b_attach = button("Rattacher la clé…", self.attach, "primary")
        self.b_copy = button("Copier le fichier…", self.backup)
        self.b_renew = button("Demander un certificat…", self.renew)
        self.b_export = button("Exporter le certificat…", self.export)
        c.add(self.table, row(self.b_attach, button("Créer une enveloppe…", self.create), button("Ajouter un fichier…", self.add), self.b_copy),
              row(self.b_renew, self.b_export, button("Ouvrir le dossier", self.open_folder)))
        self.where = muted("")
        c.add(self.where)
        self.box.addWidget(c)
        a = Card("Autorité personnelle", "Pour se passer de licence. Votre autorité signe les certificats sur cet ordinateur, sans rien envoyer. La page Firmware la met dans "
                 "le firmware officiel de la clé (ESP32 seulement), à la place de celle de Pico Keys. Il faut une version plus récente que la 8.0 (« Nightly Stable » par exemple), et le refaire à chaque mise à jour.")
        self.auth = label("", wrap=True, select=True)
        self.a_new = button("Créer mon autorité…", self.create_authority)
        self.a_copy = button("Copier le fichier…", self.copy_authority)
        self.a_fw = button("Préparer une clé (Firmware)", self.go_firmware)
        a.add(self.auth, row(self.a_new, self.a_copy, self.a_fw))
        self.box.addWidget(a)

    def refresh(self) -> None:
        try:
            self.mine = Authority.load()
            self.auth.setText(f"Prête. Empreinte : {self.mine.id[:32]}" if self.mine else "Aucune autorité pour l'instant.")
        except DeviceError as e:
            self.mine = None
            self.auth.setText(str(e))
        self.a_new.setVisible(not authority.path().exists())
        self.a_copy.setVisible(bool(self.mine))
        self.a_fw.setVisible(bool(self.mine))
        kept = [x.path for x in selected(self.table)]
        found = enroll.listing()
        fill(self.table, [[x.label or "(sans nom)", x.id[:16], x.path.name, time.strftime("%d/%m/%Y %H:%M", time.localtime(x.path.stat().st_mtime))] for x in found], found)
        self.where.setText(f"Dossier partagé avec pico-vault-enroller : {enroll.folder()}")
        i = next((i for i, x in enumerate(found) if x.path in kept), 0 if len(found) == 1 else -1)
        if i >= 0:
            self.table.selectRow(i)
        self._sel()

    def _select(self, path: Path) -> None:
        self.refresh()
        for i in range(self.table.rowCount()):
            if self.table.item(i, 0).data(256).path == path:
                self.table.selectRow(i)

    def reset(self) -> None:
        self._sel()

    def apps(self) -> dict[str, str]:
        have = self.state.apps if self.state else set()
        return {n: a for n, a in enroll.APPS.items() if a in have}

    def _sel(self) -> None:
        one = bool(selected(self.table))
        for b in (self.b_copy, self.b_renew, self.b_export):
            b.setEnabled(one)
        self.b_attach.setEnabled(one and bool(self.apps()))
        self.b_attach.setToolTip(tips.bubble(tips.find("enroll", "Rattacher la clé…") if self.apps() else "Branchez une clé Pico FIDO ou Pico OpenPGP."))

    # --- fichiers ---------------------------------------------------------------------
    def create(self) -> None:
        r = ask(self, "Créer une enveloppe", [("name", "Nom (facultatif)", "text"), ("p", "Phrase secrète", "password"), ("q", "Confirmation", "password")], ok="Créer",
                check=lambda d: "Au moins 12 caractères." if len(d["p"]) < 12 else same("p", "q")(d),
                note="Une nouvelle enveloppe est un nouveau coffre. Pour ajouter une clé à un coffre existant, réutilisez son enveloppe. "
                     "Personne ne peut retrouver une phrase oubliée. Le nom reste lisible dans le fichier.")
        if r:
            def ok(env):
                self._select(env.path)
                self.win.notify("Enveloppe créée. Faites-en une copie sur un autre support.")
            self.run(lambda d: Envelope.create(r["p"], r["name"]), ok, needs_device=False)

    def add(self) -> None:
        p, _ = QFileDialog.getOpenFileName(self, "Ajouter une enveloppe", "", "Enveloppes (*.json)")
        if not p:
            return
        src = Path(p)
        try:
            enroll.describe(src)
            dst = enroll.folder() / src.name
            if dst.exists():
                if dst.read_bytes() != src.read_bytes():
                    raise DeviceError("Une enveloppe différente porte déjà ce nom de fichier. Renommez l'une des deux.")
            else:
                dst.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(src, dst)
        except (DeviceError, OSError) as e:
            return self.win.notify(human(e), error=True)
        self._select(dst)

    def backup(self) -> None:
        x = selected(self.table)[0]
        try:
            if save_bytes(self, "Copier l'enveloppe", x.path.name, x.path.read_bytes(), "Enveloppes (*.json)"):
                self.win.notify("Enveloppe copiée.")
        except OSError as e:
            self.win.notify(human(e), error=True)

    def open_folder(self) -> None:
        enroll.folder().mkdir(parents=True, exist_ok=True)
        QDesktopServices.openUrl(QUrl.fromLocalFile(str(enroll.folder())))

    def opened(self, then, title: str) -> None:
        """Demande la phrase, ouvre l'enveloppe choisie, puis appelle then(enveloppe)."""
        x = selected(self.table)[0]
        r = ask(self, title, [("p", "Phrase secrète", "password")], note=f"Enveloppe « {x.label or x.path.name} »", ok="Ouvrir")
        if r:
            self.run(lambda d: Envelope.open(x.path, r["p"]), then, needs_device=False)

    # --- autorité personnelle ------------------------------------------------------------
    def create_authority(self) -> None:
        r = ask(self, "Créer mon autorité", [("p", "Phrase secrète", "password"), ("q", "Confirmation", "password")], ok="Créer",
                check=lambda d: "Au moins 12 caractères." if len(d["p"]) < 12 else same("p", "q")(d),
                note="Cette phrase protège le fichier de l'autorité. Prenez-en une autre que celle des enveloppes. Quelqu'un qui aurait ce fichier, sa phrase, "
                     "une de vos clés et son PIN pourrait en copier les passkeys.")
        if r:
            self.run(lambda d: Authority.create(r["p"]), lambda _: self.refresh(), "Autorité créée. Faites une copie de son fichier.", needs_device=False)

    def copy_authority(self) -> None:
        try:
            if save_bytes(self, "Copier l'autorité", authority.path().name, authority.path().read_bytes(), "Autorité PicoDesk (*.authority)"):
                self.win.notify("Autorité copiée.")
        except OSError as e:
            self.win.notify(human(e), error=True)

    def go_firmware(self) -> None:
        self.win.show_page("firmware")
        page = self.win.pages["firmware"]
        if page.esp:
            page.mine.setChecked(True)
        else:
            self.win.notify("Choisissez une carte ESP32 : PicoDesk ne sait pas modifier les autres firmwares.", error=True)

    def sign(self, env: Envelope, then) -> None:
        serial = self.state.info.serial if self.state and self.state.info else ""
        if not serial:
            return self.win.notify("Branchez la clé à rattacher : le certificat porte son numéro de série.", error=True)
        note = f"La clé {serial} sera ajoutée au certificat de l'enveloppe."
        if env.certificate and not self.mine.signed(env.certificate):
            note += " Le certificat de Pico Keys qu'elle contient sera remplacé : il faudra le redemander pour rattacher une clé au firmware officiel."
        r = ask(self, "Signer avec mon autorité", [("p", "Phrase secrète de l'autorité", "password")], note=note, ok="Signer")
        if r:
            self.run(lambda d: self.mine.certify(env, r["p"], serial), lambda _: then(env), needs_device=False)

    def by_whom(self, env: Envelope, then) -> None:
        """Certificat manquant ou inadapté : par l'autorité personnelle si elle existe, sinon par Pico Keys."""
        if not self.mine:
            return self.certify(env, then)
        ways = {"Mon autorité personnelle": self.sign, "Pico Keys, avec ma licence": self.certify}
        r = ask(self, "Qui signe le certificat ?", [("w", "Autorité", "combo", ways)], ok="Continuer", note="Choisissez celle que contient le firmware de la clé.")
        if r:
            ways[r["w"]](env, then)

    # --- certificat ----------------------------------------------------------------------
    def certify(self, env: Envelope, then) -> None:
        first = env.certificate is None
        esp = bool(self.state and self.state.info and self.state.info.is_esp)
        warn = ("\n\nAttention : les firmwares publiés pour ESP32 (examinés jusqu'au 26/12/2026) ne contiennent pas l'algorithme Ed448 de Pico Keys. "
                "Votre clé refusera sans doute ce certificat. L'autorité personnelle évite ce problème.") if esp else ""
        r = ask(self, "Demander un certificat" if first else "Renouveler le certificat", [("f", "Fichier de licence", "open")], ok="Envoyer la demande",
                note=("" if first else "À faire après avoir ajouté des cartes à votre licence. Le coffre reste le même : rien à refaire sur les clés déjà rattachées. ") + SENDS + warn,
                check=lambda d: None if d["f"] else "Choisissez votre fichier de licence.")
        if r:
            self.run(lambda d: env.request_certificate(Path(r["f"])), lambda _: then(env), needs_device=False)

    def renew(self) -> None:
        def got(env):
            self.refresh()
            boards = [b for b in env.boards() if b != authority.FILLER]
            self.win.notify("Certificat enregistré dans l'enveloppe." + (f" Cartes couvertes : {', '.join(boards)}." if boards else ""))
        self.opened(lambda env: self.by_whom(env, got), "Certificat de l'enveloppe")

    def export(self) -> None:
        def ok(env):
            try:
                pem = env.certificate_pem()
                if save_bytes(self, "Exporter le certificat", env.path.stem + ".pem", pem, "Certificat PEM (*.pem)"):
                    self.win.notify("Certificat exporté.")
            except (DeviceError, OSError) as e:
                self.win.notify(human(e), error=True)
        self.opened(ok, "Exporter le certificat")

    # --- rattachement ---------------------------------------------------------------------
    def attach(self) -> None:
        def opened(env):
            serial = self.state.info.serial if self.state and self.state.info else ""
            if not env.certificate or (self.mine and serial not in env.boards()):
                return self.by_whom(env, self._ready)
            self._ready(env)
        self.opened(opened, "Rattacher la clé")

    def _ready(self, env: Envelope) -> None:
        apps, st = self.apps(), self.state
        if not apps:
            return self.win.notify("Branchez la clé à rattacher.", error=True)
        serial = st.info.serial if st.info else ""
        try:
            env.check_board(serial)
        except DeviceError as e:
            return self.win.notify(str(e), error=True)
        name = next(iter(apps))
        if len(apps) > 1:
            r = ask(self, "Quelle application rattacher ?", [("a", "Application", "combo", list(apps))], ok="Continuer",
                    note="Chaque application se rattache séparément, avec la même enveloppe. Avec le firmware actuel, une fois les deux rattachées, "
                         "aucune ne peut plus être détachée : seulement passer à un autre coffre.")
            if not r:
                return
            name = r["a"]
        app = apps[name]
        r = ask(self, f"Rattacher {name}", [("p", enroll.SECRETS[app], "password")], ok="Continuer",
                note="Le code est vérifié maintenant, puis redemandé à la clé après son rebranchement. Il n'est pas enregistré.")
        if not r:
            return

        def checked(now):
            if now["id"] == env.id:
                return self.win.notify(f"{name} est déjà rattaché à ce coffre.")
            if now["id"] and not confirm(self, "Changer de coffre ?", f"{name} est rattaché à un autre coffre ({now['label'] or now['id'][:16]}). Ses copies "
                                         "ne pourront plus être restaurées sur cette clé tant qu'elle n'y sera pas rattachée de nouveau.", "Changer de coffre"):
                return
            if Ceremony(self, app, r["p"], env, serial).exec() == QDialog.Accepted:
                show_text(self, f"{name} est rattaché au coffre", env.id, "Identifiant du coffre, à noter avec le numéro de série de la clé. "
                          "Il ne remplace ni l'enveloppe ni sa phrase.")
        self.run(lambda d: enroll.unlock(d, app, r["p"]), checked)
