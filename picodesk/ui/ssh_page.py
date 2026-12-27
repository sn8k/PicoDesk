"""Page SSH et Git."""
from __future__ import annotations

import subprocess

from PySide6.QtWidgets import QApplication

from .. import ssh
from ..transport import DeviceError
from .widgets import Card, ask, button, confirm, fill, row, selected, show_text, table
from .window import Page


class Ssh(Page):
    title = "SSH et Git"
    needs = "fido"

    def build(self) -> None:
        c = Card("Clés SSH adossées à la clé", "La clé privée reste protégée par la clé FIDO : chaque connexion demande un appui. Le fichier créé dans "
                 "votre dossier .ssh ne sert à rien sans elle.")
        self.table = table(["Fichier", "Type", "Commentaire"], (0, 2), multi=False)
        self.table.itemSelectionChanged.connect(self._sel)
        self.one = [button("Copier la clé publique", self.copy, "primary"), button("Signer avec Git…", self.git), button("Entrée pour ssh config…", self.host)]
        c.add(row(button("Créer une clé…", self.create, "primary"), button("Récupérer depuis la clé…", self.recover), button("Actualiser", self.refresh)),
              self.table, row(*self.one))
        self.box.addWidget(c)
        self.box.addWidget(Card("Où déposer la clé publique", "Sur un serveur : une ligne dans ~/.ssh/authorized_keys. Sur GitHub ou GitLab : une fois comme clé "
                                "d'authentification et une fois comme clé de signature, selon l'usage voulu. Enregistrez aussi une deuxième clé matérielle : "
                                "en cas de perte, elle vous évitera de rester dehors."))
        self._sel()

    def refresh(self) -> None:
        ks = ssh.keys()
        fill(self.table, [[k.path.name, k.kind, k.comment] for k in ks], ks)
        self._sel()

    def _sel(self) -> None:
        for b in self.one:
            b.setEnabled(bool(selected(self.table)))

    def _launch(self, make) -> None:
        try:
            cmd = make()
            text = subprocess.list2cmdline(cmd)
            if not confirm(self, "Lancer ssh-keygen ?", f"{text}\n\nUne console va s'ouvrir. Suivez ses questions, touchez la clé quand elle clignote, "
                           "puis revenez ici et cliquez sur Actualiser.", "Ouvrir la console", danger=False):
                return
            ssh.in_terminal(cmd)
        except (DeviceError, OSError) as e:
            self.win.notify(str(e), error=True)

    def create(self) -> None:
        r = ask(self, "Créer une clé SSH", [("t", "Type", "combo", ssh.TYPES), ("n", "Nom", "text", "github"), ("c", "Commentaire", "text"),
                ("res", "Récupérable depuis la clé sur un autre ordinateur", "check", True), ("pin", "Exiger le PIN à chaque usage", "check", True)],
                note="« Récupérable » occupe une place de passkey sur la clé.")
        if r:
            self._launch(lambda: ssh.keygen(r["t"], r["n"], r["c"], r["res"], r["pin"]))

    def recover(self) -> None:
        self._launch(ssh.recover)

    def copy(self) -> None:
        QApplication.clipboard().setText(selected(self.table)[0].line)
        self.win.notify("Clé publique copiée.")

    def git(self) -> None:
        k = selected(self.table)[0]
        r = ask(self, "Signer les commits Git avec cette clé", [("m", "E-mail de vos commits", "text"), ("all", "Signer tous les commits et toutes les étiquettes", "check", True)],
                ok="Configurer Git", note="PicoDesk modifie la configuration Git de votre compte (gpg.format, user.signingkey, fichier allowed_signers). "
                "Chaque commit signé demandera un appui.")
        if r:
            self.run(lambda d: ssh.setup_git(k, r["m"], r["all"]), done="Git signera avec cette clé.", needs_device=False)

    def host(self) -> None:
        k = selected(self.table)[0]
        r = ask(self, "Entrée pour ssh config", [("h", "Serveur", "text", "github.com"), ("u", "Utilisateur", "text", "git")],
                check=lambda d: None if d["h"] and d["u"] and not any(ch.isspace() for ch in d["h"] + d["u"]) else "Serveur et utilisateur, sans espace.")
        if r:
            show_text(self, "À ajouter dans ~/.ssh/config", ssh.host_entry(k, r["h"], r["u"]))
