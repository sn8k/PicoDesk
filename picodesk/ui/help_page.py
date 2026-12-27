"""Aide : LED, sécurité et choix utiles."""
from __future__ import annotations

from .widgets import Card, label
from .window import Page

TOPICS = [
    ("Ce que dit la LED", [
        "Presque toujours allumée, brève coupure chaque seconde : la clé attend votre appui, pendant 15 secondes par défaut.",
        "Clignotement lent, une demi-seconde allumée puis éteinte : au repos.",
        "Quatre clignotements par seconde : clé active.",
        "Clignotement très rapide : calcul en cours. Ne la débranchez pas.",
        "La LED fixe et la luminosité se règlent dans Configuration."]),
    ("Ne pas rester dehors", [
        "Enregistrez toujours deux clés chez chaque site important : une clé perdue ne se recopie pas toute seule.",
        "Les 24 mots (Sauvegarde et verrou) recopient la graine, pas les passkeys enregistrées. Celles-ci passent par le Coffre.",
        "Avant Pico FIDO 8.4, le verrou du firmware abîme la graine : PicoDesk bloque donc les 24 mots et le verrou. Une clé déjà touchée se répare sur ESP32, page Firmware.",
        "Un site qui fonctionne sans apparaître dans Passkeys utilise un identifiant non enregistré. Les 24 mots le sauvegardent, le Coffre non.",
        "Supprimer ou révoquer une passkey sur la clé ne la retire pas du site : faites-le aussi dans les réglages du compte.",
        "Une copie du coffre ne s'ouvre qu'avec une clé rattachée au même coffre. Gardez l'enveloppe et sa phrase secrète (page Rattachement Vault), à deux endroits différents."]),
    ("Niveau de protection", [
        "Un RP2040 n'a pas de zone protégée : qui vole la carte peut lire sa mémoire. Un PIN long limite les dégâts.",
        "Un ESP32 ne résiste pas mieux au vol : en mode BOOT, on peut lire sa mémoire et la clé de sa puce, puis essayer tous les PIN sur un ordinateur, sans que la clé les compte. Un PIN de 8 chiffres tombe en quelques minutes.",
        "Sur ces cartes, prenez un PIN d'au moins 12 caractères, avec des lettres et impossible à deviner, ou posez un verrou (Pico FIDO 8.4 ou plus récent).",
        "Pour un usage sérieux, préférez un RP2350 dont le démarrage sécurisé est actif : sans lui, un voleur peut y installer son propre firmware.",
        "Le démarrage sécurisé et le verrouillage se gravent dans la puce : c'est définitif, même après réinitialisation. Sur ESP32, il empêcherait la carte de démarrer : PicoDesk le bloque.",
        "Le code de 24 mots du verrou protège une clé volée, même si le voleur connaît le PIN."]),
    ("Avant de changer de firmware", [
        "Pico FIDO 8 et Pico OpenPGP 5 convertissent les données existantes à leur première ouverture. Revenir ensuite à une version antérieure peut les rendre illisibles.",
        "Sauvegardez donc avant : 24 mots et coffre pour FIDO, export chiffré (wrap) et parts DKEK pour le HSM, fichier d'origine des clés pour OpenPGP.",
        "Sur ESP32, faites aussi une copie intégrale de la carte (page Firmware) : elle permet de revenir exactement à l'état d'avant."]),
    ("OpenPGP avec GnuPG", [
        "GnuPG passe par le service carte à puce et a besoin de l'interface CCID. S'il ne voit pas la clé, fermez PicoDesk, puis lancez « gpg --card-status ».",
        "Pour SSH, activez « enable-ssh-support » dans gpg-agent.conf : la clé d'authentification de la carte servira alors aux connexions."]),
    ("Valeurs d'usine à changer", [
        "OpenPGP : PIN 123456, administrateur 12345678.   PIV : PIN 123456, PUK 12345678.",
        "Pico HSM initialisé avec les exemples de la documentation : PIN 648219, SO-PIN 3537363231383830.",
        "Trop d'essais faux bloquent le code. Le PIN FIDO ne se débloque que par une réinitialisation."]),
]


class Help(Page):
    title = "Aide"

    def build(self) -> None:
        for title, lines in TOPICS:
            self.box.addWidget(Card(title).add(*(label(f"•  {t}", wrap=True, select=True) for t in lines)))
