"""Infobulles. Une par bouton, case, menu ou champ : page, puis intitulé exact. « * » vaut pour toutes les pages.

`tests/test_ui.py` vérifie qu'il n'en manque pas et qu'aucun intitulé d'ici n'a disparu de l'interface.
"""
from __future__ import annotations

from html import escape

from PySide6.QtCore import QEvent, QObject
from PySide6.QtGui import QAction
from PySide6.QtWidgets import QApplication, QCheckBox, QFormLayout, QLabel, QMenu, QPushButton, QRadioButton, QWidget

NAV = {
    "home": "Modèle, version et mémoire de la clé branchée.",
    "config": "Identité USB, LED, délai d'appui et interfaces de la clé.",
    "security": "Démarrage sécurisé de la puce. Attention : ces réglages sont définitifs.",
    "dash": "État de FIDO, PIN et réinitialisation.",
    "fidoinit": "Règles sur le PIN et attestation d'entreprise.",
    "passkeys": "Voir, modifier et supprimer les passkeys enregistrées sur la clé.",
    "vault": "Copies chiffrées de passkeys, pour une clé de secours.",
    "slots": "Quatre actions déclenchées par des appuis sur le bouton de la clé.",
    "accounts": "Codes à 6 ou 8 chiffres, comme dans une application d'authentification.",
    "backup": "Recopier la graine de la clé en 24 mots, ou verrouiller la clé.",
    "ssh": "Clés SSH et signature des commits Git avec la clé.",
    "hsm": "Clés, certificats, chiffrement et signature du HSM.",
    "hsminit": "Préparer un HSM neuf. Efface tout ce qu'il contient.",
    "pgp": "Clés OpenPGP pour signer, chiffrer et s'authentifier, avec GnuPG par exemple.",
    "piv": "Carte à puce PIV : clés et certificats pour Windows, VPN ou signature.",
    "enroll": "Relier plusieurs clés à un même coffre, pour pouvoir copier de l'une à l'autre.",
    "firmware": "Installer ou mettre à jour le firmware, ou effacer une carte.",
    "app": "Connexion à la clé, notifications et journal de PicoDesk.",
    "help": "Signification de la LED, conseils de sauvegarde et de sécurité.",
    "about": "Version, licence et vie privée.",
}

TIPS: dict[str, dict[str, str]] = {
    "*": {
        "Actualiser": "Relit les informations.",
        "Parcourir…": "Choisir un fichier sur cet ordinateur.",
    },
    "home": {
        "Rechercher à nouveau": "Relance la détection de la clé.",
        "Ouvrir la page Firmware": "Pour installer un firmware sur une carte neuve ou en mode BOOTSEL.",
        "Redémarrer en mode BOOTSEL": "Prépare la carte à recevoir un firmware. Elle cesse de servir de clé jusqu'au prochain branchement.",
        "Régler l'horloge": "Envoie l'heure de l'ordinateur à la clé, qui la perd à chaque débranchement. Nécessaire à l'expiration des passkeys.",
    },
    "config": {
        "Préréglage": "Se faire passer pour un modèle connu, que certains logiciels exigent. Remplit le VID:PID.",
        "VID:PID": "Identité USB de la clé, en hexadécimal. Vide : ne rien changer.",
        "Nom USB": "Nom que l'ordinateur affiche pour la clé. Vide : celui du firmware.",
        "Type de LED": "Composant monté sur votre carte. Si la LED reste éteinte, essayez une autre valeur.",
        "Ordre des couleurs": "À changer si la LED affiche de mauvaises couleurs, par exemple du vert au lieu du rouge.",
        "Broche GPIO": "Numéro de la broche reliée à la LED, d'après la documentation de votre carte.",
        "Luminosité (0 à 15)": "0 éteint la LED, 15 est le maximum.",
        "Délai d'appui": "Temps laissé pour appuyer sur le bouton. Par défaut ou à 0, la clé n'attend en général aucun appui : "
                         "choisissez par exemple 15 s pour devoir confirmer chaque opération.",
        "Luminosité variable": "La LED s'allume et s'éteint en fondu, au lieu de clignoter net.",
        "LED fixe (sans clignotement)": "La LED garde sa couleur sans clignoter. Un appui attendu se remarque alors moins bien.",
        "Carte à puce (CCID, nécessaire à GnuPG, OpenSC et PIV)": "Fait apparaître la clé comme un lecteur de carte à puce.",
        "USB direct (WCID, utilisée par PicoDesk)": "Liaison directe avec PicoDesk, sans passer par le service carte à puce. À garder.",
        "FIDO (HID, utilisée par les navigateurs)": "Sans elle, plus de connexion par passkey ou second facteur sur les sites web.",
        "Clavier (saisie des codes OTP)": "Permet aux emplacements OTP de taper leur code. À couper si des appuis involontaires écrivent du texte.",
        "Réinitialisation FIDO seulement après un branchement": "La clé n'accepte d'effacer FIDO que dans les 10 secondes qui suivent son branchement. "
                                                              "Protège contre un effacement à votre insu : à garder coché.",
        "Courbe secp256k1 (peut gêner d'anciens Android)": "Ajoute la courbe du Bitcoin aux algorithmes proposés par la clé.",
        "Coffre Pico Vault": "Autorise la clé à rejoindre un coffre et à y copier ses passkeys.",
        "Appliquer à la clé": "Écrit ces réglages dans la clé. Ils prennent effet au prochain branchement.",
        "Annuler les changements": "Réaffiche les réglages actuels de la clé.",
    },
    "security": {
        "Activer le démarrage sécurisé…": "DÉFINITIF. La puce n'acceptera plus que des firmwares signés par l'éditeur.",
        "Activer et verrouiller…": "DÉFINITIF. Comme à gauche, et interdit en plus de changer un jour les clés de démarrage.",
    },
    "dash": {
        "Définir ou changer le PIN…": "Le PIN demandé par les sites et par PicoDesk. Oublié, il ne se récupère pas.",
        "Verrouiller": "PicoDesk oublie le PIN saisi et le redemandera. Rien ne change sur la clé.",
        "Réinitialiser FIDO…": "Efface toutes les passkeys et le PIN. À faire juste après avoir branché la clé.",
        "Interface clavier active": "Décochez pour que les emplacements OTP n'écrivent plus rien lors d'un appui.",
    },
    "fidoinit": {
        "Toujours exiger le PIN": "La clé demande son PIN même aux sites qui ne l'exigent pas.",
        "Permettre la création d'identifiants non enregistrés sans PIN": "Un site peut ajouter la clé comme simple second facteur sans PIN. "
                                                                          "Les passkeys, elles, le demandent toujours.",
        "Accepter l'enregistrement de passkeys sur la clé": "Décoché, la clé ne sert plus que de second facteur et refuse toute nouvelle passkey.",
        "Longueur minimale et sites informés…": "Impose un PIN plus long. La longueur ne peut ensuite qu'augmenter, sauf réinitialisation.",
        "Complexité du PIN…": "Impose par exemple des chiffres ou des lettres dans le prochain PIN.",
        "Activer…": "Un service autorisé pourra reconnaître cette clé précise. Seule une réinitialisation l'annule.",
        "Exporter la demande (CSR)…": "Enregistre la demande à faire signer par l'autorité de votre entreprise.",
        "Installer un certificat…": "Range dans la clé le certificat que votre autorité a signé.",
    },
    "passkeys": {
        "Déverrouiller": "Demande le PIN FIDO, puis affiche les passkeys.",
        "Tout sélectionner": "Sélectionne toute la liste, pour agir en une fois.",
        "Verrouiller": "Masque la liste. PicoDesk redemandera le PIN.",
        "Détails…": "Tout ce que la clé sait de la passkey sélectionnée.",
        "Modifier l'utilisateur…": "Change le nom affiché par la clé, pas votre compte sur le site.",
        "Large blob…": "Petite donnée rangée avec la passkey. Disponible seulement si le site l'a prévue à la création.",
        "Cycle de vie": "Expiration, appui obligatoire et révocation. Demande un firmware qui les propose.",
        "Définir une date d'expiration…": "Passé cette date, la passkey ne marchera plus. Le firmware ne permet pas de revenir en arrière.",
        "Exiger un appui long…": "La clé demandera un appui sur son bouton pour utiliser ces passkeys.",
        "Révoquer…": "Rend ces passkeys inutilisables pour toujours, en les gardant dans la liste.",
        "Exporter la liste…": "Enregistre sites et noms en JSON ou CSV. Les clés privées n'y sont pas : ce n'est pas une sauvegarde.",
        "Copier dans le coffre…": "Fait une copie chiffrée sur cet ordinateur, lisible par une autre clé du même coffre.",
        "Supprimer…": "Efface de la clé les passkeys sélectionnées. Vérifiez d'abord qu'il vous reste un autre accès au compte.",
    },
    "vault": {
        "Rattacher…": "Ouvre la page Rattachement Vault, pour relier cette clé à un coffre.",
        "Détacher cette clé…": "La clé quitte son coffre. Ses passkeys restent en place.",
        "Importer dans la clé": "Restaure les copies sélectionnées. La clé doit être rattachée au coffre d'où elles viennent.",
        "Supprimer les copies…": "Efface les copies sélectionnées de cet ordinateur, sans toucher aux clés.",
    },
    "slots": {
        "Configurer": "Choisir ce que fait cet emplacement. Remplace son contenu actuel.",
        "Challenge-réponse (HMAC-SHA1)…": "Pour déverrouiller KeePassXC, par exemple. Rien n'est tapé au clavier.",
        "Mot de passe statique…": "La clé tape toujours le même texte. Pratique, mais quiconque tient la clé peut l'obtenir.",
        "HOTP…": "Tape un code à 6 ou 8 chiffres, nouveau à chaque appui.",
        "Yubico OTP…": "Tape un code à usage unique au format Yubico, à vérifier par un serveur.",
        "Tester": "Envoie un défi à la clé et affiche sa réponse.",
        "Supprimer…": "Vide cet emplacement. Son secret est perdu.",
        "Échanger deux emplacements…": "Intervertit leur contenu, donc le nombre d'appuis qui les déclenche.",
    },
    "accounts": {
        "Déverrouiller…": "Demande le mot de passe qui protège ces comptes.",
        "Ajouter…": "Saisir à la main le secret donné par le site.",
        "Ajouter un lien otpauth…": "Coller le lien contenu dans le QR code du site ; il remplit tout.",
        "Mot de passe…": "Protège l'accès aux codes. Laissez-le vide pour le retirer.",
        "Copier le code": "Copie le code du compte sélectionné. Un double-clic sur la ligne fait de même.",
        "Générer": "Calcule un nouveau code, pour les comptes HOTP ou protégés par un appui.",
        "Renommer…": "Change l'émetteur ou le nom affichés, pas le secret.",
        "Supprimer…": "Efface ce compte de la clé. Désactivez d'abord la double authentification sur le site, ou gardez un autre accès.",
    },
    "backup": {
        "Sauvegarder en 24 mots…": "Affiche la graine à recopier sur papier. Les passkeys n'en font pas partie.",
        "Restaurer depuis 24 mots…": "Remplace la graine de cette clé. Les passkeys déjà présentes deviennent illisibles.",
        "Poser un verrou…": "La clé demandera un code de 24 mots après chaque branchement. Sans lui, il faudra tout effacer.",
        "Ouvrir le verrou…": "Saisir les 24 mots, pour utiliser la clé jusqu'au débranchement.",
        "Retirer le verrou…": "La clé fonctionnera de nouveau dès son branchement.",
    },
    "ssh": {
        "Créer une clé…": "Crée une clé SSH qui ne marche qu'avec cette clé FIDO branchée.",
        "Récupérer depuis la clé…": "Retrouve sur ce PC les clés SSH créées comme « récupérables » sur un autre.",
        "Copier la clé publique": "À coller sur votre serveur, GitHub ou GitLab. Elle n'est pas secrète.",
        "Signer avec Git…": "Configure Git pour signer vos commits avec cette clé.",
        "Entrée pour ssh config…": "Prépare les lignes qui font utiliser cette clé pour un serveur donné.",
    },
    "hsm": {
        "Déverrouiller…": "Demande le PIN utilisateur, pour accéder aux clés.",
        "Débloquer le PIN…": "Après trop d'erreurs. Demande le SO-PIN choisi à l'initialisation.",
        "S'authentifier…": "Prouve que vous détenez l'une des clés exigées en plus du PIN.",
        "Enregistrer une clé…": "Ajoute la clé publique d'une personne autorisée.",
        "Changer un PIN…": "PIN utilisateur ou SO-PIN. L'actuel est nécessaire.",
        "Verrouiller": "Ferme la session : il faudra ressaisir le PIN.",
        "Créer une part DKEK…": "Crée le fichier qui permettra de sauvegarder les clés et de les restaurer sur un autre HSM. À garder précieusement.",
        "Créer le domaine…": "Un groupe de clés qui a sa propre DKEK, donc ses propres sauvegardes.",
        "Importer une part DKEK…": "Charge une part. Le domaine est utilisable quand toutes y sont.",
        "Générer une clé…": "Crée une clé RSA, elliptique ou AES à l'intérieur du HSM.",
        "Importer une clé chiffrée…": "Restaure une clé exportée d'un domaine qui a la même DKEK.",
        "Importer un P12 ou PEM…": "Fait entrer une clé qui existe déjà dans un fichier. Demande aussi les parts DKEK du domaine.",
        "Effacer la DKEK…": "Les clés restent utilisables, mais ne peuvent plus être exportées ni importées avant de recharger les parts.",
        "Supprimer le domaine…": "Possible seulement s'il ne contient plus de clé.",
        "Changer l'étiquette…": "Renomme la clé dans la liste.",
        "Exporter la clé publique…": "Fichier PEM à donner à vos correspondants. Il n'est pas secret.",
        "Exporter le certificat…": "Enregistre le certificat rangé avec cette clé.",
        "Demander un certificat (CSR)…": "Crée la demande à envoyer à une autorité de certification.",
        "Certificat autosigné…": "Certificat immédiat, sans autorité. Pour des essais ou un usage interne.",
        "Installer un certificat…": "Range avec cette clé le certificat reçu de l'autorité.",
        "Exporter chiffrée (wrap)…": "Sauvegarde la clé, chiffrée par la DKEK du domaine.",
        "Importer un certificat…": "Range un certificat de confiance, sans clé associée.",
        "Exporter…": "Enregistre une copie sur cet ordinateur.",
        "Supprimer…": "Efface cet élément du HSM, définitivement.",
        "Importer un fichier…": "Range le contenu d'un fichier dans le HSM.",
        "Saisir en hexadécimal…": "Range des données tapées directement.",
        "Clé": "Clé du HSM à utiliser.",
        "Opération": "Les choix proposés dépendent du type de la clé et des usages qu'elle permet.",
        "Algorithme": "À choisir comme le logiciel ou la personne qui relira le résultat.",
        "IV, nonce ou sel": "Valeur qui rend chaque chiffrement unique. À conserver : elle est nécessaire au déchiffrement, sans être secrète.",
        "Données authentifiées": "Données non chiffrées mais protégées contre toute modification. Il faudra les mêmes au déchiffrement.",
        "Longueur de sortie": "Nombre d'octets à produire.",
        "Itérations PBKDF2": "Plus il y en a, plus deviner le mot de passe est long, et plus le calcul l'est aussi.",
        "IV aléatoire": "Tire une valeur neuve. Ne réutilisez jamais la même avec la même clé.",
        "Exécuter": "Lance l'opération dans le HSM.",
        "Texte": "Saisir les données ici.",
        "Fichiers": "Lire et écrire des fichiers.",
        "Entrée": "Données à traiter.",
        "L'entrée est en hexadécimal": "Cochez si vous collez des octets écrits en hexadécimal plutôt que du texte.",
        "Résultat": "En hexadécimal, sauf si le contenu déchiffré est du texte.",
        "Fichier d'entrée": "Données à traiter.",
        "Fichier de sortie": "Fichier où écrire le résultat.",
        "Clé maître": "Numéro de la clé maître BIP32, de 0 à 9.",
        "Chemin": "Chemin de dérivation BIP32, par exemple m/44h/0h/0h/0/0. « h » marque une étape renforcée.",
        "Créer la clé maître…": "Remplace la clé maître de ce numéro. Sans graine notée, elle ne pourra pas être retrouvée.",
        "Dériver la clé publique": "Calcule la clé publique étendue (xpub) de ce chemin.",
        "Décoder": "Affiche ce que contient la clé étendue ci-dessus.",
        "Signer": "Signe l'empreinte SHA-256 des données avec la clé du chemin choisi.",
    },
    "hsminit": {
        "PIN utilisateur (6 à 16)": "Le code demandé pour utiliser les clés au quotidien.",
        "Confirmation du PIN": "Retapez le même PIN.",
        "SO-PIN": "Code de secours de 16 chiffres hexadécimaux, qui débloque le PIN utilisateur.",
        "Essais permis": "Nombre d'erreurs avant le blocage du PIN utilisateur.",
        "Proposer un SO-PIN aléatoire": "Remplit le champ SO-PIN. Notez-le avant de continuer.",
        "Mode": "Décide si et comment les clés pourront être sauvegardées. Ne se change qu'en réinitialisant.",
        "Nombre de domaines": "Groupes de clés indépendants, chacun avec sa propre sauvegarde. Un seul suffit pour un usage personnel.",
        "Nombre de parts DKEK": "Toutes les parts seront nécessaires pour restaurer. Une seule suffit pour un usage personnel.",
        "Le SO-PIN peut débloquer le PIN et en définir un nouveau": "À garder coché : sinon, un PIN bloqué oblige à tout effacer.",
        "Le SO-PIN peut aussi remettre le compteur à zéro sans changer le PIN": "Permet de redonner des essais à une personne sans lui imposer un nouveau PIN.",
        "PIN de transport (à changer avant le premier usage)": "Pour remettre le HSM à quelqu'un, qui devra choisir son propre PIN.",
        "Exiger un appui pour chaque opération": "Il faudra appuyer sur le bouton de la carte à chaque usage d'une clé.",
        "Compter les utilisations de toutes les clés": "Chaque clé garde un compteur, visible dans sa fiche.",
        "Clés d'authentification publiques remplaçables": "Permet de remplacer une personne autorisée sans réinitialiser.",
        "Exiger à la fois le PIN et une clé publique": "Deux preuves nécessaires. Demande au moins une clé publique ci-dessous.",
        "Clés publiques d'authentification": "Nombre de personnes pouvant s'authentifier par clé. 0 : PIN seul.",
        "Nombre minimal exigé": "Combien de ces personnes doivent s'authentifier pour utiliser les clés.",
        "Initialiser le HSM…": "Efface tout le HSM et applique ces réglages.",
    },
    "pgp": {
        "Demander le PIN à chaque signature": "Décoché, le PIN n'est demandé qu'une fois par session.",
        "Dériver les PIN avant l'envoi (KDF)": "Le PIN ne circule plus en clair vers la carte. Possible seulement sur une carte sans clé.",
        "Déverrouiller (administrateur)…": "Demande le PIN administrateur, nécessaire pour changer les clés ou les réglages.",
        "Verrouiller": "Oublie le PIN administrateur.",
        "Modifier les informations…": "Nom, langue, adresse de la clé publique. Lisibles sans PIN.",
        "Changer un PIN…": "PIN utilisateur (usage courant) ou administrateur (réglages).",
        "Débloquer le PIN…": "Après trois erreurs sur le PIN utilisateur.",
        "Code de déblocage…": "Définit un code qui ne sert qu'à débloquer le PIN utilisateur, à confier à quelqu'un par exemple.",
        "Réinitialiser…": "Efface les trois clés et tous les réglages OpenPGP.",
        "Se passer du PIN administrateur…": "Un seul PIN pour tout. Pratique pour une carte personnelle, moins sûr si d'autres connaissent ce PIN.",
        "Générer les trois clés…": "Signature, chiffrement et authentification en une fois, à l'intérieur de la carte.",
        "Importer des clés existantes…": "Depuis un fichier exporté par GnuPG. Gardez-en une copie : la carte ne rend jamais une clé privée.",
        "Exporter les clés publiques…": "Fichier à donner à vos correspondants ou à importer dans GnuPG.",
        "Exiger un appui sur la clé": "Il faudra appuyer sur le bouton à chaque usage de cette clé.",
        "Exporter la clé publique…": "Exporte cette clé, toujours accompagnée de la clé de signature.",
        "Générer…": "Crée une clé dans la carte, à la place de l'actuelle.",
    },
    "piv": {
        "Déverrouiller…": "Demande la clé de gestion, nécessaire pour changer les clés et les certificats.",
        "Verrouiller": "Oublie la clé de gestion.",
        "Changer le PIN…": "Le code demandé à l'usage des clés. Valeur d'usine : 123456.",
        "Changer le PUK…": "Le code qui débloque le PIN. Valeur d'usine : 12345678.",
        "Débloquer le PIN…": "Après trop d'erreurs sur le PIN. Demande le PUK.",
        "Clé de gestion…": "Remplace la clé qui protège les réglages. À changer si elle a encore sa valeur d'usine.",
        "Certificat d'attestation (F9)…": "Le certificat qui permet à un tiers de vérifier les attestations de cette carte.",
        "Réinitialiser…": "Efface toutes les clés et tous les certificats PIV, archives comprises.",
        "Afficher les archives vides": "Montre les 20 emplacements prévus pour d'anciennes clés de chiffrement.",
        "Générer…": "Crée une clé dans l'emplacement sélectionné, à la place de l'actuelle.",
        "Importer…": "Charge une clé depuis un fichier, avec son certificat s'il y est.",
        "Déplacer…": "Envoie la clé et son certificat vers un emplacement libre, une archive par exemple.",
        "Attester…": "Prouve que cette clé a été créée dans la carte. Impossible pour une clé importée.",
        "Clé publique…": "Enregistre la clé publique de l'emplacement sélectionné.",
        "Supprimer la clé…": "Détruit la clé de l'emplacement sélectionné.",
        "Créer un certificat…": "Certificat autosigné, sans autorité. Suffit à de nombreux usages personnels.",
        "Demander un certificat (CSR)…": "Crée la demande à envoyer à une autorité de certification.",
        "Importer un certificat…": "Range le certificat reçu de l'autorité dans l'emplacement sélectionné.",
        "Exporter le certificat…": "Enregistre le certificat de l'emplacement sélectionné.",
        "Supprimer le certificat…": "Retire le certificat. La clé reste en place.",
    },
    "enroll": {
        "Rattacher la clé…": "Relie la clé branchée au coffre de l'enveloppe sélectionnée. Une fenêtre vous guide.",
        "Créer une enveloppe…": "Crée un nouveau coffre. Pour ajouter une clé à un coffre existant, réutilisez son enveloppe.",
        "Ajouter un fichier…": "Reprend une enveloppe venue d'un autre PC ou de pico-vault-enroller.",
        "Copier le fichier…": "À ranger sur un autre support : sans ce fichier et sa phrase, rien ne se récupère.",
        "Demander un certificat…": "Premier certificat de Pico Keys, ou nouveau après l'ajout de cartes à votre licence. Envoie le fichier de licence à l'éditeur.",
        "Exporter le certificat…": "Enregistre le certificat de l'enveloppe, sans aucun secret.",
        "Ouvrir le dossier": "Montre les enveloppes dans l'explorateur de fichiers.",
        "Créer mon autorité…": "Pour signer vous-même les certificats, sans licence. ESP32 seulement.",
        "Préparer une clé (Firmware)": "Ouvre la page Firmware, pour installer une image qui contient votre autorité.",
    },
    "firmware": {
        "Produit": "Le firmware à installer : FIDO pour les passkeys, HSM ou OpenPGP.",
        "Carte": "La puce de votre carte. Un firmware prévu pour une autre puce est refusé.",
        "Version": "Les préversions (« nightly ») sont plus récentes mais moins éprouvées.",
        "Fichier local": "Un firmware déjà présent sur cet ordinateur, à la place d'un téléchargement.",
        "Rechercher les versions": "Interroge GitHub. Rien n'est installé à cette étape.",
        "Carte détectée": "La carte en mode installation. Avec plusieurs ports, celui qui apparaît au branchement est le bon.",
        "Effacer toute la flash (détruit clés, passkeys et réglages)": "Repart d'une carte vierge. À éviter pour une simple mise à jour.",
        "Utiliser mon autorité personnelle pour le coffre (page Rattachement Vault)": "Remplace l'autorité de Pico Keys par la vôtre dans le firmware. "
                                                                                      "N'activez jamais le démarrage sécurisé ensuite.",
        "Installer le firmware…": "Écrit le firmware sur la carte détectée, après confirmation.",
        "Actualiser la liste": "Cherche de nouveau les cartes en mode installation.",
        "Réparer la clé…": "Rend sa graine à une clé verrouillée par une sauvegarde. Il faut son PIN et la carte en mode BOOT.",
        "Enregistrer une copie…": "Lit toute la mémoire de la carte en mode BOOT et l'enregistre dans un fichier protégé par une phrase secrète.",
        "Restaurer une copie…": "Remet la carte dans l'état exact d'une copie. Refusé si la copie vient d'une autre carte.",
        "Mémoire flash": "Taille de la mémoire à effacer. Trop petite, elle laisserait des données ; 16 Mo convient toujours, mais prend plus de temps.",
        "Effacer la carte…": "Détruit tout le contenu de la carte, après confirmation.",
    },
    "app": {
        "Interface": "Gardez « Automatique », sauf si la clé est mal détectée.",
        "Clés trouvées": "Cliquez sur une clé pour l'utiliser, si plusieurs sont branchées.",
        "Verrouillage automatique": "Protège une session laissée ouverte. Il faudra ressaisir le PIN ensuite.",
        "Identités USB": "À remplir si vous avez donné à la clé un VID:PID que PicoDesk ne connaît pas.",
        "Rechercher à nouveau": "Relance la détection de la clé.",
        "Afficher une bulle d'aide au survol des boutons et des réglages": "Décochez pour ne plus voir les bulles comme celle-ci. Effet immédiat.",
        "Afficher une notification à chaque opération FIDO": "Dit quel site demande la clé, et quand appuyer. Pico FIDO 8.2 ou plus récent.",
        "Garder PicoDesk dans la zone de notification quand je ferme sa fenêtre": "PicoDesk continue de surveiller la clé. Pour le quitter : clic droit sur son icône.",
        "Régler l'horloge de la clé à la connexion si elle ne l'est pas": "Évite de le faire à la main. Utile si vos passkeys ont une date d'expiration.",
        "Actualiser": "Affiche les derniers événements.",
        "Enregistrer un rapport…": "Fichier texte à joindre en cas de problème : versions, état de la clé et journal, sans numéro de série ni PIN.",
    },
    "about": {
        "Firmwares Pico Keys sur GitHub": "Ouvre le site du projet dans votre navigateur.",
    },
}
# Le coffre des pages OpenPGP et PIV est le même.
for _k in ("pgp", "piv"):
    TIPS[_k] |= {
        "Copier dans le coffre…": "Fait une copie chiffrée de ces clés sur cet ordinateur, lisible par une autre clé du même coffre.",
        "Restaurer une copie…": "Remet une copie dans la clé, à la place de ce qui occupe l'emplacement.",
        "Rattacher…": "Ouvre la page Rattachement Vault, pour relier cette application à un coffre.",
        "Détacher du coffre…": "L'application quitte son coffre. Ses clés restent en place.",
    }

# Champs des boîtes de dialogue, quand l'intitulé ne suffit pas.
FIELDS = {
    "SO-PIN": "Le code de secours choisi à l'initialisation du HSM.",
    "PUK": "Le code de déblocage. Valeur d'usine : 12345678.",
    "Exiger un appui": "Il faudra appuyer sur le bouton de la clé à chaque utilisation.",
    "Secret (base32)": "La suite de lettres et de chiffres donnée par le site.",
    "Sites informés": "Domaines autorisés à connaître la longueur minimale du PIN.",
    "Ajouter Entrée": "La clé valide la saisie après avoir tapé le code.",
    "Utiliser la valeur d'usine": "À décocher si vous avez déjà changé la clé de gestion.",
    "Récupérable depuis la clé sur un autre ordinateur": "Permet de retrouver la clé SSH sans copier de fichier. Occupe une place de passkey.",
    "Objet privé (protégé par le PIN)": "Décoché, n'importe qui peut lire cet objet en branchant la clé.",
    "Utilisations (0 = illimité)": "Après ce nombre d'opérations, la clé ne sert plus.",
    "Chiffrement": "En cas de doute, gardez le premier choix.",
}


class Mute(QObject):
    """Retient nos bulles quand elles sont désactivées. Celles des tableaux, qui montrent un texte coupé, restent."""

    def eventFilter(self, w, e) -> bool:
        return e.type() == QEvent.ToolTip and (isinstance(w, QMenu) or isinstance(w, QWidget) and w.toolTip().startswith("<p>"))


_mute: Mute | None = None


def enable(on: bool) -> None:
    global _mute
    app = QApplication.instance()
    if _mute:
        app.removeEventFilter(_mute)
        _mute = None
    if not on:  # posé seulement si besoin : il voit passer tous les événements
        _mute = Mute(app)
        app.installEventFilter(_mute)


def bubble(text: str) -> str:
    """En texte riche, Qt coupe les lignes trop longues."""
    return f"<p>{escape(text, False)}</p>" if text else ""


def find(page: str, text: str) -> str:
    return TIPS.get(page, {}).get(text) or TIPS["*"].get(text, "")


def _put(w: QWidget | QAction, text: str) -> None:
    if text:
        w.setToolTip(bubble(text))


def apply(page: str, root: QWidget) -> None:
    """Pose les bulles sur tout ce que contient `root`."""
    for kind in (QPushButton, QCheckBox, QRadioButton):
        for w in root.findChildren(kind):
            _put(w, find(page, w.text()))
    for form in root.findChildren(QFormLayout):
        for i in range(form.rowCount()):
            name = form.itemAt(i, QFormLayout.LabelRole)
            if name and isinstance(name.widget(), QLabel):
                field(form, i, find(page, name.widget().text()))
    for m in root.findChildren(QMenu):
        m.setToolTipsVisible(True)
        for a in m.actions():
            _put(a, find(page, a.text()))


def field(form: QFormLayout, i: int, text: str) -> None:
    for role in (QFormLayout.LabelRole, QFormLayout.FieldRole):
        it = form.itemAt(i, role)
        if it and it.widget():
            _put(it.widget(), text)
