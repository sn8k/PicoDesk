# Journal des modifications

Toutes les évolutions notables de PicoDesk, de la plus récente à la plus ancienne. La présentation suit
[Keep a Changelog](https://keepachangelog.com/fr/1.1.0/).

Les fichiers `.bat` ont leur propre numéro de version, indépendant de celui de PicoDesk : `<fichier>.bat version` l'affiche.

## [Non publié]

### Sécurité

- **Infobulles des tableaux** : un nom de compte choisi par un site pouvait contenir du HTML. Au survol, Windows contactait alors un serveur au choix
  du site, et pouvait lui envoyer une empreinte de votre mot de passe Windows. Ces textes s'affichent maintenant tels quels.
- **Téléchargement des firmwares** : un fichier sans empreinte SHA-256, ou incomplet, est refusé. Il était auparavant installé sans avertissement.
- **Verrouillage automatique** : PicoDesk oublie les PIN et mots de passe après 5 minutes sans clavier ni souris dans sa fenêtre, même fermée en arrière-plan.
  Le délai se règle dans la page Application.
- **Réparer la clé…** : la copie d'avant la réparation est chiffrée par une phrase que vous choisissez, et le code du verrou n'est plus laissé en clair
  à côté. Si vous avez réparé une clé avec la 0.5.1 et qu'elle fonctionne, supprimez le dossier `%LOCALAPPDATA%\PicoDesk\reparation-…`.
- **Autorité personnelle** : la phrase secrète est demandée avant de placer l'autorité dans un firmware. Un fichier dont le certificat a été remplacé est refusé.
- **HSM** : un IV qui a déjà servi à chiffrer avec une clé est refusé pendant la même session de PicoDesk.
- **SSH** : un commentaire ou un nom de dossier contenant `&` ne peut plus lancer une autre commande.
- **Export CSV des passkeys** : un nom choisi par un site n'est plus pris pour une formule par un tableur.
- **Firmwares téléchargés** : ils passent par un dossier temporaire privé, effacé après l'installation.
- **Sauvegarde en 24 mots** : le code gardé en cas de coupure porte le nom de la clé. Une sauvegarde faite sur une autre clé pouvait l'effacer, et la première
  restait alors verrouillée. Les autres comptes du PC ne peuvent plus le lire.
- **Démarrage sécurisé sur ESP32** : la signature du firmware est vérifiée en entier avant l'écriture. Une signature abîmée passait le contrôle, et la carte
  n'aurait plus démarré.
- **Restaurer une copie de carte** : une copie dont le contenu n'a pas exactement la taille annoncée est refusée. Préparée par un tiers, elle pouvait
  remplir la mémoire du PC ou s'écrire en partie seulement.
- **RP2040 et RP2350** : juste avant la copie, PicoDesk vérifie que le lecteur choisi est bien une carte du type prévu.
- **USB** : une réponse trop longue ou sans fin est refusée. Un faux périphérique pouvait remplir la mémoire du PC.
- **Aide et README** : ils ne conseillent plus l'ESP32-S3 pour un usage sérieux, et expliquent ce qu'un voleur peut lire sur un ESP32.

### Outils du projet

- `PicoDesk.exe` est fabriqué avec les versions exactes de `requirements-exe.txt`, dont pip vérifie les empreintes.
- `PicoDesk.bat` 1.1.0 : installe ces mêmes versions, par le nouveau `installer.py`. Une première installation interrompue reprend à l'ouverture suivante.

## [0.5.1] - 2026-12-27

Correction importante pour les clés Pico FIDO : mettez PicoDesk à jour avant d'utiliser la page **Sauvegarde et verrou**.

### Sécurité

- **Sauvegarde en 24 mots, restauration et verrou bloqués avant Pico FIDO 8.4.** Un défaut de ces firmwares abîme la graine quand le verrou
  est posé, ce que fait aussi la sauvegarde. La clé refuse ensuite son propre code. La 8.0 est touchée, ainsi que certaines versions « nightly »
  qui annoncent 8.2.

### Ajouté

- **Réparer la clé…** (page Firmware, ESP32) : rend sa graine à une clé verrouillée par ce défaut. Les passkeys, les comptes et le PIN sont
  conservés. PicoDesk vérifie la graine retrouvée et fait une copie chiffrée de la carte avant d'écrire.
- Page Sauvegarde et verrou : si une clé est touchée, un message explique quoi faire et mène à la réparation.

### Outils du projet

Ces ajouts ne changent pas le programme lui-même.

- `CreerFirmware.bat` 1.0.0 : compile Pico FIDO pour ESP32-S3 depuis le dépôt d'origine, avec Docker. Par défaut, la version 8.4 (commit `0087c5e`).
- `PicoDesk.bat` et `CreerExe.bat` 1.0.0 : commandes `help` et `version`. Une option inconnue est maintenant refusée.
- Les tests tournent aussi sur Pico FIDO 8.0, et plus seulement sur le code de développement des firmwares.

### Problèmes connus

- Avec Pico OpenPGP 5.0, la création de clés à courbe elliptique est refusée.

## [0.5.0] - 2026-12-27

### Sécurité

- **Démarrage sécurisé bloqué sur ESP32** quand il n'est pas déjà actif. Les images ESP32 publiées ne sont pas signées : une fois ce réglage
  gravé, la carte n'aurait plus jamais démarré.

### Ajouté

- **Copie intégrale de la carte** (page Firmware, ESP32) : toute la mémoire dans un fichier chiffré, à restaurer sur la même carte.
- Contrôles avant l'installation sur ESP32 : PicoDesk refuse un firmware trop grand, ou que la puce rejetterait.
- Nombre d'essais de PIN FIDO restants, après une erreur et à la saisie suivante.
- **Enregistrer un rapport…** (page Application) : un fichier de diagnostic sans numéro de série, nom d'utilisateur ni PIN.

## [0.4.0] - 2026-12-26

Plusieurs exécutables ont porté ce numéro entre le 26 et le 27 décembre. Cette liste décrit le dernier.

### Ajouté

- **Autorité personnelle** (page Rattachement Vault, ESP32) : rattacher ses clés à un coffre sans licence Pico Keys, avec un firmware que PicoDesk
  adapte à l'installation.
- **Programme autonome** `PicoDesk.exe`, qui n'a pas besoin de Python, et `CreerExe.bat` pour le fabriquer et le vérifier.
- Effacement complet des RP2040 et RP2350.
- Infobulles sur les menus, boutons et réglages, avec une option pour les désactiver.
- Une seule instance : relancer PicoDesk rouvre la fenêtre existante.

### Modifié

- « Couper l'alimentation lors d'une réinitialisation » s'appelle désormais « Réinitialisation FIDO seulement après un branchement », ce que
  fait réellement ce réglage.
- Activité récente : « Inscription sur un site réussie » remplace l'annonce d'une passkey, car certains sites n'enregistrent rien sur la clé.
  Les pages Passkeys et Aide expliquent pourquoi un tel site n'apparaît pas dans la liste.

### Corrigé

- Une clé qui ne répondait pas au premier message n'était pas reconnectée. PicoDesk réessaie maintenant tout seul.
- Page Firmware : la carte détectée n'était pas sélectionnée, et la page affichait « Aucune carte en mode installation ».
- OpenPGP : la création d'une clé Ed25519, que le firmware rate de temps en temps, est recommencée automatiquement.

## [0.3.0] - 2026-12-26

### Ajouté

- **Rattachement Vault** : relier une clé à un coffre Pico Vault sans l'outil `pico-vault-enroller`, pour FIDO, OpenPGP et PIV. Une licence Pico
  Keys est nécessaire.
  - Enveloppes de secours, compatibles avec celles de l'outil officiel.
  - Demande, renouvellement et export du certificat.
  - Fenêtre guidée pour débrancher, rebrancher et maintenir le bouton BOOT.

## [0.2.0] - 2026-12-26

### Ajouté

- **FIDO** : sauvegarde et restauration de la graine en 24 mots, verrou à ouvrir après chaque branchement (voir la 0.5.1 pour un défaut des
  firmwares), notifications et fonctionnement en arrière-plan.
- **SSH et Git** : création de clés SSH liées à la clé FIDO, signature des commits.
- **HSM** : demandes de certificat, certificats autosignés, authentification par clé publique, mot de passe de sauvegarde partagé entre plusieurs
  personnes.
- **OpenPGP** : import de clés GnuPG existantes, mode sans PIN administrateur, copies dans le coffre.
- **PIV** : demandes de certificat, certificat d'attestation, copies dans le coffre.
- Compteur initial HOTP, ordre des couleurs de la LED, détection des anciens firmwares et page d'aide.

### Modifié

- OpenPGP 5 : PicoDesk prévient quand le choix d'un PIN utilisateur remplace aussi le PIN administrateur d'usine.

### Corrigé

- **Réinitialisation OpenPGP** : la méthode de la 0.1.0 laissait les PIN bloqués pour de bon. PicoDesk demande désormais le PIN administrateur.

## [0.1.0] - 2026-12-26

Première version, en français, sans licence à acheter ni carte à inscrire.

### Ajouté

- **Toutes les clés** : état, mémoire, horloge, configuration USB et LED, démarrage sécurisé, installation de firmware.
- **Pico FIDO** : PIN, passkeys, coffre, emplacements OTP, comptes TOTP et HOTP.
- **Pico HSM** : clés, sauvegardes DKEK, certificats, chiffrement et signature, BIP32.
- **Pico OpenPGP** : clés OpenPGP et PIV, certificats, PIN.
