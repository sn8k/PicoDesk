# PicoDesk

PicoDesk gère les clés de sécurité qui utilisent les firmwares ouverts [Pico FIDO](https://github.com/polhenarejos/pico-fido),
[Pico HSM](https://github.com/polhenarejos/pico-hsm) et [Pico OpenPGP](https://github.com/polhenarejos/pico-openpgp), sur RP2040,
RP2350 et ESP32. C'est une alternative libre à PicoKey App, sans licence à acheter ni carte à inscrire. Seul le
rattachement à un coffre Pico Vault demande une licence Pico Keys, ou une autorité personnelle placée dans le firmware (ESP32). Le projet est indépendant de l'éditeur de
PicoKey App.

## Démarrer sous Windows

1. Installez Python 3.11 ou plus récent depuis [python.org](https://www.python.org/downloads/).
2. Double-cliquez sur `PicoDesk.bat`. La première ouverture installe les composants, aux versions exactes de
   `requirements-exe.txt`, et prend quelques minutes.
3. Branchez la clé : elle est détectée automatiquement.

Sous Linux et macOS (non testés) : `python3 -m venv .venv`, `.venv/bin/pip install .`, puis `.venv/bin/picodesk`. Sous Linux, une règle
udev doit donner accès à la clé USB. pyscard demande les en-têtes de PC/SC (paquet `libpcsclite-dev` sous Debian).

### Sans Python : PicoDesk.exe

Double-cliquez sur `CreerExe.bat` (ou lancez `.venv\Scripts\python build_exe.py`). En une à trois minutes, il fabrique `dist\PicoDesk.exe`, un
programme autonome d'environ 55 Mo, puis vérifie qu'il fonctionne. Le PC qui fabrique l'exe a besoin de Python 3.11 ou plus récent et d'Internet ;
ceux qui l'utilisent, non.

- L'exe n'est pas signé : Windows SmartScreen peut afficher un avertissement. L'empreinte à comparer est dans `PicoDesk.exe.sha256`.
- Si vous le distribuez, joignez `LICENSE.txt` et proposez le code source correspondant : la licence AGPL v3 l'exige.

## Ce que fait chaque page

| Page | Contenu |
| --- | --- |
| Accueil | Modèle, version, numéro de série, mémoire, horloge, passage en mode BOOTSEL |
| Configuration | Identité USB, LED, délai d'appui, interfaces, options |
| Sécurité | Démarrage sécurisé et verrouillage (**définitifs**) |
| FIDO | PIN, politique de PIN, passkeys, attestation d'entreprise, réinitialisation |
| Coffre | Copies chiffrées de passkeys pour les clés d'un même coffre Pico Vault |
| Sauvegarde et verrou | Graine de la clé en 24 mots, verrou à ouvrir après chaque branchement |
| SSH et Git | Clés SSH `ed25519-sk` et `ecdsa-sk`, signature des commits |
| Emplacements OTP | Challenge-réponse, HOTP, Yubico OTP, mot de passe statique |
| Comptes OATH | Codes TOTP et HOTP |
| HSM | Clés, domaines et DKEK (mot de passe partageable entre plusieurs personnes), certificats X.509, objets, chiffrement et signature, BIP32, authentification par clé publique |
| OpenPGP | Clés, import depuis GnuPG, PIN, mode sans administrateur, appui obligatoire, export de la clé publique, coffre |
| PIV | Clés, certificats, demandes CSR, attestation, PIN, PUK et clé de gestion, coffre |
| Rattachement Vault | Enveloppes de secours, certificat, rattachement guidé de FIDO, OpenPGP et PIV à un coffre |
| Firmware | Téléchargement vérifié et installation, copie intégrale chiffrée des ESP32, effacement complet des RP2040 et RP2350 |
| Application | Choix de l'interface, identités USB supplémentaires, notifications, journal, rapport de diagnostic |
| Aide | Signification de la LED, conseils de sauvegarde et de sécurité |

Seules les pages utiles à la clé branchée apparaissent. Laissez la souris sur un bouton ou un réglage pour savoir à quoi il sert ; ces bulles se
désactivent dans la page Application.

Si PicoDesk reste actif en arrière-plan (option de la page Application), le relancer rouvre sa fenêtre. Pour le quitter : clic droit sur son
icône près de l'horloge.

## Sécurité

- Les PIN restent en mémoire vive jusqu'au verrouillage ou au débranchement, et au plus 5 minutes sans activité (délai réglable
  dans la page Application). Ils ne sont jamais écrits sur disque.
- Les opérations destructrices les plus graves demandent de taper un mot de confirmation.
- Deux pages seulement contactent Internet, à votre demande : Firmware (GitHub) et Rattachement Vault (www.picokeys.com).
- Les 24 mots s'affichent une seule fois et ne sont pas enregistrés. Pendant la sauvegarde seulement, le code d'un verrou temporaire est
  écrit dans le dossier `reprise` des données de PicoDesk, que les autres comptes du PC ne peuvent pas lire. Il sert à réparer la clé en cas de
  coupure, et il est effacé à la fin. Chaque clé a le sien : une sauvegarde n'écrase jamais le code d'une autre.

### En cas de vol de la clé

- **RP2040 et ESP32** : la mémoire se lit en mode BOOTSEL ou BOOT. Sur ESP32, la clé secrète de la puce aussi : la réparation de PicoDesk s'en sert.
  Un voleur peut donc essayer tous les PIN sur son ordinateur, sans que la clé compte les essais. Dans un essai sur des données fictives, un PIN de
  6 chiffres tombe en quelques secondes et un PIN de 8 chiffres en moins de 10 minutes.
- Sur ces cartes, choisissez un PIN d'au moins 12 caractères, avec des lettres et impossible à deviner, ou posez un verrou (Pico FIDO 8.4 ou plus récent).
- Pour un usage sérieux, préférez un RP2350 dont le démarrage sécurisé est actif.

## Rattacher une clé à un coffre

Cette fonction reprend, dans PicoDesk, ce que fait [pico-vault-enroller](https://github.com/polhenarejos/pico-vault-enroller). Les enveloppes sont
dans le même dossier et au même format : `%APPDATA%\PicoKeys\vault` sous Windows, `~/.config/PicoKeys/vault` ailleurs.

1. Page **Rattachement Vault**, cliquez sur **Créer une enveloppe…** et choisissez une phrase secrète. Copiez le fichier sur un autre support.
2. Cliquez sur **Rattacher la clé…**. La première fois, indiquez votre fichier de licence : PicoDesk l'envoie à www.picokeys.com avec une demande de
   certificat. Le certificat reçu reste dans l'enveloppe et sert aux rattachements suivants.
3. Entrez le PIN FIDO, le PIN administrateur OpenPGP ou le PIN PIV.
4. Suivez la fenêtre : débranchez la clé, rebranchez-la, puis maintenez BOOTSEL (BOOT sur ESP32) pendant 10 secondes.

Pour une clé de remplacement, reprenez à l'étape 2 avec la même enveloppe. Si vous ajoutez des cartes à la licence, utilisez d'abord **Demander un
certificat…**. OpenPGP et PIV se rattachent séparément.

## Se passer de licence : l'autorité personnelle (ESP32)

Le firmware n'accepte que les certificats de l'autorité qu'il contient. PicoDesk peut y mettre la vôtre, dans l'image officielle et sans
compiler. Elle remplace le certificat de Pico Keys par un autre de même taille, et ajoute X448, la courbe des coffres, à celles que le firmware
admet dans un certificat. Elle refait ensuite la somme de contrôle et l'empreinte. La licence AGPL v3 du firmware le permet.

1. Page **Rattachement Vault**, cliquez sur **Créer mon autorité…**, choisissez une phrase secrète et copiez le fichier sur un autre support.
2. Cliquez sur **Préparer une clé (Firmware)**. Recherchez les versions et prenez-en une plus récente que la 8.0, comme « Nightly Stable ».
3. Mettez la carte en mode BOOT : débranchez-la, maintenez BOOT, rebranchez-la, relâchez. Installez.
4. Rebranchez la clé, puis rattachez-la comme ci-dessus, en choisissant **Mon autorité personnelle**.

- **N'activez jamais le démarrage sécurisé** avec ce firmware : il n'est plus signé par l'éditeur, et la carte ne démarrerait plus jamais.
- Chaque mise à jour officielle remet l'autorité de Pico Keys. Une clé déjà rattachée le reste, d'après le code du firmware.
- Le fichier de l'autorité est sensible : avec sa phrase, une de vos clés et son PIN, on pourrait en copier les passkeys.
- RP2040 et RP2350 ne sont pas pris en charge.
- Le rattachement est testé sur un firmware émulé compilé et modifié de la même façon, pas encore sur une carte réelle.

## Copie intégrale d'un ESP32

En mode BOOT, la page Firmware peut enregistrer toute la mémoire de la carte dans un fichier chiffré, puis la remettre dans cet état. À faire
avant une mise à jour. La copie ne sert qu'à la carte d'origine, car ses données sont liées à la puce : elle ne remplace ni les 24 mots, ni le
coffre. Restaurer fait aussi reculer les compteurs de connexion ; quelques sites peuvent alors refuser la clé.

## Compiler Pico FIDO soi-même (ESP32-S3)

Ouvrez Docker Desktop, puis lancez `CreerFirmware.bat`. Le firmware arrive dans `firmware\sortie\firmware.bin`, avec la liste exacte des sources
utilisées. Par défaut, c'est Pico FIDO 8.4 (commit `0087c5e`) ; pour un autre code : `CreerFirmware.bat <commit, branche ou version>`. La première
fois, l'outil d'Espressif demande environ 5 Go.

Dans PicoDesk, page Firmware, indiquez ce fichier dans **Fichier local**. Comme les images ESP32 publiées, il n'est pas signé : n'activez pas le
démarrage sécurisé.

## Pièges connus des firmwares

- **Démarrage sécurisé sur ESP32** : les images publiées ne sont pas signées (18 images vérifiées : Pico FIDO, HSM et OpenPGP, trois versions
  chacun, S2 et S3 ; de même pour Pico FIDO « nightly » du 26 décembre 2026 sur S3). Sur une puce émulée où il est activé, l'image ne démarre
  plus. Ce réglage étant définitif, PicoDesk le bloque sur ESP32. Les images RP2350 des mêmes versions portent bien la signature officielle.
- **Verrou et sauvegarde en 24 mots avant Pico FIDO 8.4** : en posant le verrou, le firmware perd la fin de la graine chiffrée, puis refuse son
  propre code. La 8.0 est touchée, et la « nightly-development » du 27 décembre 2026 aussi, bien qu'elle annonce 8.2. PicoDesk bloque donc ces
  fonctions avant la 8.4. Sur ESP32, une clé déjà verrouillée ainsi se répare depuis la page Firmware, avec son PIN et le code que PicoDesk a
  gardé (dossier `%LOCALAPPDATA%\PicoDesk\reprise`, ou `verrou-temporaire.txt` pour les versions d'avant). Ne la réinitialisez pas avant.
- **Coffre sur ESP32** : les images publiées (8.0, et celles du 26 décembre 2026) ne contiennent pas Ed448, l'algorithme de l'autorité de Pico
  Keys. D'après leur contenu, elles ne peuvent accepter aucun certificat de l'éditeur. Cela n'a pas été vérifié avec une vraie licence.
- **Coffre OpenPGP et PIV** : une fois les deux applications rattachées, le firmware actuel n'arrive plus à en détacher une. Elles peuvent
  seulement passer à un autre coffre.
- **OpenPGP** : la réinitialisation habituelle (`factory-reset` de GnuPG) laisse les PIN bloqués avec le code actuel de Pico OpenPGP. PicoDesk
  réinitialise donc avec le PIN administrateur.
- **OpenPGP 5** : si le PIN administrateur est encore celui d'usine, choisir un PIN utilisateur de 8 caractères ou plus le remplace aussi.
- **Emplacements OTP** : d'après leur code source, les firmwares Pico FIDO jusqu'au 8.2 calculent mal les codes HOTP tapés au clavier. Les
  comptes OATH ne sont pas touchés.
- **HSM** : les clés d'authentification doivent être sur courbe elliptique ; les signatures RSA sont refusées.

## Limites

- Le PIN administrateur FIDO distinct, annoncé par la documentation, n'est pas dans les firmwares publics.
- Les notifications demandent Pico FIDO 8.2 et l'interface USB directe. Elles n'ont pas encore été essayées sur une clé réelle.
- Le rattachement et les copies de coffre sont testés de bout en bout sur les firmwares émulés, avec une autorité de certification de test.
  Restent à essayer avec une vraie licence : la réponse du serveur Pico Keys, et l'appui de 10 secondes sur une carte réelle.
- Le journal d'audit de PicoKey App n'existe pas ici : les firmwares publics ne le proposent pas.
- Le firmware ne permet pas de relire l'expiration ou la révocation d'une passkey.
- Certains firmwares n'acceptent que trois emplacements OTP différents, même après suppression.
- L'installation, la copie, la restauration et la réparation des ESP32 sont testées sur l'ESP32-S3 émulé par Espressif, pas encore sur une carte réelle.
- L'installation et l'effacement des RP2040 et RP2350 n'ont pas encore été essayés sur une carte réelle. L'effacement suit
  les règles lues dans le code du chargeur de Raspberry Pi, et annonce un échec si la carte ne confirme pas.

## Développer

Les changements de chaque version sont dans [CHANGELOG.md](CHANGELOG.md).

Chaque fichier `.bat` a son propre numéro de version : `<fichier>.bat version` l'affiche, et `<fichier>.bat help` décrit ses commandes.

```powershell
.venv\Scripts\python -m pip install -e .[test]
tests\emulator\start.ps1        # compile et lance les firmwares émulés (Docker)
.venv\Scripts\python -m pytest
tests\emulator\stop.ps1
```

Les firmwares émulés font confiance à l'autorité de `tests/emulator/vault_ca.py` au lieu de celle de Pico Keys. Les vraies clés la refusent.

Les tests d'écriture sur ESP32 demandent l'[émulateur d'Espressif](https://github.com/espressif/qemu/releases) (`qemu-xtensa-softmmu`) : donnez le
chemin de `qemu-system-xtensa` dans `PICODESK_QEMU`. Sans lui, ils sont ignorés.

`PicoDesk.bat` et l'exe utilisent les versions et les empreintes de `requirements-exe.txt`, installées par `installer.py`. Après un changement de dépendances dans `pyproject.toml`, ou pour
les mettre à jour, refaites ce fichier avec [uv](https://docs.astral.sh/uv/) : la commande est écrite sur sa deuxième ligne. Ajoutez-y `--upgrade`
pour prendre les dernières versions. Un dossier `.venv` déjà installé ne change pas : relancez `.venv\Scripts\python installer.py`.

Les tests n'écrivent que dans les émulateurs. `tests/test_real_key.py` lit une vraie clé, et seulement si `PICODESK_TEST_KEY=1`.
Avec `PICODESK_EMU=127.0.0.1:9101`, l'application elle-même s'ouvre sur un émulateur.

## Licence

GNU AGPL v3, voir `LICENSE`. Le rattachement Vault suit le format et les échanges de pico-vault-enroller, © Pol Henarejos, sous la même licence.
