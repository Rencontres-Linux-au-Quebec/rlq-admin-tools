# Vue d'ensemble et démarrage

*nginx-tools* est une suite de programmes en ligne de commande pour auditer, surveiller et entretenir un serveur **nginx et Odoo** (et, avec le même moteur, un serveur **BigBlueButton** ou **YunoHost**). Cette page est le point d'entrée : chaque programme a sa propre page, accessible par les liens ci-dessous.

## Sommaire

- [Par où commencer](#par-où-commencer)
- [Les programmes](#les-programmes)
- [Qui doit être root](#qui-doit-être-root)
- [Conventions communes](#conventions-communes)
- [Options communes](#options-communes)
- [Installation (administrateur)](#installation-administrateur)
- [Prérequis](#prérequis)

## Par où commencer

**Vous n'êtes pas administrateur ?** Vous pouvez lancer la plupart des programmes en lecture, sans root. Chaque page de programme commence par la section « Pour commencer (sans root) ». Le message « Droits limités (pas root) » indique ce qui sera incomplet.

**Vous installez les programmes pour la première fois, ou vous voulez les mettre à jour ?** Voir [Installation et mise à jour avec Git](32-installation-git.md).

**Vous voulez surveiller le serveur ?** Commencez par [web-monitor.py](04-web-monitor.md) : il lance les autres outils selon un horaire et n'alerte que s'il faut agir.

**Vous devez intervenir après un incident ?** Le trio le plus utile est [nginx-log-audit.sh](02-nginx-log-audit.md) (enquête sur une adresse), [app-log-live.py](07-app-log-live.md) (ce qui se passe maintenant) et [app-log-check.py](06-app-log-check.md) (les erreurs d'Odoo).

## Les programmes

| Programme | Rôle | Droits |
|---|---|---|
| [admin-menu.sh](26-admin-menu.md) | menu unique des programmes d'administration (ceux qui ont `--menu`) | aucun ; les programmes lancés demandent leurs droits |
| [app-health-check.py](05-app-health-check.md) | santé de nginx et de l'application (sondes, TLS, fichiers sensibles, courriel) | en partie |
| [app-log-check.py](06-app-log-check.md) | analyse du journal systemd d'Odoo | en partie |
| [app-log-live.py](07-app-log-live.md) | journal d'Odoo, BBB ou YunoHost en temps réel, avec noms, pays et bannissements | en partie |
| [attack-daily-report.py](33-attack-daily-report.md) | rapport quotidien des attaques, du pare-feu jusqu'à l'application, avec recommandations (`--advise`) | en partie ; root pour tout lire |
| [collect-all-advise.sh](28-collect-all-advise.md) | rapport quotidien : rassemble les rapports et les journaux des invités Odoo, BigBlueButton et YunoHost, anonymisés | root |
| [collect-daily-to-send.sh](34-collect-daily-to-send.md) | un seul fichier .tar à envoyer chaque jour pour l'analyse des serveurs, avec les changements depuis la veille | root |
| [convert-img.sh](41-convert-img.md) | convertit des images (`.heic`, `.jpg`, `.png`, `.webp`, `.avif`, `.jxl`, `.tiff`, `.gif`, `.bmp`, RAW) en JPEG, PNG, WebP, HEIC, AVIF, JPEG XL ou TIFF, les redimensionne ou les renomme selon leur date | oui |
| [host-perf-audit.py](18-host-perf-audit.md) | ce qui limite les performances d'un hôte Proxmox | root |
| [db-anonymize.py](35-db-anonymize.md) | copie anonymisée d'une base Odoo (noms, courriels, téléphones de tous les contacts), testée et prête à importer en DEV | root ; archive lisible (`--input`) : sans root |
| [linux-scores.py](21-linux-scores.md) | pointage quotidien de santé des serveurs Linux | en partie |
| [nginx-hardening.sh](01-nginx-hardening.md) | audit et installation du serveur nginx, pare-feu, Odoo, fail2ban | lecture ; modifications : root ou rôle |
| [nginx-log-audit.sh](02-nginx-log-audit.md) | rapport des journaux nginx, enquêtes, bannissements | lecture ; bannir : rôle `rlq-ban` |
| [nginx-link-page.sh](27-nginx-link-page.md) | pages de liens publiques sur le site Odoo, à partir d'un fichier de configuration, avec statistiques et groupes d'accès | root pour `--update` et les mots de passe |
| [odoo-backup.sh](08-odoo-backup.md) | sauvegarde et restauration au format natif d'Odoo | `--dry-run` ; le reste : root |
| [odoo-chat-post.py](12-odoo-chat-post.md) | canaux d'alerte Discuss et compte robot restreint | oui |
| [odoo-docs.py](17-odoo-docs.md) | publie cette documentation dans Odoo ou en Markdown | oui |
| [odoo-mail-retry.py](11-odoo-mail-retry.md) | liste et renvoie les courriels d'Odoo en échec | root |
| [odoo-sql-maint.sh](29-odoo-sql-maint.md) | requêtes de maintenance SQL d'une base Odoo (clés push, tables orphelines, sauvegardes, traces XSS) | compte PostgreSQL ; `--yes` pour les requêtes destructives en production |
| [odoo-update-module.sh](09-odoo-update-module.md) | mise à jour contrôlée de modules Odoo | `--dry-run` ; le reste : root |
| [odoo-warmup.py](10-odoo-warmup.md) | préchauffe les caches d'Odoo après un redémarrage | oui |
| [pve-ban-sync.py](36-pve-ban-sync.md) | bannissements partagés entre les invités Proxmox (rapport seulement par défaut) | root |
| [pve-config-sync.py](22-pve-config-sync.md) | fichiers communs de `/etc/default` vers les invités Proxmox | root |
| [pve-dashboard.py](37-pve-dashboard.md) | tableau de bord en direct de l'hôte Proxmox et de ses invités | root |
| [pve-nightly-update.py](42-pve-nightly-update.md) | mises à jour de nuit des conteneurs et VM, l'un après l'autre, avec contrôle des services avant et après | root |
| [glances-events.py](38-glances-events.md) | historique des événements de Glances (attente des disques, mémoire...), gardé sur disque | root |
| [honeypot-sensor.py](43-honeypot-sensor.md) | note qui se connecte aux ports pièges d'une VM honeypot isolée ; rapport et liste des adresses, aucun bannissement | root pour le service et le rapport |
| [pve-watch.py](23-pve-watch.md) | vue d'ensemble d'un Proxmox et de ses invités | root |
| [pve-security-audit.py](24-pve-security-audit.md) | audit de sécurité et de mises à jour de l'hôte Proxmox, des conteneurs et des VM en marche, avec un verdict par machine | root |
| [rlq.sh](32-installation-git.md) | commandes de tous les jours de la suite : installation, mise à jour (`--fetch`), fusion des configurations, programmes applicables | `--install` : root ; `--fetch` : droits d'écriture sur le dossier de la suite |
| [rlq-role-run.sh](15-permissions-and-security.md) | seul programme que les rôles sudo peuvent lancer en root, avec des actions aux options fixes (bannir, lever, enquêter, durcir) | lancé par sudo selon le rôle |
| [rlq_survey_report](14-rlq_survey_report.md) | module Odoo des sondages et des rapports | selon les groupes Odoo |
| [sqli-investigate.py](20-sqli-investigate.md) | enquête sur les injections SQL (lecture seule) | en partie |
| [sync-crowdsec-blocklist.sh](03-sync-crowdsec-blocklist.md) | liste communautaire CrowdSec dans le pare-feu | `--dry-run` ; le reste : root |
| [system-hardening.sh](19-system-hardening.md) | correctifs de sécurité, audit et intégrité du système | `--check` ; le reste : root ou rôle |
| [web-monitor.py](04-web-monitor.md) | orchestrateur : passages horaires, alertes, sommaires, corrections | lecture ; le reste : root |
| [yunohost-check.sh](30-yunohost-check.md) | tests fonctionnels des applications YunoHost, en mode interne ou externe, avec référence et comparaison | root en mode interne |
| [zip-versions.py](13-zip-versions.md) | versions contenues dans les archives livrées | oui |

Pages de référence :

- [Nouveau serveur, ou vérification d'un serveur](40-first-setup.md) : `rlq.sh --first-setup` pour tout Linux, avec les étapes propres à BigBlueButton, Odoo, Proxmox et YunoHost, du `git clone` aux minuteries.
- [Mettre à jour BigBlueButton](39-bbb-upgrade.md) : procédure avant et après `bbb-install.sh`.
- [Installation et mise à jour avec Git](32-installation-git.md) : première installation, mise à jour, premiers pas dans Git.
- [Qui doit être root](15-permissions-and-security.md) : droits et rôles sudo, programme par programme.
- [Tests et contribution](16-testing-and-contributing.md) : suite de tests et traduction (développeurs).
- [Lexique](25-glossary.md) : définition des acronymes et des logiciels utilisés (NGINX, fail2ban, iptables...).

Les composants partagés sont dans `apps/` (détection du profil, générateur de rapport, traduction, anonymiseur, RDAP et whois, cache des adresses, courriel). Ils sont internes : ne pas les lancer directement.

## Qui doit être root

Un programme qui modifie le système refuse de démarrer sans root, avant tout travail. Un programme de lecture fonctionne sans root et l'indique. Les **rôles sudo** de bénévoles (`rlq-logs`, `rlq-ban`, `rlq-upd-hardening`...) permettent certaines actions sans le mot de passe root : la table complète est dans [Qui doit être root](15-permissions-and-security.md).

## Conventions communes

- **Première ligne** : chaque exécution affiche d'abord `NOM vVERSION`, même pour `--help`.
- **Versions** : `MAJEUR.MINEUR.AAAAMMJJ.HHMMSS` (heure locale). `--version` l'affiche, `--changelog` montre les modifications du programme.
- **Configuration en couches** : comme les programmes Linux habituels, du plus général au plus précis ; la dernière source qui définit un réglage l'emporte (voir [Ordre de lecture de la configuration](#ordre-de-lecture-de-la-configuration)). Au démarrage, le programme indique les fichiers lus. Les fichiers sont analysés, jamais exécutés.
- **Valeurs vérifiées** : chaque valeur de configuration est contrôlée d'après son nom au démarrage (base PostgreSQL existante pour `*DB`, entier pour `*_DAYS`, `*_MAX`, `*_TIMEOUT`..., port de 1 à 65535, fichier ou dossier existant, adresse `http://` ou `https://`, adresse courriel). Une valeur fausse est signalée avec sa raison ; le programme continue avec ses valeurs par défaut.
- **Messages importants en rouge** : les erreurs et les avertissements de configuration sont affichés en rouge gras dans un terminal (pas dans une sortie redirigée, sauf avec `--color always`, et pas si `NO_COLOR` est défini).
- **Langue** : anglais ou français (`--lang`, `LANG` ou `LANGUAGE` dans un fichier de configuration, sinon la langue du système).
- **Quand il y a des couleurs** : sur un terminal seulement, sauf avec `--color always` ou `COLOR=always` (voir [Couleurs dans un tube](#couleurs-dans-un-tube)).
- **Couleurs** : `--theme N` adapte les couleurs au fond du terminal (0 = couleurs du terminal, 1 et 2 fond sombre et clair, 3 et 4 contraste élevé).
- **Options** : toujours en anglais, classées par ordre alphabétique dans l'aide.
- **`--anonymize`** : remplace adresses IP, courriels et identifiants par des pseudonymes stables, pour partager une sortie sans révéler les personnes.
- **`--report-err`** : rapport à copier-coller pour signaler un problème.
- **Ctrl+C** demande toujours confirmation avant d'arrêter.

## Ordre de lecture de la configuration

Tous les programmes lisent leurs réglages dans cet ordre. La **dernière** source qui définit un réglage l'emporte.

| Ordre | Source | Portée |
|---|---|---|
| 1 | variables d'environnement (`LC_ALL`, `LC_MESSAGES`, `LANG` pour la langue) | session |
| 2 | `/etc/default/app-default.conf` | tous les programmes, tous les utilisateurs |
| 3 | `/etc/default/NOM.conf` | un programme, tous les utilisateurs |
| 4 | `~/.app-default.conf` | tous les programmes, un utilisateur |
| 5 | `~/.NOM.conf` | un programme, un utilisateur |
| 6 | ligne de commande (`--lang=fr`) | cette exécution |

Exemple : le serveur a `LANG=en_US.UTF-8` et `/etc/default/app-default.conf` contient `LANG=fr`. Les programmes s'affichent en français ; `--lang=en` donne l'anglais pour une seule exécution.

- Dans les fichiers, `LANG=fr`, `LANG=fr_CA.UTF-8` et `LANGUAGE=fr` sont le même réglage. `auto` suit l'environnement.
- Les fichiers communs ne donnent que les réglages communs : `ANONYMIZE`, `COLOR`, `DEBUG_LEVEL`, `LANG` / `LANGUAGE`, `LOG_KEEP_DAYS`, `THEME`, `VERBOSE`.
- `-c FICHIER` remplace les quatre fichiers par celui-là seul.
- La ligne « Options : --lang fr (LANG=fr du fichier de configuration ...) » du démarrage dit d'où vient la langue.
- `NGINX_TOOLS_LANG` et `NOM_DU_PROGRAMME_LANG` ne sont pas des réglages du système : un programme de la suite s'en sert pour transmettre sa langue à ceux qu'il lance. Elles valent `--lang`.

## Options communes

Chaque programme d'administration a ces onze options, avec le même sens partout. Un test de la suite (`test_conventions`, `OptionsCommunes`) vérifie que chaque programme les affiche dans son `--help`.

| Option | Effet | Clé de configuration |
|---|---|---|
| `--changelog` | Affiche la section du programme dans `CHANGELOG.md`, version la plus récente en premier ; numéros de version en couleur (règle de `--color`) | aucune |
| `--color WHEN` | Couleurs : `auto` sur un terminal seulement (défaut), `always` aussi dans un tube ou un fichier, `never` aucune | `COLOR` |
| `-c, --config FICHIER` | Lit ce fichier de configuration SEUL (au lieu de `/etc/default/NOM.conf` et `~/.NOM.conf`) | aucune |
| `--config-merge` | Réécrit le fichier de configuration d'après le nouveau modèle en gardant les valeurs réglées (copie `FICHIER.bak-AAAAMMJJ-HHMMSS` d'abord, dans `/etc/default/old-cfg` pour un fichier de `/etc/default`), puis quitte. Pour tous les programmes à la fois : `rlq.sh --config-merge` | aucune |
| `-h, --help` | Affiche l'aide : options par ordre alphabétique, en couleur dans un terminal | aucune |
| `--lang LANG` | Langue des messages : `fr` ou `en` | `LANGUAGE` |
| `--menu` | Menu interactif des opérations courantes du programme (`dialog` s'il est installé, sinon texte ; terminal requis) | aucune |
| `--report-err` | À la fin, affiche un rapport d'erreurs à copier-coller (programme, version, serveur, échecs, avertissements) | aucune |
| `--theme N` | Thème de couleurs : `0` couleurs du terminal (défaut), `1` fond sombre, `2` fond clair, `3` et `4` contraste élevé | `THEME` |
| `-v, --verbose` | Affiche chaque commande externe lancée (et chaque requête web pour les programmes Python) sur la sortie d'erreur | `VERBOSE` (là où le programme la lit) |
| `--version` | Affiche le nom et la version du programme | aucune |

`COLOR`, `LANGUAGE`, `THEME` et `VERBOSE` peuvent aussi être réglées une fois pour tous les programmes dans `/etc/default/app-default.conf` ; l'ordre de lecture ci-dessus s'applique. D'autres options présentes dans beaucoup de programmes gardent un sens propre à chacun : `--anonymize` (seulement là où la sortie contient des adresses, des courriels ou des identifiants), `--yes`, `--dry-run`, `--install-timer`. Le lanceur de tests `nginx-tools-tests/run-all.sh` n'est pas un programme d'administration et n'a qu'une partie de ces options.

### Couleurs dans un tube

Par défaut, un programme n'écrit ses couleurs que sur un terminal : dans `PROGRAMME | less`, il n'y en a pas. Deux façons de les garder :

```bash
glances-events.py --color always | less -R      # cette fois seulement
```

ou, une fois pour toutes, `COLOR=always` dans `/etc/default/app-default.conf` (tous les programmes) ou dans le fichier d'un programme. `less -R` est nécessaire : sans `-R`, `less` montre les codes (`ESC[1;31m`) au lieu des couleurs.

La première règle qui s'applique l'emporte :

1. `--color always` ou `--color never` sur la ligne de commande.
2. `NO_COLOR` défini, ou `TERM=dumb` : aucune couleur.
3. `COLOR=never` : aucune couleur. `COLOR=always` : couleurs sur un terminal, et dans un tube lancé d'un terminal.
4. Sinon (`auto`) : couleurs sur un terminal seulement.

`COLOR=always` ne met jamais de codes dans un fichier (`> rapport.txt`), dans cron, dans un service, dans un courriel, ni dans une sortie qu'un autre programme du dépôt lit. Attention à `PROGRAMME | tee fichier` ou `PROGRAMME | grep ...` lancés d'un terminal : c'est un tube, les codes y sont ; ajouter `--color never`.

## Installation (administrateur)

Les programmes s'installent et se mettent à jour avec **Git**. La procédure complète, la première installation, la mise à jour et les premiers pas dans Git sont dans [Installation et mise à jour avec Git](32-installation-git.md).

```bash
sudo git clone https://github.com/Rencontres-Linux-au-Quebec/rlq-admin-tools.git /opt/rlq-admin-tools
sudo /opt/rlq-admin-tools/rlq.sh --install            # PATH et alias pour tous les utilisateurs (root, une fois)
/opt/rlq-admin-tools/nginx-hardening.sh --check     # audit, ne change rien
sudo /opt/rlq-admin-tools/nginx-hardening.sh --update   # installe ce qui manque (sauvegarde les fichiers modifiés)
sudo /opt/rlq-admin-tools/rlq.sh --fetch              # mise à jour, plus tard
sudo /opt/rlq-admin-tools/rlq.sh --config-merge # après une mise à jour : fusionne la configuration de tous les programmes
```

Les programmes et les tests viennent du même dépôt : ils sont toujours à la même version.

## Prérequis

- Système Linux avec systemd, Debian ou Ubuntu de préférence (autres distributions : tableau plus bas). BigBlueButton 2.7 sur Ubuntu 20.04 impose Python 3.8 : le code évite les syntaxes plus récentes.
- `python3`, `bash` et `gawk` ou `mawk`. Recommandés : `geoip-bin` et `geoip-database` (pays des adresses), `fail2ban`, `ufw` ou `iptables` avec `ipset`, `curl`.
- L'accès à PostgreSQL est en lecture seule, via `runuser -u postgres` : c'est pourquoi tout ce qui touche la base d'Odoo exige root.
- Logiciels manquants (règle du 2026-12-09, `apps/_requis.py`) : au démarrage, chaque programme vérifie les outils dont il se sert (`curl`, `openssl`, `dig`, `host`, `whois`, `qrencode`, `rsync`, `xz`, `geoiplookup`...). En root dans un terminal, UNE question les installe tous (`apt-get install -y` ; `dnf`, `zypper` ou `pacman` pour les paquets connus de `apps/_requis-packages.tsv`) ; un refus est retenu 30 jours. Sans terminal (cron) ou sans root : une ligne avec la commande, au plus une fois par jour. `NGINX_TOOLS_INSTALL=no` : aucune vérification. Le programme continue toujours.

### Autres distributions (Fedora, RHEL, openSUSE, Arch)

Les programmes d'administration y démarrent et trouvent le gestionnaire de paquets (`dnf`, `zypper`, `pacman`). Particularités :

| Programme | Hors Debian et Ubuntu |
|---|---|
| `system-hardening.sh` | `--update` aussi sur Fedora 42 et plus, RHEL et dérivés 9 et plus ; vérification seulement sur openSUSE et Arch |
| `nginx-hardening.sh` | Paquets et propriétaire des journaux de la distribution ; ports d'Odoo fermés dans `firewalld` s'il est actif. Sinon, les règles iptables ne survivent pas au redémarrage |
| `nginx-log-audit.sh` | Bannissements manuels remis au démarrage par `rlq-bans.service` (nftables) |
| `sync-crowdsec-blocklist.sh` | Règles remises au démarrage par le cron (`--install-cron`) ; `cronie` est installé s'il manque |
| `pve-config-sync.py` | S'exécute sur l'hôte Proxmox ; les machines peuvent être d'une autre distribution |

RHEL, Rocky et AlmaLinux : activer EPEL (`fail2ban`, `lynis`, `glances`...).

