# attack-daily-report.py - rapport quotidien des attaques (lecture seule)

Produit, jour par jour sur les 30 derniers jours (ou `--days N`), un rapport des attaques du serveur : injections SQL, sondes de fichiers sensibles, adresses bannies, échecs SSH, erreurs PostgreSQL et alertes. Les applications et services présents sont détectés automatiquement (nginx, PostgreSQL, SSH, fail2ban, Odoo, BigBlueButton, YunoHost).

> **Droits** : la lecture des journaux nginx demande le groupe `adm`, la lecture de `auth.log` et des journaux fail2ban demande root. Le programme ne modifie rien : aucun bannissement, aucune levée, aucun redémarrage.

## Sommaire

- [Pour commencer](#pour-commencer)
- [Ce qui est compté](#ce-qui-est-compté)
- [Formats de sortie](#formats-de-sortie)
- [Recommandations (--advise)](#recommandations---advise)
- [Rapport dans Odoo (--html-odoo)](#rapport-dans-odoo---html-odoo)
- [Configuration](#configuration)
- [Options](#options)
- [Limites connues](#limites-connues)

## Pour commencer

```bash
attack-daily-report.py                              # texte, 30 jours, applications détectées
attack-daily-report.py --details                    # texte, avec les adresses de chaque jour
sudo attack-daily-report.py --advise --days 60      # texte, avec les recommandations selon les problèmes trouvés
attack-daily-report.py --days 7 --format json       # JSON, 7 jours
sudo attack-daily-report.py --format html --output /var/lib/attack-daily-report/rapport.html
```

Le rapport HTML s'ouvre dans un navigateur : les cases à cocher affichent ou masquent les colonnes, et chaque jour se déplie pour voir les adresses.

## Ce qui est compté

Chaque jour de la période a une ligne. Par défaut, la période est en **jours civils, heure locale** : les N derniers jours, aujourd'hui compris (`--days 2` donne hier et aujourd'hui). Avec `--report-relative`, la période est **glissante** : elle commence N jours avant la minute du lancement. Les requêtes nginx sont alors comptées à la minute près ; la première ligne n'est qu'une partie de sa journée (voir « Valeurs à valider »).

Les colonnes sont nommées `application.mesure` pour les mesures liées à une application, et `mesure` pour les autres. Le suffixe `_ip` donne le nombre d'adresses **distinctes** au lieu du nombre d'événements (avant la version 0.8 : `_ips`). La ligne `TOTAL` additionne les jours, sauf pour les colonnes `_ip` : elle donne alors le nombre d'adresses distinctes sur toute la période.

Les premières colonnes suivent le **parcours d'une requête**, de gauche à droite : reçue avant le pare-feu, bloquée par le pare-feu, reçue par nginx, bloquée par nginx (injection SQL ou autre attaque), rendue à l'application.

| Colonne | Signification | Source |
|---|---|---|
| `received` | requêtes reçues avant le pare-feu : `fw_blocked` + `<app>.requests` de toutes les applications | calculée |
| `fw_blocked` | paquets bloqués par le pare-feu (liste CrowdSec) ; `-` avant le premier jour de ce journal | `CROWDSEC_STATE_DIR`, `blocked-daily.tsv` |
| `<app>.requests` | requêtes HTTP reçues par nginx | journaux d'accès (`ACCESS_LOG`) |
| `<app>.requests_ip` | adresses distinctes qui ont envoyé ces requêtes | journaux d'accès |
| `<app>.nginx_sqli` | injections SQL bloquées par nginx seul (réponse 400 ou plus, sans l'application) | journaux d'accès |
| `<app>.nginx_blocked` | autres requêtes bloquées par nginx seul (sondes, limites de débit, connexions fermées par `444`...) | journaux d'accès |
| `<app>.app` | requêtes rendues à l'application (Odoo, BigBlueButton, YunoHost) | journaux d'accès |
| `<app>.sqli` | requêtes dont l'URL **décodée** contient une famille d'injection SQL | journaux d'accès |
| `<app>.sqli_ip` | adresses distinctes des requêtes `<app>.sqli` | journaux d'accès |
| `<app>.sqli_app` | injections SQL rendues à l'application : toujours à examiner | journaux d'accès |
| `<app>.probes` | requêtes vers des fichiers sensibles (`/.env`, `/.git`, `wp-login`, `phpmyadmin`...), hors la boucle locale (`127.0.0.1`, `::1`) | journaux d'accès |
| `<app>.probes_ip` | adresses distinctes des sondes | journaux d'accès |
| `fail2ban` | bannissements fail2ban, toutes les prisons | `FAIL2BAN_LOG` |
| `fail2ban_ip` | adresses distinctes bannies par fail2ban | `FAIL2BAN_LOG` |
| `audit_bans` | bannissements enregistrés par `nginx-log-audit.sh` (manuels et automatiques) | `bans.tsv` de `NGINX_LOG_AUDIT_STATE_DIR` |
| `audit_bans_ip` | adresses distinctes de ces bannissements | `bans.tsv` |
| `audit_lifts` | levées de bannissement enregistrées par `nginx-log-audit.sh` | `bans.tsv` |
| `gate_refusals` | bannissements automatiques refusés par la porte de `nginx-log-audit.sh` | `gate-refusals.tsv` |
| `alerts` | alertes de `web-monitor.py`, par nature (attaque, Odoo, nginx, santé...) | `alert-history.tsv` de `WEB_MONITOR_STATE_DIR` |
| `ssh_failed` | échecs de connexion SSH | `AUTH_LOG`, ou le journal systemd si les fichiers manquent |
| `ssh_failed_ip` | adresses distinctes des échecs SSH | idem |
| `pg_errors` | erreurs PostgreSQL (lignes de niveau `ERROR`, comptées une fois par message type) | `POSTGRES_LOG` |
| `pg_auth` | échecs d'authentification PostgreSQL | `POSTGRES_LOG` |
| `pg_syntax` | erreurs de syntaxe SQL PostgreSQL | `POSTGRES_LOG` |

**Bloquée par nginx ou rendue à l'application** : le programme lit le champ `us=` (`$upstream_status`) du format de journal installé par `nginx-hardening.sh`. `us=-` avec un statut de 400 ou plus veut dire que nginx a répondu seul (499, le client parti, est exclu). Dans un journal sans `us=`, seuls `444` et `429`, que nginx est seul à donner, comptent comme bloqués.

**Paquets et requêtes** : le pare-feu compte des paquets, pas des requêtes (une connexion refusée peut envoyer plusieurs paquets). `received` est donc un ordre de grandeur. `fw_blocked` ne compte que la liste CrowdSec : les bannissements de fail2ban sont dans la colonne `fail2ban`.

### Valeurs à valider (*)

Une étoile `*` après une valeur signale un chiffre **approximatif**, à vérifier avant toute décision. Le programme la pose lorsqu'il le sait :

- `<app>.sqli`, `<app>.sqli_ip`, `<app>.sqli_app`, `<app>.nginx_sqli` : le jour contient au moins une requête reconnue par la seule famille `boolean`, le motif le plus large, qui peut viser un paramètre légitime. Vérifiez les URL avec `sqli-investigate.py`.
- `alerts` : toujours marquée. Les alertes incluent les répétitions du contrôle `app-health-check.py` qui signale à tort « status: 303 » (redirection normale) tant qu'il ne suit pas la redirection.
- Première ligne d'une période glissante (`--report-relative`) : elle commence en milieu de journée. Les colonnes lues par fichier (`fw_blocked`, `received`, `fail2ban`, `audit_*`, `gate_refusals`, `alerts`, `ssh_failed`, `pg_*`) sont alors comptées pour toute la journée ; seules les requêtes nginx sont exactes à la minute.
- Journal illisible : si un journal n'a pas pu être lu, les colonnes de son application sont marquées pour tous les jours (un avertissement `[ATTN]` l'indique aussi).

La ligne `TOTAL` porte une étoile dès qu'un jour de la colonne est marqué. En texte, l'étoile suit la valeur et une légende la rappelle sous le tableau. En CSV, l'étoile fait partie de la cellule. En JSON, les clés `uncertain` (par jour) et `uncertain_totals` listent les colonnes marquées. En HTML, l'étoile est en exposant.

## Formats de sortie

| Format | Usage |
|---|---|
| `text` (défaut) | tableau lisible dans le terminal ; `--details` ajoute les adresses principales de chaque jour |
| `csv` | une ligne par jour, dernière ligne `total` ; pour un tableur |
| `json` | structure complète (applications, colonnes, valeurs, détails par jour) ; pour un traitement automatique |
| `html` | page autonome : colonnes et détails affichés ou masqués à l'écran |

Avec `--output FILE`, le rapport est écrit dans le fichier, en mode 600, car il contient des adresses IP.

## Recommandations (--advise)

`--advise` ajoute au rapport une section de recommandations, de la plus grave à la moins grave : `[CRITIQUE]`, `[ATTENTION]`, `[INFO]`. Chaque recommandation donne les faits trouvés et les commandes à lancer. Le programme vérifie lui-même ce qu'il peut, et ne change rien sur le serveur.

**Commandes lancées** (0.8) : les commandes **en lecture seule** des recommandations sont lancées, et leur sortie s'affiche sous chacune (40 lignes au plus). Le rapport contient ainsi tout ce qu'il faut pour décider. Seules les commandes d'une liste blanche sont lancées : `grep`, `zgrep`, `awk`, `sort`, `uniq`, `head`, `tail`, `cut`, `wc`, `ss`, `journalctl`, `sqli-investigate.py`, `web-monitor.py --alert-history`, `nginx-log-audit.sh --ban-history` et `--investigate` (avec `--no-prompt`), `fail2ban-client status` et `get`. Une redirection, un `;`, un `&&` ou une substitution suffit pour qu'une commande ne soit pas lancée. Les commandes qui changent quelque chose (installer, recharger un service, lever un bannissement, écrire un fichier) restent des suggestions. Chaque commande dispose de `ADVISE_RUN_TIMEOUT` secondes (60 par défaut), et l'ensemble de 600 secondes. `--no-advise-run` ou `ADVISE_RUN=no` : rien n'est lancé. `sqli-investigate.py` écrit ses résultats dans son propre dossier (`/var/lib/sqli-investigate`). Les commandes lisent les journaux de la configuration (`ACCESS_LOG`, `POSTGRES_LOG`).

| Situation | Ce que le programme vérifie ou conseille |
|---|---|
| injections SQL | vagues (jours consécutifs) ; réponses 2xx aux injections (critique) ; nombre bloqué par nginx et rendu à l'application ; `sqli-investigate.py --top 20` et la ligne STATEMENT de PostgreSQL |
| erreurs PostgreSQL | erreurs récurrentes et leurs messages les plus fréquents ; erreurs de syntaxe les jours d'injection (critique) ; échecs d'authentification |
| alertes | `web-monitor.py --alert-history --days N`, N couvrant la première alerte |
| bannissements | nom DNS inverse des adresses bannies (30 au plus, 8 secondes) : une adresse de CDN bannie est critique ; une adresse de la liste blanche bannie (0.27) est donnée avec le nombre et la date de ses bannissements, la levée qui a suivi, et son état actuel lu au pare-feu (iptables, ufw), dans fail2ban et dans les listes CrowdSec : critique si elle est encore bannie ou si cet état ne peut pas être lu (sans root), avertissement si elle n'est plus bannie, information (0.28) si elle n'est plus bannie et que toutes les jails de fail2ban l'ignorent maintenant (`ignoreip`) ; bannissements en boucle ; refus de la porte (`gate-refusals.tsv`) |
| fort débit | adresses à au moins 3000 requêtes en un jour, marquées liste blanche, robot d'indexation ou accès résidentiel (sans doute un membre ou vous-même) : limite de débit nginx (`limit_req`) plutôt qu'un bannissement |
| SSH | aucune source lisible ; connexions par mot de passe permises ; aucun bannissement par la prison `sshd` : normal tant qu'aucune adresse n'atteint `maxretry` en un jour (lu dans fail2ban, 5 par défaut) ; le rappel sur journald et `fail2ban-client status sshd` ne viennent (0.29) que si une adresse a atteint `maxretry` sans être bannie |
| fail2ban | absent sur un serveur exposé (critique) |
| serveur de développement | nom d'hôte avec `dev`, `test`, `staging` ou `preprod` et plus de 50 visiteurs : le réserver au réseau local ou au VPN |

En CSV, les recommandations vont sur l'erreur standard pour que la sortie reste des données ; en JSON, elles sont dans la clé `advice` ; en HTML, dans une section dépliable.

## Rapport dans Odoo (--html-odoo)

`--html-odoo` (ou `HTML_ODOO=yes`) écrit aussi la page HTML du rapport dans `/var/lib/attack-daily-report/` (clé `HTML_DIR`), sous le nom `NetworkAttacks-SERVEUR-AAAAMM.html` (un fichier par mois, réécrit à 23:59 : le mois en cours jusqu'à ce jour). Le module `rlq_attack_report` du dépôt rlq-odoo-addons lit ce dossier et montre les rapports dans **Paramètres > RLQ > Rapport d'attaques** : la date et l'heure de génération, le serveur, la période et le nombre de valeurs anormales, avec une liste pour choisir le rapport (le plus récent par défaut). La page s'affiche dans un cadre isolé.

Il n'y a ni identifiant ni clé d'API : le dossier appartient à root avec le groupe du compte qui fait tourner Odoo (mode 750, fichiers 640). Odoo lit les rapports, il ne peut pas les changer. Le groupe est trouvé par l'unité systemd d'Odoo (`ODOO_HTML_GROUP` pour l'imposer). Les 60 dernières pages de chaque serveur sont conservées (`ODOO_HTML_KEEP`). Il faut lancer le programme en root, dans le conteneur d'Odoo. Un échec (pas root, groupe introuvable, écriture impossible) est expliqué et donne le code de sortie 1 ; le rapport est quand même affiché.

### Mot de passe

```bash
sudo attack-daily-report.py --html-odoo-password     # dans le conteneur d'Odoo
```

La commande demande de choisir le mot de passe (12 caractères au moins, avec minuscule, majuscule, chiffre et caractère spécial), puis chiffre les pages déjà écrites en clair. Ensuite, chaque page quotidienne ou horaire est chiffrée (AES-256-GCM, clé dérivée par PBKDF2-SHA256) et déchiffrée par le navigateur. Le mot de passe est demandé à la première page ouverte, puis retenu en mémoire jusqu'au rechargement ou à la fermeture de l'onglet. Odoo doit être ouvert en HTTPS.

* `ODOO_HTML_PROTECT=auto` (par défaut) : pages en clair, avec un avertissement, tant qu'il n'y a pas de mot de passe ; chiffrées ensuite. `yes` : jamais en clair. `no` : toujours en clair.
* Le mot de passe est gardé dans `/etc/attack-daily-report/html-odoo.password` (`ODOO_HTML_PASSWORD_FILE`), lisible par root seulement. Il est dans le même conteneur qu'Odoo : le compte d'Odoo ne peut pas le lire, mais root et les sauvegardes du conteneur, oui.
* Après un changement, les pages déjà chiffrées s'ouvrent avec l'ancien mot de passe.
* Restent lisibles : le serveur, la date, la période et la version du programme.
* Le chiffrement se sert de `pve-security-audit.py` (même dépôt) et du paquet `python3-cryptography`, proposé à l'installation s'il manque.

## Configuration

Fichiers lus dans cet ordre (le dernier l'emporte ; la ligne de commande est toujours prioritaire) :

1. `/etc/default/app-default.conf` (commun à tous les programmes)
2. `/etc/default/attack-daily-report.conf` (fichier du système)
3. `~/.app-default.conf` (commun, personnel)
4. `~/.attack-daily-report.conf` (s'il existe)

Le programme affiche la ligne « Configuration lue : ... » au démarrage. Le modèle complet, avec toutes les clés, est `doc/fr/attack-daily-report.conf.example`. Clés principales : `ACCESS_LOG`, `ADVISE_RUN`, `ADVISE_RUN_TIMEOUT`, `AUTH_LOG`, `CROWDSEC_STATE_DIR`, `DAYS`, `FAIL2BAN_LOG`, `FORMAT`, `HTML_DIR`, `HTML_ODOO`, `NGINX_LOG_AUDIT_STATE_DIR`, `ODOO_HTML_GROUP`, `ODOO_HTML_KEEP`, `ODOO_HTML_PASSWORD_FILE`, `ODOO_HTML_PROTECT`, `POSTGRES_LOG`, `REPORT_RELATIVE` (`yes` pour la période glissante), `WEB_MONITOR_STATE_DIR`, `OUTPUT`.

Lancé en root, `nginx-log-audit.sh` a écrit son journal de bannissements dans le dossier personnel de l'utilisateur qui l'a lancé. Indiquez le bon chemin dans `NGINX_LOG_AUDIT_STATE_DIR` si ce n'est pas `/root/.local/state/nginx-log-audit`.

## Options

| Option | Effet |
|---|---|
| `--advise` | ajoute les recommandations selon les problèmes trouvés (voir plus haut) |
| `--app NAMES` | applications à traiter, séparées par des virgules (`odoo`, `bbb`, `yunohost`), au lieu de la détection |
| `--changelog` | affiche le journal des modifications du programme |
| `-c, --config FILE` | lit ce fichier seul |
| `--config-merge` | fusionne le fichier de configuration avec le modèle, puis quitte |
| `--days N` | nombre de jours, de 1 à 366 (défaut 30) |
| `--details` | format texte : adresses principales de chaque jour |
| `--format FORMAT` | `text`, `csv`, `json` ou `html` |
| `-h, --help` | affiche l'aide |
| `--hourly` | une ligne par heure, depuis minuit, journaux nginx seulement (voir « Rapport horaire ») |
| `--disable-hourly` | arrête et supprime le rapport horaire automatique (minuterie systemd), root requis |
| `--enable-daily` | installe la minuterie systemd qui écrit chaque jour à 23:59 la page HTML du jour pour Odoo, root requis |
| `--disable-daily` | arrête et supprime la minuterie du rapport quotidien, root requis |
| `--enable-hourly` | installe la minuterie systemd du rapport horaire, une fois par heure, root requis |
| `--html-odoo` | écrit aussi la page HTML pour Odoo dans `HTML_DIR` : Paramètres > RLQ > Rapport d'attaques (`HTML_ODOO=yes`) |
| `--html-odoo-password` | crée ou change le mot de passe demandé pour ouvrir les pages dans Odoo, chiffre les pages encore en clair, puis quitte (root, terminal ; `ODOO_HTML_PASSWORD_FILE`) |
| `--lang LANG` | langue des messages : `en` ou `fr` |
| `--menu` | menu des opérations courantes (si `dialog` est installé) |
| `--no-advise-run` | avec `--advise` : affiche les commandes sans les lancer (`ADVISE_RUN=no`) |
| `--output FILE` | écrit le rapport dans ce fichier (mode 600) |
| `--report-err` | rapport d'erreurs à copier-coller à la fin de l'exécution |
| `--report-relative` | période glissante : les N derniers jours comptés depuis cette minute, au lieu des jours civils |
| `--theme N` | thème de couleurs, de 0 à 4 |
| `-v, --verbose` | affiche chaque étape sur l'erreur standard |
| `--version` | affiche le nom et la version |

## Rapport horaire (--hourly)

`--hourly` produit **une ligne par heure**, depuis minuit jusqu'à l'heure en cours, à partir des journaux nginx. Il sert à valider vite les valeurs : une heure d'attaque se voit sur quelques fichiers de journal.

- Seules les colonnes nginx sont présentes : `<app>.requests`, `<app>.nginx_sqli`, `<app>.nginx_blocked`, `<app>.app`, `<app>.sqli`, `<app>.sqli_app`, `<app>.probes` et leurs colonnes `_ip`. Les autres sources (fail2ban, bannissements, SSH, PostgreSQL, pare-feu, alertes) ne sont lues que par jour : elles n'apparaissent pas dans ce rapport.
- `--days`, `--report-relative` et `--advise` ne s'appliquent pas ; `--hourly` et `--advise` ensemble donnent une erreur.
- Les étoiles `*` restent valables : les SQLi reconnues par la seule famille `boolean` sont marquées.

### Rapport horaire automatique (facultatif)

Le rapport n'est produit automatiquement que si vous l'activez. Deux commandes, lancées en root, gèrent la minuterie systemd :

```bash
sudo attack-daily-report.py --enable-daily      # installe la minuterie : la page HTML du mois, réécrite chaque jour à 23:59
sudo attack-daily-report.py --enable-hourly     # installe la minuterie : le rapport du jour, réécrit chaque heure
sudo attack-daily-report.py --disable-hourly    # arrête la minuterie et supprime ses fichiers d'unité
```

`--enable-daily` écrit `/etc/systemd/system/attack-daily-report-daily.service` et `.timer` (`OnCalendar=*-*-* 23:59:00`, heure locale de la machine, `Persistent=true` : un rattrapage au démarrage si la machine était éteinte). Chaque soir, le service exécute `attack-daily-report.py --format html --html-odoo` : la page du jour (de 00:00 à l'heure du passage) est écrite dans `HTML_DIR`, et la page du jour est donc complète dans Odoo. `--disable-daily` arrête la minuterie et supprime les deux fichiers.

`--enable-hourly` écrit `/etc/systemd/system/attack-daily-report-hourly.service` et `.timer`, avec le chemin absolu du programme qui l'exécute, crée le dossier `/var/lib/attack-daily-report/hourly` (mode 750), puis active la minuterie. Chaque heure, un fichier `rapport-AAAAMMJJ_HH.html` est ajouté à ce dossier. `--disable-hourly` arrête la minuterie et supprime les deux fichiers ; les rapports déjà écrits sont conservés. Le programme ne supprime pas les anciens rapports : une rotation reste à mettre en place.

## Limites connues

- `ADVISE_RUN_TIMEOUT` (60 secondes par défaut) coupe chaque commande de `--advise` : une commande longue, comme `sqli-investigate.py` sur un gros journal, s'arrête et l'avertissement « arrêtée après N s » le signale. Augmentez la clé dans `/etc/default/attack-daily-report.conf` pour lever la limite.
- Le rapport ne voit que ce que les journaux conservent : la couverture dépend de la rotation et de la durée de conservation de chaque journal.
- Les heures des journaux nginx sont converties en heure locale. Les journaux syslog n'ont pas d'année : l'année courante est utilisée, ou la précédente si la date serait dans le futur.
- Une absence de bannissement n'est pas une preuve d'absence d'attaque : une réponse 2xx à une injection SQL ne prouve pas l'absence d'injection. Seuls les journaux PostgreSQL peuvent confirmer les requêtes exécutées.
- Les recommandations se fondent sur ce serveur seulement. Pour tous les serveurs, lancez le programme sur chacun.
- La recherche DNS inverse des adresses bannies passe par le résolveur du serveur : une adresse sans nom n'est pas classée.
- Sur la sortie standard, le format `csv` ou `json` commence par la ligne de version si la configuration (et non la ligne de commande) choisit ce format : utilisez `--output` dans ce cas.

## Noms des fichiers HTML (0.24)

Le dossier `/var/lib/attack-daily-report/` contient peu de fichiers : chaque page est réécrite à la place de la précédente.

| Fichier | Dossier | Contenu | Mise à jour |
|---|---|---|---|
| `NetworkAttacks-SERVEUR-AAAAMMJJ.html` | `/var/lib/attack-daily-report/hourly/` | le jour en cours, une ligne par heure, depuis minuit | chaque heure (minuterie `--enable-hourly`, à xx:59) |
| `NetworkAttacks-SERVEUR-AAAAMM.html` | `/var/lib/attack-daily-report/` | le mois en cours, un jour par ligne, jusqu'à aujourd'hui | chaque jour à 23:59 (minuterie `--enable-daily`) |

`SERVEUR` est le nom de la machine (lettres, chiffres, points et tirets). Un fichier est remplacé à chaque passage, il n'en est pas ajouté un nouveau. Les anciens noms (`AAAA-MM-JJ_HHMMSS_serveur.html` et `rapport-AAAAMMJJ_HH.html`) ne sont plus lus par le module Odoo ; supprimez-les à la main quand ils ne servent plus.

Après une mise à jour du programme, relancez `--enable-hourly` et `--enable-daily` (root) : cela réécrit les unités systemd, dont la commande de la minuterie horaire a changé.

Pour le fichier horaire, `--output` accepte un dossier : `attack-daily-report.py --hourly --format html --output /var/lib/attack-daily-report/hourly/` écrit `NetworkAttacks-SERVEUR-AAAAMMJJ.html` dans ce dossier.
