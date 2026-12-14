# attack-daily-report.py - rapport quotidien des attaques (lecture seule)

Produit, jour par jour sur les 30 derniers jours (ou `--days N`), un rapport des attaques du serveur : injections SQL, sondes de fichiers sensibles, adresses bannies, échecs SSH, erreurs PostgreSQL et alertes. Les applications et services présents sont détectés automatiquement (nginx, PostgreSQL, SSH, fail2ban, Odoo, BigBlueButton, YunoHost).

> **Droits** : la lecture des journaux nginx demande le groupe `adm`, la lecture de `auth.log` et des journaux fail2ban demande root. Le programme ne modifie rien : aucun bannissement, aucune levée, aucun redémarrage.

## Sommaire

- [Pour commencer](#pour-commencer)
- [Ce qui est compté](#ce-qui-est-compté)
- [Formats de sortie](#formats-de-sortie)
- [Recommandations (--advise)](#recommandations---advise)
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

Chaque jour de la période a une ligne. Les colonnes sont nommées `application.mesure` pour les mesures liées à une application, et `mesure` pour les autres.

| Colonne | Signification |
|---|---|
| `<app>.requests` | requêtes HTTP reçues par l'application |
| `<app>.sqli` | requêtes dont l'URL **décodée** contient une injection SQL |
| `<app>.probes` | requêtes vers des fichiers sensibles (`/.env`, `/.git`, `wp-login`, etc.) |
| `fail2ban` | bannissements fail2ban (toutes les prisons) |
| `audit_bans` | bannissements enregistrés par `nginx-log-audit.sh` (manuels et automatiques) |
| `audit_lifts` | levées de bannissement enregistrées par `nginx-log-audit.sh` |
| `gate_refusals` | bannissements automatiques refusés par la porte de `nginx-log-audit.sh` |
| `alerts` | alertes de `web-monitor.py`, par nature (attaque, Odoo, nginx, etc.) |
| `ssh_failed` | échecs de connexion SSH |
| `pg_errors`, `pg_auth`, `pg_syntax` | erreurs PostgreSQL, échecs d'authentification, erreurs de syntaxe SQL |

Les colonnes qui se terminent par `_ips` donnent le nombre d'adresses **distinctes** de la journée, au lieu du nombre d'événements.

Familles d'injection SQL reconnues : `union`, `error`, `order-by`, `boolean`, `time`, `schema` (mêmes familles que `sqli-investigate.py`).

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

| Situation | Ce que le programme vérifie ou conseille |
|---|---|
| injections SQL | vagues (jours consécutifs) ; réponses 2xx aux injections (critique) ; `sqli-investigate.py --top 20` et la ligne STATEMENT de PostgreSQL |
| erreurs PostgreSQL | erreurs récurrentes et leurs messages les plus fréquents ; erreurs de syntaxe les jours d'injection (critique) ; échecs d'authentification |
| alertes | `web-monitor.py --alert-history --days N`, N couvrant la première alerte |
| bannissements | nom DNS inverse des adresses bannies (30 au plus, 8 secondes) : une adresse de CDN ou de la liste blanche bannie est critique ; bannissements en boucle ; refus de la porte (`gate-refusals.tsv`) |
| fort débit | adresses à au moins 3000 requêtes en un jour, marquées liste blanche, robot d'indexation ou accès résidentiel (sans doute un membre ou vous-même) : limite de débit nginx (`limit_req`) plutôt qu'un bannissement |
| SSH | aucune source lisible ; connexions par mot de passe permises ; aucun bannissement par la prison `sshd` (qui doit lire journald quand sshd n'écrit que là) |
| fail2ban | absent sur un serveur exposé (critique) |
| serveur de développement | nom d'hôte avec `dev`, `test`, `staging` ou `preprod` et plus de 50 visiteurs : le réserver au réseau local ou au VPN |

En CSV, les recommandations vont sur l'erreur standard pour que la sortie reste des données ; en JSON, elles sont dans la clé `advice` ; en HTML, dans une section dépliable.

## Configuration

Fichiers lus dans cet ordre (le dernier l'emporte ; la ligne de commande est toujours prioritaire) :

1. `/etc/default/app-default.conf` (commun à tous les programmes)
2. `/etc/default/attack-daily-report.conf` (fichier du système)
3. `~/.attack-daily-report.conf` (s'il existe)

Le programme affiche la ligne « Configuration lue : ... » au démarrage. Le modèle complet, avec toutes les clés, est `doc/fr/attack-daily-report.conf.example`. Clés principales : `ACCESS_LOG`, `AUTH_LOG`, `DAYS`, `FAIL2BAN_LOG`, `FORMAT`, `NGINX_LOG_AUDIT_STATE_DIR`, `POSTGRES_LOG`, `WEB_MONITOR_STATE_DIR`, `OUTPUT`.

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
| `--lang LANG` | langue des messages : `en` ou `fr` |
| `--menu` | menu des opérations courantes (si `dialog` est installé) |
| `--output FILE` | écrit le rapport dans ce fichier (mode 600) |
| `--report-err` | rapport d'erreurs à copier-coller à la fin de l'exécution |
| `--theme N` | thème de couleurs, de 0 à 4 |
| `-v, --verbose` | affiche chaque étape sur l'erreur standard |
| `--version` | affiche le nom et la version |

## Limites connues

- Le rapport ne voit que ce que les journaux conservent : la couverture dépend de la rotation et de la durée de conservation de chaque journal.
- Les heures des journaux nginx sont converties en heure locale. Les journaux syslog n'ont pas d'année : l'année courante est utilisée, ou la précédente si la date serait dans le futur.
- Une absence de bannissement n'est pas une preuve d'absence d'attaque : une réponse 2xx à une injection SQL ne prouve pas l'absence d'injection. Seuls les journaux PostgreSQL peuvent confirmer les requêtes exécutées.
- Les recommandations se fondent sur ce serveur seulement. Pour tous les serveurs, lancez le programme sur chacun.
- La recherche DNS inverse des adresses bannies passe par le résolveur du serveur : une adresse sans nom n'est pas classée.
- Sur la sortie standard, le format `csv` ou `json` commence par la ligne de version si la configuration (et non la ligne de commande) choisit ce format : utilisez `--output` dans ce cas.
