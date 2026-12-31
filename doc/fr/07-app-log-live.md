# app-log-live.py - journal d'Odoo/BBB/Yunohost en temps réel

Suit le journal de l'application (Odoo, BigBlueButton ou YunoHost) en direct et écrit chaque ligne pour un humain : **qui** est derrière une adresse (le nom de la personne connectée, d'après la base, mis en cache), **d'où** (pays), si l'adresse est celle de l'équipe ou d'un lieu nommé, si elle est **bannie** (`[banni : fail2ban|CrowdSec]`). Les requêtes suspectes apparaissent en vidéo inverse ; les requêtes lentes et les erreurs peuvent faire sonner le terminal.

> **Droits** : un utilisateur ordinaire peut lancer le programme, mais il ne voit que les journaux lisibles et l'affichage est incomplet (avis « Droits limités »). Pour un affichage complet : groupes `adm` et `systemd-journal`, ou le rôle `rlq-logs` (voir [Qui doit être root](15-permissions-and-security.md)). Bannir depuis le programme (touche `b`) demande le rôle `rlq-ban` ou root.

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Les touches](#les-touches)
- [Mises à jour à faire : MAJ-SYS, MAJ-NGX, MAJ-CFG, MAJ-SVC (1.316)](#mises-à-jour-à-faire--maj-sys-maj-ngx-maj-cfg-maj-svc-1316)
- [Options avancées (root ou rôle sudo)](#options-avancées-root-ou-rôle-sudo)
- [Exemples d'utilisation](#exemples-dutilisation)
- [Guide par profil](#guide-par-profil)
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

Le programme sert à **voir ce qui se passe maintenant**, par exemple pendant une lenteur signalée par des membres ou après une panne.

```bash
app-log-live.py                              # suivre le journal, avec l'historique récent
app-log-live.py --summary --no-follow        # un résumé de la session, puis quitter
app-log-live.py --show-day 2026-12-04        # relire le journal quotidien d'un jour, avec ses couleurs
app-log-live.py --anonymize                  # masquer adresses et courriels (pour une capture d'écran)
```

Les options qui décident de ce qui est affiché (`--app`, `--level`, `--slow`, `--chime`, `--country`) se donnent à la ligne de commande ou dans le fichier de configuration. Le programme indique au démarrage quels fichiers il lit.

### Les options les plus utiles

| Option | À quoi elle sert |
|---|---|
| `--level N` | niveau du tableau de bord (1 à 9) |
| `--health MIN` | alerte de santé toutes les MIN minutes, si quelque chose ne va pas |
| `--slow SECONDS` | seuil des requêtes lentes (5 secondes par défaut) |
| `--chime [N]` | bip quand une erreur s'affiche : 0 = toute erreur, 1 = 4xx, 2 = 5xx et 4xx |
| `--country CC,CC` | n'affiche que les lignes dont l'adresse est dans ces pays (par exemple `CA,FR`) |
| `--advise [DAYS]` | analyse les problèmes des derniers jours, avec causes probables et solutions |
| `--anonymize` | remplace adresses, courriels et identifiants par des pseudonymes stables |
| `--app NAME` | application derrière nginx : `odoo`, `bbb` ou `yunohost` (détectée par défaut) |

### Les touches

| Touche | Effet |
|---|---|
| `?` | menu des touches |
| `Ctrl-G` | tableau de bord : santé, ressources, langues, pages les plus demandées, erreurs d'Odoo |
| `A` | active ou désactive l'anonymisation pendant l'affichage |
| `s` | n'affiche que les lignes suspectes |
| `n` | n'affiche que les adresses introuvables |
| `o` | n'affiche que les lignes contenant un texte |
| `r` | rapport d'erreurs à copier-coller |
| `S` / `I` | dernières inscriptions aux sondages / événements (30 jours) |
| `D` | diagnostic du site : pourquoi la page de maintenance s'affiche |
| `Ctrl-C` | arrêt, avec un résumé de la session |

## État du serveur (1.313)

La santé du tableau de bord montre aussi l'état du serveur lui-même : pare-feu actif ou non, ports ouverts aux autres machines sans règle de pare-feu (avec le nom du programme), fail2ban arrêté, services systemd en échec, disques remplis à 90 % ou plus. Un nouveau problème est annoncé dans le flux par une ligne rouge `ALERTE SERVEUR`, puis gardé dans l'historique des alertes une fois par jour tant qu'il dure.

## Mises à jour à faire : MAJ-SYS, MAJ-NGX, MAJ-CFG, MAJ-SVC (1.316)

Ces indicateurs apparaissent en jaune au début de la barre de statut quand une commande reste à lancer. Rien ne s'affiche quand tout est à jour. L'état de santé donne la raison et la commande à copier.

| Indicateur | Commande à lancer | Quand il apparaît |
|---|---|---|
| `MAJ-SYS` | `system-hardening.sh --update` | nouvelle version, réglages changés ou `--update` interrompu |
| `MAJ-NGX` | `nginx-hardening.sh --update` | les mêmes raisons, ou des fichiers de nginx changés depuis (1.326) ; seulement si nginx est installé |
| `MAJ-CFG` | `pve-config-sync.py --guests N`, sur l'hôte Proxmox | des fichiers communs de `/etc/default` manquent, ou l'hôte n'a rien vérifié depuis 2 jours |
| `MAJ-SVC` | la commande affichée (`--install-timer` ou `--install-service` du programme) | un service systemd installé n'a pas les réglages que le programme écrirait aujourd'hui (1.327) |

- La comparaison porte sur la trace laissée par le dernier `--update` dans `/var/lib/nginx-tools/updates`. La première fois, il n'y en a pas : les deux premiers indicateurs restent affichés jusqu'au prochain `--update`.
- Un commentaire modifié dans un fichier de réglages ne compte pas.
- Fichiers de nginx suivis (1.326) : `nginx.conf`, `conf.d/*.conf`, `sites-enabled/*` et `/etc/bigbluebutton/nginx/*.nginx`, changés, ajoutés ou retirés, par exemple par `bbb-install.sh`. Les `snippets` ne le sont pas (nos programmes les réécrivent), ni les réglages de fail2ban : c'est le rôle de `--check`. Le suivi commence au premier `--update` fait avec cette version.
- `MAJ-CFG` demande que `pve-watch.py` ou `pve-config-sync.py` tourne sur l'hôte Proxmox (`--install-timer`).

## Options avancées (root ou rôle sudo)

> **Rôles** : `rlq-logs` pour les lectures sans mot de passe (`ufw status`, `iptables -S INPUT`, `nft list ruleset`, `fail2ban-client status`) ; `rlq-ban` pour bannir depuis le programme ; root pour tout le reste (PostgreSQL, `nginx -T`, service systemd).

```bash
sudo app-log-live.py --install-service       # service systemd : démarré maintenant et à chaque démarrage, relancé s'il s'arrête
sudo app-log-live.py --uninstall-service     # retire le service
app-log-live.py --alert-history --days 7     # historique des alertes des 7 derniers jours (lecture)
app-log-live.py --ack ABC123 --ack-note "bénévole, boucle du client web"   # marquer un constat comme vérifié
app-log-live.py --ack-list                   # constats vérifiés et leur échéance
app-log-live.py --diagnose --diagnose-host www.example.org   # diagnostic du site et du certificat vu par Internet
sudo app-log-live.py --apply --advise 7      # propose les corrections une à une (bannir, courriels en échec, préchauffage)
```

- `--install-service` écrit une unité systemd ; le journal quotidien reste dans le dossier des journaux du programme (`--log-dir`, conservé `LOG_KEEP_DAYS` jours).
- `--apply` demande une question par correction. Le bannissement passe toujours par `nginx-log-audit.sh`, qui vérifie la liste blanche et le score avant d'agir.
- Pour tous les réglages de service et de journal, voir [Toutes les options](#toutes-les-options).

## Exemples d'utilisation

### Scénario 1 : une lenteur signalée par des membres

```bash
app-log-live.py --slow 3 --level 5 --chime 2
```

Les requêtes de plus de 3 secondes ressortent, le tableau de bord est au niveau 5 et un bip sonne pour chaque erreur 5xx. Si une même adresse revient dans les lignes lentes, enquêter dessus avec `nginx-log-audit.sh --investigate` (voir [nginx-log-audit.sh](02-nginx-log-audit.md)).

### Scénario 2 : relire la soirée d'hier

```bash
app-log-live.py --show-day 2026-12-04
```

### Scénario 3 : bilan de la semaine

```bash
app-log-live.py --advise 7
```

### Scénario 4 : partager une capture d'écran sans révéler les personnes

```bash
app-log-live.py --anonymize
```

## Guide par profil

### Utilisateur normal (sans root)

**À quoi ça sert** : voir ce qui se passe sur le site en temps réel. C'est l'outil à ouvrir quand une personne dit « ça rame » ou « la page ne charge pas ». Chaque ligne indique qui est connecté, d'où vient la requête, et si l'adresse est bannie.

**Pas à pas** :

1. Ouvrir l'affichage en direct :
   ```bash
   app-log-live.py
   ```
2. Repérer les lignes lentes (en rouge ou marquées) et les erreurs. Appuyer sur `?` pour voir toutes les touches.
3. Filtrer ce qui compte : `s` pour les lignes suspectes, `o` pour un texte précis, `n` pour les adresses inconnues.
4. Relire une journée passée :
   ```bash
   app-log-live.py --show-day 2026-12-04
   ```
5. Préparer une capture d'écran sans révéler les personnes :
   ```bash
   app-log-live.py --anonymize
   ```

**Limite à connaître** : sans les droits `adm` et `systemd-journal` (ou le rôle `rlq-logs`), l'affichage est incomplet et le programme l'indique en tête. Ce n'est pas une panne.

**Quand prévenir l'administrateur** : une erreur 5xx qui se répète, un arrêt d'Odoo, ou une adresse qui inonde le site.

### Administrateur Odoo (root)

**Tourner en permanence** : installer le service, qui redémarre tout seul :

```bash
sudo app-log-live.py --install-service
```

Le journal quotidien est gardé `LOG_KEEP_DAYS` jours dans le dossier de `--log-dir`.

**Analyser une période et proposer des corrections** :

```bash
app-log-live.py --advise 7                    # problèmes des 7 derniers jours, avec causes probables
sudo app-log-live.py --apply --advise 7       # propose les corrections une à une
```

Le bannissement passe toujours par `nginx-log-audit.sh`, qui vérifie la liste blanche et le score avant d'agir.

**Marquer un constat comme vérifié**, pour qu'il ne revienne pas sans raison :

```bash
app-log-live.py --ack ABC123 --ack-note "bénévole, boucle du client web corrigée"
app-log-live.py --ack-list                    # constats vérifiés et leur échéance
```

**Diagnostiquer le site vu d'Internet** (certificat, page de maintenance) :

```bash
app-log-live.py --diagnose --diagnose-host www.example.org
```

**Historique des alertes** : `app-log-live.py --alert-history --days 7`. Les alertes sont aussi visibles dans `web-monitor.py --alert-history`. Depuis la version 1.320, un fil séparé écrit cet historique : un disque saturé (sauvegarde d'une VM) ne fige plus l'affichage.

**Fichiers de débogage (.map) d'anciens assets** (`.map should have been generated through debug assets`, 1.331) : demandés par un robot ou par les outils de développement d'un navigateur. Odoo répond 404 et les pages n'en ont pas besoin : comptés à part, sans effet sur la santé.

**Connexions fermées avant la réponse d'Odoo** (`Invalid HTTP method: '\x82\x81...`, puis `BrokenPipeError` dans gevent) : le navigateur a quitté le clavardage pendant qu'Odoo ne répondait pas. C'est sans gravité, compté à part, et la trace tient en une ligne. S'il y en a plusieurs en même temps, chercher un disque saturé (sauvegarde d'une VM sur l'hôte Proxmox).

**Astuce** : `--chime 2` fait sonner le terminal pour chaque erreur 5xx et 4xx. Pratique pendant une conférence, mais désactivez-le ailleurs.

### Adresse du sitemap

Aucune adresse n'est écrite dans le programme : sur un serveur Odoo, le site est trouvé dans nginx (`server_name` des blocs qui servent l'application, sans ceux qui ne font que rediriger) et la ligne « Sitemap vérifié : ... » du démarrage donne l'adresse retenue. Avec plusieurs noms, celui de `web.base.url` est pris si nginx le sert ici, sinon un nom en https, `www.` d'abord. `SITEMAP=https://...` ou `--sitemap` impose une autre adresse. Sur un serveur sans Odoo (BigBlueButton, YunoHost, hôte Proxmox), aucun sitemap n'est lu ; en root dans un terminal, le programme propose une fois d'écrire `NO_SITEMAP=yes` dans la configuration.

### Nouveaux comptes portail

`app-log-live.py --advise --days 30` (et la touche `z`, et `--export-ai`) liste les comptes portail créés pendant la période : date, numéro, nom, courriel, dernière connexion. Un compte « JAMAIS CONNECTÉ » n'est pas forcément un robot : « même nom que #955 » signale souvent une personne qui s'est trompée d'adresse et a recommencé. Avec `--no-anonymize`, les vrais noms et courriels sont affichés ; sinon ce sont des pseudonymes.

### Accès d'administration (ADMIN)

En suivi en direct, chaque machine montre ses propres accès d'administration dans le flux, sur une ligne `ADMIN`, les dernières 24 heures d'abord :

- connexions et déconnexions SSH, avec le réseau de l'adresse : VPN Tailscale, réseau local, cette machine, ou Internet hors du VPN (en orange, et gardé dans l'historique d'alertes si la liste blanche ne nomme pas l'adresse) ;
- sur l'hôte Proxmox : connexions à l'interface web (port 8006) avec leur adresse, connexions refusées, consoles ouvertes depuis l'interface web sur un conteneur, une VM ou l'hôte, et consoles ouvertes depuis un terminal de l'hôte (`pct enter`, `pct console`, `lxc-attach`, `qm terminal`). Une console ouverte depuis l'hôte donne une seule ligne, à sa fermeture, avec le début, la fin et la durée ; si elle dure plus de 5 minutes, une ligne « Console encore ouverte » la montre avant (1.325).

Les informations sont alignées en colonnes : action, compte, adresse (ou conteneur, VM), moyen, réseau, nom de l'adresse. Le nom vient de la liste blanche ou du fichier des lieux ; pour un appareil Tailscale, son nom dans `tailscale status` est ajouté s'il n'y est pas déjà (1.315). Sur l'hôte Proxmox, qui n'a pas d'application, `app-log-live.py` lancé sans option ne montre que ces accès, avec la date complète et une ligne de titres. Les connexions de l'hôte aux machines par SSH (la collecte des journaux, par exemple) apparaissent dans le flux de chaque machine. Une connexion à l'interface web réunit deux traces (1.328) : le compte et le résultat viennent du journal de pvedaemon, l'adresse vient de `/var/log/pveproxy/access.log`. La page renouvelle sa session toutes les 15 minutes : ligne « Session renouvelée ». Un journal d'accès vide ou ancien veut seulement dire que personne n'a ouvert l'interface : le programme affiche alors la date de la dernière visite. Si ce journal est vraiment arrêté, la ligne de la connexion le dit, en orange (« adresse inconnue : access.log n'est plus écrit ») ; `systemctl restart pveproxy` le remet en marche, sans toucher aux conteneurs ni aux VM.

### Pourquoi une erreur HTTP, et quoi configurer (1.319)

Une réponse 400 et plus porte sa cause au bout de la ligne : `401 ... /rlq/session/check <- normal : vérification sans connexion`. Une réponse attendue est en orange, pas en rouge. Le sommaire (Ctrl-C, `--summary`) a une section **Erreurs HTTP : cause et quoi faire** : le nombre, la cause, les pages, et le réglage à changer. Les 404 gardent leurs propres étiquettes.

Exemples pour `/rlq/session/check` (module `rlq_session_check`, liens réservés de `nginx-link-page.sh`) :

| Code | Cause | À faire |
|---|---|---|
| 401 en HTTP/1.1 | vérification de `nginx-link-page.sh`, lancée chaque heure par `web-monitor.py` | rien : 401 est la bonne réponse |
| 401 en HTTP/1.0 | visiteur non connecté qui ouvre un lien réservé aux membres | rien : il est envoyé à la page de connexion |
| 403 | membre connecté, mais pas dans le groupe | ajouter la personne au groupe, ou corriger `LINK_n_ACCESS` |
| 5xx | Odoo ne répond pas à nginx | vérifier Odoo et `SITE_ODOO_CHECK_URL` |

Les causes et les réglages sont dans `apps/_http_causes.py`.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
                       [--install-service] [--live] [--show-routine] [--show-day [DATE]]
                       [--uninstall-service] [--alert-history] [--accentuate-group NAME]
                       [--changelog] [--color WHEN] [--ack CODE] [--ack-days N] [--ack-list]
                       [--ack-note TEXT] [--apply] [--advise [DAYS]] [--unack CODE] [--cms CMS]
                       [--connections PCT] [-c FILE] [--config-merge] [--chime [N]] [--days N]
                       [--diagnose] [--diagnose-host NOM] [--disk-min GB] [--dns-max [N] |
                       --dns-max-truncate [N]] [--domain-alias DOMAIN=TAG]
                       [--url-alias PATH=SHORT] [--exclude-ip IP,IP] [--export-ai [FILE]]
                       [--health MIN] [--hide-addons] [--hide-ip] [--highlight WORDS] [--idle MIN]
                       [--lang LANG] [--level N] [-n N] [--log-dir DIR] [--log-keep-days N]
                       [--log-nginx] [--menu] [--min] [--modules] [--modules-custom]
                       [--modules-latest [N]] [--modules-startup] [--modules-sort KEY]
                       [--namespace NAMESPACE] [--no-cache] [--watch [TEXT]] [--no-ban-prompt]
                       [--errors-only] [--no-banned] [--hide-bots] [--accounts-only]
                       [--warmup-lines] [--visitor-report MIN] [--only TEXT] [--profile [SECONDS]]
                       [--show-ip] [--slow SECONDS] [--steps-line] [--summary] [--not-found]
                       [--suspect] [--no-follow] [--no-history] [--no-keys] [--no-log-file]
                       [--no-html-journal] [--no-isp] [--hide-user-agent] [--display-host]
                       [--request-length] [--no-user-agent] [--no-presence] [--record-max MIN]
                       [--record-test-log MIN] [--rate-limit IP] [--recap SEC]
                       [--removed-pages PATH,PATH] [--report-err] [--service SERVICE]
                       [--sitemap-historic SOURCE] [--sitemap-history-file FILE] [--sitemap URL]
                       [--no-sitemap] [--log-chk-sitemap] [--theme N] [--time-report [MIN]] [-v]
                       [--truncate [N]] [--no-min] [--no-truncate] [--no-anonymize]
                       [--no-underline] [--underline [N]] [--buffer N] [--status-every N]
                       [--country CC,CC] [--exclude-country CC,CC] [-f] [-g REGEX] [--no-hostname]
                       [--log-merge] [--status-header] [--no-pager] [-S TIME] [-U TIME] [--utc]
                       [--version]

Journal de l'application en temps réel : heure locale ISO sans doublons, chaque adresse IP
remplacée par le nom de la personne déjà connectée (sinon nom DNS, sinon propriétaire du bloc
d'adresses), présence des personnes, couleurs.

options :
  --accentuate-group NAME
                        Contacts Odoo de l'ÉTIQUETTE de contact NOM (ex. Collaborateurs-2026)
                        affichés en blanc gras sur bleu foncé ; l'étiquette doit exister, sinon
                        arrêt
  --accounts-only       1.191: only the lines of the adresses depuis which an Odoo account logged
                        in (history and live); lines without an adresse stay; everything stays
                        counted; g clé to switch; ACCOUNTS_ONLY
  --ack CODE            Marque un constat de l'analyse comme vérifié par un administrateur (CODE :
                        les 6 caractères affichés après son titre, ex. [a1b2c3]) ; il est alors
                        listé à part, hors du sommaire, pendant --ack-days, et revient si son
                        nombre fait plus que doubler ; répétable ; puis fin du programme
  --ack-days N          Avec --ack : jours pendant lesquels le constat reste vérifié (défaut : 30)
  --ack-list            Liste les constats vérifiés par un administrateur (code, note, par qui,
                        jusqu'à quand), puis fin du programme
  --ack-note TEXT       Avec --ack : pourquoi c'est correct (ex. 'un bénévole, boucle du client
                        web d'Odoo')
  --advise [DAYS]       Analyse des problèmes des DAYS derniers jours (sans valeur : --days s'il
                        est donné, sinon 14), comme la touche z : les journaux sont lus sans être
                        affichés, puis les problèmes, leurs causes probables et les solutions
                        recommandées sont affichés, comparés aux exécutions précédentes de
                        --advise ; --since / --until choisissent une autre période
  --alert-history       Historique des alertes des --days derniers jours (7 par défaut), par web-
                        monitor.py --alert-history : attaques, arrêts d'Odoo, nginx, PostgreSQL et
                        problèmes vus en direct par ce programme (touche !), alertes de web-
                        monitor.py, bannissements et levées, refus de la porte ; puis quitte
  --anonymize           Par défaut dans un terminal : adresses IP, courriels, identifiants et
                        jetons affichés à l'écran remplacés par des pseudonymes stables
                        (IP-4f2a9c, usager-9c1e03@anonyme.invalid ; noms des personnes :
                        membre-4f2a9c, étiquettes de l'équipe : equipe-4f2a9c) ; le journal
                        quotidien garde tout. Touche A : activer / désactiver en direct ; clé
                        ANONYMIZE ; --no-anonymize : vraies valeurs
  --app NAME            Application derrière nginx (profil apps/NOM.conf : odoo, bbb…) — détectée
                        automatiquement par défaut
  --apply               Avec --advise : après l'analyse, propose les corrections une à une, une
                        question chacune (bannir les adresses avec nginx-log-audit.sh --ban, qui
                        vérifie la liste blanche et son score ; ouvrir odoo-mail-retry.py pour les
                        courriels en échec ; préchauffer Odoo avec odoo-warmup.py) ; terminal
                        requis
  --bbb-events          BigBlueButton : affiche seulement les événements des personnes et des
                        réunions (entrées, sorties, mains levées, documents, réunions démarrées et
                        terminées), une ligne courte chacun ; les autres lignes sont cachées
  --buffer N            Dernières lignes affichées gardées en mémoire pour la touche f (affichées
                        de nouveau avec les options courantes) et la touche P (imprimées dans un
                        fichier) : 0 = aucune (défaut : 200)
  --changelog           Affiche le journal des modifications
  --chime [N]           Bip (dans byobu/tmux aussi : voir les conseils affichés) quand une ligne
                        affichée est une erreur : 0 = toute erreur (4xx, 5xx, ERROR d'Odoo), 1 =
                        4xx, 2 = 5xx et 4xx (0 sans valeur)
  --cms CMS             CMS du site : odoo (/wp-admin, xmlrpc.php, *.php… sont suspects),
                        wordpress (pages normales) ou auto (défaut : un wp-config.php sous
                        /var/www, /srv, /opt…)
  --color WHEN          Couleurs : auto = sur un terminal seulement (défaut) ; always = aussi dans
                        un tube ou un fichier (--color always | less -R) ; never = aucune (COLOR
                        dans le fichier de configuration ou dans app-default.conf)
  -c, --config FILE     Fichier de configuration à lire SEUL (sinon : /etc/default/app-log-
                        live.conf, puis le fichier personnel .app-log-live.conf ; options en
                        MAJUSCULES : APP, CONNECTIONS, DAYS, DNS_MAX, ERRORS_ONLY, HEALTH,
                        HIDE_IP, IDLE, LANGUAGE, LINES, LOG_DIR, LOG_KEEP_DAYS, LOG_MERGE,
                        LOG_NGINX, MIN, NAMESPACE, NO_BANNED, NO_BAN_PROMPT, NO_CACHE, NO_HISTORY,
                        NO_ISP, NO_KEYS, NO_LOG_FILE, NO_PRESENCE, NO_USER_AGENT, RECAP, SERVICE,
                        SLOW, STATUS_HEADER, THEME, VERBOSE)
  --config-merge        Réécrit le fichier de configuration à partir de la NOUVELLE configuration
                        par défaut (exemple de la langue courante), en gardant les valeurs réglées
                        dans le fichier lu jusqu'ici ; l'ancien fichier est d'abord copié en
                        FICHIER.bak-AAAAMMJJ-HHMMSS (avec -c : ce fichier seulement). Puis fin du
                        programme
  --connections PCT     Chaque minute, WARNING dans le flux quand une limite de connexions (chat /
                        websocket d'Odoo, HTTP, PostgreSQL, nginx) est utilisée à PCT % ou plus,
                        avec le paramètre à changer (défaut : 80; 0 = jamais)
  --country CC,CC       N'affiche que les lignes dont la première adresse est dans ces pays (codes
                        à deux lettres, par exemple CA,FR ; répétable). Les lignes sans adresse
                        sont cachées
  --daemon              Mode service (lancé par le service systemd app-log-live, voir --install-
                        service) : ni écran ni clavier, le flux en direct (avec les journaux
                        nginx) est écrit dans le journal quotidien et les problèmes dans
                        l'historique des alertes, quels que soient les filtres d'affichage
  --day-pager CMD       Commande qui affiche un journal quotidien avec ses couleurs (--show-day,
                        touche # ; défaut : less -R ; less -r garde aussi les couleurs)
  --days N              Jours d'historique des connexions lus dans le journal, fractions permises
                        : 0.1 = 2,4 heures (défaut : 0 = tout l'historique du journal)
  --diagnose            Diagnostic du site (pourquoi la page de maintenance s'affiche : service,
                        ports d'Odoo, upstream nginx, pare-feu) et les versions de la
                        configuration nginx avec leurs dates, puis quitte ; code 1 s'il y a un
                        problème
  --diagnose-host NOM   Avec --diagnose (ou la touche D) : vérifier aussi le certificat vu par
                        Internet de ce nom (répétable), même s'il est servi par un AUTRE serveur
  --disk-min GB         WARNING dans le flux quand l'espace libre de la partition des journaux
                        (Odoo, nginx, journal systemd) passe sous GB gigaoctets (défaut : 5 ; 0 =
                        jamais)
  --display-host        Affiche l'hôte des lignes nginx (host=...) en fin de ligne (par défaut :
                        non affiché)
  --dns-max [N]         Names column (DNS, person, place…) of N characters, never truncating a
                        longer name (default: 45 ; 20 without a value; by default names are cut at
                        45: this option removes the cut)
  --dns-max-truncate [N]
                        Names column of N characters, longer names are CUT at N (the last
                        character becomes « … ») (32 without value)
  --domain-alias DOMAIN=TAG
                        Affiche une courte ÉTIQUETTE à la place du DOMAINE dans les URL, les noms
                        et la barre d'état (example.org=EX : bbb.example.org s'affiche bbb.EX) ;
                        plusieurs séparés par une virgule, répétable ; affichage seulement, les
                        journaux ne changent pas (aussi DOMAIN_ALIAS de la configuration)
  --errors-only         Seulement les erreurs et les requêtes suspectes (HTTP 400 et plus, WARNING
                        / ERROR d'Odoo, traces, connexions échouées), pas les transactions
                        normales ; commence par les 100 dernières erreurs trouvées dans
                        l'historique (au moins 3000 lignes lues) ; touche X pour l'activer et la
                        désactiver en cours d'exécution
  --exclude-country CC,CC
                        Cache les lignes dont la première adresse est dans ces pays (codes à deux
                        lettres, par exemple US,CN ; répétable). Les adresses de pays inconnu sont
                        gardées
  --exclude-ip IP,IP    N'affiche pas les lignes de ces adresses ou réseaux (IP1,IP2,10.0.0.0/8) ;
                        répétable
  --export-ai [FILE]    Avec --advise (ou la touche z) : écrit aussi le sommaire, l'analyse, la
                        chronologie de la période et les contrôles de cohérence dans un seul
                        fichier Markdown, sans couleurs, à envoyer pour vérification (FICHIER par
                        défaut : export-ai-HÔTE-AAAAMMJJ-HHMMSS.md dans le dossier d'état, mode
                        600 ; pseudonymes quand --anonymize est actif)
  -f, --follow          Accepté par compatibilité avec journalctl : le direct est le défaut
                        (utiliser --no-follow pour s'arrêter après l'historique)
  -g, --grep REGEX      N'affiche que les lignes dont le message correspond à cette expression
                        régulière. Sans distinction de casse, sauf si REGEX contient une majuscule
                        (comme journalctl)
  --health MIN          Toutes les MIN minutes, SI quelque chose ne va pas (erreurs 5xx ou d'Odoo,
                        courriels en échec, requêtes lentes, programme gourmand), affiche la santé
                        et le détail dans le flux (défaut : 10; 0 = jamais)
  -h, --help            affiche cette aide et quitte
  --hide-addons         Cache les lignes INFO des modules d'Odoo (odoo.addons.*,
                        odoo.models.unlink, odoo.modules.registry), sauf les erreurs (WARNING,
                        ERROR, traces), les courriels envoyés et les fichiers générés (rapports
                        PDF…) ; touche q à la volée
  --hide-bots           1.191: hide the lines of the robots (robots.txt or sitemap requested,
                        robot nom or User-Agent); they stay counted; p clé to switch; HIDE_BOTS
  --hide-ip             N'affiche pas l'adresse IP entre crochets après le nom (par défaut)
  --hide-user-agent     Ne montre pas le texte du User-Agent des lignes nginx (la colonne du
                        système d'exploitation reste)
  --highlight WORDS     Mots surlignés en cyan dans les lignes affichées (virgule = plusieurs ; un
                        mot tout en MAJUSCULES, comme POST, doit l'être dans la ligne ; les
                        autres, sans tenir compte de la casse) ; « none » : aucun ; « +mot »
                        ajoute un mot à la liste par défaut, « -mot » l'enlève
                        (--highlight=+odoo,-POST). Défaut :
                        POST,webclient,discuss,avatar,20-ans,21-ans,portes,ouvertes,-2026-. Clé
                        HIGHLIGHT du fichier de configuration ; touche l du menu
  --idle MIN            Minutes sans activité avant « plus d'activité » (défaut : 15)
  --install-service     Installe et démarre le service systemd app-log-live (--daemon, démarré
                        avec le serveur, relancé s'il s'arrête), puis quitte ; root
  --lang LANG           Langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --level N             Niveau de détail du tableau de bord et du résumé : 1 = verdict en une
                        ligne … 5 = l'essentiel … 9 = tout (défaut : 9 ; touches 1 à 9 à la volée)
  -n, --lines N         Messages d'historique affichés avant le direct (défaut : 50)
  --live                Suivi en direct à l'écran (par défaut) ; pendant que le service app-log-
                        live tourne, c'est lui qui écrit le journal quotidien et l'historique des
                        alertes, cette session ne fait qu'afficher (touche # : le journal d'un
                        jour)
  --log-chk-sitemap     Rapport des réponses 404 des journaux nginx : les pages listées dans le
                        sitemap (importantes), les chemins refusés volontairement et les autres
                        (jamais existé) ; puis fin du programme
  --log-dir DIR         Dossier du journal quotidien avec les couleurs (défaut : /var/log/app-log-
                        live pour root, sinon ~/.local/state/app-log-live ; APP_LOG_LIVE_LOG_DIR,
                        « off » : aucun)
  --log-keep-days N     Journaux quotidiens gardés N jours, les plus vieux sont effacés (défaut :
                        LOG_KEEP_DAYS de /etc/default/app-default.conf, sinon 180 ; 0 = jamais)
  --log-merge           Affiche la ligne nginx et la ligne Odoo de la MÊME requête (même URL et
                        même statut, à 2 secondes près) en UNE seule ligne : la partie nginx, puis
                        les requêtes SQL et les temps d'Odoo. Demande --log-nginx ; une ligne
                        nginx qui attend sa ligne Odoo est affichée seule après 3 secondes
  --log-nginx           Ajoute les journaux nginx du site (accès et erreurs) dans le même flux,
                        dans l'ordre des heures, avec le même préfixe de date et d'heure que
                        l'application (LOG_NGINX du fichier de configuration)
  --menu                menu interactif des opérations courantes (dialog si installé ; terminal
                        requis)
  --min                 Le minimum d'information : sans nom de base ni « werkzeug », sans les
                        lignes de fetchmail (sauf erreur) ; par défaut depuis 1.98 (clé MIN ;
                        --no-min : tout)
  --modules             Tableau des modules Odoo installés (nom, version, état, dates de
                        modification et de création, auteur) puis quitte ; tri : --modules-sort ;
                        touche M du menu
  --modules-custom      Avec --modules (ou la touche M) : seulement les modules qui ne sont pas
                        d'Odoo S.A.
  --modules-latest [N]  Les N derniers modules installés (défaut : 10), avec la version actuelle
                        d'Odoo, triés par date de modification, puis quitte ; touche L du menu
  --modules-sort KEY    Tri du tableau des modules : name, date (modification, récents d'abord),
                        created, version, author ou state ; « - » devant : ordre inverse (défaut :
                        date). Clé MODULES_SORT du fichier de configuration
  --modules-startup     Au démarrage, affiche d'abord le suivi des modules customs non-standard
                        (les rlq* avec leur version, puis les autres hors Odoo S.A.), triés selon
                        --modules-sort ; touche L pour les voir plus tard
  --namespace NAMESPACE
                        Namespace de journal (défaut : celui du service, détecté)
  --no-anonymize        Affiche les vraies adresses IP, les vrais courriels et les vrais noms
                        (annule --anonymize)
  --no-ban-prompt       Ne propose pas de bannir une adresse bannie souvent (verdict « bannir » de
                        nginx-log-audit.sh --investigate)
  --no-banned           Pas d'étiquette [banni : …] (ne lit ni fail2ban ni les ipsets CrowdSec)
  --no-cache            Ne lit ni n'écrit le cache permanent des adresses (nom DNS, propriétaire
                        du bloc, pays : apps/_cache_ip.py)
  --no-follow           Affiche les derniers messages puis s'arrête (pas de direct)
  --no-history          Ne lit pas l'historique des connexions (noms de personnes appris seulement
                        en direct)
  --no-hostname         N'affiche pas le nom de l'hôte des lignes du journal (comme journalctl
                        --no-hostname)
  --no-html-journal     Pas de copie HTML du journal quotidien (app-log-live-DATE.html, lignes
                        coupées à 140 caractères)
  --no-isp              Aucune requête extérieure : pas de recherche du propriétaire du bloc
                        d'adresses ni du pays (rdap.org, whois)
  --no-keys             N'écoute pas le clavier (h : menu des touches, ? : informations de
                        démarrage, Ctrl-G : tableau de bord, Ctrl-T : changements depuis la
                        dernière fois)
  --no-log-file         Pas de journal quotidien (le direct n'est écrit nulle part, sauf à
                        l'écran)
  --no-min              Tout afficher : nom de la base, « werkzeug », lignes de fetchmail (annule
                        --min ; MIN=no)
  --no-pager            Accepté par compatibilité avec journalctl : la sortie n'est jamais paginée
  --no-presence         Pas de suivi de présence (connexions, déconnexions, inactivité)
  --no-sitemap          Pas de vérification du sitemap : pas de colonne d'étiquette ; les pages
                        404 sont comptées comme avant
  --no-truncate         Lignes du journal entières à l'écran, même très longues (annule
                        --truncate)
  --no-underline        Aucune ligne soulignée (comme --underline 0)
  --no-user-agent       Ne lit pas le User-Agent dans le journal d'accès nginx (les robots ne sont
                        alors reconnus que par leur nom ou robots.txt)
  --not-found           Seulement les requêtes dont la réponse est 404 (page introuvable) ; le
                        résumé liste TOUTES ces pages avec leur nombre. Avec --no-follow et --days
                        N (ou --since), toute la période est lue, journaux nginx archivés compris
                        ; sinon les --lines derniers messages
  --only TEXT           Seulement les lignes qui contiennent TEXTE (nom, adresse, URL, module…,
                        sans tenir compte de la casse) ; répétable : l'un OU l'autre
  --profile [SECONDS]   Échantillonne le Python de l'application (tous les workers d'Odoo) pendant
                        SECONDES (défaut 60) avec py-spy, installé s'il manque, sans l'arrêter ;
                        montre ensuite où va le temps processeur et quelles fonctions le
                        retiennent, puis quitte
  --rate-limit IP       Détail des refus 429 (limitation de débit nginx) d'UNE adresse d'après les
                        journaux nginx : URL, zone limit_req, pointes, effets, quoi changer ; puis
                        quitte
  --recap SEC           Quand quelqu'un se connecte, ré-affiche avec son NOM ses lignes des SEC
                        dernières secondes, affichées plus haut sans nom (défaut : 120; 0 =
                        jamais)
  --record-max MIN      Un enregistrement de test (touche R) s'arrête de lui-même après MIN
                        minutes (défaut : 60 ; 0 refusé, 60 au maximum) ; clé RECORD_MAX
  --record-test-log MIN
                        Enregistre un test sans le clavier : commence avec le direct, s'arrête
                        après MIN minutes, écrit l'archive .tar.xz à envoyer pour analyse, puis
                        quitte (même contenu que la touche R ; dossier : ~USAGER/app-log-live-
                        records sous sudo, sinon LOG_DIR/records)
  --removed-pages PATH,PATH
                        Pages retirées du site volontairement (aussi REMOVED_PAGES de la
                        configuration) : un 404 sur ces pages est une page à corriger sur le site
                        (listée sous la touche *), pas une attaque, et ne compte pas dans la santé
  --report-err          Afficher à la fin un rapport d'erreurs à copier-coller (programme,
                        version, serveur, échecs, avertissements)
  --request-length      Affiche la longueur de la requête des lignes nginx (rl=) dans sa propre
                        colonne avant le GET (par défaut : non affichée)
  --service SERVICE     Unité systemd à suivre (défaut : détectée)
  --show-day [DATE]     Affiche le journal quotidien de DATE (AAAA-MM-JJ, ou N = il y a N jours ;
                        défaut : aujourd'hui) avec --day-pager (less -R), couleurs gardées, puis
                        quitte
  --show-ip             Affiche l'adresse IP entre crochets après le nom (par défaut : masquée ;
                        HIDE_IP=no dans le fichier de configuration)
  --show-routine        BigBlueButton : affiche les lignes de routine, cachées par défaut quand
                        elles ne signalent aucun problème (test du réseau /bigbluebutton/rtt-
                        check, mises à jour du tableau d'apprentissage) ; elles sont comptées dans
                        la barre d'état ; touche & pour basculer ; SHOW_ROUTINE
  -S, --since TIME      Affiche les lignes à partir de TEMPS : AAAA-MM-JJ [HH:MM[:SS]] [Z ou
                        +HH:MM], HH:MM[:SS] (aujourd'hui), today, yesterday, @EPOCH, now, ou
                        relatif (-2h, '-30 min', '0.5 day', '3 days ago'). Heure locale, ou UTC
                        avec --utc
  --sitemap URL         sitemap.xml d'Odoo (adresse http ou https ; par défaut : SITEMAP de la
                        configuration, sinon le site de ce serveur trouvé dans nginx) : les pages
                        404 qui y figurent sont des pages importantes qui n'existent plus
                        (comptées dans la santé) ; les autres pages 404 n'ont jamais existé
                        (attaques : non comptées) ; les chemins refusés volontairement par
                        --disable-uri sont étiquetés [désactivé] (non comptés). Étiquette avant la
                        colonne OS
  --sitemap-historic SOURCE
                        Sitemap of the pages that existed (http or https adresse, local XML file,
                        or text file with one URL or path per line; also SITEMAP_HISTORIC): a 404
                        on one of them that is no longer in sitemap.xml is a page retirée du site
                        (à corriger, no points, no scan)
  --sitemap-history-file FILE
                        File where every page path ever seen in sitemap.xml is kept (grows only,
                        lecture at each début): same effect as --sitemap-historic; off = not kept
                        (also SITEMAP_HISTORY_FILE)
  --slow SECONDS        Requêtes Odoo plus lentes que SECONDES (SQL + Python) : durées en orange,
                        en rouge à 3 fois le seuil, avec le total (défaut 5 ; 0 : désactivé)
  --status-every N      Barre d'état en vidéo inverse après toutes les N lignes affichées :
                        tentatives d'injection SQL, 4xx, 5xx, adresses bannies, requêtes lentes
                        depuis le dernier rapport détaillé (Ctrl-T ou g) ; 0 = jamais (défaut :
                        automatique, les deux tiers de la hauteur du terminal)
  --status-header       La date et le nom de l'hôte ne sont pas affichés au début de chaque ligne
                        : l'heure reste sur chaque ligne, et la date et le nom de l'hôte sont
                        affichés dans la barre d'état (date et hôte de la dernière ligne)
  --steps-line          Les étapes d'un enregistrement de test (touche N) sur UNE ligne blanche en
                        vidéo inverse, mise à jour à chaque étape (écran seulement) ; touche F du
                        menu ; STEPS_LINE du fichier de configuration
  --summary             Affiche aussi le résumé de la session à la fin d'un --no-follow (avec
                        Ctrl-C, toujours affiché)
  --suspect             Seulement les requêtes suspectes (WordPress, .php, .env, .git,
                        sauvegardes, traversée de répertoires…)
  --theme N             Thème de couleurs (1.161) : 0 = les couleurs du terminal (défaut) ; 1 =
                        fond sombre ; 2 = fond clair ; 3 = fond sombre, contraste élevé ; 4 = fond
                        clair, contraste élevé. Chaque couleur est remplacée par la plus proche
                        qui se lit sur ce fond (python3 apps/_theme.py --demo les montre). THEME
                        dans le fichier de configuration ; aussi dans /etc/default/app-
                        default.conf pour tous les programmes
  --time-report [MIN]   Toutes les MIN minutes, le même rapport que Ctrl-T (ce qui a changé depuis
                        le dernier affichage) (60 sans valeur)
  --truncate [N]        Par défaut dans un terminal : une ligne du journal plus large que N
                        colonnes (sans N : $COLUMNS - 10) est raccourcie en « début … deux
                        derniers mots » (URL longues) ; les menus et les rapports ne sont jamais
                        coupés ; le journal quotidien garde les lignes entières. Clé TRUNCATE ;
                        --no-truncate : lignes entières
  --unack CODE          Retire la vérification d'un constat (il est de nouveau analysé comme
                        d'habitude) ; répétable ; puis fin du programme
  --underline [N]       Une ligne du journal sur N soulignée à l'écran, jusqu'à 80 pour cent de la
                        largeur de l'écran (sans N : 10 ; par défaut : 10 ; 0 = aucune) ; touche U
                        du menu ; UNDERLINE du fichier de configuration
  --uninstall-service   Arrête, désactive et retire le service systemd app-log-live, puis quitte ;
                        root
  -U, --until TIME      N'affiche que les lignes AVANT TEMPS (mêmes formats que --since) ; une
                        date seule inclut toute la journée. En direct, le programme s'arrête à ce
                        moment
  --url-alias PATH=SHORT
                        Affiche un chemin COURT à la place du CHEMIN dans les URL (/rooms/abc-
                        def/join=/rooms/R1), par segments entiers, aussi dans un chemin plus long
                        ; plusieurs séparés par une virgule, répétable ; affichage seulement, les
                        journaux ne changent pas (aussi URL_ALIAS de la configuration)
  --utc                 Heures en UTC : l'heure de chaque ligne, et les heures données à --since /
                        --until sans fuseau (défaut : heure locale)
  -v, --verbose         Affiche chaque commande externe exécutée
  --version             affiche la version et quitte
  --visitor-report MIN  1.191: every MIN minutes, the visitors depuis the dernier report:
                        différent adresses (Odoo accounts, team, robots, anonymous), pages and
                        requêtes per person; % clé: at once; 0 = never (default 60);
                        VISITOR_REPORT
  --warmup-lines        1.199 : affiche chaque requête d'odoo-warmup.py une par une (par défaut :
                        une ligne de résumé par préchauffage ; ses erreurs sont toujours
                        affichées)
  --watch [TEXT]        Surveille les requêtes dont l'URL contient TEXTE (virgule = plusieurs ;
                        sans valeur : registration, les inscriptions aux événements) : nombre,
                        erreurs, durée médiane / 95e centile / maximum, lenteurs (--slow) et
                        inscriptions confirmées, dans Ctrl-G, Ctrl-T et l'état de santé ; pages
                        les plus vues avec leurs visiteurs et robots, et pour les adresses
                        /survey/ chaque sondage (titre lu dans PostgreSQL, billet compris) avec
                        ses accès et envois (ex. --watch journee-portes-ouvertes,/survey/). Ne
                        filtre PAS l'affichage : pour ne voir que ces lignes, ajouter --only avec
                        le même texte
```
<!-- AIDE:FIN -->
