# nginx-log-audit.sh - rapport des journaux nginx, enquêtes et bannissements

Lit les journaux d'accès nginx du site (`dev`, `lab` ou `prod`, par défaut le profil détecté) et produit un rapport numéroté : robots, refus, attaques, recherches de fichiers sensibles, rafales de pages, requêtes parallèles, identités de robots qui changent. Il peut ensuite proposer de bannir les adresses fautives. Chaque exécution n'analyse que **ce qui est nouveau** depuis la précédente.

> **Droits** : un utilisateur ordinaire peut lire le rapport, les statistiques et les enquêtes (les journaux protégés manquent alors au résultat). Bannir, lever un bannissement, exporter ou importer les bannissements demande le rôle `rlq-ban` (ou root). Voir [Qui doit être root](15-permissions-and-security.md).

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Comment un bannissement est décidé](#comment-un-bannissement-est-décidé)
- [Options avancées (root ou rôle sudo)](#options-avancées-root-ou-rôle-sudo)
- [Exemples d'utilisation](#exemples-dutilisation)
- [Guide par profil](#guide-par-profil)
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

```bash
nginx-log-audit.sh prod                          # rapport des nouveautés, puis proposition de bannissements
nginx-log-audit.sh prod --last 24 --no-prompt   # rapport des 24 dernières heures, sans question
nginx-log-audit.sh --stats --details             # statistiques : codes, adresses, identités des robots
nginx-log-audit.sh --investigate 203.0.113.7     # enquête sur une adresse : tout l'historique et le propriétaire du bloc (RDAP)
nginx-log-audit.sh --evidence 203.0.113.7        # preuves pour et contre un bannissement, en lecture seule
nginx-log-audit.sh --history-all                    # analyser tout l'historique, rotations comprises
```

Le rapport est numéroté : chaque section indique ce qu'elle a trouvé et pourquoi c'est signalé. Une adresse n'est jamais bannie par la simple lecture du rapport.

### Les options les plus utiles

| Option | À quoi elle sert |
|---|---|
| `prod`, `dev`, `lab` | choisit le journal du site à lire |
| `--last HOURS` | limite toutes les sections aux N dernières heures |
| `--investigate IP` | enquête complète : historique, propriétaire du bloc, VPN ou Tor, verdict et commande recommandée |
| `--evidence IP` | preuves pour et contre un bannissement, sans rien demander ni bannir |
| `--no-prompt` | ne propose pas de bannir à la fin du rapport (utile en tâche planifiée) |
| `--stats --details` | statistiques détaillées du trafic |
| `--ban-history` | journal des bannissements, manuels et automatiques (lecture) |

## Comment un bannissement est décidé

Le programme attribue des **indices** à chaque adresse : recherche de fichiers sensibles (`.env`, `.git/`) ou injection de code dans l'URL (commandes shell, code ASP.NET), envois répétés des formulaires de mot de passe ou d'inscription, énumération des combinaisons de filtres (`/event?tags=[7,+3]`), rafales de pages, requêtes dynamiques parallèles, nombreuses identités de robot, injections SQL, tentatives SSH (signe fort à partir de 10 essais refusés sur des comptes inconnus ou `root`, même sans requête web ; un bannissement du jail `sshd` en cours n'est pas levé à partir de 3 essais de ce genre). Une adresse est **proposée** au bannissement à partir de `--ban-threshold` indices (3 par défaut), et seulement si le verdict de l'enquête le confirme.

Garde-fous :

- les adresses de la liste blanche et des lieux `[protégée]` ne sont jamais proposées ;
- une adresse qui appartient à un **CDN** (Cloudflare, Akamai...) n'est jamais bannie sans signature d'attaque claire : nginx voit alors le nœud du CDN, pas le visiteur ;
- à la fin de `--unban-check`, dans un terminal, une question lance l'enquête de toutes les adresses suspectes de la section 3, puis le programme propose de bannir celles dont le verdict est BANNIR, une question par propriétaire des adresses : toutes, aucune, ou une par une (2.198) ;
- un bannissement manuel est réévalué chaque jour par `--unban-check`. Depuis la 2.137, `--unban-check` lit les journaux une seule fois pour toutes les adresses bannies, puis lance les enquêtes en parallèle (4 au plus ; variable `NGINX_TOOLS_JOBS=N`) ; l'affichage et les questions restent une adresse à la fois et le verdict ne change pas. `--investigate` seul ne garde que les lignes de son adresse pendant la lecture des journaux. Depuis la 2.139, le point 3 de la fin du rapport (adresses refusées par nginx et servies normalement) ne tient plus compte des refus de `/robots.txt` et des fichiers de découverte standard (`/.well-known/gpc.json`, `/ads.txt`, `/llms.txt`...) encore présents dans `blocked-probes.log`, comme `--investigate`.

Verdicts de `--investigate` :

| Verdict | Quand |
|---|---|
| NE PAS BANNIR / LEVER LE BANNISSEMENT | adresse protégée (liste blanche, lieu protégé), moteur de recherche vérifié, compte Odoo connecté, nœud d'un CDN |
| BANNIR / GARDER LE BANNISSEMENT | signe fort (fichiers sensibles, erreurs en masse, faux moteur de recherche, capteur catch-all) ou score au seuil avec un signe d'hostilité |
| LAISSER À FAIL2BAN | signe fort, mais score sous le seuil : fail2ban suffit |
| REFUSER LE ROBOT PAR SON NOM | aucun signe d'hostilité, mais le robot se nomme dans son User-Agent et n'est pas encore dans `bot_blocker.conf` |
| LEVER LE BANNISSEMENT | adresse bannie sans signe d'hostilité |
| AUCUNE ACTION | rien à signaler |

La durée d'un bannissement dépend de la **provenance** de l'adresse : hébergeur ou nuage 30 jours, fournisseur d'accès 90 jours, inconnue 365 jours, sortie de VPN, de Tor ou d'un relais 7 jours (adresse partagée par plusieurs personnes). Ces valeurs se règlent avec `--ban-days-hosting`, `--ban-days-isp`, `--ban-days-other` et `--ban-days-vpn` (0 = sans expiration). Dans un terminal, sans `--ban-days` ni `--yes`, `--ban IP` demande le nombre de jours après la confirmation et propose la valeur par défaut de la provenance (Entrée l'accepte).

**Vitesse (2.196).** `--investigate`, `--ban`, `--unban-check` et `--unban-recommended` lisent chaque journal une seule fois, plusieurs fichiers en même temps, avec `apps/nginx-log-scan` (Rust, exécutable statique pour x86_64, rien à installer). Il ne fait qu'extraire des lignes et des comptes : le score et le verdict restent dans `nginx-log-audit.sh`. Sur un autre processeur, ou s'il échoue, `awk` lit les journaux : plus lent, même résultat. `NGINX_TOOLS_JOBS=N` : fichiers lus en même temps (défaut : le nombre de processeurs, 4 au plus). `NGINX_TOOLS_LOG_SCAN=off` : toujours `awk`. Recompiler après un changement des sources : `apps/nginx-log-scan/build.sh` (exige `cargo` et `gcc`).

### Bannissement partagé entre serveurs

`--ban IP --yes --shared-evidence SERVEUR:N/7 [--ban-until DATE]` applique ici un bannissement décidé sur un autre serveur (c'est ce qu'utilise `pve-ban-sync.py`). Aucune enquête n'est faite, car les journaux de ce serveur ne connaissent pas l'adresse. La liste blanche, les CDN, le seuil et l'échéance sont vérifiés ici ; un refus est écrit dans `gate-refusals.tsv`. `--unban-check` et `--unban-recommended` laissent ces bannissements de côté : ils sont levés par leur échéance, par leur serveur d'origine ou par `--unban`.

## Options avancées (root ou rôle sudo)

> **Rôle `rlq-ban`** : `sudo rlq-role-run.sh ban IP RAISON`, `sudo rlq-role-run.sh unban IP RAISON`, `sudo rlq-role-run.sh investigate IP`, `sudo rlq-role-run.sh ban-history`. Sans ce rôle : root.

```bash
sudo nginx-log-audit.sh --ban 203.0.113.7 --reason "scanner de fichiers .env"
sudo nginx-log-audit.sh --ban 203.0.113.7 --ban-days 30 --reason "test"   # durée de ce bannissement seulement
sudo nginx-log-audit.sh --unban 203.0.113.7 --reason "vérifié : navigation normale"
sudo nginx-log-audit.sh --unban-expired          # lève les bannissements dont l'échéance est passée (aperçu, puis confirmation)
sudo nginx-log-audit.sh --unban-recommended        # liste les adresses bannies que l'enquête recommande de lever
nginx-log-audit.sh --export-bans > bans.txt      # exporter les bannissements manuels
sudo nginx-log-audit.sh --import-bans bans.txt   # importer (aperçu, puis confirmation)
```

- `--reason TEXTE` est enregistré dans le journal des bannissements. Sans `--reason` et avec `--yes`, la justification est notée « automatique ».
- `--unban IP` lève **tous** les bannissements de l'adresse : la règle du pare-feu, chaque jail fail2ban qui la tient, et la liste CrowdSec (l'adresse est aussi retirée de la liste de synchronisation, sinon elle serait rebloquée).
- `--unban-expired` est lancé chaque jour à 4 h 23 par `/etc/cron.d/nginx-log-audit-expiry` (journal : `/var/log/nginx-log-audit-expiry.log`).
- Revue quotidienne des bannissements manuels, en root :

```
0 7 * * * root /opt/rlq-admin-tools/nginx-log-audit.sh prod --unban-check --no-prompt
```

### Notes pour les administrateurs

- Les refus produits par nos règles nginx sont journalisés dans `blocked-probes.log`, pas dans les journaux des sites. Les enquêtes les lisent aussi : sinon une adresse bannie semblerait n'avoir fait aucune requête.
- Les adresses des comptes Odoo ne sont pas accusées à tort : une session Odoo ne note pas l'adresse IP, donc la liste des comptes actifs n'est affichée que si l'adresse a demandé une page de session.
- Le pays affiché est celui du serveur du réseau, pas celui de la personne : il n'est pas un critère.

## Exemples d'utilisation

### Scénario 1 : enquête après une attaque sur le site

1. Voir ce qui s'est passé pendant les 24 dernières heures, sans proposer de bannissement :
   ```bash
   nginx-log-audit.sh prod --last 24 --no-prompt
   ```
2. Repérer les adresses qui reviennent dans les sections « attaques » ou « fichiers sensibles », par exemple `203.0.113.7`.
3. Enquêter sur l'adresse (tout l'historique, propriétaire du bloc, VPN ou Tor) :
   ```bash
   nginx-log-audit.sh --investigate 203.0.113.7
   ```
   Si l'enquête montre des comptes Odoo connectés depuis cette adresse, enquêter sur le compte avec `web-monitor.py --investigate-user` (voir [web-monitor.py](04-web-monitor.md)).
4. Relire les preuves avant de décider :
   ```bash
   nginx-log-audit.sh --evidence 203.0.113.7
   ```
5. Si le verdict est « BANNIR », bannir avec une justification écrite, qui restera dans le journal (rôle `rlq-ban` ou root) :
   ```bash
   sudo nginx-log-audit.sh --ban 203.0.113.7 --reason "scanner de fichiers .env"
   ```

### Scénario 2 : une personne légitime est bloquée

Une adresse bannie signale qu'elle n'accède plus au site. Retrouver l'historique, puis lever seulement si le verdict le permet :

```bash
nginx-log-audit.sh --investigate 198.51.100.4
sudo nginx-log-audit.sh --unban 198.51.100.4 --reason "vérifié : navigation normale d'un membre"
```

### Scénario 3 : qui a banni quoi, et quand

```bash
sudo nginx-log-audit.sh --ban-history
```

## Guide par profil

### Utilisateur normal (sans root)

**À quoi ça sert** : savoir qui frappe le site, quelles pages sont demandées, et si une adresse se comporte mal. Le rapport ne bannit jamais rien.

**Pas à pas** :

1. Voir les dernières 24 heures sans question :
   ```bash
   nginx-log-audit.sh prod --last 24 --no-prompt
   ```
2. Repérer les adresses qui reviennent dans les sections « attaques » ou « fichiers sensibles ».
3. Enquêter sur une adresse, en lecture seule :
   ```bash
   nginx-log-audit.sh --investigate 203.0.113.7
   ```
   Le verdict en fin d'enquête indique l'action recommandée : « BANNIR », « LAISSER À FAIL2BAN », « AUCUNE ACTION », etc.
4. Si le verdict est « BANNIR », écrivez à l'administrateur (ou à un bénévole avec le rôle `rlq-ban`) : l'adresse, le verdict, et ce que vous avez vu.

**Comment lire un score** : une adresse reçoit des indices (fichiers sensibles demandés, formulaires envoyés en rafale, identités de robots qui changent...). Un indice seul ne prouve rien ; c'est leur accumulation qui compte. Le seuil est 3 par défaut.

### Administrateur Odoo (root ou rôle `rlq-ban`)

**Bannir** :

```bash
sudo nginx-log-audit.sh --ban 203.0.113.7 --reason "scanner de fichiers .env"
```

La justification est obligatoire en pratique : elle reste dans le journal des bannissements et permet d'expliquer la décision plus tard. Avec `--ban-days 30`, la durée est fixée pour ce bannissement seulement.

**Lever un bannissement** :

```bash
sudo nginx-log-audit.sh --unban 203.0.113.7 --reason "vérifié : navigation normale d'un membre"
```

Un `--unban` lève **toutes** les règles qui tiennent l'adresse : pare-feu, jails fail2ban et liste CrowdSec. Sans l'exception de la liste CrowdSec, la prochaine synchronisation la rebloquerait.

**Surveillance automatique** : ajouter la revue quotidienne des bannissements manuels dans `/etc/cron.d/` (voir la page) et vérifier que `/var/log/nginx-log-audit-expiry.log` reste vide d'erreurs.

**Garde-fous à connaître** :

- Une adresse de CDN (Cloudflare, Akamai, Fastly) n'est jamais bannie sans signature d'attaque claire : nginx voit le relais, pas le visiteur.
- Les adresses de la liste blanche ne sont jamais proposées.
- Les bannissements automatiques passent par la porte du score. Un refus, une interruption ou un échec du contrôle est noté dans `gate-refusals.tsv`.
- **Nœud d'un CDN (2.203)** : une adresse de Cloudflare (plages publiées), ou dont le propriétaire (RDAP) ou le nom DNS confirmé désigne un CDN, n'est jamais bannie automatiquement, quel que soit son score : plusieurs visiteurs la partagent. Le refus est noté. Une personne peut décider autrement : `--ban IP --reason TEXTE`, puis taper BANNIR. Exception : les serveurs loués d'Akamai (Linode), qui ne sont pas des nœuds de CDN.
- **Balayage par l'adresse IP du serveur (2.208)** : le capteur catch-all donne un point ; un deuxième à partir de 3 requêtes de fichiers sensibles, un troisième à partir de 50 fichiers sensibles différents. Un tel balayage atteint donc le seuil, même sans aucune requête au site. Une adresse qui se trompe de nom ou demande une icône reste sous le seuil.
- **Robot lent (2.216)** : au moins 20 requêtes de fichiers sensibles refusées, sur au moins 6 heures différentes, donnent deux points, même si le robot demande toujours le même fichier. `--investigate IP` montre aussi ses requêtes au capteur catch-all : période, adresses demandées, codes, User-Agents et rythme par heure.
- **Refus répété (2.204)** : une adresse refusée depuis moins de 10 minutes n'est pas enquêtée de nouveau tant que ses requêtes n'ont pas doublé et qu'aucune injection SQL n'est apparue. Ce refus est noté aussi, et l'adresse quitte la jail après 2 minutes au lieu de 5 secondes (`nginx-hardening.sh` 2.185, à lancer avec `--update`).
- **Verrous (2.205)** : `--unban-check` et `--unban-recommended` ont leur propre verrou. Une question laissée sans réponse n'arrête plus le rapport horaire.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
Usage : nginx-log-audit.sh [dev|lab|prod] [OPTION]...
Rapport des journaux nginx : robots, refus, attaques, enquêtes sur les IP suspectes, bannissements.

Arguments :
  dev | lab | prod             environnement (journal du site) ; défaut : celui du profil détecté

Options (par ordre alphabétique) :
  --account-form-posts N       envois des formulaires de compte (mot de passe oublié, inscription) d'une adresse à partir desquels l'indice est un signe fort (défaut : 5)
  --anonymize                  anonymise ce qui est affiché (adresses IP, courriels, identifiants, jetons) par des pseudonymes stables ; clé ANONYMIZE
  --app NAME                   application derrière nginx (profil apps/NAME.conf : odoo, bbb…) ; détectée par défaut
  --ban IP                     bannir IP au pare-feu (preuves affichées, justification et confirmation demandées)
  --ban-days N                 avec --ban : durée de CE bannissement en jours, quelle que soit la provenance (0 : sans expiration)
  --ban-days-hosting N         durée d'un bannissement d'une adresse d'hébergeur ou de nuage, en jours (défaut : 30 ; 0 : sans expiration)
  --ban-days-isp N             durée d'un bannissement d'une adresse de fournisseur d'accès, en jours (défaut : 90 ; 0 : sans expiration)
  --ban-days-other N           durée d'un bannissement d'une adresse de provenance inconnue, en jours (défaut : 365 ; 0 : sans expiration)
  --ban-days-vpn N             durée d'un bannissement d'une sortie de VPN, de Tor ou d'un relais, en jours (défaut : 7 ; 0 : sans expiration)
  --ban-history                journal des bannissements et levées, manuels et automatiques (fail2ban) : date, heure, justification, origine (lecture seule)
  --ban-sqli                   bannir les adresses ayant envoyé une injection SQL dans le journal d'accès (liste et confirmation demandées, sauf --yes)
  --ban-threshold N            nombre d'indices à partir duquel le bannissement est proposé (défaut : 3)
  --ban-until DATE             avec --shared-evidence : échéance exacte du bannissement (AAAA-MM-JJ HH:MM)
  --bloc-env-min N             nombre d'adresses du même bloc /24 qui demandent des fichiers .env à partir duquel le bloc est jugé hostile (défaut : 3)
  --bot-exempt IP              exempter IP du SEUL refus par User-Agent (bot_blocker.conf) pendant --bot-exempt-days jours : une personne vérifiée (confirmation, sauf --yes)
  --bot-exempt-days N          durée d'une exemption en jours (défaut : 30 ; 0 : sans fin) ; clé BOT_EXEMPT_DAYS
  --cache-hours N              avec --unban-check et --unban-recommended : réutiliser le résultat de la table des moins de N heures, de cette machine et de cet environnement, sauf une levée et sauf un résultat sans rapport complet (défaut : 24 ; 0 : jamais)
  --changelog                  affiche le journal des modifications
  --compare [FICHIER]          compare les dernières 24 h avec les 24 h précédentes (codes, blocages, IP, chemins) et écrit le rapport dans FICHIER (mode 600) ; lecture seule
  -c, --config FILE            fichier de configuration à lire SEUL (sinon : /etc/default/nginx-log-audit.conf, puis ~/.nginx-log-audit.conf ;
                               clés : APP, BAN_THRESHOLD, BLOC_ENV_MIN, LANGUAGE, NO_PROMPT, PAGE_BURST, PARALLEL_THRESHOLD, SCRIPT_SWEEP, THEME, UA_ROTATION_THRESHOLD, VERBOSE)
  --config-merge               réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut en gardant ses valeurs (copie FICHIER.bak-AAAAMMJJ-HHMMSS), puis quitte
  --details                    avec --stats : détail de chaque indicateur
  --evidence IP                preuves pour ou contre le bannissement d'une IP et verdict, sans rien demander ni bannir (lecture seule)
  --export-bans [FILE]         exporter les bannissements manuels (sortie standard par défaut)
  --facet-sweep N              combinaisons de filtres d'une liste (/event?tags=[..], /blog/tag/a,b) d'une adresse à partir desquelles l'indice est retenu (défaut : 60)
  --fail2ban                   état des jails et historique des bannissements de fail2ban
  --format                     format du tableau de --table : text (défaut) ou csv
  -h, --help                   affiche cette aide et quitte
  --import-bans FILE|-         importer des bannissements (- : entrée standard) ; aperçu, puis confirmation
  --history-active                       analyser tout le fichier actif (et non seulement le nouveau depuis le dernier passage)
  --history-all                   analyser tout l'historique, rotations comprises
  --investigate IP [IP...]     enquête complète (tout l'historique, propriétaire du bloc, VPN ou Tor), puis verdict et recommandation ; plusieurs IP : synthèse
                               et les comptes Odoo actifs pendant ses requêtes (base PostgreSQL, lecture seule)
  --ip ADDRESS                 limiter le rapport à une adresse
  --lang LANG                  langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --last HOURS                 limiter toutes les sections aux HOURS dernières heures
  --menu                       menu interactif des opérations courantes (dialog si installé ; terminal requis)
  --min-score                  avec --table : seulement les adresses dont le pointage est au moins N
  --no-lookup                  avec --ban-sqli : aucune requête DNS ni RDAP (propriétaire, pays) ; seuls les journaux sont lus
  --no-prompt                  ne pas proposer de bannir en fin de rapport
  --no-verify-bots             le rapport ne vérifie pas les robots refusés en 403 (section [1 bis]) ; clé VERIFY_BOTS=no
  --page-burst N               pages distinctes en 10 s à partir desquelles l'indice « rafale » est retenu
  --parallel-threshold N        requêtes dynamiques d'une même IP dans la même seconde à partir desquelles la section [11] les signale (défaut : 5)
  --reason TEXT                avec --ban ou --unban : justification enregistrée dans le journal des bannissements
  --refresh                    avec --unban-check et --unban-recommended : refaire toutes les enquêtes, sans utiliser la table
  --repair-bans                vérifier que chaque bannissement bloque vraiment (ordre des règles ufw, bannissements de fail2ban sans règle de pare-feu) et corriger après confirmation (--yes : sans question) ; code 3 s'il reste à corriger
  --report-err                 afficher à la fin un rapport d'erreurs à copier-coller (programme, version, serveur,
  --reverse                    avec --table : inverser l'ordre du tri
                               échecs, avertissements) ; désactive couleurs et questions interactives
  --script-sweep N             fichiers de script (.php, .asp, .jsp, .cgi) distincts et non servis à partir desquels l'indice « balayage de scripts » est retenu (défaut : 10)
  --shared-evidence SRV:N/7    avec --ban et --yes : preuve établie sur un autre serveur (pve-ban-sync.py) ; liste blanche et CDN vérifiés ici
  --sort                       avec --table : tri par score, date, ip ou verdict (défaut : score)
  --stats                      statistiques du trafic (codes, IP, User-Agents, appareils des visiteurs)
  --table                      tableau des résultats par adresse IP (base SQLite : aucune enquête, aucun journal lu)
  --theme N                    thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (THEME dans la configuration)
  --ua-rotation-threshold N    identités de robots différentes pour l'indice « double identité »
  --unban IP                   lever TOUS les bannissements de IP : pare-feu, jails fail2ban, liste CrowdSec (justification demandée)
  --unban-cdn                  lever les bannissements des adresses Cloudflare (aperçu, puis confirmation)
  --unban-check                réévaluer chaque bannissement manuel (levée proposée si injustifié)
  --unban-expired              lever les bannissements manuels dont l'échéance est passée (aperçu, puis confirmation ; lancé chaque jour par cron)
  --unban-recommended          lister les IP bannies que --investigate recommande de lever (même verdict que --investigate), et proposer de les débannir (ancien nom : --unban-low-score)
  -v, --verbose                affiche chaque commande lancée
  --verdict                    avec --table : seulement les adresses de ce verdict (ex. BANNIR)
  --verify-bots                les adresses refusées en 403 par la règle des User-Agent sont-elles vraiment des robots ? (équipe, compte Odoo, navigation
                               normale, nom DNS vérifié des moteurs) ; exemption proposée pour une personne ; tout le journal actif, ou --last HOURS
  --version                    affiche la version et quitte
  --yes                        avec --ban ou --unban : sans question (justification : --reason, sinon automatique)
```
<!-- AIDE:FIN -->
