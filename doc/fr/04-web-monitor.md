# web-monitor.py - surveillance, sommaires et corrections en une question

Lance les outils de la suite selon un horaire, **n'alerte que s'il faut agir**, et produit un sommaire numéroté du trafic et de la sécurité. C'est le programme par lequel commencer sur un nouveau serveur, et celui à mettre sur une minuterie.

> **Droits** : un utilisateur ordinaire peut lire le sommaire, la liste des utilisateurs, l'état et le contrôle des bannissements (les résultats sont alors incomplets). Installer la minuterie, appliquer des corrections, bannir un compte Odoo demandent root (rôle `rlq-admin-all`, réservé à l'administrateur).

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Ce que fait un passage](#ce-que-fait-un-passage)
- [Options avancées (root)](#options-avancées-root)
- [Utilisateurs connectés suspects](#utilisateurs-connectés-suspects)
- [Historique des alertes](#historique-des-alertes)
- [Exemples d'utilisation](#exemples-dutilisation)
- [Guide par profil](#guide-par-profil)
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

```bash
web-monitor.py --status                          # état de la minuterie, dernier passage, dernière alerte
web-monitor.py --summary --days 7                # sommaire de 7 jours : trafic, blocages, attaques, erreurs
web-monitor.py --list-users --table --sort last --reverse   # identifiants Odoo (ou participants BigBlueButton) avec leur trafic
web-monitor.py --dry-run                         # lance les outils et affiche la décision, sans courriel ni modification
web-monitor.py --unban-check                     # réévalue les bannissements manuels (lecture)
web-monitor.py --alert-history --days 30         # historique des alertes, bannissements et levées
```

### Les options les plus utiles

| Option | À quoi elle sert |
|---|---|
| `--summary --days N` | sommaire chiffré : trafic, blocages, attaques, erreurs, faits marquants |
| `--hourly --days N` | visiteurs et requêtes par heure de la journée, heures les plus calmes |
| `--list-users --table` | tableau des connexions Odoo, avec pages lues et écrites, Mo reçus et envoyés |
| `--list-users --table --sort last` | sur BigBlueButton : participants, le plus récent en premier, avec l'heure, temps passé en réunion, dernières visites (entrée, sortie, durée), puis comparaison des journaux avec les comptes de Greenlight (root) |
| `--list-users --group NOM` | seulement les membres d'un groupe Odoo |
| `--alert-history --days N` | historique des alertes (30 jours par défaut) |
| `--suspect-users` | comptes Odoo connectés dont l'activité est suspecte |
| `--status` | état de la minuterie |

## Ce que fait un passage

1. Lance `nginx-log-audit.sh`, `app-health-check.py` et `app-log-check.py`, puis vérifie les bannissements, les minuteries et le courriel.
2. Décide si quelque chose demande de l'attention. Si oui, envoie une alerte par courriel (relais configuré par `nginx-hardening.sh --update --mail-setup`) et mémorise les adresses recommandées.
3. Dans un terminal, propose de bannir les adresses recommandées une par une (`--no-prompt` pour l'éviter) et d'ouvrir le rapport complet dans `less` (`--no-pager` pour l'éviter).

Sur BigBlueButton, chaque passage de la minuterie garde aussi les visites aux réunions (nom tapé, entrée, sortie) pendant 180 jours dans `/var/lib/web-monitor/bbb-visits.tsv`, lisible par root seulement : BigBlueButton efface ses propres journaux après environ 14 jours.

Les recommandations sont vérifiées : le programme cherche la **vraie cause** (par exemple une règle nginx manquante, et non un bloc `server` qui n'inclut pas le fragment), puis propose la correction.

## Options avancées (root)

> **Rôle** : aucun rôle de bénévole ne couvre ces commandes à ce jour : root (rôle `rlq-admin-all`).

```bash
sudo web-monitor.py --install-timer --interval-hours 1   # minuterie systemd, un passage par heure (1 à 24)
sudo web-monitor.py --uninstall-timer                    # retire la minuterie
sudo web-monitor.py --apply                              # fait les corrections recommandées, une question par correction
sudo web-monitor.py --apply --yes                        # idem, sans questions
sudo web-monitor.py --ban-recommended                    # bannit les adresses recommandées, une par une, avec leur enquête
```

- Les corrections de `--apply` peuvent être des bannissements, un rechargement de nginx, `nginx-hardening.sh --update` ou la réparation d'une minuterie.
- Chaque décision automatique est gardée : les bannissements dans le journal de `nginx-log-audit.sh`, les refus de la porte dans `gate-refusals.tsv`, les alertes dans `alert-history.tsv`.

## Utilisateurs connectés suspects

Le sommaire contient une section **Activité suspecte d'utilisateurs connectés** : chaque compte reçoit un score fait d'indices qui ont chacun une explication innocente. Seule leur somme mérite l'attention.

| Indice | Points |
|---|---|
| URL malveillantes demandées (fichiers sensibles, injections, PHP...) | 3 |
| rafale de pages (15 pages distinctes ou plus en 10 s), outil de script dans le User-Agent, accès refusés, formulaires soumis en masse, adresse partagée par plusieurs comptes, adresse bannie, courriel jetable | 2 chacun |
| connexions échouées, réinitialisations du mot de passe, 6 adresses ou plus, beaucoup d'erreurs 4xx, nouveau compte (moins de 7 jours), domaine du courriel mal écrit | 1 chacun |

2 à 3 points = *à surveiller* ; 4 points et plus = *suspect*. Les comptes surveillés sont toujours listés.

```bash
web-monitor.py --suspect-users                      # la liste, puis une enquête sur chacun
web-monitor.py --investigate-user user@example.org  # enquête sur un compte : fiche, toutes ses adresses, activité, courriel
web-monitor.py --watch-odoo-user user@example.org   # toujours listé, marqué [surveillé] dans app-log-live.py
sudo web-monitor.py --ban-odoo-user user@example.org     # archive le compte et bannit ses adresses (après confirmation)
sudo web-monitor.py --unban-odoo-user user@example.org   # rétablit le compte et débannit ses adresses
```

- **Enquête** : fiche du compte dans Odoo, chaque adresse utilisée (examinée comme `nginx-log-audit.sh --investigate`), les autres comptes vus sur ces adresses, l'activité sur tout l'historique conservé, le courriel (syntaxe, domaine jetable). Les recherches sur Internet (StopForumSpam, Gravatar, recherche Web) envoient l'adresse à des tiers : elles ne se font qu'après un oui, ou avec `--internet`.
- **Bannissement** : le compte est archivé (plus de connexion, sessions terminées) et les adresses utilisées par *aucun autre compte* sont bannies. Les comptes internes et l'administrateur ne sont jamais archivés.

## Historique des alertes

`web-monitor.py --alert-history --days 30` montre, de la plus ancienne à la plus récente :

- les **alertes** de chaque passage, qu'un courriel soit parti ou non ;
- les **problèmes vus en direct** par `app-log-live.py` (attaques, arrêts d'Odoo, nginx, PostgreSQL, erreurs) ;
- les **bannissements et levées**, manuels et automatiques ; un bannissement automatique a pour justification « fail2ban `<prison>` » ;
- les **bannissements automatiques refusés** par la porte de `nginx-log-audit.sh` (score insuffisant ou adresse protégée).

Depuis la version 2.113, les adresses IP sont alignées dans leur propre colonne : date, nature, IP, événement. Quand une alerte vise plusieurs adresses, chacune a sa ligne.

## Exemples d'utilisation

### Scénario 1 : mise en place sur un serveur

```bash
sudo web-monitor.py --install-timer --interval-hours 1
web-monitor.py --status
```

### Scénario 2 : un compte Odoo semble avoir été utilisé de façon anormale

1. Lister les comptes suspects, classés par score :
   ```bash
   web-monitor.py --suspect-users
   ```
2. Enquêter sur le compte :
   ```bash
   web-monitor.py --investigate-user user@example.org
   ```
   Le programme demande avant de chercher le courriel sur Internet.
3. Si le doute persiste sans preuve suffisante, surveiller sans agir :
   ```bash
   web-monitor.py --watch-odoo-user user@example.org
   ```
4. Si les preuves sont claires, archiver le compte et bannir ses adresses (root) :
   ```bash
   sudo web-monitor.py --ban-odoo-user user@example.org
   ```
   Pour annuler : `sudo web-monitor.py --unban-odoo-user user@example.org`.

### Scénario 3 : le sommaire du lundi matin

```bash
web-monitor.py --summary --days 7
web-monitor.py --hourly --days 14     # à quelles heures placer une maintenance
```

## Guide par profil

### Utilisateur normal (sans root)

**À quoi ça sert** : c'est le tableau de bord de la suite. Il lance les autres outils, décide si quelque chose mérite l'attention, et vous donne un sommaire lisible du trafic et de la sécurité. Vous pouvez tout lire sans rien modifier.

**Pas à pas** :

1. Savoir si la surveillance tourne :
   ```bash
   web-monitor.py --status
   ```
2. Lire le sommaire de la semaine :
   ```bash
   web-monitor.py --summary --days 7
   ```
3. Voir qui se connecte à Odoo et à quel point :
   ```bash
   web-monitor.py --list-users --table --sort last --reverse
   ```
4. Repérer les heures calmes, idéales pour une maintenance :
   ```bash
   web-monitor.py --hourly --days 14
   ```
5. Consulter les alertes passées :
   ```bash
   web-monitor.py --alert-history --days 30
   ```

**Ce qui n'est pas à faire** : bannir depuis un compte sans rôle. Si une alerte demande une action, transmettez-la à l'administrateur.

### Administrateur Odoo (root)

**Mise en place** sur un nouveau serveur :

```bash
sudo web-monitor.py --install-timer --interval-hours 1
web-monitor.py --status
```

Un passage a lieu toutes les heures. Chaque décision automatique est gardée : bannissements dans le journal de `nginx-log-audit.sh`, refus de la porte dans `gate-refusals.tsv`, alertes dans `alert-history.tsv`.

**Corrections recommandées** :

```bash
web-monitor.py --dry-run          # ce qui serait fait, sans rien modifier
sudo web-monitor.py --apply       # une question par correction
```

**Comptes Odoo suspects** : le sommaire classe chaque compte avec un score d'indices (URL malveillantes, rafales, adresses partagées...). Un score de 2 ou 3 est « à surveiller », 4 ou plus « suspect ». Un indice seul n'est jamais une preuve.

```bash
web-monitor.py --suspect-users
web-monitor.py --investigate-user user@example.org
sudo web-monitor.py --ban-odoo-user user@example.org    # archive le compte, bannit ses adresses non partagées
sudo web-monitor.py --unban-odoo-user user@example.org  # annule
```

**Attention** : l'enquête interroge des services tiers (StopForumSpam, Gravatar, recherche Web). Elle le fait seulement après votre accord, ou avec `--internet`. Ne l'activez pas sans raison : l'adresse du compte serait communiquée à ces services.

**Ne jamais archiver les comptes internes ni l'administrateur** : le programme les protège, mais vérifiez la liste avant de confirmer.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
usage : web-monitor.py [--alert-history] [--anonymize] [--app NAME] [--apply]
                      [--ban-odoo-user LOGIN] [--ban-recommended] [--changelog] [-c FILE]
                      [--config-merge] [--csv FILE] [--days N] [--details] [--dry-run]
                      [--group NAME] [-h] [--hourly] [--install-timer] [--internet]
                      [--interval-hours N] [--investigate-user LOGIN] [--lang LANG] [--list-users]
                      [--menu] [--no-pager] [--no-prompt] [--repeat-header] [--report-err]
                      [--reverse] [--run] [--save-recommended] [--sort KEY] [--stats] [--status]
                      [--summary] [--suspect-users] [--table] [--table-fields FIELDS] [--theme N]
                      [--unban-check] [--unban-odoo-user LOGIN] [--uninstall-timer]
                      [--unwatch-odoo-user LOGIN] [-v] [--version] [--watch-odoo-user LOGIN]
                      [--yes]

Surveillance automatique nginx + Odoo : lance les outils du projet, alerte seulement si une action
est nécessaire.

options :
  --alert-history       Historique des alertes : alertes des passages, bannissements et levées
                        (manuels et automatiques), bannissements automatiques refusés par la porte
                        (--days N, 30 par défaut)
  --anonymize           Anonymise ce qui est affiché (adresses IP, courriels, identifiants,
                        jetons) par des pseudonymes stables ; clé ANONYMIZE
  --app NAME            Application derrière nginx (profil apps/NAME.conf : odoo, bbb…) — détectée
                        automatiquement par défaut
  --apply               Sommaire, puis le programme fait lui-même les corrections recommandées
                        (bannissements, rechargement de nginx, nginx-hardening.sh --update,
                        timer…) : une question par correction, --yes sans question
  --ban-odoo-user LOGIN
                        Bannir un compte Odoo après enquête : compte archivé (plus de connexion,
                        sessions terminées), adresses IP utilisées par aucun autre compte bannies
                        au pare-feu ; avec confirmation (--yes : sans)
  --ban-recommended     Bannit les IP recommandées par le dernier passage, UNE PAR UNE sur un
                        terminal, chacune avec sa propre enquête (pas de --yes, pas de lot)
  --changelog           Affiche le journal des modifications
  -c, --config FILE     Fichier de configuration à lire SEUL (sinon : /etc/default/web-
                        monitor.conf, puis le fichier personnel .web-monitor.conf ; options en
                        MAJUSCULES : APP, DAYS, DETAILS, INTERVAL_HOURS, LANGUAGE, NO_PAGER,
                        NO_PROMPT, REVERSE, SORT, TABLE)
  --config-merge        Rewrite the configuration fichier from the NEW default configuration
                        (example of the current language), keeping the values set in the fichier
                        read until now; the old fichier is copied first to FILE.bak-YYYYMMDD-
                        HHMMSS (with -c: that fichier only). Then exit
  --csv FILE            Avec --list-users : écrire aussi toutes les valeurs, jamais coupées, dans
                        un fichier CSV (séparateur « ; », virgule décimale en français : Excel
                        l'ouvre directement ; - = sortie standard)
  --days N              Avec --summary, --hourly ou --list-users : limiter aux N derniers jours (1
                        à 366 ; sommaire : 30 par défaut)
  --details             Avec --list-users : ajouter le trafic de chaque compte (plus long à
                        calculer)
  --dry-run             Lance les outils et affiche la décision, sans courriel ni modification des
                        positions de lecture
  --group NAME          Avec --list-users : seulement les membres de ce groupe Odoo (nom exact,
                        sinon une partie du nom ; accents et majuscules ignorés)
  -h, --help            affiche cette aide et quitte
  --hourly              Visiteurs, pages vues et requêtes par heure de la journée : moyenne des
                        jours passés (--days N, 30 par défaut) et aujourd'hui ; heures les plus
                        chargées et les plus calmes
  --install-timer       Installe et active le timer systemd
  --internet            Avec --suspect-users, --investigate-user, --ban-odoo-user : chercher le
                        courriel et les adresses IP sur Internet (StopForumSpam, Gravatar,
                        DuckDuckGo) sans demander — ils sont envoyés à ces services
  --interval-hours N    Avec --install-timer : intervalle en heures, 1 à 24 (défaut : 1)
  --investigate-user LOGIN
                        Enquête sur UN compte Odoo (toutes ses adresses IP, autres comptes sur ces
                        adresses, courriel, Internet avec accord), puis l'offre de le bannir ou de
                        le surveiller
  --lang LANG           Langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --list-users          Lister par ordre alphabétique toutes les connexions à Odoo (ou les
                        participants BigBlueButton)
  --menu                menu interactif des opérations courantes (dialog si installé ; terminal
                        requis)
  --no-pager            Ne pas proposer d'ouvrir le rapport complet dans less en fin de passage
  --no-prompt           Ne pas proposer de bannir les IP recommandées en fin de passage
  --repeat-header       Avec --table : les titres des colonnes aussi au bas du tableau
  --report-err          Afficher à la fin un rapport d'erreurs à copier-coller (programme,
                        version, serveur, échecs, avertissements) ; sans questions de bannissement
                        ni pager
  --reverse             Avec --sort : inverser l'ordre du tri
  --run                 Lance la surveillance (comportement par défaut)
  --save-recommended    Avec --dry-run : enregistre quand même les IP recommandées (utilisé par la
                        touche b d'app-log-live.py)
  --sort KEY            Avec --list-users : ordre de tri — name (défaut), login, uid, ip, created,
                        first, last,left, logins, minutes, type, os, pages, written, received, sent,
                        events, surveys, seen, vpn ; name, login, ip, uid, first, os : croissant ;
                        les autres : décroissant
  --stats               Avec --list-users : statistiques à la fin — membres par groupe et par
                        étiquette, interne / portail, pays, domaines de courriel, systèmes,
                        navigateurs, les 10 comptes les plus actifs (connexions, minutes, pages
                        lues et écrites, Mo, événements, sondages)
  --status              État du timer, dernier passage, dernière alerte
  --summary             Sommaire chiffré (aujourd'hui, J-1, J-2, 7 jours, 30 jours ou --days N) :
                        trafic, blocages et attaques, erreurs, faits marquants, couverture des
                        journaux
  --suspect-users       Comptes Odoo connectés dont l'activité est suspecte (score : rafales,
                        outils, accès refusés, formulaires en masse, URL malveillantes, courriel
                        jetable…) et comptes surveillés, puis enquête sur chacun (toutes ses
                        adresses IP, courriel, Internet) avec l'offre de le bannir ou de le
                        surveiller
  --table               Avec --list-users : tableau numéroté compact, une colonne par champ
                        (--table-fields), chacune aussi étroite que son contenu (titres coupés,
                        sur deux lignes), couleurs pour les connexions d'aujourd'hui et les
                        comptes les plus actifs
  --table-fields FIELDS
                        Avec --table ou --csv : les champs à afficher, dans cet ordre, séparés par
                        des virgules (all : tous les champs) — num,uid,ip,ipseen,name,login,ipcoun
                        try,vpn,created,first,last,left,logins,minutes,type,events,surveys,phone,countr
                        y,city,groups,tags,systems,browsers,read,written,received,sent,email
                        (implique --list-users --table)
  --theme N             Thème de couleurs (2.87) : 0 = les couleurs du terminal (défaut) ; 1 =
                        fond sombre ; 2 = fond clair ; 3 = fond sombre, contraste élevé ; 4 = fond
                        clair, contraste élevé. Chaque couleur est remplacée par la plus proche
                        qui se lit sur ce fond (python3 apps/_theme.py --demo les montre). THEME
                        dans le fichier de configuration ; aussi dans /etc/default/app-
                        default.conf pour tous les programmes
  --unban-check         Réévaluer les bannissements manuels (lance nginx-log-audit.sh --unban-
                        check)
  --unban-odoo-user LOGIN
                        Lever le bannissement d'un compte Odoo : compte rétabli et adresses IP
                        bannies avec lui débannies
  --uninstall-timer     Retire le timer systemd
  --unwatch-odoo-user LOGIN
                        Ne plus surveiller un compte Odoo
  -v, --verbose         Affiche chaque commande lancée
  --version             affiche la version et quitte
  --watch-odoo-user LOGIN
                        Surveiller un compte Odoo : toujours listé dans le sommaire (section
                        ACTIVITÉ SUSPECTE) et marqué dans app-log-live.py
  --yes                 Avec --apply, --ban-odoo-user, --unban-odoo-user : sans question
                        (--suspect-users : chaque compte examiné, aucun banni)
```
<!-- AIDE:FIN -->
