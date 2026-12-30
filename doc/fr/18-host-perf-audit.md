# host-perf-audit.py - ce qui limite les performances d'un hôte Proxmox

À lancer **sur l'hôte Proxmox** (dans un conteneur, les vrais disques ne sont pas visibles). Le programme mesure pendant une durée choisie, d'une minute à une journée entière, puis donne un verdict par ressource, la réponse à la question « des disques SSD sont-ils justifiés ? » et les réglages à changer.

> **Droits** : root (rôle `rlq-admin-all`). En utilisateur ordinaire, le rapport est incomplet : ZFS, SMART et les invités ne sont pas lisibles.

## Sommaire

- [Pour commencer](#pour-commencer)
- [Ce qui est mesuré](#ce-qui-est-mesuré)
- [Des disques SSD sont-ils justifiés ?](#des-disques-ssd-sont-ils-justifiés)
- [Réglages](#réglages)
- [Santé, invités et alertes](#santé-invités-et-alertes)
- [Options avancées](#options-avancées)
- [Guide par profil](#guide-par-profil)
- [Toutes les options](#toutes-les-options)

## Pour commencer

```bash
sudo host-perf-audit.py                                   # une minute, un échantillon toutes les 5 secondes
sudo host-perf-audit.py --duration 4h                     # les heures chargées : un échantillon toutes les 60 secondes
sudo host-perf-audit.py --duration 24h --csv /root/perf.csv   # une journée entière, un fichier pour tableur
sudo host-perf-audit.py --health --inside                 # vérification rapide, sans mesure
```

## Ce qui est mesuré

- **Processeur** : occupation, attente des entrées-sorties, temps pris par un autre hyperviseur (steal), charge.
- **Mémoire** : mémoire disponible, swap, attente de la mémoire, ARC de ZFS.
- **Disques** : pour chaque disque (HDD, SSD ou NVMe) : temps occupé, opérations et Mo par seconde, attente par lecture et par écriture, état SMART quand `smartctl` est installé.
- **ZFS** : pour chaque pool, espace utilisé, fragmentation, état, scrub en cours, périphériques spéciaux, propriétés des datasets.
- **Réseau** : reçu et envoyé par interface, erreurs et pertes.
- **Invités** : pour chaque conteneur et VM en marche : processeur, mémoire, disque, à l'intérieur de l'invité.

Le programme est léger : il lit quelques petits fichiers, baisse sa propre priorité, et les commandes ne tournent qu'une fois. **Ctrl-C** pendant la mesure l'arrête et donne quand même le rapport sur les échantillons déjà pris.

## Des disques SSD sont-ils justifiés ?

- **Oui** quand les HDD sont un goulot mesuré : des tâches attendent le disque une bonne partie du temps, ou un disque est occupé plus de 85 % du temps avec des opérations lentes. Le rapport propose d'abord les étapes les moins chères : un ARC plus grand, un SSD spécial en miroir, un SSD de journal (SLOG) pour les écritures synchrones de PostgreSQL, puis des SSD pour le pool de l'invité le plus actif.
- **Pas encore** quand les disques ne ralentissent qu'aux pointes : mesurer sur une journée entière, sauvegardes comprises.
- **Non** quand les disques ne sont pas la limite : une lenteur au premier chargement après un redémarrage vient souvent du cache froid, pas du type de disque.

## Réglages

Chaque suggestion a une priorité (haute, moyenne, faible). Les réglages **sans risque et réversibles** sont proposés une par une avec `--apply` : `compression=lz4` et `atime=off` d'un dataset ZFS, `zfs_arc_max`, `vm.swappiness`. Les conseils matériels et les options des disques des VM sont expliqués, jamais modifiés : ils demandent une décision et un redémarrage de la VM.

## Santé, invités et alertes

- **`--health`** : compteurs SMART comparés à l'exécution précédente, état des pools ZFS, RAID, messages du noyau, espace, sauvegardes. Code de sortie 0 (rien), 1 (à surveiller) ou 2 (problème).
- **`--inside`** : regarde dans chaque invité en lecture seule : conteneurs Docker qui redémarrent en boucle, services en échec, journaux qui débordent, disques pleins.
- **`--install-timer`** : la même vérification chaque heure, avec une alerte par courriel quand il y a du nouveau.

## Options avancées

```bash
sudo host-perf-audit.py --apply                           # rapport, puis les réglages sans risque, un par un
sudo host-perf-audit.py --export-ai                       # rapport et état brut dans un fichier Markdown, mots de passe masqués
sudo host-perf-audit.py --install-timer
sudo host-perf-audit.py --guest-run --guests 101,104,105  # lance nginx-hardening.sh --update dans chaque invité, après confirmation
sudo host-perf-audit.py --guest-sync --guest-run --guests 101,104,105   # copie la suite dans chaque invité, puis la lance
```

- Les commandes **modifiantes** (`[modif.]` dans le rapport) ne sont lancées qu'après un « y », en root, dans un terminal.
- `--guest-sync` copie le dossier de la suite dans `/opt/rlq-admin-tools` de chaque invité ; l'ancienne copie reste en `/opt/rlq-admin-tools.previous`.

## Guide par profil

### Utilisateur normal (sans root)

**À quoi ça sert** : comprendre pourquoi le serveur ralentit, et si l'achat de disques SSD est justifié, avant de dépenser. Le programme tourne sur l'hôte Proxmox et ne peut pas être utilisé sans root. Votre rôle : savoir le lancer, lire le verdict et poser les bonnes questions.

**Ce que vous pouvez faire** :

- Demander à l'administrateur un rapport sur une durée représentative (une journée complète, sauvegardes comprises).
- Lire la section « Des disques SSD sont-ils justifiés ? » du rapport : elle indique si les disques sont vraiment le goulot.
- Noter la date et l'heure de la lenteur ressentie, pour la comparer avec la mesure.

### Administrateur Odoo (root)

**Choisir la durée de mesure** :

```bash
sudo host-perf-audit.py                                   # une minute : un instantané
sudo host-perf-audit.py --duration 4h                     # heures chargées : un échantillon par minute
sudo host-perf-audit.py --duration 24h --csv /root/perf.csv   # une journée complète, tableur
```

Une mesure courte ne montre pas les pointes. Pour trancher une question matérielle, mesurez une journée entière.

**Vérification rapide sans mesure** : `sudo host-perf-audit.py --health --inside`. Son code de sortie vaut 0 (rien), 1 (à surveiller) ou 2 (problème), ce qui le rend utilisable dans un script. Avec `--notify`, une erreur du programme lui-même donne 3 : le service horaire accepte 0, 1 et 2, et n'est en échec que pour une vraie panne.

**Appliquer les réglages sans risque** :

```bash
sudo host-perf-audit.py --apply
```

Chaque réglage est proposé un par un (par exemple `compression=lz4` ou `atime=off` sur un dataset ZFS, la taille maximale de l'ARC, `vm.swappiness`). Les conseils matériels et les réglages des disques des VM ne sont jamais appliqués automatiquement : ils demandent une décision et un redémarrage de la VM.

**Surveillance continue** : `sudo host-perf-audit.py --install-timer` lance la vérification chaque heure, avec une alerte par courriel quand il y a du nouveau.

**Les commandes qui modifient un invité** (`--guest-run`, `--guest-sync`) demandent une confirmation explicite. Ne les lancez qu'après avoir lu le rapport, et seulement sur les invités listés.

**Lecture de l'ARC et du SLOG** : un SLOG (SSD de journal) n'accélère que les écritures synchrones, comme celles de PostgreSQL. Le rapport l'indique seulement si la mesure le justifie.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
usage : host-perf-audit.py [--anonymize] [--apply] [--changelog] [-c FILE] [--config-merge]
                          [--csv FILE] [--duration TIME] [--export-ai [FILE]]
                          [--guest-command CMD] [--guest-run] [--guest-sync] [--guests IDS]
                          [--health] [-h] [--inside] [--install-timer] [--interval SECONDS]
                          [--io-latency [MS]] [--lang LANG] [--menu] [--no-collect] [--no-guests]
                          [--notify] [--report-err] [--sync-git MODE] [--sync-source FOLDER]
                          [--theme N] [--top N] [--uninstall-timer] [-v] [--version] [--yes]

Ce qui limite les performances d'un hôte Proxmox (ou de tout serveur Linux) : processeur, mémoire,
disques, réseau, ZFS, invités — mesuré sur une durée choisie, avec un verdict, la réponse à « des
disques SSD sont-ils justifiés ? » et les réglages à changer.

options :
  --anonymize           Anonymise ce qui est affiché (adresses IP, courriels, identifiants,
                        jetons) par des pseudonymes stables ; clé ANONYMIZE
  --apply               Après le rapport, appliquer les réglages SANS RISQUE un par un avec
                        confirmation (compression / atime / recordsize d'un dataset ZFS, maximum
                        de l'ARC, vm.swappiness) ; --yes : sans question
  --changelog           Affiche le journal des modifications
  -c, --config FILE     Fichier de configuration à lire SEUL (sinon : /etc/default/host-perf-
                        audit.conf, puis le fichier personnel .host-perf-audit.conf ; options en
                        MAJUSCULES : CSV, DURATION, EXPORT_AI, GUEST_COMMAND, GUESTS, INSIDE,
                        INTERVAL, LANGUAGE, NO_GUESTS, SYNC_GIT, SYNC_SOURCE, TOP, VERBOSE)
  --config-merge        Rewrite the configuration file from the NEW default configuration (example
                        sur the current language), keeping the values set dans the file read until
                        now; the old file is copied first to FICHIER.bak-YYYYMMDD-HHMMSS (avec -c:
                        that file only). Then exit
  --csv FILE            Écrire aussi chaque échantillon dans ce fichier CSV (une ligne par
                        intervalle : CPU, attentes, mémoire, ARC, chaque disque)
  --duration TIME       Durée de la mesure : 90 (secondes), 10m, 4h, 1h30m… (défaut : 60 secondes)
  --export-ai [FILE]    Écrire aussi le rapport et l'état brut de l'hôte (pools, datasets,
                        instantanés, disques, invités, sauvegardes, tâches, avertissements du
                        noyau) dans un fichier Markdown sans couleurs, à envoyer pour vérification
                        (FICHIER par défaut : export-ai-HÔTE-AAAAMMJJ-HHMMSS.md dans
                        /var/lib/host-perf-audit, mode 600 ; mots de passe et clés masqués)
  --guest-command CMD   Avec --guest-run : la commande à lancer dans les invités (défaut :
                        /opt/rlq-admin-tools/nginx-hardening.sh --update)
  --guest-run           Lancer une commande (--guest-command, par défaut nginx-hardening.sh
                        --update) dans les invités de --guests, l'un après l'autre : son programme
                        est d'abord vérifié dans chacun, le lancement est confirmé (--yes : sans
                        la question), chaque sortie est gardée avec un report.md à envoyer
  --guest-sync          Copier le dossier de la suite (le dossier de ce programme, ou --sync-
                        source) dans /opt/rlq-admin-tools des invités de --guests, après
                        confirmation (--yes : sans la question) ; l'ancienne copie reste en
                        /opt/rlq-admin-tools.previous. Avec --guest-run : la copie d'abord
  --guests IDS          Avec --guest-run : les conteneurs et VM, par numéro (101,105,433) ou « all
                        » (tous ceux en marche) ; clé GUESTS de la configuration
  --health              Vérification rapide sans mesure : compteurs SMART de chaque disque
                        (comparés à l'exécution précédente), pools ZFS, RAID, messages du noyau,
                        espace, sauvegardes, services d'alerte ; avec --inside, l'intérieur de
                        chaque invité. Code de sortie 0 (rien), 1 (à surveiller), 2 (problème)
  -h, --help            show this help message et exit
  --inside              Regarder aussi DANS chaque invité en marche, en lecture seule (pct exec
                        pour un conteneur, l'agent invité QEMU pour une VM) : conteneurs qui
                        redémarrent en boucle, services en échec, journal, disques pleins,
                        processus qui écrivent le plus (10 secondes par invité)
  --install-timer       Installer un minuteur systemd qui lance --health --inside --notify chaque
                        heure (root), puis quitter
  --interval SECONDS    Secondes entre deux échantillons (défaut : 5 jusqu'à 2 minutes de mesure,
                        15 jusqu'à 30 minutes, 60 au-delà)
  --io-latency [MS]     Tracer aussi QUI attend les disques : les processus et les invités
                        (comptabilité des délais du noyau), les opérations ZFS plus lentes que MS
                        millisecondes, fichier par fichier (zfsslower de bpfcc-tools), et les
                        attentes de ZFS de chaque intervalle (défaut : 20 ms ; root)
  --lang LANG           Langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --menu                menu interactif des opérations courantes (dialog si installé ; terminal
                        requis)
  --no-collect          Seulement lister les commandes à la fin : ne pas lancer celles en lecture
                        seule et ne pas proposer les changements
  --no-guests           Ne pas mesurer chaque conteneur / VM (cgroups)
  --notify              Avec --health : envoyer les constats par courriel et au journal système
                        quand il y a du nouveau (rappel après 24 heures ; un message au retour à
                        la normale)
  --report-err          Afficher à la fin un rapport d'erreurs à copier-coller (programme,
                        version, serveur, échecs, avertissements)
  --sync-git MODE       Avec --guest-sync : où le dossier .git est copié : all, containers (défaut
                        : une VM reçoit la copie en morceaux par son agent, .git la rend plusieurs
                        fois plus longue) ou none ; clé SYNC_GIT
  --sync-source FOLDER  Avec --guest-sync : la copie de rlq-admin-tools à envoyer (défaut : le
                        dossier de ce programme) ; clé SYNC_SOURCE
  --theme N             Thème de couleurs : 0 = les couleurs du terminal (défaut) ; 1 = fond
                        sombre ; 2 = fond clair ; 3 = fond sombre, contraste élevé ; 4 = fond
                        clair, contraste élevé (THEME dans le fichier de configuration ou dans
                        app-default.conf)
  --top N               Nombre d'invités affichés, les plus actifs sur les disques d'abord (défaut
                        : 8)
  --uninstall-timer     Retirer le minuteur de --install-timer, puis quitter
  -v, --verbose         Affiche chaque commande lancée
  --version             affiche la version et quitte
  --yes                 Avec --apply ou --guest-run : sans question
```
<!-- AIDE:FIN -->
