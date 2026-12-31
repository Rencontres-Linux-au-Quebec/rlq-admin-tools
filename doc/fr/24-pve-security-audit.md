# pve-security-audit.py - audit de sécurité et de mises à jour d'un serveur Proxmox

À lancer **sur l'hôte Proxmox, en root**. Il audite l'hôte, chaque conteneur LXC en marche et chaque machine virtuelle KVM en marche, puis indique pour chaque machine si ses mises à jour doivent être planifiées : **MISE À JOUR RECOMMANDÉE** ou **SYSTÈMES À JOUR**.

```bash
pve-security-audit.py                  # audit complet : rapport à l'écran et dans REPORT_DIR
pve-security-audit.py --quiet          # pour cron : le verdict global et le chemin du rapport
pve-security-audit.py --only 101       # seulement le conteneur 101 (option répétable)
pve-security-audit.py --format json    # le même résultat en JSON, pour un autre programme
pve-security-audit.py --show-config    # fichiers lus et configuration effective
pve-security-audit.py --only 101 --full-upgrade           # conteneur 101 mis à jour (full-upgrade) puis redémarré
pve-security-audit.py --only 430 --clean                  # espace disque de la VM 430 : une question avant chaque suppression
pve-security-audit.py --only 430 --docker-update          # conteneurs Docker de la VM 430 mis à jour, base sauvegardée d'abord
pve-security-audit.py --only 430 --docker-rollback list   # sauvegardes Docker de la VM 430
pve-security-audit.py --only 430 --docker-rollback        # retour arrière de la dernière mise à jour Docker
pve-security-audit.py --only 430 --docker-purge 3         # images de retour arrière : seules les 3 versions les plus récentes sont gardées
```

## Verdict

Chaque machine a son verdict. Il est **MISE À JOUR RECOMMANDÉE** dès qu'une de ces conditions est vraie :

* des mises à jour de sécurité attendent dans APT (la suite du dépôt contient `security`) ;
* un correctif est proposé par APT maintenant (`apt upgrade` l'installerait). Un correctif publié en amont que APT ne propose pas encore est listé à part, pour information, et n'est pas une action ;
* BigBlueButton ou YunoHost est plus ancien que la dernière version publiée sur GitHub.

Sinon, la machine est **SYSTÈMES À JOUR**. Le verdict global est « mise à jour recommandée » dès qu'une machine en a besoin.

| Code de sortie | Signification |
|---|---|
| 0 | toutes les machines auditées sont à jour |
| 1 | au moins une mise à jour est recommandée |
| 2 | au moins une cible est injoignable (ou une erreur d'usage de la ligne de commande) |
| 3 | configuration invalide |

## Ce qui est audité

* **Cibles.** L'hôte (en local), chaque conteneur LXC **en marche** (`pct list`, puis `pct exec`), chaque machine virtuelle KVM **en marche** (`qm list`, puis `qm guest exec` par l'agent invité QEMU, ou SSH si la VM est configurée ainsi). Un invité arrêté est listé comme « non audité » : ce n'est pas une erreur.
* **Système.** Distribution et nom de code lus dans `/etc/os-release` (Debian trixie ou bookworm, Ubuntu jammy...), noyau en cours, et présence d'un redémarrage requis.
* **APT.** `apt-get update` (sauf si `APT_REFRESH=no`), puis une simulation de `apt-get upgrade` : nombre de mises à jour en attente, et combien sont des mises à jour de sécurité.
* **Failles connues.** Les paquets installés sont comparés au **Debian Security Tracker** (Debian) ou à la base **USN d'Ubuntu** (Ubuntu). Une faille corrigeable est signalée « apt upgrade disponible » lorsque APT propose déjà une version au moins aussi récente que le correctif, ou « correctif publié, pas encore proposé par APT » dans le cas contraire. Un ancien paquet qu'aucune source d'APT ne fournit plus (resté après une mise à niveau de la distribution, par exemple `libicu72` de Debian 12 sur Debian 13) ne recevra jamais son correctif : ses failles sont listées à part, « Failles d'anciens paquets, à retirer », avec la commande `apt-get -s purge` qui simule le retrait ; le programme ne retire rien. Les paquets supprimés dont il reste la configuration (`rc` dans `dpkg -l`) ne sont pas comptés. Une faille sans correctif encore publié apparaît dans sa propre liste, « failles ouvertes (pas de correctif) », et n'est pas une action à faire.
  * Debian : une correction est retenue même si le suivi ne donne pas d'urgence (beaucoup de corrections n'en ont pas). Une faille ouverte doit avoir une urgence connue : à partir de `SEVERITY_MIN` (`high` par défaut), et à partir de `low` pour les sources noyau, OpenSSL, OpenSSH, Python, OpenJDK et PHP.
  * Ubuntu : chaque correctif plus récent que la version installée est retenu.
* **Applications.** BigBlueButton et YunoHost sont comparés à leur dernière version publiée sur GitHub (3.0.x pour BigBlueButton, dont la version est lue avec `bbb-conf --version`). Odoo (version lue avec `odoo --version`, ou avec `ODOO_BIN_<VMID>`) et Proxmox (`pveversion`) sont seulement relevés, sans verdict.
* **Services à redémarrer.** Une mise à jour remplace des fichiers que des programmes en cours peuvent encore utiliser. Le programme liste les services et processus qui utilisent encore un fichier remplacé, avec `needrestart`. S'il manque sur une machine Debian ou Ubuntu, il est installé (`NEEDRESTART_INSTALL=yes`, par défaut), réglé d'abord en mode « liste seulement » (`/etc/needrestart/conf.d/50-pve-security-audit.conf`) : APT ne redémarre alors jamais un service tout seul. Un `needrestart` déjà installé n'est pas modifié. Sans `needrestart`, les processus qui mappent un fichier supprimé sont listés, avec leur unité systemd quand ils en ont une. Seuls les services en marche sont listés ; un service inactif démarrera avec le nouveau fichier.
  La colonne « Décision » dit pour chaque ligne si le programme peut la redémarrer. Ne sont **jamais** redémarrés : les sessions et les shells des utilisateurs (zsh, bash, sd-pam : il suffit de se reconnecter), les conteneurs LXC (`lxc-start`, `pve-container@`, `lxcfs` : `pct reboot`), les VM (`kvm`, unités `.scope` : `qm reboot` depuis l'hôte), `dbus` et `systemd-logind` (redémarrage de la machine), les processus sans service systemd, et les services de `RESTART_EXCLUDE`.
  Après le rapport, dans un terminal, le programme demande machine par machine : `o` redémarre tous les services redémarrables, `n` aucun, `c` permet de choisir leurs numéros. Chaque service est redémarré l'un après l'autre (`systemctl restart`), avec son résultat ; la liste est ensuite vérifiée de nouveau. `qemu-guest-agent` (VM par l'agent) ou `ssh` (VM par SSH) est redémarré en dernier, sans attendre, car il porte le lien des commandes. Les redémarrages sont ajoutés à la fin du rapport et dans `REPORT_DIR/pve-security-audit-actions.log`. `--no-restart` (ou `RESTART_PROMPT=no`) ne pose pas la question ; `--yes` redémarre sans question (cron) ; sans terminal et sans `--yes`, rien n'est redémarré. Le programme ne redémarre jamais une machine.
* **Mises à jour de sécurité.** Avec `--apply-security`, les mises à jour de sécurité en attente des machines auditées sont installées (`apt-get install --only-upgrade` sur les seuls noms des mises à jour de sécurité, donc aucun paquet nouveau n'est installé). La machine est ensuite auditée de nouveau : le verdict et le pointage décrivent l'état après la mise à jour. L'hôte Proxmox n'est mis à jour que s'il est nommé avec `--only 0`, et `--only` limite aussi l'audit de l'hôte. Les redémarrages restent manuels. N'ajoute pas cette option au cron sans avoir vérifié un premier lancement sur un invité de test ; `--only` et `EXCLUDE` limitent les cibles.
* **Docker.** Quand Docker tourne sur une machine, les images de ses conteneurs en marche sont listées. Avec `DOCKER_SCAN=yes` (par défaut), chaque image est analysée par **Trivy** : le rapport donne les failles critiques et hautes de chaque image, combien ont un correctif, et les liens des premières. Si Trivy manque et que `TRIVY_INSTALL=yes` (par défaut), il est installé depuis le dépôt APT officiel de Trivy (clé signée), d'abord sur les machines où Docker tourne. La base de vulnérabilités est téléchargée depuis les dépôts de `TRIVY_DB_REPOSITORIES`, essayés tour à tour (mirror.gcr.io, puis ghcr.io, puis public.ecr.aws). Avant d'installer ou de lancer Trivy, l'espace libre de /var/tmp et du cache de Trivy est vérifié : sous `TRIVY_MIN_FREE_MB` (1500 par défaut), l'analyse Docker est sautée avec un avertissement. Une image avec une faille critique ou haute corrigeable compte dans le verdict et dans le pointage : l'action est de mettre à jour l'image et de redéployer le conteneur.
  La base de vulnérabilités de Trivy est téléchargée une seule fois par machine, avant les images. Si ce téléchargement échoue (pas d'accès internet sur la machine, par exemple), la ligne Docker le dit avec le message de Trivy et les images ne sont pas analysées. Quand l'analyse d'une image échoue, le message d'erreur de Trivy est affiché sous l'image.
  Les failles des images sont présentées en colonnes, alignées pour toutes les images d'une machine : gravité, identifiant, paquet, version installée, version corrigée, puis les dates de publication et de modification dans NVD. La colonne Identifiant donne directement la page de chaque faille : NVD pour une CVE, GitHub pour un avis GHSA. La ligne « Failles corrigeables » compte les correctifs APT et, à part, les failles corrigeables des images Docker.
* **Clé Tailscale.** Sur chaque machine où Tailscale est installé (l'hôte compris), la ligne « Clé Tailscale » donne la date d'expiration de la clé, ou « sans expiration ». C'est la même valeur que `tailscale status --json | jq '.Self.KeyExpiry'` (`null` : sans expiration) ; `jq` n'est pas nécessaire, et les autres appareils du réseau ne sont pas lus. Une clé expirée, ou qui expire dans 30 jours ou moins, donne un avertissement et -5 % au pointage.
* **Mises à jour automatiques.** Chaque machine indique si `unattended-upgrades` est activé, s'il redémarre seul (`Automatic-Reboot` et son heure), la dernière exécution automatique et la dernière installation APT de `/var/log/apt/history.log`. Quand un redémarrage est requis, les paquets listés dans `/var/run/reboot-required.pkgs` sont affichés, avec soit l'heure du redémarrage automatique prévu, soit la mention que le redémarrage est manuel. Le programme ne redémarre jamais une machine.
* **MAJ en attente.** Chaque mise à jour APT en attente est listée sous sa machine, avec la version actuelle et la nouvelle ; les mises à jour de sécurité viennent en premier et portent la mention `[sécurité]`.
* **Veille CVE.** La base NVD est interrogée pour chaque mot-clé de `WATCH_KEYWORDS` (noyau Linux, Odoo, BigBlueButton, YunoHost, Python, OpenJDK, PHP, OpenSSL par défaut). Seules les CVE de gravité **haute** ou **critique**, publiées pendant les `WINDOW_DAYS` derniers jours, sont retenues, et seulement si elles touchent un logiciel **installé** sur une machine auditée : la configuration NVD de la CVE (produit CPE et plage de versions) doit correspondre à un produit installé et à sa version installée. Chaque CVE est affichée avec son lien NVD (`https://nvd.nist.gov/vuln/detail/CVE-...`) et les logiciels installés qu'elle touche. Le rapport compte les CVE écartées (sans rapport avec les logiciels installés) et les CVE que NVD n'a pas encore analysées (sans configuration), qui sont à suivre à la main.
* **Dates des CVE.** Chaque CVE du rapport (failles des paquets, exemples des images Docker, veille) est suivie de sa date de publication dans NVD et de sa date de dernière modification, par exemple `(publiée 2026-11-02, modifiée 2026-12-01)`. Une CVE que NVD ne connaît pas encore est marquée « absente de NVD ». Les dates sont gardées 7 jours dans `CACHE_DIR/cve-dates.json` ; au plus `CVE_DATES_MAX` CVE (300 par défaut) sont demandées à NVD par exécution, les autres le seront aux exécutions suivantes. `CVE_DATES=no` désactive ces requêtes.
* **Score CVSS.** Chaque faille listée (paquets, images Docker, veille) porte son score CVSS de base sur 10 et sa gravité NVD (colonnes « CVSS /10 » et « Gravité ») : 9,0 à 10 critique, 7,0 à 8,9 haute, 4,0 à 6,9 moyenne, moins de 4 faible. Le score vient de NVD (CVSS 3.1, sinon 3.0, sinon 2), gardé avec les dates dans `CACHE_DIR/cve-dates.json` ; pour les images Docker, Trivy le donne directement. Une faille sans score connu affiche « - ».
* **Services à redémarrer.** Les services et processus qui utilisent encore un fichier remplacé par une mise à jour sont présentés en tableau : nom, état du service, PID du processus et décision (redémarrable, ou la raison de l'exclusion).
* **Pointage de sécurité.** Chaque machine part de 100 %, et on retire des points (plafonnés par ligne) : 5 par mise à jour de sécurité en attente (plafond 30), 1 par autre mise à jour en attente (plafond 10), 10 par faille que APT peut corriger (plafond 40), 3 par faille d'un ancien paquet ou par correctif publié mais pas encore proposé par APT (plafond 15 pour les deux ensemble), 3 par faille haute ou critique ouverte sans correctif (plafond 15), 15 par application en retard (plafond 15), 5 si un redémarrage est requis (plafond 5). Le pointage global est la moyenne des machines auditées. 100 % signifie qu'il n'y a rien à faire. Un invité arrêté n'a pas de pointage.
  Sur un terminal, chaque pourcentage est en couleur selon sa valeur : 100 % vert gras, 90 à 99 % vert, 75 à 89 % jaune, 50 à 74 % rouge, moins de 50 % rouge sur fond inversé (tableau, machines, Docker et pointage global). Les gravités CRITICAL et HIGH sont aussi en couleur.
* **Pointage des images Docker.** Chaque image analysée par Trivy a son pointage sur 100 : -5 par faille critique corrigeable (au plus -50), -1 par faille haute corrigeable (au plus -30), -2 par faille critique sans correctif (au plus -20), -15 si le conteneur de l'image n'arrive pas à redémarrer (état « Restarting » de Docker, compté une fois par image). Le pointage Docker d'une machine est la moyenne de ses images ; il est affiché dans le tableau à côté du pointage de la machine, avec le détail de chaque image dans la machine. Le pointage global Docker est la moyenne des machines qui ont des images. Le pointage de la machine ne change pas : il retire toujours 5 points par image avec une faille critique ou haute corrigeable.

## Configuration

Les fichiers sont lus dans cet ordre, le dernier l'emporte. Les options de la ligne de commande l'emportent sur tous.

1. `/etc/default/app-default.conf` : fichier commun, seule la clé `LANG` (ou `LANGUAGE`) est utilisée par ce programme.
2. `/etc/default/pve-security-audit.conf` : le fichier du système.
3. `~/.app-default.conf` : le fichier commun personnel.
4. `~/.pve-security-audit.conf` : le fichier personnel (`/root/` pour root).
5. `-c FILE` : ce fichier **seul**, si vous le donnez.

Le programme indique les fichiers lus sur la première ligne de son rapport (« Configuration lue : ... »).

**Les clés importantes, en une ou deux lignes chacune :**

* `MAIL_TO` (destinataire, vide : pas de courriel), `EMAIL_POLICY` (`always`, ou `issues` pour n'envoyer qu'en cas de mise à jour recommandée ou de cible injoignable).
* `SEVERITY_MIN` (`high` par défaut), `WINDOW_DAYS` (90 par défaut, de 1 à 120), `WATCH_KEYWORDS` (séparés par des virgules).
* `APT_REFRESH` (`yes` par défaut : `apt-get update` avant la simulation), `CACHE_TTL_HOURS` (6 par défaut, pour les bases de failles et les réponses de GitHub et de NVD).
* `HTML_ODOO` (`no` par défaut) et `HTML_ODOO_LXC` (conteneur d'Odoo) : page HTML dans Odoo ; `ODOO_HTML_GROUP` (vide : trouvé), `ODOO_HTML_KEEP` (60).
* `EXCLUDE` (VMID exclus de l'audit, séparés par des virgules ou des espaces).
* `NEEDRESTART_INSTALL` (`yes` par défaut), `RESTART_PROMPT` (`yes` : question après le rapport), `RESTART_EXCLUDE` (services jamais redémarrés, en plus des sessions, LXC, VM et dbus).
* `DOCKER_BACKUP_DIR` (`/var/backups/pve-security-audit/docker` sur chaque machine), `DOCKER_AUTO_ROLLBACK` (`yes`), `DOCKER_HEALTH_WAIT` (120 secondes, de 10 à 1800), `DOCKER_PROJECTS` (vide : tous les projets).
* Par invité, avec le VMID à la fin de la clé : `TRANSPORT_<VMID>` (`pct` pour les conteneurs, `agent` pour les VM par défaut, `ssh`, ou `skip`), `SSH_TARGET_<VMID>` (obligatoire avec `ssh`, par exemple `root@bbb.example.org`), `SSH_KEY_<VMID>`, `SSH_PORT_<VMID>`, `ODOO_BIN_<VMID>` (chemin de `odoo-bin` ; par défaut le programme trouve le processus `odoo-bin` en cours, puis la commande `odoo`).

Les secrets ne sont jamais écrits dans le fichier de configuration. `GITHUB_TOKEN_FILE`, `NVD_API_KEY_FILE` et `SMTP_PASSWORD_FILE` désignent des fichiers qui contiennent le jeton, la clé NVD et le mot de passe SMTP. Un jeton GitHub et une clé NVD sont facultatifs, mais ils évitent les limites de requêtes.

Un exemple complet se trouve dans `doc/fr/pve-security-audit.conf.example`.

## Libérer de l'espace disque (--clean)

`--clean` propose, machine par machine et sans faire l'audit, de vider le cache APT, de retirer les dépendances inutilisées, de vider le cache de construction Docker et d'effacer les copies de la base Trivy. Chaque suppression est précédée d'une question avec la taille ; ce qui n'a rien à libérer est seulement signalé. Un terminal est obligatoire, et `--yes` ne remplace pas les réponses. L'hôte Proxmox n'est nettoyé que s'il est nommé avec `--only 0`.

```bash
pve-security-audit.py --clean               # tous les conteneurs et VM en marche
pve-security-audit.py --only 430 --clean    # seulement la VM 430
```

`--clean` ne propose jamais de réduire les journaux systemd, d'effacer des images Docker, des enregistrements ou des sauvegardes.

**Copies de la base Trivy.** L'agent QEMU lance les commandes sans variable `HOME`. Jusqu'à la version 1.64, Trivy mettait alors sa base dans `/var/tmp/trivy` (téléchargement) et dans `/tmp/trivy` (analyses). Depuis la version 1.65, toutes les commandes utilisent le même cache, `/root/.cache/trivy`, et les deux anciens dossiers sont effacés après les analyses (`TRIVY_COPIES_CLEAN=no` pour les garder). Rien n'est effacé pendant que Trivy tourne, et le cache utilisé n'est jamais effacé.

## Mise à jour complète et redémarrage d'un conteneur ou d'une VM

`--full-upgrade` met à jour complètement les conteneurs LXC et les VM nommés avec `--only`, puis les redémarre depuis l'hôte, une machine à la fois et dans l'ordre donné :

```
pve-security-audit.py --only 101 --only 430 --full-upgrade
```

1. Question `[o/N]` pour chaque machine (`--yes` sans terminal).
2. Vérification de l'espace libre de `/` et de `/var/cache/apt` dans la machine (`FULL_UPGRADE_MIN_FREE_MB`, 1000 Mo par défaut) : en dessous, rien n'est changé.
3. `apt-get update`, `apt-get full-upgrade`, puis `apt-get --purge autoremove` (`FULL_UPGRADE_AUTOREMOVE=no` pour ne pas le faire). Les fichiers de configuration modifiés sont gardés. Journal dans la machine : `/var/log/pve-security-audit/full-upgrade-DATE.log`.
4. `pct reboot VMID` ou `qm reboot VMID` depuis l'hôte, puis attente du retour (`FULL_UPGRADE_WAIT`, 600 s par défaut) : la machine doit répondre avec un nouvel identifiant de démarrage. Le programme affiche l'ancien et le nouveau noyau.

La première erreur arrête tout : une machine dont la mise à jour a échoué n'est pas redémarrée, et les machines suivantes ne sont pas touchées. L'hôte Proxmox n'est jamais redémarré (`--only 0` est refusé). Codes de sortie : 0 réussi, 2 usage, 4 espace disque ou machine injoignable, 5 mise à jour échouée, 6 redémarrage échoué ou machine pas revenue.

**Dans un conteneur LXC ou une VM** (pas de `pct` ni de `qm`, détection par `systemd-detect-virt`), `--full-upgrade` demande s'il faut faire la mise à jour complète de ce système (`--only` est ignoré), vérifie l'espace disque, lance les mêmes commandes, puis, si un redémarrage est demandé (`/var/run/reboot-required`), pose une seconde question avant `systemctl reboot`. Il faut être root. Avec `--yes`, la mise à jour se fait sans question, mais le système n'est jamais redémarré sans réponse au terminal.

```
sudo pve-security-audit.py --full-upgrade
```

## Mise à jour des conteneurs Docker

`bbb-install.sh` ne met pas à jour les images Docker : il relance seulement `docker compose up -d`, qui garde les images déjà présentes. `--docker-update` le fait, pour chaque projet Docker Compose des machines auditées (`--only` pour choisir la machine, `DOCKER_PROJECTS` pour choisir les projets) :

1. **Sauvegarde**, dans `DOCKER_BACKUP_DIR/<projet>/<AAAAMMJJ-HHMMSS>/` sur la machine (droits 700) : les fichiers compose et le `.env`, une étiquette `pve-audit-rollback/<projet>-<service>:<horodatage>` sur chaque image en place, une copie complète de chaque base PostgreSQL (`pg_dumpall --clean`), MariaDB ou MySQL en marche, compressée, et un fichier `manifest.tsv`. Une copie de base est vérifiée par sa dernière ligne ; si une copie échoue, la mise à jour du projet est annulée et rien n'est changé.
2. **Téléchargement** des nouvelles images (`docker compose pull`). En cas d'échec, les conteneurs gardent leurs images.
3. **Redéploiement** (`docker compose up -d`), puis attente des conteneurs qui tournaient avant (au plus `DOCKER_HEALTH_WAIT` secondes, 120 par défaut) : chacun doit être en marche, sans état `unhealthy`, deux fois à 15 secondes d'intervalle.
4. Si un conteneur ne repart pas, **retour arrière automatique** (`DOCKER_AUTO_ROLLBACK=yes`, par défaut).

Le rapport dit quelles images ont changé. Une image qui ne change pas est probablement figée à une version dans le fichier docker-compose (par exemple `postgres:14.6-alpine3.17`) : `pull` ne télécharge que la même étiquette. Il faut alors changer l'étiquette dans le fichier (en gardant la même version majeure de PostgreSQL), puis relancer `--docker-update`.

**Retour arrière.** `--docker-rollback` remet la sauvegarde de la dernière mise à jour ; `--docker-rollback AAAAMMJJ-HHMMSS` une sauvegarde précise ; `--docker-rollback list` liste les sauvegardes. L'état actuel est d'abord sauvegardé de la même façon (le retour arrière peut donc lui-même être annulé), puis les images et les fichiers compose sont remis, les autres services arrêtés, les bases restaurées, et `up -d` relance tout (`--pull never`). Les données écrites dans la base depuis la sauvegarde sont perdues : le programme demande confirmation (`--yes` sans terminal).

**Aucune image n'est supprimée** (pas de `docker image prune`) : les anciennes images restent sous `pve-audit-rollback/*` et les sauvegardes restent dans `DOCKER_BACKUP_DIR`. Surveillez l'espace disque (`docker image ls 'pve-audit-rollback/*'`).

**Nettoyage des anciennes versions.** `--docker-purge N` garde, pour chaque projet, les images de retour arrière des N versions les plus récentes (N vaut au moins 1) et efface les étiquettes `pve-audit-rollback/*` des plus anciennes (`docker rmi` de l'étiquette, jamais `-f` : une image encore utilisée par un conteneur reste). Les sauvegardes des bases et des fichiers compose sont gardées. Une version nettoyée est marquée « images effacées » dans `--docker-rollback list`, et le retour arrière vers elle est refusé. Le programme demande confirmation (`--yes` sans terminal).

Les conteneurs hors Docker Compose (par exemple `bbb-soffice` de BigBlueButton) sont seulement signalés. Toutes les opérations sont écrites dans `REPORT_DIR/pve-security-audit-actions.log`. Un Ctrl+C demande confirmation ; si l'opération est interrompue, le programme donne la commande de retour arrière.

## Planification avec cron

Le programme est conçu pour une tâche cron en root. `--quiet` n'affiche qu'une ligne (verdict et chemin du rapport) ; le rapport complet est conservé dans `REPORT_DIR` :

```bash
# chaque lundi à 6 h 37 (heure locale), le rapport est écrit dans /var/log/pve-security-audit
37 6 * * 1 root /usr/local/sbin/pve-security-audit.py --quiet >> /var/log/pve-security-audit/cron.log 2>&1
```

Pour recevoir le rapport par courriel, renseignez `MAIL_TO` et `EMAIL_POLICY=issues` : seules les exécutions qui demandent une action enverront un message.

## Rapport dans Odoo (--html-odoo)

```bash
pve-security-audit.py --html-odoo --html-odoo-lxc 101     # audit, puis page HTML dans le conteneur LXC 101
```

`--html-odoo` écrit aussi le résultat en page HTML dans le conteneur LXC d'Odoo, dont le numéro est donné par `--html-odoo-lxc N` (ou `HTML_ODOO_LXC=N`). La page va dans `/var/lib/pve-security-audit-report/` **du conteneur**, sous le nom `pve-security-audit-HOTE-AAAAMMJJ-HHMMSS.html`. Le module `rlq_update_report` (dépôt rlq-odoo-addons) l'affiche dans Odoo : menu **RLQ > Mise à jour**, réservé aux administrateurs.

* La page contient le verdict, un tableau d'une ligne par machine, puis le rapport complet en couleur, section par section. Elle ne charge rien d'Internet ; son seul script est celui qui la déchiffre (voir « Mot de passe » plus bas).
* Le dossier appartient à root avec le groupe du compte qui fait tourner Odoo (mode 750, fichiers 640) : Odoo lit les pages, il ne peut pas les changer. Le groupe est trouvé par le processus d'Odoo ; `ODOO_HTML_GROUP` le fixe.
* Les `ODOO_HTML_KEEP` dernières pages (60 par défaut) de chaque hôte Proxmox sont gardées.
* `--html-odoo-lxc N` active `--html-odoo`. Avec `HTML_ODOO=yes` et `HTML_ODOO_LXC=N` dans la configuration, chaque audit (cron compris) écrit la page.
* Si le conteneur est arrêté ou si la copie échoue, le rapport donne un avertissement ; l'audit et son code de sortie ne changent pas.
* La page montre l'état au moment de l'audit : les services redémarrés ensuite, après la question, n'y sont pas. Les opérations sans audit (`--full-upgrade`, `--bbb-update`, `--docker-rollback list`) n'écrivent pas de page.

**Mot de passe.** Les pages sont chiffrées sur l'hôte Proxmox (AES-256-GCM, clé dérivée du mot de passe par PBKDF2-SHA256) et déchiffrées par le navigateur. Odoo ne reçoit ni le rapport en clair, ni le mot de passe : seuls la date, le nom de l'hôte et la version du programme restent lisibles.

* Au premier `--html-odoo` dans un terminal, le programme demande de choisir le mot de passe (12 caractères au moins, avec minuscule, majuscule, chiffre et caractère spécial). `--html-odoo-password` le change ensuite. **Le créer avant de lancer l'audit par cron** : sans mot de passe, la page n'est pas écrite et le rapport donne un avertissement.
* Il est gardé dans `/etc/pve-security-audit/html-odoo.password` sur l'hôte Proxmox (clé `ODOO_HTML_PASSWORD_FILE`, lisible par root seulement).
* Dans Odoo, il est demandé à l'ouverture du premier rapport, puis retenu en mémoire jusqu'au rechargement ou à la fermeture de l'onglet. Il faut ouvrir Odoo en HTTPS.
* Un changement de mot de passe ne touche que les prochaines pages : les pages déjà écrites s'ouvrent avec l'ancien.
* Limite : un attaquant qui contrôle entièrement Odoo pourrait modifier la page et capter le mot de passe quand quelqu'un le tape.
* `ODOO_HTML_PROTECT=no` écrit des pages en clair.

## Rapports et cache

* Un rapport texte par exécution dans `REPORT_DIR` (`/var/log/pve-security-audit` par défaut), nommé `pve-security-audit-AAAAMMJJ-HHMMSS.txt`. `--no-report` n'en écrit aucun, `--report-dir` change le dossier.
* Les bases téléchargées et les réponses de GitHub et de NVD sont gardées dans `CACHE_DIR` pendant `CACHE_TTL_HOURS`. `--offline` n'utilise que ce qui est déjà dans le cache.

## Limites à connaître

* **Dépôt d'abonnement Proxmox.** Sans abonnement, `apt-get update` sur l'hôte échoue avec une erreur d'autorisation pour le dépôt `pve-enterprise`. L'avertissement apparaît dans le rapport, et les mises à jour de Proxmox lui-même sont alors incomplètes. Utilisez le dépôt `pve-no-subscription` si vous n'avez pas d'abonnement.
* **Agent invité.** Une VM ne peut être auditée par l'agent QEMU (`agent`) que si cet agent est installé et en marche dans la VM. Sinon, utilisez `TRANSPORT_<VMID>=ssh`.
* **Docker.** Seules les images des conteneurs **en marche** sont analysées, 40 au plus par machine. Trivy a besoin d'un accès internet sur la machine pour sa base de vulnérabilités (téléchargée au premier lancement). Une analyse d'images prend des minutes et de l'espace disque ; le programme ne garde pas les résultats Trivy en cache.
* **NVD et versions.** La correspondance NVD compare les versions sur leurs premiers nombres pointés (`3.5.4-1+deb13u1` est lu `3.5.4`) : un schéma de numérotation rare peut donc être trop large ou manquer. Une CVE que NVD n'a pas encore analysée n'a pas de configuration et n'est pas listée.
* **Debian et les dates.** Le Debian Security Tracker ne publie pas de date pour chaque CVE. Ses constats sont comparés à la version installée : une vieille faille encore ouverte est donc signalée. La fenêtre `WINDOW_DAYS` ne s'applique qu'à la veille NVD.
* **Limites de requêtes.** Sans clé NVD, NVD n'accepte que peu de requêtes par 30 secondes ; le programme attend entre ses requêtes, donc une exécution avec beaucoup de mots-clés prend plus de temps.
* **Première exécution et dates des CVE.** Sans clé NVD, une requête toutes les 6,5 secondes : 300 CVE prennent environ 30 minutes la première fois. Avec une clé (`NVD_API_KEY_FILE`), environ 4 minutes. Les exécutions suivantes réutilisent le cache.
* **Agent invité QEMU.** `qm guest exec` reçoit le délai de chaque commande (`--timeout`) : sans cela, une commande longue (analyse Trivy, `apt-get update`) était coupée après 30 secondes et lue comme un échec (code 1). Une commande encore en cours à la fin du délai est signalée comme erreur.

## Options

<!-- AIDE:DEBUT -->
```text
Audit de sécurité et de mises à jour : hôte Proxmox, conteneurs LXC, VM KVM / Security and update
audit: Proxmox host, LXC containers, KVM virtual machines

Options:
  --apply-security      Installe les mises à jour de sécurité en attente sur les cibles auditées
                        (apt-get install --only-upgrade) ; l'hôte Proxmox n'est mis à jour que
                        s'il est nommé avec --only 0 ; ne redémarre aucun service ni machine /
                        Install the pending security updates on the audited targets (apt-get
                        install --only-upgrade); the Proxmox host is upgraded only when named with
                        --only 0; restarts no service and no machine
  --apply-updates       Installe toutes les mises à jour en attente qui ne demandent pas de
                        redémarrage de l'hôte (le noyau, ZFS, systemd, dbus, udev, grub et le
                        microcode sont laissés de côté et signalés) ; l'hôte Proxmox n'est mis à
                        jour que s'il est nommé avec --only 0 ; ne redémarre aucun service ni
                        machine / Install all the pending upgrades that need no reboot of the host
                        (the kernel, ZFS, systemd, dbus, udev, grub and the microcode are left out
                        and reported); the Proxmox host is upgraded only when named with --only 0;
                        restarts no service and no machine
  --bbb-update          Mise à jour complète de BigBlueButton d'une VM (--only VMID) : sauvegarde
                        (bases Docker, fichiers compose, /etc/bigbluebutton et /etc/nginx), puis
                        bbb-install.sh avec les valeurs BBB_* de la configuration, puis nginx-
                        hardening.sh --update et bbb-conf --check ; demande confirmation (--yes
                        sans terminal) / Complete BigBlueButton update of one VM (--only VMID):
                        backup (Docker databases, compose files, /etc/bigbluebutton and
                        /etc/nginx), then bbb-install.sh with the BBB_* values of the
                        configuration, then nginx-hardening.sh --update and bbb-conf --check; asks
                        for confirmation (--yes without terminal)
  --changelog           Affiche la section du journal des versions de ce programme, puis quitte /
                        Show this program's section of the change log, then exit
  --clean               Propose de libérer de l'espace disque sur les conteneurs et VM en marche
                        (ou --only VMID), sans faire l'audit : cache APT, dépendances inutilisées,
                        cache de construction Docker, copies de la base Trivy ; une question avant
                        chaque suppression, terminal obligatoire ; l'hôte Proxmox seulement avec
                        --only 0 / Offer to free disk space on the running containers and VMs (or
                        --only VMID), without the audit: APT cache, unused dependencies, Docker
                        build cache, copies of the Trivy database; one question before each
                        removal, terminal required; the Proxmox host only with --only 0
  -c, --config FILE     Fichier de configuration unique à lire (remplace les deux fichiers de la
                        règle) / Single configuration file to read (replaces the two standard
                        files)
  --config-merge        Réécrit le fichier de configuration d'après la NOUVELLE configuration par
                        défaut en gardant ses valeurs (copie FICHIER.bak-AAAAMMJJ-HHMMSS), puis
                        quitte / Rewrites the configuration file from the NEW default
                        configuration, keeping its values (copy FILE.bak-YYYYMMDD-HHMMSS), then
                        exits
  --docker-purge N      Efface les images de retour arrière (pve-audit-rollback/*) des anciennes
                        versions de chaque projet Docker Compose et garde les N plus récentes (N
                        >= 1) ; les sauvegardes des bases et des fichiers compose sont gardées ;
                        demande confirmation (--yes sans terminal) / Delete the rollback images
                        (pve-audit-rollback/*) of the old versions of each Docker Compose project
                        and keep the N most recent (N >= 1); the backups of the databases and
                        compose files are kept; asks for confirmation (--yes without terminal)
  --docker-rollback [STAMP]
                        Retour arrière des projets Docker Compose vers la sauvegarde STAMP
                        (AAAAMMJJ-HHMMSS ; sans valeur : la dernière mise à jour ; « list » :
                        liste les sauvegardes) : l'état actuel est sauvegardé, puis images,
                        fichiers compose et base de données sont restaurés ; demande confirmation
                        (--yes sans terminal) / Roll the Docker Compose projects back to the
                        backup STAMP (YYYYMMDD-HHMMSS; no value: the last update; "list": list the
                        backups): the current state is saved, then images, compose files and
                        database are restored; asks for confirmation (--yes without terminal)
  --docker-update       Met à jour les conteneurs Docker Compose des cibles (pull puis up -d)
                        après une sauvegarde de leurs bases de données (PostgreSQL, MariaDB,
                        MySQL), de leurs fichiers compose et des images en place ; retour arrière
                        automatique si un conteneur ne repart pas ; aucune image supprimée /
                        Update the Docker Compose containers of the targets (pull then up -d)
                        after a backup of their databases (PostgreSQL, MariaDB, MySQL), of their
                        compose files and of the current images; automatic rollback when a
                        container does not start again; no image deleted
  --format {text,json}  Format de la sortie sur stdout / Output format on stdout
  --full-upgrade        Mise à jour complète (apt-get full-upgrade, puis autoremove) des
                        conteneurs LXC et VM nommés avec --only VMID, puis redémarrage de chacun
                        depuis l'hôte (pct reboot ou qm reboot) et attente de son retour ; une
                        machine à la fois, arrêt à la première erreur ; jamais l'hôte ; vérifie
                        l'espace disque avant ; demande confirmation (--yes sans terminal). Lancé
                        dans un conteneur LXC ou une VM : demande de faire la mise à jour complète
                        de ce système (sans --only), puis propose le redémarrage s'il est demandé
                        / Complete upgrade (apt-get full-upgrade, then autoremove) of the LXC
                        containers and VMs named with --only VMID, then reboot of each from the
                        host (pct reboot or qm reboot) and wait until it is back; one machine at a
                        time, stops at the first error; never the host; checks the disk space
                        first; asks for confirmation (--yes without terminal). Run inside an LXC
                        container or a VM: asks to upgrade this system (no --only), then offers
                        the reboot when one is required
  -h, --help            Affiche cette aide / Show this help
  --html-odoo           Écrit aussi le résultat en page HTML dans le conteneur LXC d'Odoo (--html-
                        odoo-lxc N), dossier /var/lib/pve-security-audit-report : menu RLQ > Mise
                        à jour d'Odoo, module rlq_update_report (clé HTML_ODOO) / Also write the
                        result as an HTML page in the LXC container of Odoo (--html-odoo-lxc N),
                        folder /var/lib/pve-security-audit-report: menu RLQ > Update of Odoo,
                        module rlq_update_report (key HTML_ODOO)
  --html-odoo-lxc N     Numéro (VMID) du conteneur LXC d'Odoo qui reçoit la page ; active --html-
                        odoo (clé HTML_ODOO_LXC) / Number (VMID) of the LXC container of Odoo that
                        receives the page; turns --html-odoo on (key HTML_ODOO_LXC)
  --html-odoo-password  Crée ou change le mot de passe demandé pour ouvrir les pages HTML (--html-
                        odoo), puis quitte ; terminal requis (clé ODOO_HTML_PASSWORD_FILE) / Set
                        or change the password asked to open the HTML pages (--html-odoo), then
                        exit; terminal required (key ODOO_HTML_PASSWORD_FILE)
  --lang, --language LANG
                        Langue des messages : fr, en ou both (--language : ancien nom, toujours
                        accepté) / Message language: fr, en or both (--language: former name,
                        still accepted)
  --menu                Menu interactif des opérations courantes (dialog si installé ; terminal
                        requis) / Interactive menu of the common operations (dialog if installed;
                        terminal required)
  --no-apt-refresh      Ne pas exécuter apt-get update (clé APT_REFRESH) / Do not run apt-get
                        update (key APT_REFRESH)
  --no-email            Ne pas envoyer de courriel / Do not send email
  --no-report           Ne pas écrire de fichier rapport / Do not write a report file
  --no-restart          Ne pas proposer de redémarrer les services (clé RESTART_PROMPT) / Do not
                        offer to restart the services (key RESTART_PROMPT)
  --offline             Utiliser uniquement le cache, sans téléchargement / Use the cache only,
                        without download
  --only VMID           Limiter l'audit à ce VMID (répétable ou liste séparée par des virgules) /
                        Audit only this VMID (repeatable or comma-separated list)
  --quiet               Sortie minimale pour cron : verdict et chemin du rapport / Minimal output
                        for cron: verdict and report path
  --report-dir DIR      Dossier des rapports (clé REPORT_DIR) / Report directory (key REPORT_DIR)
  --report-err          rapport d'erreurs à copier-coller à la fin de l'exécution
                        (apps/_rapport.py) / Error report to copy and paste at the end of the run
                        (apps/_rapport.py)
  --show-config         Affiche les fichiers lus et la configuration effective / Show the files
                        read and the effective configuration
  --theme N             Thème de couleurs : 0 = les couleurs du terminal (défaut) ; 1 = fond
                        sombre ; 2 = fond clair ; 3 = fond sombre, contraste élevé ; 4 = fond
                        clair, contraste élevé (THEME dans la configuration ou dans app-
                        default.conf) / Color theme: 0 = the colors of the terminal (default); 1 =
                        dark background; 2 = light background; 3 = dark background, high contrast;
                        4 = light background, high contrast (THEME in the configuration or in app-
                        default.conf)
  -v, --verbose         Affiche chaque commande externe lancée et chaque requête web (sur la
                        sortie d'erreur) / Show each external command run and each web request (on
                        the error output)
  --version             Affiche la version / Show the version
  --window-days N       Fenêtre de veille CVE en jours, 1 à 120 (clé WINDOW_DAYS) / CVE watch
                        window in days, 1 to 120 (key WINDOW_DAYS)
  --yes                 Répond oui aux questions : redémarre les services redémarrables, fait le
                        retour arrière Docker et efface les anciennes images Docker (--docker-
                        purge) sans demander (cron) / Answer yes to the questions: restart the
                        services that can be restarted, do the Docker rollback and delete the old
                        Docker images (--docker-purge) without asking (cron)

Codes de sortie : 0 à jour, 1 mise à jour recommandée, 2 cible injoignable ou usage, 3
configuration invalide. / Exit codes: 0 up to date, 1 update recommended, 2 unreachable target or
usage error, 3 invalid configuration.
```
<!-- AIDE:FIN -->
