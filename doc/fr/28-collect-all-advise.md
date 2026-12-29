# collect-all-advise.sh - rapport quotidien des programmes et des journaux

Rassemble, sur une journée (ou plus), les rapports des programmes de nginx-tools et les journaux utiles des machines de l'équipe : serveurs Odoo, BigBlueButton et YunoHost (les invités Proxmox dont le nom correspond à `--name`), et, avec `--lxc-logs`, les journaux des conteneurs LXC en marche. Le résultat est un dossier de rapports, et une archive optionnelle.

- **Anonymisé par défaut** : adresses IP, courriels et noms sont remplacés par des pseudonymes. `--no-anonymize` garde les vraies valeurs ; à réserver à un usage interne.
- **Enquête sur les injections SQL** : les preuves d'injection SQL dans chaque conteneur Odoo en marche sont collectées par défaut (`--no-sqli-evidence` pour les omettre). Avec `--sqli-from` ou `--sqli-to`, la période est écrite dans le nom des archives (`collect-all-advise.HOTE.AAAA-MM-JJ.SQLI_2026-10-21_00-00-00__2026-10-30_00-00-00.tar.xz`) ; chaque ligne de verdict porte aussi sa période (`fenetre=`).
- **Rapport des attaques** : dans chaque invité, `attack-daily-report.py --advise` sur `ATTACK_DAYS` jours (30 par défaut) donne les attaques de chaque jour et des recommandations, dans `attack-advise-STAMP.md` (passé par le filtre d'anonymisation de l'invité avec `--anonymize`). Un invité sans ce programme, ou dont la version n'a pas `--advise`, est signalé sans faire échouer la collecte : mettez la suite à jour (`--sync`). `--no-attack-report` pour l'omettre.
- **Mises à jour de sécurité** : vérifiées par défaut (`--no-security` pour les omettre). Les invités dont la suite est en retard sont listés avec la commande à lancer dans chacun (`rlq.sh --fetch`), le développement en premier : rien n'est copié. `--sync` y copie la suite de l'hôte.
- **Planification** : `--install-timer` installe un service et un minuteur systemd quotidiens (root) ; `--uninstall-timer` les retire.

> **Droits** : la collecte demande root (les journaux et les conteneurs). Pour les VM, `--ssh-user` nomme le compte qui a sudo sans mot de passe.

## Sommaire

- [Pour commencer](#pour-commencer)
- [Fenêtre d'analyse](#fenêtre-danalyse)
- [Verdict des preuves d'injection SQL](#verdict-des-preuves-dinjection-sql)
- [Journaux des machines virtuelles et état du système](#journaux-des-machines-virtuelles-et-état-du-système)
- [Sommaire dans Odoo (--html-odoo)](#sommaire-dans-odoo---html-odoo)
- [Copie des archives hors de l'hôte (--offsite-copy)](#copie-des-archives-hors-de-lhôte---offsite-copy)
- [Planification quotidienne](#planification-quotidienne)
- [Toutes les options](#toutes-les-options)

## Pour commencer

```bash
sudo collect-all-advise.sh --days 1 --dest /srv/rapports      # une journée, dans /srv/rapports
sudo collect-all-advise.sh --days 2 --no-archive --dest /tmp/r  # seulement le dossier, pas d'archive
sudo collect-all-advise.sh --help                              # toutes les options
```

## Fenêtre d'analyse

- `--days N` : la fenêtre, de 1 à 366 jours (2 par défaut).
- `--sqli-from` et `--sqli-to` : la fenêtre d'attaque pour les preuves SQL, en heure locale (par défaut, celle de `--days` jusqu'à maintenant).
- `--name REGEX` : seulement les invités dont le nom correspond (`bbb|odoo|yuno` par défaut : BigBlueButton, Odoo et YunoHost ; `.*` pour tous).
- `ATTACK_DAYS` (configuration) : la période du rapport des attaques, de 1 à 366 jours (30 par défaut), indépendante de `--days`.

## Verdict des preuves d'injection SQL

Pour chaque conteneur Odoo en marche, la collecte rassemble le journal d'Odoo (`odoo-journal.txt`), les requêtes d'injection des journaux nginx (`nginx-injections.txt`), la sortie de `odoo-sql-maint.sh` (`odoo-sql-maint.txt`), les arrêts du service et l'historique git, dans l'archive `*.sqli-evidence.tar.xz` (root seulement). Elle en tire un verdict par conteneur : `verdict.txt` dans l'archive, et une ligne par conteneur ajoutée à `HOTE.AAAA-MM-JJ.sqli-verdict.txt` (un fichier par machine et par jour).

Une **requête d'injection** est une ligne nginx de la fenêtre dont la requête contient `UNION SELECT`, `information_schema`, `pg_sleep`, `sleep(`, `benchmark(`, `waitfor delay`, `extractvalue(`, `updatexml(` ou ` OR 1=1` (variable `SQLI_MOTIF` du programme).

Le verdict est `REEL` dès qu'un critère est supérieur à 0, sinon `AUCUN`. Il vaut `NON_VERIFIE` quand `odoo-sql-maint.sh` a échoué (code de sortie différent de 0, par exemple sans `~/.pgpass`) et qu'aucun critère n'est rempli.

| Critère | Ce qui est compté | Compté à part (pas dans le verdict) |
|---|---|---|
| 1 (a) `CRITERE1A` | une ligne de `xss-persistence` (comptes, actions serveur, actions planifiées, clés API, vues) qui contient un motif de script (`<script`, `onerror`, `javascript:`, `<iframe`...) et qui a été créée ou modifiée dans la fenêtre pendant qu'Odoo était en marche | `CRITERE1A_ARRET` : modifiée seulement pendant un arrêt d'Odoo (mise à jour avec `-u`), plus `SQLI_RESTART_MARGIN` secondes |
| 1 (b) `CRITERE1B` | un compte créé dans la fenêtre dont le domaine du courriel n'apparaît dans aucun compte créé avant la fenêtre, **et** créé moins d'une heure avant ou après une requête d'injection | `CRITERE1B_UNCORRELATED` : inscriptions ordinaires, loin de toute requête d'injection. `CRITERE1B_UNVERIFIED=1` : non calculé, la fenêtre commence il y a plus de 90 jours (`odoo-sql-maint.sh` ne liste que les comptes des 90 derniers jours) |
| 2 `CRITERE2` | une erreur PostgreSQL de requête malformée dans le journal d'Odoo (`syntax error at or near`, `unterminated quoted string`, `invalid input syntax`, `UndefinedColumn`, `ProgrammingError`...) à moins de 2 minutes d'une requête d'injection ; une ligne dont l'heure est illisible est comptée | `CRITERE2_UNCORRELATED` : la même erreur loin des requêtes d'injection (module mis à jour avec une colonne manquante). `CRITERE2_TRACEBACKS` : toutes les traces Python, pour information |
| 3 `CRITERE3` | une requête d'injection répondue par un 5xx, ou par un 200 dont la taille ne ressemble à aucune autre réponse 200 du même chemin (écart de plus de 64 octets et de 2 %) | `CRITERE3_STABLE` : réponses 200 de même taille que d'autres réponses du même chemin : la page ignore le paramètre et ne fait que répéter l'URL. `CRITERE3_200` : toutes les réponses 200 |

`REQUETES` donne le nombre de requêtes d'injection de la fenêtre, `ARRETS_ODOO` le nombre d'arrêts du service d'Odoo.

Limites :

- Les critères 1 (b) et 2 ne voient que les attaques dont au moins une requête correspond à `SQLI_MOTIF`. Une attaque qui y échappe n'est vue que par le critère 1 (a).
- Les journaux nginx n'ont ni le contenu des réponses ni leur durée : une injection aveugle (`pg_sleep`) ou une extraction qui ne change pas la taille de la page ne laisse pas de preuve dans ces journaux. Un 200 compté reste un soupçon à vérifier dans `nginx-injections.txt`.
- Une fenêtre longue (`--days 120`) mélange des mois de journaux : préférez une fenêtre de quelques jours autour de l'attaque (`--sqli-from`, `--sqli-to`).
- Avec `--sqli-from` ou `--sqli-to`, la période est transmise à `odoo-sql-maint.sh` (1.17 ou plus récent dans le conteneur) : toutes les vues de la période sont lues, sans la limite de 200. Le verdict ajoute, sans les compter dans un critère, `vues=` (vues créées ou modifiées pendant la période), `vues_script=` (numéros de celles qui contiennent un script, à lire) et `vues_script_autres=` (vues avec un script, venues d'aucun module, modifiées à un autre moment). `-` : non vérifié. L'archive des rapports contient `script-views.txt` : le numéro, les dates, le nom et l'extrait de ces vues, sans aucun compte et avec les courriels masqués.

## Journaux des machines virtuelles et état du système

- `--vm-logs` (par défaut) copie les journaux de **chaque VM en marche** dont le nom correspond à `--name` (`.*` pour toutes), par `ssh` (`SSH_USER`, sudo sans mot de passe), dans `/var/lib/collect-all-advise/HOTE.AAAA-MM-JJ.vm-logs.tar.xz`. Seuls les fichiers écrits dans les `VM_LOG_DAYS` derniers jours (30) sont pris. `VM_HOST_<VMID>` et `VM_PORT_<VMID>` donnent l'adresse et le port quand l'agent invité ne suffit pas. Une VM injoignable est signalée avec sa cause ; la collecte continue.
- `SECURITY_LOG_PATHS` ajoute, pour les LXC et les VM, ce qui permet de reconnaître une intrusion : fail2ban, connexions SSH, sudo, paquets installés, auditd, AIDE et historique des bannissements. C'est une clé à part : une configuration écrite avant la version 1.45 garde son `LXC_LOG_PATHS` et reçoit quand même ces journaux.
- `SNAPSHOT=yes` ajoute un dossier `snapshot/` par machine et pour l'hôte : pare-feu, fail2ban, ports, processus (sans leurs arguments), comptes et empreintes des clés SSH, journaux SSH, sudo et application de la période, réglages de SSH en vigueur (`sshd -T`), démarrages de la machine (`journalctl --list-boots`) et adresses (`ip -br addr`, `tailscale ip`). Lecture seule. `app-accounts.txt` (1.60) : pour chaque base Odoo, nombre de comptes internes, portail, administrateurs et inactifs, numéro (`id` dans Odoo), nom et date de création de chaque compte interne, et comptes créés depuis 7 jours ; pour BigBlueButton, comptes de Greenlight. Jamais d'identifiant de connexion ni de courriel, même dans un nom (`***`). `docker-logs.txt` (1.61) : 50 dernières lignes de chaque conteneur Docker en panne (redémarre en boucle, en mauvaise santé ou arrêté avec une erreur), secrets et courriels masqués.
- Ces archives ne sont **pas anonymisées** : root seulement, et le compte qui a lancé sudo.

## Sommaire dans Odoo (--html-odoo)

```bash
sudo collect-all-advise.sh --html-odoo-password              # une fois : mot de passe des pages
sudo collect-all-advise.sh --days 7 --html-odoo-lxc 105      # collecte, puis page HTML dans le conteneur 105
```

La page répond à trois questions : y a-t-il eu des attaques, l'une a-t-elle réussi, et a-t-on gardé assez d'information pour le dire ? Elle finit par la liste de ce qu'il faut collecter. Elle est écrite dans `/var/lib/collect-all-advise-report/` du conteneur d'Odoo ; le module `rlq_update_report` (dépôt rlq-odoo-addons, 18.0.1.2.0 ou plus récent) l'affiche dans **RLQ > Sommaire des logs**.

- **Mot de passe** : le même que `pve-security-audit.py --html-odoo-password` (fichier `ODOO_HTML_PASSWORD_FILE`, root seulement). Le changer avec l'un des programmes le change pour les deux. La page est chiffrée sur l'hôte et déchiffrée par le navigateur, en HTTPS. Sans mot de passe, elle n'est pas écrite.
- `HTML_ODOO=yes` et `HTML_ODOO_LXC=N` dans la configuration écrivent la page à chaque collecte, minuteur compris.
- Seules les archives de la collecte en cours sont lues. Les familles d'attaques sont celles de `attack-daily-report.py`.
- « Aucun signe de réussite » décrit les données reçues, ce n'est pas une preuve d'absence.
- **Accès d'administration** : chaque connexion SSH réussie a sa ligne (compte, adresse, méthode, première et dernière heure) avec son réseau : VPN Tailscale (100.64.0.0/10), réseau local, un de nos serveurs (la collecte elle-même) ou Internet hors VPN. Une connexion SSH ou à l'interface web de Proxmox (port 8006) hors du VPN est un risque à corriger.
- **Réglages de SSH** : `PermitRootLogin no`, `PubkeyAuthentication yes`, `PasswordAuthentication no`, `KbdInteractiveAuthentication no` sont attendus ; tout autre réglage est signalé avec le fichier `/etc/ssh/sshd_config.d/00-rlq-hardening.conf` qui le corrige.
- **Vue d'ensemble** : total des attaques, connexions SSH (réussies, échecs, coupées avant connexion), redémarrages de l'application et de la machine. Chaque en-tête de tableau s'explique quand on pose le pointeur dessus.
- **Problèmes de nos outils** : les requêtes SQL en erreur et les outils de surveillance en panne sont donnés avec leurs heures, la requête fautive (ligne STATEMENT), la version qui les corrige quand elle est connue, et les commandes à lancer.

Pour relire d'anciennes archives, sans Odoo :

```bash
python3 -I /opt/rlq-admin-tools/apps/_log_summary.py --from "2026-12-12 00:00:00" --to "2026-12-19 10:00:00" \
    --lxc-logs HOTE.2026-12-19.lxc-logs.tar.xz --evidence HOTE.2026-12-19.sqli-evidence.tar.xz --output sommaire.html
```

## Copie des archives hors de l'hôte (--offsite-copy)

Un intrus devenu root sur l'hôte Proxmox pourrait effacer les journaux locaux. `--offsite-copy` (ou `OFFSITE_COPY=yes`) copie après chaque collecte les archives de `/var/lib/collect-all-advise/` vers un autre hôte, par exemple Proxmox9 par Tailscale. La clé de la copie est limitée là-bas à `rrsync -wo -no-del -no-overwrite` : elle peut ajouter des fichiers, jamais les lire, les remplacer ni les effacer.

La clé ne sert que depuis l'adresse Tailscale de cet hôte (`from=`, ajouté par `--offsite-setup`). La copie quotidienne refuse une clé d'hôte inconnue ou changée (`StrictHostKeyChecking=yes`) : seul `--offsite-setup`, lancé à la main, enregistre la clé de l'autre hôte à la première connexion. La clé privée doit être en mode 600.

```bash
sudo collect-all-advise.sh --offsite-setup --offsite-target rlqarchive@100.x.y.z   # crée la clé, affiche les commandes pour l'autre hôte
# sur l'autre hôte, en root : les commandes affichées (compte rlqarchive, dossier, ligne authorized_keys, instantané ZFS quotidien)
sudo collect-all-advise.sh --offsite-setup --offsite-target rlqarchive@100.x.y.z   # teste la connexion et copie une première fois
```

Puis `OFFSITE_TARGET=rlqarchive@100.x.y.z` et `OFFSITE_COPY=yes` dans `/etc/default/collect-all-advise.conf`. L'instantané ZFS quotidien de l'autre hôte protège même contre une erreur de rrsync.

## Planification quotidienne

```bash
sudo collect-all-advise.sh --install-timer   # service et minuteur systemd, une fois par jour
sudo collect-all-advise.sh --uninstall-timer    # retire le minuteur
```

La configuration du programme est lue dans `/etc/default/collect-all-advise.conf`, puis `~/.collect-all-advise.conf` (le dernier l'emporte). La langue est aussi lue dans `app-default.conf` : voir [Ordre de lecture](00-overview.md#ordre-de-lecture-de-la-configuration).

## Toutes les options

<!-- AIDE:DEBUT -->
```text
Usage : collect-all-advise.sh [OPTION]...

Options (triées par ordre alphabétique) :
  --anonymize                  pseudonymes dans les rapports : adresses IP, courriels et noms (défaut)
  --attack-report              rapport des attaques avec recommandations dans chaque invité (défaut)
  --changelog                  journal des modifications de ce programme
  -c, --config FILE            ce fichier de configuration SEUL
  --config-merge               réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut, en gardant ses valeurs, puis quitte
  --days N                     fenêtre d'analyse en jours, de 1 à 366 (défaut 2)
  --dest DIR                   dossier des rapports et de l'archive
  -h, --help                   affiche cette aide et quitte
  --html-odoo                  sommaire des journaux (attaques, données manquantes, conseils) en page HTML dans Odoo : menu RLQ > Sommaire des logs
  --html-odoo-lxc N            numéro du conteneur LXC d'Odoo qui reçoit la page ; active --html-odoo
  --html-odoo-password         crée ou change le mot de passe des pages, commun à pve-security-audit.py, puis quitte
  --install-timer              installe le service et le minuteur systemd (quotidien, root)
  --lang fr|en                 langue des messages et des rapports
  --log-days N                 seulement les fichiers de journaux des invités écrits dans les N derniers jours, de 1 à 366
  --lxc-logs                   journaux de nos programmes dans TOUS les conteneurs LXC en marche, copiés tels quels
  --menu                       menu interactif des opérations courantes (dialog si installé ; terminal requis)
  --name REGEX                 seulement les machines dont le nom correspond (défaut bbb|odoo|yuno)
  --no-anonymize               garde les vraies adresses, courriels et noms
  --no-archive                 pas d'archive : seulement le dossier
  --no-attack-report           pas de rapport des attaques dans les invités
  --no-logs                    pas d'archive des journaux bruts dans /var/lib/collect-all-advise/
  --no-lxc-logs                pas de copie des journaux des conteneurs LXC
  --no-offsite-copy            pas de copie des archives vers l'autre hôte
  --no-security                pas de vérification des mises à jour de sécurité
  --no-snapshot                pas d'état du système (pare-feu, ports, comptes, SSH, sudo) des machines et de l'hôte
  --no-sqli-evidence           pas de preuves d'injection SQL dans les conteneurs Odoo
  --no-sync                    ne vérifie pas si la suite est en retard dans les invités
  --no-vm-logs                 pas de copie des journaux des machines virtuelles
  --offsite-copy               copie les archives vers OFFSITE_TARGET, en ajout seulement (rrsync)
  --offsite-setup              crée la clé de la copie, dit quoi faire sur l'autre hôte, teste la connexion, puis quitte
  --offsite-target USER@HOST   l'autre hôte de la copie, par exemple rlqarchive@proxmox9
  --program PATH               app-log-live.py sur les machines
  --report-err                 rapport d'erreurs à copier-coller à la fin
  --sqli-evidence              preuves d'injection SQL dans CHAQUE conteneur Odoo en marche (défaut)
  --sqli-from DATE             début de la fenêtre d'attaque, AAAA-MM-JJ HH:MM:SS, heure locale (défaut : --days)
  --sqli-to DATE               fin de la fenêtre d'attaque, heure locale (défaut : maintenant)
  --ssh-user USER              compte des VM (sudo sans mot de passe)
  --sync                       copie la suite dans les invités en retard, sans question (défaut : affiche seulement les commandes)
  --theme N                    thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (THEME dans la configuration)
  --uninstall-timer               supprime le minuteur systemd (root)
  -v, --verbose                affiche chaque étape et chaque commande lancée dans les invités
  --version                    affiche la version et quitte
  --vm-logs                    journaux des machines virtuelles en marche (--name), copiés tels quels par ssh (défaut)

Configuration : /etc/default/collect-all-advise.conf, puis ~/.collect-all-advise.conf (le dernier l'emporte).
```
<!-- AIDE:FIN -->
