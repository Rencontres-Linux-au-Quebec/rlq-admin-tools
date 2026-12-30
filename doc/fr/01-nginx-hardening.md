# nginx-hardening.sh - audit et installation du serveur

Audite le serveur (nginx, pare-feu, Odoo, fail2ban, journaux, courriel) en étapes numérotées, et l'installe ou le répare avec `--update`. Par défaut, **rien n'est modifié** : chaque fichier modifié est d'abord sauvegardé. Fonctionne pour le profil Odoo et le profil BigBlueButton (`--app odoo|bbb`, détecté sinon) ; l'audit dit « sans objet » là où une étape ne convient pas à l'application.

> **Droits** : un utilisateur ordinaire peut lancer `--check`. Les modifications (`--update`, `--rollback`) demandent root ou un rôle sudo : `rlq-upd-hardening` pour `--update`, `rlq-rollback` pour `--rollback`, `rlq-check-hardening` pour la vérification.

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Les étapes de l'audit](#les-étapes-de-laudit)
- [Options avancées (root ou rôle sudo)](#options-avancées-root-ou-rôle-sudo)
- [Notes pour les administrateurs](#notes-pour-les-administrateurs)
- [Exemples d'utilisation](#exemples-dutilisation)
- [Guide par profil](#guide-par-profil)
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

```bash
./nginx-hardening.sh --check --app odoo     # audit en lecture seule
./nginx-hardening.sh --help                 # toutes les options, dont celles décrites plus bas
```

Chaque contrôle est affiché avec un état : `[OK]`, `[ATTN]` (à regarder) ou `[FAIL]` (à corriger). Sans root, le tableau est incomplet : les contrôles qui exigent root l'indiquent.

## Les étapes de l'audit

| Étape | Sujet |
|---|---|
| 0 | programmes requis (`ss`, `curl`, `logrotate`, `fail2ban`, `iptables-persistent`) |
| 0a | nginx avant les changements (`nginx -t`, service) |
| 0b | fuseau horaire (`--timezone`) |
| 0d | courriel des programmes (msmtp, relais SMTP ; mot de passe demandé à part, jamais en option) |
| 0e | changement de nom DNS dans nginx et Let's Encrypt (`--rename-from`, `--rename-to`) |
| 2 | journal du capteur « catch-all » (requêtes vers un nom d'hôte inconnu) |
| 3 | page de maintenance |
| 4 | interface d'écoute d'Odoo et amonts nginx (port, websocket de la discussion, délais) |
| 5 | pare-feu : ports HTTP et gevent d'Odoo fermés à l'extérieur |
| 6 | suggestion de limite mémoire pour les workers, les tâches planifiées et le processus gevent |
| 7 | audit de l'unité systemd d'Odoo et de `run.sh` |
| 8 | audit d'`odoo.conf` (`list_db`, mode proxy, limites, erreurs de syntaxe qui empêcheraient Odoo de démarrer) |
| 9 | jails fail2ban : capteur catch-all, échecs de connexion d'Odoo, refus répétés de nginx ; YunoHost (2.164) : une feuille de style vide par domaine pour le portail (`/usr/share/yunohost/portal/customassets/<domaine>.custom.css`), sans quoi chaque page du portail écrit une erreur 404 dans le journal d'erreurs de nginx |
| 10 | HSTS réellement envoyé par chaque nom HTTPS |
| 11 | rétention des journaux (`--log-retention-months`, 6 mois par défaut) et journal systemd persistant |
| 12 | listes d'adresses de confiance transformées en fragments nginx |
| 13 | courriel d'alerte : relais, MX, SPF, DMARC, DKIM |
| 14 | pays des adresses en local (`geoip-bin`, `geoip-database`) |
| 17 | PostgreSQL : requêtes lentes et verrous écrits dans le journal, mémoire adaptée au serveur |

## Options avancées (root ou rôle sudo)

> **Rôles** : `rlq-upd-hardening` (`sudo rlq-role-run.sh hardening-update`) pour `--update` ; `rlq-rollback` (`sudo rlq-role-run.sh hardening-rollback`) pour `--rollback` ; `rlq-check-hardening` (`sudo rlq-role-run.sh hardening-check`) pour la vérification. Sans rôle : root.

```bash
sudo ./nginx-hardening.sh --update                    # installe ou répare ce qui manque (sauvegarde les fichiers modifiés)
sudo ./nginx-hardening.sh --update --yes              # sans question (--update : configuration nginx générique)
sudo ./nginx-hardening.sh --update --rename-to nouveau.example.org   # changement de nom DNS et nouveau certificat
sudo ./nginx-hardening.sh --rollback                  # restaure la sauvegarde la plus récente, après confirmation
./nginx-hardening.sh --test-rules                     # teste les règles nginx par des requêtes curl (lecture seule)
```

- Le premier `--update` pose quelques questions (fuseau horaire, relais de courriel). Le mot de passe du relais est toujours demandé à part.
- `--disable-uri CHEMIN` refuse (404) un chemin dans le site Odoo, toutes langues confondues, par exemple `/shop` ; `--enable-uri` le rétablit.
- `--odoo-list-db-off`, `--odoo-trim-addons-path` et `--odoo-preload-statics` modifient la configuration d'Odoo : redémarrer Odoo ensuite.

### Notes pour les administrateurs

- **Fichier d'état** : `/etc/default/nginx-hardening.conf` est écrit par le programme (réponses données, marqueurs). Ne pas le modifier à la main.
- **Redirections** : ne jamais mettre `return` au niveau du `server` d'un bloc qui ne fait que rediriger ; mettre la redirection dans `location /` et inclure `snippets/securite-commune.conf`, sinon elle passe avant les règles de refus.
- **Adresses des clients** : `$remote_addr`, jamais `X-Forwarded-For`. Les refus de nginx vont dans `/var/log/nginx/blocked-probes.log`, lu par la jail `nginx-blocked-probes`. Sur YunoHost et BigBlueButton (2.183), les sondes envoyées à l'adresse IP ou à un nom inconnu (serveur par défaut de nginx) y sont écrites aussi : `conf.d/zz-nginx-hardening-default-server.conf`. Sur les domaines de YunoHost (2.188), une sonde venue d'un relais partagé (`104.28.0.0/16` : Cloudflare WARP, Relais privé d'Apple) est coupée sans réponse (444) ; les autres requêtes de ces adresses passent normalement, et aucune n'est bannie.
- **BigBlueButton** : les règles vont dans un seul fichier à nous (`/etc/bigbluebutton/nginx/zz-nginx-hardening-security.nginx`) ; un seul réglage est ajouté dans un fichier de BBB, le journal d'accès écrit par blocs (`buffer=`), que `bbb-install.sh` efface et que BBB remet ensuite lui-même (2.186) : voir [Mettre à jour BigBlueButton](39-bbb-upgrade.md).
- **Cloudflare** : avec `--cdn cloudflare`, l'adresse réelle du visiteur est lue dans `CF-Connecting-IP`.

## Exemples d'utilisation

### Scénario 1 : audit avant une mise en production

```bash
./nginx-hardening.sh --check --app odoo
```

Corriger les `[FAIL]` avec un compte root ou le rôle `rlq-upd-hardening`, puis relancer l'audit.

### Scénario 2 : après une mise à jour d'Odoo ou de nginx

```bash
./nginx-hardening.sh --check --app odoo
sudo ./nginx-hardening.sh --update
```

### Scénario 3 : une mise à jour a cassé le site

```bash
sudo ./nginx-hardening.sh --rollback
```

## Guide par profil

### Utilisateur normal (sans root)

**À quoi ça sert** : vérifier que le serveur web est bien durci (pare-feu, en-têtes de sécurité, Odoo non exposé directement, fail2ban). Vous pouvez le lancer sans rien risquer : `--check` ne modifie rien.

**Pas à pas** :

1. Lancer l'audit :
   ```bash
   ./nginx-hardening.sh --check --app odoo
   ```
2. Lire le résultat de haut en bas. `[OK]` est bon, `[ATTN]` demande un regard, `[FAIL]` doit être corrigé.
3. Sans root, certains contrôles sont marqués « droits insuffisants ». Ce n'est pas une erreur : demandez à l'administrateur de les lancer.
4. Transmettez la liste des `[FAIL]` à l'administrateur, avec la date de l'audit.

**À ne pas faire** : lancer `--update` ou `--rollback` sans accord. Ces commandes changent la configuration du serveur.

### Administrateur Odoo (root)

**Quand l'utiliser** : après l'installation d'un nouveau serveur, après une mise à jour de nginx ou d'Odoo, et après tout changement de nom de domaine.

**Procédure recommandée** :

1. Audit d'abord, pour voir l'écart :
   ```bash
   ./nginx-hardening.sh --check --app odoo
   ```
2. Copie de sécurité des fichiers de nginx (le programme en fait une aussi, mais une copie manuelle vous rassure).
3. Application. Le premier passage pose quelques questions (fuseau horaire, relais de courriel) :
   ```bash
   sudo ./nginx-hardening.sh --update
   ```
4. Vérifier les règles par des requêtes réelles :
   ```bash
   ./nginx-hardening.sh --test-rules
   ```
5. Si le site est cassé, revenir en arrière immédiatement :
   ```bash
   sudo ./nginx-hardening.sh --rollback
   ```

**Réglages utiles** :

- `--disable-uri /shop` refuse un chemin du site (404), toutes langues confondues. `--enable-uri /shop` le rétablit.
- `--rename-to nouveau.example.org` gère un changement de nom DNS et demande un nouveau certificat.
- Après `--odoo-list-db-off`, `--odoo-trim-addons-path` ou `--odoo-preload-statics`, redémarrer Odoo.

**Points de vigilance** :

- Ne jamais modifier à la main `/etc/default/nginx-hardening.conf` : le programme y écrit ses réponses.
- Avec Cloudflare, préciser `--cdn cloudflare` : l'adresse réelle du visiteur vient alors de `CF-Connecting-IP`.
- Sur un serveur BigBlueButton, `--update` n'est plus obligatoire après `bbb-install.sh` : le journal d'accès écrit par blocs est remis par BigBlueButton (2.186), et les règles de sécurité restent en place. Vérifier avec `rlq.sh --first-setup --check`. Voir [Mettre à jour BigBlueButton](39-bbb-upgrade.md).

## Toutes les options

<!-- AIDE:DEBUT -->
```text
  Options : --lang fr (ligne de commande prioritaire)
Usage : nginx-hardening.sh [OPTION]...
Setup initial et audit du serveur (nginx, pare-feu, Odoo, fail2ban, journaux, courriel). Par défaut (sans --update) :
vérification seule, rien n'est modifié.

Options (par ordre alphabétique) :
  --anonymize                  anonymise ce qui est affiché (adresses IP, courriels, identifiants, jetons) par des pseudonymes stables ; clé ANONYMIZE
  --app NAME                   application derrière nginx (profil apps/NAME.conf : odoo, bbb…) ; détectée par défaut
  --backup NAME                avec --rollback : sauvegarde à restaurer (défaut : la plus récente ; liste : ls /var/backups/nginx-hardening/archives)
  --badrequests-gate           avec --update : la jail nginx-badrequests bannit par nginx-log-audit.sh (action nginx-gate-ban), jamais directement (copie .bak avant, contrôle fail2ban) ; clé BADREQUESTS_GATE
  --cdn NOM                    CDN devant les sites : none (défaut) ou cloudflare (adresse réelle du visiteur par CF-Connecting-IP)
  --changelog                  affiche le journal des modifications
  --check                      vérification seule (comportement par défaut)
  -c, --config FILE            fichier de configuration à lire SEUL (défaut : /etc/default/nginx-hardening.conf puis ~/.nginx-hardening.conf)
  --config-merge               réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut en gardant ses valeurs (copie FICHIER.bak-AAAAMMJJ-HHMMSS), puis quitte
  --cron-threads N             tâches planifiées d'Odoo (max_cron_threads) pour la suggestion de limites mémoire de l'étape 6 (défaut : odoo.conf ou run.sh, sinon 2)
  --disable-ipv6               désactive IPv6 (sysctl, ufw IPV6=no, écoutes [::] de nginx retirées) selon l'application ; refusé si IPv6 est utilisé ; avec --update ; --yes sans question
  --disable-nfs                arrête rpcbind (seul NFS en a besoin) ; refusé si un montage NFS est actif ; avec --update ; --yes sans question
  --disable-uri CHEMIN         refuse (404) ce chemin dans le site Odoo, toutes les langues (ex. /shop) : fichier snippets/uri-desactivees.conf ; répétable
  --dns-refresh                résout les noms DNS de la liste blanche (adresses dynamiques) ; --update seulement si une adresse a changé (cron toutes les 15 min)
  --enable-ipv6                réactive IPv6 (annule --disable-ipv6 : sysctl, ufw IPV6=yes, fichiers nginx restaurés) ; avec --update ; --yes sans question
  --enable-nfs                 remet rpcbind en service (annule --disable-nfs) ; avec --update ; --yes sans question
  --enable-uri CHEMIN          rétablit un chemin refusé par --disable-uri ; répétable
  -h, --help                   affiche cette aide et quitte
  --ipv6-accept               ouvre à nouveau le trafic IPv6 entrant (annule --ipv6-drop) ; avec --update ; --yes sans question
  --ipv6-drop                  bloque le trafic IPv6 entrant de l extérieur (lo reste ouvert, fragments IPv6 rejetés avant conntrack) ; refusé si une session SSH IPv6 est ouverte ; avec --update ; --yes sans question
  --lang LANG                  langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --log-retention-months N     durée de conservation des journaux visée par l'étape 11 (1 à 24 mois, défaut : 6)
  --mail-from ADDRESS          expéditeur des courriels de la suite (défaut : l'identifiant du relais)
  --mail-host HOST             relais SMTP des courriels des programmes Python et Bash (étape 0d ; demandé la première fois avec --update)
  --mail-port PORT             port du relais SMTP (défaut : 587)
  --mail-security MODE         chiffrement : starttls (défaut), ssl ou none
  --mail-setup                 redemander la configuration du courriel (avec --update)
  --mail-to ADDRESS            destinataire des courriels de la suite (alertes, rapports)
  --mail-user NAME             identifiant du relais SMTP (le mot de passe est demandé, jamais passé en option)
  --menu                       menu interactif des opérations courantes (dialog si installé ; terminal requis)
  --odoo-conf FILE            configuration d'Odoo (défaut : premier fichier trouvé parmi --odoo-conf-paths)
  --odoo-conf-paths LIST       chemins (espaces ; motifs * permis) où chercher la configuration d'Odoo (défaut : /etc/odoo/odoo-linux_meetup.conf
                               /opt/odoo/erplibre/config.conf /etc/odoo/*.conf…)
  --odoo-gevent-port PORT      port gevent (websocket) d'Odoo à vérifier (défaut : celui de la configuration d'Odoo)
  --odoo-http-port PORT        port HTTP d'Odoo à vérifier (défaut : celui de la configuration d'Odoo)
  --odoo-list-db-off           avec --update : list_db = False dans la configuration d'Odoo (copie .bak avant, contrôle de lecture) ; redémarrer Odoo ensuite ; clé ODOO_LIST_DB_OFF
  --odoo-preload-statics       avec --update : le processus principal d'Odoo dresse une fois la liste des dossiers static avant ses workers (module rlq_preload_statics) ; clé ODOO_PRELOAD_STATICS
  --odoo-service NAME         unité systemd d'Odoo (défaut : détectée)
  --odoo-trim-addons-path      avec --update : addons_path réduit aux dossiers qui contiennent un module installé (copie .bak avant) ; clé ODOO_TRIM_ADDONS_PATH
  --rename-from NAME           ancien nom DNS public à remplacer dans nginx (étape 0e ; avec --rename-to et --update)
  --rename-to NAME             nouveau nom DNS public : nginx et certificat Let's Encrypt sont refaits pour ce nom (sans --rename-from, l'ancien nom est cherché dans nginx)
  --report-err                 afficher à la fin un rapport d'erreurs à copier-coller (programme, version, serveur,
                               échecs, avertissements) ; désactive couleurs et questions interactives
  --revert-base                retire les fichiers installés par ce programme (journal) et remet leurs copies ; sur YunoHost, relance « yunohost tools regen-conf nginx » ; confirmation, sauf --yes
  --rollback                   restaure la sauvegarde la plus récente (ou --backup NAME) de la configuration nginx et fail2ban, après confirmation
  --test-rules                 teste les règles nginx par des requêtes curl (lecture seule) : refus attendus et pages servies, sortie 1 si un cas échoue
  --theme N                    thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (THEME dans la configuration)
  --timezone ZONE              fuseau horaire du serveur (défaut : America/Montreal, demandé la première fois ; none = ne pas toucher)
  --update                     installer ou mettre à jour ce qui manque (sauvegarde des fichiers modifiés)
  -v, --verbose                affiche chaque commande lancée
  --version                    affiche la version et quitte
  --workers N                  nombre de workers pour la suggestion de limites mémoire (étape 6)
  --yes                        avec --rollback, --disable-uri, --enable-uri ou --update : appliquer sans question (--update : configuration nginx générique, étape 0f, et filtre nginx-sqli, étape 9b bis ; sauvegarde et retour en arrière si nginx -t ou fail2ban refusent)
```
<!-- AIDE:FIN -->
