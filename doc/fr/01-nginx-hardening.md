# nginx-hardening.sh - audit et installation du serveur

Audite le serveur (nginx, pare-feu, Odoo, fail2ban, journaux, courriel) en étapes numérotées, et l'installe ou le répare avec `--update`. Par défaut, **rien n'est modifié** : chaque fichier modifié est d'abord sauvegardé. Fonctionne pour le profil Odoo et le profil BigBlueButton (`--app odoo|bbb`, détecté sinon) ; l'audit dit « sans objet » là où une étape ne convient pas à l'application.

> **Droits** : un utilisateur ordinaire peut lancer `--check`. Les modifications (`--update`, `--rollback`) demandent root ou un rôle sudo : `rlq-upd-hardening` pour `--update`, `rlq-rollback` pour `--rollback`, `rlq-check-hardening` pour la vérification.

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Les étapes de l'audit](#les-étapes-de-laudit)
- [Options avancées (root ou rôle sudo)](#options-avancées-root-ou-rôle-sudo)
- [Notes pour les administrateurs](#notes-pour-les-administrateurs)
- [Exemples d'utilisation](#exemples-dutilisation)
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
| 9 | jails fail2ban : capteur catch-all, échecs de connexion d'Odoo, refus répétés de nginx |
| 10 | HSTS réellement envoyé par chaque nom HTTPS |
| 11 | rétention des journaux (`--log-retention-months`, 6 mois par défaut) et journal systemd persistant |
| 12 | listes d'adresses de confiance transformées en fragments nginx |
| 13 | courriel d'alerte : relais, MX, SPF, DMARC, DKIM |
| 14 | pays des adresses en local (`geoip-bin`, `geoip-database`) |
| 17 | PostgreSQL : requêtes lentes et verrous écrits dans le journal, mémoire adaptée au serveur |

## Options avancées (root ou rôle sudo)

> **Rôles** : `rlq-upd-hardening` (`sudo rlq-role-run hardening-update`) pour `--update` ; `rlq-rollback` (`sudo rlq-role-run hardening-rollback`) pour `--rollback` ; `rlq-check-hardening` (`sudo rlq-role-run hardening-check`) pour la vérification. Sans rôle : root.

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
- **Adresses des clients** : `$remote_addr`, jamais `X-Forwarded-For`. Les refus de nginx vont dans `/var/log/nginx/blocked-probes.log`, lu par la jail `nginx-blocked-probes`.
- **BigBlueButton** : les règles vont dans un seul fichier à nous (`/etc/bigbluebutton/nginx/zz-nginx-hardening-security.nginx`) ; aucun fichier géré par BBB n'est modifié. Voir `doc/bbb-upgrade.md` pour mettre BBB à jour sans perdre le durcissement.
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

## Toutes les options

{{HELP}}
