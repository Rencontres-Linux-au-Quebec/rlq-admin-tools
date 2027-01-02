# Qui doit être root, et ce que la suite touche

Cette page dit, pour chaque programme, ce qui fonctionne **sans root** et ce qui exige **root** ou un **rôle sudo** de bénévole. Règle générale : un programme qui modifie le système (pare-feu, services, fichiers de `/etc`, bases de données) ou qui ne peut rien lire d'utile sans root le **refuse dès le début**, avant tout travail. `--help`, `--version` et `--changelog` restent toujours permis.

Un programme de lecture fonctionne sans root mais affiche « Droits limités (pas root) » en disant ce qui sera incomplet.

PostgreSQL est lu par le compte `postgres` (`runuser`) : tout ce qui touche aux bases d'Odoo (modules, comptes, inscriptions, courriels) exige root.

## Sommaire

- [Qui peut faire quoi, programme par programme](#qui-peut-faire-quoi-programme-par-programme)
- [Rôles sudo des bénévoles](#rôles-sudo-des-bénévoles)
- [Propriétés de sécurité](#propriétés-de-sécurité)

## Qui peut faire quoi, programme par programme

| Programme | Utilisateur ordinaire | Root ou rôle requis |
|---|---|---|
| [zip-versions.py](13-zip-versions.md) | entièrement | jamais |
| [odoo-chat-post.py](12-odoo-chat-post.md) | entièrement (API externe et clé) | jamais |
| [odoo-warmup.py](10-odoo-warmup.md) | oui (requêtes HTTP) | écrire `/etc/default/odoo-warmup-pages.conf` (sinon fichier personnel) |
| [odoo-docs.py](17-odoo-docs.md) | oui (clé dans le fichier personnel) | fichier de configuration dans `/etc/default` |
| [app-health-check.py](05-app-health-check.md) | en partie | `nginx -t`, PostgreSQL, fail2ban, journaux protégés ; `--create-config` dans `/etc` |
| [app-log-check.py](06-app-log-check.md) | en partie | PostgreSQL, fail2ban, journaux illisibles ; rôle `rlq-logs` pour le journal |
| [app-log-live.py](07-app-log-live.md) | en partie | modules et inscriptions, fail2ban, pare-feu, `nginx -T` ; bannir : rôle `rlq-ban` |
| [web-monitor.py](04-web-monitor.md) | lecture : `--summary`, `--list-users`, `--status`, `--dry-run`, `--unban-check` | minuteries, `--apply`, bannissements de comptes |
| [nginx-log-audit.sh](02-nginx-log-audit.md) | lecture (rapport, statistiques, enquêtes) | bannir, lever, exporter, importer : rôle `rlq-ban` |
| [nginx-hardening.sh](01-nginx-hardening.md) | `--check` | `--update` : rôle `rlq-upd-hardening` ; `--rollback` : rôle `rlq-rollback` |
| [sync-crowdsec-blocklist.sh](03-sync-crowdsec-blocklist.md) | `--dry-run` | synchronisation, `--status`, cron, crochet ufw |
| [odoo-backup.sh](08-odoo-backup.md) | `--dry-run` | sauvegarde, restauration, minuteries |
| [odoo-update-module.sh](09-odoo-update-module.md) | `--dry-run` | mise à jour réelle, redémarrage |
| [odoo-mail-retry.py](11-odoo-mail-retry.md) | refusé (sauf accès `sudo -n -u postgres`) | toujours root |
| [system-hardening.sh](19-system-hardening.md) | `--check` | `--update` : rôle `rlq-upd-linux` ; `--rollback` : rôle `rlq-rollback` |
| [sqli-investigate.py](20-sqli-investigate.md) | en partie | journaux nginx (groupe `adm`), fail2ban |
| [db-anonymize.py](35-db-anonymize.md) | `--input` d'une archive lisible, sans essai d'importation | lecture d'une base (`pg_dump`), essai d'importation dans une base temporaire |
| [linux-scores.py](21-linux-scores.md) | lecture d'un dossier de journaux copié | Lynis et les hôtes, configuration dans `/etc` |
| [host-perf-audit.py](18-host-perf-audit.md) | incomplet | sur l'hôte Proxmox : root |
| [pve-ban-sync.py](36-pve-ban-sync.md) | non | root sur l'hôte Proxmox |
| [pve-config-sync.py](22-pve-config-sync.md) | non | root sur l'hôte Proxmox |
| [pve-dashboard.py](37-pve-dashboard.md) | non | root sur l'hôte Proxmox |
| [pve-nightly-update.py](42-pve-nightly-update.md) | non | root sur l'hôte Proxmox |
| [glances-events.py](38-glances-events.md) | non | root |
| [honeypot-sensor.py](43-honeypot-sensor.md) | non | root pour installer et lire ; le service lui-même refuse root |
| [pve-watch.py](23-pve-watch.md) | non | root sur l'hôte Proxmox |

## Rôles sudo des bénévoles

`system-hardening.sh --update --sudo-roles` crée un groupe et une règle `/etc/sudoers.d/rlq-*` par rôle. Le mot de passe est demandé, puis gardé 10 minutes. Toute action en root passe par `/opt/rlq-admin-tools/rlq-role-run.sh` (rien n'est copié dans `/usr/local`), qui fixe les options et vérifie l'adresse IP et la raison : une règle qui autoriserait `nginx-log-audit.sh --ban *` permettrait d'ajouter `--config` ou `--export-bans`, donc de devenir root.

| Rôle (groupe) | Ce qu'il permet |
|---|---|
| `rlq-logs` | `app-log-live.py` : lectures sans mot de passe (`ufw status`, `iptables -S INPUT`, `nft list ruleset`, `fail2ban-client status`) ; avec les groupes `adm` et `systemd-journal` |
| `rlq-ban` | `sudo rlq-role-run.sh ban IP RAISON`, `unban IP RAISON`, `investigate IP`, `ban-history` |
| `rlq-check-hardening` | `hardening-check`, `linux-check` (vérifications seulement) |
| `rlq-upd-hardening` | `hardening-update` (`nginx-hardening.sh --update`) |
| `rlq-upd-linux` | `linux-update` (`system-hardening.sh --update`) |
| `rlq-rollback` | `hardening-rollback`, `linux-rollback` |
| `rlq-admin-all` | tout (root complet) : réservé à l'administrateur |
| comptes de `SUDO_ADMINS` (aucun groupe) | tout (root complet) ; mot de passe demandé, puis gardé `SUDO_ADMIN_MINUTES` (15 minutes) ; clés de `/etc/default/system-hardening.conf` |

Ajouter un bénévole aux lectures : `usermod -aG rlq-logs,adm,systemd-journal NOM`. Lui donner un rôle : `usermod -aG rlq-ban NOM`. Le dossier des outils doit appartenir à root, sans écriture pour le groupe ni pour les autres : `--update --sudo-roles` le corrige. Ne le redonnez jamais à un compte ordinaire : ce compte deviendrait root. Chaque action est consignée (`logger -t rlq-role-run` et le journal de sudo).

## Propriétés de sécurité

- Les fichiers de configuration sont **analysés, jamais exécutés** ; les clés inconnues sont ignorées.
- Les mots de passe ne sont jamais passés en option ni affichés ; `--report-err` masque les secrets.
- Les fichiers qui contiennent des secrets sont créés en mode 600 ; les versions précédentes sont sauvegardées.
- Les lectures PostgreSQL utilisent une transaction en lecture seule ; la seule écriture (renvoi de courriels) est protégée et consignée.
- `--anonymize` rend n'importe quelle sortie partageable.
- **Ctrl+C demande toujours confirmation avant d'arrêter**, dans tous les programmes.
- Le cache des adresses IP contient des données personnelles : mode 600, purgé après 180 jours (`LOG_KEEP_DAYS` pour les journaux des programmes).
