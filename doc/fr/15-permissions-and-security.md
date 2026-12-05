# Qui doit être root, et ce que la suite touche

Règle : un programme qui **modifie** le système (pare-feu, services, fichiers de `/etc`, bases de données) ou qui **ne peut rien lire d'utile** sans root le **refuse dès le début** (avant tout travail ; `--help`, `--version`, `--changelog` exceptés). Un programme de lecture fonctionne sans root mais affiche « Droits limités (pas root) : ... » en disant ce qui sera incomplet.

PostgreSQL est lu par le compte `postgres` (`runuser`) : tout ce qui touche aux bases d'Odoo (modules, comptes, inscriptions, courriels) exige root.

| Programme | Utilisateur ordinaire | Root requis |
|---|---|---|
| `zip-versions.py` | entièrement | jamais |
| `odoo-warmup.py` | oui (HTTP) | seulement pour écrire `/etc/default/odoo-warmup-pages.conf` (sinon fichier personnel) |
| `odoo-chat-post.py` | entièrement (API externe + clé) | jamais ; seulement pour lire `/etc/default/odoo-chat-post.conf` (clé d'API, droits 600) |
| `app-health-check.py` | en partie ; si sa configuration est illisible (600 root), les valeurs détectées maintenant sont utilisées (2.34) | `nginx -t`, PostgreSQL, fail2ban, journaux protégés ; `--create-config` dans `/etc/default` |
| `app-log-check.py`, `app-log-live.py` | en partie | PostgreSQL (modules, utilisateurs), fail2ban, pare-feu, `nginx -T`, bannissements |
| `web-monitor.py` | lecture : `--summary`, `--list-users`, `--status`, `--dry-run`, `--unban-check` ; un passage simple devient `--dry-run` (2.88) | minuteries, `--apply`, bannissements, passages enregistrés |
| `nginx-log-audit.sh` | lecture | `--ban`, `--unban`, `--export-bans`, `--import-bans` |
| `nginx-hardening.sh` | `--check` | `--update` (refusé avant le verrou) |
| `odoo-update-module.sh` | `--dry-run` | mise à jour réelle |
| `odoo-backup.sh` | `--dry-run`, ou déjà le compte PostgreSQL | sauvegarde, minuteries |
| `sync-crowdsec-blocklist.sh` | `--dry-run`, `--status` sans le contenu des ipset et du pare-feu (1.32) | synchronisation, contenu de l'état, cron, désinstallation, crochet ufw |
| `odoo-mail-retry.py` | si sudoers permet `sudo -n -u postgres` (1.20) | sinon toujours |

## Propriétés de sécurité

* Les fichiers de configuration sont analysés, jamais exécutés ; les clés inconnues sont ignorées.
* Les mots de passe ne sont jamais passés en option ni affichés (`--report-err` masque les secrets).
* Les fichiers contenant des secrets sont créés en mode 600 et les versions précédentes sont sauvegardées.
* Les lectures PostgreSQL utilisent une transaction en lecture seule (`default_transaction_read_only=on`) ; la seule écriture (renvoi de courriels) est protégée et consignée.
* `--anonymize` (voir *Vue d'ensemble*) rend n'importe quelle sortie partageable.
* **Ctrl+C demande toujours confirmation avant d'arrêter**, dans tous les programmes, et répond tout de suite même pendant une commande longue (`timeout --foreground`, `run_interruptible`) ; quand un programme en lance un autre, seul celui de devant pose la question.
* Le cache des IP contient des données personnelles : mode 600, purgé après 180 jours.

## Rôles sudo des bénévoles (system-hardening.sh --sudo-roles)

`system-hardening.sh --update --sudo-roles` crée un groupe et une règle `/etc/sudoers.d/rlq-*` par rôle. Le mot de passe est demandé, puis gardé 10 minutes (`timestamp_timeout=10`). Toute action en root passe par `/usr/local/sbin/rlq-role-run`, qui fixe les options et vérifie l'adresse IP et la raison : une règle sur `nginx-log-audit.sh --ban *` permettrait d'ajouter `--config` ou `--export-bans`, donc de devenir root.

| Rôle (groupe) | Ce qu'il permet |
|---|---|
| `rlq-logs` | `app-log-live.py` : lectures sans mot de passe (`ufw status`, `iptables -S INPUT`, `nft list ruleset`, `fail2ban-client status`) ; ajouter aussi `adm` et `systemd-journal` |
| `rlq-ban` | `sudo rlq-role-run ban IP RAISON`, `unban IP RAISON`, `investigate IP`, `ban-history` |
| `rlq-check-hardening` | `hardening-check`, `linux-check` (vérifications seulement) |
| `rlq-upd-hardening` | `hardening-update` (nginx-hardening.sh --update) |
| `rlq-upd-linux` | `linux-update` (system-hardening.sh --update) |
| `rlq-rollback` | `hardening-rollback`, `linux-rollback` |
| `rlq-admin-all` | tout (root complet) : l'administrateur seulement |

Ajouter un bénévole : `usermod -aG rlq-logs,adm,systemd-journal NOM`, puis un rôle : `usermod -aG rlq-ban NOM`. Le dossier des outils doit appartenir à root, sans écriture pour le groupe ni les autres, sinon `rlq-role-run` refuse d'agir. Chaque action est consignée (`logger -t rlq-role-run`, et le journal de sudo).
