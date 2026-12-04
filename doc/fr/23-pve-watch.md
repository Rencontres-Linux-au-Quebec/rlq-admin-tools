# pve-watch.py - vue d'ensemble d'un serveur Proxmox et de tous ses invités

À lancer **sur l'hôte Proxmox**, en root. Un tableau pour l'hôte et chaque conteneur et VM, puis les problèmes trouvés, les plus graves d'abord, chacun avec la commande pour voir de plus près.

```bash
pve-watch.py                       # le tableau et les problèmes (environ 5 secondes par invité en marche)
pve-watch.py --no-inside           # seulement ce que Proxmox sait (quelques secondes)
pve-watch.py --install-timer       # toutes les 15 minutes, alertes quand quelque chose est nouveau
pve-watch.py --alert-history 7     # ce qui est apparu ou disparu pendant les 7 derniers jours
pve-watch.py --json                # la même vue pour un autre programme
```

## Ce qui est regardé

* **Hôte** : mémoire, stockages presque pleins (`STORAGE_WARN`, 85 %), pools ZFS (`zpool status -x`), services en échec, tâches Proxmox en échec dans les 24 dernières heures (sauvegardes, migrations, démarrages), âge de la dernière sauvegarde de chaque invité (`BACKUP_MAX_AGE`, 36 heures ; `BACKUP_EXCLUDE` pour les invités sauvegardés autrement, comme un Odoo sauvegardé par `odoo-backup.sh`), `host-perf-audit.py --health` (compteurs SMART, messages du noyau), serveur de métriques.
* **Chaque invité** : arrêté alors qu'il démarre avec l'hôte, mémoire et disque presque pleins, redémarré récemment, verrouillé.
* **Dans chaque invité en marche**, en lecture seule (`pct exec`, agent invité QEMU) : services en échec, **pare-feu inactif**, fail2ban arrêté, redémarrage requis, mises à jour de sécurité, systèmes de fichiers pleins, version de la suite dans `/opt/rlq-admin-tools` comparée à celle de l'hôte, nouvelles alertes de `web-monitor.py` et `app-log-live.py` (leurs `alert-history*.tsv`).
* **Fichiers communs de `/etc/default`** absents ou incomplets dans un invité (`pve-config-sync.py --check`).

## Alertes

Avec `--notify` (ce que lance la minuterie), une alerte part seulement quand un problème est **nouveau**, un rappel après 24 heures, et un message quand tout est revenu à la normale : journal du système (`journalctl -t pve-watch`), courriel à `MAIL_TO` (root par défaut : Proxmox le transmet à l'adresse de root@pam) et le fil Odoo `CHAT_THREAD` (par défaut `Odoo-Erreurs/Linux`) par `odoo-chat-post.py` quand il est configuré sur l'hôte. Chaque problème qui apparaît ou disparaît est gardé dans `/var/lib/pve-watch/alert-history.tsv` (6 mois).

## Graphiques : InfluxDB et Grafana

`pve-watch.py` dit ce qui ne va pas maintenant ; l'**historique** (processeur, mémoire, disques, réseau de l'hôte et de chaque invité sur des semaines) vient du serveur de métriques intégré à Proxmox, envoyé à InfluxDB et dessiné par Grafana.

1. Créer un conteneur Debian (2 cœurs, 2 Gio, 20 Gio de disque suffisent), y installer `influxdb2` depuis le dépôt officiel d'InfluxData et `grafana` depuis apt.grafana.com.
2. Dans le conteneur : `influx setup --org proxmox --bucket proxmox --username admin --retention 90d`, puis un jeton qui peut seulement écrire : `influx auth create --org proxmox --write-bucket ID_DU_BUCKET --description proxmox-write` (`influx bucket list` donne ID_DU_BUCKET), et un qui peut seulement lire, pour Grafana (`--read-bucket`).
3. Sur l'hôte, dans `/etc/default/pve-watch.conf` (mode 600) : `METRICS_SERVER=adresse du conteneur` et `METRICS_TOKEN=le jeton d'écriture` ; puis `pve-watch.py --metrics-setup`.
4. Dans Grafana : source de données InfluxDB, langage Flux, organisation `proxmox`, le jeton de lecture ; puis importer un tableau de bord « Proxmox VE » fait pour InfluxDB 2 depuis grafana.com/grafana/dashboards.

Configuration : `/etc/default/pve-watch.conf` puis `~/.pve-watch.conf`.

{{HELP}}
