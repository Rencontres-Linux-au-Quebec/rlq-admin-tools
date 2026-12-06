# pve-watch.py - vue d'ensemble d'un Proxmox et de tous ses invités

Affiche un tableau pour l'hôte et chaque conteneur ou VM, puis les problèmes trouvés, les plus graves d'abord, chacun avec la commande pour voir de plus près.

> **Droits** : root, sur l'hôte Proxmox (rôle `rlq-admin-all`). Une vue limitée à Proxmox (`--no-inside`) est possible sans regarder dans les invités.

## Sommaire

- [Pour commencer](#pour-commencer)
- [Ce qui est regardé](#ce-qui-est-regardé)
- [Alertes](#alertes)
- [Graphiques : InfluxDB et Grafana](#graphiques-influxdb-et-grafana)
- [Options avancées](#options-avancées)
- [Toutes les options](#toutes-les-options)

## Pour commencer

```bash
sudo pve-watch.py                       # le tableau et les problèmes (environ 5 secondes par invité en marche)
sudo pve-watch.py --no-inside           # seulement ce que Proxmox sait (quelques secondes)
sudo pve-watch.py --alert-history 7     # ce qui est apparu ou disparu pendant les 7 derniers jours
```

## Ce qui est regardé

- **L'hôte** : mémoire, stockages presque pleins (85 %), pools ZFS, services en échec, tâches Proxmox en échec dans les 24 dernières heures, âge de la dernière sauvegarde de chaque invité (36 heures par défaut), état SMART des disques.
- **Chaque invité** : arrêté alors qu'il devrait démarrer avec l'hôte, mémoire ou disque presque pleins, redémarré récemment, verrouillé.
- **Dans chaque invité en marche**, en lecture seule : services en échec, **pare-feu inactif**, fail2ban arrêté, redémarrage requis, mises à jour de sécurité en attente, systèmes de fichiers pleins, version de la suite comparée à celle de l'hôte, nouvelles alertes de `web-monitor.py` et `app-log-live.py`.
- **Fichiers communs de `/etc/default`** absents ou incomplets dans un invité (voir [pve-config-sync.py](22-pve-config-sync.md)).

## Alertes

Avec `--notify` (lancé par la minuterie), une alerte part seulement quand un problème est **nouveau**, avec un rappel après 24 heures et un message quand tout est revenu à la normale. Les canaux : le journal du système, un courriel à l'adresse configurée, et le fil d'alertes Odoo quand `odoo-chat-post.py` est configuré sur l'hôte. Chaque problème qui apparaît ou disparaît est gardé dans l'historique.

## Graphiques : InfluxDB et Grafana

`pve-watch.py` dit ce qui ne va pas **maintenant**. L'historique (processeur, mémoire, disques, réseau sur des semaines) vient du serveur de métriques intégré à Proxmox, envoyé à InfluxDB et dessiné par Grafana.

1. Créer un conteneur Debian (2 cœurs, 2 Gio de mémoire, 20 Gio de disque suffisent), y installer `influxdb2` et `grafana`.
2. Dans le conteneur : `influx setup --org proxmox --bucket proxmox --username admin --retention 90d`, puis deux jetons : un qui peut seulement écrire, un qui peut seulement lire (pour Grafana).
3. Sur l'hôte, dans `/etc/default/pve-watch.conf` (mode 600) : `METRICS_SERVER` (l'adresse du conteneur) et `METRICS_TOKEN` (le jeton d'écriture), puis `sudo pve-watch.py --metrics-setup`.
4. Dans Grafana : source de données InfluxDB en langage Flux, organisation `proxmox`, le jeton de lecture, puis un tableau de bord « Proxmox VE » pour InfluxDB 2.

## Options avancées

```bash
sudo pve-watch.py --install-timer       # toutes les 15 minutes, alertes quand quelque chose est nouveau
sudo pve-watch.py --json                # la même vue, au format JSON pour un autre programme
```

## Toutes les options

{{HELP}}
