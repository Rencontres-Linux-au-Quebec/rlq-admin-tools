# pve-watch.py - vue d'ensemble d'un Proxmox et de tous ses invités

Affiche un tableau pour l'hôte et chaque conteneur ou VM, puis les problèmes trouvés, les plus graves d'abord, chacun avec la commande pour voir de plus près.

> **Droits** : root, sur l'hôte Proxmox (rôle `rlq-admin-all`). Une vue limitée à Proxmox (`--no-inside`) est possible sans regarder dans les invités.

## Sommaire

- [Pour commencer](#pour-commencer)
- [Ce qui est regardé](#ce-qui-est-regardé)
- [Alertes](#alertes)
- [Certificat de l'interface web](#certificat-de-linterface-web)
- [Courriel de l'hôte](#courriel-de-lhôte)
- [Graphiques : InfluxDB et Grafana](#graphiques-influxdb-et-grafana)
- [Options avancées](#options-avancées)
- [Guide par profil](#guide-par-profil)
- [Toutes les options](#toutes-les-options)

## Pour commencer

```bash
sudo pve-watch.py                       # le tableau et les problèmes (environ 5 secondes par invité en marche)
sudo pve-watch.py --no-inside           # seulement ce que Proxmox sait (quelques secondes)
sudo pve-watch.py --alert-history 7     # ce qui est apparu ou disparu pendant les 7 derniers jours
```

## Ce qui est regardé

- **L'hôte** : mémoire, stockages presque pleins (85 %), pools ZFS, services en échec, tâches Proxmox en échec dans les 24 dernières heures, âge de la dernière sauvegarde de chaque invité (36 heures par défaut), état SMART des disques.
- **Le certificat de l'interface web** (port 8006) : bientôt expiré, jamais obtenu de Let's Encrypt, nom non couvert, ou port 80 fermé alors que Let's Encrypt en a besoin (voir [Certificat](#certificat-de-linterface-web)).
- **Chaque invité** : arrêté alors qu'il devrait démarrer avec l'hôte, mémoire ou disque presque pleins, redémarré récemment, verrouillé.
- **Dans chaque invité en marche**, en lecture seule : services en échec, **pare-feu inactif**, fail2ban arrêté, redémarrage requis, mises à jour de sécurité en attente, systèmes de fichiers pleins, version de la suite comparée à celle de l'hôte, nouvelles alertes de `web-monitor.py` et `app-log-live.py`.
- **Fichiers communs de `/etc/default`** absents ou incomplets dans un invité (voir [pve-config-sync.py](22-pve-config-sync.md)).

## Alertes

Avec `--notify` (lancé par la minuterie), une alerte part seulement quand un problème est **nouveau**, avec un rappel après 24 heures et un message quand tout est revenu à la normale. Les canaux : le journal du système, un courriel à l'adresse configurée, et le fil d'alertes Odoo quand `odoo-chat-post.py` est configuré sur l'hôte. Chaque problème qui apparaît ou disparaît est gardé dans l'historique.

## Certificat de l'interface web

### Hôte joint par Tailscale : aucun port à ouvrir

```bash
sudo pve-watch.py --tailscale-setup     # montre les commandes, puis demande avant d'agir
```

À utiliser quand l'interface n'est ouverte que par le VPN Tailscale. L'option demande à Tailscale le certificat du nom de l'hôte (`https://NOM.RESEAU.ts.net:8006`), le donne à Proxmox et installe la minuterie `pve-watch-cert.timer`, qui le renouvelle. Elle retire aussi la configuration ACME de Proxmox et la règle du port 80 créée par `--acme-setup`. À activer avant, dans la console de Tailscale, page DNS : MagicDNS et HTTPS Certificates.

### Hôte joint par Internet : validation par le port 80

```bash
sudo pve-watch.py --acme-setup                                  # montre les commandes, puis demande avant d'agir
sudo pve-watch.py --acme-setup --acme-domain pve.exemple.org    # si aucun nom n'est encore réglé dans Proxmox
```

Let's Encrypt vérifie le nom en se connectant au port 80 de l'hôte. L'option ouvre ce port dans le pare-feu de Proxmox, attend que la règle soit active, commande le certificat et vérifie qu'il est en place. Elle s'arrête avant tout changement si un programme écoute déjà sur le port 80, si le nom n'est pas dans le DNS ou s'il n'y a pas de compte ACME.

Le port reste ouvert, car Proxmox en a besoin à chaque renouvellement ; rien n'écoute dessus en dehors de la validation. Avec un module DNS (`acmedomain0: nom,plugin=...`), aucun port n'est ouvert.

La vérification est faite à chaque passage : alerte `CERT_WARN` jours avant l'expiration (20 par défaut ; Proxmox renouvelle à partir de 30).

## Courriel de l'hôte

`pve-watch.py` signale les courriels de l'hôte refusés par l'autre serveur pendant les dernières 24 heures, avec la raison : des alertes sont peut-être du nombre.

```bash
sudo pve-watch.py --postfix-ipv4     # Postfix envoie en IPv4 seulement ; montre les commandes, puis demande
```

À utiliser quand Gmail refuse les courriels envoyés en IPv6 par un serveur sans enregistrement PTR. Gmail exige aussi un enregistrement SPF ou DKIM : le programme affiche alors l'enregistrement TXT à ajouter au DNS.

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

## Guide par profil

### Utilisateur normal (sans root)

**À quoi ça sert** : c'est la vue d'ensemble de l'hôte Proxmox et de tous ses invités : ce qui tourne, ce qui est arrêté, ce qui manque (sauvegardes, pare-feu). Vous ne pouvez pas le lancer sur l'hôte, mais l'administrateur peut vous transmettre son rapport.

**Ce que vous pouvez demander** : le rapport, avec la liste des problèmes les plus graves et la commande prévue pour chacun. Un problème marqué « pare-feu inactif » ou « sauvegarde ancienne » est à signaler tout de suite.

**Les alertes** : le programme n'envoie une alerte que pour un problème nouveau, avec un rappel après 24 heures et un message quand tout est revenu à la normale. Un silence signifie donc que rien de nouveau n'est apparu, pas que tout a été vérifié à la minute.

### Administrateur Odoo (root sur l'hôte Proxmox)

**Lancer la vue** :

```bash
sudo pve-watch.py                       # tableau et problèmes (environ 5 secondes par invité en marche)
sudo pve-watch.py --no-inside           # seulement ce que Proxmox sait : rapide
sudo pve-watch.py --alert-history 7     # ce qui est apparu ou disparu pendant 7 jours
```

`--no-inside` ne regarde pas dans les invités, donc il ne voit pas un pare-feu inactif ou un service en échec à l'intérieur. Utilisez-le pour un contrôle rapide seulement.

**Automatiser** : `sudo pve-watch.py --install-timer` lance une vérification toutes les 15 minutes, avec alertes sur les nouveautés. Quand un problème est trouvé, le programme finit avec le code 1 (à surveiller) ou 2 (problème) : `pve-watch.service` n'est pas marqué en échec pour autant. Il l'est seulement quand le programme lui-même n'a pas pu faire son travail (code 3).

**Ce que le programme surveille dans chaque invité en marche (en lecture seule)** : services en échec, pare-feu inactif, fail2ban arrêté, redémarrage requis, mises à jour de sécurité en attente, systèmes de fichiers pleins, version de la suite comparée à celle de l'hôte.

**Graphiques historiques** (InfluxDB et Grafana) : le programme dit ce qui ne va pas maintenant ; l'historique se regarde dans Grafana. La mise en place se fait en quatre étapes décrites dans la section « Graphiques » de la page : conteneur dédié, jetons d'écriture et de lecture, `METRICS_SERVER` et `METRICS_TOKEN` dans `/etc/default/pve-watch.conf` (mode 600), puis `sudo pve-watch.py --metrics-setup`.

**Quand s'inquiéter** : une sauvegarde ancienne de plus de 36 heures, un pool ZFS dégradé, un disque SMART en échec, ou une tâche Proxmox en échec dans les dernières 24 heures.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
usage : pve-watch.py [--acme-domain NAME] [--acme-setup] [--alert-history [DAYS]] [--anonymize]
                    [--backup-exclude IDS] [--backup-max-age HOURS] [--cert-warn DAYS]
                    [--changelog] [--chat-thread CHANNEL/THREAD] [-c FILE] [--config-merge]
                    [--disk-warn PERCENT] [--exclude IDS] [--guests IDS] [-h] [--install-timer]
                    [--json] [--lang LANG] [--mail-to ADDRESS] [--mem-warn PERCENT] [--menu]
                    [--metrics-bucket NAME] [--metrics-id ID] [--metrics-org NAME]
                    [--metrics-port PORT] [--metrics-proto PROTO] [--metrics-server HOST]
                    [--metrics-setup] [--no-config-check] [--no-host-health] [--no-inside]
                    [--notify] [--postfix-ipv4] [--report-err] [--storage-warn PERCENT]
                    [--tailscale-renew] [--tailscale-setup] [--tasks-hours HOURS] [--theme N]
                    [--uninstall-timer] [-v] [--version] [--yes]

Vue d'ensemble d'un serveur Proxmox VE : l'hôte et chaque conteneur et VM dans un tableau, puis
les problèmes trouvés (pools, stockages, tâches en échec, sauvegardes, services, pare-feu, mises à
jour, disques pleins, alertes des programmes de la suite), avec des alertes quand quelque chose de
nouveau apparaît.

options :
  --acme-domain NAME    Avec --acme-setup : nom public de l'hôte (défaut : les noms déjà réglés
                        dans Proxmox, sinon le nom complet de l'hôte) ; clé ACME_DOMAIN
  --acme-setup          Obtenir le certificat de Let's Encrypt pour l'interface web de Proxmox :
                        ouvre le port 80 de l'hôte dans le pare-feu de Proxmox (nécessaire aussi à
                        chaque renouvellement), puis commande le certificat ; montre les commandes
                        et demande avant. Puis quitter
  --alert-history [DAYS]
                        Afficher les problèmes apparus ou disparus pendant les DAYS derniers jours
                        (défaut : 7), puis quitter
  --anonymize           Anonymise ce qui est affiché (adresses IP, courriels, identifiants,
                        jetons) par des pseudonymes stables ; clé ANONYMIZE
  --backup-exclude IDS  Invités sauvegardés autrement (odoo-backup.sh...) : aucune alerte sur
                        leurs sauvegardes Proxmox ; clé BACKUP_EXCLUDE
  --backup-max-age HOURS
                        Alerte quand la dernière sauvegarde d'un invité est plus ancienne (défaut
                        : 36 ; 0 : aucune vérification) ; clé BACKUP_MAX_AGE
  --cert-warn DAYS      Alerte quand le certificat de l'interface web expire dans moins de DAYS
                        jours (défaut : 20, Proxmox le renouvelle à partir de 30 ; 0 : aucune
                        vérification) ; clé CERT_WARN
  --changelog           Afficher le journal des modifications
  --chat-thread CHANNEL/THREAD
                        Avec --notify : fil de discussion Odoo des alertes, par odoo-chat-post.py
                        (défaut : Odoo-Erreurs/Linux ; vide : aucun) ; clé CHAT_THREAD
  -c, --config FILE     Configuration file to read ALONE (otherwise: /etc/default/pve-watch.conf,
                        then the personal file .pve-watch.conf; keys ACME_DOMAIN, BACKUP_EXCLUDE,
                        BACKUP_MAX_AGE, CERT_WARN, CHAT_THREAD, DISK_WARN, EXCLUDE, GUESTS,
                        LANGUAGE, MAIL_TO, MEM_WARN, METRICS_*, NO_CONFIG_CHECK, NO_HOST_HEALTH,
                        NO_INSIDE, STORAGE_WARN, TASKS_HOURS, VERBOSE)
  --config-merge        Réécrire le fichier de configuration d'après la NOUVELLE configuration par
                        défaut (exemple de la langue actuelle), en gardant les valeurs du fichier
                        lu jusqu'ici ; l'ancien fichier est d'abord copié en FICHIER.bak-AAAAMMJJ-
                        HHMMSS (avec -c : ce fichier seulement). Puis quitter
  --disk-warn PERCENT   Un disque d'invité est presque plein à partir de cette utilisation (défaut
                        : 90 ; 97 : problème) ; clé DISK_WARN
  --exclude IDS         Invités laissés hors de la vue d'ensemble, par numéro ; clé EXCLUDE
  --guests IDS          Seulement ces conteneurs et VM, par numéro (101,105,433) ou « all »
                        (défaut) ; clé GUESTS
  -h, --help            affiche cette aide et quitte
  --install-timer       Installer une minuterie systemd qui lance --notify toutes les 15 minutes,
                        puis quitter (root)
  --json                Afficher la vue d'ensemble en JSON (pour un autre programme) au lieu du
                        tableau
  --lang LANG           Langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --mail-to ADDRESS     Avec --notify : destinataire du courriel (défaut : root, transmis par
                        Proxmox à l'adresse de root@pam) ; clé MAIL_TO
  --mem-warn PERCENT    Mémoire de l'hôte ou d'un invité presque pleine à partir de cette
                        utilisation (défaut : 90) ; clé MEM_WARN
  --menu                menu interactif des opérations courantes (dialog si installé ; terminal
                        requis)
  --metrics-bucket NAME
                        Avec --metrics-setup : bucket InfluxDB (défaut : proxmox) ; clé
                        METRICS_BUCKET
  --metrics-id ID       Avec --metrics-setup : nom du serveur de métriques dans Proxmox (défaut :
                        pve-watch-influxdb) ; clé METRICS_ID
  --metrics-org NAME    Avec --metrics-setup : organisation InfluxDB (défaut : proxmox) ; clé
                        METRICS_ORG
  --metrics-port PORT   Avec --metrics-setup : port d'InfluxDB (défaut : 8086) ; clé METRICS_PORT
  --metrics-proto PROTO
                        Avec --metrics-setup : http ou https (défaut : http) ; clé METRICS_PROTO
  --metrics-server HOST
                        Avec --metrics-setup : adresse d'InfluxDB (un conteneur LXC de l'hôte, par
                        exemple) ; clé METRICS_SERVER
  --metrics-setup       Envoyer les métriques de Proxmox (hôte, invités, stockages) à InfluxDB,
                        pour les graphiques de Grafana : crée ou met à jour le serveur de
                        métriques (le jeton est lu dans METRICS_TOKEN de la configuration, jamais
                        sur la ligne de commande), puis quitter
  --no-config-check     Ne pas vérifier les fichiers communs de /etc/default dans les invités
                        (pve-config-sync.py --check) ; clé NO_CONFIG_CHECK
  --no-host-health      Ne pas lancer host-perf-audit.py --health (compteurs SMART, messages du
                        noyau) ; clé NO_HOST_HEALTH
  --no-inside           Ne pas regarder dans les invités (seulement ce que Proxmox en sait) ; clé
                        NO_INSIDE
  --notify              Envoyer les problèmes quand quelque chose est nouveau (journal du système,
                        courriel, fil Odoo) ; rappel après 24 heures ; un message quand tout est
                        revenu à la normale
  --postfix-ipv4        Faire envoyer Postfix, le serveur de courriel de l'hôte, en IPv4 seulement
                        (inet_protocols=ipv4, puis redémarrage), quand Gmail refuse ses courriels
                        en IPv6 ; montre les commandes et demande avant. Puis quitter
  --report-err          Afficher à la fin un rapport d'erreurs à copier-coller (programme,
                        version, serveur, échecs, avertissements)
  --storage-warn PERCENT
                        Un stockage de Proxmox est presque plein à partir de cette utilisation
                        (défaut : 85 ; 95 : problème) ; clé STORAGE_WARN
  --tailscale-renew     Renouveler au besoin le certificat installé par --tailscale-setup (ce que
                        lance sa minuterie quotidienne), puis quitter
  --tailscale-setup     Pour un hôte joint par Tailscale : donner à l'interface web (port 8006) le
                        certificat de son nom Tailscale, sans ouvrir de port, et installer une
                        minuterie quotidienne de renouvellement ; retire la configuration de
                        --acme-setup ; montre les commandes et demande avant. Puis quitter
  --tasks-hours HOURS   Tâches Proxmox en échec des HOURS dernières heures (défaut : 24) ; clé
                        TASKS_HOURS
  --theme N             Thème de couleurs : 0 = les couleurs du terminal (défaut) ; 1 = fond
                        sombre ; 2 = fond clair ; 3 = fond sombre, contraste élevé ; 4 = fond
                        clair, contraste élevé (THEME dans le fichier de configuration ou dans
                        app-default.conf)
  --uninstall-timer     Retirer la minuterie de --install-timer, puis quitter
  -v, --verbose         Afficher chaque commande lancée
  --version             affiche la version et quitte
  --yes                 Avec --acme-setup, --metrics-setup, --postfix-ipv4 ou --tailscale-setup :
                        sans question
```
<!-- AIDE:FIN -->
