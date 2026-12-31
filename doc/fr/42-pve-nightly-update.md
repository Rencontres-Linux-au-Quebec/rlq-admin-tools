# pve-nightly-update.py - mises à jour de nuit des conteneurs et des VM

Met à jour les conteneurs LXC et les VM en marche d'un **hôte Proxmox**, un après l'autre, après leurs sauvegardes. Les services sont relevés avant et comparés après.

> **Droits** : root, sur l'hôte Proxmox. L'hôte lui-même n'est jamais mis à jour ni redémarré.

## Pour commencer

```bash
sudo pve-nightly-update.py                         # état de chaque serveur, rien n'est changé
sudo pve-nightly-update.py --apply --guests 104    # mettre à jour un seul serveur, après une question
sudo pve-nightly-update.py --install-timer         # chaque nuit, de 3 h à 5 h
```

Essayer d'abord sur un serveur de développement, puis installer la minuterie.

## Ce qui se passe pour chaque serveur

1. **Attente** : aucune sauvegarde en cours, ni celle de Proxmox, ni celle d'Odoo, ni le contrôle d'AIDE ; personne dans Odoo ni dans une réunion BigBlueButton. Un serveur occupé est remis à plus tard, et le suivant est fait en attendant.
2. **Contrôles** : sauvegarde de moins de 30 heures, au moins 2 Go libres.
3. **Relevé** : ports ouverts (`ss`), services en marche, conteneurs Docker.
4. **Mise à jour** : `apt-get upgrade --with-new-pkgs`. Aucun paquet n'est retiré, et les fichiers de configuration modifiés sont gardés.
5. **Redémarrage**, seulement s'il est nécessaire et si personne n'est connecté (SSH, terminal ouvert depuis l'hôte, Odoo, BigBlueButton). Sinon, il est retardé. À la fin de la plage, il est remis à la nuit suivante.
6. **Comparaison** : tout ce qui tournait avant doit être revenu, en 15 minutes au plus.

Ce qui ne peut pas être lu compte comme occupé : un serveur n'est jamais redémarré à l'aveugle.

## En cas de problème

Le passage s'arrête : les serveurs suivants ne sont pas touchés, pour ne pas y répéter la même panne. Un courriel part, et une alerte apparaît dans [pve-dashboard.py](37-pve-dashboard.md). Elle y reste jusqu'à ce que ce soit réglé :

```bash
sudo pve-nightly-update.py --verify                  # tout est revenu : l'alerte disparaît
sudo pve-nightly-update.py --accept --guests 105     # service retiré exprès : ne plus l'attendre
```

Tant que l'alerte est là, ce serveur n'est pas mis à jour de nouveau. Une mise à jour ou un redémarrage reporté s'affiche aussi dans le tableau de bord, sans courriel.

## Heures et sauvegardes

La plage est `WINDOW` (`03:00-05:00`). Aucune mise à jour ne commence dans les 20 dernières minutes, et aucun redémarrage dans les 10 dernières ; un travail commencé se termine. Si l'hôte était éteint à 3 h, rien n'est fait pendant la journée.

Un serveur sauvegardé pendant la plage passe après sa sauvegarde avec `NOT_BEFORE`. Exemple pour une sauvegarde à 4 h :

```bash
# dans /etc/default/pve-nightly-update.conf
NOT_BEFORE=105=04:20
```

L'ordre est celui de `GUESTS`. Mettre le développement avant la production : si une mise à jour casse le développement, la production n'est pas touchée.

## Historique

```bash
sudo pve-nightly-update.py --history 7
journalctl -u pve-nightly-update.service
```

Les relevés avant et après sont gardés 60 jours dans `/var/lib/pve-nightly-update/reports/`. Le journal d'apt est dans chaque serveur : `/var/log/pve-nightly-update/`.

## Configuration

`/etc/default/pve-nightly-update.conf`, puis `~/.pve-nightly-update.conf`. Clés importantes : `WINDOW`, `GUESTS` et `EXCLUDE`, `NOT_BEFORE`, `REBOOT`, `MAIL_TO`.

## Limites

- Une session SSH oubliée retarde le redémarrage chaque nuit. Le tableau de bord donne le nom du compte.
- Un port ouvert ne prouve pas que l'application répond bien.
- Les images Docker (Greenlight, par exemple) ne sont pas mises à jour.
- Rien n'est restauré automatiquement après une panne.
- Pour garder un paquet à sa version, dans le serveur : `apt-mark hold PAQUET`.
- Une VM doit avoir l'agent invité QEMU. Une VM Windows est laissée de côté.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
usage : pve-nightly-update.py [--accept] [--anonymize] [--apply] [--backup-max-age HOURS]
                             [--busy-units UNITS] [--changelog] [--color WHEN] [-c FILE]
                             [--config-merge] [--exclude IDS] [--guests IDS] [-h]
                             [--history [DAYS]] [--ignore-ports PORTS] [--ignore-services NAMES]
                             [--install-timer] [--lang LANG] [--mail WHEN] [--mail-to ADDRESS]
                             [--menu] [--min-free MB] [--not-before ID=HH:MM] [--reboot WHEN]
                             [--report-err] [--scheduled] [--settle SECONDS] [--ssh-ignore NAMES]
                             [--theme N] [--uninstall-timer] [-v] [--verify] [--version]
                             [--window HH:MM-HH:MM] [--yes]

Met à jour la nuit les conteneurs LXC et les VM en marche de l'hôte Proxmox, l'un après l'autre,
après leurs sauvegardes : ports, services et disque sont vérifiés avant, le redémarrage attend que
personne ne soit connecté (SSH, BigBlueButton, Odoo), puis tout ce qui tournait avant doit être
revenu ; sinon, un courriel et une alerte dans pve-dashboard.py. Sans --apply : rapport seulement,
rien n'est changé. L'hôte lui-même n'est jamais mis à jour.

options :
  --accept              Avec --guests : ce qui manque dans ces invités est voulu (service retiré
                        exprès) ; l'alerte est retirée, puis quitter
  --anonymize           Anonymise ce qui est affiché (adresses IP, courriels, identifiants,
                        jetons) par des pseudonymes stables ; clé ANONYMIZE
  --apply               Mettre les serveurs à jour maintenant, après une question ; sans cette
                        option, rapport seulement
  --backup-max-age HOURS
                        Pas de mise à jour d'un invité sans sauvegarde depuis HOURS heures, par
                        Proxmox ou par odoo-backup.sh (défaut : 30 ; 0 : pas de contrôle) ; clé
                        BACKUP_MAX_AGE
  --busy-units UNITS    Services qui doivent être finis dans l'invité avant une mise à jour ou un
                        redémarrage (défaut : sauvegarde d'Odoo, AIDE, apt) ; clé BUSY_UNITS
  --changelog           Afficher le journal des modifications
  --color WHEN          Couleurs : auto = sur un terminal seulement (défaut) ; always = aussi dans
                        un tube ou un fichier (--color always | less -R) ; never = aucune (COLOR
                        dans le fichier de configuration ou dans app-default.conf)
  -c, --config FILE     Fichier de configuration à lire SEUL (sinon : /etc/default/pve-nightly-
                        update.conf, puis le fichier personnel .pve-nightly-update.conf ; clés
                        BACKUP_MAX_AGE, BUSY_UNITS, COLOR, EXCLUDE, GUESTS, IGNORE_PORTS,
                        IGNORE_SERVICES, LANGUAGE, MAIL, MAIL_TO, MIN_FREE, NOT_BEFORE, REBOOT,
                        SETTLE, SSH_IGNORE, THEME, VERBOSE, WINDOW)
  --config-merge        Réécrire le fichier de configuration d'après la NOUVELLE configuration par
                        défaut (exemple de la langue actuelle), en gardant les valeurs du fichier
                        lu jusqu'ici ; l'ancien fichier est d'abord copié en FICHIER.bak-AAAAMMJJ-
                        HHMMSS (avec -c : ce fichier seulement). Puis quitter
  --exclude IDS         Invités jamais mis à jour, par numéro : 120,430 ; clé EXCLUDE
  --guests IDS          Les conteneurs et VM, par numéro, dans l'ordre des mises à jour
                        (104,102,105) ou « all » (défaut : tous les invités en marche, par numéro)
                        ; clé GUESTS
  -h, --help            affiche cette aide et quitte
  --history [DAYS]      Afficher les mises à jour des DAYS derniers jours (défaut : 30), puis
                        quitter
  --ignore-ports PORTS  Ports laissés hors de la comparaison : tcp/9999 udp/16384-32768 (défaut :
                        udp/16384-32768, son et vidéo de BigBlueButton) ; clé IGNORE_PORTS
  --ignore-services NAMES
                        Services laissés hors de la comparaison (* permis), en plus de ceux qui
                        s'arrêtent d'eux-mêmes ; clé IGNORE_SERVICES
  --install-timer       Installer une minuterie systemd qui met les serveurs à jour chaque nuit au
                        début de WINDOW, puis quitter (root)
  --lang LANG           Langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --mail WHEN           Courriel à la fin d'un passage : problems (seulement s'il y a un problème,
                        défaut), always (toujours) ou never (jamais) ; clé MAIL
  --mail-to ADDRESS     Destinataire du courriel (défaut : root, transmis par Proxmox à l'adresse
                        de root@pam) ; clé MAIL_TO
  --menu                menu interactif des opérations courantes (dialog si installé ; terminal
                        requis)
  --min-free MB         Pas de mise à jour si un disque de l'invité a moins d'espace libre (défaut
                        : 2048 ; /boot : 300 au plus) ; clé MIN_FREE
  --not-before ID=HH:MM
                        Avec --scheduled : invités à ne pas mettre à jour avant une heure donnée,
                        après leur propre sauvegarde : 105=04:20 ; clé NOT_BEFORE
  --reboot WHEN         Redémarrage après la mise à jour : needed = quand le système le demande ou
                        quand des programmes utilisent encore des fichiers remplacés (défaut),
                        always (toujours) ou never (jamais) ; clé REBOOT
  --report-err          Afficher à la fin un rapport d'erreurs à copier-coller (programme,
                        version, serveur, échecs, avertissements)
  --scheduled           Avec --apply : seulement dans WINDOW, sans nouvelle mise à jour ni
                        redémarrage à la fin de cette plage (ce que lance la minuterie)
  --settle SECONDS      Après un redémarrage, temps laissé aux services pour revenir (60 à 3600,
                        défaut : 900) ; clé SETTLE
  --ssh-ignore NAMES    Comptes dont les sessions SSH ne retardent pas un redémarrage (compte d'un
                        robot) ; clé SSH_IGNORE
  --theme N             Thème de couleurs : 0 = les couleurs du terminal (défaut) ; 1 = fond
                        sombre ; 2 = fond clair ; 3 = fond sombre, contraste élevé ; 4 = fond
                        clair, contraste élevé (THEME dans le fichier de configuration ou dans
                        app-default.conf)
  --uninstall-timer     Retirer la minuterie de --install-timer, puis quitter
  -v, --verbose         Afficher chaque commande lancée, et les noms des services
  --verify              Revérifier les problèmes du dernier passage ; l'alerte disparaît quand
                        tous les services sont revenus. Puis quitter
  --version             affiche la version et quitte
  --window HH:MM-HH:MM  Heures des mises à jour de nuit, heure locale (défaut : 03:00-05:00) ;
                        après un changement : relancer --install-timer ; clé WINDOW
  --yes                 Avec --apply : aucune question (tâches planifiées)
```
<!-- AIDE:FIN -->
