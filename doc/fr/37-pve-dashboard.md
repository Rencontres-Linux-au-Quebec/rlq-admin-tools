# pve-dashboard.py - tableau de bord en direct de l'hôte Proxmox et de ses invités

Tous les conteneurs LXC et les VM sur un seul écran, relus chaque minute, les problèmes en premier. Pour le détail d'un serveur, ouvrir son `app-log-live.py`.

> **Droits** : root, sur l'hôte Proxmox (rôle `rlq-admin-all`). Lecture seule.

## Sommaire

- [Pour commencer](#pour-commencer)
- [Les touches](#les-touches)
- [Ce que montre l'écran](#ce-que-montre-lécran)
- [D'où viennent les données](#doù-viennent-les-données)
- [Configuration](#configuration)
- [Limites](#limites)
- [Toutes les options](#toutes-les-options)

## Pour commencer

1. Dans chaque serveur, avec la suite à jour : `sudo app-log-live.py --install-service`. Si le service existe déjà : `sudo systemctl restart app-log-live`.
2. Sur l'hôte Proxmox, une seule fois : `sudo pve-watch.py --install-timer`.
3. Sur l'hôte :

```bash
sudo pve-dashboard.py                 # l'écran en direct
sudo pve-dashboard.py --interval 30   # relu toutes les 30 secondes
sudo pve-dashboard.py --once          # une fois, puis quitter
```

## Les touches

| Touche | Effet |
|---|---|
| flèches, puis Entrée | ouvre `app-log-live.py` du conteneur choisi ; le quitter ramène au tableau |
| `d` | tous les problèmes, ou retour au tableau |
| `r` | relire maintenant |
| `q` | quitter |

## Ce que montre l'écran

| Colonne | Contenu |
|---|---|
| ÉTAT | PROBLÈME, SANS NOUVELLES, À SURVEILLER, OK ou arrêté |
| 5xx/h, ERREURS/h, ATTAQUES/h, BANNIES/h | la dernière heure seulement |
| À METTRE À JOUR | MAJ-SYS, MAJ-NGX, MAJ-CFG, MAJ-SVC (voir [app-log-live.py](07-app-log-live.md)) |
| NOUVELLES | âge des données du serveur |

Un serveur dont les données ont plus de 3 minutes est marqué **SANS NOUVELLES**, jamais OK. « pas de service » : le service `app-log-live` n'a jamais écrit dans ce serveur ; seules les mesures de Proxmox sont connues. Un terminal étroit perd les colonnes de droite.

Sous le tableau, les problèmes sont en colonnes : état, numéro, serveur, puis le problème. Le même problème sur plusieurs serveurs n'est écrit qu'une fois. Une ligne qui commence par `$` donne la commande à lancer.

## D'où viennent les données

- **Processeur, mémoire, disque** : les mesures que Proxmox fait déjà, lues dans un seul fichier de `/etc/pve`.
- **Santé, erreurs, attaques, bannissements** : `/var/lib/app-log-live/dashboard.json`, écrit chaque minute par le service `app-log-live` de chaque serveur. Il est lu directement dans un conteneur, et par l'agent invité QEMU dans une VM.
- **Disque d'une VM** : Proxmox ne le mesure pas, il est demandé à la VM en même temps.
- **Mémoire d'une VM** : demandée à la VM, sans le cache (total moins `available` de la commande `free`), car Proxmox compte le cache comme utilisé. Si la VM ne répond pas, le chiffre de Proxmox est affiché avec `≤` : c'est un maximum, sans alerte.
- **Mémoire de l'hôte** : sans le cache de ZFS, affiché à part, car il est rendu au besoin.
- **Secours pour une VM** : si l'agent invité ne répond pas, ssh avec le compte de `collect-all-advise.sh`. Il faut `SSH_USER` et `VM_HOST_430=ADRESSE` (et `VM_PORT_430` si le port n'est pas 22) dans `/etc/default/collect-all-advise.conf`.
- **Sauvegardes, certificats, mises à jour** : le dernier passage de `pve-watch.py`, toutes les 15 minutes. C'est lui qui envoie les alertes, pas le tableau de bord.
- **Mises à jour de nuit** : le dernier passage de [pve-nightly-update.py](42-pve-nightly-update.md) : service qui n'est pas revenu, mise à jour ou redémarrage reporté, passage coupé.

## Configuration

`/etc/default/pve-dashboard.conf`, puis `~/.pve-dashboard.conf`. Clés importantes : `INTERVAL` (secondes entre deux lectures), `GUESTS` et `EXCLUDE` (quels serveurs).

## Limites

- Une VM Windows n'est pas lue : seules les mesures de Proxmox sont affichées.
- Entrée n'ouvre pas une VM : l'agent invité ne donne pas de terminal. Le tableau indique la commande à lancer par ssh.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
usage : pve-dashboard.py [--anonymize] [--changelog] [-c FILE] [--config-merge] [--exclude IDS]
                        [--guests IDS] [-h] [--interval SECONDS] [--json] [--lang LANG] [--menu]
                        [--once] [--report-err] [--theme N] [-v] [--version]

Tableau de bord en direct de l'hôte Proxmox et de ses conteneurs LXC et VM : mesures de Proxmox,
santé, erreurs, attaques et bannissements de la dernière heure, mises à jour à lancer, relus
chaque minute. Lecture seule.

options :
  --anonymize         Anonymise ce qui est affiché (adresses IP, courriels, identifiants, jetons)
                      par des pseudonymes stables ; clé ANONYMIZE
  --changelog         Afficher le journal des modifications
  -c, --config FILE   Fichier de configuration à lire SEUL (sinon : /etc/default/pve-
                      dashboard.conf, puis le fichier personnel .pve-dashboard.conf ; clés
                      EXCLUDE, GUESTS, INTERVAL, LANGUAGE, THEME, VERBOSE)
  --config-merge      Réécrire le fichier de configuration d'après la NOUVELLE configuration par
                      défaut (exemple de la langue actuelle), en gardant les valeurs du fichier lu
                      jusqu'ici ; l'ancien fichier est d'abord copié en FICHIER.bak-AAAAMMJJ-
                      HHMMSS (avec -c : ce fichier seulement). Puis quitter
  --exclude IDS       Invités non affichés, par numéro : 120,430 ; clé EXCLUDE
  --guests IDS        Les conteneurs et VM, par numéro (101,105,433) ou « all » (défaut : tous,
                      modèles exclus) ; clé GUESTS
  -h, --help          affiche cette aide et quitte
  --interval SECONDS  Secondes entre deux lectures (10 à 3600, défaut : 60) ; clé INTERVAL
  --json              Afficher les données une fois en JSON (pour un autre programme), puis
                      quitter
  --lang LANG         Langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --menu              menu interactif des opérations courantes (dialog si installé ; terminal
                      requis)
  --once              Afficher le tableau une fois, puis quitter (toujours ainsi sans terminal) ;
                      code de sortie 2 s'il y a un problème, 1 s'il y a un point à surveiller
  --report-err        Afficher à la fin un rapport d'erreurs à copier-coller (programme, version,
                      serveur, échecs, avertissements)
  --theme N           Thème de couleurs : 0 = les couleurs du terminal (défaut) ; 1 = fond sombre
                      ; 2 = fond clair ; 3 = fond sombre, contraste élevé ; 4 = fond clair,
                      contraste élevé (THEME dans le fichier de configuration ou dans app-
                      default.conf)
  -v, --verbose       Afficher chaque commande lancée (avec --once)
  --version           affiche la version et quitte
```
<!-- AIDE:FIN -->
