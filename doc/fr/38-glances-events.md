# glances-events.py - historique des événements de Glances, gardé sur disque

Enregistre en permanence les événements de Glances (attente des disques, mémoire, processeur, échange, charge) et en fait un rapport, repris chaque matin par [collect-daily-to-send.sh](34-collect-daily-to-send.md).

> **Droits** : root pour enregistrer et pour lire l'historique. Aucun port réseau ouvert.

## Sommaire

- [Pourquoi un enregistrement](#pourquoi-un-enregistrement)
- [Pour commencer](#pour-commencer)
- [Lire le rapport](#lire-le-rapport)
- [Configuration](#configuration)
- [Limites](#limites)
- [Toutes les options](#toutes-les-options)

## Pourquoi un enregistrement

Glances garde ses événements dans la mémoire d'une seule session, dix au maximum : ils disparaissent quand on la ferme. Son mode serveur (`glances -s`, le service installé par Debian) ne mesure que lorsqu'un client l'interroge. Le matin, il n'y a donc rien à lui demander sur la nuit.

## Pour commencer

```bash
sudo glances-events.py --install-service   # une seule fois : enregistre dès maintenant et à chaque démarrage
sudo glances-events.py                     # rapport de la dernière journée
sudo glances-events.py --days 7            # rapport des 7 derniers jours
```

Sur un hôte Proxmox, `system-hardening.sh --update` (1.32) installe aussi cet enregistrement et arrête le service `glances` de Debian.

Les seuils sont ceux de la configuration de Glances (`glances.conf`) : les mêmes événements que sur son écran.

## Lire le rapport

Dans un terminal, les couleurs disent où regarder (1.2). Elles ne suivent pas le mot CRITICAL de Glances, qui apparaît pour presque chaque attente des disques :

| Valeur | Jaune : à surveiller | Rouge : à regarder d'abord |
|---|---|---|
| Durée d'un événement | 10 minutes | 30 minutes, si l'événement est CRITICAL |
| Maximum de CPU_IOWAIT | 10 % | 20 % |
| Maximum de MEM | 80 % | 90 % |
| Maximum de MEMSWAP | 50 % | 80 % |
| Maximum de CPU | 80 % | 95 % |
| Durée totale d'un type | 10 % du temps enregistré | 30 %, s'il a au moins un CRITICAL |
| Occupation d'un disque | 70 % | 90 % |
| Attente des disques, du processeur, de la mémoire | 5 %, 10 %, 2 % | 15 %, 25 %, 10 % |

Un événement sous ces seuils est en gris, sur toute sa ligne. Le conteneur ou la VM le plus actif et l'heure la plus chargée sont en gras. Sans terminal (fichier, tube) ou avec `NO_COLOR`, il n'y a aucune couleur ; pour les garder dans `less` : `glances-events.py --color always | less -R`. `--theme` adapte les couleurs au fond du terminal.

- **Enregistré : N % de la période** : les périodes non mesurées sont nommées. « Aucun événement » ne porte que sur ce qui a été enregistré.
- **CPU_IOWAIT** : par défaut, Glances écrit CRITICAL dès qu'un seul processeur attend les disques, soit 100 divisé par le nombre de processeurs (2,1 % avec 48). Regarder la durée totale, le maximum et les heures.
- **MEM** : sur un hôte ZFS, le cache ARC compte comme de la mémoire utilisée, alors qu'il se libère au besoin. Un WARNING sans échange (MEMSWAP) est souvent normal.
- **Processus principaux** : ceux qui lisent ou écrivent le plus (CPU_IOWAIT), ou qui utilisent le plus de mémoire ou de processeur. Glances les donne pour CRITICAL seulement. `kvm` est une VM : la ligne « pendant ce temps » dit laquelle.
- **Pendant ce temps** (1.1, hôte Proxmox) : les deux conteneurs ou VM les plus actifs pendant l'événement, et le disque le plus occupé. Pour un conteneur ou une VM sur ZFS, les lectures servies par le cache comptent aussi. Un `rsync` lancé sur l'hôte n'appartient à aucun invité.
- **Ce qui limite le serveur** (1.1) : heure par heure, jour et nuit, la part du temps où des tâches ont attendu les disques, le processeur ou la mémoire (mesure PSI du noyau). C'est la meilleure mesure d'un goulot d'étranglement : elle ne dépend pas du nombre de processeurs. Mêmes seuils que [host-perf-audit.py](18-host-perf-audit.md), qui donne ensuite la cause et les réglages.

Code de sortie : 0 ; 1 quand l'enregistrement est arrêté ou absent ; 2 pour une erreur.

## Configuration

`/etc/default/glances-events.conf`, puis `~/.glances-events.conf`. Clés importantes : `INTERVAL` (secondes entre deux mesures), `KEEP_DAYS` (historique gardé, 183 jours). Historique : `/var/lib/glances-events/events-AAAA-MM.jsonl`.

## Limites

- Un événement de moins de 6 secondes n'est pas gardé par Glances.
- Un événement apparaît dans l'historique 30 secondes après sa fin ; avant, le rapport le montre « en cours ».

## Toutes les options

<!-- AIDE:DEBUT -->
```text
usage : glances-events.py [--anonymize] [--changelog] [-c FILE] [--config-merge] [--days N] [-h]
                         [--install-service] [--interval SECONDS] [--json] [--keep-days N]
                         [--lang LANG] [--menu] [--record] [--report-err] [--theme N]
                         [--uninstall-service] [-v] [--version]

Garde sur disque l'historique des événements de Glances (processeur, attente des disques, mémoire,
échange, charge), que Glances oublie quand on le ferme, et en donne le rapport : totaux par type,
heures les plus chargées, processus principaux, événements.

options :
  --anonymize          Anonymise ce qui est affiché (adresses IP, courriels, identifiants, jetons)
                       par des pseudonymes stables ; clé ANONYMIZE
  --changelog          Afficher le journal des modifications
  -c, --config FILE    Fichier de configuration à lire SEUL (sinon : /etc/default/glances-
                       events.conf, puis le fichier personnel .glances-events.conf ; clés DAYS,
                       INTERVAL, KEEP_DAYS, LANGUAGE, THEME, VERBOSE)
  --config-merge       Réécrire le fichier de configuration d'après la NOUVELLE configuration par
                       défaut (exemple de la langue actuelle), en gardant les valeurs du fichier
                       lu jusqu'ici ; l'ancien fichier est d'abord copié en FICHIER.bak-AAAAMMJJ-
                       HHMMSS (avec -c : ce fichier seulement). Puis quitter
  --days N             Période du rapport en jours, de 1 à 366 (défaut : 1) ; clé DAYS
  -h, --help           affiche cette aide et quitte
  --install-service    Installer et démarrer le service qui enregistre les événements (--record),
                       aussi à chaque démarrage du serveur (root)
  --interval SECONDS   Secondes entre deux mesures de --record (2 à 60, défaut : 5) ; clé INTERVAL
  --json               Afficher le rapport en JSON avec tous les événements (pour un autre
                       programme), puis quitter
  --keep-days N        Jours d'historique gardés par --record (31 à 3660, défaut : 183) ; clé
                       KEEP_DAYS
  --lang LANG          Langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --menu               menu interactif des opérations courantes (dialog si installé ; terminal
                       requis)
  --record             Enregistrer les événements jusqu'à l'arrêt (ce que lance le service)
  --report-err         Afficher à la fin un rapport d'erreurs à copier-coller (programme, version,
                       serveur, échecs, avertissements)
  --theme N            Thème de couleurs : 0 = les couleurs du terminal (défaut) ; 1 = fond sombre
                       ; 2 = fond clair ; 3 = fond sombre, contraste élevé ; 4 = fond clair,
                       contraste élevé (THEME dans le fichier de configuration ou dans app-
                       default.conf)
  --uninstall-service  Arrêter et retirer le service ; l'historique est gardé (root)
  -v, --verbose        Afficher chaque commande lancée
  --version            affiche la version et quitte
```
<!-- AIDE:FIN -->
