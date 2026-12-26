# collect-daily-to-send.sh - un seul fichier à envoyer chaque jour

Crée sur l'hôte Proxmox un fichier `.tar` qui contient tout ce qu'il faut pour analyser les serveurs : attaques, bannissements, comptes, erreurs, pare-feu, disques, sauvegardes. Il lance [collect-all-advise.sh](28-collect-all-advise.md), puis ajoute l'état de l'hôte et **ce qui a changé depuis la dernière fois**. La collecte ne modifie rien dans les invités ; seuls les programmes que vous mettez dans `RUN_1`, `RUN_2`... peuvent le faire.

> **Droits** : root, sur l'hôte Proxmox. Le fichier contient de vraies adresses, des noms et des courriels : à envoyer seulement à une personne ou à un service de confiance.

## Pour commencer

```bash
sudo collect-daily-to-send.sh                     # crée le fichier du jour (plusieurs minutes)
sudo collect-daily-to-send.sh --setup             # pose de nouveau les questions du premier lancement
sudo collect-daily-to-send.sh --install-timer     # le crée chaque jour à TIMER_TIME (06:30)
```

**Au premier lancement**, dans un terminal, le programme pose quelques questions (Entrée garde la valeur proposée), montre le résultat, puis écrit `/etc/default/collect-daily-to-send.conf`. Il propose ensuite la minuterie et une première collecte. Sans terminal, il ne pose aucune question et n'écrit rien. `--setup` garde les autres réglages du fichier et en fait d'abord une copie.

Le fichier est `~/audit/collect-daily-to-send/collect-daily-to-send.HOTE.AAAA-MM-JJ__HH.tar` ; HH est l'heure du lancement (propriétaire root, lisible par `SEND_USER` grâce à une ACL). Les 7 derniers sont gardés (`--keep`) : avec deux collectes par jour, 7 fichiers ne couvrent que 3 ou 4 jours.

Le `.tar` n'est pas compressé en `.tar.xz` : les archives qu'il contient le sont déjà. Mesuré sur un vrai fichier : 40,3 Mo contre 39,7 Mo, soit 1,4 % de moins.

## Ce que contient le fichier

| Élément | Contenu |
|---|---|
| `README.txt` | l'ordre de lecture et la question à poser |
| `status.txt` | **statut de chaque programme** : ceux lancés avant la collecte, les minuteries de chaque machine, les fichiers qu'ils doivent écrire |
| `programs/` | sortie complète des programmes lancés avant la collecte |
| `errors/` | détail de chaque minuterie qui n'a pas fini avec le code 0 : son rapport, puis son journal |
| `MANIFEST.txt` | période, versions, **ce qui manque**, taille et SHA-256 de chaque fichier |
| `changes.txt` | ce qui a changé depuis le fichier précédent : comptes (système, Greenlight et Odoo, sans courriel), ports ouverts, pare-feu, SSH, certificats, adresses, conteneurs Docker (image et état : en marche, arrêté avec son code), résultat de chkrootkit (sans les bannissements) |
| `host/` | vue d'ensemble de `pve-watch.py`, santé des disques, stockages, avertissements du journal, configuration de Proxmox (mots de passe et jetons masqués) |
| `host/glances-events.txt` | événements de Glances de la période : totaux, heures les plus chargées, processus. Demande `glances-events.py --install-service` sur l'hôte ([glances-events.py](38-glances-events.md)) |
| `state/MACHINE/` | pare-feu, ports, comptes, certificats, disques, minuteries (`timers.txt`) résultat de chkrootkit (`chkrootkit.txt`) et nouveaux changements de fichiers selon AIDE (`integrity.txt`, avec `system-hardening.sh` 1.30) de chaque machine |
| `state/MACHINE/log-summary.txt` | sommaire du journal systemd de la machine : problèmes du noyau, services en échec, **nouveaux messages** (absents des 7 jours précédents), messages en forte hausse, services devenus silencieux. Messages regroupés, sans adresse, courriel ni mot de passe. Demande la suite à jour dans la machine |
| `archives/` | rapports, journaux bruts des `LOG_DAYS` derniers jours, preuves d'injection SQL |
| `collection.txt` | ce que `collect-all-advise.sh` a affiché |

Les journaux bruts sont limités à 3 jours (`--log-days`) pour garder un fichier facile à envoyer. Les archives complètes restent celles de `collect-all-advise.sh`, dans `/var/lib/collect-all-advise/`.

## Programmes lancés chaque matin

`RUN_1`, `RUN_2`, etc., dans la configuration, nomment des programmes de la suite lancés **avant** la collecte, l'un après l'autre. Leur sortie est donc complète dans le fichier du jour, et une seule minuterie suffit.

```bash
# /etc/default/collect-daily-to-send.conf
RUN_1=pve-security-audit.py --html-odoo --html-odoo-lxc 105 --apply-security --apply-updates
SEND_USER=alice
TIMER_TIME=06:30
```

`--apply-security` et `--apply-updates` installent des mises à jour dans les invités. Pour refaire un fichier dans la journée sans relancer ces programmes : `--no-run`.

Dans `status.txt`, `[OK]` : terminé, fichier présent et récent. `[ATTN]` : le programme a trouvé quelque chose (code 1, ou 2 pour `pve-watch`), ou le fichier est ancien. `[FAIL]` : échec, minuterie arrêtée ou fichier absent. Sous une minuterie ou un programme qui n'est pas `[OK]`, les lignes `>` donnent la cause ; le détail complet est dans `errors/`. Un `[FAIL]` ne met pas `collect-daily-to-send.service` en échec : le service échoue seulement quand le fichier n'est pas créé.

## Espace disque de l'hôte

Avant de commencer, le programme regarde `/var` et `/home`, et les systèmes de fichiers du dossier de travail et de `DEST` s'ils sont ailleurs. Dans `status.txt` : `[FAIL]` sous `MIN_FREE_MB` (2048 Mo), `[ATTN]` sous le double, à partir de 90 % d'utilisation, ou quand les fichiers à garder (`KEEP`) ne tiendraient pas. S'il manque de place pour la collecte elle-même (512 Mo + 12 fois le dernier fichier), rien n'est lancé, aucun fichier n'est créé et le code de sortie est 1.

## Transfert du fichier

`SEND_USER` (ou `--send-user`) est le compte de l'hôte qui transfère le fichier. Il reçoit par ACL le droit de lire le fichier et de traverser ses dossiers, jamais celui d'écrire. L'accès est vérifié à la fin. Le dossier `/root` n'est jamais ouvert : choisir `DEST` ailleurs.

## Configuration

Fichiers lus : `/etc/default/collect-daily-to-send.conf`, puis `~/.collect-daily-to-send.conf`. Clés principales : `RUN_1`..., `SEND_USER`, `DEST`, `TIMER_TIME`, `DAYS`, `LOG_DAYS`, `KEEP`. Les réglages de la collecte (machines, anonymisation des rapports, adresses des VM) sont ceux de `collect-all-advise.conf`.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
Usage : collect-daily-to-send.sh [OPTION]...
Un seul fichier .tar à envoyer chaque jour pour l'analyse des serveurs (hôte Proxmox, root).

Options (par ordre alphabétique) :
  --changelog                  journal des modifications de ce programme
  -c, --config FILE            ce fichier de configuration SEUL
  --config-merge               réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut, en gardant ses valeurs, puis quitte
  --days N                     période des rapports en jours, de 1 à 366 (défaut 2 ; clé DAYS)
  --dest DIR                   dossier du fichier à envoyer (défaut : ~/audit/collect-daily-to-send ; clé DEST)
  -h, --help                   affiche cette aide et quitte
  --install-timer              installe un minuteur systemd quotidien à TIMER_TIME (root)
  --keep N                     nombre de fichiers gardés, de 1 à 366 (défaut 7 ; clé KEEP)
  --lang fr|en                 langue des messages et des rapports (clé LANGUAGE)
  --log-days N                 journaux bruts des N derniers jours, de 1 à 366 (défaut 3 ; clé LOG_DAYS)
  --menu                       menu interactif des opérations courantes (dialog si installé ; terminal requis)
  --no-run                     ne lance pas les programmes RUN_1, RUN_2... de la configuration : collecte seulement
  --report-err                 rapport d'erreurs à copier-coller à la fin
  --send-user USER             compte qui transfère le fichier : accès en lecture par ACL (défaut : l'utilisateur de sudo ; clé SEND_USER)
  --setup                      pose les questions du premier lancement, écrit le fichier de configuration, puis quitte (terminal requis)
  --theme N                    thème de couleurs, de 0 à 4 : 0 couleurs du terminal (défaut ; clé THEME)
  --uninstall-timer            retire le minuteur systemd (root)
  -v, --verbose                affiche chaque commande lancée (clé VERBOSE)
  --version                    affiche la version et quitte


Codes de sortie : 0 complet ; 1 fichier non créé ; 2 usage ; 3 fichier créé, mais incomplet ou avec des [FAIL] dans status.txt.
```
<!-- AIDE:FIN -->
