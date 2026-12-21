# sync-crowdsec-blocklist.sh - liste communautaire CrowdSec au pare-feu

Télécharge la liste communautaire de CrowdSec et la charge dans **deux ensembles d'adresses** (`crowdsec-blocklist-v4` et `-v6`) que le pare-feu rejette. L'agent CrowdSec n'est pas nécessaire.

- **Chargement atomique** : l'ensemble est remplacé d'un coup, jamais vide ni à moitié rempli ; nginx n'est pas rechargé.
- **Protection contre une liste tronquée** : `--min-ips` refuse une liste plus petite que prévu, et `--max-drop` / `--max-rise` refusent une liste qui a fondu ou gonflé d'un coup. L'ensemble précédent reste alors en place.
- **Les adresses de confiance ne sont jamais bloquées** : liste blanche et lieux `[protégée]`.

> **Droits** : un utilisateur ordinaire peut lancer `--dry-run` (téléchargement et analyse, sans rien modifier). Synchroniser, lire l'état complet, installer le cron ou le crochet ufw demandent root (rôle `rlq-admin-all`, aucun rôle de bénévole ne couvre ces commandes).

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Options avancées (root)](#options-avancées-root)
- [Ce que voit l'équipe](#ce-que-voit-léquipe)
- [Guide par profil](#guide-par-profil)
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

```bash
sync-crowdsec-blocklist.sh --dry-run      # télécharge et analyse la liste, ne change rien
sync-crowdsec-blocklist.sh --help         # toutes les options
```

> **Source** : par défaut, la liste vient d'un dépôt GitHub tiers et non officiel (`Y3ll0w/CrowdSec-CAPI-Decisions`), et non de l'API officielle de CrowdSec. Elle n'est ni épinglée par empreinte ni signée. Les garde-fous (`--min-ips`, `--max-drop`, exclusion des CDN et des plages privées) limitent les dégâts, mais aucun plafond n'existe encore à la hausse : une liste compromise pourrait bloquer beaucoup d'adresses d'un coup. Pour une autre source, utiliser `--source`.

## Options avancées (root)

```bash
sudo sync-crowdsec-blocklist.sh                          # synchroniser maintenant
sudo sync-crowdsec-blocklist.sh --install-cron --cron-hours 6 --ufw-hook   # synchronisation automatique et crochet ufw
sudo sync-crowdsec-blocklist.sh --status                 # dernière synchronisation, échec en cours, taille, adresses protégées
sudo sync-crowdsec-blocklist.sh --blocked --top 20       # adresses réellement rejetées (compteurs du pare-feu)
sudo sync-crowdsec-blocklist.sh --uninstall-cron              # retire cron, règles et ensembles
```

- `--ufw-hook` réinsère les règles à chaque rechargement d'ufw, sinon un `ufw reload` les effacerait.
- `--install-cron` avec `--cron-hours N` règle l'intervalle en heures.

## Ce que voit l'équipe

`app-log-live.py` marque les adresses présentes dans ces ensembles `[banni : CrowdSec]`. À chaque synchronisation, les paquets rejetés depuis la synchronisation précédente sont ajoutés à `/var/lib/sync-crowdsec-blocklist/blocked-daily.tsv` (date, paquets, adresses) : `attack-daily-report.py` en tire sa colonne `fw_blocked`, les paquets bloqués au pare-feu chaque jour. Pour lever une adresse bloquée par la liste CrowdSec, `sudo nginx-log-audit.sh --unban IP` ajoute une exception permanente à la liste de synchronisation : sans elle, la prochaine synchronisation la rebloquerait.

## Guide par profil

### Utilisateur normal (sans root)

**À quoi ça sert** : la liste CrowdSec regroupe des adresses signalées par une communauté mondiale comme malveillantes. Le programme les bloque au pare-feu avant même qu'elles n'atteignent nginx. En tant qu'utilisateur normal, vous pouvez seulement voir ce qui serait fait.

**Pas à pas** :

1. Simuler une synchronisation, sans rien changer :
   ```bash
   sync-crowdsec-blocklist.sh --dry-run
   ```
2. Lire le nombre d'adresses qui seraient chargées. Une liste qui chute brutalement est un signe de problème côté source : signalez-le.

**Pourquoi un bénévole se pose la question** : un visiteur légitime bloqué peut avoir une adresse présente dans la liste. Dans ce cas, transmettez son adresse à l'administrateur, qui pourra l'exempter (voir ci-dessous).

### Administrateur Odoo (root)

**Mise en place** (une seule fois) :

```bash
sudo sync-crowdsec-blocklist.sh --install-cron --cron-hours 6 --ufw-hook
```

- `--cron-hours 6` : une synchronisation toutes les six heures.
- `--ufw-hook` : réinsère les règles à chaque `ufw reload`, sinon un rechargement du pare-feu les efface.

**Surveillance courante** :

```bash
sudo sync-crowdsec-blocklist.sh --status        # dernière synchronisation, échec éventuel, taille
sudo sync-crowdsec-blocklist.sh --blocked --top 20   # adresses réellement rejetées par le pare-feu
```

**Protections du chargement** :

- L'ensemble est remplacé d'un coup : jamais à moitié rempli.
- `--min-ips` refuse une liste trop petite (source tronquée).
- `--max-drop` refuse une liste qui a fondu d'un coup. L'ensemble précédent reste alors en place : c'est normal, la synchronisation a simplement été refusée.

**Exempter une adresse légitime** :

```bash
sudo nginx-log-audit.sh --unban 198.51.100.4 --reason "membre légitime, vérifié"
```

**Retirer le programme** : `sudo sync-crowdsec-blocklist.sh --uninstall-cron` retire cron, règles et ensembles, sans toucher au reste du pare-feu.

### Hôte Proxmox (root)

La même liste protège l'hôte lui-même : SSH et l'interface web (port 8006). Le trafic vers les conteneurs et les VM n'est pas filtré ici ; chaque machine garde sa propre liste.

```bash
sudo sync-crowdsec-blocklist.sh --install-cron --cron-hours 6
sudo sync-crowdsec-blocklist.sh --status
```

- `iptables-persistent` n'est jamais installé sur l'hôte : il sauvegarderait aussi les chaînes du pare-feu de Proxmox. Au démarrage, l'entrée `@reboot` du cron recrée ensembles et règles.
- La règle DROP est placée devant le saut vers `PVEFW-INPUT` (pare-feu de Proxmox) et y est remise à chaque synchronisation : un paquet accepté par le pare-feu de Proxmox n'atteindrait jamais une règle placée après.
- Ne sont jamais bloqués : la liste blanche et les lieux protégés (`/etc/default/nginx-tools-*.conf`, même sans nginx), les adresses de l'hôte, les autres nœuds de la grappe (`/etc/pve/corosync.conf`, `/etc/pve/.members`) et Tailscale (100.64.0.0/10).

## Toutes les options

<!-- AIDE:DEBUT -->
```text
Usage : sync-crowdsec-blocklist.sh [OPTION]...
Importe la liste communautaire de CrowdSec dans deux ipsets (IPv4, IPv6) bloqués au pare-feu.

Options (par ordre alphabétique) :
  --anonymize                  anonymise ce qui est affiché (adresses IP, courriels, identifiants, jetons) par des pseudonymes stables ; clé ANONYMIZE
  --blocked                    IP de la liste effectivement bloquées (compteurs du pare-feu)
  --changelog                  affiche le journal des modifications
  -c, --config FILE            fichier de configuration à lire SEUL (sinon : /etc/default/sync-crowdsec-blocklist.conf, puis ~/.sync-crowdsec-blocklist.conf ;
                               clés : CRON_HOURS, LANGUAGE, MAX_DROP, MAX_RISE, MIN_IPS, SOURCE, STALE_DAYS, TOP, VERBOSE)
  --config-merge               réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut en gardant ses valeurs (copie FICHIER.bak-AAAAMMJJ-HHMMSS), puis quitte
  --cron-hours N               avec --install-cron : intervalle en heures
  --dry-run                    télécharger et analyser la liste, sans rien modifier
  -h, --help                   affiche cette aide et quitte
  --install-cron               synchronisation automatique (fichier cron)
  --lang LANG                  langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --max-drop PCT               refuse une liste plus petite de PCT % que la dernière acceptée (défaut 50 ; 0 = pas de contrôle)
  --max-rise PCT               refuse une liste plus grande de PCT % que la dernière acceptée (défaut 100 ; 0 = pas de contrôle)
  --menu    menu interactif des opérations courantes (dialog si installé ; terminal requis)
  --min-ips N                  taille minimale acceptée de la liste (protection contre une liste tronquée)
  --report-err                 afficher à la fin un rapport d'erreurs à copier-coller (programme, version, serveur,
                               échecs, avertissements) ; désactive couleurs et questions interactives
  --source URL                 autre source de la liste
  --stale-days N               âge au-delà duquel la liste est signalée périmée
  --status                     état : dernière synchronisation, échec en cours, taille, IP protégées
  --theme N                    thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (THEME dans la configuration)
  --top N                      avec --blocked : nombre d'IP affichées
  --ufw-hook                   installer le crochet ufw (règles réinsérées à chaque rechargement d'ufw)
  --ufw-hook-remove            retirer le crochet ufw
  --ufw-start                  (interne) appelé par le crochet ufw
  --uninstall-cron                  retirer cron, règles et ipsets
  -v, --verbose                affiche chaque commande lancée
  --version                    affiche la version et quitte
```
<!-- AIDE:FIN -->
