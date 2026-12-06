# host-perf-audit.py - ce qui limite les performances d'un hôte Proxmox

À lancer **sur l'hôte Proxmox** (dans un conteneur, les vrais disques ne sont pas visibles). Le programme mesure pendant une durée choisie, d'une minute à une journée entière, puis donne un verdict par ressource, la réponse à la question « des disques SSD sont-ils justifiés ? » et les réglages à changer.

> **Droits** : root (rôle `rlq-admin-all`). En utilisateur ordinaire, le rapport est incomplet : ZFS, SMART et les invités ne sont pas lisibles.

## Sommaire

- [Pour commencer](#pour-commencer)
- [Ce qui est mesuré](#ce-qui-est-mesuré)
- [Des disques SSD sont-ils justifiés ?](#des-disques-ssd-sont-ils-justifiés)
- [Réglages](#réglages)
- [Santé, invités et alertes](#santé-invités-et-alertes)
- [Options avancées](#options-avancées)
- [Toutes les options](#toutes-les-options)

## Pour commencer

```bash
sudo host-perf-audit.py                                   # une minute, un échantillon toutes les 5 secondes
sudo host-perf-audit.py --duration 4h                     # les heures chargées : un échantillon toutes les 60 secondes
sudo host-perf-audit.py --duration 24h --csv /root/perf.csv   # une journée entière, un fichier pour tableur
sudo host-perf-audit.py --health --inside                 # vérification rapide, sans mesure
```

## Ce qui est mesuré

- **Processeur** : occupation, attente des entrées-sorties, temps pris par un autre hyperviseur (steal), charge.
- **Mémoire** : mémoire disponible, swap, attente de la mémoire, ARC de ZFS.
- **Disques** : pour chaque disque (HDD, SSD ou NVMe) : temps occupé, opérations et Mo par seconde, attente par lecture et par écriture, état SMART quand `smartctl` est installé.
- **ZFS** : pour chaque pool, espace utilisé, fragmentation, état, scrub en cours, périphériques spéciaux, propriétés des datasets.
- **Réseau** : reçu et envoyé par interface, erreurs et pertes.
- **Invités** : pour chaque conteneur et VM en marche : processeur, mémoire, disque, à l'intérieur de l'invité.

Le programme est léger : il lit quelques petits fichiers, baisse sa propre priorité, et les commandes ne tournent qu'une fois. **Ctrl-C** pendant la mesure l'arrête et donne quand même le rapport sur les échantillons déjà pris.

## Des disques SSD sont-ils justifiés ?

- **Oui** quand les HDD sont un goulot mesuré : des tâches attendent le disque une bonne partie du temps, ou un disque est occupé plus de 85 % du temps avec des opérations lentes. Le rapport propose d'abord les étapes les moins chères : un ARC plus grand, un SSD spécial en miroir, un SSD de journal (SLOG) pour les écritures synchrones de PostgreSQL, puis des SSD pour le pool de l'invité le plus actif.
- **Pas encore** quand les disques ne ralentissent qu'aux pointes : mesurer sur une journée entière, sauvegardes comprises.
- **Non** quand les disques ne sont pas la limite : une lenteur au premier chargement après un redémarrage vient souvent du cache froid, pas du type de disque.

## Réglages

Chaque suggestion a une priorité (haute, moyenne, faible). Les réglages **sans risque et réversibles** sont proposés une par une avec `--apply` : `compression=lz4` et `atime=off` d'un dataset ZFS, `zfs_arc_max`, `vm.swappiness`. Les conseils matériels et les options des disques des VM sont expliqués, jamais modifiés : ils demandent une décision et un redémarrage de la VM.

## Santé, invités et alertes

- **`--health`** : compteurs SMART comparés à l'exécution précédente, état des pools ZFS, RAID, messages du noyau, espace, sauvegardes. Code de sortie 0 (rien), 1 (à surveiller) ou 2 (problème).
- **`--inside`** : regarde dans chaque invité en lecture seule : conteneurs Docker qui redémarrent en boucle, services en échec, journaux qui débordent, disques pleins.
- **`--install-timer`** : la même vérification chaque heure, avec une alerte par courriel quand il y a du nouveau.

## Options avancées

```bash
sudo host-perf-audit.py --apply                           # rapport, puis les réglages sans risque, un par un
sudo host-perf-audit.py --export-ai                       # rapport et état brut dans un fichier Markdown, mots de passe masqués
sudo host-perf-audit.py --install-timer
sudo host-perf-audit.py --guest-run --guests 101,104,105  # lance nginx-hardening.sh --update dans chaque invité, après confirmation
sudo host-perf-audit.py --guest-sync --guest-run --guests 101,104,105   # copie la suite dans chaque invité, puis la lance
```

- Les commandes **modifiantes** (`[modif.]` dans le rapport) ne sont lancées qu'après un « y », en root, dans un terminal.
- `--guest-sync` copie le dossier de la suite dans `/opt/rlq-admin-tools` de chaque invité ; l'ancienne copie reste en `/opt/rlq-admin-tools.previous`.

## Toutes les options

{{HELP}}
