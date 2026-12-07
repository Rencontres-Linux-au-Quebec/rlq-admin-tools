# linux-scores.py - pointage quotidien de santé des serveurs Linux

Donne à chaque serveur Linux (hôte Proxmox, conteneur LXC, VM) un **pointage de 100 % à 0 % pour chaque jour**, calculé à partir des journaux collectés par `collect-all-advise.sh` : système, fail2ban, nginx, Odoo et PostgreSQL. Il lance aussi l'audit `lynis` sur chaque hôte de `HOSTS` et garde l'indice de durcissement et les suggestions.

**À lancer après la collecte** : d'abord `collect-all-advise.sh`, puis `linux-scores.py`.

> **Droits** : un utilisateur ordinaire peut calculer les pointages à partir d'un dossier de journaux **copié** et lisible (`--input`). La collecte, l'installation de Lynis et la configuration dans `/etc/default` demandent root.

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Lire le résultat](#lire-le-résultat)
- [Comment le pointage est calculé](#comment-le-pointage-est-calculé)
- [Lynis](#lynis)
- [Options avancées (root)](#options-avancées-root)
- [Limites](#limites)
- [Guide par profil](#guide-par-profil)
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

```bash
linux-scores.py --input DIR --days 14            # un dossier de journaux copié, les 14 derniers jours
linux-scores.py --no-lynis --lang fr            # sans audit Lynis, messages en français
linux-scores.py --help
```

## Lire le résultat

Les résultats vont dans `/var/lib/linux-scores/` (défaut, ou `--output`) :

- `linux-scores.html` : un seul fichier autonome, avec le résumé, une section par hôte, les jours avec pénalités, les liens RDAP des adresses attaquantes, les adresses bannies et les suggestions Lynis ;
- `scores.tsv` : une ligne par hôte et par jour ;
- `lynis/HOTE.dat` : le rapport Lynis de chaque hôte.

Un jour sans journal pour un hôte affiche **n/d**. Un jour avec des journaux et aucun événement affiche 100. Le dernier jour de la collecte peut être partiel.

## Comment le pointage est calculé

Chaque jour commence à 100 points ; chaque cause est plafonnée :

| Cause | Pénalité |
|---|---|
| réponses nginx 5xx (à partir de 20 requêtes) | 250 points par 100 % de 5xx, jusqu'à 25 |
| requêtes d'attaque (familles d'injection SQL) | 3 par requête, jusqu'à 30 |
| bannissements fail2ban | 3 par bannissement, jusqu'à 15 |
| échecs de connexion SSH | 1 par 20, jusqu'à 15 |
| erreurs système (mémoire, E/S, segfaults, unités en échec) | 5 par erreur, jusqu'à 20 |
| sondes nginx 444 | 1 par 100, jusqu'à 10 |
| réponses Odoo 5xx | 4 par réponse, jusqu'à 20 |
| requêtes Odoo lentes (5 s ou plus) | 1 par requête, jusqu'à 10 |
| lignes ERROR et CRITICAL, tracebacks d'Odoo | 1 par 5, jusqu'à 15 |
| lignes ERROR de PostgreSQL | 1 par 10, jusqu'à 10 |

**Arrêts d'Odoo** : les erreurs écrites pendant un arrêt d'Odoo (ou dans les 120 secondes qui suivent) **ne sont pas comptées** : elles sont l'effet de l'arrêt. Elles restent visibles à part, et un arrêt n'enlève aucun point par lui-même. Deux arrêts à moins de 120 secondes d'écart n'en font qu'un : une mise à jour redémarre souvent Odoo plusieurs fois.

**Autres attaques** : formulaires de compte affichés et envoyés, fichiers secrets demandés, combinaisons de filtres, requêtes refusées en 429. Ces compteurs ne changent pas le pointage ; le détail du jour donne les adresses les plus actives de chaque compteur.

## Lynis

Lynis tourne sur chaque hôte de `HOSTS`. Il est installé s'il manque (`--no-install` l'interdit, et l'hôte est alors signalé). `--no-lynis` saute l'audit et lit les rapports déjà gardés. L'indice de durcissement s'affiche à côté des pointages ; il ne les modifie pas.

## Options avancées (root)

```bash
sudo linux-scores.py                                  # les archives de /var/lib/collect-all-advise, Lynis inclus
sudo linux-scores.py --days 14 --output /var/lib/linux-scores
sudo linux-scores.py -c FICHIER --config-merge        # réécrit FICHIER d'après le nouveau modèle, en gardant ses valeurs
```

La configuration se trouve dans `/etc/default/linux-scores.conf`, puis `~/.linux-scores.conf`, puis la ligne de commande. Clés principales : `DAYS`, `HOSTS`, `HTML`, `INPUT`, `LANGUAGE`, `OUTAGE_MARGIN` (120), `OUTPUT`, `YEAR`.

## Limites

- NGINX tourne ses journaux environ tous les 18 jours ; les autres journaux gardent davantage, selon la collecte.
- Un pointage élevé ne prouve pas qu'une application n'est pas vulnérable à l'injection : seul le côté PostgreSQL (`sqli-investigate.py`, `odoo-sql-maint`) peut le montrer.
- Les pénalités sont une heuristique : elles sont écrites dans le code et dans la méthode du rapport.

## Guide par profil

### Utilisateur normal (sans root)

**À quoi ça sert** : une note quotidienne de santé pour chaque serveur Linux, sur une échelle de 100. Une note basse un jour donné indique une journée à regarder, pas nécessairement une faille.

**Pas à pas** :

1. Calculer les notes à partir d'un dossier de journaux copié (lisible par vous) :
   ```bash
   linux-scores.py --input DIR --days 14
   ```
2. Ouvrir le rapport HTML produit : résumé, une section par serveur, jours avec pénalités, adresses bannies et suggestions Lynis.
3. Lire les jours avec pénalités : chacun indique la cause (erreurs 5xx, attaques, erreurs système...).

**Comment lire** :

- `n/d` : pas de journal ce jour-là. Ce n'est pas un zéro.
- `100` : des journaux existent et aucun événement n'a été compté.
- Le dernier jour de la collecte peut être partiel.

**Ce que la note ne prouve pas** : un 100 ne garantit pas qu'une application n'est pas vulnérable à l'injection SQL. Pour cela, voir [sqli-investigate.py](20-sqli-investigate.md).

### Administrateur Odoo (root)

**Collecter et calculer** : `collect-all-advise.sh` collecte les journaux, puis `linux-scores.py` calcule les notes. Les archives se trouvent dans `/var/lib/collect-all-advise`.

```bash
sudo linux-scores.py --days 14 --output /var/lib/linux-scores
```

**Lynis** : l'audit tourne sur chaque hôte de `HOSTS` et est installé s'il manque. `--no-install` l'interdit, et l'hôte est alors signalé. `--no-lynis` lit seulement les rapports déjà gardés. L'indice de durcissement s'affiche à côté des notes, sans les modifier.

**Configuration** : `/etc/default/linux-scores.conf`, puis `~/.linux-scores.conf`, puis la ligne de commande. Clés principales : `DAYS`, `HOSTS`, `HTML`, `INPUT`, `LANGUAGE`, `OUTAGE_MARGIN` (120 secondes), `OUTPUT`, `YEAR`.

**Fusionner une ancienne configuration** avec le nouveau modèle, en gardant vos valeurs :

```bash
sudo linux-scores.py -c /etc/default/linux-scores.conf --config-merge
```

**Arrêts d'Odoo** : les erreurs écrites pendant un arrêt d'Odoo (ou dans les 120 secondes suivantes) ne sont pas comptées. Elles restent visibles à part. Un arrêt de mise à jour ne fait donc pas baisser la note.

**Limites** : NGINX tourne ses journaux environ tous les 18 jours ; les pénalités sont une heuristique, écrite dans le code et expliquée dans la méthode du rapport.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
                       [--input PATH] [--lang LANG] [--menu] [--no-color] [--no-install]
                       [--no-lynis] [--outage-margin SECONDS] [--output DIR] [--report-err]
                       [--theme N] [-v] [--version] [--year YYYY]

Daily health score (100 % to 0 %) of the Linux servers, from the logs collected by collect-all-
advise.sh, with the Lynis hardening index.

options:
  --changelog           Display the changelog of this program
  -c, --config FILE     Read this configuration file ALONE
  --config-merge        Rewrite the configuration file from the new default configuration, keeping
                        the values already set; the old file is first copied to FILE.bak-YYYYMMDD-
                        HHMMSS. Then exit
  --days N              Only the last N days of the logs (default: all)
  -h, --help            show this help message and exit
  --html FILE           HTML report (default: /var/lib/linux-scores/linux-scores.html)
  --input PATH          Archives of the collection, or a folder of extracted logs (default:
                        /var/lib/collect-all-advise)
  --lang LANG           Language of the messages (fr or en)
  --menu                menu interactif des opérations courantes (dialog si installé ; terminal
                        requis) / interactive menu of the common operations (dialog if installed;
                        terminal required)
  --no-color            No colours in the terminal output
  --no-install          Never install Lynis on a host where it is missing
  --no-lynis            No Lynis audit: the reports stored in the output folder are read
  --outage-margin SECONDS
                        Errors written during a stop of Odoo and this many seconds after it are
                        not counted in the score (default: OUTAGE_MARGIN of the configuration,
                        else 120)
  --output DIR          Folder of the results (default: /var/lib/linux-scores)
  --report-err          rapport d'erreurs à copier-coller à la fin / error report to copy and
                        paste at the end
  --theme N             thème de couleurs 0 à 4 : 0 = couleurs du terminal (défaut), 1 et 2 fond
                        sombre et clair, 3 et 4 contraste élevé (THEME) / color theme 0 to 4: 0 =
                        terminal colors (default), 1 and 2 dark and light background, 3 and 4 high
                        contrast (THEME)
  -v, --verbose         affiche chaque commande externe lancée et chaque requête web / show each
                        external command run and each web request
  --version             show program's version number and exit
  --year YYYY           Year of the syslog lines, which carry none (default: YEAR of the
                        configuration, else this year)
```
<!-- AIDE:FIN -->
