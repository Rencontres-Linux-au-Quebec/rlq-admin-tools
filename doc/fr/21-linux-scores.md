# linux-scores.py - pointage quotidien de santé des serveurs Linux

`linux-scores.py` donne à chaque serveur Linux (hôte Proxmox, LXC, VM) un **pointage de 100 % à 0 %, pour chaque jour**, calculé
à partir des journaux collectés par `collect-all-advise.sh` : Linux, fail2ban, NGINX, Odoo (journaux applicatifs) et PostgreSQL.
Il lance aussi `lynis audit system` sur chaque hôte de `HOSTS` et conserve l'indice de durcissement et les suggestions.

**À lancer après la collecte** : d'abord `collect-all-advise.sh`, puis `linux-scores.py`.

```bash
linux-scores.py                                   # les archives de /var/lib/collect-all-advise (défaut), Lynis inclus
linux-scores.py --input DIR --days 14             # un dossier de journaux extraits, les 14 derniers jours
linux-scores.py --no-lynis --lang fr             # sans audit Lynis, messages en français
linux-scores.py -c FICHIER --config-merge        # réécrit FICHIER à partir du nouveau modèle, en gardant ses valeurs
```

Résultats, dans `/var/lib/linux-scores/` (défaut) :

- `linux-scores.html` : un seul fichier autonome (résumé, une section par hôte, jours avec pénalités, liens RDAP des adresses
  attaquantes, adresses bannies, suggestions Lynis).
- `scores.tsv` : une ligne par hôte et par jour (colonnes `odoo_stops`, `odoo_down_s` et `not_counted` ajoutées en 0.4 ; `form_views`, `form_posts`, `secret_files`, `facets` et `rate_limited` en 0.5).
- `lynis/HOTE.dat` : le rapport Lynis de chaque hôte.

## Pointage

Chaque jour commence à 100 points ; chaque cause est plafonnée :

| Cause | Pénalité |
|---|---|
| Réponses NGINX 5xx (à partir de 20 requêtes) | 250 points par 100 % de 5xx, jusqu'à 25 |
| Requêtes d'attaque (familles d'injection SQL) | 3 par requête, jusqu'à 30 |
| Bannissements fail2ban | 3 par bannissement, jusqu'à 15 |
| Échecs de connexion SSH | 1 par 20, jusqu'à 15 |
| Erreurs système (manque de mémoire, erreurs E/S, segfaults, unités en échec) | 5 par erreur, jusqu'à 20 |
| Sondes NGINX 444 | 1 par 100, jusqu'à 10 |
| Réponses Odoo 5xx | 4 par réponse, jusqu'à 20 |
| Requêtes Odoo lentes (temps SQL + temps Python >= 5 s, comme `--slow` d'app-log-live) | 1 par requête, jusqu'à 10 |
| Lignes ERROR / CRITICAL et tracebacks d'Odoo | 1 par 5, jusqu'à 15 |
| Lignes ERROR de PostgreSQL | 1 par 10, jusqu'à 10 |

### Compteurs des autres attaques (0.5)

Par jour et par adresse, sans effet sur le pointage : formulaires de compte **affichés** (GET : lecture de la page) et **envoyés**
(POST : un courriel ou un compte chacun), fichiers secrets demandés (`.env`, `.git/`, clés, `id_rsa`...), combinaisons de filtres
(`/event?tags=[..]`, `/blog/tag/a,b`) et requêtes refusées en 429. Le détail du jour donne les 5 adresses les plus actives de chaque
compteur et signale un réseau distribué (beaucoup d'adresses, peu de requêtes chacune).

### Arrêts d'Odoo

Les arrêts d'Odoo sont lus dans les journaux d'app-log-live : lignes systemd « Stopping » puis « Started » du service d'Odoo, et
connexions refusées par Odoo vues par NGINX (regroupées comme dans app-log-live : moins de 5 minutes d'écart). Deux arrêts à moins
de 120 s d'écart n'en font qu'un : une mise à jour redémarre souvent Odoo plusieurs fois. Le rapport montre, par jour et pour la
période, le **nombre d'arrêts et leur durée en secondes** (exemple : mise à jour du 27 novembre, de 03:11:26 à 03:28:21, 1015 s,
2 démarrages du service).

Les 5xx NGINX, 5xx Odoo, requêtes lentes, erreurs d'Odoo et erreurs PostgreSQL écrites pendant un arrêt, ou dans les
`OUTAGE_MARGIN` secondes qui suivent (120 par défaut), **ne sont pas comptées** dans le pointage : elles sont l'effet de l'arrêt.
Elles restent visibles à part (colonne « Non comptées (arrêt) » et détail du jour). Un arrêt n'enlève aucun point par lui-même.

Un jour sans journal pour un hôte affiche **n/d**. Un jour avec des journaux et sans événement affiche 100. Le dernier jour de la
collecte peut être partiel.

## Lynis

Lynis tourne sur chaque hôte de `HOSTS` par défaut. Il est **installé s'il manque** ; `--no-install` interdit l'installation
(l'hôte est alors signalé par `[FAIL]`) ; `--no-lynis` saute l'audit et lit les rapports déjà conservés. L'indice de durcissement
s'affiche à côté des pointages quotidiens ; il ne les modifie pas.

## Configuration

`/etc/default/linux-scores.conf`, puis `~/.linux-scores.conf`, puis la ligne de commande. Le fichier est créé au premier lancement
avec toutes les options en commentaire (leur valeur par défaut). Voir `linux-scores.conf.example`.

| Clé | Option | Défaut |
|---|---|---|
| `DAYS` | `--days N` | tous les jours |
| `HOSTS` | | aucun (Lynis ignoré) |
| `HTML` | `--html FICHIER` | `/var/lib/linux-scores/linux-scores.html` |
| `INPUT` | `--input CHEMIN` | `/var/lib/collect-all-advise` |
| `LANGUAGE` | `--lang fr\|en` | fr |
| `OUTAGE_MARGIN` | `--outage-margin SECONDES` | 120 (erreurs non comptées pendant un arrêt d'Odoo et ces secondes après) |
| `OUTPUT` | `--output DOSSIER` | `/var/lib/linux-scores` |
| `YEAR` | `--year AAAA` | année courante (les lignes syslog n'ont pas d'année) |

`--config-merge` réécrit le fichier de configuration à partir du nouveau modèle et garde ses valeurs ; l'ancien fichier est copié
d'abord vers `FICHIER.bak-AAAAMMJJ-HHMMSS`. `--changelog` affiche les modifications de ce programme.

## Limites

- NGINX tourne ses journaux environ tous les 18 jours ; les autres journaux gardent davantage, selon la collecte.
- Un pointage élevé ne prouve pas qu'une application n'est pas vulnérable à l'injection : seul le côté PostgreSQL (`sqli-investigate.py`,
  `odoo-sql-maint`) peut le montrer.
- Les pénalités sont une heuristique : elles sont écrites dans le code et dans la méthode du rapport.
