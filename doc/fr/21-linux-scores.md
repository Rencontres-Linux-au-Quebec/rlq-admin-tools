# linux-scores.py - pointage quotidien de santé des serveurs Linux

`linux-scores.py` donne à chaque serveur Linux (hôte Proxmox, LXC, VM) un **pointage de 100 % à 0 %, pour chaque jour**, calculé
à partir des journaux collectés : Linux (syslog, auth.log, kern.log), fail2ban et NGINX. Avec `--lynis`, il lance aussi
`lynis audit system` sur chaque hôte configuré et conserve l'indice de durcissement et les suggestions.

```bash
linux-scores.py --input /var/lib/collect-all-advise/linux-scores --html rapport.html   # pointages des journaux collectés
sudo linux-scores.py --lynis --install-lynis                                           # Lynis sur chaque hôte de HOSTS
linux-scores.py --days 14 --lang fr                                                    # 14 derniers jours, messages en français
```

## Entrée

`--input DIR` : un sous-dossier par hôte (`proxmox1/log/...`, `105-odoo18/var/log/...`). Un dossier qui contient un dossier
`log` ou `var` est lu comme un seul hôte. Les fichiers tournés et compressés (`.gz`) sont lus. Seuls les dossiers de journaux
sont parcourus.

## Pointage

Chaque jour commence à 100 points. Des points sont perdus pour :

| Cause | Pénalité (plafonnée) |
|---|---|
| Réponses HTTP 5xx (seulement à partir de 20 requêtes) | 250 points par 100 % de 5xx, jusqu'à 25 |
| Requêtes d'attaque (familles d'injection SQL) | 3 par requête, jusqu'à 30 |
| Bannissements fail2ban | 3 par bannissement, jusqu'à 15 |
| Échecs de connexion SSH | 1 par 20, jusqu'à 15 |
| Erreurs système (manque de mémoire, erreurs E/S, segfaults, unités en échec) | 5 par erreur, jusqu'à 20 |
| Sondes NGINX 444 | 1 par 100, jusqu'à 10 |

Un jour sans journal pour un hôte affiche **n/d** (aucune donnée). Un jour avec des journaux et sans événement affiche 100.
Le dernier jour des journaux peut être partiel : son pointage ne reflète alors que les heures présentes.

## Lynis

`--lynis` lance `lynis audit system --quick` sur chaque hôte de `HOSTS` et conserve `lynis-report.dat` dans le dossier de
résultats. L'indice de durcissement s'affiche à côté des pointages quotidiens ; il ne les modifie pas. `--install-lynis` installe
le paquet `lynis` s'il manque, et c'est la seule option qui installe un logiciel. Sans elle, un Lynis absent est signalé
par `[FAIL]`.

## Sorties

- `scores.tsv` : une ligne par hôte et par jour (pointage, requêtes, 5xx, attaques, bannissements, échecs SSH, erreurs système,
  sondes 444).
- `linux-scores.html` : un seul fichier, sans ressource externe. Résumé, une section par hôte, les jours avec pénalités, les
  familles d'attaque, les liens RDAP des adresses attaquantes, les adresses bannies et les suggestions Lynis.

## Limites

- NGINX tourne ses journaux environ tous les 18 jours : les jours plus anciens ne figurent pas dans le rapport, sauf si les archives
  les conservent.
- Un pointage élevé ne prouve pas qu'une application n'est pas vulnérable à l'injection : seul le côté PostgreSQL (sqli-investigate,
  odoo-sql-maint) peut le montrer.
- Les lignes syslog n'ont pas d'année : l'année vient de `YEAR` ou de `--year`.
- Les pénalités sont une heuristique. Elles sont visibles dans le code et dans la méthode du rapport ; ne les changez qu'avec une
  entrée au journal des modifications.

## Configuration

`/etc/default/linux-scores.conf`, puis `~/.linux-scores.conf`, puis la ligne de commande. Voir `linux-scores.conf.example`.
