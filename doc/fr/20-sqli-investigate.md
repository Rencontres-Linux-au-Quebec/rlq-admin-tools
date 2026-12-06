# sqli-investigate.py - enquête sur les injections SQL (lecture seule)

Relit les journaux d'accès nginx (fichiers courants, rotations et fichiers compressés), le journal de fail2ban et, avec `--odoo-log`, le journal d'Odoo. Chaque requête dont l'URL **décodée** contient une tentative d'injection SQL est classée par famille :

| Famille | Exemple de signature |
|---|---|
| `union` | `UNION SELECT` |
| `error` | `EXTRACTVALUE`, `UPDATEXML`, `CONCAT(0x7e...)` |
| `order-by` | `ORDER BY n` |
| `boolean` | `' AND 1=1` |
| `time` | `SLEEP`, `BENCHMARK` |
| `schema` | `information_schema`, `LOAD_FILE`, `INTO OUTFILE` |

> **Droits** : la lecture des journaux nginx demande le groupe `adm` (rôle `rlq-logs`), la prison fail2ban demande root. Le dossier de résultats par défaut est dans `/var/lib` : root.

## Sommaire

- [Pour commencer (sans root)](#pour-commencer-sans-root)
- [Ce qui est écrit](#ce-qui-est-écrit)
- [Ce que le programme ne fait pas](#ce-que-le-programme-ne-fait-pas)
- [Pourquoi pas collect-all-advise.sh](#pourquoi-pas-collect-all-advisesh)
- [Options avancées (root)](#options-avancées-root)
- [Toutes les options](#toutes-les-options)

## Pour commencer (sans root)

```bash
sqli-investigate.py --output ~/enquete-sqli     # enquête, résultats dans un dossier personnel
sqli-investigate.py --help
```

## Options avancées (root)

```bash
sudo sqli-investigate.py                              # enquête avec les chemins par défaut
sudo sqli-investigate.py --odoo-log /chemin/odoo.log  # ajoute les erreurs d'Odoo, 60 s autour de chaque tentative
sudo sqli-investigate.py --jail nginx-sqli --top 10   # prison à examiner, dix adresses dans le résumé
sudo sqli-investigate.py --report-err                 # rapport à copier-coller en cas de problème
```

## Ce qui est écrit

Seulement dans le dossier de sortie (`--output`, mode 700 ; fichiers en mode 600) :

- `sqli-requests.tsv` : chaque tentative (heure, adresse, méthode, code HTTP, taille, famille, référent, agent, URL décodée, fichier lu) ;
- `sqli-summary.txt` : adresses les plus actives, réponses, agents, bannissements et réponses reçues après chaque bannissement ;
- `sqli-bans.txt` : événements de la prison et état donné par fail2ban.

## Ce que le programme ne fait pas

- Il ne bannit, ne débanit, ne redémarre rien et ne modifie aucune configuration.
- Une réponse 200 ne prouve **pas** l'absence d'injection : seules les requêtes exécutées dans PostgreSQL le prouvent.
- La famille `boolean` est heuristique : relire `sqli-requests.tsv` avant de conclure.

## Pourquoi pas collect-all-advise.sh

`collect-all-advise.sh` anonymise par défaut, ne lit que les détails des codes 4xx, ne relit pas la prison fail2ban et ne voit pas les requêtes SQL elles-mêmes. Ce programme répond aux questions de l'enquête : qui a tenté quoi, quand, avec quelle réponse, et ce qui s'est passé après le bannissement.

## Toutes les options

{{HELP}}
