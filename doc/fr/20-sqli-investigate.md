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
- [Guide par profil](#guide-par-profil)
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

## Guide par profil

### Utilisateur normal (sans root)

**À quoi ça sert** : savoir si quelqu'un a tenté d'injecter du code SQL dans le site, combien de fois, depuis quelles adresses, et si les tentatives ont réussi à obtenir une réponse. C'est une enquête **en lecture seule** : le programme ne bannit rien et ne modifie aucune configuration.

**Pas à pas** :

1. Lancer l'enquête dans votre dossier personnel :
   ```bash
   sqli-investigate.py --output ~/enquete-sqli
   ```
2. Ouvrir `sqli-summary.txt` : adresses les plus actives, réponses obtenues, agents utilisés, bannissements et réponses reçues après chaque bannissement.
3. Consulter `sqli-requests.tsv` pour le détail ligne par ligne (heure, adresse, famille d'attaque, URL décodée).

**Comprendre les familles** : `union`, `error`, `order-by`, `boolean`, `time`, `schema` (voir la page). La famille `boolean` est heuristique : relisez les lignes avant de conclure.

**Ce qu'il ne faut pas conclure** : une réponse 200 ne prouve pas l'absence d'injection. Seules les requêtes exécutées dans PostgreSQL le prouvent, et c'est le rôle de l'administrateur.

**Droits** : lire les journaux nginx demande le groupe `adm` (rôle `rlq-logs`). Sans ce droit, l'enquête est incomplète, et le programme l'indique.

### Administrateur Odoo (root)

**Enquête complète**, avec les erreurs d'Odoo autour de chaque tentative :

```bash
sudo sqli-investigate.py --odoo-log /chemin/vers/odoo.log
```

Le programme regarde 60 secondes autour de chaque tentative, ce qui permet de voir si Odoo a répondu par une erreur.

**Cibler la prison fail2ban** : `sudo sqli-investigate.py --jail nginx-sqli --top 10` relit la prison et affiche les dix adresses les plus actives.

**Rapport à transmettre** : `sudo sqli-investigate.py --report-err` produit un rapport à copier-coller en cas de problème du programme lui-même.

**Protéger les résultats** : le dossier de sortie par défaut est dans `/var/lib/sqli-investigate/AAAAMMJJ-HHMMSS`, en mode 700, et les fichiers en 600. Ne les copiez pas hors du serveur sans les anonymiser (`--anonymize` existe pour les rapports partagés).

**Après l'enquête** : si une adresse doit être bannie, utilisez `nginx-log-audit.sh --investigate` puis `--ban` avec une justification (voir [nginx-log-audit.sh](02-nginx-log-audit.md)). Ce programme ne bannit jamais lui-même.

## Toutes les options

<!-- AIDE:DEBUT -->
```text
usage : sqli-investigate.py [--access-log GLOB] [--anonymize] [--changelog] [-c FILE]
                           [--config-merge] [--fail2ban-log GLOB] [-h] [--jail NAME] [--lang LANG]
                           [--menu] [--no-lookup] [--odoo-log FILE] [--output DIR] [--report-err]
                           [--theme N] [--top N] [-v] [--version]

Enquête EN LECTURE SEULE sur les tentatives d'injection SQL dans les journaux d'accès nginx :
chaque tentative, sa réponse, les bannissements fail2ban et les réponses reçues ensuite par les
adresses bannies.

options :
  --access-log GLOB    nginx access logs, glob (rotated files, .gz and .xz included; default:
                       /var/log/nginx/*-access.log*)
  --anonymize          Anonymise ce qui est affiché (adresses IP, courriels, identifiants, jetons)
                       par des pseudonymes stables ; clé ANONYMIZE
  --changelog          Affiche le journal des modifications de ce programme
  -c, --config FILE    Ce fichier de configuration SEUL (défaut : /etc/default/sqli-
                       investigate.conf, puis ~/.sqli-investigate.conf)
  --config-merge       Réécrit le fichier de configuration à partir de la NOUVELLE configuration
                       par défaut, en gardant les valeurs déjà réglées ; l'ancien fichier est
                       d'abord copié vers FICHIER.bak-AAAAMMJJ-HHMMSS (avec -c : ce fichier
                       seulement). Puis quitte
  --fail2ban-log GLOB  journal fail2ban, glob (défaut : /var/log/fail2ban.log*)
  -h, --help           affiche cette aide et quitte
  --jail NAME          prison fail2ban à examiner (défaut : nginx-sqli)
  --lang LANG          Langue d'affichage : en ou fr (défaut : d'après LC_ALL / LC_MESSAGES /
                       LANG)
  --menu               menu interactif des opérations courantes (dialog si installé ; terminal
                       requis)
  --no-lookup          Aucune recherche de nom DNS inverse pour les adresses (aucun nom dans le
                       résumé)
  --odoo-log FILE      Journal Odoo : compte les erreurs Odoo à 60 s de chaque tentative
  --output DIR         Dossier des résultats, créé en mode 700 (défaut : /var/lib/sqli-
                       investigate/YYYYMMDD-HHMMSS)
  --report-err         Afficher à la fin un rapport d'erreurs à copier-coller (programme, version,
                       serveur, échecs, avertissements)
  --theme N            Thème de couleurs : 0 = les couleurs du terminal (défaut) ; 1 = fond sombre
                       ; 2 = fond clair ; 3 = fond sombre, contraste élevé ; 4 = fond clair,
                       contraste élevé (THEME dans le fichier de configuration ou dans app-
                       default.conf)
  --top N              Nombre d'adresses détaillées dans le résumé (défaut : 20)
  -v, --verbose        Affiche chaque étape et chaque commande externe lancée
  --version            affiche la version et quitte
```
<!-- AIDE:FIN -->
