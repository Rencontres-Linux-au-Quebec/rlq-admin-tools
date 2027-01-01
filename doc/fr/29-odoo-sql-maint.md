# odoo-sql-maint.sh - requêtes de maintenance de la base Odoo

Menu de **requêtes SQL de maintenance** pour une base Odoo : vérifier la connexion, l'état des clés push et VAPID, retrouver les tables orphelines, les sauvegardes planifiées faites dans Odoo, et les traces d'un XSS. Certaines requêtes **modifient** la base : elles sont marquées `[destructive]`.

- **Simulation** : avec `--dry-run`, une requête qui écrit est annulée à la fin.
- **Journal d'audit** : chaque exécution est consignée dans `LOG_FILE`.
- **Protection** : une base qui correspond à `PROD_PATTERN` exige `--yes` pour une requête destructive.
- **Exports avant suppression** : `--export-drop-table` exporte une table orpheline dans `EXPORT_DIR`, puis la supprime.
- **Langue** : français ou anglais (`UI_LANG`, `--language`).

> **Droits** : le programme se connecte à PostgreSQL avec les paramètres `PG_*`. Il faut un compte qui peut lire et modifier la base cible ; sur un serveur de production, il faut en plus confirmer chaque action destructive.

## Sommaire

- [Pour commencer](#pour-commencer)
- [Requêtes disponibles](#requêtes-disponibles)
- [Exécuter sans menu](#exécuter-sans-menu)
- [Configuration](#configuration)
- [Toutes les options](#toutes-les-options)

## Pour commencer

```bash
odoo-sql-maint.sh --list                          # requêtes disponibles
odoo-sql-maint.sh --database ma_base              # ouvre le menu sur cette base
odoo-sql-maint.sh --run connection-test           # une requête sans menu (lecture seule)
```

La première exécution crée le fichier de configuration personnel (`~/.odoo-sql-maint.conf`), où toutes les clés sont en commentaire (valeurs par défaut) : enlever le `#` pour changer une valeur.

## Requêtes disponibles

| Requête | Ce qu'elle fait |
|---|---|
| `connection-test` | teste la connexion et affiche la version du serveur |
| `vapid-status` | état des clés VAPID (longueur et six premiers caractères seulement) |
| `push-count` | compte les abonnements push |
| `push-purge` | supprime tous les abonnements push (copies de production) `[destructive]` |
| `vapid-neutralize` | supprime les clés VAPID (Odoo les régénère au besoin) `[destructive]` |
| `orphan-tables` | tables qu'aucun modèle d'Odoo n'utilise, les plus grosses d'abord |
| `backup-crons` | sauvegardes planifiées faites dans Odoo (modules `auto_backup`, `auto_database_backup`) |
| `backup-crons-disable` | désactive les sauvegardes faites dans Odoo, réversible `[destructive]` |
| `backup-crons-enable` | réactive ces sauvegardes `[destructive]` |
| `xss-content` | cherche les motifs XSS (`<script`, `onerror=`, `javascript:`) dans les messages, le chatter, le Live Chat et les champs HTML |
| `xss-persistence` | cherche les traces d'un XSS : administrateurs, actions serveur, tâches planifiées, clés API, vues, paramètres (90 derniers jours) |

Pour une table orpheline que vous voulez retirer : `--export-drop-table NOM` l'exporte d'abord dans `EXPORT_DIR`. Essayez d'abord avec `--dry-run`.

## Exécuter sans menu

```bash
odoo-sql-maint.sh --run connection-test,vapid-status            # plusieurs requêtes, dans l'ordre
odoo-sql-maint.sh --run backup-crons-disable --dry-run          # simulation : tout est annulé
odoo-sql-maint.sh --run push-purge --yes                        # destructive : confirmation donnée d'avance
odoo-sql-maint.sh --run xss-persistence --since "2026-11-26" --until "2026-11-29"
```

Avec `--since` (et `--until`), `xss-persistence` montre **toutes** les lignes créées ou modifiées pendant la période, sans la limite de 200 lignes. Pour chaque vue, elle donne le module d'origine et l'extrait du script qu'elle contient (`VIEW_SCRIPT`). Les vues avec un script qui ne viennent d'aucun module sont listées quelle que soit leur date.

## Configuration

Fichiers lus, dans cet ordre (le dernier l'emporte) : `/etc/default/odoo-sql-maint.conf`, puis `~/.odoo-sql-maint.conf`. La ligne de commande l'emporte sur les deux. La langue est aussi lue dans `app-default.conf` : voir [Ordre de lecture](00-overview.md#ordre-de-lecture-de-la-configuration).

Clés principales :

- `PG_HOST`, `PG_PORT`, `PG_USER`, `PG_DATABASE` : connexion et base cible.
- `LOG_FILE` : journal d'audit des exécutions.
- `PROD_PATTERN` : motif des bases de production ; une requête destructive y exige `--yes`.
- `UI_LANG` : `fr` ou `en`.
- `EXPORT_DIR` : dossier des exports de `--export-drop-table`.

## Toutes les options

Lancez `odoo-sql-maint.sh --help` pour la liste complète des options, triée par ordre alphabétique.

## Requetes dans un fichier (1.20)

Les requetes peuvent aussi etre definies dans un fichier : `/etc/default/odoo-sql-maint.queries`, puis `~/.odoo-sql-maint.queries` (le dernier bloc d'un nom l'emporte). Modele : `doc/fr/odoo-sql-maint.queries.example`, avec les requetes `participants-2026` et `sondages-2026`. Lancer `odoo-sql-maint.sh --menu` pour les choisir dans le menu. Toutes ces requetes sont en lecture seule : `odoo-sql-maint.sh --check-queries` verifie le fichier sans acces a la base et indique chaque refus avec sa raison.

## Parametres de requete et export CSV (1.24)

Une requete du fichier peut demander, au lancement, plusieurs types de valeurs :

- `params = debut, fin` : dates au format AAAA-MM-JJ (`:'debut'`, `:'fin'` dans le SQL) ;
- `choice.ordre = asc|desc` : une valeur parmi une liste fermee (le SQL compare `:'ordre'` a ces valeurs) ;
- `xmlid.groupe =` : un groupe Odoo `module.nom`, vide pour tous les groupes ;
- `columns = a, b` avec `column.a = expression` : des cases a cocher ; le SQL contient `{colonnes}`, remplace par les expressions cochees.

Les valeurs sont verifiees avant le lancement. Une valeur refusee arrete la requete sans la lancer. Aucune valeur saisie n'est collee dans le SQL : elle passe par `-v` de psql ou par une liste fermee.

Option `--csv FILE` : exporte le resultat d'une seule requete (non destructive) dans un nouveau fichier CSV, en simulation (rien n'est ecrit dans la base). Le fichier ne doit pas exister ; il est cree en mode 600. Dans le menu, une question propose le meme export apres chaque requete reussie.
