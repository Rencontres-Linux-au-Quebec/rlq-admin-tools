#!/usr/bin/env bash
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux Inc.
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
#
# odoo-sql-maint.sh - menu-driven runner for maintenance SQL queries on an Odoo PostgreSQL database.
# odoo-sql-maint.sh - lanceur de menu pour les requetes SQL de maintenance sur une base PostgreSQL d'Odoo.
#
# Every query runs inside a transaction: COMMIT for a real run, ROLLBACK for a dry run. Destructive queries ask for
# confirmation and are refused on databases whose name matches PROD_PATTERN unless --yes is given.
#
# Config files read, in this order (the later file overrides the earlier one):
#   /etc/default/odoo-sql-maint.conf
#   ~/.odoo-sql-maint.conf
# Command-line options override both. --config FILE reads only FILE.
# Queries: /etc/default/odoo-sql-maint.queries, then ~/.odoo-sql-maint.queries (the later block of a name wins).
# See doc/fr/odoo-sql-maint.queries.example.
# Passwords are never stored in a config file: use ~/.pgpass (chmod 600).
#
# Usage / Utilisation : odoo-sql-maint [OPTION]...   (sans option : menu dialog)
#
# Options (par ordre alphabetique) : see --help / voir --help

__version__="1.24.20261231.225117"

set -u
set -o pipefail
# 1.15: a systemd service (timer) starts without HOME; under "set -u" the first use of $HOME stopped the program or one of its functions.
if [[ -z "${HOME:-}" ]]; then HOME=$(getent passwd "$EUID" 2>/dev/null | cut -d: -f6) || true; export HOME="${HOME:-/root}"; fi

PROGRAM="odoo-sql-maint.sh"
SCRIPT_PATH="$(readlink -f "$0")"
SCRIPT_DIR="$(dirname "$SCRIPT_PATH")"
if [[ -r "$SCRIPT_DIR/apps/_i18n.sh" ]]; then
    # shellcheck source=/dev/null  # shared library shipped next to the program (tty_ligne: erase key of the questions)
    . "$SCRIPT_DIR/apps/_i18n.sh"
fi
declare -F tty_ligne >/dev/null || tty_ligne() { :; }   # apps/_i18n.sh absent: no terminal preparation

# ---------- defaults (lowest priority) ----------
PG_HOST="localhost"
PG_PORT="5432"
PG_USER="odoo"
PG_DATABASE=""
DIALOG_BIN="dialog"
LOG_FILE=""
UI_LANG=""
PROD_PATTERN="prod"    # regex: destructive runs on matching database names need --yes
EXPORT_DIR="/var/backups/odoo-sql-maint"   # 1.6: exports made by --export-drop-table (mode 700)
DROP_TABLE=""
SINCE=""                                  # 1.17: --since / --until: period of xss-persistence (empty: the last 90 days)
UNTIL=""

CONFIG_FILES_READ=()
CONFIG_OVERRIDE=""
ACTION="menu"
RUN_NAME=""
ASSUME_YES=0
DRY_RUN=0
VERBOSE=0
CLI_DATABASE=""
CLI_LANG=""
LAST_OUTFILE=""
PSQL_ARGS=()
USE_COLOR=0
C_OPT=""
C_VER=""
C_ERR=""
C_RST=""

# ---------- user-visible messages (French and English) ----------
declare -A MSG_EN MSG_FR

MSG_EN[title]="Odoo SQL maintenance"
MSG_FR[title]="Maintenance SQL Odoo"
MSG_EN[menu]="Choose a query (database: %s)"
MSG_FR[menu]="Choisir une requete (base : %s)"
MSG_EN[action]="Action for: %s"
MSG_FR[action]="Action pour : %s"
MSG_EN[act_run]="Run"
MSG_FR[act_run]="Executer"
MSG_EN[act_dry]="Dry run (rollback at the end)"
MSG_FR[act_dry]="Simulation (annulation a la fin)"
MSG_EN[act_cancel]="Back"
MSG_FR[act_cancel]="Retour"
MSG_EN[exit]="Quit"
MSG_FR[exit]="Quitter"
MSG_EN[destructive]="destructive"
MSG_FR[destructive]="destructive"
MSG_EN[confirm]="This query modifies data. Really run it on '%s'?"
MSG_FR[confirm]="Cette requete modifie des donnees. Vraiment l'executer sur '%s' ?"
MSG_EN[confirm_cli]="Type YES to run on '%s': "
MSG_FR[confirm_cli]="Tapez OUI pour executer sur '%s' : "
MSG_EN[blocked]="Refused: database '%s' matches the protected pattern '%s'. Use --yes to force."
MSG_FR[blocked]="Refuse : la base '%s' correspond au motif protege '%s'. Utilisez --yes pour forcer."
MSG_EN[no_db]="No database set. Use --database or PG_DATABASE in a config file."
MSG_FR[no_db]="Aucune base definie. Utilisez --database ou PG_DATABASE dans un fichier de config."
MSG_EN[bad_db]="Invalid database name: %s"
MSG_FR[bad_db]="Nom de base invalide : %s"
MSG_EN[no_dialog]="'%s' is required (ex. apt install dialog), or use --run."
MSG_FR[no_dialog]="'%s' est requis (ex. apt install dialog), ou utilisez --run."
MSG_EN[no_psql]="psql is required (apt install postgresql-client)."
MSG_FR[no_psql]="psql est requis (apt install postgresql-client)."
MSG_EN[no_changelog]="CHANGELOG.md not found."
MSG_FR[no_changelog]="CHANGELOG.md introuvable."
MSG_EN[no_config]="Config file not readable: %s"
MSG_FR[no_config]="Fichier de config illisible : %s"
MSG_EN[bad_option]="Unknown option: %s (see --help)"
MSG_FR[bad_option]="Option inconnue : %s (voir --help)"
MSG_EN[missing_value]="Option %s needs a value."
MSG_FR[missing_value]="L'option %s demande une valeur."
MSG_EN[bad_language]="Unknown language: %s (use fr or en)."
MSG_FR[bad_language]="Langue inconnue : %s (utilisez fr ou en)."
MSG_EN[bad_period]="Invalid period: %s -> %s (dates YYYY-MM-DD HH:MM:SS, local time; --since before --until; --until needs --since)."
MSG_FR[bad_period]="Periode invalide : %s -> %s (dates AAAA-MM-JJ HH:MM:SS, heure locale ; --since avant --until ; --until demande --since)."
MSG_EN[bad_query]="Unknown query: %s (see --list)"
MSG_EN[queries_read]="Queries file read: %s"
MSG_FR[queries_read]="Fichier de requetes lu : %s"
MSG_EN[queries_bad_line]="Queries file %s, line %s: ignored (expected [name], desc_fr =, desc_en =, sql = or an indented continuation line)."
MSG_FR[queries_bad_line]="Fichier de requetes %s, ligne %s : ignoree (attendu : [nom], desc_fr =, desc_en =, sql = ou une ligne indentee de suite)."
MSG_EN[q_file_refused]="Queries file %s refused: %s."
MSG_FR[q_file_refused]="Fichier de requetes %s refuse : %s."
MSG_EN[q_refused]="Query %s refused: %s."
MSG_FR[q_refused]="Requete %s refusee : %s."
MSG_EN[q_ok]="Query %s: OK (read only)."
MSG_FR[q_ok]="Requete %s : OK (lecture seule)."
MSG_EN[q_none]="No queries file found (/etc/default/odoo-sql-maint.queries, ~/.odoo-sql-maint.queries)."
MSG_FR[q_none]="Aucun fichier de requetes trouve (/etc/default/odoo-sql-maint.queries, ~/.odoo-sql-maint.queries)."
MSG_EN[q_summary]="Queries accepted: %s. Refused: %s."
MSG_FR[q_summary]="Requetes acceptees : %s. Refusees : %s."
MSG_EN[r_size]="file larger than 64 KiB"
MSG_FR[r_size]="fichier de plus de 64 Kio"
MSG_EN[r_owner]="owner is neither root nor the user who runs the program"
MSG_FR[r_owner]="proprietaire ni root ni l utilisateur qui lance le programme"
MSG_EN[r_mode]="writable by the group or by others (use chmod 644 or stricter)"
MSG_FR[r_mode]="modifiable par le groupe ou par les autres (chmod 644 ou plus strict)"
MSG_EN[r_reserved]="name of a built-in query"
MSG_FR[r_reserved]="nom d une requete integree"
MSG_EN[r_no_sql]="no sql line"
MSG_FR[r_no_sql]="aucune ligne sql"
MSG_EN[r_long]="sql longer than 8000 characters"
MSG_FR[r_long]="sql de plus de 8000 caracteres"
MSG_EN[r_comment]="SQL comments (-- or /*) are not allowed"
MSG_FR[r_comment]="les commentaires SQL (-- ou /*) sont interdits"
MSG_EN[r_backslash]="backslash commands are not allowed"
MSG_FR[r_backslash]="les commandes backslash sont interdites"
MSG_EN[r_dollar]="dollar signs are not allowed"
MSG_FR[r_dollar]="le caractere dollar est interdit"
MSG_EN[r_multi]="one statement only (semicolon inside the query)"
MSG_FR[r_multi]="une seule instruction (point-virgule dans la requete)"
MSG_EN[r_not_select]="must start with SELECT or WITH (read only)"
MSG_FR[r_not_select]="doit commencer par SELECT ou WITH (lecture seule)"
MSG_EN[r_keyword]="word not allowed: %s (a query only reads)"
MSG_FR[r_keyword]="mot interdit : %s (une requete ne fait que lire)"
MSG_EN[param_ask]="Value of %s (YYYY-MM-DD):"
MSG_FR[param_ask]="Valeur de %s (AAAA-MM-JJ) :"
MSG_EN[param_bad]="Invalid date: %s (expected YYYY-MM-DD, for example 2026-01-31)."
MSG_FR[param_bad]="Date invalide : %s (attendu AAAA-MM-JJ, par exemple 2026-01-31)."
MSG_EN[param_missing]="Query %s needs the value of %s: give it with --param %s=VALUE, or run it from a terminal."
MSG_FR[param_missing]="La requete %s demande la valeur de %s : donnez-la avec --param %s=VALEUR, ou lancez-la depuis un terminal."
MSG_EN[bad_param]="Invalid --param: %s (expected NAME=YYYY-MM-DD)."
MSG_FR[bad_param]="--param invalide : %s (attendu NOM=AAAA-MM-JJ)."
MSG_EN[r_param_name]="invalid parameter name (lowercase letters, digits, underscore)"
MSG_FR[r_param_name]="nom de parametre invalide (minuscules, chiffres, tiret bas)"
MSG_EN[r_param_unused]="parameter %s is declared but not used as :'%s' in the sql"
MSG_FR[r_param_unused]="parametre %s declare mais absent du sql sous la forme :'%s'"
MSG_EN[r_psql_var]="a colon is allowed only in :'parameter' and in :: casts"
MSG_FR[r_psql_var]="le deux-points n est permis que dans :'parametre' et dans les conversions ::"
MSG_FR[bad_query]="Requete inconnue : %s (voir --list)"
# 1.8: detection of the Odoo database when none is given
MSG_EN[db_none]="No Odoo database found on this server (a database is Odoo when it has the table ir_module_module). Use --database NAME."
MSG_FR[db_none]="Aucune base Odoo trouvee sur ce serveur (une base est Odoo si elle a la table ir_module_module). Utilisez --database NAME."
MSG_EN[db_detect_fail]="Cannot list the databases of the server (connection, user, password, PG_HOST or PG_PORT). No password is asked here: store it in ~/.pgpass (chmod 600) or use peer authentication. Or use --database NAME."
MSG_FR[db_detect_fail]="Impossible de lister les bases du serveur (connexion, utilisateur, mot de passe, PG_HOST ou PG_PORT). Aucun mot de passe n'est demande ici : mettez-le dans ~/.pgpass (chmod 600) ou utilisez l'authentification peer. Ou utilisez --database NAME."
MSG_EN[db_list]="No database given: the Odoo databases found on this server are listed below."
MSG_FR[db_list]="Aucune base indiquee : les bases Odoo trouvees sur ce serveur sont listees ci-dessous."
MSG_EN[db_pick]="Number of the database to use (empty = cancel): "
MSG_FR[db_pick]="Numero de la base a utiliser (vide = annuler) : "
MSG_EN[db_confirm]="Use the Odoo database '%s'? [y/N]: "
MSG_FR[db_confirm]="Utiliser la base Odoo '%s' ? [o/N] : "
MSG_EN[db_confirm_box]="Use the Odoo database '%s'?"
MSG_FR[db_confirm_box]="Utiliser la base Odoo '%s' ?"
MSG_EN[db_use]="Database detected and used: %s (use --database to choose another one)."
MSG_FR[db_use]="Base detectee et utilisee : %s (utilisez --database pour en choisir une autre)."
MSG_EN[db_ambiguous]="Several Odoo databases found (%s) and --yes given: choose one with --database NAME."
MSG_FR[db_ambiguous]="Plusieurs bases Odoo trouvees (%s) et --yes donne : choisissez-en une avec --database NAME."
MSG_EN[db_no_tty]="No terminal to confirm the database. Odoo databases found: %s. Use --database NAME, or --yes when there is only one."
MSG_FR[db_no_tty]="Pas de terminal pour confirmer la base. Bases Odoo trouvees : %s. Utilisez --database NAME, ou --yes s'il n'y en a qu'une."
MSG_EN[db_cancel]="No database chosen. Nothing was run."
MSG_FR[db_cancel]="Aucune base choisie. Rien n'a ete execute."
MSG_EN[refused_noyes]="Destructive query needs --yes when no terminal is attached."
MSG_FR[refused_noyes]="Requete destructive : --yes requis sans terminal."
MSG_EN[csv_done]="CSV file written: %s"
MSG_EN[csv_exists]="CSV file already exists, not overwritten: %s"
MSG_EN[csv_failed]="CSV export failed."
MSG_EN[csv_ask]="Export this result to a CSV file? (dry run: nothing is written to the database)"
MSG_EN[csv_path]="CSV file path (it must not exist yet):"
MSG_EN[csv_one]="--csv needs exactly one query."
MSG_EN[csv_destructive]="Query %s modifies data: it cannot be exported to CSV."
MSG_EN[param_ask_choice]="Value of %s (one of: %s):"
MSG_EN[param_ask_cols]="Columns to show for %s (tick the ones you want):"
MSG_EN[param_ask_xmlid]="Odoo group of the filter (module.name, empty for all):"
MSG_EN[param_choice_bad]="Value %s is not allowed (allowed: %s)."
MSG_EN[param_col_bad]="Column %s is not in the list of this query."
MSG_EN[param_cols_none]="Choose at least one column."
MSG_EN[param_xmlid_bad]="Invalid group: %s (expected module.name, letters, digits and underscores)."
MSG_EN[r_brace]="braces { } are allowed only in {colonnes}"
MSG_EN[r_choice_bad]="choice value %s: only letters, digits, _ and - (1 to 30 characters)"
MSG_EN[r_choice_empty]="parameter %s has an empty list of choices"
MSG_EN[r_col_bad]="column %s: bad name or no expression"
MSG_EN[r_col_chars]="column %s: its expression holds a forbidden character (comment, backslash, dollar, semicolon or brace)"
MSG_EN[r_col_colon]="column %s: a colon is allowed only in :: casts"
MSG_EN[r_col_keyword]="column %s: word %s is not allowed"
MSG_EN[r_colonnes_empty]="columns declared without any column.NAME line"
MSG_EN[r_colonnes_missing]="columns declared but {colonnes} is missing from the sql"
MSG_EN[r_colonnes_undeclared]="{colonnes} is used but no columns line declares it"
MSG_EN[r_param_dup]="parameter %s is declared twice"
MSG_EN[cancelled]="Cancelled."
MSG_FR[csv_done]="Fichier CSV ecrit : %s"
MSG_FR[csv_exists]="Fichier CSV deja existant, non ecrase : %s"
MSG_FR[csv_failed]="Echec de l'export CSV."
MSG_FR[csv_ask]="Exporter ce resultat en fichier CSV ? (simulation : rien n'est ecrit dans la base)"
MSG_FR[csv_path]="Chemin du fichier CSV (il ne doit pas exister encore) :"
MSG_FR[csv_one]="--csv demande une seule requete."
MSG_FR[csv_destructive]="La requete %s modifie des donnees : export CSV impossible."
MSG_FR[param_ask_choice]="Valeur de %s (parmi : %s) :"
MSG_FR[param_ask_cols]="Colonnes a afficher pour %s (cochez celles voulues) :"
MSG_FR[param_ask_xmlid]="Groupe Odoo du filtre (module.nom, vide pour tous) :"
MSG_FR[param_choice_bad]="La valeur %s n'est pas permise (permises : %s)."
MSG_FR[param_col_bad]="La colonne %s ne fait pas partie de la liste de cette requete."
MSG_FR[param_cols_none]="Choisissez au moins une colonne."
MSG_FR[param_xmlid_bad]="Groupe invalide : %s (attendu : module.nom, lettres, chiffres et tirets bas)."
MSG_FR[r_brace]="les accolades { } ne sont permises que dans {colonnes}"
MSG_FR[r_choice_bad]="valeur de choix %s : lettres, chiffres, _ et - seulement (1 a 30 caracteres)"
MSG_FR[r_choice_empty]="le parametre %s n'a aucune valeur de choix"
MSG_FR[r_col_bad]="colonne %s : nom invalide ou sans expression"
MSG_FR[r_col_chars]="colonne %s : l'expression contient un caractere interdit (commentaire, antislash, dollar, point-virgule ou accolade)"
MSG_FR[r_col_colon]="colonne %s : le deux-points n'est permis que dans les casts ::"
MSG_FR[r_col_keyword]="colonne %s : le mot %s n'est pas permis"
MSG_FR[r_colonnes_empty]="colonnes declarees sans aucune ligne column.NOM"
MSG_FR[r_colonnes_missing]="colonnes declarees mais {colonnes} absent du sql"
MSG_FR[r_colonnes_undeclared]="{colonnes} utilise sans ligne columns"
MSG_FR[r_param_dup]="parametre %s declare deux fois"
MSG_FR[cancelled]="Annule."
MSG_EN[done_ok]="Query finished (exit %s)."
MSG_FR[done_ok]="Requete terminee (code %s)."
MSG_EN[done_fail]="Query failed (exit %s). See the output above."
MSG_FR[done_fail]="Echec de la requete (code %s). Voir la sortie ci-dessus."
MSG_EN[config_read]="Config read: %s"
MSG_FR[config_read]="Config lue : %s"
MSG_EN[config_none]="none"
MSG_FR[config_none]="aucune"
MSG_EN[config_created]="Config file created: %s (set PG_DATABASE before use)."
MSG_FR[config_created]="Fichier de config cree : %s (renseignez PG_DATABASE avant usage)."
MSG_EN[config_create_fail]="Cannot create config file: %s"
MSG_FR[config_create_fail]="Impossible de creer le fichier de config : %s"
MSG_EN[no_pg_dump]="pg_dump is required (apt install postgresql-client)."
MSG_FR[no_pg_dump]="pg_dump est requis (apt install postgresql-client)."
MSG_EN[bad_table]="Invalid table name: %s (lower-case letters, digits and _ only)."
MSG_FR[bad_table]="Nom de table invalide : %s (minuscules, chiffres et _ seulement)."
MSG_EN[no_table]="Table %s not found in the schema public of '%s'."
MSG_FR[no_table]="Table %s introuvable dans le schema public de '%s'."
MSG_EN[odoo_table]="Refused: %s belongs to Odoo (table of a model or of a many2many field). Never drop it by hand: uninstall the module instead."
MSG_FR[odoo_table]="Refuse : %s appartient a Odoo (table d'un modele ou d'un champ many2many). Ne jamais la supprimer a la main : desinstaller le module."
MSG_EN[referenced]="Refused: other tables point to %s (foreign keys: %s). Drop or change them first."
MSG_FR[referenced]="Refuse : d'autres tables pointent vers %s (cles etrangeres : %s). Les supprimer ou les changer d'abord."
MSG_EN[table_info]="Table %s of '%s': %s, about %s rows, no Odoo model uses it."
MSG_FR[table_info]="Table %s de '%s' : %s, environ %s lignes, aucun modele d'Odoo ne l'utilise."
MSG_EN[confirm_drop]="Type the name of the table to export it to %s and then DROP it: "
MSG_FR[confirm_drop]="Tapez le nom de la table pour l'exporter dans %s puis la supprimer (DROP) : "
MSG_EN[exporting]="Export: %s ..."
MSG_FR[exporting]="Export : %s ..."
MSG_EN[export_fail]="Export failed or incomplete (%s): the table is NOT dropped."
MSG_FR[export_fail]="Export rate ou incomplet (%s) : la table n'est PAS supprimee."
MSG_EN[export_ok]="Export checked: %s (%s, gzip valid, CREATE TABLE and data present)."
MSG_FR[export_ok]="Export verifie : %s (%s, gzip valide, CREATE TABLE et donnees presents)."
MSG_EN[dropped]="Table %s dropped. To put it back: gunzip -c %s | psql -d %s"
MSG_FR[dropped]="Table %s supprimee. Pour la remettre : gunzip -c %s | psql -d %s"
MSG_EN[dry_drop]="Dry run: the export is kept, the DROP was rolled back (table %s still there)."
MSG_FR[dry_drop]="Simulation : l'export est garde, le DROP a ete annule (table %s toujours la)."
MSG_EN[drop_fail]="DROP refused by PostgreSQL (another table depends on it?): see the output above. The export is kept: %s"
MSG_FR[drop_fail]="DROP refuse par PostgreSQL (une autre table en depend ?) : voir la sortie ci-dessus. L'export est garde : %s"
MSG_EN[no_tty]="The menu needs an interactive terminal (cannot open /dev/tty). Run it from a terminal (ssh -t), or use --run NAME."
MSG_FR[no_tty]="Le menu demande un terminal interactif (/dev/tty inaccessible). Lancez-le depuis un terminal (ssh -t), ou utilisez --run NAME."

t() {  # t KEY [printf-args...]
  local key="$1"
  shift
  local fmt
  if [[ "$UI_LANG" == "fr" ]]; then
    fmt="${MSG_FR[$key]:-$key}"
  else
    fmt="${MSG_EN[$key]:-$key}"
  fi
  # shellcheck disable=SC2059
  printf -- "$fmt" "$@"
}

# ---------- query catalog (add new queries here) ----------
# Each query needs: an entry in QUERY_NAMES, Q_SQL, Q_DESC_EN, Q_DESC_FR,
# and Q_DESTRUCTIVE=1 if it deletes or changes data.
QUERY_NAMES=(connection-test vapid-status push-count push-purge vapid-neutralize orphan-tables backup-crons backup-crons-disable backup-crons-enable xss-content xss-persistence)
declare -A Q_SQL Q_DESC_EN Q_DESC_FR Q_DESTRUCTIVE

Q_SQL[connection-test]="SELECT version();"
Q_DESC_EN[connection-test]="Test the connection (server version)"
Q_DESC_FR[connection-test]="Tester la connexion (version du serveur)"

Q_SQL[vapid-status]="SELECT key, length(value) AS length, left(value, 6) AS starts_with FROM ir_config_parameter WHERE key LIKE 'mail.web_push%' ORDER BY key;"
Q_DESC_EN[vapid-status]="Show VAPID key state (length and first 6 characters only)"
Q_DESC_FR[vapid-status]="Etat des cles VAPID (longueur et 6 premiers caracteres seulement)"

Q_SQL[push-count]="SELECT count(*) AS push_devices FROM mail_push_device;"
Q_DESC_EN[push-count]="Count push subscriptions"
Q_DESC_FR[push-count]="Compter les abonnements push"

Q_SQL[push-purge]="DELETE FROM mail_push_device;"
Q_DESC_EN[push-purge]="Delete all push subscriptions (copied from PROD)"
Q_DESC_FR[push-purge]="Supprimer tous les abonnements push (copies de PROD)"
Q_DESTRUCTIVE[push-purge]=1

Q_SQL[vapid-neutralize]="DELETE FROM ir_config_parameter WHERE key IN ('mail.web_push_vapid_private_key', 'mail.web_push_vapid_public_key');"
Q_DESC_EN[vapid-neutralize]="Delete VAPID keys (Odoo regenerates them when needed)"
Q_DESC_FR[vapid-neutralize]="Supprimer les cles VAPID (Odoo les regenere au besoin)"
Q_DESTRUCTIVE[vapid-neutralize]=1

# 1.6: tables of the schema public that no Odoo model and no many2many field uses (copies made by hand, leftovers of an uninstalled module),
# the biggest first. They are copied by every backup of the database; --export-drop-table NAME exports one then drops it.
ORPHAN_SQL="SELECT c.relname AS table_name, pg_size_pretty(pg_total_relation_size(c.oid)) AS total_size, GREATEST(c.reltuples, 0)::bigint AS rows_estimate \
FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace \
WHERE n.nspname = 'public' AND c.relkind IN ('r', 'p') \
AND c.relname NOT IN (SELECT replace(model, '.', '_') FROM ir_model) \
AND c.relname NOT IN (SELECT relation_table FROM ir_model_fields WHERE relation_table IS NOT NULL) \
AND NOT EXISTS (SELECT 1 FROM pg_constraint k WHERE k.confrelid = c.oid AND k.conrelid <> c.oid)"
Q_SQL[orphan-tables]="${ORPHAN_SQL} ORDER BY pg_total_relation_size(c.oid) DESC LIMIT 40;"
Q_DESC_EN[orphan-tables]="Tables used by no Odoo model (hand-made copies, leftovers), biggest first"
Q_DESC_FR[orphan-tables]="Tables qu'aucun modele d'Odoo n'utilise (copies faites a la main, restes), les plus grosses d'abord"

# 1.6: scheduled actions of the backup modules made inside Odoo (auto_backup of the OCA, auto_database_backup of Cybrosys). When the backups
# are made by odoo-backup.sh, they copy the database again every day: disabled (active = false, reversible), never deleted.
BACKUP_CRONS="SELECT c.id FROM ir_cron c JOIN ir_model_data d ON d.model = 'ir.cron' AND d.res_id = c.id WHERE d.module IN ('auto_backup', 'auto_database_backup')"
Q_SQL[backup-crons]="SELECT c.id, c.cron_name::text AS cron_name, c.active, d.module, c.interval_number || ' ' || c.interval_type AS every, c.nextcall FROM ir_cron c \
JOIN ir_model_data d ON d.model = 'ir.cron' AND d.res_id = c.id WHERE d.module IN ('auto_backup', 'auto_database_backup') ORDER BY c.id;"
Q_DESC_EN[backup-crons]="Scheduled backups made inside Odoo (modules auto_backup, auto_database_backup)"
Q_DESC_FR[backup-crons]="Sauvegardes planifiees faites dans Odoo (modules auto_backup, auto_database_backup)"
Q_SQL[backup-crons-disable]="UPDATE ir_cron SET active = false WHERE id IN (${BACKUP_CRONS}) RETURNING id, cron_name::text AS cron_name, active;"
Q_DESC_EN[backup-crons-disable]="Disable the backups made inside Odoo (odoo-backup.sh makes them; reversible)"
Q_DESC_FR[backup-crons-disable]="Desactiver les sauvegardes faites dans Odoo (odoo-backup.sh les fait ; reversible)"
Q_DESTRUCTIVE[backup-crons-disable]=1
Q_SQL[backup-crons-enable]="UPDATE ir_cron SET active = true WHERE id IN (${BACKUP_CRONS}) RETURNING id, cron_name::text AS cron_name, active;"
Q_DESC_EN[backup-crons-enable]="Enable again the backups made inside Odoo"
Q_DESC_FR[backup-crons-enable]="Reactiver les sauvegardes faites dans Odoo"
Q_DESTRUCTIVE[backup-crons-enable]=1

# 1.7: read-only checks after the Odoo XSS advisory of 2026-11-23 (CVE-2026-130029, Odoo 20.0 and earlier).
# xss-content: suspicious HTML (<script, onerror=, javascript:) in the messages and chatter (mail_message.body), in the Live Chat
# (discuss_channel from 17.0, mail_channel up to 16.0) and in every stored HTML field of Odoo. The tables of the versions that do not
# exist are skipped, so the same query runs on any version. Notices give the counts, the rows give the messages.
# The pattern is written in the query: the grep of the logs (nginx, Odoo) is not part of this program.
XSS_CONTENT_SQL="$(cat <<'SQL'
DO $$
DECLARE
  r record;
  n bigint;
  total bigint := 0;
  pat constant text := '<\s*script|onerror\s*=|javascript\s*[:]';
BEGIN
  FOR r IN EXECUTE 'SELECT model, count(*) AS n FROM mail_message WHERE body ~* $1 GROUP BY model ORDER BY n DESC' USING pat LOOP
    RAISE NOTICE 'mail_message, model "%": % suspicious message(s)', r.model, r.n;
    total := total + r.n;
  END LOOP;
  IF to_regclass('public.discuss_channel') IS NOT NULL THEN
    EXECUTE 'SELECT count(*) FROM discuss_channel WHERE name::text ~* $1 OR description::text ~* $1' INTO n USING pat;
    RAISE NOTICE 'Live Chat, discuss_channel (17.0 and later): % channel(s) with a suspicious name or description', n;
    total := total + n;
  END IF;
  IF to_regclass('public.mail_channel') IS NOT NULL THEN
    EXECUTE 'SELECT count(*) FROM mail_channel WHERE name::text ~* $1 OR description::text ~* $1' INTO n USING pat;
    RAISE NOTICE 'Live Chat, mail_channel (16.0 and earlier): % channel(s) with a suspicious name or description', n;
    total := total + n;
  END IF;
  FOR r IN SELECT m.model AS model_name, f.name AS field_name, replace(m.model, '.', '_') AS table_name
           FROM ir_model_fields f JOIN ir_model m ON m.id = f.model_id
           WHERE f.ttype = 'html' AND f.store LOOP
    IF to_regclass(format('public.%I', r.table_name)) IS NOT NULL
       AND EXISTS (SELECT 1 FROM information_schema.columns c
                   WHERE c.table_schema = 'public' AND c.table_name = r.table_name AND c.column_name = r.field_name) THEN
      EXECUTE format('SELECT count(*) FROM %I WHERE CAST(%I AS text) ~* $1', r.table_name, r.field_name) INTO n USING pat;
      IF n > 0 THEN
        RAISE NOTICE 'HTML field %.%: % record(s) with a suspicious pattern', r.model_name, r.field_name, n;
        total := total + n;
      END IF;
    END IF;
  END LOOP;
  IF total = 0 THEN
    RAISE NOTICE 'Messages, Live Chat and HTML fields: no suspicious pattern found';
  ELSE
    RAISE NOTICE 'Messages, Live Chat and HTML fields: % suspicious item(s) in total (the rows below list the messages only)', total;
  END IF;
END $$;
SELECT id, model, res_id, author_id, create_date,
       left(regexp_replace(body, '\s+', ' ', 'g'), 160) AS extract
FROM mail_message
WHERE body ~* '<\s*script|onerror\s*=|javascript\s*[:]'
ORDER BY create_date DESC
LIMIT 100;
SQL
)"
Q_SQL[xss-content]="${XSS_CONTENT_SQL}"
Q_DESC_EN[xss-content]="Search messages, chatter, Live Chat and HTML fields for XSS patterns (<script, onerror=, javascript:)"
Q_DESC_FR[xss-content]="Chercher les motifs XSS (<script, onerror=, javascript:) dans les messages, le chatter, le Live Chat et les champs HTML"

# xss-persistence: what an attacker leaves behind to come back: administrators, server actions, scheduled actions, API keys, views,
# system parameters. Window of 90 days in the SQL below (change the interval here). The values of the parameters are masked (length only).
XSS_PERSISTENCE_SQL="$(cat <<'SQL'
SELECT u.id, u.login, u.active, u.create_date, u.write_date
FROM res_users u
WHERE u.create_date > now() - interval '90 days'
ORDER BY u.create_date DESC;
SELECT u.id, u.login, u.active, u.write_date
FROM res_users u
JOIN res_groups_users_rel r ON r.uid = u.id
JOIN ir_model_data d ON d.res_id = r.gid AND d.model = 'res.groups' AND d.module = 'base' AND d.name = 'group_system'
ORDER BY u.write_date DESC;
SELECT id, name, state, create_date, write_date,
       left(regexp_replace(code, '\s+', ' ', 'g'), 160) AS code_start
FROM ir_act_server
WHERE create_date > now() - interval '90 days' OR write_date > now() - interval '90 days'
ORDER BY write_date DESC
LIMIT 200;
SELECT id, cron_name::text AS cron_name, active, user_id, interval_number, interval_type, nextcall, create_date, write_date
FROM ir_cron
WHERE create_date > now() - interval '90 days' OR write_date > now() - interval '90 days'
ORDER BY write_date DESC
LIMIT 200;
SELECT id, name, user_id, create_date, expiration_date
FROM res_users_apikeys
ORDER BY create_date DESC
LIMIT 200;
SELECT id, name, model, type, active, create_date, write_date
FROM ir_ui_view
WHERE create_date > now() - interval '90 days'
   OR write_date > now() - interval '90 days'
   OR CAST(arch_db AS text) ~* '<\s*script|onerror\s*=|javascript\s*[:]'
ORDER BY write_date DESC
LIMIT 200;
SELECT key, length(value) AS length
FROM ir_config_parameter
ORDER BY key;
SQL
)"
Q_SQL[xss-persistence]="${XSS_PERSISTENCE_SQL}"
Q_DESC_EN[xss-persistence]="Look for traces left by an XSS: admins, server actions, scheduled actions, API keys, views, parameters (last 90 days)"
Q_DESC_FR[xss-persistence]="Chercher les traces laissees par un XSS : admins, actions serveur, taches planifiees, cles API, vues, parametres (90 derniers jours)"

# set_period (1.17): with --since (and --until), xss-persistence shows EVERY row created or modified in this period, without the limit of
# 200 rows (an update of Odoo rewrites hundreds of views: they filled the list and hid the older ones). Differences with the query above:
#   - accounts: from 90 days before the period (the addresses already known are needed to judge a new one) to its end;
#   - views: the module they come from, and the excerpt of the script they hold (the list above gives their name only). Kind VIEW_SCRIPT:
#     the view holds a script pattern. The views with a script that come from no module are listed whatever their date: the date of a
#     modification is replaced by the next one.
# The dates are read by date(1) and written again by it: nothing typed by the user reaches the SQL. Odoo stores its dates in UTC.
set_period() {
  local a b first a_s b_s in_period
  if [[ -z "$SINCE" && -z "$UNTIL" ]]; then return 0; fi
  if [[ -z "$SINCE" ]] || ! a_s="$(date -d "$SINCE" +%s 2>/dev/null)" || ! b_s="$(date -d "${UNTIL:-now}" +%s 2>/dev/null)" || (( a_s > b_s )); then
    printf '%s%s%s\n' "$C_ERR" "$(t bad_period "$SINCE" "$UNTIL")" "$C_RST" >&2
    return 2
  fi
  a="$(date -u -d "@$a_s" '+%Y-%m-%d %H:%M:%S')"
  b="$(date -u -d "@$b_s" '+%Y-%m-%d %H:%M:%S')"
  first="$(date -u -d "@$((a_s - 90 * 86400))" '+%Y-%m-%d %H:%M:%S')"
  in_period="(create_date BETWEEN '$a' AND '$b' OR write_date BETWEEN '$a' AND '$b')"
  Q_SQL[xss-persistence]="SELECT u.id, u.login, u.active, u.create_date, u.write_date
FROM res_users u
WHERE u.create_date BETWEEN '$first' AND '$b'
ORDER BY u.create_date DESC;
SELECT u.id, u.login, u.active, u.write_date
FROM res_users u
JOIN res_groups_users_rel r ON r.uid = u.id
JOIN ir_model_data d ON d.res_id = r.gid AND d.model = 'res.groups' AND d.module = 'base' AND d.name = 'group_system'
ORDER BY u.write_date DESC;
SELECT id, name, state, create_date, write_date,
       left(regexp_replace(code, '\\s+', ' ', 'g'), 160) AS code_start
FROM ir_act_server
WHERE $in_period
ORDER BY write_date DESC;
SELECT id, cron_name::text AS cron_name, active, user_id, interval_number, interval_type, nextcall, create_date, write_date
FROM ir_cron
WHERE $in_period
ORDER BY write_date DESC;
SELECT id, name, user_id, create_date, expiration_date
FROM res_users_apikeys
ORDER BY create_date DESC;
WITH views AS (
  SELECT v.id, replace(regexp_replace(v.name, '\\s+', ' ', 'g'), '|', '/') AS name, v.model, v.type, v.active, v.create_date, v.write_date,
         (SELECT string_agg(DISTINCT d.module, ',') FROM ir_model_data d WHERE d.model = 'ir.ui.view' AND d.res_id = v.id) AS module,
         replace(substring(regexp_replace(CAST(v.arch_db AS text), '\\s+', ' ', 'g')
                 from '(?i)(.{0,40}(?:<\\s*script|onerror\\s*=|javascript\\s*[:]).{0,120})'), '|', '/') AS script
  FROM ir_ui_view v)
SELECT CASE WHEN script IS NULL THEN 'VIEW' ELSE 'VIEW_SCRIPT' END AS kind, id, create_date, write_date, name, model, type, active, module, script
FROM views
WHERE $in_period OR (module IS NULL AND script IS NOT NULL)
ORDER BY write_date DESC;
SELECT key, length(value) AS length
FROM ir_config_parameter
ORDER BY key;"
}

# ---------- helpers ----------
cleanup_temp() {
  if [[ -n "$LAST_OUTFILE" ]]; then
    rm -f -- "$LAST_OUTFILE"
  fi
  LAST_OUTFILE=""
}

init_colors() {
  # Common option --color WHEN (apps/_color.sh): COLOR_ON=1 when the colors are written (--color, NO_COLOR, COLOR, then the terminal).
  COLOR_ON=0
  if [[ -r "$SCRIPT_DIR/apps/_color.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_color.sh"
    color_decide odoo-sql-maint "$@"
  elif [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    COLOR_ON=1
  fi
  if (( COLOR_ON )); then
    C_OPT=$'\e[1;36m'
    C_VER=$'\e[1;33m'
    C_ERR=$'\e[1;31m'
    C_RST=$'\e[0m'
    USE_COLOR=1
  fi
}

QUERY_FILES_READ=()
QUERY_ACCEPTED=0      # 1.21: queries accepted by the checks
QUERY_REJECTED=0      # 1.21: blocks or files refused by the checks (--check-queries exits 1 when not 0)
QUERY_CHECK_MODE=0
QUERY_CSV=0           # 1.24: 1 while a query runs in CSV format (psql --csv)
CSV_PATH=""           # 1.24: --csv FILE, the CSV file of the result of one query
QUERY_MAX_SIZE=65536  # bytes of one queries file
QUERY_MAX_SQL=8000    # characters of one query
CQ_ORDER=()
declare -A CQ_SQL CQ_DESC_FR CQ_DESC_EN CQ_PARAMS CQ_PTYPE CQ_CHOICE CQ_COLS CQ_COLEXPR Q_CUSTOM
declare -A Q_PARAMS Q_PTYPE Q_CHOICE Q_COLS Q_COLEXPR QUERY_VALUES
# Words a query from a file may not contain. A query only reads: SELECT or WITH, no write, no lock, no server change.
QUERY_FORBIDDEN_WORDS=(INSERT UPDATE DELETE MERGE DROP ALTER TRUNCATE CREATE GRANT REVOKE COPY VACUUM ANALYZE REINDEX CLUSTER
  REFRESH COMMENT SET RESET CALL DO LOCK INTO FOR LISTEN NOTIFY COMMIT ROLLBACK SAVEPOINT BEGIN START DISCARD PREPARE EXECUTE
  NEXTVAL SETVAL SET_CONFIG PG_ADVISORY_LOCK PG_TERMINATE_BACKEND PG_CANCEL_BACKEND PG_SLEEP PG_READ_FILE PG_LS_DIR
  LO_IMPORT LO_EXPORT DBLINK PG_RELOAD_CONF)

# cq_clear NAME (1.24): forgets the definition of a block before the block is read again.
cq_clear() {
  local name="$1" k
  unset "CQ_SQL[$name]" "CQ_DESC_FR[$name]" "CQ_DESC_EN[$name]" "CQ_PARAMS[$name]" "CQ_COLS[$name]"
  for k in "${!CQ_PTYPE[@]}"; do
    [[ "$k" == "$name/"* ]] && unset "CQ_PTYPE[$k]" "CQ_CHOICE[$k]"
  done
  for k in "${!CQ_COLEXPR[@]}"; do
    [[ "$k" == "$name/"* ]] && unset "CQ_COLEXPR[$k]"
  done
}

# load_queries_file PATH (1.21, 1.24): checks the file (size, owner, permissions), then reads its blocks. A block is a line
# [name], then the keys: desc_fr, desc_en, sql (a value goes on in the indented lines that follow), and the parameters:
#   params = debut, fin          dates AAAA-MM-JJ, written :'debut' in the sql
#   choice.ordre = asc|desc      one value among the list, written :'ordre' in the sql
#   xmlid.groupe =               an Odoo group (module.name), written :'groupe' in the sql; empty for all
#   columns = nom, nom2          columns chosen by checkboxes, defined by column.NOM = expression; the sql holds {colonnes}
# A block that repeats a name replaces the earlier block of that name.
load_queries_file() {
  local file="$1" line name="" key="" n=0 txt owner mode size present existing p
  size="$(stat -c %s -- "$file" 2>/dev/null)" || size=0
  owner="$(stat -c %U -- "$file" 2>/dev/null)" || owner="?"
  mode="$(stat -c %a -- "$file" 2>/dev/null)" || mode="777"
  QUERY_FILES_READ+=("$file")
  if (( size > QUERY_MAX_SIZE )); then
    printf '%s\n' "$(t q_file_refused "$file" "$(t r_size)")" >&2
    QUERY_REJECTED=$((QUERY_REJECTED + 1))
    return 0
  fi
  if [[ "$owner" != "root" && "$owner" != "$(id -un)" ]]; then
    printf '%s\n' "$(t q_file_refused "$file" "$(t r_owner)")" >&2
    QUERY_REJECTED=$((QUERY_REJECTED + 1))
    return 0
  fi
  mode="${mode: -3}"
  if (( (8#${mode:1:1} & 2) || (8#${mode:2:1} & 2) )); then
    printf '%s\n' "$(t q_file_refused "$file" "$(t r_mode)")" >&2
    QUERY_REJECTED=$((QUERY_REJECTED + 1))
    return 0
  fi
  local -a lignes=()
  mapfile -t lignes < "$file"
  for line in "${lignes[@]}"; do
    n=$((n + 1))
    line="${line%$'\r'}"
    [[ "$line" =~ ^[[:space:]]*$ || "$line" =~ ^[[:space:]]*# ]] && continue
    if [[ "$line" =~ ^\[([a-z0-9-]{1,40})\][[:space:]]*$ ]]; then
      name="${BASH_REMATCH[1]}"
      key=""
      present=0
      for existing in "${CQ_ORDER[@]}"; do [[ "$existing" == "$name" ]] && present=1; done
      [[ "$present" -eq 0 ]] && CQ_ORDER+=("$name")
      cq_clear "$name"
      continue
    fi
    if [[ -n "$name" && "$line" =~ ^(desc_fr|desc_en|sql)[[:space:]]*=[[:space:]]*(.*)$ ]]; then
      key="${BASH_REMATCH[1]}"
      txt="${BASH_REMATCH[2]}"
      case "$key" in
        desc_fr) CQ_DESC_FR[$name]="$txt" ;;
        desc_en) CQ_DESC_EN[$name]="$txt" ;;
        sql)     CQ_SQL[$name]="$txt" ;;
      esac
      continue
    fi
    if [[ -n "$name" && "$line" =~ ^params[[:space:]]*=[[:space:]]*(.*)$ ]]; then
      key=""
      for p in ${BASH_REMATCH[1]//,/ }; do
        CQ_PARAMS[$name]+=" $p"
        CQ_PTYPE[$name/$p]="date"
      done
      continue
    fi
    if [[ -n "$name" && "$line" =~ ^choice\.([a-z_][a-z_0-9]{0,19})[[:space:]]*=[[:space:]]*(.*)$ ]]; then
      p="${BASH_REMATCH[1]}"
      txt="${BASH_REMATCH[2]}"
      key=""
      CQ_PARAMS[$name]+=" $p"
      CQ_PTYPE[$name/$p]=choice
      CQ_CHOICE[$name/$p]="${txt//|/ }"
      continue
    fi
    if [[ -n "$name" && "$line" =~ ^xmlid\.([a-z_][a-z_0-9]{0,19})[[:space:]]*=.*$ ]]; then
      p="${BASH_REMATCH[1]}"
      key=""
      CQ_PARAMS[$name]+=" $p"
      CQ_PTYPE[$name/$p]=xmlid
      continue
    fi
    if [[ -n "$name" && "$line" =~ ^columns[[:space:]]*=[[:space:]]*(.*)$ ]]; then
      txt="${BASH_REMATCH[1]}"
      key=""
      CQ_PARAMS[$name]+=" colonnes"
      CQ_PTYPE[$name/colonnes]=columns
      CQ_COLS[$name]="${txt//,/ }"
      continue
    fi
    if [[ -n "$name" && "$line" =~ ^column\.([a-z_][a-z_0-9]{0,29})[[:space:]]*=[[:space:]]*(.*)$ ]]; then
      p="${BASH_REMATCH[1]}"
      txt="${BASH_REMATCH[2]}"
      key=""
      CQ_COLEXPR[$name/$p]="$txt"
      continue
    fi
    if [[ -n "$name" && -n "$key" && "$line" =~ ^[[:space:]]+(.*)$ ]]; then
      txt="${BASH_REMATCH[1]}"
      case "$key" in
        desc_fr) CQ_DESC_FR[$name]+=" $txt" ;;
        desc_en) CQ_DESC_EN[$name]+=" $txt" ;;
        sql)     CQ_SQL[$name]+=" $txt" ;;
      esac
      continue
    fi
    printf '%s\n' "$(t queries_bad_line "$file" "$n")" >&2
    QUERY_REJECTED=$((QUERY_REJECTED + 1))
  done
}

# check_query_params NAME SQL (1.24): checks the parameters and the columns of a block. Prints the reason of the first
# refusal, and nothing when the block is valid.
check_query_params() {
  local name="$1" sql="$2" p typ c expr up kw v probe seen=" "
  for p in ${CQ_PARAMS[$name]:-}; do
    if [[ ! "$p" =~ ^[a-z_][a-z_0-9]{0,19}$ ]]; then
      printf '%s' "$(t r_param_name)"; return 0
    fi
    if [[ "$seen" == *" $p "* ]]; then
      printf '%s' "$(t r_param_dup "$p")"; return 0
    fi
    seen+="$p "
    typ="${CQ_PTYPE[$name/$p]:-}"
    if [[ "$typ" == columns ]]; then
      if [[ "$sql" != *"{colonnes}"* ]]; then
        printf '%s' "$(t r_colonnes_missing)"; return 0
      fi
      if [[ -z "${CQ_COLS[$name]:-}" ]]; then
        printf '%s' "$(t r_colonnes_empty)"; return 0
      fi
      for c in ${CQ_COLS[$name]}; do
        expr="${CQ_COLEXPR[$name/$c]:-}"
        if [[ ! "$c" =~ ^[a-z_][a-z_0-9]{0,29}$ || -z "$expr" ]]; then
          printf '%s' "$(t r_col_bad "$c")"; return 0
        fi
        if [[ "$expr" == *--* || "$expr" == *'/*'* || "$expr" == *';'* || "$expr" == *$'\\'* || "$expr" == *'$'* || "$expr" == *'{'* || "$expr" == *'}'* ]]; then
          printf '%s' "$(t r_col_chars "$c")"; return 0
        fi
        probe="${expr//::/}"
        if [[ "$probe" == *:* ]]; then
          printf '%s' "$(t r_col_colon "$c")"; return 0
        fi
        up=" ${expr^^} "
        up="${up//[^A-Z0-9_]/ }"
        for kw in SELECT "${QUERY_FORBIDDEN_WORDS[@]}"; do
          if [[ "$up" == *" $kw "* ]]; then
            printf '%s' "$(t r_col_keyword "$c" "$kw")"; return 0
          fi
        done
      done
    else
      if [[ "$sql" != *":'$p'"* ]]; then
        printf '%s' "$(t r_param_unused "$p" "$p")"; return 0
      fi
      if [[ "$typ" == choice ]]; then
        if [[ -z "${CQ_CHOICE[$name/$p]:-}" ]]; then
          printf '%s' "$(t r_choice_empty "$p")"; return 0
        fi
        for v in ${CQ_CHOICE[$name/$p]}; do
          if [[ ! "$v" =~ ^[a-z0-9_-]{1,30}$ ]]; then
            printf '%s' "$(t r_choice_bad "$v")"; return 0
          fi
        done
      fi
    fi
  done
  if [[ "$sql" == *"{colonnes}"* && "${CQ_PTYPE[$name/colonnes]:-}" != columns ]]; then
    printf '%s' "$(t r_colonnes_undeclared)"; return 0
  fi
  probe="${sql//::/}"
  for p in ${CQ_PARAMS[$name]:-}; do
    probe="${probe//":'$p'"/}"
  done
  probe="${probe//"{colonnes}"/}"
  if [[ "$probe" == *[{}]* ]]; then
    printf '%s' "$(t r_brace)"; return 0
  fi
  if [[ "$probe" == *:* ]]; then
    printf '%s' "$(t r_psql_var)"; return 0
  fi
  return 0
}

# register_custom_queries (1.21, 1.24): each block must pass every check, or it is refused with its reason and never runs.
# Checks: not the name of a built-in query; a sql line of at most QUERY_MAX_SQL characters; no comment (-- or /*),
# no backslash command, no dollar sign; one statement only, starting with SELECT or WITH; no word of QUERY_FORBIDDEN_WORDS;
# the parameters and the columns (check_query_params).
# An accepted query runs in a READ ONLY transaction: PostgreSQL refuses any write even if a check were missed.
register_custom_queries() {
  local name sql body first upper kw reason deja p c
  for name in "${CQ_ORDER[@]}"; do
    sql="${CQ_SQL[$name]:-}"
    sql="${sql%"${sql##*[![:space:]]}"}"
    sql="${sql#"${sql%%[![:space:]]*}"}"
    body="${sql%;}"
    first="${sql%%[[:space:]]*}"
    first="${first^^}"
    upper=" ${sql^^} "
    upper="${upper//[^A-Z0-9_]/ }"
    reason=""
    if [[ -n "${Q_SQL[$name]:-}" && "${Q_CUSTOM[$name]:-0}" != "1" ]]; then
      reason="$(t r_reserved)"
    elif [[ -z "$sql" ]]; then
      reason="$(t r_no_sql)"
    elif (( ${#sql} > QUERY_MAX_SQL )); then
      reason="$(t r_long)"
    elif [[ "$sql" == *--* || "$sql" == *'/*'* ]]; then
      reason="$(t r_comment)"
    elif [[ "$sql" == *$'\\'* ]]; then
      reason="$(t r_backslash)"
    elif [[ "$sql" == *'$'* ]]; then
      reason="$(t r_dollar)"
    elif [[ "$body" == *';'* ]]; then
      reason="$(t r_multi)"
    elif [[ "$first" != "SELECT" && "$first" != "WITH" ]]; then
      reason="$(t r_not_select)"
    else
      for kw in "${QUERY_FORBIDDEN_WORDS[@]}"; do
        if [[ "$upper" == *" $kw "* ]]; then
          reason="$(t r_keyword "$kw")"
          break
        fi
      done
    fi
    if [[ -z "$reason" ]]; then
      reason="$(check_query_params "$name" "$sql")"
    fi
    if [[ -n "$reason" ]]; then
      printf '%s\n' "$(t q_refused "$name" "$reason")" >&2
      QUERY_REJECTED=$((QUERY_REJECTED + 1))
      continue
    fi
    deja=0
    for kw in "${QUERY_NAMES[@]}"; do [[ "$kw" == "$name" ]] && deja=1; done
    [[ "$deja" -eq 0 ]] && QUERY_NAMES+=("$name")
    Q_CUSTOM[$name]=1
    Q_SQL[$name]="$sql"
    Q_DESC_FR[$name]="${CQ_DESC_FR[$name]:-$name}"
    Q_DESC_EN[$name]="${CQ_DESC_EN[$name]:-$name}"
    Q_DESTRUCTIVE[$name]=0
    Q_PARAMS[$name]="${CQ_PARAMS[$name]:-}"
    Q_COLS[$name]="${CQ_COLS[$name]:-}"
    for p in ${CQ_PARAMS[$name]:-}; do
      Q_PTYPE[$name/$p]="${CQ_PTYPE[$name/$p]:-}"
      Q_CHOICE[$name/$p]="${CQ_CHOICE[$name/$p]:-}"
    done
    for c in ${CQ_COLS[$name]:-}; do
      Q_COLEXPR[$name/$c]="${CQ_COLEXPR[$name/$c]:-}"
    done
    QUERY_ACCEPTED=$((QUERY_ACCEPTED + 1))
    if [[ "$QUERY_CHECK_MODE" -eq 1 ]]; then
      printf '%s\n' "$(t q_ok "$name")"
    fi
  done
}

# load_queries_files (1.21): the system file, then the personal one. Neither is created. --check-queries prints a summary.
load_queries_files() {
  local file found=0
  for file in /etc/default/odoo-sql-maint.queries "$HOME/.odoo-sql-maint.queries"; do
    if [[ -e "$file" ]]; then found=1; fi
    if [[ -r "$file" ]]; then load_queries_file "$file"; fi
  done
  register_custom_queries
  if [[ "$QUERY_CHECK_MODE" -eq 1 ]]; then
    if [[ "$found" -eq 0 ]]; then printf '%s\n' "$(t q_none)"; fi
    printf '%s\n' "$(t q_summary "$QUERY_ACCEPTED" "$QUERY_REJECTED")"
  fi
}

query_desc() {
  if [[ "$UI_LANG" == "fr" ]]; then
    printf '%s' "${Q_DESC_FR[$1]}"
  else
    printf '%s' "${Q_DESC_EN[$1]}"
  fi
}

notify() {  # notify INTERFACE TEXT
  if [[ "$1" == "dialog" ]]; then
    "$DIALOG_BIN" --msgbox "$2" 9 72 || true
  else
    printf '%s%s%s\n' "$C_ERR" "$2" "$C_RST" >&2
  fi
}

log_line() {  # log_line QUERY MODE RESULT
  [[ -n "$LOG_FILE" ]] || return 0
  printf '%s %s db=%s user=%s query=%s mode=%s result=%s\n' \
    "$(date '+%Y-%m-%d %H:%M:%S %Z')" "$PROGRAM" "$PG_DATABASE" "$PG_USER" \
    "$1" "$2" "$3" >> "$LOG_FILE" 2>/dev/null || true
}

load_config_file() {  # load_config_file PATH
  local file="$1" line key value common=0
  if [[ "$1" == */*app-default.conf && "$1" != "$CONFIG_OVERRIDE" ]]; then common=1; fi
  while IFS= read -r line || [[ -n "$line" ]]; do
    line="${line%%#*}"
    [[ "$line" =~ ^[[:space:]]*([A-Z_]+)[[:space:]]*=[[:space:]]*(.*)$ ]] || continue
    key="${BASH_REMATCH[1]}"
    value="${BASH_REMATCH[2]}"
    value="${value%"${value##*[![:space:]]}"}"
    value="${value#\"}"
    value="${value%\"}"
    case "$key" in
      LANG|LANGUAGE|UI_LANG)                         # the same setting in the three names; an empty value changes nothing
        case "$value" in
          "") ;;
          auto) UI_LANG="" ;;
          C|C.*|POSIX) UI_LANG=en ;;
          *) UI_LANG="${value%%[_.@-]*}" ;;
        esac
        continue ;;
    esac
    [[ "$common" -eq 1 ]] && continue                # common file: only the language
    case "$key" in
      PG_HOST|PG_PORT|PG_USER|PG_DATABASE|DIALOG_BIN|EXPORT_DIR|LOG_FILE|PROD_PATTERN)
        printf -v "$key" '%s' "$value"
        ;;
    esac
  done < "$file"
  CONFIG_FILES_READ+=("$file")
}

# Commented configuration template, written when no configuration file exists: doc/LANG/odoo-sql-maint.conf.example (1.18: the same one as
# --config-merge). The language: --language, the common file, then the environment. Fails when the template is missing: nothing is written.
print_config_template() {
  local lang="${CLI_LANG:-$UI_LANG}"
  if [[ -z "$lang" ]]; then
    case "${LC_ALL:-${LC_MESSAGES:-${LANG:-fr}}}" in en*) lang=en ;; *) lang=fr ;; esac
  fi
  [[ "$lang" == fr ]] || lang=en
  cat -- "$SCRIPT_DIR/doc/$lang/odoo-sql-maint.conf.example"
}

# write_config_template PATH: create PATH (and its folder) with mode 600, never overwrite.
write_config_template() {
  local file="$1" dir
  dir="$(dirname -- "$file")"
  local text
  if ! text="$(print_config_template 2>/dev/null)" || ! mkdir -p -- "$dir" 2>/dev/null || ! (umask 077; printf '%s\n' "$text" > "$file") 2>/dev/null; then
    printf '%s\n' "$(t config_create_fail "$file")" >&2
    return 1
  fi
  printf '%s\n' "$(t config_created "$file")" >&2
  return 0
}

load_configuration() {
  local file found=0 default_file="$HOME/.odoo-sql-maint.conf"
  if [[ -n "$CONFIG_OVERRIDE" ]]; then
    if [[ ! -e "$CONFIG_OVERRIDE" ]]; then
      write_config_template "$CONFIG_OVERRIDE" || exit 2
    fi
    if [[ ! -r "$CONFIG_OVERRIDE" ]]; then
      printf '%s\n' "$(t no_config "$CONFIG_OVERRIDE")" >&2
      exit 2
    fi
    load_config_file "$CONFIG_OVERRIDE"
  else
    # The system first, then the user; in each folder the common file, then the one of this program: the last one that sets a key wins.
    for file in /etc/default/app-default.conf /etc/default/odoo-sql-maint.conf "$HOME/.app-default.conf" "$default_file"; do
      if [[ -r "$file" ]]; then
        load_config_file "$file"
        [[ "$file" == */*app-default.conf ]] || found=1
      fi
    done
    # No configuration file at all: create the default one, then read it.
    if [[ "$found" -eq 0 ]] && write_config_template "$default_file"; then
      load_config_file "$default_file"
    fi
  fi
  if [[ -n "$CLI_DATABASE" ]]; then
    PG_DATABASE="$CLI_DATABASE"
  fi
  if [[ -n "$CLI_LANG" ]]; then
    UI_LANG="$CLI_LANG"
  fi
  if [[ "$VERBOSE" -eq 1 ]]; then
    printf '%s\n' "$(t config_read "${CONFIG_FILES_READ[*]:-$(t config_none)}")" >&2
  fi
}

resolve_language() {
  if [[ -z "$UI_LANG" ]]; then
    case "${LC_ALL:-${LC_MESSAGES:-${LANG:-fr}}}" in
      en*) UI_LANG="en" ;;
      *)   UI_LANG="fr" ;;
    esac
  fi
  case "$UI_LANG" in
    fr|en) ;;
    *) UI_LANG="en" ;;
  esac
}

check_psql() {
  if ! command -v psql >/dev/null 2>&1; then
    printf '%s\n' "$(t no_psql)" >&2
    exit 3
  fi
}

check_dialog() {
  if ! command -v "$DIALOG_BIN" >/dev/null 2>&1; then
    printf '%s\n' "$(t no_dialog "$DIALOG_BIN")" >&2
    exit 3
  fi
}

# The dialog menu draws on the terminal: fail with a clear message when /dev/tty cannot be opened.
check_tty() {
  if ! { : >/dev/tty; } 2>/dev/null; then
    printf '%s\n' "$(t no_tty)" >&2
    exit 3
  fi
}

psql_base_args() {
  # 1.9: -w never asks for a password on the terminal: without ~/.pgpass (or peer authentication) psql fails at once
  PSQL_ARGS=(-X -w -q -v ON_ERROR_STOP=1 -h "$PG_HOST" -p "$PG_PORT" -U "$PG_USER" -d "$PG_DATABASE" -P pager=off)
}

# valid_date VALUE (1.23): true for a real date written AAAA-MM-JJ.
valid_date() {
  [[ "$1" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || return 1
  [[ "$(date -d "$1" +%F 2>/dev/null)" == "$1" ]]
}

# set_query_param NAME=VALUE (1.23, 1.24): --param gives the value of a query parameter for this run. The value is checked
# when the query runs, against the type declared by the query.
set_query_param() {
  if [[ "$1" =~ ^([a-z_][a-z_0-9]{0,19})=(.*)$ ]]; then
    QUERY_VALUES[${BASH_REMATCH[1]}]="${BASH_REMATCH[2]}"
    return 0
  fi
  printf '%s\n' "$(t bad_param "$1")" >&2
  exit 2
}

# check_param_value NAME PARAM VALUE (1.24): 0 when VALUE fits the type of PARAM; otherwise prints the reason, returns 1.
check_param_value() {
  local name="$1" p="$2" val="$3" typ v c ok
  local -a liste=()
  typ="${Q_PTYPE[$name/$p]:-date}"
  case "$typ" in
    date)
      if ! valid_date "$val"; then printf '%s' "$(t param_bad "$val")"; return 1; fi
      ;;
    choice)
      ok=0
      for v in ${Q_CHOICE[$name/$p]:-}; do [[ "$v" == "$val" ]] && ok=1; done
      if (( ! ok )); then printf '%s' "$(t param_choice_bad "$val" "${Q_CHOICE[$name/$p]:-}")"; return 1; fi
      ;;
    xmlid)
      if [[ -n "$val" && ! "$val" =~ ^[a-z_][a-z0-9_]*\.[a-z0-9_]+$ ]]; then printf '%s' "$(t param_xmlid_bad "$val")"; return 1; fi
      ;;
    columns)
      read -r -a liste <<< "${val//,/ }"
      if (( ${#liste[@]} == 0 )); then printf '%s' "$(t param_cols_none)"; return 1; fi
      for c in "${liste[@]}"; do
        ok=0
        for v in ${Q_COLS[$name]:-}; do [[ "$v" == "$c" ]] && ok=1; done
        if (( ! ok )); then printf '%s' "$(t param_col_bad "$c")"; return 1; fi
      done
      ;;
  esac
  return 0
}

# ask_one_param NAME PARAM TYPE UI (1.24): asks one value (dialog box, or the terminal) and stores it as asked.
ask_one_param() {
  local name="$1" p="$2" typ="$3" ui="$4" valeur="" v c
  local -a items=()
  case "$typ" in
    date|xmlid)
      local question
      if [[ "$typ" == date ]]; then question="$(t param_ask "$p")"; else question="$(t param_ask_xmlid "$p")"; fi
      if [[ "$ui" == "dialog" ]]; then
        dialog_run valeur --title "$(query_desc "$name")" --inputbox "$question" 9 72 "" || return 1
      elif [[ -t 0 ]]; then
        tty_ligne
        read -e -r -p "$question " valeur
      else
        notify "$ui" "$(t param_missing "$name" "$p" "$p")"
        return 1
      fi
      ;;
    choice)
      for v in ${Q_CHOICE[$name/$p]:-}; do items+=("$v" "$v"); done
      if [[ "$ui" == "dialog" ]]; then
        dialog_run valeur --title "$(query_desc "$name")" --menu "$(t param_ask_choice "$p" "${Q_CHOICE[$name/$p]:-}")" 14 60 6 "${items[@]}" || return 1
      elif [[ -t 0 ]]; then
        tty_ligne
        read -e -r -p "$(t param_ask_choice "$p" "${Q_CHOICE[$name/$p]:-}") " valeur
      else
        notify "$ui" "$(t param_missing "$name" "$p" "$p")"
        return 1
      fi
      ;;
    columns)
      for c in ${Q_COLS[$name]:-}; do items+=("$c" "$c" on); done
      if [[ "$ui" == "dialog" ]]; then
        dialog_run valeur --title "$(query_desc "$name")" --checklist "$(t param_ask_cols "$p")" 20 70 12 "${items[@]}" || return 1
        valeur="${valeur//\"/}"
      elif [[ -t 0 ]]; then
        tty_ligne
        read -e -r -p "$(t param_ask_cols "$p") " valeur
      else
        notify "$ui" "$(t param_missing "$name" "$p" "$p")"
        return 1
      fi
      ;;
  esac
  QUERY_VALUES[$p]="$valeur"
  return 0
}

# ask_query_params NAME UI (1.23, 1.24): the values of the parameters of a query, given by --param or asked now. Each value
# is checked against its type; a refused value stops the run (return 4).
ask_query_params() {
  local name="$1" ui="$2" p typ raison
  for p in ${Q_PARAMS[$name]:-}; do
    typ="${Q_PTYPE[$name/$p]:-date}"
    if [[ -z "${QUERY_VALUES[$p]+x}" ]]; then
      ask_one_param "$name" "$p" "$typ" "$ui" || return 4
    fi
    if ! raison="$(check_param_value "$name" "$p" "${QUERY_VALUES[$p]}")"; then
      notify "$ui" "$raison"
      return 4
    fi
    QUERY_VALUES[$p]="${QUERY_VALUES[$p]//,/ }"
  done
  return 0
}

run_query() {
  local name="$1" mode="$2" outfile="$3" rc p c cols="" sql
  local -a psql_args=("${PSQL_ARGS[@]}")
  if [[ "$QUERY_CSV" -eq 1 ]]; then
    psql_args+=(--csv)
  fi
  for p in ${Q_PARAMS[$name]:-}; do
    if [[ "${Q_PTYPE[$name/$p]:-date}" == "columns" ]]; then
      continue
    fi
    psql_args+=(-v "$p=${QUERY_VALUES[$p]}")
  done
  sql="${Q_SQL[$name]}"
  if [[ -n "${Q_COLS[$name]:-}" ]]; then
    for c in ${QUERY_VALUES[colonnes]:-${Q_COLS[$name]}}; do
      cols+="${cols:+, }${Q_COLEXPR[$name/$c]}"
    done
    sql="${sql//"{colonnes}"/$cols}"
  fi
  {
    if [[ "${Q_CUSTOM[$name]:-0}" == "1" ]]; then
      echo "BEGIN TRANSACTION READ ONLY;"
    else
      echo "BEGIN;"
    fi
    echo "$sql"
    if [[ "$mode" == "dry" ]]; then
      echo "ROLLBACK;"
    else
      echo "COMMIT;"
    fi
  } | psql "${psql_args[@]}" > "$outfile" 2>&1
  rc=$?
  log_line "$name" "$mode" "$rc"
  return "$rc"
}

# export_csv NAME MODE PATH UI (1.24): runs the query again in CSV format, into a private temporary file, then writes it to
# PATH. An existing PATH is never overwritten, and the file is readable by its owner only.
export_csv() {
  local name="$1" mode="$2" path="$3" ui="$4" tmp rc
  if [[ -z "$PG_DATABASE" ]]; then
    notify "$ui" "$(t no_db)"
    return 4
  fi
  if [[ ! "$PG_DATABASE" =~ ^[A-Za-z0-9_.-]+$ ]]; then
    notify "$ui" "$(t bad_db "$PG_DATABASE")"
    return 4
  fi
  if [[ -z "$path" ]]; then
    return 1
  fi
  if [[ -e "$path" || -L "$path" ]]; then
    notify "$ui" "$(t csv_exists "$path")"
    return 4
  fi
  tmp="$(mktemp)" || return 1
  QUERY_CSV=1
  run_query "$name" "$mode" "$tmp"
  rc=$?
  QUERY_CSV=0
  if (( rc == 0 )) && (umask 077 && cat -- "$tmp" > "$path"); then
    rm -f -- "$tmp"
    printf '%s\n' "$(t csv_done "$path")" >&2
    return 0
  fi
  rm -f -- "$tmp"
  notify "$ui" "$(t csv_failed)"
  return 1
}

# execute_query NAME MODE(run|dry) INTERFACE(dialog|cli)
# Returns 0 on success, 1 on SQL failure, 4 when refused or cancelled.
execute_query() {
  local name="$1" mode="$2" ui="$3" rc answer=""
  cleanup_temp

  if [[ -z "$PG_DATABASE" ]]; then
    notify "$ui" "$(t no_db)"
    return 4
  fi
  if [[ ! "$PG_DATABASE" =~ ^[A-Za-z0-9_.-]+$ ]]; then
    notify "$ui" "$(t bad_db "$PG_DATABASE")"
    return 4
  fi

  ask_query_params "$name" "$ui" || return 4

  if [[ "${Q_DESTRUCTIVE[$name]:-0}" == "1" && "$mode" == "run" ]]; then
    if [[ -n "$PROD_PATTERN" && "$ASSUME_YES" -ne 1 && "$PG_DATABASE" =~ $PROD_PATTERN ]]; then
      notify "$ui" "$(t blocked "$PG_DATABASE" "$PROD_PATTERN")"
      return 4
    fi
    if [[ "$ASSUME_YES" -ne 1 ]]; then
      if [[ "$ui" == "dialog" ]]; then
        if ! "$DIALOG_BIN" --yesno "$(t confirm "$PG_DATABASE")" 8 72; then
          notify "$ui" "$(t cancelled)"
          return 4
        fi
      elif [[ -t 0 ]]; then
        tty_ligne; read -e -r -p "$(t confirm_cli "$PG_DATABASE")" answer
        if [[ "$answer" != "YES" && "$answer" != "OUI" ]]; then
          notify "$ui" "$(t cancelled)"
          return 4
        fi
      else
        notify "$ui" "$(t refused_noyes)"
        return 4
      fi
    fi
  fi

  LAST_OUTFILE="$(mktemp)"
  run_query "$name" "$mode" "$LAST_OUTFILE"
  rc=$?
  if [[ "$rc" -eq 0 ]]; then
    printf '\n%s\n' "$(t done_ok "$rc")" >> "$LAST_OUTFILE"
    return 0
  fi
  printf '\n%s\n' "$(t done_fail "$rc")" >> "$LAST_OUTFILE"
  return 1
}

# export_drop_table NAME (1.6): checks that no Odoo model uses the table, exports it with pg_dump into EXPORT_DIR (gzip checked, CREATE TABLE and
# data present), then drops it in a transaction (ROLLBACK with --dry-run). Never CASCADE: a table another one depends on is refused by PostgreSQL.
# Returns 0 when done, 1 on failure, 4 when refused or cancelled.
export_drop_table() {
  local table="$1" info size rows file answer="" rc
  if [[ -z "$PG_DATABASE" ]]; then printf '%s\n' "$(t no_db)" >&2; return 4; fi
  if [[ ! "$PG_DATABASE" =~ ^[A-Za-z0-9_.-]+$ ]]; then printf '%s\n' "$(t bad_db "$PG_DATABASE")" >&2; return 4; fi
  if [[ ! "$table" =~ ^[a-z_][a-z0-9_]{0,62}$ ]]; then printf '%s%s%s\n' "$C_ERR" "$(t bad_table "$table")" "$C_RST" >&2; return 4; fi
  if ! command -v pg_dump >/dev/null 2>&1; then printf '%s\n' "$(t no_pg_dump)" >&2; return 3; fi
  if [[ -z "$(psql "${PSQL_ARGS[@]}" -At -c "SELECT 1 FROM pg_tables WHERE schemaname = 'public' AND tablename = '$table'" 2>/dev/null)" ]]; then
    printf '%s%s%s\n' "$C_ERR" "$(t no_table "$table" "$PG_DATABASE")" "$C_RST" >&2
    return 4
  fi
  info="$(psql "${PSQL_ARGS[@]}" -At -c "SELECT string_agg(DISTINCT k.conrelid::regclass::text, ', ') FROM pg_constraint k
    WHERE k.confrelid = 'public.$table'::regclass AND k.conrelid <> k.confrelid" 2>/dev/null)"
  if [[ -n "$info" ]]; then
    printf '%s%s%s\n' "$C_ERR" "$(t referenced "$table" "$info")" "$C_RST" >&2
    return 4
  fi
  info="$(psql "${PSQL_ARGS[@]}" -At -F '|' -c "${ORPHAN_SQL} AND c.relname = '$table';" 2>/dev/null)"
  if [[ -z "$info" ]]; then
    printf '%s%s%s\n' "$C_ERR" "$(t odoo_table "$table")" "$C_RST" >&2
    return 4
  fi
  size="$(cut -d'|' -f2 <<< "$info")"; rows="$(cut -d'|' -f3 <<< "$info")"
  printf '%s\n' "$(t table_info "$table" "$PG_DATABASE" "$size" "$rows")"
  if [[ -n "$PROD_PATTERN" && "$ASSUME_YES" -ne 1 && "$PG_DATABASE" =~ $PROD_PATTERN ]]; then
    printf '%s\n' "$(t blocked "$PG_DATABASE" "$PROD_PATTERN")" >&2
    return 4
  fi
  if [[ "$ASSUME_YES" -ne 1 ]]; then
    if [[ ! -t 0 ]]; then printf '%s\n' "$(t refused_noyes)" >&2; return 4; fi
    tty_ligne; read -e -r -p "$(t confirm_drop "$EXPORT_DIR")" answer
    if [[ "$answer" != "$table" ]]; then printf '%s\n' "$(t cancelled)"; return 4; fi
  fi
  if ! (umask 077; mkdir -p -- "$EXPORT_DIR"); then printf '%s\n' "$(t export_fail "$EXPORT_DIR")" >&2; return 1; fi
  file="$EXPORT_DIR/${PG_DATABASE}-${table}-$(date '+%Y%m%d-%H%M%S').sql.gz"
  printf '%s\n' "$(t exporting "$file")"
  if ! (umask 077; pg_dump -h "$PG_HOST" -p "$PG_PORT" -U "$PG_USER" -d "$PG_DATABASE" -t "public.$table" --no-owner --no-privileges | gzip -6 > "$file") \
     || ! gzip -t -- "$file" 2>/dev/null \
     || ! gzip -dc -- "$file" | grep -q "^CREATE TABLE public\.$table " \
     || ! gzip -dc -- "$file" | grep -qE "^COPY public\.$table "; then
    printf '%s%s%s\n' "$C_ERR" "$(t export_fail "$file")" "$C_RST" >&2
    log_line "export-drop-table:$table" export 1
    return 1
  fi
  printf '%s\n' "$(t export_ok "$file" "$(du -h -- "$file" | cut -f1)")"
  {
    echo "BEGIN;"
    echo "DROP TABLE public.$table;"
    if [[ "$DRY_RUN" -eq 1 ]]; then echo "ROLLBACK;"; else echo "COMMIT;"; fi
  } | psql "${PSQL_ARGS[@]}"
  rc=$?
  log_line "export-drop-table:$table" "$([[ "$DRY_RUN" -eq 1 ]] && echo dry || echo run)" "$rc"
  if [[ "$rc" -ne 0 ]]; then printf '%s%s%s\n' "$C_ERR" "$(t drop_fail "$file")" "$C_RST" >&2; return 1; fi
  if [[ "$DRY_RUN" -eq 1 ]]; then printf '%s\n' "$(t dry_drop "$table")"; else printf '%s\n' "$(t dropped "$table" "$file" "$PG_DATABASE")"; fi
  return 0
}

# dialog_run VAR ARGS...: run dialog with its screen on the terminal; its answer goes to VAR.
# The answer is written to a file (--output-fd), not captured with $(...): dialog then keeps the
# terminal as its screen and never needs to re-open a terminal by name ("cannot open tty-output").
dialog_run() {
  local __var="$1" answer rc
  shift
  answer="$(mktemp)" || return 1
  "$DIALOG_BIN" --output-fd 3 "$@" 3>"$answer"
  rc=$?
  printf -v "$__var" '%s' "$(cat -- "$answer")"
  rm -f -- "$answer"
  return "$rc"
}

# 1.8: without a database (no --database, no PG_DATABASE), the Odoo databases of the server are detected: a database is Odoo when it
# has the table ir_module_module. One base is proposed for confirmation; several are listed and one is chosen. Without a terminal,
# nothing is guessed: the list is shown and the run is refused, unless --yes is given and exactly one base was found.
detect_odoo_databases() {  # prints the Odoo databases, one per line; returns 1 when the server cannot be queried
  local names db
  names="$(psql -X -w -q -t -A -h "$PG_HOST" -p "$PG_PORT" -U "$PG_USER" -d postgres -c "SELECT datname FROM pg_database WHERE NOT datistemplate AND datallowconn ORDER BY datname;" 2>/dev/null)" || return 1
  while IFS= read -r db; do
    [[ -n "$db" ]] || continue
    if [[ "$(psql -X -w -q -t -A -h "$PG_HOST" -p "$PG_PORT" -U "$PG_USER" -d "$db" -c "SELECT to_regclass('public.ir_module_module') IS NOT NULL;" 2>/dev/null)" == "t" ]]; then
      printf '%s\n' "$db"
    fi
  done <<< "$names"
}

# resolve_database UI(cli|dialog): sets PG_DATABASE to the detected Odoo database after the user has confirmed it. Returns 4 when refused.
resolve_database() {
  local ui="$1" listing db answer choice i
  local -a found=()
  if ! listing="$(detect_odoo_databases)"; then
    notify "$ui" "$(t db_detect_fail)"
    return 4
  fi
  while IFS= read -r db; do
    [[ -n "$db" ]] && found+=("$db")
  done <<< "$listing"
  if [[ "${#found[@]}" -eq 0 ]]; then
    notify "$ui" "$(t db_none)"
    return 4
  fi
  if [[ "$ASSUME_YES" -eq 1 ]]; then
    if [[ "${#found[@]}" -ne 1 ]]; then
      notify "$ui" "$(t db_ambiguous "${found[*]}")"
      return 4
    fi
    PG_DATABASE="${found[0]}"
    printf '%s\n' "$(t db_use "$PG_DATABASE")" >&2
    return 0
  fi
  if [[ "$ui" == "dialog" ]]; then
    choice="${found[0]}"
    if [[ "${#found[@]}" -gt 1 ]]; then
      local -a items=()
      for db in "${found[@]}"; do items+=("$db" "$db"); done
      dialog_run choice --title "$(t title)" --menu "$(t db_pick)" 16 72 8 "${items[@]}" || return 4
    fi
    if ! "$DIALOG_BIN" --yesno "$(t db_confirm_box "$choice")" 8 72; then
      notify dialog "$(t db_cancel)"
      return 4
    fi
    PG_DATABASE="$choice"
    return 0
  fi
  if [[ ! -t 0 ]]; then
    printf '%s\n' "$(t db_no_tty "${found[*]}")" >&2
    return 4
  fi
  printf '%s\n' "$(t db_list)" >&2
  choice="${found[0]}"
  if [[ "${#found[@]}" -gt 1 ]]; then
    i=1
    for db in "${found[@]}"; do
      printf '  %s) %s\n' "$i" "$db" >&2
      i=$((i + 1))
    done
    tty_ligne; read -e -r -p "$(t db_pick)" answer
    if [[ ! "$answer" =~ ^[0-9]+$ ]] || (( answer < 1 || answer > ${#found[@]} )); then
      printf '%s\n' "$(t db_cancel)" >&2
      return 4
    fi
    choice="${found[$((answer - 1))]}"
  fi
  tty_ligne; read -e -r -p "$(t db_confirm "$choice")" answer
  case "$answer" in
    y|Y|o|O|yes|YES|oui|OUI) ;;
    *) printf '%s\n' "$(t db_cancel)" >&2; return 4 ;;
  esac
  PG_DATABASE="$choice"
  return 0
}

run_menu() {
  local choice action name rc csvpath
  local -a items
  while true; do
    items=()
    for name in "${QUERY_NAMES[@]}"; do
      items+=("$name" "$(query_desc "$name")")
    done
    items+=("quit" "$(t exit)")
    dialog_run choice --title "$(t title)" \
      --menu "$(t menu "$PG_DATABASE")" 22 100 12 "${items[@]}" || break
    [[ "$choice" == "quit" ]] && break

    dialog_run action --title "$(t title)" \
      --menu "$(t action "$choice")" 12 72 3 \
      run "$(t act_run)" dry "$(t act_dry)" back "$(t act_cancel)" || continue
    [[ "$action" == "back" ]] && continue

    rc=0
    execute_query "$choice" "$action" dialog || rc=$?
    if [[ -n "$LAST_OUTFILE" && -s "$LAST_OUTFILE" ]]; then
      "$DIALOG_BIN" --title "$(t title)" --textbox "$LAST_OUTFILE" 22 100 || true
    fi
    if [[ "$rc" -eq 0 && "${Q_DESTRUCTIVE[$choice]:-0}" != "1" ]]; then
      if "$DIALOG_BIN" --yesno "$(t csv_ask)" 8 72; then
        dialog_run csvpath --title "$(t title)" --inputbox "$(t csv_path)" 9 72 "$HOME/$choice-$(date +%Y%m%d-%H%M%S).csv" || csvpath=""
        if [[ -n "$csvpath" ]]; then
          export_csv "$choice" dry "$csvpath" dialog || true
        fi
      fi
    fi
    cleanup_temp
  done
}

run_cli() {  # run_cli NAME[,NAME...]
  # 1.10: several queries separated by commas (e.g. xss-content,xss-persistence,push-count), run in the order given.
  # Every name is checked before the first query runs; the exit code is the worst one of the queries.
  local spec="$1" name mode="run" rc=0 rc_one n=0 total
  local -a names=()
  IFS=',' read -r -a names <<< "$spec"
  # read drops a trailing empty field, so a leading, trailing or doubled comma is refused here
  if (( ${#names[@]} == 0 )) || [[ "$spec" == ,* || "$spec" == *, || "$spec" == *,,* ]]; then
    printf '%s%s%s\n' "$C_ERR" "$(t bad_query "$spec")" "$C_RST" >&2
    return 2
  fi
  for name in "${names[@]}"; do
    if [[ -z "$name" || -z "${Q_SQL[$name]:-}" ]]; then
      printf '%s%s%s\n' "$C_ERR" "$(t bad_query "$name")" "$C_RST" >&2
      return 2
    fi
  done
  if [[ -n "$CSV_PATH" ]]; then
    if (( ${#names[@]} != 1 )); then
      printf '%s%s%s\n' "$C_ERR" "$(t csv_one)" "$C_RST" >&2
      return 2
    fi
    if [[ "${Q_DESTRUCTIVE[${names[0]}]:-0}" == "1" ]]; then
      printf '%s%s%s\n' "$C_ERR" "$(t csv_destructive "${names[0]}")" "$C_RST" >&2
      return 2
    fi
  fi
  if [[ "$DRY_RUN" -eq 1 ]]; then
    mode="dry"
  fi
  total=${#names[@]}
  for name in "${names[@]}"; do
    n=$((n + 1))
    if (( total > 1 )); then
      printf '%s\n' "=== $name ($n/$total) ==="
    fi
    if [[ -n "$CSV_PATH" ]]; then
      ask_query_params "$name" cli
      rc_one=$?
      if (( rc_one == 0 )); then
        export_csv "$name" dry "$CSV_PATH" cli
        rc_one=$?
      fi
    else
      execute_query "$name" "$mode" cli
      rc_one=$?
      if [[ -n "$LAST_OUTFILE" && -s "$LAST_OUTFILE" ]]; then
        cat -- "$LAST_OUTFILE"
      fi
    fi
    cleanup_temp
    if (( rc_one > rc )); then
      rc=$rc_one
    fi
  done
  return "$rc"
}

list_queries() {
  printf '%s\n' "$(t queries_read "${QUERY_FILES_READ[*]:-$(t config_none)}")"
  local name flag line
  for name in "${QUERY_NAMES[@]}"; do
    flag=""
    if [[ "${Q_DESTRUCTIVE[$name]:-0}" == "1" ]]; then
      flag=" [$(t destructive)]"
    fi
    printf -v line '%s%-22s%s %s%s\n' "$C_OPT" "$name" "$C_RST" "$(query_desc "$name")" "$flag"
    # A closed pipe (ex. | head) is not an error: stop quietly.
    printf '%s' "$line" 2>/dev/null || return 0
  done
}

# Prints only this program's section of CHANGELOG.md ("## odoo-sql-maint.sh"), version numbers in colour.
show_changelog() {
  local file="" candidate
  for candidate in \
    "$SCRIPT_DIR/CHANGELOG.md" \
    "/usr/local/share/doc/odoo-sql-maint/CHANGELOG.md" \
    "/usr/share/doc/odoo-sql-maint/CHANGELOG.md"; do
    if [[ -r "$candidate" ]]; then
      file="$candidate"
      break
    fi
  done
  if [[ -z "$file" ]]; then
    printf '%s\n' "$(t no_changelog)" >&2
    return 2
  fi
  # Errors from awk on a closed pipe are ignored on purpose.
  awk -v sect="## $PROGRAM" -v on="$USE_COLOR" -v ver="$C_VER" -v rst="$C_RST" '
    /^## / { show = ($0 == sect); if (!show) next }
    !show { next }
    /^### / && (on + 0) && match($0, /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/) {
      printf "%s%s%s%s%s\n", substr($0, 1, RSTART - 1), ver,
        substr($0, RSTART, RLENGTH), rst, substr($0, RSTART + RLENGTH)
      next
    }
    { print }
  ' "$file" 2>/dev/null || true
}

show_help() {
  cat <<EOF
Usage / Utilisation: $PROGRAM [options]

Options (alphabetical / ordre alphabetique):
  ${C_OPT}--changelog${C_RST}        Show this program's changelog / Afficher le journal de ce programme
  ${C_OPT}--check-queries${C_RST}    Check the queries files, without database / Verifier les fichiers de requetes, sans base
  ${C_OPT}--color WHEN${C_RST}       Colors: auto = on a terminal only (default); always = also in a pipe or a file (--color always | less -R); never = none (key COLOR) / Couleurs : auto = sur un terminal seulement (défaut) ; always = aussi dans un tube ou un fichier (--color always | less -R) ; never = aucune (clé COLOR)
  ${C_OPT}--config FILE${C_RST}      Read only FILE / Lire seulement FILE
  ${C_OPT}--config-merge${C_RST}     Rewrite the configuration from the new default one, keeping its values (copy FILE.bak-...) / Réécrire la configuration d'après la nouvelle configuration par défaut en gardant ses valeurs (copie FILE.bak-...)
  ${C_OPT}--csv FILE${C_RST}         Export the result of one query to a new CSV file (dry run, nothing written to the base) / Exporter le resultat d'une requete dans un nouveau fichier CSV (simulation, rien n'est ecrit dans la base)
  ${C_OPT}--database NAME${C_RST}    Target database (detected and confirmed when missing) / Base cible (detectee et confirmee si absente)
  ${C_OPT}--dry-run${C_RST}          With --run or --export-drop-table: roll back at the end / Avec --run ou --export-drop-table : annuler a la fin
  ${C_OPT}--export-drop-table T${C_RST} Export table T (no Odoo model uses it) to EXPORT_DIR, then drop it / Exporter la table T (aucun modele d'Odoo) dans EXPORT_DIR, puis la supprimer
  ${C_OPT}--help${C_RST}             Show this help / Afficher cette aide
  ${C_OPT}--language LANG${C_RST}    Interface language, fr or en / Langue de l'interface, fr ou en
  ${C_OPT}--list${C_RST}             List available queries / Lister les requetes
  ${C_OPT}--menu${C_RST}             Open the query menu (dialog) / Ouvrir le menu des requetes (dialog)
  ${C_OPT}--param NAME=DATE${C_RST}  Value of a query parameter, AAAA-MM-JJ (asked otherwise) / Valeur d'un parametre de requete, AAAA-MM-JJ (sinon demandee)
  ${C_OPT}--run NAME[,NAME...]${C_RST} Run one or several queries, in order, without the menu / Executer une ou plusieurs requetes, dans l'ordre, sans menu
  ${C_OPT}--since DATE${C_RST}       xss-persistence: every row created or modified since DATE (local time), without the limit of 200 rows / xss-persistence : toutes les lignes creees ou modifiees depuis DATE (heure locale), sans la limite de 200 lignes
  ${C_OPT}--until DATE${C_RST}       With --since: end of the period (default: now) / Avec --since : fin de la periode (defaut : maintenant)
  ${C_OPT}--verbose${C_RST}          Show the config files read / Afficher les fichiers de config lus
  ${C_OPT}--version${C_RST}          Show the version / Afficher la version
  ${C_OPT}--yes${C_RST}              Skip confirmations, for scripts / Sans confirmation, pour les scripts

Config files / Fichiers de config (later overrides earlier; command line overrides all):
  /etc/default/odoo-sql-maint.conf
  ~/.odoo-sql-maint.conf
  Key options / Options principales: PG_HOST, PG_PORT, PG_USER, PG_DATABASE (target base / base cible),
  LOG_FILE (audit log / journal d'audit), PROD_PATTERN (destructive runs need --yes / --yes requis),
  UI_LANG (fr or en), DIALOG_BIN, EXPORT_DIR (exports of --export-drop-table / exports de --export-drop-table).

$(t config_read "${CONFIG_FILES_READ[*]:-$(t config_none)}")
EOF
}

parse_args() {
  local opt val
  while [[ $# -gt 0 ]]; do
    opt="$1"
    val=""
    case "$opt" in
      --*=*)
        val="${opt#*=}"
        opt="${opt%%=*}"
        ;;
      --color|--config|--csv|--database|--export-drop-table|--language|--param|--run|--since|--until)
        if [[ $# -lt 2 ]]; then
          printf '%s\n' "$(t missing_value "$opt")" >&2
          exit 2
        fi
        val="$2"
        shift
        ;;
    esac
    case "$opt" in
      --changelog) ACTION="changelog" ;;
      --check-queries) ACTION="check-queries"; QUERY_CHECK_MODE=1 ;;
      --color)     ;;                                 # read before (apps/_color.sh)
      --config)    CONFIG_OVERRIDE="$val" ;;
      --config-merge) ACTION="config-merge" ;;
      --csv)       CSV_PATH="$val" ;;
      --database)  CLI_DATABASE="$val" ;;
      --dry-run)   DRY_RUN=1 ;;
      --export-drop-table) ACTION="export-drop"; DROP_TABLE="$val" ;;
      --help)      ACTION="help" ;;
      --language)
        case "$val" in
          fr|en) CLI_LANG="$val" ;;
          *)
            printf '%s\n' "$(t bad_language "$val")" >&2
            exit 2
            ;;
        esac
        ;;
      --list)      ACTION="list" ;;
      --menu)      ACTION="menu" ;;
      --param)     set_query_param "$val" ;;
      --run)       ACTION="run"; RUN_NAME="$val" ;;
      --since)     SINCE="$val" ;;
      --until)     UNTIL="$val" ;;
      --verbose)   VERBOSE=1 ;;
      --version)   ACTION="version" ;;
      --yes)       ASSUME_YES=1 ;;
      *)
        printf '%s\n' "$(t bad_option "$opt")" >&2
        exit 2
        ;;
    esac
    shift
  done
}

main() {
  trap cleanup_temp EXIT
  trap 'exit 0' PIPE    # quiet exit when the output pipe is closed (ex. | head)
  # 1.5: first line of EVERY run, even --help: name and version (--version prints it by itself), as the other programs do
  case " $* " in *" --version "*) ;; *) printf '%s v%s\n' "$PROGRAM" "$__version__" ;; esac

  parse_args "$@"
  init_colors "$@"

  case "$ACTION" in
    version)   printf '%s %s\n' "$PROGRAM" "$__version__"; return 0 ;;
    config-merge)   # 1.11: --config-merge, same rule as the other programs (apps/_config.py, before any configuration is read)
      python3 "$SCRIPT_DIR/apps/_config.py" --merge odoo-sql-maint --lang "${CLI_LANG:-fr}" ${CONFIG_OVERRIDE:+--config "$CONFIG_OVERRIDE"}
      return $? ;;
    changelog) show_changelog; return $? ;;
  esac

  load_configuration
  load_queries_files
  resolve_language

  case "$ACTION" in
    help) show_help; return 0 ;;
    list) list_queries; return 0 ;;
  esac
  set_period || return $?

  check_psql
  # 1.8: no database given (no --database, no PG_DATABASE): detect the Odoo databases and ask which one to use
  case "$ACTION" in
    run|export-drop)
      if [[ -z "$PG_DATABASE" ]]; then resolve_database cli || return $?; fi ;;
    menu)
      check_dialog; check_tty
      if [[ -z "$PG_DATABASE" ]]; then resolve_database dialog || return $?; fi ;;
  esac
  psql_base_args

  case "$ACTION" in
    run)  run_cli "$RUN_NAME"; return $? ;;
    export-drop) export_drop_table "$DROP_TABLE"; return $? ;;
    menu) run_menu ;;
    check-queries) [[ "$QUERY_REJECTED" -eq 0 ]]; return $? ;;
  esac
  return 0
}

main "$@"
exit $?
