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
# odoo-backup.sh - backup and restoration of Odoo's PostgreSQL database and filestore, in ODOO's FORMAT.
#
# Chaque sauvegarde est une archive au format natif d'Odoo (celui de la page du gestionnaire de bases) : dump.sql
# (pg_dump --no-owner, text), manifest.json (Odoo and PostgreSQL versions, installed modules) and filestore/.
# --format zip (default): importable as is by the /web/database/manager page of Odoo; --format tar.xz: same
# content, better compressed. Checks: end of dump.sql present, archive re-read, SHA-256 fingerprint (.sha256).
# Writing to a .partial file renamed only if everything succeeded; disk space checked BEFORE; retention
# quotidienne / hebdomadaire / mensuelle ; copie rsync facultative (ex. vers Proxmox par Tailscale). --restore restaure
# archive .zip or .tar.xz on this server. The state (last success, last failure) is read by web-monitor.py.
#
# Usage : odoo-backup.sh [OPTION]...   (sans option : sauvegarder toutes les bases configurées ou détectées)
#
# Options (par ordre alphabétique) :
#   --anonymize                  anonymise ce qui est affiché (adresses IP, courriels, identifiants, jetons) par des pseudonymes stables ; clé ANONYMIZE
#   --changelog                  affiche le journal des modifications
#   --color WHEN                 couleurs : auto = sur un terminal seulement (défaut) ; always = aussi dans un tube ou un fichier (--color always | less -R) ; never = aucune (clé COLOR)
#   -c, --config FILE            ce fichier de configuration SEUL (défaut : /etc/default/odoo-backup.conf, puis
#                                ~/.odoo-backup.conf s'il existe ; la ligne de commande est prioritaire)
#   --config-merge               réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut en gardant ses valeurs (copie FICHIER.bak-AAAAMMJJ-HHMMSS), puis quitte
#   --db NAME                    une seule base (avec --restore : nom de la base créée)
#   --dest DIR                   autre dossier des sauvegardes (DEST= dans la configuration)
#   --dry-run                    montrer ce qui serait fait, sans rien écrire
#   --format zip|tar.xz          format de l'archive (défaut : zip, importable par la page d'Odoo)
#   -h, --help                   affiche cette aide et quitte
#   --identity FILE              clé privée age qui déchiffre une copie .age (avec --restore) ; à apporter le temps de la restauration, jamais à laisser sur le serveur
#   --install-timer              sauvegardes automatiques aux heures TIMER_TIME (systemd), une ou plusieurs fois par jour
#   --lang LANG                  langue d'affichage : en ou fr (défaut : LANGUAGE du fichier de configuration, sinon LC_ALL / LC_MESSAGES / LANG)
#   --list-db                    liste des bases : grosseur, filestore, création, dernière modification, dernière archive, utilisée par Odoo ou non (lecture seule)
#   --menu                       menu interactif des opérations courantes (dialog si installé ; terminal requis)
#   --report-err                 afficher à la fin un rapport d'erreurs à copier-coller (programme, version, serveur,
#                                échecs, avertissements) ; désactive couleurs et questions interactives
#   --restore FILE               restaurer une archive .zip ou .tar.xz, ou sa copie chiffrée .age avec --identity (jamais d'écrasement : base ou filestore
#                                existant = refus)
#   --status                     sauvegardes présentes, âge de la dernière, timer, copie hors du serveur
#   --test-restore               restaurer la dernière sauvegarde dans une base temporaire, contrôler, supprimer
#   --theme N                    thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (THEME dans la configuration)
#   --times "HH:MM ..."          heures des sauvegardes automatiques, une ou plusieurs par jour (ex. --times "09:00 16:00 23:00" ;
#                                défaut : TIMER_TIME du fichier) — à utiliser avec --install-timer
#   --uninstall-timer            retirer la sauvegarde automatique
#   -v, --verbose                afficher chaque commande externe exécutée (psql, pg_dump, tar, rsync, systemctl)
#   --version                    affiche la version et quitte
#
# Configuration (/etc/default/odoo-backup.conf, créée au premier lancement, PUIS ~/.odoo-backup.conf s'il existe ; lue sans être
# exécutée : seules les clés ci-dessous sont retenues ; --dest, --format et --db l'emportent sur les fichiers) :
#   DEST=/var/backups/odoo        dossier des sauvegardes (droits 700)
#   FORMAT=zip                    zip (importable par la page d'Odoo) ou tar.xz
#   DATABASES=                    bases à sauvegarder, séparées par des espaces (vide : celles de l'Odoo en marche, puis db_name, sinon toutes)
#   ODOO_CONF=                    configuration d'Odoo (vide : emplacements connus d'ERPLibre)
#   LANGUAGE=auto                 langue d'affichage : en, fr ou auto (suivre LC_ALL / LANG)
#   FILESTORE_DIR=                dossier contenant les filestores (vide : cherché à la première sauvegarde, puis écrit ici)
#   PG_USER=postgres              compte système utilisé pour pg_dump (vide : l'utilisateur courant)
#   KEEP_RECENT_DAYS=2            garder TOUTES les sauvegardes des N derniers jours (utile avec plusieurs sauvegardes par jour)
#   KEEP_DAILY=7 KEEP_WEEKLY=4 KEEP_MONTHLY=6   rétention : ensuite la dernière de chaque jour, semaine ISO, mois
#   REMOTE=                       copie rsync facultative, ex. root@serveur-de-sauvegarde.exemple:/srv/sauvegardes/odoo
#   ENCRYPT_TO=                   clés publiques age (age1...), séparées par des espaces : la copie REMOTE est chiffrée (.age) ; vide : copie en clair
#   TIMER_TIME=02:30              heures de la sauvegarde automatique : une ou plusieurs HH:MM (ex. TIMER_TIME=09:00 16:00 23:00)
#
# ========================================================================================================================

set -euo pipefail
# PATH completed (2.x): under cron, PATH is limited to /usr/bin:/bin - ipset, iptables, nft, fail2ban-client, nginx
# (in /usr/sbin, /sbin) were then not found. Added AT THE END: they never hide a command already found.
for _d in /usr/local/sbin /usr/sbin /sbin; do [[ -n "${NGINX_TOOLS_TESTS:-}" ]] && break; case ":$PATH:" in *":$_d:"*) ;; *) PATH="$PATH:$_d" ;; esac; done
# (During the test suite, NGINX_TOOLS_TESTS disables this addition: /usr/sbin/ufw & co would otherwise remain reachable.)
export PATH
# 1.44: a systemd service (timer) starts without HOME; under "set -u" the first use of $HOME stopped the program or one of its functions.
if [[ -z "${HOME:-}" ]]; then HOME=$(getent passwd "$EUID" 2>/dev/null | cut -d: -f6) || true; export HOME="${HOME:-/root}"; fi

readonly SCRIPT_VERSION="1.46.20261230.183256"
SCRIPT_NAME="$(basename "${BASH_SOURCE[0]}" .sh)"; readonly SCRIPT_NAME
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; readonly SCRIPT_DIR
SCRIPT_PATH="$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")"; readonly SCRIPT_PATH
CHANGELOG_FILE="$SCRIPT_DIR/CHANGELOG.md"
readonly CHANGELOG_FILE

# Section of this program in CHANGELOG.md (from its "## <file name>" heading to the next "## " heading).
changelog_section() {
    awk -v cle="${BASH_SOURCE[0]##*/}" '/^## /{dans=($0 == "## " cle); if (dans) print; next} dans' "$CHANGELOG_FILE"
}
# Display language (en or fr): --lang, ODOO_BACKUP_LANG, LANGUAGE of the configuration file, LC_ALL / LANG - apps/_i18n.sh translates the output (nothing changes in French).
if [[ -r "$SCRIPT_DIR/apps/_i18n.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_i18n.sh"
    i18n_relancer "$SCRIPT_NAME" ODOO_BACKUP_LANG "$0" "$@"
    config_fusion_si_demande odoo-backup "$@"      # --config-merge (apps/_i18n.sh -> apps/_config.py): rewrites the configuration from the new default one, then exits
fi
declare -F run_interruptible >/dev/null || run_interruptible() { "$@"; }     # without apps/_i18n.sh: simple execution
readonly STATE_DIR="${ODOO_BACKUP_STATE_DIR:-/var/lib/odoo-backup}"
readonly SYSTEMD_DIR="${ODOO_BACKUP_SYSTEMD_DIR:-/etc/systemd/system}"

# Common option --color WHEN (apps/_color.sh): COLOR_ON=1 when the colors are written (--color, NO_COLOR, COLOR, then the terminal).
COLOR_ON=0
if [[ -r "$SCRIPT_DIR/apps/_color.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_color.sh"
    color_decide odoo-backup "$@"
elif [[ -t 1 && -z "${NO_COLOR:-}" ]]; then COLOR_ON=1; fi
if (( COLOR_ON )); then C_RED=$'\x1b[1;31m'; C_YELLOW=$'\x1b[1;33m'; C_GREEN=$'\x1b[1;32m'; C_RESET=$'\x1b[0m'
else C_RED=""; C_YELLOW=""; C_GREEN=""; C_RESET=""; fi
# Common option --theme N (apps/_theme.sh): the colors above in the theme chosen (--theme, THEME, NGINX_TOOLS_THEME).
if [[ -r "$SCRIPT_DIR/apps/_theme.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_theme.sh"
    theme_appliquer odoo-backup "$@"
fi

# --- Options -----------------------------------------------------------------------------------------------------------
# Configuration file rule (all the programs): read /etc/default/odoo-backup.conf, THEN ~/.odoo-backup.conf if it
# existe (le dernier l'emporte), PUIS la ligne de commande (prioritaire sur les fichiers). --config FICHIER (ou la variable
# ODOO_BACKUP_CONFIG): this file ONLY, which MUST exist. The files read are always displayed.
readonly CONFIG_DEFAUT="${ODOO_BACKUP_DEFAULT_DIR:-/etc/default}/odoo-backup.conf"
CONFIG_PERSO="${HOME:-/root}/.odoo-backup.conf"
readonly CONFIG_ANCIEN="${HOME:-/root}/.odoo-backup.cfg"      # legacy personal name (rule before 1.19: personal files ended with .cfg)
CONFIG_FILE="${ODOO_BACKUP_CONFIG:-}"; CONFIG_EXPLICITE=0; CLI_OPTIONS=""
if [[ -n "$CONFIG_FILE" ]]; then CONFIG_EXPLICITE=1; fi
RESTORE_FILE=""; IDENTITY_FILE=""; OPT_TIMES=""; OPT_FORMAT=""; ONLY_DB=""; DO_DRY_RUN=0; DO_STATUS=0; DO_LIST_DB=0; DO_TEST_RESTORE=0; DO_INSTALL_TIMER=0; DO_UNINSTALL_TIMER=0; OPT_DEST=""; VERBOSE=0
# --report-err: error report to copy and paste at the end of the run (program, version, server, failures...) - apps/_rapport.sh
if [[ -r "$SCRIPT_DIR/apps/_rapport.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_rapport.sh"
    rapport_si_demande "$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")" "$SCRIPT_VERSION" "$SCRIPT_DIR" "$@"
fi
# First line of EVERY run, even with --help: the name and version of the program (--version displays it itself).
case " $* " in *" --version "*) ;; *) echo "odoo-backup.sh v$SCRIPT_VERSION" ;; esac

# Menu --menu (2.x) : apps/_menu.sh (dialog si installé, sinon texte). Entrées : TAG|FR|EN|CONFIRMATION.
# shellcheck source=/dev/null  # bibliothèque livrée à côté du programme
[[ -r "$SCRIPT_DIR/apps/_menu.sh" ]] && . "$SCRIPT_DIR/apps/_menu.sh"
# shellcheck disable=SC2034  # lues par apps/_menu.sh (chargé plus haut)
MENU_ENTREES=(
    "|Sauvegarder maintenant|Back up now|0"
    "--dry-run|Montrer ce qui serait fait|Show what would be done|0"
    "--list-db|Liste des bases et leur grosseur|Databases and their size|0"
    "--status|Sauvegardes présentes et timer|Backups and timer status|0"
    "--test-restore|Tester la restauration de la dernière sauvegarde|Test restore of the latest backup|1"
    "--install-timer|Installer la sauvegarde automatique|Install automatic backup|1"
    "--uninstall-timer|Retirer la sauvegarde automatique|Remove automatic backup|1"
)
# shellcheck disable=SC2034  # lue par apps/_menu.sh
MENU_FICHIERS_CONFIG=("$CONFIG_DEFAUT" "$CONFIG_PERSO")
declare -F menu_si_demande >/dev/null && menu_si_demande "$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")" "$@"

# An option without its value is refused here, with a message (apps/_options.sh).
if [[ -r "$SCRIPT_DIR/apps/_options.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_options.sh"
    options_values_check -c --color --config --db --dest --format --identity --lang --restore --theme --times :: "$@"
fi
while [[ $# -gt 0 ]]; do
    case "$1" in
        -c|--config) CONFIG_FILE="${2:-}"; CONFIG_EXPLICITE=1; shift 2 ;;
        --lang) shift 2 ;;                     # lu avant (apps/_i18n.sh)
        --lang=*) shift ;;
        --db) ONLY_DB="${2:-}"; CLI_OPTIONS+=" --db ${2:-}"; shift 2 ;;
        --dest) OPT_DEST="${2:-}"; CLI_OPTIONS+=" --dest ${2:-}"; shift 2 ;;
        --format) OPT_FORMAT="${2:-}"; CLI_OPTIONS+=" --format ${2:-}"; shift 2 ;;
        --identity) IDENTITY_FILE="${2:-}"; shift 2 ;;
        --restore) RESTORE_FILE="${2:-}"; shift 2 ;;
        --times) OPT_TIMES="${2:-}"; CLI_OPTIONS+=" --times \"${2:-}\""; shift 2 ;;
        --dry-run) DO_DRY_RUN=1; shift ;;
        --list-db) DO_LIST_DB=1; shift ;;
        --status) DO_STATUS=1; shift ;;
        --test-restore) DO_TEST_RESTORE=1; shift ;;
        --install-timer) DO_INSTALL_TIMER=1; shift ;;
        --uninstall-timer) DO_UNINSTALL_TIMER=1; shift ;;
        -v|--verbose) VERBOSE=1; shift ;;
        --version) echo "odoo-backup.sh version $SCRIPT_VERSION"; exit 0 ;;
        --menu) shift ;;     # --menu (apps/_menu.sh) : traité avant la boucle
        --changelog)
            if [[ ! -r "$CHANGELOG_FILE" ]]; then
                echo "Changelog introuvable : $CHANGELOG_FILE" >&2
                exit 1
            fi
            if (( COLOR_ON )); then
                # Numeros de version en cyan gras ; SIGPIPE (ex. "| head") laisse terminer proprement par defaut.
                changelog_section | sed -E $'s/([0-9]+\\.[0-9]+\\.[0-9]{8}\\.[0-9]{6})/\\x1b[1;36m\\1\\x1b[0m/' || true  # lecteur ferme plus tot (| head) : SIGPIPE attendu
            else
                changelog_section || true  # lecteur ferme plus tot (| head) : SIGPIPE attendu
            fi
            exit 0
            ;;
        -h|--help) sed -n '/^# Usage :/,/^# =/p' "$SCRIPT_PATH" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
        --report-err) shift ;;                 # handled before (apps/_rapport.sh); accepted here with --help, --version...
        --color) shift 2 ;;                         # read before (apps/_color.sh)
        --color=*) shift ;;
        --theme) shift 2 ;;                         # read before (apps/_theme.sh)
        --theme=*) shift ;;
        *) echo "Argument inconnu: $1 (voir --help)" >&2; exit 1 ;;
    esac
done
# --- Configuration: migration and creation (actions that WRITE, as root, without --config) ---------------------------------
# Action that writes: backup, restoration, timer. Never: --list-db, --status, --dry-run, --test-restore, --uninstall-timer.
ACTION_ECRIT=1
if [[ "$DO_LIST_DB" == "1" || "$DO_STATUS" == "1" || "$DO_DRY_RUN" == "1" || "$DO_TEST_RESTORE" == "1" || "$DO_UNINSTALL_TIMER" == "1" ]]; then ACTION_ECRIT=0; fi
if [[ -n "$RESTORE_FILE" ]]; then ACTION_ECRIT=0; fi

# The systemd service may contain the old configuration path hard-coded (--config, before 1.5): removed IMMEDIATELY after
# the renaming, without stopping the timer, so that it never points to a missing file (it finds /etc/default by itself).
retirer_chemin_du_service() {
    local ancien="$1" unite="$SYSTEMD_DIR/odoo-backup.service" contenu
    [[ -f "$unite" ]] || return 0
    contenu=$(cat "$unite")
    [[ "$contenu" == *" --config $ancien"* ]] || return 0
    printf '%s\n' "${contenu//" --config $ancien"/}" > "$unite.tmp" && mv -f "$unite.tmp" "$unite"
    systemctl daemon-reload >/dev/null 2>&1 || true
    echo "Timer : chemin de l'ancien fichier retiré du service (il retrouve seul $CONFIG_DEFAUT) ; le timer n'a PAS été arrêté." >&2
}

# Legacy configuration file (before 1.5: ~/.odoo-backup.cfg, the only configuration) -> /etc/default: RENAMED first,
# service corrected afterwards, BEFORE any operation on the timer (--install-timer stops it then restarts it after). Only if
# /etc/default/odoo-backup.conf does not exist: a personal file next to a system file is a desired layer (1.19: the old name
# ~/.odoo-backup.cfg devient alors ~/.odoo-backup.conf, voir migrer_ancien_nom).
migrer_config_perso() {
    [[ "$EUID" -eq 0 && ! -e "$CONFIG_DEFAUT" && -f "$CONFIG_ANCIEN" && ! -e "$CONFIG_PERSO" ]] || return 0
    mkdir -p "$(dirname "$CONFIG_DEFAUT")" 2>/dev/null || return 0
    mv -- "$CONFIG_ANCIEN" "$CONFIG_DEFAUT" || return 0
    chmod 600 "$CONFIG_DEFAUT" 2>/dev/null || true
    echo "Migration : configuration renommée $CONFIG_ANCIEN → $CONFIG_DEFAUT" >&2
    retirer_chemin_du_service "$CONFIG_ANCIEN"
}

# 1.19 - personal file ~/.odoo-backup.conf (common rule): a legacy ~/.odoo-backup.cfg kept as a LAYER (a system file exists) is renamed to it
# (apps/_i18n.sh config_migrer_ancien: same notices as every program); the service (old path in its --config) is corrected at once, like above.
# Both files: the .conf is read, the .cfg is reported and ignored. Rename impossible: the legacy file is read as is.
migrer_ancien_nom() {
    [[ -e "$CONFIG_ANCIEN" || -L "$CONFIG_ANCIEN" ]] || return 0
    if declare -F config_migrer_ancien >/dev/null; then
        config_migrer_ancien "$CONFIG_PERSO"
        CONFIG_PERSO="$CFG_A_LIRE"
    elif [[ ! -e "$CONFIG_PERSO" ]] && mv -n -- "$CONFIG_ANCIEN" "$CONFIG_PERSO" 2>/dev/null && [[ ! -e "$CONFIG_ANCIEN" ]]; then
        echo "Configuration : ancien fichier $CONFIG_ANCIEN renommé en $CONFIG_PERSO (les fichiers personnels se terminent maintenant par .conf)" >&2
    elif [[ ! -e "$CONFIG_PERSO" ]]; then
        CONFIG_PERSO="$CONFIG_ANCIEN"
    fi
    if [[ "$CONFIG_PERSO" != "$CONFIG_ANCIEN" && ! -e "$CONFIG_ANCIEN" && "$EUID" -eq 0 ]]; then retirer_chemin_du_service "$CONFIG_ANCIEN"; fi
    return 0
}

# Creation at first launch (like app-health-check.py): commented template in /etc/default, rights 600.
creer_config_defaut() {
    [[ "$EUID" -eq 0 && ! -e "$CONFIG_DEFAUT" ]] || return 0
    mkdir -p "$(dirname "$CONFIG_DEFAUT")" 2>/dev/null || return 0
    cat > "$CONFIG_DEFAUT" <<'EOF' || return 0
# Configuration de odoo-backup.sh — créée automatiquement au premier lancement. Lue sans être exécutée : seules les clés
# ci-dessous sont retenues (les lignes commencent par # : valeurs par défaut). Enlever le # pour changer une valeur.
# Ordre de lecture : ce fichier, PUIS ~/.odoo-backup.conf s'il existe (prioritaire), PUIS la ligne de commande (--dest,
# --format, --db), prioritaire sur les fichiers.
#
# Copie hors du serveur (rsync), ex. vers un autre serveur par Tailscale : INDISPENSABLE — une sauvegarde sur le même
# serveur ne protège ni d'une panne du serveur ni d'un rançongiciel.
#REMOTE=root@serveur-de-sauvegarde.exemple:/srv/sauvegardes/odoo
#
#DEST=/var/backups/odoo            # dossier des sauvegardes (droits 700)
#FORMAT=zip                        # zip (importable par la page d'Odoo) ou tar.xz
#DATABASES=                        # vide : celles de l'Odoo en marche, puis db_name, sinon toutes
#ODOO_CONF=                        # vide : emplacements connus d'ERPLibre
#LANGUAGE=auto                     # langue d'affichage : en, fr ou auto (suivre LC_ALL / LANG)
#FILESTORE_DIR=                    # vide : cherché à la première sauvegarde, puis écrit ici
#PG_USER=postgres                  # compte système de pg_dump (vide : l'utilisateur courant)
#KEEP_RECENT_DAYS=2               # garder TOUTES les sauvegardes des N derniers jours (plusieurs par jour)
#KEEP_DAILY=7                      # ensuite : la dernière de chaque jour pendant N jours,
#KEEP_WEEKLY=4                     #           la dernière de chaque semaine pendant N semaines,
#KEEP_MONTHLY=6                    #           la dernière de chaque mois pendant N mois
#ENCRYPT_TO=                       # clés publiques age (age1...) : copie REMOTE chiffrée ; la clé privée reste hors du serveur
#TIMER_TIME=02:30                  # heures de la sauvegarde automatique, une ou plusieurs : TIMER_TIME=09:00 16:00 23:00
#REMOTE_RETENTION=yes              # 1.24 : appliquer la même rétention sur la copie distante (REMOTE) ; no = la copie ne fait que grossir
#MAX_REMOTE_DELETE=20              # 1.24 : nombre maximal de fichiers supprimés sur la copie distante en une passe (sécurité)
EOF
    chmod 600 "$CONFIG_DEFAUT" 2>/dev/null || true
    echo "Configuration créée : $CONFIG_DEFAUT (modèle commenté ; à compléter, surtout REMOTE : copie hors du serveur)." >&2
}
if (( ACTION_ECRIT && ! CONFIG_EXPLICITE )); then migrer_config_perso; creer_config_defaut; fi
if (( ! CONFIG_EXPLICITE )); then migrer_ancien_nom; fi

# --- Configuration : fichiers lus, dans l'ordre (le dernier l'emporte) ------------------------------------------------------
FICHIERS_CONFIG=()
if (( CONFIG_EXPLICITE )); then
    # A requested file that is not found is NEVER ignored: the default values (without REMOTE: no more copy off the
    # serveur) s'appliqueraient en silence.
    [[ -e "$CONFIG_FILE" ]] || { echo "ERREUR: configuration introuvable : $CONFIG_FILE" >&2; exit 1; }
    FICHIERS_CONFIG=("$CONFIG_FILE")
else
    if [[ -e "$CONFIG_DEFAUT" ]]; then FICHIERS_CONFIG+=("$CONFIG_DEFAUT"); fi
    if [[ -e "$CONFIG_PERSO" ]]; then FICHIERS_CONFIG+=("$CONFIG_PERSO"); fi
    CONFIG_FILE="$CONFIG_DEFAUT"
fi
for fichier_config in ${FICHIERS_CONFIG[@]+"${FICHIERS_CONFIG[@]}"}; do
    if [[ ! -r "$fichier_config" ]]; then echo "ERREUR: configuration illisible (droits) : $fichier_config" >&2; exit 1; fi
done

# --- Configuration: read line by line, NEVER executed (no "source"); unknown keys ignored ---------------
DEST=/var/backups/odoo; FORMAT=zip; DATABASES=""; ODOO_CONF=""; FILESTORE_DIR=""; PG_USER=postgres
KEEP_RECENT_DAYS=2; KEEP_DAILY=7; KEEP_WEEKLY=4; KEEP_MONTHLY=6; REMOTE=""; TIMER_TIME=02:30
ENCRYPT_TO=""                                      # 1.29: age public keys; the remote copy is encrypted
REMOTE_RETENTION=yes; MAX_REMOTE_DELETE=20          # 1.24: the same retention on the remote copy; at most N files deleted there per run
for fichier_config in ${FICHIERS_CONFIG[@]+"${FICHIERS_CONFIG[@]}"}; do
    while IFS= read -r ligne || [[ -n "$ligne" ]]; do
        [[ "$ligne" =~ ^[[:space:]]*(DEST|FORMAT|DATABASES|ODOO_CONF|FILESTORE_DIR|PG_USER|KEEP_RECENT_DAYS|KEEP_DAILY|KEEP_WEEKLY|KEEP_MONTHLY|REMOTE|REMOTE_RETENTION|MAX_REMOTE_DELETE|ENCRYPT_TO|TIMER_TIME)=(.*)$ ]] || continue
        valeur="${BASH_REMATCH[2]%%#*}"; valeur="${valeur%"${valeur##*[![:space:]]}"}"; valeur="${valeur#\"}"; valeur="${valeur%\"}"
        printf -v "${BASH_REMATCH[1]}" '%s' "$valeur"
    done < "$fichier_config"
done
# Value check by name (apps/_valeurs.sh): a wrong value is reported at start, the program goes on with the values read.
if [[ -r "$SCRIPT_DIR/apps/_valeurs.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_valeurs.sh"
    # shellcheck disable=SC2034  # read by valeurs_verifier through its name
    declare -A CONTROLE=([FILESTORE_DIR]="$FILESTORE_DIR" [KEEP_DAILY]="$KEEP_DAILY" [KEEP_MONTHLY]="$KEEP_MONTHLY" [KEEP_RECENT_DAYS]="$KEEP_RECENT_DAYS" [KEEP_WEEKLY]="$KEEP_WEEKLY" [ODOO_CONF]="$ODOO_CONF")
    declare -a PROBLEMES=()
    valeurs_verifier CONTROLE PROBLEMES
    if (( ${#PROBLEMES[@]} > 0 )); then valeurs_afficher "${PROBLEMES[@]}"; fi
fi
# VERBOSE and DEBUG_LEVEL: the common order (reading_order of apps/_config.py), the last file that sets the key wins, -v always wins: the system first, then the user; in each
# folder the common file, then the one of this program. LANG / LANGUAGE and ANONYMIZE are read by apps/_i18n.sh.
if (( ! CONFIG_EXPLICITE )); then
    commun_perso="${HOME:-/root}/.app-default.conf"; verbeux=""
    if declare -F config_migrer_ancien >/dev/null; then config_migrer_ancien "$commun_perso"; commun_perso="$CFG_A_LIRE"; fi     # 1.19: legacy ~/.app-default.cfg renamed
    for fichier_commun in "${NGINX_TOOLS_ETC_DEFAULT:-/etc/default}/app-default.conf" "$CONFIG_DEFAUT" "$commun_perso" "$CONFIG_PERSO"; do
        [[ -r "$fichier_commun" ]] || continue
        while IFS= read -r ligne || [[ -n "$ligne" ]]; do
            [[ "$ligne" =~ ^[[:space:]]*(VERBOSE|DEBUG_LEVEL)=(.*)$ ]] || continue
            valeur="${BASH_REMATCH[2]%%#*}"; valeur="${valeur%"${valeur##*[![:space:]]}"}"; valeur="${valeur#\"}"; valeur="${valeur%\"}"
            case "${BASH_REMATCH[1]}:${valeur,,}" in
                VERBOSE:1|VERBOSE:true|VERBOSE:yes|VERBOSE:oui|VERBOSE:on) verbeux=1 ;;
                VERBOSE:?*) verbeux=0 ;;
                DEBUG_LEVEL:[1-9]*) VERBOSE_DEBUG=1; export NGINX_TOOLS_DEBUG_LEVEL="${valeur}" ;;
            esac
        done < "$fichier_commun"
    done
    if [[ "${verbeux:-${VERBOSE_DEBUG:-0}}" == 1 ]]; then VERBOSE=1; fi
fi
[[ -n "$OPT_DEST" ]] && DEST="$OPT_DEST"
[[ -n "$OPT_FORMAT" ]] && FORMAT="$OPT_FORMAT"
[[ -n "$OPT_TIMES" ]] && TIMER_TIME="$OPT_TIMES"
[[ "$FORMAT" == "zip" || "$FORMAT" == "tar.xz" ]] || { echo "ERREUR: format « $FORMAT » inconnu (zip ou tar.xz)." >&2; exit 1; }
for n in KEEP_RECENT_DAYS KEEP_DAILY KEEP_WEEKLY KEEP_MONTHLY MAX_REMOTE_DELETE; do
    [[ "${!n}" =~ ^[0-9]+$ ]] || { echo "ERREUR: $n doit être un entier (reçu : « ${!n} »)." >&2; exit 1; }
done
[[ "$REMOTE_RETENTION" == "yes" || "$REMOTE_RETENTION" == "no" ]] || { echo "ERREUR: REMOTE_RETENTION attend yes ou no (reçu : « $REMOTE_RETENTION »)." >&2; exit 1; }
# 1.29: only PUBLIC keys. The value is never displayed: a private key pasted here by mistake must not end up in a log.
read -ra CLES_AGE <<< "${ENCRYPT_TO//,/ }"
for cle in ${CLES_AGE[@]+"${CLES_AGE[@]}"}; do
    if [[ "${cle^^}" == AGE-SECRET-KEY-* ]]; then
        echo "ERREUR: ENCRYPT_TO contient une clé PRIVÉE : la retirer du fichier, créer une nouvelle paire de clés et n'y mettre que la clé publique (age1...)." >&2; exit 1
    fi
    [[ "$cle" =~ ^age1[0-9a-z]{58}$ ]] || { echo "ERREUR: ENCRYPT_TO attend des clés publiques age (age1..., 62 caractères)." >&2; exit 1; }
done
# Missing software (rule of 2026-12-09, apps/_requis.sh): checked once the configuration is read, because age is only
# needed when ENCRYPT_TO is set. Installed after a question (root, terminal); without a terminal or without root, one line
# with the command, at most once a day. The program goes on in every case.
if [[ -r "$SCRIPT_DIR/apps/_requis.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_requis.sh"
    if [[ -n "$ENCRYPT_TO" ]]; then
        requis_verifier "$SCRIPT_NAME.sh" "rsync:rsync:copie hors du serveur (REMOTE)|copy off the server (REMOTE)" "xz:xz-utils:format tar.xz|tar.xz format" "age:age:copie chiffrée (ENCRYPT_TO)|encrypted copy (ENCRYPT_TO)"
    else
        requis_verifier "$SCRIPT_NAME.sh" "rsync:rsync:copie hors du serveur (REMOTE)|copy off the server (REMOTE)" "xz:xz-utils:format tar.xz|tar.xz format"
    fi
fi
# Backup times: one or more HH:MM (spaces or commas); "9:00" becomes "09:00"; sorted, without duplicate.
normaliser_heures() {
    local h mot
    local -a mots=() res=()
    read -ra mots <<< "${1//,/ }"
    for mot in ${mots[@]+"${mots[@]}"}; do
        [[ "$mot" =~ ^([0-9]{1,2}):([0-5][0-9])$ ]] || return 1
        h=$((10#${BASH_REMATCH[1]}))
        if (( h > 23 )); then return 1; fi
        res+=("$(printf '%02d:%s' "$h" "${BASH_REMATCH[2]}")")
    done
    if (( ${#res[@]} == 0 )); then return 1; fi
    printf '%s\n' "${res[@]}" | sort -u | tr '\n' ' ' | sed 's/ $//'
}
TIMER_TIME_BRUT="$TIMER_TIME"
TIMER_TIME=$(normaliser_heures "$TIMER_TIME_BRUT") || { echo "ERREUR: TIMER_TIME attend une ou plusieurs heures HH:MM, ex. « 09:00 16:00 23:00 » (reçu : « $TIMER_TIME_BRUT »)." >&2; exit 1; }
read -ra HEURES <<< "$TIMER_TIME"
# Maximum gap between two consecutive backups (cyclic, in hours) + 2 h margin: beyond that, the last backup is
# trop ancienne (une seule par jour : 24 + 2 = 26 h, comme avant ; 09:00 16:00 23:00 : 10 + 2 = 12 h).
calculer_seuil_heures() {
    local prec="" premier="" h m ecart max=0
    for h in "${HEURES[@]}"; do
        m=$((10#${h%%:*} * 60 + 10#${h##*:}))
        if [[ -z "$premier" ]]; then premier=$m; else ecart=$((m - prec)); if (( ecart > max )); then max=$ecart; fi; fi
        prec=$m
    done
    ecart=$((premier + 1440 - prec)); if (( ecart > max )); then max=$ecart; fi    # du dernier au premier, le lendemain
    echo $(( (max + 59) / 60 + 2 ))
}
SEUIL_HEURES=$(calculer_seuil_heures)

# Which files are read, and the important options: two lines (the display never depends on color).
afficher_configuration() {
    local lus="" f copie_txt cli_txt=""
    if (( CONFIG_EXPLICITE )); then
        lus="$CONFIG_FILE (demandé par --config : ni /etc/default ni ~ ne sont lus)"
    elif (( ${#FICHIERS_CONFIG[@]} == 0 )); then
        lus="aucune (valeurs par défaut) — créée au premier lancement : $CONFIG_DEFAUT"
    else
        for f in "${FICHIERS_CONFIG[@]}"; do lus+="${lus:+, puis }$f"; done
        if (( ${#FICHIERS_CONFIG[@]} > 1 )); then lus+=" (le dernier l'emporte)"; fi
    fi
    if [[ -n "$REMOTE" && -n "$ENCRYPT_TO" ]]; then copie_txt="$REMOTE (chiffrée, ${#CLES_AGE[@]} clé(s))"
    elif [[ -n "$REMOTE" ]]; then copie_txt="$REMOTE"; else copie_txt="${C_YELLOW}AUCUNE${C_RESET}"; fi
    if [[ -n "$CLI_OPTIONS" ]]; then cli_txt=" · ligne de commande (prioritaire) :$CLI_OPTIONS"; fi
    echo "  Configuration lue : $lus"
    echo "  Options : sauvegardes dans $DEST ($FORMAT) aux heures ${TIMER_TIME// /, } · copie hors du serveur : $copie_txt$cli_txt"
}

# Lock (flock): only one MODIFYING run at a time - cron, systemd timer and manual launch may
# cross. Wait in seconds (0: immediate abort). Folder: NGINX_TOOLS_LOCK_DIR (tests), otherwise /run/lock, otherwise
# /tmp. A nested call of the same script (e.g. --import-bans which launches --ban) reuses the lock already held.
prendre_verrou() {
    local attente="$1" nom="$2" var ok dir="${NGINX_TOOLS_LOCK_DIR:-/run/lock}"
    var="VERROU_TENU_${nom//-/_}"
    [[ -n "${!var:-}" ]] && return 0
    command -v flock >/dev/null 2>&1 || return 0
    [[ -d "$dir" && -w "$dir" ]] || dir="${TMPDIR:-/tmp}"
    VERROU_FICHIER="$dir/$nom.lock"
    exec 9>>"$VERROU_FICHIER" || return 0
    if (( attente > 0 )); then flock -w "$attente" 9 && ok=1 || ok=0; else flock -n 9 && ok=1 || ok=0; fi
    if (( ! ok )); then
        echo "ERREUR: une autre exécution de $nom est en cours (verrou $VERROU_FICHIER) — abandon." >&2
        exit 75
    fi
    export "$var=1"
}
if [[ "$DO_LIST_DB" != "1" && "$DO_STATUS" != "1" && "$DO_DRY_RUN" != "1" ]]; then prendre_verrou 0 odoo-backup; fi
# grep_q: equivalent of "grep -q" WITHOUT the SIGPIPE race under "set -o pipefail" (reads all the input).
grep_q() { grep "$@" > /dev/null; }

# --- Outils -------------------------------------------------------------------------------------------------------------
ok()   { echo "  ${C_GREEN}[OK]${C_RESET}   $*"; }
attn() { echo "  ${C_YELLOW}[ATTN]${C_RESET} $*"; }
ko()   { echo "  ${C_RED}[FAIL]${C_RESET} $*"; }
octets() { numfmt --to=iec --suffix=o "${1:-0}" 2>/dev/null | sed -E 's/^([0-9.,]+)([KMGTP]?)o$/\1 \2o/' || echo "${1:-0} o"; }
# Commandes PostgreSQL sous le compte PG_USER (root : runuser) ; sinon l'utilisateur courant.
exec 3>&2
trace() {       # --verbose: the exact external command, before its execution (on the error output)
    if [[ "$VERBOSE" == "1" ]]; then printf '+ %s\n' "$*" >&3; fi
    return 0
}
pg() {
    if [[ -n "$PG_USER" && "$EUID" -eq 0 && "$(id -un)" != "$PG_USER" ]]; then
        trace runuser -u "$PG_USER" -- "$@"
        runuser -u "$PG_USER" -- "$@"
    else
        trace "$@"
        "$@"
    fi
}

conf_odoo() {
    local c
    for c in "$ODOO_CONF" /opt/odoo/erplibre/config.conf /home/utilisateur/git/erplibre/config.conf /etc/odoo/odoo.conf; do
        [[ -n "$c" && -r "$c" ]] && { echo "$c"; return 0; }
    done
    return 0
}
valeur_odoo() {       # valeur_odoo KEY [FILE]: key of the [options] section of the Odoo configuration (empty if absent)
    local c="${2:-}"; [[ -n "$c" ]] || c=$(conf_odoo); [[ -z "$c" ]] && return 0
    awk -F'=' -v k="$1" '/^\[/ { dans = ($0 ~ /^\[options\]/) } dans && $1 ~ "^[ \t]*" k "[ \t]*$" { v = $2; sub(/^[ \t]+/, "", v); sub(/[ \t]+$/, "", v); print v; exit }' "$c"
}
all_databases() { pg psql -Atc "SELECT datname FROM pg_database WHERE NOT datistemplate AND datname <> 'postgres' ORDER BY 1" 2>/dev/null || true; }
# odoo_processes: folder in /proc of each running Odoo, one per line.
odoo_processes() {
    local p; local -a mots=()
    for p in "${ODOO_BACKUP_PROC:-/proc}"/[0-9]*/cmdline; do
        { mapfile -d '' -t mots < "$p"; } 2>/dev/null || continue      # a process may end meanwhile
        if [[ " ${mots[*]:0:4} " =~ (odoo-bin|/odoo|openerp-server)[[:space:]] ]]; then echo "${p%/cmdline}"; fi
    done
}
# odoo_databases (1.33): the databases that Odoo really uses, one per line: -d of each running Odoo, otherwise db_name of its configuration; Odoo
# stopped: db_name. Nothing when one Odoo serves every database (no -d, no db_name): all are then saved. Names unknown to PostgreSQL are left out.
odoo_databases() {
    local p i conf noms tous="" existantes
    local -a mots=() procs=()
    mapfile -t procs < <(odoo_processes)
    for p in ${procs[@]+"${procs[@]}"}; do
        { mapfile -d '' -t mots < "$p/cmdline"; } 2>/dev/null || continue
        (( ${#mots[@]} > 0 )) || continue
        # A one-off command (update, shell) says nothing about the databases served every day.
        if [[ " ${mots[*]} " =~ [[:space:]](--stop-after-init|shell)[[:space:]] ]]; then continue; fi
        noms=""; conf=""
        for (( i = 0; i < ${#mots[@]}; i++ )); do
            case "${mots[i]}" in
                -d|--database) i=$((i + 1)); noms="${mots[i]:-}" ;;
                --database=*) noms="${mots[i]#*=}" ;;
                -c|--config) i=$((i + 1)); conf="${mots[i]:-}" ;;
                --config=*) conf="${mots[i]#*=}" ;;
                -d?*) noms="${mots[i]#-d}" ;;
            esac
        done
        if [[ -n "$conf" && "$conf" != /* ]]; then conf="$(readlink "$p/cwd" 2>/dev/null)/$conf"; fi
        if [[ ! -r "$conf" ]]; then conf=""; fi
        if [[ -z "$noms" ]]; then noms=$(valeur_odoo db_name "$conf"); fi
        if [[ -z "$noms" || "$noms" == "False" ]]; then return 0; fi
        tous+=",$noms"
    done
    if [[ -z "$tous" ]]; then tous=$(valeur_odoo db_name); fi
    if [[ -z "$tous" || "$tous" == "False" ]]; then return 0; fi
    existantes=$(all_databases)
    tr ',' '\n' <<< "$tous" | sed 's/^[[:space:]]*//; s/[[:space:]]*$//' | sort -u | while IFS= read -r i; do
        if [[ -n "$i" ]] && grep_q -xF -e "$i" <<< "$existantes"; then echo "$i"; fi
    done
}
# unsaved_databases: the databases used by Odoo that DATABASES leaves out, on one line.
unsaved_databases() {
    local n oublie=""
    if [[ -n "$ONLY_DB" || -z "$DATABASES" ]]; then return 0; fi
    while IFS= read -r n; do
        if [[ -n "$n" && " $DATABASES " != *" $n "* ]]; then oublie+="${oublie:+ }$n"; fi
    done < <(odoo_databases)
    printf '%s' "$oublie"
}
# database_created DB (1.34): creation date on this server. PostgreSQL does not record it: date of the PG_VERSION file of the database, written once.
database_created() {
    local t; t=$(pg psql -Atc "SELECT extract(epoch FROM (pg_stat_file('base/' || oid || '/PG_VERSION', true)).modification)::bigint FROM pg_database WHERE datname = '${1//\'/\'\'}'" 2>/dev/null) || t=""
    if [[ "$t" =~ ^[0-9]+$ ]]; then date -d "@$t" '+%Y-%m-%d %H:%M'; else echo "-"; fi
}
# database_modified DB (1.34): latest write_date (UTC) of all the Odoo tables. Read only; "-" if not an Odoo database, or after 30 s or a lock.
database_modified() {
    local t; t=$(pg psql -qAt -v ON_ERROR_STOP=1 -d "$1" -c "SET statement_timeout = '30s'; SET lock_timeout = '3s'; SELECT extract(epoch FROM max(((xpath('/row/m/text()', query_to_xml(format('SELECT max(write_date) AS m FROM %I.%I', n.nspname, c.relname), true, true, '')))[1]::text)::timestamp) AT TIME ZONE 'UTC')::bigint FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace JOIN pg_attribute a ON a.attrelid = c.oid WHERE c.relkind = 'r' AND n.nspname = 'public' AND a.attname = 'write_date' AND a.atttypid = 'timestamp'::regtype AND NOT a.attisdropped" 2>/dev/null) || t=""
    if [[ "$t" =~ ^[0-9]+$ ]]; then date -d "@$t" '+%Y-%m-%d %H:%M'; else echo "-"; fi
}
# list_databases (--list-db, --dry-run, backup without --db): every database with its size. "-" in the last columns: no archive, not used, not saved.
list_databases() {
    local db utilisees sauvees fs t_db t_fs nf dernier u s total_db=0 total_fs=0 nb=0 largeur=8
    local -a toutes=()
    mapfile -t toutes < <(all_databases)
    utilisees=$(odoo_databases); sauvees=$(bases)
    for db in ${toutes[@]+"${toutes[@]}"}; do if (( ${#db} > largeur )); then largeur=${#db}; fi; done
    echo "Bases de données de $(hostname), $(date '+%Y-%m-%d %H:%M')"
    printf "  %-${largeur}s  %10s  %10s  %8s  %s  %s  %-16s  %-4s  %s\n" "Base" "PostgreSQL" "Filestore" "Fichiers" "Création        " "Modification    " "Archive" "Odoo" "Incluse"
    for db in ${toutes[@]+"${toutes[@]}"}; do
        t_db=$(pg psql -Atc "SELECT pg_database_size('${db//\'/\'\'}')" 2>/dev/null) || t_db=0
        [[ "$t_db" =~ ^[0-9]+$ ]] || t_db=0
        fs=$(filestore_de "$db"); if [[ -z "$fs" ]]; then fs=$(find_filestore "$db"); fi
        t_fs=0; nf=0
        if [[ -n "$fs" ]]; then t_fs=$(du -sb "$fs" 2>/dev/null | cut -f1) || t_fs=0; nf=$(find "$fs" -type f 2>/dev/null | wc -l) || true; fi
        dernier=$(archives "$db" | head -1 | cut -f1) || dernier=""
        if [[ "$dernier" =~ ^(.{10})_(..)(..) ]]; then dernier="${BASH_REMATCH[1]} ${BASH_REMATCH[2]}:${BASH_REMATCH[3]}"; else dernier="-"; fi
        u="-"; s="-"
        if [[ -z "$utilisees" ]]; then u="?"; elif grep_q -xF -e "$db" <<< "$utilisees"; then u="oui"; fi
        if grep_q -xF -e "$db" <<< "$sauvees"; then s="oui"; fi
        printf "  %-${largeur}s  %10s  %10s  %8s  %-16s  %-16s  %-16s  %-4s  %s\n" "$db" "$(octets "$t_db")" "$(octets "${t_fs:-0}")" "$nf" "$(database_created "$db")" "$(database_modified "$db")" "$dernier" "$u" "$s"
        total_db=$((total_db + t_db)); total_fs=$((total_fs + ${t_fs:-0})); nb=$((nb + 1))
    done
    printf "  %-${largeur}s  %10s  %10s\n" "Total: $nb" "$(octets "$total_db")" "$(octets "$total_fs")"
    echo "  Création : date et heure de création sur ce serveur. Modification : dernière écriture d'Odoo dans la base, tâches automatiques comprises."
    echo "  Archive : dernière sauvegarde. Odoo : base utilisée par l'Odoo en marche (? : il sert toutes les bases). Incluse : dans les prochaines sauvegardes."
}
bases() {
    if [[ -n "$ONLY_DB" ]]; then echo "$ONLY_DB"; return 0; fi
    if [[ -n "$DATABASES" ]]; then tr ' ' '\n' <<< "$DATABASES" | grep .; return 0; fi
    local noms; noms=$(odoo_databases)
    if [[ -n "$noms" ]]; then echo "$noms"; return 0; fi
    all_databases
}
filestore_de() {       # dossier du filestore de la base $1 (vide si introuvable)
    local db="$1" d dd
    dd=$(valeur_odoo data_dir)
    for d in "${FILESTORE_DIR:+$FILESTORE_DIR/$db}" "${dd:+$dd/filestore/$db}" "/opt/odoo/.local/share/Odoo/filestore/$db" \
             "/var/lib/odoo/filestore/$db" "/var/lib/odoo/.local/share/Odoo/filestore/$db" "$HOME/.local/share/Odoo/filestore/$db"; do
        [[ -n "$d" && -d "$d" ]] && { echo "$d"; return 0; }
    done
    return 0
}
# attachments DB: the files of the filestore that the database names (ab/abcdef...), one per line.
attachments() { pg psql -Atc "SELECT DISTINCT store_fname FROM ir_attachment WHERE store_fname IS NOT NULL" -d "$1" 2>/dev/null | grep -E '^[0-9a-f]{2}/[0-9a-f]+$' || true; }
# missing_files FOLDER: reads such a list, prints "EXPECTED MISSING".
missing_files() {
    local f n=0 absent=0
    while IFS= read -r f; do n=$((n + 1)); if [[ ! -f "$1/$f" ]]; then absent=$((absent + 1)); fi; done
    echo "$n $absent"
}
# find_filestore DB (1.32): when the known locations have nothing: --data-dir and home of the running Odoo processes, then the home of every
# account. A folder is accepted only if it holds at least half of the files named by the database: an old copy, or a folder that somebody
# made with the right name, is never taken for the filestore. The best one wins.
find_filestore() {
    local db="$1" liste p uid maison mots i d n absent mieux="" score=-1
    local -a candidats=()
    liste=$(attachments "$db")
    [[ -n "$liste" ]] || return 0
    for p in $(odoo_processes); do
        { mapfile -d '' -t mots < "$p/cmdline"; } 2>/dev/null || continue
        for i in "${!mots[@]}"; do
            case "${mots[i]}" in
                --data-dir=*) candidats+=("${mots[i]#*=}/filestore") ;;
                -D|--data-dir) candidats+=("${mots[i+1]:-}/filestore") ;;
            esac
        done
        uid=$(stat -c %u "$p" 2>/dev/null) || continue
        maison=$(getent passwd "$uid" | cut -d: -f6) || maison=""
        if [[ -n "$maison" ]]; then candidats+=("$maison/.local/share/Odoo/filestore"); fi
    done
    while IFS= read -r maison; do candidats+=("$maison/.local/share/Odoo/filestore"); done < <(getent passwd | cut -d: -f6 | sort -u)
    for d in "${candidats[@]}"; do
        [[ "$d" == /* && -d "$d/$db" ]] || continue
        read -r n absent < <(missing_files "$d/$db" <<< "$liste")
        if (( absent * 2 <= n && n - absent > score )); then mieux="$d/$db"; score=$((n - absent)); fi
    done
    printf '%s' "$mieux"
}
# save_filestore_dir FOLDER: FILESTORE_DIR written in the configuration file (the last one read), in place of the empty or commented key.
save_filestore_dir() {
    local dir="$1" f ligne fait=0 tmp
    FILESTORE_DIR="$dir"
    (( ${#FICHIERS_CONFIG[@]} > 0 )) || return 0
    f="${FICHIERS_CONFIG[-1]}"
    if [[ "$dir" == *[\#\"]* || ! -w "$f" ]]; then attn "à écrire à la main dans $f : FILESTORE_DIR=$dir"; return 0; fi
    tmp=$(mktemp) || return 0
    while IFS= read -r ligne || [[ -n "$ligne" ]]; do
        if (( ! fait )) && [[ "$ligne" =~ ^[[:space:]]*#?[[:space:]]*FILESTORE_DIR=[[:space:]]*(\"\")?[[:space:]]*(#.*)?$ ]]; then printf '%s\n' "FILESTORE_DIR=$dir"; fait=1
        else printf '%s\n' "$ligne"; fi
    done < "$f" > "$tmp"
    if (( ! fait )); then printf '%s\n' "FILESTORE_DIR=$dir" >> "$tmp"; fi
    if cat "$tmp" > "$f"; then ok "filestore trouvé : FILESTORE_DIR=$dir écrit dans $f"; fi      # cat: owner and rights of the file kept
    rm -f -- "$tmp"
}
noter() {             # noter success|failure MESSAGE: state read by web-monitor.py and --status
    [[ "$DO_DRY_RUN" == "1" ]] && return 0
    mkdir -p "$STATE_DIR" 2>/dev/null || return 0
    printf '%s\t%s\t%s\n' "$(date +%s)" "$(date '+%Y-%m-%d %H:%M')" "$2" > "$STATE_DIR/last-$1" 2>/dev/null || true
    # Maximum age tolerated for the last backup (according to the configured times): read by web-monitor.py
    if [[ "$1" == "success" ]]; then echo "$SEUIL_HEURES" > "$STATE_DIR/max-age-hours" 2>/dev/null || true; fi
}

# --- Sauvegarde d'une base, au format d'Odoo ---------------------------------------------------------------------------
# Archive pattern: BASE_YYYY-MM-DD_HHMMSS.zip|.tar.xz (+ .sha256). Content identical to the backup of the page
# d'Odoo (odoo/service/db.py : dump_db) : dump.sql, manifest.json (dump_db_manifest), filestore/.
MOTIF_ARCHIVE='_([0-9]{4}-[0-9]{2}-[0-9]{2}_[0-9]{6})\.(zip|tar\.xz)$'
manifest_json() {      # manifest_json BASE FILE: Odoo manifest.json (version, PostgreSQL, installed modules)
    local db="$1" sortie="$2" base_v pgv modules
    base_v=$(pg psql -Atc "SELECT latest_version FROM ir_module_module WHERE name = 'base'" -d "$db" 2>/dev/null) || base_v=""
    pgv=$(pg psql -Atc "SHOW server_version" -d "$db" 2>/dev/null) || pgv=""
    modules=$(pg psql -Atc "SELECT name || '=' || coalesce(latest_version, '') FROM ir_module_module WHERE state = 'installed' ORDER BY name" -d "$db" 2>/dev/null) || modules=""
    DB="$db" BASE_V="$base_v" PGV="$pgv" MODULES="$modules" python3 - "$sortie" <<'PY'
import json, os, re, sys
base = os.environ["BASE_V"].strip()
major = ".".join(base.split(".")[:2]) if base else ""
m = re.match(r"(\d+)\.(\d+)", major)
pg = re.match(r"(\d+)(?:\.(\d+))?", os.environ["PGV"].strip() or "0")
modules = dict(l.split("=", 1) for l in os.environ["MODULES"].splitlines() if "=" in l)
json.dump({"odoo_dump": "1", "db_name": os.environ["DB"], "version": major, "major_version": major,
           "version_info": [int(m.group(1)), int(m.group(2)), 0, "final", 0, ""] if m else [],
           "pg_version": f"{pg.group(1)}.{pg.group(2) or 0}", "modules": modules}, open(sys.argv[1], "w"), indent=4)
PY
}
# zip_stream DB OUTPUT TEMP_FOLDER FILESTORE (1.30): pg_dump goes straight into the .zip: dump.sql is never written on the disk. The filestore is read
# after the dump, as before. Code 3: the end mark of pg_dump is missing (the filestore is then not read). TEMP_FOLDER/pg_dump.rc: code of pg_dump.
# Only through run_interruptible (a subshell): "exec" makes Python the process that Ctrl+C stops; pg_dump then ends by itself (closed pipe).
zip_stream() {
    local db="$1" sortie="$2" tmp="$3" fs="$4"
    trace python3 - "$sortie" "$tmp" "$fs"        # 1.36: --verbose showed pg_dump but not the zip archiver (the tar.xz one is shown)
    exec python3 /dev/fd/4 "$sortie" "$tmp" "$fs" 4<<'PY' < <(rc=0; pg pg_dump --no-owner -d "$db" 2> "$tmp/pg_dump.err" || rc=$?; echo "$rc" > "$tmp/pg_dump.rc")
import os, sys, time, zipfile
sortie, tmp, fs = sys.argv[1:4]
with zipfile.ZipFile(sortie, "w", zipfile.ZIP_DEFLATED, allowZip64=True) as z:
    info = zipfile.ZipInfo("dump.sql", time.localtime()[:6])
    info.compress_type, info.external_attr = zipfile.ZIP_DEFLATED, 0o600 << 16
    tail = b""
    with z.open(info, "w", force_zip64=True) as f:
        for block in iter(lambda: sys.stdin.buffer.read(1 << 20), b""):
            f.write(block)
            tail = (tail + block)[-4096:]
    if b"PostgreSQL database dump complete" not in tail:
        sys.exit(3)
    z.write(os.path.join(tmp, "manifest.json"), "manifest.json")
    if fs and os.path.isdir(fs):
        for racine, dossiers, fichiers in os.walk(fs):
            dossiers.sort()
            for f in sorted(fichiers):
                chemin = os.path.join(racine, f)
                z.write(chemin, os.path.join("filestore", os.path.relpath(chemin, fs)))
with zipfile.ZipFile(sortie) as z:                  # read again in full (CRC of each file)
    noms = set(z.namelist())
    if z.testzip() is not None or not {"dump.sql", "manifest.json"} <= noms:
        sys.exit("archive ZIP illisible ou incomplète")
PY
}
archiver_tar_xz() {    # archiver_tar_xz OUTPUT TEMP_FOLDER FILESTORE: dump.sql + manifest.json + filestore/ (tar needs the size first: dump.sql on the disk)
    local sortie="$1" tmp="$2" fs="$3"
    if [[ -n "$fs" ]]; then
        trace tar -cJf "$sortie" -C "$tmp" dump.sql manifest.json -C "$(dirname "$fs")" "$(basename "$fs")"
        XZ_OPT="${XZ_OPT:--6 -T0}" run_interruptible tar -cJf "$sortie" -C "$tmp" dump.sql manifest.json \
            -C "$(dirname "$fs")" --transform "s,^$(basename "$fs"),filestore," "$(basename "$fs")"
    else
        trace tar -cJf "$sortie" -C "$tmp" dump.sql manifest.json
        XZ_OPT="${XZ_OPT:--6 -T0}" run_interruptible tar -cJf "$sortie" -C "$tmp" dump.sql manifest.json
    fi
    tar -tJf "$sortie" | grep_q -x 'dump.sql' || { echo "archive tar.xz illisible ou incomplète" >&2; return 1; }
}
# --- 1.31: encrypted remote copy (ENCRYPT_TO, age) ----------------------------------------------------------------------
# The server only has the public key: it encrypts, it cannot read its own copies again. The local archives stay in clear (folder 0700,
# next to the live database): --test-restore and odoo-update-module.sh need them without the private key.
outil_age() {          # 0 if age is present; it is installed by the startup check (apps/_requis.sh), after a question, never here
    command -v age >/dev/null 2>&1
}
# Procedure to encrypt the remote copy, shown by --status when REMOTE is set and ENCRYPT_TO is empty.
procedure_chiffrement() {
    echo "  Procédure pour chiffrer la copie hors du serveur (à faire sur VOTRE ordinateur, jamais sur le serveur) :"
    echo "    1. installer age (apt install age), puis : age-keygen -o odoo-backup-1.key (clé principale)"
    echo "       age-keygen -o odoo-backup-2.key (clé de secours)"
    echo "    2. garder les deux fichiers .key hors du serveur ; la ligne « # public key: age1... » de chacun est la clé publique"
    echo "    3. ajouter les deux clés PUBLIQUES dans $CONFIG_DEFAUT : ENCRYPT_TO=age1... age1... (jamais la ligne AGE-SECRET-KEY)"
    echo "    4. sudo $SCRIPT_PATH (le programme propose d'installer age si besoin), puis sur votre ordinateur :"
    echo "       age -d -i odoo-backup-1.key FICHIER.zip.age > base.zip && unzip -tq base.zip"
    echo "    Restauration : sudo $SCRIPT_PATH --restore FICHIER.zip.age --identity odoo-backup-1.key --db NOM (la clé repart avec vous)"
    echo "    Les copies déjà envoyées en clair restent chez l'hébergeur distant : les supprimer à la main une fois la copie chiffrée vérifiée."
}
# Without ENCRYPT_TO, every backup run (not --dry-run) suggests the encryption and gives its short procedure; --status gives the full one.
suggerer_chiffrement() {
    if [[ -n "$ENCRYPT_TO" ]]; then return 0; fi
    attn "Chiffrement : ENCRYPT_TO n'est pas défini ; une copie hors du serveur (REMOTE) serait EN CLAIR. Pour la chiffrer :"
    echo "    1. sur VOTRE ordinateur (jamais sur le serveur) : age-keygen -o odoo-backup-1.key (et une clé de secours -2)"
    echo "    2. mettre les clés PUBLIQUES (age1...) dans ENCRYPT_TO du fichier de configuration"
    echo "    3. procédure complète : $SCRIPT_PATH --status"
}
copie_chiffree() {     # copie_chiffree DB ARCHIVE: encrypts into a temporary folder, sends, deletes it. Never sends the clear archive.
    local db="$1" archive="$2" nom tmp cle
    local -a dest=()
    nom="$(basename "$archive").age"
    if ! outil_age; then
        attn "copie hors du serveur NON faite : age introuvable (apt-get install age) ; rien n'est envoyé en clair."
        noter failure "copie chiffrée impossible : age introuvable"; return 1
    fi
    for cle in "${CLES_AGE[@]}"; do dest+=(-r "$cle"); done
    tmp=$(mktemp -d "$DEST/$db/.partial-XXXXXX")
    trace age "${dest[@]}" -o "$tmp/$nom" "$archive"
    if ! run_interruptible age "${dest[@]}" -o "$tmp/$nom" "$archive" 2>"$tmp/errors.txt"; then
        attn "chiffrement de la copie en échec ($(head -c 200 "$tmp/errors.txt")) ; rien n'est envoyé en clair, la sauvegarde locale reste valable."
        noter failure "chiffrement de la copie en échec"; rm -rf "$tmp"; return 1
    fi
    (cd "$tmp" && sha256sum -- "$nom" > "$nom.sha256")
    trace rsync -a --partial --mkpath "$tmp/$nom" "$tmp/$nom.sha256" "$REMOTE/$db/"
    if ! run_interruptible rsync -a --partial --mkpath "$tmp/$nom" "$tmp/$nom.sha256" "$REMOTE/$db/" 2>"$tmp/errors.txt"; then
        attn "copie chiffrée en échec ($(head -c 200 "$tmp/errors.txt")) ; la sauvegarde locale reste valable."
        noter failure "copie rsync vers $REMOTE en échec"; rm -rf "$tmp"; return 1
    fi
    rm -rf "$tmp"
    ok "copie chiffrée hors du serveur : $REMOTE/$db/$nom"
}
# Remote retention of the encrypted copies: the local folder has no .age file to mirror, so a temporary folder of EMPTY files lists the names to
# keep. --existing --ignore-existing: rsync transfers nothing, it only deletes. The clear copies sent before 1.31 follow the local retention.
retention_chiffree() { # retention_chiffree DB
    local db="$1" tmp f nb=0
    local -a opts=(-r --delete --existing --ignore-existing --max-delete="$MAX_REMOTE_DELETE" --include='*.zip' --include='*.tar.xz' --include='*.age' --include='*.sha256' --exclude='*')
    [[ "$REMOTE_RETENTION" == "yes" ]] || return 0
    tmp=$(mktemp -d "${TMPDIR:-/var/tmp}/odoo-backup-keep.XXXXXX")
    mkdir "$tmp/keep"
    while IFS=$'\t' read -r _ f; do
        : > "$tmp/keep/$f"; : > "$tmp/keep/$f.sha256"; : > "$tmp/keep/$f.age"; : > "$tmp/keep/$f.age.sha256"; nb=$((nb + 1))
    done < <(archives "$db")
    if (( nb == 0 )); then rm -rf "$tmp"; return 0; fi
    trace rsync "${opts[@]}" "$tmp/keep/" "$REMOTE/$db/"
    if run_interruptible rsync "${opts[@]}" "$tmp/keep/" "$REMOTE/$db/" 2>"$tmp/errors.txt"; then ok "rétention distante appliquée : $REMOTE/$db"
    else
        attn "rétention distante en échec pour $db ($(head -c 200 "$tmp/errors.txt")) ; limite MAX_REMOTE_DELETE=$MAX_REMOTE_DELETE"
        noter failure "rétention distante en échec pour $db"
    fi
    rm -rf "$tmp"
}
restaurer_chiffree() { # restaurer_chiffree ARCHIVE.age [TARGET_BASE]: decrypts with --identity into a 0700 folder, restores, deletes the clear archive
    local archive="$1" tmp rc=0
    [[ -r "$archive" ]] || { ko "archive introuvable : $archive"; return 1; }
    [[ -n "$IDENTITY_FILE" && -r "$IDENTITY_FILE" ]] || { ko "copie chiffrée : donner la clé privée age avec --identity FICHIER"; return 1; }
    if [[ -r "$archive.sha256" ]] && ! (cd "$(dirname "$archive")" && sha256sum -c --quiet -- "$(basename "$archive").sha256"); then
        ko "empreinte SHA-256 incorrecte : archive altérée ($archive)"; return 1
    fi
    outil_age || { ko "age introuvable (apt-get install age)"; return 1; }
    tmp=$(mktemp -d "${TMPDIR:-/var/tmp}/odoo-decrypt-XXXXXX")
    trace age -d -i "$IDENTITY_FILE" -o "$tmp/$(basename "$archive" .age)" "$archive"
    # In the foreground (no run_interruptible): age asks for the passphrase of a protected key on the terminal.
    if age -d -i "$IDENTITY_FILE" -o "$tmp/$(basename "$archive" .age)" "$archive"; then restaurer "$tmp/$(basename "$archive" .age)" "${2:-}" || rc=1
    else ko "déchiffrement en échec : mauvaise clé privée ou copie altérée"; rc=1; fi
    rm -rf "$tmp"
    return "$rc"
}
sauvegarder() {
    local db="$1" ts fs tmp nom final besoin libre taille_db taille_fs=0
    ts=$(date '+%Y-%m-%d_%H%M%S'); nom="${db}_${ts}.${FORMAT}"; final="$DEST/$db/$nom"
    fs=$(filestore_de "$db")
    if [[ -z "$fs" ]]; then
        fs=$(find_filestore "$db")
        # Only the first time: a folder chosen by the administrator is never replaced. --dry-run writes nothing.
        if [[ -n "$fs" && -z "$FILESTORE_DIR" && "$DO_DRY_RUN" != "1" ]]; then save_filestore_dir "$(dirname "$fs")"; fi
    fi
    taille_db=$(pg psql -Atc "SELECT pg_database_size('$db')" 2>/dev/null) || taille_db=0
    [[ "$taille_db" =~ ^[0-9]+$ ]] || taille_db=0
    if [[ -n "$fs" ]]; then taille_fs=$(du -sb "$fs" 2>/dev/null | cut -f1) || taille_fs=0; fi
    if [[ -n "$fs" ]]; then fs_txt="filestore $(octets "$taille_fs")"; else fs_txt="filestore INTROUVABLE"; fi
    echo "Sauvegarde de $db ($FORMAT) : base $(octets "$taille_db"), $fs_txt"
    if [[ "$DO_DRY_RUN" == "1" ]]; then
        echo "  (--dry-run) écrirait $final (dump.sql, manifest.json, filestore/) et $final.sha256"
        return 0
    fi
    mkdir -p "$DEST/$db"; chmod 700 "$DEST" "$DEST/$db" 2>/dev/null || true
    besoin=$(( (2 * taille_db + taille_fs) * 12 / 10 ))          # tar.xz: temporary dump.sql + archive
    if [[ "$FORMAT" == "zip" ]]; then besoin=$(( (taille_db + taille_fs) * 12 / 10 )); fi      # 1.30: no temporary dump.sql
    libre=$(df -B1 --output=avail "$DEST" 2>/dev/null | tail -1 | tr -d ' ') || libre=0
    if [[ "$libre" =~ ^[0-9]+$ ]] && (( libre > 0 && besoin > libre )); then
        ko "espace insuffisant dans $DEST : $(octets "$libre") libres, $(octets "$besoin") nécessaires — sauvegarde de $db ANNULÉE."
        return 1
    fi
    tmp=$(mktemp -d "$DEST/$db/.partial-XXXXXX"); chmod 700 "$tmp"
    if ! manifest_json "$db" "$tmp/manifest.json" 2>> "$tmp/errors.txt"; then
        ko "manifest.json de $db impossible à produire : $(tail -c 300 "$tmp/errors.txt")"; rm -rf "$tmp"; return 1
    fi
    local rc_arch=0 rc_dump=0 complet=1
    if [[ "$FORMAT" == "zip" ]]; then
        run_interruptible zip_stream "$db" "$tmp/$nom" "$tmp" "$fs" 2>> "$tmp/errors.txt" || rc_arch=$?
        rc_dump=$(cat "$tmp/pg_dump.rc" 2>/dev/null) || rc_dump=0      # no file: the archive failed first (its own message below)
        if (( rc_arch == 3 )); then complet=0
        elif (( rc_arch != 0 )); then rc_dump=0; fi                      # disk full...: pg_dump only saw its pipe closed
    else
        run_interruptible pg pg_dump --no-owner -d "$db" > "$tmp/dump.sql" 2> "$tmp/pg_dump.err" || rc_dump=$?      # 1.x: Ctrl+C answered at once, "no" lets the dump finish
        tail -c 4096 "$tmp/dump.sql" | grep_q 'PostgreSQL database dump complete' || complet=0
    fi
    if [[ "$rc_dump" != 0 ]]; then
        ko "pg_dump de $db en échec : $(head -c 300 "$tmp/pg_dump.err")"; rm -rf "$tmp"; return 1
    fi
    if (( complet == 0 )); then
        ko "dump de $db incomplet (marque de fin de pg_dump absente) - sauvegarde rejetée."; rm -rf "$tmp"; return 1
    fi
    if [[ "$FORMAT" != "zip" ]]; then archiver_tar_xz "$tmp/$nom" "$tmp" "$fs" 2>> "$tmp/errors.txt" || rc_arch=$?; fi
    if (( rc_arch != 0 )); then
        ko "archive de $db en échec : $(tail -c 300 "$tmp/errors.txt")"; rm -rf "$tmp"; return 1
    fi
    (cd "$tmp" && sha256sum -- "$nom" > "$nom.sha256")
    mv "$tmp/$nom" "$final" && mv "$tmp/$nom.sha256" "$final.sha256"
    rm -rf "$tmp"
    local total; total=$(stat -c %s "$final")
    if [[ -n "$fs" ]]; then ok "$db : $nom ($(octets "$total")), vérifiée"
    else attn "$db : $final ($(octets "$total")) — FILESTORE INTROUVABLE : pièces jointes non sauvegardées (FILESTORE_DIR)"; fi
    noter success "$db $final $total"
    if [[ -n "$REMOTE" && -n "$ENCRYPT_TO" ]]; then
        local copie_faite=0
        if copie_chiffree "$db" "$final"; then copie_faite=1; fi
        retention "$db"
        # Only after a successful copy: repeated failures would otherwise empty the remote folder little by little.
        if (( copie_faite )); then retention_chiffree "$db"; fi
        return 0
    fi
    if [[ -n "$REMOTE" ]]; then
        trace rsync -a --partial --mkpath "$final" "$final.sha256" "$REMOTE/$db/"
        local journal_copie; journal_copie=$(mktemp "${TMPDIR:-/var/tmp}/odoo-backup-rsync.XXXXXX")
        if run_interruptible rsync -a --partial --mkpath "$final" "$final.sha256" "$REMOTE/$db/" 2>"$journal_copie"; then
            ok "copie hors du serveur : $REMOTE/$db/$nom"
        else
            attn "copie vers $REMOTE en échec ($(head -c 200 "$journal_copie")) — la sauvegarde locale reste valable."
            noter failure "copie rsync vers $REMOTE en échec"
        fi
        rm -f -- "$journal_copie"
    fi
    retention "$db"
    retention_distante "$db"
}

# --- 1.24: retention on the remote copy (REMOTE). Before, the remote folder only grew: the local retention never reached it.
# After the local retention, the remote folder of the database is made equal to the local one: rsync --delete-excluded with
# include filters (archives and their .sha256 only). --max-delete N stops the run (rsync error) instead of deleting more than N
# files. Nothing is done when there is no local archive (an empty local folder would empty the remote one).
retention_distante() {  # retention_distante BASE
    local db="$1" nb_locales journal
    [[ -n "$REMOTE" && "$REMOTE_RETENTION" == "yes" ]] || return 0
    nb_locales=$(archives "$db" | wc -l)
    if (( nb_locales == 0 )); then attn "$db : aucune sauvegarde locale — rétention distante ignorée (elle viderait la copie)"; return 0; fi
    journal=$(mktemp "${TMPDIR:-/var/tmp}/odoo-backup-prune.XXXXXX")
    trace rsync -a --delete --delete-excluded --max-delete="$MAX_REMOTE_DELETE" --filter='P *.age' --filter='P *.age.sha256' --include='*.zip' --include='*.tar.xz' --include='*.sha256' --exclude='*' "$DEST/$db/" "$REMOTE/$db/"
    if run_interruptible rsync -a --delete --delete-excluded --max-delete="$MAX_REMOTE_DELETE" --filter='P *.age' --filter='P *.age.sha256' --include='*.zip' --include='*.tar.xz' --include='*.sha256' --exclude='*' "$DEST/$db/" "$REMOTE/$db/" 2>"$journal"; then
        ok "rétention distante appliquée : $REMOTE/$db ($nb_locales sauvegardes gardées)"
    else
        attn "rétention distante en échec pour $db ($(head -c 200 "$journal")) — copie distante inchangée au-delà de ce qui a été fait ; limite MAX_REMOTE_DELETE=$MAX_REMOTE_DELETE"
        noter failure "rétention distante en échec pour $db"
    fi
    rm -f "$journal"
}

# --- Retention: the most recent of each day (KEEP_DAILY days), ISO week (KEEP_WEEKLY), month (KEEP_MONTHLY) ---
retention() {          # INDEPENDENT retention per format: a manual backup in tar.xz does not delete the zip of the day
    local db="$1" fmt f d j s m garder nj ns nm recent=""
    find "$DEST/$db" -maxdepth 1 -name '.partial-*' -mmin +1440 -exec rm -rf {} + 2>/dev/null || true
    # KEEP_RECENT_DAYS: ALL the backups of the last N days (today included) - without it, with several
    # backups per day, only the last one of each day would be kept and the previous ones deleted at once.
    if (( KEEP_RECENT_DAYS > 0 )); then recent=$(date -d "-$((KEEP_RECENT_DAYS - 1)) days" +%Y-%m-%d); fi
    for fmt in zip tar.xz; do
        local -A vu_j=() vu_s=() vu_m=()
        nj=0; ns=0; nm=0
        while IFS=$'\t' read -r d f; do
            [[ "$f" == *".$fmt" ]] || continue
            j=${d:0:10}; m=${d:0:7}; s=$(date -d "$j" +%G-%V 2>/dev/null) || s="$j"; garder=0
            if [[ -z "${vu_j[$j]:-}" ]]; then vu_j[$j]=1; nj=$((nj + 1)); (( nj <= KEEP_DAILY )) && garder=1; fi
            if [[ -z "${vu_s[$s]:-}" ]]; then vu_s[$s]=1; ns=$((ns + 1)); (( ns <= KEEP_WEEKLY )) && garder=1; fi
            if [[ -z "${vu_m[$m]:-}" ]]; then vu_m[$m]=1; nm=$((nm + 1)); (( nm <= KEEP_MONTHLY )) && garder=1; fi
            if [[ -n "$recent" && ! "$j" < "$recent" ]]; then garder=1; fi
            if (( ! garder )); then rm -f "${DEST:?}/$db/$f" "${DEST:?}/$db/$f.sha256"; echo "  rétention : $f supprimée"; fi
        done < <(archives "$db")
        unset vu_j vu_s vu_m
    done
}
archives() {           # BASE archives: "date<TAB>file", the most recent first (only the names in the program's format)
    find "$DEST/$1" -mindepth 1 -maxdepth 1 -type f -printf '%f\n' 2>/dev/null \
        | sed -nE "s/^(.+)${MOTIF_ARCHIVE}/\\2\t&/p" | sort -r
}

# --- --status -----------------------------------------------------------------------------------------------------------
afficher_statut() {
    local db rc=0 dernier age n
    echo "$(hostname) — sauvegardes dans $DEST (format $FORMAT)"
    afficher_configuration
    if [[ -f "$SYSTEMD_DIR/odoo-backup.service" ]]; then
        local script_timer cfg_timer
        script_timer=$(sed -n 's/^ExecStart=\([^ ]*\).*/\1/p' "$SYSTEMD_DIR/odoo-backup.service")
        cfg_timer=$(sed -n 's/^ExecStart=.* --config \([^ ]*\).*/\1/p' "$SYSTEMD_DIR/odoo-backup.service")
        if [[ -n "$script_timer" && ! -e "$script_timer" ]]; then
            ko "le timer lance $script_timer, qui N'EXISTE PAS — la sauvegarde automatique échoue : $SCRIPT_PATH --install-timer"; rc=1
        fi
        if [[ -n "$cfg_timer" && ! -e "$cfg_timer" ]]; then
            ko "le timer lit --config $cfg_timer, qui N'EXISTE PAS — chaque sauvegarde automatique échoue (avant la 1.5 elle s'exécutait sans REMOTE, en silence) : $SCRIPT_PATH --install-timer"; rc=1
        elif [[ -n "$cfg_timer" ]]; then
            attn "le timer lit seulement --config $cfg_timer, pas la configuration par défaut — relancer : $SCRIPT_PATH --install-timer"
        fi
    fi
    for db in $(bases); do
        dernier=$(archives "$db" | head -1 | cut -f2) || dernier=""
        if [[ -z "$dernier" ]]; then ko "$db : AUCUNE sauvegarde"; rc=1; continue; fi
        age=$(( ($(date +%s) - $(stat -c %Y "$DEST/$db/$dernier")) / 3600 ))
        n=$(archives "$db" | wc -l)
        if (( age > SEUIL_HEURES )); then ko "$db : dernière sauvegarde il y a $age h ($dernier ; seuil $SEUIL_HEURES h pour les heures $TIMER_TIME) — $n conservées"; rc=1
        else ok "$db : dernière sauvegarde il y a $age h ($dernier, $(octets "$(stat -c %s "$DEST/$db/$dernier")")) — $n conservées, $(octets "$(du -sb "$DEST/$db" | cut -f1)") au total"; fi
    done
    local oubliees; oubliees=$(unsaved_databases)
    if [[ -n "$oubliees" ]]; then ko "BASE UTILISÉE PAR ODOO NON SAUVEGARDÉE : $oubliees (absente de DATABASES dans la configuration)"; rc=1; fi
    [[ -r "$STATE_DIR/last-failure" ]] && attn "dernier échec : $(cut -f2- "$STATE_DIR/last-failure" | tr '\t' ' ')"
    if [[ -f "$SYSTEMD_DIR/odoo-backup.timer" ]]; then
        local etat_timer; etat_timer=$(systemctl is-active odoo-backup.timer 2>/dev/null) || true
        local heures_timer; heures_timer=$(sed -n 's/^OnCalendar=\*-\*-\* //p' "$SYSTEMD_DIR/odoo-backup.timer" | sort -u | tr '\n' ' ' | sed 's/ $//')
        echo "  Timer : ${etat_timer:-inconnu}, chaque jour à ${heures_timer// /, }"
        if [[ "$heures_timer" != "$TIMER_TIME" ]]; then
            attn "le timer installé (${heures_timer// /, }) ne correspond pas aux heures configurées (${TIMER_TIME// /, }) — relancer : $SCRIPT_PATH --install-timer"
        fi
    else
        attn "Timer : NON INSTALLÉ — sauvegarde automatique : odoo-backup.sh --install-timer"
    fi
    if [[ -n "$REMOTE" ]]; then
        echo "  Copie hors du serveur : $REMOTE (rétention distante : $REMOTE_RETENTION)"
        if [[ -n "$ENCRYPT_TO" ]]; then ok "copie distante chiffrée (age, ${#CLES_AGE[@]} clé(s))"
        fi
    else attn "Copie hors du serveur : aucune (REMOTE) — une sauvegarde sur le même serveur ne protège pas d'une perte du serveur"; fi
    if [[ -z "$ENCRYPT_TO" ]]; then attn "Chiffrement : ENCRYPT_TO n'est pas défini ; une copie hors du serveur (REMOTE) serait EN CLAIR. Pour la chiffrer :"; procedure_chiffrement; fi
    # 1.24: date and result of the last restoration test (--test-restore)
    if [[ -r "$STATE_DIR/last-restore-test" ]]; then
        local essai_date essai_resultat essai_epoch
        IFS=$'\t' read -r essai_date essai_resultat < "$STATE_DIR/last-restore-test"
        essai_epoch=$(date -d "$essai_date" +%s 2>/dev/null) || essai_epoch=0
        if [[ "$essai_resultat" != "success" ]]; then ko "dernier test de restauration en ÉCHEC ($essai_date) : $SCRIPT_PATH --test-restore"; rc=1
        elif (( $(date +%s) - essai_epoch > 7 * 86400 )); then attn "dernier test de restauration réussi il y a plus de 7 jours ($essai_date) : $SCRIPT_PATH --test-restore"
        else ok "dernier test de restauration réussi ($essai_date)"; fi
    else
        attn "aucun test de restauration enregistré — lancer : $SCRIPT_PATH --test-restore"
    fi
    return "$rc"
}

# --- Restauration d'une archive .zip ou .tar.xz (format d'Odoo) ------------------------------------------------------
# Never overwrite: existing database or non-empty filestore = refusal. Dangerous paths (absolute, "..") = refusal. The
# objects are created under Odoo's PostgreSQL account (db_user: SET ROLE), as during a restoration by Odoo.
restaurer() {          # restore ARCHIVE [TARGET_BASE] [TARGET_FILESTORE_FOLDER] [test] -> 0 if restored
    local archive="$1" cible="${2:-}" fs_cible="${3:-}" essai="${4:-}" tmp role proprio erreurs nb
    [[ -r "$archive" ]] || { ko "archive introuvable : $archive"; return 1; }
    case "$archive" in *.zip|*.tar.xz) ;; *) ko "format non reconnu (attendu : .zip ou .tar.xz) : $archive"; return 1 ;; esac
    if [[ -r "$archive.sha256" ]] && ! (cd "$(dirname "$archive")" && sha256sum -c --quiet -- "$(basename "$archive").sha256"); then
        ko "empreinte SHA-256 incorrecte : archive altérée ($archive)"; return 1
    fi
    tmp=$(mktemp -d "${TMPDIR:-/var/tmp}/odoo-restore-XXXXXX"); chmod 700 "$tmp"
    if [[ "$archive" == *.zip ]]; then
        python3 - "$archive" "$tmp" <<'PY' || { rm -rf "$tmp"; ko "archive ZIP refusée ou illisible : $archive"; return 1; }
import sys, zipfile
with zipfile.ZipFile(sys.argv[1]) as z:
    for m in z.infolist():
        if m.filename.startswith("/") or ".." in m.filename.replace("\\", "/").split("/"):
            sys.exit(f"chemin dangereux dans l'archive : {m.filename}")
    if z.testzip() is not None:
        sys.exit("archive corrompue")
    z.extractall(sys.argv[2])
PY
    else
        if tar -tJf "$archive" 2>/dev/null | grep_q -E '(^/|(^|/)\.\.(/|$))'; then
            rm -rf "$tmp"; ko "archive tar.xz refusée : chemin dangereux (absolu ou « .. »)"; return 1
        fi
        tar -xJf "$archive" -C "$tmp" --no-same-owner || { rm -rf "$tmp"; ko "archive tar.xz illisible : $archive"; return 1; }
    fi
    [[ -r "$tmp/dump.sql" ]] || { rm -rf "$tmp"; ko "dump.sql absent de l'archive : ce n'est pas une sauvegarde d'Odoo"; return 1; }
    [[ -n "$cible" ]] || cible=$(python3 -c 'import json,sys; print(json.load(open(sys.argv[1])).get("db_name",""))' "$tmp/manifest.json" 2>/dev/null) || cible=""
    [[ "$cible" =~ ^[A-Za-z0-9_.-]+$ ]] || { rm -rf "$tmp"; ko "nom de base cible invalide ou absent (« $cible ») : préciser --db NOM"; return 1; }
    if [[ -r "$tmp/manifest.json" && -z "$essai" ]]; then
        echo "  Manifest : $(python3 - "$tmp/manifest.json" 2>/dev/null <<'PY'
import json, sys
m = json.load(open(sys.argv[1]))
print("base d'origine {}, Odoo {}, PostgreSQL {}, {} modules".format(
    m.get("db_name"), m.get("version"), m.get("pg_version"), len(m.get("modules", {}))))
PY
)"
    fi
    if [[ -n "$(pg psql -Atc "SELECT 1 FROM pg_database WHERE datname = '$cible'" 2>/dev/null)" ]]; then
        rm -rf "$tmp"; ko "la base $cible existe déjà — jamais d'écrasement : choisir --db AUTRE_NOM (ou dropdb $cible d'abord)"; return 1
    fi
    if [[ -z "$fs_cible" ]]; then
        local parent; parent=$(dirname "$(filestore_de "$(bases | head -1)")" 2>/dev/null)
        [[ -n "$FILESTORE_DIR" ]] && parent="$FILESTORE_DIR"
        [[ -z "$parent" || "$parent" == "." ]] && { local dd; dd=$(valeur_odoo data_dir); [[ -n "$dd" ]] && parent="$dd/filestore"; }
        [[ -n "$parent" && "$parent" != "." ]] && fs_cible="$parent/$cible"
    fi
    if [[ -d "$tmp/filestore" && -n "$fs_cible" && -d "$fs_cible" && -n "$(ls -A "$fs_cible" 2>/dev/null)" ]]; then
        rm -rf "$tmp"; ko "le filestore $fs_cible existe déjà et n'est pas vide — jamais d'écrasement"; return 1
    fi
    role=$(valeur_odoo db_user); [[ "$role" == "False" ]] && role=""
    [[ -z "$essai" ]] && echo "  Restauration dans la base $cible${role:+ (propriétaire : $role)}…"
    if ! pg createdb ${role:+--owner "$role"} -- "$cible"; then rm -rf "$tmp"; ko "createdb $cible impossible"; return 1; fi
    # 1.29: the dump goes through standard input: the folder stays 0700 (the whole database was readable by every local account)
    pg psql -q -d "$cible" ${role:+-c "SET ROLE \"$role\""} -f - < "$tmp/dump.sql" > /dev/null 2> "$tmp/errors.txt" || true
    # Harmless errors (as during a restoration by Odoo): comment of an extension created by
    # the superuser. Any other error is reported.
    erreurs=$(grep -E 'ERROR:' "$tmp/errors.txt" | grep -vc 'must be owner of extension') || erreurs=0
    nb=$(pg psql -Atc "SELECT count(*) FROM ir_module_module WHERE state = 'installed'" -d "$cible" 2>/dev/null) || nb=""
    if [[ ! "$nb" =~ ^[0-9]+$ || "$nb" -eq 0 ]]; then
        pg dropdb --if-exists -- "$cible" >/dev/null 2>&1 || true
        ko "restauration de $cible en ÉCHEC : $(grep -m3 'ERROR:' "$tmp/errors.txt" | tr '\n' ' ')"; rm -rf "$tmp"; return 1
    fi
    local n_fs=0
    if [[ -d "$tmp/filestore" && -n "$fs_cible" ]]; then
        # 1.30: moved, not copied (same file system, always the case of --test-restore: nothing is written again)
        mkdir -p "$(dirname "$fs_cible")"
        rmdir "$fs_cible" 2>/dev/null || true                         # empty (checked above); a mount point stays: copied into it
        if [[ -e "$fs_cible" ]]; then cp -a "$tmp/filestore/." "$fs_cible/"; else mv -T "$tmp/filestore" "$fs_cible"; fi
        proprio=$(stat -c '%U:%G' "$(dirname "$fs_cible")" 2>/dev/null) || proprio=""
        if [[ -n "$proprio" && "$EUID" -eq 0 ]]; then chown -R "$proprio" "$fs_cible" 2>/dev/null || true; fi
        n_fs=$(find "$fs_cible" -type f | wc -l)
    elif [[ -d "$tmp/filestore" ]]; then
        attn "dossier des filestores introuvable (FILESTORE_DIR, data_dir d'Odoo) : filestore NON restauré"
    fi
    # 1.32: the files that the restored database names must be there. More than half missing: the filestore is not in the archive.
    local attendus=0 absents=0
    read -r attendus absents < <(attachments "$cible" | missing_files "${fs_cible:-/nonexistent}")
    if (( absents * 2 > attendus )); then
        if [[ -n "$essai" ]]; then
            ko "restauration INCOMPLÈTE : $absents pièces jointes manquantes sur $attendus. Le filestore n'est pas dans cette archive : vérifier FILESTORE_DIR, puis refaire une sauvegarde."
            rm -rf "$tmp"; return 1
        fi
        attn "FILESTORE MANQUANT : $absents pièces jointes manquantes sur $attendus (images et documents)"
    elif (( absents > 0 )); then
        attn "$absents pièces jointes manquantes sur $attendus (souvent déjà absentes dans la base d'origine)"
    fi
    rm -rf "$tmp"
    ok "base $cible restaurée — $nb modules installés, $n_fs fichiers de filestore${fs_cible:+ ($fs_cible)}$( (( erreurs > 0 )) && echo " ; $erreurs erreurs SQL à examiner")"
    if [[ -z "$essai" ]]; then
        echo "  Copie d'une base de production : avant de démarrer Odoo dessus, la NEUTRALISER (courriels sortants, tâches"
        echo "  planifiées, connecteurs) : odoo-bin neutralize -c <configuration> -d $cible (Odoo 16 et suivants)."
    fi
}

# --- --test-restore: is the last backup REALLY restorable? ----------------------------------------------------------
test_restauration() {
    local db dernier essai rc=0 fs_essai
    for db in $(bases); do
        dernier=$(archives "$db" | head -1 | cut -f2) || dernier=""
        if [[ -z "$dernier" ]]; then ko "$db : aucune sauvegarde à restaurer"; rc=1; continue; fi
        essai="${db}_restore_test_$$"; fs_essai=$(mktemp -d "${TMPDIR:-/var/tmp}/odoo-restore-test-XXXXXX")
        echo "Essai de restauration de $dernier dans la base temporaire $essai…"
        restaurer "$DEST/$db/$dernier" "$essai" "$fs_essai/$essai" essai || rc=1
        pg dropdb --if-exists -- "$essai" >/dev/null 2>&1 || attn "base temporaire $essai à supprimer à la main (dropdb $essai)"
        rm -rf "$fs_essai"
    done
    return "$rc"
}

# --- Timer systemd ------------------------------------------------------------------------------------------------------
installer_timer() {
    [[ "$EUID" -eq 0 ]] || { echo "ERREUR: root requis pour --install-timer." >&2; exit 1; }
    # Configuration path in the timer ONLY if it was requested (--config): otherwise the program finds its
    # file by itself (/etc/default), and moving this file no longer breaks the timer.
    local CONFIG_ARG="" LIGNES_CALENDRIER="" h
    if (( CONFIG_EXPLICITE )); then CONFIG_ARG=" --config $CONFIG_FILE"; fi
    for h in "${HEURES[@]}"; do LIGNES_CALENDRIER+="${LIGNES_CALENDRIER:+$'\n'}OnCalendar=*-*-* $h"; done   # une ligne par heure
    cat > "$SYSTEMD_DIR/odoo-backup.service" <<EOF
[Unit]
Description=Sauvegarde de la base et du filestore d'Odoo (odoo-backup.sh)
After=postgresql.service

[Service]
Type=oneshot
ExecStart=$SCRIPT_PATH$CONFIG_ARG
Nice=10
IOSchedulingClass=idle
EOF
    cat > "$SYSTEMD_DIR/odoo-backup.timer" <<EOF
[Unit]
Description=Sauvegarde quotidienne d'Odoo

[Timer]
$LIGNES_CALENDRIER
Persistent=true
RandomizedDelaySec=10min

[Install]
WantedBy=timers.target
EOF
    # The configuration file has already been renamed (migration, above): the timer is stopped only AFTERWARDS. "restart" =
    # stop then start, so that the new definition (service, time) applies to an already active timer.
    trace systemctl daemon-reload; systemctl daemon-reload
    trace systemctl enable odoo-backup.timer; systemctl enable odoo-backup.timer
    trace systemctl restart odoo-backup.timer; systemctl restart odoo-backup.timer
    echo "Timer installé (arrêté puis relancé) : ${#HEURES[@]} sauvegardes par jour, à ${TIMER_TIME// /, } (rattrapées au démarrage si le serveur était éteint). État : odoo-backup.sh --status"
}
desinstaller_timer() {
    [[ "$EUID" -eq 0 ]] || { echo "ERREUR: root requis pour --uninstall-timer." >&2; exit 1; }
    systemctl disable --now odoo-backup.timer 2>/dev/null || true
    rm -f "$SYSTEMD_DIR/odoo-backup.timer" "$SYSTEMD_DIR/odoo-backup.service"
    systemctl daemon-reload 2>/dev/null || true
    echo "Timer retiré (les sauvegardes existantes sont conservées dans $DEST)."
}

# --- Principal ----------------------------------------------------------------------------------------------------------
if [[ "$DO_LIST_DB" == "1" ]]; then
    if [[ -z "$(all_databases)" ]]; then ko "aucune base trouvée (DATABASES, db_name d'Odoo ou PostgreSQL injoignable)"; exit 1; fi
    list_databases
    oubliees=$(unsaved_databases)
    if [[ -n "$oubliees" ]]; then attn "BASE UTILISÉE PAR ODOO NON SAUVEGARDÉE : $oubliees (absente de DATABASES dans la configuration)"; fi
    exit 0
fi
if [[ "$DO_STATUS" == "1" ]]; then afficher_statut; exit $?; fi
if [[ "$DO_INSTALL_TIMER" == "1" ]]; then afficher_configuration; installer_timer; exit 0; fi
if [[ "$DO_UNINSTALL_TIMER" == "1" ]]; then desinstaller_timer; exit 0; fi
if [[ "$DO_TEST_RESTORE" == "1" ]]; then
    afficher_configuration
    rc_test=0; test_restauration || rc_test=$?      # 1.32: "set -e" stopped the program here: a failure was never recorded
    # 1.24: the result is kept for --status (a restoration test that is never run is a backup nobody knows is broken)
    if [[ "$DO_DRY_RUN" != "1" ]]; then
        mkdir -p "$STATE_DIR" 2>/dev/null && printf '%s\t%s\n' "$(date '+%Y-%m-%d %H:%M')" "$([[ $rc_test -eq 0 ]] && echo success || echo failure)" > "$STATE_DIR/last-restore-test" 2>/dev/null || true
    fi
    exit "$rc_test"
fi
if [[ "$RESTORE_FILE" == *.age ]]; then afficher_configuration; restaurer_chiffree "$RESTORE_FILE" "$ONLY_DB"; exit $?; fi
if [[ -n "$RESTORE_FILE" ]]; then afficher_configuration; restaurer "$RESTORE_FILE" "$ONLY_DB"; exit $?; fi
if [[ "$DO_DRY_RUN" != "1" && "$EUID" -ne 0 && -n "$PG_USER" && "$(id -un)" != "$PG_USER" ]]; then
    echo "ERREUR: root requis (pg_dump sous le compte $PG_USER)." >&2
    exit 1
fi
afficher_configuration
# The table of databases is shown by --dry-run (and by --list-db): a normal run only prints one line per database.
if [[ -z "$ONLY_DB" && "$DO_DRY_RUN" == "1" ]]; then list_databases || true; fi      # information only: never stops a backup
mapfile -t LISTE < <(bases)
if (( ${#LISTE[@]} == 0 )); then
    ko "aucune base trouvée (DATABASES, db_name d'Odoo ou PostgreSQL injoignable)"
    noter failure "aucune base trouvée"
    exit 1
fi
echecs=0
for db in "${LISTE[@]}"; do
    sauvegarder "$db" || { echecs=$((echecs + 1)); noter failure "sauvegarde de $db en échec"; }
done
# After the backups: recorded as a failure too, so that web-monitor.py and --status report it.
oubliees=$(unsaved_databases)
if [[ -n "$oubliees" ]]; then
    attn "BASE UTILISÉE PAR ODOO NON SAUVEGARDÉE : $oubliees (absente de DATABASES dans la configuration)"
    noter failure "base utilisée par Odoo absente de DATABASES : $oubliees"
fi
if [[ "$DO_DRY_RUN" != "1" ]]; then suggerer_chiffrement; fi
(( echecs == 0 )) || exit 1
