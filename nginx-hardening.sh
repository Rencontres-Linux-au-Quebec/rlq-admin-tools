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
# nginx-hardening.sh - idempotent initial installation: directories (ACME, catch-all log, maintenance page), and firewall (blocks direct external access to Odoo's HTTP/gevent ports, which would bypass ALL
# nginx rules if left open). Safe to rerun several times: each step checks the current state before
# acting, nothing is duplicated. NO DANGER BY DEFAULT: without an explicit --update, it ONLY checks, never changes
# anything. NEVER modifies odoo.conf itself (only a diagnostic and a recommendation): this file has a
# format and comments specific to each installation, too risky to edit blindly.
# format and comments specific to each installation, too risky to edit blindly.
#
# Usage : nginx-hardening.sh [--update] [--check] [--odoo-http-port PORT] [--odoo-gevent-port PORT]
#                              [--odoo-service NOM] [--odoo-conf CHEMIN] [--odoo-conf-paths LISTE] [--timezone ZONE] [--cdn none|cloudflare|akamai] [--workers N] [--cron-threads N] [-v|--verbose] [--version]
#                              [--changelog] [--menu]
#   - (no option)          : CHECK ONLY - changes NOTHING, same behavior as --check. This is the
#                            default behavior since 1.7 (before: applied the changes by
#                            default, which posed a real risk of accidental system changes).
#   - --check              : same as no option - kept for explicit compatibility. This is the mode
#                            qu'utilisent nginx-log-audit.sh et app-health-check.py pour avertir si le setup
#                            initial installation was never done.
#   - --update             : actually runs the installation steps (directories + firewall), writes the
#                            state file. Requires root. This is the former default behavior.
#   - --odoo-http-port     : Odoo's main HTTP port to check (default: http_port/xmlrpc_port of the Odoo
#                            configuration found, otherwise 8069 if the key is absent, otherwise 10000 if no configuration).
#   - --odoo-gevent-port   : gevent/longpolling port (default: gevent_port/longpolling_port of the configuration, otherwise
#                            8072; 10002 if no configuration). These ports drive ufw/iptables (step 5).
#   - --odoo-service NAME  : Odoo systemd unit to audit (steps 6-7). Without this option: auto-detection
#                            among "erplibre.service" and "erplibre_erplibre.service" (same logic as
#                            app-log-check.py).
#   - --odoo-conf PATH     : Odoo configuration file to read (ports, logfile, workers, limits). Without this option:
#                            first existing file of --odoo-conf-paths. If one is found, the server application is
#                            recognized as Odoo and the log (logfile, otherwise systemd journal) is located. Read-only.
#   - --odoo-conf-paths L  : candidate paths (space separated, * patterns allowed). Default: /etc/odoo/odoo-linux_meetup.conf
#                            /opt/odoo/erplibre/config.conf /home/utilisateur/git/erplibre/config.conf /etc/odoo/*.conf.
#                            ODOO_CONF_PATHS key of /etc/default/nginx-hardening.conf or ~/.nginx-hardening.conf.
#   - --cdn NOM            : CDN in front of the sites (none by default, or cloudflare). With cloudflare, nginx takes the visitor's
#                            address from CF-Connecting-IP, ONLY for connections from Cloudflare's published ranges
#                            (nginx/cdn/cloudflare-ips.txt). Without it, fail2ban and the rate limits see the CDN node address.
#   - --timezone ZONE      : server time zone (step 0b; default America/Montreal, asked at the first --update, stored in TIMEZONE;
#                            "none": change nothing).
#   - --mail-host/--mail-port/--mail-security/--mail-user/--mail-from/--mail-to, --mail-setup : mail of the Python and Bash programs (step 0d);
#                            asked ONCE with --update; the password is asked without echo and kept in a separate file (0600).
#   - --log-retention-months N : duree de conservation des journaux visee par l'etape 11 (1 a 24 mois, defaut : 6).
#                            nginx and fail2ban: "rotate" raised to cover at least N months (never lowered).
#                            Journal systemd : MaxRetentionSec=Nmonth ; une valeur deja fixee n'est modifiee que si
#                            l'option est donnee ET qu'elle se trouve dans le fichier de ce script (sinon : signalee).
#   - --workers N          : number of Odoo workers, if not found in odoo.conf (e.g. set on the command
#                            line in run.sh rather than in the config file).
#   - --cron-threads N     : cron threads of Odoo (max_cron_threads) for step 6, if not found in odoo.conf or run.sh (default 2).
#   - -v/--verbose         : shows each system command run (ss, ufw, iptables, systemctl, nginx -T,
#                            curl, cp, chown, fail2ban-client...), prefixed with "+".
#   - --version            : affiche la version et quitte.
#   - --changelog          : affiche CHANGELOG.md (couleur si terminal).
#   - --menu               : menu dialog (texte si dialog est absent) des operations courantes (verification, --update, --rollback, options lues
#                            dans les fichiers de configuration, --changelog). Terminal requis ; les options de la ligne de
#                            commande restent valables et sont transmises a chaque operation du menu.
#
# Must be run as root for --update (chown, firewall, /var/www, /var/log/nginx). Without --update
# (check only, default behavior), no privilege required.

set -euo pipefail
# PATH completed (2.x): under cron, PATH is limited to /usr/bin:/bin - ipset, iptables, nft, fail2ban-client, nginx
# (in /usr/sbin, /sbin) were then not found. Added AT THE END: never hide a command already found.
for _d in /usr/local/sbin /usr/sbin /sbin; do [[ -n "${NGINX_TOOLS_TESTS:-}" ]] && break; case ":$PATH:" in *":$_d:"*) ;; *) PATH="$PATH:$_d" ;; esac; done
# (During the test suite, NGINX_TOOLS_TESTS disables this addition: /usr/sbin/ufw & co would otherwise stay reachable.)
export PATH

# grep_q: equivalent of "grep -q" WITHOUT the SIGPIPE race. "cmd | grep -q pattern" under "set -o pipefail" can
# repondre FAUX alors que le motif est present : grep -q s'arrete a la premiere correspondance et ferme le tube ; si
# cmd still writing, it receives SIGPIPE and pipefail propagates this failure (race observed in test on "ipset list -n").
# grep sans -q lit toute l'entree : l'ecrivain n'est jamais interrompu.
grep_q() { grep "$@" >/dev/null; }

# shellcheck disable=SC2154  # "ec" is set INSIDE the trap text (ec=$?), at execution: shellcheck
#                              ne peut pas le voir, le texte etant entre apostrophes (faux positif).
trap 'ec=$?; echo "" >&2; echo "*** ARRÊT INATTENDU DU SCRIPT (code $ec) À LA LIGNE $LINENO ***" >&2; echo "*** Commande fautive : $BASH_COMMAND" >&2' ERR

# run : execute une commande en l'affichant d'abord si -v/--verbose. Affichage via le descripteur 3 (copie du
# stderr d'origine) : plusieurs appels masquent leur propre stderr ("2>/dev/null"), ce qui ferait disparaitre la
# ligne "+ commande" si elle etait ecrite sur stderr. Fonctionne aussi a l'interieur des $(...).
exec 3>&2
VERBOSE=0
run() {
    if [[ "$VERBOSE" == "1" ]]; then
        printf '+ %s\n' "$*" >&3
    fi
    "$@"
}

# nginx_erreur_test SORTIE (2.149): shows the error lines of a refused "nginx -t" (its output, stderr included), indented, so that the
# cause is in the report. "syntax is ok" and "test is successful" are not errors and are left out. Never an error itself.
nginx_erreur_test() {
    printf '%s\n' "$1" | grep -v 'syntax is ok\|test is successful' | grep . | head -n 8 | sed 's/^/        nginx -t : /' || true
}

readonly SCRIPT_VERSION="2.192.20270101.103756"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; readonly SCRIPT_DIR
SCRIPT_NAME="$(basename "${BASH_SOURCE[0]}" .sh)"; readonly SCRIPT_NAME
# Display language (en or fr): --lang, NGINX_HARDENING_LANG, LANGUAGE of the configuration file, LC_ALL / LANG - apps/_i18n.sh translates the output (nothing changes in French).
if [[ -r "$SCRIPT_DIR/apps/_i18n.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_i18n.sh"
    i18n_relancer nginx-hardening NGINX_HARDENING_LANG "$0" "$@"
    config_fusion_si_demande nginx-hardening "$@"      # --config-merge (apps/_i18n.sh -> apps/_config.py): rewrites the configuration from the new default one, then exits
fi
declare -F tty_ligne >/dev/null || tty_ligne() { :; }   # 1.x: apps/_i18n.sh absent: no terminal preparation
declare -F appliquer_effacements >/dev/null || appliquer_effacements() { printf '%s' "$1"; }   # without apps/_i18n.sh: answer kept as typed
# Changelog dans le sous-repertoire doc/ ; repli sur l'ancien emplacement (a cote du programme) tant que
# l'installation n'a pas ete reorganisee.
CHANGELOG_FILE="$SCRIPT_DIR/CHANGELOG.md"
readonly CHANGELOG_FILE

# Section of this program in CHANGELOG.md (from its "## <file name>" heading to the next "## " heading).
changelog_section() {
    awk -v cle="${BASH_SOURCE[0]##*/}" '/^## /{dans=($0 == "## " cle); if (dans) print; next} dans' "$CHANGELOG_FILE"
}
# migrer_chemin OLD NEW: renaming of the programs in 2.0 - renames a file or directory from the old name
# s'il existe et que le nouveau n'existe PAS encore (jamais d'ecrasement) ; silencieux si rien a faire ou si les
# droits manquent (le programme continue avec le nouveau chemin).
migrer_chemin() {
    local ancien="$1" nouveau="$2"
    if [[ -e "$ancien" && ! -e "$nouveau" ]]; then
        mkdir -p "$(dirname "$nouveau")" 2>/dev/null || true
        if mv "$ancien" "$nouveau" 2>/dev/null; then
            echo "Migration (renommage des programmes, version 2.0) : $ancien → $nouveau" >&2
        fi
    fi
    return 0
}
migrer_chemin "/etc/default/setup-nginx-odoo.conf" "/etc/default/${SCRIPT_NAME}.conf"
readonly STATE_FILE="${NGINX_TOOLS_ETC_DEFAULT:-/etc/default}/${SCRIPT_NAME}.conf"

: "${LC_ALL:=C.UTF-8}"
export LC_ALL

# Common option --color WHEN (apps/_color.sh): COLOR_ON=1 when the colors are written (--color, NO_COLOR, COLOR, then the terminal).
COLOR_ON=0
if [[ -r "$SCRIPT_DIR/apps/_color.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_color.sh"
    color_decide nginx-hardening "$@"
elif [[ -t 1 && -z "${NO_COLOR:-}" ]]; then COLOR_ON=1; fi
if (( COLOR_ON )); then
    C_RED=$'\x1b[1;31m'; C_YELLOW=$'\x1b[1;33m'; C_GREEN=$'\x1b[1;32m'; C_RESET=$'\x1b[0m'
else
    C_RED=""; C_YELLOW=""; C_GREEN=""; C_RESET=""
fi
# Common option --theme N (apps/_theme.sh): the colors above in the theme chosen (--theme, THEME, NGINX_TOOLS_THEME).
if [[ -r "$SCRIPT_DIR/apps/_theme.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_theme.sh"
    theme_appliquer nginx-hardening "$@"
fi

CHECK_ONLY=1
TEST_RULES=0           # --test-rules (2.65): test en lecture seule des règles nginx
MENU=0                 # --menu (2.61): menu interactif, lance apres la lecture des options
# Backups (2.59): one archive (NGINX_HARDENING_ARCHIVE_DIR, separate from the per-file .bak copies) of the nginx and fail2ban configuration before each --update (--rollback restores it).
ARCHIVE_DIR="${NGINX_HARDENING_ARCHIVE_DIR:-/var/backups/nginx-hardening/archives}"
BACKUP_KEEP="${NGINX_HARDENING_BACKUP_KEEP:-20}"
read -r -a BACKUP_ROOTS <<< "${NGINX_HARDENING_BACKUP_ROOTS:-/etc/nginx /etc/fail2ban}"
ROLLBACK=0
REVERT_BASE=0                    # 2.126: --revert-base (retour à la configuration de base, journal apps/_journal.sh)
ROLLBACK_BACKUP=""
ROLLBACK_YES=0                 # --yes: no question for --rollback, --disable-uri, --enable-uri and (2.125) the steps 0f and 9b bis of --update
DNS_RAFRAICHIR=0            # --dns-refresh: resolve the DNS names of the white list; full --update only if an address changed (cron every 15 min)
DISABLE_URI_LIST=()     # --disable-uri CHEMIN (repeatable): refused with 404 in the Odoo site, every language
ENABLE_URI_LIST=()      # --enable-uri CHEMIN (repeatable): the refusal is removed
IPV6_ACTION=""          # 2.135: --disable-ipv6 or --enable-ipv6 (system-wide IPv6, see ipv6_appliquer)
NFS_ACTION=""           # 2.137: --disable-nfs or --enable-nfs (rpcbind, see nfs_appliquer)
IPV6FW_ACTION=""        # 2.138: --ipv6-drop or --ipv6-accept (ip6tables, see ipv6fw_appliquer)
ODOO_HTTP_PORT=""      # empty: read from the Odoo configuration ("configuration" step), otherwise 10000 / 10002
ODOO_GEVENT_PORT=""
ODOO_CONF_PATHS="${ODOO_CONF_PATHS:-}"
CDN="${CDN:-none}"       # --cdn none|cloudflare|akamai (step 12c: cdn-realip.conf)
CDN_A_ENREGISTRER=""     # 2.73: --cdn given on the command line (none|cloudflare) -> written as CDN= in the state file
ODOO_SERVICE=""
BADREQUESTS_GATE=0   # 2.130: --badrequests-gate (opt-in)
ODOO_LIST_DB_OFF=0  # 2.130: --odoo-list-db-off (opt-in)
TIMEZONE=""            # empty: default below (asked the first time); "none": change nothing
TIMEZONE_DEFAUT="America/Montreal"
MAIL_HOST=""; MAIL_PORT=""; MAIL_SECURITY=""; MAIL_USER=""; MAIL_FROM=""; MAIL_TO=""   # programs' mail (step 0d): empty = read from the common file, otherwise asked
MAIL_SETUP=0           # --mail-setup: ask the mail configuration again even if it exists
RENAME_FROM=""; RENAME_TO=""   # --rename-from / --rename-to: public DNS name change (step 0e); empty: nothing to do
APP_FORCE=""
ODOO_CONF=""
ODOO_WORKERS_OVERRIDE=""
JOURNAL_PERSISTENT=1      # 2.83: 1 = journal systemd kept on disk (Storage=persistent) by --update; 0 (JOURNAL_PERSISTENT=no) = left as it is
PG_LOGGING=1              # 2.83: 1 = slow queries, lock waits, autovacuum and temporary files in the PostgreSQL log (step 17); no = step skipped
PG_SLOW_MS="2000"         # 2.83: log_min_duration_statement written by step 17 (milliseconds)
ODOO_REPORT_URL=1         # 2.113: step 17b, system parameter report.url = http://127.0.0.1:HTTP_PORT (PDF reports without going out through nginx); 0 = never changed
ODOO_PRELOAD_STATICS=0    # 2.116: step 17c, server-wide module rlq_preload_statics (odoo-addons/): static folders listed once, before the workers start; 1 = enable
ODOO_TRIM_ADDONS_PATH=0   # 2.116: step 17c, addons_path reduced to the folders that hold an installed module (copy .bak-DATE before); 1 = apply
ODOO_TMPDIR_RAM=1         # 2.113: step 17b, temporary files of Odoo (TMPDIR) in /run/odoo-tmp, in memory (systemd drop-in); 0 = never changed
PG_TUNING=1               # 2.91: step 17, memory and checkpoints of PostgreSQL raised for the memory of the server (less disk); 0 = never changed
ACCESS_LOG_BUFFER="64k"   # 2.109: buffer= and flush= added by --update to the access_log of the sites (fewer small writes on SATA disks); off = never changed
ACCESS_LOG_FLUSH="10s"
WORKER_CONNECTIONS="2048" # 2.89: worker_connections of nginx set by --update on an Odoo server (step 4; each websocket of the live chat takes 2 connections); 0 = never changed
ODOO_CRON_OVERRIDE=""     # 2.82: --cron-threads N (MAX_CRON_THREADS): cron threads of Odoo for step 6 (default: max_cron_threads of odoo.conf or run.sh, otherwise 2)
# Initialized here: set by steps specific to Odoo (4 and 9), but read by the final summary - same
# for BigBlueButton, for which these steps are "not applicable" (otherwise: "unbound variable" at the end of execution).
PORT_EXPOSED=0
NEED_FAIL2BAN_RESTART=0
F2B_INSTALLED_JAILS=()
LOG_RETENTION_MONTHS=6
RETENTION_EXPLICITE=0
# Configuration file (/etc/default/nginx-hardening.conf THEN ~/.nginx-hardening.conf; -c/--config FILE: this file only): default values of the options.
# /etc/default/nginx-hardening.conf ALSO serves as the state file (SETUP_* lines, rewritten by --update): the other lines are kept there.
if declare -F config_lire >/dev/null; then
    config_lire nginx-hardening "$@"
    config_defaut CDN CDN --cdn texte
    config_defaut APP_FORCE APP --app texte
    config_defaut LOG_RETENTION_MONTHS LOG_RETENTION_MONTHS --log-retention-months nombre
    config_defaut MAIL_FROM MAIL_FROM --mail-from texte
    config_defaut MAIL_HOST MAIL_HOST --mail-host texte
    config_defaut MAIL_PORT MAIL_PORT --mail-port nombre
    config_defaut MAIL_SECURITY MAIL_SECURITY --mail-security texte
    config_defaut MAIL_SETUP MAIL_SETUP --mail-setup booleen
    config_defaut MAIL_TO MAIL_TO --mail-to texte
    config_defaut MAIL_USER MAIL_USER --mail-user texte
    config_defaut ODOO_CONF ODOO_CONF --odoo-conf texte
    config_defaut ODOO_CONF_PATHS ODOO_CONF_PATHS --odoo-conf-paths texte
    config_defaut ODOO_GEVENT_PORT ODOO_GEVENT_PORT --odoo-gevent-port nombre
    config_defaut ODOO_HTTP_PORT ODOO_HTTP_PORT --odoo-http-port nombre
    config_defaut ODOO_SERVICE ODOO_SERVICE --odoo-service texte
    config_defaut RENAME_FROM RENAME_FROM --rename-from texte
    config_defaut RENAME_TO RENAME_TO --rename-to texte
    config_defaut TIMEZONE TIMEZONE --timezone texte
    config_defaut VERBOSE VERBOSE --verbose booleen
    config_defaut ODOO_WORKERS_OVERRIDE WORKERS --workers nombre
    config_defaut ODOO_CRON_OVERRIDE MAX_CRON_THREADS --cron-threads nombre
    config_defaut JOURNAL_PERSISTENT JOURNAL_PERSISTENT JOURNAL_PERSISTENT booleen
    config_defaut PG_LOGGING PG_LOGGING PG_LOGGING booleen
    config_defaut PG_SLOW_MS PG_SLOW_MS PG_SLOW_MS nombre
    config_defaut WORKER_CONNECTIONS WORKER_CONNECTIONS WORKER_CONNECTIONS nombre
    config_defaut ACCESS_LOG_BUFFER ACCESS_LOG_BUFFER ACCESS_LOG_BUFFER texte
    config_defaut ACCESS_LOG_FLUSH ACCESS_LOG_FLUSH ACCESS_LOG_FLUSH texte
    config_defaut PG_TUNING PG_TUNING PG_TUNING booleen
    config_defaut ODOO_REPORT_URL ODOO_REPORT_URL ODOO_REPORT_URL booleen
    config_defaut ODOO_TMPDIR_RAM ODOO_TMPDIR_RAM ODOO_TMPDIR_RAM booleen
    config_defaut ODOO_PRELOAD_STATICS ODOO_PRELOAD_STATICS --odoo-preload-statics booleen
    config_defaut ODOO_TRIM_ADDONS_PATH ODOO_TRIM_ADDONS_PATH --odoo-trim-addons-path booleen
    config_defaut BADREQUESTS_GATE BADREQUESTS_GATE --badrequests-gate booleen
    config_defaut ODOO_LIST_DB_OFF ODOO_LIST_DB_OFF --odoo-list-db-off booleen
fi

export ODOO_CONF_PATHS   # read by apps/_odoo_conf.sh (empty: ODOO_CONF_PATHS lines of the configuration files, then default list)

# --report-err: error report to copy-paste at the end of execution (program, version, server, failures...) - apps/_rapport.sh
if [[ -r "$SCRIPT_DIR/apps/_rapport.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_rapport.sh"
    rapport_si_demande "$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")" "$SCRIPT_VERSION" "$SCRIPT_DIR" "$@"
fi
# First line of EVERY execution, even with --help: the name and version of the program (--version displays it itself).
case " $* " in *" --version "*) ;; *) echo "nginx-hardening.sh v$SCRIPT_VERSION" ;; esac
if declare -F config_afficher >/dev/null; then
    case " $* " in *" --version "*|*" --changelog "*) ;; *) config_afficher ;; esac
fi
# Address lists (white list and places): /etc/default/nginx-tools-*.conf, never shipped in the archives - common reader apps/_listes.sh.
# shellcheck source=/dev/null
[[ -r "$SCRIPT_DIR/apps/_listes.sh" ]] && . "$SCRIPT_DIR/apps/_listes.sh"
# Journal des fichiers installés (2.126) : base de --revert-base.
# shellcheck source=/dev/null  # library shipped next to the program
[[ -r "$SCRIPT_DIR/apps/_journal.sh" ]] && . "$SCRIPT_DIR/apps/_journal.sh"
# Corrections opt-in (2.130) : --badrequests-gate, --odoo-list-db-off.
# shellcheck source=/dev/null  # library shipped next to the program
[[ -r "$SCRIPT_DIR/apps/_correctifs.sh" ]] && . "$SCRIPT_DIR/apps/_correctifs.sh"

ARGS_INITIAUX=("$@")   # options recues (2.61) : le menu (--menu) relance ce programme avec les memes options
# An option without its value is refused here, with a message (apps/_options.sh).
if [[ -r "$SCRIPT_DIR/apps/_options.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_options.sh"
    options_values_check --app --backup -c --cdn --color --config --cron-threads --disable-uri --enable-uri --lang --log-retention-months --mail-from \
        --mail-host --mail-port --mail-security --mail-to --mail-user --odoo-conf --odoo-conf-paths --odoo-gevent-port --odoo-http-port \
        --odoo-service --rename-from --rename-to --theme --timezone --workers :: "$@"
fi
while [[ $# -gt 0 ]]; do
    case "$1" in
        -v|--verbose) VERBOSE=1; shift ;;
        --check) CHECK_ONLY=1; shift ;;   # behavior by default now - kept for explicit compatibility
        --update) CHECK_ONLY=0; shift ;;  # applique reellement les changements (anciennement le defaut)
        --backup) ROLLBACK_BACKUP="${2:-}"; shift 2 ;;
        --revert-base) REVERT_BASE=1; shift ;;
        --rollback) ROLLBACK=1; shift ;;
        --disable-ipv6) [[ -n "$IPV6_ACTION" && "$IPV6_ACTION" != disable ]] && { echo "ERREUR: --disable-ipv6 et --enable-ipv6 sont incompatibles." >&2; exit 1; }; IPV6_ACTION=disable; shift ;;
        --disable-nfs) [[ -n "$NFS_ACTION" && "$NFS_ACTION" != disable ]] && { echo "ERREUR: --disable-nfs et --enable-nfs sont incompatibles." >&2; exit 1; }; NFS_ACTION=disable; shift ;;
        --disable-uri) DISABLE_URI_LIST+=("${2:-}"); shift 2 ;;
        --dns-refresh) DNS_RAFRAICHIR=1; shift ;;
        --enable-ipv6) [[ -n "$IPV6_ACTION" && "$IPV6_ACTION" != enable ]] && { echo "ERREUR: --disable-ipv6 et --enable-ipv6 sont incompatibles." >&2; exit 1; }; IPV6_ACTION=enable; shift ;;
        --enable-nfs) [[ -n "$NFS_ACTION" && "$NFS_ACTION" != enable ]] && { echo "ERREUR: --disable-nfs et --enable-nfs sont incompatibles." >&2; exit 1; }; NFS_ACTION=enable; shift ;;
        --ipv6-drop) [[ -n "$IPV6FW_ACTION" && "$IPV6FW_ACTION" != drop ]] && { echo "ERREUR: --ipv6-drop et --ipv6-accept sont incompatibles." >&2; exit 1; }; IPV6FW_ACTION=drop; shift ;;
        --ipv6-accept) [[ -n "$IPV6FW_ACTION" && "$IPV6FW_ACTION" != accept ]] && { echo "ERREUR: --ipv6-drop et --ipv6-accept sont incompatibles." >&2; exit 1; }; IPV6FW_ACTION=accept; shift ;;
        --enable-uri) ENABLE_URI_LIST+=("${2:-}"); shift 2 ;;
        --yes) ROLLBACK_YES=1; shift ;;
        --app) APP_FORCE="${2:-}"; shift 2 ;;
        --app=*) APP_FORCE="${1#--app=}"; shift ;;
        --mail-from) MAIL_FROM="${2:-}"; shift 2 ;;
        --mail-host) MAIL_HOST="${2:-}"; shift 2 ;;
        --mail-port) MAIL_PORT="${2:-}"; shift 2 ;;
        --mail-security) MAIL_SECURITY="${2:-}"; shift 2 ;;
        --mail-setup) MAIL_SETUP=1; shift ;;
        --mail-to) MAIL_TO="${2:-}"; shift 2 ;;
        --mail-user) MAIL_USER="${2:-}"; shift 2 ;;
        --menu) MENU=1; shift ;;
        --test-rules) TEST_RULES=1; shift ;;
        --odoo-http-port) ODOO_HTTP_PORT="${2:-}"; shift 2 ;;
        --odoo-gevent-port) ODOO_GEVENT_PORT="${2:-}"; shift 2 ;;
        --odoo-service) ODOO_SERVICE="${2:-}"; shift 2 ;;
        --rename-from) RENAME_FROM="${2:-}"; shift 2 ;;
        --rename-to) RENAME_TO="${2:-}"; shift 2 ;;
        --timezone) TIMEZONE="${2:-}"; shift 2 ;;
        --cdn) CDN="${2:-}"
               CDN_A_ENREGISTRER=""
               if [[ "$CDN" == none || "$CDN" == cloudflare ]]; then CDN_A_ENREGISTRER="$CDN"; fi
               shift 2 ;;
        --odoo-conf) ODOO_CONF="${2:-}"; shift 2 ;;
        --odoo-preload-statics) ODOO_PRELOAD_STATICS=1; shift ;;
        --odoo-trim-addons-path) ODOO_TRIM_ADDONS_PATH=1; shift ;;
        --badrequests-gate) BADREQUESTS_GATE=1; shift ;;
        --odoo-list-db-off) ODOO_LIST_DB_OFF=1; shift ;;
        --odoo-conf-paths) ODOO_CONF_PATHS="${2:-}"; shift 2 ;;
        --workers) ODOO_WORKERS_OVERRIDE="${2:-}"; shift 2 ;;
        --cron-threads) ODOO_CRON_OVERRIDE="${2:-}"; shift 2 ;;
        --log-retention-months) LOG_RETENTION_MONTHS="${2:-}"; RETENTION_EXPLICITE=1; shift 2 ;;
        --version)
            echo "nginx-hardening.sh v$SCRIPT_VERSION"
            exit 0
            ;;
        --changelog)
            if [[ ! -r "$CHANGELOG_FILE" ]]; then
                echo "Changelog introuvable : $CHANGELOG_FILE" >&2
                exit 1
            fi
            if (( COLOR_ON )); then
                changelog_section | sed -E "s/^(### [0-9]+\.[0-9]+\.[0-9]{8}\.[0-9]{6}.*)$/$(printf '\x1b[1;36m')\1$(printf '\x1b[0m')/" | (trap '' PIPE; less -R 2>/dev/null || cat) || true  # lecteur ferme plus tot (| head) : SIGPIPE attendu, pas une erreur
            else
                changelog_section || true  # lecteur ferme plus tot (| head) : SIGPIPE attendu, pas une erreur
            fi
            exit 0
            ;;
        -h|--help)
            cat <<'AIDE'
Usage : nginx-hardening.sh [OPTION]...
Setup initial et audit du serveur (nginx, pare-feu, Odoo, fail2ban, journaux, courriel). Par défaut (sans --update) :
vérification seule, rien n'est modifié.

Options (par ordre alphabétique) :
  --anonymize                  anonymise ce qui est affiché (adresses IP, courriels, identifiants, jetons) par des pseudonymes stables ; clé ANONYMIZE
  --app NAME                   application derrière nginx (profil apps/NAME.conf : odoo, bbb…) ; détectée par défaut
  --backup NAME                avec --rollback : sauvegarde à restaurer (défaut : la plus récente ; liste : ls /var/backups/nginx-hardening/archives)
  --badrequests-gate           avec --update : la jail nginx-badrequests bannit par nginx-log-audit.sh (action nginx-gate-ban), jamais directement (copie .bak avant, contrôle fail2ban) ; clé BADREQUESTS_GATE
  --cdn NOM                    CDN devant les sites : none (défaut), cloudflare (CF-Connecting-IP) ou akamai (True-Client-IP, plages dans nginx/cdn/akamai-ips.txt)
  --changelog                  affiche le journal des modifications
  --check                      vérification seule (comportement par défaut)
  --color WHEN                 couleurs : auto = sur un terminal seulement (défaut) ; always = aussi dans un tube ou un fichier (--color always | less -R) ; never = aucune (clé COLOR)
  -c, --config FILE            fichier de configuration à lire SEUL (défaut : /etc/default/nginx-hardening.conf puis ~/.nginx-hardening.conf)
  --config-merge               réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut en gardant ses valeurs (copie FICHIER.bak-AAAAMMJJ-HHMMSS), puis quitte
  --cron-threads N             tâches planifiées d'Odoo (max_cron_threads) pour la suggestion de limites mémoire de l'étape 6 (défaut : odoo.conf ou run.sh, sinon 2)
  --disable-ipv6               désactive IPv6 (sysctl, ufw IPV6=no, écoutes [::] de nginx retirées) selon l'application ; refusé si IPv6 est utilisé ; avec --update ; --yes sans question
  --disable-nfs                arrête rpcbind (seul NFS en a besoin) ; refusé si un montage NFS est actif ; avec --update ; --yes sans question
  --disable-uri CHEMIN         refuse (404) ce chemin dans le site Odoo, toutes les langues (ex. /shop) : fichier snippets/uri-desactivees.conf ; répétable
  --dns-refresh                résout les noms DNS de la liste blanche (adresses dynamiques) ; --update seulement si une adresse a changé (cron toutes les 15 min)
  --enable-ipv6                réactive IPv6 (annule --disable-ipv6 : sysctl, ufw IPV6=yes, fichiers nginx restaurés) ; avec --update ; --yes sans question
  --enable-nfs                 remet rpcbind en service (annule --disable-nfs) ; avec --update ; --yes sans question
  --enable-uri CHEMIN          rétablit un chemin refusé par --disable-uri ; répétable
  -h, --help                   affiche cette aide et quitte
  --ipv6-accept               ouvre à nouveau le trafic IPv6 entrant (annule --ipv6-drop) ; avec --update ; --yes sans question
  --ipv6-drop                  bloque le trafic IPv6 entrant de l extérieur (lo reste ouvert, fragments IPv6 rejetés avant conntrack) ; refusé si une session SSH IPv6 est ouverte ; avec --update ; --yes sans question
  --lang LANG                  langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --log-retention-months N     durée de conservation des journaux visée par l'étape 11 (1 à 24 mois, défaut : 6)
  --mail-from ADDRESS          expéditeur des courriels de la suite (défaut : l'identifiant du relais)
  --mail-host HOST             relais SMTP des courriels des programmes Python et Bash (étape 0d ; demandé la première fois avec --update)
  --mail-port PORT             port du relais SMTP (défaut : 587)
  --mail-security MODE         chiffrement : starttls (défaut), ssl ou none
  --mail-setup                 redemander la configuration du courriel (avec --update)
  --mail-to ADDRESS            destinataire des courriels de la suite (alertes, rapports)
  --mail-user NAME             identifiant du relais SMTP (le mot de passe est demandé, jamais passé en option)
  --menu                       menu interactif des opérations courantes (dialog si installé ; terminal requis)
  --odoo-conf FILE            configuration d'Odoo (défaut : premier fichier trouvé parmi --odoo-conf-paths)
  --odoo-conf-paths LIST       chemins (espaces ; motifs * permis) où chercher la configuration d'Odoo (défaut : /etc/odoo/odoo-linux_meetup.conf
                               /opt/odoo/erplibre/config.conf /home/utilisateur/git/erplibre/config.conf /etc/odoo/*.conf…)
  --odoo-gevent-port PORT      port gevent (websocket) d'Odoo à vérifier (défaut : celui de la configuration d'Odoo)
  --odoo-http-port PORT        port HTTP d'Odoo à vérifier (défaut : celui de la configuration d'Odoo)
  --odoo-list-db-off           avec --update : list_db = False dans la configuration d'Odoo (copie .bak avant, contrôle de lecture) ; redémarrer Odoo ensuite ; clé ODOO_LIST_DB_OFF
  --odoo-preload-statics       avec --update : le processus principal d'Odoo dresse une fois la liste des dossiers static avant ses workers (module rlq_preload_statics) ; clé ODOO_PRELOAD_STATICS
  --odoo-service NAME         unité systemd d'Odoo (défaut : détectée)
  --odoo-trim-addons-path      avec --update : addons_path réduit aux dossiers qui contiennent un module installé (copie .bak avant) ; clé ODOO_TRIM_ADDONS_PATH
  --rename-from NAME           ancien nom DNS public à remplacer dans nginx (étape 0e ; avec --rename-to et --update)
  --rename-to NAME             nouveau nom DNS public : nginx et certificat Let's Encrypt sont refaits pour ce nom (sans --rename-from, l'ancien nom est cherché dans nginx)
  --report-err                 afficher à la fin un rapport d'erreurs à copier-coller (programme, version, serveur,
                               échecs, avertissements) ; désactive couleurs et questions interactives
  --revert-base                retire les fichiers installés par ce programme (journal) et remet leurs copies ; sur YunoHost, relance « yunohost tools regen-conf nginx » ; confirmation, sauf --yes
  --rollback                   restaure la sauvegarde la plus récente (ou --backup NAME) de la configuration nginx et fail2ban, après confirmation
  --test-rules                 teste les règles nginx par des requêtes curl (lecture seule) : refus attendus et pages servies, sortie 1 si un cas échoue
  --theme N                    thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (THEME dans la configuration)
  --timezone ZONE              fuseau horaire du serveur (défaut : America/Montreal, demandé la première fois ; none = ne pas toucher)
  --update                     installer ou mettre à jour ce qui manque (sauvegarde des fichiers modifiés)
  -v, --verbose                affiche chaque commande lancée
  --version                    affiche la version et quitte
  --workers N                  nombre de workers pour la suggestion de limites mémoire (étape 6)
  --yes                        avec --rollback, --disable-uri, --enable-uri ou --update : appliquer sans question (--update : configuration nginx générique, étape 0f, et filtre nginx-sqli, étape 9b bis ; sauvegarde et retour en arrière si nginx -t ou fail2ban refusent)
AIDE
            exit 0
            ;;
        -c|--config) shift 2 ;;                # lus avant (apps/_i18n.sh : config_lire)
        --config=*) shift ;;
        --lang) shift 2 ;;                     # handled earlier (apps/_i18n.sh: i18n_relancer)
        --lang=*) shift ;;
        --report-err) shift ;;                 # handled earlier (apps/_rapport.sh); accepted here with --help, --version...
        --color) shift 2 ;;                         # read before (apps/_color.sh)
        --color=*) shift ;;
        --theme) shift 2 ;;                         # read before (apps/_theme.sh)
        --theme=*) shift ;;
        *) echo "Argument inconnu: $1" >&2; exit 1 ;;
    esac
done
# Missing software (rule of 2026-12-09, apps/_requis.sh): checked at startup, installed after a question (root, terminal);
# without a terminal or without root, one line with the command, at most once a day. The program goes on in every case.
if [[ -r "$SCRIPT_DIR/apps/_requis.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_requis.sh"
    requis_verifier "$SCRIPT_NAME.sh" "curl:curl:essai des règles (--test-rules) et vérifications HTTP|trial of the rules (--test-rules) and HTTP checks" "openssl:openssl:certificats TLS|TLS certificates"
fi

# --disable-uri / --enable-uri: a path only (starts with /, letters, digits, _ . / -); "/" alone would refuse the whole site.
for u in ${DISABLE_URI_LIST[@]+"${DISABLE_URI_LIST[@]}"} ${ENABLE_URI_LIST[@]+"${ENABLE_URI_LIST[@]}"}; do
    if [[ ! "$u" =~ ^/[A-Za-z0-9_./-]+$ ]] || [[ "$u" == *..* ]]; then
        echo "ERREUR: chemin invalide « $u » : il commence par / et ne contient que lettres, chiffres, _ . / - (ex. /shop)." >&2
        exit 1
    fi
done

# --- Menu interactif (2.61, --menu ; dialog depuis 2.62) : les operations courantes sans retenir les options. Chaque choix relance CE
# programme avec les options recues sur la ligne de commande (sans --menu) plus l'operation choisie : une seule logique, celle des options.
# MENU_UI : "dialog" (menu graphique, si la commande dialog est installee et qu'un terminal est disponible) ou "texte" (repli).
MENU_UI=""
DIALOG_BIN="dialog"

dialog_run() {    # dialog_run VAR ARGS... : lance dialog ; la reponse va dans VAR (fichier --output-fd, comme odoo-sql-maint)
    local __var="$1" reponse rc=0
    shift
    reponse="$(mktemp)" || return 1
    "$DIALOG_BIN" --output-fd 3 "$@" 3>"$reponse" || rc=$?
    printf -v "$__var" '%s' "$(cat -- "$reponse")"
    rm -f -- "$reponse"
    return "$rc"
}

menu_confirmer() {    # menu_confirmer QUESTION : 0 si la réponse est oui (o, oui, y, yes), 1 sinon
    local rep="" rc=0
    if [[ "$MENU_UI" == "dialog" ]]; then
        "$DIALOG_BIN" --title "nginx-hardening.sh" --yesno "$1" 8 72 || rc=$?
        return "$rc"
    fi
    tty_ligne; read -e -r -p "$1 [o/N] " rep || return 1
    case "${rep,,}" in o|oui|y|yes) return 0 ;; esac
    return 1
}

menu_lancer() {       # menu_lancer OPERATION... : relance ce programme avec les options de la ligne de commande et l'opération, puis affiche le code de retour
    local -a args=()
    local a rc=0
    for a in ${ARGS_INITIAUX[@]+"${ARGS_INITIAUX[@]}"}; do
        [[ "$a" == "--menu" ]] || args+=("$a")
    done
    args+=("$@")
    echo
    bash "$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")" ${args[@]+"${args[@]}"} || rc=$?
    echo
    if (( rc == 0 )); then echo "${C_GREEN}Terminé${C_RESET} (code 0)."; else echo "${C_RED}Code de retour : $rc${C_RESET}"; fi
}

menu_config_voir() { # les fichiers de configuration lus et les options par défaut qu'ils donnent (apps/_i18n.sh : config_lire)
    local f p
    if ! declare -F config_lire >/dev/null; then
        echo "${C_YELLOW}[ATTN]${C_RESET} module de configuration (apps/_i18n.sh) absent : aucune option lue."
        return 0
    fi
    echo
    echo "Fichiers de configuration lus (le dernier l'emporte) :"
    if [[ -n "$CFG_EXPLICITE" ]]; then
        echo "  $CFG_EXPLICITE (demandé par -c/--config : aucun autre fichier n'est lu)"
    elif (( ${#CFG_FICHIERS[@]} == 0 )); then
        echo "  aucun (valeurs par défaut du programme)"
    else
        for f in "${CFG_FICHIERS[@]}"; do echo "  $f (modifié le $(config_date_modif "$f"))"; done
    fi
    echo
    echo "Options par défaut lues dans ces fichiers (la ligne de commande les remplace) :"
    if (( ${#CFG_OPTIONS[@]} == 0 )); then
        echo "  aucune"
    else
        for p in "${CFG_OPTIONS[@]}"; do echo "  ${C_GREEN}${p%% *}${C_RESET} ${p#* }"; done
    fi
    for p in ${CFG_PROBLEMES[@]+"${CFG_PROBLEMES[@]}"}; do echo "  ${C_YELLOW}[ATTN]${C_RESET} valeur ignorée : $p"; done
    for p in ${CFG_FRANCAIS[@]+"${CFG_FRANCAIS[@]}"}; do echo "  ${C_YELLOW}[ATTN]${C_RESET} valeur en français, écrire l'anglais : $p"; done
}

menu_config_fenetre() {   # option 4 en dialog : les mêmes informations, dans une fenêtre de texte (sans codes de couleur)
    local f
    f="$(mktemp)" || return 1
    menu_config_voir | sed -E 's/\x1b\[[0-9;]*m//g' > "$f"
    "$DIALOG_BIN" --title "Options lues dans les fichiers de configuration" --textbox "$f" 22 100 || true
    rm -f -- "$f"
}

menu_action() {       # menu_action CHOIX : lance l'opération (1 à 5) ; root et confirmation sont vérifiés ici ; retour 1 si choix inconnu
    case "$1" in
        1) menu_lancer --check ;;
        2)
            if [[ "$EUID" -ne 0 ]]; then
                echo "${C_RED}ERREUR${C_RESET}: --update demande root (relancer avec sudo $(basename "$0") --menu)." >&2
            elif menu_confirmer "Appliquer maintenant les changements (sauvegarde automatique avant) ?"; then
                menu_lancer --update
            else
                echo "Annulé : rien n'est modifié."
            fi ;;
        3)
            if [[ "$EUID" -ne 0 ]]; then
                echo "${C_RED}ERREUR${C_RESET}: --rollback demande root (relancer avec sudo $(basename "$0") --menu)." >&2
            else
                menu_lancer --rollback
            fi ;;
        4)
            if [[ "$MENU_UI" == "dialog" ]]; then menu_config_fenetre; else menu_config_voir; fi ;;
        5) menu_lancer --changelog ;;
        *) return 1 ;;
    esac
}

menu_dialog() {       # menu graphique (dialog) : une fenêtre de choix, puis l'opération dans le terminal
    local choix=""
    while true; do
        dialog_run choix --title "nginx-hardening.sh v$SCRIPT_VERSION" \
            --menu "Choisissez une opération (les options de la ligne de commande sont reprises) :" 16 76 6 \
            1 "Vérifier le setup (--check) : rien n'est modifié" \
            2 "Appliquer les changements (--update) : root, confirmation" \
            3 "Restaurer la sauvegarde la plus récente (--rollback)" \
            4 "Voir les options par défaut lues dans les fichiers de configuration" \
            5 "Voir le journal des modifications (--changelog)" \
            q "Quitter" || break
        [[ "$choix" == "q" ]] && break
        menu_action "$choix" || true
        if [[ "$choix" != "4" ]]; then
            tty_ligne; read -e -r -p "Entrée pour revenir au menu..." _ || break
        fi
    done
}

menu_texte() {        # menu en mode texte (repli, quand dialog n'est pas installé)
    local choix=""
    while true; do
        echo
        echo "=============================================================="
        echo " MENU nginx-hardening.sh v$SCRIPT_VERSION"
        echo "=============================================================="
        echo "  ${C_GREEN}1${C_RESET}  Vérifier le setup (${C_GREEN}--check${C_RESET}) : rien n'est modifié"
        echo "  ${C_GREEN}2${C_RESET}  Appliquer les changements (${C_GREEN}--update${C_RESET}) : root et confirmation requis"
        echo "  ${C_GREEN}3${C_RESET}  Restaurer la sauvegarde la plus récente (${C_GREEN}--rollback${C_RESET}) : root, confirmation"
        echo "  ${C_GREEN}4${C_RESET}  Voir les options par défaut lues dans les fichiers de configuration"
        echo "  ${C_GREEN}5${C_RESET}  Voir le journal des modifications (${C_GREEN}--changelog${C_RESET})"
        echo "  ${C_GREEN}q${C_RESET}  Quitter"
        echo
        tty_ligne; read -e -r -p "Votre choix : " choix || { echo; break; }
        case "$choix" in
            q|Q) break ;;
            *) menu_action "$choix" || echo "Choix inconnu : « $choix »." ;;
        esac
        tty_ligne; read -e -r -p "Entrée pour revenir au menu..." _ || break
    done
}

menu_principal() {    # --menu : dialog si disponible (et un terminal), sinon le menu texte ; terminal requis
    if [[ ! -t 0 || ! -t 2 ]]; then
        echo "ERREUR: --menu demande un terminal (entrée et sortie interactives)." >&2
        exit 1
    fi
    if command -v "$DIALOG_BIN" >/dev/null 2>&1 && { : >/dev/tty; } 2>/dev/null; then
        MENU_UI="dialog"
        menu_dialog
    else
        MENU_UI="texte"
        if ! command -v "$DIALOG_BIN" >/dev/null 2>&1; then
            echo "${C_YELLOW}[ATTN]${C_RESET} commande dialog absente : menu en mode texte (sudo $(requis_commande dialog) pour le menu graphique)." >&2
        fi
        menu_texte
    fi
    exit 0
}

# --menu (2.61) : menu interactif, avant toute modification (le verrou et les droits sont verifies par l'operation choisie)
if [[ "$MENU" == "1" ]]; then
    menu_principal
fi

# Lock (flock): only one MODIFYING execution at a time - cron, systemd timer and manual launch may
# cross. Wait in seconds (0: immediate abort). Directory: NGINX_TOOLS_LOCK_DIR (tests), otherwise /run/lock, otherwise
# /tmp. A nested call of the same script (e.g. --import-bans which runs --ban) reuses the lock already held.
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
if [[ "$CHECK_ONLY" != "1" && "$EUID" -ne 0 ]]; then        # root checked BEFORE the lock (1.102: the refusal is the first thing done)
    echo "ERREUR: ce script doit être exécuté en root (sudo) pour --update." >&2
    exit 1
fi
# --update only (--check changes nothing): wait for NGINX_TOOLS_LOCK_WAIT seconds at most (60 by default).
if [[ "$CHECK_ONLY" != "1" ]]; then
    prendre_verrou "${NGINX_TOOLS_LOCK_WAIT:-60}" nginx-hardening
fi

echo "=============================================================="
if [[ "$CHECK_ONLY" == "1" ]]; then
    echo " VÉRIFICATION DU SETUP INITIAL (rien n'est modifié — relancer avec --update pour appliquer)"
else
    echo " INSTALLATION / MISE À JOUR DU SETUP INITIAL (--update)"
fi
echo "=============================================================="
echo

# Each step leads to one of these three outcomes, counted at the end for the exit code and the summary.
PASS=0
FAIL=0
WARN=0

# --- Retour à la configuration de base (--revert-base) : fichiers du journal, puis YunoHost si présent (2.126) ---
revert_base_executer() {
    echo "--- Retour à la configuration de base (journal : ${JOURNAL_FICHIER:-aucun}) ---"
    if ! declare -F journal_restaurer >/dev/null; then
        echo "  [FAIL] apps/_journal.sh introuvable : retour à la configuration de base impossible."
        exit 1
    fi
    if [[ "$EUID" != "0" ]]; then
        echo "  [FAIL] Retour à la configuration de base : root requis (sudo $0 --revert-base)."
        exit 1
    fi
    echo "Fichiers concernés :"
    journal_restaurer --dry-run | sed 's/^/  /' || true
    if [[ ! -e "$JOURNAL_FICHIER" ]]; then
        echo "  [OK]   Aucun journal : rien à remettre en place."
        exit 0
    fi
    if [[ "$ROLLBACK_YES" != "1" ]]; then
        if [[ ! -t 0 ]]; then
            echo "  [FAIL] Sans terminal : relancer avec --yes pour remettre la configuration de base."
            exit 1
        fi
        local rep_revert=""
        tty_ligne; read -e -r -p "Remettre la configuration de base (fichiers ci-dessus) ? [o/N] " rep_revert || rep_revert=""
        [[ "$rep_revert" =~ ^[oOyY]$ ]] || { echo "Annulé : aucune modification."; exit 0; }
    fi
    if ! journal_restaurer | sed 's/^/  /'; then
        echo "  [FAIL] Restauration incomplète : le journal est conservé ; corriger puis relancer --revert-base."
        exit 1
    fi
    if [[ -e "${APP_DETECT_ROOT:-}/etc/yunohost/current_host" ]]; then
        rm -rf -- "${NGINX_HARDENING_YNH_PENDING:-/var/cache/yunohost/regenconf/pending}/nginx" 2>/dev/null || true   # 2.144: stale folder stops YunoHost 12.1
        if run yunohost tools regen-conf nginx; then
            echo "  [OK]   YunoHost : configuration nginx régénérée (yunohost tools regen-conf nginx)."
        else
            echo "  [FAIL] YunoHost : regen-conf nginx a échoué ; le journal est conservé."
            exit 1
        fi
    fi
    if nginx -t >/dev/null 2>&1 && run systemctl reload nginx; then
        echo "  [OK]   nginx : configuration valide et rechargée."
    else
        echo "  [FAIL] nginx -t refuse la configuration de base : vérifier avant tout autre changement."
        exit 1
    fi
    if journal_archiver; then echo "  [OK]   Journal archivé (il n'est jamais supprimé)."; fi
    exit 0
}

if [[ "$REVERT_BASE" == "1" ]]; then
    revert_base_executer
fi

# --- --disable-ipv6 / --enable-ipv6 (2.136): IPv6 off or on for the whole server, adapted to the application (APP_NAME, apps/*.conf) ---
# --disable-ipv6 is refused while IPv6 is USED: a global IPv6 address exists AND an IPv6 connection is open, or an IPv6 client is in the
# current nginx access log. A service that merely listens on [::] is not a use: its listen lines are removed. HAProxy binds on IPv6 are
# refused (changed by hand). Otherwise: the IPv6 listen lines of the nginx files are removed (copy FILE.ipv6-avant-AAAAMMJJ-HHMMSS, nginx -t,
# reload; restored when nginx -t refuses), /etc/sysctl.d/99-disable-ipv6.conf is written and IPV6=no is set in /etc/default/ufw.
# --enable-ipv6 undoes it: sysctl file and IPV6=yes, nginx files put back from their newest FILE.ipv6-avant-* copy.
# Services are reloaded (nginx) only, never restarted here; HAProxy and coturn are not changed.
IPV6_SYSCTL="/etc/sysctl.d/99-disable-ipv6.conf"
IPV6_UFW="/etc/default/ufw"
IPV6_NGINX_DIRS="/etc/nginx /etc/bigbluebutton/nginx"

ipv6_etat() { sysctl -n net.ipv6.conf.all.disable_ipv6 2>/dev/null || echo "?"; }   # 0 = IPv6 on, 1 = off

# nginx files with a listen line on [::] or [::1] (regular files only: the sites-enabled links are followed through sites-available).
ipv6_fichiers_nginx() {
    # shellcheck disable=SC2086  # IPV6_NGINX_DIRS is a list of directories, split on purpose
    grep -rlE '^[[:space:]]*listen[[:space:]]+\[::1?\]' $IPV6_NGINX_DIRS 2>/dev/null | sort -u || true
}

# HAProxy binds on IPv6 (bind :::443 or bind [::]:443): not changed by this script.
ipv6_fichiers_haproxy() {
    grep -lE '^[[:space:]]*bind[[:space:]]+(:::|\[::\])' /etc/haproxy/haproxy.cfg 2>/dev/null || true
}

# Why IPv6 is used (one line per reason). Nothing printed = not used. Loopback (::1) is never a use.
ipv6_utilisation() {
    ip -6 addr show scope global 2>/dev/null | grep -q 'inet6' || return 0
    if ss -H -tn state established 2>/dev/null | awk '$5 ~ /^\[/ && $5 !~ /^\[::1\]:/ {found=1} END {exit !found}'; then
        echo "une connexion IPv6 est ouverte"
    fi
    if cat /var/log/nginx/*access*.log 2>/dev/null | grep -qE '^[0-9a-fA-F]*:[0-9a-fA-F:]*[[:space:]]'; then
        echo "des clients IPv6 figurent dans le journal d'accès nginx courant"
    fi
}

# Newest copy FILE.ipv6-avant-* of each nginx file changed by --disable-ipv6 (used by --enable-ipv6).
ipv6_copies_nginx() {
    # shellcheck disable=SC2086  # IPV6_NGINX_DIRS is a list of directories, split on purpose
    find $IPV6_NGINX_DIRS -type f -name '*.ipv6-avant-*' 2>/dev/null | sed 's/\.ipv6-avant-.*$//' | sort -u | while read -r original; do
        # shellcheck disable=SC2012  # names are our own backup copies (no unusual characters)
        ls -1t "$original".ipv6-avant-* 2>/dev/null | head -n 1 | sed "s|^|$original |"
    done
}

ipv6_appliquer() {    # ipv6_appliquer disable|enable
    local action="$1" etat cible ufw_valeur stamp reponse raisons fichiers f copie changes=()
    etat=$(ipv6_etat)
    if [[ "$action" == "disable" ]]; then cible=1; ufw_valeur=no; else cible=0; ufw_valeur=yes; fi
    echo "=============================================================="
    echo " IPv6 : $([[ "$action" == "disable" ]] && echo "désactivation" || echo "réactivation")  (--${action}-ipv6)"
    echo "=============================================================="
    echo "Application : $APP_LABEL (profil $APP_NAME)"
    echo "État actuel (net.ipv6.conf.all.disable_ipv6) : $etat  (0 = actif, 1 = désactivé)"
    if [[ "$APP_NAME" == "yunohost" ]]; then
        echo "ERREUR: YunoHost regénère sa configuration nginx (yunohost tools regen-conf) : changement à faire à la main." >&2
        exit 1
    fi
    if [[ "$action" == "disable" ]]; then
        raisons=$(ipv6_utilisation)
        if [[ -n "$raisons" ]]; then
            echo "ERREUR: IPv6 est utilisé, désactivation refusée :" >&2
            while IFS= read -r _l; do printf '  - %s\n' "$_l"; done <<<"$raisons" >&2
            exit 1
        fi
        if [[ -n "$(ipv6_fichiers_haproxy)" ]]; then
            echo "ERREUR: HAProxy écoute sur IPv6 (bind :::) : à modifier à la main, puis relancez." >&2
            exit 1
        fi
        fichiers=$(ipv6_fichiers_nginx)
    else
        fichiers=""
        copie=$(ipv6_copies_nginx)
    fi
    if [[ "$action" == "disable" ]]; then
        echo "Plan :"
        if [[ -n "$fichiers" ]]; then
            while read -r f; do echo "  - supprimer les lignes listen [::] et [::1] de $f"; done <<<"$fichiers"
        else
            echo "  - aucune ligne listen IPv6 dans nginx"
        fi
        echo "  - écrire $IPV6_SYSCTL (all et default à 1)"
        echo "  - IPV6=no dans $IPV6_UFW, puis ufw reload"
        echo "  - nginx -t puis reload de nginx (si modifié)"
        if [[ "$APP_NAME" == "bbb" ]]; then
            echo "  [ATTN] fichiers gérés par BBB : une mise à jour de BBB les réécrit ; relancez --disable-ipv6 après."
        fi
    else
        echo "Plan :"
        if [[ -n "$copie" ]]; then
            while read -r f c; do echo "  - restaurer $f depuis $c"; done <<<"$copie"
        else
            echo "  - aucune copie nginx à restaurer"
        fi
        echo "  - supprimer $IPV6_SYSCTL (s'il vient de ce script) et remettre all/default à 0"
        echo "  - IPV6=yes dans $IPV6_UFW, puis ufw reload"
    fi
    if [[ "$etat" == "$cible" && -f "$IPV6_UFW" ]] && grep -q "^IPV6=$ufw_valeur\$" "$IPV6_UFW" && { [[ "$action" == "enable" ]] || [[ -f "$IPV6_SYSCTL" && -z "$fichiers" ]]; }; then
        echo "[OK]   Déjà dans l'état demandé : rien à changer."
        exit 0
    fi
    if [[ "$CHECK_ONLY" == "1" ]]; then
        echo "Mode vérification : rien n'est modifié. Ajoutez --update pour appliquer."
        exit 0
    fi
    if [[ "$EUID" -ne 0 ]]; then
        echo "ERREUR: --update avec --${action}-ipv6 nécessite root (sudo)." >&2
        exit 1
    fi
    if [[ "$ROLLBACK_YES" != "1" ]]; then
        if [[ -t 0 ]]; then
            tty_ligne; read -e -r -p "Appliquer ce changement ? / Apply this change? [o/N] " reponse || reponse=""
            case "$reponse" in o|O|oui|Oui|OUI|y|Y|yes|Yes|YES) ;; *) echo "Annulé : aucune modification."; exit 0 ;; esac
        else
            echo "Pas de terminal : rien n'est modifié. Ajoutez --yes pour confirmer sans question." >&2
            exit 1
        fi
    fi
    stamp=$(date +%Y%m%d-%H%M%S)
    if [[ "$action" == "disable" ]]; then
        while read -r f; do
            [[ -n "$f" ]] || continue
            cp -p "$f" "$f.ipv6-avant-$stamp"
            sed -i -E '/^[[:space:]]*listen[[:space:]]+\[::1?\]/d' "$f"
            changes+=("$f")
        done <<<"$fichiers"
        [[ -e "$IPV6_SYSCTL" ]] && cp -p "$IPV6_SYSCTL" "$IPV6_SYSCTL.bak-$stamp"
        cat > "$IPV6_SYSCTL" <<'EOF'
# Written by nginx-hardening.sh --disable-ipv6 (do not edit: nginx-hardening.sh --enable-ipv6 removes it)
net.ipv6.conf.all.disable_ipv6 = 1
net.ipv6.conf.default.disable_ipv6 = 1
EOF
        sysctl -q -w net.ipv6.conf.all.disable_ipv6=1 net.ipv6.conf.default.disable_ipv6=1
    else
        while read -r f c; do
            [[ -n "$f" ]] || continue
            cp -p "$c" "$f"
            changes+=("$f")
        done <<<"$copie"
        if [[ -f "$IPV6_SYSCTL" ]] && grep -q 'nginx-hardening.sh --disable-ipv6' "$IPV6_SYSCTL"; then
            mv "$IPV6_SYSCTL" "$IPV6_SYSCTL.bak-$stamp"
        fi
        sysctl -q -w net.ipv6.conf.all.disable_ipv6=0 net.ipv6.conf.default.disable_ipv6=0
    fi
    if [[ -f "$IPV6_UFW" ]]; then
        cp -p "$IPV6_UFW" "$IPV6_UFW.bak-$stamp"
        if grep -q '^IPV6=' "$IPV6_UFW"; then
            sed -i "s/^IPV6=.*/IPV6=$ufw_valeur/" "$IPV6_UFW"
        else
            echo "IPV6=$ufw_valeur" >> "$IPV6_UFW"
        fi
        if command -v ufw >/dev/null 2>&1; then ufw reload >/dev/null 2>&1 || echo "[ATTN] ufw reload a échoué" >&2; fi
    fi
    if (( ${#changes[@]} > 0 )) && command -v nginx >/dev/null 2>&1; then
        if nginx -t >/dev/null 2>&1; then
            systemctl reload nginx >/dev/null 2>&1 || echo "[ATTN] reload de nginx a échoué" >&2
        else
            echo "[FAIL] nginx -t refuse la configuration : fichiers restaurés" >&2
            for f in "${changes[@]}"; do
                if [[ "$action" == "disable" ]]; then cp -p "$f.ipv6-avant-$stamp" "$f"; fi
            done
            exit 1
        fi
    fi
    if [[ "$(ipv6_etat)" == "$cible" ]]; then
        echo "[OK]   IPv6 $([[ "$action" == "disable" ]] && echo "désactivé" || echo "réactivé") : $IPV6_SYSCTL, $IPV6_UFW, nginx (sauvegardes : *.ipv6-avant-$stamp, *.bak-$stamp)"
    else
        echo "[FAIL] l'état IPv6 n'a pas changé (net.ipv6.conf.all.disable_ipv6 = $(ipv6_etat))" >&2
        exit 1
    fi
    echo "Action requise : redémarrer le serveur ou les services IPv6 (HAProxy, coturn) pour refaire leurs sockets."
    exit 0
}


# --- --disable-nfs / --enable-nfs (2.137): stops rpcbind (only NFS needs it). Refused while an NFS mount is active (it would hang).
# --disable-nfs: systemctl disable --now rpcbind.service rpcbind.socket. --enable-nfs: systemctl enable --now rpcbind.socket rpcbind.service.
nfs_appliquer() {    # nfs_appliquer disable|enable
    local action="$1" montages reponse
    echo "=============================================================="
    echo " NFS : $([[ "$action" == "disable" ]] && echo "désactivation" || echo "réactivation")  (--${action}-nfs)"
    echo "=============================================================="
    echo "État actuel : rpcbind $(systemctl is-active rpcbind.service 2>/dev/null || echo "absent")"
    if [[ "$action" == "disable" ]]; then
        montages=$(findmnt -rn -t nfs,nfs4 -o TARGET 2>/dev/null || true)
        if [[ -n "$montages" ]]; then
            echo "ERREUR: des montages NFS sont actifs, désactivation refusée :" >&2
            while IFS= read -r _l; do printf '  - %s\n' "$_l"; done <<<"$montages" >&2
            exit 1
        fi
        echo "Plan : systemctl disable --now rpcbind.service rpcbind.socket"
    else
        echo "Plan : systemctl enable --now rpcbind.socket rpcbind.service"
    fi
    if [[ "$CHECK_ONLY" == "1" ]]; then
        echo "Mode vérification : rien n'est modifié. Ajoutez --update pour appliquer."
        exit 0
    fi
    if [[ "$EUID" -ne 0 ]]; then
        echo "ERREUR: --update avec --${action}-nfs nécessite root (sudo)." >&2
        exit 1
    fi
    if [[ "$ROLLBACK_YES" != "1" ]]; then
        if [[ -t 0 ]]; then
            tty_ligne; read -e -r -p "Appliquer ce changement ? / Apply this change? [o/N] " reponse || reponse=""
            case "$reponse" in o|O|oui|Oui|OUI|y|Y|yes|Yes|YES) ;; *) echo "Annulé : aucune modification."; exit 0 ;; esac
        else
            echo "Pas de terminal : rien n'est modifié. Ajoutez --yes pour confirmer sans question." >&2
            exit 1
        fi
    fi
    if [[ "$action" == "disable" ]]; then
        systemctl disable --now rpcbind.service rpcbind.socket >/dev/null 2>&1 || true
        if systemctl is-active --quiet rpcbind.service; then
            echo "[FAIL] rpcbind est encore actif" >&2
            exit 1
        fi
        echo "[OK]   rpcbind désactivé (pour annuler : --enable-nfs)"
    else
        systemctl enable --now rpcbind.socket rpcbind.service >/dev/null 2>&1 || true
        if ! systemctl is-active --quiet rpcbind.service && ! systemctl is-active --quiet rpcbind.socket; then
            echo "[FAIL] rpcbind n'a pas démarré" >&2
            exit 1
        fi
        echo "[OK]   rpcbind réactivé"
    fi
    exit 0
}

if [[ -n "$NFS_ACTION" ]]; then
    nfs_appliquer "$NFS_ACTION"
fi

# --- --ipv6-drop / --ipv6-accept (2.138): blocks the IPv6 traffic that comes from outside, the local loopback stays open.
# --ipv6-drop: ip6tables INPUT policy DROP, with lo, ESTABLISHED,RELATED and ICMPv6 accepted, plus a raw PREROUTING rule that drops
# fragmented IPv6 packets BEFORE conntrack: conntrack reassembles fragments before the INPUT chain runs, so an INPUT rule alone does not
# stop the path of CVE-2026-139281. Refused while an IPv6 SSH session is open. Persisted with netfilter-persistent when it is installed.
# --ipv6-accept: policy ACCEPT, and the rules added by --ipv6-drop are removed. Services are not restarted.
ipv6fw_politique() { ip6tables -S INPUT 2>/dev/null | head -n 1 || true; }

ipv6fw_appliquer() {    # ipv6fw_appliquer drop|accept
    local action="$1" sessions externes reponse
    echo "=============================================================="
    echo " IPv6 pare-feu : $([[ "$action" == "drop" ]] && echo "blocage entrant" || echo "ouverture")  (--ipv6-${action})"
    echo "=============================================================="
    echo "État actuel (politique INPUT) : $(ipv6fw_politique)"
    if ! command -v ip6tables >/dev/null 2>&1; then
        echo "ERREUR: ip6tables absent." >&2
        exit 1
    fi
    if [[ "$action" == "drop" ]]; then
        sessions=$(ss -H -tn state established '( sport = :22 )' 2>/dev/null | awk '$5 ~ /^\[/ && $5 !~ /^\[::1\]/' || true)
        if [[ -n "$sessions" ]]; then
            echo "ERREUR: une session SSH IPv6 est ouverte, blocage refusé (vous seriez coupé) :" >&2
            while IFS= read -r _l; do printf '  - %s\n' "$_l"; done <<<"$sessions" >&2
            exit 1
        fi
        externes=$(ss -H -tn state established 2>/dev/null | awk '$5 ~ /^\[/ && $5 !~ /^\[::1\]/' | wc -l || true)
        echo "Connexions IPv6 externes actuelles, coupées par le blocage : $externes"
        echo "Plan :"
        echo "  - INPUT : lo, ESTABLISHED,RELATED et ICMPv6 acceptés, politique DROP"
        echo "  - raw PREROUTING : fragments IPv6 rejetés avant conntrack (CVE-2026-139281)"
        echo "  - netfilter-persistent save si installé"
        if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep -q '^Status: active'; then
            echo "  [ATTN] ufw est actif : un 'ufw reload' peut réécrire la politique INPUT ; vérifiez-la après."
        fi
    else
        echo "Plan : politique INPUT ACCEPT ; règles de --ipv6-drop retirées"
    fi
    if [[ "$CHECK_ONLY" == "1" ]]; then
        echo "Mode vérification : rien n'est modifié. Ajoutez --update pour appliquer."
        exit 0
    fi
    if [[ "$EUID" -ne 0 ]]; then
        echo "ERREUR: --update avec --ipv6-${action} nécessite root (sudo)." >&2
        exit 1
    fi
    if [[ "$ROLLBACK_YES" != "1" ]]; then
        if [[ -t 0 ]]; then
            tty_ligne; read -e -r -p "Appliquer ce changement ? / Apply this change? [o/N] " reponse || reponse=""
            case "$reponse" in o|O|oui|Oui|OUI|y|Y|yes|Yes|YES) ;; *) echo "Annulé : aucune modification."; exit 0 ;; esac
        else
            echo "Pas de terminal : rien n'est modifié. Ajoutez --yes pour confirmer sans question." >&2
            exit 1
        fi
    fi
    if [[ "$action" == "drop" ]]; then
        ip6tables -C INPUT -i lo -j ACCEPT 2>/dev/null || ip6tables -I INPUT 1 -i lo -j ACCEPT
        ip6tables -C INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || ip6tables -I INPUT 2 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        ip6tables -C INPUT -p ipv6-icmp -j ACCEPT 2>/dev/null || ip6tables -I INPUT 3 -p ipv6-icmp -j ACCEPT
        ip6tables -t raw -C PREROUTING -m frag -j DROP 2>/dev/null || ip6tables -t raw -I PREROUTING 1 -m frag -j DROP
        ip6tables -P INPUT DROP
    else
        ip6tables -P INPUT ACCEPT
        ip6tables -D INPUT -i lo -j ACCEPT 2>/dev/null || true
        ip6tables -D INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true
        ip6tables -D INPUT -p ipv6-icmp -j ACCEPT 2>/dev/null || true
        ip6tables -t raw -D PREROUTING -m frag -j DROP 2>/dev/null || true
    fi
    if [[ "$action" == "drop" && "$(ipv6fw_politique)" != "-P INPUT DROP" ]] || [[ "$action" == "accept" && "$(ipv6fw_politique)" != "-P INPUT ACCEPT" ]]; then
        echo "[FAIL] la politique INPUT n'a pas changé" >&2
        exit 1
    fi
    if command -v netfilter-persistent >/dev/null 2>&1; then
        netfilter-persistent save >/dev/null 2>&1 && echo "[OK]   règles sauvegardées (netfilter-persistent)" || echo "[ATTN] netfilter-persistent save a échoué : règles actives jusqu'au redémarrage" >&2
    else
        echo "[ATTN] netfilter-persistent absent : les règles ne survivront pas au redémarrage" >&2
    fi
    echo "[OK]   IPv6 pare-feu : $(ipv6fw_politique)"
    exit 0
}

if [[ -n "$IPV6FW_ACTION" ]]; then
    ipv6fw_appliquer "$IPV6FW_ACTION"
fi

# --- Application derriere nginx : profil apps/<nom>.conf, detecte ou force (--app=NOM, ou variable APP_PROFILE) ------
APPS_DIR="$SCRIPT_DIR/apps"
if [[ -r "$APPS_DIR/_profile.sh" ]]; then
    # shellcheck source=/dev/null  # bibliotheque apps/_profile.sh, livree a cote du programme
    . "$APPS_DIR/_profile.sh"
    charger_profil_app "$APPS_DIR" "$APP_FORCE" || exit 1
else
    APP_NAME="odoo"; APP_LABEL="Odoo"; ODOO_SPECIFIC_STEPS="yes"; HARDENING_CONFIG="nginx-odoo"; TLS_TERMINATION="nginx"; FIREWALL_TOOL="iptables"
    APP_DETECTION="par défaut (dossier apps/ absent à côté du programme)"
fi
echo "Application : $APP_LABEL ($APP_DETECTION)"
if [[ -n "$IPV6_ACTION" ]]; then
    ipv6_appliquer "$IPV6_ACTION"
fi
echo

# --- --test-rules (2.65) : test en lecture seule, depuis ce serveur, que les règles nginx répondent comme prévu ---
# Chaque cas : méthode, chemin, User-Agent, code attendu. "2xx3xx" = réponse 2xx ou 3xx (la règle n'a pas refusé).
# Requêtes envoyées à nginx local (127.0.0.1:443, --resolve) : le test ne dépend pas du DNS ni d'un pare-feu externe.
tester_regles() {
    local nom methode chemin ua attendu libelle obtenu nb_noms=0 nb_ok=0 nb_ko=0
    local ua_nav="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    local ua_robot="AhrefsBot/7.0 (+http://ahrefs.com/robot/)"
    local noms cas
    if ! command -v nginx >/dev/null 2>&1 || ! command -v curl >/dev/null 2>&1; then
        fail "--test-rules : nginx et curl sont nécessaires."
        exit 1
    fi
    if [[ "$APP_NAME" != "odoo" ]]; then
        sans_objet "--test-rules : les cas du test sont ceux du site Odoo"
        exit 0
    fi
    # Noms lus comme à l'étape 10 : server_name de "nginx -T", sans commentaire, sans "_", sans expression régulière.
    noms=$(nginx -T 2>/dev/null | awk '
        { line = $0; c = index(line, "#"); if (c > 0) line = substr(line, 1, c - 1)
          while ((p = index(line, "server_name")) > 0) {
              before = (p > 1) ? substr(line, p - 1, 1) : " "
              line = substr(line, p + 11)
              if (before !~ /[[:space:];{]/ || line !~ /^[[:space:]]/) continue
              e = index(line, ";"); part = (e > 0) ? substr(line, 1, e - 1) : line
              n = split(part, names, /[[:space:]]+/)
              for (i = 1; i <= n; i++) if (names[i] != "" && names[i] != "_" && names[i] !~ /^~/ && names[i] !~ /\*/) print names[i]
          } }' | sort -u) || true
    if [[ -z "$noms" ]]; then
        fail "--test-rules : aucun server_name testable dans nginx -T (nginx configuré ?)."
        exit 1
    fi
    # methode | chemin | User-Agent | code attendu | ce qui est vérifié
    cas=$(cat <<CAS
GET|/en_CA/event?search=test&tags=stfD|$ua_nav|404|tags malformé refusé (règle 3 bis)
GET|/event?tags=[35,+40]|$ua_nav|2xx3xx|tags légitime accepté
GET|/event?tags=%5B35%5D|$ua_nav|2xx3xx|tags encodé (service worker Odoo, LinkedIn) accepté (règle 3 bis, v1.22)
GET|/event/page/2?date=all&search=&tags=&type=all|$ua_nav|2xx3xx|tags vide du formulaire de filtres accepté (règle 3 bis, v1.23)
GET|/.env|$ua_nav|404|fichier caché refusé (règle 4)
GET|/%2e%2e/etc/passwd|$ua_nav|404|traversée de répertoire encodée refusée (règle 3)
TRACE|/|$ua_nav|405|méthode TRACE refusée (règle 2)
GET|/|$ua_robot|403|robot indésirable refusé (bot_blocker)
GET|/|$ua_nav|2xx3xx|page d'accueil servie
GET|/robots.txt|$ua_nav|200|robots.txt servi
CAS
)
    while IFS= read -r nom; do
        [[ -z "$nom" ]] && continue
        nb_noms=$((nb_noms+1))
        echo "--- $nom ---"
        while IFS='|' read -r methode chemin ua attendu libelle; do
            [[ -z "$methode" ]] && continue
            obtenu=$(curl -sk -g -o /dev/null -w '%{http_code}' --max-time 8 -X "$methode" -A "$ua" \
                --resolve "$nom:443:127.0.0.1" "https://$nom$chemin" 2>/dev/null) || obtenu="000"
            if [[ "$attendu" == "2xx3xx" ]]; then
                if [[ "$obtenu" =~ ^[23][0-9][0-9]$ ]]; then pass "$libelle : $methode $chemin -> $obtenu"; nb_ok=$((nb_ok+1))
                else fail "$libelle : $methode $chemin -> $obtenu (2xx ou 3xx attendu)"; nb_ko=$((nb_ko+1)); fi
            elif [[ "$obtenu" == "$attendu" ]]; then
                pass "$libelle : $methode $chemin -> $obtenu"; nb_ok=$((nb_ok+1))
            else
                fail "$libelle : $methode $chemin -> $obtenu (attendu : $attendu)"; nb_ko=$((nb_ko+1))
            fi
        done <<< "$cas"
    done <<< "$noms"
    echo
    echo "Résultat : $nb_ok cas OK, $nb_ko en échec, sur $nb_noms noms testés."
    if (( nb_ko > 0 )); then
        echo "En cas d'échec : nginx -T | grep -n include (les règles sont-elles incluses ?), puis nginx-hardening.sh --update."
        exit 1
    fi
    exit 0
}

# --- Odoo configuration: file found (--odoo-conf, otherwise first existing candidate: --odoo-conf-paths), ports and log ---
# Les ports HTTP et gevent viennent de la configuration (http_port / xmlrpc_port, gevent_port / longpolling_port) : le pare-feu
# (steps 4 and 5) therefore target the REAL ports of this server. An explicit option (--odoo-http-port...) always wins.
ODOO_PORTS_SOURCE="défaut historique (aucune configuration d'Odoo trouvée)"
ODOO_LOGFILE=""
ODOO_CONF_UNITES=""
if [[ "${ODOO_SPECIFIC_STEPS:-yes}" == "yes" ]]; then
    if [[ -r "$APPS_DIR/_odoo_conf.sh" ]] && ! declare -F odoo_conf_trouver >/dev/null; then
        # shellcheck source=/dev/null  # bibliotheque apps/_odoo_conf.sh, livree a cote du programme
        . "$APPS_DIR/_odoo_conf.sh"
    fi
    if [[ -z "$ODOO_CONF" ]] && declare -F odoo_conf_trouver >/dev/null; then
        ODOO_CONF=$(odoo_conf_trouver) || ODOO_CONF=""
    fi
    if [[ -n "$ODOO_CONF" && -r "$ODOO_CONF" ]] && declare -F odoo_conf_charger >/dev/null; then
        odoo_conf_charger "$ODOO_CONF"
        ODOO_LOGFILE="$ODOO_CONF_LOGFILE"
        ODOO_PORTS_SOURCE="lus dans $ODOO_CONF"
        [[ -n "$ODOO_HTTP_PORT" ]] || ODOO_HTTP_PORT="$ODOO_CONF_HTTP_PORT"
        [[ -n "$ODOO_GEVENT_PORT" ]] || ODOO_GEVENT_PORT="$ODOO_CONF_GEVENT_PORT"
        echo "Configuration d'Odoo : $ODOO_CONF"
        echo "  Ports : HTTP $ODOO_HTTP_PORT, gevent $ODOO_GEVENT_PORT ($ODOO_PORTS_SOURCE)"
        if [[ -z "$(odoo_conf_valeur "$ODOO_CONF" http_port)$(odoo_conf_valeur "$ODOO_CONF" xmlrpc_port)" ]]; then
            echo "  [!] http_port absent de la configuration : port par défaut d'Odoo (8069) retenu. Si Odoo est lancé avec --http-port en ligne de commande, précisez --odoo-http-port."
        fi
        if [[ -n "$ODOO_LOGFILE" ]]; then
            echo "  Journal d'Odoo : fichier $ODOO_LOGFILE (logfile)"
        else
            echo "  Journal d'Odoo : journal systemd (pas de logfile dans la configuration)"
        fi
        echo
    fi
fi
[[ -n "$ODOO_HTTP_PORT" ]] || ODOO_HTTP_PORT=10000
[[ -n "$ODOO_GEVENT_PORT" ]] || ODOO_GEVENT_PORT=10002

# sans_objet RAISON : etape ignoree pour cette application (affiche, jamais compte comme echec ni avertissement).
sans_objet() { echo "  [--]   Sans objet pour $APP_LABEL : $1"; }

# Team addresses -> nginx (step 12): included files GENERATED from the WHITE LIST (/etc/default/nginx-tools-white-list.conf, apps/_listes.sh).
# $1 = geo (table $is_trusted_ip: "ADDRESS 1; ") or allow (allow lists: "allow ADDRESS; "). Invalid entries:
# noted in EQUIPE_INVALIDES (never written to nginx, which would otherwise refuse its whole configuration).
EQUIPE_INVALIDES=""
# temporaires_verifier: signale les entrées [temporaire] valables, expirées (retirées de nginx et de fail2ban) ou sans date valide (ignorées).
temporaires_verifier() {
    local adr lib opts n maint v valides=0 expirees="" invalides=""
    maint=$(listes_maintenant)
    while IFS=$'\037' read -r adr lib opts n; do
        [[ ",$opts," == *",temporaire="* ]] || continue
        v=${opts##*temporaire=}; v=${v%%,*}
        if [[ "$v" == invalide ]]; then invalides="$invalides ligne $n ($adr);"
        elif [[ ! "$maint" < "$v" ]]; then expirees="$expirees $adr (le $v);"
        else valides=$((valides + 1)); fi
    done < <(listes_temporaires)
    if [[ -n "$invalides" ]]; then warn "Liste blanche [temporaire] : date absente ou invalide (AAAA-MM-JJ HH:MM:SS), entrée(s) ignorée(s) :${invalides%;}"; fi
    if [[ -n "$expirees" ]]; then warn "Liste blanche [temporaire] : expirée(s), retirée(s) de nginx et de fail2ban au prochain --update :${expirees%;}"; fi
    if (( valides > 0 )); then pass "Liste blanche [temporaire] : $valides adresse(s) valable(s) jusqu'à leur date."; fi
}

# dns_cron_installer: /etc/cron.d/nginx-tools-dns runs --dns-refresh every 15 minutes, while the white list has DNS names or [temporaire] entries (removed otherwise).
dns_cron_installer() {
    # NGINX_HARDENING_CRON_DIR (2.152): another folder than /etc/cron.d (the test suite never writes the cron of the machine).
    local cron="${NGINX_HARDENING_CRON_DIR:-/etc/cron.d}/nginx-tools-dns" script contenu
    script=$(readlink -f "${BASH_SOURCE[0]}")
    if [[ -z "$(listes_noms_dns)" && -z "$(listes_temporaires)" && -z "$(listes_fichier_exemption 2>/dev/null)" ]]; then       # 2.103: exemptions expire too
        if [[ -f "$cron" ]]; then
            if [[ "$CHECK_ONLY" == "1" ]]; then warn "$cron inutile (aucun nom DNS dans la liste blanche) : --update le supprimera."
            else rm -f "$cron" && pass "$cron supprimé (aucun nom DNS dans la liste blanche)."; fi
        fi
        return 0
    fi
    contenu="# GÉNÉRÉ par nginx-hardening.sh --update : noms DNS de la liste blanche (adresses dynamiques), entrées [temporaire] et exemptions du refus par User-Agent (expiration), toutes les 15 minutes.
SHELL=/bin/sh
*/15 * * * * root \"$script\" --dns-refresh >> /var/log/nginx-tools-dns.log 2>&1"
    if [[ "$(cat "$cron" 2>/dev/null)" == "$contenu" ]]; then pass "$cron à jour."
    elif [[ "$CHECK_ONLY" == "1" ]]; then warn "$cron absent ou différent : --update l'écrira."
    else printf '%s\n' "$contenu" > "$cron" && chmod 644 "$cron" && requis_cron && pass "$cron écrit (noms DNS et [temporaire] vérifiés toutes les 15 minutes)."; fi
}

# dns_etat: state file of the DNS names of the white list: one line per name, "NAME<TAB>ADDRESS ADDRESS..." (written by dns_rafraichir).
dns_etat() { printf '%s\n' "${NGINX_TOOLS_DNS_STATE:-/var/lib/nginx-tools/white-list-dns.tsv}"; }

# dns_ips_du_nom NAME: addresses last resolved for NAME, one per line (nothing if unknown).
dns_ips_du_nom() {
    awk -F'\t' -v n="$1" '$1 == n { print $2 }' "$(dns_etat)" 2>/dev/null | tr ' ' '\n' | grep . || true
}

# dns_resoudre NAME: addresses (IPv4 and IPv6) the system resolver gives for NAME, one per line; nothing if the resolution fails.
dns_resoudre() {
    ${NGINX_TOOLS_GETENT:-getent} ahosts "$1" 2>/dev/null | awk '{ print $1 }' | grep -E '^[0-9A-Fa-f:.]+$' | sort -u || true
}

# dns_rafraichir: resolves every DNS name of the white list. A name that does not resolve keeps its last known addresses (a DNS outage must
# not cut the team off). Writes the state when the addresses changed (never with --check). Returns 0 if they changed, 1 otherwise.
dns_rafraichir() {
    local etat ancien nouveau="" nom ips
    etat=$(dns_etat); ancien=$(cat "$etat" 2>/dev/null || true)
    while IFS= read -r nom; do
        [[ -z "$nom" ]] && continue
        ips=$(dns_resoudre "$nom" | tr '\n' ' '); ips="${ips% }"
        if [[ -z "$ips" ]]; then
            ips=$(dns_ips_du_nom "$nom" | tr '\n' ' '); ips="${ips% }"
            warn "DNS : $nom non résolu — dernière adresse connue conservée (${ips:-aucune})."
        fi
        nouveau+="$nom"$'\t'"$ips"$'\n'
    done < <(listes_noms_dns)
    # signature de la liste effective : une date [temporaire] atteinte, une étiquette ou une liste modifiée déclenchent aussi --update
    nouveau+="#liste"$'\t'"$(listes_blanche | sha256sum | cut -c1-64)"$'\n'
    if declare -F listes_exemptions >/dev/null; then                 # 2.103: exemptions of the 403 by User-Agent (date reached, entry added)
        nouveau+="#exemptions"$'\t'"$(listes_exemptions | sha256sum | cut -c1-64)"$'\n'
    fi
    if [[ "${nouveau%$'\n'}" == "$ancien" ]]; then return 1; fi      # cat ne garde pas le saut de ligne final
    if [[ "$CHECK_ONLY" != "1" ]]; then
        local tmp; mkdir -p "$(dirname "$etat")" 2>/dev/null || true
        tmp=$(mktemp "$(dirname "$etat")/.dns.XXXXXX") && printf '%s' "$nouveau" > "$tmp" && chmod 644 "$tmp" && mv -f "$tmp" "$etat"
    fi
    return 0
}

generer_equipe() {
    local type="$1" adr lib n ip
    EQUIPE_INVALIDES=""
    echo "# GÉNÉRÉ par nginx-hardening.sh à partir de la liste blanche (/etc/default/nginx-tools-white-list.conf) — NE PAS MODIFIER À LA MAIN."
    echo "# Pour ajouter ou retirer une adresse : modifier la liste blanche, puis nginx-hardening.sh --update."
    while IFS=$'\037' read -r adr lib _ n; do
        [[ -z "$adr" ]] && continue
        if listes_nom_dns "$adr"; then
            # DNS name (dynamic address): nginx takes the addresses last resolved for it (--dns-refresh), never the name.
            while IFS= read -r ip; do
                [[ -z "$ip" ]] && continue
                if [[ "$type" == "geo" ]]; then printf '%-18s 1;   # %s\n' "$ip" "${lib:-équipe} ($adr)"
                else printf 'allow %-18s # %s\n' "$ip;" "${lib:-équipe} ($adr)"; fi
            done < <(dns_ips_du_nom "$adr")
            continue
        fi
        if ! listes_adresse_valide "$adr"; then
            EQUIPE_INVALIDES="$EQUIPE_INVALIDES ligne $n : « $adr »;"
            continue
        fi
        if [[ "$type" == "geo" ]]; then
            printf '%-18s 1;   # %s\n' "$adr" "${lib:-équipe}"
        else
            printf 'allow %-18s # %s\n' "$adr;" "${lib:-équipe}"
        fi
    done < <(listes_blanche)
}

# generer_exemptions: content of bot-exempt-geo.conf (nginx $is_bot_exempt table, 2.103): the addresses of /etc/default/nginx-tools-bot-exempt.conf in
# force ([temporaire] date not reached). They are exempt ONLY from the 403 by User-Agent (rule 1 of securite-commune.conf). Invalid entries: EXEMPTIONS_INVALIDES.
EXEMPTIONS_INVALIDES=""
generer_exemptions() {
    local adr lib _o n
    EXEMPTIONS_INVALIDES=""
    echo "# GÉNÉRÉ par nginx-hardening.sh à partir de /etc/default/nginx-tools-bot-exempt.conf — NE PAS MODIFIER À LA MAIN."
    echo "# Adresses exemptées du SEUL refus par User-Agent (bot_blocker.conf) : proposées par nginx-log-audit.sh --verify-bots."
    while IFS=$'\037' read -r adr lib _o n; do
        [[ -z "$adr" ]] && continue
        if ! listes_adresse_valide "$adr"; then
            EXEMPTIONS_INVALIDES="$EXEMPTIONS_INVALIDES ligne $n : « $adr »;"
            continue
        fi
        printf '%-18s 1;   # %s\n' "$adr" "${lib:-exemption}"
    done < <(listes_exemptions)
}

# generer_partages: content of shared-ips-geo.conf (nginx $is_shared_ip table): addresses of the places marked [shared] (university...); wider rate-limit zones.
generer_partages() {
    local adr lib
    echo "# GÉNÉRÉ par nginx-hardening.sh à partir des lieux [partagée] (/etc/default/nginx-tools-ip-location.conf) — NE PAS MODIFIER À LA MAIN."
    echo "# Adresses derrière lesquelles plusieurs personnes travaillent : limites de débit plus larges (odoo-global.conf, zones *_partage)."
    while IFS=$'\037' read -r adr lib _ _; do
        [[ -z "$adr" ]] && continue
        printf '%-18s 1;   # %s\n' "$adr" "${lib:-réseau partagé}"
    done < <(listes_lieux | listes_valides | awk -F'\037' '$3 ~ /partagee/ && !vu[$1]++')
}

# generer_cdn: content of cdn-realip.conf (nginx http context). With --cdn cloudflare: set_real_ip_from for each published range, so that
# CF-Connecting-IP is believed ONLY from Cloudflare (any client could forge the header otherwise). Without a CDN: a comment only.
generer_cdn() {
    local ligne
    echo "# GÉNÉRÉ par nginx-hardening.sh (--cdn $CDN) — NE PAS MODIFIER À LA MAIN."
    if [[ "$CDN" == "akamai" ]]; then
        # 2.167: Akamai: True-Client-IP is believed ONLY from the Akamai ranges published by the administrator (nginx/cdn/akamai-ips.txt)
        echo "# Akamai : True-Client-IP n'est lu QUE si la connexion vient d'une plage publiée par Akamai (nginx/cdn/akamai-ips.txt)."
        while IFS= read -r ligne; do
            [[ -z "$ligne" || "$ligne" == \#* ]] && continue
            printf 'set_real_ip_from %s;\n' "$ligne"
        done < "$SCRIPT_DIR/nginx/cdn/akamai-ips.txt"
        echo "real_ip_header True-Client-IP;"
        echo "real_ip_recursive on;"
        return 0
    fi
    if [[ "$CDN" != "cloudflare" ]]; then
        echo "# Aucun CDN déclaré : l'adresse du visiteur est celle de la connexion (\$remote_addr)."
        return 0
    fi
    echo "# Cloudflare : CF-Connecting-IP n'est lu QUE si la connexion vient d'une plage publiée par Cloudflare (nginx/cdn/cloudflare-ips.txt)."
    while IFS= read -r ligne; do
        [[ -z "$ligne" || "$ligne" == \#* ]] && continue
        printf 'set_real_ip_from %s;\n' "$ligne"
    done < "$SCRIPT_DIR/nginx/cdn/cloudflare-ips.txt"
    echo "real_ip_header CF-Connecting-IP;"
    echo "real_ip_recursive on;"
}

# fragments_generes_assurer: the THREE generated fragments (team-ips-geo.conf, team-ips-allow.conf, shared-ips-geo.conf) are included by their exact name in
# odoo-global.conf and env-*.conf: it is enough that ONE is missing for nginx -t to refuse the WHOLE configuration - including during step 12, which writes the
# first two and tests nginx before step 12b has written the third (real case: nginx stopped, white list erased by the restore).
# --update, Odoo only: each MISSING fragment is created empty (one comment line, valid in a geo block and among allow lines); an existing file
# is never touched; steps 12 and 12b fill them afterward. Displays one line per file created; returns 0 if it created at least one.
fragments_generes_assurer() {
    local snip="${NGINX_HARDENING_SNIPPETS_DIR:-/etc/nginx/snippets}" f cree=1
    [[ "$CHECK_ONLY" == "1" || "$APP_NAME" != "odoo" ]] && return 1
    for f in team-ips-geo.conf team-ips-allow.conf shared-ips-geo.conf uri-desactivees.conf cdn-realip.conf liens-publics.conf bot-exempt-geo.conf; do
        [[ -e "$snip/$f" ]] && continue
        if mkdir -p "$snip" 2>/dev/null && printf '%s\n' "# vide — créé par nginx-hardening.sh --update (nginx refuse un include sans fichier) ; rempli aux étapes 12 et 12b" > "$snip/$f" 2>/dev/null; then
            chmod 644 "$snip/$f" 2>/dev/null || true
            echo "        $snip/$f était absent : créé vide pour que nginx -t réussisse (rempli par son étape : 12, 12b ou 12c)."
            cree=0
        fi
    done
    return "$cree"
}

# nginx_appliquer: applies a configuration that nginx -t has just accepted. Active service: reload; STOPPED service (configuration
# invalid at startup, manual stop...): start - a "systemctl reload" fails on a stopped service and the site stayed offline.
# Returns 0 if nginx runs with the new configuration. NGINX_APPLIQUE = "reloaded" or "started" (for the message).
NGINX_APPLIQUE=""
nginx_appliquer() {
    # 2.63 : systemd annonce « Reloaded » même quand nginx REFUSE la nouvelle configuration au rechargement (zone limit_req
    # de clé différente, par exemple) : il garde alors l'ancienne. Le journal d'erreurs est donc relu après le rechargement :
    # une nouvelle ligne [emerg] = échec, signalé comme tel.
    local journal="${NGINX_HARDENING_ERROR_LOG:-/var/log/nginx/error.log}" avant=0 apres=0 ligne
    avant=$(grep -c '\[emerg\]' "$journal" 2>/dev/null) || avant=0
    if run systemctl is-active --quiet nginx 2>/dev/null; then
        NGINX_APPLIQUE="rechargé"
        run systemctl reload nginx >/dev/null 2>&1 || return 1
    else
        NGINX_APPLIQUE="démarré (il était arrêté)"
        run systemctl start nginx >/dev/null 2>&1 || return 1
    fi
    sleep "${NGINX_HARDENING_RELOAD_WAIT:-1}"
    apres=$(grep -c '\[emerg\]' "$journal" 2>/dev/null) || apres=0
    if (( apres > avant )); then
        ligne=$(grep '\[emerg\]' "$journal" 2>/dev/null | tail -n 1)
        echo "        nginx a refusé la configuration au rechargement : ${ligne:-voir $journal}" >&2
        return 1
    fi
    return 0
}
# 2.110: ws_lire_fichier, ws_config_aplatie and nginx_journaux_tampon defined at the top level (they were inside the Odoo steps: « command not found » on BBB)
ws_lire_fichier() {
    local f="$1" prof="${2:-0}" n=0 ligne motif g
    [[ -f "$f" ]] || return 0
    while IFS= read -r ligne || [[ -n "$ligne" ]]; do
        n=$((n + 1))
        ligne="${ligne//$'\t'/ }"
        if [[ "$ligne" =~ ^[[:space:]]*include[[:space:]]+([^\;]+)\; ]] && (( prof < 5 )); then
            motif="${BASH_REMATCH[1]}"
            [[ "$motif" == /* ]] || motif="$ws_racine/$motif"
            if [[ "$motif" == /etc/nginx/* && "$ws_racine" != /etc/nginx ]]; then motif="$ws_racine/${motif#/etc/nginx/}"; fi      # dossier nginx de remplacement (tests)
            for g in $motif; do                                  # deliberately unprotected glob
                if [[ -f "$g" ]]; then ws_lire_fichier "$g" $((prof + 1)); fi
            done
        else
            printf '%s:%s\t%s\n' "$f" "$n" "$ligne"
        fi
    done < "$f"
    return 0
}
ws_config_aplatie() {
    local dir="${NGINX_HARDENING_NGINX_DIR:-/etc/nginx}" f
    ws_racine="$dir"
    if [[ -f "$dir/nginx.conf" ]]; then
        ws_lire_fichier "$dir/nginx.conf" 0
    else
        printf 'x:0\thttp {\n'
        for f in "$dir"/sites-enabled/* "$dir"/conf.d/*.conf; do ws_lire_fichier "$f" 0; done
        printf 'x:0\t}\n'
    fi
    return 0
}

# --- YunoHost (2.143): buffered access_log through a conf_regen hook, never by editing the files of regen-conf ---
# YunoHost regenerates /etc/nginx/conf.d/<domain>.conf and yunohost_*.conf.inc ("yunohost tools regen-conf nginx"): a file
# changed by hand is reported as "manually modified" and no longer updated. Since 2.109 nginx_journaux_tampon added
# buffer= and flush= directly to these files. Now, on YunoHost: the hook /etc/yunohost/hooks.d/conf_regen/99-nginx_buffer
# adds them to the pending files that YunoHost generates. 2.145: its name is "<priority>-nginx_<suffix>": hook_callback runs
# the hooks named "nginx_*" with the nginx category, in their own pending folder (pending/nginx_buffer, removed by YunoHost
# when empty). The name "99-nginx" of 2.143 was a second hook of the nginx category: YunoHost 12.1 creates
# pending/<name> once per hook and stopped on the second one ("Folder .../pending/nginx already exists"), so EVERY
# "regen-conf nginx" failed (also those run by YunoHost: new domain, certificate). That hook is removed by --update;
# then "regen-conf nginx --force" is run ONLY if every pending difference is the buffer= flush= suffix of an access_log
# line or the final newline (the changes made by this program). Any other difference (a real change made by hand): no
# --force, the files are listed. ACCESS_LOG_BUFFER=off: the hook is removed (only if it is ours) and the same check runs.
# ynh_regen_nginx ARGS... (2.144): "yunohost tools regen-conf nginx ARGS"; the pending folder of the nginx category (temporary
# copies made by YunoHost) is removed before and after a dry run. 2.145: not the cause of "Folder .../pending/nginx already
# exists" (YunoHost empties it at the start of each run; the cause was the hook name 99-nginx, see above); kept as cleanup.
ynh_regen_nginx() {
    local attente="${NGINX_HARDENING_YNH_PENDING:-/var/cache/yunohost/regenconf/pending}/nginx" rc=0
    rm -rf -- "$attente" 2>/dev/null || true
    run yunohost tools regen-conf nginx "$@" || rc=$?
    [[ " $* " == *" --dry-run "* ]] && { rm -rf -- "$attente" 2>/dev/null || true; }
    return "$rc"
}

YNH_HOOK_MARQUE="# nginx-hardening.sh: buffered access_log hook (ACCESS_LOG_BUFFER, ACCESS_LOG_FLUSH)"

# ynh_hook_contenu: text of the conf_regen hook, with the values of ACCESS_LOG_BUFFER and ACCESS_LOG_FLUSH.
ynh_hook_contenu() {
    cat <<HOOK
#!/bin/bash
$YNH_HOOK_MARQUE
# Written by nginx-hardening.sh --update: do not edit, set ACCESS_LOG_BUFFER / ACCESS_LOG_FLUSH and run it again.
# Adds "buffer=${ACCESS_LOG_BUFFER} flush=${ACCESS_LOG_FLUSH}" to the access_log of the nginx files that YunoHost generates
# (pending files, before they are compared and applied). Arguments: \$1 = pre|post, \$2 = force, \$3 = dry_run, \$4 = pending folder.
[[ "\${1:-}" == "pre" && -n "\${4:-}" ]] || exit 0
d="\$4/../nginx/etc/nginx"
[[ -d "\$d" ]] || exit 0
find "\$d" -type f \\( -name '*.conf' -o -name '*.inc' \\) -print0 | xargs -0 -r sed -i -E \\
    -e '/blocked-probes\\.log|buffer=|syslog:|\\\$/b' \\
    -e 's#^([[:space:]]*access_log[[:space:]]+/[^[:space:];]+)[[:space:]]*;#\\1 combined buffer=${ACCESS_LOG_BUFFER} flush=${ACCESS_LOG_FLUSH};#' \\
    -e 's#^([[:space:]]*access_log[[:space:]]+/[^[:space:];]+[[:space:]]+[A-Za-z_][A-Za-z0-9_]*)[[:space:]]*;#\\1 buffer=${ACCESS_LOG_BUFFER} flush=${ACCESS_LOG_FLUSH};#'
exit 0
HOOK
}

# ynh_diff_analyse: reads the JSON of "yunohost tools regen-conf nginx --dry-run --with-diff --output-as json" on stdin;
# prints "NOTRE<TAB>file" when the only differences are the buffer= flush= suffix of access_log lines or blank/final newline
# changes, otherwise "AUTRE<TAB>file". Unreadable JSON: exit 2.
ynh_diff_analyse() {
    python3 -c '
import json, re, sys
try:
    data = json.load(sys.stdin)
except Exception:
    sys.exit(2)
pending = ((data.get("nginx") or {}).get("pending") or {})
suffixe = re.compile(r"^(\s*access_log\s+\S+)(?:\s+combined)?\s+buffer=\S+\s+flush=[^;\s]+\s*;")
def norm(l):
    l = l.rstrip()
    m = suffixe.match(l)
    if m:
        return m.group(1) + ";"
    return re.sub(r"^(\s*access_log\s+\S+)\s+combined\s*;", r"\1;", l)
for chemin, info in sorted(pending.items()):
    info = info or {}
    diff = info.get("diff")
    if info.get("status") != "modified" or not isinstance(diff, str):
        print("AUTRE\t" + chemin)
        continue
    moins, plus = [], []
    for l in diff.splitlines():
        if l.startswith(("---", "+++", "@@")):
            continue
        if l.startswith("-"):
            moins.append(norm(l[1:]))
        elif l.startswith("+"):
            plus.append(norm(l[1:]))
    moins = sorted(x for x in moins if x.strip())
    plus = sorted(x for x in plus if x.strip())
    print(("NOTRE" if moins == plus else "AUTRE") + "\t" + chemin)
'
}

# ynh_journaux_tampon (2.143, YunoHost only, called by nginx_journaux_tampon): hook, then regen-conf. Sets NJT_YNH_GERES
# (files managed by regen-conf, mapped to NGINX_HARDENING_NGINX_DIR): nginx_journaux_tampon never edits them.
ynh_journaux_tampon() {
    local dir="${NGINX_HARDENING_NGINX_DIR:-/etc/nginx}" hook="${NGINX_HARDENING_YNH_HOOK:-/etc/yunohost/hooks.d/conf_regen/99-nginx_buffer}"
    local regen="${NGINX_HARDENING_YNH_REGENCONF:-/etc/yunohost/regenconf.yml}" f contenu="" json etat chemin
    local actif=1 hook_ok=1 racine="$EUID"
    local -a notres=() autres=()
    NJT_YNH_GERES=()
    for f in "$dir"/conf.d/*.conf "$dir"/conf.d/*.inc "$dir"/nginx.conf; do
        [[ -f "$f" ]] && NJT_YNH_GERES["$f"]=1
    done
    if [[ -r "$regen" ]]; then
        while IFS= read -r f; do
            NJT_YNH_GERES["$dir/${f#/etc/nginx/}"]=1
        done < <(sed -nE 's#^[[:space:]]+(/etc/nginx/[^:[:space:]]+):.*#\1#p' "$regen")
    fi
    case "${ACCESS_LOG_BUFFER:-off},${ACCESS_LOG_FLUSH:-off}" in off,*|0,*|*,off|*,0) actif=0 ;; esac
    # 2.145: the hook 99-nginx written by 2.143 and 2.144 makes every "regen-conf nginx" fail on YunoHost 12.1: removed (if ours)
    local ancien
    ancien="$(dirname "$hook")/99-nginx"
    if [[ "$ancien" != "$hook" && -f "$ancien" ]] && grep -qF "$YNH_HOOK_MARQUE" "$ancien" 2>/dev/null; then
        if [[ "${CHECK_ONLY:-0}" == "1" || "$racine" -ne 0 ]]; then
            fail "YunoHost : l'ancien hook $ancien (2.143) fait échouer tout « regen-conf nginx » (« Folder .../pending/nginx already exists ») : --update le remplace par $(basename "$hook")."
            hook_ok=0
        elif rm -f "$ancien"; then
            pass "YunoHost : ancien hook $ancien retiré (il faisait échouer « regen-conf nginx »)."
        fi
    fi
    if (( actif )); then
        contenu=$(ynh_hook_contenu)
        if [[ -f "$hook" && "$(cat "$hook" 2>/dev/null)" == "$contenu" ]]; then
            pass "YunoHost : hook $hook à jour (buffer=${ACCESS_LOG_BUFFER} flush=${ACCESS_LOG_FLUSH} ajoutés par regen-conf)."
        elif [[ -f "$hook" ]] && ! grep -qF "$YNH_HOOK_MARQUE" "$hook" 2>/dev/null; then
            warn "YunoHost : $hook existe et n'a pas été écrit par ce programme : non modifié ; buffer= non géré par regen-conf."
            hook_ok=0
        elif [[ "${CHECK_ONLY:-0}" == "1" || "$racine" -ne 0 ]]; then
            warn "YunoHost : hook $hook $([[ -f "$hook" ]] && echo différent || echo absent) : --update l'installe (buffer= et flush= ajoutés par regen-conf, sans modifier les fichiers de YunoHost à la main)."
            hook_ok=0
        else
            if declare -F journal_preparer >/dev/null; then
                journal_preparer "$hook" || warn "Journal : $hook non consigné (--revert-base ne le retirera pas)."
            fi
            if mkdir -p "$(dirname "$hook")" 2>/dev/null && printf '%s\n' "$contenu" > "$hook.tmp.$$" && chmod 755 "$hook.tmp.$$" && mv -f "$hook.tmp.$$" "$hook"; then
                pass "YunoHost : hook $hook installé : regen-conf ajoute buffer=${ACCESS_LOG_BUFFER} flush=${ACCESS_LOG_FLUSH} aux access_log."
            else
                rm -f "$hook.tmp.$$"
                fail "YunoHost : écriture de $hook impossible : regen-conf non lancé."
                return 0
            fi
        fi
    elif [[ -f "$hook" ]] && grep -qF "$YNH_HOOK_MARQUE" "$hook" 2>/dev/null; then
        if [[ "${CHECK_ONLY:-0}" == "1" || "$racine" -ne 0 ]]; then
            warn "YunoHost : ACCESS_LOG_BUFFER=off mais le hook $hook est présent : --update le retire / --update removes it."
            hook_ok=0
        elif rm -f "$hook"; then
            pass "YunoHost : ACCESS_LOG_BUFFER=off : hook $hook retiré."
        fi
    fi
    if ! command -v yunohost >/dev/null 2>&1 || ! command -v python3 >/dev/null 2>&1; then
        warn "YunoHost : commande yunohost ou python3 introuvable : regen-conf nginx non vérifié."
        return 0
    fi
    if [[ "$racine" -ne 0 ]]; then
        sans_root_verif "YunoHost : yunohost tools regen-conf nginx --dry-run"
        return 0
    fi
    json=$(ynh_regen_nginx --dry-run --with-diff --output-as json 2>/dev/null) || {
        warn "YunoHost : yunohost tools regen-conf nginx --dry-run a échoué (relancer à la main pour voir l'erreur)."
        return 0
    }
    while IFS=$'\t' read -r etat chemin; do
        [[ -n "$chemin" ]] || continue
        if [[ "$etat" == "NOTRE" ]]; then notres+=("$chemin"); else autres+=("$chemin"); fi
    done < <(printf '%s' "$json" | ynh_diff_analyse) || true
    if (( ${#notres[@]} == 0 && ${#autres[@]} == 0 )); then
        pass "YunoHost : configuration nginx identique à celle de regen-conf (aucun fichier « manually modified »)."
        return 0
    fi
    if (( ${#autres[@]} > 0 )); then
        warn "YunoHost : ${#autres[@]} fichier(s) avec des changements faits à la main autres que buffer= : regen-conf NON forcé, à examiner avec « yunohost tools regen-conf nginx --dry-run --with-diff » : ${autres[*]}"
        return 0
    fi
    if (( ! hook_ok )) || [[ "${CHECK_ONLY:-0}" == "1" ]]; then
        warn "YunoHost : ${#notres[@]} fichier(s) « manually modified » par buffer= (ajouté par ce programme) : --update installe le hook puis lance « yunohost tools regen-conf nginx --force » / --update repairs them : ${notres[*]}"
        return 0
    fi
    if ! run nginx -t >/dev/null 2>&1; then
        warn "YunoHost : nginx -t échoue déjà : regen-conf nginx --force non lancé (corriger d'abord nginx -t)."
        return 0
    fi
    if ynh_regen_nginx --force >/dev/null 2>&1 && run nginx -t >/dev/null 2>&1; then
        nginx_appliquer || true
        pass "YunoHost : ${#notres[@]} fichier(s) rendus à regen-conf (yunohost tools regen-conf nginx --force), buffer= conservé par le hook ; nginx -t réussi : ${notres[*]}"
    else
        fail "YunoHost : yunohost tools regen-conf nginx --force ou nginx -t a échoué : vérifier avec « yunohost tools regen-conf nginx --dry-run --with-diff » et « nginx -t »."
    fi
    return 0
}

# nginx_journaux_tampon (2.109, --update; Odoo and BBB since 2.110): every access_log of the configuration in effect (files of NGINX_HARDENING_NGINX_DIR
# and of the nginx folder of BBB, flattened) gets « buffer=ACCESS_LOG_BUFFER flush=ACCESS_LOG_FLUSH »: nginx writes the lines by blocks (64 KiB, at
# least every 10 s) instead of one small write per request. A directive without a format gets « combined » first (nginx reads the 2nd word as the
# format name: « access_log FILE buffer=64k; » is refused). Left out: access_log off, syslog:, a file name with a variable (nginx refuses buffered
# logs with variables), gzip or flush already there, blocked-probes.log (the jail nginx-blocked-probes must see the attacks at once), and every
# directive of a log file that already has buffer= somewhere (nginx refuses the same file with conflicting parameters). nginx -t already failing:
# nothing changed. Each file is copied first; nginx -t refuses: every copy is put back, nginx not reloaded, the message of nginx -t is shown.
nginx_journaux_tampon() {
    local dir="${NGINX_HARDENING_NGINX_DIR:-/etc/nginx}" bbb="${NGINX_HARDENING_BBB_NGINX_DIR:-/etc/bigbluebutton/nginx}"
    local lieu texte fic num sauv copie fichiers="" n=0 f args chemin ligne m nouveau sortie
    local re='(^|[{;])[[:space:]]*access_log[[:space:]]+([^;]*);'
    declare -gA NJT_YNH_GERES=()
    if [[ "${APP_NAME:-}" == "yunohost" ]]; then ynh_journaux_tampon; fi    # 2.143: files of regen-conf through a hook
    case "${ACCESS_LOG_BUFFER:-off},${ACCESS_LOG_FLUSH:-off}" in off,*|0,*|*,off|*,0) return 0 ;; esac
    local -A copies=() deja=()
    local -a a_faire=() w=()
    local plat
    plat=$(ws_config_aplatie 2>/dev/null || true)
    while IFS=$'\t' read -r lieu texte; do                  # 1st pass: the log files that already have buffer= somewhere
        texte="${texte%%#*}"
        [[ "$texte" =~ $re ]] || continue
        read -r -a w <<< "${BASH_REMATCH[2]}"
        [[ "${BASH_REMATCH[2]}" == *buffer=* ]] && deja[${w[0]}]=1
    done <<< "$plat"
    while IFS=$'\t' read -r lieu texte; do
        texte="${texte%%#*}"
        [[ "$texte" =~ $re ]] || continue
        args="${BASH_REMATCH[2]}"
        read -r -a w <<< "$args"
        chemin="${w[0]:-}"
        case "$chemin" in ""|off|syslog:*|*blocked-probes.log|*'$'*) continue ;; esac
        [[ -n "${deja[$chemin]:-}" || "$args" == *gzip* || "$args" == *flush=* ]] && continue
        fic="${lieu%:*}"; num="${lieu##*:}"
        [[ ( "$fic" == "$dir"/* || "$fic" == "$bbb"/* ) && -f "$fic" && "$num" =~ ^[0-9]+$ ]] || continue
        [[ -n "${NJT_YNH_GERES[$fic]:-}" ]] && continue      # 2.143: YunoHost regen-conf file, handled by the hook
        a_faire+=("$fic:$num")
    done <<< "$plat"
    if (( ${#a_faire[@]} == 0 )); then
        pass "nginx : journaux d'accès écrits par blocs (buffer=, flush=) ou rien à changer."
        return 0
    fi
    if [[ "${CHECK_ONLY:-0}" == "1" ]]; then
        warn "nginx : ${#a_faire[@]} access_log sans buffer= : une petite écriture sur le disque par requête — --update ajoute « buffer=${ACCESS_LOG_BUFFER} flush=${ACCESS_LOG_FLUSH} » (ACCESS_LOG_BUFFER, ACCESS_LOG_FLUSH)."
        return 0
    fi
    if ! sortie=$(run nginx -t 2>&1); then
        warn "nginx : nginx -t échoue déjà avant ce changement : buffer= et flush= non ajoutés aux ${#a_faire[@]} access_log (corriger d'abord l'erreur de nginx -t, voir l'étape 0a)."
        return 0
    fi
    sauv="${NGINX_HARDENING_BACKUP_DIR:-/var/backups/nginx-hardening}"
    mkdir -p "$sauv" 2>/dev/null || true
    for lieu in "${a_faire[@]}"; do
        fic="${lieu%:*}"; num="${lieu##*:}"
        if [[ -z "${copies[$fic]:-}" ]]; then
            copie="$sauv/$(basename "$fic").$(date +%Y%m%d-%H%M%S).bak"
            cp -p "$fic" "$copie" 2>/dev/null || { fail "nginx : copie de sauvegarde de $fic impossible — ses access_log ne sont pas modifiés."; continue; }
            copies[$fic]="$copie"
            fichiers+="${fichiers:+, }$fic"
        fi
        ligne=$(sed -n "${num}p" "$fic")
        [[ "$ligne" =~ $re ]] || continue
        m="${BASH_REMATCH[0]}"; args="${BASH_REMATCH[2]}"
        read -r -a w <<< "$args"
        if (( ${#w[@]} == 1 )) || [[ "${w[1]}" == *=* ]]; then
            w=("${w[0]}" combined "${w[@]:1}")            # no format: « combined » (the default of nginx), else buffer= would be read as a format name
        fi
        nouveau="${m%"$args;"}${w[*]} buffer=${ACCESS_LOG_BUFFER} flush=${ACCESS_LOG_FLUSH};"
        ligne="${ligne/"$m"/"$nouveau"}"
        NJT_LIGNE="$ligne" awk -v n="$num" 'NR == n {print ENVIRON["NJT_LIGNE"]; next} {print}' "$fic" > "$fic.njt.$$" && cat "$fic.njt.$$" > "$fic" && n=$((n + 1))
        rm -f "$fic.njt.$$"
    done
    (( ${#copies[@]} > 0 )) || return 0
    if sortie=$(run nginx -t 2>&1); then
        nginx_appliquer || true
        pass "nginx : ${n} access_log écrits par blocs (buffer=${ACCESS_LOG_BUFFER} flush=${ACCESS_LOG_FLUSH}) dans ${fichiers} : moins de petites écritures sur les disques ; les lignes arrivent dans les journaux au plus ${ACCESS_LOG_FLUSH} plus tard (blocked-probes.log reste immédiat pour fail2ban) ; nginx -t réussi, nginx rechargé. Sauvegardes dans $sauv"
    else
        for f in "${!copies[@]}"; do cp -p "${copies[$f]}" "$f" 2>/dev/null || true; done
        fail "nginx : buffer= et flush= sur les access_log refusés par nginx -t — anciennes versions restaurées, nginx NON rechargé."
        printf '%s\n' "$sortie" | grep -v 'syntax is ok\|test is successful' | head -5 | sed 's/^/        nginx -t : /'
    fi
    return 0
}

# --- BigBlueButton (2.186): the buffered access_log put back by BBB itself after bbb-install.sh ---
# bbb-install.sh rewrites /etc/nginx/sites-available/bigbluebutton: buffer= and flush= were lost until the next --update. nginx cannot
# replace an access_log from another file (a second directive is added to the first one), so the line of BBB must be edited again.
# BBB runs /etc/bigbluebutton/bbb-conf/apply-config.sh (local changes of the administrator, owned by no package, kept by bbb-install.sh)
# just before it reloads nginx: a short marked block in it runs a script of ours, which edits the line again.
# The script never stops BBB: it always exits 0, and puts the file back if nginx -t refuses the change.
# apply-config.sh is never CREATED here: bbb-install.sh writes its firewall rules in it only when it does not exist.
BBB_TAMPON_DEBUT="# >>> nginx-hardening.sh: buffered access_log >>>"
BBB_TAMPON_FIN="# <<< nginx-hardening.sh: buffered access_log <<<"
BBB_TAMPON_MARQUE="# nginx-hardening.sh: buffered access_log of BigBlueButton (ACCESS_LOG_BUFFER, ACCESS_LOG_FLUSH)"

# bbb_tampon_script SITE: text of the script run by apply-config.sh.
bbb_tampon_script() {
    cat <<SCRIPT
#!/bin/bash
$BBB_TAMPON_MARQUE
# Written by nginx-hardening.sh --update: do not edit, set ACCESS_LOG_BUFFER / ACCESS_LOG_FLUSH and run it again.
# Run by apply-config.sh, before BigBlueButton reloads nginx. Always exits 0: it must never stop an upgrade.
site="$1"
[[ -f "\$site" && -w "\$site" ]] || exit 0
nouveau=""; copie=""
trap 'rm -f "\$nouveau" "\$copie"' EXIT
nouveau=\$(mktemp) || exit 0
copie=\$(mktemp) || exit 0
sed -E \\
    -e '/blocked-probes\\.log|buffer=|flush=|gzip|syslog:|\\\$/b' \\
    -e 's#^([[:space:]]*access_log[[:space:]]+/[^[:space:];]+)[[:space:]]*;#\\1 combined buffer=${ACCESS_LOG_BUFFER} flush=${ACCESS_LOG_FLUSH};#' \\
    -e 's#^([[:space:]]*access_log[[:space:]]+/[^[:space:];]+[[:space:]]+[A-Za-z_][A-Za-z0-9_]*)[[:space:]]*;#\\1 buffer=${ACCESS_LOG_BUFFER} flush=${ACCESS_LOG_FLUSH};#' \\
    "\$site" > "\$nouveau" || exit 0
[[ -s "\$nouveau" ]] || exit 0
if cmp -s "\$nouveau" "\$site"; then exit 0; fi
nginx -t >/dev/null 2>&1 || exit 0
cp -p "\$site" "\$copie" || exit 0
cat "\$nouveau" > "\$site"
if nginx -t >/dev/null 2>&1; then
    echo "  - nginx-hardening.sh: access log written by blocks (buffer=${ACCESS_LOG_BUFFER} flush=${ACCESS_LOG_FLUSH})"
else
    cat "\$copie" > "\$site"
    echo "  - nginx-hardening.sh: buffer= refused by nginx -t, file of BigBlueButton put back"
fi
exit 0
SCRIPT
}

# bbb_apply_sans_bloc FILE: FILE without our marked block.
bbb_apply_sans_bloc() {
    BLOC_D="$BBB_TAMPON_DEBUT" BLOC_F="$BBB_TAMPON_FIN" awk '$0 == ENVIRON["BLOC_D"] {d = 1} !d {print} $0 == ENVIRON["BLOC_F"] {d = 0}' "$1"
}

# bbb_apply_avec_bloc FILE SCRIPT: FILE with our block just after its first line (#!), before any "exit" of the administrator.
bbb_apply_avec_bloc() {
    local bloc
    bloc=$(cat <<BLOC
$BBB_TAMPON_DEBUT
# Managed by nginx-hardening.sh --update (removed with ACCESS_LOG_BUFFER=off).
if [ -x "$2" ]; then "$2" || true; fi
$BBB_TAMPON_FIN
BLOC
)
    bbb_apply_sans_bloc "$1" | BLOC="$bloc" awk '
        NR == 1 && !/^#!/ {print ENVIRON["BLOC"]}
        {print}
        NR == 1 && /^#!/ {print ENVIRON["BLOC"]}'
}

# bbb_tampon_ecrire FILE TEXT: writes TEXT into FILE (journal of --revert-base first); an existing file keeps its owner and mode.
bbb_tampon_ecrire() {
    if declare -F journal_preparer >/dev/null; then
        journal_preparer "$1" || warn "Journal : $1 non consigné (--revert-base ne le retirera pas)."
    fi
    printf '%s\n' "$2" > "$1" 2>/dev/null
}

bbb_tampon_permanent() {
    local dossier="${NGINX_HARDENING_BBB_CONF_DIR:-/etc/bigbluebutton/bbb-conf}" site="${NGINX_HARDENING_BBB_SITE:-/etc/nginx/sites-available/bigbluebutton}"
    local apply script voulu_script="" voulu_apply actif=1 bloc=0 a_nous=0
    apply="$dossier/apply-config.sh"; script="$dossier/nginx-hardening-access-log.sh"
    if [[ "${ACCESS_LOG_BUFFER:-off}" =~ ^(off|0)$ || "${ACCESS_LOG_FLUSH:-off}" =~ ^(off|0)$ ]]; then actif=0; fi
    if [[ -f "$apply" ]] && grep -qxF "$BBB_TAMPON_DEBUT" "$apply" 2>/dev/null; then bloc=1; fi
    if [[ -f "$script" ]] && grep -qxF "$BBB_TAMPON_MARQUE" "$script" 2>/dev/null; then a_nous=1; fi
    if (( ! actif && ! bloc && ! a_nous )); then return 0; fi
    if (( bloc )) && ! grep -qxF "$BBB_TAMPON_FIN" "$apply"; then
        warn "BigBlueButton : fin de notre bloc absente de $apply : fichier non modifié (retirer les lignes de nginx-hardening.sh à la main, puis relancer --update)."
        return 0
    fi
    if (( actif )); then
        if [[ ! -f "$apply" ]]; then
            warn "BigBlueButton : $apply absent : après chaque bbb-install.sh, relancer --update (le journal d'accès écrit par blocs est effacé)."
            return 0
        fi
        if [[ -f "$script" ]] && (( ! a_nous )); then
            warn "BigBlueButton : $script existe et n'a pas été écrit par ce programme : non modifié."
            return 0
        fi
        voulu_script=$(bbb_tampon_script "$site")
        voulu_apply=$(bbb_apply_avec_bloc "$apply" "$script")
        if [[ -x "$script" && "$(cat "$script" 2>/dev/null)" == "$voulu_script" && "$(cat "$apply")" == "$voulu_apply" ]]; then
            if [[ -x "$apply" ]]; then
                pass "BigBlueButton : journal d'accès écrit par blocs, remis automatiquement après bbb-install.sh ($apply)."
            else
                warn "BigBlueButton : $apply n'est pas exécutable : BigBlueButton ne le lance pas (chmod +x $apply)."
            fi
            return 0
        fi
    else
        voulu_apply=$(bbb_apply_sans_bloc "$apply" 2>/dev/null || true)
    fi
    if [[ "${CHECK_ONLY:-0}" == "1" || "$EUID" -ne 0 ]]; then
        warn "BigBlueButton : --update met à jour $apply (journal d'accès écrit par blocs, remis après chaque bbb-install.sh)."
        return 0
    fi
    if (( bloc || actif )); then
        if [[ -z "$voulu_apply" ]] || ! bash -n <<< "$voulu_apply" 2>/dev/null; then
            warn "BigBlueButton : $apply contient une erreur de syntaxe : fichier non modifié (vérifier avec bash -n $apply)."
            return 0
        fi
    fi
    if (( actif )); then
        if ! { bbb_tampon_ecrire "$script" "$voulu_script" && chmod 755 "$script" && bbb_tampon_ecrire "$apply" "$voulu_apply"; }; then
            fail "BigBlueButton : écriture impossible dans $dossier : après chaque bbb-install.sh, relancer --update."
            return 0
        fi
        pass "BigBlueButton : le journal d'accès écrit par blocs sera remis automatiquement après chaque bbb-install.sh (bloc ajouté dans $apply)."
        if [[ ! -x "$apply" ]]; then
            warn "BigBlueButton : $apply n'est pas exécutable : BigBlueButton ne le lance pas (chmod +x $apply)."
        fi
    else
        if (( bloc )) && ! bbb_tampon_ecrire "$apply" "$voulu_apply"; then
            fail "BigBlueButton : écriture impossible dans $dossier : notre bloc n'est pas retiré."
            return 0
        fi
        if (( a_nous )); then rm -f "$script"; fi
        pass "BigBlueButton : ACCESS_LOG_BUFFER=off : notre bloc est retiré de $apply."
    fi
    return 0
}

# creer_modele DESTINATION MODELE: creates the file (mode 644) from doc/MODELE shipped with the programs, otherwise a minimal header.
creer_modele() {
    local dest="$1" modele="$SCRIPT_DIR/doc/$2"
    mkdir -p "$(dirname "$dest")" 2>/dev/null || return 1
    if [[ -r "$modele" ]]; then cp "$modele" "$dest" 2>/dev/null || return 1
    else printf '# %s — voir doc/%s\n' "$(basename "$dest")" "$2" > "$dest" 2>/dev/null || return 1; fi
    chmod 644 "$dest"
}

# migrer_listes: the white list and the places live in /etc/default (outside the archives, publishable without personal data).
# --update: migrates the old list apps/team-ips.list (copied, then renamed .migre) or creates a template; existing files: never modified.
migrer_listes() {
    local blanche="${NGINX_TOOLS_WHITE_LIST:-$LISTES_BLANCHE_DEFAUT}" lieux="${NGINX_TOOLS_IP_LOCATION:-$LISTES_LIEUX_DEFAUT}"
    local ancien="$SCRIPT_DIR/apps/team-ips.list"
    if [[ -f "$blanche" ]]; then
        pass "Liste blanche : $blanche ($(listes_blanche | listes_valides | grep -c . || true) adresses)."
    elif [[ "$CHECK_ONLY" == "1" ]]; then
        if [[ -f "$ancien" ]]; then warn "Liste blanche : ANCIEN emplacement $ancien — --update la migre vers $blanche."
        else warn "Liste blanche absente ($blanche) — --update crée un modèle à remplir (sans elle, aucune adresse n'a accès à la gestion des bases de DEV ni à LAB)."; fi
    elif [[ -f "$ancien" ]]; then
        if cp "$ancien" "$blanche" 2>/dev/null && chmod 644 "$blanche" && mv "$ancien" "$ancien.migre"; then
            pass "Liste blanche migrée : $ancien -> $blanche (l'ancien fichier est renommé .migre : il peut être supprimé)."
        else warn "Migration de $ancien vers $blanche impossible (droits ?) : la copier à la main."; fi
    elif creer_modele "$blanche" nginx-tools-white-list.conf.example; then
        warn "Liste blanche créée VIDE ($blanche) : y mettre les adresses de confiance (équipe), puis relancer --update."
    else
        warn "Liste blanche : impossible de créer $blanche (droits ?)."
    fi
    if [[ -f "$lieux" ]]; then
        pass "Lieux : $lieux ($(listes_lieux | listes_valides | grep -c . || true) plages)."
    elif [[ "$CHECK_ONLY" == "1" ]]; then
        warn "Lieux : aucun fichier ($lieux) — facultatif ; --update crée un modèle (université, bureau : nom d'une plage, affiché par app-log-live.py)."
    elif creer_modele "$lieux" nginx-tools-ip-location.conf.example; then
        pass "Lieux : modèle créé ($lieux) : y décrire vos plages partagées (université…) — facultatif."
    fi
    while IFS= read -r probleme; do [[ -n "$probleme" ]] && warn "Listes : $probleme"; done < <(python3 "$SCRIPT_DIR/apps/_listes.py" --resume 2>/dev/null | sed -n 's/^  ATTENTION //p')
}

# Hardening of BigBlueButton (step 9): file OURS in /etc/bigbluebutton/nginx/ (included by BBB in its block
# server, never overwritten by its updates). Refuses ONLY URLs that BBB never serves; no location of
# BBB is modified (HTML5 client, API, WebRTC: proxy_buffering, timeouts and protocol upgrades intact).
generer_regles_bbb() {
    cat <<'EOF'
# GÉNÉRÉ par nginx-hardening.sh — NE PAS MODIFIER À LA MAIN (relancer nginx-hardening.sh --update).
# Règles de sécurité pour BigBlueButton : URL que BBB ne sert jamais (fichiers cachés, scripts PHP/CGI, WordPress…),
# refusées en 404 par nginx et journalisées dans blocked-probes.log (jail fail2ban nginx-blocked-probes).
location ~ /\.(?!well-known/) {
    access_log /var/log/nginx/blocked-probes.log;
    return 404;
}
location ~* \.(php[0-9]?|phtml|asp|aspx|jsp|cgi|env|bak|swp)$ {
    access_log /var/log/nginx/blocked-probes.log;
    return 404;
}
location ~* ^/(wp-admin|wp-login|wp-content|wp-includes|xmlrpc\.php|phpmyadmin|pma|cgi-bin|vendor/phpunit) {
    access_log /var/log/nginx/blocked-probes.log;
    return 404;
}
EOF
}
# Filtre et jail de nginx-blocked-probes : copie EXACTE (octet pour octet) de nginx-odoo/fail2ban/nginx-blocked-probes.
# {filter,jail}.conf, so that tests/run-all.sh (step 5, cmp) does not report a difference on a BBB server, where these
# files are not deployed and must be written here. A test checks identity with the shipped files.
filtre_blocked_probes() {
    cat <<'EOF'
# Filtre fail2ban : refus des règles de sécurité de nginx (securite-commune.conf : fichiers sensibles, .php, cadriciels,
# objets connectés, wp-*, graphql…), journalisés à part dans blocked-probes.log. Chaque ligne de ce journal est un
# refus CERTAIN : toute ligne compte (format combined_host, adresse en tête de ligne).
[Definition]
failregex = ^<HOST> - \S+ \[
ignoreregex =
EOF
}
jail_blocked_probes() {
    cat <<'EOF'
# Jail : un client qui accumule les refus des règles de sécurité (scanner de fichiers sensibles, de failles connues)
# est repéré. Le bannissement passe par la porte de nginx-log-audit.sh (action nginx-gate-ban), jamais directement :
# sans score >= 3, sans liste blanche et sans contrôle CDN, aucune adresse n'est bannie (2.128).
[nginx-blocked-probes]
enabled  = true
port     = http,https
filter   = nginx-blocked-probes
logpath  = /var/log/nginx/blocked-probes.log
maxretry = 5
findtime = 600
bantime  = 86400
action   = nginx-gate-ban[name=nginx-blocked-probes]
EOF
}
# Action fail2ban : chaque bannissement demandé par une jail est confié à nginx-log-audit.sh --ban, qui refuse sans preuve
# (enquête, score >= 3, liste blanche, relais CDN). La durée est celle de la jail (24 h), pas celle par origine (365 j).
# Chemin du programme = dossier de nginx-hardening.sh au moment de l'installation (--update).
action_nginx_gate_ban() {
    local gate ban mode
    gate="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)/nginx-log-audit.sh"
    # 2.133: rule of the project changed on 2026-12-01 (administrator): an automatic ban no longer waits for the e-mail notifications
    # (SMTP_HOST, NOTIFY_EMAIL_TO): every ban goes through the gate (score >= 3, white list, CDN) and is written in the ban journal
    # (nginx-log-audit.sh --ban-history, reason "fail2ban <jail>"), shown by web-monitor.py --alert-history. Before, without e-mail the
    # action only logged and blocked nothing.
    # 2.133: fail2ban runs the action without HOME (system service): the ban journal (bans.tsv) would go to /.local/state and
    # --ban-history / web-monitor.py --alert-history would not see the automatic bans. HOME of root is given explicitly.
    local maison
    maison=$(getent passwd root 2>/dev/null | cut -d: -f6); maison=${maison:-/root}
    # 2.156: fail2ban kills an action after 60 s by default; the investigation reads the whole history and can wait for another run (lock).
    # On 2026-12-08 the gate was killed before its decision: nothing blocked, nothing recorded. timeout (section Init) is 300 s: 150 s at
    # most for the lock, then at least 150 s for the investigation.
    # 2.168: when the gate does not block (refusal, timeout, error), fail2ban must not keep the address in its jail list: fail2ban records the
    # ban before its action runs and keeps it when the action fails. The removal runs in the background, 5 s later, so that the action
    # returns at once and fail2ban is not asked to unban while it still runs the action.
    # 2.185: code 76 = refused a moment ago, nothing new since (nginx-log-audit.sh 2.204): removed 120 s later, so that the address is not
    # announced as banned at each of its requests. A request during these 2 minutes is still logged, and counted at the next investigation.
    ban="actionban = HOME=\"$maison\" NGINX_TOOLS_LOCK_WAIT=150 \"$gate\" --ban <ip> --yes --no-prompt --ban-days 1 --reason \"fail2ban <name>\" || { [ \$? -eq 76 ] && d=120 || d=5; (sleep \$d && fail2ban-client set <name> unbanip <ip>) >/dev/null 2>&1 & }"
    mode="bannissement après la porte de nginx-log-audit.sh, consigné dans le journal des bannissements (--ban-history)"
    cat <<EOF
# Action fail2ban : un bannissement passe par la porte de nginx-log-audit.sh (score >= 3, liste blanche, CDN).
# Mode actuel : $mode.
# Généré par nginx-hardening.sh (--update) : ne pas modifier à la main.
[Definition]
actionstart =
actionstop =
actioncheck =
$ban
actionunban =

[Init]
timeout = 300
EOF
}
# --- Default server of nginx (2.183): probes sent to the raw IP address or to an unknown name ---
# The refusals above live in the server block of BigBlueButton or of each YunoHost domain. A request without a known name goes to the
# default server, which has none of them: its lines are in access.log only, so the jail nginx-blocked-probes never saw them (2026-12-23:
# 85.11.167.37, 955 requests on YunoHost and 304 on BigBlueButton, never banned). One file at the http level, no server block touched:
# a second access_log, written only for the probes (if=$nh_probe). nginx applies it to the servers WITHOUT their own access_log, that is
# to the default server; the site and the domains have their own access_log and keep their behaviour. The answer to the client is unchanged.
# It is ADDED to the access_log of nginx.conf (same level): without one there, it would replace the default log, so nothing is written.
DEFAULT_PROBES_NAME="zz-nginx-hardening-default-server.conf"
generer_sondes_defaut() {
    cat <<'DEFAUT'
# GENERATED by nginx-hardening.sh - do not edit by hand (rewritten by --update).
# Attack probes ($nh_probe, zz-nginx-hardening-probes.conf) received by the servers without their own access_log (default server: raw IP
# address, unknown name), also written to blocked-probes.log (jail nginx-blocked-probes; bans through the gate of nginx-log-audit.sh).
access_log /var/log/nginx/blocked-probes.log nh_combined_host if=$nh_probe;
DEFAUT
}
default_server_probes() {
    local dir="${NGINX_HARDENING_NGINX_DIR:-/etc/nginx}" f i a_jour=1 sortie_t
    local -a fichiers=() contenus=() anciens=()
    [[ -r "$dir/nginx.conf" ]] || return 0
    if ! grep -qE '^[[:space:]]*access_log[[:space:]]+/var/log/nginx/access\.log([[:space:]]|;)' "$dir/nginx.conf" \
       || ! grep -qE '^[[:space:]]*include[[:space:]]+(/etc/nginx/)?conf\.d/\*\.conf;' "$dir/nginx.conf"; then
        warn "Serveur nginx par défaut : nginx.conf n'écrit pas access.log ou n'inclut pas conf.d/*.conf : ces sondes ne sont pas surveillées (à examiner)."
        return 0
    fi
    fichiers=("$dir/conf.d/$YNH_PROBES_FORMAT_NAME" "$dir/conf.d/$YNH_PROBES_MAP_NAME" "$dir/conf.d/$DEFAULT_PROBES_NAME")
    contenus=("$(generer_ynh_probes_format)" "$(generer_ynh_probes_map)" "$(generer_sondes_defaut)")
    for i in "${!fichiers[@]}"; do
        [[ -f "${fichiers[$i]}" && "$(cat "${fichiers[$i]}")" == "${contenus[$i]}" ]] || a_jour=0
    done
    if (( a_jour )); then
        pass "Serveur nginx par défaut : sondes vers l'adresse IP ou un nom inconnu écrites dans blocked-probes.log (vues par fail2ban)."
        return 0
    fi
    if [[ "$CHECK_ONLY" == "1" || "$EUID" -ne 0 ]]; then
        warn "Serveur nginx par défaut : sondes vers l'adresse IP ou un nom inconnu invisibles pour fail2ban (access.log seulement) ; --update les écrit aussi dans blocked-probes.log."
        return 0
    fi
    for f in "${fichiers[@]}"; do
        if [[ -f "$f" ]]; then anciens+=("$(cat "$f")"); else anciens+=($'\001'); fi
        if declare -F journal_preparer >/dev/null; then
            journal_preparer "$f" || { fail "Journal : $f non consigné ; aucune modification faite."; return 0; }
        fi
    done
    for i in "${!fichiers[@]}"; do
        printf '%s\n' "${contenus[$i]}" > "${fichiers[$i]}"
        chmod 644 "${fichiers[$i]}"
    done
    if sortie_t=$(run nginx -t 2>&1); then
        nginx_appliquer || true
        pass "Serveur nginx par défaut : sondes vers l'adresse IP ou un nom inconnu maintenant écrites dans blocked-probes.log ; nginx -t réussi, nginx rechargé."
    else
        for i in "${!fichiers[@]}"; do
            if [[ "${anciens[$i]}" == $'\001' ]]; then rm -f "${fichiers[$i]}"; else printf '%s\n' "${anciens[$i]}" > "${fichiers[$i]}"; fi
        done
        fail "Serveur nginx par défaut : nginx -t refuse le journal des sondes : fichiers d'avant restaurés, nginx NON rechargé (détail ci-dessous)."
        nginx_erreur_test "$sortie_t"
    fi
}

durcir_bbb() {
    local dir="${NGINX_HARDENING_BBB_NGINX_DIR:-/etc/bigbluebutton/nginx}" fichier contenu ancien="" tmp
    fichier="$dir/zz-nginx-hardening-security.nginx"
    contenu=$(generer_regles_bbb)
    if ! command -v nginx >/dev/null 2>&1; then
        warn "nginx introuvable — règles de sécurité BBB non vérifiées."
    elif ! run nginx -T 2>/dev/null | grep_q 'include /etc/bigbluebutton/nginx/\*\.nginx'; then
        warn "La configuration nginx de BBB n'inclut pas /etc/bigbluebutton/nginx/*.nginx — règles de sécurité non installées (à examiner)."
    elif [[ -f "$fichier" && "$(cat "$fichier")" == "$contenu" ]]; then
        pass "Règles de sécurité BBB à jour ($fichier)."
    elif [[ "$CHECK_ONLY" == "1" ]]; then
        warn "Règles de sécurité BBB $([[ -f "$fichier" ]] && echo différentes || echo absentes) — --update les installera ($fichier : fichiers cachés, PHP/CGI, WordPress refusés en 404)."
    else
        [[ -f "$fichier" ]] && ancien=$(cat "$fichier")
        mkdir -p "$dir"; tmp=$(mktemp "$dir/.zz-nginx-hardening.XXXXXX")
        printf '%s\n' "$contenu" > "$tmp" && chmod 644 "$tmp" && mv -f "$tmp" "$fichier"
        if sortie_t=$(run nginx -t 2>&1); then
            nginx_appliquer || true
            pass "Règles de sécurité BBB installées ($fichier) ; nginx -t réussi, nginx rechargé."
        else
            if [[ -n "$ancien" ]]; then printf '%s\n' "$ancien" > "$fichier"; else rm -f "$fichier"; fi
            fail "nginx -t refuse les règles de sécurité BBB : ancienne version restaurée, nginx NON rechargé (détail ci-dessous)."
            nginx_erreur_test "$sortie_t"
        fi
    fi
    default_server_probes
    jail_blocked_probes_installer
}

# verifier_bans_effectifs (2.175): does each ban really block? nginx-log-audit.sh --repair-bans looks (--check) or repairs (--update): order of
# the ufw rules, bans of fail2ban without a firewall rule. Its bans go through its gate (score, white list, ban journal).
verifier_bans_effectifs() {
    local audit="$SCRIPT_DIR/nginx-log-audit.sh" sortie="" rc=0 cause=""
    local -a args=(--repair-bans --no-prompt)
    [[ -r "$audit" ]] || return 0
    # 2.176: this step never runs inside itself. nginx-log-audit.sh runs nginx-hardening.sh --check at the start of a report: the two programs
    # started each other without end (1450 processes on 2026-12-19). Two independent stops: this variable, and the check skipped in the child.
    if [[ -n "${NGINX_TOOLS_BANS_CHECK:-}" ]]; then sans_objet "contrôle des bannissements sans effet (déjà en cours)"; return 0; fi
    if ! grep_q -F DO_REPAIR_BANS=1 "$audit"; then
        sans_objet "contrôle des bannissements sans effet (nginx-log-audit.sh 2.175 ou plus récent requis)"; return 0
    fi
    if [[ "$EUID" -ne 0 ]]; then sans_root_verif "Bannissements réellement appliqués"; return 0; fi
    [[ "$CHECK_ONLY" == "1" ]] || args+=(--yes)
    [[ -n "${APP_NAME:-}" ]] && args+=(--app "$APP_NAME")
    if [[ "$VERBOSE" == "1" ]]; then args+=(--verbose); fi
    # Written directly in the display language: its messages are in its own catalogue, not in the one of this program
    sortie=$(env -u NGINX_TOOLS_I18N NGINX_TOOLS_BANS_CHECK=1 NGINX_LOG_AUDIT_SKIP_SETUP_CHECK=1 NGINX_TOOLS_LANG="${NGINX_TOOLS_I18N_LANGUE:-fr}" timeout --foreground 900 bash "$audit" "${args[@]}" </dev/null 2>&1) || rc=$?
    printf '%s\n' "$sortie" | sed 's/\x1b\[[0-9;]*m//g' | { grep -E '^  \[(OK|ATTN|FAIL)\]' || true; } | sed 's/^/       /'
    case "$rc" in
        0) pass "Bannissements : chacun bloque vraiment." ;;
        3) if [[ "$CHECK_ONLY" == "1" ]]; then fail "Bannissements sans effet trouvés (relancer avec --update pour les réparer)."
           else warn "Bannissements : il reste un point à corriger (ci-dessus)."; fi ;;
        *) # 2.182: the cause is shown. Run by hand, the program can succeed where the timer fails (2026-12-22: no HOME under systemd).
           cause=$(printf '%s\n' "$sortie" | sed 's/\x1b\[[0-9;]*m//g' | { grep -E 'unbound variable|ERR(EUR|OR)|: line [0-9]+:' || true; } | tail -1 | cut -c1-200)
           fail "Bannissements : contrôle ou réparation en échec (code $rc) ; détail : nginx-log-audit.sh --repair-bans.${cause:+ [$cause]}" ;;
    esac
}
# jail_blocked_probes_installer (2.146, from durcir_bbb): jail nginx-blocked-probes and the gate action, for BigBlueButton and
# YunoHost (files written here: the nginx-odoo configuration is not deployed there).
jail_blocked_probes_installer() {
    if command -v fail2ban-client >/dev/null 2>&1; then
        # 2.128: the jail and the gate action are rewritten when their content differs (servers installed before 2.128 are migrated).
        if [[ -f /etc/fail2ban/filter.d/nginx-blocked-probes.conf && -f /etc/fail2ban/action.d/nginx-gate-ban.conf \
              && "$(cat /etc/fail2ban/jail.d/nginx-blocked-probes.conf 2>/dev/null)" == "$(jail_blocked_probes)" \
              && "$(cat /etc/fail2ban/action.d/nginx-gate-ban.conf)" == "$(action_nginx_gate_ban)" ]]; then
            pass "Jail nginx-blocked-probes à jour : les bannissements passent par la porte de nginx-log-audit.sh."
            F2B_INSTALLED_JAILS+=(nginx-blocked-probes)
        # 2.175: the content of the action was not compared: an action written before 2.133 (it only logged, without e-mail settings) stayed for
        # good, and fail2ban announced bans that blocked nothing (bbb3, 2026-12-19).
        elif [[ "$CHECK_ONLY" == "1" && -f /etc/fail2ban/action.d/nginx-gate-ban.conf ]] \
             && ! grep_q -E '^actionban = .*--ban <ip>' /etc/fail2ban/action.d/nginx-gate-ban.conf; then
            fail "Action fail2ban nginx-gate-ban ancienne : les bannissements annoncés par fail2ban ne bloquent rien (relancer avec --update pour la corriger)."
        elif [[ "$CHECK_ONLY" == "1" ]]; then
            warn "Jail nginx-blocked-probes absente ou ancienne (bannissement direct) — --update la migrera vers la porte nginx-log-audit.sh."
        else
            mkdir -p /etc/fail2ban/filter.d /etc/fail2ban/jail.d /etc/fail2ban/action.d
            # 2.127: consigné dans le journal avant l'écriture (--revert-base) ; 2.128: l'action nginx-gate-ban aussi
            if journal_preparer /etc/fail2ban/filter.d/nginx-blocked-probes.conf && journal_preparer /etc/fail2ban/action.d/nginx-gate-ban.conf \
               && journal_preparer /etc/fail2ban/jail.d/nginx-blocked-probes.conf; then
                filtre_blocked_probes > /etc/fail2ban/filter.d/nginx-blocked-probes.conf
                action_nginx_gate_ban > /etc/fail2ban/action.d/nginx-gate-ban.conf
                jail_blocked_probes > /etc/fail2ban/jail.d/nginx-blocked-probes.conf
            else
                fail "Journal : fichiers nginx-blocked-probes non consignés ; aucune modification faite."
                return 0                # 2.157: "installed" was then announced (and fail2ban restarted) although nothing was written
            fi
            [[ -e /var/log/nginx/blocked-probes.log ]] || { touch /var/log/nginx/blocked-probes.log; chown --reference=/var/log/nginx /var/log/nginx/blocked-probes.log 2>/dev/null || true; }
            pass "Jail nginx-blocked-probes installée (5 refus en 10 min : bannissement 24 h seulement si nginx-log-audit.sh le confirme)."
            NEED_FAIL2BAN_RESTART=1
            F2B_INSTALLED_JAILS+=(nginx-blocked-probes)
        fi
    fi
}

# --- YunoHost (2.146): refusal of the attack probes BEFORE the SSO, written to blocked-probes.log ---
# On YunoHost every unknown URL is redirected to the SSO (302 then the login page, 200): a scan of /.env, /.git/HEAD,
# /wp-login.php or /localstart.cgi gets nothing, but leaves no 404 and no refusal either, so no jail ever sees it (PROD
# 2026-12-04: 11 jails, 0 failure, blocked-probes.log empty since 2026-11-25). Two generated files:
#  - /etc/nginx/conf.d/000-nginx-hardening-log-format.conf (http level, 2.150): the log_format of blocked-probes.log. Its name sorts
#    before the domain files: nginx reads the domain files (equipe..., nuage...) before zz-*, and a log_format must be known first;
#  - /etc/nginx/conf.d/zz-nginx-hardening-probes.conf (http level): the maps that recognize a probe ($nh_probe);
#  - /etc/nginx/conf.d/<domain>.d/000-nginx-hardening-probes.conf (server level, included by YunoHost in the 443 block of
#    each domain; these folders are never touched by regen-conf): "if ($nh_probe) { return 404; }" and a second access_log,
#    blocked-probes.log, written only for these requests (if=$nh_probe), read by the jail nginx-blocked-probes.
# The return is in the server rewrite phase: before the choice of a location (the "location ^~ /" of the applications does
# not hide it) and before the access phase of ssowat. Only paths that none of the applications serves are refused; the
# Nextcloud WebDAV paths (remote.php, public.php: synchronized folders can hold .git or .env files) and /.well-known/ are
# never refused; nor are the requests of the server itself (127.0.0.0/8, ::1: yunohost-portal-api, tests).
YNH_PROBES_MAP_NAME="zz-nginx-hardening-probes.conf"
YNH_PROBES_FORMAT_NAME="000-nginx-hardening-log-format.conf"
# generer_ynh_probes_format (2.150): the log_format of blocked-probes.log, in its own file (see the header): nginx must know it when it
# reads the domain files, and those are read before zz-nginx-hardening-probes.conf.
generer_ynh_probes_format() {
    cat <<'FORMAT'
# GENERATED by nginx-hardening.sh (YunoHost) - do not edit by hand (rewritten by --update).
log_format nh_combined_host '$remote_addr - $remote_user [$time_local] "$request" $status $body_bytes_sent '
                            '"$http_referer" "$http_user_agent" host="$host" rl=$request_length '
                            'rt=$request_time urt="$upstream_response_time" us=$upstream_status';
FORMAT
}
YNH_PROBES_SERVER_NAME="000-nginx-hardening-probes.conf"

generer_ynh_probes_map() {
    cat <<'MAP'
# GENERATED by nginx-hardening.sh (YunoHost) - do not edit by hand (rewritten by --update).
# Recognizes the attack probes ($nh_probe = 1): paths that no YunoHost application serves. Used by the files
# conf.d/<domain>.d/000-nginx-hardening-probes.conf (refusal in 404, line in blocked-probes.log, jail nginx-blocked-probes).
# Format of blocked-probes.log: the layout of "combined_host" of the Odoo servers (host="..." names the domain), under its own
# name so that it never collides with a combined_host defined elsewhere.
geo $nh_local {
    default 0;
    127.0.0.0/8 1;
    ::1 1;
}
# Path (decoded and normalized by nginx). The first matching line wins: the exceptions come first.
map $uri $nh_probe_path {
    default 0;
    "~^/\.well-known/" 0;
    "~^/(?:remote|public)\.php/" 0;
    "~*/\.(?:env|git|svn|hg|bzr|docker|aws|ssh|kube|npmrc|pypirc|netrc|htpasswd|htaccess|ds_store|vscode|idea|bash_history|terraform|s3cfg|dev\.vars)(?:[./_-]|$)" 1;
    "~*^/(?:wp-admin|wp-content|wp-includes|wp-json|wordpress)(?:/|$)" 1;
    "~*^/(?:wp-login|wp-config|xmlrpc|wp-cron)\.php" 1;
    "~*/wlwmanifest\.xml$" 1;
    "~*(?:^|/)(?:phpunit|pearcmd|eval-stdin\.php)" 1;
    "~*^/(?:boaform|gponform|hnap1|onvif|developmentserver|cgi-bin)(?:/|$)" 1;
    "~*^/(?:localstart|indice)\.[a-z]+$" 1;
    "~*^/(?:server-status|server-info|actuator|debug/vars|_profiler|telescope|phpinfo\.php|info\.php)(?:/|$)" 1;
    "~*^/[^/]+\.(?:sql|sql\.gz|sql\.zip|bak|old|orig|save|swp|tgz|tar\.gz|7z|rar)$" 1;
    "~*^/(?:config|secrets|credentials|database|docker-compose|application|parameters|appsettings)\.(?:ya?ml|json|ini|env|xml)$" 1;
    "~*/(?:awsconfiguration|service_account|credentials)\.json$" 1;
}
# Full request (raw path and query string): Joomla components, PHP framework exploits (pearcmd, ThinkPHP), path traversal.
map $request_uri $nh_probe_query {
    default 0;
    "~*[?&]option=com_" 1;
    "~*(?:pearcmd|invokefunction|call_user_func_array)" 1;
    "~*(?:\.\./|\.\.%2f|%2e%2e(?:/|%2f|%5c))" 1;
}
# Probe: one of the two maps, and not the server itself.
map "$nh_local$nh_probe_path$nh_probe_query" $nh_probe {
    default 1;
    "~^1" 0;
    "000" 0;
}
# Shared relays (2.188): exit addresses of Cloudflare WARP and iCloud Private Relay. Many people share them and a robot changes address at
# each request: a ban comes too late and would also block ordinary visitors. Only their PROBES are cut without an answer (444).
geo $nh_relay {
    default 0;
    104.28.0.0/16 1;
}
map "$nh_relay$nh_probe" $nh_probe_relay {
    default 0;
    "11" 1;
}
MAP
}

generer_ynh_probes_server() {
    cat <<'SRV'
# GENERATED by nginx-hardening.sh (YunoHost) - do not edit by hand (rewritten by --update).
# Attack probes ($nh_probe, conf.d/zz-nginx-hardening-probes.conf) refused in 404 before the SSO, and written to
# blocked-probes.log (jail nginx-blocked-probes; bans through the gate of nginx-log-audit.sh). Not buffered: fail2ban sees them at once.
# A probe that comes from a shared relay ($nh_probe_relay) gets no answer: connection closed (444), still written to blocked-probes.log.
access_log /var/log/nginx/blocked-probes.log nh_combined_host if=$nh_probe;
if ($nh_probe_relay) {
    return 444;
}
if ($nh_probe) {
    return 404;
}
SRV
}

# ynh_domaines_inclus: the domains of YunoHost whose 443 block includes conf.d/<domain>.d/*.conf (one per line).
ynh_domaines_inclus() {
    local dir="${NGINX_HARDENING_NGINX_DIR:-/etc/nginx}" texte d f
    texte=$(run nginx -T 2>/dev/null || true)
    for f in "$dir"/conf.d/*.d; do
        [[ -d "$f" ]] || continue
        d=$(basename "$f" .d)
        [[ "$d" == "default" || ! -f "$dir/conf.d/$d.conf" ]] && continue
        grep -qF "include /etc/nginx/conf.d/$d.d/*.conf" <<<"$texte" && printf '%s\n' "$d"
    done
}

# --- YunoHost (2.148): the same refusal on port 80 ---
# The port 80 block of each domain (redirection to https) includes no conf.d/<domain>.d/ file: a scan in plain http got its
# 301 and was never refused (PROD 2026-12-06: 39 requests ".../.git/config" of 195.178.110.28, all in 301). The conf_regen
# hook 99-nginx_probes adds, in the files that YunoHost generates, after the first "server_name <domain>;" (the port 80
# block), "include /etc/nginx/conf.d/<domain>.d/000-nginx-hardening-probes.conf;", for the domains that have that file.
# Same mechanism as 99-nginx_buffer: the files stay managed by regen-conf (a plain regen-conf applies them, no --force).
YNH_PROBES_HOOK_MARQUE="# nginx-hardening.sh: port 80 probes hook (000-nginx-hardening-probes.conf)"
ynh_probes_hook_contenu() {
    cat <<HOOK
#!/bin/bash
$YNH_PROBES_HOOK_MARQUE
# Written by nginx-hardening.sh --update: do not edit. Adds the refusal of the attack probes to the port 80 block of each domain
# (pending files of YunoHost, before they are compared and applied). Arguments: \$1 = pre|post, \$2 = force, \$3 = dry_run, \$4 = pending folder.
[[ "\${1:-}" == "pre" && -n "\${4:-}" ]] || exit 0
d="\$4/../nginx/etc/nginx/conf.d"
[[ -d "\$d" ]] || exit 0
for f in "\$d"/*.conf; do
    [[ -f "\$f" ]] || continue
    dom=\$(basename "\$f" .conf)
    [[ -f "/etc/nginx/conf.d/\$dom.d/$YNH_PROBES_SERVER_NAME" ]] || continue
    grep -qF "$YNH_PROBES_SERVER_NAME" "\$f" && continue
    re=\${dom//./\\\\.}
    sed -i -E "0,/^([[:space:]]*)server_name[[:space:]]+\$re;/s##&\\n\\1include /etc/nginx/conf.d/\$dom.d/$YNH_PROBES_SERVER_NAME;#" "\$f"
done
exit 0
HOOK
}

# ynh_probes_port80 (2.148, called by durcir_yunohost once the refusal is in place): hook, then a plain regen-conf of nginx.
ynh_probes_port80() {
    local dir="${NGINX_HARDENING_NGINX_DIR:-/etc/nginx}" hook="${NGINX_HARDENING_YNH_PROBES_HOOK:-/etc/yunohost/hooks.d/conf_regen/99-nginx_probes}"
    local contenu d manque=0
    local -a domaines=("$@")
    contenu=$(ynh_probes_hook_contenu)
    for d in "${domaines[@]}"; do
        grep -qF "include /etc/nginx/conf.d/$d.d/$YNH_PROBES_SERVER_NAME" "$dir/conf.d/$d.conf" 2>/dev/null || manque=$((manque + 1))
    done
    if [[ -f "$hook" && "$(cat "$hook")" == "$contenu" ]] && (( manque == 0 )); then
        pass "YunoHost : sondes refusées aussi sur le port 80 (hook $hook)."
        return 0
    fi
    if [[ -f "$hook" ]] && ! grep -qF "$YNH_PROBES_HOOK_MARQUE" "$hook" 2>/dev/null; then
        warn "YunoHost : $hook existe et n'a pas été écrit par ce programme : non modifié ; port 80 non protégé."
        return 0
    fi
    if [[ "$CHECK_ONLY" == "1" || "$EUID" -ne 0 ]]; then
        warn "YunoHost : sondes en http (port 80) redirigées en 301 sans être refusées sur $manque domaine(s) : --update installe le hook $hook puis lance « yunohost tools regen-conf nginx » / --update covers port 80."
        return 0
    fi
    if [[ ! -f "$hook" || "$(cat "$hook")" != "$contenu" ]]; then
        if declare -F journal_preparer >/dev/null; then
            journal_preparer "$hook" || warn "Journal : $hook non consigné (--revert-base ne le retirera pas)."
        fi
        if ! { mkdir -p "$(dirname "$hook")" && printf '%s\n' "$contenu" > "$hook.tmp.$$" && chmod 755 "$hook.tmp.$$" && mv -f "$hook.tmp.$$" "$hook"; }; then
            rm -f "$hook.tmp.$$"
            fail "YunoHost : écriture de $hook impossible : port 80 non protégé."
            return 0
        fi
    fi
    if ! command -v yunohost >/dev/null 2>&1; then
        warn "YunoHost : commande yunohost introuvable : regen-conf nginx non lancé."
        return 0
    fi
    if ynh_regen_nginx >/dev/null 2>&1 && run nginx -t >/dev/null 2>&1; then
        manque=0
        for d in "${domaines[@]}"; do
            grep -qF "include /etc/nginx/conf.d/$d.d/$YNH_PROBES_SERVER_NAME" "$dir/conf.d/$d.conf" 2>/dev/null || manque=$((manque + 1))
        done
        if (( manque == 0 )); then
            nginx_appliquer || true
            pass "YunoHost : sondes refusées aussi sur le port 80 (${#domaines[@]} domaine(s), regen-conf nginx, nginx -t réussi)."
        else
            warn "YunoHost : $manque domaine(s) sans le refus sur le port 80 après regen-conf (fichier « manually modified » ?) : « yunohost tools regen-conf nginx --dry-run --with-diff »."
        fi
    else
        fail "YunoHost : yunohost tools regen-conf nginx ou nginx -t a échoué : vérifier avec « yunohost tools regen-conf nginx --dry-run --with-diff » et « nginx -t »."
    fi
}

# durcir_yunohost (2.146, step 9): the two files above, nginx -t, reload; restored when nginx -t refuses them.
# --- YunoHost (2.164): style sheet of the portal of each domain ---
# YunoHost 12 serves /yunohost/sso/customassets/custom.css from /usr/share/yunohost/portal/customassets/<domain>.custom.css, a
# file that exists only when a custom CSS was entered in the settings of the domain. Without it, every page of the portal wrote
# "open() ... failed (2: No such file or directory)" at the [error] level in the nginx error log, shown as an alert by
# app-log-live.py (2026-12-14, equipe.rencontres-linux.quebec). An empty file per domain removes these 404: YunoHost writes the
# same file when a CSS is entered in the panel (it replaces the empty one), and --revert-base removes the files created here
# (journal). The domains come from ynh_domaines_inclus (nginx configuration), never from a log line.
ynh_custom_css() {   # ynh_custom_css DOMAIN...
    local dossier="${NGINX_HARDENING_YNH_CUSTOMASSETS:-/usr/share/yunohost/portal/customassets}" d f
    local -a manquants=()
    (( $# > 0 )) && [[ -d "$dossier" ]] || return 0                     # YunoHost 11: no such portal folder
    run nginx -T 2>/dev/null | grep -qF "/yunohost/sso/customassets/" || return 0    # no nginx rule: no 404 to avoid
    for d in "$@"; do
        renom_valide "$d" || continue                                   # a domain name only: it becomes a file name
        [[ -e "$dossier/$d.custom.css" ]] || manquants+=("$d")
    done
    if (( ${#manquants[@]} == 0 )); then
        pass "YunoHost : feuille de style du portail présente pour $# domaine(s) (aucune erreur 404 sur /yunohost/sso/customassets/custom.css)."
        return 0
    fi
    if [[ "$CHECK_ONLY" == "1" || "$EUID" -ne 0 ]]; then
        warn "YunoHost : $dossier/<domaine>.custom.css absent pour ${manquants[*]} : chaque page du portail écrit une erreur 404 dans le journal d'erreurs de nginx ; --update crée un fichier vide par domaine."
        return 0
    fi
    for d in "${manquants[@]}"; do
        f="$dossier/$d.custom.css"
        if declare -F journal_preparer >/dev/null; then
            journal_preparer "$f" || { fail "Journal : $f non consigné ; fichier non créé."; continue; }
        fi
        if : > "$f" && chmod 644 "$f"; then
            pass "YunoHost : $f créé (vide) : plus d'erreur 404 sur la feuille de style du portail de $d."
        else
            fail "YunoHost : impossible de créer $f."
        fi
    done
}

durcir_yunohost() {
    local dir="${NGINX_HARDENING_NGINX_DIR:-/etc/nginx}" carte format contenu_carte contenu_format contenu_srv d f n=0 a_jour=1
    local -a domaines=() fichiers=() anciens=()
    carte="$dir/conf.d/$YNH_PROBES_MAP_NAME"
    format="$dir/conf.d/$YNH_PROBES_FORMAT_NAME"
    contenu_carte=$(generer_ynh_probes_map)
    contenu_format=$(generer_ynh_probes_format)
    contenu_srv=$(generer_ynh_probes_server)
    if ! command -v nginx >/dev/null 2>&1; then
        warn "nginx introuvable : refus des sondes YunoHost non vérifié."
        return 0
    fi
    mapfile -t domaines < <(ynh_domaines_inclus)
    if (( ${#domaines[@]} == 0 )); then
        warn "YunoHost : aucun domaine n'inclut conf.d/<domaine>.d/*.conf (nginx -T) : refus des sondes non installé."
        jail_blocked_probes_installer
        return 0
    fi
    ynh_custom_css "${domaines[@]}"
    fichiers=("$format" "$carte")
    for d in "${domaines[@]}"; do fichiers+=("$dir/conf.d/$d.d/$YNH_PROBES_SERVER_NAME"); done
    for f in "${fichiers[@]}"; do
        if [[ "$f" == "$format" ]]; then [[ -f "$f" && "$(cat "$f")" == "$contenu_format" ]] || a_jour=0
        elif [[ "$f" == "$carte" ]]; then [[ -f "$f" && "$(cat "$f")" == "$contenu_carte" ]] || a_jour=0
        else [[ -f "$f" && "$(cat "$f")" == "$contenu_srv" ]] || a_jour=0; fi
    done
    if (( a_jour )); then
        pass "YunoHost : sondes d'attaque refusées avant le SSO sur ${#domaines[@]} domaine(s) (${domaines[*]}) et écrites dans blocked-probes.log."
        ynh_probes_port80 "${domaines[@]}"
    elif [[ "$CHECK_ONLY" == "1" || "$EUID" -ne 0 ]]; then
        warn "YunoHost : sondes d'attaque (/.env, /.git, wp-login.php, localstart.*, ...) redirigées vers le SSO au lieu d'être refusées : aucune jail ne les voit ; --update installe le refus sur ${#domaines[@]} domaine(s) (${domaines[*]})."
        ynh_probes_port80 "${domaines[@]}"
    else
        for f in "${fichiers[@]}"; do
            if [[ -f "$f" ]]; then anciens+=("$(cat "$f")"); else anciens+=($'\001'); fi
            if declare -F journal_preparer >/dev/null; then
                journal_preparer "$f" || { fail "Journal : $f non consigné ; aucune modification faite."; return 0; }
            fi
        done
        for f in "${fichiers[@]}"; do
            if [[ "$f" == "$format" ]]; then printf '%s\n' "$contenu_format" > "$f"
            elif [[ "$f" == "$carte" ]]; then printf '%s\n' "$contenu_carte" > "$f"
            else printf '%s\n' "$contenu_srv" > "$f"; fi
            chmod 644 "$f"
        done
        local journal="${NGINX_HARDENING_PROBES_LOG:-/var/log/nginx/blocked-probes.log}"
        [[ -e "$journal" ]] || { touch "$journal" 2>/dev/null && chown --reference="$(dirname "$journal")" "$journal" 2>/dev/null; } || true
        if sortie_t=$(run nginx -t 2>&1); then
            nginx_appliquer || true
            pass "YunoHost : sondes d'attaque refusées en 404 avant le SSO sur ${#domaines[@]} domaine(s) (${domaines[*]}), écrites dans blocked-probes.log ; nginx -t réussi, nginx rechargé."
            ynh_probes_port80 "${domaines[@]}"
        else
            for f in "${fichiers[@]}"; do
                if [[ "${anciens[$n]}" == $'\001' ]]; then rm -f "$f"; else printf '%s\n' "${anciens[$n]}" > "$f"; fi
                n=$((n + 1))
            done
            fail "YunoHost : nginx -t refuse le refus des sondes : fichiers d'avant restaurés, nginx NON rechargé (détail ci-dessous)."
            nginx_erreur_test "$sortie_t"
        fi
    fi
    default_server_probes
    jail_blocked_probes_installer
}

# --- 9d) Jail sshd: a repeat offender banned longer at each new ban (2.124) ---
# 2026-11-21 on bbb3: 209.99.190.186 was banned 17 times by sshd in one day, about every 20 minutes: the ban of the jail is
# short, the address comes back as soon as it ends. fail2ban (0.11 and later) can make each new ban of the SAME address in
# the SAME jail longer (bantime.increment): 2x, 4x, 8x... the bantime of the jail, up to one week. No new ban decision is
# added: only the addresses that the jail sshd bans anyway get a longer ban; the other jails (nginx-*, where a member can be
# banned by mistake) are not touched. Separate file read last (jail.d/*.local): jail.local is never changed.
F2B_SSHD_INCREMENT_FILE="/etc/fail2ban/jail.d/zz-nginx-hardening-sshd-increment.local"
# 2.179: slow attacks. 2026-12-21 on bbb3 (findtime 10 min, bantime 10 min): 213.189.26.81 tried 2424 times in two weeks and was
# never banned, always less than 5 failures in 10 minutes. The failures are now counted over one day (same maxretry) and the first
# ban lasts one day. A longer value already set on the server is kept; a permanent ban (-1) too.
F2B_SSHD_FINDTIME=86400
F2B_SSHD_BANTIME=86400
f2b_sshd_duration() {          # f2b_sshd_duration findtime|bantime MINIMUM: the value of the jail, never shorter than MINIMUM (seconds)
    local current
    current=$(run fail2ban-client get sshd "$1" 2>/dev/null | tail -n 1) || current=""
    if [[ "$current" == "-1" ]]; then echo "-1"
    elif [[ "$current" =~ ^[1-9][0-9]{0,9}$ ]] && (( current > $2 )); then echo "$current"
    else echo "$2"; fi
}
f2b_sshd_increment_local() {   # content of F2B_SSHD_INCREMENT_FILE (stdout)
    local findtime bantime
    findtime=$(f2b_sshd_duration findtime "$F2B_SSHD_FINDTIME")
    bantime=$(f2b_sshd_duration bantime "$F2B_SSHD_BANTIME")
    cat <<'EOF'
# GENERATED by nginx-hardening.sh (step 9d) - do not edit by hand (rewritten by --update).
# Jail sshd only: each new ban of the same address is longer (bantime x 2, x 4, x 8...), up to one week.
# findtime: the failures are counted over this time (seconds), so that slow attacks are banned too.
# bantime: the first ban (seconds). maxretry, the ignoreip list and the other jails are unchanged.
[sshd]
bantime.increment = true
bantime.factor = 1
bantime.maxtime = 1w
bantime.overalljails = false
EOF
    printf 'findtime = %s\nbantime = %s\n' "$findtime" "$bantime"
}
f2b_version_ok() {             # 0 if fail2ban is 0.11 or later (bantime.increment); "Fail2Ban v0.11.2" -> 0
    local v
    v=$(run fail2ban-client --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+' | head -1) || v=""
    [[ -n "$v" ]] || return 1
    awk -v v="$v" 'BEGIN { split(v, a, "."); exit !((a[1] + 0) > 0 || (a[2] + 0) >= 11) }'
}
verifier_sshd_increment() {
    echo "--- 9d) Jail sshd : bannissement plus long à chaque récidive ---"
    if ! run fail2ban-client status sshd >/dev/null 2>&1; then
        if [[ "$EUID" -ne 0 ]]; then sans_root_verif "Jail sshd (fail2ban-client status)"; else sans_objet "jail sshd non chargée par fail2ban"; fi
        return 0
    fi
    if ! f2b_version_ok; then
        sans_objet "bantime.increment (fail2ban 0.11 ou plus récent requis)"
        return 0
    fi
    local tmp
    tmp=$(mktemp "${TMPDIR:-/tmp}/f2b-sshd-increment.XXXXXX")
    f2b_sshd_increment_local > "$tmp"
    if [[ -f "$F2B_SSHD_INCREMENT_FILE" ]] && cmp -s "$tmp" "$F2B_SSHD_INCREMENT_FILE"; then
        pass "Jail sshd : chaque nouveau bannissement d'une même adresse est plus long, jusqu'à une semaine ($F2B_SSHD_INCREMENT_FILE)."
    elif [[ "$CHECK_ONLY" == "1" ]]; then
        warn "Jail sshd : les attaques lentes ne sont pas bannies, ou une adresse bannie revient trop vite (relancer avec --update : échecs comptés sur 24 h, bannissement de 24 h, plus long à chaque récidive, jusqu'à une semaine)."
    elif mkdir -p "$(dirname "$F2B_SSHD_INCREMENT_FILE")" 2>/dev/null && cat "$tmp" > "$F2B_SSHD_INCREMENT_FILE" 2>/dev/null; then
        chmod 644 "$F2B_SSHD_INCREMENT_FILE" 2>/dev/null || true
        NEED_FAIL2BAN_RESTART=1
        pass "Jail sshd : bannissement plus long à chaque récidive, jusqu'à une semaine ($F2B_SSHD_INCREMENT_FILE écrit ; fail2ban rechargé en fin d'exécution)."
    else
        warn "Jail sshd : impossible d'écrire $F2B_SSHD_INCREMENT_FILE (droits ?)."
    fi
    rm -f "$tmp"
}

# Defined here, with the utility functions: called by step 9 for Odoo AND for BigBlueButton.
verifier_ignoreip() {
    # --- 9c) ignoreip: team addresses (nginx $is_trusted_ip table AND white list + [protected] places of /etc/default/nginx-tools-*.conf) never banned by fail2ban. The lists
    # "allow" of nginx and "ignoreip" of fail2ban are INDEPENDENT: an address added to one is not added to
    # the other. Correction (--update) in a separate file, read last (jail.d/*.local), which TAKES OVER the addresses
    # already ignored: never a change to jail.local.
    f2b_equipe=$({ run nginx -T 2>/dev/null | awk '/^[[:space:]]*geo[[:space:]].*\$is_trusted_ip[[:space:]]*\{/ { dans = 1; next }
        dans && /^[[:space:]]*\}/ { dans = 0 } dans && $2 ~ /^1;/ && $1 != "127.0.0.1" && $1 != "::1" { print $1 }'; listes_ne_pas_bannir
        while IFS= read -r nom; do dns_ips_du_nom "$nom"; done < <(listes_noms_dns) ; } | sort -u) || f2b_equipe=""
    f2b_jails=$(run fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr ',' ' ') || f2b_jails=""
    if [[ -n "$f2b_equipe" && -n "${f2b_jails// /}" ]]; then
        f2b_manquants=(); f2b_connues=""
        for j in $f2b_jails; do
            # VALID addresses only: IPv4 (possibly a range), IPv6 with at least two colons - never a piece of
            # text ("ignored:" would give "ed:"), which would make the fail2ban configuration unreadable.
            f2b_ign=$(run fail2ban-client get "$j" ignoreip 2>/dev/null | grep -oE '[0-9a-fA-F:.]+(/[0-9]+)?' \
                      | grep -xE '[0-9]{1,3}(\.[0-9]{1,3}){3}(/[0-9]{1,2})?|[0-9a-fA-F]*:[0-9a-fA-F]*:[0-9a-fA-F:]*(/[0-9]{1,3})?' || true)
            f2b_connues="$f2b_connues $f2b_ign"
            for ip in $f2b_equipe; do
                grep -qxF "$ip" <<< "$f2b_ign" || f2b_manquants+=("$j:$ip")
            done
        done
        if (( ${#f2b_manquants[@]} == 0 )); then
            pass "fail2ban : les $(wc -w <<< "$f2b_equipe") adresses de l'équipe (table \$is_trusted_ip de nginx) sont ignorées par toutes les jails."
        else
            f2b_ips=$(printf '%s\n' "${f2b_manquants[@]}" | cut -d: -f2- | sort -u | tr '\n' ' ')
            f2b_js=$(printf '%s\n' "${f2b_manquants[@]}" | cut -d: -f1 | sort -u | tr '\n' ' ')
            if [[ "$CHECK_ONLY" == "1" ]]; then
                warn "fail2ban : adresses de l'équipe NON ignorées (jails : ${f2b_js% }) : ${f2b_ips% } — --update les ajoutera (jail.d/zz-nginx-hardening-ignoreip.local)."
            else
                f2b_liste=$(tr ' ' '\n' <<< "127.0.0.1/8 ::1 $f2b_connues $f2b_equipe" | grep . | awk '!vu[$0]++' | tr '\n' ' ')
                mkdir -p /etc/fail2ban/jail.d 2>/dev/null || true
                journal_preparer /etc/fail2ban/jail.d/zz-nginx-hardening-ignoreip.local || warn "Journal : zz-nginx-hardening-ignoreip.local non consigné (--revert-base ne le retirera pas)."
                printf '%s\n' "# Généré par nginx-hardening.sh : adresses de l'équipe (table \$is_trusted_ip de nginx) jamais bannies," \
                    "# plus les adresses déjà ignorées. Lu en dernier (jail.d/*.local) : complète jail.local sans le modifier." \
                    "[DEFAULT]" "ignoreip = ${f2b_liste% }" > /etc/fail2ban/jail.d/zz-nginx-hardening-ignoreip.local
                NEED_FAIL2BAN_RESTART=1
                pass "fail2ban : ignoreip complété (${f2b_ips% }) dans /etc/fail2ban/jail.d/zz-nginx-hardening-ignoreip.local — une jail qui définit son propre ignoreip reste à compléter à la main."
            fi
        fi
    fi
}

pass() { echo "  ${C_GREEN}[OK]${C_RESET}   $1"; PASS=$((PASS+1)); }
fail() { echo "  ${C_RED}[FAIL]${C_RESET} $1"; FAIL=$((FAIL+1)); }
warn() { echo "  ${C_YELLOW}[ATTN]${C_RESET} $1"; WARN=$((WARN+1)); }
# 2.54: not as root (--check by default), iptables, ufw, fail2ban-client and nginx -t refuse to answer: the point is "unverified" (ATTN), never "absent" (FAIL).
sans_root_verif() { warn "$1 : non vérifié sans root (relancer avec sudo $0 --check)"; }
# --test-rules (2.65): après les fonctions pass/fail/warn, avant toute étape (aucune modification).
if [[ "$TEST_RULES" == "1" ]]; then
    tester_regles
fi

# --- BigBlueButton: state BEFORE / AFTER this pass (apps/_bbb.py) ---
# Versions (packages, Greenlight), fingerprint of BBB's configuration files and ours, compared to the snapshot
# of the last --update: a BBB update done in the meantime appears BEFORE; AFTER, the compatibility of our rules
# with BBB is checked (nginx -t, rules loaded, API and HTML5 client reachable, HAProxy HSTS, bbb-conf --check).
bbb_etat() {
    local ligne verb=()
    if [[ "$VERBOSE" == "1" ]]; then verb=(--verbose); fi          # --verbose is passed to the programs called
    while IFS= read -r ligne; do
        case "$ligne" in
            "[OK] "*)   pass "${ligne#\[OK\] }" ;;
            "[ATTN] "*) warn "${ligne#\[ATTN\] }" ;;
            "[FAIL] "*) fail "${ligne#\[FAIL\] }" ;;
            *)          echo "  $ligne" ;;
        esac
    done < <(timeout --foreground 400 python3 "$APPS_DIR/_bbb.py" ${verb[@]+"${verb[@]}"} "$@" 2>&1 || true)
}
# --- Sauvegardes (2.59) : une archive de la configuration nginx et fail2ban avant chaque --update ; --rollback la restaure ---
# Archive : $ARCHIVE_DIR/AAAAMMJJ-HHMMSS-MMM-ETIQUETTE.tar.gz, avec un fichier .txt (version, date, racines). Les BACKUP_KEEP plus
# récentes sont gardées. Non couverts : règles iptables, paquets installés, odoo.conf (jamais modifié par ce programme).
sauvegarde_elaguer() {    # keeps the BACKUP_KEEP most recent archives
    local f i=0
    local -a liste=()
    mapfile -t liste < <(find "$ARCHIVE_DIR" -maxdepth 1 -name '*.tar.gz' -printf '%T@ %p\n' 2>/dev/null | sort -rn | cut -d' ' -f2- || true)
    for f in "${liste[@]}"; do
        i=$((i+1))
        if (( i > BACKUP_KEEP )); then rm -f "$f" "$f.txt"; fi
    done
}
sauvegarde_creer() {     # $1 label: prints the archive path; returns 1 if it could not be made
    local etiquette="$1" nom chemin racine
    local -a racines=()
    for racine in "${BACKUP_ROOTS[@]}"; do
        if [[ -e "$racine" ]]; then racines+=("${racine#/}"); fi
    done
    (( ${#racines[@]} > 0 )) || return 1
    mkdir -p "$ARCHIVE_DIR" || return 1
    chmod 700 "$ARCHIVE_DIR" || return 1
    nom="$(date +%Y%m%d-%H%M%S-%N)"                    # not %3N: the date of Ubuntu 26.04 drops its first zeros (045 ms: 451)
    nom="${nom:0:19}-$etiquette"
    chemin="$ARCHIVE_DIR/$nom.tar.gz"
    if ! tar -czf "$chemin" -C / "${racines[@]}" 2>/dev/null; then rm -f "$chemin"; return 1; fi
    {
        echo "nginx-hardening.sh v$SCRIPT_VERSION"
        echo "date : $(date "+%Y-%m-%d %H:%M:%S $(zone_locale 2>/dev/null || date +%Z)")"
        echo "etiquette : $etiquette"
        echo "racines : ${racines[*]}"
    } > "$chemin.txt"
    chmod 600 "$chemin" "$chemin.txt"
    sauvegarde_elaguer
    echo "$chemin"
}
archive_extraire() {     # $1 archive, $2 empty directory: extracts the archive there
    tar -xzf "$1" -C "$2"
}
archive_appliquer() {    # $1 extracted directory: puts every root of the archive back in place; nginx -t must pass, else nothing stays changed
    local tmp="$1" racine rel stamp
    local -a deplace=()
    stamp=$(date +%Y%m%d-%H%M%S-%N); stamp="${stamp:0:19}"
    annuler() {
        for racine in "${deplace[@]}"; do
            rm -rf "$racine"
            mv "$racine.rollback-old-$stamp" "$racine"
        done
    }
    for racine in "${BACKUP_ROOTS[@]}"; do
        rel="${racine#/}"
        [[ -e "$tmp/$rel" ]] || continue
        if [[ -e "$racine" ]]; then
            if ! mv "$racine" "$racine.rollback-old-$stamp"; then annuler; return 1; fi
            deplace+=("$racine")
        fi
        mkdir -p "$(dirname "$racine")"
        if ! cp -a "$tmp/$rel" "$racine"; then annuler; return 1; fi
    done
    if command -v nginx >/dev/null 2>&1 && ! nginx -t >/dev/null 2>&1; then
        annuler
        return 1
    fi
    for racine in "${deplace[@]}"; do rm -rf "$racine.rollback-old-$stamp"; done
    return 0
}
rollback_executer() {    # --rollback: restores an archive (the newest by default, or --backup NAME), after confirmation
    local archive="" tmp="" rep="" avant="" racine
    if [[ "$EUID" -ne 0 ]]; then echo "ERREUR: --rollback nécessite root (sudo)." >&2; exit 1; fi
    if [[ -n "$ROLLBACK_BACKUP" ]]; then
        if [[ "$ROLLBACK_BACKUP" == */* ]]; then echo "ERREUR: --backup prend un nom, pas un chemin." >&2; exit 1; fi
        archive="$ARCHIVE_DIR/$ROLLBACK_BACKUP"
        [[ -f "$archive" ]] || archive="$ARCHIVE_DIR/$ROLLBACK_BACKUP.tar.gz"
    else
        archive=$(find "$ARCHIVE_DIR" -maxdepth 1 -name '*.tar.gz' -printf '%T@ %p\n' 2>/dev/null | sort -rn | head -n 1 | cut -d' ' -f2- || true)
    fi
    if [[ -z "$archive" || ! -f "$archive" ]]; then
        echo "Aucune sauvegarde trouvée dans $ARCHIVE_DIR (--backup NAME pour une autre)." >&2
        exit 1
    fi
    echo "--- Restauration de la sauvegarde : $archive ---"
    if [[ -r "$archive.txt" ]]; then sed 's/^/  /' "$archive.txt"; fi
    tmp=$(mktemp -d "${TMPDIR:-/tmp}/nh-rollback.XXXXXX")
    if ! archive_extraire "$archive" "$tmp"; then rm -rf "$tmp"; echo "ERREUR: archive illisible : $archive" >&2; exit 1; fi
    echo "  Différences avec l'état actuel (30 premières lignes) :"
    for racine in "${BACKUP_ROOTS[@]}"; do
        if [[ -e "$tmp/${racine#/}" ]]; then diff -rq "$tmp/${racine#/}" "$racine" 2>/dev/null || true; fi
    done | head -n 30 | sed 's/^/      /' || true
    if [[ "$ROLLBACK_YES" != "1" ]]; then
        if [[ -t 0 ]]; then tty_ligne; read -e -r -p "  Restaurer cette sauvegarde ? L'état actuel est sauvegardé d'abord. [o/N] " rep || rep=""
        else echo "Pas de terminal : rien restauré (ajouter --yes pour confirmer sans question)." >&2; rm -rf "$tmp"; exit 1; fi
        if [[ ! "$rep" =~ ^[oOyY]$ ]]; then echo "Annulé : rien restauré."; rm -rf "$tmp"; exit 0; fi
    fi
    if ! avant=$(sauvegarde_creer avant-rollback); then
        rm -rf "$tmp"; fail "Sauvegarde préalable impossible : rien restauré."; exit 1
    fi
    echo "  État actuel sauvegardé : $avant"
    if archive_appliquer "$tmp"; then
        rm -rf "$tmp"
        if command -v systemctl >/dev/null 2>&1 && systemctl is-active --quiet nginx 2>/dev/null; then systemctl reload nginx || true; fi
        if command -v fail2ban-client >/dev/null 2>&1; then fail2ban-client reload >/dev/null 2>&1 || true; fi
        pass "Sauvegarde restaurée (nginx -t réussit). Retour arrière : --rollback --backup $(basename "$avant" .tar.gz)"
        warn "Non restaurés : règles iptables, paquets installés, odoo.conf."
        exit 0
    fi
    rm -rf "$tmp"
    fail "Restauration annulée : nginx -t refuse la sauvegarde ou une copie a échoué ; l'état actuel est conservé."
    exit 1
}

# --- Sauvegarde avant --update ou restauration (--rollback) ---
if [[ "$ROLLBACK" == "1" ]]; then
    rollback_executer
fi
if [[ "$CHECK_ONLY" == "0" ]]; then
    echo "--- Sauvegarde de la configuration avant modification ---"
    if ! SAUVEGARDE_UPDATE=$(sauvegarde_creer update); then
        fail "Sauvegarde impossible dans $ARCHIVE_DIR : aucune modification faite."
        exit 1
    fi
    pass "Sauvegarde : $SAUVEGARDE_UPDATE (restauration : --rollback)"
    echo
fi

BBB_ETAT=0
if [[ "$APP_NAME" == "bbb" && -r "$APPS_DIR/_bbb.py" ]] && command -v python3 >/dev/null 2>&1; then
    BBB_ETAT=1
    echo "--- BigBlueButton AVANT ce passage : versions et configuration, changements depuis le dernier --update ---"
    bbb_etat --before
    echo
fi

# --- --dns-refresh (cron every 15 minutes): resolves the DNS names of the white list. Silent when nothing changed. When an address changed,
# the state is written and a full --update applies it to nginx and fail2ban; if that update fails, the previous state is restored, so the
# next run tries again.
if [[ "$DNS_RAFRAICHIR" == "1" ]]; then
    if [[ -z "$(listes_noms_dns)" && -z "$(listes_temporaires)" && -z "$(listes_fichier_exemption 2>/dev/null)" && ! -s "$(dns_etat)" ]]; then exit 0; fi
    CHECK_ONLY=0
    dns_ancien=$(cat "$(dns_etat)" 2>/dev/null || true)
    if dns_rafraichir; then
        echo "$(date '+%F %T') adresses DNS modifiées : nginx-hardening.sh --update"
        if "$SCRIPT_DIR/nginx-hardening.sh" --update; then
            exit 0
        fi
        echo "$(date '+%F %T') --update en échec : état DNS restauré, nouvel essai à la prochaine exécution" >&2
        printf '%s' "$dns_ancien" > "$(dns_etat)" 2>/dev/null || true
        exit 1
    fi
    exit 0
fi

# 2.184: --update leaves its trace (version, date, result, fingerprint of the settings): app-log-live.py shows UPD-NGX until it is run again after a change.
# nginx_compte: the account of nginx: "user" of nginx.conf, else www-data (Debian), nginx (Fedora, openSUSE), http (Arch).
# nginx_journal_proprio: owner of its logs: www-data:adm on Debian, nginx:root elsewhere (no group adm for them there).
nginx_compte() {
    local u
    u=$(sed -nE 's/^[[:space:]]*user[[:space:]]+([a-z_-]+).*/\1/p' /etc/nginx/nginx.conf 2>/dev/null | head -1) || u=""
    if [[ -z "$u" ]]; then for u in www-data nginx http; do getent passwd "$u" >/dev/null 2>&1 && break; done; fi
    getent passwd "$u" >/dev/null 2>&1 || u=www-data
    echo "$u"
}
nginx_journal_proprio() {
    case "$(requis_gestionnaire)" in dnf|zypper|pacman) echo "$(nginx_compte):root" ;; *) echo "www-data:adm" ;; esac
}

update_trace() {   # update_trace start|end [FAILURES]
    [[ -r "$SCRIPT_DIR/apps/_updates.py" ]] && command -v python3 >/dev/null 2>&1 || return 0
    python3 -I "$SCRIPT_DIR/apps/_updates.py" "$1" nginx-hardening "$SCRIPT_VERSION" "${NGINX_TOOLS_UPDATES_DIR:-/var/lib/nginx-tools/updates}" "${NGINX_TOOLS_ETC_DEFAULT:-/etc/default}" "${2:-0}" || true
}
if [[ "$CHECK_ONLY" != "1" ]]; then update_trace start; fi

# --- 0) Required programs: installed by --update if missing (apt) ---
# 2.191: Fedora, RHEL, openSUSE and Arch: same Debian package names given here, translated by apps/_requis.sh.
# paquets_poser PACKAGE...: installs without a question; paquets_commande PACKAGE...: the command, for a message.
paquets_poser() {
    case "$(requis_gestionnaire)" in
        dnf|zypper|pacman) requis_argv "$@" && run "${REQUIS_ARGV[@]}" >/dev/null 2>&1 ;;
        *) DEBIAN_FRONTEND=noninteractive run apt-get install -y "$@" >/dev/null 2>&1 ;;
    esac
}
paquets_commande() { local c; c="$(requis_commande "$@")"; echo "${c:-apt-get install $*}"; }
# paquet_installer COMMAND PACKAGE: COMMAND absent => check only: warns; --update: apt-get install, then rechecks.
paquet_installer() {
    local cmd="$1" paquet="$2"
    if command -v "$cmd" >/dev/null 2>&1; then
        pass "$cmd présent (paquet $paquet)."
    elif [[ "$CHECK_ONLY" == "1" ]]; then
        warn "$cmd absent (paquet $paquet) — relancer avec --update pour l'installer."
    elif [[ -z "$(requis_commande "$paquet")" ]]; then
        warn "$cmd absent et apt-get introuvable — installez le paquet $paquet avec le gestionnaire de paquets de cette distribution."
    elif paquets_poser "$paquet" && command -v "$cmd" >/dev/null 2>&1; then
        pass "$cmd installé (paquet $paquet)."
    else
        fail "installation du paquet $paquet en échec : lancer « $(paquets_commande "$paquet") » et lire l'erreur."
    fi
}
echo "--- 0) Programmes requis (ss, curl, logrotate, fail2ban) ---"
paquet_installer ss iproute2
paquet_installer curl curl
paquet_installer logrotate logrotate
paquet_installer fail2ban-client fail2ban
echo
# 2.104: the packages the other programs of the repository need or use (asked on 2026-11-13: --update installs them, as root):
# dig and host (nginx-log-audit, app-health-check, apps/_email_check.py), whois (nginx-log-audit, apps/_reseau.py), ipset (nginx-log-audit,
# web-monitor, sync-crowdsec-blocklist), git (nginx-link-page), python3 (the Python programs), dialog (admin-menu), less (pagers),
# rsync (odoo-backup), wget (apps/_vpn.py, apps/_reseau.py). geoip-bin and certbot: later steps.
echo "--- 0 bis) Dépendances des autres programmes du dépôt (dig, whois, ipset, git, python3, dialog, less, rsync, wget) ---"
paquet_installer dig bind9-dnsutils
paquet_installer whois whois
paquet_installer ipset ipset
paquet_installer git git
paquet_installer python3 python3
paquet_installer dialog dialog
paquet_installer less less
paquet_installer rsync rsync
paquet_installer wget wget
echo

# --- 0a) nginx BEFORE my changes: "nginx -t" and the service state, with help to fix ---
# A problem already present (certificate not found, cache directory absent, unknown directive, port in use...) is reported HERE, with the file and the lines involved, and
# the steps to follow, so that a refusal of nginx later is not attributed to this script's changes. Nothing is changed by this step.
nginx_aide() {      # nginx_aide MESSAGE: advice from the "nginx -t" message (one line per recognized cause)
    local m="$1" fic lig
    if grep -Eqi 'cannot load certificate|BIO_new_file|SSL_CTX_use_(PrivateKey|certificate)' <<<"$m"; then
        echo "        Que faire : un certificat ou une clé est introuvable ou illisible. Si le nom DNS a changé : $0 --update --rename-to NOUVEAU_NOM (refait nginx et le certificat) ; sinon « certbot certificates » puis « certbot renew »."
    fi
    if grep -Eqi 'open\(\) .* failed \(2: No such file|No such file or directory' <<<"$m"; then
        if grep -Eq '(team-ips-(geo|allow)|shared-ips-geo)\.conf' <<<"$m"; then
            echo "        Que faire : ce fragment est GÉNÉRÉ par ce script depuis /etc/default/nginx-tools-*.conf : $0 --update le crée (vide au besoin), régénère les adresses et recharge (ou démarre) nginx."
        else
            echo "        Que faire : un fichier ou un dossier mentionné par nginx n'existe pas (cache, journal, include). Les dossiers de cache sont créés par $0 --update (étape 0c) ; sinon créer le fichier ou retirer la ligne."
        fi
    fi
    if grep -Eqi 'unknown directive|unknown "' <<<"$m"; then
        echo "        Que faire : directive inconnue de cette installation de nginx : module absent (ex. GeoIP : apt install libnginx-mod-http-geoip) ou faute de frappe dans la ligne indiquée."
    fi
    if grep -Eqi 'Address already in use|bind\(\)' <<<"$m"; then
        echo "        Que faire : un port est déjà pris par un autre programme : ss -ltnp | grep ':80\|:443' (un autre nginx, Apache, Docker…), l'arrêter ou changer le port."
    fi
    if grep -Eqi 'host not found in upstream' <<<"$m"; then
        echo "        Que faire : le nom d'un serveur amont (upstream/proxy_pass) ne se résout pas : mettre 127.0.0.1 ou corriger le nom."
    fi
    if grep -Eqi 'duplicate|conflicting|already bound|is already defined' <<<"$m"; then
        echo "        Que faire : définition en double (upstream, zone, location ou serveur par défaut) : garder une seule définition ; grep -rn le nom dans /etc/nginx/."
    fi
    if grep -Eqi 'hash_bucket_size|hash_max_size' <<<"$m"; then
        echo "        Que faire : augmenter server_names_hash_bucket_size (64 puis 128) dans nginx.conf, bloc http."
    fi
    fic=$(grep -Eo 'in /[^ :]+:[0-9]+' <<<"$m" | head -n 1 | sed 's/^in //') || fic=""
    if [[ -n "$fic" ]]; then
        lig="${fic##*:}"; fic="${fic%:*}"
        if [[ -r "$fic" ]]; then
            echo "        Lignes en cause ($fic, ligne $lig) :"
            sed -n "$((lig > 2 ? lig - 2 : 1)),$((lig + 2))p" "$fic" 2>/dev/null | sed 's/^/          | /'
        fi
    fi
}
echo "--- 0a) nginx avant les changements (nginx -t, service) ---"
if ! command -v nginx >/dev/null 2>&1; then
    warn "nginx absent (commande introuvable) : le reste du setup ne peut pas vérifier ni recharger nginx."
else
    # --update: the fragments GENERATED by this script (steps 12 and 12b) are not an "already present problem": if missing, they are created empty BEFORE the test.
    fragments_generes_assurer && pass "Fragments générés absents créés vides (remplis aux étapes 12 et 12b) : nginx -t peut tester le reste de la configuration."
    nx_code=0; nx_sortie=$(run nginx -t 2>&1) || nx_code=$?
    nx_actif=$(systemctl is-active nginx 2>/dev/null) || nx_actif="inconnu"
    if (( nx_code == 0 )); then
        pass "nginx -t : la configuration est valide avant les changements de ce script."
    elif [[ "$EUID" -ne 0 ]] && grep -Eqi 'Permission denied|Operation not permitted|must be root' <<<"$nx_sortie"; then
        sans_root_verif "nginx -t (configuration)"
    else
        fail "nginx -t REFUSE la configuration AVANT tout changement de ce script (problème déjà présent, à corriger) :"
        printf '%s\n' "$nx_sortie" | head -n 8 | sed 's/^/        nginx -t : /'
        nginx_aide "$nx_sortie"
        echo "        Après correction : nginx -t && systemctl reload nginx, puis relancer ce script. Les étapes qui modifient nginx restaurent leurs fichiers si nginx -t refuse, mais ne réparent pas ce problème."
    fi
    if [[ "$nx_actif" != "active" ]]; then
        warn "Le service nginx n'est pas actif (état : $nx_actif) : systemctl status nginx --no-pager ; journalctl -u nginx -n 30 --no-pager$( (( nx_code == 0 )) && { [[ "$CHECK_ONLY" == "1" ]] && echo " ; --update le démarre si nginx -t réussit" || echo " ; il sera démarré par la première étape qui applique la configuration (nginx -t d'abord)"; } )."
    fi
fi

# --- 0b) Server time zone (default: America/Montreal; --timezone, TIMEZONE; "none": change nothing) ---
# The first time (TIMEZONE absent from all the configuration files), --update asks in a terminal; the answer is kept in /etc/default/nginx-hardening.conf
# (TIMEZONE=... line). Without a terminal: the default is applied.
echo "--- 0b) Fuseau horaire ---"
TIMEZONE_A_ENREGISTRER=""
if [[ "$TIMEZONE" == "none" ]]; then
    sans_objet "fuseau horaire laissé tel quel (TIMEZONE=none)"
elif ! command -v timedatectl >/dev/null 2>&1; then
    warn "timedatectl introuvable — fuseau horaire non vérifié (souhaité : ${TIMEZONE:-$TIMEZONE_DEFAUT})."
else
    tz_voulu="${TIMEZONE:-$TIMEZONE_DEFAUT}"
    tz_actuel=$(run timedatectl show -p Timezone --value 2>/dev/null) || tz_actuel=""
    if [[ ! -e "${NGINX_HARDENING_ZONEINFO:-/usr/share/zoneinfo}/$tz_voulu" ]]; then
        warn "Fuseau horaire « $tz_voulu » inconnu de ce système (/usr/share/zoneinfo) — précisez --timezone ZONE (liste : timedatectl list-timezones)."
    elif [[ "$tz_actuel" == "$tz_voulu" ]]; then
        pass "Fuseau horaire : $tz_actuel."
    elif [[ "$CHECK_ONLY" == "1" ]]; then
        warn "Fuseau horaire : $tz_actuel (souhaité : $tz_voulu) — relancer avec --update pour le régler."
    else
        reponse="o"
        if [[ -z "$TIMEZONE" && -t 0 && -t 2 ]]; then
            tty_ligne; read -e -r -p "  Régler le fuseau horaire du serveur à $tz_voulu (actuel : ${tz_actuel:-inconnu}) ? [O/n/autre zone] " reponse || reponse="o"
            case "$reponse" in
                ""|[oOyY]*) reponse="o" ;;
                [nN]*) reponse="n" ;;
                *) tz_voulu="$reponse"; reponse="o" ;;
            esac
        fi
        if [[ "$reponse" == "n" ]]; then
            TIMEZONE_A_ENREGISTRER="none"
            pass "Fuseau horaire laissé à $tz_actuel (choix mémorisé : TIMEZONE=none)."
        elif run timedatectl set-timezone "$tz_voulu" >/dev/null 2>&1; then
            [[ -z "$TIMEZONE" ]] && TIMEZONE_A_ENREGISTRER="$tz_voulu"
            pass "Fuseau horaire réglé à $tz_voulu (avant : ${tz_actuel:-inconnu})."
        else
            warn "Réglage du fuseau horaire à $tz_voulu en échec — lancer « timedatectl set-timezone $tz_voulu » et lire l'erreur."
        fi
    fi
fi
echo

# --- 0c) nginx cache directories (proxy_cache_path): nginx refuses to start if the directory does not exist ---
echo "--- 0c) Dossiers de cache nginx (proxy_cache_path) ---"
if ! command -v nginx >/dev/null 2>&1; then
    sans_objet "nginx absent"
else
    cache_dossiers=$(grep -rhE '^[[:space:]]*proxy_cache_path[[:space:]]+/' /etc/nginx 2>/dev/null | sed -E 's/^[[:space:]]*proxy_cache_path[[:space:]]+([^[:space:];]+).*/\1/' | sort -u) || cache_dossiers=""
    cache_proprio=$(grep -hE '^[[:space:]]*user[[:space:]]+[a-z_-]+' /etc/nginx/nginx.conf 2>/dev/null | head -1 | awk '{gsub(/;/,"",$2); print $2}') || cache_proprio=""
    cache_proprio="${cache_proprio:-$(nginx_compte)}"
    if [[ -z "$cache_dossiers" ]]; then
        pass "Aucun proxy_cache_path dans la configuration nginx."
    fi
    while IFS= read -r cache_dir; do
        [[ -n "$cache_dir" ]] || continue
        if [[ -d "$cache_dir" ]]; then
            pass "$cache_dir existe déjà."
        elif [[ "$CHECK_ONLY" == "1" ]]; then
            fail "$cache_dir n'existe pas : nginx -t refuse la configuration (relancer avec --update pour le créer)."
        elif run install -d -m 0750 -o "$cache_proprio" -g "$cache_proprio" "$cache_dir" 2>/dev/null; then
            pass "$cache_dir créé (propriétaire $cache_proprio)."
        else
            fail "Impossible de créer $cache_dir (propriétaire $cache_proprio) — à faire à la main : install -d -o $cache_proprio -g $cache_proprio $cache_dir"
        fi
    done <<< "$cache_dossiers"
fi
# 2.90: temporary files of nginx in memory (proxy_temp_path /dev/shm/nginx-proxy-temp of conf.d/odoo-global.conf): /dev/shm must have room
# (PostgreSQL also uses it for its shared memory)
shm_dir="${NGINX_HARDENING_SHM_DIR:-/dev/shm}"
if [[ -d "$shm_dir" ]]; then
    shm_libre_mo=$(df -Pm "$shm_dir" 2>/dev/null | awk 'NR == 2 {print $4}') || shm_libre_mo=""
    shm_total_mo=$(df -Pm "$shm_dir" 2>/dev/null | awk 'NR == 2 {print $2}') || shm_total_mo=""
    if [[ "$shm_libre_mo" =~ ^[0-9]+$ ]] && (( shm_libre_mo < 1024 )); then
        warn "Fichiers temporaires de nginx en mémoire ($shm_dir) : seulement ${shm_libre_mo} Mo libres sur ${shm_total_mo} Mo. Une grosse réponse d'Odoo (rapport, pièce jointe) peut y prendre jusqu'à 256 Mo et PostgreSQL s'en sert aussi : agrandir $shm_dir (Proxmox : mémoire du conteneur) ou retirer proxy_temp_path de odoo-global.conf."
    elif [[ "$shm_libre_mo" =~ ^[0-9]+$ ]]; then
        pass "Fichiers temporaires de nginx en mémoire ($shm_dir/nginx-proxy-temp) : ${shm_libre_mo} Mo libres sur ${shm_total_mo} Mo ; rien n'est écrit sur les disques, chaque fichier est effacé dès la réponse envoyée."
    fi
else
    warn "$shm_dir absent : le proxy_temp_path de odoo-global.conf ne peut pas être créé (nginx -t échouera) — vérifier le montage tmpfs de $shm_dir."
fi
echo

# --- 0d) Courriel des programmes Python et Bash : relais SMTP, logiciels (msmtp), configuration commune --------------------------
# The parameters (host, port, encryption, login, sender, recipient) are kept in /etc/default/nginx-tools-mail.conf; the PASSWORD
# is in /etc/default/nginx-tools-mail.pass (mode 0600, root), never in the configuration file, never displayed, never in an email or a report.
# The Python programs use apps/_courriel.py; Bash (sendmail, mail) goes through msmtp, configured in /etc/msmtprc from the same file.
echo "--- 0d) Courriel des programmes (relais SMTP, msmtp, configuration commune) ---"
MAIL_CONF="${NGINX_TOOLS_MAIL_CONF:-/etc/default/nginx-tools-mail.conf}"
MAIL_PASS="${NGINX_TOOLS_MAIL_PASSWORD_FILE:-/etc/default/nginx-tools-mail.pass}"
MSMTPRC="${NGINX_TOOLS_MSMTPRC:-/etc/msmtprc}"
mail_valeur() { if [[ -r "$MAIL_CONF" ]]; then sed -nE "s/^$1=\"?([^\"]*)\"?[[:space:]]*(#.*)?$/\1/p" "$MAIL_CONF" | tail -1; fi; return 0; }
# Software: msmtp (sending), sendmail (msmtp-mta, unless another mail server is already installed), mail (bsd-mailx).
paquet_installer msmtp msmtp
if [[ -x /usr/sbin/sendmail || -x /usr/lib/sendmail ]] || command -v sendmail >/dev/null 2>&1; then
    pass "sendmail présent (commande sendmail des programmes Bash)."
elif [[ "$CHECK_ONLY" == "1" ]]; then
    warn "sendmail absent (paquet msmtp-mta) — relancer avec --update pour l'installer."
elif paquets_poser msmtp-mta; then
    pass "msmtp-mta installé (commande sendmail)."
else
    fail "installation du paquet msmtp-mta en échec : lancer « $(paquets_commande msmtp-mta) » et lire l'erreur."
fi
paquet_installer mail bsd-mailx
# Valeurs : option ou fichier de configuration du setup, sinon fichier commun existant, sinon (avec --update, dans un terminal) on demande.
for mail_cle in HOST PORT SECURITY USER FROM TO; do
    mail_var="MAIL_$mail_cle"
    [[ -n "${!mail_var}" ]] || printf -v "$mail_var" '%s' "$(mail_valeur "$mail_var")"
done
mail_deja=0; [[ -n "$MAIL_HOST" && -r "$MAIL_PASS" ]] && mail_deja=1
mail_demander() {      # mail_demander VARIABLE "question" [default]: sets the answer (or the default); without a terminal, keeps the value
    local nom="$1" question="$2" defaut="${3:-}" reponse=""
    [[ -n "${!nom}" ]] && return 0
    if mail_terminal; then
        tty_ligne; read -e -r -p "  $question${defaut:+ [$defaut]} : " reponse || reponse=""
    fi
    printf -v "$nom" '%s' "${reponse:-$defaut}"
}
mail_terminal() { [[ -t 0 && -t 2 ]]; }       # questions asked on the terminal (standard input and error): also works with "| tee journal" (redirected output)
mail_valide() { [[ "$1" != *[\"\$\`\\]* && "$1" != *$'\n'* ]]; }
mail_non=0      # "no" answer (default) to the question: the SMTP setup is skipped for this run
if [[ "$CHECK_ONLY" != "1" ]] && ! (( mail_deja && ! MAIL_SETUP )) && (( ! MAIL_SETUP )) && [[ -z "$MAIL_HOST" && -z "${NGINX_TOOLS_MAIL_PASSWORD:-}" ]] && mail_terminal; then
    tty_ligne; read -e -r -p "  Faire le setup du courriel (relais SMTP) maintenant ? [o/N] : " mail_rep || mail_rep=""
    case "${mail_rep,,}" in o|oui|y|yes) ;; *) mail_non=1 ;; esac
fi
if [[ "$CHECK_ONLY" == "1" ]]; then
    if (( mail_deja )); then
        pass "Courriel configuré : $MAIL_HOST:${MAIL_PORT:-587} (${MAIL_SECURITY:-starttls}), expéditeur ${MAIL_FROM:-$MAIL_USER}, destinataire ${MAIL_TO:-non défini}."
    else
        warn "Courriel non configuré ($MAIL_CONF et $MAIL_PASS) — relancer avec --update dans un terminal : le relais SMTP et le mot de passe sont demandés une fois."
    fi
elif (( mail_deja && ! MAIL_SETUP )); then
    pass "Courriel déjà configuré : $MAIL_HOST:${MAIL_PORT:-587} (--mail-setup pour le redemander)."
elif (( mail_non )); then
    warn "Courriel : setup reporté (réponse non) — relancer avec --update et répondre o, ou avec --mail-setup."
else
    if mail_terminal; then
        echo "  Configuration du courriel des programmes (demandée une seule fois) : Entrée garde la valeur entre crochets."
        echo "  Les réponses vont dans $MAIL_CONF (sans mot de passe) ; le mot de passe va seul dans $MAIL_PASS (mode 0600, jamais affiché)."
    else
        echo "  Aucun terminal pour poser les questions du courriel (entrée non interactive) : relancer dans un terminal, ou passer --mail-host et --mail-user (mot de passe : variable NGINX_TOOLS_MAIL_PASSWORD)."
    fi
    mail_demander MAIL_HOST "Serveur SMTP (relais)" ""
    mail_demander MAIL_PORT "Port" "587"
    mail_demander MAIL_SECURITY "Chiffrement (starttls, ssl ou none)" "starttls"
    mail_demander MAIL_USER "Nom d'utilisateur" ""
    mail_demander MAIL_FROM "Adresse d'expéditeur" "$MAIL_USER"
    mail_demander MAIL_TO "Adresse de destination des courriels de la suite" "$MAIL_FROM"
    mail_mdp="${NGINX_TOOLS_MAIL_PASSWORD:-}"
    if [[ -z "$mail_mdp" && -n "$MAIL_HOST" ]] && mail_terminal; then
        read -r -s -p "  Mot de passe de $MAIL_USER (aucun écho, gardé dans $MAIL_PASS en mode 0600) : " mail_mdp || mail_mdp=""
        mail_mdp=$(appliquer_effacements "$mail_mdp")      # 2.84: ^H or ^? typed in the password erase (no readline without echo)
        echo
    fi
    if [[ -z "$MAIL_HOST" || -z "$MAIL_USER" ]]; then
        warn "Courriel non configuré : serveur SMTP ou identifiant manquant — relancer avec --update dans un terminal (ou --mail-host et --mail-user)."
    elif [[ -z "$mail_mdp" && ! -r "$MAIL_PASS" ]]; then
        warn "Courriel non configuré : mot de passe manquant — relancer avec --update dans un terminal (ou variable NGINX_TOOLS_MAIL_PASSWORD)."
    elif ! [[ "$MAIL_PORT" =~ ^[0-9]+$ ]] || [[ ! "$MAIL_SECURITY" =~ ^(starttls|ssl|none)$ ]]; then
        fail "Courriel : port numérique et chiffrement starttls, ssl ou none attendus (reçus : « $MAIL_PORT », « $MAIL_SECURITY »)."
    elif ! mail_valide "$MAIL_HOST$MAIL_USER$MAIL_FROM$MAIL_TO" || ! mail_valide "$mail_mdp"; then
        fail "Courriel : guillemets, \$, accent grave, barre oblique inverse et retour à la ligne refusés dans les réponses (fichiers de configuration)."
    else
        mkdir -p "$(dirname "$MAIL_CONF")" 2>/dev/null || true
        mail_tmp=$(umask 077; mktemp "$MAIL_CONF.XXXXXX") || mail_tmp=""
        if [[ -z "$mail_tmp" ]]; then
            fail "Courriel : écriture impossible dans $(dirname "$MAIL_CONF")."
        else
            {
                echo "# Généré par nginx-hardening.sh (étape 0d) — courriel des programmes Python et Bash. AUCUN mot de passe ici : il est dans $MAIL_PASS."
                echo "MAIL_HOST=\"$MAIL_HOST\""
                echo "MAIL_PORT=\"$MAIL_PORT\""
                echo "MAIL_SECURITY=\"$MAIL_SECURITY\""
                echo "MAIL_USER=\"$MAIL_USER\""
                echo "MAIL_FROM=\"$MAIL_FROM\""
                echo "MAIL_TO=\"$MAIL_TO\""
                echo "MAIL_PASSWORD_FILE=\"$MAIL_PASS\""
                echo "# Pièce jointe plus grosse que cette taille (Mo) : remplacée par un lien (copie dans MAIL_LINK_DIR ; MAIL_LINK_URL = adresse publique de ce dossier)."
                echo "MAIL_ATTACH_MAX_MB=\"$(mail_valeur MAIL_ATTACH_MAX_MB || true)\""
                echo "MAIL_LINK_DIR=\"$(mail_valeur MAIL_LINK_DIR || true)\""
                echo "MAIL_LINK_URL=\"$(mail_valeur MAIL_LINK_URL || true)\""
                echo "MAIL_LINK_DAYS=\"$(mail_valeur MAIL_LINK_DAYS || true)\""
            } > "$mail_tmp"
            sed -i -E 's/^MAIL_ATTACH_MAX_MB=""$/MAIL_ATTACH_MAX_MB="100"/; s/^MAIL_LINK_DIR=""$/MAIL_LINK_DIR="\/var\/lib\/nginx-tools\/pieces-jointes"/; s/^MAIL_LINK_DAYS=""$/MAIL_LINK_DAYS="30"/' "$mail_tmp"
            chmod 0644 "$mail_tmp" && mv "$mail_tmp" "$MAIL_CONF"          # sans secret : lisible par les programmes
            if [[ -n "$mail_mdp" ]]; then
                mail_tmp=$(umask 077; mktemp "$MAIL_PASS.XXXXXX")
                printf '%s\n' "$mail_mdp" > "$mail_tmp"
                chmod 0600 "$mail_tmp" && mv "$mail_tmp" "$MAIL_PASS"
            fi
            chmod 0600 "$MAIL_PASS" 2>/dev/null || true
            pass "Courriel configuré : $MAIL_CONF (sans mot de passe) et $MAIL_PASS (mode 0600)."
            # msmtp (sendmail and mail of the Bash programs): /etc/msmtprc, unless it exists and was not created here.
            # 2.166 (audit F6): the path of the password file is written in a msmtp command (passwordeval): plain characters only.
            if [[ ! "$MAIL_PASS" =~ ^/[A-Za-z0-9._/+@-]+$ ]]; then
                warn "$MSMTPRC non écrit : le chemin du mot de passe contient des caractères refusés (lettres, chiffres, . _ / + @ - seulement) : $MAIL_PASS"
            elif [[ -e "$MSMTPRC" ]] && ! grep -q "nginx-hardening.sh" "$MSMTPRC" 2>/dev/null; then
                warn "$MSMTPRC existe et n'a pas été créé par ce programme — laissé tel quel (copie de la configuration à y reporter : hôte $MAIL_HOST, port $MAIL_PORT, utilisateur $MAIL_USER)."
            else
                case "$MAIL_SECURITY" in
                    ssl) mail_tls="tls on
tls_starttls off" ;;
                    none) mail_tls="tls off" ;;
                    *) mail_tls="tls on
tls_starttls on" ;;
                esac
                mail_tmp=$(umask 077; mktemp "$MSMTPRC.XXXXXX")
                {
                    echo "# Généré par nginx-hardening.sh (étape 0d) — sans mot de passe : lu dans $MAIL_PASS."
                    echo "defaults"
                    echo "auth on"
                    echo "$mail_tls"
                    echo "tls_trust_file /etc/ssl/certs/ca-certificates.crt"
                    echo "account default"
                    echo "host $MAIL_HOST"
                    echo "port $MAIL_PORT"
                    echo "from ${MAIL_FROM:-$MAIL_USER}"
                    echo "user $MAIL_USER"
                    echo "passwordeval cat $MAIL_PASS"
                    echo "set_from_header on"
                } > "$mail_tmp"
                chmod 0644 "$mail_tmp" && mv "$mail_tmp" "$MSMTPRC"
                pass "$MSMTPRC écrit (commandes sendmail et mail des programmes Bash)."
            fi
            if mail_terminal; then
                tty_ligne; read -e -r -p "  Envoyer un courriel de test à $MAIL_TO maintenant ? [O/n] " mail_rep || mail_rep="n"
                case "$mail_rep" in
                    [nN]*) ;;
                    *)  if mail_sortie=$(timeout --foreground 60 python3 "$SCRIPT_DIR/apps/_courriel.py" --test 2>&1); then pass "Courriel de test envoyé à $MAIL_TO."
                        else fail "Courriel de test refusé : $mail_sortie"; fi ;;
                esac
            else
                echo "  Courriel de test : python3 $SCRIPT_DIR/apps/_courriel.py --test"
            fi
        fi
    fi
fi
echo "  Entrées DNS exactes à créer (SPF, DMARC, DKIM) : étape 13 ci-dessous ; guide : doc/courriel-securise.md."
echo

# --- 0e) Changement de nom DNS public (ex. odoo-lab.exemple.org -> odoo.exemple.org) : nginx et certificat Let's Encrypt -------------
# --rename-from OLD --rename-to NEW. Without --update: report of what would be changed. With --update: backup of the nginx files touched, names replaced
# (server_name, redirects...), certificate for the new name obtained with certbot (webroot /var/www/letsencrypt) if it does not exist, certificate paths replaced,
# "nginx -t" then reload; if nginx refuses, everything is restored. Odoo (web.base.url, dbfilter) and DNS are never modified: reminders displayed.
echo "--- 0e) Changement de nom DNS (nginx et Let's Encrypt) ---"
renom_valide() { [[ "$1" =~ ^[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9-]*[A-Za-z0-9])?)+$ ]]; }
renom_fichiers() {      # real files (no duplicate) of nginx that mention the old name (whole name, not a subdomain)
    local dir="${NGINX_HARDENING_NGINX_DIR:-/etc/nginx}" f reel vus=" "
    for f in "$dir"/sites-enabled/* "$dir"/conf.d/*.conf; do
        [[ -f "$f" ]] || continue
        reel=$(readlink -f "$f" 2>/dev/null) || reel="$f"
        [[ "$vus" == *" $reel "* ]] && continue
        vus+="$reel "
        grep -Eq "(^|[^A-Za-z0-9._-])${RENAME_FROM//./\\.}([^A-Za-z0-9._-]|\$)" "$reel" && echo "$reel"
    done
    return 0
}
renom_candidats() {     # noms de domaine complets des directives server_name de nginx (sans doublon, sans le nouveau nom) : les anciens noms possibles
    local dir="${NGINX_HARDENING_NGINX_DIR:-/etc/nginx}" f mot
    for f in "$dir"/sites-enabled/* "$dir"/conf.d/*.conf; do
        [[ -f "$f" ]] || continue
        sed -n -E 's/^[[:space:]]*server_name[[:space:]]+([^;]*);.*/\1/p' "$f" 2>/dev/null
    done | tr -s ' \t' '\n' | while IFS= read -r mot; do
        renom_valide "$mot" && [[ "$mot" != "$RENAME_TO" ]] && echo "$mot"
    done | sort -u
    return 0
}
# Only the NEW name is given: the old one is searched in nginx server_name entries (one name of the same domain: kept; several: asked in a terminal).
if [[ -z "$RENAME_FROM" && -n "$RENAME_TO" ]] && renom_valide "$RENAME_TO"; then
    mapfile -t rn_cands < <(renom_candidats)
    rn_domaine="${RENAME_TO#*.}"; rn_memes=()
    for rn_c in "${rn_cands[@]}"; do [[ "${rn_c#*.}" == "$rn_domaine" ]] && rn_memes+=("$rn_c"); done
    (( ${#rn_memes[@]} > 0 )) && rn_cands=("${rn_memes[@]}")
    if (( ${#rn_cands[@]} == 1 )); then
        RENAME_FROM="${rn_cands[0]}"
        echo "  Ancien nom (--rename-from non donné) : $RENAME_FROM, seul nom de domaine trouvé dans les server_name de nginx."
    elif (( ${#rn_cands[@]} > 1 )); then
        echo "  Noms trouvés dans les server_name de nginx : ${rn_cands[*]}"
        if [[ "$CHECK_ONLY" != "1" ]] && mail_terminal; then
            tty_ligne; read -e -r -p "  Ancien nom à remplacer par $RENAME_TO : " RENAME_FROM || RENAME_FROM=""
        fi
        [[ -n "$RENAME_FROM" ]] || warn "Plusieurs anciens noms possibles : préciser lequel avec --rename-from NOM."
    else
        warn "Aucun nom de domaine trouvé dans les server_name de nginx : préciser l'ancien nom avec --rename-from NOM."
    fi
fi
if [[ -z "$RENAME_FROM" && -z "$RENAME_TO" ]]; then
    echo "  [--]   Aucun changement de nom demandé (--rename-from ANCIEN --rename-to NOUVEAU, avec --update pour l'appliquer)."
elif ! renom_valide "$RENAME_FROM" || ! renom_valide "$RENAME_TO"; then
    if [[ -z "$RENAME_FROM" ]]; then
        fail "Changement de nom : l'ancien nom est introuvable ou ambigu — relancer avec --rename-from ANCIEN --rename-to $RENAME_TO."
    else
        fail "Changement de nom : deux noms de domaine complets sont attendus (reçus : « $RENAME_FROM » et « $RENAME_TO »)."
    fi
elif [[ "$RENAME_FROM" == "$RENAME_TO" ]]; then
    fail "Changement de nom : l'ancien et le nouveau nom sont identiques ($RENAME_TO)."
else
    rn_le="${NGINX_HARDENING_LETSENCRYPT_DIR:-/etc/letsencrypt}"
    rn_cert="$rn_le/live/$RENAME_TO/fullchain.pem"
    rn_ancien_re="${RENAME_FROM//./\\.}"
    rn_limite='(^|[^A-Za-z0-9._-])'"$rn_ancien_re"'([^A-Za-z0-9._-]|$)'
    mapfile -t rn_fichiers < <(renom_fichiers)
    rn_cert_ok=0
    if [[ -r "$rn_cert" ]]; then
        rn_cert_ok=1
        if command -v openssl >/dev/null 2>&1 && ! openssl x509 -in "$rn_cert" -noout -checkhost "$RENAME_TO" 2>/dev/null | grep -q "does match"; then rn_cert_ok=0; fi
    fi
    rn_dns=$(getent hosts "$RENAME_TO" 2>/dev/null | awk 'NR==1{print $1}') || rn_dns=""
    if (( ${#rn_fichiers[@]} == 0 )); then
        warn "Changement de nom : aucun fichier nginx (sites-enabled/, conf.d/) ne mentionne $RENAME_FROM — rien à remplacer."
    else
        echo "  Fichiers nginx qui mentionnent $RENAME_FROM : ${rn_fichiers[*]}"
    fi
    if (( rn_cert_ok )); then
        pass "Certificat de $RENAME_TO déjà présent et valide pour ce nom ($rn_cert)."
    elif [[ -z "$rn_dns" ]]; then
        warn "Le nom $RENAME_TO n'existe pas encore dans le DNS : Let's Encrypt refusera le certificat. Créer chez le fournisseur du domaine un enregistrement A (et AAAA si IPv6) $RENAME_TO vers l'adresse IP de CE serveur, attendre la propagation, puis relancer."
    else
        echo "  Le nom $RENAME_TO pointe vers $rn_dns : vérifier que c'est bien l'adresse IP de CE serveur (sinon Let's Encrypt échouera)."
    fi
    if [[ "$CHECK_ONLY" == "1" ]]; then
        if (( ${#rn_fichiers[@]} > 0 )); then
            warn "Changement de nom $RENAME_FROM → $RENAME_TO à faire : relancer avec --update (sauvegarde, remplacement dans nginx, certificat de $RENAME_TO réutilisé s'il existe, sinon demandé à Let's Encrypt, nginx -t, rechargement)."
        fi
    elif (( ${#rn_fichiers[@]} > 0 )); then
        rn_sauv="${NGINX_HARDENING_BACKUP_DIR:-/var/backups/nginx-hardening}"
        mkdir -p "$rn_sauv" 2>/dev/null || true
        rn_stamp=$(date +%Y%m%d-%H%M%S); rn_copies=(); rn_ok=1
        for rn_f in "${rn_fichiers[@]}"; do
            rn_c="$rn_sauv/$(basename "$rn_f").$rn_stamp.bak"
            if cp -p "$rn_f" "$rn_c" 2>/dev/null; then rn_copies+=("$rn_c"); else rn_ok=0; fail "Changement de nom : copie de sauvegarde de $rn_f impossible — rien n'est modifié."; break; fi
        done
        renom_restaurer() { local i; for i in "${!rn_fichiers[@]}"; do cp -p "${rn_copies[$i]}" "${rn_fichiers[$i]}" 2>/dev/null || true; done; }
        if (( rn_ok )); then
            # Phase 1: the name (server_name, redirects...); certificate paths (letsencrypt/live|archive/OLD) stay as they are for now.
            for rn_f in "${rn_fichiers[@]}"; do
                sed -i -E "\#letsencrypt/(live|archive)/${rn_ancien_re}([^A-Za-z0-9._-]|\$)#!{s#${rn_limite}#\1${RENAME_TO}\2#g;s#${rn_limite}#\1${RENAME_TO}\2#g}" "$rn_f"
            done
            if ! run nginx -t >/dev/null 2>&1; then
                renom_restaurer
                fail "Changement de nom : nginx -t refuse la nouvelle configuration — anciennes versions restaurées, nginx NON rechargé. Sauvegardes : $rn_sauv"
                rn_ok=0
            else
                nginx_appliquer || true
                pass "nginx : $RENAME_FROM remplacé par $RENAME_TO dans ${#rn_fichiers[@]} fichiers ; nginx -t réussi, nginx rechargé. Sauvegardes : $rn_sauv"
            fi
        fi
        if (( rn_ok && ! rn_cert_ok )); then
            paquet_installer certbot certbot
            if command -v certbot >/dev/null 2>&1; then
                rn_args=(certonly --webroot -w /var/www/letsencrypt -d "$RENAME_TO" --cert-name "$RENAME_TO" --non-interactive --agree-tos)
                if [[ -n "$MAIL_TO" ]]; then rn_args+=(-m "$MAIL_TO"); else rn_args+=(--register-unsafely-without-email); fi
                if rn_sortie=$(run certbot "${rn_args[@]}" 2>&1) && [[ -r "$rn_cert" ]]; then
                    rn_cert_ok=1
                    pass "Certificat Let's Encrypt obtenu pour $RENAME_TO ($rn_cert)."
                else
                    fail "certbot n'a pas pu obtenir le certificat de $RENAME_TO (le nom doit pointer vers CE serveur, port 80 ouvert, nginx servant /.well-known/acme-challenge/ depuis /var/www/letsencrypt) :"
                    printf '%s\n' "$rn_sortie" | tail -n 8 | sed 's/^/         /'
                fi
            fi
        fi
        if (( rn_ok && rn_cert_ok )); then
            # Phase 2: the certificate paths switch to that of the new name.
            for rn_f in "${rn_fichiers[@]}"; do
                sed -i "s#letsencrypt/live/${rn_ancien_re}/#letsencrypt/live/${RENAME_TO}/#g" "$rn_f"
            done
            if ! run nginx -t >/dev/null 2>&1; then
                renom_restaurer
                fail "Changement de nom : nginx -t refuse les chemins du nouveau certificat — anciennes versions restaurées, nginx NON rechargé."
            else
                nginx_appliquer || true
                pass "nginx : certificat de $RENAME_TO en service ; nginx -t réussi, nginx rechargé."
            fi
        elif (( rn_ok )); then
            warn "Les chemins du certificat de $RENAME_FROM sont gardés tant que $RENAME_TO n'a pas de certificat : les navigateurs refuseront $RENAME_TO. Corriger la cause ci-dessus puis relancer la même commande."
        fi
    fi
    # What the program never modifies: precise reminders.
    echo "  À faire à la main pour $RENAME_TO :"
    echo "    - DNS : enregistrement A (et AAAA) $RENAME_TO vers l'adresse IP de ce serveur ; retirer $RENAME_FROM du DNS seulement quand plus personne ne l'utilise."
    echo "    - Odoo : Paramètres → Technique → Paramètres système → web.base.url = https://$RENAME_TO (et freeze.url si présent)."
    if [[ -n "${ODOO_CONF:-}" && -r "$ODOO_CONF" ]] && grep -Eq "$rn_limite" "$ODOO_CONF" 2>/dev/null; then
        warn "$ODOO_CONF mentionne encore $RENAME_FROM (dbfilter ? ligne : $(grep -En "$rn_limite" "$ODOO_CONF" | head -n 1 | cut -c1-80)) — à adapter, puis redémarrer Odoo."
    fi
    rn_defaut=$(grep -d skip -lE "$rn_limite" "/etc/default/"* 2>/dev/null | tr '\n' ' ') || rn_defaut=""
    [[ -z "$rn_defaut" ]] || warn "Fichiers de /etc/default qui mentionnent encore $RENAME_FROM : $rn_defaut— à adapter (programmes de surveillance, courriel…)."
    echo "    - Anciens certificat et configuration : « certbot certificates » puis « certbot delete --cert-name $RENAME_FROM » quand $RENAME_FROM n'est plus servi."
    echo "    - HSTS : les navigateurs qui ont visité $RENAME_FROM continueront d'exiger HTTPS pour lui ; garder $RENAME_FROM avec un certificat valide et une redirection 301 vers $RENAME_TO."
    echo "    - Vérification : app-log-live.py --diagnose --diagnose-host $RENAME_TO (certificat vu comme un navigateur)."
fi
echo

# --- 0e bis) Link page (nginx-link-page.sh), BEFORE the generic nginx configuration (0f), which includes its fragment ---
echo "--- 0e bis) Page de liens (nginx-link-page.sh : LittleLink, configuration hors du dépôt) ---"
LIENS_SCRIPT="$SCRIPT_DIR/nginx-link-page.sh"
LIENS_CONF_ETC="${NGINX_LINK_PAGE_ETC_DEFAULT:-/etc/default}/nginx-link-page.conf"
LIENS_CONF_HOME="${HOME:-/root}/.nginx-link-page.conf"
if [[ ! -r "$LIENS_SCRIPT" ]]; then
    warn "nginx-link-page.sh absent du dossier du programme : page de liens non traitée."
elif [[ -r "$LIENS_CONF_ETC" || -r "$LIENS_CONF_HOME" ]]; then
    # The configuration is checked line by line (--check writes nothing); a valid one is installed without a question.
    if ! "$LIENS_SCRIPT" --check >/dev/null; then
        warn "Page de liens : configuration invalide (erreurs ci-dessus ; détail : nginx-link-page.sh --check). Rien n'a été installé."
    elif [[ "$CHECK_ONLY" == "1" ]]; then
        pass "Page de liens : configuration valide. Installation avec --update."
    else
        if "$LIENS_SCRIPT" --update --yes; then pass "Page de liens installée (nginx-link-page.sh)."
        else fail "Page de liens : nginx-link-page.sh --update a échoué (voir sa sortie ci-dessus)."; fi
    fi
else
    if [[ "$CHECK_ONLY" == "1" ]]; then
        warn "Page de liens non configurée — relancer avec --update dans un terminal pour la créer."
    elif [[ -t 0 && -t 2 ]]; then
        tty_ligne; read -e -r -p "  Créer une page de liens (LittleLink, /links/) maintenant ? [o/N] : " lien_rep || lien_rep=""
        case "${lien_rep,,}" in
            o|oui|y|yes)
                # Without a configuration, nginx-link-page.sh copies its commented template and stops: nothing is installed yet.
                "$LIENS_SCRIPT" --check || true
                warn "Modèle de la page de liens créé : le remplir (voir nginx-link-page.conf.example), puis relancer nginx-hardening.sh --update." ;;
            *) echo "  Page de liens non créée (réponse non)." ;;
        esac
    else
        warn "Page de liens non configurée : pas de terminal pour la proposer (relancer dans un terminal)."
    fi
fi
echo

# --- 0f) Configuration nginx generique (dossier nginx/ du depot, a cote de ce script) ---------------------------------------
# 2.56: the generic files (bots, rate limits, common security rules, fail2ban) are installed in /etc/nginx/ with the SAME layout as the site
# package. The set depends on the application detected by apps/_profile.sh (APP_NAME): odoo = the full set; bbb = the bot map only (BBB's
# own rules stay with durcir_bbb). For each file: identical => nothing; missing => created; different (edited by hand, or an older
# version) => a dated backup is kept, the diff is shown, then the replacement. Nothing changes without a confirmation (--update),
# and with --check only the plan is shown. Then nginx -t: if it fails, every file changed by this step is restored from its backup.
GEN_SRC="$SCRIPT_DIR/nginx"
GEN_DEST="${NGINX_HARDENING_NGINX_DIR:-/etc/nginx}"
gen_fichiers_app() {
    case "$APP_NAME" in
        odoo) echo "conf.d/bot_blocker.conf conf.d/odoo-global.conf snippets/securite-commune.conf snippets/odoo/_odoo-common.conf snippets/odoo/hsts.conf fail2ban/nginx-catchall.filter.conf fail2ban/nginx-catchall.jail.conf fail2ban/nginx-blocked-probes.filter.conf fail2ban/nginx-blocked-probes.jail.conf fail2ban/odoo-auth.filter.conf fail2ban/odoo-account-forms.filter.conf fail2ban/odoo-account-forms.jail.conf fail2ban/odoo-facet-sweep.filter.conf fail2ban/odoo-facet-sweep.jail.conf" ;;
        bbb)  echo "conf.d/bot_blocker.conf" ;;
        *)    echo "" ;;
    esac
}
echo "--- 0f) Configuration nginx générique (dépôt : $GEN_SRC) ---"
GEN_LISTE=$(gen_fichiers_app)
if [[ -z "$GEN_LISTE" ]]; then
    sans_objet "configuration nginx générique (application non reconnue : $APP_NAME)"
elif [[ ! -d "$GEN_SRC" ]]; then
    warn "Dossier nginx/ absent à côté du programme ($GEN_SRC) : configuration générique non installée."
else
    GEN_VERSION=$(cat "$GEN_SRC/VERSION" 2>/dev/null || true)
    echo "  Version livrée : ${GEN_VERSION:-inconnue} ; destination : $GEN_DEST"
    GEN_PLAN=()
    for rel in $GEN_LISTE; do
        src="$GEN_SRC/$rel"; dst="$GEN_DEST/$rel"
        if [[ ! -r "$src" ]]; then warn "$rel absent du dépôt : ignoré."; continue; fi
        if [[ ! -e "$dst" ]]; then GEN_PLAN+=("creer $rel")
        elif cmp -s "$src" "$dst"; then :
        else GEN_PLAN+=("remplacer $rel"); fi
    done
    if [[ "$APP_NAME" == "odoo" && ! -e "$GEN_DEST/snippets/robots-disallow.conf" ]]; then
        GEN_PLAN+=("creer snippets/robots-disallow.conf (vide : fichier propre au site, à remplir par le zip du site)")
    fi
    if (( ${#GEN_PLAN[@]} == 0 )); then
        pass "Configuration nginx générique à jour (tous les fichiers sont identiques au dépôt)."
    else
        echo "  Changements prévus :"
        for ligne in "${GEN_PLAN[@]}"; do echo "    - $ligne"; done
        for ligne in "${GEN_PLAN[@]}"; do
            case "$ligne" in remplacer\ *) rel="${ligne#remplacer }"
                echo "  Différences pour $rel (les 25 premières lignes) :"
                diff -u "$GEN_DEST/$rel" "$GEN_SRC/$rel" 2>/dev/null | sed -n '3,27p' | sed 's/^/      /' || true ;; esac
        done
        if [[ "$CHECK_ONLY" == "1" ]]; then
            warn "Configuration nginx générique : ${#GEN_PLAN[@]} changements en attente (relancer avec --update pour les appliquer après confirmation)."
        else
            GEN_REP=""
            if [[ "$ROLLBACK_YES" == "1" ]]; then GEN_REP="o"; echo "  --yes : changements appliqués sans question (sauvegarde, puis retour à l'état précédent si nginx -t refuse)."   # 2.125
            elif [[ -t 0 ]]; then tty_ligne; read -e -r -p "  Appliquer ces ${#GEN_PLAN[@]} changements à la configuration nginx générique ? [o/N] " GEN_REP || GEN_REP=""
            else warn "Pas de terminal : configuration nginx générique non modifiée (lancer --update dans un terminal pour confirmer, ou --update --yes)."; fi
            if [[ "$GEN_REP" =~ ^[oOyY]$ ]]; then
                GEN_TS=$(date +%Y%m%d-%H%M%S); GEN_FAITS=()
                for ligne in "${GEN_PLAN[@]}"; do
                    rel="${ligne#* }"; rel="${rel%% (*}"; src="$GEN_SRC/$rel"; dst="$GEN_DEST/$rel"
                    case "$ligne" in
                        remplacer\ *) cp -p "$dst" "$dst.before-generic-$GEN_TS" && GEN_FAITS+=("remplacer:$rel") ;;
                        creer\ *)     GEN_FAITS+=("creer:$rel") ;;
                    esac
                    mkdir -p "$(dirname "$dst")" 2>/dev/null || true
                    if [[ "$rel" == snippets/robots-disallow.conf ]]; then
                        printf '%s\n' "# vide — créé par nginx-hardening.sh --update ; à remplir par le zip de configuration du site" > "$dst"
                    else
                        cp "$src" "$dst"
                    fi
                    chmod 644 "$dst" 2>/dev/null || true
                done
                fragments_generes_assurer || true
                gen_test=""
                if gen_test=$(nginx -t 2>&1); then
                    pass "Configuration nginx générique installée (${#GEN_FAITS[@]} fichiers) ; nginx -t réussit."
                    # 2.126: journal des fichiers installés, pour --revert-base (seulement après le succès de nginx -t)
                    for item in "${GEN_FAITS[@]}"; do
                        rel="${item#*:}"; dst="$GEN_DEST/$rel"
                        if [[ "$item" == remplacer:* ]]; then
                            journal_ajouter remplacer "$dst" "$dst.before-generic-$GEN_TS" || warn "Journal : $dst non consigné (--revert-base ne le retirera pas)."
                        else
                            journal_ajouter creer "$dst" "" || warn "Journal : $dst non consigné (--revert-base ne le retirera pas)."
                        fi
                    done
                    nginx_appliquer
                    echo "  nginx : $NGINX_APPLIQUE"
                else
                    fail "nginx -t refuse la configuration générique : retour à l'état précédent. Erreur de nginx -t (sur la nouvelle configuration) :"
                    printf '%s\n' "$gen_test" | grep -E '\[(emerg|alert|crit|error)\]' | head -n 5 | sed 's/^/      /' || true   # 2.92: the error itself, BEFORE the files are put back
                    for item in "${GEN_FAITS[@]}"; do
                        rel="${item#*:}"; dst="$GEN_DEST/$rel"
                        if [[ "$item" == remplacer:* ]]; then mv -f "$dst.before-generic-$GEN_TS" "$dst"
                        else rm -f "$dst"; fi
                    done
                    echo "      Après le retour à l'état précédent :"
                    nginx -t 2>&1 | tail -n 2 | sed 's/^/      /' || true
                fi
            else
                warn "Configuration nginx générique : aucun changement appliqué (refusé ou sans réponse)."
            fi
        fi
    fi
fi
echo

# --- 1) Directory for ACME challenges (Let's Encrypt) ---
echo "--- 1) Répertoire ACME (/var/www/letsencrypt) ---"
if [[ -n "${HARDENING_CONFIG:-}" ]]; then
if [[ -d /var/www/letsencrypt ]]; then
    pass "/var/www/letsencrypt existe déjà."
elif [[ "$CHECK_ONLY" == "1" ]]; then
    fail "/var/www/letsencrypt n'existe pas (relancer avec --update pour le créer)."
else
    if run mkdir -p /var/www/letsencrypt 2>/dev/null; then
        pass "/var/www/letsencrypt créé."
    else
        warn "Impossible de créer /var/www/letsencrypt (permissions ? /var/www absent ou non accessible ?) — à faire manuellement si nécessaire."
    fi
fi
echo

# --- 2) Dedicated log for the catch-all sensor ---
else
    sans_objet "pas de configuration de durcissement nginx livrée pour cette application (répertoire ACME de la configuration nginx-odoo)"
fi
echo "--- 2) Journal catch-all (/var/log/nginx/odoo-catchall-444.log) ---"
if [[ -n "${HARDENING_CONFIG:-}" ]]; then
CATCHALL_LOG=/var/log/nginx/odoo-catchall-444.log
CATCHALL_PROPRIO="$(nginx_journal_proprio)"
if [[ -f "$CATCHALL_LOG" ]]; then
    owner=$(stat -c '%U:%G' "$CATCHALL_LOG" 2>/dev/null) || owner="?"
    if [[ "$owner" == "$CATCHALL_PROPRIO" ]]; then
        pass "$CATCHALL_LOG existe déjà, propriétaire correct ($CATCHALL_PROPRIO)."
    else
        if [[ "$CHECK_ONLY" == "1" ]]; then
            warn "$CATCHALL_LOG existe mais son propriétaire est '$owner' (attendu $CATCHALL_PROPRIO)."
        elif run chown "$CATCHALL_PROPRIO" "$CATCHALL_LOG" 2>/dev/null; then
            pass "$CATCHALL_LOG : propriétaire corrigé ($CATCHALL_PROPRIO)."
        else
            warn "$CATCHALL_LOG : impossible de définir le propriétaire $CATCHALL_PROPRIO (utilisateur ou groupe absent sur ce système ?) : à corriger manuellement si nécessaire."
        fi
    fi
elif [[ "$CHECK_ONLY" == "1" ]]; then
    fail "$CATCHALL_LOG n'existe pas (relancer avec --update pour le créer)."
else
    CATCHALL_LOG_DIR=$(dirname "$CATCHALL_LOG")
    if [[ ! -d "$CATCHALL_LOG_DIR" ]]; then
        fail "$CATCHALL_LOG_DIR n'existe pas — nginx est-il installé ? (le paquet nginx crée normalement ce répertoire). Impossible de créer le journal catch-all tant que ce répertoire n'existe pas."
    else
        run touch "$CATCHALL_LOG"
        if run chown "$CATCHALL_PROPRIO" "$CATCHALL_LOG" 2>/dev/null; then
            pass "$CATCHALL_LOG créé, propriétaire $CATCHALL_PROPRIO."
        else
            warn "$CATCHALL_LOG créé mais impossible de définir le propriétaire $CATCHALL_PROPRIO (utilisateur ou groupe absent sur ce système ?) : à corriger manuellement si nécessaire."
        fi
    fi
fi
echo

# --- 3) Page de maintenance -------------------------------------------------------------------------------------
else
    sans_objet "pas de capteur catch-all dans sa configuration nginx"
fi
echo "--- 3) Page de maintenance (/var/www/maintenance/index.html) ---"
if [[ -n "${HARDENING_CONFIG:-}" ]]; then
MAINT_DIR=/var/www/maintenance
MAINT_FILE="$MAINT_DIR/index.html"
MAINT_SOURCE="$SCRIPT_DIR/maintenance/index.html"
for maint_cand in "$SCRIPT_DIR/maintenance/index.html" /etc/nginx/maintenance/index.html /root/scripts/maintenance/index.html; do      # next to the program, then the deployed nginx configuration
    if [[ -r "$maint_cand" ]]; then MAINT_SOURCE="$maint_cand"; break; fi
done
if [[ -f "$MAINT_FILE" ]]; then
    pass "$MAINT_FILE existe déjà."
elif [[ "$CHECK_ONLY" == "1" ]]; then
    fail "$MAINT_FILE n'existe pas — nginx affichera l'erreur brute d'Odoo plutôt que la page de maintenance."
else
    if [[ ! -r "$MAINT_SOURCE" ]]; then
        warn "Fichier source introuvable ($MAINT_SOURCE) — impossible de copier automatiquement. Copiez-le vous-même vers $MAINT_FILE."
    else
        if run mkdir -p "$MAINT_DIR" 2>/dev/null && run cp "$MAINT_SOURCE" "$MAINT_FILE" 2>/dev/null; then
            pass "$MAINT_FILE installé depuis $MAINT_SOURCE."
        else
            warn "Impossible de créer $MAINT_DIR ou d'y copier $MAINT_SOURCE (permissions ? /var/www absent ou non accessible ?) — à faire manuellement si nécessaire."
        fi
    fi
fi
echo

PORT_EXPOSED=0
NEED_FAIL2BAN_RESTART=0
# iptables_rendre_persistant: without a persistence package, the rules disappear at reboot - --update installs iptables-persistent and saves.
iptables_rendre_persistant() {
    case "$(requis_gestionnaire)" in dnf|zypper|pacman)
        warn "iptables : règle active, mais en mémoire seulement : elle disparaîtra au redémarrage (iptables-persistent n'existe que sur Debian et Ubuntu)."
        return 0 ;;
    esac
    if command -v netfilter-persistent >/dev/null 2>&1; then
        if run netfilter-persistent save >/dev/null 2>&1; then
            for ipt_f in /etc/iptables/rules.v4 /etc/iptables/rules.v6 /etc/iptables/ipsets; do         # fail2ban chains: recreated by it at startup (never restored twice)
                if [[ -f "$ipt_f" ]] && grep -q 'f2b-' "$ipt_f" 2>/dev/null; then run sed -i '/f2b-/d' "$ipt_f"; fi
            done
            pass "iptables : règles enregistrées (netfilter-persistent) — elles survivent à un redémarrage."
        else
            warn "iptables : « netfilter-persistent save » en échec — les règles sont en mémoire seulement."
        fi
    elif command -v apt-get >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive run apt-get install -y iptables-persistent >/dev/null 2>&1 && command -v netfilter-persistent >/dev/null 2>&1; then
        run netfilter-persistent save >/dev/null 2>&1 || true
        for ipt_f in /etc/iptables/rules.v4 /etc/iptables/rules.v6 /etc/iptables/ipsets; do
            if [[ -f "$ipt_f" ]] && grep -q 'f2b-' "$ipt_f" 2>/dev/null; then run sed -i '/f2b-/d' "$ipt_f"; fi
        done
        pass "iptables-persistent installé et règles enregistrées — elles survivent à un redémarrage."
    else
        warn "iptables : règle ajoutée en mémoire seulement — installez iptables-persistent (ou équivalent) pour qu'elle survive à un redémarrage."
    fi
}

# --- 4) Odoo listening interface (diagnostic only - never automatic editing of odoo.conf) ---
else
    sans_objet "pas de page de maintenance de la configuration nginx-odoo"
fi
echo "--- 4) Interface d'écoute d'Odoo (diagnostic — ports $ODOO_HTTP_PORT et $ODOO_GEVENT_PORT) ---"
if [[ "${ODOO_SPECIFIC_STEPS:-yes}" == "yes" ]]; then
if ! command -v ss >/dev/null 2>&1; then
    warn "Commande 'ss' introuvable — impossible de vérifier l'interface d'écoute d'Odoo automatiquement."
else
    for port in "$ODOO_HTTP_PORT" "$ODOO_GEVENT_PORT"; do
        binding=$(run ss -tlnp 2>/dev/null | awk -v p=":$port" '$4 ~ p"$" {print $4}' | head -1) || true
        if [[ -z "$binding" ]]; then
            warn "Rien n'écoute sur le port $port actuellement (Odoo est-il démarré ?) — impossible de vérifier."
        elif [[ "$binding" == 127.0.0.1:* || "$binding" == \[::1\]:* ]]; then
            pass "Port $port : écoute sur $binding (local seulement — correct)."
        else
            fail "Port $port : écoute sur $binding (accessible depuis l'EXTÉRIEUR) — voir la recommandation ci-dessous."
            PORT_EXPOSED=1
        fi
    done
fi

# nginx upstreams: the "upstream" ports must be Odoo's (http_port / gevent_port of the Odoo configuration).
# Otherwise nginx does not reach Odoo and answers the maintenance page (502/503/504) while Odoo runs very well.
amonts_nginx_lister() {
    local dir="${NGINX_HARDENING_NGINX_DIR:-/etc/nginx}" f reel vus=" "
    for f in "$dir"/sites-enabled/* "$dir"/conf.d/*.conf; do
        [[ -f "$f" ]] || continue
        reel=$(readlink -f "$f" 2>/dev/null) || reel="$f"
        [[ "$vus" == *" $reel "* ]] && continue
        vus+="$reel "
        awk -v fic="$f" -v reel="$reel" '
            /^[[:space:]]*#/ { next }
            /^[[:space:]]*upstream[[:space:]]+[^[:space:]{]+/ { nom = $2; sub(/\{.*/, "", nom); dans = 1 }
            dans && match($0, /server[[:space:]]+[^[:space:];]+/) {
                srv = substr($0, RSTART, RLENGTH); sub(/^server[[:space:]]+/, "", srv)
                print fic "\t" reel "\t" FNR "\t" nom "\t" srv
            }
            dans && /\}/ { dans = 0 }
        ' "$f"
    done
}
amonts_n=0
amonts_ko=0
while IFS=$'\t' read -r am_fic am_reel am_ligne am_nom am_srv; do
    [[ -n "$am_srv" ]] || continue
    am_hote="${am_srv%:*}"; am_port="${am_srv##*:}"
    [[ "$am_hote" == "$am_srv" ]] && continue                        # no port (unix socket, group name...)
    [[ "$am_port" =~ ^[0-9]+$ ]] || continue
    case "$am_hote" in 127.0.0.1|localhost|"[::1]") ;; *) continue ;; esac
    case "$am_nom" in
        odoo[0-9]*)                                                  # autre version d'Odoo (ex. odoo17, odoo17_chat) : ports propres, jamais ceux de cette instance
            echo "  [--]   nginx : l'amont « $am_nom » ($am_fic:$am_ligne) est celui d'une autre version d'Odoo (port $am_port) : non vérifié, non modifié."
            continue ;;
        *chat*|*longpoll*|*gevent*|*websocket*) am_attendu="$ODOO_GEVENT_PORT"; am_genre="gevent" ;;
        odoo*) am_attendu="$ODOO_HTTP_PORT"; am_genre="HTTP" ;;
        *) continue ;;
    esac
    amonts_n=$((amonts_n + 1))
    if [[ "$am_port" == "$am_attendu" ]]; then
        pass "nginx : l'amont « $am_nom » ($am_fic:$am_ligne) vise le port $am_port, qui est celui d'Odoo ($am_genre)."
        continue
    fi
    amonts_ko=$((amonts_ko + 1))
    if [[ "$CHECK_ONLY" == "1" ]]; then
        fail "nginx : l'amont « $am_nom » ($am_fic:$am_ligne) vise le port $am_port, mais Odoo ($am_genre) est configuré sur $am_attendu ($ODOO_PORTS_SOURCE) — page de maintenance probable. Relancer avec --update pour corriger la configuration nginx."
        continue
    fi
    am_sauv="${NGINX_HARDENING_BACKUP_DIR:-/var/backups/nginx-hardening}"
    mkdir -p "$am_sauv" 2>/dev/null || true
    am_copie="$am_sauv/$(basename "$am_reel").$(date +%Y%m%d-%H%M%S).bak"      # hors de sites-enabled : nginx chargerait la copie
    cp -p "$am_reel" "$am_copie" 2>/dev/null || { fail "nginx : copie de sauvegarde de $am_reel impossible — fichier non modifié."; continue; }
    sed -i -E "${am_ligne}s/(server[[:space:]]+[^;[:space:]]*:)${am_port}([[:space:];])/\1${am_attendu}\2/" "$am_reel"
    if run nginx -t >/dev/null 2>&1; then
        nginx_appliquer || true
        pass "nginx : l'amont « $am_nom » ($am_fic:$am_ligne) passe du port $am_port à $am_attendu (Odoo, $am_genre) ; nginx -t réussi, nginx rechargé. Sauvegarde : $am_copie"
    else
        cp -p "$am_copie" "$am_reel" 2>/dev/null || true
        fail "nginx : le port $am_attendu de l'amont « $am_nom » est refusé par nginx -t — ancienne version restaurée ($am_fic), nginx NON rechargé."
    fi
done < <(amonts_nginx_lister)
if (( amonts_n == 0 )); then
    echo "  [--]   nginx : aucun amont « odoo » sur 127.0.0.1 trouvé dans sites-enabled/ ni conf.d/ (vérification des ports ignorée)."
fi

# Odoo websocket (real-time discussions): without the right "location /websocket" in nginx, messages do not arrive live (or with a long delay) for
# connected people. Checks: the /websocket route to the gevent port, HTTP 1.1, the Upgrade and Connection headers, the read timeout (Odoo sends a ping every 40
# to 55 s; the nginx default is 60 s) and the nginx connection count. Reads nginx.conf with its "include" (or sites-enabled/ and conf.d/ otherwise).
WS_DELAI_MIN=120        # secondes : en dessous, la marge sur les pings d'Odoo est trop mince
WS_DELAI_REGLE=300      # seconds: value set by --update
ws_analyser() {   # $1 Odoo HTTP port, $2 gevent port: lines (separated by \037) "G|H", path, file:line, timeout, file:line of the timeout, HTTP version, Upgrade, Connection, indentation, own timeout
    awk -F'\t' -v HTTP="$1" -v GEVENT="$2" -v q="'" '
    function trim(s) { gsub(/^[ \t]+|[ \t]+$/, "", s); return s }
    function unquote(s) { gsub("^[\"" q "]|[\"" q "]$", "", s); return s }
    function secondes(v,   n, u) {
        n = v + 0; u = v; gsub(/[0-9.]/, "", u)
        if (u == "m") return n * 60
        if (u == "h") return n * 3600
        if (u == "ms") return n / 1000
        if (u == "d") return n * 86400
        return n
    }
    function statement(s, c, tag,   w, nw, k, x, hu, hc, hv2, tov, ttag, tprop, trouve) {
        s = trim(s)
        if (c == ";") {
            if (s == "" || d < 1) return
            nw = split(s, w, /[ ]+/)
            if (w[1] == "proxy_pass") { pp[d] = w[2]; ppt[d] = tag; match(raw, /^[ ]*/); ind[d] = substr(raw, 1, RLENGTH) }
            else if (w[1] == "proxy_set_header") { ph[d]++; if (tolower(w[2]) == "upgrade") up[d] = 1; if (tolower(w[2]) == "connection") cn[d] = unquote(w[3]) }
            else if (w[1] == "proxy_read_timeout") { to[d] = secondes(unquote(w[2])); tt[d] = tag }
            else if (w[1] == "proxy_http_version") hv[d] = w[2]
            else if (w[1] == "set" && substr(w[2], 1, 1) == "$") sv[fid[d], w[2]] = unquote(w[3])
            else if (w[1] == "worker_connections") wc = w[2]
            else if (w[1] == "server" && typ[d] == "upstream" && !(upn[d] in ups)) { x = w[2]; sub(/.*:/, "", x); ups[upn[d]] = x }
            return
        }
        if (c == "{") {
            d++; fid[d] = ++fidn; typ[d] = "autre"; pp[d] = ""; ppt[d] = ""; ph[d] = 0; up[d] = 0; cn[d] = ""; to[d] = ""; tt[d] = ""; hv[d] = ""; ind[d] = ""; chemin[d] = ""
            nw = split(s, w, /[ ]+/)
            if (w[1] == "location") { typ[d] = "location"; chemin[d] = trim(substr(s, 9)) }
            else if (w[1] == "upstream") { typ[d] = "upstream"; upn[d] = w[2] }
            else if (w[1] == "server" || w[1] == "http") typ[d] = w[1]
            return
        }
        if (d < 1) return
        if (typ[d] == "location" && pp[d] != "") {
            t = pp[d]                                  # "proxy_pass http://$odoo_backend_chat;": the variable comes from a "set" of the server (or of the http block)
            while (match(t, /\$[A-Za-z_0-9]+/)) {
                nom = substr(t, RSTART, RLENGTH); val = ""
                for (k = d; k >= 1; k--) if ((fid[k], nom) in sv) { val = sv[fid[k], nom]; break }
                if (val == "") break
                t = substr(t, 1, RSTART - 1) val substr(t, RSTART + RLENGTH)
            }
            n++; R_chemin[n] = chemin[d]; R_pp[n] = t; R_ppt[n] = ppt[d]; R_ind[n] = ind[d]
            hu = 0; hc = ""; hv2 = ""; tov = ""; ttag = ""; trouve = 0; tprop = 0
            for (k = d; k >= 1; k--) {              # headers are inherited only if this location (or the closest level) defines none
                if (!trouve && ph[k] > 0) { hu = up[k]; hc = cn[k]; trouve = 1 }
                if (hv2 == "" && hv[k] != "") hv2 = hv[k]
                if (tov == "" && to[k] != "") { tov = to[k]; ttag = tt[k]; tprop = (k == d) }
            }
            R_up[n] = hu; R_cn[n] = hc; R_hv[n] = (hv2 == "" ? "1.0" : hv2); R_to[n] = (tov == "" ? 60 : tov); R_tt[n] = ttag; R_tprop[n] = tprop
        }
        d--
    }
    {
        tag = $1; raw = $2; line = $2
        sub(/#.*/, "", line)
        if (trim(line) == "") next
        while (match(line, /[;{}]/)) {                 # RSTART est lu AVANT l appel : statement() utilise aussi match()
            pos = RSTART; c = substr(line, pos, 1); instr = substr(line, 1, pos - 1); line = substr(line, pos + 1)
            statement(instr, c, tag)
        }
    }
    END {
        for (i = 1; i <= n; i++) {
            t = R_pp[i]; sub(/^https?:\/\//, "", t); sub(/\/.*/, "", t); port = ""
            if (t ~ /^(127\.0\.0\.1|localhost|\[::1\]):[0-9]+$/) { port = t; sub(/.*:/, "", port) }
            else if (t in ups) port = ups[t]
            classe = (port == GEVENT) ? "G" : ((port == HTTP && R_chemin[i] ~ /websocket|longpolling/) ? "H" : "")
            if (classe == "" && t ~ /\$/ && R_chemin[i] ~ /websocket|longpolling/) classe = "U"        # variable the script cannot resolve
            if (classe != "") printf "%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\n", classe, R_chemin[i], R_ppt[i], (classe == "U" ? t : R_to[i]), R_tt[i], R_hv[i], R_up[i], R_cn[i], R_ind[i], R_tprop[i]
        }
        if (wc != "") printf "W\037%s\n", wc
    }'
}
ws_n=0; ws_http=0; ws_inconnu=0; ws_fixes=""; ws_sep=$'\037'; ws_fail0=$FAIL; ws_wc_vu=0

# workers_conseilles CPUS BUDGET_MB OVERHEAD_MB CRON HARD_MB (2.93): workers recommended: min((2 x CPUS) + 1, what BUDGET_MB of RAM holds when every
# process (workers + CRON + 1 gevent) may reach HARD_MB of virtual memory, OVERHEAD_MB of which take no RAM); at least 1. Prints the number.
workers_conseilles() {
    local cpus="$1" budget="$2" over="$3" cron="$4" hard="$5" guide par memoire
    [[ "$cpus" =~ ^[0-9]+$ && "$budget" =~ ^[0-9]+$ && "$over" =~ ^[0-9]+$ && "$cron" =~ ^[0-9]+$ && "$hard" =~ ^[0-9]+$ ]] || { echo 0; return 0; }
    guide=$(( 2 * cpus + 1 ))
    par=$(( hard - over )); (( par < 1 )) && par=1
    memoire=$(( budget / par - cron - 1 ))
    (( memoire < 1 )) && memoire=1
    (( memoire < guide )) && guide=$memoire
    echo "$guide"
}

# nginx_moins_de_disque (2.91): what nginx writes to the disk, read in the configuration in effect (files of NGINX_HARDENING_NGINX_DIR, flattened):
# proxy_buffers (smallest N x SIZE: a larger response goes to a temporary file), proxy_temp_path and proxy_cache_path (in /dev/shm or on the disk),
# a location /web/image with proxy_cache (images of Odoo kept by nginx). Reads only: the generic configuration (step 0f) sets all of them.
nginx_moins_de_disque() {
    local plat tampon_min="" ligne n taille ko temp cache images
    plat=$(ws_config_aplatie 2>/dev/null | cut -f2- | sed -E 's/#.*$//' || true)
    [[ -n "$plat" ]] || return 0
    while read -r n taille; do
        [[ "$n" =~ ^[0-9]+$ ]] || continue
        ko=${taille%[kK]}; if [[ "$taille" =~ [mM]$ ]]; then ko=$(( ${taille%[mM]} * 1024 )); fi
        [[ "$ko" =~ ^[0-9]+$ ]] || continue
        ko=$(( n * ko ))
        if [[ -z "$tampon_min" || "$ko" -lt "$tampon_min" ]]; then tampon_min=$ko; fi
    done < <(printf '%s\n' "$plat" | grep -oE '^[[:space:]]*proxy_buffers[[:space:]]+[0-9]+[[:space:]]+[0-9]+[kKmM]?' | awk '{print $2, $3}' || true)
    if [[ -z "$tampon_min" ]]; then
        warn "nginx : proxy_buffers non défini (défaut 8 × 4 ou 8 Ko) : une réponse d'Odoo de plus de 64 Ko est écrite dans un fichier temporaire — la configuration générique (étape 0f) met 16 × 64 Ko."
    elif (( tampon_min < 1024 )); then
        warn "nginx : proxy_buffers de ${tampon_min} Ko au plus petit : une réponse plus grande est écrite dans un fichier temporaire (disque) ; 16 × 64 Ko (1 Mo) conseillés."
    else
        pass "nginx : tampons des réponses ${tampon_min} Ko au moins (proxy_buffers) : les pages et les images courantes restent en mémoire."
    fi
    temp=$(printf '%s\n' "$plat" | grep -oE '^[[:space:]]*proxy_temp_path[[:space:]]+[^[:space:];]+' | awk '{print $2}' | head -1) || temp=""
    if [[ "$temp" == /dev/shm/* ]]; then
        pass "nginx : fichiers temporaires des réponses en mémoire ($temp)."
    else
        echo "  [INFO] nginx : fichiers temporaires des réponses sur le disque (${temp:-dossier par défaut de nginx}) — la configuration générique (étape 0f) les met dans /dev/shm."
    fi
    cache=$(printf '%s\n' "$plat" | grep -oE '^[[:space:]]*proxy_cache_path[[:space:]]+[^[:space:];]+' | awk '{print $2}' | head -1) || cache=""
    if [[ "$cache" == /dev/shm/* ]]; then
        pass "nginx : cache en mémoire ($cache)."
    elif [[ -n "$cache" ]]; then
        echo "  [INFO] nginx : cache sur le disque ($cache) — la configuration générique (étape 0f) le met dans /dev/shm (disques SATA : moins de lectures)."
    fi
    images=$(printf '%s\n' "$plat" | awk '/^[[:space:]]*location.*web\/image/ {dans = 1; next} dans && /proxy_cache[[:space:]]+[a-z_]+;/ {print "oui"; exit} dans && /^[[:space:]]*}/ {dans = 0}')
    if [[ "$images" == "oui" ]]; then
        pass "nginx : images d'Odoo (/web/image) gardées par le cache de nginx (seulement celles qu'Odoo déclare publiques)."
    else
        warn "nginx : aucun cache pour les images d'Odoo (/web/image) : chaque image repasse par Odoo et par les disques — la configuration générique (étape 0f) l'ajoute dans _odoo-common.conf."
    fi
    return 0
}


# nginx_worker_connections CURRENT (2.89, --update, Odoo server only: step 4 is an Odoo step): worker_connections of the events block of
# nginx.conf set to WORKER_CONNECTIONS (absent: nginx's default 512, the line is added), and worker_rlimit_nofile (4 x that, at least 8192) added
# when absent: above the open-file limit of the nginx processes (1024 by default) nginx -t warns and the connections beyond fail. Copy first,
# nginx -t, reload; refused by nginx -t: the copy is put back and nginx is not reloaded.
nginx_worker_connections() {
    local actuel="$1" voulu="${WORKER_CONNECTIONS:-2048}" conf="${NGINX_HARDENING_NGINX_DIR:-/etc/nginx}/nginx.conf" copie nofile
    [[ -w "$conf" ]] || { warn "nginx : $conf non modifiable — worker_connections reste à $actuel."; return 0; }
    copie="${NGINX_HARDENING_BACKUP_DIR:-/var/backups/nginx-hardening}/nginx.conf.$(date +%Y%m%d-%H%M%S).bak"
    mkdir -p "$(dirname "$copie")" 2>/dev/null || true
    cp -p "$conf" "$copie" 2>/dev/null || { fail "nginx : copie de sauvegarde de $conf impossible — fichier non modifié."; return 0; }
    if grep -qE '^[[:space:]]*worker_connections[[:space:]]' "$conf"; then
        sed -i -E "s/^([[:space:]]*worker_connections[[:space:]]+)[0-9]+;/\1${voulu};/" "$conf"
    elif grep -qE '^[[:space:]]*events[[:space:]]*\{' "$conf"; then
        sed -i -E "0,/^[[:space:]]*events[[:space:]]*\{/s//&\n\tworker_connections ${voulu};/" "$conf"
    else
        printf '\nevents {\n\tworker_connections %s;\n}\n' "$voulu" >> "$conf"
    fi
    nofile=$(( voulu * 4 )); (( nofile < 8192 )) && nofile=8192
    if ! grep -qE '^[[:space:]]*worker_rlimit_nofile[[:space:]]' "$conf"; then
        if grep -qE '^[[:space:]]*worker_processes[[:space:]]' "$conf"; then
            sed -i -E "0,/^[[:space:]]*worker_processes[[:space:]][^;]*;/s//&\nworker_rlimit_nofile ${nofile};/" "$conf"
        else
            sed -i "1i worker_rlimit_nofile ${nofile};" "$conf"
        fi
    fi
    if run nginx -t >/dev/null 2>&1; then
        nginx_appliquer || true
        pass "nginx : worker_connections ${actuel} → ${voulu} dans $conf (worker_rlimit_nofile ${nofile} si absent) : la discussion en direct tient environ $(( voulu / 2 )) connexions websocket à la fois ; nginx -t réussi, nginx rechargé (personne n'est coupé). Sauvegarde : $copie"
    else
        cp -p "$copie" "$conf" 2>/dev/null || true
        fail "nginx : worker_connections ${voulu} refusé par nginx -t — ancienne version de $conf restaurée, nginx NON rechargé."
    fi
}
if [[ -d "${NGINX_HARDENING_NGINX_DIR:-/etc/nginx}" ]]; then
    ws_donnees=$(ws_config_aplatie | ws_analyser "$ODOO_HTTP_PORT" "$ODOO_GEVENT_PORT") || ws_donnees=""
    while IFS=$'\037' read -r ws_k ws_chem ws_tag ws_to ws_tt ws_hv ws_up ws_cn ws_ind ws_tprop; do
        case "$ws_k" in
            W)
                ws_wc_vu=1
                if [[ "$ws_chem" =~ ^[0-9]+$ ]] && (( ws_chem < ${WORKER_CONNECTIONS:-2048} )); then
                    if [[ "$CHECK_ONLY" == "1" || "${WORKER_CONNECTIONS:-2048}" == "0" ]]; then
                        warn "nginx : worker_connections = $ws_chem — chaque websocket occupe 2 connexions (le navigateur et Odoo) ; avec une centaine de personnes connectées à la discussion (souvent 2 appareils chacune), prévoir au moins ${WORKER_CONNECTIONS:-2048}. --update le règle (WORKER_CONNECTIONS)."
                    else
                        nginx_worker_connections "$ws_chem"
                    fi
                fi
                ;;
            U)
                ws_inconnu=$((ws_inconnu + 1))
                echo "  [--]   nginx : le location « $ws_chem » ($ws_tag) envoie vers une variable que ce script ne sait pas résoudre ($ws_to) — vérification de ce websocket ignorée."
                ;;
            H)
                ws_http=$((ws_http + 1))
                fail "nginx : le location « $ws_chem » ($ws_tag) vise le port HTTP d'Odoo ($ODOO_HTTP_PORT) au lieu du port gevent ($ODOO_GEVENT_PORT) — les messages de la discussion n'arrivent pas en temps réel (Odoo avec workers : seul le processus gevent sert le websocket)."
                ;;
            G)
                ws_n=$((ws_n + 1))
                ws_ok=1
                                if [[ "$ws_hv" != "1.1" ]]; then
                    ws_ok=0
                    if [[ "$CHECK_ONLY" == "1" ]]; then
                        fail "nginx : le location « $ws_chem » ($ws_tag) n'a pas « proxy_http_version 1.1; » (défaut de nginx : 1.0) — les websockets échouent et les messages n'arrivent plus en direct. Relancer avec --update pour l'ajouter."
                    else
                        ws_fixes+="V${ws_sep}${ws_tag}${ws_sep}${ws_chem}${ws_sep}${ws_ind}${ws_sep}${ws_tt}${ws_sep}${ws_to}${ws_sep}${ws_tprop}"$'\n'
                    fi
                fi
                if [[ "$ws_up" != "1" ]]; then
                    ws_ok=0
                    fail "nginx : le location « $ws_chem » ($ws_tag) n'envoie pas « proxy_set_header Upgrade \$http_upgrade; » — le websocket ne s'établit pas. À ajouter à la main (voir le modèle ci-dessous : ajouter une directive proxy_set_header à un location retire celles du niveau supérieur)."
                fi
                if [[ "${ws_cn,,}" != "upgrade" && "$ws_cn" != "\$connection_upgrade" ]]; then
                    ws_ok=0
                    fail "nginx : le location « $ws_chem » ($ws_tag) n'envoie pas « proxy_set_header Connection \"upgrade\"; » (ni \$connection_upgrade) — le websocket ne s'établit pas. À ajouter à la main (voir le modèle ci-dessous)."
                fi
                if (( ${ws_to%.*} < WS_DELAI_MIN )); then
                    ws_ok=0
                    if [[ "$CHECK_ONLY" == "1" ]]; then
                        warn "nginx : le location « $ws_chem » ($ws_tag) coupe un websocket muet après ${ws_to%.*} s (proxy_read_timeout, défaut 60 s) ; Odoo envoie un ping toutes les 40 à 55 s : marge trop mince, les coupures répétées retardent les messages. Relancer avec --update pour passer à ${WS_DELAI_REGLE} s."
                    else
                        ws_fixes+="T${ws_sep}${ws_tag}${ws_sep}${ws_chem}${ws_sep}${ws_ind}${ws_sep}${ws_tt}${ws_sep}${ws_to}${ws_sep}${ws_tprop}"$'\n'
                    fi
                fi
                (( ws_ok == 1 )) && pass "nginx : le location « $ws_chem » ($ws_tag) vise le port gevent $ODOO_GEVENT_PORT, HTTP 1.1, en-têtes Upgrade et Connection, délai de lecture ${ws_to%.*} s — websocket (discussions en temps réel) bien configuré."
                ;;
        esac
    done <<< "$ws_donnees"
    # 2.89: no worker_connections in the configuration: nginx's default (512)
    if (( ws_wc_vu == 0 )) && [[ -r "${NGINX_HARDENING_NGINX_DIR:-/etc/nginx}/nginx.conf" ]]; then
        if [[ "$CHECK_ONLY" == "1" || "${WORKER_CONNECTIONS:-2048}" == "0" ]]; then
            warn "nginx : worker_connections non défini (défaut de nginx : 512) — chaque websocket occupe 2 connexions ; prévoir au moins ${WORKER_CONNECTIONS:-2048}. --update le règle (WORKER_CONNECTIONS)."
        else
            nginx_worker_connections 512
        fi
    fi
    # Corrections of --update (no effect on header inheritance): proxy_http_version 1.1 and proxy_read_timeout
    if [[ -n "$ws_fixes" ]]; then
        ws_sauv="${NGINX_HARDENING_BACKUP_DIR:-/var/backups/nginx-hardening}"
        mkdir -p "$ws_sauv" 2>/dev/null || true
        while IFS=$'\037' read -r ws_type ws_tag ws_chem ws_ind ws_tt ws_to ws_tprop; do
            [[ -n "$ws_type" ]] || continue
            ws_fic="${ws_tag%:*}"; ws_lig="${ws_tag##*:}"
            ws_reel=$(readlink -f "$ws_fic" 2>/dev/null) || ws_reel="$ws_fic"
            ws_copie="$ws_sauv/$(basename "$ws_reel").$(date +%Y%m%d-%H%M%S).bak"
            cp -p "$ws_reel" "$ws_copie" 2>/dev/null || { fail "nginx : copie de sauvegarde de $ws_reel impossible — fichier non modifié."; continue; }
            if [[ "$ws_type" == "V" ]]; then
                sed -i "${ws_lig}a\\
${ws_ind}proxy_http_version 1.1;" "$ws_reel"
                ws_quoi="« proxy_http_version 1.1; » ajouté"
            elif [[ "$ws_tprop" == "1" && -n "$ws_tt" && "${ws_tt%:*}" == "$ws_fic" ]]; then
                ws_lt="${ws_tt##*:}"
                sed -i -E "${ws_lt}s/(proxy_read_timeout[[:space:]]+)[^;]+;/\1${WS_DELAI_REGLE}s;/" "$ws_reel"
                ws_quoi="proxy_read_timeout modifié : ${ws_to%.*} s → ${WS_DELAI_REGLE} s"
            else
                sed -i "${ws_lig}a\\
${ws_ind}proxy_read_timeout ${WS_DELAI_REGLE}s;" "$ws_reel"
                ws_quoi="« proxy_read_timeout ${WS_DELAI_REGLE}s; » ajouté (défaut : 60 s)"
            fi
            if run nginx -t >/dev/null 2>&1; then
                nginx_appliquer || true
                pass "nginx : location « $ws_chem » ($ws_fic) : $ws_quoi ; nginx -t réussi, nginx rechargé. Sauvegarde : $ws_copie"
            else
                cp -p "$ws_copie" "$ws_reel" 2>/dev/null || true
                fail "nginx : la modification du location « $ws_chem » ($ws_fic) est refusée par nginx -t — ancienne version restaurée, nginx NON rechargé."
            fi
        done < <(printf '%s' "$ws_fixes" | tac)
    fi
    # 2.91: less disk for nginx (SATA disks): buffers of the responses, temporary files and cache in memory, cache of the images of Odoo
    nginx_moins_de_disque
    nginx_journaux_tampon
    if (( ws_n == 0 && ws_http == 0 && ws_inconnu == 0 )); then
        if (( amonts_n > 0 )); then
            fail "nginx : aucun location vers le port gevent d'Odoo ($ODOO_GEVENT_PORT) — le websocket (discussions en temps réel) ne peut pas fonctionner."
        else
            echo "  [--]   nginx : aucun location /websocket vers Odoo trouvé (vérification du websocket ignorée)."
        fi
    fi
    if (( FAIL > ws_fail0 )) 2>/dev/null; then
        cat <<EOM
  Modèle de location pour le websocket d'Odoo (à placer AVANT « location / ») :
        location /websocket {
            proxy_pass http://127.0.0.1:$ODOO_GEVENT_PORT;
            proxy_http_version 1.1;
            proxy_set_header Upgrade \$http_upgrade;
            proxy_set_header Connection "upgrade";
            proxy_set_header Host \$host;
            proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
            proxy_set_header X-Forwarded-Proto \$scheme;
            proxy_read_timeout ${WS_DELAI_REGLE}s;
        }
EOM
    fi
fi
echo

# --- 5) Firewall: block direct external access to Odoo ports ---
# Defense in depth: even if Odoo is fixed to listen only locally (step 4), an explicit firewall
# also protects if this setting is accidentally changed one day. 2.181: ufw only when it is ACTIVE or when the profile says so
# (FIREWALL_TOOL): Odoo uses iptables, and "ufw deny" on an installed but inactive ufw blocks nothing.
else
    sans_objet "ports du serveur d'application Odoo"
fi
echo "--- 5) Pare-feu (ports $ODOO_HTTP_PORT et $ODOO_GEVENT_PORT bloqués depuis l'extérieur) ---"
if [[ "${ODOO_SPECIFIC_STEPS:-yes}" == "yes" ]]; then
if command -v ufw >/dev/null 2>&1 && { [[ "${FIREWALL_TOOL:-iptables}" == "ufw" ]] || ufw status 2>/dev/null | grep_q '^Status: active'; }; then
    for port in "$ODOO_HTTP_PORT" "$ODOO_GEVENT_PORT"; do
        if run ufw status 2>/dev/null | grep_q -E "^${port}/tcp[[:space:]]+DENY"; then
            pass "ufw : règle DENY déjà présente pour le port $port/tcp."
        elif [[ "$CHECK_ONLY" == "1" && "$EUID" -ne 0 ]]; then
            sans_root_verif "ufw : règle DENY du port $port/tcp"
        elif [[ "$CHECK_ONLY" == "1" ]]; then
            fail "ufw : aucune règle DENY pour le port $port/tcp (relancer avec --update pour l'ajouter)."
        else
            run ufw deny "$port"/tcp >/dev/null
            pass "ufw : règle DENY ajoutée pour le port $port/tcp."
        fi
    done
elif requis_firewalld; then          # 2.191: Fedora, RHEL, openSUSE. A rich rule, kept by firewalld; lo is accepted before it, so nginx still reaches Odoo.
    for port in "$ODOO_HTTP_PORT" "$ODOO_GEVENT_PORT"; do
        regle_fw="rule priority=\"-100\" port port=\"$port\" protocol=\"tcp\" drop"
        if run firewall-cmd --permanent --query-rich-rule="$regle_fw" >/dev/null 2>&1; then
            pass "firewalld : règle DROP déjà présente pour le port $port/tcp."
        elif [[ "$CHECK_ONLY" == "1" && "$EUID" -ne 0 ]]; then
            sans_root_verif "firewalld : règle DROP du port $port/tcp"
        elif [[ "$CHECK_ONLY" == "1" ]]; then
            fail "firewalld : aucune règle DROP pour le port $port/tcp (relancer avec --update pour l'ajouter)."
        elif run firewall-cmd --permanent --add-rich-rule="$regle_fw" >/dev/null 2>&1 && run firewall-cmd --add-rich-rule="$regle_fw" >/dev/null 2>&1; then
            pass "firewalld : règle DROP ajoutée pour le port $port/tcp (conservée au redémarrage)."
        else
            fail "firewalld : ajout de la règle DROP du port $port/tcp en échec."
        fi
    done
elif command -v iptables >/dev/null 2>&1; then
    for port in "$ODOO_HTTP_PORT" "$ODOO_GEVENT_PORT"; do
        if run iptables -C INPUT -p tcp --dport "$port" ! -s 127.0.0.1 -j DROP 2>/dev/null; then
            pass "iptables : règle DROP déjà présente pour le port $port/tcp (sauf depuis 127.0.0.1)."
        elif [[ "$CHECK_ONLY" == "1" && "$EUID" -ne 0 ]]; then
            sans_root_verif "iptables : règle DROP du port $port/tcp"
        elif [[ "$CHECK_ONLY" == "1" ]]; then
            fail "iptables : aucune règle DROP pour le port $port/tcp (relancer avec --update pour l'ajouter)."
        else
            run iptables -I INPUT -p tcp --dport "$port" ! -s 127.0.0.1 -j DROP
            pass "iptables : règle DROP ajoutée pour le port $port/tcp (sauf depuis 127.0.0.1)."
            iptables_rendre_persistant
        fi
    done
    if ! command -v netfilter-persistent >/dev/null 2>&1; then          # rules already set but never saved: lost at the next reboot
        if [[ "$CHECK_ONLY" == "1" ]]; then
            warn "iptables : netfilter-persistent absent — les règles disparaîtront au redémarrage (relancer avec --update pour installer iptables-persistent)."
        else
            iptables_rendre_persistant
        fi
    fi
else
    warn "Ni ufw ni iptables trouvés — impossible de vérifier/ajouter les règles de pare-feu automatiquement."
fi
else
    # 2.142: this else closed the block only after the resolution of the Odoo service (before step 6): steps 5 bis and 5 ter,
    # meant for every application, never ran on YunoHost or BigBlueButton.
    sans_objet "ports du serveur d'application Odoo (pare-feu de BBB : ufw, géré par son installateur)"
fi
echo

# --- 5 bis) YunoHost (2.140): YunoHost firewall loaded, and ports listening on every address allowed ---
# YunoHost owns its rules (yunohost firewall). 2.142: with --update (root), an inactive YunoHost firewall is loaded: the SSH
# port(s) are allowed in it first (listening sshd sockets, sshd -T, port of the current SSH session), then "yunohost firewall
# reload". Without --update, check only.
# ssh_ports_ecoute: TCP ports of sshd (listening sockets, sshd -T, port of the current SSH session); 22 when nothing is found.
ssh_ports_ecoute() {
    local ports
    ports=$({
        ss -H -tlnp 2>/dev/null | awk '/users:\(\("sshd"/ { n = split($4, a, ":"); print a[n] }' || true
        sshd -T 2>/dev/null | awk '$1 == "port" {print $2}' || true
        if [[ -n "${SSH_CONNECTION:-}" ]]; then awk '{print $4}' <<<"$SSH_CONNECTION"; fi
    } | grep -E '^[0-9]+$' | sort -un || true)
    [[ -n "$ports" ]] || ports=22
    printf '%s\n' "$ports"
}
# ynh_ports_autorises (2.144): TCP ports allowed by YunoHost, one per line (a range stays "first:last"). Reads the JSON of
# "yunohost firewall list --output-as json": 12.x {"tcp": [25, 80]} (or {"tcp": {"25": {"open": true}}}), 11.x
# {"opened_ports": [...]}. The plain text output depends on the terminal (a pipe is not a tty): never parsed when JSON works.
ynh_ports_autorises() {
    local json ports_tcp=""
    json=$(yunohost firewall list --output-as json 2>/dev/null || true)
    if [[ -n "$json" ]] && command -v python3 >/dev/null 2>&1; then
        ports_tcp=$(printf '%s' "$json" | python3 -c '
import json, re, sys
try:
    d = json.load(sys.stdin)
except Exception:
    sys.exit(0)
d = d if isinstance(d, dict) else {}
def ports(v):
    if isinstance(v, dict):
        for k, i in v.items():
            if not isinstance(i, dict) or i.get("open", True):
                yield k
    elif isinstance(v, list):
        for p in v:
            yield p
cles = [k for k in d if str(k).lower() == "tcp"]
source = [p for k in cles for p in ports(d[k])] if cles else list(ports(d.get("opened_ports") or []))
for p in source:
    p = str(p).strip()
    if re.fullmatch(r"[0-9]+(:[0-9]+)?", p):
        print(p)
' 2>/dev/null || true)
    fi
    if [[ -n "$ports_tcp" ]]; then
        printf '%s\n' "$ports_tcp"
        return 0
    fi
    yunohost firewall list 2>/dev/null | awk 'tolower($0) ~ /^ *tcp:/ {t = 1; next} /^ *[A-Za-z_]+:/ {t = 0} t && /^ *- [0-9]+/ {print $2}' || true
}

# ynh_port_dans_liste PORT LIST (2.144): true when PORT is in LIST (one port or "first:last" range per line).
ynh_port_dans_liste() {
    printf '%s\n' "$2" | awk -v p="$1" '
        $0 == p { found = 1 }
        index($0, ":") { split($0, r, ":"); if (p + 0 >= r[1] + 0 && p + 0 <= r[2] + 0) found = 1 }
        END { exit !found }'
}

# ynh_pare_feu_charge (2.144): true when the YunoHost firewall filters the input: YNH_INPUT chain of iptables (YunoHost
# 11 and 12.0), or an nftables input hook with policy drop or reject (YunoHost 12.1 and later: nftables.service).
ynh_pare_feu_charge() {
    iptables -S 2>/dev/null | grep_q '^-N YNH_INPUT$' && return 0
    command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep_q -E 'hook input .*policy (drop|reject)'
}

# yunohost_pare_feu_activer (2.142, --update): SSH ports allowed in the YunoHost firewall, then "yunohost firewall reload";
# true when the firewall filters the input afterwards (ynh_pare_feu_charge, 2.144). A port that cannot be allowed stops it before the reload (SSH never cut).
yunohost_pare_feu_activer() {
    local deja port
    deja=$(ynh_ports_autorises)
    for port in $(ssh_ports_ecoute); do
        ynh_port_dans_liste "$port" "$deja" && continue
        if run yunohost firewall allow TCP "$port" --no-reload >/dev/null 2>&1; then
            pass "port SSH $port/tcp autorisé dans le pare-feu YunoHost."
        else
            fail "port SSH $port/tcp non autorisé dans YunoHost : pare-feu non rechargé (yunohost firewall allow TCP $port)."
            return 1
        fi
    done
    run yunohost firewall reload >/dev/null 2>&1 || { fail "yunohost firewall reload a échoué (détail : yunohost firewall reload --debug)."; return 1; }
    ynh_pare_feu_charge
}
yunohost_pare_feu() {
    local regles politique autorises ecoutes port nom chaine_ok=0 exposes=0 bloques=0
    echo "--- 5 bis) Pare-feu YunoHost et ports exposés ---"
    if ! command -v yunohost >/dev/null 2>&1; then
        warn "commande yunohost introuvable : pare-feu YunoHost non vérifié."
        echo
        return 0
    fi
    regles=$(iptables -S 2>/dev/null || true)
    if [[ -z "$regles" && "$EUID" -ne 0 ]]; then
        sans_root_verif "pare-feu YunoHost (iptables -S, nft list ruleset)"
        echo
        return 0
    fi
    politique=$(printf '%s\n' "$regles" | awk '$1 == "-P" && $2 == "INPUT" {print $3}' || true)
    if printf '%s\n' "$regles" | grep_q '^-N YNH_INPUT$'; then
        pass "pare-feu YunoHost actif : chaîne YNH_INPUT présente."
        chaine_ok=1
    elif command -v nft >/dev/null 2>&1 && nft list ruleset 2>/dev/null | grep_q -E 'hook input .*policy (drop|reject)'; then
        pass "pare-feu YunoHost actif : nftables, entrée en politique drop (YunoHost 12.1 et plus)."
        chaine_ok=1
    elif [[ "$CHECK_ONLY" != "1" && "$EUID" -eq 0 ]] && yunohost_pare_feu_activer; then
        pass "pare-feu YunoHost activé (yunohost firewall reload) : l'entrée est filtrée."
        chaine_ok=1
    else
        fail "pare-feu YunoHost inactif : ni chaîne YNH_INPUT (iptables) ni entrée nftables en politique drop, politique INPUT = ${politique:-inconnue}. Relancer avec --update (ports SSH autorisés, puis 'yunohost firewall reload'), en gardant une session SSH ouverte."
    fi
    autorises=$(ynh_ports_autorises)
    if [[ -z "$autorises" ]]; then
        warn "liste des ports autorisés vide ou illisible (yunohost firewall list)."
    fi
    # Ports bound to every address (0.0.0.0, [::] or *): loopback-only services are not reachable from outside.
    ecoutes=$(ss -tlnH 2>/dev/null | awk '$4 ~ /^(0\.0\.0\.0|\*|\[::\]):/ {p = $4; sub(/.*:/, "", p); print p}' | sort -un || true)
    for port in $ecoutes; do
        if ynh_port_dans_liste "$port" "$autorises"; then
            continue
        fi
        if [[ "$chaine_ok" == "1" ]]; then
            bloques=$((bloques + 1))
            continue
        fi
        case "$port" in
            53) nom="DNS" ;;
            143) nom="IMAP sans TLS" ;;
            389) nom="LDAP" ;;
            636) nom="LDAPS" ;;
            3306) nom="MariaDB" ;;
            4190) nom="ManageSieve" ;;
            5432) nom="PostgreSQL" ;;
            6379) nom="Redis" ;;
            8443) nom="HTTPS alternatif" ;;
            *) nom="service inconnu" ;;
        esac
        exposes=$((exposes + 1))
        fail "port $port/tcp ($nom) en écoute sur toutes les adresses, absent de 'yunohost firewall list' : exposé sans pare-feu."
    done
    if [[ "$bloques" -gt 0 ]]; then
        pass "$bloques port(s) en écoute non autorisés, bloqués par le pare-feu YunoHost."
    fi
    echo
}
# --- 5 ter) Firewall active (2.141), every application: a red banner when nothing filters the input ---
# Check only. Active: ufw "Status: active", an INPUT policy DROP or REJECT, an INPUT rule that drops everything else (or jumps to
# YNH_INPUT or ufw-before-input), or an nftables input hook with policy drop (IPv6-only tables left out). A fail2ban chain (f2b-*),
# or rules that drop one address, one list or one port (2.180), are not a firewall.
banniere_rouge() {
    echo "  ${C_RED}==============================================================================================${C_RESET}"
    echo "  ${C_RED}!! $1 !!${C_RESET}"
    echo "  ${C_RED}==============================================================================================${C_RESET}"
}
# nft_filters_input: reads "nft list ruleset"; true when an input chain drops by default. A chain of "table ip6" does not count: on
# 2026-12-22 a container dropped IPv6 only, with IPv4 wide open. Shell builtins only.
nft_filters_input() {
    local line v6=0
    while IFS= read -r line; do
        case "$line" in
            "table ip6 "*) v6=1 ;;
            "table "*) v6=0 ;;
            *"hook input "*"policy drop"*|*"hook input "*"policy reject"*) if (( v6 == 0 )); then return 0; fi ;;
        esac
    done
    return 1
}
pare_feu_actif() {
    local regles
    echo "--- 5 ter) Pare-feu actif ---"
    if command -v ufw >/dev/null 2>&1 && ufw status 2>/dev/null | grep_q '^Status: active'; then
        pass "pare-feu actif (ufw)."
        echo; return 0
    fi
    if requis_firewalld; then
        pass "pare-feu actif (firewalld)."
        echo; return 0
    fi
    if command -v iptables >/dev/null 2>&1; then
        if ! regles=$(iptables -S INPUT 2>/dev/null); then
            if [[ "$EUID" -ne 0 ]]; then sans_root_verif "pare-feu actif (iptables -S INPUT)"; echo; return 0; fi
            regles=""
        fi
        if printf '%s\n' "$regles" | grep_q -E '^-P INPUT (DROP|REJECT)$|^-A INPUT( (! )?-i [^ ]+)?( -p (tcp|all))?( -m comment --comment ("[^"]*"|[^ ]+))?( -m conntrack --ctstate [A-Z,]*NEW[A-Z,]*)? -j (DROP|REJECT|YNH_INPUT|ufw-before-input)( |$)'; then
            pass "pare-feu actif (iptables : l'entrée est filtrée)."
            echo; return 0
        fi
    fi
    if command -v nft >/dev/null 2>&1 && nft_filters_input < <(nft list ruleset 2>/dev/null); then
        pass "pare-feu actif (nftables)."
        echo; return 0
    fi
    banniere_rouge "AUCUN PARE-FEU ACTIF : TOUS LES PORTS EN ÉCOUTE SONT JOIGNABLES"
    case "$(requis_gestionnaire)" in dnf|zypper)
        fail "aucun pare-feu actif : avec une session SSH ouverte, systemctl enable --now firewalld, puis firewall-cmd --permanent --add-service={ssh,http,https} et firewall-cmd --reload."
        echo; return 0 ;;
    pacman)
        fail "aucun pare-feu actif : avec une session SSH ouverte, installer et activer ufw, firewalld ou nftables (SSH, 80 et 443 ouverts)."
        echo; return 0 ;;
    esac
    case "${FIREWALL_TOOL:-iptables}" in        # 2.181: only the command for this server
        ufw) fail "aucun pare-feu actif : ce serveur utilise ufw. Avec une session SSH ouverte, autoriser SSH, 80 et 443, puis ufw enable." ;;
        yunohost) fail "aucun pare-feu actif : ce serveur utilise le pare-feu de YunoHost. Lancer nginx-hardening.sh --update." ;;
        *) fail "aucun pare-feu actif : ce serveur utilise iptables. Lancer system-hardening.sh --update (SSH, 80 et 443 ouverts)." ;;
    esac
    echo
}
if [[ "$APP_NAME" == "yunohost" ]]; then
    yunohost_pare_feu
fi
pare_feu_actif

# --- Resolution of the Odoo service (steps 6-8): same auto-detection logic as app-log-check.py ---
odoo_service="$ODOO_SERVICE"
if [[ -z "$odoo_service" ]]; then
    for candidate in $ODOO_CONF_UNITES erplibre.service erplibre_erplibre.service; do
        if run systemctl list-unit-files "$candidate" --no-legend 2>/dev/null | grep_q "$candidate"; then
            odoo_service="$candidate"
            break
        fi
    done
fi

# --- Resolution of odoo.conf: done above (--odoo-conf, otherwise first candidate of --odoo-conf-paths). Display fallback only.
if [[ -z "$ODOO_CONF" ]]; then
    ODOO_CONF="/etc/odoo/odoo.conf"  # repli pour affichage, meme si rien n'a ete trouve
fi

# odoo_main_cmdline SERVICE (2.119): command line of the main Odoo process of the service (an odoo-bin process whose parent is not an Odoo process,
# read in the cgroup of the service), arguments separated by spaces; nothing when unreadable (service stopped, no permission).
# NGINX_HARDENING_PROC_ROOT / NGINX_HARDENING_CGROUP_ROOT: test folders.
odoo_main_cmdline() {
    local service="$1" proc="${NGINX_HARDENING_PROC_ROOT:-/proc}" cgroot="${NGINX_HARDENING_CGROUP_ROOT:-/sys/fs/cgroup}" group pid main="" ligne
    local -A parent=() cmd=()
    group=$(run systemctl show "$service" -p ControlGroup --value 2>/dev/null) || return 0
    [[ -n "$group" && -r "$cgroot$group/cgroup.procs" ]] || return 0
    while read -r pid; do
        [[ "$pid" =~ ^[0-9]+$ ]] || continue
        ligne=$(tr '\0' ' ' < "$proc/$pid/cmdline" 2>/dev/null) || continue
        printf '%s' "$ligne" | grep -qE 'odoo(-bin)?( |$)' || continue
        cmd[$pid]="${ligne% }"
        parent[$pid]=$(awk '/^PPid:/{print $2}' "$proc/$pid/status" 2>/dev/null)
    done < "$cgroot$group/cgroup.procs"
    for pid in "${!parent[@]}"; do
        if [[ -z "${parent[${parent[$pid]:-x}]+o}" ]]; then main=$pid; break; fi
    done
    [[ -n "$main" ]] && printf '%s' "${cmd[$main]}"
    return 0
}

# --- Resolution of the real startup script (run.sh) via the systemd unit - used by steps 6 AND 7.
# "systemctl cat" fusionne les eventuels drop-ins (sinon un reglage ajoute via override serait invisible). Fait
# UNE SEULE FOIS ici : un flag --limit-memory-hard passe en ligne de commande dans run.sh a PRIORITE sur la
# value of odoo.conf (standard Odoo rule: CLI > config file) - step 6 must know it so as not to
# signaler a tort une valeur de odoo.conf qu'Odoo n'utilise jamais reellement en pratique.
run_script=""
run_script_prod_lines=""
run_direct=0
if [[ -n "$odoo_service" ]]; then
    unit_content=$(run systemctl cat "$odoo_service" 2>/dev/null) || true
    if [[ -n "$unit_content" ]]; then
        exec_start=$(printf '%s' "$unit_content" | grep -E "^ExecStart=" | tail -1 | sed -E 's/^ExecStart=//') || true
        run_script=$(printf '%s' "$exec_start" | awk '{print $1}') || true
        if [[ -n "$run_script" && -r "$run_script" ]] && ! grep -Iq . "$run_script" 2>/dev/null; then
            # ExecStart directly launches a program (venv python...) and not a run.sh script: Odoo's options are on the ExecStart line itself
            run_direct=1
            run_script_prod_lines="$exec_start"
        elif [[ -n "$run_script" && -r "$run_script" ]]; then
            # Exclut la ligne du mode test (--log-level=test, branche ODOO_MODE_TEST) ET les lignes commentees
            # (ex. une ancienne invocation "python3 ./odoo/odoo-bin ..." laissee en commentaire pour reference,
            # avec ses propres valeurs --limit-memory-*, parfois tres differentes de celles reellement actives) de
            # TOUTES les verifications basees sur run.sh. Sans l'exclusion des commentaires, "tail -1" sur un grep
            # multi-lignes prend le DERNIER "--limit-memory-hard=" trouve dans le fichier, meme s'il est mort dans
            # a comment lower down than the real production line - real bug observed: a commented line
            # contenant --limit-memory-hard=10737418240 (10240 Mo) etait prise pour la valeur active, faussant
            # entierement le diagnostic de l'etape 6 malgre une vraie ligne de production correcte juste au-dessus.
            run_script_prod_lines=$(grep -v -- "--log-level=test" "$run_script" | grep -vE '^\s*#') || true
        fi
    fi
fi
# 2.119: the options of the RUNNING Odoo come from its real command line when it can be read. run.sh may hold several invocations (a branch of
# another mode: debug, migration...) that the systemd service never runs: guessing the "production line" in the text gave limit_memory_hard = 0 on
# the DEV and the PROD (2026-11-19) while the running odoo-bin had no --limit-memory-hard at all and used odoo.conf (2048 MB).
run_options_lines="$run_script_prod_lines"
run_options_source="$run_script (ligne de commande, priorité sur odoo.conf)"
running_cmdline=""
if [[ -n "$odoo_service" ]]; then
    running_cmdline=$(odoo_main_cmdline "$odoo_service")
    if [[ -n "$running_cmdline" ]]; then
        run_options_lines="$running_cmdline"
        run_options_source="ligne de commande de l'Odoo en marche (priorité sur odoo.conf)"
    fi
fi

# odoo_worker_memory SERVICE (2.85): "VMS_MB OVERHEAD_MB N" of the Odoo workers now (children of the main process of the service, /proc/PID/status
# VmSize and VmRSS, median); nothing when unreadable. NGINX_HARDENING_PROC_ROOT / NGINX_HARDENING_CGROUP_ROOT: test folders.
odoo_worker_memory() {
    local service="$1" proc="${NGINX_HARDENING_PROC_ROOT:-/proc}" cgroot="${NGINX_HARDENING_CGROUP_ROOT:-/sys/fs/cgroup}" group pid main="" vms rss
    local -A parent=()
    local -a lignes=()
    group=$(run systemctl show "$service" -p ControlGroup --value 2>/dev/null) || return 0
    [[ -n "$group" && -r "$cgroot$group/cgroup.procs" ]] || return 0
    while read -r pid; do
        [[ "$pid" =~ ^[0-9]+$ ]] || continue
        tr '\0' ' ' < "$proc/$pid/cmdline" 2>/dev/null | grep -qE 'odoo(-bin)?( |$)' || continue
        parent[$pid]=$(awk '/^PPid:/{print $2}' "$proc/$pid/status" 2>/dev/null)
    done < "$cgroot$group/cgroup.procs"
    for pid in "${!parent[@]}"; do [[ -n "${parent[${parent[$pid]:-x}]+o}" ]] || main=$pid; done     # main process: its parent is not an Odoo process
    [[ -n "$main" ]] || return 0
    for pid in "${!parent[@]}"; do
        [[ "${parent[$pid]}" == "$main" ]] || continue
        vms=$(awk '/^VmSize:/{print int($2/1024)}' "$proc/$pid/status" 2>/dev/null); rss=$(awk '/^VmRSS:/{print int($2/1024)}' "$proc/$pid/status" 2>/dev/null)
        [[ "$vms" =~ ^[0-9]+$ && "$rss" =~ ^[0-9]+$ ]] && lignes+=("$vms $(( vms > rss ? vms - rss : 0 ))")
    done
    (( ${#lignes[@]} )) || return 0
    printf '%s\n' "${lignes[@]}" | sort -n | awk -v n="${#lignes[@]}" 'NR == int(n / 2) + 1 {print $1, $2, n}'
}

# --- 6) Suggested calculation of Odoo memory limits (workers x RAM really available) ---
# Never applied automatically (odoo.conf or run.sh are never modified) - only displays the calculation and a
# comparaison avec la valeur actuelle si elle est trouvable, pour eviter de deviner un chiffre a l'aveugle (voir
# l'incident evite : un chiffre choisi sans connaitre le nombre de workers reel aurait pu causer un OOM en PROD).
U_MEM="Mo"; [[ "${NGINX_TOOLS_I18N_LANGUE:-fr}" != "fr" ]] && U_MEM="MB"       # memory unit displayed (MB in French)
echo "--- 6) Suggestion de limites mémoire Odoo (workers + cron + gevent, mémoire disponible) ---"
if [[ "${ODOO_SPECIFIC_STEPS:-yes}" == "yes" ]]; then
if [[ -z "$odoo_service" ]]; then
    warn "Aucun service Odoo connu trouvé (db_user de la configuration, erplibre.service / erplibre_erplibre.service) — précisez --odoo-service NOM pour activer ce calcul."
else
    workers="$ODOO_WORKERS_OVERRIDE"
    if [[ -z "$workers" && -r "$ODOO_CONF" ]]; then
        workers=$(grep -E "^\s*workers\s*=" "$ODOO_CONF" 2>/dev/null | tail -1 | sed -E 's/^[^=]*=\s*//' | tr -d '[:space:]') || true
    fi
    if [[ -z "$workers" ]]; then
        cores=$(nproc 2>/dev/null) || cores=0
        if [[ "$cores" -gt 0 ]]; then
            workers=$(( cores * 2 + 1 ))
            warn "Nombre de workers introuvable dans $ODOO_CONF — utilise la formule officielle Odoo ((cœurs × 2) + 1 = $workers) à titre indicatif. Précisez --workers N pour une valeur exacte si elle est définie ailleurs (ex. run.sh)."
        fi
    fi

    total_ram_kb=$(awk '/^MemTotal:/{print $2}' /proc/meminfo 2>/dev/null) || true
    total_ram_mb=$(( ${total_ram_kb:-0} / 1024 ))

    if [[ -z "$workers" || "$workers" -eq 0 || "$total_ram_mb" -eq 0 ]]; then
        warn "Données insuffisantes (workers ou RAM totale introuvable) — calcul impossible."
    else
        used_mb=$(run free -m 2>/dev/null | awk '/^Mem:/{print $3}') || used_mb=0
        odoo_used_mb=0
        mem_current=$(run systemctl show "$odoo_service" -p MemoryCurrent --value 2>/dev/null) || true
        if [[ "$mem_current" =~ ^[0-9]+$ ]]; then
            odoo_used_mb=$(( mem_current / 1024 / 1024 ))
        fi
        non_odoo_mb=$(( used_mb - odoo_used_mb ))
        (( non_odoo_mb < 0 )) && non_odoo_mb=0
        # 2.82: the cron threads are processes too (max_cron_threads, default 2), each one under the same limit_memory_* as an HTTP worker, and the
        # gevent process (chat, websocket) runs beside them. Before, the budget was shared by the HTTP workers only: on DEV, 3 workers -> 5139 MB each,
        # but 3 workers + 2 cron at that limit = 25 695 MB for 16 384 MB of memory. Reserve: what runs outside Odoo NOW is a snapshot (PostgreSQL grows
        # with the load: work_mem, autovacuum, the backup), so at least 15 % of the memory is kept for it, and 10 % (at least 512 MB) as a margin.
        # Same rule as the memory risk of app-log-live.py (z key, --advise): both programs give the same figures.
        cron_threads="$ODOO_CRON_OVERRIDE"
        if [[ -z "$cron_threads" && -n "$run_options_lines" ]]; then
            cron_threads=$(printf '%s' "$run_options_lines" | grep -oE -- '--max-cron-threads[= ][0-9]+' | tail -1 | grep -oE '[0-9]+$') || true
        fi
        if [[ -z "$cron_threads" && -r "$ODOO_CONF" ]]; then
            cron_threads=$(grep -E "^\s*max_cron_threads\s*=" "$ODOO_CONF" 2>/dev/null | tail -1 | sed -E 's/^[^=]*=\s*//' | tr -d '[:space:]') || true
        fi
        [[ "$cron_threads" =~ ^[0-9]+$ ]] || cron_threads=2                                  # Odoo default
        processes=$(( workers + cron_threads + 1 ))                                           # + 1: the gevent process
        reserve_mb=$(( total_ram_mb * 15 / 100 ))
        (( non_odoo_mb > reserve_mb )) && reserve_mb=$non_odoo_mb
        safety_margin_mb=$(( total_ram_mb / 10 ))
        (( safety_margin_mb < 512 )) && safety_margin_mb=512
        available_for_odoo_mb=$(( total_ram_mb - reserve_mb - safety_margin_mb ))
        (( available_for_odoo_mb < 0 )) && available_for_odoo_mb=0
        # 2.85: Odoo compares limit_memory_soft with the VIRTUAL memory of a worker (psutil vms) and limit_memory_hard is RLIMIT_AS (virtual too), while
        # the RAM really taken is the RSS. Before, the RAM was shared as if the limits were RAM: PROD (13 workers, 16 GB) got 768 / 652 MB, under the
        # 660 MB of virtual memory of a worker at rest, and every worker was recycled at birth (« virtual memory limit reached », « request_count: 0 »),
        # in a loop. Now: RAM share + virtual overhead (measured on the workers, about 400 MB), limit_memory_soft never under max(1024 MB, 1.5 x a worker
        # at rest); when the memory is too short for that, fewer workers are suggested. Same calculation as apps/_advisor.py memory_plan().
        idle_vms_mb="${NGINX_HARDENING_WORKER_VMS_MB:-}"; overhead_mb="${NGINX_HARDENING_WORKER_OVERHEAD_MB:-}"; measured_workers=0
        if [[ -z "$idle_vms_mb" ]]; then
            read -r idle_vms_mb overhead_mb measured_workers < <(odoo_worker_memory "$odoo_service") || true
        fi
        [[ "$idle_vms_mb" =~ ^[0-9]+$ ]] || idle_vms_mb=700
        [[ "$overhead_mb" =~ ^[0-9]+$ ]] || overhead_mb=400
        rss_share_mb=$(( available_for_odoo_mb / processes ))
        safe_hard_mb=$(( rss_share_mb + overhead_mb ))
        safe_soft_mb=$(( safe_hard_mb * 85 / 100 ))
        soft_floor_mb=$(( idle_vms_mb * 3 / 2 )); (( soft_floor_mb < 1024 )) && soft_floor_mb=1024
        too_many=0
        if (( safe_soft_mb < soft_floor_mb )); then
            too_many=1; safe_soft_mb=$soft_floor_mb
            (( safe_hard_mb < soft_floor_mb * 6 / 5 )) && safe_hard_mb=$(( soft_floor_mb * 6 / 5 ))
        fi
        max_workers=$(( available_for_odoo_mb / (safe_hard_mb - overhead_mb > 0 ? safe_hard_mb - overhead_mb : 1) - cron_threads - 1 ))
        (( max_workers < 1 )) && max_workers=1

        echo "  Service Odoo               : $odoo_service"
        echo "  Workers                     : $workers"
        echo "  Tâches planifiées (cron)    : $cron_threads (max_cron_threads)"
        echo "  Processus d'Odoo            : $processes ($workers workers + $cron_threads cron + 1 gevent, chacun sous les mêmes limites sauf gevent)"
        echo "  RAM totale                  : ${total_ram_mb} $U_MEM"
        echo "  Utilisé hors Odoo (estimé)  : ${non_odoo_mb} $U_MEM (PostgreSQL, OS, nginx, etc. — via free -m moins"
        echo "                                l'usage actuel du cgroup d'Odoo, MemoryCurrent)"
        echo "  Réservé hors Odoo           : ${reserve_mb} $U_MEM (au moins 15 % : PostgreSQL grossit avec la charge et la sauvegarde) + marge ${safety_margin_mb} $U_MEM (10 %)"
        echo "  Disponible pour Odoo        : ${available_for_odoo_mb} $U_MEM de RAM, soit ${rss_share_mb} $U_MEM par processus"
        if (( measured_workers > 0 )); then
            echo "  Worker au repos (mesuré)    : ${idle_vms_mb} $U_MEM de mémoire virtuelle, dont ${overhead_mb} $U_MEM sans RAM ($measured_workers processus mesurés : workers, cron, gevent)"
        else
            echo "  Worker au repos (estimé)    : ${idle_vms_mb} $U_MEM de mémoire virtuelle, dont ${overhead_mb} $U_MEM sans RAM (Odoo 18 ; workers non mesurables)"
        fi
        echo "  Odoo compare limit_memory_soft et limit_memory_hard à la mémoire VIRTUELLE : limite = part de RAM + ${overhead_mb} $U_MEM"
        echo
        echo "  Suggestion (par processus, en octets dans odoo.conf — à valider par un test réel en DEV avant PROD) :"
        # 2.87: lines to copy as they are: the size in MB on its own comment line (a comment after the value stays IN the value for Odoo)
        printf "    # %d $U_MEM et %d $U_MEM (un commentaire sur sa propre ligne, jamais après la valeur)\n" "$safe_soft_mb" "$safe_hard_mb"
        printf "    limit_memory_soft = %d\n" $(( safe_soft_mb * 1024 * 1024 ))
        printf "    limit_memory_hard = %d\n" $(( safe_hard_mb * 1024 * 1024 ))
        echo "  Pire cas en RAM (tous les processus à la limite dure en même temps) : $(( (safe_hard_mb - overhead_mb) * processes )) $U_MEM"
        if (( too_many )); then
            warn "La mémoire est trop juste pour $workers workers : limit_memory_soft ne doit pas descendre sous ${soft_floor_mb} $U_MEM (1,5 × un worker au repos, au moins 1024 $U_MEM), sinon les workers sont recyclés dès leur démarrage. Baisser workers à $max_workers au plus, ou ajouter de la mémoire."
        fi
        # 2.86: memory to add so that these processes keep a comfortable limit: limit_memory_hard 1536 MB (about 1100 MB of real RAM each, room for the
        # big reports, exports and imports); the worst case (every process at its limit at the same time) is what is counted
        confort_hard_mb=1536
        besoin_mb=$(( processes * (confort_hard_mb - overhead_mb) ))
        ram_voulue_mb=$total_ram_mb
        while (( ram_voulue_mb < 1048576 )); do
            reserve_v=$(( ram_voulue_mb * 15 / 100 )); (( non_odoo_mb > reserve_v )) && reserve_v=$non_odoo_mb
            marge_v=$(( ram_voulue_mb / 10 )); (( marge_v < 512 )) && marge_v=512
            (( ram_voulue_mb - reserve_v - marge_v >= besoin_mb )) && break
            ram_voulue_mb=$(( ram_voulue_mb + 1024 ))
        done
        if (( too_many || safe_hard_mb < 1536 )) && (( ram_voulue_mb > total_ram_mb )); then
            warn "RAM juste : avec ${total_ram_mb} $U_MEM, chaque processus n'a que ${rss_share_mb} $U_MEM de vraie mémoire. Ajouter environ $(( (ram_voulue_mb - total_ram_mb + 1023) / 1024 )) Go (${ram_voulue_mb} $U_MEM en tout ; Proxmox : mémoire du conteneur) pour garder $workers workers à limit_memory_hard ${confort_hard_mb} $U_MEM (place pour les gros rapports, exports et importations)."
        fi
        # 2.93: workers recommended for THIS server (each server gets its own figures: DEV 16 GB, PROD 32 GB): the Odoo guide (2 x CPU + 1), at most
        # what the RAM holds at limit_memory_hard 1536 MB (room for the big reports); the limits above are then those of that number of workers
        cpus_n=$(nproc 2>/dev/null) || cpus_n=0
        workers_conseil=$(workers_conseilles "$cpus_n" "$available_for_odoo_mb" "$overhead_mb" "$cron_threads" "$confort_hard_mb")
        if [[ "$workers_conseil" =~ ^[0-9]+$ ]] && (( workers_conseil > 0 )); then
            if (( workers_conseil == workers )); then
                pass "Workers : $workers, la valeur conseillée pour ce serveur (${cpus_n} processeurs, ${total_ram_mb} $U_MEM : (2 × CPU) + 1 = $(( 2 * cpus_n + 1 )), la mémoire en permet $(workers_conseilles 999 "$available_for_odoo_mb" "$overhead_mb" "$cron_threads" "$confort_hard_mb") à ${confort_hard_mb} $U_MEM)."
            else
                echo "  [INFO] Workers conseillés pour ce serveur : $workers_conseil (actuellement $workers ; ${cpus_n} processeurs : (2 × CPU) + 1 = $(( 2 * cpus_n + 1 )) ; la mémoire (${total_ram_mb} $U_MEM) en permet $(workers_conseilles 999 "$available_for_odoo_mb" "$overhead_mb" "$cron_threads" "$confort_hard_mb") à limit_memory_hard ${confort_hard_mb} $U_MEM). Les limites ci-dessus sont celles de $workers workers : relancer après un changement de workers (--workers N pour voir le calcul avant)."
            fi
        fi
        mem_dispo_mb=$(awk '/^MemAvailable:/{print int($2/1024)}' /proc/meminfo 2>/dev/null) || mem_dispo_mb=""
        if [[ "$mem_dispo_mb" =~ ^[0-9]+$ ]] && (( mem_dispo_mb * 100 < total_ram_mb * 15 )); then
            warn "Mémoire presque épuisée maintenant : ${mem_dispo_mb} $U_MEM disponibles sur ${total_ram_mb} $U_MEM (moins de 15 %). Ajouter de la mémoire (Proxmox : mémoire du conteneur) ou baisser workers."
        fi

        if [[ -r "$ODOO_CONF" ]] || [[ -n "$run_options_lines" ]]; then
            # Priorite : un --limit-memory-hard=N en ligne de commande dans run.sh (branche production) l'emporte
            # ALWAYS the value of odoo.conf, Odoo side - so we look for it here first.
            current_hard=""
            current_hard_source=""
            if [[ -n "$run_options_lines" ]]; then
                current_hard=$(printf '%s' "$run_options_lines" | grep -oE -- '--limit-memory-hard[= ][0-9]+' | tail -1 | sed -E 's/.*[= ]//') || true
                [[ -n "$current_hard" ]] && current_hard_source="$run_options_source"
            fi
            if [[ -z "$current_hard" && -r "$ODOO_CONF" ]]; then
                current_hard=$(grep -E "^\s*limit_memory_hard\s*=" "$ODOO_CONF" 2>/dev/null | tail -1 | sed -E 's/^[^=]*=\s*//' | tr -d '[:space:]') || true
                [[ -n "$current_hard" ]] && current_hard_source="$ODOO_CONF"
            fi
            if [[ "$current_hard" =~ ^[0-9]+$ ]]; then
                current_hard_mb=$(( current_hard / 1024 / 1024 ))
                worst_case_current_mb=$(( current_hard_mb * processes ))
                if (( current_hard == 0 )); then
                    fail "limit_memory_hard actuel = 0 (illimité) — source : $current_hard_source — aucune protection contre l'épuisement mémoire."
                elif (( worst_case_current_mb > total_ram_mb )); then
                    fail "limit_memory_hard actuel (${current_hard_mb} $U_MEM, source : $current_hard_source) × $processes processus ($workers workers + $cron_threads cron + 1 gevent) = ${worst_case_current_mb} $U_MEM > RAM totale (${total_ram_mb} $U_MEM) — risque réel d'épuisement mémoire si plusieurs processus culminent en même temps."
                else
                    pass "limit_memory_hard actuel (${current_hard_mb} $U_MEM, source : $current_hard_source) cohérent avec la RAM disponible."
                fi
            else
                echo "  (limit_memory_hard non trouvé dans $ODOO_CONF ni dans la ligne de production de run.sh)"
            fi
            # 2.86: limits of the gevent process (live chat, notifications). Not set: Odoo gives it limit_memory_soft / limit_memory_hard of the workers
            # (odoo/service/server.py). It keeps one connection per open Odoo tab: its memory grows with the people connected at the same time, and at its
            # limit it restarts, cutting every discussion for a few seconds.
            gevent_valeur() {
                local cle="$1" v=""
                if [[ -n "$run_options_lines" ]]; then
                    v=$(printf '%s' "$run_options_lines" | grep -oE -- "--${cle//_/-}[= ][0-9]+" | tail -1 | sed -E 's/.*[= ]//') || true
                fi
                if [[ -z "$v" && -r "$ODOO_CONF" ]]; then
                    v=$(grep -E "^\s*${cle}\s*=" "$ODOO_CONF" 2>/dev/null | tail -1 | sed -E 's/^[^=]*=\s*//' | tr -d '[:space:]') || true
                fi
                [[ "$v" =~ ^[0-9]+$ ]] && printf '%s' "$v"
                return 0
            }
            soft_g=$(gevent_valeur limit_memory_soft_gevent); hard_g=$(gevent_valeur limit_memory_hard_gevent)
            if [[ -z "$soft_g" || -z "$hard_g" ]] || (( soft_g < 2147483648 || hard_g < 2684354560 )); then
                warn "Discussion en direct (processus gevent) : limit_memory_soft_gevent = ${soft_g:-non défini (celle des workers)}, limit_memory_hard_gevent = ${hard_g:-non défini (celle des workers)}. Ce processus garde ouvertes les connexions de la discussion et des notifications (une par onglet Odoo ouvert) ; sa mémoire grandit avec le nombre de personnes connectées en même temps et, à sa limite, il redémarre : toutes les discussions sont coupées quelques secondes. Mettre dans $ODOO_CONF : limit_memory_soft_gevent = 2147483648 (2048 $U_MEM) et limit_memory_hard_gevent = 2684354560 (2560 $U_MEM), puis redémarrer Odoo : la discussion tient alors beaucoup plus de monde en même temps (un seul processus : au plus environ 1 Go de RAM de plus)."
            else
                pass "Discussion en direct (gevent) : limit_memory_soft_gevent $(( soft_g / 1048576 )) $U_MEM, limit_memory_hard_gevent $(( hard_g / 1048576 )) $U_MEM."
            fi
            # 2.85: limit_memory_soft under the virtual memory of a worker at rest: every worker is recycled at birth (loop)
            current_soft=""; current_soft_source=""
            if [[ -n "$run_options_lines" ]]; then
                current_soft=$(printf '%s' "$run_options_lines" | grep -oE -- '--limit-memory-soft[= ][0-9]+' | tail -1 | sed -E 's/.*[= ]//') || true
                [[ -n "$current_soft" ]] && current_soft_source="$run_options_source"
            fi
            if [[ -z "$current_soft" && -r "$ODOO_CONF" ]]; then
                current_soft=$(grep -E "^\s*limit_memory_soft\s*=" "$ODOO_CONF" 2>/dev/null | tail -1 | sed -E 's/^[^=]*=\s*//' | tr -d '[:space:]') || true
                [[ -n "$current_soft" ]] && current_soft_source="$ODOO_CONF"
            fi
            if [[ "$current_soft" =~ ^[0-9]+$ ]] && (( current_soft > 0 )); then
                current_soft_mb=$(( current_soft / 1024 / 1024 ))
                if (( current_soft_mb <= idle_vms_mb )); then
                    fail "limit_memory_soft actuel (${current_soft_mb} $U_MEM, source : $current_soft_source) sous la mémoire virtuelle d'un worker au repos (${idle_vms_mb} $U_MEM) : chaque worker est recyclé dès son démarrage (« virtual memory limit reached », « request_count: 0 »), en boucle. Mettre au moins $(( safe_soft_mb * 1024 * 1024 )) (${safe_soft_mb} $U_MEM) et redémarrer Odoo."
                elif (( current_soft_mb < soft_floor_mb )); then
                    warn "limit_memory_soft actuel (${current_soft_mb} $U_MEM, source : $current_soft_source) à moins de 1,5 × un worker au repos (${idle_vms_mb} $U_MEM) : workers recyclés très souvent."
                fi
            fi
        fi
    fi
fi
echo

# --- 7) Audit of the Odoo service (systemd unit + startup script) - diagnostic only, never editing ---
else
    sans_objet "limites mémoire des workers Odoo"
fi
echo "--- 7) Audit du service Odoo (unité systemd + run.sh) ---"
if [[ "${ODOO_SPECIFIC_STEPS:-yes}" == "yes" ]]; then
if [[ -z "$odoo_service" ]]; then
    warn "Service Odoo non déterminé — audit ignoré (voir étape 6)."
elif [[ -z "$unit_content" ]]; then
    warn "Impossible de lire l'unité $odoo_service (systemctl cat)."
else
    if printf '%s' "$unit_content" | grep_q "^Wants=.*network-online.target"; then
        pass "Wants=network-online.target présent."
    else
        warn "Wants=network-online.target absent — After= seul ne garantit pas que le réseau soit prêt avant le démarrage d'Odoo."
    fi

    if printf '%s' "$unit_content" | grep_q -E "^StartLimitIntervalSec=|^StartLimitBurst="; then
        pass "Limite anti-boucle-de-redémarrage (StartLimitIntervalSec/Burst) configurée."
    else
        warn "Aucune limite anti-boucle-de-redémarrage — Restart=always peut retenter indéfiniment si le service plante en boucle, sans jamais passer en état 'failed' pour alerter."
    fi

    if printf '%s' "$unit_content" | grep_q "^NoNewPrivileges=true"; then
        pass "NoNewPrivileges=true présent."
    else
        warn "NoNewPrivileges=true absent — durcissement simple et sans risque connu à ajouter."
    fi

    if printf '%s' "$unit_content" | grep_q "^PIDFile=" && printf '%s' "$unit_content" | grep_q "^Type=simple"; then
        warn "PIDFile= présent avec Type=simple — sans effet réel (PIDFile n'est utile qu'avec Type=forking), nettoyage possible."
    fi

    # run_script / run_script_prod_lines deja resolus plus haut (partages avec l'etape 6), l'exclusion de
    # --log-level=test y est deja appliquee.
    if [[ "$run_direct" == "1" ]]; then
        pass "ExecStart lance directement $run_script (pas de script run.sh) : les options d'Odoo sont lues sur cette ligne de commande."
        if printf '%s' "$run_script_prod_lines" | grep_q -E -- "--limit-memory-hard=0\b"; then
            fail "ExecStart contient --limit-memory-hard=0 (illimité) — voir l'étape 6 pour une valeur suggérée."
        fi
    elif [[ -n "$run_script" && -n "$run_script_prod_lines" ]]; then
        if printf '%s' "$run_script_prod_lines" | grep_q -E "^\s*exec\s+.*odoo_bin\.sh"; then
            pass "$run_script utilise 'exec' avant de lancer odoo_bin.sh — suivi de PID le plus propre possible."
        else
            warn "$run_script n'utilise pas 'exec' avant odoo_bin.sh — sans danger avec KillMode=control-group (le défaut, qui envoie SIGTERM à tout le groupe de processus), mais 'exec' reste plus propre."
        fi

        if printf '%s' "$run_script_prod_lines" | grep_q 'ORIGIN_CONFIG_PATH=CONFIG_PATH'; then
            warn "$run_script contient 'ORIGIN_CONFIG_PATH=CONFIG_PATH' (sans \$) — coquille cosmétique, le message d'erreur affichera le mauvais texte si la config est introuvable."
        fi

        if printf '%s' "$run_script_prod_lines" | grep_q -E -- "--limit-memory-hard=0\b"; then
            if [[ -z "$running_cmdline" ]] || printf '%s' "$running_cmdline" | grep_q -E -- "--limit-memory-hard[= ]0\b"; then
                fail "$run_script contient encore --limit-memory-hard=0 (illimité) sur la ligne de production — voir l'étape 6 pour une valeur suggérée."
            else
                # 2.119: the running Odoo does not have it: a line of another branch of run.sh, without effect now
                warn "$run_script contient --limit-memory-hard=0 (illimité) sur une ligne que l'Odoo en marche n'utilise pas (sa vraie ligne de commande n'a pas cette option) : sans effet maintenant, à retirer pour qu'elle ne serve jamais."
            fi
        fi
    else
        warn "Impossible de lire le script de démarrage réel (${run_script:-introuvable}) pour vérifier exec/coquilles connues."
    fi
fi
echo

# --- 8) Audit of odoo.conf (additional security points, outside the port management already covered) ---
else
    sans_objet "unité systemd et run.sh d'Odoo"
fi
echo "--- 8) Audit odoo.conf ($ODOO_CONF) ---"
if [[ "${ODOO_SPECIFIC_STEPS:-yes}" == "yes" ]]; then
if [[ ! -r "$ODOO_CONF" ]]; then
    warn "$ODOO_CONF introuvable ou illisible — précisez --odoo-conf CHEMIN si ce n'est pas le bon fichier."
else
    # 2.87: the file read the way Odoo reads it (apps/_odoo_conf_check.py): comment after a value, key given twice, value not of its type, keys
    # unknown to Odoo, and the parsing of the Odoo of the server when it is found. Odoo itself has no command that only checks its file.
    if [[ -r "$SCRIPT_DIR/apps/_odoo_conf_check.py" ]] && command -v python3 >/dev/null 2>&1; then
        conf_erreurs=0
        while IFS=$'\t' read -r niveau ligne cle texte; do
            [[ -n "$niveau" ]] || continue
            [[ "$ligne" == "-" || "$ligne" == "0" ]] && ligne=""; [[ "$cle" == "-" ]] && cle=""      # 2.88: empty fields come as "-"
            ou="${ligne:+ligne $ligne}${cle:+ $cle}"; ou="${ou# }"
            case "$niveau" in
                error) fail "odoo.conf${ou:+ ($ou)} : $texte"; conf_erreurs=$(( conf_erreurs + 1 )) ;;
                warning) warn "odoo.conf${ou:+ ($ou)} : $texte" ;;
                *) echo "  odoo.conf${ou:+ ($ou)} : $texte" ;;
            esac
        done < <(NGINX_TOOLS_I18N_LANGUE="${NGINX_TOOLS_I18N_LANGUE:-fr}" python3 "$SCRIPT_DIR/apps/_odoo_conf_check.py" --tsv "$ODOO_CONF" 2>/dev/null || true)
        (( conf_erreurs == 0 )) && pass "odoo.conf lu comme Odoo le lit : aucune erreur (vérification seule : python3 $SCRIPT_DIR/apps/_odoo_conf_check.py $ODOO_CONF)."
    fi
    proxy_mode=$(grep -E "^\s*proxy_mode\s*=" "$ODOO_CONF" | tail -1 | sed -E 's/^[^=]*=\s*//' | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]') || true
    if [[ "$proxy_mode" == "true" || "$proxy_mode" == "1" ]]; then
        pass "proxy_mode activé — Odoo fait confiance aux en-têtes X-Forwarded-* de nginx (IP client réelle, HTTPS détecté correctement)."
    else
        fail "proxy_mode absent ou non activé dans $ODOO_CONF — derrière nginx, Odoo verrait 127.0.0.1 comme IP de TOUTES les requêtes dans ses propres journaux, et pourrait mal détecter HTTPS."
    fi

    list_db=$(grep -E "^\s*list_db\s*=" "$ODOO_CONF" | tail -1 | sed -E 's/^[^=]*=\s*//' | tr -d '[:space:]' | tr '[:upper:]' '[:lower:]') || true
    # Ce que la regle nginx reserve aux IP autorisees (location allow/deny des env-*.conf) : depuis la config livree
    # le 2026-09-25, TOUTES les routes /web/database/* ; avant, seulement manager et selector (+ /xmlrpc/(2/)db).
    # /jsonrpc (service "db", method "list") remains out of nginx's reach in all cases: it is the general
    # entry point of the API, impossible to filter without breaking integrations - only list_db = False closes it.
    db_rule_all=0
    if command -v nginx >/dev/null 2>&1 && run nginx -T 2>/dev/null | grep_q -F 'web/database/.*|xmlrpc'; then
        db_rule_all=1
    fi
    if [[ "$list_db" == "false" || "$list_db" == "0" ]]; then
        pass "list_db désactivé — la liste des bases n'est renvoyée par AUCUNE route, pas même /jsonrpc (service « db », méthode « list »), que nginx ne peut pas filtrer. (Effet voulu : le gestionnaire de bases d'Odoo est aussi désactivé, y compris pour les IP autorisées.)"
    else
        warn "list_db absent ou actif dans $ODOO_CONF (actif par défaut dans Odoo) : la liste des bases peut être demandée."
        if [[ "$ODOO_LIST_DB_OFF" == "1" && "$CHECK_ONLY" != "1" ]]; then
            lb_rc=0
            correctif_liste_bases_off "$ODOO_CONF" "${NGINX_HARDENING_BACKUP_DIR:-/var/backups/nginx-hardening}/correctifs" "$SCRIPT_DIR/apps/_odoo_conf_check.py" || lb_rc=$?
            case "$lb_rc" in
                0) warn "list_db = False écrit dans $ODOO_CONF (copie .bak dans le dossier de sauvegarde). Le message ci-dessus décrit l'état AVANT cette correction. REDÉMARREZ ODOO pour l'appliquer : systemctl restart ${ODOO_SERVICE:-<service-odoo>} (le gestionnaire de bases est alors désactivé : le réactiver le temps d'une opération)." ;;
                2) pass "list_db déjà désactivé dans $ODOO_CONF" ;;
                *) fail "list_db non modifié dans $ODOO_CONF (copie refusée ou configuration illisible après modification) : rien n'a été remplacé." ;;
            esac
        fi
        if [[ "$db_rule_all" == "1" ]]; then
            echo "         Réservées par nginx aux IP autorisées (allow) : toutes les routes /web/database/* (manager, selector, list,"
            echo "         backup, drop, restore, duplicate, create, change_password), /xmlrpc/db et /xmlrpc/2/db."
        else
            echo "         Réservées par nginx aux IP autorisées (allow) : /web/database/manager, /web/database/selector, /xmlrpc/db"
            echo "         et /xmlrpc/2/db SEULEMENT. /web/database/list (liste des bases en JSON) reste joignable par TOUS :"
            echo "         déployez la dernière config nginx (règle des env-*.conf étendue à toutes les routes /web/database/*)."
        fi
        echo "         Joignable par TOUS malgré nginx : /jsonrpc (service « db », méthode « list ») — point d'entrée général de"
        echo "         l'API, impossible à filtrer sans casser les intégrations ; seul list_db = False le ferme."
        echo "         Quoi faire : en PROD, list_db = False dans $ODOO_CONF puis redémarrer Odoo (le gestionnaire de bases est"
        echo "         alors désactivé pour tous : le réactiver le temps d'une opération). Sur une DEV entièrement restreinte par"
        echo "         IP (deny all dans env-dev.conf), acceptable tel quel : aucune de ces routes n'y est joignable d'Internet."
    fi

    admin_passwd=$(grep -E "^\s*admin_passwd\s*=" "$ODOO_CONF" | tail -1 | sed -E 's/^[^=]*=\s*//') || true
    if [[ -z "$admin_passwd" ]]; then
        warn "admin_passwd vide ou absent dans $ODOO_CONF — vérifiez manuellement (jamais affiché ici par précaution)."
    elif [[ "$admin_passwd" == "admin" || "$admin_passwd" == "password" || ${#admin_passwd} -lt 8 ]]; then
        fail "admin_passwd semble faible (valeur courante ou trop courte) — protège /web/database/manager, même restreint par IP. À vérifier manuellement."
    else
        pass "admin_passwd défini et de longueur raisonnable (valeur elle-même jamais affichée)."
    fi
fi
echo


# --- 9) fail2ban jails: catch-all sensor (nginx) and Odoo login failures (Odoo log) ---
# nginx-catchall : le capteur catch-all (odoo-catchall-444.log) est invisible des jails existants (leur glob
# "*access*.log" never finds it. odoo-auth: a wrong password answers 200, so invisible to any nginx
# jail - only Odoo's log ("Login failed ... from IP") makes it possible to detect brute force. NEW files and
# autonomes sous filter.d/ et jail.d/, jamais de modification de jail.local. Sources cherchees dans /etc/nginx/fail2ban
# (deploiement documente dans le README) puis a cote de ce script.
else
    sans_objet "odoo.conf"
fi
echo "--- 9) Jails fail2ban (capteur catch-all, échecs de connexion Odoo) ---"
if [[ "${ODOO_SPECIFIC_STEPS:-yes}" == "yes" ]]; then
F2B_SRC_DIR=""
for f2b_cand in /etc/nginx/fail2ban "$SCRIPT_DIR/fail2ban"; do
    if [[ -r "$f2b_cand/nginx-catchall.filter.conf" ]]; then F2B_SRC_DIR="$f2b_cand"; break; fi
done
F2B_INSTALLED_JAILS=()
if ! command -v fail2ban-client >/dev/null 2>&1; then
    warn "fail2ban-client introuvable — fail2ban n'est peut-être pas installé, étape ignorée."
else
    # --- 9a) jails with files copied as they are: nginx-catchall (catch-all sensor), nginx-blocked-probes (refusals
    # of the security rules, dedicated log blocked-probes.log) ---
    # 2.128: the gate action (nginx-gate-ban) is written first: a jail whose action is nginx-gate-ban needs it.
    # Written from this script's folder (the path of nginx-log-audit.sh); rewritten when its content differs.
    F2B_ACTION_FILE="/etc/fail2ban/action.d/nginx-gate-ban.conf"
    if [[ "$CHECK_ONLY" != "1" ]]; then
        if [[ "$(cat "$F2B_ACTION_FILE" 2>/dev/null)" != "$(action_nginx_gate_ban)" ]]; then
            mkdir -p /etc/fail2ban/action.d 2>/dev/null || true
            # 2.128: consigné dans le journal avant l'écriture (--revert-base), comme les autres fichiers fail2ban
            if journal_preparer "$F2B_ACTION_FILE" && action_nginx_gate_ban > "$F2B_ACTION_FILE.tmp" && mv -f "$F2B_ACTION_FILE.tmp" "$F2B_ACTION_FILE"; then
                pass "Action fail2ban nginx-gate-ban installée ($F2B_ACTION_FILE) : les bannissements passent par nginx-log-audit.sh --ban."
                NEED_FAIL2BAN_RESTART=1
            else
                warn "Impossible d'écrire $F2B_ACTION_FILE (permissions ?) — les jails qui l'utilisent ne se chargeront pas."
            fi
        fi
    fi
    # 2.128: a jail file that differs from the source (a server installed before 2.128) is replaced by the source.
    installer_jail_copie() {
        local nom="$1" pourquoi="$2" filtre="/etc/fail2ban/filter.d/$1.conf" jail="/etc/fail2ban/jail.d/$1.conf"
        if [[ -f "$filtre" && -f "$jail" ]] \
           && { [[ -z "$F2B_SRC_DIR" || ! -r "$F2B_SRC_DIR/$nom.jail.conf" ]] || cmp -s "$F2B_SRC_DIR/$nom.jail.conf" "$jail"; }; then
            pass "Jail $nom : fichiers présents ($jail)."
            F2B_INSTALLED_JAILS+=("$nom")
        elif [[ "$CHECK_ONLY" == "1" ]]; then
            if [[ -f "$jail" ]]; then warn "Jail $nom différent de la version livrée (bannissement direct ?) — --update le migrera vers la porte nginx-log-audit.sh."
            else fail "Jail $nom absent — $pourquoi (relancer avec --update pour l'installer)."; fi
        elif [[ -z "$F2B_SRC_DIR" || ! -r "$F2B_SRC_DIR/$nom.jail.conf" ]]; then
            warn "Fichiers source de $nom introuvables (cherché dans /etc/nginx/fail2ban/ et $SCRIPT_DIR/fail2ban/) — copiez le dossier fail2ban/ du zip vers /etc/nginx/fail2ban/."
        else
            mkdir -p /etc/fail2ban/filter.d /etc/fail2ban/jail.d 2>/dev/null || true
            if run cp "$F2B_SRC_DIR/$nom.filter.conf" "$filtre" 2>/dev/null && run cp "$F2B_SRC_DIR/$nom.jail.conf" "$jail" 2>/dev/null; then
                pass "Jail $nom installé ($jail, depuis $F2B_SRC_DIR)."
                NEED_FAIL2BAN_RESTART=1
                F2B_INSTALLED_JAILS+=("$nom")
            else
                warn "Impossible de copier les fichiers du jail $nom (permissions ?) — à faire manuellement."
            fi
        fi
    }
    installer_jail_copie nginx-catchall "le capteur catch-all reste invisible de fail2ban"
    installer_jail_copie nginx-blocked-probes "les refus des règles de sécurité (blocked-probes.log) ne sont jamais sanctionnés"
    # 2.133: account forms sent in series (password reset e-mails, sign-ups) and enumeration of the filter combinations of a listing
    # (/event?tags=[7,+3], /blog/tag/a,b), PROD 2026-12-01. Both go through the gate of nginx-log-audit.sh.
    installer_jail_copie odoo-account-forms "les envois en série des formulaires « mot de passe oublié » et d'inscription ne sont jamais sanctionnés"
    installer_jail_copie odoo-facet-sweep "l'énumération des combinaisons de filtres (/event?tags=[..], /blog/tag/a,b) n'est jamais sanctionnée"
    # The log must exist for fail2ban to load the jail (nginx creates it at the first refused request).
    if [[ "$CHECK_ONLY" != "1" && ! -e /var/log/nginx/blocked-probes.log ]] && [[ " ${F2B_INSTALLED_JAILS[*]} " == *" nginx-blocked-probes "* ]]; then
        if touch /var/log/nginx/blocked-probes.log 2>/dev/null; then
            chown --reference=/var/log/nginx /var/log/nginx/blocked-probes.log 2>/dev/null || true
        fi
    fi

    # --- 9b) odoo-auth (jail GENERE pour ce serveur a partir du modele) ---
    AUTH_FILTER_DST="/etc/fail2ban/filter.d/odoo-auth.conf"
    AUTH_JAIL_DST="/etc/fail2ban/jail.d/odoo-auth.conf"
    if [[ -z "$odoo_service" && -z "$ODOO_LOGFILE" ]]; then
        warn "Jail odoo-auth : service Odoo non déterminé (voir étape 6) — impossible de générer le jail (--odoo-service NOM)."
    elif [[ -z "$F2B_SRC_DIR" || ! -r "$F2B_SRC_DIR/odoo-auth.filter.conf" || ! -r "$F2B_SRC_DIR/odoo-auth.jail.conf.template" ]]; then
        if [[ -f "$AUTH_JAIL_DST" ]]; then
            pass "Jail odoo-auth : fichiers présents ($AUTH_JAIL_DST) — modèle introuvable, contenu non revérifié."
            F2B_INSTALLED_JAILS+=(odoo-auth)
        else
            warn "Jail odoo-auth : modèle introuvable (odoo-auth.*.conf dans /etc/nginx/fail2ban/) — déployez le dossier fail2ban/ du zip."
        fi
    else
        # Odoo log: possible namespace (LogNamespace, see log isolation) - fail2ban's systemd backend
        # ne lit que le journal par defaut, sauf si on lui donne le repertoire du namespace.
        auth_ns=$(run systemctl show -p LogNamespace --value "$odoo_service" 2>/dev/null) || auth_ns=""
        if [[ -n "$auth_ns" ]]; then
            auth_backend="systemd[journalpath=/var/log/journal/$(cat /etc/machine-id 2>/dev/null).$auth_ns]"
        else
            auth_backend="systemd"
        fi
        # IP a ne jamais bannir : boucle locale, adresses de ce serveur, et la liste blanche nginx (source unique des
        # trusted IP - team): an administrator's password error must not cut them off from the site.
        auth_ignore="127.0.0.1/8 ::1"
        for a in $(hostname -I 2>/dev/null) $(run nginx -T 2>/dev/null | grep -oE 'allow [0-9a-fA-F:./]+;' | awk '{print $2}' | tr -d ';' | sort -u); do
            case "$a" in 127.*|::1) continue ;; esac        # deja couvertes par 127.0.0.1/8 et ::1
            case " $auth_ignore " in *" $a "*) ;; *) auth_ignore="$auth_ignore $a" ;; esac
        done
        auth_generated=$(sed -e "s#@ODOO_UNIT@#$odoo_service#" -e "s#@BACKEND@#$auth_backend#" -e "s#@IGNOREIP@#$auth_ignore#" \
                              -e '/^# MODÈLE — ne pas copier tel quel/,/jail\.d\/odoo-auth\.conf\.$/c\# GÉNÉRÉ par nginx-hardening.sh --update pour ce serveur — ne pas éditer à la main (sera régénéré).' \
                              "$F2B_SRC_DIR/odoo-auth.jail.conf.template")
        if [[ -n "$ODOO_LOGFILE" ]]; then
            # Odoo writes to a FILE (logfile of its configuration): fail2ban reads it directly, not the systemd journal.
            auth_generated=$(printf '%s\n' "$auth_generated" | sed -e "s#^backend .*#backend      = auto#" -e "s#^journalmatch .*#logpath      = $ODOO_LOGFILE\nlogtimezone  = UTC#")
            auth_backend="auto, logpath $ODOO_LOGFILE"
        fi
        auth_state="absent"
        if [[ -f "$AUTH_JAIL_DST" && -f "$AUTH_FILTER_DST" ]]; then
            if [[ "$(cat "$AUTH_JAIL_DST")" == "$auth_generated" ]] && cmp -s "$F2B_SRC_DIR/odoo-auth.filter.conf" "$AUTH_FILTER_DST"; then
                auth_state="à jour"
            else
                auth_state="différent"
            fi
        fi
        # 2026-12-02 : le jail est généré DÉSACTIVÉ (enabled = false) : aucun bannissement automatique par fail2ban pour les
        # échecs de connexion (réseau partagé = plusieurs personnes derrière une adresse). Les échecs restent surveillés :
        # nginx-log-audit.sh --investigate lit le journal d'Odoo, et le bannissement passe par son score (seuil 3/7).
        # Le jail n'est donc PAS ajouté à F2B_INSTALLED_JAILS (rien à vérifier comme « chargé »).
        case "$auth_state" in
            "à jour")
                pass "Jail odoo-auth à jour, DÉSACTIVÉ (aucun bannissement automatique ; échecs surveillés par nginx-log-audit.sh --investigate)." ;;
            *)
                if [[ "$CHECK_ONLY" == "1" ]]; then
                    if [[ "$auth_state" == "absent" ]]; then
                        warn "Jail odoo-auth absent : pas de bannissement automatique pour les échecs de connexion (relancer avec --update pour installer le jail désactivé)."
                    else
                        warn "Jail odoo-auth différent de ce qui serait généré aujourd'hui (service, liste blanche nginx ou filtre modifiés) — relancer avec --update pour le régénérer."
                    fi
                else
                    mkdir -p /etc/fail2ban/filter.d /etc/fail2ban/jail.d 2>/dev/null || true
                    migrer_chemin "$AUTH_JAIL_DST.avant-setup" "$AUTH_JAIL_DST.before-setup"
                    [[ -f "$AUTH_JAIL_DST" ]] && run cp -p "$AUTH_JAIL_DST" "$AUTH_JAIL_DST.before-setup" 2>/dev/null
                    if run cp "$F2B_SRC_DIR/odoo-auth.filter.conf" "$AUTH_FILTER_DST" 2>/dev/null && printf '%s\n' "$auth_generated" > "$AUTH_JAIL_DST"; then
                        if [[ "$auth_state" == "absent" ]]; then auth_verbe="installé"; else auth_verbe="régénéré"; fi
                        pass "Jail odoo-auth $auth_verbe DÉSACTIVÉ (service $odoo_service, backend $auth_backend ; aucun bannissement automatique)."
                        NEED_FAIL2BAN_RESTART=1
                    else
                        warn "Impossible d'écrire le jail odoo-auth (permissions ?)."
                    fi
                fi ;;
        esac
    fi

    # --- 9c) Jails reellement CHARGES par fail2ban (des fichiers presents ne suffisent pas : erreur de syntaxe,
    # fail2ban pas recharge depuis l'installation, journal introuvable...). Apres --update, verifie en fin de script,
    # une fois fail2ban recharge.
    verifier_ignoreip
    verifier_sshd_increment

    if [[ "$NEED_FAIL2BAN_RESTART" == "0" ]]; then
        for j in "${F2B_INSTALLED_JAILS[@]}"; do
            if run fail2ban-client status "$j" >/dev/null 2>&1; then
                pass "Jail $j chargé et actif dans fail2ban."
            elif [[ "$EUID" -ne 0 ]]; then
                sans_root_verif "Jail $j (fail2ban-client status)"
            else
                fail "Jail $j : fichiers présents mais jail NON chargé par fail2ban — voir « fail2ban-client reload » puis « journalctl -u fail2ban -n 30 » (erreur de syntaxe, journal introuvable ?)."
            fi
        done
    fi
fi
echo

# --- 9b) Jail nginx-sqli defined by hand on the server (jail.local): logpath must also read blocked-probes.log ---
# 2.59: the refusals of the nginx rules are written to blocked-probes.log. The jail nginx-sqli read only the access logs, so an
# injection refused by nginx was never counted. The jail is NOT copied from the repository (its filter is local to the server):
# only its logpath line changes. Same rules as 0f: the difference is shown, nothing changes without confirmation (--update),
# a dated backup is kept, fail2ban is reloaded, and the jail's file list is checked; if that fails, the backup is restored.
F2B_SQLI_JAIL="nginx-sqli"
F2B_SQLI_LOG="/var/log/nginx/blocked-probes.log"
f2b_jail_fichier() {      # $1 jail: file that defines [$1] (jail.local, jail.d/*.conf, jail.conf); prints it, returns 1 if none
    local f
    for f in /etc/fail2ban/jail.local /etc/fail2ban/jail.d/*.conf /etc/fail2ban/jail.conf; do
        [[ -r "$f" ]] || continue
        if awk -v j="$1" '$0 ~ "^[[:space:]]*\\[" j "\\][[:space:]]*$" { found = 1 } END { exit !found }' "$f"; then
            echo "$f"; return 0
        fi
    done
    return 1
}
f2b_section_contient() {  # $1 file, $2 jail, $3 log: 0 if the logpath of [$2] already reads $3
    awk -v j="$2" -v journal="$3" '
        /^[[:space:]]*\[/ { dans = ($0 ~ "^[[:space:]]*\\[" j "\\][[:space:]]*$") }
        dans && index($0, journal) { ok = 1 }
        END { exit !ok }' "$1"
}
f2b_logpath_ajouter() {   # $1 file, $2 jail, $3 log: the file with $3 added after the first logpath line of [$2] (stdout)
    awk -v j="$2" -v journal="$3" '
        /^[[:space:]]*\[/ { dans = ($0 ~ "^[[:space:]]*\\[" j "\\][[:space:]]*$") }
        { print }
        dans && !fait && /^[[:space:]]*logpath[[:space:]]*=/ { print "           " journal; fait = 1 }' "$1"
}
echo "--- 9b) Jail $F2B_SQLI_JAIL : journaux lus (blocked-probes.log) ---"
if [[ "$APP_NAME" != "odoo" ]]; then
    sans_objet "jail $F2B_SQLI_JAIL (Odoo seulement)"
elif ! command -v fail2ban-client >/dev/null 2>&1; then
    sans_objet "jail $F2B_SQLI_JAIL (fail2ban absent)"
elif ! F2B_SQLI_FICHIER=$(f2b_jail_fichier "$F2B_SQLI_JAIL"); then
    sans_objet "jail $F2B_SQLI_JAIL non définie sur ce serveur"
elif [[ ! -e "$F2B_SQLI_LOG" ]]; then
    warn "$F2B_SQLI_LOG absent : nginx le crée au premier refus de ses règles ; relancer ensuite."
elif f2b_section_contient "$F2B_SQLI_FICHIER" "$F2B_SQLI_JAIL" "$F2B_SQLI_LOG"; then
    pass "Jail $F2B_SQLI_JAIL : $F2B_SQLI_LOG déjà lu ($F2B_SQLI_FICHIER)."
else
    F2B_TMP=$(mktemp "${TMPDIR:-/tmp}/f2b-logpath.XXXXXX")
    f2b_logpath_ajouter "$F2B_SQLI_FICHIER" "$F2B_SQLI_JAIL" "$F2B_SQLI_LOG" > "$F2B_TMP"
    if cmp -s "$F2B_SQLI_FICHIER" "$F2B_TMP"; then
        warn "Jail $F2B_SQLI_JAIL : aucune ligne logpath dans $F2B_SQLI_FICHIER : ajouter $F2B_SQLI_LOG à la main."
    else
        echo "  Changement prévu pour $F2B_SQLI_FICHIER (jail $F2B_SQLI_JAIL, lecture de $F2B_SQLI_LOG) :"
        diff -u "$F2B_SQLI_FICHIER" "$F2B_TMP" | sed -n '3,20p' | sed 's/^/      /' || true
        if [[ "$CHECK_ONLY" == "1" ]]; then
            warn "Jail $F2B_SQLI_JAIL : journal $F2B_SQLI_LOG non lu (relancer avec --update pour l'ajouter après confirmation)."
        else
            F2B_REP=""
            if [[ -t 0 ]]; then tty_ligne; read -e -r -p "  Appliquer ce changement à $F2B_SQLI_FICHIER et recharger fail2ban ? [o/N] " F2B_REP || F2B_REP=""
            else warn "Pas de terminal : jail $F2B_SQLI_JAIL non modifiée (lancer --update dans un terminal pour confirmer)."; fi
            if [[ "$F2B_REP" =~ ^[oOyY]$ ]]; then
                F2B_BAK="$F2B_SQLI_FICHIER.before-logpath-$(date +%Y%m%d-%H%M%S)"
                cp -p "$F2B_SQLI_FICHIER" "$F2B_BAK"
                cat "$F2B_TMP" > "$F2B_SQLI_FICHIER"
                if fail2ban-client reload >/dev/null 2>&1 && fail2ban-client status "$F2B_SQLI_JAIL" 2>/dev/null | grep_q "$F2B_SQLI_LOG"; then
                    pass "Jail $F2B_SQLI_JAIL : $F2B_SQLI_LOG ajouté ; sauvegarde : $F2B_BAK."
                else
                    cp -p "$F2B_BAK" "$F2B_SQLI_FICHIER"
                    fail2ban-client reload >/dev/null 2>&1 || true
                    fail "Jail $F2B_SQLI_JAIL : fail2ban n'a pas pris le changement : retour à $F2B_SQLI_FICHIER d'origine (sauvegarde : $F2B_BAK)."
                fi
            else
                warn "Jail $F2B_SQLI_JAIL : aucun changement appliqué (refusé ou sans réponse)."
            fi
        fi
    fi
    rm -f "$F2B_TMP"
fi
echo

# --- 9b bis) Jail nginx-sqli: a size of image (2160x2160) is not a hexadecimal value of SQL ---
# 2.123: on 2026-11-21 three members signed in to Odoo (172.216.14.68, 196.250.117.3, 142.172.32.100) were banned 24 h by
# nginx-sqli. Their browser asked for a broken image of a message of the discussion (channel 118) and of an event
# (.../Tux-FleurDeLys-shadow-RLQ-v2-fondTransp.2160x2160.png, 404): the token 0x[0-9a-fA-F]+ of the filter, written by hand on
# the server, found "0x2160" inside "2160x2160"; 3 lines in 5 min -> ban. A real hexadecimal value of SQL (0x414243, CHAR(0x41))
# never follows a letter or a digit: the token gets the lookbehind (?<![0-9A-Za-z]). Only that token is changed, after
# confirmation, with a backup; fail2ban must accept the filter, otherwise the original file is put back.
F2B_SQLI_HEX_OLD='0x[0-9a-fA-F]+'
F2B_SQLI_HEX_NEW='(?<![0-9A-Za-z])0x[0-9a-fA-F]+'
f2b_sqli_hex_fix() {      # $1 filter file: the file with the lookbehind before each bare 0x token (stdout); lines of comment unchanged
    awk -v old="$F2B_SQLI_HEX_OLD" -v new="$F2B_SQLI_HEX_NEW" '
        /^[[:space:]]*[#;]/ { print; next }
        {
            prefixe = substr(new, 1, length(new) - length(old))      # (?<![0-9A-Za-z])
            out = ""; ligne = $0
            while ((i = index(ligne, old)) > 0) {
                avant = out substr(ligne, 1, i - 1)
                deja = (length(avant) >= length(prefixe) && substr(avant, length(avant) - length(prefixe) + 1) == prefixe)
                out = avant (deja ? old : new)
                ligne = substr(ligne, i + length(old))
            }
            print out ligne
        }' "$1"
}
echo "--- 9b bis) Jail $F2B_SQLI_JAIL : taille d'image (2160x2160) jamais prise pour du SQL ---"
F2B_SQLI_FILTRE="/etc/fail2ban/filter.d/$F2B_SQLI_JAIL.conf"
if [[ "$APP_NAME" != "odoo" ]]; then
    sans_objet "jail $F2B_SQLI_JAIL (Odoo seulement)"
elif ! command -v fail2ban-client >/dev/null 2>&1; then
    sans_objet "jail $F2B_SQLI_JAIL (fail2ban absent)"
elif [[ ! -r "$F2B_SQLI_FILTRE" ]]; then
    sans_objet "filtre $F2B_SQLI_FILTRE absent"
else
    F2B_TMP=$(mktemp "${TMPDIR:-/tmp}/f2b-sqli-hex.XXXXXX")
    f2b_sqli_hex_fix "$F2B_SQLI_FILTRE" > "$F2B_TMP"
    if cmp -s "$F2B_SQLI_FILTRE" "$F2B_TMP"; then
        pass "Jail $F2B_SQLI_JAIL : une taille d'image (2160x2160) n'est pas prise pour une valeur hexadécimale de SQL ($F2B_SQLI_FILTRE)."
    else
        echo "  Changement prévu pour $F2B_SQLI_FILTRE (jail $F2B_SQLI_JAIL) :"
        diff -u "$F2B_SQLI_FILTRE" "$F2B_TMP" | sed -n '3,20p' | sed 's/^/      /' || true
        if [[ "$CHECK_ONLY" == "1" ]]; then
            warn "Jail $F2B_SQLI_JAIL : une image dont le nom contient une taille (2160x2160) fait bannir le visiteur (relancer avec --update pour corriger le filtre après confirmation)."
        else
            F2B_REP=""
            if [[ "$ROLLBACK_YES" == "1" ]]; then F2B_REP="o"; echo "  --yes : changement appliqué sans question (sauvegarde, puis retour au filtre d'origine si fail2ban le refuse)."   # 2.125
            elif [[ -t 0 ]]; then tty_ligne; read -e -r -p "  Appliquer ce changement à $F2B_SQLI_FILTRE et recharger fail2ban ? [o/N] " F2B_REP || F2B_REP=""
            else warn "Pas de terminal : filtre de la jail $F2B_SQLI_JAIL non modifié (lancer --update dans un terminal pour confirmer, ou --update --yes)."; fi
            if [[ "$F2B_REP" =~ ^[oOyY]$ ]]; then
                F2B_BAK="$F2B_SQLI_FILTRE.before-hex-$(date +%Y%m%d-%H%M%S)"
                cp -p "$F2B_SQLI_FILTRE" "$F2B_BAK"
                cat "$F2B_TMP" > "$F2B_SQLI_FILTRE"
                if fail2ban-client reload "$F2B_SQLI_JAIL" >/dev/null 2>&1 && fail2ban-client status "$F2B_SQLI_JAIL" >/dev/null 2>&1; then
                    pass "Jail $F2B_SQLI_JAIL : filtre corrigé, jail rechargée ; sauvegarde : $F2B_BAK."
                else
                    cp -p "$F2B_BAK" "$F2B_SQLI_FILTRE"
                    fail2ban-client reload "$F2B_SQLI_JAIL" >/dev/null 2>&1 || true
                    fail "Jail $F2B_SQLI_JAIL : fail2ban a refusé le filtre corrigé : retour à $F2B_SQLI_FILTRE d'origine (sauvegarde : $F2B_BAK)."
                fi
            else
                warn "Jail $F2B_SQLI_JAIL : aucun changement appliqué (refusé ou sans réponse)."
            fi
        fi
    fi
    rm -f "$F2B_TMP"
fi
echo

# --- 9c) Jail nginx-badrequests defined by hand on the server: 404 on static files of Odoo never counted ---
# 2.120: on 2026-11-20 a member logged in to Odoo (45.47.166.86) was banned 24 h by nginx-badrequests. He opened the
# Apps menu: the browser asked for the icon (/MODULE/static/description/icon.png) of each module listed in the database,
# and 39 of these modules have no code on the disk, so 39 answers 404 within one second. A browser also gets 404 on an
# attachment that was deleted (/web/image/...) or on an old bundle after an update of Odoo (/web/assets/...). None of
# these requests is a probe. The filter of the jail is local to the server, so it is NEVER rewritten: a separate file
# filter.d/nginx-badrequests.local, read by fail2ban after the .conf, adds these lines to its ignoreregex (the lines of
# the .conf are kept through %(known/ignoreregex)s). Only GET/HEAD, only status 404, only asset extensions, never "..",
# never a name starting with a dot: /.env, /wp-login.php, /x/static/../../etc/passwd or /admin/static/shell.php still count.
F2B_BADREQ_JAIL="nginx-badrequests"
F2B_BADREQ_MARK="# GENERATED by nginx-hardening.sh (step 9c) - do not edit by hand (rewritten by --update)."
f2b_static404_regex() {   # ignoreregex lines (one per line): 404 on static resources asked for by any browser of Odoo
    local seg='[A-Za-z0-9_~+-][A-Za-z0-9_.~+-]*' ext='(?:png|jpe?g|gif|svg|webp|ico|bmp|css|js|mjs|map|woff2?|ttf|otf|eot|scss|less)'
    local tail='(?:\?[^" ]*)? HTTP/[0-9.]+" 404\b'
    # 2.121: optional language prefix of the website (/en_CA/..., /fr/..., /es_ES/...): after a change of language, the browser asks for
    # the same icons under the prefix (one member, 2026-11-20: 43 of its 83 icons were /en_CA/MODULE/static/description/icon.png).
    local lang='(?:/[a-z]{2,3}(?:_[A-Za-z]{2,4})?)?'
    # 2.122: pages of Odoo that answer 404 to a visitor who may not see them (2026-11-20, request of the administrator): channel and
    # discussion links (/chat/ID/TOKEN, /discuss/...) open only to internal users, events, products, posts, courses or surveys not
    # published yet or reserved to members, portal pages (/my/...), back-office links (/odoo/...). And any 404 reached by following a
    # link of the site itself (Referer on the same host as the request, field host= of combined_host): an unpublished page linked from
    # a published one, a page reserved to signed-in members. Never ".." nor a name starting with a dot.
    local nodot='(?:\.\.|/\.)'
    local routes='chat|discuss|event|shop|blog|forum|slides|survey|my|odoo|mail|calendar|appointment|jobs|profile'
    # 2.139: legal-notice pages that do not exist on the site (2026-12-04, 2.31.194.11: 17 requests in 14 s for /mentions-legales,
    # /mentions_legales.html, /cgv, /legal-notice, /impressum... with no Referer, so the rule of 2.122 did not apply). A visitor
    # who types or guesses such a name is not a probe. Only GET/HEAD, only status 404, never ".." nor a name starting with a dot.
    local legal='mentions|mentionslegales|legal|cgv|conditions-generales|impressum|informations-legales|infos-legales'
    # 2.159: usual page names of a company site that do not exist here (2026-12-09, 34.59.48.166, "1eye AI Bot" on Google Cloud: 16 names
    # such as /about-us, /pricing, /case-studies, /what-we-do in 10 s, no Referer, 15 answers 404, banned 24 h; score 2/7, no hostility).
    # Exact names only (optional ".html" or ".htm" and trailing slash): /pricing.php, /about-us/.env or /products/x still count.
    local corp='about|about-us|aboutus|company|contact|contact-us|contactus|customers|case-studies|industries|platform|pricing'
    corp="$corp|product|products|services|solutions|what-we-do|who-we-are|team|our-team|partners|features|faq|support"
    printf '%s\n' \
        "\"(?:GET|HEAD) (?![^\" ]*\\.\\.)$lang/[A-Za-z0-9_]+/static/(?:$seg/)*$seg\\.$ext$tail" \
        "\"(?:GET|HEAD) (?![^\" ]*\\.\\.)$lang/web/(?:image|assets)(?:/[^\" ?]*)?$tail" \
        "\"(?:GET|HEAD) (?![^\" ]*\\.\\.)$lang/website/image(?:/[^\" ?]*)?$tail" \
        "\"(?:GET|HEAD) (?![^\" ]*$nodot)$lang/(?:$routes)(?:/[^\" ?]*)?$tail" \
        "\"(?:GET|HEAD) (?![^\" ]*\\.\\.)$lang/(?:$legal)[^\" ?/]*/?$tail" \
        "\"(?:GET|HEAD) (?![^\" ]*\\.\\.)$lang/(?:$corp)(?:\\.html?)?/?$tail" \
        "\"(?:GET|HEAD) (?![^\" ]*$nodot)/[^\" ]* HTTP/[0-9.]+\" 404 [0-9-]+ \"https?://([^/\"]+)(?:/[^\"]*)?\" \"[^\"]*\" host=\"\\1\""
}
f2b_static404_local() {   # $1 filter .conf of the jail: content of the .local file (stdout)
    echo "$F2B_BADREQ_MARK"
    echo "# 404 answered to a browser of Odoo on static files (icons of modules missing on the disk, deleted images,"
    echo "# bundles of a previous version), pages hidden to this visitor (unpublished, members only, /chat/ links of internal"
    echo "# users), 404 reached from a link of the site itself, legal-notice pages that do not exist (2.139) and usual page"
    echo "# names of a company site (/about-us, /pricing..., 2.159): never a probe, never counted. See CHANGELOG.md,"
    echo "# nginx-hardening.sh 2.120-2.159."
    echo "[Definition]"
    if grep -Eq '^[[:space:]]*ignoreregex[[:space:]]*=' "$1" 2>/dev/null; then
        echo "ignoreregex = %(known/ignoreregex)s"
    else
        echo "ignoreregex ="
    fi
    f2b_static404_regex | sed 's/^/              /'
}
# 2.128: this jail is defined by hand on the server (not installed here). When it still bans directly (iptables, no nginx-gate-ban),
# say so: it bypasses the score of nginx-log-audit.sh and the white list. Only a warning: the server file is never rewritten.
if command -v fail2ban-client >/dev/null 2>&1 && [[ -r /etc/fail2ban/jail.d/nginx-badrequests.conf || -r /etc/fail2ban/jail.local ]]; then
    # 2.129: cat fails when one of the two files is absent; under set -o pipefail that stopped the whole script (2.128, on
    # 104 and 105: the steps after 9b bis were not run). A missing file only means no definition here.
    f2b_badreq_def=$(cat /etc/fail2ban/jail.d/nginx-badrequests.conf /etc/fail2ban/jail.local 2>/dev/null | sed -n '/^\[nginx-badrequests\]/,/^\[/p' || true)
    if [[ -n "$f2b_badreq_def" ]] && ! grep -q 'nginx-gate-ban' <<<"$f2b_badreq_def"; then
        if [[ "$BADREQUESTS_GATE" == "1" && "$CHECK_ONLY" != "1" ]]; then
            br_sauv="${NGINX_HARDENING_BACKUP_DIR:-/var/backups/nginx-hardening}/correctifs"
            br_fichier=""
            for br_cand in /etc/fail2ban/jail.d/nginx-badrequests.conf /etc/fail2ban/jail.local; do
                if [[ -r "$br_cand" ]] && grep -q '^\[nginx-badrequests\]' "$br_cand"; then br_fichier="$br_cand"; break; fi
            done
            if [[ -z "$br_fichier" || ! -f /etc/fail2ban/action.d/nginx-gate-ban.conf ]]; then
                fail "Jail nginx-badrequests : --badrequests-gate impossible (fichier de la jail ou action nginx-gate-ban absent) : relancer --update d'abord."
            else
                br_rc=0
                correctif_porte_badrequests "$br_fichier" "$br_sauv" || br_rc=$?
                if [[ "$br_rc" == 0 ]]; then
                    if fail2ban-client -t >/dev/null 2>&1 && fail2ban-client reload >/dev/null 2>&1; then
                        pass "Jail nginx-badrequests : action remplacée par nginx-gate-ban dans $br_fichier (copie .bak dans $br_sauv), fail2ban rechargé."
                    else
                        # shellcheck disable=SC2012  # names are our own backup copies (no unusual characters)
                        br_copie="$(ls -1t -- "$br_sauv/$(basename -- "$br_fichier")".*.bak 2>/dev/null | head -1)"
                        [[ -n "$br_copie" ]] && correctif_restaurer "$br_fichier" "$br_copie"
                        fail2ban-client reload >/dev/null 2>&1 || true
                        fail "Jail nginx-badrequests : fail2ban refuse la nouvelle définition — ancien fichier remis en place ($br_fichier), fail2ban rechargé."
                    fi
                elif [[ "$br_rc" == 2 ]]; then
                    warn "Jail nginx-badrequests : aucune ligne « action » trouvée dans la section de $br_fichier : modifier à la main (nginx-gate-ban)."
                else
                    fail "Jail nginx-badrequests : impossible de modifier $br_fichier."
                fi
            fi
        else
            warn "Jail nginx-badrequests : bannissement direct (sans la porte de nginx-log-audit.sh). Relancer avec --update --badrequests-gate (copie .bak avant, contrôle fail2ban), ou remplacer « action » par « nginx-gate-ban[name=nginx-badrequests] » à la main."
        fi
    fi
fi
echo "--- 9c) Jail $F2B_BADREQ_JAIL : erreurs 404 sur les fichiers statiques d'Odoo ignorées ---"
F2B_BADREQ_CONF="/etc/fail2ban/filter.d/$F2B_BADREQ_JAIL.conf"
F2B_BADREQ_LOCAL="/etc/fail2ban/filter.d/$F2B_BADREQ_JAIL.local"
if [[ "$APP_NAME" != "odoo" ]]; then
    sans_objet "jail $F2B_BADREQ_JAIL (Odoo seulement)"
elif ! command -v fail2ban-client >/dev/null 2>&1; then
    sans_objet "jail $F2B_BADREQ_JAIL (fail2ban absent)"
elif [[ ! -r "$F2B_BADREQ_CONF" ]]; then
    sans_objet "jail $F2B_BADREQ_JAIL non définie sur ce serveur ($F2B_BADREQ_CONF absent)"
elif [[ -e "$F2B_BADREQ_LOCAL" ]] && ! grep -qF "$F2B_BADREQ_MARK" "$F2B_BADREQ_LOCAL"; then
    warn "Jail $F2B_BADREQ_JAIL : $F2B_BADREQ_LOCAL écrit à la main, laissé tel quel ; ajoutez-y les lignes ignoreregex de l'étape 9c (voir CHANGELOG.md)."
else
    F2B_TMP=$(mktemp "${TMPDIR:-/tmp}/f2b-static404.XXXXXX")
    f2b_static404_local "$F2B_BADREQ_CONF" > "$F2B_TMP"
    if [[ -f "$F2B_BADREQ_LOCAL" ]] && cmp -s "$F2B_TMP" "$F2B_BADREQ_LOCAL"; then
        pass "Jail $F2B_BADREQ_JAIL : les 404 sur les fichiers statiques d'Odoo ne comptent pas ($F2B_BADREQ_LOCAL)."
    elif [[ "$CHECK_ONLY" == "1" ]]; then
        warn "Jail $F2B_BADREQ_JAIL : une rafale de 404 sur des fichiers statiques d'Odoo (menu Applications, images supprimées) bannit un visiteur légitime (relancer avec --update)."
    else
        F2B_BAK=""
        if [[ -f "$F2B_BADREQ_LOCAL" ]]; then F2B_BAK="$F2B_BADREQ_LOCAL.before-setup"; cp -p "$F2B_BADREQ_LOCAL" "$F2B_BAK"; fi
        cat "$F2B_TMP" > "$F2B_BADREQ_LOCAL"
        chmod 644 "$F2B_BADREQ_LOCAL" 2>/dev/null || true
        if run fail2ban-client reload "$F2B_BADREQ_JAIL" >/dev/null 2>&1 && run fail2ban-client status "$F2B_BADREQ_JAIL" >/dev/null 2>&1; then
            pass "Jail $F2B_BADREQ_JAIL : les 404 sur les fichiers statiques d'Odoo ne comptent plus ($F2B_BADREQ_LOCAL écrit, jail rechargée)."
        else
            if [[ -n "$F2B_BAK" ]]; then cp -p "$F2B_BAK" "$F2B_BADREQ_LOCAL"; else rm -f "$F2B_BADREQ_LOCAL"; fi
            run fail2ban-client reload "$F2B_BADREQ_JAIL" >/dev/null 2>&1 || true
            fail "Jail $F2B_BADREQ_JAIL : fail2ban a refusé $F2B_BADREQ_LOCAL : fichier retiré, jail inchangée (voir « journalctl -u fail2ban -n 30 »)."
        fi
    fi
    rm -f "$F2B_TMP"
fi
echo

# --- 10) HSTS reellement envoye par chaque nom public servi en HTTPS ------------------------------------------------
# Test EMPIRIQUE : pour chaque nom declare par une directive server_name dans la config active, une vraie requete
# HTTPS est faite en local (curl --resolve NOM:443:127.0.0.1, donc avec le bon SNI) et l'en-tete
# Strict-Transport-Security est cherche dans la reponse. Remplace l'analyse statique des versions 1.10 a 1.13, qui
# wrongly assumed that "nginx -T" expands the include() directives: it does NOT - it displays each file
# separement, l'un apres l'autre. Un bloc server dont le server_name ou le HSTS vient d'un fichier inclus (cas de
# TOUS les vhosts de ce projet : snippets/odoo/*.name.conf et _odoo-common.conf) etait donc juge a tort sans nom
# ou sans HSTS. Le test empirique voit exactement ce qu'un navigateur recevrait, include() et heritage compris.
# Diagnostic seulement, jamais d'edition de la config.
else
    if [[ "$APP_NAME" == "bbb" ]]; then
        sans_objet "jails du capteur catch-all et des connexions Odoo (capteur : HAProxy aiguille le port 443 de BBB)"
        durcir_bbb
    else
        sans_objet "jails du capteur catch-all et des connexions Odoo (Odoo seulement)"     # 2.144: no BBB rules on YunoHost
        if [[ "$APP_NAME" == "yunohost" ]]; then durcir_yunohost; fi                      # 2.146: probes refused before the SSO
    fi
    nginx_journaux_tampon                                # 2.110: the access_log of BigBlueButton written by blocks too
    if [[ "$APP_NAME" == "bbb" ]]; then bbb_tampon_permanent; fi    # 2.186: put back after bbb-install.sh
    # Team addresses ignored by fail2ban: also applies to BigBlueButton (sshd jail in particular).
    if command -v fail2ban-client >/dev/null 2>&1; then verifier_ignoreip; verifier_sshd_increment; fi
fi
# 2.175: every application (the firewall and fail2ban are on each server)
echo
echo "--- 9d) Bannissements réellement appliqués (pare-feu, fail2ban) ---"
verifier_bans_effectifs
echo
echo "--- 10) HSTS réellement envoyé par chaque nom servi en HTTPS ---"
if ! command -v nginx >/dev/null 2>&1; then
    warn "nginx introuvable — étape ignorée."
elif ! command -v curl >/dev/null 2>&1; then
    warn "curl introuvable : impossible de tester HSTS réellement ($(paquets_commande curl))."
else
    nginx_dump=$(run nginx -T 2>/dev/null) || true
    # Noms declares dans TOUS les fichiers affiches par nginx -T (y compris les snippets inclus), hors commentaires,
    # hors "_" (capteur catch-all : ferme la connexion en 444 sans jamais servir de contenu, HSTS sans objet) et hors
    # noms generiques ou expressions regulieres (commencant par ~ ou contenant *), non testables tels quels.
    # Commentaire retire d'abord (tout ce qui suit un #), puis chaque occurrence de server_name est lue, meme sur une
    # ligne compacte du type "server { listen 80; server_name a b; }".
    hsts_names=$(printf '%s\n' "$nginx_dump" | awk '
        { line = $0; c = index(line, "#"); if (c > 0) line = substr(line, 1, c - 1)
          while ((p = index(line, "server_name")) > 0) {
              before = (p > 1) ? substr(line, p - 1, 1) : " "
              line = substr(line, p + 11)
              if (before !~ /[[:space:];{]/ || line !~ /^[[:space:]]/) continue
              e = index(line, ";"); part = (e > 0) ? substr(line, 1, e - 1) : line
              n = split(part, names, /[[:space:]]+/)
              for (i = 1; i <= n; i++) if (names[i] != "" && names[i] != "_" && names[i] !~ /^~/ && names[i] !~ /\*/) print names[i]
          } }' | sort -u) || true
    if [[ -z "$hsts_names" ]]; then
        warn "Aucun server_name testable trouvé dans \"nginx -T\" — nginx est-il installé et configuré ?"
    else
        browser_ua="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
        while IFS= read -r hname; do
            [[ -z "$hname" ]] && continue
            # 2.100: "?probe=nginx-hardening" names this program in the logs of Odoo and nginx (app-log-live.py showed it as app-health-check.py:
            # the Odoo log has no User-Agent, and both ask for "/" from 127.0.0.1). Same page, same HSTS header.
            hdrs=$(run curl -sk -o /dev/null -D - --max-time 8 -A "$browser_ua" \
                   --resolve "$hname:443:127.0.0.1" "https://$hname/?probe=nginx-hardening" 2>/dev/null) || hdrs=""
            if [[ -z "$hdrs" ]]; then
                # Pas de reponse HTTPS pour ce nom : typiquement un nom declare uniquement dans un bloc port 80, qui
                # retombe en HTTPS sur le capteur catch-all (connexion fermee sans reponse, 444). Pas un defaut HSTS.
                echo "  [INFO] $hname : aucune réponse HTTPS en local (nom servi seulement en HTTP, ou certificat/bloc 443 absent) — HSTS non applicable."
                continue
            fi
            hcode=$(printf '%s\n' "$hdrs" | awk 'NR==1{print $2}') || true
            hsts_val=$(printf '%s\n' "$hdrs" | tr -d '\r' | awk 'tolower($0) ~ /^strict-transport-security:/ { sub(/^[^:]*:[[:space:]]*/, ""); print; exit }') || true
            if [[ -n "$hsts_val" ]]; then
                max_age=$(printf '%s' "$hsts_val" | grep -oE 'max-age=[0-9]+' | cut -d= -f2) || true
                if [[ -n "$max_age" ]] && (( max_age < 86400 )); then
                    pass "HSTS présent — $hname (HTTP $hcode, max-age=${max_age}s : encore court — normal après un déploiement initial, à remonter à 31536000 après quelques jours sans problème)"
                else
                    pass "HSTS présent — $hname (HTTP $hcode, ${hsts_val})"
                fi
            else
                # Redirect to the SAME name (e.g. "/" -> "/b" of BBB): the arrival page is checked too. If it
                # carries HSTS, the browser records it: warning (header to add to the redirects too).
                hsts_arrivee=""; chemin_arrivee=""
                if [[ "$hcode" =~ ^30[1278]$ ]]; then
                    loc=$(printf '%s\n' "$hdrs" | tr -d '\r' | awk 'tolower($0) ~ /^location:/ { sub(/^[^:]*:[[:space:]]*/, ""); print; exit }') || loc=""
                    case "$loc" in
                        /*) chemin_arrivee="$loc" ;;
                        "https://$hname"|"https://$hname/"*) chemin_arrivee="/${loc#https://"$hname"/}" ;;
                    esac
                    if [[ -n "$chemin_arrivee" ]]; then
                        hsts_arrivee=$(run curl -sk -o /dev/null -D - --max-time 8 -A "$browser_ua" --resolve "$hname:443:127.0.0.1" \
                            "https://$hname$chemin_arrivee" 2>/dev/null | tr -d '\r' \
                            | awk 'tolower($0) ~ /^strict-transport-security:/ { sub(/^[^:]*:[[:space:]]*/, ""); print; exit }') || hsts_arrivee=""
                    fi
                fi
                if [[ -n "$hsts_arrivee" ]]; then
                    # HSTS is recorded by the browser on the final HTTPS response: a redirect that does not carry it
                    # (BBB: "/" -> Greenlight) has no consequence as long as the arrival page sends it. Compliant.
                    pass "HSTS présent — $hname (la redirection HTTP $hcode n'en porte pas, mais la page d'arrivée $chemin_arrivee l'envoie : $hsts_arrivee ; le navigateur l'enregistre)"
                else
                    if [[ "${TLS_TERMINATION:-nginx}" == "haproxy" ]]; then
                        conseil="dans /etc/haproxy/haproxy.cfg, section « frontend » du 443, ajoutez « http-after-response set-header Strict-Transport-Security \"max-age=300; includeSubDomains\" » (HAProxy 2.2 et suivants ; contrairement à http-response, s'applique AUSSI aux redirections produites par HAProxy), puis haproxy -c -f /etc/haproxy/haproxy.cfg && systemctl reload haproxy ; max-age à remonter à 31536000 après quelques jours sans problème. Attention : bbb-install peut régénérer ce fichier lors d'une mise à jour."
                    else
                        conseil="dans le fichier sites-available/ du bloc server 443 qui sert ce nom, ajoutez « include /etc/nginx/snippets/odoo/hsts.conf; » au niveau server (un bloc de redirection), ou vérifiez qu'il inclut bien _odoo-common.conf (un bloc qui sert Odoo) ; add_header … always pour qu'il s'applique aussi aux redirections et erreurs ; puis nginx -t && systemctl reload nginx. Pour trouver le fichier : grep -rln \"$hname\" /etc/nginx/"
                    fi
                    # (complement built separately: an apostrophe in "${x:+...}" between quotes breaks bash parsing)
                    precision=""; if [[ -n "$chemin_arrivee" ]]; then precision=", et sur la page d'arrivée $chemin_arrivee"; fi
                    fail "HSTS ABSENT — $hname (HTTP $hcode$precision). Quoi faire : $conseil"
                fi
            fi
        done <<< "$hsts_names"
    fi
fi
echo

# tls_controler_nom NOM (2.160): one name served in HTTPS, checked the way a client sees it: a TLS handshake on 127.0.0.1:443 with the
# name in SNI, the chain verified against the system CA store for that name (-verify_hostname), and the expiry of the leaf certificate.
# Post-quantum: a handshake that offers ONLY the hybrid group X25519MLKEM768 (ML-KEM-768 + X25519; needs an OpenSSL 3.5 or newer client)
# tells whether nginx accepts it. Diagnostic only: never edits a file.
tls_controler_nom() {
    local nom="$1" sortie code grp grp_pq feuille fin nb_certs pq_ok=0
    sortie=$(timeout --foreground 15 openssl s_client -connect 127.0.0.1:443 -servername "$nom" -verify_hostname "$nom" \
        -CAfile /etc/ssl/certs/ca-certificates.crt -showcerts </dev/null 2>&1) || true
    code=$(sed -n 's/^ *Verify return code: *//p' <<<"$sortie" | tail -n 1)
    if [[ -z "$code" ]]; then
        warn "$nom : pas de poignée de main TLS en local (port 443) : chaîne non testable. Nom servi en HTTP seulement, ou bloc 443 absent ?"
        return 0
    fi
    grp=$(sed -n 's/^ *Negotiated TLS1.3 group: *//p' <<<"$sortie" | head -n 1)
    nb_certs=$(grep -cE '^ *[0-9]+ s:' <<<"$sortie") || nb_certs=0
    case "${code%% *}" in
        0)
            pass "$nom : chaîne valide, présentée au complet ($nb_certs certificat(s)), autorité reconnue par le système" ;;
        21|27)
            fail "$nom : chaîne INCOMPLÈTE ou autorité inconnue (vérification : $code). Quoi faire : ssl_certificate doit pointer vers fullchain.pem (/etc/letsencrypt/live/$nom/fullchain.pem), pas cert.pem ; puis nginx -t && systemctl reload nginx." ;;
        18|19)
            fail "$nom : certificat AUTO-SIGNÉ ou émis par une autorité privée (vérification : $code). Souvent le certificat de secours « snakeoil » d'un bloc server par défaut. Quoi faire : certbot --nginx -d $nom, puis nginx -t && systemctl reload nginx." ;;
        10)
            fail "$nom : certificat EXPIRÉ (vérification : $code). Quoi faire : certbot renew, puis systemctl reload nginx ; renouvellement automatique : systemctl status certbot.timer." ;;
        62)
            fail "$nom : le certificat ne couvre pas ce nom (vérification : $code). Quoi faire : certbot --nginx --expand -d $nom, puis nginx -t && systemctl reload nginx." ;;
        *)
            fail "$nom : vérification TLS refusée (vérification : $code). Voir : nginx -T | grep -n -A12 'server_name $nom'" ;;
    esac
    # Expiry: less than 14 days left is a warning (an expired certificate was already reported above).
    feuille=$(awk '/BEGIN CERTIFICATE/{p=1} p{print} /END CERTIFICATE/{exit}' <<<"$sortie")
    if [[ -n "$feuille" ]] && [[ "${code%% *}" != 10 ]] && ! openssl x509 -noout -checkend 1209600 <<<"$feuille" >/dev/null 2>&1; then
        fin=$(openssl x509 -noout -enddate <<<"$feuille" 2>/dev/null | cut -d= -f2) || fin=""
        warn "$nom : certificat expire dans moins de 14 jours (${fin:-date inconnue}). Vérifier : certbot renew --dry-run ; systemctl status certbot.timer."
    fi
    # Post-quantum key exchange.
    if [[ "$grp" == "X25519MLKEM768" ]]; then
        pq_ok=1
    elif openssl list -tls-groups 2>/dev/null | grep -q 'X25519MLKEM768'; then
        grp_pq=$(timeout --foreground 15 openssl s_client -connect 127.0.0.1:443 -servername "$nom" -groups X25519MLKEM768 </dev/null 2>&1 \
            | sed -n 's/^ *Negotiated TLS1.3 group: *//p' | head -n 1) || grp_pq=""
        [[ "$grp_pq" == "X25519MLKEM768" ]] && pq_ok=1
    fi
    if (( pq_ok )); then
        pass "$nom : échange de clés POST-QUANTIQUE actif (X25519MLKEM768 : ML-KEM-768 + X25519)"
    elif openssl list -tls-groups 2>/dev/null | grep -q 'X25519MLKEM768'; then
        warn "$nom : pas d'échange post-quantique (groupe négocié : ${grp:-inconnu}). Vérifier ssl_ecdh_curve et ssl_conf_command Groups (voir ci-dessus) et que nginx est lié à OpenSSL 3.5 ou plus récent."
    else
        echo "  [--]   $nom : groupe négocié ${grp:-inconnu} ; test post-quantique impossible avec cet openssl ($(openssl version 2>/dev/null | awk '{print $2}')) : OpenSSL 3.5 ou plus récent requis pour le tester."
    fi
}
echo "--- 10 ter) Chaîne de certificat et échange de clés post-quantique (TLS) ---"
if ! command -v nginx >/dev/null 2>&1 || ! command -v openssl >/dev/null 2>&1; then
    warn "nginx ou openssl introuvable : étape ignorée."
else
    tls_dump=$(run nginx -T 2>/dev/null) || true
    tls_ossl_nginx=$(nginx -V 2>&1 | grep -oE 'OpenSSL [0-9][0-9.a-z]*' | head -n 1) || tls_ossl_nginx=""
    tls_ossl_mm=$(grep -oE '[0-9]+\.[0-9]+' <<<"$tls_ossl_nginx" | head -n 1) || tls_ossl_mm=""
    echo "  nginx est lié à : ${tls_ossl_nginx:-OpenSSL inconnu} ; openssl de ce serveur : $(openssl version 2>/dev/null | awk '{print $2}')"
    if [[ -z "$tls_ossl_mm" ]] || ! awk -v v="$tls_ossl_mm" 'BEGIN { split(v, a, "."); exit !(a[1] > 3 || (a[1] == 3 && a[2] >= 5)) }'; then
        warn "nginx n'est pas lié à OpenSSL 3.5 ou plus récent : il ne peut pas négocier X25519MLKEM768 (post-quantique). Mettre à jour nginx et OpenSSL (paquets de la distribution)."
    fi
    # Directives that restrict the key exchange groups without the hybrid one (commented lines are not directives).
    tls_groupes=$(printf '%s\n' "$tls_dump" | grep -E '^[[:space:]]*(ssl_ecdh_curve|ssl_conf_command)' | sed 's/^[[:space:]]*//' | sort -u) || tls_groupes=""
    if [[ -n "$tls_groupes" ]] && grep -qvE 'auto|X25519MLKEM768' <<<"$tls_groupes"; then
        warn "Directive de groupes TLS restrictive dans la configuration (sans X25519MLKEM768) : $(tr '\n' ' ' <<<"$tls_groupes")"
    fi
    tls_noms=$(printf '%s\n' "$tls_dump" | awk '
        { line = $0; c = index(line, "#"); if (c > 0) line = substr(line, 1, c - 1)
          while ((p = index(line, "server_name")) > 0) {
              before = (p > 1) ? substr(line, p - 1, 1) : " "
              line = substr(line, p + 11)
              if (before !~ /[[:space:];{]/ || line !~ /^[[:space:]]/) continue
              e = index(line, ";"); part = (e > 0) ? substr(line, 1, e - 1) : line
              n = split(part, names, /[[:space:]]+/)
              for (i = 1; i <= n; i++) if (names[i] != "" && names[i] != "_" && names[i] !~ /^~/ && names[i] !~ /\*/) print names[i]
          } }' | sort -u) || tls_noms=""
    if [[ -z "$tls_noms" ]]; then
        warn "Aucun server_name testable trouvé dans nginx -T : rien à tester en TLS."
    else
        while IFS= read -r tls_nom; do
            [[ -z "$tls_nom" ]] && continue
            tls_controler_nom "$tls_nom"
        done <<< "$tls_noms"
    fi
    echo "  Note : les certificats restent classiques (RSA ou ECDSA). Le post-quantique ici protège les échanges déjà chiffrés (récolte pour déchiffrement ultérieur), pas l'identité du serveur."
fi
echo

if ! [[ "$LOG_RETENTION_MONTHS" =~ ^[0-9]+$ ]] || (( LOG_RETENTION_MONTHS < 1 || LOG_RETENTION_MONTHS > 24 )); then
    echo "ERREUR: --log-retention-months attend un nombre de mois entre 1 et 24 (reçu : $LOG_RETENTION_MONTHS)." >&2
    exit 1
fi
echo "--- 11) Rétention des journaux (cible : $LOG_RETENTION_MONTHS mois) ---"
# Rotation de nginx et de fail2ban (/etc/logrotate.d/) et duree de conservation du journal systemd. Debian garde par
# default 14 days of nginx logs (daily rotation, "rotate 14"): insufficient for reports over 30 days
# and more (web-monitor.py --summary). --update adjusts "rotate" according to the frequency (daily: 92, weekly:
# 14, mensuelle : 4), apres une copie de sauvegarde (.before-nginx-hardening), valide la syntaxe (logrotate -d) et
# restaure la copie en cas d'erreur. Journal systemd : MaxRetentionSec=Nmonth (garde au plus N mois).
RETENTION_CIBLE=$(( (LOG_RETENTION_MONTHS * 61 + 1) / 2 ))   # months of 30.5 days: 3 -> 92, 6 -> 183, 12 -> 366
LOGROTATE_DIR="${NGINX_HARDENING_LOGROTATE_DIR:-/etc/logrotate.d}"
# 2.105: the copies are kept OUTSIDE /etc/logrotate.d. logrotate reads every file of that folder (only a few suffixes such as
# .dpkg-old are skipped): a copy "nginx.before-nginx-hardening" there declares the same logs twice ("duplicate log entry"),
# and logrotate then stops with an error - no log of the machine rotated any more (seen on 2026-11-14 in every container).
LR_COPIES_DIR="${NGINX_HARDENING_BACKUP_DIR:-/var/backups/nginx-hardening}/logrotate"
LR_DEPLACEES=0
# 2.130: the copies written by 2.127 and 2.128 (fail2ban.before-revert-DATE, next to the file) were still in /etc/logrotate.d
# on the guests after 2.129, which stopped logrotate ("duplicate log entry"). They are moved out here, and the journal line
# that names them follows the move, so that --revert-base still finds them.
for lr_ancienne in "$LOGROTATE_DIR"/*.before-revert-*; do
    [[ -e "$lr_ancienne" ]] || continue
    if [[ "$CHECK_ONLY" == "1" ]]; then
        fail "copie $lr_ancienne laissée dans $LOGROTATE_DIR — logrotate la lit comme une configuration (« duplicate log entry ») et s'arrête : --update la déplacera dans $LR_COPIES_DIR."
        continue
    fi
    mkdir -p "$LR_COPIES_DIR"
    lr_dest="$LR_COPIES_DIR/$(basename -- "$lr_ancienne")"
    [[ -e "$lr_dest" ]] && lr_dest="$lr_dest.$(date +%Y%m%d-%H%M%S)"
    if mv -- "$lr_ancienne" "$lr_dest"; then
        LR_DEPLACEES=$((LR_DEPLACEES + 1))
        journal_renommer_copie "$lr_ancienne" "$lr_dest" || warn "Journal : la ligne de $lr_ancienne n'a pas été mise à jour vers $lr_dest (--revert-base ne retrouvera pas cette copie)."
        pass "copie $lr_ancienne déplacée vers $lr_dest (logrotate la lisait dans $LOGROTATE_DIR)"
    else
        fail "impossible de déplacer $lr_ancienne hors de $LOGROTATE_DIR — logrotate reste bloqué ; déplacez-la à la main."
    fi
done
for lr_nom in nginx fail2ban; do
    lr_f="$LOGROTATE_DIR/$lr_nom"
    lr_copie="$LR_COPIES_DIR/$lr_nom.before-nginx-hardening"
    [[ "$CHECK_ONLY" == "1" ]] || journal_preparer "$lr_f" || warn "Journal : $lr_f non consigné (--revert-base ne le restaurera pas)."
    for lr_ancienne in "$lr_f.avant-nginx-hardening" "$lr_f.before-nginx-hardening"; do
        [[ -e "$lr_ancienne" ]] || continue
        if [[ "$CHECK_ONLY" == "1" ]]; then
            fail "$lr_nom : copie $lr_ancienne laissée dans $LOGROTATE_DIR — logrotate la lit comme une configuration (« duplicate log entry ») et s'arrête : AUCUN journal de la machine ne tourne plus ; --update la déplacera dans $LR_COPIES_DIR."
            continue
        fi
        mkdir -p "$LR_COPIES_DIR"
        lr_dest="$lr_copie"
        [[ -e "$lr_dest" ]] && lr_dest="$lr_copie.$(date +%Y%m%d-%H%M%S)"
        if mv -- "$lr_ancienne" "$lr_dest"; then
            LR_DEPLACEES=$((LR_DEPLACEES + 1))
            pass "$lr_nom : copie $lr_ancienne déplacée vers $lr_dest (logrotate la lisait dans $LOGROTATE_DIR et s'arrêtait : aucun journal ne tournait plus)"
        else
            fail "$lr_nom : impossible de déplacer $lr_ancienne hors de $LOGROTATE_DIR — logrotate reste bloqué ; déplacez-la à la main."
        fi
    done
    if [[ ! -r "$lr_f" ]]; then
        warn "$lr_f absent ou illisible — rotation de $lr_nom non vérifiable."
        continue
    fi
    lr_freq=$(grep -oE '^[[:space:]]*(daily|weekly|monthly)\b' "$lr_f" | head -1 | tr -d '[:space:]') || true
    [[ -z "$lr_freq" ]] && lr_freq="weekly"
    lr_n=$(grep -oE '^[[:space:]]*rotate[[:space:]]+[0-9]+' "$lr_f" | head -1 | awk '{print $2}') || true
    [[ -z "$lr_n" ]] && lr_n=4
    case "$lr_freq" in daily) lr_m=1; lr_fr="quotidienne" ;; weekly) lr_m=7; lr_fr="hebdomadaire" ;; *) lr_m=30; lr_fr="mensuelle" ;; esac
    lr_jours=$((lr_n * lr_m))
    # Rotation actually performed? On Ubuntu, /var/log belongs to the syslog group, which can write there: logrotate
    # then REFUSES to rotate the logs of this directory without a "su" directive ("parent directory has insecure
    # permissions") - the log therefore did not rotate at all, whatever "rotate".
    lr_err=""
    if command -v logrotate >/dev/null 2>&1; then
        lr_err=$(run logrotate -d "$lr_f" 2>&1 | grep -m1 -iE '^error:' || true)
    fi
    lr_su=0
    if [[ "$lr_err" == *"insecure permissions"* ]] && ! grep_q -E '^[[:space:]]*su[[:space:]]' "$lr_f"; then lr_su=1; fi
    # 1.25 (script 2.131 -> next): the rotations are compressed with xz (.xz). Rotations already kept in .gz stay readable:
    # every program reads .gz and .xz. A file with "nocompress" is left alone (its compression is a choice of the owner).
    lr_xz=0
    if grep_q -E '^[[:space:]]*compresscmd[[:space:]]+/usr/bin/xz' "$lr_f"; then
        lr_xz=0
    elif ! grep_q -E '^[[:space:]]*nocompress' "$lr_f"; then
        lr_xz=1
    fi
    if (( lr_jours >= RETENTION_CIBLE && lr_su == 0 && lr_xz == 0 )); then
        pass "$lr_nom : rotation $lr_fr, $lr_n conservés ≈ $lr_jours jours, compression xz ($lr_f)"
        continue
    fi
    lr_cible=$(( (RETENTION_CIBLE + lr_m - 1) / lr_m ))
    (( lr_jours >= RETENTION_CIBLE )) && lr_cible=$lr_n
    if [[ "$CHECK_ONLY" == "1" ]]; then
        (( lr_su )) && warn "$lr_nom : NE TOURNE PAS — logrotate refuse ($lr_err) ; --update ajoutera la directive « su » à $lr_f."
        (( lr_jours < RETENTION_CIBLE )) && warn "$lr_nom : ≈ $lr_jours jours seulement (rotation $lr_fr, rotate $lr_n) — --update passera à « rotate $lr_cible » (≈ $LOG_RETENTION_MONTHS mois)."
        (( lr_xz )) && warn "$lr_nom : compression gzip (ou autre) — --update passera à xz (.xz) ; les anciennes rotations .gz restent lisibles."
        continue
    fi
    mkdir -p "$LR_COPIES_DIR"
    [[ -e "$lr_copie" ]] || cp -p "$lr_f" "$lr_copie"
    lr_fait=()
    if (( lr_xz )); then
        if grep_q -E '^[[:space:]]*compress[[:space:]]*$' "$lr_f"; then
            sed -i -E "0,/^([[:space:]]*)compress[[:space:]]*\$/s//\1compress\n\1compresscmd \/usr\/bin\/xz\n\1uncompresscmd \/usr\/bin\/unxz\n\1compressext .xz/" "$lr_f"
        else
            sed -i -E "0,/\{[[:space:]]*\$/s//{\n    compress\n    compresscmd \/usr\/bin\/xz\n    uncompresscmd \/usr\/bin\/unxz\n    compressext .xz/" "$lr_f"
        fi
        lr_fait+=("compression xz (.xz)")
    fi
    if (( lr_cible != lr_n )); then
        sed -i -E "0,/^([[:space:]]*)rotate[[:space:]]+[0-9]+/s//\1rotate $lr_cible/" "$lr_f"
        lr_fait+=("« rotate $lr_n » → « rotate $lr_cible » (≈ $LOG_RETENTION_MONTHS mois)")
    fi
    if (( lr_su )); then
        # su <owner> <group> of the log itself (fallback: root adm, the Debian/Ubuntu usage for /var/log).
        lr_journal=$(awk '/^[[:space:]]*\// { print $1; exit }' "$lr_f")
        lr_proprio=""
        for lr_j in $lr_journal; do [[ -e "$lr_j" ]] && lr_proprio=$(stat -c '%U %G' "$lr_j" 2>/dev/null) && break; done
        lr_proprio=${lr_proprio:-root adm}
        sed -i -E "0,/\{[[:space:]]*$/s//{\n    su $lr_proprio/" "$lr_f"
        lr_fait+=("directive « su $lr_proprio » ajoutée (le journal ne tournait pas : $lr_err)")
    fi
    if (( lr_cible != lr_n )) && ! grep_q -E "^[[:space:]]*rotate[[:space:]]+$lr_cible\b" "$lr_f"; then
        warn "$lr_nom : aucune ligne « rotate » modifiable dans $lr_f — ajoutez « rotate $lr_cible » à la main."
    elif command -v logrotate >/dev/null 2>&1 && lr_err2=$(run logrotate -d "$lr_f" 2>&1 | grep -m1 -iE '^error:') && [[ -n "$lr_err2" ]]; then
        cp -p "$lr_copie" "$lr_f"
        fail "$lr_nom : $lr_f refusé par logrotate après modification ($lr_err2) — copie d'origine restaurée."
    else
        lr_msg=$(IFS=';'; echo "${lr_fait[*]}")
        pass "$lr_nom : ${lr_msg//;/ ; } dans $lr_f (copie : $lr_copie)"
    fi
done
# 2.105: the whole configuration, as logrotate reads it every night: a single error (a duplicate, a bad file of another
# package) stops the rotation of every log, and the check of one file alone does not show it.
if [[ "$LOGROTATE_DIR" == "/etc/logrotate.d" ]]; then LR_CONF="${NGINX_HARDENING_LOGROTATE_CONF:-/etc/logrotate.conf}"; else LR_CONF="${NGINX_HARDENING_LOGROTATE_CONF:-$(dirname "$LOGROTATE_DIR")/logrotate.conf}"; fi
if command -v logrotate >/dev/null 2>&1 && [[ -r "$LR_CONF" ]]; then
    lr_tout=$(run logrotate -d "$LR_CONF" 2>&1 | grep -iE '^error:' | head -3 | tr '\n' ';' || true)
    if [[ -n "$lr_tout" ]]; then
        warn "logrotate : la configuration complète ($LR_CONF) a des erreurs — les journaux concernés ne tournent pas : ${lr_tout%;}"
    else
        pass "logrotate : la configuration complète ($LR_CONF) est acceptée"
    fi
    # 2.106: repair what the copies of the earlier versions caused. While they were in logrotate.d, no log rotated: the
    # logs grew, and logrotate.service stays "failed" until its next night. Once the configuration is accepted, the rotation
    # that was missed is done now (a normal run, not --force: only the logs that are due), then the failed state is cleared.
    lr_unite_echec=0
    if command -v systemctl >/dev/null 2>&1 && systemctl is-failed --quiet logrotate.service 2>/dev/null; then lr_unite_echec=1; fi
    if [[ -z "$lr_tout" && "$CHECK_ONLY" != "1" ]] && (( LR_DEPLACEES > 0 || lr_unite_echec )); then
        LR_VARLOG="${NGINX_HARDENING_VARLOG:-/var/log}"
        lr_avant=$(du -sxk "$LR_VARLOG" 2>/dev/null | awk '{print $1}') || lr_avant=""
        if lr_sortie=$(run logrotate -v "$LR_CONF" 2>&1); then
            lr_tournes=$(grep -c 'log needs rotating' <<< "$lr_sortie" || true)
            lr_apres=$(du -sxk "$LR_VARLOG" 2>/dev/null | awk '{print $1}') || lr_apres=""
            lr_gain=""
            if [[ "$lr_avant" =~ ^[0-9]+$ && "$lr_apres" =~ ^[0-9]+$ ]] && (( lr_avant > lr_apres )); then
                lr_gain=" ; $(( (lr_avant - lr_apres) / 1024 )) Mo libérés dans $LR_VARLOG"
            fi
            if (( lr_unite_echec )); then systemctl reset-failed logrotate.service 2>/dev/null || true; fi
            pass "logrotate : rotation en retard rattrapée — ${lr_tournes:-0} journaux tournés$lr_gain (logrotate.service n'est plus en échec)"
        else
            lr_err3=$(grep -m1 -iE '^error:' <<< "$lr_sortie" || true)
            fail "logrotate : la rotation de rattrapage a échoué (${lr_err3:-code non nul}) — voir : logrotate -v $LR_CONF"
        fi
    fi
fi
# Journal systemd : celui de l'application si elle journalise dans un namespace isole (LogNamespace), sinon le general.
jr_ns=""
if [[ "$APP_NAME" == "odoo" ]]; then
    for jr_svc in $ODOO_CONF_UNITES ${DETECT_UNITS:-erplibre.service erplibre_erplibre.service odoo.service}; do
        if systemctl list-unit-files "$jr_svc" --no-legend 2>/dev/null | awk '{print $1}' | grep_q -xF "$jr_svc"; then
            jr_ns=$(systemctl show -p LogNamespace --value "$jr_svc" 2>/dev/null) || jr_ns=""
            break
        fi
    done
fi
JOURNALD_DIR="${NGINX_HARDENING_JOURNALD_DIR:-/etc/systemd}"
if [[ -n "$jr_ns" ]]; then
    jr_f="$JOURNALD_DIR/journald@$jr_ns.conf"; jr_unit="systemd-journald@$jr_ns"
else
    jr_f="$JOURNALD_DIR/journald.conf.d/90-nginx-hardening-retention.conf"; jr_unit="systemd-journald"
fi
# Value read into a variable: grep returns 2 if journald.conf is absent EVEN when it finds the line elsewhere -
# with pipefail, "grep ... | grep_q ." then concluded "no fixed duration" and ADDED a second line.
jr_actuel=$(grep -rhsE '^[[:space:]]*MaxRetentionSec=' "$JOURNALD_DIR/journald.conf" "$JOURNALD_DIR/journald.conf.d/" \
            ${jr_ns:+"$jr_f"} 2>/dev/null | tail -1 | tr -d '[:space:]') || true
if [[ -n "$jr_actuel" ]]; then
    if [[ "$RETENTION_EXPLICITE" != "1" || "$jr_actuel" == "MaxRetentionSec=${LOG_RETENTION_MONTHS}month" ]]; then
        pass "Journal systemd${jr_ns:+ (namespace $jr_ns)} : durée de conservation déjà fixée ($jr_actuel)"
    elif ! grep -qsE '^[[:space:]]*MaxRetentionSec=' "$jr_f"; then
        warn "Journal systemd : $jr_actuel est fixé hors de $jr_f — à remplacer à la main par MaxRetentionSec=${LOG_RETENTION_MONTHS}month."
    elif [[ "$CHECK_ONLY" == "1" ]]; then
        warn "Journal systemd${jr_ns:+ (namespace $jr_ns)} : $jr_actuel — --update passera à MaxRetentionSec=${LOG_RETENTION_MONTHS}month dans $jr_f."
    else
        journal_preparer "$jr_f" || warn "Journal : $jr_f non consigné (--revert-base ne le restaurera pas)."
        sed -i -E "s/^[[:space:]]*MaxRetentionSec=.*/MaxRetentionSec=${LOG_RETENTION_MONTHS}month/" "$jr_f"
        if systemctl restart "$jr_unit" >/dev/null 2>&1; then
            pass "Journal systemd${jr_ns:+ (namespace $jr_ns)} : $jr_actuel → MaxRetentionSec=${LOG_RETENTION_MONTHS}month dans $jr_f, $jr_unit redémarré."
        else
            warn "Journal systemd : MaxRetentionSec=${LOG_RETENTION_MONTHS}month écrit dans $jr_f, mais redémarrage de $jr_unit impossible — à faire à la main."
        fi
    fi
elif [[ "$CHECK_ONLY" == "1" ]]; then
    warn "Journal systemd${jr_ns:+ (namespace $jr_ns)} : aucune durée fixée (limité seulement par la taille) — --update ajoutera MaxRetentionSec=${LOG_RETENTION_MONTHS}month dans $jr_f."
else
    journal_preparer "$jr_f" || warn "Journal : $jr_f non consigné (--revert-base ne le restaurera pas)."
    mkdir -p "$(dirname "$jr_f")"
    if [[ -f "$jr_f" ]] && grep_q -E '^\[Journal\]' "$jr_f"; then
        sed -i -E "/^\\[Journal\\]/a MaxRetentionSec=${LOG_RETENTION_MONTHS}month" "$jr_f"
    else
        printf '# Ajouté par nginx-hardening.sh : conservation des journaux (%s mois au plus).\n[Journal]\nMaxRetentionSec=%smonth\n' \
            "$LOG_RETENTION_MONTHS" "$LOG_RETENTION_MONTHS" >> "$jr_f"
    fi
    if run systemctl restart "$jr_unit" >/dev/null 2>&1; then
        pass "Journal systemd${jr_ns:+ (namespace $jr_ns)} : MaxRetentionSec=${LOG_RETENTION_MONTHS}month ajouté dans $jr_f, $jr_unit redémarré."
    else
        warn "Journal systemd : MaxRetentionSec=${LOG_RETENTION_MONTHS}month ajouté dans $jr_f, mais redémarrage de $jr_unit impossible — à faire à la main."
    fi
fi
# 2.83: journal systemd PERSISTANT (gardé sur disque, dans /var/log/journal) : sans lui, la raison d'un arrêt d'Odoo (oom-kill, signal) disparaît au
# redémarrage du serveur ou du conteneur, et app-log-live.py ne peut plus la donner. Storage=auto (défaut) n'écrit sur disque que si /var/log/journal existe.
if [[ "$JOURNAL_PERSISTENT" == "1" && -z "$jr_ns" ]]; then
    jp_f="$JOURNALD_DIR/journald.conf.d/91-nginx-hardening-persistent.conf"
    jp_actuel=$(grep -rhsE '^[[:space:]]*Storage=' "$JOURNALD_DIR/journald.conf" "$JOURNALD_DIR/journald.conf.d/" 2>/dev/null | tail -1 | tr -d '[:space:]') || true
    jp_dir="${NGINX_HARDENING_JOURNAL_DIR:-/var/log/journal}"
    if [[ "$jp_actuel" == "Storage=persistent" || ( "$jp_actuel" != "Storage=volatile" && "$jp_actuel" != "Storage=none" && -d "$jp_dir" ) ]]; then
        pass "Journal systemd : persistant (${jp_actuel:-Storage=auto} et $jp_dir présent) — les raisons d'arrêt d'Odoo survivent à un redémarrage."
    elif [[ "$CHECK_ONLY" == "1" ]]; then
        warn "Journal systemd : non persistant (${jp_actuel:-Storage=auto} sans $jp_dir) — perdu à chaque redémarrage ; --update écrira Storage=persistent dans $jp_f."
    else
        journal_preparer "$jp_f" || warn "Journal : $jp_f non consigné (--revert-base ne le restaurera pas)."
        mkdir -p "$(dirname "$jp_f")" "$jp_dir"
        printf '%s\n' "# Ajouté par nginx-hardening.sh 2.83 : journal gardé sur disque (raisons des arrêts d'Odoo après un redémarrage)." "[Journal]" "Storage=persistent" > "$jp_f"
        if run systemctl restart systemd-journald >/dev/null 2>&1; then
            pass "Journal systemd : Storage=persistent écrit dans $jp_f, systemd-journald redémarré ($jp_dir)."
        else
            warn "Journal systemd : Storage=persistent écrit dans $jp_f, mais redémarrage de systemd-journald impossible — à faire à la main."
        fi
    fi
fi
echo

# nginx_plus_ancien_que FILE...: 0 if nginx runs with a configuration OLDER than one of these files (modified after the last load:
# it must be reloaded), 1 if the loaded configuration is up to date, 2 if it cannot be known (nginx stopped, ps absent). nginx does not say which
# configuration it loaded: at each reload it starts NEW worker processes, whose age (the youngest) is the age of the
# configuration. NGINX_HARDENING_WORKER_AGE (secondes) remplace cette mesure (essais).
nginx_plus_ancien_que() {
    local age_config="${NGINX_HARDENING_WORKER_AGE:-}" maitre f modif maintenant plus_recent=""
    if [[ -z "$age_config" ]]; then
        command -v ps >/dev/null 2>&1 || return 2
        maitre=$(head -n 1 "${NGINX_HARDENING_NGINX_PID:-/run/nginx.pid}" 2>/dev/null)
        [[ "$maitre" =~ ^[0-9]+$ ]] || return 2
        age_config=$(ps -o etimes= --ppid "$maitre" 2>/dev/null | tr -d ' ' | grep -E '^[0-9]+$' | sort -n | head -1)
    fi
    [[ "$age_config" =~ ^[0-9]+$ ]] || return 2
    maintenant=$(date +%s)
    for f in "$@"; do
        [[ -f "$f" ]] || continue
        modif=$(stat -c %Y "$f" 2>/dev/null) || continue
        (( maintenant - modif + 1 < age_config )) && plus_recent="$f"      # file modified AFTER the workers started (tolerance: 1 s)
    done
    [[ -n "$plus_recent" ]]
}

# --- 11b) Odoo log in FILE (logfile of its configuration): must be rotated (logrotate), otherwise it grows endlessly ---
if [[ "${ODOO_SPECIFIC_STEPS:-yes}" == "yes" && -n "$ODOO_LOGFILE" ]]; then
    echo "--- 11b) Journal d'Odoo en fichier ($ODOO_LOGFILE) ---"
    if [[ ! -e "$ODOO_LOGFILE" ]]; then
        warn "Le fichier $ODOO_LOGFILE (logfile de la configuration d'Odoo) n'existe pas encore — Odoo n'a pas démarré, ou le dossier n'est pas accessible en écriture."
    elif grep -rqsF -e "$ODOO_LOGFILE" -e "$(dirname "$ODOO_LOGFILE")/" /etc/logrotate.d /etc/logrotate.conf 2>/dev/null; then
        pass "Rotation : $ODOO_LOGFILE est couvert par logrotate."
    else
        if [[ "$CHECK_ONLY" == "1" ]]; then
            warn "Aucune règle logrotate ne mentionne $ODOO_LOGFILE : il grossira sans fin — --update crée $LOGROTATE_DIR/odoo (weekly, rotate N, compresscmd xz, copytruncate, missingok, notifempty)."
        else
            lr_odoo="$LOGROTATE_DIR/odoo"                              # 2.51: directory of NGINX_HARDENING_LOGROTATE_DIR (was hard-coded /etc/logrotate.d)
            [[ -e "$lr_odoo" ]] && lr_odoo="$LOGROTATE_DIR/odoo-nginx-hardening"       # an "odoo" file already exists (other content): never overwritten
            lr_su=""
            lr_odoo_n=$(( (RETENTION_CIBLE + 6) / 7 ))                  # weekly rotation: copies needed for the retention target (183 days -> 27)
            lr_proprio=$(stat -c '%U %G' "$ODOO_LOGFILE" 2>/dev/null) || lr_proprio=""
            [[ -n "$lr_proprio" && "$lr_proprio" != "root root" ]] && lr_su="    su $lr_proprio"$'\n'
            if printf '%s\n' "# Généré par nginx-hardening.sh : rotation du journal d'Odoo (logfile de sa configuration)." \
                    "$ODOO_LOGFILE {" "    weekly" "    rotate $lr_odoo_n" "    compress" "    compresscmd /usr/bin/xz" "    uncompresscmd /usr/bin/unxz" "    compressext .xz" "    delaycompress" "    copytruncate" "    missingok" "    notifempty" \
                    "${lr_su%$'\n'}" "}" | grep -v '^$' > "$lr_odoo" 2>/dev/null; then
                if lr_err3=$(run logrotate -d "$lr_odoo" 2>&1 | grep -m1 -iE '^error:') && [[ -n "$lr_err3" ]]; then
                    warn "$lr_odoo créé mais logrotate -d signale : $lr_err3"
                else
                    pass "$lr_odoo créé : $ODOO_LOGFILE tourné chaque semaine, $lr_odoo_n copies compressées en xz conservées (≈ $LOG_RETENTION_MONTHS mois)."
                fi
            else
                warn "Impossible de créer $lr_odoo — à faire à la main (weekly, rotate N, compresscmd xz, copytruncate, missingok, notifempty)."
            fi
        fi
    fi
    echo "  Note : app-log-live.py lit ce fichier ; app-log-check.py et web-monitor.py ne lisent que le journal systemd d'Odoo (ils ne verront pas ses lignes)."
    echo
fi

# --- 12) Team addresses in nginx (files GENERATED from apps/team-ips.list) ---
# A single list to maintain: the $is_trusted_ip table and the allow lists include team-ips-geo.conf and
# team-ips-allow.conf. Atomic write (temporary file in the same directory, then mv), nginx -t BEFORE any
# reload; on refusal, the old version is restored and nginx is not reloaded.
echo "--- 12) Listes d'adresses : liste blanche et lieux (/etc/default/nginx-tools-*.conf) → nginx ---"
migrer_listes
dns_cron_installer
temporaires_verifier
listes_resume >&2
if [[ "$APP_NAME" != "odoo" ]]; then
    sans_objet "fichiers team-ips-*.conf de la configuration nginx-odoo (les listes restent lues par les outils)"
elif [[ -z "$(listes_fichier_blanche)" ]]; then
    # nginx REFUSES a wildcard include without any matching file ([emerg] open() ... No such file):
    # so we make sure both files exist (at least empty, as a comment) even without a white list.
    snip="${NGINX_HARDENING_SNIPPETS_DIR:-/etc/nginx/snippets}"
    if [[ "$CHECK_ONLY" != "1" ]]; then
        for eq_type in geo allow; do
            if [[ ! -e "$snip/team-ips-$eq_type.conf" ]]; then
                mkdir -p "$snip" && printf '%s\n' "# vide — liste blanche introuvable (nginx refuse un include sans fichier)" > "$snip/team-ips-$eq_type.conf" && chmod 644 "$snip/team-ips-$eq_type.conf" \
                    && echo "        $snip/team-ips-$eq_type.conf créé (vide) pour que nginx -t réussisse."
            fi
        done
    fi
    warn "Liste blanche introuvable : aucune adresse n'est générée dans team-ips-*.conf (la gestion des bases de DEV et tout LAB resteraient fermés à tous) — remplir /etc/default/nginx-tools-white-list.conf puis relancer --update."
else
    snip="${NGINX_HARDENING_SNIPPETS_DIR:-/etc/nginx/snippets}"
    generer_equipe geo >/dev/null
    if [[ -n "$EQUIPE_INVALIDES" ]]; then
        fail "liste blanche : entrées invalides —${EQUIPE_INVALIDES%;} — rien n'est écrit dans nginx tant qu'elles ne sont pas corrigées."
    else
        eq_change=0; declare -A eq_ancien=()
        for eq_type in geo allow; do
            eq_dst="$snip/team-ips-$eq_type.conf"
            eq_nouveau=$(generer_equipe "$eq_type")
            if [[ -f "$eq_dst" ]] && [[ "$(cat "$eq_dst")" == "$eq_nouveau" ]]; then
                pass "$eq_dst à jour ($(grep -c '^[^#]' "$eq_dst") adresses)."
            elif [[ "$CHECK_ONLY" == "1" ]]; then
                warn "$eq_dst $([[ -f "$eq_dst" ]] && echo "différent de la liste blanche" || echo "absent") — --update le régénérera."
            else
                [[ -f "$eq_dst" ]] && eq_ancien[$eq_type]=$(cat "$eq_dst")
                mkdir -p "$snip"
                eq_tmp=$(mktemp "$snip/.team-ips-$eq_type.XXXXXX")
                printf '%s\n' "$eq_nouveau" > "$eq_tmp" && chmod 644 "$eq_tmp" && mv -f "$eq_tmp" "$eq_dst"
                eq_change=1
            fi
        done
        if (( eq_change )); then
            fragments_generes_assurer || true        # shared-ips-geo.conf (step 12b) must exist BEFORE this nginx -t, otherwise team addresses would be restored for nothing
            if eq_erreur=$(run nginx -t 2>&1); then
                if nginx_appliquer; then
                    pass "Adresses de l'équipe régénérées depuis la liste blanche ; nginx -t réussi, nginx $NGINX_APPLIQUE."
                else
                    warn "Adresses de l'équipe régénérées et nginx -t réussi, mais nginx n'a pas pu être $NGINX_APPLIQUE — systemctl status nginx --no-pager ; journalctl -u nginx -n 30 --no-pager."
                fi
            else
                for eq_type in geo allow; do
                    # Never rm: a wildcard include without file makes nginx -t fail. Without an old version: valid empty file.
                    if [[ -n "${eq_ancien[$eq_type]+x}" ]]; then printf '%s\n' "${eq_ancien[$eq_type]}" > "$snip/team-ips-$eq_type.conf"
                    else printf '%s\n' "# vide — restauré après refus de nginx -t" > "$snip/team-ips-$eq_type.conf"; fi
                done
                fail "nginx -t refuse la configuration avec les adresses régénérées — ancienne version restaurée, nginx NON rechargé (nginx -t pour le détail)."
                # nginx's own message, then the proof: does nginx -t ALSO refuse the previous version? Then the addresses are not to blame: the configuration was already invalid.
                printf '%s\n' "$eq_erreur" | head -8 | sed 's/^/        nginx -t : /'
                echo "        Fichiers présents (dossier $snip) :"
                { ls -ld "$snip" "$snip"/team-ips-* 2>&1 || true; } | sed 's/^/          /'
                if ! eq_avant=$(run nginx -t 2>&1); then
                    echo "        nginx -t refuse AUSSI la version d'avant : la configuration nginx est DÉJÀ invalide, indépendamment des adresses de l'équipe."
                    echo "        Corriger d'abord la cause ci-dessus (souvent un fichier de nginx-odoo-config.zip déployé à moitié : include ou variable absente)."
                    [[ "$eq_avant" != "$eq_erreur" ]] && printf '%s\n' "$eq_avant" | head -8 | sed 's/^/        nginx -t (version d'"'"'avant) : /'
                fi
            fi
        fi
        if (( ! eq_change )); then
            # Files already up to date, but has nginx LOADED them? (real case: address added, file regenerated, nginx never reloaded -> 403 for the new address)
            nginx_plus_ancien_que "$snip/team-ips-geo.conf" "$snip/team-ips-allow.conf" && eq_a_charger=1 || eq_a_charger=0
            if (( eq_a_charger )); then
                if [[ "$CHECK_ONLY" == "1" ]]; then
                    warn "Les fichiers team-ips-*.conf sont plus récents que la configuration chargée par nginx : les adresses récentes sont refusées (403) tant que nginx n'est pas rechargé — --update le recharge (ou systemctl reload nginx)."
                elif eq_erreur=$(run nginx -t 2>&1); then
                    if nginx_appliquer; then
                        pass "nginx $NGINX_APPLIQUE : team-ips-*.conf étaient plus récents que la configuration chargée."
                    else
                        warn "team-ips-*.conf plus récents que la configuration chargée, nginx -t réussi, mais nginx n'a pas pu être $NGINX_APPLIQUE — systemctl status nginx --no-pager ; journalctl -u nginx -n 30 --no-pager."
                    fi
                else
                    fail "team-ips-*.conf plus récents que la configuration chargée, mais nginx -t refuse la configuration — nginx NON rechargé."
                    printf '%s\n' "$eq_erreur" | head -8 | sed 's/^/        nginx -t : /'
                fi
            fi
        fi
        if command -v nginx >/dev/null 2>&1 && ! run nginx -T 2>/dev/null | grep_q 'team-ips-allow'; then
            warn "La configuration nginx active n'inclut pas encore team-ips-*.conf — déployer nginx-odoo-config.zip (odoo-global.conf, env-*.conf)."
        fi
    fi
fi
# --- 12b) Shared networks (places [shared]) -> shared-ips-geo.conf: wider rate limits for a room behind ONE address ---
if [[ "$APP_NAME" == "odoo" ]]; then
    snip="${NGINX_HARDENING_SNIPPETS_DIR:-/etc/nginx/snippets}"
    part_dst="$snip/shared-ips-geo.conf"
    part_nouveau=$(generer_partages)
    part_n=$(printf '%s\n' "$part_nouveau" | grep -c '^[^#]' || true)
    if [[ -f "$part_dst" ]] && [[ "$(cat "$part_dst")" == "$part_nouveau" ]]; then
        pass "$part_dst à jour ($part_n réseau(x) partagés)."
    elif [[ "$CHECK_ONLY" == "1" ]]; then
        warn "$part_dst $([[ -f "$part_dst" ]] && echo "différent des lieux [partagée]" || echo "absent") — --update le régénérera (nginx refuse l'include de odoo-global.conf sans ce fichier)."
    else
        part_ancien=""; [[ -f "$part_dst" ]] && part_ancien=$(cat "$part_dst")
        mkdir -p "$snip"
        part_tmp=$(mktemp "$snip/.shared-ips-geo.XXXXXX")
        printf '%s\n' "$part_nouveau" > "$part_tmp" && chmod 644 "$part_tmp" && mv -f "$part_tmp" "$part_dst"
        if part_erreur=$(run nginx -t 2>&1); then
            if nginx_appliquer; then
                pass "Réseaux partagés régénérés ($part_n) dans $part_dst ; nginx -t réussi, nginx $NGINX_APPLIQUE."
            else
                warn "Réseaux partagés régénérés ($part_n) et nginx -t réussi, mais nginx n'a pas pu être $NGINX_APPLIQUE — systemctl status nginx --no-pager ; journalctl -u nginx -n 30 --no-pager."
            fi
        else
            if [[ -n "$part_ancien" ]]; then printf '%s\n' "$part_ancien" > "$part_dst"; else printf '%s\n' "# vide — restauré après refus de nginx -t" > "$part_dst"; fi
            fail "nginx -t refuse la configuration avec les réseaux partagés régénérés — ancienne version restaurée, nginx NON rechargé."
            printf '%s\n' "$part_erreur" | head -8 | sed 's/^/        nginx -t : /'
        fi
    fi
fi
# --- 12b2) CDN detection (2.172): which CDN answers for the site (headers of a public request). Information and recommendation only:
# nothing is changed here, the choice stays with --cdn.
# cdn_detecte_site: prints cloudflare or akamai when the response headers show it; nothing otherwise.
cdn_detecte_site() {
    local dom h
    dom=$(nginx -T 2>/dev/null | sed -n 's/^[[:space:]]*server_name[[:space:]]\{1,\}\([^;_*~ ][^; ]*\).*/\1/p' | head -1)
    [[ -n "$dom" ]] || return 0
    h=$(curl -sI --max-time 10 "https://$dom/" 2>/dev/null | tr '[:upper:]' '[:lower:]') || return 0
    if grep -qE '^cf-ray:|^server: cloudflare' <<<"$h"; then echo cloudflare
    elif grep -qE '^x-akamai|^server: akamaighost' <<<"$h"; then echo akamai
    fi
    return 0
}
cdn_det=$(cdn_detecte_site) || cdn_det=""
if [[ -n "$cdn_det" && "$cdn_det" != "$CDN" ]]; then
    warn "CDN détecté devant le site : $cdn_det, mais --cdn est « $CDN ». Pour l'adresse réelle des visiteurs : nginx-hardening.sh --update --cdn $cdn_det (aucun changement appliqué sans cette option)."
elif [[ -z "$cdn_det" && "$CDN" != "none" ]]; then
    warn "Aucun CDN détecté devant le site, mais --cdn est « $CDN » : vérifier ce réglage."
elif [[ -z "$cdn_det" ]]; then
    pass "Aucun CDN détecté devant le site : --cdn $CDN est cohérent."
fi
# --- 12c) CDN (--cdn) -> cdn-realip.conf: the visitor's address behind Cloudflare (set_real_ip_from + CF-Connecting-IP) ---
if [[ "$APP_NAME" == "odoo" ]]; then
    snip="${NGINX_HARDENING_SNIPPETS_DIR:-/etc/nginx/snippets}"
    cdn_dst="$snip/cdn-realip.conf"
    if [[ "$CDN" != "none" && "$CDN" != "cloudflare" && "$CDN" != "akamai" ]]; then
        fail "--cdn « $CDN » inconnu (valeurs : none, cloudflare, akamai) — cdn-realip.conf n'est pas modifié."
    elif [[ "$CDN" == "akamai" ]] && ! grep -qv '^[[:space:]]*\(#\|$\)' "$SCRIPT_DIR/nginx/cdn/akamai-ips.txt" 2>/dev/null; then
        fail "--cdn akamai : nginx/cdn/akamai-ips.txt ne contient aucune plage : saisir d'abord la liste officielle d'Akamai ; cdn-realip.conf n'est pas modifié."
    else
        cdn_nouveau=$(generer_cdn)
        cdn_n=$(printf '%s\n' "$cdn_nouveau" | grep -c 'set_real_ip_from' || true)
        if [[ -f "$cdn_dst" ]] && [[ "$(cat "$cdn_dst")" == "$cdn_nouveau" ]]; then
            pass "$cdn_dst à jour (--cdn $CDN, $cdn_n plage(s) de confiance)."
        elif [[ "$CHECK_ONLY" == "1" ]]; then
            warn "$cdn_dst $([[ -f "$cdn_dst" ]] && echo "différent de --cdn $CDN" || echo "absent") — --update le régénérera."
        else
            cdn_ancien=""; [[ -f "$cdn_dst" ]] && cdn_ancien=$(cat "$cdn_dst")
            mkdir -p "$snip"
            cdn_tmp=$(mktemp "$snip/.cdn-realip.XXXXXX")
            printf '%s\n' "$cdn_nouveau" > "$cdn_tmp" && chmod 644 "$cdn_tmp" && mv -f "$cdn_tmp" "$cdn_dst"
            if cdn_erreur=$(run nginx -t 2>&1); then
                if nginx_appliquer; then
                    pass "CDN « $CDN » appliqué ($cdn_n plage(s)) dans $cdn_dst ; nginx -t réussi, nginx $NGINX_APPLIQUE."
                else
                    warn "CDN « $CDN » écrit et nginx -t réussi, mais nginx n'a pas pu être $NGINX_APPLIQUE — systemctl status nginx --no-pager ; journalctl -u nginx -n 30 --no-pager."
                fi
            else
                if [[ -n "$cdn_ancien" ]]; then printf '%s\n' "$cdn_ancien" > "$cdn_dst"; else printf '%s\n' "# vide — restauré après refus de nginx -t" > "$cdn_dst"; fi
                fail "nginx -t refuse la configuration avec --cdn $CDN — ancienne version restaurée, nginx NON rechargé."
                printf '%s\n' "$cdn_erreur" | head -8 | sed 's/^/        nginx -t : /'
            fi
        fi
    fi
fi
echo

# uri_noms_testables: the public names declared in "nginx -T" (same rules as the HSTS step: no comments, no "_", no regex, no wildcard).
uri_noms_testables() {
    local dump
    dump=$(run nginx -T 2>/dev/null) || dump=""
    printf '%s\n' "$dump" | awk '
        { line = $0; c = index(line, "#"); if (c > 0) line = substr(line, 1, c - 1)
          while ((p = index(line, "server_name")) > 0) {
              before = (p > 1) ? substr(line, p - 1, 1) : " "
              line = substr(line, p + 11)
              if (before !~ /[[:space:];{]/ || line !~ /^[[:space:]]/) continue
              e = index(line, ";"); part = (e > 0) ? substr(line, 1, e - 1) : line
              n = split(part, names, /[[:space:]]+/)
              for (i = 1; i <= n; i++) if (names[i] != "" && names[i] != "_" && names[i] !~ /^~/ && names[i] !~ /\*/) print names[i]
          } }' | sort -u
}

# uri_verifier "/shop /blog": asks nginx itself, for EVERY public name and both "/chemin" and "/es/chemin", that the path answers 404.
# Read-only (GET). Returns 1 if one test does not answer 404: the rule is then not applied by the server block that answers.
uri_verifier() {
    local chemins="$1" noms nom chemin prefixe code total=0 echec=0
    noms=$(uri_noms_testables)
    if [[ -z "$noms" ]]; then
        warn "URI : aucun nom public testable dans nginx -T : vérification impossible."
        return 0
    fi
    for chemin in $chemins; do
        for prefixe in "" "/es"; do
            while IFS= read -r nom; do
                [[ -z "$nom" ]] && continue
                total=$((total+1))
                code=$(run curl -sk -o /dev/null -m 8 -w '%{http_code}' --resolve "$nom:443:127.0.0.1" "https://$nom$prefixe$chemin" 2>/dev/null) || code="000"
                if [[ "$code" != "404" ]]; then
                    echec=$((echec+1))
                    echo "        $nom$prefixe$chemin : HTTP $code (attendu 404)"
                fi
            done <<< "$noms"
        done
    done
    if (( echec == 0 )); then
        pass "URI refusées : $total tests sur les noms publics — toutes répondent 404 (chemins : $chemins)."
        return 0
    fi
    fail "URI refusées : $echec tests sur $total ne répondent pas 404 : le bloc server qui répond à ces noms n'applique pas la règle. Voir : nginx -T 2>/dev/null | grep -n uri-desactivees"
    return 1
}

# --- 12d) URI refusées (--disable-uri / --enable-uri) -> uri-desactivees.conf, inclus au début de securite-commune.conf ---
# La liste vit DANS le fichier (lignes « # uri : CHEMIN ») : un --update sans option la conserve.
# Une requête vers ce chemin (toutes langues : /shop, /es/shop, /en_CA/shop...) reçoit 404 avant le site.
# Changement de liste = confirmation (o/N) ; sans terminal, rien n'est modifié sauf avec --yes.
if [[ "$APP_NAME" == "odoo" ]]; then
    snip="${NGINX_HARDENING_SNIPPETS_DIR:-/etc/nginx/snippets}"
    uri_dst="$snip/uri-desactivees.conf"
    declare -A uri_liste=()
    if [[ -f "$uri_dst" ]]; then
        while IFS= read -r ligne; do
            [[ "$ligne" == "# uri : "* ]] && uri_liste["${ligne#"# uri : "}"]=1
        done < "$uri_dst"
    fi
    uri_actuelles=$(printf '%s\n' "${!uri_liste[@]}" | sort | paste -sd ' ' -)
    if (( ${#DISABLE_URI_LIST[@]} > 0 )); then
        for u in "${DISABLE_URI_LIST[@]}"; do uri_liste["$u"]=1; done
    fi
    if (( ${#ENABLE_URI_LIST[@]} > 0 )); then
        for u in "${ENABLE_URI_LIST[@]}"; do unset "uri_liste[$u]"; done
    fi
    uri_nouveau="# Généré par nginx-hardening.sh (--disable-uri / --enable-uri) : ne pas éditer à la main."$'\n'
    if (( ${#uri_liste[@]} == 0 )); then
        uri_nouveau+="# Aucune URI refusée."$'\n'
    else
        mapfile -t uri_triees < <(printf '%s\n' "${!uri_liste[@]}" | sort)
        for u in "${uri_triees[@]}"; do uri_nouveau+="# uri : $u"$'\n'; done
        for u in "${uri_triees[@]}"; do
            motif="^(/[A-Za-z0-9_-]+)?${u//./\\.}(/|\$)"
            uri_nouveau+="location ~ $motif { return 404; }"$'\n'
        done
    fi
    uri_futures=$(printf '%s\n' "${!uri_liste[@]}" | sort | paste -sd ' ' -)
    uri_n=${#uri_liste[@]}
    echo "  URI refusées actuellement : ${uri_actuelles:-aucune}"
    uri_actif=0
    if [[ "$uri_futures" == "$uri_actuelles" ]]; then
        # 2.69 : liste inchangée : aucune question, aucune écriture. Le fichier est créé vide par fragments_generes_assurer (étape 0f).
        pass "URI refusées inchangées (${uri_futures:-aucune}) ; $uri_dst ne demande aucune modification."
        uri_actif=1
    elif [[ -f "$uri_dst" ]] && [[ "$(cat "$uri_dst")" == "$uri_nouveau" ]]; then
        pass "$uri_dst à jour ($uri_n URI refusées : ${uri_futures:-aucune})."
        uri_actif=1
    elif [[ "$CHECK_ONLY" == "1" ]]; then
        warn "URI refusées : ${uri_actuelles:-aucune} → ${uri_futures:-aucune} — --update appliquera ce changement après confirmation."
    else
        uri_ok=0
        if [[ "$ROLLBACK_YES" == "1" ]]; then
            uri_ok=1
        elif [[ -t 0 ]]; then
            tty_ligne; read -e -r -p "  Refuser (404) : ${uri_futures:-aucune} (actuellement : ${uri_actuelles:-aucune}) ? [o/N] " uri_rep || uri_rep=""
            [[ "$uri_rep" =~ ^[oOyY] ]] && uri_ok=1
        else
            warn "Pas de terminal : URI refusées inchangées (${uri_actuelles:-aucune}). Ajouter --yes pour confirmer sans question."
        fi
        if (( uri_ok )); then
            uri_ancien=""; [[ -f "$uri_dst" ]] && uri_ancien=$(cat "$uri_dst")
            mkdir -p "$snip"
            uri_tmp=$(mktemp "$snip/.uri-desactivees.XXXXXX")
            printf '%s' "$uri_nouveau" > "$uri_tmp" && chmod 644 "$uri_tmp" && mv -f "$uri_tmp" "$uri_dst"
            if uri_erreur=$(run nginx -t 2>&1); then
                if nginx_appliquer; then
                    pass "URI refusées ($uri_n : ${uri_futures:-aucune}) dans $uri_dst ; nginx -t réussi, nginx $NGINX_APPLIQUE."
                    uri_actif=1
                else
                    warn "URI refusées ($uri_n) et nginx -t réussi, mais nginx n'a pas pu être $NGINX_APPLIQUE — systemctl status nginx --no-pager ; journalctl -u nginx -n 30 --no-pager."
                fi
            else
                if [[ -n "$uri_ancien" ]]; then printf '%s\n' "$uri_ancien" > "$uri_dst"; else printf '%s\n' "# vide — restauré après refus de nginx -t" > "$uri_dst"; fi
                fail "nginx -t refuse la configuration avec les URI refusées — ancienne version restaurée, nginx NON rechargé."
                printf '%s\n' "$uri_erreur" | head -8 | sed 's/^/        nginx -t : /'
            fi
        else
            warn "URI refusées non modifiées (${uri_actuelles:-aucune})."
        fi
    fi
    # Verification réelle (--update) : nginx doit répondre 404 sur chaque nom public, pas seulement avoir accepté le fichier.
    if [[ "$CHECK_ONLY" == "0" && "${uri_actif:-0}" == "1" && "$uri_n" -gt 0 ]]; then
        uri_verifier "$uri_futures" || true
    fi
fi
echo

# --- 12e) Exemptions du 403 par User-Agent (2.103) -> bot-exempt-geo.conf ($is_bot_exempt de odoo-global.conf) --------------------
# Liste /etc/default/nginx-tools-bot-exempt.conf (proposée et remplie par nginx-log-audit.sh --verify-bots, après confirmation, 30 jours) : des PERSONNES
# dont le User-Agent ressemble à un robot. Même méthode que les adresses de l'équipe : écriture atomique, nginx -t AVANT tout rechargement, ancienne
# version restaurée sur refus.
echo "--- 12e) Exemptions du refus par User-Agent (/etc/default/nginx-tools-bot-exempt.conf) → nginx ---"
if [[ "$APP_NAME" != "odoo" ]]; then
    sans_objet "bot-exempt-geo.conf (configuration nginx-odoo)"
elif ! declare -F listes_exemptions >/dev/null; then
    warn "apps/_listes.sh absent ou ancien : exemptions du refus par User-Agent non traitées."
else
    snip="${NGINX_HARDENING_SNIPPETS_DIR:-/etc/nginx/snippets}"
    ex_dst="$snip/bot-exempt-geo.conf"
    generer_exemptions >/dev/null             # in this shell: EXEMPTIONS_INVALIDES (lost inside $(...))
    ex_nouveau=$(generer_exemptions)
    ex_n=$(printf '%s\n' "$ex_nouveau" | grep -c '^[^#]' || true)
    if [[ -n "$EXEMPTIONS_INVALIDES" ]]; then
        fail "exemptions du refus par User-Agent : entrées invalides —${EXEMPTIONS_INVALIDES%;} — rien n'est écrit tant qu'elles ne sont pas corrigées."
    elif [[ -f "$ex_dst" ]] && [[ "$(cat "$ex_dst")" == "$ex_nouveau" ]]; then
        pass "$ex_dst à jour ($ex_n adresse(s) exemptée(s) du refus par User-Agent)."
    elif [[ "$CHECK_ONLY" == "1" ]]; then
        warn "$ex_dst $([[ -f "$ex_dst" ]] && echo "différent de la liste des exemptions" || echo "absent") — --update le régénérera."
    else
        ex_ancien=""; ex_avait=0
        if [[ -f "$ex_dst" ]]; then ex_ancien=$(cat "$ex_dst"); ex_avait=1; fi
        mkdir -p "$snip"
        ex_tmp=$(mktemp "$snip/.bot-exempt-geo.XXXXXX")
        printf '%s\n' "$ex_nouveau" > "$ex_tmp" && chmod 644 "$ex_tmp" && mv -f "$ex_tmp" "$ex_dst"
        fragments_generes_assurer || true
        if ex_erreur=$(run nginx -t 2>&1); then
            if nginx_appliquer; then pass "Exemptions du refus par User-Agent régénérées ($ex_n adresse(s)) ; nginx -t réussi, nginx $NGINX_APPLIQUE."
            else warn "Exemptions régénérées et nginx -t réussi, mais nginx n'a pas pu être $NGINX_APPLIQUE — systemctl status nginx --no-pager."; fi
        else
            if (( ex_avait )); then printf '%s\n' "$ex_ancien" > "$ex_dst"; else printf '%s\n' "# vide — restauré après refus de nginx -t" > "$ex_dst"; fi
            fail "nginx -t refuse la configuration avec les exemptions régénérées — ancienne version restaurée, nginx NON rechargé."
            printf '%s\n' "$ex_erreur" | head -6 | sed 's/^/        nginx -t : /'
        fi
    fi
    if command -v nginx >/dev/null 2>&1 && [[ -n "$ex_n" && "$ex_n" != 0 ]] && ! run nginx -T 2>/dev/null | grep_q 'bot-exempt-geo'; then
        warn "La configuration nginx active n'inclut pas encore bot-exempt-geo.conf ($ex_n adresse(s) en attente) — --update installe odoo-global.conf (étape 0f)."
    fi
fi
echo

# --- 12 bis) Règle de traversée dans la requête : vérifiée UNE fois à chaque --update (2.94) ----------------------------
# Removed from the hourly run of app-health-check.py (web-monitor.py): this probe asks for a 404 on purpose, so it is only meaningful
# right after the rule was installed. --check does not send it (it changes nothing and makes no request).
echo "--- 12 bis) Règle de traversée dans la requête (une fois, à chaque --update) ---"
if [[ "$CHECK_ONLY" == "0" && -r "$SCRIPT_DIR/app-health-check.py" ]]; then
    trav_ligne=$(NGINX_TOOLS_LANG=fr timeout --foreground 60 python3 "$SCRIPT_DIR/app-health-check.py" --target local --traversal-only 2>/dev/null | grep -E '^\[(OK|FAIL)\]' | head -1) || trav_ligne=""
    case "$trav_ligne" in
        "[OK] "*)   pass "${trav_ligne#\[OK\] }" ;;
        "[FAIL] "*) fail "${trav_ligne#\[FAIL\] } — vérifier que les règles de securite-commune.conf sont incluses (nginx -T | grep -n include)." ;;
        *)          warn "vérification de la traversée impossible : app-health-check.py --traversal-only n'a produit aucun résultat reconnu." ;;
    esac
fi
echo

# --- 12 ter) Rapports attack-daily-report : Odoo doit pouvoir les lire ---------------------------------------------------
# 2.171: the reports of attack-daily-report.py (HTML_DIR, default /var/lib/attack-daily-report, and its subfolder hourly) belong to root with
# the group of the account of Odoo: the folder is 750, the reports 640. Without that, Settings > RLQ > Attack report shows "cannot read".
# Checked at every run; corrected only with --update. ATTACK_HTML_DIR and ATTACK_ODOO_GROUP replace the default folder and group (tests).
attack_droits_rapports() {
    local dossier_racine="${ATTACK_HTML_DIR:-/var/lib/attack-daily-report}" groupe="" compte="odoo" dossier fichier voulu
    local ko=0 corrige=0 mauvais
    if [[ -n "${ATTACK_ODOO_GROUP:-}" ]]; then
        groupe="$ATTACK_ODOO_GROUP"
    else
        groupe=$(grep -E '^ODOO_HTML_GROUP=' /etc/default/attack-daily-report.conf 2>/dev/null | tail -1 | cut -d= -f2- | tr -d '"' || true)
        if [[ -z "$groupe" ]]; then
            # 2.174: the unit of Odoo is ODOO_SERVICE, or the unit whose WorkingDirectory is the folder of ODOO_CONF (ERPLibre: erplibre.service).
            local service="${ODOO_SERVICE:-}"
            if [[ -z "$service" && -n "${ODOO_CONF:-}" ]]; then
                service=$(for f in /etc/systemd/system/*.service; do
                    [[ -f "$f" ]] || continue
                    if [[ "$(grep -m1 '^WorkingDirectory=' "$f" | cut -d= -f2- | sed 's:/*$::')" == "$(dirname "$ODOO_CONF")" ]]; then
                        basename "$f"; break
                    fi
                done)
            fi
            [[ -n "$service" ]] && compte=$(systemctl show -p User --value "$service" 2>/dev/null || true)
            groupe=$(id -gn "${compte:-odoo}" 2>/dev/null || true)
        fi
    fi
    if [[ -z "$groupe" ]]; then
        warn "groupe d'Odoo introuvable : indiquer ODOO_HTML_GROUP dans /etc/default/attack-daily-report.conf (les rapports ne peuvent pas être lus par Odoo)."
        return
    fi
    if [[ ! -d "$dossier_racine" ]]; then
        echo "  [INFO] $dossier_racine absent : aucun rapport d'attack-daily-report à vérifier (--enable-daily ou --html-odoo)."
        return
    fi
    for dossier in "$dossier_racine" "$dossier_racine/hourly"; do
        [[ -d "$dossier" ]] || continue
        mauvais=$(stat -c '%U:%G %a' "$dossier")
        if [[ "$mauvais" == "root:$groupe 750" ]]; then
            pass "$dossier : root:$groupe 750 (Odoo peut le lire)."
        elif [[ "$CHECK_ONLY" == "1" ]]; then
            warn "$dossier : $mauvais ; Odoo ne peut pas le lire. --update le règle (root:$groupe 750)."
            ko=1
        else
            if chown root:"$groupe" "$dossier" && chmod 750 "$dossier"; then
                pass "$dossier : réglé en root:$groupe 750."; corrige=$((corrige+1))
            else
                fail "$dossier : chown/chmod en échec."; ko=1
            fi
        fi
        while IFS= read -r fichier; do
            [[ -n "$fichier" ]] || continue
            mauvais=$(stat -c '%U:%G %a' "$fichier")
            [[ "$mauvais" == "root:$groupe 640" ]] && continue
            if [[ "$CHECK_ONLY" == "1" ]]; then
                warn "$fichier : $mauvais ; Odoo ne peut pas le lire. --update le règle (root:$groupe 640)."
                ko=1
            else
                if chown root:"$groupe" "$fichier" && chmod 640 "$fichier"; then
                    corrige=$((corrige+1))
                else
                    fail "$fichier : chown/chmod en échec."; ko=1
                fi
            fi
        done < <(find "$dossier" -maxdepth 1 -type f -name '*.html' 2>/dev/null | sort)
    done
    if [[ "$CHECK_ONLY" != "1" && "$corrige" -gt 0 && "$ko" -eq 0 ]]; then
        pass "$corrige élément(s) de rapport attack-daily-report réglé(s) pour le groupe $groupe (Odoo peut les lire)."
    fi
}
if [[ -d "${ATTACK_HTML_DIR:-/var/lib/attack-daily-report}" ]] || [[ "$CHECK_ONLY" == "1" ]]; then
    echo "--- 12 ter) Rapports attack-daily-report : lisibles par Odoo (dossier et fichiers, groupe d'Odoo) ---"
    attack_droits_rapports
    echo
fi

# --- 13) Courriel des alertes : relais SMTP et DNS (MX, SPF, DMARC, DKIM) ---------------------------------------------
# Delegated to app-health-check.py --check-email-dns (same configuration as sending alerts): each line
# [OK]/[ATTN]/[FAIL] is counted here; the detail lines (DNS records to add) are displayed as they are.
# Diagnostic only: nothing is changed (DNS is set at the domain provider). Guide: doc/email-setup.md.
echo "--- 13) Courriel des alertes (relais SMTP, MX, SPF, DMARC, DKIM) ---"
if [[ ! -r "$SCRIPT_DIR/app-health-check.py" ]]; then
    warn "app-health-check.py introuvable à côté de ce script — vérification du courriel impossible."
else
    courriel_n=0; courriel_brut=""
    while IFS= read -r ligne_courriel; do
        case "$ligne_courriel" in
            "[OK] "*)   pass "${ligne_courriel#\[OK\] }"; courriel_n=$((courriel_n + 1)) ;;
            "[ATTN] "*) warn "${ligne_courriel#\[ATTN\] }"; courriel_n=$((courriel_n + 1)) ;;
            "[FAIL] "*) fail "${ligne_courriel#\[FAIL\] }"; courriel_n=$((courriel_n + 1)) ;;
            "       "*) echo "  $ligne_courriel" ;;                         # detail: DNS record to add
            *)          courriel_brut="${courriel_brut:-$ligne_courriel}" ;;
        esac
    done < <(NGINX_TOOLS_LANG=fr timeout --foreground 120 python3 "$SCRIPT_DIR/app-health-check.py" --check-email-dns 2>&1 || true)
    # No recognized result (program too old, error): never "all is in order" without verification.
    if (( courriel_n == 0 )); then
        warn "vérification du courriel impossible : app-health-check.py n'a produit aucun résultat reconnu${courriel_brut:+ (« ${courriel_brut:0:140} »)}."
    fi
    echo "  Envoi réel d'un courriel de test : $SCRIPT_DIR/app-health-check.py --test-email"
fi
echo

# --- 14) Pays des adresses IP : base locale (geoip-bin) ------------------------------------------------------------
# RECOMMENDED for all servers, not optional: without it, app-log-live.py looks up the country of EACH address on the Internet (rdap.org) -
# slow (one request per address) and dependent on an external service. With it: local reading, instant, without sending anything.
echo "--- 14) Pays des adresses IP : geoip-bin (base locale) ---"
if command -v geoiplookup >/dev/null 2>&1; then
    if geoiplookup 8.8.8.8 2>/dev/null | grep -qE 'Country Edition: [A-Z]{2},'; then
        pass "geoip-bin installé et sa base répond : le pays des adresses IP est lu localement (aucune requête Internet)."
    elif [[ "$CHECK_ONLY" == "1" ]]; then
        warn "geoip-bin est installé mais sa base de pays est introuvable (paquet geoip-database absent ?) : le pays est cherché sur Internet. --update installe geoip-database."
    elif paquets_poser geoip-database; then
        pass "geoip-database installé : le pays des adresses IP est lu localement."
    else
        warn "installation de geoip-database en échec : lancer « $(paquets_commande geoip-database) » et lire l'erreur."
    fi
else
    case "$(requis_gestionnaire)" in
        dnf|zypper|pacman) geoip_candidat="$(requis_commande geoip-bin)" ;;
        *) geoip_candidat=$(apt-cache policy geoip-bin 2>/dev/null | awk '/Candidate:/ { print $2 }') || geoip_candidat="" ;;
    esac
    if [[ -z "$geoip_candidat" || "$geoip_candidat" == "(none)" ]]; then
        warn "geoip-bin est introuvable dans les dépôts de cette distribution (apt-cache policy) : le pays de chaque adresse est cherché sur Internet (rdap.org)."
    elif [[ "$CHECK_ONLY" == "1" ]]; then
        warn "geoip-bin absent : RECOMMANDÉ (pas facultatif) : sans lui le pays de chaque adresse est cherché sur Internet. --update l'installe ($(paquets_commande geoip-bin geoip-database))."
    elif paquets_poser geoip-bin geoip-database; then
        pass "geoip-bin et geoip-database installés : le pays des adresses IP est lu localement (aucune requête Internet)."
    else
        warn "installation de geoip-bin en échec : lancer « $(paquets_commande geoip-bin geoip-database) » et lire l'erreur."
    fi
fi
echo

# --- 15) Bip d'app-log-live.py (--chime) dans byobu / tmux ---------------------------------------------------------
# byobu relies on tmux: by default tmux may swallow the bell (bell-action none, visual-bell on). We say WHICH configuration to change; nothing is changed.
if command -v byobu >/dev/null 2>&1 || command -v tmux >/dev/null 2>&1; then
    echo "--- 15) Bip d'app-log-live.py (--chime) dans byobu / tmux ---"
    bip_manque=()
    if command -v tmux >/dev/null 2>&1; then
        [[ "$(tmux show-options -gv bell-action 2>/dev/null)" == "any" ]] || bip_manque+=("set -g bell-action any")
        [[ "$(tmux show-options -gv visual-bell 2>/dev/null)" == "off" ]] || bip_manque+=("set -g visual-bell off")
        [[ "$(tmux show-options -gv allow-passthrough 2>/dev/null)" == "on" ]] || bip_manque+=("set -g allow-passthrough on")
    else
        bip_manque=("set -g bell-action any" "set -g visual-bell off" "set -g allow-passthrough on")
    fi
    if (( ${#bip_manque[@]} == 0 )); then
        pass "byobu/tmux laisse passer le bip (bell-action any, visual-bell off, allow-passthrough on)."
    else
        echo "  [INFO] byobu/tmux peut avaler le bip de « app-log-live.py --chime ». Pour l'entendre, ajouter ces lignes à la configuration PERSONNELLE de byobu"
        echo "         (fichier ~/.byobu/.tmux.conf, à créer au besoin ; pas de fichier système à toucher), puis recharger (touche F5 de byobu, ou « tmux source-file ~/.byobu/.tmux.conf ») :"
        printf '           %s\n' "${bip_manque[@]}"
        echo "         Essai immédiat, sans fichier (perdu à la fermeture de tmux) : tmux set -g bell-action any ; tmux set -g visual-bell off ; tmux set -g allow-passthrough on (tmux 3.3+)."
        echo "         Hors byobu/tmux, rien à changer. Le terminal (client SSH) doit aussi avoir le son actif pour la cloche."
    fi
    echo
fi

# --- 16) Odoo calls to its own public name (User-Agent "python-requests") ---
# Odoo (mass_mailing, theme preview...) calls its public name with python-requests: if nginx takes it for a robot (403), the pages that use it break.
# On refait, DEPUIS le serveur et SANS --resolve (donc par l'adresse publique, comme Odoo), la commande de diagnostic : curl -sI -A python-requests/2.31 https://NOM/mass_mailing_themes
if [[ "$APP_NAME" == "odoo" ]] && command -v nginx >/dev/null 2>&1 && command -v curl >/dev/null 2>&1 && [[ -n "${hsts_names:-}" ]]; then
    echo "--- 16) Appels d'Odoo vers son propre nom public (User-Agent python-requests, page /mass_mailing_themes) ---"
    ua_ctrl="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    n16=0
    while IFS= read -r hname; do
        [[ -z "$hname" ]] && continue
        c_py=$(run curl -sk -I -o /dev/null -w '%{http_code}' --max-time 8 -A "python-requests/2.31" "https://$hname/mass_mailing_themes" 2>/dev/null) || c_py=""
        [[ "$c_py" =~ ^[0-9]{3}$ && "$c_py" != "000" ]] || { echo "  [INFO] $hname : pas de réponse depuis ce serveur (nom non joignable d'ici) — non testé."; continue; }
        c_nav=$(run curl -sk -I -o /dev/null -w '%{http_code}' --max-time 8 -A "$ua_ctrl" "https://$hname/mass_mailing_themes" 2>/dev/null) || c_nav=""
        n16=$((n16 + 1))
        if [[ "$c_py" == "403" && "$c_nav" != "403" ]]; then
            fail "$hname : HTTP 403 pour python-requests mais HTTP ${c_nav:-?} pour un navigateur — le filtre anti-robots bloque les appels d'Odoo vers lui-même (mass_mailing, aperçu des thèmes, rapports). Quoi faire : déployer nginx-odoo-config 1.5 ou plus récent (snippets/securite-commune.conf : exemption de l'adresse du serveur), nginx -t && systemctl reload nginx, puis relancer ce script. Si le serveur est derrière un NAT, l'adresse publique n'est pas celle de l'interface : ajoutez-la à la liste blanche (/etc/default/nginx-tools-white-list.conf)."
        elif [[ "$c_py" == "403" ]]; then
            warn "$hname : HTTP 403 aussi pour un navigateur sur /mass_mailing_themes — ce n'est pas le filtre anti-robots (autre règle : liste blanche, page protégée, module mass_mailing non installé…). À examiner : nginx-log-audit.sh --evidence <adresse du serveur>."
        else
            pass "$hname : python-requests passe (HTTP $c_py ; navigateur HTTP ${c_nav:-?}) — les appels d'Odoo vers son nom public ne sont pas bloqués."
        fi
    done <<< "$hsts_names"
    (( n16 > 0 )) || echo "  [INFO] Aucun nom joignable depuis ce serveur : test impossible ici (refaire à la main : curl -sI -A python-requests/2.31 https://NOM/mass_mailing_themes)."
    echo
fi

# pg_moins_de_disque DROPIN CONF (2.91): PostgreSQL reads and writes less on the disks when it has memory: shared_buffers (its cache of the tables:
# RAM / 10, 4 GB at most), effective_cache_size (RAM / 2: what the system caches, used by the planner only), work_mem (sorts in memory instead of
# temporary files), maintenance_work_mem (vacuum, indexes), fewer checkpoints (checkpoint_timeout 30 min, max_wal_size 4 GB, min_wal_size 1 GB,
# checkpoint_completion_target 0.9: writes spread out) and wal_compression. A value only goes UP (a larger value set by the administrator is kept).
# 2.155: data folder on ZFS: wal_recycle and wal_init_zero off (PostgreSQL 12+): ZFS never writes in place, so filling a WAL file with zeros or reusing an
# old one only adds writes. Elsewhere (ext4...) the two lines are left out, and removed from our file if a copy of another server brought them.
# Everything is reloaded without restart, except shared_buffers: restart of PostgreSQL asked on a terminal (Odoo cut a few seconds), otherwise said.
pg_moins_de_disque() {
    local dropin="$1" conf="$2" ram_mb sb_mb ecs_mb wm_mb mwm_mb now k v want cur actuel lignes=() diff=() redemarrer=0 rep=""
    ram_mb=$(awk '/^MemTotal:/ {print int($2 / 1024)}' "${NGINX_HARDENING_MEMINFO:-/proc/meminfo}" 2>/dev/null)
    [[ "$ram_mb" =~ ^[0-9]+$ ]] && (( ram_mb >= 2048 )) || return 0
    sb_mb=$(( ram_mb / 10 )); (( sb_mb > 4096 )) && sb_mb=4096
    ecs_mb=$(( ram_mb / 2 ))
    wm_mb=8; (( ram_mb >= 16384 )) && wm_mb=16
    mwm_mb=$(( ram_mb / 32 )); (( mwm_mb > 1024 )) && mwm_mb=1024; (( mwm_mb < 64 )) && mwm_mb=64
    # 2.93: the values that come from OUR file are recomputed for the memory of this server (they may go down: a smaller server, a copy of PROD
    # on DEV); only a value set ELSEWHERE (postgresql.conf, another file) and larger is kept
    local nos
    nos=$(pg_sql "SELECT string_agg(name, ' ') FROM pg_settings WHERE sourcefile LIKE '%/91-nginx-hardening-memory.conf'" 2>/dev/null) || nos=""
    now=$(pg_sql "SELECT 'shared_buffers=' || pg_size_bytes(current_setting('shared_buffers')) / 1048576 UNION ALL SELECT 'effective_cache_size=' || pg_size_bytes(current_setting('effective_cache_size')) / 1048576 UNION ALL SELECT 'work_mem=' || pg_size_bytes(current_setting('work_mem')) / 1048576 UNION ALL SELECT 'maintenance_work_mem=' || pg_size_bytes(current_setting('maintenance_work_mem')) / 1048576 UNION ALL SELECT 'max_wal_size=' || pg_size_bytes(current_setting('max_wal_size')) / 1048576 UNION ALL SELECT 'min_wal_size=' || pg_size_bytes(current_setting('min_wal_size')) / 1048576 UNION ALL SELECT 'checkpoint_timeout=' || setting FROM pg_settings WHERE name = 'checkpoint_timeout' UNION ALL SELECT 'checkpoint_completion_target=' || (setting::numeric * 100)::int FROM pg_settings WHERE name = 'checkpoint_completion_target' UNION ALL SELECT 'wal_compression=' || current_setting('wal_compression') UNION ALL SELECT name || '=' || setting FROM pg_settings WHERE name IN ('wal_recycle', 'wal_init_zero', 'data_directory')" 2>/dev/null) || now=""
    [[ -n "$now" ]] || { warn "PostgreSQL : réglages de mémoire illisibles — non vérifié."; return 0; }
    # key=wanted value (MB, seconds, % for the target)|line written in the file
    for k in "shared_buffers=$sb_mb|shared_buffers = ${sb_mb}MB" "effective_cache_size=$ecs_mb|effective_cache_size = ${ecs_mb}MB" "work_mem=$wm_mb|work_mem = ${wm_mb}MB" \
             "maintenance_work_mem=$mwm_mb|maintenance_work_mem = ${mwm_mb}MB" "max_wal_size=4096|max_wal_size = 4GB" "min_wal_size=1024|min_wal_size = 1GB" \
             "checkpoint_timeout=1800|checkpoint_timeout = 30min" "checkpoint_completion_target=90|checkpoint_completion_target = 0.9"; do
        v="${k%%|*}"; want="${v#*=}"; v="${v%%=*}"
        cur=$(printf '%s\n' "$now" | sed -n "s/^$v=//p" | head -1)
        if [[ " $nos " == *" $v "* ]]; then
            if [[ "$cur" == "$want" ]]; then lignes+=("${k#*|}"); continue; fi
            lignes+=("${k#*|}"); diff+=("$v ${cur:-?} → $want")
            [[ "$v" == "shared_buffers" ]] && redemarrer=1
        elif [[ "$cur" =~ ^[0-9]+$ ]] && (( cur >= want )); then
            lignes+=("# $v : $cur déjà réglé (>= $want), gardé")
        else
            lignes+=("${k#*|}"); diff+=("$v ${cur:-?} → $want")
            [[ "$v" == "shared_buffers" ]] && redemarrer=1
        fi
    done
    actuel=$(printf '%s\n' "$now" | sed -n 's/^wal_compression=//p' | head -1)
    if [[ "$actuel" == "off" ]]; then lignes+=("wal_compression = on"); diff+=("wal_compression off → on")
    elif [[ " $nos " == *" wal_compression "* ]]; then lignes+=("wal_compression = $actuel")      # 2.155: ours: written again (it was lost when the file was rewritten)
    else lignes+=("# wal_compression : $actuel, gardé"); fi
    local fs_type
    fs_type="${NGINX_HARDENING_PG_FSTYPE:-$(stat -f -c %T -- "$(printf '%s\n' "$now" | sed -n 's/^data_directory=//p' | head -1)" 2>/dev/null)}" || fs_type=""
    for v in wal_recycle wal_init_zero; do
        actuel=$(printf '%s\n' "$now" | sed -n "s/^$v=//p" | head -1)
        [[ -n "$actuel" ]] || continue                                  # PostgreSQL 11 or older
        if [[ "$fs_type" == "zfs" ]]; then
            lignes+=("$v = off")
            if [[ "$actuel" != "off" ]]; then diff+=("$v on → off (ZFS)"); fi
        elif [[ -n "$fs_type" && " $nos " == *" $v "* ]]; then
            diff+=("$v off → on ($fs_type)")
        fi
    done
    if (( ${#diff[@]} == 0 )); then
        pass "PostgreSQL : mémoire et points de contrôle déjà réglés pour ${ram_mb} $U_MEM (shared_buffers, work_mem, max_wal_size...) : peu d'accès au disque."
        return 0
    fi
    local diff_txt; diff_txt=$(printf '%s ; ' "${diff[@]}"); diff_txt="${diff_txt% ; }"
    if [[ "$CHECK_ONLY" == "1" ]]; then
        warn "PostgreSQL : plus de mémoire, moins de disque pour ${ram_mb} $U_MEM ($diff_txt) — --update écrira $dropin$( (( redemarrer )) && printf ' (shared_buffers : redémarrage de PostgreSQL)')."
        return 0
    fi
    if [[ -n "$conf" ]] && ! grep -qsE "^[[:space:]]*include_dir[[:space:]]*=[[:space:]]*'conf\.d'" "$conf"; then
        warn "PostgreSQL : $conf n'inclut pas conf.d/ — à ajouter à la main : ${lignes[*]}."
        return 0
    fi
    mkdir -p "$(dirname "$dropin")"
    {
        echo "# Ajouté par nginx-hardening.sh 2.93 pour ${ram_mb} Mo de mémoire : PostgreSQL lit et écrit moins sur les disques."
        echo "# Recalculé à chaque --update selon la mémoire de CE serveur ; une valeur plus grande réglée ailleurs est gardée. Pour retirer : supprimer ce fichier, puis redémarrer PostgreSQL."
        printf '%s\n' "${lignes[@]}"
    } > "$dropin"
    chown postgres:postgres "$dropin" 2>/dev/null || true
    pg_sql "SELECT pg_reload_conf()" >/dev/null 2>&1 || true
    pass "PostgreSQL : $dropin écrit et rechargé ($diff_txt)."
    if (( redemarrer )); then
        if [[ -t 0 && -z "${NGINX_TOOLS_TESTS:-}" ]]; then
            tty_ligne; read -e -r -p "  Redémarrer PostgreSQL maintenant pour shared_buffers (Odoo coupé quelques secondes) ? [o/N] " rep || rep=""
        fi
        if [[ "${rep,,}" == o || "${rep,,}" == oui || "${rep,,}" == y || "${rep,,}" == yes ]]; then
            if run systemctl restart postgresql >/dev/null 2>&1; then
                pass "PostgreSQL redémarré : shared_buffers = ${sb_mb} $U_MEM en vigueur. Odoo se reconnecte seul (sinon : systemctl restart du service d'Odoo)."
            else
                fail "PostgreSQL : redémarrage impossible — systemctl status postgresql."
            fi
        else
            warn "PostgreSQL : shared_buffers = ${sb_mb} $U_MEM écrit, en vigueur au prochain redémarrage de PostgreSQL (systemctl restart postgresql à un moment calme, Odoo coupé quelques secondes)."
        fi
    fi
    return 0
}

# 2.83: PostgreSQL : journal des requêtes lentes, des verrous attendus, de l'autovacuum et des fichiers temporaires. Sans lui, une page lente « à 99 % SQL »
# ne dit pas QUELLE requête ni QUEL verrou : app-log-live.py ne peut que deviner. Fichier ajouté dans le conf.d de PostgreSQL (include_dir de Debian),
# rechargé sans redémarrage. Attention : le texte des requêtes lentes est écrit dans le journal de PostgreSQL (données personnelles possibles :
# il suit sa rotation). shared_buffers est seulement signalé (un changement demande un redémarrage de PostgreSQL).
if [[ "$APP_NAME" == "odoo" && ( "$PG_LOGGING" == "1" || "$PG_TUNING" == "1" ) ]]; then
    echo "--- 17) PostgreSQL : journal des requêtes lentes et des verrous, mémoire (moins de disque) ---"
    PSQL_CMD="${NGINX_HARDENING_PSQL:-}"
    if [[ -z "$PSQL_CMD" && -n "${NGINX_TOOLS_TESTS:-}" ]]; then
        echo "  [INFO] tests : PostgreSQL non lu (NGINX_HARDENING_PSQL absent)."             # never the real PostgreSQL from the test suite
    elif [[ -z "$PSQL_CMD" ]] && ! command -v psql >/dev/null 2>&1; then
        echo "  [INFO] psql absent : PostgreSQL n'est pas sur ce serveur (ou pas dans le PATH) — étape ignorée."
    elif [[ -z "$PSQL_CMD" && "$EUID" -ne 0 ]]; then
        sans_root_verif "PostgreSQL (réglages du journal, compte postgres)"
    else
        pg_sql() { if [[ -n "$PSQL_CMD" ]]; then $PSQL_CMD -XAtqc "$1"; else runuser -u postgres -- psql -XAtqc "$1"; fi; }
        pg_now=$(pg_sql "SELECT name || '=' || setting FROM pg_settings WHERE name IN ('log_min_duration_statement','log_lock_waits','log_autovacuum_min_duration','log_temp_files','log_connections','log_line_prefix','config_file','shared_buffers','block_size')" 2>/dev/null) || pg_now=""
        if [[ -z "$pg_now" ]]; then
            warn "PostgreSQL : réglages illisibles (service arrêté, ou psql refusé au compte postgres) — non vérifié."
        else
            pg_get() { printf '%s\n' "$pg_now" | sed -n "s/^$1=//p" | head -1; }
            # 2.177: log_connections (every connection to the database, with its account) and the client address (%h) in log_line_prefix: a
            # direct connection to the database, outside Odoo, is seen. %h only adds a field after user@database: the readers of the suite are kept.
            pg_prefixe="$(pg_get log_line_prefix)"
            [[ -n "$pg_prefixe" ]] || pg_prefixe="%m [%p] %q%u@%d "
            [[ "$pg_prefixe" == *"%h"* ]] || pg_prefixe="${pg_prefixe% } %h "
            pg_want=("log_min_duration_statement=$PG_SLOW_MS" "log_lock_waits=on" "log_autovacuum_min_duration=250" "log_temp_files=10240" "log_connections=on"
                     "log_line_prefix=$pg_prefixe")
            pg_diff=()
            for kv in "${pg_want[@]}"; do
                case "${kv%%=*}:$(pg_get "${kv%%=*}")" in
                    log_connections:off|log_connections:) ;;
                    log_connections:*) continue ;;                 # on, all, or a list (PostgreSQL 18): connections already written
                esac
                [[ "$(pg_get "${kv%%=*}")" == "${kv#*=}" ]] || pg_diff+=("${kv%%=*} : $(pg_get "${kv%%=*}") → ${kv#*=}")
            done
            pg_diff_txt=$(printf '%s ; ' "${pg_diff[@]}"); pg_diff_txt="${pg_diff_txt% ; }"
            pg_want_txt=$(printf '%s, ' "${pg_want[@]}"); pg_want_txt="${pg_want_txt%, }"
            pg_conf=$(pg_get config_file); pg_dropin="$(dirname "${pg_conf:-/etc/postgresql/x/main/postgresql.conf}")/conf.d/90-nginx-hardening-logging.conf"
            if [[ "$PG_LOGGING" != "1" ]]; then
                :                                                                                  # 2.91: step entered for PG_TUNING only
            elif (( ${#pg_diff[@]} == 0 )); then
                pass "PostgreSQL : requêtes de plus de ${PG_SLOW_MS} ms, verrous attendus, autovacuum, fichiers temporaires et connexions (avec l'adresse du client) déjà journalisés."
            elif [[ "$CHECK_ONLY" == "1" ]]; then
                warn "PostgreSQL : journal incomplet ($pg_diff_txt) — --update écrira $pg_dropin et rechargera PostgreSQL (sans redémarrage)."
            elif [[ -n "$pg_conf" ]] && ! grep -qsE "^[[:space:]]*include_dir[[:space:]]*=[[:space:]]*'conf\.d'" "$pg_conf"; then
                warn "PostgreSQL : $pg_conf n'inclut pas conf.d/ — à ajouter à la main : $pg_want_txt."
            else
                mkdir -p "$(dirname "$pg_dropin")"
                {
                    echo "# Ajouté par nginx-hardening.sh 2.83 : requêtes lentes, verrous attendus, autovacuum et fichiers temporaires dans le journal de PostgreSQL."
                    echo "# 2.177 : chaque connexion à la base, et l'adresse du client (%h) sur chaque ligne : une connexion directe, hors d'Odoo, se voit."
                    echo "# Le texte des requêtes lentes y est écrit : il suit la rotation de ce journal. Pour retirer : supprimer ce fichier, puis SELECT pg_reload_conf();"
                    echo "log_min_duration_statement = $PG_SLOW_MS"
                    echo "log_lock_waits = on"
                    echo "log_autovacuum_min_duration = 250"
                    echo "log_temp_files = 10240"
                    echo "log_connections = on"
                    echo "log_line_prefix = '$pg_prefixe'"
                } > "$pg_dropin"
                chown postgres:postgres "$pg_dropin" 2>/dev/null || true
                if pg_sql "SELECT pg_reload_conf()" >/dev/null 2>&1; then
                    pass "PostgreSQL : $pg_dropin écrit et rechargé (requêtes de plus de ${PG_SLOW_MS} ms, verrous, autovacuum, fichiers temporaires, connexions et adresse du client)."
                else
                    warn "PostgreSQL : $pg_dropin écrit, mais rechargement impossible — systemctl reload postgresql à la main."
                fi
            fi
            if [[ "$PG_TUNING" == "1" ]]; then
                pg_moins_de_disque "$(dirname "${pg_conf:-/etc/postgresql/x/main/postgresql.conf}")/conf.d/91-nginx-hardening-memory.conf" "$pg_conf"
            fi
        fi
    fi
    echo
fi

# 2.113: step 17b (Odoo, --update).
#   report.url: wkhtmltopdf (the PDF reports) fetches the styles of Odoo at web.base.url, the public address: out through nginx, the CDN and the
#   firewall, sometimes seconds per report. With report.url = http://127.0.0.1:HTTP_PORT it reads them from Odoo directly. Set only when absent,
#   never when dbfilter depends on the name (%h, %d: 127.0.0.1 would select no database), never over a value set by hand. The caches of the
#   parameters are invalidated (base_cache_signaling, not the assets): the running Odoo takes the value without a restart.
#   TMPDIR: the temporary files of Odoo (tempfile: PDF in the making, exports, imports) in /run/odoo-tmp (tmpfs, in memory, emptied when Odoo
#   stops: nothing in it is kept). systemd drop-in of the Odoo unit (RuntimeDirectory, Environment=TMPDIR); applied at the next restart of Odoo,
#   never restarted by this script. Not done when /run has less than 1 GiB free.
# odoo_bases_servies (2.114): the databases named on the command line of the running Odoo processes (« -d NAME », « -dNAME », « --database NAME »,
# « --database=NAME »), several separated by commas; NGINX_HARDENING_PS replaces « ps -eo args » in the tests.
odoo_bases_servies() {
    local ligne
    { if [[ -n "${NGINX_HARDENING_PS:-}" ]]; then cat "$NGINX_HARDENING_PS"; else ps -eo args 2>/dev/null; fi; } | grep -E 'odoo-bin|openerp-server|odoo ' | while IFS= read -r ligne; do
        if [[ "$ligne" =~ (^|[[:space:]])(-d|--database)[[:space:]=]*([^[:space:]-][^[:space:]]*) ]]; then
            printf '%s\n' "${BASH_REMATCH[3]}" | tr ',' '\n'
        fi
    done | sort -u | tr '\n' ' '
}

odoo_rapports_et_tmp() {
    local db dbs filtre actuel voulu unite dropin dir libre
    voulu="http://127.0.0.1:${ODOO_HTTP_PORT:-8069}"
    if [[ "${ODOO_REPORT_URL:-1}" == "1" ]]; then
        filtre=$(odoo_conf_valeur "$ODOO_CONF" dbfilter 2>/dev/null || true)
        pgq() { if [[ -n "${NGINX_HARDENING_PSQL:-}" ]]; then $NGINX_HARDENING_PSQL -d "$1" -XAtqc "$2"; else runuser -u postgres -- psql -d "$1" -XAtqc "$2"; fi; }
        if [[ "$filtre" == *%h* || "$filtre" == *%d* ]]; then
            echo "  [INFO] report.url non réglé : dbfilter = « $filtre » dépend du nom du site (127.0.0.1 ne choisirait aucune base)."
        elif [[ -z "${NGINX_HARDENING_PSQL:-}" ]] && { ! command -v psql >/dev/null 2>&1 || [[ "$EUID" -ne 0 ]]; }; then
            echo "  [INFO] report.url non vérifié : psql absent ou pas root."
        else
            # 2.114: the databases that Odoo really serves: « -d NAME » / « --database=NAME » of its running processes (run.sh of ERPLibre),
            # then db_name of the configuration (« False » = none: 2.113 looked for a database named False and said nothing), then every database
            dbs=$(odoo_bases_servies)
            [[ -n "${dbs// /}" ]] || dbs=$(odoo_conf_valeur "$ODOO_CONF" db_name 2>/dev/null | tr ',' '\n' | grep -vxE '[[:space:]]*(False|false|None)?[[:space:]]*' | tr '\n' ' ' || true)
            [[ -n "${dbs// /}" ]] || dbs=$(pgq postgres "SELECT datname FROM pg_database WHERE datallowconn AND NOT datistemplate AND datname <> 'postgres' ORDER BY 1" 2>/dev/null || true)
            local vues=0
            for db in $dbs; do
                [[ "$db" =~ ^[A-Za-z0-9_.-]+$ ]] || continue
                if [[ "$(pgq "$db" "SELECT to_regclass('ir_config_parameter') IS NOT NULL" 2>/dev/null)" != "t" ]]; then
                    echo "  [INFO] report.url : $db n'est pas une base d'Odoo lisible (pas de table ir_config_parameter, ou base absente) — ignorée."
                    continue
                fi
                vues=$((vues + 1))
                actuel=$(pgq "$db" "SELECT value FROM ir_config_parameter WHERE key = 'report.url'" 2>/dev/null || true)
                if [[ "$actuel" == "$voulu" ]]; then
                    pass "Odoo ($db) : report.url = $voulu — les rapports PDF lisent les styles directement chez Odoo."
                elif [[ -n "$actuel" ]]; then
                    warn "Odoo ($db) : report.url = « $actuel » (réglé à la main, gardé) ; $voulu évite à wkhtmltopdf de ressortir par nginx pour chaque rapport PDF."
                elif [[ "$CHECK_ONLY" == "1" ]]; then
                    warn "Odoo ($db) : report.url absent — wkhtmltopdf lit les styles par l'adresse publique (nginx, CDN) ; --update le règle à $voulu."
                elif pgq "$db" "INSERT INTO ir_config_parameter (key, value, create_uid, write_uid, create_date, write_date) VALUES ('report.url', '$voulu', 1, 1, now() AT TIME ZONE 'UTC', now() AT TIME ZONE 'UTC') ON CONFLICT (key) DO NOTHING" >/dev/null 2>&1; then
                    pgq "$db" "SELECT nextval(c.oid::regclass) FROM pg_class c WHERE c.relkind = 'S' AND c.relname IN ('base_cache_signaling', 'base_cache_signaling_default')" >/dev/null 2>&1 || true
                    pass "Odoo ($db) : report.url = $voulu ajouté (Paramètres > Technique > Paramètres système) : les rapports PDF ne ressortent plus par nginx ; pris en compte sans redémarrage."
                else
                    warn "Odoo ($db) : report.url non ajouté (PostgreSQL a refusé) — à régler à la main : Paramètres > Technique > Paramètres système, report.url = $voulu."
                fi
            done
            (( vues > 0 )) || warn "Odoo : report.url non vérifié — aucune base d'Odoo trouvée (processus d'Odoo, db_name, liste des bases)."
        fi
    fi
    if [[ "${ODOO_TMPDIR_RAM:-1}" == "1" ]]; then
        unite="${odoo_service:-}"
        if [[ -z "$unite" ]]; then
            echo "  [INFO] fichiers temporaires d'Odoo : service d'Odoo introuvable — non vérifié."
            return 0
        fi
        dir="${NGINX_HARDENING_SYSTEMD_DIR:-/etc/systemd/system}/${unite}.d"
        dropin="$dir/91-nginx-hardening-tmpdir.conf"
        libre=$(df -Pm "${NGINX_HARDENING_RUN_DIR:-/run}" 2>/dev/null | awk 'NR == 2 {print $4}')
        if [[ -f "$dropin" ]]; then
            # 2.115: the drop-in acts only after a restart of Odoo: TMPDIR of the RUNNING main process says whether it is active
            local pid envtmp proc="${NGINX_HARDENING_PROC:-/proc}"
            pid="${NGINX_HARDENING_MAINPID:-$(systemctl show -p MainPID --value "$unite" 2>/dev/null || true)}"
            if [[ "$pid" =~ ^[1-9][0-9]*$ && -r "$proc/$pid/environ" ]]; then
                envtmp=$(tr '\0' '\n' < "$proc/$pid/environ" | sed -n 's/^TMPDIR=//p' | tail -n 1)
                if [[ "$envtmp" == "/run/odoo-tmp" ]]; then
                    pass "Odoo : fichiers temporaires (TMPDIR) dans /run/odoo-tmp, en mémoire, actif (processus $pid) ($dropin)."
                else
                    warn "Odoo : $dropin écrit, mais Odoo (processus $pid) n'a pas été redémarré depuis : ses fichiers temporaires restent dans ${envtmp:-/tmp} — redémarrer Odoo à une heure creuse (odoo-update-module.sh --restart-only)."
                fi
            else
                pass "Odoo : fichiers temporaires (TMPDIR) dans /run/odoo-tmp, en mémoire ($dropin)."
                echo "  [INFO] processus d'Odoo non lu : actif seulement si Odoo a redémarré après l'écriture du fichier."
            fi
        elif [[ ! "$libre" =~ ^[0-9]+$ ]] || (( libre < 1024 )); then
            echo "  [INFO] fichiers temporaires d'Odoo laissés sur le disque : /run n'a que ${libre:-?} Mo libres (1024 Mo au moins)."
        elif [[ "$CHECK_ONLY" == "1" ]]; then
            warn "Odoo : fichiers temporaires (PDF en préparation, exports) sur le disque — --update les met dans /run/odoo-tmp (mémoire, $libre Mo libres)."
        else
            mkdir -p "$dir"
            {
                echo "# Ajouté par nginx-hardening.sh 2.113 : fichiers temporaires d'Odoo (PDF en préparation, exports, imports) en mémoire."
                echo "# /run/odoo-tmp est vidé à l'arrêt d'Odoo (rien n'y est gardé). Pour retirer : supprimer ce fichier, systemctl daemon-reload, redémarrer Odoo."
                echo "[Service]"
                echo "RuntimeDirectory=odoo-tmp"
                echo "RuntimeDirectoryMode=0700"
                echo "Environment=TMPDIR=/run/odoo-tmp"
            } > "$dropin"
            run systemctl daemon-reload >/dev/null 2>&1 || true
            pass "Odoo : $dropin écrit (TMPDIR=/run/odoo-tmp, en mémoire, $libre Mo libres) — pris en compte au prochain redémarrage d'Odoo (non redémarré par ce script)."
        fi
    fi
    return 0
}
if [[ "$APP_NAME" == "odoo" && ( "${ODOO_REPORT_URL:-1}" == "1" || "${ODOO_TMPDIR_RAM:-1}" == "1" ) ]]; then
    echo "--- 17b) Odoo : rapports PDF (report.url) et fichiers temporaires en mémoire (TMPDIR) ---"
    if [[ -n "${NGINX_TOOLS_TESTS:-}" && -z "${NGINX_HARDENING_PSQL:-}" ]]; then
        echo "  [INFO] tests : étape ignorée (NGINX_HARDENING_PSQL absent)."
    else
        odoo_rapports_et_tmp
    fi
    echo
fi

# 2.116: step 17c (Odoo). Every folder of addons_path is read by Odoo: at the start, and by EACH worker the first time it serves a static file
# (odoo.http.root.statics: a manifest read and an icon looked for in every folder, for every module: about 10 s with the 135 folders and 4480
# modules of ERPLibre, for 265 modules installed). apps/_odoo_addons.py counts the folders that hold no installed module (ir_module_module of the
# databases served) and, with --update:
#   --odoo-trim-addons-path (ODOO_TRIM_ADDONS_PATH=1): addons_path keeps only the folders with an installed module (and odoo itself); a module
#     to install later needs its folder put back (copy FILE.bak-DATE). Refused when an installed module is not found in addons_path.
#   --odoo-preload-statics (ODOO_PRELOAD_STATICS=1): odoo-addons/ of this repository added to addons_path and rlq_preload_statics to
#     server_wide_modules: the main process lists the static folders once, before it forks the workers; every worker inherits the list.
# Both: the file read again the way Odoo reads it (apps/_odoo_conf_check.py), the copy put back if it fails; active at the next restart of Odoo,
# never restarted by this script.
odoo_modules_et_chemins() {
    local helper="$SCRIPT_DIR/apps/_odoo_addons.py" dossier="$SCRIPT_DIR/odoo-addons" conf="$ODOO_CONF" inst sortie db dbs ligne
    local -A V=()
    if [[ -z "$conf" || ! -r "$conf" ]] || ! command -v python3 >/dev/null 2>&1 || [[ ! -r "$helper" ]]; then
        echo "  [INFO] addons_path non vérifié : configuration d'Odoo, python3 ou apps/_odoo_addons.py introuvable."
        return 0
    fi
    inst=$(mktemp)
    pgq2() { if [[ -n "${NGINX_HARDENING_PSQL:-}" ]]; then $NGINX_HARDENING_PSQL -d "$1" -XAtqc "$2"; else runuser -u postgres -- psql -d "$1" -XAtqc "$2"; fi; }
    if [[ -n "${NGINX_HARDENING_PSQL:-}" ]] || { command -v psql >/dev/null 2>&1 && [[ "$EUID" -eq 0 ]]; }; then
        dbs=$(odoo_bases_servies)
        [[ -n "${dbs// /}" ]] || dbs=$(odoo_conf_valeur "$conf" db_name 2>/dev/null | tr ',' '\n' | grep -vxE '[[:space:]]*(False|false|None)?[[:space:]]*' | tr '\n' ' ' || true)
        # 2.118: Odoo started without -d and db_name = False (DEV of ERPLibre): every database of the server, like step 17b; the databases that
        # are not Odoo ones (no ir_module_module) are left out; several databases: the modules installed in ANY of them are kept
        [[ -n "${dbs// /}" ]] || dbs=$(pgq2 postgres "SELECT datname FROM pg_database WHERE datallowconn AND NOT datistemplate AND datname <> 'postgres' ORDER BY 1" 2>/dev/null | tr '\n' ' ' || true)
        local lues=""
        for db in $dbs; do
            [[ "$db" =~ ^[A-Za-z0-9_.-]+$ ]] || continue
            [[ "$(pgq2 "$db" "SELECT to_regclass('ir_module_module') IS NOT NULL" 2>/dev/null)" == "t" ]] || continue
            pgq2 "$db" "SELECT name FROM ir_module_module WHERE state IN ('installed', 'to upgrade', 'to remove')" >> "$inst" 2>/dev/null && lues+="$db "
        done
        dbs="${lues% }"
    fi
    sortie=$(python3 "$helper" --conf "$conf" --installed "$inst" --preload "$dossier" 2>&1 || true)
    while IFS='=' read -r cle valeur; do [[ -n "$cle" ]] && V[$cle]="$valeur"; done <<< "$sortie"
    if [[ -n "${V[error]:-}" ]]; then
        warn "addons_path non vérifié : ${V[error]}"
        rm -f "$inst"; return 0
    fi
    echo "  addons_path : ${V[paths]:-?} dossiers, ${V[modules]:-?} modules ; ${V[installed]:-0} modules installés (bases : ${dbs:-aucune lue})"
    local demande=() trim=0 precharge=0
    if (( ${V[installed]:-0} == 0 )); then
        echo "  [INFO] modules installés non lus (psql absent, pas root ou aucune base) : addons_path non réduit."
    elif (( ${V[unused]:-0} > 0 )); then
        if [[ "$CHECK_ONLY" != "1" && "${ODOO_TRIM_ADDONS_PATH:-0}" == "1" ]]; then
            trim=1
        else
            warn "Odoo : ${V[unused]} dossiers d'addons_path (${V[unused_modules]} modules) ne contiennent aucun module installé, et Odoo les lit quand même : au démarrage et dans chaque worker au premier fichier statique (environ 10 s avec ERPLibre) — $SCRIPT_DIR/nginx-hardening.sh --update --odoo-trim-addons-path garde ${V[keep]} dossiers (copie .bak avant), puis redémarrer Odoo."
        fi
    else
        pass "Odoo : chaque dossier d'addons_path contient un module installé (${V[keep]} dossiers)."
    fi
    if [[ "${V[preload]:-0}" == "1" ]]; then
        pass "Odoo : rlq_preload_statics dans server_wide_modules — la liste des dossiers static est dressée une fois, avant les workers."
    elif [[ "$CHECK_ONLY" != "1" && "${ODOO_PRELOAD_STATICS:-0}" == "1" ]]; then
        precharge=1
    elif [[ -n "${V[preload_path]:-}" ]]; then
        echo "  [INFO] rlq_preload_statics présent dans addons_path (${V[preload_path]}) mais pas dans server_wide_modules : $SCRIPT_DIR/nginx-hardening.sh --update --odoo-preload-statics l'ajoute, puis redémarrer Odoo."
    else
        echo "  [INFO] chaque worker d'Odoo dresse la liste des dossiers static au premier fichier statique qu'il sert ; $SCRIPT_DIR/nginx-hardening.sh --update --odoo-preload-statics la fait dresser une seule fois par le processus principal (module rlq_preload_statics), puis redémarrer Odoo."
    fi
    if (( precharge )) && [[ -n "${V[preload_path]:-}" ]]; then
        dossier="${V[preload_path]}"                 # 2.117: rlq_preload_statics already in addons_path (rlq-odoo-addons): that copy, nothing added
    fi
    if (( precharge )); then
        local lecteur
        lecteur=$(systemctl show -p User --value "${odoo_service:-x}" 2>/dev/null || true)
        if [[ -n "$lecteur" && "$lecteur" != root ]] && ! runuser -u "$lecteur" -- test -r "$dossier/rlq_preload_statics/__init__.py" 2>/dev/null; then
            warn "Odoo : $dossier illisible par l'utilisateur d'Odoo ($lecteur) : rlq_preload_statics non ajouté."
            precharge=0
        fi
    fi
    (( trim )) && demande+=(--trim)
    (( precharge )) && demande+=(--preload "$dossier")
    if (( ${#demande[@]} > 0 )); then
        local avant="" ok=1
        sortie=$(python3 "$helper" --conf "$conf" --installed "$inst" "${demande[@]}" --write 2>&1) || ok=0
        V=(); while IFS='=' read -r cle valeur; do [[ -n "$cle" ]] && V[$cle]="$valeur"; done <<< "$sortie"
        avant="${V[backup]:-}"
        if (( ! ok )); then
            warn "Odoo : $conf non modifié : ${V[missing]:+modules installés introuvables dans addons_path : ${V[missing]}}${V[error]:-}"
        elif [[ -n "$avant" && -r "$SCRIPT_DIR/apps/_odoo_conf_check.py" ]] && python3 "$SCRIPT_DIR/apps/_odoo_conf_check.py" "$avant" >/dev/null 2>&1 \
             && ! python3 "$SCRIPT_DIR/apps/_odoo_conf_check.py" "$conf" >/dev/null 2>&1; then           # an error that the change brought: put back
            cp -p "$avant" "$conf"
            warn "Odoo : $conf refusé à la relecture (apps/_odoo_conf_check.py) : version d'avant remise ($avant)."
        elif [[ -n "$avant" ]]; then
            (( trim )) && pass "Odoo : addons_path réduit à ${V[keep]} dossiers (copie : $avant) — pris en compte au prochain redémarrage d'Odoo (non redémarré par ce script)."
            (( precharge )) && pass "Odoo : rlq_preload_statics ajouté à server_wide_modules et $dossier à addons_path (copie : $avant) — pris en compte au prochain redémarrage d'Odoo (non redémarré par ce script)."
            echo "         Redémarrage à une heure creuse : $SCRIPT_DIR/odoo-update-module.sh --restart-only ; retour : cp -p $avant $conf"
        fi
    fi
    rm -f "$inst"
    return 0
}
if [[ "$APP_NAME" == "odoo" ]]; then
    echo "--- 17c) Odoo : dossiers d'addons_path et liste des dossiers static ---"
    if [[ -n "${NGINX_TOOLS_TESTS:-}" && -z "${NGINX_HARDENING_PSQL:-}" ]]; then
        echo "  [INFO] tests : étape ignorée (NGINX_HARDENING_PSQL absent)."
    else
        odoo_modules_et_chemins
    fi
    echo
fi

if (( BBB_ETAT )); then
    echo "--- BigBlueButton APRÈS ce passage : compatibilité avec nos règles, changements faits par ce passage ---"
    if [[ "$CHECK_ONLY" == "1" ]]; then bbb_etat --after; else bbb_etat --after --save; fi
    echo
fi

echo "=============================================================="
if (( FAIL > 0 )); then
    echo "${C_RED}RÉSUMÉ : $PASS OK, $WARN avertissements, $FAIL échecs.${C_RESET}"
elif (( WARN > 0 )); then
    echo "${C_YELLOW}RÉSUMÉ : $PASS OK, $WARN avertissements, aucun échec.${C_RESET}"
else
    echo "${C_GREEN}RÉSUMÉ : tout est en ordre ($PASS vérifications).${C_RESET}"
fi
echo "=============================================================="

if [[ "$CHECK_ONLY" != "1" ]]; then
    # The state file is also the configuration file: the user's lines (LANGUAGE, options...) are kept, only the SETUP_* lines are replaced.
    conserve=""
    mkdir -p "$(dirname "$STATE_FILE")" 2>/dev/null || true
    if [[ -r "$STATE_FILE" ]]; then
        conserve="$(grep -vE '^(SETUP_(VERSION|DATE|LAST_RESULT_(PASS|WARN|FAIL))=|# Généré par nginx-hardening\.sh)' "$STATE_FILE" || true)"
    fi
    {
        echo "# Généré par nginx-hardening.sh — les lignes SETUP_* sont réécrites à chaque --update ; les autres lignes (options, LANGUAGE) sont conservées."
        echo "SETUP_VERSION=$SCRIPT_VERSION"
        echo "SETUP_DATE=$(date '+%Y-%m-%d %H:%M:%S %Z')"
        echo "SETUP_LAST_RESULT_PASS=$PASS"
        echo "SETUP_LAST_RESULT_WARN=$WARN"
        echo "SETUP_LAST_RESULT_FAIL=$FAIL"
        if [[ -n "$TIMEZONE_A_ENREGISTRER" ]]; then
            conserve="$(printf '%s\n' "$conserve" | grep -vE '^TIMEZONE=' || true)"
            echo "TIMEZONE=$TIMEZONE_A_ENREGISTRER"
        fi
        if [[ -n "$CDN_A_ENREGISTRER" ]]; then
            conserve="$(printf '%s\n' "$conserve" | grep -vE '^CDN=' || true)"
            echo "CDN=$CDN_A_ENREGISTRER"
        fi
        [[ -n "$conserve" ]] && printf '%s\n' "$conserve"
    } > "$STATE_FILE"
    echo
    echo "État écrit dans $STATE_FILE."
fi

if (( PORT_EXPOSED > 0 )); then
    echo
    echo "Recommandation pour un port encore ouvert à l'extérieur (étape 4) : ajoutez dans odoo.conf —"
    echo "    [options]"
    echo "    http_interface = 127.0.0.1"
    echo "— puis redémarrez Odoo (pas un simple reload) et relancez ce script pour confirmer."
fi

if (( NEED_FAIL2BAN_RESTART > 0 )); then
    echo
    # "fail2ban-client reload" plutot que "systemctl reload fail2ban" : fonctionne meme si l'unite systemd de
    # fail2ban n'implemente pas ExecReload, et fail2ban-client est deja confirme present a ce stade (etape 9).
    # Contrairement a un redemarrage d'Odoo (jamais automatique dans ce script, interruption reelle du service),
    # a fail2ban reload is fast and has no impact on web traffic - safe to do automatically here.
    if run fail2ban-client reload >/dev/null 2>&1; then
        echo "Jails fail2ban installés ou régénérés : fail2ban rechargé (fail2ban-client reload)."
        sleep 2
        for j in "${F2B_INSTALLED_JAILS[@]}"; do
            if run fail2ban-client status "$j" >/dev/null 2>&1; then
                echo "    Jail $j : chargé et actif."
            else
                echo "    ${C_RED}Jail $j : NON chargé — voir « journalctl -u fail2ban -n 30 » (erreur de syntaxe, journal introuvable ?).${C_RESET}"
            fi
        done
        if [[ " ${F2B_INSTALLED_JAILS[*]} " == *" odoo-auth "* ]]; then
            echo "    Vérification ponctuelle (une fois) : fail2ban voit-il les échecs de connexion dans le VRAI journal d'Odoo ?"
            echo "    1) Depuis un navigateur, se connecter au site avec un MAUVAIS mot de passe (une fois suffit) ;"
            echo "    2) lancer :"
            # Test on TEXT (reliable): "fail2ban-regex ... systemd-journal" can read 0 lines even when the journal is full (observed on DEV); the filter, however, is checked on an excerpt of the journal.
            jopt=""; if [[ -n "${auth_ns:-}" ]]; then jopt=" --namespace=$auth_ns"; fi
            if [[ -n "$ODOO_LOGFILE" && -r "$ODOO_LOGFILE" ]]; then
                jtest="$ODOO_LOGFILE"                                    # journal d'Odoo en fichier : lu tel quel
            else
                jtest=/root/odoo-journal.txt       # 2.166 (audit F7): root's folder (private), not the shared /tmp
                echo "      journalctl -u $odoo_service$jopt --since \"10 min ago\" --no-pager > /root/odoo-journal.txt"
            fi
            echo "      fail2ban-regex $jtest /etc/fail2ban/filter.d/odoo-auth.conf"
            echo "    3) Attendu : « Lines: … N matched » avec N ≥ 1 (les lignes « missed » sont normales : tout le reste du journal d'Odoo)."
            echo "       0 matched : « grep -c 'Login failed' $jtest » = 0 → Odoo n'a pas écrit l'échec (mot de passe pas encore essayé, ou niveau de journal d'Odoo au-dessus de INFO) ;"
            echo "       sinon, vérifier que la ligne se termine par l'adresse (« … from 203.0.113.9 »). Adresse 127.0.0.1 partout : proxy_mode inactif (étape 8) — fail2ban bannirait nginx lui-même."
            echo "    4) La jail elle-même : « fail2ban-client status odoo-auth » (Total failed ≥ 1 après l'essai). ATTENTION : une adresse de la liste blanche de l'équipe est IGNORÉE par fail2ban"
            echo "       (ignoreip) : depuis votre poste d'équipe, « Total failed » reste à 0, c'est NORMAL. Pour voir la jail compter, essayer depuis une adresse hors liste (cellulaire, autre réseau)."
        fi
    else
        # Most frequent cause: fail2ban is not started (no socket); otherwise, configuration error.
        # "systemctl is-active" DISPLAYS the state AND returns a non-zero code if it is not active: read into a variable.
        f2b_etat=""; command -v systemctl >/dev/null 2>&1 && { f2b_etat=$(systemctl is-active fail2ban 2>/dev/null) || true; }
        if [[ -n "$f2b_etat" && "$f2b_etat" != "active" ]]; then
            echo "${C_RED}Jails fail2ban installés, mais fail2ban n'est PAS démarré ($f2b_etat) : aucune jail n'est active.${C_RESET}"
            echo "    Démarrer et activer au démarrage : systemctl enable --now fail2ban"
            echo "    Puis vérifier                    : fail2ban-client status"
        else
            echo "${C_RED}Jails fail2ban installés, mais le rechargement a échoué.${C_RESET}"
            f2b_test=$(run fail2ban-client -t 2>&1 | grep -iE 'error|erreur|fail|not found|No such|unable' | head -5) || f2b_test=""
            [[ -n "$f2b_test" ]] && printf '    %s\n' "Test de la configuration (fail2ban-client -t) :" && printf '      %s\n' "$f2b_test"
            echo "    Détail : journalctl -u fail2ban -n 30 ; puis fail2ban-client reload"
        fi
    fi
fi

if [[ "$CHECK_ONLY" != "1" ]]; then update_trace end "$FAIL"; fi
exit $(( FAIL > 0 ? 1 : 0 ))
