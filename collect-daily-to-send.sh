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
# collect-daily-to-send.sh - run on the Proxmox host (root). ONE file to send every day for the analysis of the servers:
#   DEST/collect-daily-to-send.HOST.YYYY-MM-DD__HH.tar   (HH: hour of the start; mode 600, a suffix -2, -3... when the hour has one)
#   Not compressed as a whole: the archives inside are already in xz (99 % of the size), a second xz gains about 1 %.
# What it holds:
#   status.txt          status of each program: those of RUN_1, RUN_2... with their exit code, the timers of each machine, the files that they must
#                       have written, and the archives of this file: [OK], [ATTN] or [FAIL]
#   programs/           output of each program of RUN_1, RUN_2...
#   errors/             MACHINE-TIMER.log: why a timer did not end with code 0 (its report, otherwise its journal); the main lines are also in status.txt
#   README.txt          what is inside, and the question to ask with the file
#   MANIFEST.txt        host, period, versions, what is missing, then size and SHA-256 of every file
#   changes.txt         what changed since the previous file: accounts, open ports, firewall, SSH, certificates, addresses, Docker (without the bans)
#   collection.txt      the output of collect-all-advise.sh, which does the main collection
#   archives/           reports, raw logs of the host, of the containers and of the virtual machines, SQL evidence (*.tar.xz, last LOG_DAYS days)
#   state/GUEST/        firewall, ports, accounts, certificates, disks of each machine, ready to read; log-summary.txt: its journal in one page
#   host/               overview of pve-watch.py, health of host-perf-audit.py, events of glances-events.py, storages, pools, warnings of the journal, configuration of Proxmox
#                       (firewall, guests, storages, jobs; passwords and tokens masked), last report of pve-security-audit.py
# RUN_1, RUN_2... (configuration only): programs of the suite run first, one after the other, so that their logs are complete in the file of the day.
# The collection itself only reads: nothing is changed in the guests, except by the programs of RUN_N (--apply-security...). Real addresses, names and e-mails are in the file: send it to someone you trust only.
#
# First run on a terminal: a few questions (Enter = the value suggested), then the configuration file is written; --setup asks them again.
# Configuration: /etc/default/app-default.conf (LANGUAGE, VERBOSE only), /etc/default/collect-daily-to-send.conf, ~/.app-default.conf, then
# ~/.collect-daily-to-send.conf (the last one wins; -c FILE: that file ALONE; the command line wins). Keys: DAYS=2 (period of the reports),
# DEST= (folder), KEEP=7 (files kept), LANGUAGE, LOG_DAYS=3 (raw logs), MIN_FREE_MB=2048 (disk space of the host), RUN_1 to RUN_20 (programs run first), RUN_TIMEOUT=120 (minutes, each),
# SEND_USER= (account that takes the file: read access by ACL), THEME, TIMER_TIME=06:30, VERBOSE.
# ========================================================================================================================
set -euo pipefail

readonly SCRIPT_VERSION="1.21.20270101.212714"
readonly SCRIPT_NAME="collect-daily-to-send"
readonly SCRIPT_COLLECTE="collect-all-advise"
SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
readonly SCRIPT_DIR
readonly CHANGELOG_FILE="$SCRIPT_DIR/CHANGELOG.md"
ETC_DEFAULT="${NGINX_TOOLS_ETC_DEFAULT:-/etc/default}"
SYSTEMD_DIR="${NGINX_TOOLS_SYSTEMD_DIR:-/etc/systemd/system}"
STATE_DIR="${NGINX_TOOLS_VAR_ROOT:-/var/lib}/$SCRIPT_NAME"        # the variables below: tests only
COLLECTOR="${COLLECT_DAILY_COLLECTOR:-$SCRIPT_DIR/$SCRIPT_COLLECTE.sh}"
TOOLS_DIR="${COLLECT_DAILY_TOOLS:-$SCRIPT_DIR}"
PVE_DIR="${PVE_TOOLS_PVE_DIR:-/etc/pve}"
AUDIT_REPORTS="${COLLECT_DAILY_AUDIT_REPORTS:-/var/log/pve-security-audit}"

DAYS=2; LOG_DAYS=3; KEEP=7; DEST=""; TIMER_TIME="06:30"; VERBOSE=0
RUN_TIMEOUT=120; SEND_USER=""; DO_RUN=1; MIN_FREE_MB=2048
declare -A RUNS=()          # RUN_1... of the configuration: number -> command
LANGUE=""; LANGUE_CONFIG=""; LANGUE_CLI=""; CONFIG_EXPLICITE=""
CONF_LUES=()
MANQUES=()                 # what could not be collected, shown at the end and written in MANIFEST.txt

# Common option --color WHEN (apps/_color.sh): COLOR_ON=1 when the colors are written (--color, NO_COLOR, COLOR, then the terminal).
COLOR_ON=0
if [[ -r "$SCRIPT_DIR/apps/_color.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_color.sh"
    color_decide collect-daily-to-send "$@"
elif [[ -t 1 && -z "${NO_COLOR:-}" ]]; then COLOR_ON=1; fi
if (( COLOR_ON )); then
    C_FAIL=$'\e[31m'; C_OK=$'\e[32m'; C_WARN=$'\e[33m'; C_OPT=$'\e[1;36m'; C_RESET=$'\e[0m'
else
    C_FAIL=""; C_OK=""; C_WARN=""; C_OPT=""; C_RESET=""
fi
if [[ -r "$SCRIPT_DIR/apps/_theme.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_theme.sh"
    theme_appliquer collect-daily-to-send "$@"
fi

# t FR EN: the text in the language of the messages.
t() { if [[ "$LANGUE" == en ]]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }
ok() { printf '%s\n' "${C_OK}[OK]${C_RESET}   $1"; }
manque() { MANQUES+=("$1"); printf '%s\n' "${C_WARN}[ATTN]${C_RESET} $1"; }
usage_erreur() { printf '%s\n' "$1" >&2; exit 2; }

lire_config() {
    local f ligne cle valeur commun
    local -a fichiers=("$ETC_DEFAULT/app-default.conf" "$ETC_DEFAULT/$SCRIPT_NAME.conf" "${HOME:-/root}/.app-default.conf" "${HOME:-/root}/.$SCRIPT_NAME.conf")
    if [[ -n "$CONFIG_EXPLICITE" ]]; then fichiers=("$CONFIG_EXPLICITE"); fi
    for f in "${fichiers[@]}"; do
        [[ -r "$f" ]] || continue
        CONF_LUES+=("$f")
        commun=0
        if [[ -z "$CONFIG_EXPLICITE" && "$f" == *app-default.conf ]]; then commun=1; fi
        while IFS= read -r ligne || [[ -n "$ligne" ]]; do
            ligne="${ligne%%#*}"
            [[ "$ligne" == *=* ]] || continue
            cle="${ligne%%=*}"; cle="${cle//[[:space:]]/}"
            valeur="${ligne#*=}"; valeur="${valeur#"${valeur%%[![:space:]]*}"}"; valeur="${valeur%"${valeur##*[![:space:]]}"}"
            valeur="${valeur#[\"\']}"; valeur="${valeur%[\"\']}"
            case "$cle" in
                LANGUAGE|LANG) case "$valeur" in "") ;; auto) LANGUE_CONFIG="" ;; C|C.*|POSIX) LANGUE_CONFIG=en ;; *) LANGUE_CONFIG="$valeur" ;; esac; continue ;;
                VERBOSE) case "${valeur,,}" in yes|oui|true|1) VERBOSE=1 ;; *) VERBOSE=0 ;; esac; continue ;;
            esac
            if (( commun )) || [[ -z "$valeur" ]]; then continue; fi
            case "$cle" in
                DAYS) DAYS="$valeur" ;;
                DEST) DEST="$valeur" ;;
                KEEP) KEEP="$valeur" ;;
                LOG_DAYS) LOG_DAYS="$valeur" ;;
                MIN_FREE_MB) MIN_FREE_MB="$valeur" ;;
                RUN_TIMEOUT) RUN_TIMEOUT="$valeur" ;;
                RUN_[1-9]|RUN_1[0-9]|RUN_20) RUNS["${cle#RUN_}"]="$valeur" ;;
                SEND_USER) SEND_USER="$valeur" ;;
                TIMER_TIME) TIMER_TIME="$valeur" ;;
            esac
        done < "$f"
    done
}

# dest_defaut: audit/collect-daily-to-send in the home folder of SEND_USER (by default the user who ran sudo).
dest_defaut() {
    local h=""
    if [[ -n "$SEND_USER" ]]; then h="$(getent passwd "$SEND_USER" 2>/dev/null | cut -d: -f6 || true)"; fi
    printf '%s' "${h:-${HOME:-/root}}/audit/$SCRIPT_NAME"
}

aide() {
    local o
    printf '%s\n' "$(t "Usage : " "Usage: ")$SCRIPT_NAME.sh [OPTION]..." \
        "$(t "Un seul fichier .tar à envoyer chaque jour pour l'analyse des serveurs (hôte Proxmox, root)." "One .tar file to send every day for the analysis of the servers (Proxmox host, root).")" "" \
        "$(t "Options (par ordre alphabétique) :" "Options (alphabetical order):")"
    while IFS= read -r o; do
        if [[ "$LANGUE" == en ]]; then o="${o:0:29}${o#* @@ }"; else o="${o% @@ *}"; fi
        printf '  %s%s%s%s\n' "$C_OPT" "${o:0:29}" "$C_RESET" "${o:29}"
    done <<'EOF'
--changelog                  journal des modifications de ce programme @@ change log of this program
--color WHEN                 couleurs : auto = sur un terminal seulement (défaut) ; always = aussi dans un tube ou un fichier (--color always | less -R) ; never = aucune (clé COLOR) @@ colors: auto = on a terminal only (default); always = also in a pipe or a file (--color always | less -R); never = none (key COLOR)
-c, --config FILE            ce fichier de configuration SEUL @@ this configuration file ONLY
--config-merge               réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut, en gardant ses valeurs, puis quitte @@ rewrites the configuration file from the NEW default configuration, keeping its values, then exits
--days N                     période des rapports en jours, de 1 à 366 (défaut 2 ; clé DAYS) @@ period of the reports in days, 1 to 366 (default 2; key DAYS)
--dest DIR                   dossier du fichier à envoyer (défaut : ~/audit/collect-daily-to-send ; clé DEST) @@ folder of the file to send (default: ~/audit/collect-daily-to-send; key DEST)
-h, --help                   affiche cette aide et quitte @@ show this help and exit
--install-timer              installe un minuteur systemd quotidien à TIMER_TIME (root) @@ install a daily systemd timer at TIMER_TIME (root)
--keep N                     nombre de fichiers gardés, de 1 à 366 (défaut 7 ; clé KEEP) @@ number of files kept, 1 to 366 (default 7; key KEEP)
--lang fr|en                 langue des messages et des rapports (clé LANGUAGE) @@ language of the messages and the reports (key LANGUAGE)
--log-days N                 journaux bruts des N derniers jours, de 1 à 366 (défaut 3 ; clé LOG_DAYS) @@ raw logs of the last N days, 1 to 366 (default 3; key LOG_DAYS)
--menu                       menu interactif des opérations courantes (dialog si installé ; terminal requis) @@ interactive menu of the common operations (dialog if installed; terminal required)
--no-run                     ne lance pas les programmes RUN_1, RUN_2... de la configuration : collecte seulement @@ do not run the programs RUN_1, RUN_2... of the configuration: collection only
--report-err                 rapport d'erreurs à copier-coller à la fin @@ error report to copy and paste at the end
--send-user USER             compte qui transfère le fichier : accès en lecture par ACL (défaut : l'utilisateur de sudo ; clé SEND_USER) @@ account that transfers the file: read access by ACL (default: the user of sudo; key SEND_USER)
--setup                      pose les questions du premier lancement, écrit le fichier de configuration, puis quitte (terminal requis) @@ ask the questions of the first run, write the configuration file, then exit (terminal required)
--theme N                    thème de couleurs, de 0 à 4 : 0 couleurs du terminal (défaut ; clé THEME) @@ color theme, 0 to 4: 0 terminal colors (default; key THEME)
--uninstall-timer            retire le minuteur systemd (root) @@ remove the systemd timer (root)
-v, --verbose                affiche chaque commande lancée (clé VERBOSE) @@ show each command run (key VERBOSE)
--version                    affiche la version et quitte @@ show the version and exit
EOF
    printf '\n%s\n' "$(t "Configuration lue : /etc/default/collect-daily-to-send.conf, puis ~/.collect-daily-to-send.conf (le dernier l'emporte)." "Configuration read: /etc/default/collect-daily-to-send.conf, then ~/.collect-daily-to-send.conf (the last one wins).")" \
        "$(t "Codes de sortie : 0 complet ; 1 fichier non créé ; 2 usage ; 3 fichier créé, mais incomplet ou avec des [FAIL] dans status.txt." "Exit codes: 0 complete; 1 file not created; 2 usage; 3 file created, but incomplete or with [FAIL] in status.txt.")"
}

afficher_changelog() {
    [[ -r "$CHANGELOG_FILE" ]] || { echo "CHANGELOG.md: $(t "fichier introuvable" "file not found")" >&2; return 1; }
    awk -v cle="## $SCRIPT_NAME.sh" '/^## /{dans = ($0 == cle); if (dans) print; next} dans' "$CHANGELOG_FILE" 2>/dev/null \
        | sed -E "s/^(### )([0-9]+[.][0-9]+[.][0-9]{8}[.][0-9]{6})/\1${C_OPT}\2${C_RESET}/" 2>/dev/null || true
}

entier() { [[ "$1" =~ ^[0-9]{1,3}$ ]] && (( 10#$1 >= 1 && 10#$1 <= 366 )); }

installer_minuteur() {
    if (( EUID != 0 )) && [[ -z "${NGINX_TOOLS_SYSTEMD_DIR:-}" ]]; then printf '%s\n' "[ATTN] $(t "le minuteur demande root" "the timer needs root")" >&2; return 1; fi
    mkdir -p "$SYSTEMD_DIR"
    { printf '%s\n' "[Unit]" "Description=One file a day to send for the analysis of the servers" "Wants=network-online.target" "After=network-online.target" "" \
        "[Service]" "Type=oneshot" "Nice=10" "IOSchedulingClass=idle" "TimeoutStartSec=infinity" \
        "# 3: the file is created, status.txt says what to look at. The service fails only without a file." "SuccessExitStatus=3"
      # the user of sudo at the installation is given to the run, which has none
      printf 'ExecStart=%s --dest "%s"%s\n' "$SCRIPT_DIR/$SCRIPT_NAME.sh" "$DEST" "${SEND_USER:+ --send-user $SEND_USER}"; } > "$SYSTEMD_DIR/$SCRIPT_NAME.service"
    printf '%s\n' "[Unit]" "Description=$SCRIPT_NAME every day at $TIMER_TIME" "" "[Timer]" "OnCalendar=*-*-* $TIMER_TIME:00" "Persistent=true" "" \
        "[Install]" "WantedBy=timers.target" > "$SYSTEMD_DIR/$SCRIPT_NAME.timer"
    if [[ -z "${NGINX_TOOLS_SYSTEMD_DIR:-}" ]]; then systemctl daemon-reload && systemctl enable --now "$SCRIPT_NAME.timer" || return 1; fi
    ok "$(t "minuteur installé : chaque jour à $TIMER_TIME, fichier dans $DEST" "timer installed: every day at $TIMER_TIME, file in $DEST")"
}

desinstaller_minuteur() {
    if (( EUID != 0 )) && [[ -z "${NGINX_TOOLS_SYSTEMD_DIR:-}" ]]; then printf '%s\n' "[ATTN] $(t "le minuteur demande root" "the timer needs root")" >&2; return 1; fi
    if [[ -z "${NGINX_TOOLS_SYSTEMD_DIR:-}" ]]; then systemctl disable --now "$SCRIPT_NAME.timer" >/dev/null 2>&1 || true; fi
    rm -f "${SYSTEMD_DIR:?}/${SCRIPT_NAME:?}.service" "${SYSTEMD_DIR:?}/${SCRIPT_NAME:?}.timer"
    if [[ -z "${NGINX_TOOLS_SYSTEMD_DIR:-}" ]]; then systemctl daemon-reload || true; fi
    ok "$(t "minuteur retiré" "timer removed")"
}

# releve FILE SECONDS COMMAND...: the output of a read-only command in host/FILE; nothing when the command does not exist here.
releve() {
    local fichier="$OUT/host/$1" delai="$2" rc=0
    shift 2
    command -v "$1" >/dev/null 2>&1 || return 0
    if (( VERBOSE )); then printf '+ %s\n' "$*" >&2; fi
    { printf '$ %s\n' "$*"; timeout --foreground "$delai" nice -n 10 "$@" </dev/null 2>&1; } >> "$fichier" || rc=$?
    printf '\n' >> "$fichier"
    if (( rc == 124 )); then manque "host/${fichier##*/} : $* : $(t "arrêtée après $delai s" "stopped after $delai s")"; fi
    return 0                  # another exit code is a result (pve-watch.py: 1 or 2 when it finds a problem)
}

# ---------------------------------------------------------------------------------------------------- first run: the questions
# demander QUESTION DEFAULT: the answer read on the terminal in REPONSE; Enter gives DEFAULT. No answer (closed terminal): nothing is written.
demander() {
    REPONSE=""
    if ! { tty_ligne; read -e -r -p "  $1 [${2:-$(t "aucun" "none")}] : " REPONSE; } </dev/tty 2>/dev/tty; then
        printf '\n%s\n' "$(t "Interrompu : rien n'a été écrit." "Interrupted: nothing was written.")" >&2; exit 2
    fi
    REPONSE="${REPONSE#"${REPONSE%%[![:space:]]*}"}"; REPONSE="${REPONSE%"${REPONSE##*[![:space:]]}"}"
    REPONSE="${REPONSE:-$2}"
}
# oui QUESTION yes|no: 0 for yes.
oui() {
    while :; do
        demander "$1" "$(if [[ "$2" == yes ]]; then t "oui" "yes"; else t "non" "no"; fi)"
        case "${REPONSE,,}" in o|oui|y|yes) return 0 ;; n|non|no) return 1 ;; esac
        printf '  %s\n' "$(t "répondre oui ou non" "answer yes or no")"
    done
}
demander_nombre() {
    while :; do
        demander "$1" "$2"
        if entier "$REPONSE"; then REPONSE="$((10#$REPONSE))"; return 0; fi
        printf '  %s\n' "$(t "nombre de 1 à 366 attendu" "number from 1 to 366 expected")"
    done
}

compte_valide() { [[ "$1" =~ ^[a-z_][a-z0-9_-]*$ ]] && getent passwd "$1" >/dev/null; }

# compte_propose: the user of sudo, otherwise the first person of the group sudo, otherwise the first account of a person.
compte_propose() {
    local u
    if [[ -n "$SEND_USER" ]]; then printf '%s' "$SEND_USER"; return 0; fi
    if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then printf '%s' "$SUDO_USER"; return 0; fi
    while IFS= read -r u; do
        if [[ -n "$u" ]] && compte_valide "$u" && (( $(id -u "$u") >= 1000 )); then printf '%s' "$u"; return 0; fi
    done < <(getent group sudo 2>/dev/null | cut -d: -f4 | tr ',' '\n')
    getent passwd | awk -F: '$3 >= 1000 && $3 < 60000 && $7 !~ /(nologin|false)$/ {printf "%s", $1; exit}' || true
}

# conteneur_propose: the container already set for the HTML pages, otherwise the running Odoo container that is not a development one.
conteneur_propose() {
    local n
    n="$(sed -nE 's/^[[:space:]]*HTML_ODOO_LXC=[[:space:]"]*([0-9]+).*/\1/p' "$ETC_DEFAULT/pve-security-audit.conf" "$ETC_DEFAULT/$SCRIPT_COLLECTE.conf" 2>/dev/null | head -n 1 || true)"
    if [[ -z "$n" ]] && command -v pct >/dev/null 2>&1; then
        n="$(pct list 2>/dev/null | awk 'NR > 1 && $2 == "running" && tolower($NF) ~ /odoo/ && tolower($NF) !~ /dev|test/ {print $1; exit}' || true)"
    fi
    printf '%s' "$n"
}

# regler FILE KEY VALUE: the key in the file: its line is replaced, active or commented, otherwise added at the end.
regler() {
    CLE="$2" VALEUR="$3" awk 'BEGIN {k = ENVIRON["CLE"]; v = ENVIRON["VALEUR"]}
        {l[NR] = $0; if (index($0, k "=") == 1) actif = NR; else if (index($0, "#" k "=") == 1 && !modele) modele = NR}
        END {n = actif ? actif : modele; for (i = 1; i <= NR; i++) print (i == n) ? k "=" v : l[i]; if (!n) print k "=" v}' "$1" > "$1.new" && cat "$1.new" > "$1"
    rm -f "${1:?}.new"
}

# configurer: the questions, a summary, then the configuration file. An existing file is copied first (/etc/default/old-cfg/FILE.bak-DATE); its other keys are kept.
FAIRE_MINUTEUR=0
configurer() {
    local cible modele tmp n numero="" audit="" lxc="" securite=yes mises=yes page heure dest_defaut_actuel
    if (( EUID == 0 )) || [[ -n "${NGINX_TOOLS_ETC_DEFAULT:-}" ]]; then cible="$ETC_DEFAULT/$SCRIPT_NAME.conf"; else cible="${HOME:-/root}/.$SCRIPT_NAME.conf"; fi
    printf '\n%s\n' "$(t "Configuration de $SCRIPT_NAME.sh (Entrée = valeur entre crochets)" "Configuration of $SCRIPT_NAME.sh (Enter = value between brackets)")"
    if [[ -z "$LANGUE_CLI" ]]; then
        while :; do
            demander "$(t "Langue des messages et des rapports, fr ou en" "Language of the messages and the reports, fr or en")" "$LANGUE"
            case "${REPONSE,,}" in fr*) LANGUE=fr; break ;; en*) LANGUE=en; break ;; esac
        done
    fi
    while :; do
        demander "$(t "Compte qui transfère le fichier (accès en lecture)" "Account that transfers the file (read access)")" "$(compte_propose)"
        if [[ -z "$REPONSE" ]] || compte_valide "$REPONSE"; then SEND_USER="$REPONSE"; break; fi
        printf '  %s\n' "$(t "compte inconnu sur cet hôte" "unknown account on this host") : $REPONSE"
    done
    dest_defaut_actuel="${DEST:-$(dest_defaut)}"
    while :; do
        demander "$(t "Dossier du fichier à envoyer" "Folder of the file to send")" "$dest_defaut_actuel"
        if [[ "$REPONSE" == /?* && "$REPONSE" != *[\"\$\\%#]* ]]; then DEST="$REPONSE"; break; fi
        printf '  %s\n' "$(t "chemin absolu attendu" "absolute path expected")"
    done
    while :; do
        demander "$(t "Heure du passage quotidien, HH:MM" "Time of the daily run, HH:MM")" "$TIMER_TIME"
        heure="$REPONSE"
        if [[ "$heure" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]]; then TIMER_TIME="$heure"; break; fi
        printf '  %s\n' "$(t "HH:MM attendu, par exemple 06:30" "HH:MM expected, for instance 06:30")"
    done
    demander_nombre "$(t "Période des rapports, en jours" "Period of the reports, in days")" "$DAYS"; DAYS="$REPONSE"
    demander_nombre "$(t "Journaux bruts, en jours (plus de jours : fichier plus gros)" "Raw logs, in days (more days: bigger file)")" "$LOG_DAYS"; LOG_DAYS="$REPONSE"
    demander_nombre "$(t "Nombre de fichiers gardés" "Number of files kept")" "$KEEP"; KEEP="$REPONSE"

    # the audit of the morning: the number that already runs it, otherwise the first free one
    for n in "${!RUNS[@]}"; do if [[ "${RUNS[$n]}" == pve-security-audit.py* ]]; then numero="$n"; audit=" ${RUNS[$n]} "; fi; done
    if [[ -z "$numero" ]]; then for ((numero = 1; numero < 20; numero++)); do [[ -n "${RUNS[$numero]:-}" ]] || break; done
    else
        [[ "$audit" == *" --apply-security "* ]] || securite=no
        [[ "$audit" == *" --apply-updates "* ]] || mises=no
    fi
    if oui "$(t "Lancer pve-security-audit.py chaque matin avant la collecte ?" "Run pve-security-audit.py every morning before the collection?")" yes; then
        RUNS[$numero]="pve-security-audit.py"
        while :; do
            demander "$(t "Conteneur LXC d'Odoo qui reçoit la page HTML (non : pas de page)" "LXC container of Odoo that receives the HTML page (no: no page)")" "$(conteneur_propose)"
            page="${REPONSE,,}"
            if [[ -z "$page" || "$page" == non || "$page" == no || "$page" == n ]]; then break; fi
            if [[ "$page" =~ ^[1-9][0-9]{0,8}$ ]]; then lxc="$page"; RUNS[$numero]+=" --html-odoo --html-odoo-lxc $lxc"; break; fi
            printf '  %s\n' "$(t "numéro de conteneur attendu, ou non" "number of a container expected, or no")"
        done
        printf '  %s\n' "${C_WARN}[ATTN]${C_RESET} $(t "les deux questions suivantes modifient TOUS les invités, production comprise, sans demander chaque matin" "the next two questions change ALL the guests, production included, without asking every morning")"
        if oui "$(t "Installer chaque matin les mises à jour de sécurité ?" "Install the security updates every morning?")" "$securite"; then
            RUNS[$numero]+=" --apply-security"
            if oui "$(t "Installer aussi les autres mises à jour (sans redémarrage) ?" "Install the other updates too (without a reboot)?")" "$mises"; then RUNS[$numero]+=" --apply-updates"; fi
        fi
    else
        RUNS[$numero]=""
    fi

    printf '\n%s\n' "$(t "Ce qui sera écrit dans" "What will be written in") $cible :"
    printf '    %s\n' "LANGUAGE=$LANGUE" "SEND_USER=$SEND_USER" "DEST=$DEST" "TIMER_TIME=$TIMER_TIME" "DAYS=$DAYS" "LOG_DAYS=$LOG_DAYS" "KEEP=$KEEP" "RUN_$numero=${RUNS[$numero]}"
    if ! oui "$(t "Écrire ce fichier ?" "Write this file?")" yes; then printf '%s\n' "$(t "Rien n'a été écrit." "Nothing was written.")"; exit 0; fi

    mkdir -p "$(dirname "$cible")"
    tmp="$(mktemp)"
    modele="$SCRIPT_DIR/doc/$LANGUE/$SCRIPT_NAME.conf.example"
    if [[ -s "$cible" ]]; then cat "$cible" > "$tmp"
    elif [[ -r "$modele" ]]; then cat "$modele" > "$tmp"; fi
    regler "$tmp" LANGUAGE "$LANGUE"; regler "$tmp" SEND_USER "$SEND_USER"; regler "$tmp" DEST "$DEST"; regler "$tmp" TIMER_TIME "$TIMER_TIME"
    regler "$tmp" DAYS "$DAYS"; regler "$tmp" LOG_DAYS "$LOG_DAYS"; regler "$tmp" KEEP "$KEEP"; regler "$tmp" "RUN_$numero" "${RUNS[$numero]}"
    if [[ -s "$cible" && "$(cat "$tmp")" != "$(cat "$cible")" ]]; then          # 1.16: no copy when nothing changes
        if declare -F config_old_copy >/dev/null; then config_old_copy "$cible" >/dev/null          # 1.15: /etc/default/old-cfg
        else cp -p "$cible" "$cible.bak-$(date +%Y%m%d-%H%M%S)"; fi
    fi
    if ! cat "$tmp" > "$cible"; then rm -f "${tmp:?}"; usage_erreur "$(t "fichier non écrit" "file not written") : $cible"; fi
    rm -f "${tmp:?}"
    chmod 0644 "$cible"
    ok "$(t "configuration écrite" "configuration written") : $cible"
    if [[ " ${CONF_LUES[*]:-} " != *" $cible "* ]]; then CONF_LUES+=("$cible"); fi
    if [[ -z "${RUNS[$numero]}" ]]; then unset "RUNS[$numero]"; fi
    if [[ -n "$lxc" && ! -s "${COLLECT_DAILY_HTML_PASSWORD:-/etc/pve-security-audit/html-odoo.password}" ]]; then
        printf '%s\n' "${C_WARN}[ATTN]${C_RESET} $(t "les pages HTML demandent un mot de passe, à créer une fois" "the HTML pages need a password, to create once") : pve-security-audit.py --html-odoo-password"
    fi

    if [[ "$ACTION" != installer ]] && oui "$(t "Créer le fichier automatiquement chaque jour à $TIMER_TIME (minuteur systemd) ?" "Create the file automatically every day at $TIMER_TIME (systemd timer)?")" yes; then FAIRE_MINUTEUR=1; fi
    if [[ "$ACTION" == collecter ]]; then
        if ! oui "$(t "Lancer une première collecte maintenant (environ 20 minutes) ?" "Run a first collection now (about 20 minutes)?")" yes; then ACTION=fini
        elif (( DO_RUN == 1 && ${#RUNS[@]} > 0 )) && ! oui "$(t "Lancer AUSSI maintenant les programmes du matin (mises à jour comprises) ?" "ALSO run the programs of the morning now (updates included)?")" no; then DO_RUN=0; fi
    fi
    echo
}

# premier_lancement: 0 when no configuration file of this program exists (system or user), on a terminal, for a run that collects or installs.
premier_lancement() {
    [[ "$ACTION" == collecter || "$ACTION" == installer ]] || return 1
    [[ -z "$CONFIG_EXPLICITE" && -z "${COLLECT_NO_PROMPT:-}" && "${NGINX_TOOLS_CONFIG_CREER:-}" != 0 ]] || return 1
    [[ ! -e "$ETC_DEFAULT/$SCRIPT_NAME.conf" && ! -e "${HOME:-/root}/.$SCRIPT_NAME.conf" ]] || return 1
    terminal
}
terminal() { [[ -t 0 && -t 1 ]] && { : </dev/tty; } 2>/dev/null; }

# statut LEVEL MACHINE NAME TEXT: one line of status.txt (ok, attn, fail, info), shown in color; the failures count in the exit code.
ECHECS=0; ATTENTIONS=0
statut() {
    local etiquette couleur="" ligne
    case "$1" in
        ok) etiquette="[OK]  "; couleur="$C_OK" ;;
        attn) etiquette="[ATTN]"; couleur="$C_WARN"; ATTENTIONS=$((ATTENTIONS + 1)) ;;
        fail) etiquette="[FAIL]"; couleur="$C_FAIL"; ECHECS=$((ECHECS + 1)) ;;
        *) etiquette="[i]   " ;;
    esac
    printf -v ligne '%-16s %-30s %s' "$2" "$3" "$4"
    printf '%s %s\n' "$etiquette" "$ligne" >> "$OUT/status.txt"
    printf '  %s%s%s %s\n' "$couleur" "$etiquette" "${couleur:+$C_RESET}" "$ligne"
}
titre_statut() { printf '\n%s\n' "$1" >> "$OUT/status.txt"; printf '%s\n' "$1"; }

# verifier_runs: only programs of the suite, with plain arguments; they are started without a shell.
verifier_runs() {
    local n
    for n in "${!RUNS[@]}"; do
        [[ "${RUNS[$n]}" =~ ^[a-z0-9-]+\.(py|sh)([[:space:]]+[A-Za-z0-9=._:/,@+-]+)*$ && "${RUNS[$n]%% *}" != "$SCRIPT_NAME.sh" ]] \
            || usage_erreur "RUN_$n : $(t "programme de la suite et options simples attendus, reçu" "program of the suite and plain options expected, got") ${RUNS[$n]}"
    done
}

# lancer_programmes: RUN_1, RUN_2... in order; output in programs/NN-NAME.log, then status: exit code, warnings, files written.
lancer_programmes() {
    local n nom journal debut fin code niveau texte avertissements lxc f
    local -a mots
    (( DO_RUN == 1 && ${#RUNS[@]} > 0 )) || return 0
    mkdir -p "$OUT/programs"
    titre_statut "$(t "Programmes lancés avant la collecte (RUN_1, RUN_2...)" "Programs run before the collection (RUN_1, RUN_2...)")"
    while IFS= read -r n; do
        read -ra mots <<< "${RUNS[$n]}"
        nom="${mots[0]}"
        printf -v journal '%s/programs/%02d-%s.log' "$OUT" "$n" "${nom%.*}"
        if [[ ! -f "$TOOLS_DIR/$nom" ]]; then statut fail "$HOTE" "$nom" "$(t "programme absent de" "program missing in") $TOOLS_DIR"; continue; fi
        printf '%s\n' "    $(date +%H:%M) $nom ${mots[*]:1}"
        debut="$(date +%s)"; code=0
        printf '%s\n' "$ ${mots[*]}" "# $(date '+%Y-%m-%d %H:%M:%S %Z')" > "$journal"
        if [[ "$nom" == *.py ]]; then mots=(python3 "$TOOLS_DIR/$nom" "${mots[@]:1}"); else mots=(bash "$TOOLS_DIR/$nom" "${mots[@]:1}"); fi
        NO_COLOR=1 COLLECT_NO_PROMPT=1 timeout --foreground -k 60 "${RUN_TIMEOUT}m" "${mots[@]}" </dev/null >> "$journal" 2>&1 9>&- || code=$?
        fin="$(date +%s)"
        printf '%s\n' "# $(date '+%Y-%m-%d %H:%M:%S %Z') exit code $code" >> "$journal"
        # exit code 1 of the programs of the suite: it ran, and found something to look at
        case "$code" in
            0) niveau=ok; texte="$(t "terminé" "done")" ;;
            1) niveau=attn; texte="$(t "terminé, quelque chose à regarder" "done, something to look at")" ;;
            124|137) niveau=fail; texte="$(t "arrêté après $RUN_TIMEOUT min" "stopped after $RUN_TIMEOUT min")" ;;
            *) niveau=fail; texte="$(t "en échec" "failed")" ;;
        esac
        avertissements="$(grep -cE '^(WARNING|ATTENTION|AVERTISSEMENT)' "$journal" || true)"
        if (( avertissements > 0 )); then
            if [[ "$niveau" == ok ]]; then niveau=attn; fi
            texte+=", $avertissements $(t "avertissement(s)" "warning(s)")"
        fi
        statut "$niveau" "$HOTE" "$nom" "code $code, $(( (fin - debut + 59) / 60 )) min, $texte : programs/${journal##*/}"
        if [[ "$niveau" != ok ]]; then lignes_erreur "$journal" | detail_statut; fi
        if [[ "$nom" == pve-security-audit.py && " ${RUNS[$n]} " != *" --no-report "* ]]; then
            f="$(find "$AUDIT_REPORTS" -maxdepth 1 -type f -name 'pve-security-audit-2*.txt' -size +0 -newermt "@$((debut - 1))" 2>/dev/null | sort | tail -n 1 || true)"
            if [[ -n "$f" ]]; then statut ok "$HOTE" "  $(t "rapport" "report")" "$f"
            else statut fail "$HOTE" "  $(t "rapport" "report")" "$(t "aucun rapport écrit dans" "no report written in") $AUDIT_REPORTS"; fi
            lxc=""
            if [[ " ${RUNS[$n]} " =~ \ --html-odoo-lxc[=\ ]([0-9]+)\  ]]; then lxc="${BASH_REMATCH[1]}"; fi
            if [[ -n "$lxc" ]]; then
                f="$(pct exec "$lxc" -- find /var/lib/pve-security-audit-report -type f -name '*.html' -size +0 -newermt "@$((debut - 1))" </dev/null 2>/dev/null | sort | tail -n 1 || true)"
                if [[ -n "$f" ]]; then statut ok "LXC $lxc" "  $(t "page HTML d'Odoo" "HTML page of Odoo")" "$f"
                else statut fail "LXC $lxc" "  $(t "page HTML d'Odoo" "HTML page of Odoo")" "$(t "aucune page écrite, voir le journal du programme" "no page written, see the log of the program")"; fi
            fi
        fi
    done < <(printf '%s\n' "${!RUNS[@]}" | sort -n)
}

# lignes_erreur FILE: the lines of a report that say what is wrong: failures; without any, warnings. In a report by machine ("=== MACHINE ==="), the
# name of the machine comes first on the actions to do ("    * ..."). Colors removed, each line once.
lignes_erreur() {
    local texte trouve
    texte="$(sed -E 's/\x1b\[[0-9;]*m//g' "$1" 2>/dev/null || true)"
    trouve="$(awk '/^=== .* ===$/ {titre = $0; gsub(/^=== | ===$/, "", titre)}
        /^=== (VERDICT|GLOBAL)/ || /\[(FAIL|ÉCHEC|ERROR|ERREUR)\]/ || /^(ERROR|ERREUR|FATAL|CRITICAL|Traceback|WARNING|ATTENTION|AVERTISSEMENT)/ {sub(/^[ \t]+/, ""); print; next}
        /^ +\* / {sub(/^ +\* /, ""); print titre " : " $0}' <<<"$texte" | awk '!vu[$0]++')"
    if [[ -z "$trouve" ]]; then trouve="$(grep -F '[ATTN]' <<<"$texte" | sed -E 's/^[[:space:]]+//' | awk '!vu[$0]++' || true)"; fi
    printf '%s' "${trouve:+$trouve$'\n'}"
}

# detail_statut: the lines read on the input, under the line of status.txt just written and on the screen (8 at most, cut at 300 characters).
detail_statut() {
    local ligne n=0
    while IFS= read -r ligne; do
        n=$((n + 1))
        if (( n > 8 )); then continue; fi
        if (( ${#ligne} > 300 )); then ligne="${ligne:0:300}..."; fi
        printf '           > %s\n' "$ligne" >> "$OUT/status.txt"
        printf '             > %s\n' "$ligne"
    done
    if (( n > 8 )); then
        ligne="$(t "et $((n - 8)) autres lignes" "and $((n - 8)) more lines")"
        printf '           > %s\n' "$ligne" >> "$OUT/status.txt"; printf '             > %s\n' "$ligne"
    fi
}

# detail_minuterie MACHINE TIMER: why this timer did not end with code 0. The report that the program wrote (line "file" of programs.txt with the same
# name) is read in the archives; without it, or when it says nothing, the last lines of the journal of the service. Everything goes to errors/.
detail_minuterie() {
    local nom="$1" x="$2" sortie rapport chemin a tmp="$STAGE/detail" lignes=""
    sortie="$OUT/errors/$nom-$x.log"
    mkdir -p "$OUT/errors"
    : > "$tmp"
    rapport="$(awk -F'\t' -v n="$x" '$1 == "file" && $2 == n {print $3; exit}' "$OUT/state/$nom/programs.txt" 2>/dev/null || true)"
    if [[ "$rapport" == /var/log/* ]]; then
        # host: log/...; container or virtual machine: MACHINE/var/log/...
        if [[ "$nom" == "$HOTE" ]]; then chemin="log/${rapport#/var/log/}"; else chemin="$nom$rapport"; fi
        for a in "$OUT"/archives/*logs*.tar.xz; do
            [[ -f "$a" && ! -s "$tmp" ]] || continue
            tar -xJOf "$a" --no-wildcards "$chemin" > "$tmp" 2>/dev/null || tar -xJOf "$a" --no-wildcards "./$chemin" > "$tmp" 2>/dev/null || true
        done
    fi
    if [[ -s "$tmp" ]]; then
        lignes="$(lignes_erreur "$tmp")"
        { printf '%s\n' "== $nom : $rapport"; tail -n 500 "$tmp"; } >> "$sortie"
    fi
    if [[ -s "$STAGE/journaux/$nom.txt" ]]; then
        # the block of the last run that ended: from its line "Starting" to the last line of this service
        awk -v s="$x.service" 'index($0, "== cron") == 1 {exit} {l[NR] = $0} index($0, s ":") || index($0, s " ") {fin = NR; if ($0 ~ /: Starting /) debut = NR; if ($0 ~ /Finished|Failed to start/) dernier = debut}
            END {for (i = (dernier ? dernier : 1); i <= fin; i++) if (i in l) print l[i]}' "$STAGE/journaux/$nom.txt" | tail -n 200 > "$tmp"
        if [[ -s "$tmp" ]]; then
            { printf '%s\n' "== $nom : journalctl -u $x.service"; cat "$tmp"; } >> "$sortie"
            if [[ -z "$lignes" ]]; then
                lignes="$(grep -vE 'systemd\[1\]: .*(Starting|Finished|Consumed|Deactivated successfully|Triggering OnFailure)' "$tmp" | sed -E 's/^[^ ]+ [^ ]+ //' | tail -n 6 || true)"
            fi
        fi
    fi
    rm -f "${STAGE:?}/detail"
    if [[ -s "$sortie" ]]; then
        printf '%s\n' "${lignes:-$(t "aucune ligne d'erreur reconnue" "no error line recognized")}" "$(t "détail complet" "complete detail") : errors/${sortie##*/}" | detail_statut
    else
        rm -f "${sortie:?}"
        printf '%s\n' "$(t "aucun rapport ni journal collecté ; sur la machine" "no report nor journal collected; on the machine") : journalctl -u $x.service -n 50" | detail_statut
    fi
}

quand() { if (( ${1:-0} > 0 )); then date -d "@$1" '+%Y-%m-%d %H:%M'; else t "jamais" "never"; fi; }

# statut_machines: the timers and the files of programs.txt of each machine (written by the snapshot of collect-all-advise.sh).
statut_machines() {
    local d nom genre x a b c r code fin etat prochain maxi maintenant installees="" p
    maintenant="$(date +%s)"
    titre_statut "$(t "Minuteries et fichiers de chaque machine" "Timers and files of each machine")"
    for d in "$OUT"/state/*/; do
        [[ -d "$d" ]] || continue
        nom="$(basename "$d")"
        if [[ ! -s "$d/programs.txt" ]]; then statut attn "$nom" "programs.txt" "$(t "aucune minuterie ni fichier relevé" "no timer or file reported")"; continue; fi
        # tabs become a character that is not a blank: read would merge the empty fields
        while IFS=$'\x1f' read -r genre x a b c r code fin etat prochain; do
            if [[ "$genre" == timer ]]; then
                if [[ "$nom" == "$HOTE" ]]; then installees+=" $x "; fi
                case "$x" in *-hourly|pve-watch|host-perf-audit-health) maxi=3 ;; apt-daily-upgrade) maxi=50 ;; *) maxi=26 ;; esac
                if [[ "$a" != active ]]; then statut fail "$nom" "$x.timer" "$(t "arrêtée" "stopped") ($a, $b)"
                elif (( ${c:-0} == 0 && ${prochain:-0} > maintenant )); then statut info "$nom" "$x.timer" "$(t "jamais lancée encore, normal après l'installation ; première fois" "never started yet, normal after the installation; first time") : $(quand "$prochain")"
                elif (( ${c:-0} == 0 )); then statut attn "$nom" "$x.timer" "$(t "pas encore lancée depuis le démarrage ou l'installation" "not started yet since the boot or the installation")"
                elif (( maintenant - c > maxi * 3600 )); then statut attn "$nom" "$x.timer" "$(t "dernier lancement trop ancien" "last start too old") : $(quand "$c")"
                elif [[ "$etat" == activating ]]; then statut info "$nom" "$x.timer" "$(quand "$c") $(t "en cours" "running")"
                elif [[ "$r" == success && "${code:-0}" == 0 ]]; then statut ok "$nom" "$x.timer" "$(quand "$c") code 0"
                elif [[ "$r" == success || ( "$x" == pve-watch && "$code" == 2 ) ]]; then
                    # a code that the service accepts (SuccessExitStatus), or pve-watch.py before 1.10: it ran, and found a problem
                    statut attn "$nom" "$x.timer" "$(quand "$c") code $code : $(t "terminé, quelque chose à regarder" "done, something to look at")"; detail_minuterie "$nom" "$x"
                elif [[ "$code" == 1 ]]; then statut attn "$nom" "$x.timer" "$(quand "$c") code 1 : $(t "échec, ou quelque chose à regarder" "failure, or something to look at")"; detail_minuterie "$nom" "$x"
                else statut fail "$nom" "$x.timer" "$(quand "$c") code ${code:-?} (${r:-?})"; detail_minuterie "$nom" "$x"; fi
            elif [[ "$genre" == file ]]; then
                # fields: label, path, date, bytes
                if (( ${c:-0} == 0 )); then statut fail "$nom" "$x" "$(t "fichier vide" "empty file") : $a"
                elif [[ "$x" == pve-security-audit && "$nom" != "$HOTE" ]]; then statut info "$nom" "$x" "$(t "ancien rapport local ; l'audit est maintenant lancé depuis l'hôte" "old local report; the audit now runs from the host") : $a"
                elif (( maintenant - ${b:-0} > 26 * 3600 )); then statut attn "$nom" "$x" "$(t "pas écrit depuis le" "not written since") $(quand "$b") : $a"
                else statut ok "$nom" "$x" "$(quand "$b") $a"; fi
            fi
        done < <(tr '\t' '\037' < "$d/programs.txt")
    done
    for p in "pve-watch:pve-watch.py" "host-perf-audit-health:host-perf-audit.py" "$SCRIPT_NAME:$SCRIPT_NAME.sh"; do
        if [[ "$installees" != *" ${p%%:*} "* ]]; then statut info "$HOTE" "${p%%:*}.timer" "$(t "non installée" "not installed") : ${p#*:} --install-timer"; fi
    done
    # a service, not a timer: without it, host/glances-events.txt says nothing of the period
    if [[ -r "$TOOLS_DIR/glances-events.py" ]]; then
        if [[ ! -e "$SYSTEMD_DIR/glances-events.service" ]]; then statut info "$HOTE" "glances-events.service" "$(t "non installé" "not installed") : glances-events.py --install-service"
        elif systemctl is-active --quiet glances-events.service 2>/dev/null; then statut ok "$HOTE" "glances-events.service" "$(t "en marche" "running") : host/glances-events.txt"
        else statut fail "$HOTE" "glances-events.service" "$(t "arrêté" "stopped") : systemctl status glances-events"; fi
    fi
    for p in "${RUNS[@]}"; do
        if (( DO_RUN == 1 )) && grep -qF "${p%% *}" "$OUT/state/$HOTE/crontabs.txt" 2>/dev/null; then
            statut attn "$HOTE" "${p%% *}" "$(t "aussi dans un crontab de l'hôte : il est lancé deux fois" "also in a crontab of the host: it runs twice")"
        fi
    done
}

# espace_disque: free space of /var, /home, the working folder and DEST, before anything is written. One line each in status.txt: [FAIL] below MIN_FREE_MB,
# [ATTN] below twice that, from 90 % used, or when the files still to keep (KEEP) would not fit. Returns 1 when the collection itself would not fit
# (512 MB + 12 times the last file: the raw logs are unpacked in the working folder, about ten times their size in the file).
espace_disque() {
    local d x libre pct mont vus=" " derniere=0 nombre=0 besoin niveau texte utiles=" " rc=0
    derniere="$(find "$DEST" -maxdepth 1 -type f -name "$SCRIPT_NAME.$HOTE.*.tar" -printf '%T@ %s\n' 2>/dev/null | sort -rn | awk 'NR == 1 {printf "%d", ($2 + 1048575) / 1048576}' || true)"
    derniere="${derniere:-0}"
    nombre="$(find "$DEST" -maxdepth 1 -type f -name "$SCRIPT_NAME.$HOTE.*.tar" 2>/dev/null | wc -l || true)"
    besoin=$((512 + 12 * derniere))
    titre_statut "$(t "Espace disque de l'hôte" "Disk space of the host")"
    for d in "$STATE_DIR" "$DEST"; do utiles+="$(df -Pm -- "$d" 2>/dev/null | awk 'NR == 2 {print $6}' || true) "; done
    for d in /var /home "$STATE_DIR" "$DEST"; do
        x="$d"
        while [[ ! -e "$x" && "$x" == /*/* ]]; do x="${x%/*}"; done
        read -r libre pct mont < <(df -Pm -- "$x" 2>/dev/null | awk 'NR == 2 {sub(/%/, "", $5); print $4, $5, $6}') || true
        if [[ ! "${libre:-}" =~ ^[0-9]+$ || ! "${pct:-}" =~ ^[0-9]+$ ]]; then statut attn "$HOTE" "$d" "$(t "espace disque inconnu (df)" "disk space unknown (df)")"; continue; fi
        # /var and /home always have their line; the two other folders only when they are on another file system
        if [[ "$d" != /var && "$d" != /home && "$vus" == *" $mont "* ]]; then continue; fi
        vus+="$mont "
        niveau=ok
        texte="$(t "$libre Mo libres, $pct % utilisé (système de fichiers $mont ; minimum $MIN_FREE_MB Mo)" "$libre MB free, $pct % used (file system $mont; minimum $MIN_FREE_MB MB)")"
        if (( libre < 2 * MIN_FREE_MB || pct >= 90 )); then niveau=attn; fi
        if [[ "$utiles" == *" $mont "* ]] && (( nombre < KEEP && derniere > 0 && libre < MIN_FREE_MB + (KEEP - nombre) * derniere )); then
            niveau=attn; texte+=", $(t "les $KEEP fichiers à garder demanderont encore $(( (KEEP - nombre) * derniere )) Mo" "the $KEEP files to keep will need $(( (KEEP - nombre) * derniere )) MB more")"
        fi
        if (( libre < MIN_FREE_MB )); then niveau=fail; fi
        if [[ "$utiles" == *" $mont "* ]] && (( libre < besoin )); then
            niveau=fail; rc=1; texte+=", $(t "la collecte demande environ $besoin Mo" "the collection needs about $besoin MB")"
        fi
        statut "$niveau" "$HOTE" "$d" "$texte"
    done
    return "$rc"
}

# statut_archives: every archive is read to its end; every running container has its state.
# extraire_csv: the tables of the collection as CSV files in csv/ (tendance-quotidienne-MACHINE.csv, bannissements-nginx-audit.csv),
# made by apps/_csv_collecte.py. A failure is reported as a missing item and never stops the file.
extraire_csv() {
    local partiel
    partiel="$(date +%Y-%m-%d)"
    if [[ ! -r "$TOOLS_DIR/apps/_csv_collecte.py" ]]; then
        manque "$(t "apps/_csv_collecte.py absent : pas de CSV" "apps/_csv_collecte.py missing: no CSV")"
        return 0
    fi
    # 1.21: the attack-advise reports and the bans.tsv files are inside the archives (archives/*.tar.xz), not at the top of the
    # collection: only those files are extracted, each archive in its own folder, then the tables are made from them.
    local src archive
    src="$(mktemp -d)"
    for archive in "$OUT"/archives/*.tar.xz; do
        [[ -e "$archive" ]] || continue
        mkdir -p "$src/${archive##*/}"
        tar -xJf "$archive" -C "$src/${archive##*/}" --wildcards '*attack-advise-*.md' '*bans.tsv' 2>/dev/null || true
    done
    if ! python3 "$TOOLS_DIR/apps/_csv_collecte.py" "$src" "$OUT/csv" --partial "$partiel" >"$OUT/csv.txt" 2>&1; then
        manque "$(t "aucun tableau CSV dans la collecte : voir csv.txt" "no CSV table in the collection: see csv.txt")"
    fi
    rm -rf "$src"
}

statut_archives() {
    local f id etat nom
    titre_statut "$(t "Fichiers de cette collecte" "Files of this collection")"
    for f in "$OUT"/archives/*.tar.xz; do
        [[ -f "$f" ]] || continue
        if xz -t "$f" 2>/dev/null; then statut ok "$HOTE" "archive" "${f##*/} ($(du -h "$f" | cut -f1))"; else statut fail "$HOTE" "archive" "${f##*/} : $(t "illisible" "unreadable")"; fi
    done
    for f in "${MANQUES[@]}"; do statut fail "$HOTE" "$(t "manque" "missing")" "$f"; done
    if command -v pct >/dev/null 2>&1; then
        while read -r id etat nom; do
            [[ "$etat" == running && ! -d "$OUT/state/$id-$nom" ]] || continue
            statut fail "$id-$nom" "state" "$(t "conteneur en marche sans état collecté" "running container without a collected state")"
        done < <(pct list 2>/dev/null | awk 'NR > 1 {print $1, $2, $NF}')
    fi
}

# donner_acces FILE: SEND_USER may read the file and list its folder, by ACL (the file keeps root as owner). Checked as this user at the end.
donner_acces() {
    local fichier="$1" d
    [[ -n "$SEND_USER" && "$SEND_USER" != root ]] || return 0
    if ! command -v setfacl >/dev/null 2>&1; then
        manque "$(t "setfacl absent : apt-get install acl ; le fichier est donné à $SEND_USER" "setfacl missing: apt-get install acl; the file is given to $SEND_USER")"
        chown "$SEND_USER:" "$DEST" "$fichier" 2>/dev/null || true
    else
        # after chmod: the mode of the group is the mask of the ACL
        setfacl -m "u:$SEND_USER:r-x" "$DEST" 2>/dev/null || true
        setfacl -m "u:$SEND_USER:r--" "$fichier" 2>/dev/null || true
        d="$(dirname "$DEST")"
        while [[ "$d" != / && "$d" != . ]]; do
            # only the right to go through, only where it is missing, and never on /root
            if [[ "$d" != /root ]] && ! runuser -u "$SEND_USER" -- test -x "$d" 2>/dev/null; then setfacl -m "u:$SEND_USER:--x" "$d" 2>/dev/null || true; fi
            d="$(dirname "$d")"
        done
    fi
    if runuser -u "$SEND_USER" -- test -r "$fichier" 2>/dev/null; then
        ok "$(t "lisible par" "readable by") $SEND_USER"
    else
        manque "$(t "$SEND_USER ne peut pas lire le fichier : choisir un autre dossier (DEST), hors de /root" "$SEND_USER cannot read the file: choose another folder (DEST), outside /root") : $DEST"
    fi
}

# masquer: hides the value of the passwords, secrets, tokens and private keys of a configuration file.
masquer() {
    sed -E 's/^([[:space:]]*[A-Za-z0-9_.-]*(password|passwd|secret|token|private|api[-_]?key|encryption-key)[A-Za-z0-9_.-]*[[:space:]]*[:= ][[:space:]]*).*/\1********/I; s/((password|passwd|secret|token)=)[^, ]+/\1********/Ig'
}

configuration_pve() {
    local f rel
    while IFS= read -r f; do
        rel="${f#"$PVE_DIR"/}"
        mkdir -p "$OUT/host/pve/$(dirname "$rel")"
        masquer < "$f" > "$OUT/host/pve/$rel" 2>/dev/null || true
    done < <(find "$PVE_DIR/firewall/" "$PVE_DIR/lxc/" "$PVE_DIR/qemu-server/" "$PVE_DIR"/nodes/*/host.fw "$PVE_DIR"/{storage,jobs,datacenter,notifications,vzdump}.cfg \
        -maxdepth 1 -type f \( -name '*.fw' -o -name '*.conf' -o -name '*.cfg' \) 2>/dev/null || true)
}

# etats: the snapshot files of every archive in state/HOST and state/VMID-NAME.
etats() {
    local a tmp d nom
    tmp="${STAGE:?}/snap"
    for a in "$OUT"/archives/*logs*.tar.xz; do
        [[ -f "$a" ]] || continue
        rm -rf "${STAGE:?}/snap"
        mkdir -p "$tmp"
        tar -xJf "$a" -C "$tmp" --no-same-owner --wildcards '*snapshot/*' 2>/dev/null || true
        while IFS= read -r d; do
            nom="$(basename "$(dirname "$d")")"
            if [[ "$(dirname "$d")" == "$tmp" ]]; then nom="$HOTE"; fi
            mkdir -p "$OUT/state/$nom"
            # journals and logins stay in the archives: long, and not a state
            mkdir -p "$STAGE/journaux"
            if [[ -s "$d/journal-programs.txt" ]]; then cp "$d/journal-programs.txt" "$STAGE/journaux/$nom.txt"; fi
            find "$d" -maxdepth 1 -type f ! -name 'journal-*' ! -name 'logins.txt' ! -name 'apps.txt' -exec cp -t "$OUT/state/$nom" {} +
        done < <(find "$tmp" -type d -name snapshot)
    done
    rm -rf "${STAGE:?}/snap"
}

# normaliser FILE: the lines of a state file that mean a change when they move: no counter, no process number, no date, no single banned address.
normaliser() {
    case "${1##*/}" in
        # 1.14: each SSH key with its file: the same key in two accounts gave one line, so adding it to root or removing it from one account was not seen
        accounts.txt) awk '/^== / {f = $2} /^[0-9]+ SHA256:/ {print f ": " $0; next} {print}' "$1" | grep -vE '\.timer|^NEXT |timers listed|^total |^$' | sed -E 's/^([-dl][rwxsStT-]{9})[.+]? +[0-9]+ +([^ ]+) +([^ ]+) +[0-9]+ +[A-Z][a-z]{2} +[0-9]+ +[0-9:]+ /\1 \2 \3 /' ;;
        listening.txt) awk '$2 == "LISTEN" || $2 == "UNCONN" {p = $7; if (match(p, /"[^"]+"/)) p = substr(p, RSTART + 1, RLENGTH - 2); print $1, $5, p}' "$1" | grep -vE '^udp .*:(3[2-9]|[45][0-9]|6[0-5])[0-9]{3} ' ;;
        # each line with its family and its table: "policy ACCEPT" of the IPv4 filter must not hide behind the one of another table (odoo18, 2026-12-22)
        firewall.txt) awk '/^# Generated by ip6?tables(-nft|-legacy)?-save/ {famille = ($0 ~ /ip6tables/) ? "ipv6" : "ipv4"; next}
                /^\*/ {ou = famille " " substr($0, 2); next}
                /^table / {ou = "nft " $2 " " $3; chaine = ""; next}
                /^[[:space:]]*chain / {chaine = " " $2; next}
                /^Name: / {ou = "ipset"; next}
                /^(-A|:[A-Za-z])/ {print ou ": " $0; next}
                ou ~ /^nft/ && /^[[:space:]]*(type filter|tcp|udp|ip|ip6|iifname|ct|meta) / {sub(/^[[:space:]]+/, ""); print ou chaine ": " $0}' "$1" \
            | grep -vE -- '-s [0-9a-fA-F.:/]+ .*-j (DROP|REJECT)|: -A f2b-|addr [0-9a-fA-F.:/]+ .*(drop|reject)|PVESIG' \
            | sed -E 's/ \[[0-9]+:[0-9]+\]//; s/counter packets [0-9]+ bytes [0-9]+ ?//' ;;
        # Odoo: the counts and the internal accounts; not the "new" lines, which leave by themselves after 7 days
        app-accounts.txt) awk -F'|' '/^odoo [^ ]+ new / {next} /^odoo / {print; next} NF == 6 {l = $1 "|" $3 "|" $4 "|" $5 "|" $6; gsub(/ +/, " ", l); sub(/^ /, "", l); print l}' "$1" ;;
        programs.txt) awk -F'\t' '$1 == "timer" {print $2 ".timer", $3, $4}' "$1" ;;
        timers.txt) sed -n '/^== units/,$p' "$1" ;;          # their definitions, not their dates
        # the state without its duration: "Exited (2) 8 hours ago" -> "Exited (2)", "Up 16 hours (unhealthy)" -> "Up (unhealthy)"
        docker.txt) awk '{e = $3; if ($4 ~ /^\([0-9]+\)$/) e = e " " $4; if (match($0, /\((unhealthy|Paused)\)/)) e = e " " substr($0, RSTART, RLENGTH); print $1, $2, e}' "$1" ;;
        # the output of the day only, without the process numbers, the counts nor the sessions (rows of chkutmp)
        chkrootkit.txt) sed -n '/^== log.today/,$p' "$1" | grep -vE '^(== |! |$)' | sed -E 's/\[[0-9]+\]//g; s/[[:space:]]+[0-9]+[[:space:]]+/ N /g' ;;
        certificates.txt|crontabs.txt|sshd.txt|addresses.txt) cat "$1" ;;
    esac | sort -u || true
}

# changements: changes.txt, the difference with the state of the previous file (STATE_DIR/previous), which is replaced only when the tar is written.
changements() {
    local d nom f base ancien n=0 trouve
    mkdir -p "$STAGE/etat"
    {
        if [[ ! -d "$STATE_DIR/previous" ]]; then
            printf '%s\n' "$(t "Premier passage : aucun état précédent à comparer." "First run: no previous state to compare.")"
        else
            printf '%s\n' "$(t "Changements depuis le passage du" "Changes since the run of") $(cat "$STATE_DIR/previous/date" 2>/dev/null || echo '?') (+ $(t "ajouté" "added"), - $(t "retiré" "removed"))"
        fi
        for d in "$OUT"/state/*/; do
            [[ -d "$d" ]] || continue
            nom="$(basename "$d")"; mkdir -p "$STAGE/etat/$nom"
            for f in "$d"*.txt; do
                [[ -f "$f" ]] || continue
                base="$(basename "$f")"
                normaliser "$f" > "$STAGE/etat/$nom/$base"
                ancien="$STATE_DIR/previous/$nom/$base"
                [[ -f "$ancien" ]] || continue
                # state kept by version 1.11 or older: Greenlight with its e-mails (third column). Removed from it, or every account would look changed.
                if [[ "$base" == app-accounts.txt ]] && grep -qE '^[^|]+(\|[^|]*){5}$' "$ancien"; then
                    awk -F'|' '/^odoo / {print; next} NF == 6 {l = $1 "|" $2 "|" $4 "|" $5 "|" $6; gsub(/ +/, " ", l); sub(/^ /, "", l); print l}' "$ancien" | sort -u > "$STAGE/accounts-1.11"
                    ancien="$STAGE/accounts-1.11"
                fi
                # state kept by version 1.13 or older: SSH keys without their file. Compared as such once, or every key would look changed.
                if [[ "$base" == accounts.txt ]] && grep -qE '^[0-9]+ SHA256:' "$ancien"; then
                    sed -E 's/^[^ ]+: ([0-9]+ SHA256:)/\1/' "$STAGE/etat/$nom/$base" | sort -u > "$STAGE/accounts-1.13"
                    trouve="$(diff <(sort -u "$ancien") "$STAGE/accounts-1.13" | sed -nE 's/^</-/p; s/^>/+/p' || true)"
                    if [[ -n "$trouve" ]]; then printf '\n== %s / accounts\n%s\n' "$nom" "$trouve"; n=$((n + 1)); fi
                    continue
                fi
                # state kept by version 1.6 or older: container and image only. Compared as such once, or every container would look changed.
                if [[ "$base" == docker.txt ]] && ! grep -qE '^[^ ]+ [^ ]+ .' "$ancien"; then
                    awk '{print $1, $2}' "$STAGE/etat/$nom/$base" > "$STAGE/docker-1.6"
                    trouve="$(diff "$ancien" "$STAGE/docker-1.6" | sed -nE 's/^</-/p; s/^>/+/p' || true)"
                    if [[ -n "$trouve" ]]; then printf '\n== %s / docker\n%s\n' "$nom" "$trouve"; n=$((n + 1)); fi
                    continue
                fi
                trouve="$(diff "$ancien" "$STAGE/etat/$nom/$base" | sed -nE 's/^</-/p; s/^>/+/p' || true)"
                if [[ -n "$trouve" ]]; then printf '\n== %s / %s\n%s\n' "$nom" "${base%.txt}" "$trouve"; n=$((n + 1)); fi
            done
            if [[ -d "$STATE_DIR/previous" && ! -d "$STATE_DIR/previous/$nom" ]]; then printf '\n== %s : %s\n' "$nom" "$(t "nouvelle machine" "new machine")"; n=$((n + 1)); fi
        done
        for d in "$STATE_DIR"/previous/*/; do
            [[ -d "$d" ]] || continue
            nom="$(basename "$d")"
            [[ -d "$OUT/state/$nom" ]] || { printf '\n== %s : %s\n' "$nom" "$(t "absente cette fois (arrêtée, renommée ou injoignable)" "absent this time (stopped, renamed or unreachable)")"; n=$((n + 1)); }
        done
        if [[ -d "$STATE_DIR/previous" ]] && (( n == 0 )); then printf '%s\n' "$(t "Aucun changement." "No change.")"; fi
    } > "$OUT/changes.txt"
    date '+%Y-%m-%d %H:%M' > "$STAGE/etat/date"
}

lisezmoi() {
    t "Fichier quotidien des serveurs de $HOTE, $(date '+%Y-%m-%d %H:%M').

Question à poser avec ce fichier :
  Analyse la collecte du jour : attaques, bannissements, nouveaux comptes, erreurs, et ce que je dois corriger, par ordre d'urgence.

À lire dans cet ordre :
  status.txt       statut de chaque programme, minuterie et fichier attendu : [OK], [ATTN] ou [FAIL]
  MANIFEST.txt     période, versions, et ce qui manque
  programs/        sortie des programmes lancés avant la collecte
  errors/          détail de chaque minuterie qui n'a pas fini avec le code 0
  changes.txt      ce qui a changé depuis le fichier précédent (comptes, ports, pare-feu, SSH, certificats, conteneurs Docker, chkrootkit)
  host/            vue d'ensemble (pve-watch.txt), santé des disques, stockages, configuration de Proxmox ;
                   glances-events.txt : événements de Glances (attente des disques, mémoire, processeur)
  state/MACHINE/   pare-feu, ports, comptes, certificats, disques, minuteries (timers.txt) résultat de chkrootkit (chkrootkit.txt) et nouveaux changements de fichiers selon AIDE (integrity.txt) de chaque machine ;
                   log-summary.txt : sommaire du journal de la machine, nouveaux messages en premier
  archives/        rapports (collect-all-advise.*), journaux bruts des $LOG_DAYS derniers jours, preuves SQL
  collection.txt   ce que la collecte a affiché

Contient de vraies adresses, des noms et des courriels : à envoyer seulement à une personne ou à un service de confiance.
" "Daily file of the servers of $HOTE, $(date '+%Y-%m-%d %H:%M').

Question to ask with this file:
  Analyse the collection of the day: attacks, bans, new accounts, errors, and what I have to fix, by order of urgency.

To read in this order:
  status.txt       status of each program, timer and expected file: [OK], [ATTN] or [FAIL]
  MANIFEST.txt     period, versions, and what is missing
  programs/        output of the programs run before the collection
  errors/          detail of each timer that did not end with code 0
  changes.txt      what changed since the previous file (accounts, ports, firewall, SSH, certificates, Docker containers, chkrootkit)
  host/            overview (pve-watch.txt), health of the disks, storages, configuration of Proxmox;
                   glances-events.txt: events of Glances (disk waits, memory, processor)
  state/MACHINE/   firewall, ports, accounts, certificates, disks, timers (timers.txt) result of chkrootkit (chkrootkit.txt) and new file changes seen by AIDE (integrity.txt) of each machine;
                   log-summary.txt: summary of the journal of the machine, new messages first
  archives/        reports (collect-all-advise.*), raw logs of the last $LOG_DAYS days, SQL evidence
  collection.txt   what the collection displayed

Holds real addresses, names and e-mails: send it only to a person or a service that you trust.
" > "$OUT/README.txt"
}

manifeste() {
    local m
    {
        printf '%s\n' "$SCRIPT_NAME.sh $SCRIPT_VERSION" "$(t "Hôte" "Host") : $HOTE" "$(t "Date" "Date") : $(date '+%Y-%m-%d %H:%M:%S %Z')" \
            "$(t "Rapports : $DAYS jour(s) ; journaux bruts : $LOG_DAYS jour(s)" "Reports: $DAYS day(s); raw logs: $LOG_DAYS day(s)")" ""
        printf '%s\n' "$(t "Ce qui manque :" "What is missing:")"
        if (( ${#MANQUES[@]} == 0 )); then printf '  %s\n' "$(t "rien" "nothing")"; else for m in "${MANQUES[@]}"; do printf '  - %s\n' "$m"; done; fi
        printf '\n%s\n' "$(t "Fichiers (octets, SHA-256, nom) :" "Files (bytes, SHA-256, name):")"
        (cd "$OUT" && find . -type f ! -name MANIFEST.txt -print0 | sort -z | while IFS= read -r -d '' m; do
            printf '%12s  %s  %s\n' "$(stat -c %s "$m")" "$(sha256sum "$m" | cut -d' ' -f1)" "${m#./}"; done)
    } > "$OUT/MANIFEST.txt"
}

collecter() {
    local rc=0 f n=2 base fichier
    HOTE="$(uname -n)"
    [[ -r "$COLLECTOR" ]] || { printf '%s\n' "[ATTN] $(t "programme absent" "program missing") : $COLLECTOR" >&2; return 1; }
    mkdir -p "$DEST" || return 1
    umask 077
    mkdir -p "$STATE_DIR" || return 1
    exec 9>"$STATE_DIR/lock"
    if ! flock -n 9; then printf '%s\n' "[ATTN] $(t "une autre collecte est en cours" "another collection is running")" >&2; return 1; fi
    STAGE="$(mktemp -d "$STATE_DIR/stage.XXXXXX")" || return 1
    trap 'rm -rf "${STAGE:?}"' EXIT
    base="$SCRIPT_NAME.$HOTE.$(date +%Y-%m-%d__%H)"
    OUT="$STAGE/$base"
    mkdir -p "$OUT/archives" "$OUT/host" "$OUT/state"

    printf '%s\n' "$SCRIPT_NAME.sh $SCRIPT_VERSION - $HOTE - $(date '+%Y-%m-%d %H:%M')" > "$OUT/status.txt"
    if ! espace_disque; then
        printf '%s\n' "${C_FAIL}[FAIL]${C_RESET} $(t "espace disque insuffisant : rien n'est lancé, aucun fichier créé. Libérer de la place, ou garder moins de fichiers (--keep)." "not enough disk space: nothing is run, no file is created. Free some space, or keep fewer files (--keep).")" >&2
        return 1
    fi
    lancer_programmes

    printf '%s\n' "$(t "1/4 Collecte des machines (collect-all-advise.sh, plusieurs minutes)..." "1/4 Collection of the machines (collect-all-advise.sh, several minutes)...")"
    # the folder of the archives is moved to the stage: the archives kept on the host by collect-all-advise.sh itself are not touched
    if (( VERBOSE )); then printf '+ %s\n' "$COLLECTOR --days $DAYS --log-days $LOG_DAYS --dest $STAGE/reports --lxc-logs --vm-logs --sqli-evidence --no-offsite-copy --lang $LANGUE" >&2; fi
    NGINX_TOOLS_VAR_ROOT="$STAGE/var" COLLECT_NO_PROMPT=1 bash "$COLLECTOR" --days "$DAYS" --log-days "$LOG_DAYS" --dest "$STAGE/reports" --lxc-logs --vm-logs \
        --sqli-evidence --no-offsite-copy --lang "$LANGUE" </dev/null 9>&- 2>&1 | tee "$OUT/collection.txt" | sed 's/^/    /' || rc=$?
    if (( rc != 0 )); then manque "$(t "collect-all-advise.sh a signalé un problème : voir collection.txt" "collect-all-advise.sh reported a problem: see collection.txt")"; fi
    find "$STAGE/reports" "$STAGE/var/$SCRIPT_COLLECTE" -maxdepth 1 -type f \( -name '*.tar.xz' -o -name '*.sqli-verdict.txt' \) -exec mv -t "$OUT/archives" {} + 2>/dev/null || true
    rm -rf "${STAGE:?}/reports" "${STAGE:?}/var"
    for f in "$SCRIPT_COLLECTE.$HOTE.????-??-??.tar.xz" "*.logs.tar.xz" "*.lxc-logs.tar.xz" "*.vm-logs.tar.xz" "*.sqli-evidence.tar.xz"; do
        if ! compgen -G "$OUT/archives/$f" >/dev/null; then manque "$(t "archive absente" "archive missing") : $f"; fi
    done

    printf '%s\n' "$(t "2/4 État de l'hôte Proxmox..." "2/4 State of the Proxmox host...")"
    if [[ -r "$TOOLS_DIR/pve-watch.py" ]]; then
        # on a copy of its state: this run must not hide an alert from the next pve-watch.py --notify
        mkdir -p "$STAGE/pve-watch"; cp -a /var/lib/pve-watch/state.json "$STAGE/pve-watch/" 2>/dev/null || true
        PVE_WATCH_STATE_DIR="$STAGE/pve-watch" releve pve-watch.txt 900 python3 "$TOOLS_DIR/pve-watch.py" --lang "$LANGUE" --no-host-health
    fi
    if [[ -r "$TOOLS_DIR/host-perf-audit.py" ]]; then releve health.txt 900 python3 "$TOOLS_DIR/host-perf-audit.py" --health --no-guests --no-collect --lang "$LANGUE"; fi
    if [[ -r "$TOOLS_DIR/glances-events.py" ]]; then releve glances-events.txt 120 python3 "$TOOLS_DIR/glances-events.py" --days "$DAYS" --lang "$LANGUE"; fi
    releve versions.txt 60 pveversion -v
    releve storage.txt 60 pvesm status
    releve storage.txt 60 zpool status -v
    releve storage.txt 60 zpool list
    releve storage.txt 60 zfs get -t filesystem,volume -o name,property,value,source sync,atime      # 1.17: writes confirmed or not, and where it is set
    releve storage.txt 60 cat /proc/mdstat
    releve guests.txt 60 pct list
    releve guests.txt 60 qm list
    releve journal-warnings.txt 120 journalctl --no-pager -o short-iso -p warning --since "$DAYS days ago" -n 20000
    releve journal-kernel.txt 120 journalctl --no-pager -o short-iso -k -p notice --since "$DAYS days ago" -n 5000
    releve services.txt 60 systemctl --failed --no-pager
    configuration_pve
    f="$(find "$AUDIT_REPORTS" -maxdepth 1 -type f -name 'pve-security-audit*' ! -name '*.log' -mtime -8 -printf '%T@ %p\n' 2>/dev/null | sort -rn | head -n 1 | cut -d' ' -f2- || true)"
    if [[ -n "$f" ]]; then cp "$f" "$OUT/host/"; fi

    printf '%s\n' "$(t "3/4 État de chaque machine et changements depuis la dernière fois..." "3/4 State of each machine and changes since the last time...")"
    etats
    if ! compgen -G "$OUT/state/*" >/dev/null; then manque "$(t "aucun état de machine dans les archives (pare-feu, ports, comptes)" "no state of a machine in the archives (firewall, ports, accounts)")"; fi
    changements
    statut_machines
    statut_archives
    printf '\n%s\n' "$(t "Total : $ECHECS en échec, $ATTENTIONS à regarder" "Total: $ECHECS failed, $ATTENTIONS to look at")" >> "$OUT/status.txt"

    extraire_csv
    printf '%s\n' "$(t "4/4 Création du fichier..." "4/4 Creation of the file...")"
    lisezmoi
    manifeste
    fichier="$DEST/$base.tar"
    while [[ -e "$fichier" ]]; do fichier="$DEST/$base-$n.tar"; n=$((n + 1)); done
    if ! { tar -C "$STAGE" -cf "$fichier.part" "$base" && tar -tf "$fichier.part" >/dev/null && mv "$fichier.part" "$fichier"; }; then
        rm -f "${fichier:?}.part"
        printf '%s\n' "[ATTN] $(t "fichier non créé (espace disque ?)" "file not created (disk space?)") : $fichier" >&2
        return 1
    fi
    chmod 0600 "$fichier"
    donner_acces "$fichier"
    rm -rf "${STATE_DIR:?}/previous"
    mv "$STAGE/etat" "$STATE_DIR/previous"
    # only the files of this program and of this host, the oldest first
    while IFS= read -r f; do
        rm -f -- "${f:?}"
    done < <(find "$DEST" -maxdepth 1 -type f -name "$SCRIPT_NAME.$HOTE.*.tar" -printf '%T@ %p\n' | sort -rn | tail -n "+$((KEEP + 1))" | cut -d' ' -f2-)

    echo
    ok "$(t "fichier à envoyer" "file to send") : $fichier ($(du -h "$fichier" | cut -f1))"
    printf '%s\n' "       $(t "changements depuis la dernière fois" "changes since the last time") : $(grep -c '^== ' "$OUT/changes.txt" || true)"
    printf '%s\n' "       $(t "programmes et fichiers : $ECHECS en échec, $ATTENTIONS à regarder (status.txt)" "programs and files: $ECHECS failed, $ATTENTIONS to look at (status.txt)")"
    (( ${#MANQUES[@]} == 0 && ECHECS == 0 )) || return 3      # the file exists: 1 is kept for "no file"
}

# ------------------------------------------------------------------------------------------------------------------------ main
pre=("$@")
for ((i = 0; i < ${#pre[@]}; i++)); do
    case "${pre[i]}" in
        --lang) LANGUE_CLI="${pre[i+1]:-}" ;;
        --lang=*) LANGUE_CLI="${pre[i]#--lang=}" ;;
        -c|--config) CONFIG_EXPLICITE="${pre[i+1]:-?}" ;;
        --config=*) CONFIG_EXPLICITE="${pre[i]#--config=}" ;;
    esac
done
case "${LANGUE_CLI:-${NGINX_TOOLS_LANG:-${LC_ALL:-${LC_MESSAGES:-${LANG:-fr}}}}}" in en*|EN*) LANGUE=en ;; *) LANGUE=fr ;; esac
if [[ -n "$CONFIG_EXPLICITE" && ! -r "$CONFIG_EXPLICITE" ]]; then
    usage_erreur "$(t "fichier de configuration introuvable ou illisible" "configuration file not found or unreadable") : $CONFIG_EXPLICITE"
fi
if [[ -r "$SCRIPT_DIR/apps/_i18n.sh" ]]; then
    # shellcheck source=/dev/null  # shared library shipped next to the program
    . "$SCRIPT_DIR/apps/_i18n.sh"
    config_fusion_si_demande collect-daily-to-send "$@"
fi
declare -F tty_ligne >/dev/null || tty_ligne() { :; }   # apps/_i18n.sh absent: no terminal preparation
if [[ -r "$SCRIPT_DIR/apps/_rapport.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_rapport.sh"
    rapport_si_demande "$SCRIPT_DIR/$SCRIPT_NAME.sh" "$SCRIPT_VERSION" "$SCRIPT_DIR" "$@"
fi
lire_config
case "${LANGUE_CLI:-${NGINX_TOOLS_LANG:-${LANGUE_CONFIG:-${LC_ALL:-${LC_MESSAGES:-${LANG:-fr}}}}}}" in en*|EN*) LANGUE=en ;; *) LANGUE=fr ;; esac
# shellcheck disable=SC2034  # read by apps/_menu.sh
MENU_ENTREES=("|Créer le fichier du jour|Create the file of the day|0"
              "--no-run|Créer le fichier sans lancer les programmes RUN_1, RUN_2...|Create the file without running the programs RUN_1, RUN_2...|0"
              "--days 7 --log-days 8|Créer un fichier de 7 jours|Create a file of 7 days|0"
              "--setup|Refaire la configuration (questions)|Configure again (questions)|0"
              "--install-timer|Créer le fichier automatiquement chaque jour|Create the file automatically every day|1")
if [[ -r "$SCRIPT_DIR/apps/_menu.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_menu.sh"
    NGINX_TOOLS_I18N_LANGUE="$LANGUE" menu_si_demande "$SCRIPT_DIR/$SCRIPT_NAME.sh" "$@"
fi

ACTION=collecter
while [[ $# -gt 0 ]]; do
    case "$1" in
        --color|--days|--dest|--keep|--lang|--log-days|--send-user|--theme|-c|--config)
            [[ $# -ge 2 ]] || usage_erreur "$(t "valeur attendue après" "value expected after") $1" ;;
    esac
    case "$1" in
        --changelog) ACTION=changelog; shift ;;
        -c|--config|--color|--lang|--theme) shift 2 ;;               # read before
        --color=*|--config=*|--lang=*|--theme=*|--menu) shift ;;
        --days) DAYS="$2"; shift 2 ;;
        --days=*) DAYS="${1#*=}"; shift ;;
        --dest) DEST="$2"; shift 2 ;;
        --dest=*) DEST="${1#*=}"; shift ;;
        -h|--help) ACTION=aide; shift ;;
        --install-timer) ACTION=installer; shift ;;
        --keep) KEEP="$2"; shift 2 ;;
        --keep=*) KEEP="${1#*=}"; shift ;;
        --log-days) LOG_DAYS="$2"; shift 2 ;;
        --log-days=*) LOG_DAYS="${1#*=}"; shift ;;
        --no-run) DO_RUN=0; shift ;;
        --setup) ACTION=configurer; shift ;;
        --send-user) SEND_USER="$2"; shift 2 ;;
        --send-user=*) SEND_USER="${1#*=}"; shift ;;
        --report-err) shift ;;                      # read before (apps/_rapport.sh)
        --uninstall-timer) ACTION=desinstaller; shift ;;
        -v|--verbose) VERBOSE=1; shift ;;
        --version) echo "$SCRIPT_NAME.sh version $SCRIPT_VERSION"; exit 0 ;;
        *) usage_erreur "$(t "Option inconnue" "Unknown option") : $1 ($(t "voir" "see") --help)" ;;
    esac
done
echo "$SCRIPT_NAME.sh v$SCRIPT_VERSION"
case "$ACTION" in
    aide) aide; exit 0 ;;
    changelog) afficher_changelog; exit $? ;;
esac
for cle in DAYS KEEP LOG_DAYS; do
    entier "${!cle}" || usage_erreur "$cle : $(t "nombre de 1 à 366 attendu, reçu" "number from 1 to 366 expected, got") ${!cle}"
    printf -v "$cle" '%d' "$((10#${!cle}))"
done
[[ "$MIN_FREE_MB" =~ ^[1-9][0-9]{0,6}$ ]] || usage_erreur "MIN_FREE_MB : $(t "mégaoctets attendus, reçu" "megabytes expected, got") $MIN_FREE_MB"
[[ "$RUN_TIMEOUT" =~ ^[1-9][0-9]{0,3}$ ]] || usage_erreur "RUN_TIMEOUT : $(t "minutes attendues, reçu" "minutes expected, got") $RUN_TIMEOUT"
if (( EUID != 0 )) && [[ "$ACTION" == collecter || "$ACTION" == configurer ]] && [[ -z "${COLLECT_DAILY_COLLECTOR:-}" ]]; then usage_erreur "$(t "root est nécessaire" "root is needed") : sudo $SCRIPT_NAME.sh"; fi
if [[ "$ACTION" == configurer ]]; then
    terminal || usage_erreur "$(t "--setup demande un terminal" "--setup needs a terminal")"
    configurer
    ACTION=fini
elif premier_lancement; then
    configurer
fi
verifier_runs
SEND_USER="${SEND_USER:-${SUDO_USER:-}}"
if [[ -n "$SEND_USER" ]] && ! { [[ "$SEND_USER" =~ ^[a-z_][a-z0-9_-]*$ ]] && getent passwd "$SEND_USER" >/dev/null; }; then usage_erreur "SEND_USER : $(t "compte inconnu sur cet hôte" "unknown account on this host") : $SEND_USER"; fi
[[ "$TIMER_TIME" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] || usage_erreur "TIMER_TIME : $(t "HH:MM attendu, reçu" "HH:MM expected, got") $TIMER_TIME"
DEST="${DEST:-$(dest_defaut)}"
[[ "$DEST" == /?* && "$DEST" != *[\"\$\\%]* ]] || usage_erreur "DEST : $(t "chemin absolu attendu, reçu" "absolute path expected, got") $DEST"
if (( ${#CONF_LUES[@]} )); then
    echo "$(t "Configuration lue : " "Configuration read: ")${CONF_LUES[*]} $(t "(le dernier l'emporte)" "(the last one wins)")"
else
    printf '%s\n' "$(t "Configuration lue : aucune (valeurs par défaut)" "Configuration read: none (default values)")"
fi
printf '%s\n' "  $(t "Options : rapports $DAYS jour(s), journaux $LOG_DAYS jour(s), $KEEP fichier(s) gardé(s), dossier $DEST" "Options: reports $DAYS day(s), logs $LOG_DAYS day(s), $KEEP file(s) kept, folder $DEST")"
printf '%s\n' "            $(t "fichier lisible par ${SEND_USER:-root}, programmes lancés avant : $(( DO_RUN == 1 ? ${#RUNS[@]} : 0 ))" "file readable by ${SEND_USER:-root}, programs run first: $(( DO_RUN == 1 ? ${#RUNS[@]} : 0 ))")"
if (( FAIRE_MINUTEUR == 1 )); then installer_minuteur || true; fi
case "$ACTION" in
    fini) exit 0 ;;
    installer) installer_minuteur; exit $? ;;
    desinstaller) desinstaller_minuteur; exit $? ;;
esac
if [[ -r "$SCRIPT_DIR/apps/_requis.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_requis.sh"
    requis_verifier "$SCRIPT_NAME.sh" "xz:xz-utils:archives des journaux|archives of the logs" "setfacl:acl:accès au fichier à envoyer|access to the file to send" "python3:python3:vue d'ensemble de l'hôte|overview of the host"
fi
collecter
