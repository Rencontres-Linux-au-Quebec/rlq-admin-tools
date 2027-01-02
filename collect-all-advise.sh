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
# collect-all-advise.sh - run on the Proxmox host. On every running guest whose name matches --name (BigBlueButton, Odoo and YunoHost by
# default), it runs "app-log-live.py --advise --days N --export-ai FILE": the LXC containers with pct exec, the virtual
# machines with ssh (sudo). The Markdown reports are copied into DEST/STAMP/, then archived in one file:
#   DEST/collect-all-advise.HOST.AAAA-MM-JJ.tar.xz   (the *.md reports and HOST.AAAA-MM-JJ.sqli-verdict.txt; read with: tar -tJf FILE)
#   with --sqli-from or --sqli-to, the attack window is in the name, before the extension, so that several files are told apart:
#   collect-all-advise.HOST.AAAA-MM-JJ.SQLI_2026-10-21_00-00-00__2026-10-30_00-00-00.tar.xz (the same for *.sqli-evidence.tar.xz)
# The archive name is that of this program (no version), the host is "uname -n" of the Proxmox host.
#
# Usage: collect-all-advise.sh [OPTION]...
#
# Options (sorted alphabetically):
#   --anonymize                  pseudonyms in the reports: IP addresses, e-mails and names (default)
#   --attack-report              in every guest, "attack-daily-report.py --advise" too (default; --no-attack-report: none)
#   --changelog                  show this program's change log
#   -c, --config FILE            this configuration file ONLY (default: /etc/default/collect-all-advise.conf, then
#                                ~/.collect-all-advise.conf if it exists; the command line has priority)
#   --config-merge               rewrite the configuration file from the NEW default configuration, keeping its values
#                                (copy FILE.bak-YYYYMMDD-HHMMSS), then exit (same rule as the other programs)
#   --days N                     analysis window in days, from 1 to 366 (default: 2)
#   --dest DIR                   folder of the reports and of the archive (default: audit/collect-all-advise in the sudo user home)
#   -h, --help                   show this help and exit
#   --html-odoo                  also write the log summary (attacks, missing data, advice) as an HTML page in the LXC container of Odoo,
#                                folder /var/lib/collect-all-advise-report: menu RLQ > Log summary, module rlq_update_report
#   --html-odoo-lxc N            number (VMID) of the LXC container of Odoo that receives the page; turns --html-odoo on
#   --html-odoo-password         set or change the password of the HTML pages (the one of pve-security-audit.py), then exit; terminal required
#   --install-timer              install the systemd service and timer: run every day at TIMER_TIME (root)
#   --lang fr|en                 language of the messages (default: LANGUAGE of the configuration file, then LC_ALL / LC_MESSAGES / LANG)
#   --log-days N                 only the log files of the guests written in the last N days, from 1 to 366 (LXC_LOG_DAYS and VM_LOG_DAYS)
#   --lxc-logs                   the logs of our programs of EVERY running LXC container, copied as they are (default; --no-lxc-logs: none)
#   --name REGEX                 only the guests whose name matches REGEX (default: bbb|odoo|yuno)
#   --no-anonymize               keep the real addresses, e-mails and names in the reports
#   --no-archive                 no archive: only the folder of the reports
#   --no-attack-report           no attack report with recommendations in the guests
#   --no-logs                    no archive of the raw logs in /var/lib/collect-all-advise/
#   --no-lxc-logs                no copy of the logs of the LXC containers
#   --no-offsite-copy            no copy of the archives to the other host (OFFSITE_TARGET)
#   --no-security                no check of the security updates
#   --no-snapshot                no snapshot of the system state of the guests and of the host
#   --no-sqli-evidence           no search of the SQL injection evidence in the Odoo containers
#   --no-sync                    do not check whether the suite is behind in the guests before the collection
#   --no-vm-logs                 no copy of the logs of the virtual machines
#   --offsite-copy               copy the archives of the collection to OFFSITE_TARGET, append-only (rrsync -wo -no-del -no-overwrite)
#   --offsite-setup              create the key of the copy, print what to do on the other host, test the connection, then exit
#   --offsite-target USER@HOST   the other host of the copy (OFFSITE_TARGET), for instance rlqarchive@proxmox9
#   --program PATH               app-log-live.py on the guests (default: /opt/rlq-admin-tools/app-log-live.py)
#   --uninstall-timer               disable and remove the systemd timer (root)
#   --sqli-evidence              SQL injection evidence in EVERY running Odoo container (default; --no-sqli-evidence: none)
#   --sqli-from "AAAA-MM-JJ HH:MM:SS"  start of the attack window, local time (default: --days before now)
#   --sqli-to "AAAA-MM-JJ HH:MM:SS"    end of the attack window, local time (default: now)
#   --ssh-user USER              account used for the virtual machines; it needs sudo without a password (default: root)
#   --sync                       update the suite in the guests that are behind, without a question (host-perf-audit.py --guest-sync);
#                                by default nothing is copied: the command to run in each guest is shown, development first
#   --vm-logs                    the logs of the running virtual machines (--name), copied as they are through ssh (default; --no-vm-logs: none)
#   -v, --verbose                show each step and each command run in the guests (their address, exit codes)
#   --version                    show the version and exit
#
# Configuration (/etc/default/collect-all-advise.conf, then ~/.collect-all-advise.conf if it exists; the last one wins;
# read, never executed). KEY=VALUE lines, with # comments:
#   ANONYMIZE=yes               yes or no (--anonymize / --no-anonymize)
#   ARCHIVE=yes                 yes or no (--no-archive)
#   ATTACK_DAYS=30              days of the attack report of each guest, from 1 to 366
#   ATTACK_PROGRAM=/opt/rlq-admin-tools/attack-daily-report.py   attack-daily-report.py in the guests
#   ATTACK_REPORT=yes           yes or no (--no-attack-report): attack report with recommendations of each guest
#                               (attack-advise-STAMP.md, through apps/_anonymiser.py of the guest with --anonymize)
#   HTML_ODOO=no                yes or no (--html-odoo): log summary as an HTML page in the container HTML_ODOO_LXC after each collection
#   HTML_ODOO_LXC=              number (VMID) of the LXC container of Odoo (--html-odoo-lxc N)
#   OFFSITE_COPY=no             yes or no (--offsite-copy): the archives copied to OFFSITE_TARGET after each collection, append-only
#   OFFSITE_KEY=/root/.ssh/collect-all-advise-offsite   ssh key of the copy, restricted on the other host to rrsync -wo -no-del -no-overwrite
#   OFFSITE_TARGET=             USER@HOST of the copy (--offsite-target), reached through Tailscale for instance
#   ODOO_HTML_GROUP=            group of that container that may read the pages (empty: group of the account that runs Odoo)
#   ODOO_HTML_KEEP=60           HTML pages kept per Proxmox host, from 1 to 1000
#   ODOO_HTML_PASSWORD_FILE=/etc/pve-security-audit/html-odoo.password   password of the pages, shared with pve-security-audit.py
#   ODOO_HTML_PROTECT=yes       yes: the pages are encrypted and ask for the password; no: pages in clear
#   SECURITY_LOG_PATHS=...      fail2ban, SSH and sudo, packages, auditd, AIDE, bans: paths or globs copied from each LXC and each VM, with
#                               LXC_LOG_PATHS or VM_LOG_PATHS
#   SNAPSHOT=yes                yes or no (--no-snapshot): state of each guest and of the host (firewall, fail2ban, ports, accounts, journals
#                               of SSH, sudo and the application) in the folder snapshot/ of the archives of the logs
#   VM_LOGS=yes                 yes or no (--no-vm-logs): the logs of the running virtual machines (NAME_REGEX), through ssh, archive *.vm-logs.tar.xz
#   VM_LOG_DAYS=30              only the log files of the VMs written in the last N days, from 1 to 366
#   VM_LOG_PATHS=...            paths or globs looked for in each VM, separated by spaces
#   LOGS=yes                    yes or no (--no-logs): raw logs of the host (nginx, fail2ban, Odoo, PostgreSQL) packed in /var/lib/collect-all-advise/
#   LXC_LOGS=yes                yes or no (--no-lxc-logs): the logs of our programs (LXC_LOG_PATHS) of every running LXC container,
#                               copied as they are (no anonymisation), packed in one archive *.lxc-logs.tar.xz
#   LXC_LOG_DAYS=               only the log files of the LXC written in the last N days, from 1 to 366 (empty: all of them)
#   LXC_LOG_PATHS=...           paths or globs looked for in each LXC, separated by spaces (no space inside a path)
#   SQLI_EVIDENCE=yes           yes or no (--no-sqli-evidence): evidence of SQL injection in each Odoo container, archived as
#                               *.sqli-evidence.tar.xz, with a verdict per container (HOST.AAAA-MM-JJ.sqli-verdict.txt)
#   SQLI_FROM / SQLI_TO         attack window, "AAAA-MM-JJ HH:MM:SS" in local time (empty: the last --days days)
#   SQLI_QUERIES=...            odoo-sql-maint queries run in each Odoo container (default: xss-content,xss-persistence,push-count)
#   SQLI_ODOO_USER=             OS user that runs odoo-sql-maint in each Odoo container (empty: owner of the running odoo-bin; then odoo)
#   SQLI_ODOO_DB=               Odoo database for odoo-sql-maint (empty: the -d of the running odoo-bin, then db_name of /etc/odoo/*.conf)
#   SQLI_ODOO_UNITS=...         systemd units of Odoo whose journal is searched (default: erplibre erplibre_erplibre)
#   ODOO_SQL_MAINT=PATH         odoo-sql-maint in an Odoo container (default: /opt/rlq-admin-tools/odoo-sql-maint.sh)
#   SQLI_NGINX_LOGS=...         nginx access logs searched for the injection requests, plain, .gz or .xz (default: /var/log/nginx/*access.log*)
#   SQLI_RESTART_MARGIN=120     seconds after a start of the Odoo service still counted as stopped: a row modified only while Odoo was
#                               stopped (update) is not counted in criterion 1 (CRITERE1A_ARRET)
#   ODOO_GIT_DIRS=              git folders of the Odoo code, separated by spaces, read as the Odoo user (commits of the window, last
#                               commits, git status) into odoo-git.txt (empty: the working folder of the running odoo-bin)
#   SECURITY=yes                yes or no (--no-security): check of the pending security updates of the host and the guests
#   SYNC=notice                 notice: list the guests behind and show the command to run in each one, nothing is copied (ask, the value
#                               of the versions before 1.64, means the same); yes (--sync): copy the suite to them; no (--no-sync): no check
#   DAYS=2                      analysis window in days (--days)
#   DEST=...                    folder (--dest; default: audit/collect-all-advise in the sudo user home)
#   LANGUAGE=fr                 fr or en: language of the messages AND of the reports (--lang)
#   TIMER=no                    yes or no: a systemd timer runs the collection every day (--install-timer)
#   TIMER_TIME=03:30            time of the daily run, HH:MM (local time of the host)
#   NAME_REGEX=bbb|odoo|yuno    guests to collect (--name)
#   PROGRAM=/opt/rlq-admin-tools/app-log-live.py   program on the guests (--program)
#   SSH_USER=root               account of the virtual machines (--ssh-user)
#   VM_HOST_<VMID>=ADDRESS      ssh address of a virtual machine, for example VM_HOST_201=10.0.0.21
#   VM_PORT_<VMID>=PORT         ssh port of a virtual machine (22 by default), for example VM_PORT_433=3815; a Host block of
#                               ~/.ssh/config whose HostName is the address of the VM is used too (its alias, so its Port)
#
# ========================================================================================================================

set -euo pipefail

readonly SCRIPT_VERSION="1.70.20270102.124204"
# Roots of the raw logs and of the archive of the logs (variables only for the tests).
RACINE_LOG="${NGINX_TOOLS_LOG_ROOT:-/var/log}"
RACINE_VAR="${NGINX_TOOLS_VAR_ROOT:-/var/lib}"
readonly SCRIPT_NAME="collect-all-advise"
SCRIPT_FILE="$(basename "${BASH_SOURCE[0]}")"
readonly SCRIPT_FILE
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
readonly CHANGELOG_FILE="$SCRIPT_DIR/CHANGELOG.md"
ETC_DEFAULT="${NGINX_TOOLS_ETC_DEFAULT:-/etc/default}"
SYSTEMD_DIR="${NGINX_TOOLS_SYSTEMD_DIR:-/etc/systemd/system}"

# Common option --color WHEN (apps/_color.sh): COLOR_ON=1 when the colors are written (--color, NO_COLOR, COLOR, then the terminal).
COLOR_ON=0
if [[ -r "$SCRIPT_DIR/apps/_color.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_color.sh"
    color_decide collect-all-advise "$@"
elif [[ -t 1 && -z "${NO_COLOR:-}" ]]; then COLOR_ON=1; fi
if (( COLOR_ON )); then
    C_RED=$'\x1b[1;31m'; C_YELLOW=$'\x1b[1;33m'; C_CYAN=$'\x1b[1;36m'; C_RESET=$'\x1b[0m'
else
    C_RED=""; C_YELLOW=""; C_CYAN=""; C_RESET=""
fi
# Common option --theme N (apps/_theme.sh): the colors above in the theme chosen (--theme, THEME, NGINX_TOOLS_THEME).
if [[ -r "$SCRIPT_DIR/apps/_theme.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_theme.sh"
    theme_appliquer collect-all-advise "$@"
fi

# First line of EVERY run, even with --help: the name and version (--version displays it itself).
case " $* " in *" --version "*) ;; *) echo "$SCRIPT_FILE v$SCRIPT_VERSION" ;; esac

# PY_IPV4: first IPv4 address (not loopback, not link-local) in the answer of "qm guest cmd VMID network-get-interfaces".
read -r -d '' PY_IPV4 <<'PY' || true
import json, sys
for interface in json.load(sys.stdin):
    if interface.get("name") == "lo":
        continue
    for adresse in interface.get("ip-addresses", []):
        ip = adresse.get("ip-address", "")
        if adresse.get("ip-address-type") == "ipv4" and not ip.startswith(("127.", "169.254.")):
            print(ip)
            raise SystemExit
PY

declare -A CFG=()
CONFIG_EXPLICITE=""
CONFIG_LUES=()
CONFIG_CREEE=""
LANGUE="fr"

# t FRENCH ENGLISH: the message in the language chosen (--lang, LANGUAGE, then the locale).
t() {
    if [[ "$LANGUE" == "en" ]]; then printf '%s' "$2"; else printf '%s' "$1"; fi
}

# trace TEXT: with --verbose, one line on the standard error (the steps of the run; the output of the guests is in the files)
VERBOSE=0
trace() {
    if (( VERBOSE == 1 )); then printf '%s\n' "  [trace] $*" >&2; fi
}

# oui_non VALUE: 1 for yes / oui / true / 1 / on, 0 otherwise.
oui_non() {
    case "${1,,}" in
        yes|oui|o|y|true|1|on|vrai) echo 1 ;;
        *) echo 0 ;;
    esac
}

# lire_config: /etc/default/collect-all-advise.conf then ~/.collect-all-advise.conf (or -c FILE only). KEY=VALUE lines, never executed.
lire_config() {
    local -a fichiers=()
    local f ligne cle valeur commun propres=0
    if [[ -n "$CONFIG_EXPLICITE" ]]; then
        fichiers=("$CONFIG_EXPLICITE")
    else
        # 1.50: the system first, then the user; in each folder the common file (only the language is read there), then the one of this program
        fichiers=("$ETC_DEFAULT/app-default.conf" "$ETC_DEFAULT/$SCRIPT_NAME.conf" "${HOME:-/root}/.app-default.conf" "${HOME:-/root}/.$SCRIPT_NAME.conf")
    fi
    for f in "${fichiers[@]}"; do
        [[ -r "$f" ]] || continue
        CONFIG_LUES+=("$f")
        commun=0
        if [[ -z "$CONFIG_EXPLICITE" && "$f" == */*app-default.conf ]]; then commun=1; else propres=1; fi
        while IFS= read -r ligne || [[ -n "$ligne" ]]; do
            ligne="${ligne%%#*}"
            ligne="${ligne#"${ligne%%[![:space:]]*}"}"
            ligne="${ligne%"${ligne##*[![:space:]]}"}"
            [[ "$ligne" == *=* ]] || continue
            cle="${ligne%%=*}"; valeur="${ligne#*=}"
            cle="${cle//[[:space:]]/}"; cle="${cle^^}"
            valeur="${valeur#"${valeur%%[![:space:]]*}"}"; valeur="${valeur%"${valeur##*[![:space:]]}"}"
            if [[ "$valeur" == \"*\" && ${#valeur} -ge 2 ]]; then valeur="${valeur:1:${#valeur}-2}"; fi
            if [[ "$cle" == LANG || "$cle" == LANGUAGE ]]; then                # LANG=fr_CA.UTF-8 is the same setting as LANGUAGE=fr
                case "$valeur" in "") ;; C|C.*|POSIX) CFG[LANGUAGE]=en ;; *) CFG[LANGUAGE]="${valeur%%[_.@-]*}" ;; esac
                continue
            fi
            if (( commun )); then continue; fi
            [[ "$cle" =~ ^[A-Z][A-Z0-9_]*$ ]] && CFG["$cle"]="$valeur"
        done < "$f"
    done
    if (( propres == 0 )) && [[ -z "$CONFIG_EXPLICITE" ]]; then
        creer_config
    fi
    # Value check by name (apps/_valeurs.sh): a wrong value is reported at start, the program goes on with its defaults.
    if [[ -r "$SCRIPT_DIR/apps/_valeurs.sh" ]]; then
        # shellcheck source=/dev/null  # library shipped next to the program
        . "$SCRIPT_DIR/apps/_valeurs.sh"
        declare -a CFG_PROBLEMES=()
        valeurs_verifier CFG CFG_PROBLEMES
        if (( ${#CFG_PROBLEMES[@]} > 0 )); then valeurs_afficher "${CFG_PROBLEMES[@]}"; fi
    fi
}

# creer_config: no configuration file yet: the default one is written (root: ETC_DEFAULT, otherwise ~/.collect-all-advise.conf).
# home_sudo: home folder of the user who ran sudo (SUDO_USER), otherwise of the current user.
home_sudo() {
    local h=""
    if [[ -n "${SUDO_USER:-}" ]]; then h="$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6 || true)"; fi
    echo "${h:-${HOME:-/root}}"
}

# dest_defaut: the default folder of the reports (audit/collect-all-advise in the home folder of the sudo user).
dest_defaut() {
    echo "$(home_sudo)/audit/$SCRIPT_NAME"
}

# lang_donnee: 0 when --lang is on the command line (the language is then not asked on the first run).
lang_donnee() {
    local a
    for a in "${args[@]}"; do
        case "$a" in --lang|--lang=*) return 0 ;; esac
    done
    return 1
}

# lire_reponse QUESTION DEFAUT: one answer read on the terminal; Enter gives DEFAUT.
lire_reponse() {
    local reponse=""
    { tty_ligne; read -e -r -p "$1" reponse; } </dev/tty || reponse=""
    printf '%s' "${reponse:-$2}"
}

# creer_config: no configuration file yet. On a terminal the language is asked first (fr or en: the messages AND the reports),
# then the other questions, in that language only (Enter keeps the default). Without a terminal the default values are written.
# root: ETC_DEFAULT, otherwise ~/.collect-all-advise.conf. An existing file is never overwritten.
creer_config() {
    if [[ -n "${NO_FIRST_RUN:-}" ]]; then return 0; fi
    local cible dest prog ssh_user regex jours minuteur="no" heure="03:30" reponse="" interactif=0
    if (( EUID == 0 )); then cible="$ETC_DEFAULT/$SCRIPT_NAME.conf"; else cible="${HOME:-/root}/.$SCRIPT_NAME.conf"; fi
    mkdir -p "$(dirname "$cible")" 2>/dev/null || return 0
    if [[ -e "$cible" ]]; then return 0; fi
    dest="$(dest_defaut)"
    prog="/opt/rlq-admin-tools/app-log-live.py"
    ssh_user="root"
    regex="bbb|odoo|yuno"
    jours=2
    choisir_langue "${args[@]}"
    if [[ -z "${COLLECT_NO_PROMPT:-}" ]] && { : </dev/tty; } 2>/dev/null; then interactif=1; fi   # COLLECT_NO_PROMPT=1: never ask (tests, cron)
    if (( interactif == 1 )); then
        if ! lang_donnee; then
            reponse="$(lire_reponse "$(t "Langue des messages et des rapports (fr, en) [$LANGUE] : " "Language of the messages and reports (fr, en) [$LANGUE]: ")" "$LANGUE")"
            case "${reponse,,}" in
                en*) LANGUE="en" ;;
                *) LANGUE="fr" ;;
            esac
        fi
        printf '%s\n' "$(t "Premier lancement : répondez aux questions (Entrée = valeur par défaut)." \
            "First run: answer the questions (Enter = default value).")" >&2
        dest="$(lire_reponse "$(t "Dossier des rapports [$dest] : " "Reports folder [$dest]: ")" "$dest")"
        while :; do
            jours="$(lire_reponse "$(t "Nombre de jours analysés, de 1 à 366 [$jours] : " "Number of days analysed, 1 to 366 [$jours]: ")" "$jours")"
            valider_jours "$jours" && break
            printf '%s\n' "$(t "Valeur refusée : un nombre de 1 à 366 est attendu." "Refused value: a number from 1 to 366 is expected.")" >&2
        done
        prog="$(lire_reponse "$(t "app-log-live.py sur les machines [$prog] : " "app-log-live.py on the guests [$prog]: ")" "$prog")"
        ssh_user="$(lire_reponse "$(t "Compte SSH des VM [$ssh_user] : " "SSH account of the VMs [$ssh_user]: ")" "$ssh_user")"
        regex="$(lire_reponse "$(t "Machines (expression, .* pour toutes) [$regex] : " "Guests (regex, .* for all) [$regex]: ")" "$regex")"
        if [[ "$(oui_non "$(lire_reponse "$(t "Lancer chaque jour automatiquement (minuteur systemd) ? [o/N] : " \
            "Run every day automatically (systemd timer)? [y/N]: ")" "n")")" == 1 ]]; then
            minuteur="yes"
            while :; do
                heure="$(lire_reponse "$(t "Heure du lancement HH:MM [$heure] : " "Start time HH:MM [$heure]: ")" "$heure")"
                [[ "$heure" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] && break
                printf '%s\n' "$(t "Heure refusée : HH:MM attendu (ex. 03:30)." "Refused time: HH:MM expected (e.g. 03:30).")" >&2
            done
        fi
    fi
    cat > "$cible" 2>/dev/null <<CONF || return 0
# collect-all-advise.conf - created by collect-all-advise.sh (the command line has priority).
# yes: pseudonyms in the reports (IP addresses, e-mails, names); no: the real values.
ANONYMIZE=yes
# yes: the reports are packed in one archive collect-all-advise.HOST.AAAA-MM-JJ.tar.xz; no: the folder only.
ARCHIVE=yes
# yes: in every guest, "attack-daily-report.py --advise" (attacks of each day and recommendations) over ATTACK_DAYS days; no: none.
ATTACK_REPORT=yes
ATTACK_DAYS=30
ATTACK_PROGRAM=$ATTACK_PROGRAM_DEFAUT
# yes: the raw logs of the host (nginx, fail2ban, Odoo, PostgreSQL) are packed in /var/lib/collect-all-advise/, readable by root and by the user who ran sudo (ACL); no: none.
LOGS=yes
# yes: the logs of our programs are searched in EVERY running LXC container and copied as they are (no anonymisation) into one root-only archive; no: none.
LXC_LOGS=yes
# only the files written in the last LXC_LOG_DAYS days, from 1 to 366 (empty: all of them); paths or globs separated by spaces.
LXC_LOG_DAYS=
LXC_LOG_PATHS=$LXC_LOG_PATHS_DEFAUT
# fail2ban, SSH, sudo, packages, auditd, AIDE and bans, copied from each LXC and each VM with the other logs.
SECURITY_LOG_PATHS=$SECURITY_LOG_PATHS_DEFAUT
# yes: state of each guest and of the host (firewall, fail2ban, ports, accounts, journals of SSH, sudo and the application) in the archives; no: none.
SNAPSHOT=yes
# yes: the logs of the running virtual machines (NAME_REGEX) are copied through ssh (SSH_USER) into one root-only archive *.vm-logs.tar.xz; no: none.
VM_LOGS=yes
# only the files written in the last VM_LOG_DAYS days; paths or globs separated by spaces.
VM_LOG_DAYS=30
VM_LOG_PATHS=$VM_LOG_PATHS_DEFAUT
# yes: after each collection, the log summary (attacks, missing data, advice) as an HTML page in the container HTML_ODOO_LXC of Odoo:
# menu RLQ > Log summary, module rlq_update_report. Password: the one of pve-security-audit.py (--html-odoo-password).
HTML_ODOO=no
HTML_ODOO_LXC=
# yes: after each collection, the archives are copied to OFFSITE_TARGET (USER@HOST) with the key OFFSITE_KEY, restricted on that host to
# "rrsync -wo -no-del -no-overwrite": the copy can add files, never read, replace nor delete them. --offsite-setup prepares it.
OFFSITE_COPY=no
OFFSITE_KEY=/root/.ssh/collect-all-advise-offsite
OFFSITE_TARGET=
# group of the container that may read the pages (empty: found), pages kept, password file, encryption of the pages.
ODOO_HTML_GROUP=
ODOO_HTML_KEEP=60
ODOO_HTML_PASSWORD_FILE=/etc/pve-security-audit/html-odoo.password
ODOO_HTML_PROTECT=yes
# yes: evidence of an SQL injection (Odoo journal, injection requests of nginx, odoo-sql-maint.sh) in every running Odoo container, copied as they are
# into one root-only archive *.sqli-evidence.tar.xz, with a verdict per container (HOST.AAAA-MM-JJ.sqli-verdict.txt); no: none.
SQLI_EVIDENCE=yes
# OS user of the Odoo service in each Odoo container (runs odoo-sql-maint; empty: owner of the running odoo-bin, then odoo),
# and its database (empty: the -d of the running odoo-bin, then db_name of /etc/odoo/*.conf).
SQLI_ODOO_USER=
SQLI_ODOO_DB=
# attack window, "AAAA-MM-JJ HH:MM:SS" in local time; empty: the last --days days.
SQLI_FROM=
SQLI_TO=
# odoo-sql-maint in the Odoo containers.
ODOO_SQL_MAINT=/opt/rlq-admin-tools/odoo-sql-maint.sh
# seconds after a start of the Odoo service still counted as stopped: a row modified only while Odoo was stopped (update) is not counted.
SQLI_RESTART_MARGIN=120
# git folders of the Odoo code, separated by spaces (empty: the working folder of the running odoo-bin, e.g. /opt/odoo/erplibre).
ODOO_GIT_DIRS=
# analysis window in days, from 1 to 366.
DAYS=$jours
# folder of the reports and of the archive.
DEST=$dest
# fr or en: language of the messages AND of the reports (given to app-log-live.py as APP_LOG_LIVE_LANG).
LANGUAGE=$LANGUE
# guests whose name matches this regular expression (bbb|odoo|yuno: BigBlueButton, Odoo and YunoHost; .* : every guest).
NAME_REGEX=$regex
# app-log-live.py on the guests.
PROGRAM=$prog
# account used for the virtual machines; it needs sudo without a password.
SSH_USER=$ssh_user
# notice: before the collection, list the guests whose suite is not the one of this host, with the command to run in each one
# (rlq.sh --fetch, development first); nothing is copied. yes: copy the suite to them (host-perf-audit.py --guest-sync); no: no check.
SYNC=notice
# yes: a systemd timer runs the collection every day at TIMER_TIME (installed with --install-timer); no: no timer.
TIMER=$minuteur
# time of the daily run, HH:MM (local time of the host).
TIMER_TIME=$heure
# optional: ssh address of a virtual machine, when its automatic detection fails (VM_HOST_<VMID>=ADDRESS).
# VM_HOST_201=10.0.0.21
# optional: ssh port of a virtual machine, when it is not 22 (VM_PORT_<VMID>=PORT).
# VM_PORT_433=3815
CONF
    CONFIG_CREEE="$cible"
    CFG[DAYS]="$jours"; CFG[DEST]="$dest"; CFG[LANGUAGE]="$LANGUE"; CFG[NAME_REGEX]="$regex"
    CFG[PROGRAM]="$prog"; CFG[SSH_USER]="$ssh_user"; CFG[TIMER]="$minuteur"; CFG[TIMER_TIME]="$heure"
    if [[ "$minuteur" == "yes" ]]; then
        installer_minuteur || true
    fi
}

# choisir_langue ARGUMENTS...: --lang, then LANGUAGE of the configuration file, then the locale (fr by default).
choisir_langue() {
    local valeur="" i
    local -a args=("$@")
    for ((i = 0; i < ${#args[@]}; i++)); do
        case "${args[i]}" in
            --lang) valeur="${args[i+1]:-}" ;;
            --lang=*) valeur="${args[i]#--lang=}" ;;
        esac
    done
    [[ -n "$valeur" ]] || valeur="${CFG[LANGUAGE]:-auto}"
    if [[ "$valeur" == auto || -z "$valeur" ]]; then valeur="${LC_ALL:-${LC_MESSAGES:-${LANG:-fr}}}"; fi
    case "${valeur,,}" in
        en*) LANGUE="en" ;;
        *) LANGUE="fr" ;;
    esac
}

aide() {
    local o
    printf '%s\n' "$(t "Usage : " "Usage: ")$SCRIPT_FILE [OPTION]..."
    echo
    printf '%s\n' "$(t "Options (triées par ordre alphabétique) :" "Options (sorted alphabetically):")"
    # 1.31: each line holds "OPTION (29 columns) French description @@ English description": only the display language is shown
    while IFS= read -r o; do
        if [[ "$LANGUE" == en ]]; then o="${o:0:29}${o#* @@ }"; else o="${o% @@ *}"; fi
        printf '  %s%s%s\n' "$C_CYAN" "$o" "$C_RESET"
    done <<'EOF'
--anonymize                  pseudonymes dans les rapports : adresses IP, courriels et noms (défaut) @@ pseudonyms in the reports: IP addresses, e-mails and names (default)
--attack-report              rapport des attaques avec recommandations dans chaque invité (défaut) @@ attack report with recommendations in every guest (default)
--changelog                  journal des modifications de ce programme @@ change log of this program
--color WHEN                 couleurs : auto = sur un terminal seulement (défaut) ; always = aussi dans un tube ou un fichier (--color always | less -R) ; never = aucune (clé COLOR) @@ colors: auto = on a terminal only (default); always = also in a pipe or a file (--color always | less -R); never = none (key COLOR)
-c, --config FILE            ce fichier de configuration SEUL @@ this configuration file ONLY
--config-merge               réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut, en gardant ses valeurs, puis quitte @@ rewrites the configuration file from the NEW default configuration, keeping its values, then exits
--days N                     fenêtre d'analyse en jours, de 1 à 366 (défaut 2) @@ analysis window in days, 1 to 366 (default 2)
--dest DIR                   dossier des rapports et de l'archive @@ folder of the reports and of the archive
-h, --help                   affiche cette aide et quitte @@ show this help and exit
--html-odoo                  sommaire des journaux (attaques, données manquantes, conseils) en page HTML dans Odoo : menu RLQ > Sommaire des logs @@ log summary (attacks, missing data, advice) as an HTML page in Odoo: menu RLQ > Log summary
--html-odoo-lxc N            numéro du conteneur LXC d'Odoo qui reçoit la page ; active --html-odoo @@ number of the LXC container of Odoo that receives the page; turns --html-odoo on
--html-odoo-password         crée ou change le mot de passe des pages, commun à pve-security-audit.py, puis quitte @@ set or change the password of the pages, shared with pve-security-audit.py, then exit
--install-timer              installe le service et le minuteur systemd (quotidien, root) @@ install the systemd service and timer (daily, root)
--lang fr|en                 langue des messages et des rapports @@ language of the messages and the reports
--log-days N                 seulement les fichiers de journaux des invités écrits dans les N derniers jours, de 1 à 366 @@ only the log files of the guests written in the last N days, 1 to 366
--lxc-logs                   journaux de nos programmes dans TOUS les conteneurs LXC en marche, copiés tels quels @@ logs of our programs in EVERY running LXC container, copied as they are
--menu                       menu interactif des opérations courantes (dialog si installé ; terminal requis) @@ interactive menu of the common operations (dialog if installed; terminal required)
--name REGEX                 seulement les machines dont le nom correspond (défaut bbb|odoo|yuno) @@ only the guests whose name matches (default bbb|odoo|yuno)
--no-anonymize               garde les vraies adresses, courriels et noms @@ keep the real addresses, e-mails and names
--no-archive                 pas d'archive : seulement le dossier @@ no archive: only the folder
--no-attack-report           pas de rapport des attaques dans les invités @@ no attack report in the guests
--no-logs                    pas d'archive des journaux bruts dans /var/lib/collect-all-advise/ @@ no archive of the raw logs in /var/lib/collect-all-advise/
--no-lxc-logs                pas de copie des journaux des conteneurs LXC @@ no copy of the logs of the LXC containers
--no-offsite-copy            pas de copie des archives vers l'autre hôte @@ no copy of the archives to the other host
--no-security                pas de vérification des mises à jour de sécurité @@ no check of the security updates
--no-snapshot                pas d'état du système (pare-feu, ports, comptes, SSH, sudo) des machines et de l'hôte @@ no system state (firewall, ports, accounts, SSH, sudo) of the guests and of the host
--no-sqli-evidence           pas de preuves d'injection SQL dans les conteneurs Odoo @@ no SQL injection evidence in the Odoo containers
--no-sync                    ne vérifie pas si la suite est en retard dans les invités @@ do not check whether the suite is behind in the guests
--no-vm-logs                 pas de copie des journaux des machines virtuelles @@ no copy of the logs of the virtual machines
--offsite-copy               copie les archives vers OFFSITE_TARGET, en ajout seulement (rrsync) @@ copy the archives to OFFSITE_TARGET, append-only (rrsync)
--offsite-setup              crée la clé de la copie, dit quoi faire sur l'autre hôte, teste la connexion, puis quitte @@ create the key of the copy, tell what to do on the other host, test the connection, then exit
--offsite-target USER@HOST   l'autre hôte de la copie, par exemple rlqarchive@proxmox9 @@ the other host of the copy, for instance rlqarchive@proxmox9
--program PATH               app-log-live.py sur les machines @@ app-log-live.py on the guests
--report-err                 rapport d'erreurs à copier-coller à la fin @@ error report to copy and paste at the end
--since DATE                 début de la collecte, AAAA-MM-JJ [HH:MM:SS], heure locale ; remplace --days @@ start of the collection, YYYY-MM-DD [HH:MM:SS], local time; replaces --days
--sqli-evidence              preuves d'injection SQL dans CHAQUE conteneur Odoo en marche (défaut) @@ SQL injection evidence in EVERY running Odoo container (default)
--sqli-from DATE             début de la fenêtre d'attaque, AAAA-MM-JJ HH:MM:SS, heure locale (défaut : --days) @@ start of the attack window, YYYY-MM-DD HH:MM:SS, local time (default: --days)
--sqli-to DATE               fin de la fenêtre d'attaque, heure locale (défaut : maintenant) @@ end of the attack window, local time (default: now)
--ssh-user USER              compte des VM (sudo sans mot de passe) @@ account of the VMs (sudo without a password)
--sync                       copie la suite dans les invités en retard, sans question (défaut : affiche seulement les commandes) @@ copy the suite to the guests that are behind, no question (default: only show the commands)
--theme N                    thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (THEME dans la configuration) @@ color theme: 0 terminal colors (default), 1 dark background, 2 light background, 3 dark background high contrast, 4 light background high contrast (THEME in the configuration)
--uninstall-timer               supprime le minuteur systemd (root) @@ remove the systemd timer (root)
--until DATE                 fin de la collecte, heure locale (défaut : maintenant ; seulement avec --since) ; ne limite ni les journaux ni les rapports des invités, qui vont jusqu'à maintenant @@ end of the collection, local time (default: now; only with --since); it limits neither the logs nor the reports of the guests, which go up to now
-v, --verbose                affiche chaque étape et chaque commande lancée dans les invités @@ show each step and each command run in the guests
--version                    affiche la version et quitte @@ show the version and exit
--vm-logs                    journaux des machines virtuelles en marche (--name), copiés tels quels par ssh (défaut) @@ logs of the running virtual machines (--name), copied as they are through ssh (default)
EOF
    echo
    printf '%s\n' "$(t "Configuration : /etc/default/collect-all-advise.conf, puis ~/.collect-all-advise.conf (le dernier l'emporte)." \
        "Configuration: /etc/default/collect-all-advise.conf, then ~/.collect-all-advise.conf (the last one wins).")"
}

afficher_changelog() {
    if [[ ! -r "$CHANGELOG_FILE" ]]; then
        echo "CHANGELOG.md: $(t "fichier introuvable" "file not found")" >&2
        return 1
    fi
    awk -v cle="## $SCRIPT_FILE" '/^## /{dans = ($0 == cle); if (dans) print; next} dans' "$CHANGELOG_FILE" \
        | sed -E "s/^(### )([0-9]+[.][0-9]+[.][0-9]{8}[.][0-9]{6})/\1${C_CYAN}\2${C_RESET}/" || true
}

# acces_sudo_user DIR: read access (ACL on DIR, and by default on the files created in it) for the user who ran sudo (SUDO_USER),
# so that the collected logs can be read without root. Without setfacl, the package acl is installed (apt-get); if that fails the folder stays root-only, with an [ATTN] line.
acces_sudo_user() {
    local dir="$1"
    [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]] || return 0
    # the missing tool is installed by default (apt-get), as the other programs do: nothing is asked
    if ! command -v setfacl >/dev/null 2>&1 && command -v apt-get >/dev/null 2>&1; then
        trace "$(t "installation du paquet acl (setfacl)" "installing package acl (setfacl)")"
        DEBIAN_FRONTEND=noninteractive apt-get install -y -q acl >/dev/null 2>&1 || true
    fi
    if command -v setfacl >/dev/null 2>&1 \
        && setfacl -m "u:$SUDO_USER:rX" "$dir" 2>/dev/null \
        && setfacl -d -m "u:$SUDO_USER:rX" "$dir" 2>/dev/null; then
        return 0
    fi
    printf '%s\n' "${C_YELLOW}[ATTN]$C_RESET $(t "accès de $SUDO_USER impossible sur $dir (paquet acl absent ? : apt install acl)" "access for $SUDO_USER not set on $dir (package acl missing? : apt install acl)")"
    return 0
}

# valider_jours VALUE: an integer from 1 to 366.
valider_jours() {
    [[ "$1" =~ ^[0-9]+$ ]] && (( 10#$1 >= 1 && 10#$1 <= 366 ))
}

# rapport_attaques KIND VMID NAME DIR [ADDRESS]: "attack-daily-report.py --advise" in a guest (lxc: pct exec; vm: ssh, sudo), its text
# output written as DIR/attack-advise-STAMP.md (archived with the other reports). With --anonymize, the output goes through
# apps/_anonymiser.py of the guest (same pseudonyms as app-log-live.py there). A guest without the program, without --advise or
# without the filter is reported and skipped: the collection goes on, its exit code does not change.
rapport_attaques() {
    local kind="$1" vmid="$2" name="$3" dossier="$4" adresse="${5:-}" brut erreurs sortie q_prog q_anon verif cmd rc=0 qui
    mkdir -p "$dossier"
    brut="$dossier/attack-advise-$STAMP.txt"
    erreurs="$dossier/attack-advise-$STAMP.err"
    sortie="$dossier/attack-advise-$STAMP.md"
    q_prog="$(printf '%q' "$ATTACK_PROGRAM")"
    q_anon="$(printf '%q' "${ATTACK_PROGRAM%/*}/apps/_anonymiser.py")"
    verif="test -x $q_prog && $q_prog --help 2>/dev/null | grep -q -e --advise"
    cmd="$q_prog --advise --days $ATTACK_DAYS --lang $LANGUE --format text"
    if [[ "$ANONYMIZE_OPT" == "--anonymize" ]]; then
        verif="$verif && test -x $q_anon"
        cmd="$cmd | $q_anon"
    fi
    if [[ "$kind" == "lxc" ]]; then
        qui="LXC $vmid $name"
        trace "$qui : pct exec $vmid -- bash -c \"$cmd\""
        if ! pct exec "$vmid" -- bash -c "$verif" </dev/null >/dev/null 2>&1; then rc=127; fi
        if (( rc == 0 )); then
            pct exec "$vmid" -- bash -c "set -o pipefail; $cmd" >"$brut" 2>"$erreurs" </dev/null || rc=$?
        fi
    else
        qui="VM $vmid $name"
        trace "$qui : ssh $SSH_USER@$adresse \"sudo bash -c '$cmd'\""
        if ! ssh_vm "$adresse" "sudo bash -c $(printf '%q' "$verif")" </dev/null >/dev/null 2>&1; then rc=127; fi
        if (( rc == 0 )); then
            ssh_vm "$adresse" "sudo bash -c $(printf '%q' "set -o pipefail; $cmd")" >"$brut" 2>"$erreurs" </dev/null || rc=$?
        fi
    fi
    if (( rc == 127 )); then
        printf '%s\n' "${C_YELLOW}[ATTN]$C_RESET $qui : $(t "attack-daily-report.py absent, sans --advise ou sans filtre d'anonymisation ($ATTACK_PROGRAM) : mettre la suite à jour (--sync)" \
            "attack-daily-report.py missing, without --advise or without the anonymization filter ($ATTACK_PROGRAM): update the suite (--sync)")"
        ATTAQUES_ABSENTS=$((ATTAQUES_ABSENTS + 1))
        rm -f "$brut" "$erreurs"
        return 0
    fi
    trace "$qui : $(t "rapport des attaques, code de retour $rc" "attack report, exit code $rc")"
    if (( rc == 0 )); then
        {
            printf '# attack-daily-report.py --advise - %s\n\n' "$qui"
            printf '%s\n' '```'
            cat "$brut"
            printf '%s\n' '```'
        } >"$sortie"
        rm -f "$brut"
        printf '%s\n' "[OK] $qui -> $sortie"
        ATTAQUES_OK=$((ATTAQUES_OK + 1))
    else
        printf '%s\n' "${C_RED}[ATTN]$C_RESET $qui : $(t "pas de rapport des attaques" "no attack report") ($erreurs)"
        derniere_sortie "$erreurs"
        ATTAQUES_KO=$((ATTAQUES_KO + 1))
    fi
}

# collecter_lxc VMID NAME DIR: run the program in the container, copy the report out, remove it from the container.
# SECU_CIBLES: the machines to check for security updates, each "KIND ID ADDRESS NAME" ("hote - - NAME", "lxc VMID - NAME", "vm VMID ADDRESS NAME").
SECU_CIBLES=()

# COMMANDE_SECURITE: the pending security updates, one package name per line (the package lists are refreshed first). 1.56: a Proxmox kernel counts,
# as in pve-security-audit.py: its fixes come from the Proxmox repository, which has no "-security" in its name,
# and it comes as a NEW package (--with-new-pkgs; the "[" keeps only the package already installed).
COMMANDE_SECURITE='apt-get update -qq >/dev/null 2>&1; apt-get -s upgrade --with-new-pkgs 2>/dev/null | grep "^Inst" | grep -e "-security" -e "^Inst proxmox-kernel-[0-9.]* \[" -e "^Inst pve-kernel-[0-9.]* \[" | cut -d " " -f 2'

# sur_machine KIND ID ADDRESS COMMAND: runs COMMAND as root on the host (hote), in an LXC container (pct exec) or on a VM (ssh, sudo).
# ssh_vm ADDRESS COMMAND: ssh to SSH_USER@ADDRESS in batch mode, 15 s to connect; ADDRESS may end with :PORT (VM_PORT_<VMID>).
ssh_vm() {
    local a="$1" port=()
    shift
    if [[ "$a" =~ ^(.+):([0-9]+)$ ]]; then a="${BASH_REMATCH[1]}"; port=(-p "${BASH_REMATCH[2]}"); fi
    ssh -o BatchMode=yes -o ConnectTimeout=15 "${port[@]}" "$SSH_USER@$a" "$@"
}

# alias_ssh ADDRESS: the first alias of a Host block of ~/.ssh/config (of the user running this script, root on the host) whose
# HostName is ADDRESS, so that its Port, User or IdentityFile apply; empty when there is none.
alias_ssh() {
    local fichier="${HOME:-/root}/.ssh/config"
    [[ -r "$fichier" ]] || return 0
    awk -v ip="$1" '
        tolower($1) == "host"     { alias = ""; for (i = 2; i <= NF; i++) if ($i !~ /[*?!]/) { alias = $i; break } }
        tolower($1) == "hostname" && $2 == ip && alias != "" { print alias; exit }
    ' "$fichier" 2>/dev/null || true
}

# port_ssh ALIAS: the Port of this Host block of ~/.ssh/config (for the trace only), empty when not given.
port_ssh() {
    local fichier="${HOME:-/root}/.ssh/config"
    [[ -r "$fichier" ]] || return 0
    awk -v h="$1" '
        tolower($1) == "host" { dans = 0; for (i = 2; i <= NF; i++) if ($i == h) dans = 1 }
        dans && tolower($1) == "port" { print $2; exit }
    ' "$fichier" 2>/dev/null || true
}

# conseil_ssh FILE VMID ADDRESS: one line of advice when the output of ssh shows a known cause.
conseil_ssh() {
    local f="$1" vmid="$2" adresse="$3"
    [[ -s "$f" ]] || return 0
    if grep -qiE 'port 22: (connection timed out|connection refused|no route)' "$f"; then
        printf '%s\n' "    $(t "conseil : si SSH écoute sur un autre port, mettez VM_PORT_$vmid=PORT dans la configuration, ou un bloc « Host ALIAS » avec « HostName ${adresse%:*} » et « Port PORT » dans ${HOME:-/root}/.ssh/config" \
            "advice: if SSH listens on another port, set VM_PORT_$vmid=PORT in the configuration, or a \"Host ALIAS\" block with \"HostName ${adresse%:*}\" and \"Port PORT\" in ${HOME:-/root}/.ssh/config")"
    elif grep -qiE 'connection timed out|connection refused|no route to host' "$f"; then
        printf '%s\n' "    $(t "conseil : la machine ne répond pas sur ce port : vérifiez le port SSH (VM_PORT_$vmid), le pare-feu et l'adresse (VM_HOST_$vmid)" \
            "advice: the machine does not answer on this port: check the SSH port (VM_PORT_$vmid), the firewall and the address (VM_HOST_$vmid)")"
    elif grep -qi 'host key verification failed' "$f"; then
        printf '%s\n' "    $(t "conseil : en root, connectez-vous une fois (ssh ${adresse%:*}, même port), vérifiez l'empreinte et acceptez-la" \
            "advice: as root, connect once (ssh ${adresse%:*}, same port), check the fingerprint and accept it")"
    elif grep -qi 'permission denied (publickey' "$f"; then
        printf '%s\n' "    $(t "conseil : la clé publique de root de cet hôte doit être dans authorized_keys de $SSH_USER sur la machine" \
            "advice: the public key of root of this host must be in authorized_keys of $SSH_USER on the machine")"
    elif grep -qiE 'a password is required|sudo: .*password' "$f"; then
        printf '%s\n' "    $(t "conseil : $SSH_USER doit avoir sudo sans mot de passe (system-hardening.sh --update --collect-account $SSH_USER --collect-key FICHIER)" \
            "advice: $SSH_USER needs sudo without a password (system-hardening.sh --update --collect-account $SSH_USER --collect-key FILE)")"
    fi
}

sur_machine() {
    local kind="$1" id="$2" adresse="$3" commande="$4" remote
    case "$kind" in
        hote) bash -c "$commande" ;;
        lxc) pct exec "$id" -- bash -c "$commande" ;;
        vm)
            printf -v remote '%q' "$commande"
            ssh_vm "$adresse" "sudo bash -c $remote" </dev/null ;;
    esac
}

# relever_securite (1.51): the pending security updates of each machine, read once before the archive is made: SECU_PAQUETS["KIND VMID"], and one
# line "MACHINE<TAB>PACKAGES" (none: 0) in security-updates.txt, which goes into the archive of the reports.
declare -A SECU_PAQUETS=()
relever_securite() {
    local cible kind id adresse nom pkgs
    for cible in "${SECU_CIBLES[@]}"; do
        read -r kind id adresse nom <<<"$cible" || true
        if [[ "$kind" == "hote" && "$EUID" != 0 ]]; then continue; fi
        pkgs="$(sur_machine "$kind" "$id" "$adresse" "$COMMANDE_SECURITE" 2>/dev/null | tr '\n' ' ' || true)"
        SECU_PAQUETS["$kind $id"]="${pkgs%" "}"
        printf '%s\t%s\n' "$nom" "${pkgs:-0}" >> "$RUN/security-updates.txt"
    done
}

# mises_a_jour_securite: lists the pending security updates of each machine and, on a terminal only, asks before installing them
# (apt-get install --only-upgrade of these packages). Nothing is installed without an answer; no reboot is done.
mises_a_jour_securite() {
    local cible kind id adresse nom pkgs rep journal rc
    printf '%s\n' "$(t "Mises à jour de sécurité :" "Security updates:")" >&2
    for cible in "${SECU_CIBLES[@]}"; do
        read -r kind id adresse nom <<<"$cible" || true
        if [[ "$kind" == "hote" && "$EUID" != 0 ]]; then
            printf '%s\n' "[ATTN] $nom : $(t "lancez en root pour vérifier l'hôte" "run as root to check the host")"
            continue
        fi
        pkgs="${SECU_PAQUETS["$kind $id"]:-}"
        if [[ -z "$pkgs" ]]; then
            printf '%s\n' "[OK] $nom : $(t "aucune mise à jour de sécurité en attente" "no security update pending")"
            continue
        fi
        printf '%s\n' "${C_YELLOW}[ATTN]$C_RESET $nom : $(t "mises à jour de sécurité en attente" "security updates pending") : $pkgs"
        if [[ -z "$INTERACTIF" ]]; then
            printf '%s\n' "$(t "  (pas de terminal : rien n'est installé ; relancez sur un terminal pour répondre)" "  (no terminal: nothing installed; run again on a terminal to answer)")"
            continue
        fi
        { tty_ligne; read -e -r -p "$(t "Installer ces mises à jour de sécurité sur $nom ? [o/N] " "Install these security updates on $nom? [y/N] ")" rep; } </dev/tty || rep=""
        echo >&2
        case "${rep,,}" in
            o|oui|y|yes)
                journal="$RUN/securite-$kind-$id-$nom.txt"
                rc=0
                sur_machine "$kind" "$id" "$adresse" "DEBIAN_FRONTEND=noninteractive apt-get install -y -q --only-upgrade $pkgs" >"$journal" 2>&1 || rc=$?
                if (( rc == 0 )); then
                    printf '%s\n' "[OK] $nom : $(t "mises à jour de sécurité installées (aucun redémarrage)" "security updates installed (no reboot)")"
                else
                    printf '%s\n' "${C_RED}[ATTN]$C_RESET $nom : $(t "échec de l'installation (code $rc, sortie complète : $journal)" "installation failed (code $rc, complete output: $journal)")"
                    grep -E '^(E|W): |dpkg: error|Errors were encountered|unmet dependencies|held broken' "$journal" 2>/dev/null | head -n 5 | sed 's/^/    /' || true
                    grep -qE '^(E|W): |dpkg: error' "$journal" 2>/dev/null || derniere_sortie "$journal"
                    conseil_apt "$journal" "$kind" "$id" "$nom"
                fi ;;
            *)
                printf '%s\n' "$(t "  $nom : non installé" "  $nom: not installed")" ;;
        esac
    done
}

# conseil_apt FILE KIND ID NAME: one line of advice for the known causes of a failed apt-get install.
conseil_apt() {
    local f="$1" kind="$2" id="$3" nom="$4" ou
    case "$kind" in
        lxc) ou="pct enter $id" ;;
        vm) ou="ssh $nom" ;;
        *) ou="$(t "sur l'hôte" "on the host")" ;;
    esac
    if grep -qiE 'could not get lock|unable to acquire the dpkg|is another process using it' "$f"; then
        printf '%s\n' "    $(t "conseil : apt ou dpkg est déjà utilisé (autre mise à jour, unattended-upgrades) : attendez la fin, puis relancez" \
            "advice: apt or dpkg is already in use (other update, unattended-upgrades): wait for its end, then run again")"
    elif grep -qiE 'dpkg was interrupted|dpkg --configure -a|not fully installed or removed|half-configured|post-installation script' "$f"; then
        printf '%s\n' "    $(t "conseil : un paquet est resté à moitié installé : $ou, puis dpkg --audit (quel paquet) et dpkg --configure -a (le message de son erreur)" \
            "advice: a package was left half installed: $ou, then dpkg --audit (which package) and dpkg --configure -a (the message of its error)")"
    elif grep -qiE 'unmet dependencies|held broken|have been kept back' "$f"; then
        printf '%s\n' "    $(t "conseil : dépendances non satisfaites : $ou, puis apt-get -s install --only-upgrade PAQUETS pour voir le paquet bloquant (apt-mark showhold)" \
            "advice: unmet dependencies: $ou, then apt-get -s install --only-upgrade PACKAGES to see the blocking package (apt-mark showhold)")"
    elif grep -qiE 'temporary failure resolving|could not resolve|failed to fetch|connection failed' "$f"; then
        printf '%s\n' "    $(t "conseil : les dépôts ne sont pas joignables (DNS, réseau ou proxy) : $ou, puis apt-get update" \
            "advice: the repositories cannot be reached (DNS, network or proxy): $ou, then apt-get update")"
    elif grep -qiE 'no space left on device' "$f"; then
        printf '%s\n' "    $(t "conseil : disque plein : $ou, puis df -h et apt-get clean" "advice: disk full: $ou, then df -h and apt-get clean")"
    else
        printf '%s\n' "    $(t "conseil : $ou, puis relancez l'installation à la main pour voir le message complet" "advice: $ou, then run the installation by hand to see the complete message")"
    fi
}

# derniere_sortie FILE: the last lines written by a failed command (the reason), indented.
derniere_sortie() {
    [[ -s "$1" ]] || return 0
    tail -n 3 "$1" | sed 's/^/    /'
}

# signaler_aucune NATURE SEEN SELECTED: when no guest is selected, says how many were seen and which expression selects them.
signaler_aucune() {
    local nature="$1" vus="$2" retenus="$3"
    if (( retenus == 0 )); then
        printf '%s\n' "${C_YELLOW}[ATTN]$C_RESET $nature : $(t "aucune machine en marche ne correspond à « $NAME_RE » (machines vues : $vus)" \
            "no running guest matches \"$NAME_RE\" (guests seen: $vus)")"
    fi
}

# LXC_LOG_PATHS_DEFAUT: the logs of our programs and the nginx, Odoo and PostgreSQL logs, searched in every running LXC container (paths or globs, see LXC_LOG_PATHS).
ODOO_SQL_MAINT_DEFAUT="${NGINX_TOOLS_ODOO_SQL_MAINT:-/opt/rlq-admin-tools/odoo-sql-maint.sh}"
# SQLI_NGINX_LOGS_DEFAUT: nginx access logs (plain, .gz or .xz rotations) searched for the injection requests in every running LXC container.
SQLI_NGINX_LOGS_DEFAUT="${NGINX_TOOLS_SQLI_NGINX_LOGS:-/var/log/nginx/*access.log*}"
# attack-daily-report.py in the guests (NGINX_TOOLS_ATTACK_PROGRAM: for the tests only).
ATTACK_PROGRAM_DEFAUT="${NGINX_TOOLS_ATTACK_PROGRAM:-/opt/rlq-admin-tools/attack-daily-report.py}"
# SQLI_ACCOUNTS_DAYS: days of accounts listed by the xss-persistence query of odoo-sql-maint.sh (interval '90 days' in its SQL); criterion 1 (b)
# is not computed for a window that starts earlier (1.39). Not a setting: it follows odoo-sql-maint.sh.
readonly SQLI_ACCOUNTS_DAYS=90
# SQLI_CORRELATION_SQL / SQLI_CORRELATION_ACCOUNT (1.39): seconds around an injection request within which an SQL error of the Odoo journal
# (criterion 2) or the creation of an account of a new domain (criterion 1 b) is attributed to it.
readonly SQLI_CORRELATION_SQL=120
readonly SQLI_CORRELATION_ACCOUNT=3600
# SQLI_MOTIF: regular expression (case insensitive) of an injection request, used by grep in the containers and by the verdict.
SQLI_MOTIF="union(\s|\+|%20|/\*|%2f)+(all(\s|\+|%20)+)?select|information_schema|pg_sleep|sleep\(|benchmark\(|waitfor(\s|\+|%20)+delay|extractvalue\(|updatexml\(|(\s|\+|%20)or(\s|\+|%20)+1(=|%3d)1|order(\s|\+|%20)+by(\s|\+|%20)+[0-9]+|('|%27|%22|%29|\))(\s|\+|%20)+(and|or)(\s|\+|%20)|concat(\s|\+|%20)*\((\s|\+|%20)*0x|elt(\s|\+|%20)*\((\s|\+|%20)*[0-9]+(=|%3d)|(\s|\+|%20)+(and|or)(\s|\+|%20)+\(?(\s|\+|%20)*[0-9]+(=|%3d)[0-9]+"
# PY_SQLI: the verdict of the three criteria (run with python3 -I, never from a file of the containers). Arguments: window start
# and end (epoch seconds, UTC), odoo-sql-maint output, Odoo journal lines, raw nginx lines, file for the window injection lines,
# injection regular expression, starts and stops of the Odoo service (journal lines), seconds counted as stopped after a start.
# Standard output: key=value lines. Criteria: 1 = (a) a row of xss-persistence (users, server actions,
# scheduled actions, API keys, views) with a script pattern created or modified in the window, + (b) an account created in the window
# whose e-mail domain is in no account created before the window (CRITERE1A and CRITERE1B are printed); 2 = SQL errors or
# tracebacks in the Odoo journal of the window; 3 = an injection request of the window answered with a 200 or a 5xx (1.35: a 200 is a suspicion, not proof). VERDICT=REEL when at least
# one criterion holds (rule to be confirmed by the administrator). 1.39 (PROD 2026-12-14, window of 120 days, false REEL with 528 + 1217
# + 120): (b) is not computed when the window starts more than SQLI_ACCOUNTS_DAYS days ago, and counts only an account created within
# SQLI_CORRELATION_ACCOUNT s of an injection request; criterion 2 counts only the PostgreSQL errors of a malformed query within
# SQLI_CORRELATION_SQL s of an injection request (no longer every traceback); criterion 3 counts a 200 only when its size is unlike
# every other 200 of the same path. What is left out is printed apart (*_UNVERIFIED, *_UNCORRELATED, CRITERE2_TRACEBACKS,
# CRITERE3_STABLE). The criteria are described in doc/fr/28-collect-all-advise.md and doc/en/28-collect-all-advise.md. 1.27: a row of (a) modified ONLY while the Odoo service was stopped
# (from "Stopping" to "Started" + SQLI_RESTART_MARGIN s) is not counted: no HTTP request reaches a stopped Odoo, the row was written by
# an update (odoo-bin -u), not by an injection (PROD 2026-11-27: 350 views, server and scheduled actions rewritten from 03:13 to
# 03:20 made three verdicts REEL); they are printed apart (CRITERE1A_ARRET), with the number of stops (ARRETS_ODOO).
read -r -d '' PY_SQLI <<'PY' || true
import bisect
import datetime
import re
import sys
import time

debut, fin = int(sys.argv[1]), int(sys.argv[2])
sql_fichier, journal_fichier, brut_fichier, sortie_fichier, motif = sys.argv[3:8]
arrets_fichier = sys.argv[8] if len(sys.argv) > 8 else ""
marge = int(sys.argv[9]) if len(sys.argv) > 9 else 120
jours_comptes = int(sys.argv[10]) if len(sys.argv) > 10 else 90
ecart_sql = int(sys.argv[11]) if len(sys.argv) > 11 else 120
ecart_compte = int(sys.argv[12]) if len(sys.argv) > 12 else 3600
ts_sql = re.compile(r"(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})")
# 1.39: only the PostgreSQL errors that a malformed query produces (an injection that breaks the SQL); the tracebacks of ordinary bugs,
# the lost connections and the serialization conflicts are counted apart (CRITERE2_TRACEBACKS), they are no evidence of an injection.
erreurs_sql = re.compile(r"programmingerror|errors\.(?:syntaxerror|undefinedcolumn|undefinedfunction|undefinedtable|invalidtextrepresentation"
                         r"|datatypemismatch|divisionbyzero|invalidcolumnreference|ambiguouscolumn)\b|syntax error at or near"
                         r"|unterminated quoted (?:string|identifier)|invalid input syntax for|column \S+ does not exist"
                         r"|function \S+ does not exist", re.IGNORECASE)
tracebacks = re.compile(r"traceback \(most recent call last\)", re.IGNORECASE)
acces = re.compile(r'\[(\d{2}/[A-Za-z]{3}/\d{4}:\d{2}:\d{2}:\d{2}) ([+-]\d{4})\] "([A-Z]+ [^"]*)" (\d{3}) (\d+|-)')
injection = re.compile(motif, re.IGNORECASE)

def epoch(build):
    """1.30: the epoch of a date read in a log or a table; None when it is impossible (2026-99-99, typed by a visitor): the line is
    then read without it, the analysis goes on."""
    try:
        return build().timestamp()
    except (ValueError, OverflowError):
        return None

def dans_fenetre(epoque):
    return debut <= epoque <= fin

# 1.27: the stops of the Odoo service, from its journal ("2026-11-27T03:11:26-05:00 host systemd[1]: Stopping erplibre.service ...")
service = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:[.,]\d+)?([+-]\d{2}:?\d{2}|Z)?\s.*?systemd\[\d+\]: (Stopping|Started) ")
evenements = []
if arrets_fichier:
    try:
        with open(arrets_fichier, encoding="utf-8", errors="replace") as f:
            for ligne in f:
                m = service.match(ligne.strip())
                if not m:
                    continue
                decalage = (m.group(2) or "").replace("Z", "+00:00")
                if decalage:
                    if ":" not in decalage:
                        decalage = decalage[:3] + ":" + decalage[3:]
                instant = epoch(lambda: datetime.datetime.fromisoformat(m.group(1) + decalage))
                if instant is not None:
                    evenements.append((instant, m.group(3)))
    except OSError:
        pass
arrets = []
arret = None
for instant, quoi in sorted(evenements):
    if quoi == "Stopping":
        arret = instant if arret is None else arret
    elif arret is not None:
        arrets.append((arret, instant + marge))
        arret = None
if arret is not None:
    arrets.append((arret, fin))

def pendant_arret(epoque):
    return any(a <= epoque <= b for a, b in arrets)

# criterion 1 = (a) a row of xss-persistence with a script pattern, in the window, + (b) an account created in the window whose
# e-mail domain appears in no account created before the window (the accounts of the last 90 days of xss-persistence).
suspect = re.compile(r"<script|onerror|onload|onmouseover|javascript:|<iframe|<img|<svg|eval\(|document\.cookie|alert\(", re.IGNORECASE)
section = None
suspects_fenetre = 0
suspects_arret = 0
# 1.66: the views listed by odoo-sql-maint.sh --since (kind VIEW or VIEW_SCRIPT, number, dates...): counted apart, never in criterion 1: a
# webmaster also writes scripts in a page, so a view with a script is to be read by a person, it is not a proof.
vue = re.compile(r"^\s*(VIEW|VIEW_SCRIPT)\s*\|\s*(\d+)\s*\|")
vues_fenetre = 0
vues_script = []
vues_script_autres = []
comptes_fenetre = []
domaines_avant = set()
with open(sql_fichier, encoding="utf-8", errors="replace") as f:
    for ligne in f:
        entete = re.match(r"=== (\S+) ", ligne)
        if entete:
            section = entete.group(1)
            continue
        if section != "xss-persistence":
            continue
        moments = [epoch(lambda: datetime.datetime(*map(int, m.groups()), tzinfo=datetime.timezone.utc)) for m in ts_sql.finditer(ligne)]
        moments = [t for t in moments if t is not None]
        m_vue = vue.match(ligne)
        if m_vue:
            dates = moments[:2]                                      # create_date, write_date: the excerpt may hold other dates
            dedans = [t for t in dates if dans_fenetre(t)]
            if dedans:
                vues_fenetre += 1
            if m_vue.group(1) == "VIEW_SCRIPT":
                if any(not pendant_arret(t) for t in dedans):
                    vues_script.append(m_vue.group(2))
                elif not dedans:
                    vues_script_autres.append(m_vue.group(2))
            continue
        if suspect.search(ligne) and any(dans_fenetre(t) for t in moments):
            if any(dans_fenetre(t) and not pendant_arret(t) for t in moments):
                suspects_fenetre += 1
            else:
                suspects_arret += 1
        champs = [c.strip() for c in ligne.split("|")]
        if len(champs) == 5 and champs[0].isdigit() and "@" in champs[1] and moments:
            domaine = champs[1].rsplit("@", 1)[-1].lower()
            if dans_fenetre(moments[0]):
                comptes_fenetre.append((domaine, moments[0]))
            elif moments[0] < debut:
                domaines_avant.add(domaine)
# 3 (read first since 1.39: criteria 1 (b) and 2 are compared with the times of the injection requests) = the injection requests of the
# window; an answer 5xx counts, and an answer 200 counts when its size is unlike every other 200 answer of the same path.
requetes = 0
requetes_200 = 0
moments_injection = []
reponses_200 = {}
criteres = [0, 0, 0]
with open(brut_fichier, encoding="utf-8", errors="replace") as f, open(sortie_fichier, "w", encoding="utf-8") as out:
    for ligne in f:
        m = acces.search(ligne)
        if not m:
            continue
        moment = epoch(lambda: datetime.datetime.strptime(m.group(1) + " " + m.group(2), "%d/%b/%Y:%H:%M:%S %z"))
        if moment is None or not dans_fenetre(moment):
            continue
        if not injection.search(m.group(3)):
            continue
        requetes += 1
        moments_injection.append(moment)
        out.write(ligne)
        if m.group(4) == "200":
            requetes_200 += 1
            # 1.39: the 200 answers are grouped by path (method + path, without the query string) to compare their sizes
            mots = m.group(3).split(" ")
            cle = mots[0] + " " + (mots[1].split("?", 1)[0] if len(mots) > 1 else "")
            reponses_200.setdefault(cle, []).append(int(m.group(5)) if m.group(5).isdigit() else -1)
        elif m.group(4).startswith("5"):
            criteres[2] += 1
moments_injection.sort()

def pres_d_une_injection(epoque, ecart):
    """1.39: True when an injection request of the window was answered within ecart seconds of epoque (sorted list, bisection)."""
    i = bisect.bisect_left(moments_injection, epoque - ecart)
    return i < len(moments_injection) and moments_injection[i] <= epoque + ecart

# 1.39: the sizes of the 200 answers of a path are split into clusters (a gap larger than max(64 bytes, 2 %) starts a new cluster). An
# answer that shares its cluster with another answer only repeats the page (the parameter is ignored, the URL is echoed): it is counted
# apart (CRITERE3_STABLE). An answer alone in its cluster (a different page: data, error, other content), or of unknown size, counts.
stables = 0
for tailles in reponses_200.values():
    criteres[2] += sum(1 for t in tailles if t < 0)
    connues = sorted(t for t in tailles if t >= 0)
    groupe = []
    for taille in connues + [None]:
        if groupe and (taille is None or taille - groupe[-1] > max(64, groupe[-1] * 0.02)):
            if len(groupe) >= 2:
                stables += len(groupe)
            else:
                criteres[2] += len(groupe)
            groupe = []
        if taille is not None:
            groupe.append(taille)

# 1 (b), 1.39: xss-persistence lists only the accounts created in the last jours_comptes days (odoo-sql-maint.sh): when the window starts
# earlier, no account "before" the window is known and every account of the window would look new; (b) is then not computed. An account
# of a new domain counts only when it was created within ecart_compte s (SQLI_CORRELATION_ACCOUNT) of an injection request (an account created by an
# injection follows the requests); the others are ordinary registrations, counted apart (CRITERE1B_UNCORRELATED).
comptes_non_verifie = debut < time.time() - jours_comptes * 86400
nouveaux_domaines = 0
comptes_hors_attaque = 0
if not comptes_non_verifie:
    for domaine, moment in comptes_fenetre:
        if domaine in domaines_avant:
            continue
        if pres_d_une_injection(moment, ecart_compte):
            nouveaux_domaines += 1
        else:
            comptes_hors_attaque += 1
criteres[0] = suspects_fenetre + nouveaux_domaines

# 2, 1.39: only the PostgreSQL errors that a malformed query produces, and only within ecart_sql s (SQLI_CORRELATION_SQL) of an injection request; the
# other ones (a module update with a missing column, a lost connection, a serialization conflict) are counted apart. A line whose time
# cannot be read is counted (no proof that it is unrelated).
journal_date = re.compile(r"^(?:\[[^\]]*\] )?(?:(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})|([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}:\d{2}:\d{2})) ")
annee_fin = datetime.datetime.fromtimestamp(fin).year

def moment_journal(ligne):
    m = journal_date.match(ligne)
    if not m:
        return None
    if m.group(1):
        return epoch(lambda: datetime.datetime.fromisoformat(m.group(1)))
    for annee in (annee_fin, annee_fin - 1):
        instant = epoch(lambda: datetime.datetime.strptime("%d %s %s %s" % (annee, m.group(2), m.group(3), m.group(4)), "%Y %b %d %H:%M:%S"))
        if instant is not None and instant <= fin + 86400:
            return instant
    return None

nb_tracebacks = 0
erreurs_hors_attaque = 0
with open(journal_fichier, encoding="utf-8", errors="replace") as f:
    for ligne in f:
        if tracebacks.search(ligne):
            nb_tracebacks += 1
        if not erreurs_sql.search(ligne):
            continue
        moment = moment_journal(ligne)
        if moment is None or pres_d_une_injection(moment, ecart_sql):
            criteres[1] += 1
        else:
            erreurs_hors_attaque += 1
print("REQUETES=%d" % requetes)
print("CRITERE1A=%d" % suspects_fenetre)
print("CRITERE1B=%d" % nouveaux_domaines)
for i, valeur in enumerate(criteres, 1):
    print("CRITERE%d=%d" % (i, valeur))
print("CRITERE1A_ARRET=%d" % suspects_arret)
print("ARRETS_ODOO=%d" % len(arrets))
print("CRITERE3_200=%d" % requetes_200)
# 1.39: the new keys come after the old ones (the older parsers read the first lines)
print("CRITERE1B_UNVERIFIED=%d" % (1 if comptes_non_verifie else 0))
print("CRITERE1B_UNCORRELATED=%d" % comptes_hors_attaque)
print("CRITERE2_TRACEBACKS=%d" % nb_tracebacks)
print("CRITERE2_UNCORRELATED=%d" % erreurs_hors_attaque)
print("CRITERE3_STABLE=%d" % stables)
print("VUES_FENETRE=%d" % vues_fenetre)
print("VUES_SCRIPT=%s" % (",".join(vues_script[:40]) or "0"))
print("VUES_SCRIPT_AUTRES=%s" % (",".join(vues_script_autres[:40]) or "0"))
print("VERDICT=" + ("REEL" if any(criteres) else "AUCUN"))
PY
LXC_LOG_PATHS_DEFAUT="${NGINX_TOOLS_LXC_LOG_PATHS:-/var/log/app-log-live /var/log/web-monitor /var/log/odoo-update-module /var/log/nginx/*.log* /var/log/odoo/*.log* /var/log/postgresql/*.log* /var/log/sync-crowdsec-blocklist.log* /var/log/nginx-log-audit-expiry.log* /var/lib/app-log-live /var/lib/web-monitor /var/lib/nginx-tools /var/lib/host-perf-audit /var/lib/odoo-backup /var/lib/odoo-warmup /var/lib/sync-crowdsec-blocklist /var/lib/sqli-investigate /var/lib/attack-daily-report /var/lib/collect-all-advise}"
# SECURITY_LOG_PATHS_DEFAUT: what tells an intrusion, in the containers and in the virtual machines. A key of its own: a configuration written
# before 1.45 holds its own LXC_LOG_PATHS, and would not get these paths.
SECURITY_LOG_PATHS_DEFAUT="${NGINX_TOOLS_SECURITY_LOG_PATHS:-/var/log/fail2ban.log* /var/log/auth.log* /var/log/dpkg.log* /var/log/apt/history.log* /var/log/unattended-upgrades /var/log/audit/audit.log* /var/log/aide /root/.local/state/nginx-log-audit /etc/default/nginx-tools-*.conf}"
# VM_LOG_PATHS_DEFAUT: the logs of our programs, and those of BigBlueButton.
VM_LOG_PATHS_DEFAUT="${NGINX_TOOLS_VM_LOG_PATHS:-$LXC_LOG_PATHS_DEFAUT /var/log/bigbluebutton /var/log/bbb-apps-akka /var/log/bbb-fsesl-akka /opt/freeswitch/var/log/freeswitch/freeswitch.log*}"
# Temporary files that an interrupted nginx-log-audit.sh leaves in its state folder (hundreds of MB on PROD, 2026-12-19): never copied.
readonly EXCLUS_TAR=(--exclude='.fail2ban_file_*' --exclude='.fail2ban_part*' --exclude='.fail2ban_*_merged.*'
    --exclude='.investigate.[0-9]*' --exclude='.investigate-catchall.[0-9]*' --exclude='ip-cache.sqlite*')      # 1.52: other leftovers, and a cache that is built again
# SCRIPT_RECENTS: run by the sh of a guest ($1 paths or globs, $2 days, then the exclusions of tar): packs the recent files on the standard output.
# shellcheck disable=SC2016  # expanded by the shell of the guest
readonly SCRIPT_RECENTS='l=$(mktemp) || exit 1; for p in $1; do for f in $p; do [ -e "$f" ] && find "$f" -type f -mtime "-$2" -print0; done; done | sort -zu | sed -z "s|^/||" >"$l"; shift 2; tar -C / -cf - --ignore-failed-read "$@" --null -T "$l"; r=$?; rm -f "$l"; [ "$r" -le 1 ]'

# SYSTEMD_DIR: unit files of the timer (/etc/systemd/system; NGINX_TOOLS_SYSTEMD_DIR for the tests).
# installer_minuteur: a service that runs this script (its configuration is read from /etc/default) and a timer that starts
# it every day at TIMER_TIME, enabled now. Root only.
installer_minuteur() {
    local heure="${CFG[TIMER_TIME]:-03:30}" script
    if (( EUID != 0 )); then
        echo "[ATTN] $(t "le minuteur s'installe en root : sudo $SCRIPT_FILE --install-timer" \
            "the timer is installed as root: sudo $SCRIPT_FILE --install-timer")" >&2
        return 1
    fi
    if ! [[ "$heure" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]]; then
        echo "[ATTN] $(t "TIMER_TIME refusé (HH:MM attendu) : $heure" "TIMER_TIME refused (HH:MM expected): $heure")" >&2
        return 1
    fi
    script="$(readlink -f "${BASH_SOURCE[0]}")"
    mkdir -p "$SYSTEMD_DIR"
    cat > "$SYSTEMD_DIR/$SCRIPT_NAME.service" <<UNIT
[Unit]
Description=collect-all-advise: --advise reports of the BigBlueButton, Odoo and YunoHost guests (configuration: /etc/default/$SCRIPT_NAME.conf)
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
Environment=COLLECT_NO_PROMPT=1
ExecStart=$script
TimeoutStartSec=infinity
UNIT
    cat > "$SYSTEMD_DIR/$SCRIPT_NAME.timer" <<UNIT
[Unit]
Description=collect-all-advise every day at $heure

[Timer]
OnCalendar=*-*-* $heure:00
Persistent=true

[Install]
WantedBy=timers.target
UNIT
    if command -v systemctl >/dev/null 2>&1; then
        if ! { systemctl daemon-reload && systemctl enable --now "$SCRIPT_NAME.timer"; }; then
            echo "[ATTN] $(t "systemctl n'a pas activé le minuteur (voir : systemctl status $SCRIPT_NAME.timer)" \
                "systemctl could not enable the timer (see: systemctl status $SCRIPT_NAME.timer)")" >&2
            return 1
        fi
    fi
    echo "[OK] $(t "minuteur installé : chaque jour à $heure (service $SCRIPT_NAME.service)" \
        "timer installed: every day at $heure (service $SCRIPT_NAME.service)")"
}

# desinstaller_minuteur: disables and removes the service and the timer. Root only.
desinstaller_minuteur() {
    if (( EUID != 0 )); then
        echo "[ATTN] $(t "la suppression du minuteur se fait en root : sudo $SCRIPT_FILE --uninstall-timer" \
            "the timer is removed as root: sudo $SCRIPT_FILE --uninstall-timer")" >&2
        return 1
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable --now "$SCRIPT_NAME.timer" >/dev/null 2>&1 || true
    fi
    rm -f "$SYSTEMD_DIR/$SCRIPT_NAME.service" "$SYSTEMD_DIR/$SCRIPT_NAME.timer"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl daemon-reload >/dev/null 2>&1 || true
    fi
    echo "[OK] $(t "minuteur supprimé" "timer removed")"
}

collecter_lxc() {
    local vmid="$1" name="$2" dossier="$3" rapport sortie rc=0
    rapport="/tmp/$SCRIPT_NAME-$STAMP-$vmid.md"
    sortie="$dossier/advise-$STAMP.txt"
    mkdir -p "$dossier"
    pct exec "$vmid" -- rm -f "$rapport" >/dev/null 2>&1 || true
    trace "LXC $vmid $name : pct exec $vmid -- $PROGRAM --advise --days $DAYS --export-ai $rapport $ANONYMIZE_OPT --no-follow --no-keys"
    pct exec "$vmid" -- env "APP_LOG_LIVE_LANG=$LANGUE" "$PROGRAM" --advise --days "$DAYS" --export-ai "$rapport" "$ANONYMIZE_OPT" \
           --no-follow --no-keys >"$sortie" 2>&1 </dev/null || rc=$?
    trace "LXC $vmid $name : $(t "code de retour $rc (sortie : $sortie)" "exit code $rc (output: $sortie)")"
    if (( rc == 0 )); then
        pct pull "$vmid" "$rapport" "$dossier/export-ai-$STAMP.md" </dev/null || rc=$?
        trace "LXC $vmid $name : $(t "copie du rapport, code de retour $rc" "report copy, exit code $rc")"
    fi
    if (( rc == 0 )); then
        printf '%s\n' "[OK] LXC $vmid $name -> $dossier/export-ai-$STAMP.md"
        SECU_CIBLES+=("lxc $vmid - $name")
        RAPPORTS_OK=$((RAPPORTS_OK + 1))
    else
        printf '%s\n' "${C_RED}[ATTN]$C_RESET $(t "LXC" "LXC") $vmid $name : $(t "pas de rapport" "no report") ($sortie)"
        derniere_sortie "$sortie"
        RAPPORTS_KO=$((RAPPORTS_KO + 1))
    fi
    pct exec "$vmid" -- rm -f "$rapport" >/dev/null 2>&1 || true
}

# adresse_vm VMID NAME: the address of a virtual machine: VM_HOST_<VMID> of the configuration, otherwise its IPv4 address given
# by the guest agent (qm guest cmd), otherwise the IPv4 address of its name in DNS (getent). Empty if none is found.
# adresse_avec_port VMID NAME ADDRESS: ADDRESS:PORT with VM_PORT_<VMID>; otherwise the alias of ~/.ssh/config whose HostName is
# ADDRESS (so its Port applies); otherwise ADDRESS.
adresse_avec_port() {
    local vmid="$1" name="$2" a="$3" alias port
    if [[ -n "${CFG[VM_PORT_$vmid]:-}" ]]; then
        trace "VM $vmid $name : $(t "port ${CFG[VM_PORT_$vmid]} (VM_PORT_$vmid de la configuration)" "port ${CFG[VM_PORT_$vmid]} (VM_PORT_$vmid of the configuration)")"
        echo "$a:${CFG[VM_PORT_$vmid]}"
        return 0
    fi
    alias="$(alias_ssh "$a")"
    if [[ -n "$alias" ]]; then
        port="$(port_ssh "$alias")"
        trace "VM $vmid $name : $(t "alias $alias de ${HOME:-/root}/.ssh/config pour $a (port ${port:-22})" "alias $alias of ${HOME:-/root}/.ssh/config for $a (port ${port:-22})")"
        echo "$alias"
        return 0
    fi
    echo "$a"
}

adresse_vm() {
    local vmid="$1" name="$2" ip=""
    if [[ -n "${CFG[VM_HOST_$vmid]:-}" ]]; then
        trace "VM $vmid $name : $(t "adresse ${CFG[VM_HOST_$vmid]} (VM_HOST_$vmid de la configuration)" "address ${CFG[VM_HOST_$vmid]} (VM_HOST_$vmid of the configuration)")"
        adresse_avec_port "$vmid" "$name" "${CFG[VM_HOST_$vmid]}"
        return 0
    fi
    if command -v qm >/dev/null 2>&1 && command -v python3 >/dev/null 2>&1; then
        ip="$(qm guest cmd "$vmid" network-get-interfaces 2>/dev/null | python3 -c "$PY_IPV4" 2>/dev/null || true)"
        [[ -z "$ip" ]] || trace "VM $vmid $name : $(t "adresse $ip (agent invité)" "address $ip (guest agent)")"
    fi
    if [[ -z "$ip" ]] && command -v getent >/dev/null 2>&1; then
        ip="$(getent ahostsv4 "$name" 2>/dev/null | awk 'NR == 1 {print $1}' || true)"
        [[ -z "$ip" ]] || trace "VM $vmid $name : $(t "adresse $ip (DNS de $name)" "address $ip (DNS of $name)")"
    fi
    [[ -n "$ip" ]] || { trace "VM $vmid $name : $(t "aucune adresse (ni VM_HOST_$vmid, ni l'agent invité, ni le DNS)" "no address (no VM_HOST_$vmid, no guest agent, no DNS)")"; echo ""; return 0; }
    adresse_avec_port "$vmid" "$name" "$ip"
}

# collecter_vm VMID NAME DIR: same through ssh; the report is read back on standard output.
collecter_vm() {
    local vmid="$1" name="$2" dossier="$3" adresse rapport="/tmp/$SCRIPT_NAME-$STAMP-$1.md"
    local cible sortie rc=0
    adresse="${4-$(adresse_vm "$vmid" "$name")}"
    cible="$SSH_USER@$adresse"
    if [[ -z "$adresse" ]]; then
        printf '%s\n' "${C_YELLOW}[ATTN]$C_RESET $(t "VM" "VM") $vmid $name : $(t "adresse introuvable (ni VM_HOST_$vmid, ni l'agent invité, ni le DNS) : ignorée" "no address found (no VM_HOST_$vmid, no guest agent, no DNS): skipped")"
        RAPPORTS_KO=$((RAPPORTS_KO + 1))
        return 0
    fi
    mkdir -p "$dossier"
    sortie="$dossier/advise-$STAMP.txt"
    trace "VM $vmid $name : ssh $cible \"sudo env APP_LOG_LIVE_LANG=$LANGUE $PROGRAM --advise --days $DAYS --export-ai $rapport $ANONYMIZE_OPT --no-follow --no-keys\""
    ssh_vm "$adresse" "sudo env APP_LOG_LIVE_LANG=$LANGUE $PROGRAM --advise --days $DAYS --export-ai $rapport $ANONYMIZE_OPT --no-follow --no-keys" \
        >"$sortie" 2>&1 </dev/null || rc=$?
    trace "VM $vmid $name : $(t "code de retour $rc (sortie : $sortie)" "exit code $rc (output: $sortie)")"
    if (( rc == 0 )); then
        ssh_vm "$adresse" "sudo cat $rapport" >"$dossier/export-ai-$STAMP.md" </dev/null || rc=$?
        trace "VM $vmid $name : $(t "lecture du rapport, code de retour $rc" "report read, exit code $rc")"
    fi
    if (( rc == 0 )); then
        printf '%s\n' "[OK] VM $vmid $name ($adresse) -> $dossier/export-ai-$STAMP.md"
        SECU_CIBLES+=("vm $vmid $adresse $name")
        RAPPORTS_OK=$((RAPPORTS_OK + 1))
    else
        printf '%s\n' "${C_RED}[ATTN]$C_RESET $(t "VM" "VM") $vmid $name : $(t "pas de rapport" "no report") ($sortie)"
        derniere_sortie "$sortie"
        conseil_ssh "$sortie" "$vmid" "$adresse"
        RAPPORTS_KO=$((RAPPORTS_KO + 1))
    fi
    ssh_vm "$adresse" "sudo rm -f $rapport" >/dev/null 2>&1 </dev/null || true
}

# version_invite KIND VMID ADDRESS: first line of "PROGRAM --version" in a guest (lxc: pct exec; vm: ssh), empty when it cannot be read.
version_invite() {
    local kind="$1" vmid="$2" adresse="$3"
    if [[ "$kind" == "lxc" ]]; then
        pct exec "$vmid" -- "$PROGRAM" --version 2>/dev/null </dev/null | head -1 || true
    else
        [[ -n "$adresse" ]] || return 0
        ssh_vm "$adresse" "$PROGRAM --version" 2>/dev/null </dev/null | head -1 || true
    fi
}

# version_num TEXT: the version number of a --version line ("app-log-live.py v1.210.20261124.212059" -> 1.210.20261124.212059).
version_num() {
    grep -oE '[0-9]+\.[0-9]+(\.[0-9]{8}(\.[0-9]{6})?)?' <<<"$1" | head -1 || true
}

# plus_ancienne A B: true when version A is older than version B (major, minor, date, time compared as numbers).
plus_ancienne() {
    [[ "$1" != "$2" && "$(printf '%s\n%s\n' "$1" "$2" | sort -t. -k1,1n -k2,2n -k3,3n -k4,4n | head -1)" == "$1" ]]
}

# verifier_suite: before the collection, compares app-log-live.py of each selected guest with the one next to this program (the folder
# of the suite). The guests behind (or whose version cannot be read) are listed with the command to run in each one (avis_mise_a_jour);
# with SYNC=yes the suite is copied to them (host-perf-audit.py --guest-sync), with SYNC=no nothing is checked.
# manifeste_suite DIR: the SHA-256 of every file of the suite folder DIR (not .git, not the Python caches, not the log of the last tests): one "HASH  ./path" per line.
manifeste_suite() {
    ( cd "$1" && find . -type f -not -path './.git/*' -not -path '*/__pycache__/*' -not -name '*.pyc' -not -name last-instable.log -print0 \
        | sort -z | xargs -0 -r sha256sum ) 2>/dev/null || true
}

# manifeste_invite KIND VMID ADDRESS DIR: the same manifest in a guest (pct exec, or ssh for a VM); empty when unreachable.
manifeste_invite() {
    local kind="$1" vmid="$2" adresse="$3" dir="$4" commande
    commande="cd '$dir' && find . -type f -not -path './.git/*' -not -path '*/__pycache__/*' -not -name '*.pyc' -not -name last-instable.log -print0 | sort -z | xargs -0 -r sha256sum"
    if [[ "$kind" == "lxc" ]]; then
        pct exec "$vmid" -- sh -c "$commande" </dev/null 2>/dev/null || true
    else
        [[ -n "$adresse" ]] || return 0
        ssh_vm "$adresse" "$commande" 2>/dev/null </dev/null || true
    fi
}

# comparer_manifestes REF GUEST: the files of the reference manifest that the guest lacks or has with another content:
# the first five, then the count. Empty when the guest has every file of the suite identical.
comparer_manifestes() {
    local -A recus=()
    local h p n=0 liste=""
    while read -r h p; do
        [[ -n "$p" ]] && recus["$p"]="$h"
    done <<<"$2"
    while read -r h p; do
        [[ -n "$p" ]] || continue
        if [[ "${recus[$p]:-}" != "$h" ]]; then
            n=$((n + 1))
            if (( n <= 5 )); then liste+="${liste:+, }${p#./}"; fi
        fi
    done <<<"$1"
    if (( n > 5 )); then liste+=", ... ($n)"; fi
    printf '%s' "$liste"
}

# est_dev NAME: true when the name of a guest says that it is not in production (dev, test or staging as a whole word: odoo-dev, bbb-test2).
est_dev() {
    [[ "${1,,}" =~ (^|[^a-z])(dev|test|staging)([^a-z]|$) ]]
}

# avis_mise_a_jour "VMID NAME"...: 1.64: the command that updates the suite, to run in each guest that is behind, one at a time, the
# development guests first. Nothing is copied from here: a change is tried before it reaches production.
avis_mise_a_jour() {
    local cible commit note rang=0
    local dev=() autres=()
    (( $# > 0 )) || return 0
    for cible in "$@"; do
        if est_dev "${cible#* }"; then dev+=("$cible"); else autres+=("$cible"); fi
    done
    printf '%s\n' "  $(t "Rien n'est copié. Pour mettre la suite à jour, une machine à la fois, dans cet ordre :" "Nothing is copied. To update the suite, one guest at a time, in this order:")"
    for cible in "${dev[@]}" "${autres[@]}"; do
        rang=$((rang + 1))
        note=""
        if est_dev "${cible#* }"; then note="$(t " - développement, à essayer avant les autres" " - development, to try before the others")"; fi
        printf '%s\n' "    $rang. ${cible#* } (${cible%% *})$note : sudo ${PROGRAM%/*}/rlq.sh --fetch"
    done
    commit="$(git -c safe.directory="$SCRIPT_DIR" -C "$SCRIPT_DIR" rev-parse --short HEAD 2>/dev/null </dev/null || true)"
    if [[ -n "$commit" ]]; then
        printf '%s\n' "  $(t "Commit de cet hôte : $commit. rlq.sh --fetch affiche celui qu'il installe : il doit être le même partout." "Commit of this host: $commit. rlq.sh --fetch shows the one it installs: it must be the same everywhere.")"
    fi
}

verifier_suite() {
    local ref ref_num ref_manifeste ligne kind vmid name adresse v vn guest_manifeste fichiers en_retard
    local retard=() ids=() a_jour=() plus_recente rc=0
    [[ "$SYNC" == "no" ]] && { trace "$(t "mise à jour de la suite : désactivée (SYNC=no)" "update of the suite: disabled (SYNC=no)")"; return 0; }
    if [[ ! -x "$SCRIPT_DIR/app-log-live.py" || ! -x "$SCRIPT_DIR/host-perf-audit.py" ]]; then
        trace "$(t "mise à jour de la suite : app-log-live.py ou host-perf-audit.py absent de $SCRIPT_DIR" "update of the suite: app-log-live.py or host-perf-audit.py missing in $SCRIPT_DIR")"
        return 0
    fi
    ref="$("$SCRIPT_DIR/app-log-live.py" --version 2>/dev/null </dev/null | head -1 || true)"
    ref_num="$(version_num "$ref")"
    [[ -n "$ref_num" ]] || return 0
    printf '%s\n' "$(t "Version de la suite sur cet hôte : app-log-live.py $ref_num ($SCRIPT_DIR)" "Version of the suite on this host: app-log-live.py $ref_num ($SCRIPT_DIR)")"
    # 1.17: EVERY file of the suite is compared (SHA-256), not only some programs: a guest that lacks a file, or has one with
    # another content, is behind, and the copy (--guest-sync) takes the whole folder.
    ref_manifeste="$(manifeste_suite "$SCRIPT_DIR")"
    for ligne in "${CIBLES[@]}"; do
        read -r kind vmid name adresse <<<"$ligne"
        en_retard=0; plus_recente=0
        v="$(version_invite "$kind" "$vmid" "$adresse")"
        vn="$(version_num "$v")"
        if [[ -z "$vn" ]]; then
            retard+=("  ${C_YELLOW}[ATTN]$C_RESET ${kind^^} $vmid $name : $(t "version illisible (programme absent ou machine injoignable)" "version not readable (program missing or guest not reachable)")")
            en_retard=1
        elif plus_ancienne "$vn" "$ref_num"; then
            retard+=("  ${C_YELLOW}[ATTN]$C_RESET ${kind^^} $vmid $name : $vn ($(t "plus ancienne" "older"))")
            en_retard=1
        elif plus_ancienne "$ref_num" "$vn"; then
            retard+=("  ${C_YELLOW}[ATTN]$C_RESET ${kind^^} $vmid $name : $vn ($(t "plus récente que cet hôte : mettre d'abord cet hôte à jour" "newer than this host: update this host first"))")
            en_retard=1; plus_recente=1
        else
            trace "${kind^^} $vmid $name : app-log-live.py $vn ($(t "à jour" "up to date"))"
        fi
        guest_manifeste="$(manifeste_invite "$kind" "$vmid" "$adresse" "${PROGRAM%/*}")"
        if [[ -z "$guest_manifeste" ]]; then
            retard+=("  ${C_YELLOW}[ATTN]$C_RESET ${kind^^} $vmid $name : $(t "contenu de la suite illisible" "suite content not readable")")
            en_retard=1
        else
            fichiers="$(comparer_manifestes "$ref_manifeste" "$guest_manifeste")"
            if [[ -n "$fichiers" ]]; then
                retard+=("  ${C_YELLOW}[ATTN]$C_RESET ${kind^^} $vmid $name : $(t "fichiers absents ou différents" "files missing or different") : $fichiers")
                en_retard=1
            else
                trace "${kind^^} $vmid $name : $(t "tous les fichiers de la suite sont identiques" "all the files of the suite are identical")"
            fi
        fi
        if (( en_retard == 1 && plus_recente == 0 )); then
            ids+=("$vmid")
            a_jour+=("$vmid $name")
        fi
    done
    if (( ${#ids[@]} == 0 && ${#retard[@]} > 0 )); then
        printf '%s\n' "${retard[@]}"
        return 0
    fi
    if (( ${#ids[@]} == 0 )); then
        printf '%s\n' "[OK] $(t "la suite est à jour dans les machines choisies" "the suite is up to date in the selected guests")"
        return 0
    fi
    printf '%s\n' "${retard[@]}"
    if [[ "$SYNC" != "yes" ]]; then
        avis_mise_a_jour "${a_jour[@]}"
        return 0
    fi
    local liste commande
    liste="$(IFS=,; echo "${ids[*]}")"
    commande="$SCRIPT_DIR/host-perf-audit.py --guest-sync --guests $liste --sync-source $SCRIPT_DIR --yes"
    trace "$commande"
    "$SCRIPT_DIR/host-perf-audit.py" --guest-sync --guests "$liste" --sync-source "$SCRIPT_DIR" --yes --lang "$LANGUE" </dev/null || rc=$?
    if (( rc == 0 )); then
        printf '%s\n' "[OK] $(t "suite mise à jour dans : $liste" "suite updated in: $liste")"
    else
        printf '%s\n' "${C_RED}[ATTN]$C_RESET $(t "la mise à jour de la suite a échoué (code $rc) : la collecte continue avec les versions actuelles" "the update of the suite failed (code $rc): the collection goes on with the current versions")"
    fi
    return 0
}

# periode_sqli: the attack window as it is written in a file name and in a verdict line: 2026-10-21_00-00-00__2026-10-30_00-00-00.
# No colon: tar reads "a:b" as a file b on a remote host a, and Windows refuses it in a name.
periode_sqli() {
    printf '%s__%s' "$(date -d "$SQLI_DEBUT" +%Y-%m-%d_%H-%M-%S)" "$(date -d "$SQLI_FIN" +%Y-%m-%d_%H-%M-%S)"
}

# suffixe_sqli: ".SQLI_<window>" when the window was given on the command line and the SQL evidence is collected, else nothing (the
# name of the daily archive does not change: collect-daily-to-send.sh looks for it).
suffixe_sqli() {
    if (( SQLI_FENETRE_OPTION == 1 && SQLI_EVIDENCE == 1 )); then printf '.SQLI_%s' "$(periode_sqli)"; fi
}

# archiver: DEST/collect-all-advise.HOST.AAAA-MM-JJ.tar.xz with the *.md reports of this run and, 1.44, the SQL verdict file of the
# day (HOST.AAAA-MM-JJ.sqli-verdict.txt, when the SQL collection ran), 1.51, the pending security updates (security-updates.txt), 1.67, the views of Odoo that hold a script (script-views.txt); a suffix -2, -3... if the day has one.
archiver() {
    local hote date_jour base archive n=2 verdict
    hote="$(uname -n)"
    date_jour="$(date +%Y-%m-%d)"
    base="$DEST/$SCRIPT_NAME.$hote.$date_jour$(suffixe_sqli)"
    archive="$base.tar.xz"
    while [[ -e "$archive" ]]; do
        archive="$base-$n.tar.xz"
        n=$((n + 1))
    done
    # 1.44: the SQL verdict of the day is copied next to the reports, so that the archive carries it (same name, unique per host and day)
    verdict="$RACINE_VAR/$SCRIPT_NAME/$hote.$date_jour.sqli-verdict.txt"
    if [[ -f "$verdict" ]]; then cp -p "$verdict" "$RUN/" 2>/dev/null || true; fi
    if ! (cd "$RUN" && find . \( -name '*.md' -o -name 'security-updates.txt' -o -name 'script-views.txt' -o -name 'debut-collecte.txt' -o -name "$hote.$date_jour.sqli-verdict.txt" \) -print0 | tar --null -T - -cJf "$archive"); then
        printf '%s\n' "${C_RED}[ATTN]$C_RESET $(t "archive non créée" "archive not created") : $archive"
        return 1
    fi
    printf '%s\n' "[OK] $(t "archive" "archive") : $archive"
}

# archiver_journaux: the raw logs of the host (nginx, Odoo, PostgreSQL in their folders, fail2ban) in
# RACINE_VAR/collect-all-advise/HOST.AAAA-MM-JJ.logs.tar.xz, readable by root and by SUDO_USER (ACL; folder 0750, archive 0640).
# Only the readable files are packed; the number of files is given. The archive is written under a temporary name, then renamed.
archiver_journaux() {
    local hote date_jour dossier base archive tmp liste n=2 nombre etat=""
    hote="$(uname -n)"
    date_jour="$(date +%Y-%m-%d)"
    dossier="$RACINE_VAR/$SCRIPT_NAME"
    base="$dossier/$SCRIPT_NAME.$hote.$date_jour.logs"
    archive="$base.tar.xz"
    while [[ -e "$archive" ]]; do
        archive="$base-$n.tar.xz"
        n=$((n + 1))
    done
    if ! { mkdir -p "$dossier" && chmod 0750 "$dossier"; }; then printf '%s\n' "${C_RED}[ATTN]$C_RESET $(t "dossier des journaux impossible" "logs folder not created") : $dossier"; return 1; fi
    acces_sudo_user "$dossier"
    liste="$(mktemp)"
    tmp="$archive.part"
    # paths relative to the parent of RACINE_LOG, so that the archive stores log/nginx/... (no leading slash)
    if ! (cd "$RACINE_LOG/.." && { find "$(basename "$RACINE_LOG")/nginx" "$(basename "$RACINE_LOG")/odoo" "$(basename "$RACINE_LOG")/postgresql" \
            -type f -readable -print0 2>/dev/null; find "$(basename "$RACINE_LOG")" -maxdepth 1 -type f \( -name 'fail2ban.log*' -o -name 'auth.log*' \
            -o -name 'dpkg.log*' -o -name 'pve-firewall.log*' \) -readable -print0; find "$(basename "$RACINE_LOG")/pveproxy" "$(basename "$RACINE_LOG")/apt" \
            "$(basename "$RACINE_LOG")/audit" "$(basename "$RACINE_LOG")/aide" "$(basename "$RACINE_LOG")/pve/tasks" -maxdepth 1 -type f -readable -print0 2>/dev/null || true; } > "$liste") \
        || ! { etat="$(mktemp -d)" && instantane hote - - "$etat" && mkdir -p "$etat/snapshot"; } \
        || ! tar -cJf "$tmp" -C "$(dirname "$RACINE_LOG")" --null -T "$liste" -C "$etat" snapshot 2>/dev/null; then
        rm -f "$liste" "$tmp"; rm -rf "$etat"
        printf '%s\n' "${C_RED}[ATTN]$C_RESET $(t "archive des journaux non créée" "logs archive not created") : $archive"
        return 1
    fi
    nombre="$(tr -cd '\0' < "$liste" | wc -c)"
    rm -f "$liste"; rm -rf "$etat"
    chmod 0640 "$tmp" && mv -f "$tmp" "$archive"
    ARCHIVES_SOMMAIRE+=(--host-logs "$archive")
    printf '%s\n' "[OK] $(t "journaux bruts" "raw logs") : $archive ($nombre $(t "fichier(s)" "file(s)"))"
}

# SCRIPT_INSTANTANE (1.45): read-only snapshot of a machine, run there by sh as root; $1 days of journal, $2 units of the application. Writes a
# tar of text files on its standard output. The command lines of the processes are left out: they may hold a password.
read -r -d '' SCRIPT_INSTANTANE <<'SH' || true
d=$(mktemp -d) || exit 1
trap 'rm -rf "$d"' EXIT
s="$d/snapshot"; mkdir "$s"
{ iptables-save; ip6tables-save; nft list ruleset; ipset list -t; ufw status verbose; } >"$s/firewall.txt" 2>/dev/null
{ fail2ban-client status; for j in $(fail2ban-client status | sed -n 's/.*Jail list://p' | tr ',' ' '); do fail2ban-client status "$j"; done; } >"$s/fail2ban.txt" 2>/dev/null
{ ss -tulpn; echo; ps -eo user:20,pid,ppid,lstart,comm; } >"$s/listening.txt" 2>/dev/null
{ getent passwd | awk -F: '$3 == 0 || $7 !~ /(nologin|false|sync)$/'; getent group sudo adm docker
  { echo /root; ls -d /home/*; getent passwd | cut -d: -f6; } | sed 's|/*$||' | grep '^/' | sort -u | while IFS= read -r h; do
    for f in "$h/.ssh/authorized_keys" "$h/.ssh/authorized_keys2"; do [ -s "$f" ] && { echo "== $f"; ls -l "$f"; ssh-keygen -lf "$f"; }; done; done
  ls -l /etc/cron.d /etc/crontab /var/spool/cron/crontabs; systemctl list-timers --all --no-pager; } >"$s/accounts.txt" 2>/dev/null
# Debian 13 has no "last" unless wtmpdb is installed: its database, then lslogins and the logins of the journal
{ if command -v last >/dev/null; then last -Fw -n 500; echo; lastb -Fw -n 500; elif command -v wtmpdb >/dev/null; then wtmpdb last -n 500; fi
  echo; echo "== lslogins"; lslogins -u -o USER,UID,LAST-LOGIN,LAST-TTY,LAST-HOSTNAME,FAILED-LOGIN; echo "== logind"
  journalctl --no-pager -o short-iso --since "$1 days ago" -u systemd-logind -g '^(New|Removed) session' -n 500; } >"$s/logins.txt" 2>/dev/null
{ sshd -T || /usr/sbin/sshd -T; } >"$s/sshd.txt" 2>/dev/null
journalctl --list-boots --no-pager >"$s/boots.txt" 2>/dev/null
{ ip -br addr; tailscale ip; } >"$s/addresses.txt" 2>/dev/null
{ docker ps -a --format '{{.Names}} {{.Image}} {{.Status}} {{.Ports}}'; } >"$s/docker.txt" 2>/dev/null
# 1.61: last 50 lines of each container in trouble (restarting, dead, unhealthy, stopped with an error), 10 containers at most. Secrets and e-mails masked
docker ps -a --format '{{.Names}} {{.Status}}' 2>/dev/null | grep -E '^[^ ]+ (Restarting|Dead|Exited \([1-9])|\(unhealthy\)' | head -n 10 | while read -r n x; do
  echo "== $n: $x"
  timeout --foreground 20 docker inspect --format 'restarts={{.RestartCount}} exit={{.State.ExitCode}} out-of-memory={{.State.OOMKilled}} policy={{.HostConfig.RestartPolicy.Name}} started={{.State.StartedAt}}' "$n" </dev/null
  timeout --foreground 20 docker logs --timestamps --tail 50 "$n" </dev/null 2>&1 | sed -E 's/\x1b\[[0-9;]*[A-Za-z]//g
    s#(://[^:/@ ]*:)[^@ ]+@#\1********@#g
    s/\b(bearer|basic) +[A-Za-z0-9+\/=._-]{12,}/\1 ********/Ig
    s/eyJ[A-Za-z0-9_-]{8,}[A-Za-z0-9_.-]*/********/g
    s/((password|passwd|passphrase|pass|pwd|secret|token|key|credential)[A-Za-z0-9_.-]*["\x27]?[[:space:]]*[=:][[:space:]]*)("[^"]*"|\x27[^\x27]*\x27|[^[:space:]"\x27,;&]+)/\1********/Ig
    s/(--[a-z-]*(password|secret|token)[a-z-]*)[[:space:]]+[^[:space:]]+/\1 ********/Ig
    s/[^[:space:]"\x27<>(,;=]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}/***/g' | cut -c1-600
done >"$s/docker-logs.txt" 2>/dev/null
# 1.51: disks (and what fills a file system used at 85 % or more), certificates, accounts of the applications, mail and collaboration logs
{ df -hT -x tmpfs -x devtmpfs -x overlay -x squashfs; echo; df -i -x tmpfs -x devtmpfs -x overlay -x squashfs
  df -P -x tmpfs -x devtmpfs -x overlay -x squashfs | awk 'NR > 1 && $5 + 0 >= 85 {print $6}' | while read -r m; do
    echo; echo "== $m"; timeout --foreground 120 nice -n 19 du -xh --max-depth=3 "$m" | sort -rh | head -n 40; done
  command -v docker >/dev/null && { echo; echo "== docker"; timeout --foreground 60 docker system df; }; } >"$s/disks.txt" 2>/dev/null
for f in /etc/pve/local/pve-ssl.pem /etc/pve/local/pveproxy-ssl.pem /etc/letsencrypt/live/*/fullchain.pem /etc/yunohost/certs/*/crt.pem; do
  [ -s "$f" ] && { echo "== $f"; openssl x509 -in "$f" -noout -subject -issuer -enddate; }; done >"$s/certificates.txt" 2>/dev/null
# accounts of Greenlight (BigBlueButton), a chosen list of columns: never a password, a token or (1.61) an e-mail, masked too in a name that holds one (YunoHost: its accounts are in accounts.txt, getent)
{ b=$(timeout --foreground 20 docker exec postgres psql -U postgres -Atc "SELECT datname FROM pg_database WHERE datname LIKE 'greenlight%' LIMIT 1" </dev/null)
  [ -n "$b" ] && { echo "== greenlight"; timeout --foreground 20 docker exec postgres psql -U postgres -d "$b" -c "SELECT u.created_at, to_jsonb(u)->>'last_login' AS last_login, regexp_replace(regexp_replace(coalesce(to_jsonb(u)->>'name', '?'), '[^[:space:]<>,;]+@[^[:space:]<>,;]+', '***', 'g'), '[\x01-\x20\x7f]+', ' ', 'g') AS name, r.name AS role, to_jsonb(u)->>'provider' AS provider, to_jsonb(u)->>'status' AS status FROM users u LEFT JOIN roles r ON r.id = u.role_id ORDER BY u.created_at DESC LIMIT 500" </dev/null; }
  # 1.60: accounts of each Odoo database: id of the user in Odoo and (1.61) name of its partner, never a login or an e-mail. "new": the last 7 days
  p() { PGOPTIONS="-c default_transaction_read_only=on -c statement_timeout=20000" timeout --foreground 30 runuser -u postgres -- psql -XAtq -d "$1" -c "$2" </dev/null; }
  command -v psql >/dev/null && p postgres "SELECT datname FROM pg_database WHERE datallowconn AND NOT datistemplate AND datname <> 'postgres' ORDER BY 1" | while IFS= read -r b; do
    [ "$(p "$b" "SELECT to_regclass('ir_module_module') IS NOT NULL AND to_regclass('res_users') IS NOT NULL")" = t ] || continue
    x=$(p "$b" "WITH a AS (SELECT u.id, u.active, u.share, regexp_replace(regexp_replace(coalesce(n.name, '?'), '[^[:space:]<>,;]+@[^[:space:]<>,;]+', '***', 'g'), '[\x01-\x20\x7f]+', ' ', 'g') AS n, u.create_date AT TIME ZONE 'UTC' AS c, EXISTS (SELECT 1 FROM res_groups_users_rel r JOIN ir_model_data m ON m.res_id = r.gid AND m.model = 'res.groups' AND m.module = 'base' AND m.name = 'group_system' WHERE r.uid = u.id) AS s FROM res_users u LEFT JOIN res_partner n ON n.id = u.partner_id)
      SELECT t FROM (SELECT 1 AS o, 0 AS i, 'internal ' || count(*) AS t FROM a WHERE active AND NOT share
        UNION ALL SELECT 2, 0, 'portal ' || count(*) FROM a WHERE active AND share
        UNION ALL SELECT 3, 0, 'administrators ' || count(*) FROM a WHERE active AND s
        UNION ALL SELECT 4, 0, 'inactive ' || count(*) FROM a WHERE NOT active
        UNION ALL SELECT 5, id, 'internal-account ' || id || CASE WHEN s THEN ' administrator' ELSE ' user' END || ' created ' || coalesce(to_char(c, 'YYYY-MM-DD HH24:MI'), '?') || ' name ' || n FROM a WHERE active AND NOT share
        UNION ALL SELECT 6, id, 'new ' || id || CASE WHEN share THEN ' portal' ELSE ' internal' END || CASE WHEN active THEN '' ELSE ' inactive' END || ' created ' || to_char(c, 'YYYY-MM-DD HH24:MI') || ' name ' || n FROM a WHERE c > now() - interval '7 days') l ORDER BY o, i") || x="unreadable"
    printf '%s\n' "$x" | while IFS= read -r l; do printf 'odoo %s %s\n' "$b" "$l"; done
  done
} >"$s/app-accounts.txt" 2>/dev/null
journalctl --no-pager -o short-iso --since "$1 days ago" -u 'postfix*' -u dovecot -n 20000 2>/dev/null | grep -v '^-- No entries --$' >"$s/journal-mail.txt"
for f in /var/log/mail.log /var/log/mattermost/*.log /home/yunohost.app/nextcloud/data/nextcloud.log /var/log/nextcloud/*.log; do
  [ -s "$f" ] && { echo "== $f"; tail -n 5000 "$f"; }; done >"$s/apps.txt" 2>/dev/null
journalctl --no-pager -o short-iso --since "$1 days ago" -u ssh -u sshd >"$s/journal-ssh.txt" 2>/dev/null
journalctl --no-pager -o short-iso --since "$1 days ago" _COMM=sudo >"$s/journal-sudo.txt" 2>/dev/null
for u in $2; do journalctl --no-pager -o short-iso --since "$1 days ago" -u "$u"; done 2>/dev/null | grep -v '^-- No entries --$' >"$s/journal-app.txt"
# 1.53: the jobs that run by themselves. programs.txt, one line each, fields separated by tabs:
#   timer NAME active enabled last-start(epoch) result exit-code last-end(epoch) state-of-the-service next-start(epoch, 1.56)    file LABEL path date(epoch) bytes
v() { printf '%s\n' "$x" | sed -n "s/^$1=//p"; }
e() { case "$1" in ""|n/a) echo 0 ;; *) date -d "${1#* }" +%s 2>/dev/null || echo 0 ;; esac; }
j=""; k=""
for n in apt-daily-upgrade attack-daily-report-daily attack-daily-report-hourly certbot chkrootkit collect-all-advise collect-daily-to-send dailyaidecheck \
    host-perf-audit-health logrotate odoo-backup pve-config-sync pve-daily-update pve-security-audit pve-watch pve-watch-cert system-hardening-notify web-monitor; do
  x=$(LC_ALL=C systemctl show "$n.timer" -p LoadState -p ActiveState -p UnitFileState -p LastTriggerUSec -p NextElapseUSecRealtime 2>/dev/null)
  [ "$(v LoadState)" = loaded ] || continue
  a="$(v ActiveState)"; b="$(v UnitFileState)"; c="$(e "$(v LastTriggerUSec)")"; p="$(e "$(v NextElapseUSecRealtime)")"
  x=$(LC_ALL=C systemctl show "$n.service" -p Result -p ExecMainStatus -p ExecMainExitTimestamp -p ActiveState 2>/dev/null)
  printf 'timer\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n' "$n" "$a" "$b" "$c" "$(v Result)" "$(v ExecMainStatus)" "$(e "$(v ExecMainExitTimestamp)")" "$(v ActiveState)" "$p"
  j="$j -u $n.service"; k="$k $n.timer $n.service"
done >"$s/programs.txt" 2>/dev/null
while IFS='|' read -r n p; do
  # shellcheck disable=SC2086  # $p holds globs
  x=$(find $p -type f -printf '%T@\t%s\t%p\n' 2>/dev/null | sort -rn | head -n 1)
  [ -n "$x" ] && printf '%s\n' "$x" | awk -F'\t' -v n="$n" '{printf "file\t%s\t%s\t%d\t%s\n", n, $3, $1, $2}'
done >>"$s/programs.txt" 2>/dev/null <<'FILES'
aide|/var/log/aide/aide.log
attack-daily-report|/var/lib/attack-daily-report
nginx-log-audit-expiry|/var/log/nginx-log-audit-expiry.log
pve-security-audit|/var/log/pve-security-audit/pve-security-audit-2*.txt
pve-security-audit-html|/var/lib/pve-security-audit-report
sync-crowdsec-blocklist|/var/log/sync-crowdsec-blocklist.log
web-monitor|/var/log/web-monitor
FILES
# 1.56: every timer with its last and next start, the units in failure, then the definition of the timers above (secrets masked)
# shellcheck disable=SC2086  # $k: a list of units
{ LC_ALL=C systemctl list-timers --all --no-pager; echo; echo "== failed"; LC_ALL=C systemctl --failed --no-pager --plain; echo; echo "== units"
  [ -n "$k" ] && systemctl cat --no-pager $k | sed -E 's/((password|passwd|pass|secret|token|key)[A-Za-z_]*[= ])[^ ]+/\1********/Ig'; } >"$s/timers.txt" 2>/dev/null
{ [ -n "$j" ] && journalctl --no-pager -o short-iso --since "$1 days ago" $j -n 20000
  echo "== cron"; journalctl --no-pager -o short-iso --since "$1 days ago" -t CRON -n 5000 | grep -F CMD; } >"$s/journal-programs.txt" 2>/dev/null
# 1.57: what chkrootkit found: its mail goes to root and its service ends with code 0 even when it sends an alert. The rows of chkutmp ("! user pid
# tty command") keep the name of the command only: its arguments may hold a password.
if [ -r /var/log/chkrootkit/log.today ]; then
  for f in today expected; do
    [ -r "/var/log/chkrootkit/log.$f" ] && awk '/^! / && NF > 5 {print $1, $2, $3, $4, $5; next} {print}' "/var/log/chkrootkit/log.$f" >"$d/chk.$f"; done
  { if [ -f "$d/chk.expected" ]; then
      echo "== difference with log.expected of $(date -r /var/log/chkrootkit/log.expected '+%Y-%m-%d %H:%M')"; diff "$d/chk.expected" "$d/chk.today" | head -n 400
    else echo "== no log.expected: chkrootkit sends its whole output every day"; fi
    echo "== log.today of $(date -r /var/log/chkrootkit/log.today '+%Y-%m-%d %H:%M')"; head -n 1000 "$d/chk.today"; } >"$s/chkrootkit.txt" 2>/dev/null
fi
# 1.58: the new differences of AIDE, sorted by system-hardening.sh 1.30 of the machine (read-only); an older version has no such option
p=/opt/rlq-admin-tools/system-hardening.sh
if [ -r /var/log/aide/aide.log ] && grep -q -e '--integrity-report)' "$p" 2>/dev/null; then
  NO_COLOR=1 timeout --foreground 300 nice -n 19 bash "$p" --integrity-report </dev/null 2>&1 | sed -n '/^# check=/,$p' >"$s/integrity.txt"
fi
# 1.59: one page on the whole journal: new messages, compared with the 7 days before (apps/_journal_summary.py of the machine; absent from an older suite)
p=/opt/rlq-admin-tools/apps/_journal_summary.py
[ -r "$p" ] && timeout --foreground 300 nice -n 19 python3 -I "$p" --days "$1" </dev/null >"$s/log-summary.txt" 2>&1
{ echo "== crontab root"; crontab -l; for f in /etc/crontab /etc/cron.d/*; do [ -f "$f" ] && { echo "== $f"; cat "$f"; }; done; } 2>/dev/null | grep -vE '^[[:space:]]*(#|$)' \
  | sed -E 's/((password|passwd|pass|secret|token|key)[A-Za-z_]*[= ])[^ ]+/\1********/Ig; s#(://[^:/ ]+:)[^@ ]+@#\1********@#g' >"$s/crontabs.txt"
find "$s" -type f -empty -exec rm -f {} +
tar -C "$d" -cf - snapshot
SH

# instantane KIND VMID ADDRESS FOLDER: SCRIPT_INSTANTANE in a machine (hote, lxc, vm), its files in FOLDER/snapshot/. Never fails the collection.
instantane() {
    local kind="$1" id="$2" adresse="$3" cible="$4" commande rc=0
    (( SNAPSHOT == 1 )) || return 0
    printf -v commande 'sh -c %q sh %q %q' "$SCRIPT_INSTANTANE" "$DAYS" "$SQLI_ODOO_UNITS"
    sur_machine "$kind" "$id" "$adresse" "$commande" </dev/null 2>/dev/null | tar -C "$cible" -xf - 2>/dev/null || rc=$?
    if (( rc != 0 )); then
        printf '%s\n' "${C_YELLOW}[ATTN]$C_RESET ${kind^^} $id : $(t "état du système non collecté (code $rc)" "system state not collected (code $rc)")"
    fi
    return 0
}

# archive_libre BASE: BASE.tar.xz, or BASE-2.tar.xz, BASE-3.tar.xz... when the day has one already.
archive_libre() {
    local archive="$1.tar.xz" n=2
    while [[ -e "$archive" ]]; do
        archive="$1-$n.tar.xz"
        n=$((n + 1))
    done
    printf '%s' "$archive"
}

# collecter_journaux_vm (1.45): the logs (VM_LOG_PATHS, SECURITY_LOG_PATHS) and the snapshot of every running virtual machine chosen by --name,
# through ssh (SSH_USER, sudo), copied as they are into one root-only archive: RACINE_VAR/collect-all-advise/HOST.AAAA-MM-JJ.vm-logs.tar.xz, same
# layout as the LXC archive (VMID-NAME/var/log/...). Only the files written in the last VM_LOG_DAYS days. A VM without an address, or that ssh
# cannot reach, is reported with its cause (ATTENDUS, shown in the HTML summary) and does not make the collection fail.
collecter_journaux_vm() {
    local dossier stage archive tmp vmid status name adresse cible sortie commande n rc
    local trouves=0 erreurs=0 vms=0
    command -v qm >/dev/null 2>&1 || { trace "$(t "qm introuvable : pas de journaux des VM" "qm not found: no VM logs")"; return 0; }
    dossier="$RACINE_VAR/$SCRIPT_NAME"
    if ! { mkdir -p "$dossier" && chmod 0750 "$dossier"; }; then printf '%s\n' "${C_RED}[ATTN]$C_RESET $(t "dossier des journaux impossible" "logs folder not created") : $dossier"; return 1; fi
    acces_sudo_user "$dossier"
    stage="$(mktemp -d "$dossier/vm-logs.XXXXXX")" || return 1
    chmod 0700 "$stage"
    printf -v commande ' %q' "$VM_LOG_PATHS $SECURITY_LOG_PATHS" "$VM_LOG_DAYS" "${EXCLUS_TAR[@]}"
    printf -v commande 'sh -c %q sh%s' "$SCRIPT_RECENTS" "$commande"
    while read -r vmid status name <&3; do
        [[ "$status" == "running" ]] || { trace "VM $vmid $name : $(t "ignorée (état $status)" "skipped (status $status)")"; continue; }
        if ! [[ "$name" =~ $NAME_RE ]]; then                   # no ssh connection to a machine that --name leaves out
            trace "VM $vmid $name : $(t "ignorée (nom hors de $NAME_RE)" "skipped (name outside $NAME_RE)")"
            ATTENDUS+=(--expect "vm:$vmid:$name:$(t "Nom hors de --name : non demandé." "Name outside --name: not requested.")")
            continue
        fi
        vms=$((vms + 1))
        adresse="$(adresse_vm "$vmid" "$name" </dev/null)"
        if [[ -z "$adresse" ]]; then
            printf '%s\n' "${C_YELLOW}[ATTN]$C_RESET VM $vmid $name : $(t "pas de journaux, adresse introuvable (mettez VM_HOST_$vmid=ADRESSE)" "no logs, address not found (set VM_HOST_$vmid=ADDRESS)")"
            ATTENDUS+=(--expect "vm:$vmid:$name:$(t "Adresse introuvable : VM_HOST_$vmid à régler." "Address not found: set VM_HOST_$vmid.")")
            continue
        fi
        sortie="$stage/erreurs"
        if ! sur_machine vm "$vmid" "$adresse" true >/dev/null 2>"$sortie"; then
            printf '%s\n' "${C_YELLOW}[ATTN]$C_RESET VM $vmid $name : $(t "pas de journaux, ssh ou sudo refusé" "no logs, ssh or sudo refused")"
            derniere_sortie "$sortie"
            conseil_ssh "$sortie" "$vmid" "$adresse"
            ATTENDUS+=(--expect "vm:$vmid:$name:$(t "Connexion ssh ou sudo refusée depuis l'hôte." "ssh or sudo refused from the host.")")
            rm -f "$sortie"
            continue
        fi
        rm -f "$sortie"
        ATTENDUS+=(--expect "vm:$vmid:$name")
        cible="$stage/$vmid-$name"
        mkdir -p "$cible"
        trace "VM $vmid $name : ssh $SSH_USER@$adresse \"sudo tar ...\" ($VM_LOG_PATHS $SECURITY_LOG_PATHS)"
        rc=0
        sur_machine vm "$vmid" "$adresse" "$commande" 2>/dev/null | tar -C "$cible" --no-same-owner -xf - || rc=$?
        n="$(find "$cible" -type f | wc -l)"
        instantane vm "$vmid" "$adresse" "$cible"
        if (( rc == 0 )); then
            printf '%s\n' "[OK] VM $vmid $name : $n $(t "fichier(s) copié(s)" "file(s) copied")"
            trouves=$((trouves + 1))
        else
            printf '%s\n' "${C_RED}[ATTN]$C_RESET VM $vmid $name : $(t "copie incomplète (code $rc)" "incomplete copy (code $rc)")"
            erreurs=$((erreurs + 1))
        fi
    done 3< <(qm list | awk 'NR > 1 {print $1, $3, $2}')
    if (( vms == 0 )); then printf '%s\n' "$(t "aucune machine virtuelle en marche choisie par --name : pas de journaux des VM" "no running virtual machine chosen by --name: no VM logs")"; fi
    if [[ -z "$(find "$stage" -type f -print -quit)" ]]; then
        rm -rf "$stage"
        if (( erreurs == 0 )); then return 0; fi
        return 1
    fi
    archive="$(archive_libre "$dossier/$(uname -n).$(date +%Y-%m-%d).vm-logs")"
    tmp="$archive.part"
    if ! tar -C "$stage" -cJf "$tmp" .; then
        rm -f "$tmp"; rm -rf "$stage"
        printf '%s\n' "${C_RED}[ATTN]$C_RESET $(t "archive des journaux des VM non créée" "VM logs archive not created") : $archive"
        return 1
    fi
    chmod 0640 "$tmp" && mv -f "$tmp" "$archive"
    rm -rf "$stage"
    ARCHIVES_SOMMAIRE+=(--vm-logs "$archive")
    printf '%s\n' "[OK] $(t "journaux des VM" "VM logs") : $archive ($trouves $(t "machine(s)" "machine(s)"))"
    if (( erreurs == 0 )); then return 0; fi
    return 1
}

# copie_externe (1.47): the archives of RACINE_VAR/collect-all-advise (*.tar.xz) copied to OFFSITE_TARGET with the key OFFSITE_KEY. On the other host
# the key runs "rrsync -wo -no-del -no-overwrite DIR" only: files can be added, never read, replaced nor deleted, so an intruder who became root
# here cannot erase the copies. --ignore-existing: the files already there are not sent again. Never fails the collection for a missing setup.
copie_externe() {
    local dossier="$RACINE_VAR/$SCRIPT_NAME" sortie rc=0
    local -a fichiers=()
    if [[ -z "$OFFSITE_TARGET" ]]; then
        printf '%s\n' "${C_YELLOW}[ATTN]$C_RESET $(t "copie externe : OFFSITE_TARGET vide (voir --offsite-setup)" "offsite copy: OFFSITE_TARGET empty (see --offsite-setup)")"
        return 1
    fi
    if [[ ! -r "$OFFSITE_KEY" ]]; then
        printf '%s\n' "${C_YELLOW}[ATTN]$C_RESET $(t "copie externe : clé $OFFSITE_KEY absente (voir --offsite-setup)" "offsite copy: key $OFFSITE_KEY missing (see --offsite-setup)")"
        return 1
    fi
    if [[ -n "$(find "$OFFSITE_KEY" -maxdepth 0 -perm /077 2>/dev/null)" ]]; then       # 1.48: ssh would refuse it; say why
        printf '%s\n' "${C_RED}[ATTN]$C_RESET $(t "copie externe : $OFFSITE_KEY lisible par d'autres comptes (chmod 600)" "offsite copy: $OFFSITE_KEY readable by other accounts (chmod 600)")"
        return 1
    fi
    command -v rsync >/dev/null 2>&1 || { printf '%s\n' "${C_RED}[ATTN]$C_RESET $(t "copie externe : rsync absent" "offsite copy: rsync missing")"; return 1; }
    shopt -s nullglob
    fichiers=("$dossier"/*.tar.xz)
    shopt -u nullglob
    if (( ${#fichiers[@]} == 0 )); then trace "$(t "copie externe : aucune archive dans $dossier" "offsite copy: no archive in $dossier")"; return 0; fi
    sortie="$(mktemp)"
    trace "rsync --ignore-existing -t ${#fichiers[@]} archive(s) -> $OFFSITE_TARGET: (ssh -i $OFFSITE_KEY)"
    rsync -t --ignore-existing --chmod=F440 --timeout=300 \
        -e "ssh -i $OFFSITE_KEY -o BatchMode=yes -o IdentitiesOnly=yes -o ConnectTimeout=20 -o StrictHostKeyChecking=$OFFSITE_HOSTKEY" \
        "${fichiers[@]}" "$OFFSITE_TARGET:" </dev/null >"$sortie" 2>&1 || rc=$?
    if (( rc == 0 )); then
        printf '%s\n' "[OK] $(t "copie externe" "offsite copy") : ${#fichiers[@]} $(t "archive(s) présentes sur" "archive(s) present on") $OFFSITE_TARGET"
        OFFSITE_DONE=1
    else
        printf '%s\n' "${C_RED}[ATTN]$C_RESET $(t "copie externe vers $OFFSITE_TARGET en échec (code $rc)" "offsite copy to $OFFSITE_TARGET failed (code $rc)")"
        derniere_sortie "$sortie"
    fi
    rm -f "$sortie"
    return "$rc"
}

# preparer_copie_externe (1.47): --offsite-setup. Creates the key (ed25519, no passphrase: the copy runs from the timer), prints what root must do
# once on the other host (account, folder, authorized_keys line restricted to rrsync, daily snapshot), then tests the connection.
preparer_copie_externe() {
    local cle_pub hote rc=0 source_ip restriction=""
    hote="$(uname -n | tr -cd 'A-Za-z0-9.-')"
    if [[ ! -r "$OFFSITE_KEY" ]]; then
        if ! mkdir -p "$(dirname "$OFFSITE_KEY")" || ! chmod 700 "$(dirname "$OFFSITE_KEY")"; then return 1; fi
        ssh-keygen -q -t ed25519 -N "" -C "collect-all-advise@$hote" -f "$OFFSITE_KEY" || return 1
        printf '%s\n' "[OK] $(t "clé créée" "key created") : $OFFSITE_KEY"
    fi
    cle_pub="$(cat "$OFFSITE_KEY.pub")" || return 1
    [[ "$cle_pub" =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+\ [A-Za-z0-9@._-]+$ ]] || { printf '%s\n' "$(t "clé publique inattendue : $OFFSITE_KEY.pub" "unexpected public key: $OFFSITE_KEY.pub")" >&2; return 1; }
    # 1.48: the key works only from the Tailscale address of this host, when Tailscale is there (from=)
    source_ip="$(tailscale ip -4 2>/dev/null | head -1)" || source_ip=""
    if [[ "$source_ip" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then restriction="from=\"$source_ip\","; fi
    printf '\n%s\n\n' "$(t "Sur l'autre hôte (Proxmox9 par exemple), en root, une seule fois :" "On the other host (Proxmox9 for instance), as root, once:")"
    cat <<EOF
apt-get install -y rsync
zfs create -o mountpoint=/srv/rlq-archives rpool/rlq-archives 2>/dev/null || mkdir -p /srv/rlq-archives
useradd --system --home-dir /srv/rlq-archives --shell /bin/sh rlqarchive
mkdir -p /srv/rlq-archives/$hote /srv/rlq-archives/.ssh && chown rlqarchive: /srv/rlq-archives/$hote
printf '%s\n' '${restriction}command="/usr/bin/rrsync -wo -no-del -no-overwrite /srv/rlq-archives/$hote",restrict $cle_pub' >> /srv/rlq-archives/.ssh/authorized_keys
chown -R root:rlqarchive /srv/rlq-archives/.ssh && chmod 750 /srv/rlq-archives/.ssh && chmod 640 /srv/rlq-archives/.ssh/authorized_keys
# $(t "instantané ZFS quotidien : même rlqarchive ne peut pas le modifier" "daily ZFS snapshot: not even rlqarchive can change it")
echo '17 4 * * * root zfs snapshot rpool/rlq-archives@\$(date +\%Y-\%m-\%d)' > /etc/cron.d/rlq-archives-snapshot
EOF
    printf '\n%s\n' "$(t "Puis ici : OFFSITE_TARGET=rlqarchive@ADRESSE et OFFSITE_COPY=yes dans /etc/default/collect-all-advise.conf (ADRESSE Tailscale de l'autre hôte)." \
        "Then here: OFFSITE_TARGET=rlqarchive@ADDRESS and OFFSITE_COPY=yes in /etc/default/collect-all-advise.conf (Tailscale ADDRESS of the other host).")"
    if [[ -z "$restriction" ]]; then
        printf '%s\n' "$(t "Tailscale absent ici : ajouter à la main from=\"ADRESSE-DE-CET-HÔTE\", au début de la ligne authorized_keys." \
            "Tailscale not found here: add from=\"ADDRESS-OF-THIS-HOST\", by hand at the start of the authorized_keys line.")"
    fi
    if [[ -n "$OFFSITE_TARGET" ]]; then
        OFFSITE_HOSTKEY="accept-new"                   # first connection only, run by hand: the key of the other host is recorded
        copie_externe || rc=$?
        if (( rc != 0 )); then printf '%s\n' "$(t "Connexion à $OFFSITE_TARGET non réussie : refaire ces étapes sur l'autre hôte, puis --offsite-setup." "Connection to $OFFSITE_TARGET failed: do these steps on the other host, then --offsite-setup again.")"; fi
    fi
    return "$rc"
}

# mot_de_passe_html: --html-odoo-password, the password of the pages, in the file shared with pve-security-audit.py.
mot_de_passe_html() {
    python3 -I "$SCRIPT_DIR/apps/_log_summary.py" --set-password --password-file "$ODOO_HTML_PASSWORD_FILE" --lang "$LANGUE"
}

# sommaire_html (1.45): apps/_log_summary.py reads the archives of THIS run and writes the page in the container HTML_ODOO_LXC.
sommaire_html() {
    local -a options=(--lang "$LANGUE" --program-version "$SCRIPT_VERSION" --host-name "$(uname -n)" --odoo-lxc "$HTML_ODOO_LXC" --keep "$ODOO_HTML_KEEP"
                      --group "$ODOO_HTML_GROUP" --password-file "$ODOO_HTML_PASSWORD_FILE" --to "$FIN_COLLECTE" --from "$DEBUT_COLLECTE")
    if (( ODOO_HTML_PROTECT == 0 )); then options+=(--no-protect); fi
    if (( OFFSITE_DONE == 1 )); then options+=(--offsite "$OFFSITE_TARGET"); fi
    if (( ${#ARCHIVES_SOMMAIRE[@]} == 0 )); then
        printf '%s\n' "${C_YELLOW}[ATTN]$C_RESET --html-odoo : $(t "aucune archive de journaux dans cette collecte, pas de sommaire" "no archive of logs in this collection, no summary")"
        return 1
    fi
    trace "python3 -I $SCRIPT_DIR/apps/_log_summary.py ${options[*]} ${ARCHIVES_SOMMAIRE[*]} ${ATTENDUS[*]}"
    python3 -I "$SCRIPT_DIR/apps/_log_summary.py" "${options[@]}" "${ARCHIVES_SOMMAIRE[@]}" "${ATTENDUS[@]}"
}

# collecter_journaux_lxc: the logs of our programs (LXC_LOG_PATHS) in EVERY running LXC container, whatever its name (--name does
# not apply), copied as they are (no anonymisation) into a root-only folder, then packed in one archive:
# RACINE_VAR/collect-all-advise/HOST.AAAA-MM-JJ.lxc-logs.tar.xz (folder 0750, archive 0640). Layout in the archive: VMID-NAME/ then
# the path of the container without its leading slash (for example 101-bbb-lxc1/var/log/app-log-live/...).
collecter_journaux_lxc() {
    local hote date_jour dossier stage base archive tmp n=2 vmid status name chemin cible rc=0
    local trouves=0 erreurs=0 conteneurs=0 instantanes=0
    local -a rels
    command -v pct >/dev/null 2>&1 || { trace "$(t "pct introuvable : pas de journaux LXC" "pct not found: no LXC logs")"; return 0; }
    hote="$(uname -n)"
    date_jour="$(date +%Y-%m-%d)"
    dossier="$RACINE_VAR/$SCRIPT_NAME"
    if ! { mkdir -p "$dossier" && chmod 0750 "$dossier"; }; then printf '%s\n' "${C_RED}[ATTN]$C_RESET $(t "dossier des journaux impossible" "logs folder not created") : $dossier"; return 1; fi
    acces_sudo_user "$dossier"
    stage="$(mktemp -d "$dossier/lxc-logs.XXXXXX")" || return 1
    chmod 0700 "$stage"
    while read -r vmid status name <&3; do
        [[ "$status" == "running" ]] || { trace "LXC $vmid $name : $(t "ignoré (état $status)" "skipped (status $status)")"; continue; }
        conteneurs=$((conteneurs + 1))
        ATTENDUS+=(--expect "lxc:$vmid:$name")
        rels=()
        # the paths that exist in the container (the globs are expanded there, by its own shell)
        # shellcheck disable=SC2016  # the single quotes are sent to the shell of the container, which expands them there
        while IFS= read -r chemin; do
            [[ -n "$chemin" ]] && rels+=("${chemin#/}")
        done < <(pct exec "$vmid" -- env "LISTE=$LXC_LOG_PATHS $SECURITY_LOG_PATHS" sh -c 'for p in $LISTE; do for f in $p; do [ -e "$f" ] && printf "%s\n" "$f"; done; done' </dev/null 2>/dev/null || true)
        if (( ${#rels[@]} == 0 )); then
            trace "LXC $vmid $name : $(t "aucun journal de nos programmes" "no log of our programs")"
            mkdir -p "$stage/$vmid-$name"
            instantane lxc "$vmid" - "$stage/$vmid-$name"
            rmdir "$stage/$vmid-$name" 2>/dev/null || instantanes=$((instantanes + 1))
            continue
        fi
        cible="$stage/$vmid-$name"
        mkdir -p "$cible"
        trace "LXC $vmid $name : pct exec $vmid -- tar -C / -cf - ${rels[*]}"
        rc=0
        if [[ -n "$LXC_LOG_DAYS" ]]; then                    # 1.52
            pct exec "$vmid" -- sh -c "$SCRIPT_RECENTS" sh "$LXC_LOG_PATHS $SECURITY_LOG_PATHS" "$LXC_LOG_DAYS" "${EXCLUS_TAR[@]}" </dev/null 2>/dev/null | tar -C "$cible" -xf - || rc=$?
        else
            pct exec "$vmid" -- tar -C / -cf - --ignore-failed-read "${EXCLUS_TAR[@]}" "${rels[@]}" </dev/null 2>/dev/null | tar -C "$cible" -xf - || rc=$?
        fi
        if (( rc == 0 )); then
            printf '%s\n' "[OK] LXC $vmid $name : ${#rels[@]} $(t "chemin(s) copié(s)" "path(s) copied")"
            trouves=$((trouves + 1))
        else
            printf '%s\n' "${C_RED}[ATTN]$C_RESET LXC $vmid $name : $(t "copie incomplète (code $rc)" "incomplete copy (code $rc)")"
            erreurs=$((erreurs + 1))
        fi
        instantane lxc "$vmid" - "$cible"
    done 3< <(pct list | awk 'NR > 1 {print $1, $2, $NF}')
    if (( conteneurs == 0 )); then
        printf '%s\n' "$(t "aucun conteneur LXC en marche : pas de journaux LXC" "no running LXC container: no LXC logs")"
        rm -rf "$stage"
        return 0
    fi
    if (( trouves + instantanes == 0 )); then
        printf '%s\n' "$(t "aucun journal de nos programmes trouvé dans les conteneurs" "no log of our programs found in the containers")"
        rm -rf "$stage"
        if (( erreurs == 0 )); then return 0; fi
        return 1
    fi
    base="$dossier/$hote.$date_jour.lxc-logs"
    archive="$base.tar.xz"
    while [[ -e "$archive" ]]; do
        archive="$base-$n.tar.xz"
        n=$((n + 1))
    done
    tmp="$archive.part"
    if ! tar -C "$stage" -cJf "$tmp" .; then
        rm -f "$tmp"; rm -rf "$stage"
        printf '%s\n' "${C_RED}[ATTN]$C_RESET $(t "archive des journaux LXC non créée" "LXC logs archive not created") : $archive"
        return 1
    fi
    chmod 0640 "$tmp" && mv -f "$tmp" "$archive"
    rm -rf "$stage"
    ARCHIVES_SOMMAIRE+=(--lxc-logs "$archive")
    printf '%s\n' "[OK] $(t "journaux LXC" "LXC logs") : $archive ($trouves $(t "conteneur(s)" "container(s)"))"
    if (( erreurs == 0 )); then return 0; fi
    return 1
}

# historique_git VMID NAME USER FILE (1.27): the recent changes of the code of Odoo in a container, read with git as the Odoo user:
# the commits of the attack window, the last 20 commits and the files changed but not committed (git status), for each folder of
# ODOO_GIT_DIRS (empty: the working folder of the running odoo-bin, e.g. /opt/odoo/erplibre). One summary line per folder.
historique_git() {
    local vmid="$1" name="$2" user_odoo="$3" fichier="$4" dossier racine n dernier
    local -a dossiers=()
    : > "$fichier"
    read -r -a dossiers <<< "$ODOO_GIT_DIRS"
    if (( ${#dossiers[@]} == 0 )); then
        # shellcheck disable=SC2016  # the single quotes are sent to the shell of the container, which expands them there
        dossier="$(pct exec "$vmid" -- sh -c 'p=$(ps -eo pid=,args= | grep -v grep | grep odoo-bin | head -n 1 | awk "{print \$1}"); [ -n "$p" ] && readlink "/proc/$p/cwd"' </dev/null 2>/dev/null | tr -d '\n' || true)"
        [[ -n "$dossier" ]] && dossiers=("$dossier")
    fi
    if (( ${#dossiers[@]} == 0 )); then
        trace "LXC $vmid $name : $(t "dossier du code d'Odoo inconnu : pas d'historique git (réglez ODOO_GIT_DIRS)" "folder of the Odoo code unknown: no git history (set ODOO_GIT_DIRS)")"
        return 0
    fi
    for dossier in "${dossiers[@]}"; do
        racine="$(pct exec "$vmid" -- sudo -u "$user_odoo" git -C "$dossier" rev-parse --show-toplevel </dev/null 2>/dev/null | tr -d '\n' || true)"
        if [[ -z "$racine" ]]; then
            printf '=== %s : %s\n' "$dossier" "$(t "pas un dépôt git (ou illisible par $user_odoo)" "not a git repository (or not readable by $user_odoo)")" >> "$fichier"
            trace "LXC $vmid $name : $dossier : $(t "pas un dépôt git" "not a git repository")"
            continue
        fi
        {
            printf '=== %s (%s)\n' "$racine" "$(t "commits de la fenêtre" "commits of the window")"
            pct exec "$vmid" -- sudo -u "$user_odoo" git -C "$racine" log --since="$SQLI_DEBUT" --until="$SQLI_FIN" --date=iso-local \
                --format='%cd %h %an : %s' </dev/null 2>&1 || true
            printf '=== %s (%s)\n' "$racine" "$(t "20 derniers commits" "last 20 commits")"
            pct exec "$vmid" -- sudo -u "$user_odoo" git -C "$racine" log -n 20 --date=iso-local --format='%cd %h %an : %s' </dev/null 2>&1 || true
            printf '=== %s (git status)\n' "$racine"
            pct exec "$vmid" -- sudo -u "$user_odoo" git -C "$racine" status --short </dev/null 2>&1 | head -n 200 || true
        } >> "$fichier"
        n="$(pct exec "$vmid" -- sudo -u "$user_odoo" git -C "$racine" log --since="$SQLI_DEBUT" --until="$SQLI_FIN" --format=%h </dev/null 2>/dev/null | wc -l | tr -d ' ' || true)"
        dernier="$(pct exec "$vmid" -- sudo -u "$user_odoo" git -C "$racine" log -n 1 --date=format-local:'%Y-%m-%d %H:%M' --format='%cd %h %s' </dev/null 2>/dev/null | head -n 1 || true)"
        printf '%s\n' "LXC $vmid $name : $(t "code d'Odoo" "Odoo code") $racine : ${n:-0} $(t "commit(s) dans la fenêtre ; dernier" "commit(s) in the window; last") : ${dernier:-$(t "aucun" "none")}"
    done
    return 0
}

# copier_vues_script VMID NAME FILE (1.67): the views with a script of the output of odoo-sql-maint.sh, and nothing else of it (it also has the
# accounts), added to script-views.txt, which goes into the archive of the reports. E-mail addresses are masked; 700 characters a line.
copier_vues_script() {
    local lignes
    lignes="$(grep -aE '^ *VIEW_SCRIPT *[|]' "$3" | sed -E 's/[^[:space:]"\x27<>(,;=:|]+@[A-Za-z0-9.-]+[.][A-Za-z]{2,}/***/g; s/ +/ /g' | cut -c1-700 || true)"
    { printf '== %s %s  %s\n' "$1" "$2" "$(periode_sqli)"
      if [[ -n "$lignes" ]]; then
          printf '%s\n' "kind | id | create_date (UTC) | write_date (UTC) | name | model | type | active | module | script" "$lignes"
      else
          printf '0\n'
      fi; } >> "$RUN/script-views.txt"
}

# valeur_sqli KEY TEXT: the value of KEY=VALUE in the output of PY_SQLI.
valeur_sqli() {
    printf '%s\n' "$2" | sed -n "s/^$1=//p"
}

# collecter_preuves_sqli: evidence of an SQL injection in EVERY running Odoo container (the one that has odoo-sql-maint.sh), for the
# attack window SQLI_DEBUT .. SQLI_FIN (local time): the queries of odoo-sql-maint (SQLI_QUERIES, as the odoo user), the lines of
# the Odoo journal (SQLI_ODOO_UNITS: SQL errors, tracebacks), the injection requests of the nginx access logs (SQLI_NGINX_LOGS),
# then the verdict of the three criteria (PY_SQLI). The raw excerpts are copied as they are (no anonymisation) into one root-only
# archive: RACINE_VAR/collect-all-advise/HOST.AAAA-MM-JJ.sqli-evidence.tar.xz (folder 0750, archive 0640). Each run appends one line
# per container to RACINE_VAR/collect-all-advise/HOST.AAAA-MM-JJ.sqli-verdict.txt (1.43: name with the host and the day).
collecter_preuves_sqli() {
    local hote date_jour dossier stage base archive tmp n=2 vmid status name cible rc=0 brut resultat verdict
    local trouves=0 erreurs=0 conteneurs=0 maintenant unite debut_s fin_s requetes c1 c2 c3 c1_arret arrets verdict_fichier
    local jours_comptes vues_vues vues vues_script vues_autres
    local -a unites=()
    command -v pct >/dev/null 2>&1 || { trace "$(t "pct introuvable : pas de preuves SQL" "pct not found: no SQL evidence")"; return 0; }
    hote="$(uname -n)"
    date_jour="$(date +%Y-%m-%d)"
    maintenant="$(date '+%Y-%m-%d %H:%M')"
    dossier="$RACINE_VAR/$SCRIPT_NAME"
    # 1.43: one verdict file per host and per audit day (HOST.AAAA-MM-JJ.sqli-verdict.txt), so that the files of several
    # hosts and days can be gathered without a name collision
    verdict_fichier="$dossier/$hote.$date_jour.sqli-verdict.txt"
    if ! { mkdir -p "$dossier" && chmod 0750 "$dossier"; }; then printf '%s\n' "${C_RED}[ATTN]$C_RESET $(t "dossier des preuves impossible" "evidence folder not created") : $dossier"; return 1; fi
    acces_sudo_user "$dossier"
    stage="$(mktemp -d "$dossier/sqli-evidence.XXXXXX")" || return 1
    chmod 0700 "$stage"
    debut_s="$(date -d "$SQLI_DEBUT" +%s)"
    fin_s="$(date -d "$SQLI_FIN" +%s)"
    read -r -a unites <<< "$SQLI_ODOO_UNITS"
    printf '%s\n' "$(t "Fenêtre d'attaque (heure locale) : $SQLI_DEBUT -> $SQLI_FIN" "Attack window (local time): $SQLI_DEBUT -> $SQLI_FIN")"
    while read -r vmid status name <&3; do
        [[ "$status" == "running" ]] || { trace "LXC $vmid $name : $(t "ignoré (état $status)" "skipped (status $status)")"; continue; }
        if ! pct exec "$vmid" -- test -x "$ODOO_SQL_MAINT" </dev/null >/dev/null 2>&1; then
            trace "LXC $vmid $name : $(t "pas de $ODOO_SQL_MAINT : pas un conteneur Odoo, ignoré" "no $ODOO_SQL_MAINT: not an Odoo container, skipped")"
            continue
        fi
        if ! pct exec "$vmid" -- sh -c 'command -v sudo >/dev/null 2>&1' </dev/null >/dev/null 2>&1; then
            trace "LXC $vmid $name : $(t "pas de sudo : pas un conteneur Odoo, ignoré" "no sudo: not an Odoo container, skipped")"
            continue
        fi
        # 2. the Odoo OS user (SQLI_ODOO_USER) must exist here; otherwise the evidence cannot be collected (NON_VERIFIE, not AUCUN)
        user_odoo="$SQLI_ODOO_USER"
        if [[ -z "$user_odoo" ]]; then
            # shellcheck disable=SC2016  # the single quotes are sent to the shell of the container, which expands them there
            user_odoo="$(pct exec "$vmid" -- sh -c 'ps -eo user=,args= | grep -v grep | grep odoo-bin | head -n 1 | awk "{print \$1}"' </dev/null 2>/dev/null | tr -d '[:space:]' || true)"
            if [[ -z "$user_odoo" ]]; then
                trace "LXC $vmid $name : $(t "aucun processus odoo-bin : pas un conteneur Odoo en marche, ignoré" "no odoo-bin process: not a running Odoo container, skipped")"
                continue
            fi
        fi
        if ! pct exec "$vmid" -- id -u "$user_odoo" </dev/null >/dev/null 2>&1; then
            printf '%s\n' "${C_RED}[ATTN]$C_RESET LXC $vmid $name : $(t "utilisateur Odoo \"$user_odoo\" absent : réglez SQLI_ODOO_USER dans la configuration" "Odoo user \"$user_odoo\" missing: set SQLI_ODOO_USER in the configuration")"
            printf '%s %s %s %s requetes=- critere1=- critere2=- critere3=- sql_exit=utilisateur-absent fenetre=%s\n' "$maintenant" "$vmid" "$name" "NON_VERIFIE" "$(periode_sqli)" >> "$verdict_fichier"
            erreurs=$((erreurs + 1))
            continue
        fi
        conteneurs=$((conteneurs + 1))
        cible="$stage/$vmid-$name"
        mkdir -p "$cible"
        # 1. the queries of odoo-sql-maint, as the odoo user (the exit code is written in the verdict)
        rc=0
        trace "LXC $vmid $name : pct exec $vmid -- sudo -u $user_odoo $ODOO_SQL_MAINT --run $SQLI_QUERIES"
        base_odoo="$SQLI_ODOO_DB"
        if [[ -z "$base_odoo" ]]; then
            base_odoo="$(pct exec "$vmid" -- sh -c 'ps -eo args= | grep -v grep | grep odoo-bin | head -n 1 | sed -n "s/.* -d \([^ ]*\).*/\1/p"' </dev/null 2>/dev/null | tr -d '[:space:]' || true)"
        fi
        if [[ -z "$base_odoo" ]]; then
            base_odoo="$(pct exec "$vmid" -- sh -c 'cat /etc/odoo/*.conf 2>/dev/null | sed -n "s/^[[:space:]]*db_name[[:space:]]*=[[:space:]]*//p" | head -n 1' </dev/null 2>/dev/null | tr -d '[:space:]' || true)"
        fi
        dbopt=(); [[ -n "$base_odoo" ]] && dbopt=(--database "$base_odoo")
        # 1.66: a window given on the command line goes to odoo-sql-maint.sh (1.17 or newer): every row of the window, without its limit of
        # 200 rows. In seconds since 1970: the time zone of the container does not matter.
        jours_comptes="$SQLI_ACCOUNTS_DAYS"; vues_vues=0
        if (( SQLI_FENETRE_OPTION == 1 )); then
            if pct exec "$vmid" -- sudo -u "$user_odoo" "$ODOO_SQL_MAINT" --help </dev/null 2>/dev/null | grep -c -- '--since DATE' >/dev/null; then
                dbopt+=(--since "@$debut_s" --until "@$fin_s")
                jours_comptes=$(( ($(date +%s) - debut_s) / 86400 + 1 ))       # the accounts are listed from 90 days before the window
                vues_vues=1
            else
                printf '%s\n' "${C_YELLOW}[ATTN]$C_RESET LXC $vmid $name : $(t "odoo-sql-maint.sh est trop ancien pour lire toute la période : les vues modifiées avant les 200 dernières ne sont pas vérifiées. Mettre la suite à jour dans cette machine (sudo ${PROGRAM%/*}/rlq.sh --fetch), puis relancer." "odoo-sql-maint.sh is too old to read the whole period: the views modified before the last 200 ones are not checked. Update the suite in this guest (sudo ${PROGRAM%/*}/rlq.sh --fetch), then run this again.")"
            fi
        fi
        pct exec "$vmid" -- sudo -u "$user_odoo" "$ODOO_SQL_MAINT" "${dbopt[@]}" --run "$SQLI_QUERIES" </dev/null >"$cible/odoo-sql-maint.txt" 2>&1 || rc=$?
        # 2. the Odoo journal: the lines of the window that mention SQL errors or tracebacks
        : > "$cible/odoo-journal.txt"
        for unite in "${unites[@]}"; do
            pct exec "$vmid" -- journalctl -u "$unite" --since "$SQLI_DEBUT" --until "$SQLI_FIN" --no-pager </dev/null 2>/dev/null \
                | grep -iE "psycopg|syntax|traceback|error" | sed "s/^/[$unite] /" >> "$cible/odoo-journal.txt" || true
        done
        # 1.27: the starts and stops of the Odoo service in the window (a row rewritten while Odoo was stopped is an update, not an injection)
        : > "$cible/odoo-restarts.txt"
        for unite in "${unites[@]}"; do
            pct exec "$vmid" -- journalctl -u "$unite" --since "$SQLI_DEBUT" --until "$SQLI_FIN" --no-pager -o short-iso </dev/null 2>/dev/null \
                | grep -E "systemd\[[0-9]+\]: (Stopping|Started|Stopped) " >> "$cible/odoo-restarts.txt" || true
        done
        # 1.27: the recent changes of the code of Odoo (git, as the Odoo user): commits of the window, last commits, local changes
        historique_git "$vmid" "$name" "$user_odoo" "$cible/odoo-git.txt"
        # 3. the injection requests of the nginx access logs (raw here, the window is filtered by the verdict)
        brut="$(mktemp "$stage/brut.XXXXXX")"
        # shellcheck disable=SC2016  # the single quotes are sent to the shell of the container, which expands them there
        pct exec "$vmid" -- env "LISTE=$SQLI_NGINX_LOGS" "MOTIF=$SQLI_MOTIF" sh -c 'for f in $LISTE; do [ -r "$f" ] && case "$f" in *.xz) xzcat "$f" ;; *.gz) zcat "$f" ;; *) cat "$f" ;; esac | grep -aiE -- "$MOTIF"; done; true' \
            </dev/null >"$brut" 2>/dev/null || true
        # 4. the verdict of the three criteria
        if ! resultat="$(python3 -I -c "$PY_SQLI" "$debut_s" "$fin_s" "$cible/odoo-sql-maint.txt" "$cible/odoo-journal.txt" \
                "$brut" "$cible/nginx-injections.txt" "$SQLI_MOTIF" "$cible/odoo-restarts.txt" "$SQLI_RESTART_MARGIN" "$jours_comptes" \
                "$SQLI_CORRELATION_SQL" "$SQLI_CORRELATION_ACCOUNT" 2>&1)"; then
            printf '%s\n' "${C_RED}[ATTN]$C_RESET LXC $vmid $name : $(t "analyse des preuves impossible" "evidence analysis failed") : $resultat"
            erreurs=$((erreurs + 1))
            rm -f -- "$brut"
            continue
        fi
        rm -f -- "$brut"
        if (( rc != 0 )) && [[ "$(valeur_sqli VERDICT "$resultat")" == "AUCUN" ]]; then
            resultat="$(printf '%s\n' "$resultat" | sed 's/^VERDICT=.*/VERDICT=NON_VERIFIE/')"
        fi
        { printf '%s\n' "# exit code of odoo-sql-maint: $rc" "# window: $SQLI_DEBUT -> $SQLI_FIN (local time)" "$resultat"; } > "$cible/verdict.txt"
        verdict="$(valeur_sqli VERDICT "$resultat")"
        requetes="$(valeur_sqli REQUETES "$resultat")"
        c1="$(valeur_sqli CRITERE1 "$resultat")"
        c2="$(valeur_sqli CRITERE2 "$resultat")"
        c3="$(valeur_sqli CRITERE3 "$resultat")"
        c1_arret="$(valeur_sqli CRITERE1A_ARRET "$resultat")"
        arrets="$(valeur_sqli ARRETS_ODOO "$resultat")"
        c1b_non="$(valeur_sqli CRITERE1B_UNVERIFIED "$resultat")"
        c2_tb="$(valeur_sqli CRITERE2_TRACEBACKS "$resultat")"
        c3_stable="$(valeur_sqli CRITERE3_STABLE "$resultat")"
        vues="-"; vues_script="-"; vues_autres="-"
        if (( vues_vues == 1 )); then
            vues="$(valeur_sqli VUES_FENETRE "$resultat")"
            vues_script="$(valeur_sqli VUES_SCRIPT "$resultat")"
            vues_autres="$(valeur_sqli VUES_SCRIPT_AUTRES "$resultat")"
            copier_vues_script "$vmid" "$name" "$cible/odoo-sql-maint.txt"
            if [[ "${vues_script:-0}" != "0" ]]; then
                printf '%s\n' "${C_YELLOW}[ATTN]$C_RESET LXC $vmid $name : $(t "vues à lire, créées ou modifiées pendant la période et qui contiennent un script (ce n'est pas une preuve) : $vues_script (voir script-views.txt dans l'archive)" "views to read, created or modified in the period and holding a script (this is not a proof): $vues_script (see script-views.txt in the archive)")"
            fi
        fi
        if [[ "${c1b_non:-0}" == "1" ]]; then
            printf '%s\n' "[ATTN] LXC $vmid $name : $(t "critère 1 (b) non calculé : la fenêtre commence il y a plus de $SQLI_ACCOUNTS_DAYS jours (comptes listés par odoo-sql-maint)" "criterion 1 (b) not computed: the window starts more than $SQLI_ACCOUNTS_DAYS days ago (accounts listed by odoo-sql-maint)")"
        fi
        if [[ "${c3_stable:-0}" != "0" ]]; then
            printf '%s\n' "[OK] LXC $vmid $name : $(t "$c3_stable réponse(s) 200 de même taille quelle que soit l'injection (page qui ignore le paramètre), non comptée(s) dans le critère 3" "$c3_stable 200 answer(s) of the same size whatever the injection (page ignoring the parameter), not counted in criterion 3")"
        fi
        if [[ "${c2_tb:-0}" != "0" ]]; then
            printf '%s\n' "[OK] LXC $vmid $name : $(t "$c2_tb trace(s) Python dans le journal d'Odoo sans erreur SQL d'injection, non comptée(s) dans le critère 2 (voir odoo-journal.txt)" "$c2_tb Python traceback(s) in the Odoo journal without an injection SQL error, not counted in criterion 2 (see odoo-journal.txt)")"
        fi
        if [[ "${c1_arret:-0}" != "0" ]]; then
            printf '%s\n' "[OK] LXC $vmid $name : $(t "$c1_arret ligne(s) modifiée(s) pendant un arrêt d'Odoo ($arrets arrêt(s) : mise à jour), non comptée(s) dans le critère 1" "$c1_arret row(s) modified while Odoo was stopped ($arrets stop(s): update), not counted in criterion 1")"
        fi
        printf '%s %s %s %s requetes=%s critere1=%s critere2=%s critere3=%s sql_exit=%s exclus_arret=%s vues=%s vues_script=%s vues_script_autres=%s fenetre=%s\n' \
            "$maintenant" "$vmid" "$name" "$verdict" "$requetes" "$c1" "$c2" "$c3" "$rc" "${c1_arret:-0}" "$vues" "$vues_script" "$vues_autres" "$(periode_sqli)" >> "$verdict_fichier"
        trouves=$((trouves + 1))
        if [[ "$verdict" == "REEL" ]]; then
            printf '%s\n' "${C_RED}[ATTN]$C_RESET LXC $vmid $name : $(t "preuves d'une VRAIE ATTAQUE" "evidence of a REAL ATTACK") ($(t "requêtes d'injection" "injection requests") : $requetes ; $(t "critères 1, 2, 3" "criteria 1, 2, 3") : $c1, $c2, $c3)"
        else
            printf '%s\n' "[OK] LXC $vmid $name : $(t "aucune preuve d'attaque" "no evidence of an attack") ($(t "requêtes d'injection" "injection requests") : $requetes)"
        fi
    done 3< <(pct list | awk 'NR > 1 {print $1, $2, $NF}')
    if (( conteneurs == 0 )); then
        printf '%s\n' "$(t "aucun conteneur Odoo en marche : pas de preuves SQL" "no running Odoo container: no SQL evidence")"
        rm -rf "$stage"
        return 0
    fi
    base="$dossier/$hote.$date_jour$(suffixe_sqli).sqli-evidence"
    archive="$base.tar.xz"
    while [[ -e "$archive" ]]; do
        archive="$base-$n.tar.xz"
        n=$((n + 1))
    done
    tmp="$archive.part"
    if ! tar -C "$stage" -cJf "$tmp" .; then
        rm -f "$tmp"; rm -rf "$stage"
        printf '%s\n' "${C_RED}[ATTN]$C_RESET $(t "archive des preuves SQL non créée" "SQL evidence archive not created") : $archive"
        return 1
    fi
    chmod 0640 "$tmp" && mv -f "$tmp" "$archive"
    rm -rf "$stage"
    ARCHIVES_SOMMAIRE+=(--evidence "$archive")
    printf '%s\n' "[OK] $(t "preuves SQL" "SQL evidence") : $archive ($trouves $(t "conteneur(s)" "container(s)"))"
    if (( erreurs == 0 )); then return 0; fi
    return 1
}

# ------------------------------------------------------------------------------------------------------------------------
# Main
# ------------------------------------------------------------------------------------------------------------------------

args=("$@")
for ((i = 0; i < ${#args[@]}; i++)); do
    case "${args[i]}" in
        -c|--config)
            if (( i + 1 >= ${#args[@]} )); then
                case "${NGINX_TOOLS_LANG:-${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}}" in en*|EN*) echo "option -c: file expected" ;; *) echo "option -c : fichier attendu" ;; esac >&2   # 1.31: one language
                exit 2
            fi
            CONFIG_EXPLICITE="${args[i+1]}" ;;
        --config=*) CONFIG_EXPLICITE="${args[i]#--config=}" ;;
    esac
done
if [[ -n "$CONFIG_EXPLICITE" && ! -r "$CONFIG_EXPLICITE" ]]; then
    printf '%s\n' "$(t "fichier de configuration introuvable ou illisible : " "configuration file not found or unreadable: ")$CONFIG_EXPLICITE" >&2
    exit 2
fi
# --config-merge (1.28): same rule as the other programs (apps/_i18n.sh -> apps/_config.py): rewrites the configuration from the new
# default one, then exits. Done before the configuration is read, so that nothing is created on the way.
if [[ -r "$SCRIPT_DIR/apps/_i18n.sh" ]]; then
    # shellcheck source=/dev/null  # shared library shipped next to the program
    . "$SCRIPT_DIR/apps/_i18n.sh"
    config_fusion_si_demande collect-all-advise "$@"
fi
declare -F tty_ligne >/dev/null || tty_ligne() { :; }   # apps/_i18n.sh absent: no terminal preparation
if [[ -r "$SCRIPT_DIR/apps/_rapport.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_rapport.sh"
fi
if declare -F rapport_si_demande >/dev/null; then
    rapport_si_demande "$SCRIPT_DIR/$SCRIPT_FILE" "$SCRIPT_VERSION" "$SCRIPT_DIR" "$@"      # --report-err (apps/_rapport.sh)
fi
# --changelog, --help and --version only print: no first-run question is asked for them.
case " $* " in *" --changelog "*|*" --help "*|*" -h "*|*" --version "*) NO_FIRST_RUN=1 ;; esac
lire_config
choisir_langue "$@"
# Common option --menu (apps/_menu.sh): the common operations, run again with the options received. Entries: OPTIONS|FR|EN|CONFIRMATION.
# shellcheck disable=SC2034  # read by apps/_menu.sh
MENU_ENTREES=("|Collecte complète (journaux, sécurité, preuves SQL)|Full collection (logs, security, SQL evidence)|0"
              "--days 7|Collecte des 7 derniers jours|Collection of the last 7 days|0"
              "--no-sqli-evidence|Collecte sans les preuves d'injection SQL|Collection without the SQL injection evidence|0"
              "--no-archive|Collecte sans archive (dossier seulement)|Collection without an archive (folder only)|0"
              "--html-odoo|Collecte avec le sommaire des journaux dans Odoo (RLQ > Sommaire des logs)|Collection with the log summary in Odoo (RLQ > Log summary)|0"
              "--html-odoo-password|Mot de passe des pages HTML dans Odoo|Password of the HTML pages in Odoo|0"
              "--no-attack-report|Collecte sans le rapport des attaques|Collection without the attack report|0")
if [[ -r "$SCRIPT_DIR/apps/_menu.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_menu.sh"
    NGINX_TOOLS_I18N_LANGUE="$LANGUE" menu_si_demande "$SCRIPT_DIR/$SCRIPT_FILE" "$@"
fi

DO_CHANGELOG=0; DO_HELP=0; DO_PASSWORD=0; DO_VERSION=0; DO_TIMER=""
DAYS="${CFG[DAYS]:-2}"
DEST="${CFG[DEST]:-$(dest_defaut)}"
NAME_RE="${CFG[NAME_REGEX]:-bbb|odoo|yuno}"
PROGRAM="${CFG[PROGRAM]:-/opt/rlq-admin-tools/app-log-live.py}"
SSH_USER="${CFG[SSH_USER]:-root}"
ANONYMIZE_OPT="--anonymize"
if [[ "$(oui_non "${CFG[ANONYMIZE]:-yes}")" == 0 ]]; then ANONYMIZE_OPT="--no-anonymize"; fi
ARCHIVE=1
if [[ "$(oui_non "${CFG[ARCHIVE]:-yes}")" == 0 ]]; then ARCHIVE=0; fi
ATTACK_REPORT=1
if [[ "$(oui_non "${CFG[ATTACK_REPORT]:-yes}")" == 0 ]]; then ATTACK_REPORT=0; fi
ATTACK_PROGRAM="${CFG[ATTACK_PROGRAM]:-$ATTACK_PROGRAM_DEFAUT}"
ATTACK_DAYS="${CFG[ATTACK_DAYS]:-30}"
valider_jours "$ATTACK_DAYS" || ATTACK_DAYS=30
ATTACK_DAYS=$((10#$ATTACK_DAYS))
LOGS_ARCHIVE=1
if [[ "$(oui_non "${CFG[LOGS]:-yes}")" == 0 ]]; then LOGS_ARCHIVE=0; fi
LXC_LOGS=1
if [[ "$(oui_non "${CFG[LXC_LOGS]:-yes}")" == 0 ]]; then LXC_LOGS=0; fi
SECURITY_LOG_PATHS="${CFG[SECURITY_LOG_PATHS]:-$SECURITY_LOG_PATHS_DEFAUT}"
SNAPSHOT=1
if [[ "$(oui_non "${CFG[SNAPSHOT]:-${NGINX_TOOLS_SNAPSHOT:-yes}}")" == 0 ]]; then SNAPSHOT=0; fi      # NGINX_TOOLS_SNAPSHOT: for the tests only
VM_LOGS=1
if [[ "$(oui_non "${CFG[VM_LOGS]:-yes}")" == 0 ]]; then VM_LOGS=0; fi
VM_LOG_PATHS="${CFG[VM_LOG_PATHS]:-$VM_LOG_PATHS_DEFAUT}"
VM_LOG_DAYS="${CFG[VM_LOG_DAYS]:-30}"
valider_jours "$VM_LOG_DAYS" || VM_LOG_DAYS=30
VM_LOG_DAYS=$((10#$VM_LOG_DAYS))
LXC_LOG_DAYS="${CFG[LXC_LOG_DAYS]:-}"
valider_jours "$LXC_LOG_DAYS" || LXC_LOG_DAYS=""
HTML_ODOO="$(oui_non "${CFG[HTML_ODOO]:-no}")"
OFFSITE_COPY="$(oui_non "${CFG[OFFSITE_COPY]:-no}")"
OFFSITE_KEY="${CFG[OFFSITE_KEY]:-/root/.ssh/collect-all-advise-offsite}"
OFFSITE_TARGET="${CFG[OFFSITE_TARGET]:-}"
OFFSITE_DONE=0; DO_OFFSITE_SETUP=0
OFFSITE_HOSTKEY="yes"            # 1.48: the daily copy never accepts an unknown host key; only --offsite-setup records it
HTML_ODOO_LXC="${CFG[HTML_ODOO_LXC]:-}"
ODOO_HTML_GROUP="${CFG[ODOO_HTML_GROUP]:-}"
ODOO_HTML_KEEP="${CFG[ODOO_HTML_KEEP]:-60}"
[[ "$ODOO_HTML_KEEP" =~ ^[1-9][0-9]{0,2}$|^1000$ ]] || ODOO_HTML_KEEP=60
ODOO_HTML_PASSWORD_FILE="${CFG[ODOO_HTML_PASSWORD_FILE]:-/etc/pve-security-audit/html-odoo.password}"
ODOO_HTML_PROTECT="$(oui_non "${CFG[ODOO_HTML_PROTECT]:-yes}")"
SQLI_EVIDENCE=1
if [[ "$(oui_non "${CFG[SQLI_EVIDENCE]:-yes}")" == 0 ]]; then SQLI_EVIDENCE=0; fi
SINCE=""; UNTIL=""                    # 1.70: --since / --until, the collection window (local time)
SQLI_DEBUT="${CFG[SQLI_FROM]:-}"
SQLI_FIN="${CFG[SQLI_TO]:-}"
SQLI_FENETRE_OPTION=0             # 1.65: 1 with --sqli-from or --sqli-to: the window goes into the names of the files
SQLI_QUERIES="${CFG[SQLI_QUERIES]:-xss-content,xss-persistence,push-count}"
SQLI_ODOO_USER="${CFG[SQLI_ODOO_USER]:-}"
SQLI_ODOO_DB="${CFG[SQLI_ODOO_DB]:-}"
SQLI_ODOO_UNITS="${CFG[SQLI_ODOO_UNITS]:-erplibre erplibre_erplibre}"
SQLI_NGINX_LOGS="${CFG[SQLI_NGINX_LOGS]:-$SQLI_NGINX_LOGS_DEFAUT}"
ODOO_GIT_DIRS="${CFG[ODOO_GIT_DIRS]:-}"
SQLI_RESTART_MARGIN="${CFG[SQLI_RESTART_MARGIN]:-120}"
[[ "$SQLI_RESTART_MARGIN" =~ ^[0-9]+$ ]] || SQLI_RESTART_MARGIN=120
ODOO_SQL_MAINT="${CFG[ODOO_SQL_MAINT]:-$ODOO_SQL_MAINT_DEFAUT}"
LXC_LOG_PATHS="${CFG[LXC_LOG_PATHS]:-$LXC_LOG_PATHS_DEFAUT}"
SECURITY=1
if [[ "$(oui_non "${CFG[SECURITY]:-yes}")" == 0 ]]; then SECURITY=0; fi
SYNC="${CFG[SYNC]:-notice}"
case "${SYNC,,}" in
    yes|oui|y|o|1|true|on) SYNC="yes" ;;
    no|non|n|0|false|off) SYNC="no" ;;
    *) SYNC="notice" ;;          # ask (before 1.64): the same, no question any more
esac

while [[ $# -gt 0 ]]; do
    case "$1" in
        --anonymize) ANONYMIZE_OPT="--anonymize"; shift ;;
        --attack-report) ATTACK_REPORT=1; shift ;;
        --changelog) DO_CHANGELOG=1; shift ;;
        --report-err) shift ;;                      # read before (apps/_rapport.sh)
        --menu) shift ;;                            # read before (apps/_menu.sh)
        --color) shift 2 ;;                         # read before (apps/_color.sh)
        --color=*) shift ;;
        --theme) shift 2 ;;                         # read before (apps/_theme.sh)
        --theme=*) shift ;;
        -c|--config) shift 2 ;;
        --config=*) shift ;;
        --since)
            if [[ $# -lt 2 ]]; then printf '%s\n' "$(t "option --since : date attendue" "option --since: date expected")" >&2; exit 2; fi
            SINCE="$2"; shift 2 ;;
        --since=*) SINCE="${1#--since=}"; shift ;;
        --until)
            if [[ $# -lt 2 ]]; then printf '%s\n' "$(t "option --until : date attendue" "option --until: date expected")" >&2; exit 2; fi
            UNTIL="$2"; shift 2 ;;
        --until=*) UNTIL="${1#--until=}"; shift ;;
        --days)
            if [[ $# -lt 2 ]]; then printf '%s\n' "$(t "option --days : nombre de jours attendu" "option --days: number of days expected")" >&2; exit 2; fi
            DAYS="$2"; shift 2 ;;
        --days=*) DAYS="${1#--days=}"; shift ;;
        --dest)
            if [[ $# -lt 2 ]]; then printf '%s\n' "$(t "option --dest : dossier attendu" "option --dest: folder expected")" >&2; exit 2; fi
            DEST="$2"; shift 2 ;;
        --dest=*) DEST="${1#--dest=}"; shift ;;
        -h|--help) DO_HELP=1; shift ;;
        --html-odoo) HTML_ODOO=1; shift ;;
        --html-odoo-lxc)
            if [[ $# -lt 2 ]]; then printf '%s\n' "$(t "option --html-odoo-lxc : numéro du conteneur attendu" "option --html-odoo-lxc: number of the container expected")" >&2; exit 2; fi
            HTML_ODOO_LXC="$2"; HTML_ODOO=1; shift 2 ;;
        --html-odoo-lxc=*) HTML_ODOO_LXC="${1#--html-odoo-lxc=}"; HTML_ODOO=1; shift ;;
        --html-odoo-password) DO_PASSWORD=1; shift ;;
        --install-timer) DO_TIMER="install"; shift ;;
        --lang)
            if [[ $# -lt 2 ]]; then printf '%s\n' "$(t "option --lang : fr ou en attendu" "option --lang: fr or en expected")" >&2; exit 2; fi
            shift 2 ;;
        --lang=*) shift ;;
        --log-days|--log-days=*)
            if [[ "$1" == *=* ]]; then VM_LOG_DAYS="${1#--log-days=}"; shift; else VM_LOG_DAYS="${2:-}"; shift "$(( $# > 1 ? 2 : 1 ))"; fi
            if ! valider_jours "$VM_LOG_DAYS"; then printf '%s\n' "$(t "option --log-days : un nombre de jours de 1 à 366 est attendu" "option --log-days: a number of days from 1 to 366 is expected")" >&2; exit 2; fi
            VM_LOG_DAYS=$((10#$VM_LOG_DAYS)); LXC_LOG_DAYS="$VM_LOG_DAYS" ;;
        --lxc-logs) LXC_LOGS=1; shift ;;
        --name)
            if [[ $# -lt 2 ]]; then printf '%s\n' "$(t "option --name : expression attendue" "option --name: expression expected")" >&2; exit 2; fi
            NAME_RE="$2"; shift 2 ;;
        --name=*) NAME_RE="${1#--name=}"; shift ;;
        --no-anonymize) ANONYMIZE_OPT="--no-anonymize"; shift ;;
        --no-archive) ARCHIVE=0; shift ;;
        --no-attack-report) ATTACK_REPORT=0; shift ;;
        --no-logs) LOGS_ARCHIVE=0; shift ;;
        --no-lxc-logs) LXC_LOGS=0; shift ;;
        --no-offsite-copy) OFFSITE_COPY=0; shift ;;
        --no-security) SECURITY=0; shift ;;
        --no-snapshot) SNAPSHOT=0; shift ;;
        --no-sync) SYNC="no"; shift ;;
        --no-vm-logs) VM_LOGS=0; shift ;;
        --offsite-copy) OFFSITE_COPY=1; shift ;;
        --offsite-setup) DO_OFFSITE_SETUP=1; shift ;;
        --offsite-target)
            if [[ $# -lt 2 ]]; then printf '%s\n' "$(t "option --offsite-target : USER@HOTE attendu" "option --offsite-target: USER@HOST expected")" >&2; exit 2; fi
            OFFSITE_TARGET="$2"; shift 2 ;;
        --offsite-target=*) OFFSITE_TARGET="${1#--offsite-target=}"; shift ;;
        --program)
            if [[ $# -lt 2 ]]; then printf '%s\n' "$(t "option --program : chemin attendu" "option --program: path expected")" >&2; exit 2; fi
            PROGRAM="$2"; shift 2 ;;
        --program=*) PROGRAM="${1#--program=}"; shift ;;
        --uninstall-timer|--remove-timer) DO_TIMER="remove"; shift ;;
        --no-sqli-evidence) SQLI_EVIDENCE=0; shift ;;
        --sqli-evidence) SQLI_EVIDENCE=1; shift ;;
        --sqli-from)
            if [[ $# -lt 2 ]]; then printf '%s\n' "$(t "option --sqli-from : date attendue" "option --sqli-from: date expected")" >&2; exit 2; fi
            SQLI_DEBUT="$2"; SQLI_FENETRE_OPTION=1; shift 2 ;;
        --sqli-from=*) SQLI_DEBUT="${1#--sqli-from=}"; SQLI_FENETRE_OPTION=1; shift ;;
        --sqli-to)
            if [[ $# -lt 2 ]]; then printf '%s\n' "$(t "option --sqli-to : date attendue" "option --sqli-to: date expected")" >&2; exit 2; fi
            SQLI_FIN="$2"; SQLI_FENETRE_OPTION=1; shift 2 ;;
        --sqli-to=*) SQLI_FIN="${1#--sqli-to=}"; SQLI_FENETRE_OPTION=1; shift ;;
        --sync) SYNC="yes"; shift ;;
        --ssh-user)
            if [[ $# -lt 2 ]]; then printf '%s\n' "$(t "option --ssh-user : utilisateur attendu" "option --ssh-user: user expected")" >&2; exit 2; fi
            SSH_USER="$2"; shift 2 ;;
        --ssh-user=*) SSH_USER="${1#--ssh-user=}"; shift ;;
        -v|--verbose) VERBOSE=1; shift ;;
        --vm-logs) VM_LOGS=1; shift ;;
        --version) DO_VERSION=1; shift ;;
        *)
            printf '%s\n' "$(t "Option inconnue : " "Unknown option: ")$1" >&2
            aide >&2
            exit 2 ;;
    esac
done

if (( DO_VERSION == 1 )); then echo "$SCRIPT_FILE version $SCRIPT_VERSION"; exit 0; fi
if (( DO_HELP == 1 )); then aide; exit 0; fi
if (( DO_CHANGELOG == 1 )); then afficher_changelog || exit 1; exit 0; fi
if [[ -n "$OFFSITE_TARGET" && ! "$OFFSITE_TARGET" =~ ^[A-Za-z0-9][A-Za-z0-9._-]*@[A-Za-z0-9][A-Za-z0-9.:_-]*$ ]]; then   # never an option of rsync (-...)
    printf '%s\n' "$(t "OFFSITE_TARGET : USER@HOTE attendu, pas « $OFFSITE_TARGET »" "OFFSITE_TARGET: USER@HOST expected, not \"$OFFSITE_TARGET\"")" >&2
    exit 2
fi
if ! [[ "$OFFSITE_KEY" =~ ^/[A-Za-z0-9._/-]+$ ]]; then                  # 1.48: the path goes into the ssh command of rsync -e
    printf '%s\n' "$(t "OFFSITE_KEY : chemin absolu attendu (lettres, chiffres, . _ / -)" "OFFSITE_KEY: absolute path expected (letters, digits, . _ / -)")" >&2
    exit 2
fi
if (( DO_PASSWORD == 1 )); then mot_de_passe_html; exit $?; fi
if (( DO_OFFSITE_SETUP == 1 )); then preparer_copie_externe; exit $?; fi
if [[ "$DO_TIMER" == "install" ]]; then installer_minuteur; exit $?; fi
if [[ "$DO_TIMER" == "remove" ]]; then desinstaller_minuteur; exit $?; fi

if ! valider_jours "$DAYS"; then
    printf '%s\n' "$(t "--days : un nombre de jours de 1 à 366 est attendu (reçu : " "--days: a number of days from 1 to 366 is expected (got: ")$DAYS)" >&2
    exit 2
fi
# --html-odoo: the container is checked before the collection, which is long.
if (( HTML_ODOO == 1 )) && ! [[ "$HTML_ODOO_LXC" =~ ^[1-9][0-9]{0,8}$ ]]; then
    printf '%s\n' "$(t "--html-odoo : indiquer le conteneur LXC d'Odoo avec --html-odoo-lxc N (ou HTML_ODOO_LXC=N)" "--html-odoo: give the LXC container of Odoo with --html-odoo-lxc N (or HTML_ODOO_LXC=N)")" >&2
    exit 2
fi
# 1.70: --since / --until: the collection window, local time. --since replaces --days (the guests get --days computed here, up to
# 366); --until needs --since. Neither limits the logs or the reports of the guests, which go up to now (the guests have no window).
DEBUT_FENETRE=""; FIN_FENETRE=""
if [[ -n "$UNTIL" && -z "$SINCE" ]]; then
    printf '%s\n' "$(t "--until demande --since : donner aussi la date de début" "--until needs --since: give the start date too")" >&2
    exit 2
fi
if [[ -n "$SINCE" ]]; then
    since_s="$(date -d "$SINCE" +%s 2>/dev/null)" || since_s=""
    if [[ -n "$UNTIL" ]]; then until_s="$(date -d "$UNTIL" +%s 2>/dev/null)" || until_s=""; else until_s="$(date +%s)"; fi
    if [[ -z "$since_s" || -z "$until_s" ]] || (( since_s >= until_s )); then
        printf '%s\n' "$(t "--since / --until : date AAAA-MM-JJ [HH:MM:SS] attendue, le début avant la fin (reçu : $SINCE -> ${UNTIL:-maintenant})" "--since / --until: date YYYY-MM-DD [HH:MM:SS] expected, start before end (got: $SINCE -> ${UNTIL:-now})")" >&2
        exit 2
    fi
    DAYS=$(( (until_s - since_s + 86399) / 86400 ))
    if (( DAYS > 366 )); then
        printf '%s\n' "$(t "--since : la fenêtre dépasse 366 jours" "--since: the window is longer than 366 days")" >&2
        exit 2
    fi
    DEBUT_FENETRE="$(date -d "@$since_s" '+%Y-%m-%d %H:%M:%S')"
    FIN_FENETRE="$(date -d "@$until_s" '+%Y-%m-%d %H:%M:%S')"
fi
# SQLI_DEBUT / SQLI_FIN: the attack window, local time (default: the collection window). Checked before any collection.
if [[ -z "$SQLI_DEBUT" ]]; then SQLI_DEBUT="${DEBUT_FENETRE:-$(date -d "$DAYS days ago" '+%Y-%m-%d %H:%M:%S')}"; fi
if [[ -z "$SQLI_FIN" ]]; then SQLI_FIN="${FIN_FENETRE:-$(date '+%Y-%m-%d %H:%M:%S')}"; fi
if ! debut_s="$(date -d "$SQLI_DEBUT" +%s 2>/dev/null)" || ! fin_s="$(date -d "$SQLI_FIN" +%s 2>/dev/null)" || (( debut_s > fin_s )); then
    printf '%s\n' "$(t "--sqli-from / --sqli-to : date AAAA-MM-JJ HH:MM:SS attendue, le début avant la fin (reçu : $SQLI_DEBUT -> $SQLI_FIN)" "--sqli-from / --sqli-to: date YYYY-MM-DD HH:MM:SS expected, start before end (got: $SQLI_DEBUT -> $SQLI_FIN)")" >&2
    exit 2
fi
# --name is a regular expression used only to filter the guest names (never executed): it must compile (bash status 2 otherwise).
# regex_valide: 0 when NAME_RE compiles (the test is only a compile check, never matched against a name).
regex_valide() { [[ "" =~ $NAME_RE ]] 2>/dev/null; }
rc_regex=0; regex_valide || rc_regex=$?
if (( rc_regex == 2 )); then
    printf '%s\n' "$(t "--name : expression refusée : " "--name: expression refused: ")$NAME_RE" >&2
    exit 2
fi

# Configuration read, shown on standard error (the reports are on standard output of the run): each candidate file is
# named with its state (read, absent, created), then the important options on two lines.
cfg_etat() {
    local f="$1"
    if [[ " ${CONFIG_LUES[*]:-} " == *" $f "* ]]; then printf '%s\n' "$(t "lu" "read")"
    elif [[ -n "$CONFIG_CREEE" && "$f" == "$CONFIG_CREEE" ]]; then printf '%s\n' "$(t "créé" "created")"
    else printf '%s\n' "$(t "absent" "absent")"; fi
}
if [[ -n "$CONFIG_EXPLICITE" ]]; then
    cfg_candidats=("$CONFIG_EXPLICITE")
else
    cfg_candidats=("$ETC_DEFAULT/app-default.conf" "$ETC_DEFAULT/$SCRIPT_NAME.conf" "${HOME:-/root}/.app-default.conf" "${HOME:-/root}/.$SCRIPT_NAME.conf")
fi
cfg_resume=""
for cfg_f in "${cfg_candidats[@]}"; do
    cfg_resume+="$cfg_f ($(cfg_etat "$cfg_f")) ; "
done
printf '%s\n' "$(t "Configuration lue : " "Configuration read: ")${cfg_resume%" ; "}$(t " (le dernier l'emporte)" " (the last one wins)")" >&2
if [[ -n "$CONFIG_CREEE" ]]; then
    printf '%s\n' "$(t "Configuration créée (valeurs par défaut) : " "Configuration created (default values): ")$CONFIG_CREEE" >&2
fi
echo "  $(t "Options : fenêtre $DAYS jour(s) · langue $LANGUE · machines $NAME_RE · dossier $DEST"     "Options: window $DAYS day(s) · language $LANGUE · guests $NAME_RE · folder $DEST")" >&2
echo "  $(t "Archive : $([[ $ARCHIVE == 1 ]] && echo oui || echo non) · sécurité : $([[ $SECURITY == 1 ]] && echo oui || echo non) · minuteur : ${CFG[TIMER]:-no} · anonymisation : $ANONYMIZE_OPT" \
    "Archive: $([[ $ARCHIVE == 1 ]] && echo yes || echo no) · security: $([[ $SECURITY == 1 ]] && echo yes || echo no) · timer: ${CFG[TIMER]:-no} · anonymization: $ANONYMIZE_OPT")" >&2

STAMP="$(date +%Y%m%d-%H%M%S)"
RUN="$DEST/$STAMP"
mkdir -p "$RUN"
RAPPORTS_OK=0
ATTAQUES_OK=0; ATTAQUES_KO=0; ATTAQUES_ABSENTS=0
RAPPORTS_KO=0
SECU_CIBLES=("hote - - $(uname -n)")
INTERACTIF=""
if [[ -z "${COLLECT_NO_PROMPT:-}" ]] && { : </dev/tty; } 2>/dev/null; then INTERACTIF=1; fi

# 1.10: the guests are selected first (CIBLES: "lxc VMID NAME -" or "vm VMID NAME ADDRESS"), the suite is checked in them, then collected.
CIBLES=()
# LXC containers (pct list: VMID STATUS LOCK NAME, the name is the last column).
LXC_VUS=0; LXC_RETENUS=0
if command -v pct >/dev/null 2>&1; then
    while read -r vmid status name <&3; do
        LXC_VUS=$((LXC_VUS + 1))
        [[ "$status" == "running" && "$name" =~ $NAME_RE ]] || { trace "LXC $vmid $name : $(t "ignorée (état $status, ou nom hors de $NAME_RE)" "skipped (status $status, or name outside $NAME_RE)")"; continue; }
        LXC_RETENUS=$((LXC_RETENUS + 1))
        CIBLES+=("lxc $vmid $name -")
    done 3< <(pct list | awk 'NR > 1 {print $1, $2, $NF}')
    signaler_aucune "LXC" "$LXC_VUS" "$LXC_RETENUS"
else
    printf '%s\n' "$(t "pct introuvable : pas de conteneur LXC collecté" "pct not found: no LXC container collected")" >&2
fi

# Virtual machines (qm list: VMID NAME STATUS ...).
VM_VUES=0; VM_RETENUES=0
if command -v qm >/dev/null 2>&1; then
    while read -r vmid status name <&3; do
        VM_VUES=$((VM_VUES + 1))
        [[ "$status" == "running" && "$name" =~ $NAME_RE ]] || { trace "VM $vmid $name : $(t "ignorée (état $status, ou nom hors de $NAME_RE)" "skipped (status $status, or name outside $NAME_RE)")"; continue; }
        VM_RETENUES=$((VM_RETENUES + 1))
        CIBLES+=("vm $vmid $name $(adresse_vm "$vmid" "$name" </dev/null)")
    done 3< <(qm list | awk 'NR > 1 {print $1, $3, $2}')
    signaler_aucune "VM" "$VM_VUES" "$VM_RETENUES"
else
    printf '%s\n' "$(t "qm introuvable : pas de machine virtuelle collectée" "qm not found: no virtual machine collected")" >&2
fi

if (( ${#CIBLES[@]} > 0 )); then
    verifier_suite
fi

for ligne in "${CIBLES[@]}"; do
    read -r kind vmid name adresse <<<"$ligne"
    if [[ "$kind" == "lxc" ]]; then
        collecter_lxc "$vmid" "$name" "$RUN/lxc-$vmid-$name"
        (( ATTACK_REPORT == 0 )) || rapport_attaques lxc "$vmid" "$name" "$RUN/lxc-$vmid-$name"
    else
        collecter_vm "$vmid" "$name" "$RUN/vm-$vmid-$name" "$adresse"
        (( ATTACK_REPORT == 0 )) || [[ -z "$adresse" ]] || rapport_attaques vm "$vmid" "$name" "$RUN/vm-$vmid-$name" "$adresse"
    fi
done

if (( HTML_ODOO == 1 && ODOO_HTML_PROTECT == 1 )) && [[ -n "$INTERACTIF" && ! -e "$ODOO_HTML_PASSWORD_FILE" ]]; then
    mot_de_passe_html || true                              # first time, on a terminal: asked before the long part
fi
# 1.45: archives of this run, machines expected and period of the HTML summary
ARCHIVES_SOMMAIRE=(); ATTENDUS=()
DEBUT_COLLECTE="${DEBUT_FENETRE:-$(date -d "$DAYS days ago" '+%Y-%m-%d %H:%M:%S')}"
LXC_LOGS_OK=1
if (( LXC_LOGS == 1 )); then
    collecter_journaux_lxc || LXC_LOGS_OK=0
fi

VM_LOGS_OK=1
if (( VM_LOGS == 1 )); then
    collecter_journaux_vm || VM_LOGS_OK=0
fi

# 1.44: the SQL evidence (and its verdict file) comes before the archive of the reports, which carries the verdict
SQLI_OK=1
if (( SQLI_EVIDENCE == 1 )); then
    collecter_preuves_sqli || SQLI_OK=0
fi

# 1.69: the start and the end of the collection window, local time of the host, in the folder of the archive (debut-collecte.txt)
{ printf 'start=%s\n' "$DEBUT_COLLECTE"; printf 'end=%s\n' "${FIN_FENETRE:-$(date '+%Y-%m-%d %H:%M:%S')}"; printf 'timezone=%s\n' "$(date +%Z)"; } >"$RUN/debut-collecte.txt" 2>/dev/null || true

ARCHIVE_OK=1
if (( SECURITY == 1 )); then relever_securite; fi      # 1.51: before the archive, which carries security-updates.txt
if (( ARCHIVE == 1 && RAPPORTS_OK > 0 )); then
    archiver || ARCHIVE_OK=0
fi

LOGS_OK=1
if (( LOGS_ARCHIVE == 1 )); then
    archiver_journaux || LOGS_OK=0
fi

OFFSITE_OK=1
if (( OFFSITE_COPY == 1 )); then
    copie_externe || OFFSITE_OK=0
fi

HTML_OK=1
if (( HTML_ODOO == 1 )); then
    FIN_COLLECTE="$(date '+%Y-%m-%d %H:%M:%S')"
    sommaire_html || HTML_OK=0
fi

printf '%s\n' "$(t "Rapports collectés : $RAPPORTS_OK · en échec : $RAPPORTS_KO · dossier : $RUN" \
    "Reports collected: $RAPPORTS_OK · failed: $RAPPORTS_KO · folder: $RUN")"
if (( ATTACK_REPORT == 1 )); then
    printf '%s\n' "$(t "Rapports des attaques : $ATTAQUES_OK · en échec : $ATTAQUES_KO · invités sans attack-daily-report.py --advise : $ATTAQUES_ABSENTS" \
        "Attack reports: $ATTAQUES_OK · failed: $ATTAQUES_KO · guests without attack-daily-report.py --advise: $ATTAQUES_ABSENTS")"
fi

if (( SECURITY == 1 )); then
    mises_a_jour_securite
fi

if (( RAPPORTS_KO > 0 || ARCHIVE_OK == 0 || LOGS_OK == 0 || LXC_LOGS_OK == 0 || VM_LOGS_OK == 0 || SQLI_OK == 0 || HTML_OK == 0 || OFFSITE_OK == 0 )); then exit 1; fi
exit 0
