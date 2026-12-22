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
#   DEST/collect-daily-to-send.HOST.AAAA-MM-JJ.tar   (mode 600, a suffix -2, -3... when the day has one)
# What it holds:
#   README.txt          what is inside, and the question to ask with the file
#   MANIFEST.txt        host, period, versions, what is missing, then size and SHA-256 of every file
#   changes.txt         what changed since the previous file: accounts, open ports, firewall, SSH, certificates, addresses, Docker (without the bans)
#   collection.txt      the output of collect-all-advise.sh, which does the main collection
#   archives/           reports, raw logs of the host, of the containers and of the virtual machines, SQL evidence (*.tar.xz, last LOG_DAYS days)
#   state/GUEST/        firewall, ports, accounts, certificates, disks of each machine, ready to read
#   host/               overview of pve-watch.py, health of host-perf-audit.py, storages, pools, warnings of the journal, configuration of Proxmox
#                       (firewall, guests, storages, jobs; passwords and tokens masked), last report of pve-security-audit.py
# It only reads: nothing is changed in the guests. Real addresses, names and e-mails are in the file: send it to someone you trust only.
#
# Configuration: /etc/default/app-default.conf (LANGUAGE, VERBOSE only), /etc/default/collect-daily-to-send.conf, ~/.app-default.conf, then
# ~/.collect-daily-to-send.conf (the last one wins; -c FILE: that file ALONE; the command line wins). Keys: DAYS=2 (period of the reports),
# DEST= (folder), KEEP=7 (files kept), LANGUAGE, LOG_DAYS=3 (raw logs), THEME, TIMER_TIME=06:00, VERBOSE.
# ========================================================================================================================
set -euo pipefail

readonly SCRIPT_VERSION="1.0.20261222.140038"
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

DAYS=2; LOG_DAYS=3; KEEP=7; DEST=""; TIMER_TIME="06:00"; VERBOSE=0
LANGUE=""; LANGUE_CONFIG=""; LANGUE_CLI=""; CONFIG_EXPLICITE=""
CONF_LUES=()
MANQUES=()                 # what could not be collected, shown at the end and written in MANIFEST.txt

if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    C_OK=$'\e[32m'; C_WARN=$'\e[33m'; C_OPT=$'\e[1;36m'; C_RESET=$'\e[0m'
else
    C_OK=""; C_WARN=""; C_OPT=""; C_RESET=""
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
                TIMER_TIME) TIMER_TIME="$valeur" ;;
            esac
        done < "$f"
    done
}

# dest_defaut: audit/collect-daily-to-send in the home folder of the user who ran sudo.
dest_defaut() {
    local h=""
    if [[ -n "${SUDO_USER:-}" ]]; then h="$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6 || true)"; fi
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
--report-err                 rapport d'erreurs à copier-coller à la fin @@ error report to copy and paste at the end
--theme N                    thème de couleurs, de 0 à 4 : 0 couleurs du terminal (défaut ; clé THEME) @@ color theme, 0 to 4: 0 terminal colors (default; key THEME)
--uninstall-timer            retire le minuteur systemd (root) @@ remove the systemd timer (root)
-v, --verbose                affiche chaque commande lancée (clé VERBOSE) @@ show each command run (key VERBOSE)
--version                    affiche la version et quitte @@ show the version and exit
EOF
    printf '\n%s\n' "$(t "Configuration lue : /etc/default/collect-daily-to-send.conf, puis ~/.collect-daily-to-send.conf (le dernier l'emporte)." "Configuration read: /etc/default/collect-daily-to-send.conf, then ~/.collect-daily-to-send.conf (the last one wins).")" \
        "$(t "Codes de sortie : 0 complet ; 1 fichier créé mais incomplet, ou échec ; 2 usage." "Exit codes: 0 complete; 1 file created but incomplete, or failure; 2 usage.")"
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
    # SUDO_USER: the file belongs to the person who installs the timer, as with a run by hand
    { printf '%s\n' "[Unit]" "Description=One file a day to send for the analysis of the servers" "Wants=network-online.target" "After=network-online.target" "" \
        "[Service]" "Type=oneshot" "Nice=10" "IOSchedulingClass=idle" "TimeoutStartSec=infinity"
      if [[ -n "${SUDO_USER:-}" ]]; then printf 'Environment=SUDO_USER=%s\n' "$SUDO_USER"; fi
      printf 'ExecStart=%s --dest "%s"\n' "$SCRIPT_DIR/$SCRIPT_NAME.sh" "$DEST"; } > "$SYSTEMD_DIR/$SCRIPT_NAME.service"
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
    { printf '$ %s\n' "$*"; timeout "$delai" nice -n 10 "$@" </dev/null 2>&1; } >> "$fichier" || rc=$?
    printf '\n' >> "$fichier"
    if (( rc == 124 )); then manque "host/${fichier##*/} : $* : $(t "arrêtée après $delai s" "stopped after $delai s")"; fi
    return 0                  # another exit code is a result (pve-watch.py: 1 or 2 when it finds a problem)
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
            find "$d" -maxdepth 1 -type f ! -name 'journal-*' ! -name 'logins.txt' ! -name 'apps.txt' -exec cp -t "$OUT/state/$nom" {} +
        done < <(find "$tmp" -type d -name snapshot)
    done
    rm -rf "${STAGE:?}/snap"
}

# normaliser FILE: the lines of a state file that mean a change when they move: no counter, no process number, no date, no single banned address.
normaliser() {
    case "${1##*/}" in
        accounts.txt) grep -vE '\.timer|^NEXT |timers listed|^total |^$' "$1" | sed -E 's/^([-dl][rwxsStT-]{9})[.+]? +[0-9]+ +([^ ]+) +([^ ]+) +[0-9]+ +[A-Z][a-z]{2} +[0-9]+ +[0-9:]+ /\1 \2 \3 /' ;;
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
        app-accounts.txt) awk -F'|' 'NF >= 6 {print $1 "|" $3 "|" $4 "|" $5 "|" $6 "|" $7}' "$1" ;;
        docker.txt) awk '{print $1, $2}' "$1" ;;
        certificates.txt|sshd.txt|addresses.txt) cat "$1" ;;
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
  MANIFEST.txt     période, versions, et ce qui manque
  changes.txt      ce qui a changé depuis le fichier précédent (comptes, ports, pare-feu, SSH, certificats)
  host/            vue d'ensemble (pve-watch.txt), santé des disques, stockages, configuration de Proxmox
  state/MACHINE/   pare-feu, ports, comptes, certificats et disques de chaque machine
  archives/        rapports (collect-all-advise.*), journaux bruts des $LOG_DAYS derniers jours, preuves SQL
  collection.txt   ce que la collecte a affiché

Contient de vraies adresses, des noms et des courriels : à envoyer seulement à une personne ou à un service de confiance.
" "Daily file of the servers of $HOTE, $(date '+%Y-%m-%d %H:%M').

Question to ask with this file:
  Analyse the collection of the day: attacks, bans, new accounts, errors, and what I have to fix, by order of urgency.

To read in this order:
  MANIFEST.txt     period, versions, and what is missing
  changes.txt      what changed since the previous file (accounts, ports, firewall, SSH, certificates)
  host/            overview (pve-watch.txt), health of the disks, storages, configuration of Proxmox
  state/MACHINE/   firewall, ports, accounts, certificates and disks of each machine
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
    base="$SCRIPT_NAME.$HOTE.$(date +%Y-%m-%d)"
    OUT="$STAGE/$base"
    mkdir -p "$OUT/archives" "$OUT/host" "$OUT/state"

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
    releve versions.txt 60 pveversion -v
    releve storage.txt 60 pvesm status
    releve storage.txt 60 zpool status -v
    releve storage.txt 60 zpool list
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
    if [[ -n "${SUDO_USER:-}" && "$SUDO_USER" != root ]]; then chown "$SUDO_USER:" "$DEST" "$fichier" 2>/dev/null || true; fi
    rm -rf "${STATE_DIR:?}/previous"
    mv "$STAGE/etat" "$STATE_DIR/previous"
    # only the files of this program and of this host, the oldest first
    while IFS= read -r f; do
        rm -f -- "${f:?}"
    done < <(find "$DEST" -maxdepth 1 -type f -name "$SCRIPT_NAME.$HOTE.*.tar" -printf '%T@ %p\n' | sort -rn | tail -n "+$((KEEP + 1))" | cut -d' ' -f2-)

    echo
    ok "$(t "fichier à envoyer" "file to send") : $fichier ($(du -h "$fichier" | cut -f1))"
    printf '%s\n' "       $(t "changements depuis la dernière fois" "changes since the last time") : $(grep -c '^== ' "$OUT/changes.txt" || true)"
    (( ${#MANQUES[@]} == 0 )) || return 1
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
if [[ -r "$SCRIPT_DIR/apps/_rapport.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_rapport.sh"
    rapport_si_demande "$SCRIPT_DIR/$SCRIPT_NAME.sh" "$SCRIPT_VERSION" "$SCRIPT_DIR" "$@"
fi
lire_config
case "${LANGUE_CLI:-${NGINX_TOOLS_LANG:-${LANGUE_CONFIG:-${LC_ALL:-${LC_MESSAGES:-${LANG:-fr}}}}}}" in en*|EN*) LANGUE=en ;; *) LANGUE=fr ;; esac
# shellcheck disable=SC2034  # read by apps/_menu.sh
MENU_ENTREES=("|Créer le fichier du jour|Create the file of the day|0"
              "--days 7 --log-days 8|Créer un fichier de 7 jours|Create a file of 7 days|0"
              "--install-timer|Créer le fichier automatiquement chaque jour|Create the file automatically every day|1")
if [[ -r "$SCRIPT_DIR/apps/_menu.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_menu.sh"
    NGINX_TOOLS_I18N_LANGUE="$LANGUE" menu_si_demande "$SCRIPT_DIR/$SCRIPT_NAME.sh" "$@"
fi

ACTION=collecter
while [[ $# -gt 0 ]]; do
    case "$1" in
        --days|--dest|--keep|--lang|--log-days|--theme|-c|--config)
            [[ $# -ge 2 ]] || usage_erreur "$(t "valeur attendue après" "value expected after") $1" ;;
    esac
    case "$1" in
        --changelog) ACTION=changelog; shift ;;
        -c|--config|--lang|--theme) shift 2 ;;               # read before
        --config=*|--lang=*|--theme=*|--menu) shift ;;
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
[[ "$TIMER_TIME" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]] || usage_erreur "TIMER_TIME : $(t "HH:MM attendu, reçu" "HH:MM expected, got") $TIMER_TIME"
DEST="${DEST:-$(dest_defaut)}"
[[ "$DEST" == /?* && "$DEST" != *[\"\$\\%]* ]] || usage_erreur "DEST : $(t "chemin absolu attendu, reçu" "absolute path expected, got") $DEST"
if (( ${#CONF_LUES[@]} )); then
    echo "$(t "Configuration lue : " "Configuration read: ")${CONF_LUES[*]} $(t "(le dernier l'emporte)" "(the last one wins)")"
else
    printf '%s\n' "$(t "Configuration lue : aucune (valeurs par défaut)" "Configuration read: none (default values)")"
fi
printf '%s\n' "  $(t "Options : rapports $DAYS jour(s), journaux $LOG_DAYS jour(s), $KEEP fichier(s) gardé(s), dossier $DEST" "Options: reports $DAYS day(s), logs $LOG_DAYS day(s), $KEEP file(s) kept, folder $DEST")"
case "$ACTION" in
    installer) installer_minuteur; exit $? ;;
    desinstaller) desinstaller_minuteur; exit $? ;;
esac
if (( EUID != 0 )) && [[ -z "${COLLECT_DAILY_COLLECTOR:-}" ]]; then usage_erreur "$(t "root est nécessaire" "root is needed") : sudo $SCRIPT_NAME.sh"; fi
if [[ -r "$SCRIPT_DIR/apps/_requis.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_requis.sh"
    requis_verifier "$SCRIPT_NAME.sh" "xz:xz-utils:archives des journaux|archives of the logs" "python3:python3:vue d'ensemble de l'hôte|overview of the host"
fi
collecter
