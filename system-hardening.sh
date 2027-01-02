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
# system-hardening.sh - hardening of the operating system itself, wherever it runs: Proxmox VE host (Debian 13), virtual
# machine (Ubuntu 20.04 and later, Debian 12 and later) or LXC container (Debian 12 and later).
#
#   1. unattended-upgrades: SECURITY updates only, applied every day; no automatic reboot by default.
#   2. auditd: rules tagged rlq-* (sudo, SSH keys, cron, identity files, PAM, sshd, systemd units). Not in an LXC container:
#      the kernel audit belongs to the Proxmox host, where the rules also watch the files of the running containers.
#   3. AIDE: file integrity, with the folders that change all the time excluded (databases, logs, Odoo filestore,
#      BigBlueButton recordings, Proxmox storage), baseline created once, checked every day.
#   4. A daily summary by e-mail (--notify, systemd timer), sent with the mail settings of the suite (apps/_courriel.py):
#      security updates installed, reboot pending, AIDE differences, audit events.
#      1.38: the messages of the system to root reach a person: see root_mail_detect.
#   7. Firewall (shown in red when inactive): pve-firewall and guest cards with firewall=1 on a Proxmox host, ufw / iptables /
#      nftables on a VM (check only). 1.9: an LXC container needs its OWN firewall (the Proxmox firewall is not used): with
#      --update, "yunohost firewall reload" on YunoHost, otherwise iptables rules (lo, replies, ICMP, SSH, 80, 443; policy DROP)
#      saved by iptables-persistent. Never on a BigBlueButton server (its installer manages ufw).
#   8. fail2ban (1.9), in a container: installed, started, jails loaded, and every banned address really in the firewall.
#   9. Services that listen on the network (1.24): list of them; rpcbind without NFS, and PCP (dstat) open to the network, are
#      reported. --update proposes to stop them / to limit PCP to this machine (--disable-services, --pcp-local); --rollback undoes it.
#  12. Glances on a Proxmox host (1.32, GLANCES_EVENTS=yes): its events recorded all the time (glances-events.py), and the service glances of
#      Debian, which records nothing, stopped; --rollback undoes both.
#  13. Old SSH keys (1.34): the keys of SSH_KEYS_REVOKED are removed by --update; --clean-ssh-keys asks for each other old key.
#
# NO DANGER BY DEFAULT: without --update, it ONLY checks and changes nothing. --update installs the packages and writes ONLY files
# of its own (52rlq-unattended-upgrades, 60-rlq-hardening.rules, 99_rlq_exclusions, system-hardening-notify.*), plus ONE line of
# /etc/aide/aide.conf (Checksums, the old value kept in a comment above it): --rollback removes them and restores the line (the packages stay). Must be run as root for --update, --rollback and --baseline-update.
# Exception, only with --collect-account NAME --collect-key FILE on a VM: an account NAME (key only, no password) and its sudo
# rule /etc/sudoers.d/rlq-collect-NAME, for collect-all-advise.sh on the Proxmox host (ssh). --rollback removes the rule and the key
# line, the account stays. LXC containers and the host need none (collect-all-advise.sh uses pct exec there).
#
# Exception, only with --update --sudo-roles: the groups rlq-* (they stay on rollback) and /etc/sudoers.d/rlq-* (one
# per role, password kept 10 minutes; rlq-zz-admins: the accounts of SUDO_ADMINS); --rollback removes the files. See roles_apply.
#
# --ipv6-drop / --ipv6-accept change the IPv6 firewall (ip6tables): only with --update, see ipv6fw_appliquer.
#
# 1.41, Fedora and RHEL: /etc/dnf/automatic.conf (a few keys, the file as it was is kept), a block of /etc/aide.conf, zz-rlq-task-never.rules,
# rlq-aide-check.service and .timer; in a container, firewalld and /etc/fail2ban/jail.d/60-rlq-sshd.local. --rollback undoes them all.
#
# 1.9, only in a container and with --update (FIREWALL=yes): the iptables chain RLQ_INPUT, the INPUT policy DROP and
# /etc/iptables/rules.v4 (rules.v6), after a copy of the previous rules in /var/lib/system-hardening; --rollback removes the
# chain and puts the policy back to ACCEPT. FAIL2BAN=yes: fail2ban installed and started.
#
# Usage : system-hardening.sh [OPTION]...
#
# Options (sorted alphabetically):
#   --baseline-update      accept the current files as the new AIDE baseline (after legitimate changes: updates, new modules)
#   --changelog        show this program's change log
#   --check            check only (default)
#   --clean-ssh-keys   list the SSH keys of the accounts with their last login, and ask, for each old one, whether to remove it
#   --collect-account NAME  account for collect-all-advise.sh on a VM (with --collect-key; key only, sudo without password)
#   --collect-key FILE  public key file of that account (one line: ssh-ed25519 AAAA... comment)
#   -c, --config FILE  this configuration file ONLY (default: /etc/default/system-hardening.conf, then ~/.system-hardening.conf)
#   --disable-services NAMES  with --update: stop and disable these services (commas), e.g. rpcbind; --rollback enables them again
#   -h, --help         show this help and exit
#   --integrity-refresh     after the daily check of AIDE (used by its timer): keep the report, then a new baseline when packages were updated
#   --integrity-report      what is new since the previous check of AIDE, and which changes no package update explains
#   --ipv6-accept      open incoming IPv6 (INPUT policy ACCEPT) and remove the rules of --ipv6-drop
#   --ipv6-drop        block incoming IPv6 (INPUT policy DROP); lo, replies, ICMPv6, tailscale0 and SSH stay open
#   --lang LANG        fr or en
#   --menu             menu of the usual operations (dialog if installed)
#   --notify           daily summary: printed, and sent by e-mail when something needs attention (used by the timer)
#   --pcp-local        with --update: PCP (pmcd, pmproxy, pmlogger) listens on this machine only; dstat keeps working
#   --report-err       print at the end an error report to copy and paste (apps/_rapport.sh)
#   --rollback         remove the files written by --update (packages kept)
#   --update           apply: packages, configuration, audit rules, AIDE baseline, daily timer
#   -v, --verbose      print each system command
#   --version          show the version and exit
#   --yes              with --update: confirm --ipv6-drop / --ipv6-accept without asking
#
# Configuration (/etc/default/system-hardening.conf, then ~/.system-hardening.conf if it exists; the last one wins):
#   LANGUAGE, VERBOSE, UNATTENDED_UPGRADES, AUTOMATIC_REBOOT, AUTOMATIC_REBOOT_TIME, AUDITD, AUDIT_WATCH_CONTAINERS,
#   AIDE, AIDE_CHECKSUMS, AIDE_EXCLUDE, AIDE_REBASE_AFTER_UPDATE, DISABLE_SERVICES, GLANCES_EVENTS, PCP_LOCAL, NOTIFY, NOTIFY_TIME, NOTIFY_ALWAYS, ROOT_MAIL_TO, SSH_KEYS_REVOKED, SUDO_ADMINS, SUDO_ADMIN_MINUTES, TAILSCALE_GUESTS, TAILSCALE_OWNER, TAILSCALE_WHITE_LIST (see doc/en/system-hardening.conf.example)
#
# ========================================================================================================================

set -euo pipefail
# PATH completed: under cron or a systemd timer, PATH may lack /usr/sbin and /sbin (auditctl, augenrules, aide). Added AT THE END.
for _d in /usr/local/sbin /usr/sbin /sbin; do [[ -n "${NGINX_TOOLS_TESTS:-}" ]] && break; case ":$PATH:" in *":$_d:"*) ;; *) PATH="$PATH:$_d" ;; esac; done
# (During the test suite, NGINX_TOOLS_TESTS disables this addition: the real system commands stay out of reach.)
export PATH

readonly SCRIPT_VERSION="1.45.20270102.133856"
readonly SCRIPT_NAME="system-hardening"
SCRIPT_FILE="$(basename "${BASH_SOURCE[0]}")"
readonly SCRIPT_FILE
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
readonly SCRIPT_DIR
readonly CHANGELOG_FILE="$SCRIPT_DIR/CHANGELOG.md"

# System paths (an environment variable replaces each one: tests, unusual layouts).
OS_RELEASE="${SYSTEM_HARDENING_OS_RELEASE:-/etc/os-release}"
APT_CONF_DIR="${SYSTEM_HARDENING_APT_DIR:-/etc/apt/apt.conf.d}"
AUDIT_RULES_DIR="${SYSTEM_HARDENING_AUDIT_DIR:-/etc/audit/rules.d}"
AIDE_CONF_DIR="${SYSTEM_HARDENING_AIDE_DIR:-/etc/aide/aide.conf.d}"
AIDE_MAIN_CONF="${SYSTEM_HARDENING_AIDE_CONF:-/etc/aide/aide.conf}"
AIDE_DB_DIR="${SYSTEM_HARDENING_AIDE_DB:-/var/lib/aide}"
AIDE_LOG="${SYSTEM_HARDENING_AIDE_LOG:-/var/log/aide/aide.log}"
AIDE_CRON="${SYSTEM_HARDENING_AIDE_CRON:-/etc/cron.daily/aide}"
DPKG_DIR="${SYSTEM_HARDENING_DPKG_DIR:-/var/lib/dpkg}"                  # 1.30: sums of the packages, to sort the differences of AIDE
DPKG_LOGS="${SYSTEM_HARDENING_DPKG_LOGS:-/var/log/dpkg.log*}"
UU_LOG="${SYSTEM_HARDENING_UU_LOG:-/var/log/unattended-upgrades/unattended-upgrades.log}"
REBOOT_FILE="${SYSTEM_HARDENING_REBOOT_FILE:-/var/run/reboot-required}"
SYSTEMD_DIR="${SYSTEM_HARDENING_SYSTEMD_DIR:-/etc/systemd/system}"
LXC_DIR="${SYSTEM_HARDENING_LXC_DIR:-/var/lib/lxc}"
MODULES_DIR="${SYSTEM_HARDENING_MODULES_DIR:-/lib/modules}"
HOME_ROOT="${SYSTEM_HARDENING_HOME_ROOT:-/home}"
ROOT_HOME="${SYSTEM_HARDENING_ROOT_HOME:-/root}"
MAIL_CONF="${NGINX_TOOLS_MAIL_CONF:-/etc/default/nginx-tools-mail.conf}"
ODOO_CONF_CANDIDATES="${SYSTEM_HARDENING_ODOO_CONFS:-/etc/odoo/*.conf /opt/odoo/erplibre/config.conf /home/*/git/erplibre/config.conf}"
IPTABLES_DIR="${SYSTEM_HARDENING_IPTABLES_DIR:-/etc/iptables}"          # 1.9: rules.v4 / rules.v6 of iptables-persistent
YUNOHOST_DIR="${SYSTEM_HARDENING_YUNOHOST_DIR:-/etc/yunohost}"
STATE_DIR="${SYSTEM_HARDENING_STATE_DIR:-/var/lib/system-hardening}"    # 1.9: copies of the firewall rules before a change

# 1.41: Fedora and RHEL (and Rocky, AlmaLinux, CentOS Stream, Oracle Linux)
DNF_CONF="${SYSTEM_HARDENING_DNF_CONF:-/etc/dnf/automatic.conf}"
FAIL2BAN_SSHD="${SYSTEM_HARDENING_FAIL2BAN_DIR:-/etc/fail2ban}/jail.d/60-rlq-sshd.local"
AUDIT_TASKS_FILE="$AUDIT_RULES_DIR/zz-rlq-task-never.rules"
RPM_AIDE_SERVICE="$SYSTEMD_DIR/rlq-aide-check.service"
RPM_AIDE_TIMER="$SYSTEMD_DIR/rlq-aide-check.timer"

# Files written by this program (and only these: --rollback removes them).
UU_FILE="$APT_CONF_DIR/52rlq-unattended-upgrades"
AUDIT_FILE="$AUDIT_RULES_DIR/60-rlq-hardening.rules"
EBTABLES_RESTORE="${SYSTEM_HARDENING_EBTABLES_RESTORE:-/usr/sbin/ebtables-restore}"      # 1.23: its events are left out on a Proxmox host
AIDE_FILE="$AIDE_CONF_DIR/99_rlq_exclusions"
AIDE_DROPIN="$SYSTEMD_DIR/dailyaidecheck.service.d/rlq-integrity-refresh.conf"      # 1.30: --integrity-refresh after the daily check (systemd)
AIDE_REFRESH_CRON="$(dirname "$AIDE_CRON")/zz-rlq-integrity-refresh"               # the same without this timer (Ubuntu 22.04): run-parts, after aide
AIDE_REPORT="$STATE_DIR/aide-report.txt"
AIDE_STAMP="$STATE_DIR/aide-baseline"
NOTIFY_SERVICE="$SYSTEMD_DIR/system-hardening-notify.service"
NOTIFY_TIMER="$SYSTEMD_DIR/system-hardening-notify.timer"
readonly AUDIT_KEYS="rlq-sudo rlq-sudo-exec rlq-ssh-keys rlq-sshd rlq-cron rlq-identity rlq-pam rlq-preload rlq-systemd rlq-apt"
readonly AUDIT_ALERT_KEYS="rlq-sudo rlq-ssh-keys rlq-sshd rlq-cron rlq-identity rlq-pam rlq-preload"   # changes worth a mail (not each sudo run)

# Common option --color WHEN (apps/_color.sh): COLOR_ON=1 when the colors are written (--color, NO_COLOR, COLOR, then the terminal).
COLOR_ON=0
if [[ -r "$SCRIPT_DIR/apps/_color.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_color.sh"
    color_decide system-hardening "$@"
elif [[ -t 1 && -z "${NO_COLOR:-}" ]]; then COLOR_ON=1; fi
if (( COLOR_ON )); then
    C_RED=$'\x1b[1;31m'; C_GREEN=$'\x1b[1;32m'; C_YELLOW=$'\x1b[1;33m'; C_CYAN=$'\x1b[1;36m'; C_DIM=$'\x1b[2m'; C_RESET=$'\x1b[0m'
else
    C_RED=""; C_GREEN=""; C_YELLOW=""; C_CYAN=""; C_DIM=""; C_RESET=""
fi
# Common option --theme N (apps/_theme.sh): the colors above in the theme chosen (--theme, THEME, NGINX_TOOLS_THEME).
if [[ -r "$SCRIPT_DIR/apps/_theme.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_theme.sh"
    theme_appliquer system-hardening "$@"
fi

# First line of EVERY run, even with --help: the name and version (--version displays it itself).
case " $* " in *" --version "*) ;; *) echo "$SCRIPT_FILE v$SCRIPT_VERSION" ;; esac

if [[ ! -r "$SCRIPT_DIR/apps/_i18n.sh" ]]; then
    echo "ERROR: apps/_i18n.sh is missing next to $SCRIPT_FILE." >&2
    exit 1
fi
# shellcheck source=/dev/null  # library shipped next to the program
. "$SCRIPT_DIR/apps/_i18n.sh"
config_fusion_si_demande system-hardening "$@"      # --config-merge (apps/_i18n.sh -> apps/_config.py): rewrites the configuration from the new default one, then exits
if [[ -r "$SCRIPT_DIR/apps/_rapport.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_rapport.sh"
fi

UI_LANG="fr"
# t FRENCH ENGLISH: the text in the language of this run.
t() {
    if [[ "$UI_LANG" == "en" ]]; then printf '%s' "$2"; else printf '%s' "$1"; fi
}

# choose_language ARGS...: --lang, then SYSTEM_HARDENING_LANG / NGINX_TOOLS_LANG, then LANGUAGE of the configuration, then the locale.
choose_language() {
    local value="" i
    local -a args=("$@")
    for ((i = 0; i < ${#args[@]}; i++)); do
        case "${args[i]}" in
            --lang) value="${args[i+1]:-}" ;;
            --lang=*) value="${args[i]#--lang=}" ;;
        esac
    done
    [[ -n "$value" ]] || value="${SYSTEM_HARDENING_LANG:-${NGINX_TOOLS_LANG:-}}"
    if [[ -z "$value" || "$value" == auto ]]; then value="${CFG[LANGUAGE]:-auto}"; fi
    if [[ "$value" == auto ]]; then value="${LC_ALL:-${LC_MESSAGES:-${LANG:-fr}}}"; fi
    case "$value" in
        en*|EN*) UI_LANG="en" ;;
        *) UI_LANG="fr" ;;
    esac
    export NGINX_TOOLS_I18N_LANGUE="$UI_LANG"            # apps/_menu.sh follows it
}

# Counters and messages: one line per point, with the tag read by apps/_rapport.sh.
N_OK=0; N_WARN=0; N_FAIL=0
# sans_update TEXT (1.40): on a system where --update is refused, the advice to run it is taken out of the messages.
sans_update() {
    local texte="$1"
    if (( SUPPORTED == 0 )); then
        texte="${texte% : system-hardening.sh --update*}"; texte="${texte%: system-hardening.sh --update*}"
        texte="${texte// (system-hardening.sh --update)/}"
    fi
    printf '%s' "$texte"
}
SUPPORTED=1                                                               # detect_system decides
pass() { N_OK=$((N_OK + 1)); echo "  ${C_GREEN}[OK]${C_RESET} $*"; }
warn() { local texte; texte="$(sans_update "$1")"; set -- "$texte"; N_WARN=$((N_WARN + 1)); echo "  ${C_YELLOW}[ATTN]${C_RESET} $*"; }
fail() { local texte; texte="$(sans_update "$1")"; set -- "$texte"; N_FAIL=$((N_FAIL + 1)); echo "  ${C_RED}$(t "[ÉCHEC]" "[FAIL]")${C_RESET} $*"; }
info() { echo "  ${C_DIM}[INFO]${C_RESET} $*"; }
skip() { echo "  ${C_DIM}[SKIP]${C_RESET} $*"; }
title() { echo; echo "${C_CYAN}$*${C_RESET}"; }

# run COMMAND...: the command, shown first with --verbose.
run() {
    if (( VERBOSE == 1 )); then echo "  + $*" >&2; fi
    "$@"
}

have() { command -v "$1" >/dev/null 2>&1; }
is_root() { (( EUID == 0 )); }

# yes_value VALUE: true for yes, true, 1, on (oui and vrai still read).
yes_value() {
    case "${1,,}" in yes|true|1|on|oui|vrai) return 0 ;; esac
    return 1
}

# ------------------------------------------------------------------------------------------------------------------------
# Help, configuration and change log
# ------------------------------------------------------------------------------------------------------------------------
usage() {
    opt() { printf '  %s%-20s%s %s\n' "$C_CYAN" "$1" "$C_RESET" "$2"; }
    printf '%s\n' "$(t "Usage : system-hardening.sh [OPTION]..." "Usage: system-hardening.sh [OPTION]...")"
    printf '%s\n' "$(t "Durcissement du système : correctifs de sécurité automatiques (unattended-upgrades), audit (auditd), intégrité des fichiers (AIDE)." \
        "System hardening: automatic security updates (unattended-upgrades), audit (auditd), file integrity (AIDE).")"
    printf '%s\n' "$(t "Sans --update, vérifie seulement et ne modifie rien. Hôte Proxmox VE 9, VM Ubuntu 20.04+ ou Debian 12+, conteneur LXC Debian 12+, Fedora 42+, RHEL et dérivés 9+." \
        "Without --update, it only checks and changes nothing. Proxmox VE 9 host, Ubuntu 20.04+ or Debian 12+ VM, Debian 12+ LXC container, Fedora 42+, RHEL and derivatives 9+.")"
    echo
    printf '%s\n' "$(t "Options (par ordre alphabétique) :" "Options (sorted alphabetically):")"
    opt "--baseline-update" "$(t "accepte les fichiers actuels comme nouvelle référence d'AIDE (après des changements voulus)" "accept the current files as the new AIDE baseline (after wanted changes)")"
    opt "--changelog" "$(t "journal des modifications de ce programme" "change log of this program")"
    opt "--check" "$(t "vérification seulement (par défaut)" "check only (default)")"
    opt "--clean-ssh-keys" "$(t "liste les clés SSH des comptes avec leur dernière connexion, puis demande, pour chaque ancienne clé, s'il faut la retirer (root, dans un terminal)" \
        "list the SSH keys of the accounts with their last login, then ask, for each old key, whether to remove it (root, on a terminal)")"
    opt "--collect-account NAME" "$(t "compte de collecte (collect-all-advise.sh) sur une VM : clé seulement, sudo sans mot de passe ; avec --collect-key" \
        "collect account (collect-all-advise.sh) on a VM: key only, sudo without password; with --collect-key")"
    opt "--collect-key FILE" "$(t "fichier de la clé publique de ce compte (une ligne : ssh-ed25519 AAAA... commentaire)" \
        "public key file of this account (one line: ssh-ed25519 AAAA... comment)")"
    opt "--color WHEN" "$(t "couleurs : auto = sur un terminal seulement (défaut) ; always = aussi dans un tube ou un fichier (--color always | less -R) ; never = aucune (clé COLOR)" "colors: auto = on a terminal only (default); always = also in a pipe or a file (--color always | less -R); never = none (key COLOR)")"
    opt "-c, --config FILE" "$(t "ce fichier de configuration SEUL (défaut : /etc/default/system-hardening.conf, puis ~/.system-hardening.conf)" \
        "this configuration file ONLY (default: /etc/default/system-hardening.conf, then ~/.system-hardening.conf)")"
    opt "--config-merge" "$(t "réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut en gardant ses valeurs (copie FICHIER.bak-AAAAMMJJ-HHMMSS), puis quitte" \
        "rewrite the configuration file from the NEW default configuration, keeping its values (copy FILE.bak-YYYYMMDD-HHMMSS), then exit")"
    opt "--disable-services NAMES" "$(t "avec --update : arrête et désactive ces services inutilisés, séparés par des virgules (ex. rpcbind) ; --rollback les réactive" \
        "with --update: stop and disable these unused services, separated by commas (e.g. rpcbind); --rollback enables them again")"
    opt "--dns-block-check IP[,IP...]" "$(t "vérifie si des adresses IPv4 sont listées dans les listes DNS de blocage (Spamhaus ZEN, Barracuda) ; chaque liste est d'abord testée, et une liste non fiable ne donne aucun verdict (résolveur : clé DNS_BLOCK_RESOLVER)" "checks whether IPv4 addresses are listed in the DNS blocklists (Spamhaus ZEN, Barracuda); each list is tested first, and an unreliable list gives no verdict (resolver: key DNS_BLOCK_RESOLVER)")"
    opt "--egress-report" "$(t "journal des connexions sortantes nouvelles (chaîne RLQ_OUT, EGRESS_LOG) sur 24 h : par destination et port, et celles absentes de egress-known.txt" "log of the new outgoing connections (chain RLQ_OUT, EGRESS_LOG) over 24 h: per destination and port, and those missing from egress-known.txt")"
    opt "-h, --help" "$(t "affiche cette aide et quitte" "show this help and exit")"
    opt "--integrity-refresh" "$(t "après le contrôle quotidien d'AIDE (utilisé par sa minuterie) : garde le rapport, puis nouvelle référence si des paquets ont été mis à jour" \
        "after the daily check of AIDE (used by its timer): keep the report, then a new baseline when packages were updated")"
    opt "--integrity-report" "$(t "ce qui est nouveau depuis le contrôle précédent d'AIDE, et les changements qu'aucune mise à jour de paquet n'explique" \
        "what is new since the previous check of AIDE, and the changes that no package update explains")"
    opt "--ipv6-accept" "$(t "ouvre le trafic IPv6 entrant (politique INPUT ACCEPT) et retire les règles de --ipv6-drop" "open incoming IPv6 traffic (INPUT policy ACCEPT) and remove the rules of --ipv6-drop")"
    opt "--ipv6-drop" "$(t "bloque le trafic IPv6 entrant (politique INPUT DROP) ; lo, les réponses, ICMPv6, tailscale0 et SSH restent ouverts" "block incoming IPv6 traffic (INPUT policy DROP); lo, replies, ICMPv6, tailscale0 and SSH stay open")"
    opt "--lang LANG" "$(t "langue des messages : fr ou en" "language of the messages: fr or en")"
    opt "--menu" "$(t "menu des opérations courantes (dialog s'il est installé)" "menu of the usual operations (dialog if installed)")"
    opt "--notify" "$(t "sommaire quotidien : affiché, et envoyé par courriel s'il y a quelque chose à voir (utilisé par le minuteur)" \
        "daily summary: printed, and sent by e-mail when something needs attention (used by the timer)")"
    opt "--pcp-local" "$(t "avec --update : PCP (pmcd, pmproxy, pmlogger) n'écoute que sur cette machine ; dstat continue de fonctionner" \
        "with --update: PCP (pmcd, pmproxy, pmlogger) listens on this machine only; dstat keeps working")"
    opt "--report-err" "$(t "rapport d'erreurs à copier-coller à la fin" "error report to copy and paste at the end")"
    opt "--rollback" "$(t "retire les fichiers écrits par --update (les paquets restent installés)" "remove the files written by --update (packages stay installed)")"
    opt "--sudo-admins NAMES" "$(t "comptes avec root complet (--sudo-roles), séparés par des virgules ; remplace SUDO_ADMINS de la configuration ; vide : aucun" \
        "accounts with full root (--sudo-roles), separated by commas; replaces SUDO_ADMINS of the configuration; empty: none")"
    opt "--sudo-roles" "$(t "rôles sudo des bénévoles (rlq-logs, rlq-ban, ...) : vérifie ; avec --update, installe les groupes et /etc/sudoers.d/rlq-* (mot de passe gardé 10 min ; SUDO_ADMINS : root complet, SUDO_ADMIN_MINUTES)" \
        "sudo roles of the volunteers (rlq-logs, rlq-ban, ...): check; with --update, install the groups and /etc/sudoers.d/rlq-* (password kept 10 min; SUDO_ADMINS: full root, SUDO_ADMIN_MINUTES)")"
    opt "--theme N" "$(t "thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (THEME dans la configuration)" "color theme: 0 terminal colors (default), 1 dark background, 2 light background, 3 dark background high contrast, 4 light background high contrast (THEME in the configuration)")"
    opt "--update" "$(t "applique : paquets, configuration, règles d'audit, référence d'AIDE, minuteur quotidien, pare-feu du conteneur, fail2ban (root)" \
        "apply: packages, configuration, audit rules, AIDE baseline, daily timer, container firewall, fail2ban (root)")"
    opt "-v, --verbose" "$(t "affiche chaque commande système" "print each system command")"
    opt "--version" "$(t "affiche la version et quitte" "show the version and exit")"
    opt "--yes" "$(t "avec --update : confirme --ipv6-drop / --ipv6-accept et le pare-feu du conteneur sans question" "with --update: confirms --ipv6-drop / --ipv6-accept and the container firewall without asking")"
    echo
    printf '%s\n' "$(t "Configuration (clés, une par ligne ; modèle : doc/en/system-hardening.conf.example) :" \
        "Configuration (keys, one per line; template: doc/en/system-hardening.conf.example):")"
    local key
    for key in "LANGUAGE=auto" "VERBOSE=no" "UNATTENDED_UPGRADES=yes" "AUTOMATIC_REBOOT=no" "AUTOMATIC_REBOOT_TIME=03:30" "AUDITD=yes" \
               "AUDIT_WATCH_CONTAINERS=yes" "AIDE=yes" "AIDE_CHECKSUMS=sha512" "AIDE_EXCLUDE=" "AIDE_REBASE_AFTER_UPDATE=yes" "DISABLE_SERVICES=" "DNS_BLOCK_RESOLVER=" "FAIL2BAN=yes" "EGRESS_LOG=yes" "FIREWALL=yes" "GLANCES_EVENTS=yes" "NOTIFY=yes" "NOTIFY_TIME=07:30" "NOTIFY_ALWAYS=no" "PCP_LOCAL=no" "ROOT_MAIL_TO=" "SSH_KEYS_REVOKED=" "SUDO_ADMINS=" "SUDO_ADMIN_MINUTES=15" "TAILSCALE_GUESTS=" "TAILSCALE_OWNER=" "TAILSCALE_WHITE_LIST=yes"; do
        printf '  %s%s%s=%s\n' "$C_CYAN" "${key%%=*}" "$C_RESET" "${key#*=}"
    done
}

# load_settings: values of the configuration file(s), defaults otherwise (the command line has priority, read afterwards).
load_settings() {
    VERBOSE=0; yes_value "${CFG[VERBOSE]:-no}" && VERBOSE=1
    DO_UU=1; DO_AUDIT=1; DO_AIDE=1; DO_NOTIFY_TIMER=1; AUTO_REBOOT=0; NOTIFY_ALWAYS=0; WATCH_CONTAINERS=1; DO_FIREWALL=1; DO_FAIL2BAN=1; PCP_LOCAL=0; DO_TAILSCALE_LIST=1; AIDE_REBASE=1; DO_GLANCES=1; DO_EGRESS=1
    local key var
    for key in UNATTENDED_UPGRADES:DO_UU AUDITD:DO_AUDIT AIDE:DO_AIDE AIDE_REBASE_AFTER_UPDATE:AIDE_REBASE NOTIFY:DO_NOTIFY_TIMER AUTOMATIC_REBOOT:AUTO_REBOOT \
               NOTIFY_ALWAYS:NOTIFY_ALWAYS AUDIT_WATCH_CONTAINERS:WATCH_CONTAINERS EGRESS_LOG:DO_EGRESS FIREWALL:DO_FIREWALL FAIL2BAN:DO_FAIL2BAN GLANCES_EVENTS:DO_GLANCES PCP_LOCAL:PCP_LOCAL TAILSCALE_WHITE_LIST:DO_TAILSCALE_LIST; do
        var="${key#*:}"; key="${key%%:*}"
        [[ -n "${CFG[$key]:-}" ]] || continue
        if yes_value "${CFG[$key]}"; then printf -v "$var" '%s' 1
        else
            case "${CFG[$key],,}" in
                no|false|0|off|non|faux) printf -v "$var" '%s' 0 ;;
                *) CFG_PROBLEMES+=("$key=${CFG[$key]}") ;;
            esac
        fi
    done
    REBOOT_TIME="${CFG[AUTOMATIC_REBOOT_TIME]:-03:30}"
    NOTIFY_TIME="${CFG[NOTIFY_TIME]:-07:30}"
    if [[ ! "$REBOOT_TIME" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]]; then CFG_PROBLEMES+=("AUTOMATIC_REBOOT_TIME=$REBOOT_TIME"); REBOOT_TIME="03:30"; fi
    if [[ ! "$NOTIFY_TIME" =~ ^([01][0-9]|2[0-3]):[0-5][0-9]$ ]]; then CFG_PROBLEMES+=("NOTIFY_TIME=$NOTIFY_TIME"); NOTIFY_TIME="07:30"; fi
    ROOT_MAIL_TO="${CFG[ROOT_MAIL_TO]:-}"                         # 1.38: address for the mail of root on a Proxmox host; empty: MAIL_TO of the suite; no: left out
    if [[ -n "$ROOT_MAIL_TO" && "$ROOT_MAIL_TO" != no && -z "$(root_mail_to)" ]]; then CFG_PROBLEMES+=("ROOT_MAIL_TO=$ROOT_MAIL_TO"); ROOT_MAIL_TO=""; fi
    AIDE_EXTRA="${CFG[AIDE_EXCLUDE]:-}"
    AIDE_SUMS="${CFG[AIDE_CHECKSUMS]:-sha512}"                    # 1.1: one strong checksum instead of every one compiled in (Checksums = H)
    if [[ ! "$AIDE_SUMS" =~ ^(keep|[a-z0-9]+(\+[a-z0-9]+)*)$ ]]; then CFG_PROBLEMES+=("AIDE_CHECKSUMS=$AIDE_SUMS"); AIDE_SUMS="sha512"; fi
    # 1.15: accounts with full root (--sudo-roles). Plain lower-case account names only: "ALL", "%group" or a comma would widen the sudo rule.
    local name; SUDO_ADMINS=""
    for name in ${CFG[SUDO_ADMINS]:-}; do
        if [[ "$name" =~ ^[a-z_][a-z0-9_.-]*$ ]]; then SUDO_ADMINS+="${SUDO_ADMINS:+ }$name"; else CFG_PROBLEMES+=("SUDO_ADMINS=$name"); fi
    done
    # 1.34: old SSH keys removed by --update: fingerprints (SHA256:...) or comments (user@old-server)
    SSH_KEYS_REVOKED=""
    local revoked="${CFG[SSH_KEYS_REVOKED]:-}"
    for name in ${revoked//,/ }; do
        if [[ "$name" =~ ^(SHA256:[A-Za-z0-9+/]{43}|[A-Za-z0-9._+-]+@[A-Za-z0-9._-]+)$ ]]; then SSH_KEYS_REVOKED+="${SSH_KEYS_REVOKED:+ }$name"; else CFG_PROBLEMES+=("SSH_KEYS_REVOKED=$name"); fi
    done
    if ! services_from_list "${CFG[DISABLE_SERVICES]:-}"; then CFG_PROBLEMES+=("DISABLE_SERVICES=$SERVICE_BAD"); fi
    # 1.28: numbers of the containers and virtual machines that must have Tailscale (Proxmox host only)
    TAILSCALE_GUESTS="${CFG[TAILSCALE_GUESTS]:-}"; TAILSCALE_GUESTS=" ${TAILSCALE_GUESTS//,/ } "
    if [[ ! "$TAILSCALE_GUESTS" =~ ^[0-9\ ]*$ ]]; then CFG_PROBLEMES+=("TAILSCALE_GUESTS=${CFG[TAILSCALE_GUESTS]}"); TAILSCALE_GUESTS=" "; fi
    # 1.29: Tailscale account whose devices go to the white list ("name@", as shown by tailscale status, is accepted)
    TAILSCALE_OWNER="${CFG[TAILSCALE_OWNER]:-}"; TAILSCALE_OWNER="${TAILSCALE_OWNER%@}"
    if [[ -n "$TAILSCALE_OWNER" && ! "$TAILSCALE_OWNER" =~ ^[A-Za-z0-9._+-]+(@[A-Za-z0-9.-]+)?$ ]]; then CFG_PROBLEMES+=("TAILSCALE_OWNER=$TAILSCALE_OWNER"); TAILSCALE_OWNER=""; fi
    # 1.44: resolver of the DNS blocklists (--dns-block-check); empty: the resolver of the system
    DNS_BLOCK_RESOLVER="${CFG[DNS_BLOCK_RESOLVER]:-}"
    if [[ -n "$DNS_BLOCK_RESOLVER" ]] && ! dns_block_ipv4 "$DNS_BLOCK_RESOLVER"; then CFG_PROBLEMES+=("DNS_BLOCK_RESOLVER=$DNS_BLOCK_RESOLVER"); DNS_BLOCK_RESOLVER=""; fi
    SUDO_ADMIN_MIN="${CFG[SUDO_ADMIN_MINUTES]:-15}"
    if [[ ! "$SUDO_ADMIN_MIN" =~ ^[1-9][0-9]?$ ]] || (( SUDO_ADMIN_MIN > 60 )); then CFG_PROBLEMES+=("SUDO_ADMIN_MINUTES=$SUDO_ADMIN_MIN"); SUDO_ADMIN_MIN=15; fi
}

# services_from_list LIST (1.24): the services to disable, separated by commas or spaces, into DISABLE_SERVICES. Returns 1, with the refused
# name in SERVICE_BAD, for a name that is not a plain unit name or for a service the server or its administrator needs (SSH, web, database...).
SERVICES_KEPT='^(ssh|sshd|nginx|apache2|postgresql.*|redis.*|odoo.*|erplibre.*|bbb-.*|bigbluebutton.*|freeswitch|yunohost.*|slapd|fail2ban|ufw|nftables|netfilter-persistent|tailscaled|systemd-.*|dbus.*|cron|networking|NetworkManager|qemu-guest-agent|pve.*|pmxcfs|corosync|docker|containerd|auditd|unattended-upgrades)$'
services_from_list() {
    local -a noms=()
    local name
    DISABLE_SERVICES=""; SERVICE_BAD=""
    IFS=', ' read -r -a noms <<< "$1" || true
    for name in ${noms[@]+"${noms[@]}"}; do
        [[ -n "$name" ]] || continue
        name="${name%.service}"
        if [[ ! "$name" =~ ^[A-Za-z0-9_][A-Za-z0-9_.@-]*$ || "$name" =~ $SERVICES_KEPT ]]; then SERVICE_BAD="$name"; return 1; fi
        DISABLE_SERVICES+="${DISABLE_SERVICES:+ }$name"
    done
}

# sudo_admins_from_list LIST: the accounts of --sudo-admins, separated by commas or spaces ("" clears the list). Same names as the
# configuration. Sets SUDO_ADMINS; returns 1 and the refused name in SUDO_ADMIN_BAD when a name is not a plain account name.
sudo_admins_from_list() {
    local -a noms=()
    local name
    SUDO_ADMINS=""; SUDO_ADMIN_BAD=""
    IFS=', ' read -r -a noms <<< "$1" || true
    for name in ${noms[@]+"${noms[@]}"}; do
        [[ -n "$name" ]] || continue
        if [[ "$name" =~ ^[a-z_][a-z0-9_.-]*$ ]]; then SUDO_ADMINS+="${SUDO_ADMINS:+ }$name"
        else SUDO_ADMIN_BAD="$name"; return 1; fi
    done
}

# show_config: the configuration file(s) really read, and a one-line summary of the important options.
show_config() {
    local f read_files=""
    if [[ -n "${CFG_EXPLICITE:-}" ]]; then
        read_files="$CFG_EXPLICITE ($(t "par -c/--config : aucun autre fichier n'est lu" "given by -c/--config: no other file is read"))"
    elif (( ${#CFG_FICHIERS[@]} == 0 )); then
        read_files="$(t "aucun fichier : valeurs par défaut" "no file: default values")"
    else
        for f in "${CFG_FICHIERS[@]}"; do read_files+="${read_files:+, }$f"; done
        if (( ${#CFG_FICHIERS[@]} > 1 )); then read_files+=" ($(t "le dernier l'emporte" "the last one wins"))"; fi
    fi
    echo "$(t "Configuration lue :" "Configuration read:") $read_files"
    echo "  $(t "Options :" "Options:") --lang $UI_LANG · unattended-upgrades $(onoff "$DO_UU") · $(t "redémarrage automatique" "automatic reboot") $(onoff "$AUTO_REBOOT")$( (( AUTO_REBOOT == 1 )) && echo " ($REBOOT_TIME)") · auditd $(onoff "$DO_AUDIT") · AIDE $(onoff "$DO_AIDE") ($AIDE_SUMS)${AIDE_EXTRA:+ (+$AIDE_EXTRA)} · $(t "courriel quotidien" "daily mail") $(onoff "$DO_NOTIFY_TIMER") ($NOTIFY_TIME) · $(t "pare-feu du conteneur" "container firewall") $(onoff "$DO_FIREWALL") · fail2ban $(onoff "$DO_FAIL2BAN") · $(t "ligne de commande prioritaire" "command line has priority")"
    for f in ${CFG_PROBLEMES[@]+"${CFG_PROBLEMES[@]}"}; do
        echo "  [ATTN] $(t "valeur de configuration ignorée :" "configuration value ignored:") $f" >&2
    done
}
onoff() { if [[ "$1" == 1 ]]; then t "oui" "yes"; else t "non" "no"; fi; }

# show_changelog: only this program's section of CHANGELOG.md; version numbers in colour when the output is a terminal.
show_changelog() {
    if [[ ! -r "$CHANGELOG_FILE" ]]; then
        echo "CHANGELOG.md: $(t "fichier introuvable" "file not found")" >&2
        return 1
    fi
    awk -v key="$SCRIPT_FILE" '/^## /{inside = ($0 == "## " key); if (inside) print; next} inside' "$CHANGELOG_FILE" 2>/dev/null \
        | sed -E "s/^(### )([0-9]+[.][0-9]+[.][0-9]{8}[.][0-9]{6})/\1${C_CYAN}\2${C_RESET}/" 2>/dev/null || true
}

# ------------------------------------------------------------------------------------------------------------------------
# Where are we? Distribution, version, and kind of machine
# ------------------------------------------------------------------------------------------------------------------------
OS_ID=""; OS_VERSION=""; OS_NAME=""; MACHINE="physical"; SUPPORTED=0; DNF=0
detect_system() {
    local virt="" line key value
    if [[ -r "$OS_RELEASE" ]]; then
        while IFS= read -r line || [[ -n "$line" ]]; do
            [[ "$line" == *=* ]] || continue
            key="${line%%=*}"; value="${line#*=}"; value="${value%\"}"; value="${value#\"}"
            case "$key" in
                ID) OS_ID="$value" ;;
                VERSION_ID) OS_VERSION="$value" ;;
                PRETTY_NAME) OS_NAME="$value" ;;
            esac
        done < "$OS_RELEASE"
    fi
    if have systemd-detect-virt; then
        if systemd-detect-virt --container >/dev/null 2>&1; then
            virt="$(systemd-detect-virt --container 2>/dev/null || true)"
            MACHINE="container:${virt:-unknown}"
        elif virt="$(systemd-detect-virt --vm 2>/dev/null)" && [[ -n "$virt" && "$virt" != none ]]; then
            MACHINE="vm:$virt"
        fi
    fi
    if [[ "$MACHINE" == physical ]] && have pveversion; then MACHINE="proxmox"; fi
    if [[ "$MACHINE" == vm:* ]] && have pveversion; then MACHINE="proxmox"; fi       # Proxmox installed in a test VM
    local major="${OS_VERSION%%.*}"
    case "$OS_ID" in
        debian) [[ "$major" =~ ^[0-9]+$ ]] && (( major >= 12 )) && SUPPORTED=1 ;;
        ubuntu) [[ "$major" =~ ^[0-9]+$ ]] && (( major >= 20 )) && SUPPORTED=1 ;;
        fedora) [[ "$major" =~ ^[0-9]+$ ]] && (( major >= 42 )) && DNF=1 ;;
        rhel|rocky|almalinux|centos|ol) [[ "$major" =~ ^[0-9]+$ ]] && (( major >= 9 )) && DNF=1 ;;
    esac
    if (( DNF == 1 )); then
        if [[ "$(requis_gestionnaire)" == dnf ]]; then SUPPORTED=1; else DNF=0; fi              # Silverblue and the like: read-only system
        if [[ -z "${SYSTEM_HARDENING_AIDE_CONF:-}" ]]; then AIDE_MAIN_CONF=/etc/aide.conf; fi
    fi
    return 0
}
in_container() { [[ "$MACHINE" == container:* ]]; }
# host_word: "the Proxmox host" for an LXC container, "the host" for another kind of container.
host_word() { if [[ "$MACHINE" == container:lxc ]]; then t "l'hôte Proxmox" "the Proxmox host"; else t "l'hôte" "the host"; fi; }

describe_machine() {
    case "$MACHINE" in
        proxmox) t "hôte Proxmox VE ($(pveversion 2>/dev/null | head -n 1 || true))" "Proxmox VE host ($(pveversion 2>/dev/null | head -n 1 || true))" ;;
        container:lxc) t "conteneur LXC" "LXC container" ;;
        container:*) t "conteneur (${MACHINE#container:})" "container (${MACHINE#container:})" ;;
        vm:*) t "machine virtuelle (${MACHINE#vm:})" "virtual machine (${MACHINE#vm:})" ;;
        *) t "machine physique" "physical machine" ;;
    esac
}

# ------------------------------------------------------------------------------------------------------------------------
# Packages
# ------------------------------------------------------------------------------------------------------------------------
# grep_q (1.10): "grep -q" WITHOUT the SIGPIPE race. Under "set -o pipefail", "cmd | grep -q pattern" can be false while
# the pattern is there: grep -q stops at the first match and closes the pipe, the writer still writing gets SIGPIPE, and
# pipefail reports its failure (seen with "nft list ruleset" on YunoHost 12.1). grep without -q reads the whole input.
grep_q() { grep "$@" >/dev/null; }
if [[ -r "$SCRIPT_DIR/apps/_requis.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_requis.sh"
else
    requis_firewalld() { return 1; }
    requis_commande() { return 0; }
    requis_service_ssh() { echo ssh; }
    requis_gestionnaire() { return 0; }
fi
# autre_systeme: openSUSE, Arch, an old Fedora or RHEL: check only. install_hint PACKAGE: " : sudo dnf install PACKAGE" there, nothing when the name is not known.
autre_systeme() { (( SUPPORTED == 0 )) || return 1; case "$(requis_gestionnaire)" in dnf|zypper|pacman) return 0 ;; *) return 1 ;; esac; }
install_hint() { local c; c="$(requis_commande "$1")"; if [[ -n "$c" ]]; then echo " : sudo $c"; fi; }
# auto_updates_other (1.40, check only): the automatic updates of the distributions other than Debian and Ubuntu.
auto_updates_other() {
    local timer manager
    title "1. $(t "mises à jour automatiques" "automatic updates")"
    if (( DO_UU == 0 )); then skip "$(t "désactivé (UNATTENDED_UPGRADES=no)" "disabled (UNATTENDED_UPGRADES=no)")"; return 0; fi
    manager="$(requis_gestionnaire)"
    case "$manager" in
        dnf)
            for timer in dnf5-automatic.timer dnf-automatic.timer dnf-automatic-install.timer; do
                if systemctl is-enabled "$timer" >/dev/null 2>&1; then
                    if [[ "$timer" == *-install.timer ]] || grep -Eq '^[[:space:]]*apply_updates[[:space:]]*=[[:space:]]*(yes|true|1)' "${SYSTEM_HARDENING_DNF_CONF:-/etc/dnf/automatic.conf}" 2>/dev/null; then
                        pass "$(t "mises à jour installées automatiquement" "updates installed automatically") ($timer)"
                    else
                        warn "$timer : $(t "télécharge sans installer ; mettre apply_updates = yes dans /etc/dnf/automatic.conf" "downloads without installing; set apply_updates = yes in /etc/dnf/automatic.conf")"
                    fi
                    reboot_check; return 0
                fi
            done
            fail "$(t "aucune mise à jour automatique : dnf install dnf-automatic, puis upgrade_type = security et apply_updates = yes dans /etc/dnf/automatic.conf, puis activer son minuteur (systemctl list-unit-files '*automatic.timer')" \
                "no automatic update: dnf install dnf-automatic, then upgrade_type = security and apply_updates = yes in /etc/dnf/automatic.conf, then enable its timer (systemctl list-unit-files '*automatic.timer')")" ;;
        zypper) info "$(t "correctifs de sécurité : zypper patch --category security (Leap) ou zypper dup (Tumbleweed), à lancer régulièrement" \
            "security updates: zypper patch --category security (Leap) or zypper dup (Tumbleweed), to run regularly")" ;;
        pacman) info "$(t "Arch n'a pas de correctifs de sécurité séparés : pacman -Syu, à lancer régulièrement et à surveiller" \
            "Arch has no separate security updates: pacman -Syu, to run regularly and to watch")" ;;
        *) info "$(t "gestionnaire de paquets non reconnu : mises à jour non contrôlées" "package manager not known: updates not checked")" ;;
    esac
    reboot_check
}
pkg_installed() {
    if (( DNF == 1 )); then rpm -q "$(rpm_name "$1")" >/dev/null 2>&1; return; fi
    case "$(requis_gestionnaire)" in           # 1.40: auditd is the package audit outside Debian (audit-libs alone is not enough: the command is looked for)
        dnf|zypper|pacman) case "$1" in auditd) have auditd || [[ -x /usr/sbin/auditd ]] ;; *) have "$1" ;; esac; return ;;
    esac
    dpkg-query -W -f='${Status}' "$1" 2>/dev/null | grep_q "install ok installed"
}

APT_UPDATED=0
# rpm_name PACKAGE (1.41): name on Fedora and RHEL of a Debian package of this program.
rpm_name() { case "$1" in auditd) echo audit ;; iptables) echo iptables-nft ;; unattended-upgrades) if have dnf5; then echo dnf5-plugin-automatic; else echo dnf-automatic; fi ;; *) echo "$1" ;; esac; }
pkg_install() {
    local -a missing=() p
    for p in "$@"; do pkg_installed "$p" || missing+=("$p"); done
    (( ${#missing[@]} == 0 )) && return 0
    if (( DNF == 1 )); then
        local -a names=()
        for p in "${missing[@]}"; do names+=("$(rpm_name "$p")"); done
        echo "  $(t "Installation de" "Installing") ${names[*]}..."
        if ! run dnf install -y "${names[@]}" >/dev/null 2>&1; then
            fail "$(t "échec de l'installation : dnf install" "installation failed: dnf install") ${names[*]}$( [[ "$OS_ID" == fedora ]] || t " (fail2ban vient d'EPEL : dnf install epel-release)" " (fail2ban comes from EPEL: dnf install epel-release)")"
            return 1
        fi
        pass "$(t "installé :" "installed:") ${names[*]}"
        return 0
    fi
    if (( APT_UPDATED == 0 )); then
        echo "  $(t "Mise à jour de la liste des paquets (apt-get update)..." "Updating the package list (apt-get update)...")"
        run env DEBIAN_FRONTEND=noninteractive apt-get update -qq >/dev/null 2>&1 || warn "$(t "apt-get update a échoué : installation tentée quand même." "apt-get update failed: trying the installation anyway.")"
        APT_UPDATED=1
    fi
    echo "  $(t "Installation de" "Installing") ${missing[*]}..."
    if ! run env DEBIAN_FRONTEND=noninteractive apt-get install -y -qq -o Dpkg::Options::=--force-confold "${missing[@]}" >/dev/null; then
        fail "$(t "échec de l'installation de" "installation failed:") ${missing[*]}"
        return 1
    fi
    pass "$(t "installé :" "installed:") ${missing[*]}"
}

# write_if_changed FILE CONTENT MODE: writes FILE only when its content differs (idempotent); true when the file was written.
write_if_changed() {
    local file="$1" content="$2" mode="${3:-644}" tmp
    if [[ -f "$file" ]] && [[ "$(cat -- "$file")" == "$content" ]]; then return 1; fi
    mkdir -p "$(dirname "$file")"
    tmp="$(mktemp "$(dirname "$file")/.$(basename "$file").XXXXXX")"
    printf '%s\n' "$content" > "$tmp"
    chmod "$mode" "$tmp"
    mv -f -- "$tmp" "$file"
    return 0
}

systemd_running() { [[ -d /run/systemd/system ]] || [[ -n "${NGINX_TOOLS_TESTS:-}" ]]; }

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
# local_firewall_state: "active", "inactive" or "unknown" (the rules cannot be read without root). Defined here: --notify uses it (1.9).
local_firewall_state() {
    local regles
    if have ufw && ufw status 2>/dev/null | grep_q '^Status: active'; then echo active; return 0; fi
    if requis_firewalld; then echo active; return 0; fi
    if have iptables; then
        if ! regles="$(iptables -S INPUT 2>/dev/null)"; then
            is_root || { echo unknown; return 0; }
            regles=""
        fi
        # A fail2ban chain (f2b-*) alone is not a firewall: it only blocks the banned addresses, so it is not listed here.
        # 1.22: nor is a rule for one address, one list or one port (-s IP, --match-set, --dport): only a rule that drops everything else counts.
        if grep -Eq '^-P INPUT (DROP|REJECT)$|^-A INPUT( (! )?-i [^ ]+)?( -p (tcp|all))?( -m comment --comment ("[^"]*"|[^ ]+))?( -m conntrack --ctstate [A-Z,]*NEW[A-Z,]*)? -j (DROP|REJECT|YNH_INPUT|ufw-before-input)( |$)' <<<"$regles"; then echo active; return 0; fi
    fi
    # 1.10: the ruleset is read first, then searched: neither SIGPIPE nor an exit code of nft (pipefail) can hide a policy drop.
    if have nft; then
        regles="$(nft list ruleset 2>/dev/null || true)"
        if nft_filters_input <<<"$regles"; then echo active; return 0; fi
    fi
    echo inactive
}
# fail2ban_running: fail2ban installed and its server answering (1.9; used by --notify and step 8).
fail2ban_running() {
    have fail2ban-client || return 1
    if have systemctl && systemd_running; then systemctl is-active --quiet fail2ban 2>/dev/null && return 0; fi
    fail2ban-client ping >/dev/null 2>&1
}

# ------------------------------------------------------------------------------------------------------------------------
# 1. unattended-upgrades: security updates only
# ------------------------------------------------------------------------------------------------------------------------
uu_content() {
    local origins
    # shellcheck disable=SC2016  # ${distro_codename} is expanded by unattended-upgrades, not by bash
    if [[ "$OS_ID" == ubuntu ]]; then
        origins='        "origin=Ubuntu,archive=${distro_codename}-security,label=Ubuntu";
        "origin=UbuntuESMApps,archive=${distro_codename}-apps-security";
        "origin=UbuntuESM,archive=${distro_codename}-infra-security";'
    else
        # shellcheck disable=SC2016  # same: expanded by unattended-upgrades
        origins='        "origin=Debian,codename=${distro_codename}-security,label=Debian-Security";
        "origin=Debian,codename=${distro_codename},label=Debian-Security";'
    fi
    cat <<EOF
// Written by system-hardening.sh (rlq-admin-tools) - do not edit: change /etc/default/system-hardening.conf, then system-hardening.sh --update.
// Security updates only; the lists of the distribution file (50unattended-upgrades) are cleared first.
APT::Periodic::Update-Package-Lists "1";
APT::Periodic::Unattended-Upgrade "1";
APT::Periodic::AutocleanInterval "7";
#clear Unattended-Upgrade::Origins-Pattern;
#clear Unattended-Upgrade::Allowed-Origins;
Unattended-Upgrade::Origins-Pattern {
$origins
};
Unattended-Upgrade::Automatic-Reboot "$( (( AUTO_REBOOT == 1 )) && echo true || echo false)";
Unattended-Upgrade::Automatic-Reboot-Time "$REBOOT_TIME";
Unattended-Upgrade::Remove-Unused-Kernel-Packages "true";
EOF
}

# --- Automatic updates of Fedora and RHEL (1.41): dnf-automatic, or its version for dnf5. Its file belongs to the package (dnf 4) or is ours
# (dnf 5): only the keys below are changed, in [commands]; the file as it was is kept in STATE_DIR, --rollback puts it back.
dnf_auto_wanted() {
    echo "upgrade_type security"
    echo "download_updates yes"
    echo "apply_updates yes"
    if (( AUTO_REBOOT == 1 )); then
        echo "reboot when-needed"
        echo "reboot_command shutdown -r $REBOOT_TIME"
    else echo "reboot never"; fi
}
dnf_auto_value() {   # dnf_auto_value KEY: its value in [commands]
    awk -v key="$1" '/^[[:space:]]*\[/ { inside = ($0 ~ /^[[:space:]]*\[commands\]/); next }
        inside && $0 ~ "^[[:space:]]*" key "[[:space:]]*=" { sub(/^[^=]*=[[:space:]]*/, ""); sub(/[[:space:]]+$/, ""); value = $0 } END { print value }' "$DNF_CONF" 2>/dev/null || true
}
dnf_auto_ok() {
    local key value now
    while read -r key value; do
        now="$(dnf_auto_value "$key")"
        case "${now,,}" in true|1|on) now=yes ;; false|0|off) now=no ;; esac
        if [[ "$key" == reboot && -z "$now" ]]; then now=never; fi
        [[ "$now" == "$value" ]] || return 1
    done < <(dnf_auto_wanted)
}
dnf_auto_timer() {   # the timer that this system has
    local unit
    for unit in dnf5-automatic.timer dnf-automatic.timer; do
        if systemctl cat "$unit" >/dev/null 2>&1; then echo "$unit"; return 0; fi
    done
    return 1
}
dnf_auto_write() {
    local tmp key value
    mkdir -p "$STATE_DIR" "$(dirname "$DNF_CONF")"
    if [[ ! -e "$STATE_DIR/dnf-automatic.before" && ! -e "$STATE_DIR/dnf-automatic.absent" ]]; then
        if [[ -f "$DNF_CONF" ]]; then cp -p -- "$DNF_CONF" "$STATE_DIR/dnf-automatic.before"; else : > "$STATE_DIR/dnf-automatic.absent"; fi
    fi
    tmp="$(mktemp "$(dirname "$DNF_CONF")/.automatic.conf.XXXXXX")"
    if [[ -f "$DNF_CONF" ]]; then cat -- "$DNF_CONF" > "$tmp"; fi
    grep -Eq '^[[:space:]]*\[commands\]' "$tmp" || printf '%s\n' "[commands]" >> "$tmp"
    while read -r key value; do
        # the first line of the key in [commands] takes the value, its other lines go away; no line: added under the section
        awk -v key="$key" -v value="$value" '
            /^[[:space:]]*\[/ { inside = ($0 ~ /^[[:space:]]*\[commands\]/); print; if (inside && !done) { print key " = " value; done = 1 } next }
            inside && $0 ~ "^[[:space:]]*" key "[[:space:]]*=" { next } { print }' "$tmp" > "$tmp.new" && cat "$tmp.new" > "$tmp"
    done < <(dnf_auto_wanted)
    rm -f -- "$tmp.new"
    chmod 644 "$tmp"; mv -f -- "$tmp" "$DNF_CONF"
    if have restorecon; then restorecon "$DNF_CONF" >/dev/null 2>&1 || true; fi
}
dnf_auto_check() {
    local timer
    title "1. dnf-automatic ($(t "correctifs de sécurité" "security updates"))"
    if (( DO_UU == 0 )); then skip "$(t "désactivé (UNATTENDED_UPGRADES=no)" "disabled (UNATTENDED_UPGRADES=no)")"; return 0; fi
    if ! pkg_installed unattended-upgrades; then fail "$(t "paquet absent :" "package missing:") $(rpm_name unattended-upgrades) : system-hardening.sh --update"; reboot_check; return 0; fi
    pass "$(t "paquet installé :" "package installed:") $(rpm_name unattended-upgrades)"
    if dnf_auto_ok; then pass "$(t "configuration : sécurité seulement, redémarrage automatique" "configuration: security only, automatic reboot") $(onoff "$AUTO_REBOOT") ($DNF_CONF)"
    else fail "$(t "configuration différente de celle attendue :" "configuration differs from the expected one:") $DNF_CONF : system-hardening.sh --update"; fi
    if have systemctl && systemd_running; then
        if timer="$(dnf_auto_timer)" && systemctl is-enabled "$timer" >/dev/null 2>&1; then pass "$(t "minuteur actif :" "timer enabled:") $timer"
        else warn "$(t "minuteur inactif : les mises à jour ne passent pas" "timer not enabled: updates do not run") : system-hardening.sh --update"; fi
    fi
    reboot_check
}
dnf_auto_apply() {
    local timer
    title "1. dnf-automatic"
    if (( DO_UU == 0 )); then skip "$(t "désactivé (UNATTENDED_UPGRADES=no)" "disabled (UNATTENDED_UPGRADES=no)")"; return 0; fi
    pkg_install unattended-upgrades || return 0
    if dnf_auto_ok; then pass "$(t "configuration déjà à jour :" "configuration already up to date:") $DNF_CONF"
    else
        dnf_auto_write
        if dnf_auto_ok; then pass "$(t "configuration écrite :" "configuration written:") $DNF_CONF ($(t "sécurité seulement" "security only"))"
        else fail "$(t "configuration non écrite :" "configuration not written:") $DNF_CONF"; return 0; fi
    fi
    if have systemctl && systemd_running; then
        if timer="$(dnf_auto_timer)" && run systemctl enable --now "$timer" >/dev/null 2>&1; then pass "$(t "minuteur actif :" "timer enabled:") $timer"
        else fail "$(t "impossible d'activer le minuteur de dnf-automatic" "cannot enable the timer of dnf-automatic")"; fi
    fi
    if (( AUTO_REBOOT == 1 )); then
        warn "$(t "redémarrage automatique activé à" "automatic reboot enabled at") $REBOOT_TIME $(t "quand un correctif l'exige (AUTOMATIC_REBOOT=yes)" "when an update needs it (AUTOMATIC_REBOOT=yes)")"
    fi
}
dnf_auto_rollback() {      # true when something was put back
    local timer
    [[ -e "$STATE_DIR/dnf-automatic.before" || -e "$STATE_DIR/dnf-automatic.absent" ]] || return 1
    if timer="$(dnf_auto_timer)"; then run systemctl disable --now "$timer" >/dev/null 2>&1 || true; fi
    if [[ -e "$STATE_DIR/dnf-automatic.before" ]]; then mv -f -- "$STATE_DIR/dnf-automatic.before" "$DNF_CONF"
        if have restorecon; then restorecon "$DNF_CONF" >/dev/null 2>&1 || true; fi
    else rm -f -- "$DNF_CONF" "$STATE_DIR/dnf-automatic.absent"; fi
    pass "$(t "dnf-automatic : configuration d'avant remise, minuteur arrêté" "dnf-automatic: previous configuration restored, timer stopped") ($DNF_CONF)"
}

uu_check() {
    if (( DNF == 1 )); then dnf_auto_check; return 0; fi
    if autre_systeme; then auto_updates_other; return 0; fi
    title "1. unattended-upgrades ($(t "correctifs de sécurité" "security updates"))"
    if (( DO_UU == 0 )); then skip "$(t "désactivé (UNATTENDED_UPGRADES=no)" "disabled (UNATTENDED_UPGRADES=no)")"; return 0; fi
    if pkg_installed unattended-upgrades; then
        pass "$(t "paquet unattended-upgrades installé" "package unattended-upgrades installed")"
    else
        fail "$(t "paquet unattended-upgrades absent" "package unattended-upgrades missing") : system-hardening.sh --update"
    fi
    if [[ -f "$UU_FILE" ]] && [[ "$(cat -- "$UU_FILE")" == "$(uu_content)" ]]; then
        pass "$(t "configuration : sécurité seulement, redémarrage automatique" "configuration: security only, automatic reboot") $(onoff "$AUTO_REBOOT") ($UU_FILE)"
    elif [[ -f "$UU_FILE" ]]; then
        warn "$(t "configuration différente de celle attendue (réglages changés) :" "configuration differs from the expected one (settings changed):") $UU_FILE : system-hardening.sh --update"
    else
        fail "$(t "configuration absente :" "configuration missing:") $UU_FILE : system-hardening.sh --update"
    fi
    if have systemctl && systemd_running; then
        if systemctl is-enabled apt-daily-upgrade.timer >/dev/null 2>&1; then
            pass "$(t "minuteur apt-daily-upgrade.timer actif" "timer apt-daily-upgrade.timer enabled")"
        else
            warn "$(t "minuteur apt-daily-upgrade.timer inactif : les mises à jour ne passent pas" "timer apt-daily-upgrade.timer not enabled: updates do not run") : system-hardening.sh --update"
        fi
    fi
    local last
    if [[ -r "$UU_LOG" ]]; then
        last="$(grep -E '^[0-9]{4}-[0-9]{2}-[0-9]{2} ' "$UU_LOG" 2>/dev/null | tail -n 1 | cut -c1-16 || true)"
        if [[ -n "$last" ]]; then info "$(t "dernier passage :" "last run:") $last"; fi
    fi
    local pending
    pending="$(pending_security)"
    if [[ -n "$pending" && "$pending" != 0 ]]; then
        warn "$pending $(t "correctif(s) de sécurité en attente (appliqués au prochain passage, ou : unattended-upgrade -v)" "security update(s) pending (applied at the next run, or: unattended-upgrade -v)")"
    elif [[ "$pending" == 0 ]]; then
        pass "$(t "aucun correctif de sécurité en attente" "no security update pending")"
    fi
    reboot_check
}

# pending_security: number of security updates that apt would install now (simulation, no root needed); empty if unknown.
pending_security() {
    have apt-get || return 0
    local out
    out="$(LC_ALL=C apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null)" || return 0
    printf '%s\n' "$out" | grep -E '^Inst ' | grep -ciE 'security' || true
}

# reboot_pending: reason text when a reboot is needed (reboot-required file, or a newer kernel installed than the one running).
reboot_pending() {
    if [[ -f "$REBOOT_FILE" ]]; then
        local pkgs=""
        [[ -r "$REBOOT_FILE.pkgs" ]] && pkgs="$(sort -u "$REBOOT_FILE.pkgs" | tr '\n' ' ' | sed 's/ *$//')"
        echo "$REBOOT_FILE${pkgs:+ ($pkgs)}"
        return 0
    fi
    in_container && return 0                                  # no kernel of its own
    local running newest
    running="$(uname -r)"
    [[ -d "$MODULES_DIR" ]] || return 0
    newest="$(find "$MODULES_DIR" -mindepth 1 -maxdepth 1 -type d -printf '%f\n' 2>/dev/null | sort -V | tail -n 1 || true)"
    if [[ -n "$newest" && "$newest" != "$running" ]] && [[ "$(printf '%s\n%s\n' "$running" "$newest" | sort -V | tail -n 1)" == "$newest" ]]; then
        echo "$(t "noyau" "kernel") $newest $(t "installé, " "installed, ")$running $(t "en marche" "running")"
    fi
    return 0
}

reboot_check() {
    local why
    why="$(reboot_pending)"
    if [[ -n "$why" ]]; then
        warn "$(t "redémarrage en attente :" "reboot pending:") $why : $(t "à faire au moment qui convient (le service est coupé pendant le redémarrage)" "to do at a convenient time (the service stops during the reboot)")"
    elif in_container; then
        info "$(t "conteneur : le noyau est celui de" "container: the kernel belongs to") $(host_word) ($(t "son redémarrage se gère sur l'hôte" "its reboot is handled on the host"))"
    else
        pass "$(t "aucun redémarrage en attente" "no reboot pending")"
    fi
}

uu_apply() {
    if (( DNF == 1 )); then dnf_auto_apply; return 0; fi
    title "1. unattended-upgrades"
    if (( DO_UU == 0 )); then skip "$(t "désactivé (UNATTENDED_UPGRADES=no)" "disabled (UNATTENDED_UPGRADES=no)")"; return 0; fi
    pkg_install unattended-upgrades || return 0
    if write_if_changed "$UU_FILE" "$(uu_content)" 644; then
        pass "$(t "configuration écrite :" "configuration written:") $UU_FILE ($(t "sécurité seulement" "security only"))"
    else
        pass "$(t "configuration déjà à jour :" "configuration already up to date:") $UU_FILE"
    fi
    if have systemctl && systemd_running; then
        run systemctl enable --now apt-daily.timer apt-daily-upgrade.timer >/dev/null 2>&1 || warn "$(t "impossible d'activer les minuteurs apt-daily" "cannot enable the apt-daily timers")"
    fi
    if (( AUTO_REBOOT == 1 )); then
        warn "$(t "redémarrage automatique activé à" "automatic reboot enabled at") $REBOOT_TIME $(t "quand un correctif l'exige (AUTOMATIC_REBOOT=yes)" "when an update needs it (AUTOMATIC_REBOOT=yes)")"
    fi
    if [[ "$MACHINE" == proxmox ]]; then
        info "$(t "Proxmox : seuls les correctifs de sécurité de Debian passent ; les paquets de Proxmox se mettent à jour à la main (apt full-upgrade)" \
            "Proxmox: only the Debian security updates are applied; the Proxmox packages are updated by hand (apt full-upgrade)")"
    fi
}

# ------------------------------------------------------------------------------------------------------------------------
# 2. auditd: rules tagged rlq-*
# ------------------------------------------------------------------------------------------------------------------------
# watch PATH KEY: one watch rule when the path exists (a missing file makes augenrules refuse the whole set).
watch() {
    if [[ -e "$1" ]]; then printf -- '-w %s -p wa -k %s\n' "$1" "$2"; fi
}

# container_roots: root folders of the running LXC containers, seen from the Proxmox host.
container_roots() {
    local d
    [[ -d "$LXC_DIR" ]] || return 0
    for d in "$LXC_DIR"/*/rootfs; do
        [[ -d "$d/etc" ]] && printf '%s\n' "$d"
    done
    return 0
}

# audit_noise_rule (1.23): on a Proxmox host, pve-firewall runs ebtables-restore every ten seconds or so: 77 % of the audit log of proxmox1, which kept 5
# days only (2026-12-22). Its events are left out, except those of a logged-in person (auid set). The real program must be one of ebtables: when the
# name leads to xtables-nft-multi, shared with iptables, nothing is left out, because the changes of iptables would disappear too.
audit_noise_rule() {
    local real
    [[ "$MACHINE" == proxmox && -e "$EBTABLES_RESTORE" ]] || return 0
    real="$(readlink -f -- "$EBTABLES_RESTORE" 2>/dev/null || true)"
    [[ -x "$real" && "${real##*/}" == ebtables* ]] || return 0
    echo "-a always,exclude -F exe=$real -F auid=unset"
}

audit_content() {
    local h sudo_bin root noise
    echo "## Written by system-hardening.sh (rlq-admin-tools) - do not edit: system-hardening.sh --update regenerates it."
    echo "## Keys: ausearch -k rlq-sudo (or rlq-ssh-keys, rlq-cron, rlq-identity...) -i"
    echo "## sudo: configuration and runs by real users"
    watch /etc/sudoers rlq-sudo
    watch /etc/sudoers.d rlq-sudo
    for sudo_bin in /usr/bin/sudo /bin/sudo; do
        if [[ -e "$sudo_bin" && ! -L "$sudo_bin" ]]; then
            echo "-a always,exit -F path=$sudo_bin -F perm=x -F auid>=1000 -F auid!=unset -k rlq-sudo-exec"
            break
        fi
    done
    echo "## SSH: authorized keys of root and of each user, server configuration"
    watch "$ROOT_HOME/.ssh" rlq-ssh-keys
    for h in "$HOME_ROOT"/*/.ssh; do watch "$h" rlq-ssh-keys; done
    watch /etc/ssh/sshd_config rlq-sshd
    watch /etc/ssh/sshd_config.d rlq-sshd
    echo "## Scheduled tasks"
    watch /etc/crontab rlq-cron
    for h in /etc/cron.d /etc/cron.hourly /etc/cron.daily /etc/cron.weekly /etc/cron.monthly /var/spool/cron; do watch "$h" rlq-cron; done
    echo "## Accounts, authentication, preloaded libraries, services, package sources"
    for h in /etc/passwd /etc/shadow /etc/group /etc/gshadow; do watch "$h" rlq-identity; done
    watch /etc/pam.d rlq-pam
    watch /etc/ld.so.preload rlq-preload
    watch /etc/systemd/system rlq-systemd
    watch /etc/apt/sources.list rlq-apt
    watch /etc/apt/sources.list.d rlq-apt
    if (( DNF == 1 )); then watch /etc/dnf rlq-apt; watch /etc/yum.repos.d rlq-apt; fi
    if [[ "$MACHINE" == proxmox ]] && (( WATCH_CONTAINERS == 1 )); then
        echo "## Running LXC containers, seen from the host (rules regenerated by --update: rerun it after a container is restarted)"
        while IFS= read -r root; do
            [[ -n "$root" ]] || continue
            watch "$root/etc/sudoers" rlq-sudo
            watch "$root/etc/sudoers.d" rlq-sudo
            watch "$root/root/.ssh" rlq-ssh-keys
            for h in "$root"/home/*/.ssh; do watch "$h" rlq-ssh-keys; done
            watch "$root/etc/crontab" rlq-cron
            watch "$root/etc/cron.d" rlq-cron
            watch "$root/var/spool/cron" rlq-cron
            watch "$root/etc/passwd" rlq-identity
            watch "$root/etc/shadow" rlq-identity
            watch "$root/etc/ssh/sshd_config" rlq-sshd
        done < <(container_roots)
    fi
    noise="$(audit_noise_rule)"
    if [[ -n "$noise" ]]; then
        # last line on purpose: auditctl stops at the first rule that it refuses, and every rule above is then loaded already
        echo "## Noise of pve-firewall (ebtables-restore without a login)"
        echo "$noise"
    fi
}

audit_check() {
    title "2. auditd ($(t "audit des changements sensibles" "audit of sensitive changes"))"
    if (( DO_AUDIT == 0 )); then skip "$(t "désactivé (AUDITD=no)" "disabled (AUDITD=no)")"; return 0; fi
    if in_container; then
        info "$(t "conteneur : l'audit du noyau appartient à" "container: the kernel audit belongs to") $(host_word). $(t "Lancer system-hardening.sh --update sur l'hôte : ses règles surveillent aussi les fichiers sensibles des conteneurs LXC en marche." \
            "Run system-hardening.sh --update on the host: its rules also watch the sensitive files of the running LXC containers.")"
        return 0
    fi
    if pkg_installed auditd; then pass "$(t "paquet auditd installé" "package auditd installed")"
    elif autre_systeme; then fail "$(t "auditd absent" "auditd missing")$(install_hint auditd)"; return 0
    else fail "$(t "paquet auditd absent" "package auditd missing") : system-hardening.sh --update"; return 0; fi
    if have systemctl && systemd_running; then
        if systemctl is-active auditd >/dev/null 2>&1; then pass "$(t "service auditd actif" "service auditd active")"
        else fail "$(t "service auditd arrêté" "service auditd stopped") : systemctl enable --now auditd"; fi
    fi
    if autre_systeme; then info "$(t "règles d'audit de la suite : Debian, Ubuntu et Proxmox seulement" "audit rules of the suite: Debian, Ubuntu and Proxmox only")"; return 0; fi
    if [[ -f "$AUDIT_FILE" ]] && [[ "$(cat -- "$AUDIT_FILE")" == "$(audit_content)" ]]; then
        pass "$(t "règles rlq-* à jour :" "rlq-* rules up to date:") $AUDIT_FILE ($(grep -c '^-' "$AUDIT_FILE" || true) $(t "règles" "rules"))"
    elif [[ -f "$AUDIT_FILE" ]]; then
        warn "$(t "règles à régénérer (un fichier, un compte ou un conteneur a changé) :" "rules to regenerate (a file, an account or a container changed):") system-hardening.sh --update"
    else
        fail "$(t "règles absentes :" "rules missing:") $AUDIT_FILE : system-hardening.sh --update"
    fi
    if audit_tasks_off && [[ ! -f "$AUDIT_TASKS_FILE" ]]; then fail "$(t "audit désactivé par la distribution (règle task,never)" "audit turned off by the distribution (rule task,never)") : system-hardening.sh --update"; fi
    if ! is_root; then
        warn "$(t "règles chargées non vérifiées : il faut root (auditctl -l)" "loaded rules not checked: root is needed (auditctl -l)")"
        return 0
    fi
    local loaded
    loaded="$(auditctl -l 2>/dev/null | grep -cE '(-k |key=)rlq-' || true)"        # "-w PATH -p wa -k KEY" and "-a ... -F key=KEY"
    if [[ "${loaded:-0}" -gt 0 ]]; then pass "$loaded $(t "règles rlq-* chargées dans le noyau" "rlq-* rules loaded in the kernel")"
    else warn "$(t "aucune règle rlq-* chargée dans le noyau" "no rlq-* rule loaded in the kernel") : augenrules --load"; fi
    if [[ -n "$(audit_noise_rule)" ]]; then
        if auditctl -l 2>/dev/null | grep_q -E 'exclude.*exe=[^ ]*ebtables'; then pass "$(t "événements d'ebtables-restore (pve-firewall) écartés du journal d'audit" "events of ebtables-restore (pve-firewall) left out of the audit log")"
        else warn "$(t "événements d'ebtables-restore non écartés : ils remplissent le journal d'audit" "events of ebtables-restore not left out: they fill the audit log") : system-hardening.sh --update"; fi
    fi
    local counts
    counts="$(audit_counts)"
    if [[ -n "$counts" ]]; then info "$(t "événements des dernières 24 h :" "events of the last 24 h:") $counts"; fi
}

# audit_counts [KEYS]: "key N, key N" for the keys that have events since yesterday (ausearch).
audit_counts() {
    local keys="${1:-$AUDIT_KEYS}" k n res=""
    have ausearch || return 0
    for k in $keys; do
        n="$(ausearch -k "$k" --start yesterday 2>/dev/null | grep -c '^----' || true)"
        if [[ "${n:-0}" -gt 0 ]]; then res+="${res:+, }$k $n"; fi
    done
    printf '%s' "$res"
}

# audit_tasks_off (1.41): Fedora ships the rule "-a task,never", which keeps the kernel from auditing anything. Our file of the end removes it.
audit_tasks_off() { (( DNF == 1 )) && grep -Eqs '^[[:space:]]*-[aA][[:space:]]+(task,never|never,task)([[:space:]]|$)' "$AUDIT_RULES_DIR"/*.rules; }
audit_tasks_content() { printf '%s' "## Written by system-hardening.sh (rlq-admin-tools): removes the rule task,never of the distribution, which turns the audit off.
-d task,never"; }

audit_apply() {
    title "2. auditd"
    if (( DO_AUDIT == 0 )); then skip "$(t "désactivé (AUDITD=no)" "disabled (AUDITD=no)")"; return 0; fi
    if in_container; then
        skip "$(t "conteneur : l'audit se fait sur" "container: the audit is done on") $(host_word) (system-hardening.sh --update $(t "sur l'hôte" "on the host"))"
        return 0
    fi
    pkg_install auditd || return 0
    if write_if_changed "$AUDIT_FILE" "$(audit_content)" 640; then
        pass "$(t "règles écrites :" "rules written:") $AUDIT_FILE"
    else
        pass "$(t "règles déjà à jour :" "rules already up to date:") $AUDIT_FILE"
    fi
    if (( DNF == 1 )) && ! have augenrules; then run dnf install -y audit-rules >/dev/null 2>&1 || true; fi       # its own package in audit 4
    if audit_tasks_off; then
        if write_if_changed "$AUDIT_TASKS_FILE" "$(audit_tasks_content)" 640; then
            warn "$(t "l'audit était désactivé par la distribution (règle task,never) : réactivé ; redémarrer pour couvrir les programmes déjà en marche" \
                "the audit was turned off by the distribution (rule task,never): turned on; restart to cover the programs already running")"
        fi
    elif [[ -f "$AUDIT_TASKS_FILE" ]]; then rm -f -- "$AUDIT_TASKS_FILE"; fi           # nothing to remove: auditctl would stop on it
    if have systemctl && systemd_running; then
        run systemctl enable --now auditd >/dev/null 2>&1 || warn "$(t "impossible de démarrer auditd" "cannot start auditd")"
    fi
    if have augenrules; then
        if run augenrules --load >/dev/null 2>&1; then
            pass "$(t "règles chargées (augenrules --load)" "rules loaded (augenrules --load)")"
        else
            fail "$(t "augenrules --load a refusé les règles : voir augenrules --check et" "augenrules --load refused the rules: see augenrules --check and") $AUDIT_FILE"
        fi
    fi
    if [[ "$MACHINE" == proxmox ]] && (( WATCH_CONTAINERS == 1 )); then
        info "$(t "les fichiers des conteneurs en marche sont surveillés depuis l'hôte ; après le redémarrage d'un conteneur, relancer --update" \
            "the files of the running containers are watched from the host; after a container restarts, rerun --update")"
    fi
}

# ------------------------------------------------------------------------------------------------------------------------
# 3. AIDE: file integrity
# ------------------------------------------------------------------------------------------------------------------------
# odoo_data_dirs: data_dir of the Odoo configurations found (filestore and sessions: they change all the time).
odoo_data_dirs() {
    local f
    # shellcheck disable=SC2086  # the candidates are patterns, expanded here on purpose
    for f in $ODOO_CONF_CANDIDATES; do
        [[ -r "$f" ]] || continue
        sed -nE 's/^[[:space:]]*data_dir[[:space:]]*=[[:space:]]*([^[:space:]#]+).*/\1/p' "$f" 2>/dev/null || true
    done | sort -u
}

aide_escape() { printf '%s' "$1" | sed -e 's/[.[\]()*+?{}|^$\\]/\\&/g'; }

aide_content() {
    local p
    echo "# Written by system-hardening.sh (rlq-admin-tools) - do not edit: AIDE_EXCLUDE in /etc/default/system-hardening.conf, then --update."
    echo "# Folders that change all the time: checking them would hide the real changes among thousands of alerts."
    for p in /var/log /var/cache /var/tmp /tmp /var/spool /var/backups /var/lib/apt /var/lib/dpkg /var/lib/systemd /var/lib/postgresql \
             /var/lib/docker /var/lib/containerd /var/bigbluebutton /var/lib/aide /var/lib/fail2ban /var/lib/crowdsec /var/lib/app-log-live /var/lib/web-monitor \
             /var/lib/lxc /var/lib/vz /var/lib/ceph /var/lib/rrdcached /var/lib/pve-cluster /etc/pve /rpool /mnt/pve /run /proc /sys /dev; do
        printf '!%s\n' "$(aide_escape "$p")"
    done
    if (( DNF == 1 )); then
        for p in /var/lib/dnf /var/lib/rpm /var/lib/selinux /var/lib/PackageKit /usr/lib/sysimage/rpm /usr/lib/sysimage/libdnf5; do printf '!%s\n' "$(aide_escape "$p")"; done
    fi
    echo '!/home/[^/]+/\.local/share/Odoo'
    echo '!/opt/odoo/\.local/share/Odoo'
    echo '!/home/[^/]+/\.cache'
    # 1.3: the object stores of git (.git/objects, and the bare mirrors project.git/objects of repo) under the Odoo sources: packs of several GB read
    # again every night (2026-11-20, 105 and 104: 7.9, 4.2, 3.8 GB...), while the checked-out files, .git/config and .git/hooks stay watched
    echo '!/opt/.*\.git/objects'
    echo '!/home/[^/]+/.*\.git/objects'
    while IFS= read -r p; do
        [[ -n "$p" ]] && printf '!%s\n' "$(aide_escape "$p")"
    done < <(odoo_data_dirs)
    for p in $AIDE_EXTRA; do
        printf '!%s\n' "$(aide_escape "$p")"
    done
}

aide_config_file() {
    if [[ -f "$AIDE_DB_DIR/aide.conf.autogenerated" ]]; then echo "$AIDE_DB_DIR/aide.conf.autogenerated"; else echo "$AIDE_MAIN_CONF"; fi
}

# 1.41, Fedora and RHEL: no folder of extracts on every version, so the exclusions are a block at the end of aide.conf; a timer of ours runs the
# daily check (--update: AIDE then writes the next baseline too, used by --integrity-refresh when packages were updated).
readonly AIDE_MARK="rlq-admin-tools exclusions"
aide_block() { awk -v mark="$AIDE_MARK" '$0 == "# BEGIN " mark { inside = 1; next } $0 == "# END " mark { inside = 0 } inside' "$AIDE_MAIN_CONF" 2>/dev/null || true; }
aide_block_write() {        # aide_block_write CONTENT: true when the file was changed; empty content: the block is removed
    local tmp
    [[ -f "$AIDE_MAIN_CONF" ]] || return 1
    if [[ "$(aide_block)" == "$1" ]]; then return 1; fi
    tmp="$(mktemp "$(dirname "$AIDE_MAIN_CONF")/.aide.conf.XXXXXX")"
    {
        awk -v mark="$AIDE_MARK" '$0 == "# BEGIN " mark { inside = 1 } !inside { print } $0 == "# END " mark { inside = 0 }' "$AIDE_MAIN_CONF"
        if [[ -n "$1" ]]; then printf '%s\n' "# BEGIN $AIDE_MARK" "$1" "# END $AIDE_MARK"; fi
    } > "$tmp"
    chmod --reference="$AIDE_MAIN_CONF" "$tmp"
    mv -f -- "$tmp" "$AIDE_MAIN_CONF"
    if have restorecon; then restorecon "$AIDE_MAIN_CONF" >/dev/null 2>&1 || true; fi
}
# aide_exclusions_state: ok, old or missing. aide_exclusions_write: true when they were changed. AIDE_WHERE: the file that holds them.
aide_exclusions_state() {
    local now=""
    if (( DNF == 1 )); then AIDE_WHERE="$AIDE_MAIN_CONF"; now="$(aide_block)"
    else AIDE_WHERE="$AIDE_FILE"; if [[ -f "$AIDE_FILE" ]]; then now="$(cat -- "$AIDE_FILE")"; fi; fi
    if [[ -z "$now" ]]; then AIDE_STATE=missing; elif [[ "$now" == "$(aide_content)" ]]; then AIDE_STATE=ok; else AIDE_STATE=old; fi
}
aide_exclusions_write() { if (( DNF == 1 )); then aide_block_write "$(aide_content)"; else write_if_changed "$AIDE_FILE" "$(aide_content)" 644; fi; }
rpm_aide_service_content() {
    cat <<EOF
# Written by system-hardening.sh (rlq-admin-tools): daily check of AIDE, then its sorted report. The previous report is kept as aide.log.0.
[Unit]
Description=Daily check of AIDE (system-hardening.sh)

[Service]
Type=oneshot
Nice=19
IOSchedulingClass=idle
Environment=NO_COLOR=1
ExecStartPre=-/usr/bin/mv -f $AIDE_LOG $AIDE_LOG.0
ExecStart=-$(command -v aide || echo /usr/sbin/aide) --update -c $AIDE_MAIN_CONF
ExecStart=/usr/bin/bash $SCRIPT_DIR/$SCRIPT_FILE --integrity-refresh
EOF
}
rpm_aide_timer_content() {
    cat <<EOF
# Written by system-hardening.sh (rlq-admin-tools)
[Unit]
Description=Daily check of AIDE (system-hardening.sh)

[Timer]
OnCalendar=*-*-* 04:15:00
RandomizedDelaySec=30m
Persistent=true

[Install]
WantedBy=timers.target
EOF
}
rpm_aide_units_ok() {
    [[ -f "$RPM_AIDE_SERVICE" && -f "$RPM_AIDE_TIMER" ]] && [[ "$(cat -- "$RPM_AIDE_SERVICE")" == "$(rpm_aide_service_content)" && "$(cat -- "$RPM_AIDE_TIMER")" == "$(rpm_aide_timer_content)" ]]
}

aide_daily_enabled() {
    if (( DNF == 1 )); then [[ -f "$RPM_AIDE_TIMER" ]] && have systemctl && systemctl is-enabled rlq-aide-check.timer >/dev/null 2>&1; return; fi
    if have systemctl && systemd_running && systemctl is-enabled dailyaidecheck.timer >/dev/null 2>&1; then return 0; fi
    [[ -x "$AIDE_CRON" ]]
}

# aide_last_result: "date|ok" or "date|differences|summary" from the log of the last daily check; empty if none.
aide_last_result() {
    [[ -r "$AIDE_LOG" ]] || return 0
    local when summary
    when="$(date -r "$AIDE_LOG" '+%Y-%m-%d %H:%M' 2>/dev/null || echo '?')"
    if grep -qE 'found differences' "$AIDE_LOG" 2>/dev/null; then
        # 1.19: the report repeats the labels (summary, then detail) and the detail lines have no number: only the first numbered line of each label counts
        summary="$(awk '/^[[:space:]]*(Added|Removed|Changed) entries:[[:space:]]*[0-9]+/ { lab = $1 " " $2; if (!(lab in val)) { val[lab] = $3; order[++n] = lab } }
            END { for (i = 1; i <= n; i++) printf "%s%s %s", (i > 1 ? ", " : ""), order[i], val[order[i]] }' "$AIDE_LOG" 2>/dev/null || true)"
        echo "$when|differences|$summary"
    elif grep -qE 'Looks okay|NO differences' "$AIDE_LOG" 2>/dev/null; then
        echo "$when|ok"
    fi
    return 0
}

# 1.19: where the changes are. aide_chemins: the paths listed in the AIDE log (one per line, unique). aide_sensibles: those under the system
# directories (a change there is a real alert: binaries, configuration, root). aide_repartition: the five directories with the most changes
# (/var/log, /var/lib... for the noise, two levels under /var, /opt and /srv). The detailed lines look like "f   > ....: /path".
AIDE_SENSIBLES_RE='^/(etc|usr|bin|sbin|boot|lib|lib64|root)(/|$)'
aide_chemins() {
    [[ -r "$AIDE_LOG" ]] || return 0
    awk '/^[fdlpsbc]/ && /: \// { p = $0; sub(/.*: /, "", p); print p }' "$AIDE_LOG" | sort -u
}
aide_sensibles() { aide_chemins | grep -E "$AIDE_SENSIBLES_RE" || true; }
aide_repartition() {
    aide_chemins | awk -F/ 'NF > 1 { d = "/" $2; if ($3 != "" && ($2 == "var" || $2 == "opt" || $2 == "srv")) d = d "/" $3; c[d]++ }
        END { for (k in c) printf "%d\t%s\n", c[k], k }' | sort -rn -k1,1 | head -n 5 \
        | awk -F'\t' '{ printf "%s%s (%s)", (NR > 1 ? ", " : ""), $2, $1 }'
}

# ------------------------------------------------------------------------------------------------------------------------
# ------------------------------------------------------------------------------------------------------------------------
# 1.30: the report of AIDE lists every day all that changed since the baseline. apps/_integrity_report.py keeps what is new and sets apart
# what a package update explains. After an update of packages, the baseline is renewed with the database that the daily check just
# wrote (aide.db.new): nothing is read again, and nothing is accepted that the report kept just before does not list.
# ------------------------------------------------------------------------------------------------------------------------
aide_db() { local f; for f in "$AIDE_DB_DIR/aide.db" "$AIDE_DB_DIR/aide.db.gz"; do if [[ -f "$f" ]]; then printf '%s' "$f"; return 0; fi; done; return 1; }

# aide_baseline_date: local time of the baseline. The date kept with it (start of the check that wrote it) when this file is still the
# one put in place by aide_renew, otherwise the date of the file.
aide_baseline_date() {
    local db date="" size=""
    db="$(aide_db)" || return 0
    if [[ -r "$AIDE_STAMP" ]]; then IFS='|' read -r date size < "$AIDE_STAMP" || true; fi
    if [[ -n "$date" && "$size" == "$(stat -c '%Y %s' "$db")" ]]; then printf '%s' "$date"; else date -r "$db" '+%Y-%m-%d %H:%M:%S'; fi
}

# aide_tool ACTION [OPTION]...: apps/_integrity_report.py on the last report.
aide_tool() {
    local action="$1" rpm=""; shift
    if (( DNF == 1 )); then rpm="--rpm"; fi
    python3 -I "$SCRIPT_DIR/apps/_integrity_report.py" "$action" --log "$AIDE_LOG" --baseline "$(aide_baseline_date)" --dpkg "$DPKG_DIR" --dpkg-logs "$DPKG_LOGS" --lang "$UI_LANG" ${rpm:+"$rpm"} "$@"
}

# aide_kept: true when the report kept by --integrity-refresh is the one of the last check.
aide_kept() {
    local start
    [[ -r "$AIDE_REPORT" ]] || return 1
    start="$(sed -nE 's/^Start timestamp: ([0-9-]{10}) ([0-9:]{8}).*/\1T\2/p;/^Summary:/q' "$AIDE_LOG" 2>/dev/null | head -n 1 || true)"
    [[ -n "$start" ]] && head -n 1 "$AIDE_REPORT" | grep_q -F "# check=$start "
}

# aide_report: --integrity-report. The report kept after the last check, or the same work now (read-only).
aide_report() {
    if [[ ! -r "$AIDE_LOG" ]]; then fail "$(t "rapport d'AIDE absent ou illisible (root ?) :" "report of AIDE missing or unreadable (root?):") $AIDE_LOG"; return 0; fi
    if aide_kept; then cat -- "$AIDE_REPORT"; return 0; fi
    if ! aide_tool report; then fail "$(t "rapport d'AIDE non analysé" "report of AIDE not analysed")"; fi
}

# aide_renew NEW START: NEW becomes the baseline, the old one is kept as .previous; START is the start of the check that wrote it.
aide_renew() {
    local target old
    target="$AIDE_DB_DIR/aide.db${1##*aide.db.new}"
    if old="$(aide_db)"; then mv -f -- "$old" "$old.previous"; fi
    mv -f -- "$1" "$target"
    if [[ -n "$2" ]]; then printf '%s|%s\n' "$2" "$(stat -c '%Y %s' "$target")" > "$AIDE_STAMP"; fi
}

# aide_refresh: --integrity-refresh, run after the daily check.
aide_refresh() {
    local start updates new="" f
    title "AIDE : $(t "rapport du jour et base de référence" "report of the day and baseline")"
    if ! is_root; then fail "$(t "il faut root" "root is needed")"; return 0; fi
    if [[ ! -r "$AIDE_LOG" ]] || ! aide_db >/dev/null; then info "$(t "aucun rapport ou aucune base de référence d'AIDE" "no report or no baseline of AIDE")"; return 0; fi
    if ! have python3; then fail "$(t "python3 introuvable : rapport d'AIDE non analysé" "python3 not found: report of AIDE not analysed")"; return 0; fi
    if aide_kept; then info "$(t "rapport déjà traité" "report already processed") : $AIDE_REPORT"; return 0; fi
    start="$(aide_tool start)" || start=""
    if [[ -z "$start" ]]; then fail "$(t "contrôle d'AIDE incomplet : rien n'est changé" "check of AIDE not complete: nothing is changed") ($AIDE_LOG)"; return 0; fi
    mkdir -p "$STATE_DIR"
    updates="$(aide_tool updates)" || updates=0
    if (( updates > 0 && AIDE_REBASE == 1 )); then
        for f in "$AIDE_DB_DIR/aide.db.new" "$AIDE_DB_DIR/aide.db.new.gz"; do
            # written by this check only: an older file would bring back older sums
            if [[ -s "$f" ]] && (( $(stat -c %Y "$f") >= $(date -d "$start" +%s) )); then new="$f"; fi
        done
        if [[ -z "$new" ]]; then
            fail "$(t "AIDE n'a pas écrit de nouvelle base pendant ce contrôle : COMMAND=update dans /etc/default/aide" "AIDE wrote no new database during this check: COMMAND=update in /etc/default/aide")"
            return 0
        fi
    fi
    if ! ( umask 077; aide_tool report > "$AIDE_REPORT.part" ); then
        rm -f -- "$AIDE_REPORT.part"; fail "$(t "rapport d'AIDE non analysé : la référence n'est pas changée" "report of AIDE not analysed: the baseline is not changed")"; return 0
    fi
    if (( updates == 0 )); then
        mv -f -- "$AIDE_REPORT.part" "$AIDE_REPORT"
        pass "$(t "aucun paquet mis à jour depuis la référence : elle est gardée" "no package updated since the baseline: it is kept")"
    elif (( AIDE_REBASE == 0 )); then
        mv -f -- "$AIDE_REPORT.part" "$AIDE_REPORT"
        info "$updates $(t "paquets mis à jour, référence gardée (AIDE_REBASE_AFTER_UPDATE=no)" "packages updated, baseline kept (AIDE_REBASE_AFTER_UPDATE=no)")"
    else
        # the complete list of what is accepted, before accepting it
        if ! ( umask 077; aide_tool report --all --limit 0 > "$STATE_DIR/aide-accepted-${start//[ :]/-}.txt" ); then
            rm -f -- "$AIDE_REPORT.part"; fail "$(t "liste des changements non écrite : la référence n'est pas changée" "list of the changes not written: the baseline is not changed")"; return 0
        fi
        aide_renew "$new" "$start"
        printf '\n== %s\n' "$(t "Référence renouvelée après ce contrôle ($updates paquets mis à jour). Liste complète :" "Baseline renewed after this check ($updates packages updated). Complete list:") $STATE_DIR/aide-accepted-${start//[ :]/-}.txt" >> "$AIDE_REPORT.part"
        mv -f -- "$AIDE_REPORT.part" "$AIDE_REPORT"
        find "$STATE_DIR" -maxdepth 1 -type f -name 'aide-accepted-*.txt' -mtime +180 -delete 2>/dev/null || true
        pass "$(t "référence renouvelée :" "baseline renewed:") $updates $(t "paquets mis à jour" "packages updated")"
    fi
    aide_kept_line
}

# aide_kept_line: the result of the kept report, in one line.
aide_kept_line() {
    local n
    n="$(sed -nE '1s/.* to_check=([0-9]+).*/\1/p' "$AIDE_REPORT")"
    if (( ${n:-0} > 0 )); then warn "AIDE : $n $(t "fichiers système à vérifier, qu'aucune mise à jour n'explique :" "system files to check, that no update explains:") system-hardening.sh --integrity-report"
    else pass "AIDE : $(t "aucun nouveau changement inexpliqué dans les dossiers système" "no new unexplained change in the system folders")"; fi
}

aide_dropin_content() { printf '# Written by system-hardening.sh (rlq-admin-tools): report of the day, and a new baseline after an update of packages.\n[Service]\nExecStartPost=+%s --integrity-refresh\n' "$SCRIPT_DIR/$SCRIPT_FILE"; }
aide_cron_content() { printf '#!/bin/sh\n# Written by system-hardening.sh (rlq-admin-tools): report of the day, and a new baseline after an update of packages.\nexec %s --integrity-refresh >/dev/null\n' "$SCRIPT_DIR/$SCRIPT_FILE"; }
aide_timer() { have systemctl && systemd_running && systemctl is-enabled dailyaidecheck.timer >/dev/null 2>&1; }

# aide_hook_ok: --integrity-refresh follows the daily check. aide_hook_apply: installs it.
aide_hook_ok() {
    if (( DNF == 1 )); then rpm_aide_units_ok; return; fi
    if aide_timer; then [[ -f "$AIDE_DROPIN" && "$(cat -- "$AIDE_DROPIN")" == "$(aide_dropin_content)" ]]
    else [[ -x "$AIDE_REFRESH_CRON" && "$(cat -- "$AIDE_REFRESH_CRON")" == "$(aide_cron_content)" ]]; fi
}
aide_hook_apply() {
    if (( DNF == 1 )); then
        write_if_changed "$RPM_AIDE_SERVICE" "$(rpm_aide_service_content)" 644 || true
        write_if_changed "$RPM_AIDE_TIMER" "$(rpm_aide_timer_content)" 644 || true
        if have systemctl && systemd_running; then
            run systemctl daemon-reload >/dev/null 2>&1 || true
            if run systemctl enable --now rlq-aide-check.timer >/dev/null 2>&1; then pass "$(t "contrôle quotidien d'AIDE : rlq-aide-check.timer" "daily check of AIDE: rlq-aide-check.timer")"
            else fail "$(t "impossible d'activer rlq-aide-check.timer" "cannot enable rlq-aide-check.timer")"; fi
        fi
        return 0
    fi
    if ! aide_daily_enabled; then warn "$(t "aucune vérification quotidienne d'AIDE : le rapport du jour ne sera pas trié" "no daily check of AIDE: the report of the day will not be sorted")"; return 0; fi
    if aide_timer; then
        mkdir -p "$(dirname "$AIDE_DROPIN")"
        if write_if_changed "$AIDE_DROPIN" "$(aide_dropin_content)" 644; then run systemctl daemon-reload >/dev/null 2>&1 || true; fi
        if [[ -e "$AIDE_REFRESH_CRON" ]]; then rm -f -- "$AIDE_REFRESH_CRON"; fi
    else
        write_if_changed "$AIDE_REFRESH_CRON" "$(aide_cron_content)" 755 || true
    fi
    if aide_hook_ok; then pass "$(t "rapport du jour, et nouvelle référence après une mise à jour de paquets" "report of the day, and new baseline after an update of packages")"
    else fail "$(t "suite du contrôle quotidien non installée" "follow-up of the daily check not installed")"; fi
}

# 1.1: the checksums of AIDE. The distribution sets "Checksums = H": EVERY checksum compiled in (md5, sha1, sha256, sha512, rmd160, tiger, whirlpool,
# gost, stribog, crc32...) is computed for every file, several times the processor time of one, for no real gain: SHA-512 alone is enough to detect a
# changed file. The groups of aide.conf (Full, VarFile...) take the value of Checksums when THEY are defined, so the line must be changed where it is
# (a later definition in aide.conf.d would change nothing). The old line is kept in a comment just above, --rollback puts it back.
# ------------------------------------------------------------------------------------------------------------------------
AIDE_SUMS_MARK="# system-hardening.sh: Checksums changed, the line before was:"
aide_checksums_now() {
    [[ -r "$AIDE_MAIN_CONF" ]] || return 0
    sed -nE 's/^[[:space:]]*Checksums[[:space:]]*=[[:space:]]*([^#]*[^#[:space:]])[[:space:]]*(#.*)?$/\1/p' "$AIDE_MAIN_CONF" | tail -n 1
}

# aide_checksums_set: puts "Checksums = $AIDE_SUMS" in aide.conf (old line in a comment above it); true when the file was changed.
aide_checksums_set() {
    local now tmp
    [[ "$AIDE_SUMS" == keep ]] && return 1
    now="$(aide_checksums_now)"
    [[ -z "$now" || "$now" == "$AIDE_SUMS" ]] && return 1
    tmp="$(mktemp "$(dirname "$AIDE_MAIN_CONF")/.aide.conf.XXXXXX")"
    awk -v mark="$AIDE_SUMS_MARK" -v sums="$AIDE_SUMS" '
        /^[[:space:]]*Checksums[[:space:]]*=/ && !done { print mark; print "# " $0; print "Checksums = " sums; done = 1; next }
        { print }' "$AIDE_MAIN_CONF" > "$tmp"
    chmod --reference="$AIDE_MAIN_CONF" "$tmp" 2>/dev/null || chmod 644 "$tmp"
    mv -f -- "$tmp" "$AIDE_MAIN_CONF"
    return 0
}

# aide_checksums_restore: the line kept by aide_checksums_set comes back (--rollback); true when the file was changed.
aide_checksums_restore() {
    local tmp
    if [[ ! -r "$AIDE_MAIN_CONF" ]] || ! grep -qF "$AIDE_SUMS_MARK" "$AIDE_MAIN_CONF"; then return 1; fi
    tmp="$(mktemp "$(dirname "$AIDE_MAIN_CONF")/.aide.conf.XXXXXX")"
    awk -v mark="$AIDE_SUMS_MARK" '
        $0 == mark { restore = 1; next }
        restore == 1 { sub(/^# /, ""); print; restore = 2; next }
        restore == 2 && /^[[:space:]]*Checksums[[:space:]]*=/ { restore = 0; next }
        { print }' "$AIDE_MAIN_CONF" > "$tmp"
    chmod --reference="$AIDE_MAIN_CONF" "$tmp" 2>/dev/null || chmod 644 "$tmp"
    mv -f -- "$tmp" "$AIDE_MAIN_CONF"
    return 0
}

aide_checksums_check() {
    local now
    now="$(aide_checksums_now)"
    if [[ -z "$now" ]]; then
        info "$(t "aucune ligne Checksums dans" "no Checksums line in") $AIDE_MAIN_CONF"
    elif [[ "$AIDE_SUMS" == keep || "$now" == "$AIDE_SUMS" ]]; then
        pass "$(t "condensés d'AIDE :" "AIDE checksums:") Checksums = $now"
    elif [[ "$now" == H ]]; then
        warn "$(t "Checksums = H : TOUS les condensés compilés sont calculés pour chaque fichier (md5, sha1, sha256, sha512, rmd160, tiger, whirlpool, gost...), plusieurs fois plus long qu'un seul, sans gain réel ; --update met Checksums =" "Checksums = H: EVERY checksum compiled in is computed for each file (md5, sha1, sha256, sha512, rmd160, tiger, whirlpool, gost...), several times longer than one, for no real gain; --update sets Checksums =") $AIDE_SUMS"
    else
        warn "$(t "Checksums = $now : --update met Checksums =" "Checksums = $now: --update sets Checksums =") $AIDE_SUMS (AIDE_CHECKSUMS)"
    fi
}

aide_check() {
    title "3. AIDE ($(t "intégrité des fichiers" "file integrity"))"
    if (( DO_AIDE == 0 )); then skip "$(t "désactivé (AIDE=no)" "disabled (AIDE=no)")"; return 0; fi
    if pkg_installed aide; then pass "$(t "paquet aide installé" "package aide installed")"
    elif autre_systeme; then fail "$(t "AIDE absent" "AIDE missing")$(install_hint aide)"; return 0
    else fail "$(t "paquet aide absent" "package aide missing") : system-hardening.sh --update"; return 0; fi
    if autre_systeme; then
        if compgen -G "$AIDE_DB_DIR/aide.db*" >/dev/null; then pass "$(t "base de référence présente" "baseline present") ($AIDE_DB_DIR)"
        elif ! is_root; then warn "$(t "base de référence non vérifiée sans root" "baseline not checked without root") ($AIDE_DB_DIR)"
        else fail "$(t "aucune base de référence : aide --init, puis renommer aide.db.new.gz en aide.db.gz dans" "no baseline: aide --init, then rename aide.db.new.gz to aide.db.gz in") $AIDE_DB_DIR"; fi
        return 0
    fi
    aide_exclusions_state
    if [[ "$AIDE_STATE" == ok ]]; then
        pass "$(t "exclusions à jour :" "exclusions up to date:") $AIDE_WHERE"
    elif [[ "$AIDE_STATE" == old ]]; then
        warn "$(t "exclusions à régénérer (AIDE_EXCLUDE ou configuration d'Odoo changée) :" "exclusions to regenerate (AIDE_EXCLUDE or Odoo configuration changed):") system-hardening.sh --update"
    else
        fail "$(t "exclusions absentes :" "exclusions missing:") $AIDE_WHERE : system-hardening.sh --update"
    fi
    if (( DNF == 0 )); then aide_checksums_check; fi
    if [[ -f "$AIDE_DB_DIR/aide.db" || -f "$AIDE_DB_DIR/aide.db.gz" ]]; then
        pass "$(t "base de référence présente" "baseline present") ($AIDE_DB_DIR)"
    else
        fail "$(t "aucune base de référence : AIDE ne peut rien comparer" "no baseline: AIDE cannot compare anything") : system-hardening.sh --update"
    fi
    if aide_daily_enabled; then pass "$(t "vérification quotidienne active" "daily check enabled")"
    else warn "$(t "aucune vérification quotidienne ($( (( DNF == 1 )) && echo rlq-aide-check.timer || echo "dailyaidecheck.timer, $AIDE_CRON"))" "no daily check ($( (( DNF == 1 )) && echo rlq-aide-check.timer || echo "dailyaidecheck.timer, $AIDE_CRON"))")"; fi
    local result
    if aide_hook_ok; then pass "$(t "rapport du jour, et nouvelle référence après une mise à jour de paquets" "report of the day, and new baseline after an update of packages")"
    else warn "$(t "rapport du jour non trié, référence jamais renouvelée :" "report of the day not sorted, baseline never renewed:") system-hardening.sh --update"; fi
    if aide_kept; then aide_kept_line; return 0; fi
    result="$(aide_last_result)"
    case "$result" in
        *"|ok") pass "$(t "dernière vérification" "last check") (${result%%|*}) : $(t "aucune différence" "no difference")" ;;
        *"|differences|"*)
            if [[ -z "$(aide_chemins)" ]]; then
                warn "$(t "dernière vérification" "last check") (${result%%|*}) : $(t "fichiers changés" "files changed") (${result##*|}) : $(t "lire" "read") $AIDE_LOG ; $(t "si les changements sont voulus :" "if the changes are wanted:") system-hardening.sh --baseline-update"
            elif [[ -n "$(aide_sensibles)" ]]; then
                warn "$(t "dernière vérification" "last check") (${result%%|*}) : $(t "changements dans des dossiers système" "changes in system directories") : $(aide_sensibles | head -n 5 | tr '\n' ' ')($(t "au total" "in total"): $(aide_sensibles | wc -l) ; $(t "lire" "read") $AIDE_LOG) ; $(t "si les changements sont voulus :" "if the changes are wanted:") system-hardening.sh --baseline-update"
            else
                info "$(t "dernière vérification" "last check") (${result%%|*}) : $(t "aucun changement dans les dossiers système" "no change in system directories") (${result##*|}) ; $(t "répartition" "by directory") : $(aide_repartition) ; $(t "lire" "read") $AIDE_LOG ; $(t "si les changements sont voulus :" "if the changes are wanted:") system-hardening.sh --baseline-update"
            fi ;;
        *) info "$(t "aucun résultat de vérification pour l'instant" "no check result yet") ($AIDE_LOG)" ;;
    esac
}

aide_apply() {
    title "3. AIDE"
    if (( DO_AIDE == 0 )); then skip "$(t "désactivé (AIDE=no)" "disabled (AIDE=no)")"; return 0; fi
    pkg_install aide || return 0
    local excl_changed=0
    aide_exclusions_state                                                 # AIDE_WHERE
    if aide_exclusions_write; then
        excl_changed=1
        pass "$(t "exclusions écrites :" "exclusions written:") $AIDE_WHERE"
    else
        pass "$(t "exclusions déjà à jour :" "exclusions already up to date:") $AIDE_WHERE"
    fi
    local sums_changed=0
    if (( DNF == 0 )) && aide_checksums_set; then
        sums_changed=1
        pass "$(t "condensés d'AIDE : Checksums =" "AIDE checksums: Checksums =") $AIDE_SUMS ($AIDE_MAIN_CONF ; $(t "l'ancienne ligne est gardée en commentaire, --rollback la remet" "the old line is kept in a comment, --rollback puts it back"))"
    fi
    if (( DNF == 0 )) && have update-aide.conf; then run update-aide.conf >/dev/null 2>&1 || warn "update-aide.conf $(t "a échoué" "failed")"; fi
    if have aide && ! run aide --config-check -c "$(aide_config_file)" >/dev/null 2>&1; then
        fail "$(t "configuration d'AIDE refusée : aide --config-check -c" "AIDE configuration refused: aide --config-check -c") $(aide_config_file)"
        return 0
    fi
    if have systemctl && systemd_running && systemctl list-unit-files dailyaidecheck.timer >/dev/null 2>&1; then
        run systemctl enable --now dailyaidecheck.timer >/dev/null 2>&1 || true
    fi
    aide_hook_apply
    if [[ -f "$AIDE_DB_DIR/aide.db" || -f "$AIDE_DB_DIR/aide.db.gz" ]] && (( sums_changed == 1 || excl_changed == 1 )); then
        # The old baseline holds the old checksums: every file would be reported as changed. It is created again with the new ones.
        # 1.3: same after a change of the exclusions: the entries now excluded would be reported as removed at every daily check.
        if (( sums_changed == 1 )); then
            warn "$(t "les condensés ont changé : la base de référence est recréée (lire d'abord le dernier rapport d'AIDE :" "the checksums changed: the baseline is created again (read the last AIDE report first:") $AIDE_LOG)"
        else
            warn "$(t "les exclusions ont changé : la base de référence est recréée (lire d'abord le dernier rapport d'AIDE :" "the exclusions changed: the baseline is created again (read the last AIDE report first:") $AIDE_LOG)"
        fi
        for f in "$AIDE_DB_DIR"/aide.db "$AIDE_DB_DIR"/aide.db.gz; do
            if [[ -f "$f" ]]; then mv -f -- "$f" "$f.previous"; fi
        done
    elif [[ -f "$AIDE_DB_DIR/aide.db" || -f "$AIDE_DB_DIR/aide.db.gz" ]]; then
        pass "$(t "base de référence déjà présente (après des changements voulus : --baseline-update)" "baseline already present (after wanted changes: --baseline-update)")"
        return 0
    fi
    echo "  $(t "Création de la base de référence d'AIDE : tous les fichiers sont lus, cela peut prendre de 5 à 30 minutes..." \
        "Creating the AIDE baseline: every file is read, this can take 5 to 30 minutes...")"
    if (( DNF == 0 )) && have aideinit; then            # 1.42: a command of Debian, never on Fedora nor RHEL
        run aideinit -y -f >/dev/null 2>&1 || true
    elif have aide; then
        run aide --init -c "$(aide_config_file)" >/dev/null 2>&1 || true
        for f in "" .gz; do if [[ -f "$AIDE_DB_DIR/aide.db.new$f" ]]; then mv -f -- "$AIDE_DB_DIR/aide.db.new$f" "$AIDE_DB_DIR/aide.db$f"; fi; done
    fi
    if [[ -f "$AIDE_DB_DIR/aide.db" || -f "$AIDE_DB_DIR/aide.db.gz" ]]; then
        pass "$(t "base de référence créée" "baseline created") ($AIDE_DB_DIR)"
    else
        fail "$(t "la base de référence n'a pas été créée : lancer $( (( DNF == 1 )) && echo "aide --init" || echo aideinit) à la main pour voir l'erreur" "the baseline was not created: run $( (( DNF == 1 )) && echo "aide --init" || echo aideinit) by hand to see the error")"
    fi
}

# aide_accept: the current files become the new baseline (aide --update, then aide.db.new replaces aide.db; the old one is kept as aide.db.previous).
aide_accept() {
    title "AIDE : $(t "nouvelle base de référence" "new baseline")"
    if ! is_root; then fail "$(t "il faut root" "root is needed")"; return 0; fi
    if ! have aide; then fail "$(t "AIDE n'est pas installé : system-hardening.sh --update" "AIDE is not installed: system-hardening.sh --update")"; return 0; fi
    echo "  $(t "Lecture de tous les fichiers (quelques minutes)..." "Reading every file (a few minutes)...")"
    run aide --update -c "$(aide_config_file)" >/dev/null 2>&1 || true            # non-zero when differences were found: expected here
    local new=""
    for new in "$AIDE_DB_DIR/aide.db.new" "$AIDE_DB_DIR/aide.db.new.gz"; do [[ -f "$new" ]] && break; new=""; done
    if [[ -z "$new" ]]; then fail "$(t "aide --update n'a pas produit de nouvelle base" "aide --update produced no new database")"; return 0; fi
    local target="$AIDE_DB_DIR/aide.db${new##*aide.db.new}"
    [[ -f "$target" ]] && cp -p -- "$target" "$target.previous"
    mv -f -- "$new" "$target"
    pass "$(t "nouvelle base de référence en place (l'ancienne :" "new baseline in place (the old one:") $target.previous)"
}

# ------------------------------------------------------------------------------------------------------------------------
# 4. Daily summary by e-mail (--notify) and its timer
# ------------------------------------------------------------------------------------------------------------------------
mail_ready() {
    [[ -r "$MAIL_CONF" ]] || return 1
    grep -qE '^[[:space:]]*MAIL_HOST=.+' "$MAIL_CONF" && grep -qE '^[[:space:]]*MAIL_TO=.+' "$MAIL_CONF"
}

notify_service_content() {
    cat <<EOF
# Written by system-hardening.sh (rlq-admin-tools): daily summary of the system hardening, sent by e-mail when something needs attention.
[Unit]
Description=system-hardening.sh daily summary (security updates, reboot, AIDE, audit)
After=network-online.target

[Service]
Type=oneshot
Environment=NO_COLOR=1
ExecStart=$( (( DNF == 1 )) && echo "/usr/bin/bash ")$SCRIPT_DIR/$SCRIPT_FILE --notify
EOF
}

notify_timer_content() {
    cat <<EOF
# Written by system-hardening.sh (rlq-admin-tools)
[Unit]
Description=system-hardening.sh daily summary

[Timer]
OnCalendar=*-*-* $NOTIFY_TIME:00
RandomizedDelaySec=10min
Persistent=true

[Install]
WantedBy=timers.target
EOF
}

notify_check() {
    title "4. $(t "Sommaire quotidien par courriel" "Daily summary by e-mail")"
    if (( DO_NOTIFY_TIMER == 0 )); then skip "$(t "désactivé (NOTIFY=no)" "disabled (NOTIFY=no)")"; return 0; fi
    if autre_systeme; then skip "$(t "Debian, Ubuntu et Proxmox seulement" "Debian, Ubuntu and Proxmox only")"; return 0; fi
    if mail_ready; then pass "$(t "courriel de la suite configuré" "mail of the suite configured") ($MAIL_CONF)"
    else warn "$(t "courriel de la suite non configuré : nginx-hardening.sh --update --mail-setup (sinon le sommaire n'est qu'affiché)" "mail of the suite not configured: nginx-hardening.sh --update --mail-setup (otherwise the summary is only printed)")"; fi
    if [[ -f "$NOTIFY_TIMER" ]] && [[ "$(cat -- "$NOTIFY_TIMER")" == "$(notify_timer_content)" ]] && [[ -f "$NOTIFY_SERVICE" ]] && [[ "$(cat -- "$NOTIFY_SERVICE")" == "$(notify_service_content)" ]]; then
        pass "$(t "minuteur system-hardening-notify.timer installé" "timer system-hardening-notify.timer installed") ($NOTIFY_TIME)"
    elif [[ -f "$NOTIFY_TIMER" ]]; then
        warn "$(t "minuteur à mettre à jour (heure ou emplacement du programme changé)" "timer to update (time or program location changed)") : system-hardening.sh --update"
    else
        fail "$(t "minuteur absent" "timer missing") ($NOTIFY_TIMER) : system-hardening.sh --update"
    fi
}

notify_apply() {
    title "4. $(t "Sommaire quotidien par courriel" "Daily summary by e-mail")"
    if (( DO_NOTIFY_TIMER == 0 )); then skip "$(t "désactivé (NOTIFY=no)" "disabled (NOTIFY=no)")"; return 0; fi
    local changed=0
    write_if_changed "$NOTIFY_SERVICE" "$(notify_service_content)" 644 && changed=1
    write_if_changed "$NOTIFY_TIMER" "$(notify_timer_content)" 644 && changed=1
    if have systemctl && systemd_running; then
        if (( changed == 1 )); then run systemctl daemon-reload >/dev/null 2>&1 || true; fi
        if run systemctl enable --now system-hardening-notify.timer >/dev/null 2>&1; then
            pass "$(t "minuteur actif : tous les jours vers" "timer enabled: every day around") $NOTIFY_TIME"
        else
            fail "$(t "impossible d'activer system-hardening-notify.timer" "cannot enable system-hardening-notify.timer")"
        fi
    fi
    mail_ready || warn "$(t "courriel de la suite non configuré : nginx-hardening.sh --update --mail-setup" "mail of the suite not configured: nginx-hardening.sh --update --mail-setup")"
}

# ------------------------------------------------------------------------------------------------------------------------
# 4 bis (1.38). Mail of root: the messages that cron, chkrootkit, apt, smartd... send to root must reach a person.
#   Proxmox host    Proxmox forwards them to the address of root@pam: --update writes MAIL_TO there when it is empty, never over another address.
#   other machine   Postfix keeps them in the local mailbox: the daily summary (--notify) sends the new ones with the mail settings of the suite. When
#                   Postfix refuses its own name (root@NAME bounced), --update adds NAME to mydestination. No mail is opened to the outside.
#   YunoHost        its own aliases deliver them: nothing to do.
# ROOT_MAIL_TO: another address than MAIL_TO for the Proxmox host; no: this step is left out.
# ------------------------------------------------------------------------------------------------------------------------
ROOT_KIND=""        # proxmox, yunohost, none, outside, other, name (refused by Postfix), foreign, box
ROOT_WHERE=""       # proxmox: address of root@pam; outside, other: the target; name, foreign: the name; box: the mailbox
ROOT_BOX_STATE="$STATE_DIR/root-mail.json"
ROOT_PVE_STATE="$STATE_DIR/root-mail-pve"
ROOT_POSTFIX_STATE="$STATE_DIR/root-mail-mydestination"

# root_mail_to: the address for root, empty when none is set or when it is not a plain address.
root_mail_to() {
    local to="$ROOT_MAIL_TO"
    if [[ -z "$to" && -r "$MAIL_CONF" ]]; then to="$(sed -nE "s/^[[:space:]]*MAIL_TO[[:space:]]*=[[:space:]]*[\"']?([^\"'#,;[:space:]]+).*/\1/p" "$MAIL_CONF" | tail -n 1)"; fi
    if [[ "$to" =~ ^[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(\.[A-Za-z0-9-]+)+$ ]]; then printf '%s' "$to"; fi
}

# root_pve_mail: the address of root@pam; returns 1 when Proxmox does not answer.
root_pve_mail() {
    local answer
    answer="$(pvesh get /access/users/root@pam --output-format json 2>/dev/null)" || return 1
    sed -nE 's/.*"email"[[:space:]]*:[[:space:]]*"([^"]*)".*/\1/p' <<<"$answer" | head -n 1
}

root_mail_detect() {
    local name maps target spool
    ROOT_KIND=none; ROOT_WHERE=""
    if [[ "$MACHINE" == proxmox ]]; then
        ROOT_KIND=proxmox; ROOT_WHERE="$(root_pve_mail)" || ROOT_WHERE="?"
        return 0
    fi
    if [[ -d "$YUNOHOST_DIR" ]]; then ROOT_KIND=yunohost; return 0; fi
    have postconf || return 0
    name="$(postconf -xh myorigin 2>/dev/null || true)"
    if [[ "$name" == /* ]]; then name="$(head -n 1 "$name" 2>/dev/null || true)"; fi
    [[ -n "$name" ]] || return 0
    if ! postconf -xh mydestination 2>/dev/null | tr ', ' '\n' | grep_q -ixF -- "$name"; then
        ROOT_WHERE="$name"; ROOT_KIND=foreign
        if [[ "${name%%.*}" == "$(hostname -s 2>/dev/null || hostname)" ]]; then ROOT_KIND=name; fi
        return 0
    fi
    maps="$(postconf -xh alias_maps 2>/dev/null | tr ', ' '\n' | sed '/^$/d' | head -n 1)"
    target="$(postalias -q root "$maps" 2>/dev/null | head -n 1 || true)"
    ROOT_WHERE="$target"
    case "$target" in
        *@*) ROOT_KIND=outside; return 0 ;;
        *[!A-Za-z0-9._-]*) ROOT_KIND=other; return 0 ;;                  # a list, a file or a program
    esac
    if [[ -n "$(postconf -xh home_mailbox 2>/dev/null)$(postconf -xh mailbox_command 2>/dev/null)$(postconf -xh mailbox_transport 2>/dev/null)" ]]; then ROOT_KIND=other; return 0; fi
    spool="$(postconf -xh mail_spool_directory 2>/dev/null || true)"
    ROOT_KIND=box; ROOT_WHERE="${spool:-/var/mail}"; ROOT_WHERE="${ROOT_WHERE%/}/${target:-root}"
}

root_mail_title() { title "4 bis. $(t "Courriel de root" "Mail of root")"; }
root_mail_off() { if [[ "$ROOT_MAIL_TO" == no ]]; then skip "$(t "désactivé (ROOT_MAIL_TO=no)" "disabled (ROOT_MAIL_TO=no)")"; return 0; fi; return 1; }

root_mail_check() {
    root_mail_title
    if root_mail_off; then return 0; fi
    root_mail_detect
    case "$ROOT_KIND" in
        proxmox)
            if [[ "$ROOT_WHERE" == "?" ]]; then info "$(t "adresse de root@pam illisible (root requis)" "address of root@pam unreadable (root needed)")"
            elif [[ -n "$ROOT_WHERE" ]]; then pass "$(t "Proxmox transmet les messages de root à" "Proxmox forwards the messages of root to") $ROOT_WHERE"
            else warn "$(t "root@pam n'a pas d'adresse : les messages de root sont perdus : system-hardening.sh --update" "root@pam has no address: the messages of root are lost: system-hardening.sh --update")"; fi ;;
        yunohost) pass "$(t "messages de root distribués par YunoHost" "messages of root delivered by YunoHost")" ;;
        none) skip "$(t "pas de Postfix : aucun message de root sur cette machine" "no Postfix: no message of root on this machine")" ;;
        outside) pass "$(t "messages de root envoyés à" "messages of root sent to") $ROOT_WHERE (aliases)" ;;
        other) info "$(t "distribution propre à cette machine : non vérifiée" "delivery specific to this machine: not checked")${ROOT_WHERE:+ ($ROOT_WHERE)}" ;;
        name) warn "$(t "Postfix refuse les messages de root adressés à son propre nom :" "Postfix refuses the messages of root sent to its own name:") $ROOT_WHERE : system-hardening.sh --update" ;;
        foreign) info "$(t "les messages de root partent vers un autre domaine : vérifier qu'ils arrivent :" "the messages of root leave for another domain: check that they arrive:") root@$ROOT_WHERE" ;;
        box)
            if (( DO_NOTIFY_TIMER == 1 )) && mail_ready; then pass "$(t "messages de root repris dans le sommaire quotidien" "messages of root sent in the daily summary") ($ROOT_WHERE)"
            else warn "$(t "les messages de root restent dans une boîte que personne ne lit :" "the messages of root stay in a mailbox that nobody reads:") $ROOT_WHERE ; $(t "configurer le courriel de la suite : nginx-hardening.sh --update --mail-setup" "configure the mail of the suite: nginx-hardening.sh --update --mail-setup")"; fi ;;
    esac
}

root_mail_apply() {
    local to old
    if [[ "$ROOT_MAIL_TO" != no ]]; then
        root_mail_detect
        if [[ "$ROOT_KIND" == proxmox && -z "$ROOT_WHERE" ]]; then
            root_mail_title
            to="$(root_mail_to)"
            if [[ -z "$to" ]]; then
                warn "$(t "root@pam n'a pas d'adresse : écrire ROOT_MAIL_TO dans /etc/default/system-hardening.conf, puis relancer --update" "root@pam has no address: write ROOT_MAIL_TO in /etc/default/system-hardening.conf, then run --update again")"
            elif run pveum user modify root@pam --email "$to" >/dev/null 2>&1 && [[ "$(root_pve_mail)" == "$to" ]]; then
                mkdir -p "$STATE_DIR"; printf '%s\n' "$to" > "$ROOT_PVE_STATE"
                pass "$(t "adresse de root@pam écrite :" "address of root@pam written:") $to"
                info "$(t "pour l'essayer :" "to try it:") echo test | mail -s test root"
            else fail "$(t "adresse de root@pam non écrite : pveum user modify root@pam --email" "address of root@pam not written: pveum user modify root@pam --email") $to"; fi
            return 0
        fi
        if [[ "$ROOT_KIND" == name ]]; then
            old="$(postconf -h mydestination 2>/dev/null || true)"
            if run postconf -e "mydestination = ${old:+$old, }$ROOT_WHERE" >/dev/null 2>&1; then
                mkdir -p "$STATE_DIR"; printf '%s\n%s\n' "$ROOT_WHERE" "$old" > "$ROOT_POSTFIX_STATE"
                run postfix reload >/dev/null 2>&1 || true
            fi
        fi
    fi
    root_mail_check
}

root_mail_rollback() {      # true when something was put back; an address or a setting changed since by someone else stays
    local name old done=1
    if [[ -f "$ROOT_PVE_STATE" ]]; then
        name="$(head -n 1 "$ROOT_PVE_STATE")"
        if [[ "$(root_pve_mail)" == "$name" ]] && run pveum user modify root@pam --email "" >/dev/null 2>&1; then pass "$(t "adresse de root@pam retirée" "address of root@pam removed")"; done=0; fi
        rm -f -- "$ROOT_PVE_STATE"
    fi
    if [[ -f "$ROOT_POSTFIX_STATE" ]]; then
        name="$(sed -n 1p "$ROOT_POSTFIX_STATE")"; old="$(sed -n 2p "$ROOT_POSTFIX_STATE")"
        if [[ "$(postconf -h mydestination 2>/dev/null)" == "${old:+$old, }$name" ]] && run postconf -e "mydestination = $old" >/dev/null 2>&1; then
            run postfix reload >/dev/null 2>&1 || true
            pass "$(t "mydestination de Postfix remis" "mydestination of Postfix restored")"; done=0
        fi
        rm -f -- "$ROOT_POSTFIX_STATE"
    fi
    return "$done"
}

# notify: the summary of the last 24 hours; mailed when something needs attention (or always with NOTIFY_ALWAYS=yes).
notify() {
    local body="" attention=0 line why result pending counts alert_counts upgraded root_new="" root_count=0 root_end=0
    add() { body+="$1"$'\n'; }
    add "$(hostname) : $OS_NAME : $(describe_machine)"
    add "$(t "Sommaire du" "Summary of") $(date '+%Y-%m-%d %H:%M') ($SCRIPT_FILE $SCRIPT_VERSION)"
    add ""
    if (( DO_UU == 1 )); then
        upgraded="$(uu_upgraded_since_yesterday)"
        if [[ -n "$upgraded" ]]; then add "[INFO] $(t "correctifs de sécurité installés :" "security updates installed:") $upgraded"; attention=1; fi
        pending="$(pending_security)"
        if [[ -n "$pending" && "$pending" != 0 ]]; then add "[ATTN] $pending $(t "correctif(s) de sécurité en attente" "security update(s) pending")"; fi
        if ! pkg_installed unattended-upgrades || { (( DNF == 0 )) && [[ ! -f "$UU_FILE" ]]; } || { (( DNF == 1 )) && ! dnf_auto_ok; }; then add "[FAIL] $(t "mises à jour automatiques non configurées : system-hardening.sh --update" "automatic updates not configured: system-hardening.sh --update")"; attention=1; fi
    fi
    why="$(reboot_pending)"
    if [[ -n "$why" ]]; then add "[ATTN] $(t "redémarrage en attente :" "reboot pending:") $why"; attention=1; fi
    if (( DO_AIDE == 1 )) && aide_kept; then                             # 1.30: only what is new, and that no update explains
        result="$(sed -nE '1s/.* to_check=([0-9]+).*/\1/p' "$AIDE_REPORT")"
        if (( ${result:-0} > 0 )); then
            add "[ATTN] AIDE : $result $(t "fichiers système à vérifier, qu'aucune mise à jour n'explique" "system files to check, that no update explains") : system-hardening.sh --integrity-report"; attention=1
        else add "[OK] AIDE : $(t "aucun nouveau changement inexpliqué dans les dossiers système" "no new unexplained change in the system folders")"; fi
    elif (( DO_AIDE == 1 )); then
        result="$(aide_last_result)"
        case "$result" in
            *"|differences|"*)
                if [[ -z "$(aide_chemins)" ]]; then
                    add "[ATTN] AIDE (${result%%|*}) : $(t "fichiers changés" "files changed") (${result##*|}) : $AIDE_LOG ; $(t "changements voulus :" "wanted changes:") system-hardening.sh --baseline-update"; attention=1
                elif [[ -n "$(aide_sensibles)" ]]; then
                    add "[ATTN] AIDE (${result%%|*}) : $(t "changements dans des dossiers système" "changes in system directories") : $(aide_sensibles | head -n 5 | tr '\n' ' ')($(t "au total" "in total"): $(aide_sensibles | wc -l)) ; $(t "changements voulus :" "wanted changes:") system-hardening.sh --baseline-update"; attention=1
                else
                    add "[INFO] AIDE (${result%%|*}) : $(t "aucun changement dans les dossiers système" "no change in system directories") (${result##*|}) ; $(t "répartition" "by directory") : $(aide_repartition)"
                fi ;;
            *"|ok") add "[OK] AIDE (${result%%|*}) : $(t "aucune différence" "no difference")" ;;
            *) add "[INFO] AIDE : $(t "aucun résultat de vérification" "no check result")" ;;
        esac
    fi
    if (( DO_AUDIT == 1 )) && ! in_container && is_root; then
        alert_counts="$(audit_counts "$AUDIT_ALERT_KEYS")"
        counts="$(audit_counts)"
        if [[ -n "$alert_counts" ]]; then add "[ATTN] $(t "audit, changements sensibles depuis hier :" "audit, sensitive changes since yesterday:") $alert_counts : ausearch -k CLE -i --start yesterday"; attention=1
        elif [[ -n "$counts" ]]; then add "[INFO] $(t "audit, événements depuis hier :" "audit, events since yesterday:") $counts"; fi
    fi
    if in_container && is_root; then                                     # 1.9: the container filters itself (no Proxmox firewall)
        if (( DO_FIREWALL == 1 )) && [[ "$(local_firewall_state)" == inactive ]]; then
            add "[FAIL] $(t "aucun pare-feu actif dans ce conteneur : system-hardening.sh --update" "no active firewall in this container: system-hardening.sh --update")"; attention=1
        fi
        if (( DO_FAIL2BAN == 1 )) && ! fail2ban_running; then
            add "[FAIL] $(t "fail2ban arrêté ou absent : system-hardening.sh --update" "fail2ban stopped or missing: system-hardening.sh --update")"; attention=1
        fi
    fi
    if [[ "$ROOT_MAIL_TO" != no ]] && is_root; then                       # 1.38: the messages left in the mailbox of root
        root_mail_detect
        if [[ "$ROOT_KIND" == box && -s "$ROOT_WHERE" ]] && root_new="$(python3 -I "$SCRIPT_DIR/apps/_root_mail.py" show "$ROOT_WHERE" "$ROOT_BOX_STATE" 2>/dev/null)"; then
            read -r root_count root_end <<<"${root_new%%$'\n'*}" || true
            [[ "$root_count" =~ ^[0-9]+$ && "$root_end" =~ ^[0-9]+$ ]] || root_count=0
            if (( root_count > 0 )); then add "[INFO] $(t "messages du système à root :" "messages of the system to root:") $root_count ($ROOT_WHERE)"; attention=1; fi
        fi
    fi
    if (( attention == 0 )); then add "[OK] $(t "rien à signaler" "nothing to report")"; fi
    printf '%s' "$body"
    if (( attention == 0 && NOTIFY_ALWAYS == 0 )); then return 0; fi
    if ! mail_ready; then
        echo "[ATTN] $(t "courriel non envoyé : courriel de la suite non configuré" "mail not sent: mail of the suite not configured") ($MAIL_CONF)" >&2
        return 0
    fi
    local file
    file="$(mktemp)"
    printf '%s' "$body" > "$file"
    if (( root_count > 0 )); then printf '\n%s\n\n%s\n' "$(t "Messages du système à root :" "Messages of the system to root:")" "${root_new#*$'\n'}" >> "$file"; fi      # in the mail only, never in the journal
    if (( attention == 1 )); then line="$(t "Durcissement" "Hardening") $(hostname) : $(t "à regarder" "to look at")"
    else line="$(t "Durcissement" "Hardening") $(hostname) : $(t "rien à signaler" "nothing to report")"; fi
    if run python3 "$SCRIPT_DIR/apps/_courriel.py" --send "$line" --body-file "$file" >/dev/null 2>&1; then
        echo "[OK] $(t "courriel envoyé" "mail sent")"
        if (( root_count > 0 )); then python3 -I "$SCRIPT_DIR/apps/_root_mail.py" mark "$ROOT_WHERE" "$ROOT_BOX_STATE" "$root_end" || true; fi
    else
        echo "[ATTN] $(t "échec de l'envoi du courriel : python3 apps/_courriel.py --test" "mail failed: python3 apps/_courriel.py --test")" >&2
    fi
    rm -f -- "$file"
}

# uu_upgraded_since_yesterday: packages that unattended-upgrades installed in the last 24 hours (its log).
uu_upgraded_since_yesterday() {
    if (( DNF == 1 )); then
        rpm -qa --qf '%{INSTALLTIME} %{NAME}\n' 2>/dev/null | awk -v since="$(date -d '24 hours ago' +%s)" '$1 >= since { print $2 }' | sort -u | tr '\n' ' ' | sed 's/ $//' || true
        return 0
    fi
    [[ -r "$UU_LOG" ]] || return 0
    local since
    since="$(date -d '24 hours ago' '+%Y-%m-%d %H:%M' 2>/dev/null || date '+%Y-%m-%d')"
    awk -v since="$since" 'substr($0, 1, 16) >= since && /Packages that (will be|were) upgraded:/ {sub(/.*upgraded: */, ""); print}' "$UU_LOG" 2>/dev/null \
        | tr ' ' '\n' | sed '/^$/d' | sort -u | tr '\n' ' ' | sed 's/ $//' || true
}

# ------------------------------------------------------------------------------------------------------------------------
# Rollback
# ------------------------------------------------------------------------------------------------------------------------
rollback() {
    title "$(t "Retour arrière" "Rollback")"
    if ! is_root; then fail "$(t "il faut root" "root is needed")"; return 0; fi
    local f removed=0
    if have systemctl && systemd_running && [[ -f "$NOTIFY_TIMER" ]]; then run systemctl disable --now system-hardening-notify.timer >/dev/null 2>&1 || true; fi
    if aide_checksums_restore; then pass "$(t "ligne Checksums d'origine remise :" "original Checksums line restored:") $AIDE_MAIN_CONF"; removed=1; fi
    if (( DNF == 1 )); then
        if dnf_auto_rollback; then removed=1; fi
        if have systemctl && systemd_running && [[ -f "$RPM_AIDE_TIMER" ]]; then run systemctl disable --now rlq-aide-check.timer >/dev/null 2>&1 || true; fi
        if [[ -n "$(aide_block)" ]] && aide_block_write ""; then pass "$(t "exclusions retirées de" "exclusions removed from") $AIDE_MAIN_CONF"; removed=1; fi
        if fw_firewalld_rollback; then removed=1; fi
    fi
    collect_rollback
    roles_rollback
    if (( ROLLBACK_COLLECT == 1 )); then removed=1; fi
    if fw_rollback; then removed=1; fi
    if services_rollback; then removed=1; fi
    if glances_rollback; then removed=1; fi
    if vpn_list_rollback; then removed=1; fi
    if root_mail_rollback; then removed=1; fi
    for f in "$UU_FILE" "$AUDIT_FILE" "$AIDE_FILE" "$AIDE_DROPIN" "$AIDE_REFRESH_CRON" "$NOTIFY_TIMER" "$NOTIFY_SERVICE" "$AUDIT_TASKS_FILE" "$RPM_AIDE_SERVICE" "$RPM_AIDE_TIMER" "$FAIL2BAN_SSHD"; do
        if [[ -f "$f" ]]; then rm -f -- "$f"; pass "$(t "retiré :" "removed:") $f"; removed=1; fi
    done
    if (( removed == 0 )); then info "$(t "rien à retirer : aucun fichier de system-hardening.sh" "nothing to remove: no file of system-hardening.sh")"; return 0; fi
    if have systemctl && systemd_running; then run systemctl daemon-reload >/dev/null 2>&1 || true; fi
    if have augenrules && ! in_container; then run augenrules --load >/dev/null 2>&1 || true; fi
    if (( DNF == 0 )) && have update-aide.conf; then run update-aide.conf >/dev/null 2>&1 || true; fi
    if (( DNF == 1 )); then info "$(t "les paquets (dnf-automatic, audit, aide) et la base d'AIDE restent en place" "the packages (dnf-automatic, audit, aide) and the AIDE database stay")"; return 0; fi
    info "$(t "les paquets (unattended-upgrades, auditd, aide) et la base d'AIDE restent en place ; les retirer : apt purge aide auditd" \
        "the packages (unattended-upgrades, auditd, aide) and the AIDE database stay; to remove them: apt purge aide auditd")"
}

# ------------------------------------------------------------------------------------------------------------------------
# Collect account (--collect-account NAME --collect-key FILE, on a VM, with --update): a key-only account with sudo without a
# password, used by collect-all-advise.sh from the Proxmox host (ssh). Written: the account (created once), its key (one line,
# added once) and /etc/sudoers.d/rlq-collect-NAME (checked with visudo before it is installed; the key line is kept in it, as a
# comment, so that --rollback can remove the key). The account itself stays on rollback (its password stays locked).
# ------------------------------------------------------------------------------------------------------------------------
COLLECT_ACCOUNT=""
COLLECT_KEY_FILE=""
ROLLBACK_COLLECT=0
SUDOERS_DIR="${SYSTEM_HARDENING_SUDOERS_DIR:-/etc/sudoers.d}"

# collect_valid_name NAME: a short Unix account name (lower case, digits, _ and -).
collect_valid_name() { [[ "$1" =~ ^[a-z_][a-z0-9_-]{0,31}$ ]]; }
collect_sudoers() { printf '%s/rlq-collect-%s' "$SUDOERS_DIR" "$1"; }
# collect_key_line FILE: the first line of the file that is a public key (ssh-ed25519, ssh-rsa, ecdsa-..., sk-...).
collect_key_line() { awk '$1 ~ /^(ssh-|ecdsa-|sk-)/ {print; exit}' "$1" 2>/dev/null || true; }
# collect_key_blob LINE: the key itself (second field of a public key line).
collect_key_blob() { awk '{print $2}' <<<"$1"; }

collect_check() {
    [[ -n "$COLLECT_ACCOUNT" ]] || return 0
    title "$(t "Compte de collecte" "Collect account") ($COLLECT_ACCOUNT)"
    if in_container || [[ "$MACHINE" != vm:* ]]; then
        info "$(t "non prévu sur cette machine : seulement pour une VM (collect-all-advise.sh utilise pct exec pour les conteneurs)" \
            "not needed on this machine: for a VM only (collect-all-advise.sh uses pct exec for the containers)")"
        return 0
    fi
    if id -u "$COLLECT_ACCOUNT" >/dev/null 2>&1; then pass "$(t "compte présent" "account present")"
    else fail "$(t "compte absent" "account missing") : system-hardening.sh --update --collect-account $COLLECT_ACCOUNT --collect-key FILE"; fi
    if [[ -f "$(collect_sudoers "$COLLECT_ACCOUNT")" ]]; then pass "$(t "sudo sans mot de passe prévu" "sudo without password set")"
    else fail "$(t "règle sudo absente" "sudo rule missing") : system-hardening.sh --update --collect-account $COLLECT_ACCOUNT --collect-key FILE"; fi
}

collect_apply() {
    [[ -n "$COLLECT_ACCOUNT" ]] || return 0
    title "$(t "Compte de collecte" "Collect account") ($COLLECT_ACCOUNT)"
    if in_container || [[ "$MACHINE" != vm:* ]]; then
        skip "$(t "non prévu sur cette machine : seulement pour une VM" "not needed on this machine: for a VM only")"
        return 0
    fi
    local key_line blob home uid gid sudoers tmp
    key_line="$(collect_key_line "$COLLECT_KEY_FILE")"
    if [[ -z "$key_line" ]] || ! run ssh-keygen -l -f "$COLLECT_KEY_FILE" >/dev/null 2>&1; then
        fail "$(t "clé publique invalide ou absente :" "public key invalid or missing:") $COLLECT_KEY_FILE"
        return 0
    fi
    blob="$(collect_key_blob "$key_line")"
    if id -u "$COLLECT_ACCOUNT" >/dev/null 2>&1; then
        pass "$(t "compte déjà présent" "account already present"): $COLLECT_ACCOUNT"
    elif run useradd -m -s /bin/bash -c "collect-all-advise (rlq-admin-tools)" "$COLLECT_ACCOUNT" >/dev/null 2>&1; then
        pass "$(t "compte créé :" "account created:") $COLLECT_ACCOUNT"
    else
        fail "$(t "impossible de créer le compte" "cannot create the account") $COLLECT_ACCOUNT"
        return 0
    fi
    IFS=: read -r _ _ uid gid _ home _ < <(getent passwd "$COLLECT_ACCOUNT") || true
    if [[ -z "${home:-}" || ! -d "$home" ]]; then
        fail "$(t "dossier personnel introuvable :" "home folder not found:") $COLLECT_ACCOUNT"
        return 0
    fi
    install -d -m 700 "$home/.ssh"
    touch "$home/.ssh/authorized_keys"
    if ! grep -qF -- "$blob" "$home/.ssh/authorized_keys"; then
        printf '%s\n' "no-agent-forwarding,no-port-forwarding,no-X11-forwarding,no-pty $key_line" >> "$home/.ssh/authorized_keys"
        pass "$(t "clé ajoutée à" "key added to") $home/.ssh/authorized_keys"
    else
        pass "$(t "clé déjà présente dans" "key already in") $home/.ssh/authorized_keys"
    fi
    chmod 600 "$home/.ssh/authorized_keys"
    run chown -R "$uid:$gid" "$home/.ssh"
    if have restorecon; then restorecon -R "$home/.ssh" >/dev/null 2>&1 || true; fi             # SELinux: sshd reads it
    sudoers="$(collect_sudoers "$COLLECT_ACCOUNT")"
    mkdir -p "$SUDOERS_DIR"
    tmp="$(mktemp)"
    {
        echo "# Written by system-hardening.sh --update --collect-account (rlq-admin-tools): removed by --rollback."
        echo "# key: $key_line"
        echo "$COLLECT_ACCOUNT ALL=(ALL) NOPASSWD: ALL"
    } > "$tmp"
    if run visudo -cf "$tmp" >/dev/null 2>&1 && install -m 440 "$tmp" "$sudoers"; then
        pass "$(t "règle sudo écrite :" "sudo rule written:") $sudoers"
    else
        fail "$(t "règle sudo refusée par visudo, non installée :" "sudo rule refused by visudo, not installed:") $sudoers"
    fi
    rm -f -- "$tmp"
}

# ------------------------------------------------------------------------------------------------------------------------
# Sudo roles (1.8, --sudo-roles): one group and one sudoers file per role, so that volunteers run only some programs as root.
# Every root action goes through rlq-role-run.sh, in the tools folder: fixed options, checked arguments. A rule
# on the programs themselves ("nginx-log-audit.sh --ban *") would let a volunteer add --config or --export-bans: root.
# The password is asked, then kept 10 minutes (timestamp_timeout=10). The read-only commands of app-log-live.py (sudo -n)
# need no password. Written by --update --sudo-roles: the groups (created once) and /etc/sudoers.d/rlq-* (checked with visudo
# before they are installed). --rollback removes the files; the groups and their members stay.
# 1.15: the rules name the programs of the tools folder (/opt/rlq-admin-tools), no copy in /usr/local/sbin any more; secure_path gets this
# folder LAST ("sudo rlq-role-run.sh ..." works, a system command is never hidden). Whoever can change the folder is then root: the rules are
# installed only when it belongs to root, its parents too. rlq-zz-admins (SUDO_ADMINS) is read last, so its duration wins over the groups.
# ------------------------------------------------------------------------------------------------------------------------
SUDO_ROLES=0
ROLE_RUN="$SCRIPT_DIR/rlq-role-run.sh"
ROLE_RUN_OLD="${SYSTEM_HARDENING_ROLE_RUN:-/usr/local/sbin/rlq-role-run}"      # copy installed before 1.15, removed
ADMINS_FILE_NAME="rlq-zz-admins"
SUDO_TIMEOUT_MIN=10
ROLES="rlq-logs rlq-ban rlq-check-hardening rlq-upd-hardening rlq-upd-linux rlq-rollback rlq-admin-all"
role_sudoers() { printf '%s/%s' "$SUDOERS_DIR" "$1"; }
role_text() {        # role_text ROLE: what the role may do (shown by the check)
    case "$1" in
        rlq-logs) t "app-log-live.py : lectures sans mot de passe (ufw status, iptables -S INPUT, nft list ruleset, fail2ban-client status)" "app-log-live.py: read-only commands without password (ufw status, iptables -S INPUT, nft list ruleset, fail2ban-client status)" ;;
        rlq-ban) t "bannir, débannir, enquêter, historique (nginx-log-audit.sh)" "ban, unban, investigate, history (nginx-log-audit.sh)" ;;
        rlq-check-hardening) t "vérifications seulement (nginx-hardening.sh --check, system-hardening.sh --check)" "checks only (nginx-hardening.sh --check, system-hardening.sh --check)" ;;
        rlq-upd-hardening) t "nginx-hardening.sh --update" "nginx-hardening.sh --update" ;;
        rlq-upd-linux) t "system-hardening.sh --update" "system-hardening.sh --update" ;;
        rlq-rollback) t "--rollback des deux programmes de durcissement" "--rollback of both hardening programs" ;;
        rlq-admin-all) t "TOUT (root complet) : pour l'administrateur seulement, jamais un bénévole" "EVERYTHING (full root): for the administrator only, never a volunteer" ;;
    esac
}
# role_rules ROLE: the sudoers lines of the role (paths written in full: a rule never matches a relative name).
role_rules() {
    local r="$1" run="$ROLE_RUN" ufw iptables f2b nft
    ufw="$(command -v ufw 2>/dev/null || echo /usr/sbin/ufw)"
    nft="$(command -v nft 2>/dev/null || echo /usr/sbin/nft)"     # 1.11: app-log-live.py 1.242 reads the nftables firewall (YunoHost 12.1)
    iptables="$(command -v iptables 2>/dev/null || echo /usr/sbin/iptables)"
    f2b="$(command -v fail2ban-client 2>/dev/null || echo /usr/bin/fail2ban-client)"
    echo "Defaults:%$r timestamp_timeout=$SUDO_TIMEOUT_MIN, secure_path=\"$(role_path)\""
    case "$r" in
        rlq-logs) echo "%$r ALL=(root) NOPASSWD: $ufw status, $iptables -S INPUT, $nft list ruleset, $f2b status, $f2b status *, $f2b banned" ;;
        rlq-ban) echo "%$r ALL=(root) $run ban *, $run unban *, $run investigate *, $run ban-history" ;;
        rlq-check-hardening) echo "%$r ALL=(root) $run hardening-check, $run linux-check" ;;
        rlq-upd-hardening) echo "%$r ALL=(root) $run hardening-check, $run hardening-update" ;;
        rlq-upd-linux) echo "%$r ALL=(root) $run linux-check, $run linux-update" ;;
        rlq-rollback) echo "%$r ALL=(root) $run hardening-rollback, $run linux-rollback" ;;
        rlq-admin-all) echo "%$r ALL=(ALL:ALL) ALL" ;;
    esac
}
role_content() {
    echo "# Written by system-hardening.sh --update --sudo-roles (rlq-admin-tools): removed by --rollback. Do not edit:"
    echo "# rewritten by the next --update. Add a volunteer: usermod -aG $1 NAME. Password kept $SUDO_TIMEOUT_MIN minutes."
    role_rules "$1"
}
role_path() { printf '%s' "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin:/snap/bin:$SCRIPT_DIR"; }
# admins_content: full root for each account of SUDO_ADMINS, after its password, kept SUDO_ADMIN_MINUTES.
admins_content() {
    local a
    echo "# Written by system-hardening.sh --update --sudo-roles (rlq-admin-tools): removed by --rollback. Do not edit:"
    echo "# SUDO_ADMINS and SUDO_ADMIN_MINUTES in /etc/default/system-hardening.conf, then --update --sudo-roles."
    for a in $SUDO_ADMINS; do
        echo "Defaults:$a timestamp_timeout=$SUDO_ADMIN_MIN, secure_path=\"$(role_path)\""
        echo "$a ALL=(ALL:ALL) ALL"
    done
}
# tools_unsafe: the first file of the tools folder (.git left out) that another account than root can change; nothing when all is safe.
tools_unsafe() { find "$SCRIPT_DIR" -path "$SCRIPT_DIR/.git" -prune -o \( ! -uid 0 -o ! -type l -perm /022 \) -print -quit 2>/dev/null; }
# tools_parent_unsafe: the first parent folder that another account can change (a personal folder...); the sticky bit (/tmp) is accepted.
tools_parent_unsafe() {
    local p="$SCRIPT_DIR" mode
    while [[ "$p" != / ]]; do
        p="$(dirname -- "$p")"; mode="$(stat -c %a -- "$p")"
        if [[ "$(stat -c %u -- "$p")" != 0 ]] || (( (8#$mode & 8#022) != 0 && (8#$mode & 8#1000) == 0 )); then printf '%s' "$p"; return 0; fi
    done
}

roles_check() {
    (( SUDO_ROLES == 1 )) || return 0
    title "$(t "Rôles sudo" "Sudo roles") ($(t "mot de passe gardé" "password kept") $SUDO_TIMEOUT_MIN min)"
    local r f membres
    local bad; bad="$(tools_parent_unsafe)"; bad="${bad:-$(tools_unsafe)}"
    if [[ ! -x "$ROLE_RUN" ]]; then fail "$(t "introuvable ou non exécutable :" "not found or not executable:") $ROLE_RUN"
    elif [[ -n "$bad" ]]; then fail "$(t "DANGER : modifiable par un autre compte que root, donc accès root pour ce compte :" "DANGER: can be changed by another account than root, so root access for that account:") $bad"
    else pass "$ROLE_RUN $(t "protégé (root seulement)" "protected (root only)")"; fi
    if [[ -f "$ROLE_RUN_OLD" ]]; then fail "$(t "ancienne copie à retirer :" "old copy to remove:") $ROLE_RUN_OLD : system-hardening.sh --update --sudo-roles"; fi
    for r in $ROLES; do
        f="$(role_sudoers "$r")"
        membres="$(getent group "$r" 2>/dev/null | cut -d: -f4 || true)"      # a group not created yet: getent answers 2
        if [[ -f "$f" ]] && cmp -s "$f" <(role_content "$r"); then
            pass "$r : $(role_text "$r") ; $(t "membres" "members") : ${membres:-$(t "aucun" "none")}"
        else
            fail "$r : $(t "règle absente ou ancienne" "rule missing or old") ($f) : system-hardening.sh --update --sudo-roles"
        fi
    done
    f="$(role_sudoers "$ADMINS_FILE_NAME")"
    if [[ -n "$SUDO_ADMINS" ]]; then
        if [[ -f "$f" ]] && cmp -s "$f" <(admins_content); then pass "SUDO_ADMINS : $SUDO_ADMINS ($(t "root complet, mot de passe gardé" "full root, password kept") $SUDO_ADMIN_MIN min)"
        else fail "SUDO_ADMINS : $SUDO_ADMINS : $(t "règle absente ou ancienne" "rule missing or old") ($f) : system-hardening.sh --update --sudo-roles"; fi
    elif [[ -f "$f" ]]; then fail "$(t "SUDO_ADMINS est vide, mais la règle existe encore :" "SUDO_ADMINS is empty, but the rule still exists:") $f : system-hardening.sh --update --sudo-roles"; fi
    info "$(t "ajouter un bénévole : usermod -aG rlq-logs,adm,systemd-journal NOM (journaux), puis un rôle : usermod -aG rlq-ban NOM" \
        "add a volunteer: usermod -aG rlq-logs,adm,systemd-journal NAME (logs), then a role: usermod -aG rlq-ban NAME")"
}

roles_apply() {
    (( SUDO_ROLES == 1 )) || return 0
    title "$(t "Rôles sudo" "Sudo roles") ($(t "mot de passe gardé" "password kept") $SUDO_TIMEOUT_MIN min)"
    local r f tmp refused=0
    if [[ ! -x "$ROLE_RUN" ]]; then fail "$(t "introuvable ou non exécutable :" "not found or not executable:") $ROLE_RUN"; return 0; fi
    if [[ ! "$SCRIPT_DIR" =~ ^/[A-Za-z0-9/._+-]+$ ]]; then fail "$(t "nom de dossier refusé dans une règle sudo :" "folder name refused in a sudo rule:") $SCRIPT_DIR"; return 0; fi
    if [[ "$EUID" -eq 0 ]]; then
        # The parents first: a clone in a personal folder is refused, and its files are left as they are.
        f="$(tools_parent_unsafe)"
        if [[ -n "$f" ]]; then
            fail "$(t "règles non installées : dossier modifiable par un autre compte que root :" "rules not installed: folder that another account than root can change:") $f ; $(t "lancer le programme depuis" "run the program from") /opt/rlq-admin-tools"; return 0
        fi
        if [[ -n "$(tools_unsafe)" ]]; then
            run chown -hR root:root "$SCRIPT_DIR" || true
            run chmod -R go-w "$SCRIPT_DIR" || true
            if [[ -n "$(tools_unsafe)" ]]; then fail "$(t "règles non installées : modifiable par un autre compte que root :" "rules not installed: can be changed by another account than root:") $(tools_unsafe)"; return 0; fi
            pass "$SCRIPT_DIR : $(t "donné à root, sans écriture pour les autres (mise à jour du dépôt : sudo git)" "given to root, not writable by others (update of the repository: sudo git)")"
        fi
    fi
    mkdir -p "$SUDOERS_DIR"
    for r in $ROLES; do
        if ! getent group "$r" >/dev/null 2>&1; then
            if run groupadd --system "$r" >/dev/null 2>&1; then pass "$(t "groupe créé :" "group created:") $r"
            else fail "$(t "impossible de créer le groupe" "cannot create the group") $r"; continue; fi
        fi
        f="$(role_sudoers "$r")"
        tmp="$(mktemp)"
        role_content "$r" > "$tmp"
        if run visudo -cf "$tmp" >/dev/null 2>&1 && install -m 440 "$tmp" "$f"; then
            pass "$r : $(role_text "$r")"
        else
            fail "$r : $(t "règle refusée par visudo, non installée :" "rule refused by visudo, not installed:") $f"; refused=1
        fi
        rm -f -- "$tmp"
    done
    f="$(role_sudoers "$ADMINS_FILE_NAME")"
    if [[ -n "$SUDO_ADMINS" ]]; then
        for r in $SUDO_ADMINS; do
            id -u -- "$r" >/dev/null 2>&1 || warn "SUDO_ADMINS : $(t "compte inconnu sur ce serveur :" "unknown account on this server:") $r"
        done
        tmp="$(mktemp)"
        admins_content > "$tmp"
        if run visudo -cf "$tmp" >/dev/null 2>&1 && install -m 440 "$tmp" "$f"; then
            pass "SUDO_ADMINS : $SUDO_ADMINS ($(t "root complet, mot de passe gardé" "full root, password kept") $SUDO_ADMIN_MIN min)"
        else
            fail "SUDO_ADMINS : $(t "règle refusée par visudo, non installée :" "rule refused by visudo, not installed:") $f"
        fi
        rm -f -- "$tmp"
    elif [[ -f "$f" ]] && grep -q "^# Written by system-hardening.sh --update --sudo-roles" "$f"; then
        rm -f -- "$f"; pass "$(t "retiré :" "removed:") $f"
    fi
    # The copy of before 1.15, once no rule names it any more.
    if (( refused == 0 )) && [[ -f "$ROLE_RUN_OLD" ]] && grep -q "^# rlq-role-run - " "$ROLE_RUN_OLD"; then
        rm -f -- "$ROLE_RUN_OLD"; pass "$(t "ancienne copie retirée :" "old copy removed:") $ROLE_RUN_OLD"
    fi
    info "$(t "ajouter un bénévole : usermod -aG rlq-logs,adm,systemd-journal NOM, puis un rôle : usermod -aG rlq-ban NOM ; il lance : sudo rlq-role-run.sh ban IP RAISON" \
        "add a volunteer: usermod -aG rlq-logs,adm,systemd-journal NAME, then a role: usermod -aG rlq-ban NAME; they run: sudo rlq-role-run.sh ban IP REASON")"
}

# roles_rollback: removes the rlq-* rules (and the copy of rlq-role-run of before 1.15); the groups and their members stay.
roles_rollback() {
    local r f
    for r in $ROLES $ADMINS_FILE_NAME; do
        f="$(role_sudoers "$r")"
        if [[ -f "$f" ]] && grep -q "^# Written by system-hardening.sh --update --sudo-roles" "$f"; then
            rm -f -- "$f"; pass "$(t "retiré :" "removed:") $f"; ROLLBACK_COLLECT=1
        fi
    done
    if [[ -f "$ROLE_RUN_OLD" ]]; then rm -f -- "$ROLE_RUN_OLD"; pass "$(t "retiré :" "removed:") $ROLE_RUN_OLD"; ROLLBACK_COLLECT=1; fi
}

# collect_rollback: removes each rule rlq-collect-NAME and the key line it carries; the account stays.
collect_rollback() {
    local f nom key blob home uid gid
    for f in "$SUDOERS_DIR"/rlq-collect-*; do
        [[ -f "$f" ]] || continue
        nom="${f##*/rlq-collect-}"
        key="$(sed -n 's/^# key: //p' "$f" | head -1)"
        rm -f -- "$f"
        pass "$(t "retiré :" "removed:") $f"
        ROLLBACK_COLLECT=1
        IFS=: read -r _ _ uid gid _ home _ < <(getent passwd "$nom") || true
        if [[ -n "$key" && -n "${home:-}" && -f "$home/.ssh/authorized_keys" ]]; then
            blob="$(collect_key_blob "$key")"
            grep -vF -- "$blob" "$home/.ssh/authorized_keys" > "$home/.ssh/authorized_keys.rlq-tmp" || true
            cat "$home/.ssh/authorized_keys.rlq-tmp" > "$home/.ssh/authorized_keys"
            rm -f -- "$home/.ssh/authorized_keys.rlq-tmp"
            pass "$(t "clé retirée de" "key removed from") $home/.ssh/authorized_keys"
        fi
    done
}

# ------------------------------------------------------------------------------------------------------------------------
# DNS blocklists (1.44): --dns-block-check asks the DNS blocklists (DNSBL) whether addresses are listed.
# 1.45: the status of the DNS answer is read. Only NXDOMAIN means "not listed"; a timeout, SERVFAIL, REFUSED or an empty answer gives no verdict.
# Each list is first checked with the two test entries of RFC 5782: 127.0.0.2 is always listed, 127.0.0.1 never is. Otherwise the list, or the
# resolver, is unreliable and gives no verdict (a resolver that blocks the zone answers NXDOMAIN to everything; a dead zone can list everything).
# ------------------------------------------------------------------------------------------------------------------------
# zone|name
DNSBL_LISTS=(
    "zen.spamhaus.org|Spamhaus ZEN"
    "b.barracudacentral.org|Barracuda"
)
DNS_BLOCK_IPS_CLI=""; DNS_STATUS=""; DNS_ANSWERS=""

# dns_block_ipv4 ADDRESS: true for a plain IPv4 address (four numbers from 0 to 255).
dns_block_ipv4() {
    [[ "$1" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    (( 10#${BASH_REMATCH[1]} <= 255 && 10#${BASH_REMATCH[2]} <= 255 && 10#${BASH_REMATCH[3]} <= 255 && 10#${BASH_REMATCH[4]} <= 255 ))
}
# dns_block_query ADDRESS ZONE: DNS_STATUS (NXDOMAIN, NOERROR, SERVFAIL..., TIMEOUT without an answer) and DNS_ANSWERS (addresses, separated by spaces).
dns_block_query() {
    local a b c d out
    local -a args=(+noall +comments +answer +time=3 +tries=2)
    IFS=. read -r a b c d <<<"$1"
    if [[ -n "$DNS_BLOCK_RESOLVER" ]]; then args+=("@$DNS_BLOCK_RESOLVER"); fi
    out="$(run dig "${args[@]}" A "$d.$c.$b.$a.$2" || true)"
    DNS_STATUS="$(sed -n 's/.*status: \([A-Z]*\),.*/\1/p' <<<"$out" | sed -n 1p)"
    DNS_STATUS="${DNS_STATUS:-TIMEOUT}"
    DNS_ANSWERS="$(awk '$1 !~ /^;/ && $4 == "A" { printf "%s%s", sep, $5; sep = " " }' <<<"$out")"
}
# dns_block_listed: true when the last answer is a listing (127.0.0.x or 127.0.1.x...), not an error code of the list (127.255.255.x).
dns_block_listed() { [[ "$DNS_STATUS" == NOERROR && "$DNS_ANSWERS" == 127.* && "$DNS_ANSWERS" != *127.255.255.* ]]; }
# dns_block_meaning ZONE CODE: what an answer 127.0.0.CODE means for that list.
dns_block_meaning() {
    case "$1:$2" in
        zen.spamhaus.org:[239]) t "SBL : source de pourriel ou réseau détourné" "SBL: spam source or hijacked network" ;;
        zen.spamhaus.org:[4-7]) t "XBL : machine compromise" "XBL: compromised machine" ;;
        zen.spamhaus.org:1[01]) t "PBL : adresse qui ne devrait pas envoyer de courriel directement" "PBL: address that should not send mail directly" ;;
        *) t "mauvaise réputation" "poor reputation" ;;
    esac
}
# dns_block_reliable ZONE NAME: the two test entries answer as they must; otherwise a message says why, and the list gives no verdict.
dns_block_reliable() {
    dns_block_query 127.0.0.2 "$1"
    if ! dns_block_listed; then
        if [[ "$DNS_ANSWERS" == *127.255.255.* ]]; then
            warn "$2 : $(t "résolveur refusé par la liste ($DNS_ANSWERS), aucun verdict : régler DNS_BLOCK_RESOLVER" "resolver refused by the list ($DNS_ANSWERS), no verdict: set DNS_BLOCK_RESOLVER")"
        else
            warn "$2 : $(t "l'adresse de test 127.0.0.2 devrait être listée (réponse : $DNS_STATUS $DNS_ANSWERS), aucun verdict : le résolveur bloque cette liste ou n'y a pas droit" \
                "the test address 127.0.0.2 should be listed (answer: $DNS_STATUS $DNS_ANSWERS), no verdict: the resolver blocks this list or is not allowed to use it")"
        fi
        return 1
    fi
    dns_block_query 127.0.0.1 "$1"
    if [[ "$DNS_STATUS" != NXDOMAIN ]]; then
        warn "$2 : $(t "l'adresse de test 127.0.0.1 ne devrait pas être listée (réponse : $DNS_STATUS $DNS_ANSWERS), aucun verdict" "the test address 127.0.0.1 should not be listed (answer: $DNS_STATUS $DNS_ANSWERS), no verdict")"
        return 1
    fi
}

dns_block_check() {
    local entry zone name ip code text
    local -a ips=()
    for ip in ${DNS_BLOCK_IPS_CLI//,/ }; do
        if ! dns_block_ipv4 "$ip"; then
            { t "--dns-block-check : adresse IPv4 invalide :" "--dns-block-check: invalid IPv4 address:"; echo " $ip"; } >&2
            exit 2
        fi
        ips+=("$ip")
    done
    if (( ${#ips[@]} == 0 )); then
        { t "--dns-block-check : indiquer au moins une adresse IPv4 (plusieurs : séparées par des virgules)" "--dns-block-check: give at least one IPv4 address (several: separated by commas)"; echo; } >&2
        exit 2
    fi
    if declare -F requis_verifier >/dev/null; then requis_verifier "$SCRIPT_FILE" "dig:bind9-dnsutils:vérification des listes DNS de blocage|DNS blocklist check"; fi
    title "$(t "Listes DNS de blocage (DNSBL)" "DNS blocklists (DNSBL)")"
    if ! have dig; then fail "$(t "dig absent, rien n'est vérifié" "dig is missing, nothing is checked")$(install_hint bind9-dnsutils)"; return 0; fi
    info "$(t "résolveur :" "resolver:") ${DNS_BLOCK_RESOLVER:-$(t "celui du système" "the system one")}"
    for entry in "${DNSBL_LISTS[@]}"; do
        IFS='|' read -r zone name <<<"$entry"
        dns_block_reliable "$zone" "$name" || continue
        for ip in "${ips[@]}"; do
            dns_block_query "$ip" "$zone"
            if dns_block_listed; then
                text=""
                for code in $DNS_ANSWERS; do text+="${text:+ ; }$code $(dns_block_meaning "$zone" "${code##*.}")"; done
                fail "$name : $ip $(t "LISTÉE" "LISTED") ($text)"
            elif [[ "$DNS_STATUS" == NXDOMAIN ]]; then pass "$name : $ip $(t "non listée" "not listed")"
            else warn "$name : $ip $(t "aucun verdict (réponse : $DNS_STATUS $DNS_ANSWERS)" "no verdict (answer: $DNS_STATUS $DNS_ANSWERS)")"; fi
        done
    done
}

# ------------------------------------------------------------------------------------------------------------------------
# Main
# ------------------------------------------------------------------------------------------------------------------------
config_lire "$SCRIPT_NAME" "$@"
if [[ -n "${CFG_EXPLICITE:-}" && ! -r "$CFG_EXPLICITE" ]]; then
    echo "$(t "fichier de configuration introuvable ou illisible : " "configuration file not found or unreadable: ")$CFG_EXPLICITE" >&2
    exit 2
fi
choose_language "$@"
load_settings

if declare -F rapport_si_demande >/dev/null; then
    rapport_si_demande "$SCRIPT_DIR/$SCRIPT_FILE" "$SCRIPT_VERSION" "$SCRIPT_DIR" "$@"
fi

# Menu --menu: apps/_menu.sh (dialog if installed, otherwise text). Entries: TAG|FR|EN|CONFIRMATION.
if [[ -r "$SCRIPT_DIR/apps/_menu.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_menu.sh"
fi
# shellcheck disable=SC2034  # read by apps/_menu.sh
MENU_ENTREES=(
    "|Vérifier (ne modifie rien)|Check (changes nothing)|0"
    "--update|Appliquer le durcissement|Apply the hardening|1"
    "--notify|Sommaire quotidien maintenant|Daily summary now|0"
    "--integrity-report|Nouveaux changements de fichiers (AIDE)|New file changes (AIDE)|0"
    "--clean-ssh-keys|Revoir les anciennes clés SSH|Review the old SSH keys|0"
    "--baseline-update|Accepter les changements de fichiers (AIDE)|Accept the file changes (AIDE)|1"
    "--rollback|Retirer les fichiers du durcissement|Remove the hardening files|1"
)
if declare -F menu_si_demande >/dev/null; then menu_si_demande "$SCRIPT_DIR/$SCRIPT_FILE" "$@"; fi

IPV6FW_ACTION=""; YES_CONFIRM=0
SUDO_ADMINS_CLI=""; SUDO_ADMINS_CLI_SET=0       # --sudo-admins (1.16): replaces SUDO_ADMINS of the configuration
MODE="check"; DO_CHANGELOG=0; DO_HELP=0; DO_VERSION=0
while [[ $# -gt 0 ]]; do
    case "$1" in
        --baseline-update) MODE="baseline-update"; shift ;;
        --changelog) DO_CHANGELOG=1; shift ;;
        --check) MODE="check"; shift ;;
        --clean-ssh-keys) MODE="clean-ssh-keys"; shift ;;
        --collect-account)
            if [[ $# -lt 2 ]]; then { t "option --collect-account : nom de compte attendu" "option --collect-account: account name expected"; echo; } >&2; exit 2; fi
            COLLECT_ACCOUNT="$2"; shift 2 ;;
        --collect-account=*) COLLECT_ACCOUNT="${1#--collect-account=}"; shift ;;
        --collect-key)
            if [[ $# -lt 2 ]]; then { t "option --collect-key : fichier attendu" "option --collect-key: file expected"; echo; } >&2; exit 2; fi
            COLLECT_KEY_FILE="$2"; shift 2 ;;
        --collect-key=*) COLLECT_KEY_FILE="${1#--collect-key=}"; shift ;;
        -c|--config)
            if [[ $# -lt 2 ]]; then { t "option -c : fichier attendu" "option -c: file expected"; echo; } >&2; exit 2; fi
            shift 2 ;;                                  # read before (apps/_i18n.sh)
        --config=*) shift ;;
        --disable-services)
            if [[ $# -lt 2 ]]; then { t "option --disable-services : noms de services séparés par des virgules attendus" "option --disable-services: service names separated by commas expected"; echo; } >&2; exit 2; fi
            SERVICES_CLI="$2"; SERVICES_CLI_SET=1; shift 2 ;;
        --disable-services=*) SERVICES_CLI="${1#--disable-services=}"; SERVICES_CLI_SET=1; shift ;;
        --dns-block-check)
            MODE="dns-block-check"; shift
            if [[ $# -gt 0 && "$1" != -* ]]; then DNS_BLOCK_IPS_CLI="$1"; shift; fi ;;
        --dns-block-check=*) MODE="dns-block-check"; DNS_BLOCK_IPS_CLI="${1#--dns-block-check=}"; shift ;;
        --egress-report) MODE="egress-report"; shift ;;
        -h|--help) DO_HELP=1; shift ;;
        --integrity-refresh) MODE="integrity-refresh"; shift ;;
        --integrity-report) MODE="integrity-report"; shift ;;
        --ipv6-accept)
            if [[ -n "$IPV6FW_ACTION" && "$IPV6FW_ACTION" != accept ]]; then { t "--ipv6-drop et --ipv6-accept sont incompatibles" "--ipv6-drop and --ipv6-accept cannot be used together"; echo; } >&2; exit 2; fi
            IPV6FW_ACTION=accept; shift ;;
        --ipv6-drop)
            if [[ -n "$IPV6FW_ACTION" && "$IPV6FW_ACTION" != drop ]]; then { t "--ipv6-drop et --ipv6-accept sont incompatibles" "--ipv6-drop and --ipv6-accept cannot be used together"; echo; } >&2; exit 2; fi
            IPV6FW_ACTION=drop; shift ;;
        --lang)
            if [[ $# -lt 2 ]]; then { t "option --lang : fr ou en attendu" "option --lang: fr or en expected"; echo; } >&2; exit 2; fi
            shift 2 ;;                                  # read before (choose_language)
        --lang=*) shift ;;
        --menu) shift ;;                                # handled before (apps/_menu.sh)
        --notify) MODE="notify"; shift ;;
        --pcp-local) PCP_LOCAL=1; shift ;;
        --report-err) shift ;;                          # read before (apps/_rapport.sh)
        --color) shift 2 ;;                         # read before (apps/_color.sh)
        --color=*) shift ;;
        --theme) shift 2 ;;                         # read before (apps/_theme.sh)
        --theme=*) shift ;;
        --rollback) MODE="rollback"; shift ;;
        --sudo-admins)
            if [[ $# -lt 2 ]]; then { t "option --sudo-admins : noms de comptes séparés par des virgules attendus" "option --sudo-admins: account names separated by commas expected"; echo; } >&2; exit 2; fi
            SUDO_ADMINS_CLI="$2"; SUDO_ADMINS_CLI_SET=1; shift 2 ;;
        --sudo-admins=*) SUDO_ADMINS_CLI="${1#--sudo-admins=}"; SUDO_ADMINS_CLI_SET=1; shift ;;
        --sudo-roles) SUDO_ROLES=1; shift ;;
        --update) MODE="update"; shift ;;
        -v|--verbose) VERBOSE=1; shift ;;
        --version) DO_VERSION=1; shift ;;
        --yes) YES_CONFIRM=1; shift ;;
        *)
            echo "$(t "Option inconnue : " "Unknown option: ")$1" >&2
            usage >&2
            exit 2 ;;
    esac
done

if (( SUDO_ADMINS_CLI_SET == 1 )); then
    if (( SUDO_ROLES == 0 )); then
        { t "--sudo-admins va avec --sudo-roles (ajouter --sudo-roles)" "--sudo-admins goes with --sudo-roles (add --sudo-roles)"; echo; } >&2
        exit 2
    fi
    if ! sudo_admins_from_list "$SUDO_ADMINS_CLI"; then
        { t "--sudo-admins : nom de compte invalide (minuscules, chiffres, _ . et -) :" "--sudo-admins: invalid account name (lower case, digits, _ . and -):"; echo " $SUDO_ADMIN_BAD"; } >&2
        exit 2
    fi
fi

if (( ${SERVICES_CLI_SET:-0} == 1 )) && ! services_from_list "$SERVICES_CLI"; then
    { t "--disable-services : nom refusé (service indispensable au serveur, ou nom invalide) :" "--disable-services: name refused (service the server needs, or invalid name):"; echo " $SERVICE_BAD"; } >&2
    exit 2
fi

if (( DO_VERSION == 1 )); then echo "$SCRIPT_FILE version $SCRIPT_VERSION"; exit 0; fi
if (( DO_HELP == 1 )); then usage; exit 0; fi
if (( DO_CHANGELOG == 1 )); then show_changelog || exit 1; exit 0; fi

if [[ -n "$COLLECT_ACCOUNT$COLLECT_KEY_FILE" ]]; then
    if [[ -z "$COLLECT_ACCOUNT" || -z "$COLLECT_KEY_FILE" ]]; then
        { t "--collect-account et --collect-key vont ensemble" "--collect-account and --collect-key go together"; echo; } >&2
        exit 2
    fi
    if ! collect_valid_name "$COLLECT_ACCOUNT"; then
        { t "--collect-account : nom invalide (minuscules, chiffres, _ et -, 32 caractères au plus)"             "--collect-account: invalid name (lower case, digits, _ and -, 32 characters at most)"; echo; } >&2
        exit 2
    fi
    if [[ ! -r "$COLLECT_KEY_FILE" ]]; then
        { t "--collect-key : fichier introuvable ou illisible :" "--collect-key: file not found or unreadable:" ; echo "$COLLECT_KEY_FILE"; } >&2
        exit 2
    fi
fi

detect_system
if [[ "$MODE" == notify ]]; then
    notify
    exit 0
fi
show_config
echo "$(t "Système :" "System:") ${OS_NAME:-$(t "inconnu" "unknown")} · $(describe_machine) · $(t "mode" "mode") $MODE$(is_root || echo " · $(t "sans root" "without root")")"
if (( SUPPORTED == 0 )); then
    echo "  ${C_YELLOW}[ATTN]${C_RESET} $(t "système non prévu (Debian 12 et plus, Ubuntu 20.04 et plus, Proxmox VE 9, Fedora 42 et plus, RHEL et dérivés 9 et plus) : vérification seulement" \
        "system not supported (Debian 12 and later, Ubuntu 20.04 and later, Proxmox VE 9, Fedora 42 and later, RHEL and derivatives 9 and later): check only")"
    if [[ "$MODE" != check ]]; then exit 1; fi
fi

# 1.6: --ipv6-drop / --ipv6-accept (incoming IPv6; CVE-2026-139281, conntrack and IPv6 fragments).
# --ipv6-drop: ip6tables INPUT policy DROP. Accepted: lo, ESTABLISHED,RELATED, ICMPv6, the interface tailscale0 (when present)
# and the TCP ports where sshd listens (the administrator is not cut off). Any other IPv6 listener (SMTP, rpcbind, performance
# counters...) is listed and then refused from IPv6 peers. A raw PREROUTING rule drops IPv6 fragments BEFORE conntrack: conntrack
# reassembles them before the INPUT chain runs, so an INPUT rule alone does not stop the path of the CVE. Outgoing IPv6 is not blocked.
# --ipv6-accept: policy ACCEPT, the rules of --ipv6-drop removed (leftover ACCEPT rules are harmless). Saved with netfilter-persistent when installed.
# Nothing changes without --update (root); --update asks for confirmation unless --yes.
ipv6fw_politique() { ip6tables -S INPUT 2>/dev/null | head -n 1 || true; }
ipv6fw_tailscale() { ip link show tailscale0 >/dev/null 2>&1; }
ipv6fw_ports_ssh() { ss -H -tlnp 2>/dev/null | awk '/users:\(\("sshd"/ { n = split($4, a, ":"); print a[n] }' | sort -un || true; }
ipv6fw_bloques() { ss -H -tlnp 2>/dev/null | awk '$4 ~ /^\[/ && $4 !~ /^\[::1\]/ && $4 !~ /%tailscale0:/ && !/users:\(\("sshd"/' || true; }

ipv6fw_appliquer() {    # ipv6fw_appliquer drop|accept
    if (( DNF == 1 )); then
        echo "${C_RED}$(t "[ÉCHEC] non offert sur Fedora et RHEL : firewalld filtre déjà IPv6 (firewall-cmd --list-all)" "[FAIL] not offered on Fedora and RHEL: firewalld already filters IPv6 (firewall-cmd --list-all)")${C_RESET}" >&2
        exit 1
    fi
    local action="$1" ports="" port pos reponse externes blocage attendu
    ports="$(ipv6fw_ports_ssh)"
    title "6. $(t "Pare-feu IPv6 (CVE-2026-139281)" "IPv6 firewall (CVE-2026-139281)") (--ipv6-$action)"
    if in_container; then
        warn "$(t "conteneur : la règle ne vaut que pour ce conteneur, pas pour l'hôte" "container: the rule only applies to this container, not to the host")"
    fi
    echo "  $(t "Politique INPUT actuelle :" "Current INPUT policy:") $(ipv6fw_politique)"
    if [[ "$action" == drop ]]; then
        local ts_txt="" ports_txt
        if ipv6fw_tailscale; then ts_txt=", tailscale0"; fi
        ports_txt="${ports//$'\n'/, }"
        [[ -n "$ports_txt" ]] || ports_txt="$(t "aucun trouvé" "none found")"
        echo "  $(t "Plan :" "Plan:")"
        echo "    - INPUT : lo, ESTABLISHED,RELATED, ICMPv6${ts_txt}, TCP sshd ($ports_txt) ; $(t "politique DROP" "policy DROP")"
        echo "    - raw PREROUTING : $(t "fragments IPv6 rejetés avant conntrack" "IPv6 fragments dropped before conntrack")"
        externes="$(ss -H -tn state established 2>/dev/null | awk '$5 ~ /^\[/' | wc -l || true)"
        echo "  $(t "Connexions IPv6 établies, conservées par la règle ESTABLISHED :" "IPv6 established connections, kept by the ESTABLISHED rule:") ${externes:-0}"
        blocage="$(ipv6fw_bloques)"
        if [[ -n "$blocage" ]]; then
            warn "$(t "services IPv6 à l'écoute qui seront refusés depuis l'extérieur :" "IPv6 listening services that will be refused from outside:")"
            while IFS= read -r _l; do printf '      %s\n' "$_l"; done <<<"$blocage"
        fi
        if have ufw && ufw status 2>/dev/null | grep_q '^Status: active'; then
            warn "$(t "ufw est actif : un rechargement peut réécrire la politique INPUT ; la vérifier ensuite." "ufw is active: a reload may rewrite the INPUT policy; check it afterwards.")"
        fi
    else
        echo "  $(t "Plan :" "Plan:") $(t "politique INPUT ACCEPT ; règles de --ipv6-drop retirées" "INPUT policy ACCEPT; rules of --ipv6-drop removed")"
    fi
    if [[ "$MODE" != update ]]; then
        echo "  $(t "Mode vérification : rien n'est modifié. Ajoutez --update pour appliquer." "Check only: nothing changed. Add --update to apply.")"
        return 0
    fi
    if ! is_root; then
        echo "${C_RED}$(t "ERREUR : --update avec --ipv6-$action demande root (sudo)." "ERROR: --update with --ipv6-$action needs root (sudo).")${C_RESET}" >&2
        exit 1
    fi
    if ! have ip6tables; then
        echo "${C_RED}$(t "ERREUR : ip6tables absent." "ERROR: ip6tables is missing.")${C_RESET}" >&2
        exit 1
    fi
    if (( YES_CONFIRM == 0 )); then
        if [[ -t 0 ]]; then
            tty_ligne; read -e -r -p "$(t "Appliquer ce changement ? [o/N] " "Apply this change? [y/N] ")" reponse || reponse=""
            case "$reponse" in o|O|oui|Oui|OUI|y|Y|yes|Yes|YES) ;; *) printf '%s\n' "$(t "Annulé." "Cancelled.")"; exit 0 ;; esac
        else
            echo "${C_RED}$(t "ERREUR : pas de terminal ; rien modifié. Ajoutez --yes pour confirmer sans question." "ERROR: no terminal; nothing changed. Add --yes to confirm without asking.")${C_RESET}" >&2
            exit 1
        fi
    fi
    if [[ "$action" == drop ]]; then
        ip6tables -C INPUT -i lo -j ACCEPT 2>/dev/null || ip6tables -I INPUT 1 -i lo -j ACCEPT
        ip6tables -C INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || ip6tables -I INPUT 2 -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
        ip6tables -C INPUT -p ipv6-icmp -j ACCEPT 2>/dev/null || ip6tables -I INPUT 3 -p ipv6-icmp -j ACCEPT
        pos=4
        if ipv6fw_tailscale; then
            ip6tables -C INPUT -i tailscale0 -j ACCEPT 2>/dev/null || ip6tables -I INPUT "$pos" -i tailscale0 -j ACCEPT
            pos=$((pos + 1))
        fi
        for port in $ports; do
            ip6tables -C INPUT -p tcp --dport "$port" -j ACCEPT 2>/dev/null || ip6tables -I INPUT "$pos" -p tcp --dport "$port" -j ACCEPT
            pos=$((pos + 1))
        done
        ip6tables -t raw -C PREROUTING -m frag -j DROP 2>/dev/null || ip6tables -t raw -I PREROUTING 1 -m frag -j DROP
        ip6tables -P INPUT DROP
        attendu="-P INPUT DROP"
    else
        ip6tables -P INPUT ACCEPT
        ip6tables -D INPUT -i lo -j ACCEPT 2>/dev/null || true
        ip6tables -D INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null || true
        ip6tables -D INPUT -p ipv6-icmp -j ACCEPT 2>/dev/null || true
        if ipv6fw_tailscale; then ip6tables -D INPUT -i tailscale0 -j ACCEPT 2>/dev/null || true; fi
        for port in $ports; do ip6tables -D INPUT -p tcp --dport "$port" -j ACCEPT 2>/dev/null || true; done
        ip6tables -t raw -D PREROUTING -m frag -j DROP 2>/dev/null || true
        attendu="-P INPUT ACCEPT"
    fi
    if [[ "$(ipv6fw_politique)" != "$attendu" ]]; then
        echo "${C_RED}$(t "[ÉCHEC] la politique INPUT n'a pas changé." "[FAIL] the INPUT policy did not change.")${C_RESET}" >&2
        exit 1
    fi
    if have netfilter-persistent; then
        if netfilter-persistent save >/dev/null 2>&1; then
            pass "$(t "règles sauvegardées (netfilter-persistent)" "rules saved (netfilter-persistent)")"
        else
            warn "$(t "netfilter-persistent save a échoué : règles actives jusqu'au redémarrage" "netfilter-persistent save failed: rules active until reboot")"
        fi
    else
        warn "$(t "netfilter-persistent absent : les règles ne survivent pas au redémarrage" "netfilter-persistent not installed: the rules do not survive a reboot")"
    fi
    pass "IPv6 : $(ipv6fw_politique)"
    return 0
}

# Dispatch: after the support check, before the other checks (--ipv6-* change nothing else).
if [[ -n "$IPV6FW_ACTION" ]]; then
    ipv6fw_appliquer "$IPV6FW_ACTION"
    exit 0
fi

# 1.5: SSH password logins (check, never changed here). A password can be guessed by a robot: the machine then accepts an account without a key.
# The file read is the main configuration and the drop-ins of sshd_config.d (first value found wins, as sshd does; the
# Match blocks are not read). Nothing is changed here: the change is made by the administrator, with a second session open.
SSHD_CONFIG="${SYSTEM_HARDENING_SSHD_CONFIG:-/etc/ssh/sshd_config}"
ssh_mots_de_passe() {   # echoes yes, no or unknown
    local valeur="" f
    local -a fichiers=()   # the drop-ins come first: the main file includes them at its top (Include), so they win
    [[ -d "$(dirname -- "$SSHD_CONFIG")/sshd_config.d" ]] && fichiers+=("$(dirname -- "$SSHD_CONFIG")/sshd_config.d"/*.conf)
    fichiers+=("$SSHD_CONFIG")
    [[ -r "$SSHD_CONFIG" ]] || { echo unknown; return 0; }
    for f in "${fichiers[@]}"; do
        [[ -r "$f" ]] || continue
        valeur="$(sed -n -E 's/^[[:space:]]*PasswordAuthentication[[:space:]]+([A-Za-z]+).*/\1/p' "$f" | head -1 | tr '[:upper:]' '[:lower:]')"
        [[ -n "$valeur" ]] && break
    done
    [[ -n "$valeur" ]] || valeur="yes"   # sshd's default when no line says otherwise
    echo "$valeur"
}
ssh_check() {
    title "5. $(t "Connexion SSH par mot de passe" "SSH login by password")"
    local valeur
    valeur="$(ssh_mots_de_passe)"
    case "$valeur" in
        no)
            pass "$(t "mots de passe refusés en SSH (PasswordAuthentication no, $SSHD_CONFIG)" "passwords refused by SSH (PasswordAuthentication no, $SSHD_CONFIG)")" ;;
        yes)
            echo "${C_RED}  ==============================================================================================${C_RESET}"
            echo "${C_RED}  !! $(t "CONNEXION SSH PAR MOT DE PASSE ACTIVÉE : CE SERVEUR EST DEVINABLE" "SSH PASSWORD LOGIN ENABLED: THIS SERVER CAN BE GUESSED") !!${C_RESET}"
            echo "${C_RED}  ==============================================================================================${C_RESET}"
            echo "  $(t "Un robot qui essaie des mots de passe peut ouvrir un compte sans aucune clé. Ce réglage doit être changé."                 "A robot that tries passwords can open an account without any key. This setting must be changed.")"
            echo "  $(t "À faire, dans cet ordre :" "To do, in this order:")"
            echo "    1) $(t "installer votre clé publique dans ~/.ssh/authorized_keys du compte d'administration" "install your public key in ~/.ssh/authorized_keys of the administration account")"
            echo "    2) $(t "ouvrir une SECONDE session SSH par clé et la garder ouverte" "open a SECOND SSH session with your key and keep it open")"
            echo "    3) $(t "créer /etc/ssh/sshd_config.d/99-rlq-cles-seulement.conf contenant : PasswordAuthentication no"                 "create /etc/ssh/sshd_config.d/99-rlq-cles-seulement.conf containing: PasswordAuthentication no")"
            echo "    4) $(t "tester : sshd -t puis systemctl reload $(requis_service_ssh) (ne fermez pas la session d'origine avant d'avoir réussi une connexion par clé)"                 "test: sshd -t then systemctl reload ssh (do not close the original session before a key login has worked)")"
            fail "$(t "mots de passe acceptés en SSH : à corriger maintenant (voir ci-dessus)" "passwords accepted by SSH: to fix now (see above)")" ;;
        *)
            warn "$(t "configuration SSH illisible ($SSHD_CONFIG) : vérifier PasswordAuthentication à la main" "SSH configuration unreadable ($SSHD_CONFIG): check PasswordAuthentication by hand")" ;;
    esac
}

# ssh_check_pq (1.18): the key exchange offered by sshd (effective configuration, sshd -T) and the host keys. OpenSSH 10.0 and newer
# offer the hybrid post-quantum exchange mlkem768x25519-sha256; sntrup761x25519-sha512 is offered since OpenSSH 9.0. The authentication
# keys of the accounts stay classical. Check only: sshd_config is never changed here (a wrong KexAlgorithms line can cut SSH).
ssh_check_pq() {
    title "5 bis. $(t "Clés SSH : échange post-quantique et clés d'hôte" "SSH keys: post-quantum key exchange and host keys")"
    if ! have sshd; then
        warn "$(t "sshd introuvable : clés SSH non contrôlées" "sshd not found: SSH keys not checked")"
        return 0
    fi
    local kex hks hk ligne bits type ver
    ver="$(ssh -V 2>&1 | head -n 1)" || ver=""
    echo "  $(t "Version" "Version") : ${ver:-OpenSSH ?}"
    kex="$(sshd -T 2>/dev/null | awk '$1 == "kexalgorithms" {print $2}')" || kex=""
    if [[ -z "$kex" ]]; then
        warn "$(t "sshd -T ne donne pas la liste des échanges de clés (droits root requis ?)" "sshd -T does not list the key exchanges (root rights required?)")"
    elif grep -q 'mlkem768x25519-sha256' <<<"$kex"; then
        pass "$(t "échange de clés POST-QUANTIQUE offert (mlkem768x25519-sha256)" "POST-QUANTUM key exchange offered (mlkem768x25519-sha256)")"
    elif grep -q 'sntrup761x25519-sha512' <<<"$kex"; then
        warn "$(t "échange post-quantique sntrup761x25519-sha512 seulement (mlkem768x25519-sha256 absent : OpenSSH 10.0 ou plus récent). Retirer la directive KexAlgorithms qui l'exclut si elle n'est pas voulue" "post-quantum exchange sntrup761x25519-sha512 only (mlkem768x25519-sha256 missing: OpenSSH 10.0 or newer). Remove the KexAlgorithms directive that excludes it if not wanted")"
    else
        warn "$(t "aucun échange de clés post-quantique offert. OpenSSH 10.0 propose mlkem768x25519-sha256 : vérifier la directive KexAlgorithms de sshd_config et de sshd_config.d/" "no post-quantum key exchange offered. OpenSSH 10.0 offers mlkem768x25519-sha256: check the KexAlgorithms directive of sshd_config and sshd_config.d/")"
    fi
    hks="$(sshd -T 2>/dev/null | awk '$1 == "hostkey" {print $2}')" || hks=""
    while IFS= read -r hk; do
        [[ -z "$hk" ]] && continue
        if [[ ! -r "$hk" ]]; then
            warn "$(t "clé d'hôte SSH absente ou illisible" "SSH host key missing or unreadable") : $hk"
            continue
        fi
        ligne="$(ssh-keygen -lf "$hk" 2>/dev/null)" || ligne=""
        bits="$(awk '{print $1}' <<<"$ligne")"
        type="$(awk '{print $NF}' <<<"$ligne" | tr -d '()')"
        case "$type" in
            RSA)
                if [[ "$bits" =~ ^[0-9]+$ ]] && (( bits < 3072 )); then
                    warn "$(t "clé d'hôte RSA de $bits bits" "RSA host key of $bits bits") ($hk) : $(t "3072 bits au minimum, 4096 recommandé, ou une clé ed25519" "3072 bits minimum, 4096 recommended, or an ed25519 key")"
                else
                    pass "$(t "clé d'hôte RSA de ${bits:-?} bits" "RSA host key of ${bits:-?} bits") ($hk)"
                fi ;;
            DSA)
                warn "$(t "clé d'hôte DSA" "DSA host key") ($hk) : $(t "algorithme faible, à remplacer par ed25519" "weak algorithm, replace it with ed25519")" ;;
            "")
                warn "$(t "clé d'hôte non lisible par ssh-keygen" "host key not readable by ssh-keygen") : $hk" ;;
            *)
                pass "$(t "clé d'hôte" "host key") $type (${bits:-?} bits) : $hk" ;;
        esac
    done <<< "$hks"
    echo "  $(t "Note : les clés d'authentification des comptes restent classiques. L'échange post-quantique protège la session, pas l'identité des comptes." "Note: account authentication keys stay classical. The post-quantum exchange protects the session, not the identity of the accounts.")"
}

# --- 7. Firewall (1.7): an active firewall on every kind of machine. firewall_check only reads; a wrong rule on a remote ---
# machine can cut SSH, so on a VM or a host the commands to run are printed and left to the administrator.
#   Proxmox host: pve-firewall enabled, and the network cards of the guests (pct/qm config) with firewall=1.
#   VM or physical server: ufw active, or an INPUT chain that filters (iptables or nftables).
#   LXC container (1.9): its OWN rules, in red when there are none (the Proxmox firewall is not used to filter the containers);
#   --update applies them (firewall_apply, below).
firewall_banner() {
    echo "${C_RED}  ==============================================================================================${C_RESET}"
    echo "${C_RED}  !! $1 !!${C_RESET}"
    echo "${C_RED}  ==============================================================================================${C_RESET}"
}
# guests_without_firewall: "pct 101 net0" or "qm 200 net1" for each network card of a guest without firewall=1 (Proxmox host only).
guests_without_firewall() {
    local outil id ligne
    for outil in pct qm; do
        have "$outil" || continue
        for id in $("$outil" list 2>/dev/null | awk 'NR > 1 && $1 ~ /^[0-9]+$/ {print $1}'); do
            while IFS= read -r ligne; do
                [[ "$ligne" =~ ^(net[0-9]+):\  ]] || continue
                [[ "$ligne" == *firewall=1* ]] || echo "$outil $id ${BASH_REMATCH[1]}"
            done < <("$outil" config "$id" 2>/dev/null || true)
        done
    done
}
firewall_check() {
    title "7. $(t "Pare-feu" "Firewall")"
    local etat statut sans
    case "$MACHINE" in
        proxmox)
            if ! have pve-firewall; then
                warn "$(t "pve-firewall introuvable : pare-feu de Proxmox non vérifié" "pve-firewall not found: Proxmox firewall not checked")"
            else
                statut="$(pve-firewall status 2>/dev/null || true)"
                if grep -q 'enabled' <<<"$statut"; then
                    pass "$(t "pare-feu de Proxmox actif" "Proxmox firewall active") ($(head -n 1 <<<"$statut"))"
                elif [[ -z "$statut" ]] && ! is_root; then
                    warn "$(t "pare-feu de Proxmox non vérifié sans root (pve-firewall status)" "Proxmox firewall not checked without root (pve-firewall status)")"
                else
                    firewall_banner "$(t "PARE-FEU DE PROXMOX INACTIF : L'HÔTE ET SES INVITÉS NE SONT PAS FILTRÉS" "PROXMOX FIREWALL INACTIVE: THE HOST AND ITS GUESTS ARE NOT FILTERED")"
                    echo "  $(t "À faire : interface web, Centre de données -> Pare-feu -> Options -> Pare-feu : Oui, puis le nœud ; garder une session SSH ouverte. Vérifier : pve-firewall status" \
                        "To do: web interface, Datacenter -> Firewall -> Options -> Firewall: Yes, then the node; keep an SSH session open. Check: pve-firewall status")"
                    fail "$(t "pare-feu de Proxmox inactif" "Proxmox firewall inactive") (${statut:-$(t "aucune réponse" "no answer")})"
                fi
            fi
            sans="$(guests_without_firewall)"
            if [[ -n "$sans" ]]; then
                warn "$(t "cartes réseau d'invités sans firewall=1 (le pare-feu de Proxmox ne les filtre pas) :" "guest network cards without firewall=1 (the Proxmox firewall does not filter them):") $(tr '\n' ',' <<<"$sans" | sed 's/,$//; s/,/, /g')"
            fi ;;
        container:*)
            etat="$(local_firewall_state)"
            case "$etat" in
                active) pass "$(t "pare-feu actif dans ce conteneur" "firewall active in this container")" ;;
                unknown) warn "$(t "pare-feu non vérifié sans root (iptables -S INPUT, nft list ruleset)" "firewall not checked without root (iptables -S INPUT, nft list ruleset)")" ;;
                *)
                    firewall_banner "$(t "AUCUN PARE-FEU DANS CE CONTENEUR : TOUS LES PORTS EN ÉCOUTE SONT JOIGNABLES" "NO FIREWALL IN THIS CONTAINER: EVERY LISTENING PORT CAN BE REACHED")"
                    echo "  $(t "Le conteneur doit filtrer lui-même son entrée (le pare-feu de Proxmox n'est pas utilisé)." "The container must filter its own input (the Proxmox firewall is not used).")"
                    fail "$(t "aucun pare-feu actif dans ce conteneur : system-hardening.sh --update" "no active firewall in this container: system-hardening.sh --update")" ;;
            esac ;;
        *)
            etat="$(local_firewall_state)"
            case "$etat" in
                active) pass "$(t "pare-feu actif (ufw, firewalld, iptables ou nftables filtre l'entrée)" "firewall active (ufw, firewalld, iptables or nftables filters the input)")" ;;
                unknown) warn "$(t "pare-feu non vérifié sans root (iptables -S INPUT, nft list ruleset)" "firewall not checked without root (iptables -S INPUT, nft list ruleset)")" ;;
                *)
                    firewall_banner "$(t "AUCUN PARE-FEU ACTIF : TOUS LES PORTS EN ÉCOUTE SONT JOIGNABLES" "NO ACTIVE FIREWALL: EVERY LISTENING PORT CAN BE REACHED")"
                    case "$(requis_gestionnaire)" in dnf|zypper)
                        fail "$(t "aucun pare-feu actif : avec une session SSH ouverte, systemctl enable --now firewalld ; firewall-cmd --permanent --add-service=ssh (http et https pour un site) ; firewall-cmd --reload" \
                            "no active firewall: with an SSH session open, systemctl enable --now firewalld ; firewall-cmd --permanent --add-service=ssh (http and https for a site) ; firewall-cmd --reload")"
                        return 0 ;;
                    esac
                    echo "  $(t "À faire, avec une session SSH ouverte : ufw allow PORT_SSH/tcp ; ufw allow 80,443/tcp ; ufw enable ; puis ufw status (YunoHost : yunohost firewall reload)" \
                        "To do, with an SSH session open: ufw allow SSH_PORT/tcp ; ufw allow 80,443/tcp ; ufw enable ; then ufw status (YunoHost: yunohost firewall reload)")"
                    fail "$(t "aucun pare-feu actif sur cette machine" "no active firewall on this machine")" ;;
            esac ;;
    esac
}

# --- 7 (apply). Firewall of a container (1.9): with --update, an LXC container gets its own firewall when nothing filters its ---
# input. YunoHost: its own firewall ("yunohost firewall reload"), after allowing the SSH port(s) in it. Otherwise: the iptables
# chain RLQ_INPUT (lo, ESTABLISHED,RELATED, ICMP, TCP SSH ports, 80, 443), jumped to at the END of INPUT (the fail2ban chains,
# inserted at the top, keep blocking first), then the policy DROP; the same in IPv6 unless its policy is already DROP
# (--ipv6-drop). The previous rules are copied to STATE_DIR first and restored if a command fails. Saved by iptables-persistent
# (netfilter-persistent save), without the f2b-* lines (fail2ban creates its chains itself at start). A BigBlueButton server is
# never touched (its installer manages ufw and its UDP media ports). Confirmation asked unless --yes.
FW_CHAIN="RLQ_INPUT"

# fw_ssh_ports: TCP ports of sshd (listening sockets, sshd -T, the port of the current SSH session); 22 when nothing is found.
fw_ssh_ports() {
    local ports
    ports="$({
        ss -H -tlnp 2>/dev/null | awk '/users:\(\("sshd"/ { n = split($4, a, ":"); print a[n] }' || true
        sshd -T 2>/dev/null | awk '$1 == "port" {print $2}' || true
        if [[ -n "${SSH_CONNECTION:-}" ]]; then awk '{print $4}' <<<"$SSH_CONNECTION"; fi
    } | grep -E '^[0-9]+$' | sort -un || true)"
    [[ -n "$ports" ]] || ports=22
    printf '%s\n' "$ports"
}
fw_open_ports() { { fw_ssh_ports; echo 80; echo 443; } | sort -un; }

# fw_fill iptables|ip6tables PORT...: the chain RLQ_INPUT (emptied first), the jump from INPUT, then the policy DROP.
fw_fill() {
    local cmd="$1" port
    shift
    "$cmd" -N "$FW_CHAIN" 2>/dev/null || "$cmd" -F "$FW_CHAIN" || return 1
    "$cmd" -A "$FW_CHAIN" -i lo -j ACCEPT || return 1
    "$cmd" -A "$FW_CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT || return 1
    if [[ "$cmd" == ip6tables ]]; then "$cmd" -A "$FW_CHAIN" -p ipv6-icmp -j ACCEPT || return 1
    else "$cmd" -A "$FW_CHAIN" -p icmp -j ACCEPT || return 1; fi
    for port in "$@"; do "$cmd" -A "$FW_CHAIN" -p tcp --dport "$port" -j ACCEPT || return 1; done
    "$cmd" -C INPUT -j "$FW_CHAIN" 2>/dev/null || "$cmd" -A INPUT -j "$FW_CHAIN" || return 1
    for port in "$@"; do "$cmd" -C "$FW_CHAIN" -p tcp --dport "$port" -j ACCEPT 2>/dev/null || return 1; done    # SSH really open before DROP
    "$cmd" -P INPUT DROP || return 1
}

# fw_save: iptables-persistent installed, rules saved, f2b-* lines removed from the saved files.
fw_save() {
    local f
    if ! have netfilter-persistent; then
        if have debconf-set-selections; then
            printf '%s\n' "iptables-persistent iptables-persistent/autosave_v4 boolean false" \
                          "iptables-persistent iptables-persistent/autosave_v6 boolean false" | debconf-set-selections 2>/dev/null || true
        fi
        pkg_install iptables-persistent || { warn "$(t "règles actives, mais non sauvegardées : elles disparaîtront au redémarrage" "rules active, but not saved: they will be lost at the next reboot")"; return 0; }
    fi
    if ! run netfilter-persistent save >/dev/null 2>&1; then
        warn "$(t "netfilter-persistent save a échoué : règles actives jusqu'au redémarrage" "netfilter-persistent save failed: rules active until reboot")"
        return 0
    fi
    for f in "$IPTABLES_DIR/rules.v4" "$IPTABLES_DIR/rules.v6"; do
        if [[ -f "$f" ]] && grep -q 'f2b-' "$f"; then sed -i '/f2b-/d' "$f"; fi
    done
    pass "$(t "règles sauvegardées pour le redémarrage :" "rules saved for the next reboot:") $IPTABLES_DIR/rules.v4 (netfilter-persistent)"
}

# fw_confirm TEXT: true when the change may be applied (--yes, or "yes" typed on a terminal).
fw_confirm() {
    local reponse
    (( YES_CONFIRM == 1 )) && return 0
    if [[ ! -t 0 ]]; then
        fail "$(t "pare-feu non appliqué : pas de terminal pour confirmer ; relancer avec --update --yes" "firewall not applied: no terminal to confirm; run again with --update --yes")"
        return 1
    fi
    tty_ligne; read -e -r -p "  $1 [$(t "o/N" "y/N")] " reponse || reponse=""
    case "$reponse" in o|O|oui|Oui|OUI|y|Y|yes|Yes|YES) return 0 ;; esac
    fail "$(t "pare-feu non appliqué (réponse non)" "firewall not applied (answer no)")"
    return 1
}

# fw_yunohost_allowed: TCP ports allowed by the YunoHost firewall (yunohost firewall list), one per line. 1.10: read from
# "--output-as json" first (12.x {"tcp": [25, 80]} or {"tcp": {"25": {"open": true}}}, 11.x "opened_ports"): the text output
# depends on the terminal; the text parsing stays as a fallback.
fw_yunohost_allowed() {
    local json ports_tcp=""
    json="$(yunohost firewall list --output-as json 2>/dev/null || true)"
    if [[ -n "$json" ]] && have python3; then
        ports_tcp="$(printf '%s' "$json" | python3 -c '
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
' 2>/dev/null || true)"
    fi
    if [[ -n "$ports_tcp" ]]; then printf '%s\n' "$ports_tcp"; return 0; fi
    yunohost firewall list 2>/dev/null | awk 'tolower($0) ~ /^ *tcp:/ {t = 1; next} /^ *[A-Za-z_]+:/ {t = 0} t && /^ *- [0-9]+/ {print $2}' || true
}

firewall_apply() {
    local etat ports port v6 copie stamp ok=1 allowed
    if ! in_container; then firewall_check; return 0; fi
    title "7. $(t "Pare-feu du conteneur" "Container firewall")"
    etat="$(local_firewall_state)"
    if [[ "$etat" == active ]]; then pass "$(t "pare-feu actif dans ce conteneur" "firewall active in this container")"; return 0; fi
    if (( DO_FIREWALL == 0 )); then
        fail "$(t "aucun pare-feu actif dans ce conteneur (FIREWALL=no : rien n'est appliqué)" "no active firewall in this container (FIREWALL=no: nothing is applied)")"
        return 0
    fi
    if have bbb-conf; then
        fail "$(t "aucun pare-feu actif : serveur BigBlueButton, non modifié (son installateur gère ufw et les ports UDP) ; bbb-install.sh ou ufw enable" \
            "no active firewall: BigBlueButton server, not changed (its installer manages ufw and the UDP ports); bbb-install.sh or ufw enable")"
        return 0
    fi
    if (( DNF == 1 )); then fw_firewalld_apply; return 0; fi
    ports="$(fw_open_ports | tr '\n' ' ' | sed 's/ $//')"
    if have yunohost; then
        allowed="$(fw_yunohost_allowed)"
        echo "  $(t "Plan : pare-feu de YunoHost (yunohost firewall reload) ; ports SSH autorisés d'abord :" "Plan: YunoHost firewall (yunohost firewall reload); SSH ports allowed first:") $(fw_ssh_ports | tr '\n' ' ')"
        fw_confirm "$(t "Activer le pare-feu de YunoHost ?" "Enable the YunoHost firewall?")" || return 0
        for port in $(fw_ssh_ports); do
            if ! grep -qx "$port" <<<"$allowed"; then
                if run yunohost firewall allow TCP "$port" --no-reload >/dev/null 2>&1; then pass "$(t "port SSH autorisé dans YunoHost :" "SSH port allowed in YunoHost:") $port/tcp"
                else fail "$(t "port SSH non autorisé dans YunoHost : pare-feu non rechargé (yunohost firewall allow TCP $port)" "SSH port not allowed in YunoHost: firewall not reloaded (yunohost firewall allow TCP $port)")"; return 0; fi
            fi
        done
        if ! run yunohost firewall reload >/dev/null 2>&1; then
            fail "$(t "yunohost firewall reload a échoué : voir yunohost firewall reload --debug" "yunohost firewall reload failed: see yunohost firewall reload --debug")"
            return 0
        fi
    else
        have iptables || pkg_install iptables || return 0
        v6=0
        if have ip6tables && [[ "$(ip6tables -S INPUT 2>/dev/null | head -n 1)" != "-P INPUT DROP" ]]; then v6=1; fi
        echo "  $(t "Plan : chaîne $FW_CHAIN (lo, réponses, ICMP, ports TCP" "Plan: chain $FW_CHAIN (lo, replies, ICMP, TCP ports") $ports$(t ") puis politique INPUT DROP" ") then INPUT policy DROP")$( (( v6 == 1 )) && echo " (IPv4 + IPv6)" || echo " (IPv4)")"
        fw_confirm "$(t "Appliquer ce pare-feu ?" "Apply this firewall?")" || return 0
        stamp="$(date +%Y%m%d-%H%M%S)"
        mkdir -p "$STATE_DIR"
        copie="$STATE_DIR/iptables-before-$stamp"
        iptables-save > "$copie.v4" 2>/dev/null || true
        if (( v6 == 1 )); then ip6tables-save > "$copie.v6" 2>/dev/null || true; fi
        # shellcheck disable=SC2086  # one port per word
        fw_fill iptables $ports || ok=0
        if (( ok == 1 && v6 == 1 )); then
            # shellcheck disable=SC2086  # one port per word
            fw_fill ip6tables $ports || ok=0
        fi
        if (( ok == 0 )); then
            if [[ -s "$copie.v4" ]] && iptables-restore < "$copie.v4" 2>/dev/null; then :; else iptables -P INPUT ACCEPT 2>/dev/null || true; fi
            if (( v6 == 1 )); then [[ -s "$copie.v6" ]] && ip6tables-restore < "$copie.v6" 2>/dev/null || ip6tables -P INPUT ACCEPT 2>/dev/null || true; fi
            fail "$(t "iptables a refusé une règle dans ce conteneur : règles d'avant remises ($copie.v4). L'hôte doit permettre netfilter au conteneur (modules du noyau chargés sur l'hôte)" \
                "iptables refused a rule in this container: previous rules restored ($copie.v4). The host must allow netfilter in the container (kernel modules loaded on the host)")"
            return 0
        fi
        pass "$(t "règles d'avant copiées :" "previous rules copied:") $copie.v4"
    fi
    if [[ "$(local_firewall_state)" != active ]]; then
        fail "$(t "le pare-feu n'est toujours pas actif après le changement (iptables -S INPUT, nft list ruleset)" "the firewall is still not active after the change (iptables -S INPUT, nft list ruleset)")"
        return 0
    fi
    pass "$(t "pare-feu actif dans ce conteneur ; ports ouverts :" "firewall active in this container; open ports:") $(if have yunohost; then fw_yunohost_allowed | tr '\n' ' '; else echo "$ports"; fi)"
    have yunohost || fw_save
}

# --- 7 on Fedora and RHEL (1.41): firewalld. The ports are written BEFORE it starts (SSH first), and checked after: one missing, it is stopped again.
fw_firewalld_apply() {
    local ports port added="" closed=""
    pkg_install firewalld || return 0
    ports="$(fw_open_ports | tr '\n' ' ' | sed 's/ $//')"
    echo "  $(t "Plan : firewalld, ports TCP ouverts dans la zone par défaut :" "Plan: firewalld, TCP ports open in the default zone:") $ports"
    fw_confirm "$(t "Appliquer ce pare-feu ?" "Apply this firewall?")" || return 0
    mkdir -p "$STATE_DIR"
    for port in $ports; do
        if firewall-offline-cmd --query-port="$port/tcp" >/dev/null 2>&1; then continue; fi
        if run firewall-offline-cmd --add-port="$port/tcp" >/dev/null 2>&1; then added+="${added:+ }$port"
        else fail "$(t "firewalld a refusé le port $port : pare-feu non démarré" "firewalld refused port $port: firewall not started")"; return 0; fi
    done
    printf '%s\n' "$added" > "$STATE_DIR/firewalld-started"
    run systemctl enable --now firewalld >/dev/null 2>&1 || true
    for port in $ports; do firewall-cmd --query-port="$port/tcp" >/dev/null 2>&1 || closed+=" $port"; done
    if ! requis_firewalld || [[ -n "$closed" ]]; then
        run systemctl disable --now firewalld >/dev/null 2>&1 || true
        fail "$(t "firewalld arrêté : il n'a pas démarré avec les ports voulus (journalctl -u firewalld -n 30)" "firewalld stopped: it did not start with the wanted ports (journalctl -u firewalld -n 30)")$closed"
        return 0
    fi
    pass "$(t "pare-feu actif dans ce conteneur ; ports ouverts :" "firewall active in this container; open ports:") $ports (firewalld)"
}
fw_firewalld_rollback() {      # true when firewalld had been started by this program
    local port ports
    [[ -f "$STATE_DIR/firewalld-started" ]] || return 1
    ports="$(cat -- "$STATE_DIR/firewalld-started")"
    run systemctl disable --now firewalld >/dev/null 2>&1 || true
    for port in $ports; do run firewall-offline-cmd --remove-port="$port/tcp" >/dev/null 2>&1 || true; done
    rm -f -- "$STATE_DIR/firewalld-started"
    pass "$(t "firewalld arrêté (le conteneur n'est plus filtré)" "firewalld stopped (the container is no longer filtered)")"
}

# fw_rollback: chain RLQ_INPUT removed and INPUT policy ACCEPT (IPv4, and IPv6 when the chain is there); true when something changed.
fw_rollback() {
    local cmd changed=1
    egress_remove
    for cmd in iptables ip6tables; do
        have "$cmd" || continue
        "$cmd" -S "$FW_CHAIN" >/dev/null 2>&1 || continue
        "$cmd" -D INPUT -j "$FW_CHAIN" 2>/dev/null || true
        "$cmd" -F "$FW_CHAIN" 2>/dev/null || true
        "$cmd" -X "$FW_CHAIN" 2>/dev/null || true
        "$cmd" -P INPUT ACCEPT 2>/dev/null || true
        pass "$cmd : $(t "chaîne $FW_CHAIN retirée, politique INPUT ACCEPT (le conteneur n'est plus filtré)" "chain $FW_CHAIN removed, INPUT policy ACCEPT (the container is no longer filtered)")"
        changed=0
    done
    if (( changed == 0 )) && have netfilter-persistent; then
        run netfilter-persistent save >/dev/null 2>&1 || true
        local f
        for f in "$IPTABLES_DIR/rules.v4" "$IPTABLES_DIR/rules.v6"; do
            if [[ -f "$f" ]] && grep -q 'f2b-' "$f"; then sed -i '/f2b-/d' "$f"; fi
        done
    fi
    return "$changed"
}

# --- 7 bis. Outgoing connections (1.43, EGRESS_LOG=yes, only with --update, containers with iptables). The chain RLQ_OUT is jumped to at the
# END of OUTPUT and LOGS every NEW outgoing connection (rate limited, EGRESS_RATE), except lo, replies, DNS, NTP and tailscale0. Nothing is
# dropped: this is a log, to see what a compromised server would call out to before blocking anything. --egress-report reads it (24 h).
# A BigBlueButton server, YunoHost and firewalld are never touched here.
EGRESS_CHAIN="RLQ_OUT"
EGRESS_RATE="30/minute"
EGRESS_BURST=100
EGRESS_CMD=iptables

# egress_fill: the chain RLQ_OUT (emptied first), its rules, then the jump at the end of OUTPUT. Returns 1 at the first refused rule.
egress_fill() {
    "$EGRESS_CMD" -N "$EGRESS_CHAIN" 2>/dev/null || "$EGRESS_CMD" -F "$EGRESS_CHAIN" || return 1
    "$EGRESS_CMD" -A "$EGRESS_CHAIN" -o lo -j ACCEPT || return 1
    "$EGRESS_CMD" -A "$EGRESS_CHAIN" -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT || return 1
    "$EGRESS_CMD" -A "$EGRESS_CHAIN" -o tailscale0 -j ACCEPT || return 1
    "$EGRESS_CMD" -A "$EGRESS_CHAIN" -p udp --dport 53 -j ACCEPT || return 1
    "$EGRESS_CMD" -A "$EGRESS_CHAIN" -p tcp --dport 53 -j ACCEPT || return 1
    "$EGRESS_CMD" -A "$EGRESS_CHAIN" -p udp --dport 123 -j ACCEPT || return 1
    "$EGRESS_CMD" -A "$EGRESS_CHAIN" -m conntrack --ctstate NEW -m limit --limit "$EGRESS_RATE" --limit-burst "$EGRESS_BURST" \
        -j LOG --log-prefix "RLQ-EGRESS " --log-level 6 || return 1
    "$EGRESS_CMD" -C OUTPUT -j "$EGRESS_CHAIN" 2>/dev/null || "$EGRESS_CMD" -A OUTPUT -j "$EGRESS_CHAIN" || return 1
}

# egress_remove: the jump from OUTPUT and the chain RLQ_OUT removed (rollback, or a fill refused). Nothing when the chain is absent.
egress_remove() {
    have iptables || return 0
    "$EGRESS_CMD" -S "$EGRESS_CHAIN" >/dev/null 2>&1 || return 0
    "$EGRESS_CMD" -D OUTPUT -j "$EGRESS_CHAIN" 2>/dev/null || true
    "$EGRESS_CMD" -F "$EGRESS_CHAIN" 2>/dev/null || true
    "$EGRESS_CMD" -X "$EGRESS_CHAIN" 2>/dev/null || true
    pass "$(t "chaîne $EGRESS_CHAIN retirée : le journal des connexions sortantes est arrêté" "chain $EGRESS_CHAIN removed: the outgoing connection log is stopped")"
}

# egress_apply: --update with EGRESS_LOG=yes, in a container with iptables. Log only: the chain is saved with the other rules when netfilter-persistent exists.
egress_apply() {
    (( DO_EGRESS == 1 )) || return 0
    in_container || return 0
    have iptables || return 0
    if have yunohost || have bbb-conf || (( DNF == 1 )); then return 0; fi
    echo "  $(t "Plan : chaîne $EGRESS_CHAIN : journal des connexions sortantes NOUVELLES (rien n'est bloqué), au plus $EGRESS_RATE" \
        "Plan: chain $EGRESS_CHAIN: log of NEW outgoing connections (nothing is blocked), at most $EGRESS_RATE")"
    if ! egress_fill; then
        egress_remove
        fail "$(t "iptables a refusé la chaîne $EGRESS_CHAIN : sortie inchangée" "iptables refused the chain $EGRESS_CHAIN: output unchanged")"
        return 0
    fi
    pass "$(t "journal des connexions sortantes actif (journalctl -k | grep RLQ-EGRESS ; --egress-report)" "outgoing connection log active (journalctl -k | grep RLQ-EGRESS ; --egress-report)")"
    if have netfilter-persistent; then
        run netfilter-persistent save >/dev/null 2>&1 || true
        local f
        for f in "$IPTABLES_DIR/rules.v4" "$IPTABLES_DIR/rules.v6"; do
            if [[ -f "$f" ]] && grep -q 'f2b-' "$f"; then sed -i '/f2b-/d' "$f"; fi
        done
    fi
}

# egress_report: --egress-report, the NEW outgoing connections of the last 24 h, per destination and port, with the destinations
# that are not in STATE_DIR/egress-known.txt (one address per line, written by hand). Reads the kernel log only.
egress_report() {
    local known="$STATE_DIR/egress-known.txt" lines dests kf="$STATE_DIR/egress-known.txt"
    title "$(t "Connexions sortantes journalisées (24 h)" "Logged outgoing connections (24 h)")"
    if ! have journalctl; then fail "$(t "journalctl absent : impossible de lire le journal du noyau" "journalctl missing: cannot read the kernel log")"; return 0; fi
    lines="$(journalctl -k --since "24 hours ago" --no-pager -o cat 2>/dev/null | grep 'RLQ-EGRESS ' || true)"
    if [[ -z "$lines" ]]; then
        echo "  $(t "aucune connexion sortante journalisée : chaîne $EGRESS_CHAIN absente (--update avec EGRESS_LOG=yes) ou aucune sortie" \
            "no outgoing connection logged: chain $EGRESS_CHAIN missing (--update with EGRESS_LOG=yes) or no outgoing traffic")"
        return 0
    fi
    echo "  $(t "par destination et port (nombre, protocole, adresse:port) :" "per destination and port (count, protocol, address:port):")"
    awk '{ dst = ""; dp = ""; pr = ""
           for (i = 1; i <= NF; i++) { if ($i ~ /^DST=/) dst = substr($i, 5); if ($i ~ /^DPT=/) dp = substr($i, 5); if ($i ~ /^PROTO=/) pr = substr($i, 7) }
           print pr " " dst ":" dp }' <<<"$lines" | sort | uniq -c | sort -rn | head -40 | sed 's/^/    /'
    dests="$(awk '{ for (i = 1; i <= NF; i++) if ($i ~ /^DST=/) print substr($i, 5) }' <<<"$lines" | sort -u)"
    [[ -r "$kf" ]] || kf=/dev/null
    echo "  $(t "adresses de destination absentes de $known :" "destination addresses missing from $known:")"
    local manquantes
    manquantes="$(grep -vxFf "$kf" <<<"$dests" || true)"
    if [[ -n "$manquantes" ]]; then sed 's/^/    NOUVEAU \/ NEW: /' <<<"$manquantes"; else echo "    $(t "aucune" "none")"; fi
}

# --- 8. fail2ban (1.9), in a container (like step 7): installed, started, jails loaded, and each banned address present in the firewall (a ban that does not ---
# reach iptables / nftables blocks nothing: iptables refused in a container, wrong banaction). At most 20 addresses per jail are
# checked. --update installs fail2ban and starts it (its jails are set by nginx-hardening.sh; Debian enables the sshd jail).
# fail2ban_ban_explique IP: why a banned address is missing from the firewall, when nginx-log-audit.sh says so. Prints "refused"
# (the gate of nginx-log-audit.sh refused the ban: gate-refusals.tsv, column 3) or "lifted" (its last entry in bans.tsv is a
# lift: fail2ban still lists it). Prints nothing and returns 1 when neither is known.
fail2ban_ban_explique() {
    local ip="$1" etat="${NGINX_LOG_AUDIT_STATE_DIR:-${HOME:-/root}/.local/state/nginx-log-audit}" dernier
    if [[ -s "$etat/gate-refusals.tsv" ]] && awk -F'\t' -v ip="$ip" '$3 == ip { trouve = 1 } END { exit !trouve }' "$etat/gate-refusals.tsv"; then
        echo refused; return 0
    fi
    if [[ -s "$etat/bans.tsv" ]]; then
        dernier="$(awk -F'\t' -v ip="$ip" '$3 == ip { dernier = $2 } END { print dernier }' "$etat/bans.tsv")"
        if [[ "$dernier" == leve ]]; then echo lifted; return 0; fi
    fi
    return 1
}

fail2ban_check() {
    local jails jail banned ip total=0 fw_text not_found="" refused="" levees=""
    if (( DO_FAIL2BAN == 1 )) && in_container; then :; else return 0; fi
    title "8. fail2ban"
    if ! have fail2ban-client && autre_systeme; then fail "$(t "fail2ban absent" "fail2ban missing")$(install_hint fail2ban)"; return 0; fi
    if ! have fail2ban-client; then fail "$(t "fail2ban absent : system-hardening.sh --update" "fail2ban missing: system-hardening.sh --update")"; return 0; fi
    if ! fail2ban_running; then fail "$(t "fail2ban arrêté : les attaques ne sont pas bannies (system-hardening.sh --update)" "fail2ban stopped: attacks are not banned (system-hardening.sh --update)")"; return 0; fi
    if ! is_root; then warn "$(t "jails de fail2ban non vérifiées sans root (fail2ban-client status)" "fail2ban jails not checked without root (fail2ban-client status)")"; return 0; fi
    jails="$(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr ',' ' ' | xargs || true)"
    if [[ -z "$jails" ]]; then fail "$(t "fail2ban tourne sans aucune jail : rien n'est surveillé (nginx-hardening.sh --update)" "fail2ban runs without any jail: nothing is watched (nginx-hardening.sh --update)")"; return 0; fi
    pass "$(t "fail2ban actif :" "fail2ban active:") $(wc -w <<<"$jails") jail(s) ($jails)"
    fw_text="$({ iptables -S 2>/dev/null; ip6tables -S 2>/dev/null; have ipset && ipset list 2>/dev/null; have nft && nft list ruleset 2>/dev/null; } || true)"
    for jail in $jails; do
        banned="$(fail2ban-client status "$jail" 2>/dev/null | sed -n 's/.*Banned IP list:[[:space:]]*//p' | tr ' ' '\n' | sed '/^$/d' | head -n 20 || true)"
        for ip in $banned; do
            total=$((total + 1))
            if ! grep -qF -- "$ip" <<<"$fw_text"; then
                case "$(fail2ban_ban_explique "$ip" || true)" in
                    refused) refused+="${refused:+, }$ip ($jail)" ;;
                    lifted) levees+="${levees:+, }$ip ($jail)" ;;
                    *) not_found+="${not_found:+, }$ip ($jail)" ;;
                esac
            fi
        done
    done
    if [[ -n "$not_found" ]]; then
        fail "$(t "adresses bannies par fail2ban mais absentes du pare-feu (le bannissement ne bloque rien) :" "addresses banned by fail2ban but missing from the firewall (the ban blocks nothing):") $not_found ; $(t "vérifier : fail2ban-client get JAIL actions, iptables -S" "check: fail2ban-client get JAIL actions, iptables -S")"
    fi
    if [[ -n "$refused" ]]; then
        warn "$(t "fail2ban a banni des adresses refusées par la porte de nginx-log-audit.sh (score, liste blanche ou CDN) : le bannissement ne bloque rien dans ce conteneur, mais la jail contourne la porte ; à corriger dans la jail :" "fail2ban banned addresses refused by the gate of nginx-log-audit.sh (score, white list or CDN): the ban blocks nothing in this container, but the jail bypasses the gate; to fix in the jail:") $refused"
    fi
    if [[ -n "$levees" ]]; then
        warn "$(t "levées par nginx-log-audit.sh, encore listées par fail2ban (fail2ban-client set JAIL unbanip IP pour les retirer) :" "lifted by nginx-log-audit.sh, still listed by fail2ban (fail2ban-client set JAIL unbanip IP to remove them):") $levees"
    fi
    if [[ -z "$not_found" && -z "$refused" && -z "$levees" ]] && (( total > 0 )); then
        pass "$(t "adresses bannies présentes dans le pare-feu :" "banned addresses present in the firewall:") $total"
    else
        info "$(t "aucune adresse bannie en ce moment" "no address banned right now")"
    fi
}
fail2ban_apply() {
    if (( DO_FAIL2BAN == 1 )) && in_container; then :; else return 0; fi
    if ! have fail2ban-client; then
        title "8. fail2ban"
        pkg_install fail2ban || return 0
    fi
    if (( DNF == 1 )) && [[ ! -f "$FAIL2BAN_SSHD" ]] && ! fail2ban-client status sshd >/dev/null 2>&1; then       # no jail is enabled by the package there
        write_if_changed "$FAIL2BAN_SSHD" "# Written by system-hardening.sh (rlq-admin-tools)
[sshd]
enabled = true" 644 || true
        if fail2ban_running; then run systemctl restart fail2ban >/dev/null 2>&1 || true; fi
    fi
    if ! fail2ban_running && have systemctl && systemd_running; then
        if run systemctl enable --now fail2ban >/dev/null 2>&1; then echo "  $(t "fail2ban activé et démarré (systemctl enable --now fail2ban)" "fail2ban enabled and started (systemctl enable --now fail2ban)")"
        else echo "  $(t "fail2ban n'a pas démarré : journalctl -u fail2ban -n 30" "fail2ban did not start: journalctl -u fail2ban -n 30")"; fi
    fi
    fail2ban_check
}

# ------------------------------------------------------------------------------------------------------------------------
# 9. Services that listen on the network (1.24). On 2026-12-22 the container of Odoo in production had rpcbind (111) and PCP (44321 to 44323,
# 4330) listening on its public address, installed with a set of tools (nfs-common, dstat), with no firewall in front. A firewall hides them;
# not listening at all protects even when the firewall is missing.
#   rpcbind: only NFS (and NIS) needs it. Reported when no NFS mount, export or storage exists.
#   PCP: pmcd, pmproxy and pmlogger accept remote hosts by default; PMCD_LOCAL=1, PMPROXY_LOCAL=1 and PMLOGGER_LOCAL=1 limit them to this machine.
#   pmproxy (1.33) only serves the measures to other machines and web pages: useless once PCP is limited to this machine, so it is stopped too.
#   On a Proxmox host it could not even start again: its script takes the pmproxy of the containers, seen from the host, for its own old
#   processes, and gives up ("pmproxy won't die!"). proxmox1, 2026-12-22 to 2026-12-25: 14377 failed starts, one every 20 seconds.
# ------------------------------------------------------------------------------------------------------------------------
DISABLED_LIST="$STATE_DIR/disabled-services"            # units disabled by this program, one per line: --rollback enables them again
PCP_DEFAULTS_DIR="${SYSTEM_HARDENING_DEFAULT_DIR:-$( (( DNF == 1 )) && echo /etc/sysconfig || echo /etc/default)}"
PCP_MARK="rlq-admin-tools (system-hardening.sh --pcp-local)"

# exposed_listeners: "PORT/PROTO PROCESS" of every socket that does not listen on the loopback only, sorted, once.
exposed_listeners() {
    have ss || return 0
    ss -H -tulnp 2>/dev/null | awk '
        { a = $5; port = a; sub(/.*:/, "", port); sub(/:[^:]*$/, "", a); sub(/%.*/, "", a); gsub(/[][]/, "", a)
          if (a ~ /^127\./ || a == "::1" || a ~ /^::ffff:127\./) next
          p = "?"; if (match($0, /users:\(\("[^"]+/)) p = substr($0, RSTART + 9, RLENGTH - 9)
          print port "/" $1 " " p }' | sort -u | sort -n || true
}
# nfs_used: true when this machine mounts, exports or stores something with NFS.
nfs_used() {
    awk '$3 ~ /^nfs4?$/ { f = 1 } END { exit !f }' /proc/mounts 2>/dev/null && return 0
    grep -Eqs '^[^#]*[[:space:]]nfs4?[[:space:]]' "${SYSTEM_HARDENING_FSTAB:-/etc/fstab}" && return 0
    grep -Eqs '^[[:space:]]*/' "${SYSTEM_HARDENING_EXPORTS:-/etc/exports}" && return 0
    grep -Eqs '^nfs:' /etc/pve/storage.cfg && return 0
    return 1
}
services_unused() { if grep -q ' rpcbind$' <<<"$1" && ! nfs_used; then echo rpcbind; fi; }
pcp_exposed() { grep -Eq ' (pmcd|pmproxy|pmlogger)$' <<<"$1"; }

# pcp_proxy_useless: true when PCP is limited to this machine by this program and pmproxy is still enabled. Once stopped here (DISABLED_LIST),
# a pmproxy enabled again is the choice of the administrator: false.
pcp_proxy_useless() {
    grep -qsF "# BEGIN $PCP_MARK" "$PCP_DEFAULTS_DIR/pmproxy" || return 1
    if grep -qxFs pmproxy.service "$DISABLED_LIST"; then return 1; fi
    systemctl cat pmproxy.service >/dev/null 2>&1 && systemctl is-enabled --quiet pmproxy.service 2>/dev/null
}

services_check() {
    local list
    title "9. $(t "Services à l'écoute sur le réseau" "Services that listen on the network")"
    if ! have ss; then warn "$(t "ss introuvable (paquet iproute2) : services non contrôlés" "ss not found (package iproute2): services not checked")"; return 0; fi
    if have systemctl && pcp_proxy_useless; then
        warn "$(t "pmproxy ne sert à rien quand PCP est limité à cette machine, et peut échouer en boucle sur un hôte Proxmox : system-hardening.sh --update l'arrête, dstat continue de fonctionner" "pmproxy is useless when PCP is limited to this machine, and may fail again and again on a Proxmox host: system-hardening.sh --update stops it, dstat keeps working")"
    fi
    list="$(exposed_listeners)"
    if [[ -z "$list" ]]; then pass "$(t "aucun service n'écoute hors de cette machine" "no service listens outside this machine")"; return 0; fi
    echo "  $(t "Ports à l'écoute (le pare-feu décide s'ils sont joignables) :" "Listening ports (the firewall decides whether they can be reached):") $(awk '{printf "%s%s (%s)", (NR > 1 ? ", " : ""), $1, $2}' <<<"$list")"
    if [[ -n "$(services_unused "$list")" ]]; then
        warn "$(t "rpcbind écoute sur le réseau, mais rien n'utilise NFS ici : system-hardening.sh --update --disable-services rpcbind" "rpcbind listens on the network, but nothing uses NFS here: system-hardening.sh --update --disable-services rpcbind")"
    fi
    if pcp_exposed "$list"; then
        warn "$(t "PCP (dstat) accepte les autres machines : system-hardening.sh --update --pcp-local le limite à celle-ci, dstat continue de fonctionner" "PCP (dstat) accepts other machines: system-hardening.sh --update --pcp-local limits it to this one, dstat keeps working")"
    fi
    if [[ -z "$(services_unused "$list")" ]] && ! pcp_exposed "$list"; then pass "$(t "ni rpcbind inutile, ni PCP ouvert au réseau" "no useless rpcbind, no PCP open to the network")"; fi
}

# service_disable NAME: NAME.socket first (it would start the service again), then NAME.service; the units that were enabled go to DISABLED_LIST.
service_disable() {
    local name="$1" unit found=0 ok=1
    for unit in "$name.socket" "$name.service"; do
        systemctl cat "$unit" >/dev/null 2>&1 || continue
        found=1
        if systemctl is-enabled --quiet "$unit" 2>/dev/null; then
            mkdir -p "$STATE_DIR"
            grep -qxFs "$unit" "$DISABLED_LIST" || echo "$unit" >> "$DISABLED_LIST"
        fi
        run systemctl disable --now "$unit" >/dev/null 2>&1 || ok=0
    done
    if (( found == 0 )); then info "$(t "service absent de cette machine :" "service not on this machine:") $name"
    elif (( ok == 0 )) || systemctl is-active --quiet "$name.service" 2>/dev/null; then fail "$(t "service non arrêté :" "service not stopped:") $name (systemctl status $name)"
    else pass "$(t "service arrêté et désactivé :" "service stopped and disabled:") $name ($(t "pour revenir :" "to undo:") systemctl enable --now $name)"; fi
}

# pcp_local_apply: the three variables in a marked block at the END of the files of /etc/default (the last value wins), then a restart.
# pmproxy is stopped instead of restarted (1.33), except when the administrator enabled it again.
pcp_local_apply() {
    local name var f i
    for name in pmcd pmproxy pmlogger; do
        systemctl cat "$name.service" >/dev/null 2>&1 || continue
        f="$PCP_DEFAULTS_DIR/$name"; var="${name^^}_LOCAL"
        if ! grep -qsF "# BEGIN $PCP_MARK" "$f"; then
            printf '%s\n' "# BEGIN $PCP_MARK" "$var=1" "# END $PCP_MARK" >> "$f"
        fi
        if [[ "$name" == pmproxy ]] && pcp_proxy_useless; then service_disable pmproxy; continue; fi
        if systemctl is-active --quiet "$name.service" 2>/dev/null; then
            run systemctl restart "$name.service" >/dev/null 2>&1 || warn "$(t "redémarrage refusé :" "restart refused:") $name (systemctl status $name)"
        fi
    done
    # shellcheck disable=SC2034  # i only counts the tries
    for i in 1 2 3 4 5; do pcp_exposed "$(exposed_listeners)" || break; sleep "${SYSTEM_HARDENING_WAIT:-2}"; done
    if pcp_exposed "$(exposed_listeners)"; then
        fail "$(t "PCP écoute encore sur le réseau après le réglage : ss -tlnp | grep pm" "PCP still listens on the network after the setting: ss -tlnp | grep pm")"
    else pass "$(t "PCP limité à cette machine" "PCP limited to this machine") ($PCP_DEFAULTS_DIR/pmcd, pmproxy, pmlogger)"; fi
}

services_ask() {      # services_ask TEXT: true when "yes" is typed on a terminal; never a question elsewhere
    local reponse
    [[ -t 0 ]] || return 1
    tty_ligne; read -e -r -p "  $1 [$(t "o/N" "y/N")] " reponse || reponse=""
    case "$reponse" in o|O|oui|Oui|OUI|y|Y|yes|Yes|YES) return 0 ;; esac
    return 1
}
services_apply() {
    local list name wanted="$DISABLE_SERVICES" pcp="$PCP_LOCAL"
    if ! have systemctl || ! systemd_running || ! have ss; then services_check; return 0; fi
    title "9. $(t "Services à l'écoute sur le réseau" "Services that listen on the network")"
    list="$(exposed_listeners)"
    if [[ -n "$(services_unused "$list")" && " $wanted " != *" rpcbind "* ]]; then
        if services_ask "$(t "rpcbind écoute sur le réseau et rien n'utilise NFS ici. L'arrêter et le désactiver ?" "rpcbind listens on the network and nothing uses NFS here. Stop and disable it?")"; then wanted+="${wanted:+ }rpcbind"
        else warn "$(t "rpcbind laissé en marche (--disable-services rpcbind, ou DISABLE_SERVICES=rpcbind dans la configuration)" "rpcbind left running (--disable-services rpcbind, or DISABLE_SERVICES=rpcbind in the configuration)")"; fi
    fi
    for name in $wanted; do
        if [[ "$name" == rpcbind ]] && nfs_used; then fail "$(t "rpcbind non désactivé : NFS est utilisé sur cette machine" "rpcbind not disabled: NFS is used on this machine")"; continue; fi
        service_disable "$name"
    done
    if pcp_exposed "$list"; then
        if (( pcp == 0 )) && services_ask "$(t "PCP (dstat) accepte les autres machines. Le limiter à celle-ci ?" "PCP (dstat) accepts other machines. Limit it to this one?")"; then pcp=1; fi
        if (( pcp == 1 )); then pcp_local_apply
        else warn "$(t "PCP laissé ouvert au réseau (--pcp-local, ou PCP_LOCAL=yes dans la configuration)" "PCP left open to the network (--pcp-local, or PCP_LOCAL=yes in the configuration)")"; fi
    else
        pass "$(t "PCP absent ou limité à cette machine" "PCP missing or limited to this machine")"
        if pcp_proxy_useless; then service_disable pmproxy; fi                    # limited by 1.32 or older, which restarted it
    fi
    list="$(exposed_listeners)"
    if [[ -n "$list" ]]; then echo "  $(t "Ports encore à l'écoute :" "Ports still listening:") $(awk '{printf "%s%s (%s)", (NR > 1 ? ", " : ""), $1, $2}' <<<"$list")"; fi
}
# ------------------------------------------------------------------------------------------------------------------------
# 10. Devices of the administrator on Tailscale never banned (1.25; each address since 1.26), on a machine that has the interface tailscale0.
# On 2026-12-19 the Proxmox host banned 100.81.204.40, a device of the administrator: his address was not in the white list, and the jail sshd of
# the host ignored nobody.
#   White list (/etc/default/nginx-tools-white-list.conf): the address of each device that has the SAME owner as this machine (tailscale status),
#   never the whole range 100.64.0.0/10: a shared or tagged device, or one of another person, is shown and left to the administrator.
#   fail2ban: without nginx (Proxmox host), nginx-hardening.sh does not run: the white list is written here in VPN_JAIL (ignoreip).
# ------------------------------------------------------------------------------------------------------------------------
VPN_RANGE="100.64.0.0/10"                                                    # added by 1.25 only: removed by --update
VPN_LABEL="(Tailscale, system-hardening.sh)"
VPN_LABEL_125="VPN Tailscale (system-hardening.sh)"
WHITE_LIST="${NGINX_TOOLS_WHITE_LIST:-$PCP_DEFAULTS_DIR/nginx-tools-white-list.conf}"
VPN_JAIL="${SYSTEM_HARDENING_FAIL2BAN_DIR:-/etc/fail2ban}/jail.d/zz-system-hardening-ignoreip.local"
VPN_DEVICES=""

# vpn_devices: "KIND IPV4 IPV6|- NAME" of each device of the Tailscale network. KIND: mine (same owner as this machine, neither tagged nor
# shared nor expired), or why it is not added: shared, tagged, expired, machine-tagged (this machine has no owner), owner (someone else).
# 1.29: with TAILSCALE_OWNER, the owner is this account and not the one of the machine; other-account: someone else; no-account: the account is not
# in the network, or a short name (without @) matches several accounts. A tagged server can then recognize the devices of its administrator.
# The name is chosen by the device: only plain characters are kept.
vpn_devices() {
    if ! have tailscale || ! have python3; then return 0; fi
    tailscale status --json 2>/dev/null | python3 -I -c '
import ipaddress, json, re, sys
try:
    data = json.load(sys.stdin)
except ValueError:
    sys.exit(0)
me = data.get("Self") or {}
wanted = sys.argv[1].lower() if len(sys.argv) > 1 else ""
logins = {str(k): str((u or {}).get("LoginName") or "").lower() for k, u in (data.get("User") or {}).items()}
found = [k for k, login in logins.items() if login and wanted in (login, login.split("@")[0])] if wanted else []
for d in [me] + list((data.get("Peer") or {}).values()):
    ips = []
    for a in d.get("TailscaleIPs") or []:
        try:
            ips.append(ipaddress.ip_address(a))
        except ValueError:
            pass
    v4 = [i for i in ips if i.version == 4 and i in ipaddress.ip_network("100.64.0.0/10")]
    v6 = [i for i in ips if i.version == 6 and i in ipaddress.ip_network("fd7a:115c:a1e0::/48")]
    if not v4:
        continue
    kind = "mine"
    if d.get("ShareeNode"): kind = "shared"
    elif d.get("Tags"): kind = "tagged"
    elif d.get("Expired"): kind = "expired"
    elif wanted and len(found) != 1: kind = "no-account"
    elif wanted: kind = "mine" if str(d.get("UserID")) == found[0] else "other-account"
    elif me.get("Tags"): kind = "machine-tagged"
    elif not me.get("UserID") or d.get("UserID") != me["UserID"]: kind = "owner"
    name = str(d.get("HostName") or "")
    if name in ("", "localhost"):                                            # a phone often says "localhost": its name in Tailscale
        name = str(d.get("DNSName") or name).split(".")[0]
    name = re.sub(r"[^A-Za-z0-9.-]", "", name)[:40] or "?"
    print(kind, v4[0], v6[0] if v6 else "-", name)
' "$TAILSCALE_OWNER" 2>/dev/null || true
}
# vpn_reason KIND: why a device is not added automatically.
vpn_reason() {
    case "$1" in
        shared) t "partagé depuis un autre réseau" "shared from another network" ;;
        tagged) t "étiqueté (tag) : sans propriétaire" "tagged: no owner" ;;
        expired) t "clé expirée : ancien appareil ?" "expired key: old device?" ;;
        machine-tagged) t "ce serveur est étiqueté (tag) : écrire votre compte Tailscale dans TAILSCALE_OWNER" "this server is tagged: write your Tailscale account in TAILSCALE_OWNER" ;;
        other-account) t "autre compte que TAILSCALE_OWNER" "another account than TAILSCALE_OWNER" ;;
        no-account) t "compte TAILSCALE_OWNER introuvable, ou plusieurs comptes de ce nom : écrire l'adresse complète" "account TAILSCALE_OWNER not found, or several accounts with this name: write the full address" ;;
        *) t "autre propriétaire que ce serveur" "another owner than this server" ;;
    esac
}
# vpn_white_addresses: valid addresses and ranges of the white list in force, one per line.
vpn_white_addresses() {
    [[ -r "$SCRIPT_DIR/apps/_listes.sh" ]] || return 0
    # shellcheck source=/dev/null  # library shipped next to the program
    (. "$SCRIPT_DIR/apps/_listes.sh"; export NGINX_TOOLS_WHITE_LIST="$WHITE_LIST"; listes_blanche | listes_valides | cut -d "$LISTES_SEP" -f1 | sort -u) || true
}
vpn_in_file() { awk -v ip="$1" '$1 == ip {f = 1} END {exit !f}' "$WHITE_LIST" 2>/dev/null; }
# vpn_banned: "JAIL ADDRESS" of every address of the white list banned right now.
vpn_banned() {
    local jail ip white
    white="$(vpn_ignore_list | tr ' ' '\n')"
    for jail in $(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr ',' ' ' || true); do
        for ip in $(fail2ban-client status "$jail" 2>/dev/null | sed -n 's/.*Banned IP list:[[:space:]]*//p' || true); do
            if grep_q -xF -- "$ip" <<<"$white"; then echo "$jail $ip"; fi
        done
    done
}
# vpn_ignore_list: addresses of the white list, and the IPv6 address of each device of the VPN whose IPv4 address is in it, on one line.
vpn_ignore_list() {
    local white kind v4 v6 name
    white="$(vpn_white_addresses)"
    while read -r kind v4 v6 name; do
        if [[ -n "$v4" && "$v6" != - ]] && grep_q -xF -- "$v4" <<<"$white"; then white+=$'\n'"$v6"; fi
    done <<<"$VPN_DEVICES"
    sed '/^$/d' <<<"$white" | sort -u | tr '\n' ' ' | sed 's/ $//'
}
vpn_jail_content() {
    local list; list="$(vpn_ignore_list)"
    printf '%s\n' "# Written by system-hardening.sh from the white list ($WHITE_LIST) - do not edit: change the list, then system-hardening.sh --update." \
        "[DEFAULT]" "ignoreip = 127.0.0.1/8 ::1${list:+ $list}"
}
# vpn_ignored: true when every jail ignores each address of the white list.
vpn_ignored() {
    local jail ip got list
    list="$(vpn_ignore_list)"
    for jail in $(fail2ban-client status 2>/dev/null | sed -n 's/.*Jail list:[[:space:]]*//p' | tr ',' ' ' || true); do
        got="$(fail2ban-client get "$jail" ignoreip 2>/dev/null | tr -s ' \t|`-' '\n' || true)"
        for ip in $list; do grep_q -xF -- "$ip" <<<"$got" || return 1; done
    done
}

vpn_title() { title "10. $(t "Vos appareils Tailscale jamais bannis" "Your Tailscale devices never banned")"; }
vpn_list_check() {
    if (( DO_TAILSCALE_LIST == 1 )) && ipv6fw_tailscale; then :; else return 0; fi
    if [[ "${1:-}" != after-update ]]; then vpn_title; fi
    local kind v4 v6 name absent="" others="" count=0 banned
    [[ -n "$VPN_DEVICES" ]] || VPN_DEVICES="$(vpn_devices)"
    if [[ -z "$VPN_DEVICES" ]]; then
        warn "$(t "appareils Tailscale inconnus (tailscale status --json) : écrire leurs adresses dans $WHITE_LIST" "Tailscale devices unknown (tailscale status --json): write their addresses in $WHITE_LIST")"
    fi
    while read -r kind v4 v6 name; do
        [[ -n "$v4" ]] || continue
        if vpn_in_file "$v4"; then count=$((count + 1))
        elif [[ "$kind" == mine ]]; then absent+="${absent:+, }$v4 ($name)"
        else others+="         $v4  # $name - $(vpn_reason "$kind")"$'\n'; fi
    done <<<"$VPN_DEVICES"
    if [[ -n "$absent" ]]; then warn "$(t "vos appareils absents de la liste blanche (system-hardening.sh --update) :" "your devices missing from the white list (system-hardening.sh --update):") $absent"
    elif (( count > 0 )); then pass "$(t "appareils Tailscale dans la liste blanche :" "Tailscale devices in the white list:") $count"; fi
    if [[ -n "$others" ]]; then
        warn "$(t "appareils absents de la liste blanche, non ajoutés automatiquement ; copier dans $WHITE_LIST ceux que vous reconnaissez, puis --update :" "devices missing from the white list, not added automatically; copy into $WHITE_LIST those you recognize, then --update:")"
        printf '%s' "$others"
    fi
    if grep -qsF "# $VPN_LABEL_125" "$WHITE_LIST"; then warn "$(t "toute la plage $VPN_RANGE est dans la liste blanche (version 1.25) : --update la retire" "the whole range $VPN_RANGE is in the white list (version 1.25): --update removes it")"; fi
    if ! is_root || ! fail2ban_running; then return 0; fi
    if vpn_ignored; then pass "$(t "fail2ban ignore les adresses de la liste blanche dans toutes ses jails" "fail2ban ignores the addresses of the white list in all its jails")"
    elif have nginx; then warn "$(t "fail2ban peut encore bannir une adresse de la liste blanche : nginx-hardening.sh --update" "fail2ban can still ban an address of the white list: nginx-hardening.sh --update")"
    else warn "$(t "fail2ban peut encore bannir une adresse de la liste blanche : system-hardening.sh --update" "fail2ban can still ban an address of the white list: system-hardening.sh --update")"; fi
    banned="$(vpn_banned | awk '{printf "%s%s (%s)", s, $2, $1; s = ", "}')"
    if [[ -n "$banned" ]]; then warn "$(t "adresses de la liste blanche bannies en ce moment :" "addresses of the white list banned right now:") $banned"; fi
}

vpn_list_apply() {
    if (( DO_TAILSCALE_LIST == 1 )) && ipv6fw_tailscale; then :; else return 0; fi
    local model before="" jail ip kind v4 v6 name
    vpn_title
    VPN_DEVICES="$(vpn_devices)"
    if grep -qsF "# $VPN_LABEL_125" "$WHITE_LIST"; then
        sed -i "\@^${VPN_RANGE}[[:space:]]*# ${VPN_LABEL_125}\$@d" "$WHITE_LIST"
        echo "  $(t "retiré de la liste blanche :" "removed from the white list:") $VPN_RANGE"
    fi
    while read -r kind v4 v6 name; do
        if [[ "$kind" != mine ]] || vpn_in_file "$v4"; then continue; fi
        if [[ ! -e "$WHITE_LIST" ]]; then
            mkdir -p "$(dirname "$WHITE_LIST")"
            model="$SCRIPT_DIR/doc/$(t fr en)/nginx-tools-white-list.conf.example"
            if [[ -r "$model" ]]; then cat "$model" > "$WHITE_LIST"; else : > "$WHITE_LIST"; fi
            chmod 0644 "$WHITE_LIST"
        fi
        # a last line without an end of line would swallow the new one
        if [[ -s "$WHITE_LIST" && -n "$(tail -c 1 "$WHITE_LIST")" ]]; then echo >> "$WHITE_LIST"; fi
        printf '%-19s # %s %s\n' "$v4" "$name" "$VPN_LABEL" >> "$WHITE_LIST"
        echo "  $(t "ajouté à la liste blanche :" "added to the white list:") $v4 ($name)"
    done <<<"$VPN_DEVICES"
    if fail2ban_running && ! have nginx; then
        if [[ -f "$VPN_JAIL" ]]; then before="$(cat -- "$VPN_JAIL")"; fi
        if write_if_changed "$VPN_JAIL" "$(vpn_jail_content)" 644; then
            if run fail2ban-client -t >/dev/null 2>&1 && run fail2ban-client reload >/dev/null 2>&1; then
                echo "  $(t "fail2ban relu avec la liste blanche :" "fail2ban reloaded with the white list:") $VPN_JAIL"
            else                                                             # never a fail2ban that does not start again
                if [[ -n "$before" ]]; then printf '%s\n' "$before" > "$VPN_JAIL"; else rm -f -- "${VPN_JAIL:?}"; fi
                run fail2ban-client reload >/dev/null 2>&1 || true
                fail "$(t "fail2ban a refusé la liste blanche : fichier d'avant remis" "fail2ban refused the white list: previous file put back")"
            fi
        fi
    fi
    if fail2ban_running && vpn_ignored; then                                 # otherwise the ban would come back
        while read -r jail ip; do
            if run fail2ban-client set "$jail" unbanip "$ip" >/dev/null 2>&1; then echo "  $(t "adresse de la liste blanche débannie :" "address of the white list unbanned:") $ip ($jail)"; fi
        done < <(vpn_banned)
    fi
    vpn_list_check after-update
}

# vpn_list_rollback: only the line and the file written by this step; true when something changed.
vpn_list_rollback() {
    local changed=1
    if grep -qsF -e "$VPN_LABEL" -e "# $VPN_LABEL_125" "$WHITE_LIST"; then
        sed -i -e "\\@^${VPN_RANGE}[[:space:]]*# ${VPN_LABEL_125}\$@d" -e "\\@^100\..*# [A-Za-z0-9.?-]* ${VPN_LABEL}\$@d" "$WHITE_LIST"
        pass "$(t "appareils Tailscale ajoutés par ce programme retirés de la liste blanche" "Tailscale devices added by this program removed from the white list")"; changed=0
    fi
    if [[ -f "$VPN_JAIL" ]]; then
        rm -f -- "${VPN_JAIL:?}"
        if fail2ban_running; then run fail2ban-client reload >/dev/null 2>&1 || true; fi
        pass "$(t "retiré :" "removed:") $VPN_JAIL"; changed=0
    fi
    return "$changed"
}

# ------------------------------------------------------------------------------------------------------------------------
# 11. Tailscale of this machine and, on the Proxmox host, of each running container and virtual machine (1.28). Check only, nothing is changed.
#   Asked before giving volunteers access to some servers through Tailscale: is it started, at the boot too, connected, with a key that does not
#   expire soon, and without an option that opens more than this server (routes, exit node)?
#   Tailscale lets everything in through tailscale0, before the firewall of the machine (chain ts-input): only its access rules, which are
#   not readable from here, decide who reaches which port.
# ------------------------------------------------------------------------------------------------------------------------
# shellcheck disable=SC2016  # expanded by the shell of the machine that is asked
TS_PROBE='if ! command -v tailscale >/dev/null 2>&1; then echo "@installed no"; exit 0; fi
echo "@installed yes"
echo "@active $(systemctl is-active tailscaled 2>/dev/null)"
echo "@enabled $(systemctl is-enabled tailscaled 2>/dev/null)"
if [ -c /dev/net/tun ]; then echo "@tun yes"; else echo "@tun no"; fi
echo "@status"; timeout --foreground 15 tailscale status --json --peers=false 2>/dev/null
echo; echo "@prefs"; timeout --foreground 15 tailscale debug prefs 2>/dev/null
echo; echo "@end"'
TS_RUNNING=0

# ts_probe KIND ID: the answers of TS_PROBE on this machine (local), in a container (pct) or in a virtual machine (qm: guest agent). Empty: no answer.
ts_probe() {
    case "$1" in
        local) sh -c "$TS_PROBE" </dev/null 2>/dev/null || true ;;
        pct) timeout --foreground 60 pct exec "$2" -- sh -c "$TS_PROBE" </dev/null 2>/dev/null || true ;;
        qm) timeout --foreground 60 qm guest exec "$2" --timeout 45 -- sh -c "$TS_PROBE" </dev/null 2>/dev/null \
                | python3 -I -c 'import json, sys; print(json.load(sys.stdin).get("out-data") or "")' 2>/dev/null || true ;;
    esac
}

# ts_findings: reads the answers of TS_PROBE, prints one "LEVEL KEY VALUE" a line; ts_text says each KEY. The texts chosen by a device or by the
# network (names, health) keep plain characters only.
ts_findings() {
    python3 -I -c '
import datetime, json, re, sys
val, part = {}, {"status": [], "prefs": []}
cur = None
for line in sys.stdin.read().splitlines():
    if line.startswith("@"):
        key, _, value = line[1:].partition(" ")
        cur = key if key in part else None
        val[key] = value.strip()
    elif cur:
        part[cur].append(line)
def load(name):
    try:
        data = json.loads("\n".join(part[name]))
    except ValueError:
        return {}
    return data if isinstance(data, dict) else {}
def plain(text, size=160):
    return re.sub(r"[^\w .,:;/@()+-]", "", str(text).replace("\n", " "))[:size]
def say(level, key, value=""):
    print(level, key, value)
if "installed" not in val:
    say("warn", "noanswer"); sys.exit(0)
status, prefs = load("status"), load("prefs")
me, state = status.get("Self") or {}, status.get("BackendState") or ""
if val.get("active") in ("inactive", "failed", "deactivating", "activating"):
    say("fail", "stopped", val["active"])
elif not state: say("warn", "unreadable")
elif state == "NeedsLogin": say("fail", "login")
elif state == "NeedsMachineAuth": say("fail", "approve")
elif state == "Stopped": say("fail", "down")
elif state != "Running": say("warn", "state", plain(state))
else:
    ips = [i for i in me.get("TailscaleIPs") or [] if re.fullmatch(r"[0-9.]+", str(i))]
    name = str(me.get("DNSName") or me.get("HostName") or "").rstrip(".")
    say("ok", "running", plain(" ".join(ips[:1] + [name])))
    if me.get("Online") is False: say("warn", "offline")
if val.get("enabled") in ("disabled", "masked"): say("warn", "boot")
if state == "Running":
    end = str(me.get("KeyExpiry") or "")
    try:
        end = datetime.datetime.strptime(end[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc)
    except ValueError:
        end = None
    if end is None or end.year < 2000: say("ok", "noexpiry")
    else:
        days = (end - datetime.datetime.now(datetime.timezone.utc)).days
        say("fail" if days < 0 else "warn" if days <= 30 else "info", "expired" if days < 0 else "expires", "%s (%d)" % (end.date(), days))
    tags = [plain(t, 40) for t in me.get("Tags") or []]
    say("info", "tags" if tags else "notag", ", ".join(tags))
    if val.get("tun") == "no": say("warn", "userspace")
    if prefs.get("ShieldsUp"): say("warn", "shields")
    if prefs.get("RouteAll"): say("warn", "routes")
    if prefs.get("ExitNodeID") or prefs.get("ExitNodeIP"): say("warn", "exitnode")
    if prefs.get("AdvertiseRoutes"): say("warn", "advertise", plain(", ".join(map(str, prefs["AdvertiseRoutes"]))))
    if prefs.get("RunSSH"): say("info", "ssh")
    for text in (status.get("Health") or [])[:3]: say("warn", "health", plain(text))
' 2>/dev/null || true
}

# ts_text KEY VALUE: the sentence of a finding.
ts_text() {
    case "$1" in
        noanswer) t "aucune réponse : Tailscale non vérifié (agent QEMU absent, ou machine bloquée)" "no answer: Tailscale not checked (QEMU agent missing, or machine stuck)" ;;
        stopped) t "service tailscaled arrêté ($2) : systemctl enable --now tailscaled" "service tailscaled stopped ($2): systemctl enable --now tailscaled" ;;
        unreadable) t "installé, mais état illisible : tailscale status" "installed, but state not readable: tailscale status" ;;
        login) t "installé, mais pas connecté au réseau : tailscale up" "installed, but not connected to the network: tailscale up" ;;
        approve) t "en attente d'approbation : https://login.tailscale.com/admin/machines" "waiting for approval: https://login.tailscale.com/admin/machines" ;;
        down) t "désactivé (tailscale down) : tailscale up" "turned off (tailscale down): tailscale up" ;;
        state) t "état inattendu : $2" "unexpected state: $2" ;;
        running) t "en marche : $2" "running: $2" ;;
        offline) t "ne joint pas le serveur de coordination de Tailscale" "cannot reach the coordination server of Tailscale" ;;
        boot) t "ne démarrera pas avec la machine : systemctl enable tailscaled" "will not start with the machine: systemctl enable tailscaled" ;;
        noexpiry) t "clé sans expiration" "key without an expiry" ;;
        expired) t "clé expirée le ${2% (*} : tailscale up --force-reauth" "key expired on ${2% (*}: tailscale up --force-reauth" ;;
        expires) t "la clé expire le ${2% (*} : l'accès sera alors coupé ; pour un serveur, désactiver l'expiration dans https://login.tailscale.com/admin/machines" \
            "the key expires on ${2% (*}: the access will then stop; for a server, turn the expiry off in https://login.tailscale.com/admin/machines" ;;
        tags) t "étiquettes : $2" "tags: $2" ;;
        notag) t "sans étiquette : elle appartient au compte d'une personne ; une étiquette (tag:odoo...) permet de donner l'accès par groupe de bénévoles" \
            "no tag: it belongs to the account of a person; a tag (tag:odoo...) lets you give access by group of volunteers" ;;
        userspace) t "sans /dev/net/tun : Tailscale fonctionne en mode utilisateur, sans interface tailscale0" "without /dev/net/tun: Tailscale works in user mode, without the interface tailscale0" ;;
        shields) t "refuse toute connexion entrante (shields-up) : personne ne peut joindre ce serveur ; tailscale set --shields-up=false" \
            "refuses every incoming connection (shields-up): nobody can reach this server; tailscale set --shields-up=false" ;;
        routes) t "accepte les routes des autres machines, inutile sur un serveur : tailscale set --accept-routes=false" "accepts the routes of the other machines, not needed on a server: tailscale set --accept-routes=false" ;;
        exitnode) t "tout son trafic sort par une autre machine (exit node) : tailscale set --exit-node=" "all its traffic leaves through another machine (exit node): tailscale set --exit-node=" ;;
        advertise) t "ouvre d'autres réseaux que ce serveur ($2) : à garder seulement si c'est voulu" "opens other networks than this server ($2): keep it only if you want it" ;;
        ssh) t "SSH de Tailscale actif : les comptes permis sont dans ses règles d'accès, pas dans sshd_config" "SSH of Tailscale active: the accounts allowed are in its access rules, not in sshd_config" ;;
        health) t "signalé par Tailscale : $2" "reported by Tailscale: $2" ;;
        *) printf '%s' "$1 $2" ;;
    esac
}

# ts_report NAME ANSWERS: the findings of one machine. Returns 1 when Tailscale is not installed there (nothing is printed).
ts_report() {
    local level key value findings
    if [[ "$2" == "@installed no"* ]]; then return 1; fi
    findings="$(ts_findings <<<"$2")"
    if [[ -z "$findings" ]]; then findings="warn unreadable"; fi
    while read -r level key value; do
        if [[ "$key" == running ]]; then TS_RUNNING=$((TS_RUNNING + 1)); fi
        value="$1 : $(ts_text "$key" "$value")"
        case "$level" in ok) pass "$value" ;; warn) warn "$value" ;; fail) fail "$value" ;; *) info "$value" ;; esac
    done <<<"$findings"
    return 0
}

# ts_install_help KIND ID: the commands to add Tailscale to a guest. An unprivileged container first needs the device /dev/net/tun.
ts_install_help() {
    local config n=0
    if [[ "$1" == pct ]]; then
        config="$(pct config "$2" 2>/dev/null || true)"
        if ! grep_q -F /dev/net/tun <<<"$config"; then
            while grep_q "^dev$n:" <<<"$config"; do n=$((n + 1)); done
            echo "         pct set $2 --dev$n /dev/net/tun ; pct reboot $2"
        fi
    fi
    echo "         $(t "dans la machine : curl -fsSL https://tailscale.com/install.sh | sh ; tailscale up" "in the machine: curl -fsSL https://tailscale.com/install.sh | sh ; tailscale up")"
}

tailscale_check() {
    local tool id state name label absent="" stopped=""
    title "11. $(t "Tailscale : service et configuration" "Tailscale: service and configuration")"
    if ! have python3; then warn "$(t "python3 introuvable : Tailscale non vérifié" "python3 not found: Tailscale not checked")"; return 0; fi
    label="$(uname -n)"
    if ! ts_report "$label" "$(ts_probe local)"; then absent="$label"; fi
    if [[ "$MACHINE" == proxmox ]] && ! is_root; then
        info "$(t "conteneurs et machines virtuelles non vérifiés sans root" "containers and virtual machines not checked without root")"
    elif [[ "$MACHINE" == proxmox ]]; then
        for tool in pct qm; do
            have "$tool" || continue
            while read -r id state name; do
                label="$id ($name)"
                if [[ "$state" != running ]]; then
                    if [[ "$TAILSCALE_GUESTS" == *" $id "* ]]; then warn "$label : $(t "arrêté, alors que TAILSCALE_GUESTS le demande" "stopped, while TAILSCALE_GUESTS asks for it")"
                    else stopped+="${stopped:+, }$label"; fi
                elif ! ts_report "$label" "$(ts_probe "$tool" "$id")"; then
                    if [[ "$TAILSCALE_GUESTS" == *" $id "* ]]; then
                        warn "$label : $(t "Tailscale absent, alors que TAILSCALE_GUESTS le demande" "Tailscale missing, while TAILSCALE_GUESTS asks for it")"
                        ts_install_help "$tool" "$id"
                    else absent+="${absent:+, }$label"; fi
                fi
            done < <("$tool" list 2>/dev/null | awk -v q="$tool" 'NR > 1 && $1 ~ /^[0-9]+$/ {if (q == "qm") print $1, $3, $2; else print $1, $2, $NF}')
        done
    fi
    if [[ -n "$absent" ]]; then info "$(t "sans Tailscale :" "without Tailscale:") $absent"; fi
    if [[ -n "$stopped" ]]; then info "$(t "arrêtés, non vérifiés :" "stopped, not checked:") $stopped"; fi
    if (( TS_RUNNING > 0 )); then
        info "$(t "le pare-feu de la machine ne filtre pas ce qui arrive par Tailscale : seules les règles d'accès de Tailscale décident qui joint quel port, et par défaut elles permettent tout à tous. À limiter avant d'inviter des bénévoles : https://login.tailscale.com/admin/acls" \
            "the firewall of the machine does not filter what comes through Tailscale: only the access rules of Tailscale decide who reaches which port, and by default they allow everything to everyone. Limit them before inviting volunteers: https://login.tailscale.com/admin/acls")"
    fi
}

# services_rollback: the units of DISABLED_LIST enabled and started again, the block of --pcp-local removed; true when something changed.
services_rollback() {
    local unit name f changed=1
    if [[ -s "$DISABLED_LIST" ]]; then
        while IFS= read -r unit; do
            if run systemctl enable --now "$unit" >/dev/null 2>&1; then pass "$(t "service réactivé :" "service enabled again:") $unit"
            else warn "$(t "service non réactivé :" "service not enabled again:") $unit"; fi
        done < "$DISABLED_LIST"
        rm -f -- "$DISABLED_LIST"; changed=0
    fi
    for name in pmcd pmproxy pmlogger; do
        f="$PCP_DEFAULTS_DIR/$name"
        grep -qsF "# BEGIN $PCP_MARK" "$f" || continue
        sed -i '/^# BEGIN rlq-admin-tools (system-hardening.sh --pcp-local)$/,/^# END rlq-admin-tools (system-hardening.sh --pcp-local)$/d' "$f"
        if systemctl is-active --quiet "$name.service" 2>/dev/null; then run systemctl restart "$name.service" >/dev/null 2>&1 || true; fi
        pass "$(t "réglage de PCP retiré :" "PCP setting removed:") $f"; changed=0
    done
    return "$changed"
}

# ------------------------------------------------------------------------------------------------------------------------
# 12. Glances on a Proxmox host (1.32). Glances keeps its events (disk waits, memory...) in the memory of one session, and the service of Debian
# (glances -s, 127.0.0.1) measures only when a client asks: nothing is left in the morning about the night. glances-events.py records them, for the
# daily report of collect-daily-to-send.sh; the service of Debian is then useless.
#   Never installed here: Glances itself (not present: nothing to do). A glances.service changed by the administrator (web server, network) stays.
# ------------------------------------------------------------------------------------------------------------------------
GLANCES_TOOL="$SCRIPT_DIR/glances-events.py"
GLANCES_UNIT="$SYSTEMD_DIR/glances-events.service"
GLANCES_MARK="$STATE_DIR/glances-events-installed"      # recording installed by this program: --rollback removes it

glances_concerned() {
    [[ "$MACHINE" == proxmox ]] || return 1
    title "12. $(t "Glances : événements enregistrés" "Glances: events recorded")"
    if (( DO_GLANCES == 0 )); then skip "GLANCES_EVENTS=no"; return 1; fi
    if ! have glances; then info "$(t "Glances n'est pas installé : rien à faire" "Glances is not installed: nothing to do")"; return 1; fi
    if [[ ! -r "$GLANCES_TOOL" ]] || ! have python3 || ! have systemctl || ! systemd_running; then
        warn "$(t "glances-events.py, python3 ou systemd absent : rien n'est enregistré" "glances-events.py, python3 or systemd missing: nothing is recorded")"; return 1
    fi
}
glances_recording() { [[ -f "$GLANCES_UNIT" ]] && systemctl is-active --quiet glances-events.service 2>/dev/null; }
# glances_server: state of the service glances of the distribution: off, idle (local server that nobody needs) or custom (changed by the administrator).
glances_server() {
    local start
    if ! systemctl cat glances.service >/dev/null 2>&1; then echo off; return 0; fi
    if ! systemctl is-active --quiet glances.service 2>/dev/null && ! systemctl is-enabled --quiet glances.service 2>/dev/null; then echo off; return 0; fi
    start="$(systemctl cat glances.service 2>/dev/null | sed -n 's/^ExecStart=[[:space:]]*//p' | sed '/^$/d' | tail -n 1 || true)"
    if [[ "$start" =~ ^[^[:space:]]*glances[[:space:]]+-s[[:space:]]+-B[[:space:]]+(127\.0\.0\.1|localhost)[[:space:]]*$ ]]; then echo idle; else echo custom; fi
}
glances_custom() { info "$(t "glances.service a été modifié (serveur web, réseau...) : laissé en marche" "glances.service was changed (web server, network...): left running")"; }

glances_check() {
    glances_concerned || return 0
    if glances_recording; then pass "$(t "événements de Glances enregistrés (glances-events)" "events of Glances recorded (glances-events)")"
    else warn "$(t "les événements de Glances ne sont pas enregistrés : system-hardening.sh --update" "the events of Glances are not recorded: system-hardening.sh --update")"; fi
    case "$(glances_server)" in
        idle) warn "$(t "le service glances de Debian tourne sans rien enregistrer : system-hardening.sh --update l'arrête" "the service glances of Debian runs and records nothing: system-hardening.sh --update stops it")" ;;
        custom) glances_custom ;;
    esac
}

# The recording is started again at each --update: after an update of the suite, the running one is the old program.
glances_apply() {
    local out rc=0 new=0
    glances_concerned || return 0
    [[ -e "$GLANCES_UNIT" ]] || new=1
    if (( new == 0 )) && grep -q '^ExecStart=.* -c ' "$GLANCES_UNIT"; then      # its own configuration file: the unit is kept
        out="$(run systemctl enable glances-events.service 2>&1 && run systemctl restart glances-events.service 2>&1)" || rc=$?
    else
        out="$(run python3 "$GLANCES_TOOL" --install-service --lang "$UI_LANG" </dev/null 2>&1)" || rc=$?
    fi
    if (( new == 1 )) && [[ -e "$GLANCES_UNIT" ]]; then mkdir -p "$STATE_DIR"; : > "$GLANCES_MARK"; fi
    if (( rc != 0 )) || ! glances_recording; then
        fail "$(t "enregistrement non démarré, le service glances n'est pas touché : systemctl status glances-events" "recording not started, the service glances is not touched: systemctl status glances-events")"
        if [[ -n "$out" ]]; then tail -n 3 <<<"$out" | sed 's/^/    /'; fi
        return 0
    fi
    pass "$(t "événements de Glances enregistrés (glances-events) ; rapport : glances-events.py" "events of Glances recorded (glances-events); report: glances-events.py")"
    case "$(glances_server)" in
        idle) service_disable glances; info "$(t "la commande glances fonctionne comme avant" "the command glances works as before")" ;;
        custom) glances_custom ;;
    esac
}

# glances_rollback: the recording removed when this program installed it (its history stays); the service glances is in DISABLED_LIST (services_rollback).
glances_rollback() {
    [[ -e "$GLANCES_MARK" ]] || return 1
    if [[ -r "$GLANCES_TOOL" ]] && have python3 && run python3 "$GLANCES_TOOL" --uninstall-service --lang "$UI_LANG" </dev/null >/dev/null 2>&1; then
        rm -f -- "$GLANCES_MARK"; pass "$(t "service retiré :" "service removed:") glances-events"
    else warn "$(t "service non retiré :" "service not removed:") glances-events"; fi
    return 0
}

# ------------------------------------------------------------------------------------------------------------------------
# 13. Old SSH keys (1.34). A key copied from an old server, or kept after its computer is gone, still opens an account. For each authorized_keys of
# root, of the folders of /home and of every other account of the machine (1.36: odoo, postgres...): keys listed in SSH_KEYS_REVOKED, copies of the key of this machine, duplicates, weak keys, and keys that the
# journal of sshd never saw.
#   --update removes only the keys of SSH_KEYS_REVOKED. --clean-ssh-keys asks for each other one, on a terminal, never otherwise.
#   Never removed: the last key of an account, the keys of the collect account, and the keys that Proxmox VE writes for root (this node, the nodes
#   of its cluster). A copy of the file is kept in STATE_DIR/ssh-keys; --rollback does not put a removed key back.
# Added keys (1.35): the first --update keeps the list of the keys. A key that is not in this reference is reported at each run until somebody
# recognizes it with --clean-ssh-keys: --update never accepts it. The same key added to another account is a new key too.
# ------------------------------------------------------------------------------------------------------------------------
PVE_DIR="${SYSTEM_HARDENING_PVE_DIR:-/etc/pve}"
SSH_KEYS_BACKUP="$STATE_DIR/ssh-keys"
SSH_KEYS_KNOWN_FILE="$STATE_DIR/ssh-keys-known.txt"      # 1.35: the reference: "# DATE", then "ACCOUNT|FILE|FINGERPRINT|COMMENT"
SSH_KEYS_KNOWN_DATE=""
declare -A SSH_KEYS_KNOWN=()                               # "ACCOUNT|FILE|FINGERPRINT" -> COMMENT
SSH_KEYS=()          # "ACCOUNT|FILE|FINGERPRINT|TYPE|BITS|COMMENT", one per key line
SSH_KEYS_SINCE=""    # first day of the journal of sshd; empty: unknown, then no key is said to be unused
declare -A SSH_KEYS_USED=() SSH_KEYS_OWN=()

ssh_key_describe() { ssh-keygen -lf - <<<"$1" 2>/dev/null | head -n 1 || true; }      # "BITS SHA256:... COMMENT (TYPE)"; empty: not a key

ssh_keys_file() {      # ssh_keys_file ACCOUNT FILE: its keys, added to SSH_KEYS
    local line desc bits fp rest
    [[ -r "$2" ]] || return 0
    while IFS= read -r line || [[ -n "$line" ]]; do
        [[ "$line" =~ ^[[:space:]]*(#|$) ]] && continue
        desc="$(ssh_key_describe "$line")"; [[ -n "$desc" ]] || continue
        read -r bits fp rest <<<"$desc"
        # shellcheck disable=SC2001  # an anchored pattern: ${rest% (*} would also cut a comment without a type
        SSH_KEYS+=("$1|$2|$fp|$(sed -n 's/.*(\([^()]*\))$/\1/p' <<<"$rest")|$bits|$(sed 's/ *([^()]*)$//' <<<"${rest//|/ }")")
    done < "$2"
}

ssh_keys_read() {
    local d f desc fp day account seen="|"
    SSH_KEYS=(); SSH_KEYS_USED=(); SSH_KEYS_OWN=(); SSH_KEYS_SINCE=""
    for f in authorized_keys authorized_keys2; do
        ssh_keys_file root "$ROOT_HOME/.ssh/$f"
        for d in "$HOME_ROOT"/*/; do
            d="${d%/}"
            if [[ -L "$d/.ssh" || -L "$d/.ssh/$f" ]]; then continue; fi      # a link made by an account: root never follows it
            ssh_keys_file "${d##*/}" "$d/.ssh/$f"
        done
    done
    # 1.36: the accounts whose home is elsewhere (odoo in /opt/odoo, postgres, the applications of YunoHost). A key opens them too.
    while IFS=: read -r account _ _ _ _ d _; do
        d="${d%/}"
        [[ "$d" == /* && "$d" != "$ROOT_HOME" && "$d" != "$HOME_ROOT"/* && "$seen" != *"|$d|"* ]] || continue
        seen+="$d|"
        for f in authorized_keys authorized_keys2; do
            if [[ -L "$d/.ssh" || -L "$d/.ssh/$f" ]]; then continue; fi
            ssh_keys_file "$account" "$d/.ssh/$f"
        done
    done < <(if [[ -n "${SYSTEM_HARDENING_PASSWD:-}" ]]; then cat -- "$SYSTEM_HARDENING_PASSWD"; else getent passwd; fi 2>/dev/null || true)
    for f in "$ROOT_HOME"/.ssh/id_*.pub; do
        [[ -r "$f" ]] || continue
        desc="$(ssh_key_describe "$(head -n 1 "$f")")"; read -r _ fp _ <<<"$desc" || true
        if [[ -n "${fp:-}" ]]; then SSH_KEYS_OWN["$fp"]=1; fi
    done
    if ! have journalctl || ! is_root; then return 0; fi
    while read -r fp day; do
        if [[ "$fp" == since ]]; then SSH_KEYS_SINCE="$day"; else SSH_KEYS_USED["$fp"]="$day"; fi
    done < <(journalctl -q --no-pager -o short-iso -t sshd -t sshd-session 2>/dev/null | awk '
        /^[0-9]/ && !n++ { print "since", substr($1, 1, 10) }
        / Accepted publickey for / { for (i = NF; i > 0; i--) if ($i ~ /^SHA256:/) { u[$i] = substr($1, 1, 10); break } }
        END { for (k in u) print k, u[k] }' || true)
}

ssh_key_revoked() {    # ssh_key_revoked FINGERPRINT COMMENT
    local item
    for item in $SSH_KEYS_REVOKED; do [[ "$item" == "$1" || "$item" == "$2" ]] && return 0; done
    return 1
}

ssh_key_kept() {       # ssh_key_kept ACCOUNT FINGERPRINT COMMENT: prints why this key must stay; returns 1 when nothing keeps it
    if [[ "$1" == root && "$MACHINE" == proxmox ]]; then
        if [[ -n "${SSH_KEYS_OWN[$2]:-}" ]]; then t "clé de cette machine, écrite par Proxmox VE" "key of this machine, written by Proxmox VE"; return 0; fi
        if [[ -e "$PVE_DIR/corosync.conf" && "$3" =~ ^root@([A-Za-z0-9.-]+)$ && -d "$PVE_DIR/nodes/${BASH_REMATCH[1]}" ]]; then
            t "clé d'un noeud de la grappe Proxmox" "key of a node of the Proxmox cluster"; return 0
        fi
    fi
    if [[ -e "$(collect_sudoers "$1")" ]]; then t "compte de collecte" "collect account"; return 0; fi
    return 1
}

# ssh_key_state ACCOUNT FINGERPRINT TYPE BITS COMMENT: revoked, own, weak, unused or good.
ssh_key_state() {
    if ssh_key_revoked "$2" "$5"; then echo revoked
    elif ssh_key_kept "$1" "$2" "$5" >/dev/null; then echo good
    elif [[ -n "${SSH_KEYS_OWN[$2]:-}" ]]; then echo own
    elif [[ "$3" == DSA || ( "$3" == RSA && "$4" -lt 2048 ) ]]; then echo weak
    elif [[ -n "$SSH_KEYS_SINCE" && -z "${SSH_KEYS_USED[$2]:-}" ]]; then echo unused
    else echo good; fi
}

ssh_key_why() {        # ssh_key_why STATE
    case "$1" in
        revoked) t "inscrite dans SSH_KEYS_REVOKED" "listed in SSH_KEYS_REVOKED" ;;
        own) t "copie de la clé de cette machine, inutile dans ce compte" "copy of the key of this machine, useless in this account" ;;
        weak) t "type de clé trop faible" "key type too weak" ;;
        unused) t "aucune connexion depuis le" "no login since"; printf ' %s' "$SSH_KEYS_SINCE" ;;
    esac
}

# ssh_key_remove ACCOUNT FILE FINGERPRINT: every line of this key removed from this file, after a copy. The file is rewritten in place: owner, mode
# and the link of Proxmox VE (/etc/pve/priv/authorized_keys) stay.
ssh_key_remove() {
    local line desc fp left=0 new="" copy
    while IFS= read -r line || [[ -n "$line" ]]; do
        if [[ ! "$line" =~ ^[[:space:]]*(#|$) ]]; then
            desc="$(ssh_key_describe "$line")"; fp=""; read -r _ fp _ <<<"$desc" || true
            if [[ "$fp" == "$3" ]]; then continue; fi
            if [[ -n "$fp" ]]; then left=$((left + 1)); fi
        fi
        new+="$line"$'\n'
    done < "$2"
    if (( left == 0 )); then
        warn "$(t "$1 : dernière clé du compte, gardée (ajouter d'abord une autre clé)" "$1: last key of the account, kept (add another key first)") : $3"; return 0
    fi
    copy="$SSH_KEYS_BACKUP/$(date +%Y%m%d-%H%M%S)-$1-${2##*/}"
    if ! ( umask 077; mkdir -p "$SSH_KEYS_BACKUP" && { [[ -e "$copy" ]] || cat -- "$2" > "$copy"; } ); then
        fail "$(t "copie impossible, clé gardée :" "copy impossible, key kept:") $2"; return 0
    fi
    if printf '%s' "$new" > "$2"; then pass "$(t "clé retirée de" "key removed from") $2 : $3 ($(t "copie :" "copy:") $copy)"
    else fail "$(t "écriture impossible, reprendre la copie :" "cannot write, take the copy back:") $copy -> $2"; fi
}

ssh_keys_known_read() {      # returns 1 when there is no readable reference
    local account file fp comment
    SSH_KEYS_KNOWN=(); SSH_KEYS_KNOWN_DATE=""
    [[ -r "$SSH_KEYS_KNOWN_FILE" ]] || return 1
    while IFS='|' read -r account file fp comment; do
        if [[ "$account" == "# "* ]]; then SSH_KEYS_KNOWN_DATE="${account#\# }"; elif [[ -n "$fp" ]]; then SSH_KEYS_KNOWN["$account|$file|$fp"]="$comment"; fi
    done < "$SSH_KEYS_KNOWN_FILE"
    [[ -n "$SSH_KEYS_KNOWN_DATE" ]]
}
ssh_keys_known_write() {     # ssh_keys_known_write DATE: SSH_KEYS_KNOWN, in one move
    local k tmp="$SSH_KEYS_KNOWN_FILE.new"
    if ( umask 077; mkdir -p "$STATE_DIR"; { echo "# $1"; for k in ${SSH_KEYS_KNOWN[@]+"${!SSH_KEYS_KNOWN[@]}"}; do printf '%s|%s\n' "$k" "${SSH_KEYS_KNOWN[$k]}"; done | sort; } > "$tmp" ) \
        && mv -f -- "$tmp" "$SSH_KEYS_KNOWN_FILE"; then return 0; fi
    fail "$(t "référence des clés SSH non écrite :" "reference of the SSH keys not written:") $SSH_KEYS_KNOWN_FILE"
}
ssh_keys_known_start() {     # first reference: every key present now
    local k account file fp type bits comment
    SSH_KEYS_KNOWN=()
    for k in "${SSH_KEYS[@]}"; do IFS='|' read -r account file fp type bits comment <<<"$k"; SSH_KEYS_KNOWN["$account|$file|$fp"]="$comment"; done
    ssh_keys_known_write "$(date '+%Y-%m-%d %H:%M')"
    info "$(t "référence des clés SSH créée : toute clé ajoutée ensuite sera signalée" "reference of the SSH keys created: any key added later will be reported") (${#SSH_KEYS_KNOWN[@]})"
}
ssh_key_is_new() { [[ -n "$SSH_KEYS_KNOWN_DATE" && -z "${SSH_KEYS_KNOWN["$1|$2|$3"]+x}" ]]; }      # ssh_key_is_new ACCOUNT FILE FINGERPRINT
ssh_keys_known_prune() {     # the keys that left their file leave the reference: put back later, they are new again. --update and --clean-ssh-keys only.
    local k account file fp gone=0 here="|"
    for k in ${SSH_KEYS[@]+"${SSH_KEYS[@]}"}; do IFS='|' read -r account file fp _ <<<"$k"; here+="|$account|$file|$fp||"; done
    for k in ${SSH_KEYS_KNOWN[@]+"${!SSH_KEYS_KNOWN[@]}"}; do
        if [[ "$here" != *"|$k||"* ]]; then unset "SSH_KEYS_KNOWN[$k]"; gone=1; fi
    done
    if (( gone )); then ssh_keys_known_write "$SSH_KEYS_KNOWN_DATE"; fi
}
SSH_KEYS_ADDED=0
ssh_keys_known_check() {     # the keys added and removed since the reference
    local k account file fp type bits comment here="|" said="|"
    SSH_KEYS_ADDED=0
    if ! ssh_keys_known_read; then
        if [[ -e "$SSH_KEYS_KNOWN_FILE" ]] && ! is_root; then info "$(t "clés ajoutées : lecture de la référence réservée à root" "added keys: only root reads the reference")"
        elif [[ "$MODE" == update ]]; then ssh_keys_known_start
        else info "$(t "clés ajoutées : aucune référence, créée par --update" "added keys: no reference yet, created by --update")"; fi
        return 0
    fi
    for k in "${SSH_KEYS[@]}"; do
        IFS='|' read -r account file fp type bits comment <<<"$k"
        here+="|$account|$file|$fp||"
        if ! ssh_key_is_new "$account" "$file" "$fp" || [[ "$said" == *"|$account|$file|$fp||"* ]]; then continue; fi
        said+="|$account|$file|$fp||"; SSH_KEYS_ADDED=$((SSH_KEYS_ADDED + 1))
        warn "$account : $comment : $(t "clé ajoutée depuis le" "key added since") $SSH_KEYS_KNOWN_DATE${SSH_KEYS_USED[$fp]:+, $(t "utilisée le" "used on") ${SSH_KEYS_USED[$fp]}} : $fp"
    done
    for k in ${SSH_KEYS_KNOWN[@]+"${!SSH_KEYS_KNOWN[@]}"}; do
        [[ "$here" == *"|$k||"* ]] || info "${k%%|*} : ${SSH_KEYS_KNOWN[$k]} : $(t "clé retirée depuis la référence" "key removed since the reference") : ${k##*|}"
    done
    if [[ "$MODE" == update ]]; then ssh_keys_known_prune; fi
}

ssh_keys_duplicates() { printf '%s\n' ${SSH_KEYS[@]+"${SSH_KEYS[@]}"} | awk -F'|' 'NF && ++n[$1 "|" $2 "|" $3] == 2 { print $1 "|" $2 "|" $3 }'; }

ssh_keys_title() {
    title "13. $(t "Anciennes clés SSH" "Old SSH keys")"
    if ! have ssh-keygen; then skip "$(t "ssh-keygen absent" "ssh-keygen missing")"; return 1; fi
    ssh_keys_read
    if (( ${#SSH_KEYS[@]} == 0 )); then info "$(t "aucune clé lisible dans authorized_keys" "no readable key in authorized_keys")"; return 1; fi
}

ssh_keys_check() {     # also the end of --update: the keys left are shown once
    local k account file fp type bits comment state why bad=0 unused=0
    ssh_keys_title || return 0
    if [[ "$MODE" == update ]]; then ssh_keys_apply_revoked; ssh_keys_read; fi
    ssh_keys_known_check; bad=$SSH_KEYS_ADDED
    for k in "${SSH_KEYS[@]}"; do
        IFS='|' read -r account file fp type bits comment <<<"$k"
        state="$(ssh_key_state "$account" "$fp" "$type" "$bits" "$comment")"
        case "$state" in
            good) continue ;;
            unused) unused=$((unused + 1)); continue ;;
            revoked) if [[ "$MODE" == update ]] && ! ssh_key_kept "$account" "$fp" "$comment" >/dev/null; then bad=$((bad + 1)); continue; fi ;;      # already said
        esac
        bad=$((bad + 1))
        if [[ "$state" == revoked ]] && why="$(ssh_key_kept "$account" "$fp" "$comment")"; then warn "$account : $comment : $(t "dans SSH_KEYS_REVOKED, mais gardée :" "in SSH_KEYS_REVOKED, but kept:") $why"
        elif [[ "$state" == revoked && "$MODE" == check ]]; then fail "$account : $comment : $(ssh_key_why revoked)${SSH_KEYS_USED[$fp]:+, $(t "utilisée le" "used on") ${SSH_KEYS_USED[$fp]}} : $fp"
        else warn "$account : $comment : $(ssh_key_why "$state") : $fp"; fi
    done
    while IFS='|' read -r account file fp; do
        [[ -n "$fp" ]] || continue
        bad=$((bad + 1)); warn "$account : $(t "clé en double dans" "duplicate key in") $file : $fp"
    done < <(ssh_keys_duplicates)
    if (( unused > 0 )); then info "$unused $(t "clé(s) sans connexion depuis le" "key(s) without a login since") $SSH_KEYS_SINCE"; fi
    if (( bad == 0 )); then pass "${#SSH_KEYS[@]} $(t "clé(s) SSH, aucune révoquée, en double ou trop faible" "SSH key(s), none revoked, duplicate or too weak")${SSH_KEYS_KNOWN_DATE:+$(t ", aucune ajoutée depuis le" ", none added since") $SSH_KEYS_KNOWN_DATE}"; fi
    if (( bad + unused > 0 )); then info "$(t "pour les revoir une par une : system-hardening.sh --clean-ssh-keys" "to review them one by one: system-hardening.sh --clean-ssh-keys")"; fi
}

ssh_keys_apply_revoked() {
    local k account file fp type bits comment done_keys="|"
    for k in "${SSH_KEYS[@]}"; do
        IFS='|' read -r account file fp type bits comment <<<"$k"
        ssh_key_revoked "$fp" "$comment" || continue
        if ssh_key_kept "$account" "$fp" "$comment" >/dev/null; then continue; fi                # said by ssh_keys_check
        [[ "$done_keys" == *"|$file $fp|"* ]] && continue
        done_keys+="$file $fp|"
        ssh_key_remove "$account" "$file" "$fp"
    done
}

# --clean-ssh-keys: every key with its last login, then one question for each old one, in each file that holds it.
ssh_keys_clean() {
    local k account file fp type bits comment state why used asked="|" removed="" old=0 duplicates reference=1 new refused
    ssh_keys_title || return 0
    ssh_keys_known_read || reference=0
    if [[ -z "$SSH_KEYS_SINCE" ]]; then info "$(t "journal de sshd vide ou illisible : dernière connexion inconnue" "journal of sshd empty or unreadable: last login unknown")"
    else info "$(t "journal de sshd lu depuis le" "journal of sshd read since") $SSH_KEYS_SINCE"; fi
    for k in "${SSH_KEYS[@]}"; do
        IFS='|' read -r account file fp type bits comment <<<"$k"
        used="${SSH_KEYS_USED[$fp]:-$(t "aucune connexion vue" "no login seen")}"
        why="$(ssh_key_kept "$account" "$fp" "$comment")" || why=""
        new=""; if ssh_key_is_new "$account" "$file" "$fp"; then new=" · ${C_YELLOW}$(t "ajoutée depuis le" "added since") $SSH_KEYS_KNOWN_DATE$C_RESET"; fi
        printf '  %s%-12s%s %-34s %s %s · %s%s%s\n' "$C_CYAN" "$account" "$C_RESET" "$comment" "$type" "$bits" "$used" "${why:+ · $(t "gardée :" "kept:") $why}" "$new"
    done
    if [[ ! -t 0 ]] || ! is_root; then
        warn "$(t "liste seulement : retirer une clé demande root et un terminal" "list only: removing a key needs root and a terminal")"; return 0
    fi
    duplicates="$(ssh_keys_duplicates)"
    echo
    for k in "${SSH_KEYS[@]}"; do
        IFS='|' read -r account file fp type bits comment <<<"$k"
        [[ "$asked" == *"|$file $fp|"* ]] && continue
        asked+="$file $fp|"
        state="$(ssh_key_state "$account" "$fp" "$type" "$bits" "$comment")"
        if [[ "$state" == revoked ]] && ssh_key_kept "$account" "$fp" "$comment" >/dev/null; then state=good; fi
        refused=0
        if ssh_key_is_new "$account" "$file" "$fp"; then       # 1.35: only an answer makes a new key known
            old=$((old + 1))
            echo "  ${C_YELLOW}$account${C_RESET} · $comment · $fp"
            echo "    $(t "clé ajoutée depuis le" "key added since") $SSH_KEYS_KNOWN_DATE · $file"
            if services_ask "$(t "Reconnaissez-vous cette clé ?" "Do you recognize this key?")"; then
                SSH_KEYS_KNOWN["$account|$file|$fp"]="$comment"; ssh_keys_known_write "$SSH_KEYS_KNOWN_DATE"
            elif ! ssh_key_kept "$account" "$fp" "$comment" >/dev/null; then refused=1; fi
        fi
        if [[ "$state" != good ]] || (( refused )); then
            old=$((old + 1))
            if (( ! refused )); then
                echo "  ${C_YELLOW}$account${C_RESET} · $comment · $fp"
                echo "    $(ssh_key_why "$state") · $file"
            fi
            if services_ask "$(t "Retirer cette clé ?" "Remove this key?")"; then
                ssh_key_remove "$account" "$file" "$fp"
                [[ " $removed " == *" $fp "* ]] || removed+="${removed:+ }$fp"
                continue
            fi
        fi
        if grep -qxF -- "$account|$file|$fp" <<<"$duplicates"; then
            old=$((old + 1))
            if services_ask "$account · $comment : $(t "clé en double. Garder une seule ligne ?" "duplicate key. Keep only one line?")"; then ssh_key_single "$account" "$file" "$fp"; fi
        fi
    done
    if (( old == 0 )); then pass "$(t "aucune ancienne clé à revoir" "no old key to review")"; fi
    ssh_keys_read
    if (( reference )); then ssh_keys_known_prune; else ssh_keys_known_start; fi
    if [[ -n "$removed" ]]; then
        info "$(t "pour les retirer aussi des autres serveurs, dans leur /etc/default/system-hardening.conf, puis --update :" "to remove them from the other servers too, in their /etc/default/system-hardening.conf, then --update:")"
        echo "    SSH_KEYS_REVOKED=$removed"
        info "$(t "gardez cette session ouverte et essayez une nouvelle connexion avant de la fermer" "keep this session open and try a new login before you close it")"
    fi
}

ssh_key_single() {     # ssh_key_single ACCOUNT FILE FINGERPRINT: only the first line of this key stays
    local line desc fp seen=0 new="" copy
    while IFS= read -r line || [[ -n "$line" ]]; do
        desc=""; [[ "$line" =~ ^[[:space:]]*(#|$) ]] || desc="$(ssh_key_describe "$line")"
        fp=""; read -r _ fp _ <<<"$desc" || true
        if [[ "$fp" == "$3" ]]; then seen=$((seen + 1)); if (( seen > 1 )); then continue; fi; fi
        new+="$line"$'\n'
    done < "$2"
    copy="$SSH_KEYS_BACKUP/$(date +%Y%m%d-%H%M%S)-$1-${2##*/}"
    if ( umask 077; mkdir -p "$SSH_KEYS_BACKUP" && { [[ -e "$copy" ]] || cat -- "$2" > "$copy"; } ) && printf '%s' "$new" > "$2"; then
        pass "$(t "doublon retiré de" "duplicate removed from") $2 ($(t "copie :" "copy:") $copy)"
    else fail "$(t "écriture impossible :" "cannot write:") $2"; fi
}

# 1.31: --update leaves its trace (version, date, result, fingerprint of the settings): app-log-live.py shows UPD-SYS until it is run again after a change.
update_trace() {   # update_trace start|end [FAILURES]
    [[ -r "$SCRIPT_DIR/apps/_updates.py" ]] && command -v python3 >/dev/null 2>&1 || return 0
    python3 -I "$SCRIPT_DIR/apps/_updates.py" "$1" system-hardening "$SCRIPT_VERSION" "${NGINX_TOOLS_UPDATES_DIR:-/var/lib/nginx-tools/updates}" "${NGINX_TOOLS_ETC_DEFAULT:-/etc/default}" "${2:-0}" || true
}

case "$MODE" in
    update)
        if ! is_root; then echo "${C_RED}$(t "ERREUR : --update demande root (sudo)." "ERROR: --update needs root (sudo).")${C_RESET}" >&2; exit 1; fi
        update_trace start
        uu_apply; audit_apply; aide_apply; notify_apply; root_mail_apply; collect_apply; roles_apply; ssh_check; ssh_check_pq; firewall_apply; egress_apply; fail2ban_apply; services_apply; vpn_list_apply; tailscale_check; glances_apply; ssh_keys_check
        update_trace end "$N_FAIL" ;;
    egress-report) egress_report ;;
    dns-block-check) dns_block_check ;;
    rollback) rollback ;;
    integrity-refresh) aide_refresh ;;
    integrity-report) aide_report; if (( N_FAIL > 0 )); then exit 1; fi; exit 0 ;;
    baseline-update) aide_accept ;;
    clean-ssh-keys) ssh_keys_clean ;;
    *) uu_check; audit_check; aide_check; notify_check; root_mail_check; collect_check; roles_check; ssh_check; ssh_check_pq; firewall_check; fail2ban_check; services_check; vpn_list_check; tailscale_check; glances_check; ssh_keys_check ;;
esac

echo
if (( N_FAIL > 0 )); then
    echo "$(t "Bilan :" "Result:") ${C_RED}$N_FAIL $(t "échec(s)" "failure(s)")${C_RESET}, $N_WARN $(t "à regarder" "to look at"), $N_OK OK$( [[ "$MODE" == check ]] && (( SUPPORTED == 1 )) && echo " : system-hardening.sh --update $(t "pour corriger" "to fix")")"
    exit 1
fi
echo "$(t "Bilan :" "Result:") ${C_GREEN}$(t "aucun échec" "no failure")${C_RESET}, $N_WARN $(t "à regarder" "to look at"), $N_OK OK"
exit 0
