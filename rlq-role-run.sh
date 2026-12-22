#!/bin/bash
# rlq-role-run.sh - the only program the sudo roles of rlq-admin-tools may run as root (the rules
# written by system-hardening.sh --update --sudo-roles name it by its full path in the tools folder: nothing is copied to /usr/local).
#
# Why a separate program: a sudo rule such as "nginx-log-audit.sh --ban *" would let a volunteer add any option after the
# address (--config FILE, --export-bans FILE, --import-bans FILE): a file read or written as root, so root itself. Here each
# action has FIXED options and each argument is checked (an IP address, a short reason) before the real program runs.
#
# Usage (through sudo): rlq-role-run.sh ACTION [ARGUMENTS]
#   ban IP [REASON...]      nginx-log-audit.sh --ban IP --reason "REASON (by USER)"   (the investigation and its gate still ask)
#   unban IP [REASON...]    nginx-log-audit.sh --unban IP --reason "REASON (by USER)"
#   investigate IP          nginx-log-audit.sh --investigate IP
#   ban-history             nginx-log-audit.sh --ban-history
#   hardening-check         nginx-hardening.sh --check
#   hardening-update        nginx-hardening.sh --update
#   hardening-rollback      nginx-hardening.sh --rollback
#   linux-check             system-hardening.sh --check
#   linux-update            system-hardening.sh --update
#   linux-rollback          system-hardening.sh --rollback
#
# Safeguards: root only; the folder of the tools, its parent folders and ALL its files (the libraries of apps/ too; .git left out)
# must belong to root and not be writable by a group or by others; fixed PATH, HOME=/root, current folder /.
set -euo pipefail

TOOLS_DIR="$(dirname -- "$(realpath -e -- "${BASH_SOURCE[0]}")")"        # the programs next to this one
if [[ "${RLQ_ROLE_RUN_TEST:-}" == 1 ]]; then TOOLS_DIR="${RLQ_ROLE_RUN_TOOLS_DIR:-$TOOLS_DIR}"; fi        # tests: the command is only displayed
CALLER="${SUDO_USER:-$(id -un 2>/dev/null || echo unknown)}"

say() { printf '%s\n' "$*" >&2; }
die() { say "rlq-role-run.sh: $*"; exit 2; }
# Language of the messages, common order: LC_ALL / LC_MESSAGES / LANG, then LANG or LANGUAGE of /etc/default/app-default.conf, then of /root/.app-default.conf (the last one
# that sets it wins). The files are searched for one line, never executed.
LANGUE="${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}"
for f in /etc/default/app-default.conf /root/.app-default.conf; do
    if [[ -r "$f" ]]; then
        v="$(sed -n -E 's/^[[:space:]]*LANG(UAGE)?[[:space:]]*=[[:space:]]*["'"'"']?([A-Za-z_.@-]+).*/\2/p' "$f" 2>/dev/null | tail -n 1 || true)"
        if [[ -n "$v" && "$v" != auto ]]; then LANGUE="$v"; fi
    fi
done
fr() { [[ "$LANGUE" == [fF][rR]* ]]; }
msg() { if fr; then printf '%s' "$1"; else printf '%s' "$2"; fi; }

usage() {
    say "$(msg "Usage : sudo rlq-role-run.sh ACTION [ARGUMENTS]" "Usage: sudo rlq-role-run.sh ACTION [ARGUMENTS]")"
    say "  ban IP [REASON...] · unban IP [REASON...] · investigate IP · ban-history"
    say "  hardening-check · hardening-update · hardening-rollback · linux-check · linux-update · linux-rollback"
}

# valid_ip TEXT: an IPv4 address (each part 0-255) or an IPv6 address (hex groups and ":"), nothing else.
valid_ip() {
    local a="$1" part
    if [[ "$a" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]]; then
        for part in "${BASH_REMATCH[@]:1}"; do (( 10#$part <= 255 )) || return 1; done
        return 0
    fi
    [[ "$a" =~ ^[0-9A-Fa-f:]{2,39}$ && "$a" == *:* ]]
}

# clean_reason WORDS...: one line of printable text, at most 200 characters, never starting with "-" (not an option).
clean_reason() {
    local r="$*"
    r="$(printf '%s' "$r" | tr -cd '[:print:]' | cut -c1-200)"
    r="${r#"${r%%[!-]*}"}"
    printf '%s' "${r:-$(msg "sans raison donnée" "no reason given")}"
}

# safe_owner PATH: belongs to root and is not writable by the group or by others.
safe_owner() {
    local p="$1" uid mode
    uid="$(stat -c %u -- "$p" 2>/dev/null)" || return 1
    mode="$(stat -c %a -- "$p" 2>/dev/null)" || return 1
    [[ "$uid" == 0 ]] || return 1
    (( (8#$mode & 8#022) == 0 ))
}

# unsafe_in_tools: the first file or folder of the tools (symbolic links: owner only), or parent folder, that somebody else than root
# can change; nothing when all is safe. A parent folder writable by others is accepted with the sticky bit (/tmp).
unsafe_in_tools() {
    local p found
    found="$(find "$TOOLS_DIR" -path "$TOOLS_DIR/.git" -prune -o \( ! -uid 0 -o ! -type l -perm /022 \) -print -quit 2>&1)" || found="${found:-$TOOLS_DIR}"
    if [[ -n "$found" ]]; then printf '%s' "$found"; return 0; fi
    p="$TOOLS_DIR"
    while [[ "$p" != / ]]; do
        p="$(dirname -- "$p")"
        safe_owner "$p" || [[ -k "$p" && "$(stat -c %u -- "$p")" == 0 ]] || { printf '%s' "$p"; return 0; }
    done
}

# tool NAME: the absolute path of a program of the tools folder, after the ownership checks.
tool() {
    local p unsafe
    TOOLS_DIR="$(realpath -e -- "$TOOLS_DIR" 2>/dev/null)" || die "$(msg "dossier introuvable" "folder not found")"
    p="$TOOLS_DIR/$1"
    [[ -f "$p" ]] || die "$(msg "programme introuvable :" "program not found:") $p"
    safe_owner "$TOOLS_DIR" || die "$(msg "dossier refusé (doit appartenir à root, sans écriture pour le groupe ni les autres) :" "folder refused (must belong to root, not writable by the group or others):") $TOOLS_DIR"
    safe_owner "$p" || die "$(msg "programme refusé (doit appartenir à root, sans écriture pour le groupe ni les autres) :" "program refused (must belong to root, not writable by the group or others):") $p"
    unsafe="$(unsafe_in_tools)"
    [[ -z "$unsafe" ]] || die "$(msg "refusé, modifiable par un autre compte que root :" "refused, can be changed by another account than root:") $unsafe (chown -R root:root $TOOLS_DIR ; chmod -R go-w $TOOLS_DIR)"
    printf '%s' "$p"
}

main() {
    [[ $# -ge 1 ]] || { usage; exit 2; }
    [[ "${RLQ_ROLE_RUN_TEST:-}" == 1 || "$EUID" -eq 0 ]] || die "$(msg "à lancer avec sudo" "to be run with sudo")"
    local action="$1" ip reason prog
    shift
    case "$action" in
        ban|unban)
            [[ $# -ge 1 ]] || die "$(msg "adresse IP attendue" "IP address expected")"
            ip="$1"; shift
            valid_ip "$ip" || die "$(msg "adresse IP invalide :" "invalid IP address:") $ip"
            reason="$(clean_reason "$@") ($(msg "par" "by") $CALLER)"
            prog="$(tool nginx-log-audit.sh)"
            set -- "$prog" "--$action" "$ip" --reason "$reason" ;;
        investigate)
            [[ $# -eq 1 ]] || die "$(msg "une seule adresse IP attendue" "one IP address expected")"
            valid_ip "$1" || die "$(msg "adresse IP invalide :" "invalid IP address:") $1"
            prog="$(tool nginx-log-audit.sh)"
            set -- "$prog" --investigate "$1" ;;
        ban-history)
            [[ $# -eq 0 ]] || die "$(msg "aucun argument attendu" "no argument expected")"
            prog="$(tool nginx-log-audit.sh)"
            set -- "$prog" --ban-history ;;
        hardening-check|hardening-update|hardening-rollback|linux-check|linux-update|linux-rollback)
            [[ $# -eq 0 ]] || die "$(msg "aucun argument attendu" "no argument expected")"
            case "$action" in
                hardening-*) prog="$(tool nginx-hardening.sh)" ;;
                *) prog="$(tool system-hardening.sh)" ;;
            esac
            set -- "$prog" "--${action#*-}" ;;
        -h|--help|help) usage; exit 0 ;;
        *) usage; die "$(msg "action inconnue :" "unknown action:") $action" ;;
    esac
    logger -t rlq-role-run -- "$CALLER: $action ${*:2}" 2>/dev/null || true
    cd /
    export HOME=/root PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
    if [[ "${RLQ_ROLE_RUN_TEST:-}" == 1 ]]; then printf 'RUN'; printf ' [%s]' "$@"; printf '\n'; exit 0; fi
    exec /bin/bash "$@"
}

main "$@"
