# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux Inc.
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
# Library (sourced by the bash programs): missing software checked at startup, installed after a question (apps/_requis.py).
#   requis_verifier PROGRAM "COMMAND:PACKAGE:REASON" ...
#   requis_gestionnaire              prints the package manager: apt-get, dnf, zypper, pacman, or nothing (same rule as gestionnaire() in Python)
#   requis_commande PACKAGE...       prints the command that installs these Debian packages here (names: apps/_requis-packages.tsv), or nothing
#   requis_argv PACKAGE...           REQUIS_ARGV: the same command as an array, without a question (the caller runs it); 1: nothing known to install
#   requis_cron                      a cron daemon for /etc/cron.d: installed and started when there is none (Arch, a minimal Fedora or openSUSE)
#   requis_firewalld                 0 when firewalld filters this machine (Fedora, RHEL, openSUSE)
#   requis_service_ssh               prints the name of the SSH service: ssh (Debian, Ubuntu) or sshd
# Never stops the program (always returns 0). Without python3: one line with the command, nothing is installed.
# shellcheck shell=bash

requis_gestionnaire() {
    local line key ids="" like="" word manager path="$PATH:/usr/sbin:/sbin"
    [[ -e /run/ostree-booted ]] && return 0
    while IFS= read -r line || [[ -n "$line" ]]; do
        key="${line%%=*}"; line="${line#*=}"; line="${line//[\"\']/}"
        case "$key" in ID) ids="$line" ;; ID_LIKE) like="$line" ;; esac
    done < <(cat "${NGINX_TOOLS_OS_RELEASE:-/etc/os-release}" 2>/dev/null)
    for word in $ids $like; do
        case "${word,,}" in
            debian|debian-*|ubuntu|ubuntu-*) manager="apt-get" ;;
            fedora|fedora-*|rhel|rhel-*|centos|centos-*) manager="dnf" ;;
            suse|suse-*|opensuse|opensuse-*) manager="zypper" ;;
            arch|arch-*) manager="pacman" ;;
            *) continue ;;
        esac
        if PATH="$path" command -v "$manager" >/dev/null 2>&1; then echo "$manager"; return 0; fi
    done
    for manager in apt-get dnf zypper pacman; do
        if PATH="$path" command -v "$manager" >/dev/null 2>&1; then echo "$manager"; return 0; fi
    done
    return 0
}

requis_commande() {
    local manager package debian dnf zypper pacman names="" found
    manager="$(requis_gestionnaire)"
    for package in "$@"; do
        found=""
        if [[ "$manager" == apt-get ]]; then found="$package"
        else
            while IFS=$'\t' read -r debian dnf zypper pacman; do
                [[ "$debian" == "$package" ]] || continue
                case "$manager" in dnf) found="$dnf" ;; zypper) found="$zypper" ;; pacman) found="$pacman" ;; esac
            done < <(cat "$(dirname "${BASH_SOURCE[0]}")/_requis-packages.tsv" 2>/dev/null)
        fi
        [[ "$found" == - ]] && found=""
        for debian in $found; do [[ " $names " == *" $debian "* ]] || names+=" $debian"; done
    done
    [[ -n "$names" ]] || return 0
    case "$manager" in
        pacman) echo "pacman -S --needed$names" ;;
        *) echo "$manager install$names" ;;
    esac
}

REQUIS_ARGV=()
requis_argv() {
    local command manager
    REQUIS_ARGV=()
    command="$(requis_commande "$@")"
    [[ -n "$command" ]] || return 1
    manager="${command%% *}"
    case "$manager" in
        apt-get) read -r -a REQUIS_ARGV <<< "apt-get install -y ${command#apt-get install }" ;;
        dnf) read -r -a REQUIS_ARGV <<< "dnf install -y ${command#dnf install }" ;;
        zypper) read -r -a REQUIS_ARGV <<< "zypper --non-interactive install ${command#zypper install }" ;;
        pacman) read -r -a REQUIS_ARGV <<< "pacman -S --needed --noconfirm ${command#pacman -S --needed }" ;;
    esac
    return 0
}

# On Debian and Ubuntu cron is there, or its absence was chosen: nothing is done. Elsewhere, a file of /etc/cron.d without a daemon would never run.
requis_cron() {
    local manager unit
    manager="$(requis_gestionnaire)"
    if [[ -z "$manager" || "$manager" == apt-get || -n "${NGINX_TOOLS_TESTS:-}" ]]; then return 0; fi
    if ! PATH="$PATH:/usr/sbin:/sbin" command -v crond >/dev/null 2>&1 && ! PATH="$PATH:/usr/sbin:/sbin" command -v cron >/dev/null 2>&1; then
        requis_argv cron && "${REQUIS_ARGV[@]}" >/dev/null 2>&1
    fi
    for unit in crond cronie cron; do
        if systemctl cat "$unit.service" >/dev/null 2>&1; then
            systemctl enable --now "$unit.service" >/dev/null 2>&1 && return 0
        fi
    done
    echo "[ATTN] cron : $(requis_commande cron)" >&2
    return 0
}

requis_firewalld() {
    command -v firewall-cmd >/dev/null 2>&1 && [[ "$(firewall-cmd --state 2>/dev/null)" == running ]]
}

requis_service_ssh() {
    if [[ "$(requis_gestionnaire)" == apt-get ]]; then echo ssh; else echo sshd; fi
}

requis_verifier() {
    local programme="$1"; shift
    [[ "${NGINX_TOOLS_INSTALL:-}" =~ ^([Nn][Oo]|[Nn][Oo][Nn]|0|off)$ ]] && return 0
    [[ -n "${NGINX_TOOLS_TESTS:-}" ]] && return 0
    # Fast path (no python3 started): every command present. nginx-log-audit.sh runs at each fail2ban ban, under a timeout.
    local besoin c tous=1
    for besoin in "$@"; do
        c="${besoin%%:*}"
        command -v "$c" >/dev/null 2>&1 || [[ -x "/usr/sbin/$c" || -x "/sbin/$c" || -x "/usr/local/sbin/$c" ]] || { tous=0; break; }
    done
    (( tous )) && return 0
    local dir
    dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    if command -v python3 >/dev/null 2>&1 && [[ -r "$dir/_requis.py" ]]; then
        python3 "$dir/_requis.py" --program "$programme" "$@" || true
        return 0
    fi
    local manquants=()
    for besoin in "$@"; do
        command -v "${besoin%%:*}" >/dev/null 2>&1 || { local reste="${besoin#*:}"; manquants+=("${reste%%:*}"); }
    done
    local commande=""
    if (( ${#manquants[@]} > 0 )); then commande="$(requis_commande "${manquants[@]}")"; fi
    if [[ -n "$commande" ]]; then echo "[ATTN] $commande" >&2
    elif (( ${#manquants[@]} > 0 )) && [[ -z "$(requis_gestionnaire)" ]]; then echo "[ATTN] ${manquants[*]}" >&2
    fi
    return 0
}
