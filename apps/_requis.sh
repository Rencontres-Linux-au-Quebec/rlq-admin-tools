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
# Never stops the program (always returns 0). Without python3: one line with the command, nothing is installed.
# shellcheck shell=bash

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
    (( ${#manquants[@]} > 0 )) && echo "[ATTN] apt-get install -y ${manquants[*]}" >&2
    return 0
}
