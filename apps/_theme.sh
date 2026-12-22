# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux Inc.
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
# _theme.sh - common option --theme N of the bash programs (sourced, apps/). Component versioned with apps/_theme.py (CHANGELOG.md).
#
# Usage, in a program, AFTER its color variables C_RED, C_GREEN... are set (empty when the output is not a terminal):
#   . "$SCRIPT_DIR/apps/_theme.sh"
#   theme_appliquer PROGRAM "$@"
# The theme is, by priority: --theme N, THEME of the configuration (with -c: that file ALONE; otherwise /etc/default/app-default.conf,
# /etc/default/PROGRAM.conf, ~/.app-default.conf, ~/.PROGRAM.conf: the last one that sets it), NGINX_TOOLS_THEME, then 0. Every variable C_* that holds one SGR sequence is rewritten in the
# colors of the theme (apps/_theme.py); NGINX_TOOLS_THEME is exported for the programs started. A wrong --theme stops the program (code 2).
# Theme 0, no python3 or no apps/_theme.py: nothing changes. python3 runs only when a theme is asked somewhere.
# The option parser of the program accepts "--theme) shift 2 ;;" and "--theme=*) shift ;;".
# shellcheck shell=bash

theme_appliquer() {
    local programme="$1" dossier demande=0 explicite="" f v sortie i
    shift
    local -a args=("$@") noms=() codes=() lignes=()
    dossier="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    for ((i = 0; i < ${#args[@]}; i++)); do
        case "${args[i]}" in
            --theme|--theme=*) demande=1 ;;
            -c|--config) explicite="${args[i+1]:-}" ;;
            --config=*) explicite="${args[i]#--config=}" ;;
        esac
    done
    if (( ! demande )) && [[ -z "${NGINX_TOOLS_THEME:-}" ]]; then
        local -a fichiers=("$explicite")
        if [[ -z "$explicite" ]]; then
            fichiers=("${NGINX_TOOLS_ETC_DEFAULT:-/etc/default}/$programme.conf" "${HOME:-/root}/.$programme.conf"
                      "${NGINX_TOOLS_ETC_DEFAULT:-/etc/default}/app-default.conf" "${HOME:-/root}/.app-default.conf")
        fi
        for f in "${fichiers[@]}"; do
            if [[ -r "$f" ]] && grep -qsE '^[[:space:]]*THEME[[:space:]]*=' "$f"; then demande=1; fi
        done
    fi
    (( demande )) || return 0
    if ! command -v python3 >/dev/null 2>&1 || [[ ! -r "$dossier/_theme.py" ]]; then return 0; fi
    for v in $(compgen -v C_); do
        if [[ "${!v}" =~ ^$'\e'\[([0-9\;]+)m$ ]]; then noms+=("$v"); codes+=("${BASH_REMATCH[1]}"); fi
    done
    sortie="$(THEME_CODES="${codes[*]}" python3 "$dossier/_theme.py" --choose "$programme" "$@")" || exit 2
    mapfile -t lignes <<< "$sortie"
    export NGINX_TOOLS_THEME="${lignes[0]:-0}"
    [[ "${lignes[0]:-0}" == 0 ]] && return 0
    for ((i = 0; i < ${#noms[@]}; i++)); do
        printf -v "${noms[i]}" '\e[%sm' "${lignes[i+1]:-${codes[i]}}"
    done
}
