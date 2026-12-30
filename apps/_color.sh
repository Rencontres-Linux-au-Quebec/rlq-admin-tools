# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux Inc.
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
# _color.sh - common option --color auto|always|never of the bash programs (sourced, apps/). Component versioned with apps/_color.py (CHANGELOG.md),
# which describes the rules: they are the same here.
#
# Usage, in a program, BEFORE its color variables C_RED, C_GREEN... are set:
#   . "$SCRIPT_DIR/apps/_color.sh"
#   color_decide PROGRAM "$@"          # COLOR_ON=1 or 0 (standard output), COLOR_ERR_ON=1 or 0 (error output)
# A wrong --color stops the program (code 2). The option parser of the program accepts "--color) shift 2 ;;" and "--color=*) shift ;;".
# shellcheck shell=bash
# shellcheck disable=SC2034  # COLOR_ON and COLOR_ERR_ON are read by the programs

color_message() {      # color_message FRENCH ENGLISH: in the language of the program, one language only
    local language="${COLOR_LANG:-${NGINX_TOOLS_I18N_LANGUE:-${NGINX_TOOLS_LANG:-${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}}}}"
    if [[ "$language" == fr* ]]; then printf '%s\n' "$1" >&2; else printf '%s\n' "$2" >&2; fi
}

color_decide() {
    local program="$1" cli="" explicit="" configured="" line key value f id="" id_err="" parent="" choice="auto" same=0
    shift
    COLOR_ON=0; COLOR_ERR_ON=0; COLOR_LANG=""
    while (( $# > 0 )); do
        case "$1" in
            --color|--color=*)
                if [[ "$1" == --color ]]; then cli="${2:-}"; else cli="${1#--color=}"; fi
                case "${cli,,}" in
                    auto|always|never) cli="${cli,,}" ;;
                    *) color_message "ERREUR : --color attend auto, always ou never (reçu : « $cli »)" "ERROR: --color expects auto, always or never (received: \"$cli\")"
                       exit 2 ;;
                esac ;;
            -c|--config) explicit="${2:-}" ;;
            --config=*) explicit="${1#--config=}" ;;
            --lang|--language) COLOR_LANG="${2:-}" ;;
            --lang=*|--language=*) COLOR_LANG="${1#*=}" ;;
        esac
        shift
    done
    { id="$(stat -Lc '%d:%i' /dev/fd/7 2>/dev/null || true)"; } 7>&1
    { id_err="$(stat -Lc '%d:%i' /dev/fd/7 2>/dev/null || true)"; } 7>&2
    parent="${NGINX_TOOLS_COLOR_OUT:-}"
    if [[ "$parent" == *:* ]]; then choice="${parent##*:}"; parent="${parent%:*}"; fi
    [[ -n "$parent" && "$parent" == "$id" ]] && same=1
    [[ "$cli" == "" && "$same" == 1 ]] || choice="auto"
    [[ "$cli" == always || "$cli" == never ]] && choice="$cli"

    if [[ "$choice" == auto && -z "$cli" ]]; then
        local -a files=("$explicit")
        if [[ -z "$explicit" ]]; then
            files=("${NGINX_TOOLS_ETC_DEFAULT:-/etc/default}/app-default.conf" "${NGINX_TOOLS_ETC_DEFAULT:-/etc/default}/$program.conf"
                   "${HOME:-/root}/.app-default.conf" "${HOME:-/root}/.$program.conf")
        fi
        for f in "${files[@]}"; do
            [[ -f "$f" && -r "$f" ]] || continue
            while IFS= read -r line || [[ -n "$line" ]]; do
                [[ "$line" =~ ^[[:space:]]*COLOR[[:space:]]*=(.*)$ ]] || continue
                value="${BASH_REMATCH[1]%% #*}"; value="${value//[[:space:]\"\']/}"; key="${value,,}"
                case "$key" in
                    auto|always|never) configured="$key" ;;
                    "") ;;
                    *) printf '%s\n' "$f: COLOR=$value: auto, always, never" >&2 ;;
                esac
            done < "$f"
        done
    fi

    if [[ "$choice" == always ]]; then COLOR_ON=1
    elif [[ "$choice" == never ]]; then COLOR_ON=0
    elif [[ -n "${NO_COLOR:-}" || "${TERM:-}" == dumb ]]; then COLOR_ON=0
    elif [[ -n "${REPORT_ERR_COULEUR:-}" ]]; then COLOR_ON=1; choice="always"
    elif [[ "$configured" == never ]]; then COLOR_ON=0; choice="never"
    elif [[ -t 1 ]]; then
        COLOR_ON=1
        if [[ "$configured" == always && ( -z "$parent" || "$same" == 1 ) ]]; then choice="always"; fi
    elif [[ "$configured" == always && -p /dev/fd/1 && ( -z "$parent" || "$same" == 1 ) ]] && [[ -t 0 || -t 2 ]]; then COLOR_ON=1; choice="always"
    fi

    if [[ -n "$id" && "$id" == "$id_err" ]]; then COLOR_ERR_ON="$COLOR_ON"
    elif [[ "$cli" == always ]]; then COLOR_ERR_ON=1
    elif [[ "$cli" == never || "$configured" == never || -n "${NO_COLOR:-}" || "${TERM:-}" == dumb ]]; then COLOR_ERR_ON=0
    elif [[ -t 2 ]]; then COLOR_ERR_ON=1
    fi
    export NGINX_TOOLS_COLOR_OUT="${id:--}:$choice"
    # Read once: a program started later, whose output is read by this one, must not take it for itself (a program that wants it sets it again).
    unset REPORT_ERR_COULEUR
    return 0
}
