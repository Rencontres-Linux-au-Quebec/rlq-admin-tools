# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux Inc.
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
# _color.sh - common option --color auto|always|never of the bash programs (sourced, apps/). Component versioned with apps/_color.py (CHANGELOG.md),
# _options.sh - an option that needs a value and did not receive it (sourced by the bash programs, apps/). Versions: CHANGELOG.md, section apps/_options.sh.
# shellcheck shell=bash
#
# Without this check, "shift 2" with one argument left removes nothing: with "set -e" the program stopped without a reason, without it the loop on the
# options never ended (request of 2026-12-30).

# options_values_check OPTION OPTION... :: ARGUMENTS...: each option before "::" must be followed by a value, which does not start with --.
# Otherwise: a message in the language of the program and code 2, before any option is applied. An EMPTY value ("") stays accepted: it is the choice of the caller.
options_values_check() {
    local list=" " language="${NGINX_TOOLS_I18N_LANGUE:-${NGINX_TOOLS_LANG:-fr}}"
    while (( $# > 0 )) && [[ "$1" != "::" ]]; do list+="$1 "; shift; done
    (( $# > 0 )) && shift
    while (( $# > 0 )); do
        if [[ "$list" != *" $1 "* ]]; then shift; continue; fi
        if (( $# < 2 )) || [[ "$2" == --* ]]; then
            if [[ "$language" == en* ]]; then echo "ERROR: missing value after $1 (see --help)" >&2
            else echo "ERREUR: valeur manquante après $1 (voir --help)" >&2; fi
            exit 2
        fi
        shift 2
    done
    return 0
}
