#!/usr/bin/env bash
# apps/_valeurs.sh: checks the VALUE of each configuration setting by its NAME (shared by the Bash programs).
# Sourced only for its functions: no side effect. Same rules as apps/_config.py verifier_valeur.
#
# valeurs_msg FR EN: the text in the language of the program (apps/_i18n.sh t), French when that library is not loaded.
valeurs_msg() {
    if declare -F t >/dev/null 2>&1; then t "$1" "$2"; else echo "$1"; fi
}

# valeurs_base_existe NAME: 0 = the PostgreSQL database exists, 1 = it does not, 2 = cannot be checked
#   (not root, psql absent, odd name). Only root can query PostgreSQL, so the other cases are not reported.
valeurs_base_existe() {
    local nom="$1" n
    [[ "$nom" =~ ^[A-Za-z0-9_.-]+$ ]] || return 2
    [[ "$(id -u)" == 0 ]] && command -v psql >/dev/null 2>&1 || return 2
    n=$(runuser -u postgres -- psql -tAc "SELECT count(*) FROM pg_database WHERE datname = '$nom'" 2>/dev/null) || return 2
    [[ "$n" == "1" ]] && return 0
    [[ "$n" == "0" ]] && return 1
    return 2
}

# valeurs_raison CLE VALEUR: prints the reason why VALUE is wrong for the setting CLE (nothing when it is acceptable).
valeurs_raison() {
    local cle="$1" valeur="$2" p
    [[ -n "$valeur" ]] || return 0
    # The name is compared with a leading "_" so that a bare TIMEOUT or DB matches the same rule as LOGIN_TIMEOUT or ODOO_DB.
    case "_$cle" in
        *_DB)
            valeurs_base_existe "$valeur"
            (( $? == 1 )) && valeurs_msg "base PostgreSQL absente, corriger le nom, ou supprimer la clé" "PostgreSQL database missing, correct the name or remove the setting" ;;
        *_PORT)
            if ! [[ "$valeur" =~ ^[0-9]+$ ]] || (( 10#$valeur < 1 || 10#$valeur > 65535 )); then
                valeurs_msg "port attendu, entier de 1 à 65535" "port expected, whole number from 1 to 65535"
            fi ;;
        *_DAYS|*_TOP|*_MAX|*_MIN|*_TIMEOUT|*_LIMIT|*_SECONDS|*_COUNT|*_KEEP_*)
            [[ "$valeur" =~ ^[0-9]+$ ]] || valeurs_msg "entier attendu, 0 ou plus" "whole number expected, 0 or more" ;;
        *_FILE|*_CONF)
            [[ -f "$valeur" ]] || valeurs_msg "fichier introuvable" "file not found" ;;
        *_DIR)
            [[ -d "$valeur" ]] || valeurs_msg "dossier introuvable" "folder not found" ;;
        *_HOST)
            [[ "$valeur" =~ ^[A-Za-z0-9.-]+$ ]] || valeurs_msg "nom d'hôte attendu, sans http:// ni espace" "host name expected, no http:// and no space" ;;
        *_URL)
            # A relative path such as /event/ is accepted: the program resolves it against SITE_BASE_URL (or the certificate host).
            # Protocol-relative //host paths are refused.
            if [[ "$valeur" =~ ^https?://[^[:space:]]+$ ]]; then :
            elif [[ "$valeur" == /* && "$valeur" != //* && ! "$valeur" =~ [[:space:]] ]]; then :
            else valeurs_msg "adresse http:// ou https:// attendue, ou chemin relatif commençant par /" "http:// or https:// address expected, or relative path starting with /"
            fi ;;
        *_EMAIL|*_EMAILS|*_NOTIFY_EMAIL_TO)
            local -a parties; IFS=',' read -ra parties <<< "$valeur"
            for p in "${parties[@]}"; do
                p="${p//[[:space:]]/}"; [[ -z "$p" ]] && continue
                [[ "$p" =~ ^[^@,]+@[^@,]+\.[^@,]+$ ]] || { valeurs_msg "adresse courriel attendue, plusieurs séparées par des virgules" "e-mail address expected, several separated by commas"; return 0; }
            done ;;
    esac
    return 0
}

# valeurs_afficher PROBLEME...: prints each problem on the error output, in the language of the program.
valeurs_afficher() {
    local p rouge="" fin=""
    if [[ "${COLOR_ERR_ON:-}" == 1 ]] || { [[ -z "${COLOR_ERR_ON:-}" && -t 2 && -z "${NO_COLOR:-}" ]]; }; then rouge=$'\e[1;31m'; fin=$'\e[0m'; fi      # important: bold red on a terminal
    for p in "$@"; do
        echo "${rouge}  $(valeurs_msg "ATTENTION : valeur de configuration à vérifier : " "WARNING: configuration value to check: ")$p${fin}" >&2
    done
}

# valeurs_verifier TABLEAU PROBLEMES: TABLEAU is an associative array KEY -> VALUE (already read); each problem is appended
# to the indexed array PROBLEMES as "KEY=VALUE (reason)". Keys are checked in alphabetical order.
valeurs_verifier() {
    local -n _tab="$1"
    local -n _pb="$2"
    local cle raison
    while IFS= read -r cle; do
        [[ -n "$cle" ]] || continue
        raison="$(valeurs_raison "$cle" "${_tab[$cle]}")"
        [[ -n "$raison" ]] && _pb+=("$cle=${_tab[$cle]} ($raison)")
    done < <(printf '%s\n' "${!_tab[@]}" | sort)
    return 0
}
