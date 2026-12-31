#!/usr/bin/env bash
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux Inc.
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
# yunohost-check.sh: functional tests of the YunoHost applications (internal from the server, external from the Internet).
#   --list (on the server)        : writes the list of the applications (domain and path, no secret) to a TSV file.
#   --internal (default, server)  : each application is reached in HTTPS on 127.0.0.1, with its domain name.
#   --external (other machine)    : each application is reached by its public name, from the Internet (--targets FILE).
# Read only: no data is sent, no form is submitted, no login is attempted.
# ========================================================================================================================
SCRIPT_VERSION="0.10.20261230.180746"
SCRIPT_NAME="yunohost-check"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
CHANGELOG_FILE="$SCRIPT_DIR/CHANGELOG.md"

# Configuration: /etc/default/app-default.conf (common file: LANGUAGE and VERBOSE only), then /etc/default/yunohost-check.conf,
# then ~/.yunohost-check.conf (the last one read wins; the command line wins over all of them). -c FILE: that file ALONE.
CONF_COMMUNE="${NGINX_TOOLS_ETC_DEFAULT:-/etc/default}/app-default.conf"
CONF_COMMUNE_UTILISATEUR="${HOME:-/root}/.app-default.conf"
CONF_SYSTEME="${NGINX_TOOLS_ETC_DEFAULT:-/etc/default}/$SCRIPT_NAME.conf"
CONF_UTILISATEUR="${HOME:-/root}/.$SCRIPT_NAME.conf"
TIMEOUT=15                                   # seconds per request (key TIMEOUT)
EXPECT_CODES="200 204 301 302 303 307 308 401 403"   # HTTP codes accepted as "alive" (key EXPECT_CODES)
CERT_ALERT_DAYS=14
LANGUE=""                                    # 0.4: fr or en (--lang, LANGUAGE, NGINX_TOOLS_LANG, LC_ALL / LC_MESSAGES / LANG)
VERBOSE=0                                    # 0.4: -v/--verbose or VERBOSE=yes: each external command is shown first
CONF_LUES=()
CONFIG_EXPLICITE=""                          # 0.2: -c/--config FILE: that file ALONE

lire_config() {
    local f commun valeur
    local -a fichiers=("$CONF_COMMUNE" "$CONF_SYSTEME" "$CONF_COMMUNE_UTILISATEUR" "$CONF_UTILISATEUR")
    [[ -n "$CONFIG_EXPLICITE" ]] && fichiers=("$CONFIG_EXPLICITE")
    for f in "${fichiers[@]}"; do
        [[ -r "$f" ]] || continue
        CONF_LUES+=("$f")
        commun=0; [[ ( "$f" == "$CONF_COMMUNE" || "$f" == "$CONF_COMMUNE_UTILISATEUR" ) && -z "$CONFIG_EXPLICITE" ]] && commun=1
        while IFS= read -r ligne || [[ -n "$ligne" ]]; do
            case "$ligne" in
                LANGUAGE=*|LANG=*)                          # LANG=fr_CA.UTF-8 is the same setting as LANGUAGE=fr; empty: nothing changes
                    valeur="${ligne#*=}"; valeur="${valeur//[\"\']/}"; valeur="${valeur%%[[:space:]#]*}"
                    case "$valeur" in "") ;; auto) LANGUE_CONFIG="" ;; C|C.*|POSIX) LANGUE_CONFIG=en ;; *) LANGUE_CONFIG="$valeur" ;; esac ;;
                VERBOSE=*) case "${ligne#VERBOSE=}" in yes|true|1|oui) VERBOSE=1 ;; *) VERBOSE=0 ;; esac ;;
            esac
            (( commun )) && continue                    # the common file gives LANGUAGE and VERBOSE only
            case "$ligne" in
                TIMEOUT=*) TIMEOUT="${ligne#TIMEOUT=}" ;;
                EXPECT_CODES=*) EXPECT_CODES="${ligne#EXPECT_CODES=}" ;;
                CERT_ALERT_DAYS=*) CERT_ALERT_DAYS="${ligne#CERT_ALERT_DAYS=}" ;;
            esac
        done < "$f"
    done
    # Value check by name (apps/_valeurs.sh), before the values are cleaned up below: a wrong value is reported, the defaults apply.
    if [[ -r "$SCRIPT_DIR/apps/_valeurs.sh" ]]; then
        # shellcheck source=/dev/null  # library shipped next to the program
        . "$SCRIPT_DIR/apps/_valeurs.sh"
        # shellcheck disable=SC2034  # read by valeurs_verifier through its name
        local -A controle=([TIMEOUT]="$TIMEOUT" [CERT_ALERT_DAYS]="$CERT_ALERT_DAYS")
        local -a problemes=()
        valeurs_verifier controle problemes
        if (( ${#problemes[@]} > 0 )); then valeurs_afficher "${problemes[@]}"; fi
    fi
    TIMEOUT="${TIMEOUT//[!0-9]/}"; TIMEOUT="${TIMEOUT:-15}"
    CERT_ALERT_DAYS="${CERT_ALERT_DAYS//[!0-9]/}"; CERT_ALERT_DAYS="${CERT_ALERT_DAYS:-14}"
}

# Colors: off when the output is redirected or NO_COLOR is set.
# Common option --color WHEN (apps/_color.sh): COLOR_ON=1 when the colors are written (--color, NO_COLOR, COLOR, then the terminal).
COLOR_ON=0
if [[ -r "$SCRIPT_DIR/apps/_color.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_color.sh"
    color_decide yunohost-check "$@"
elif [[ -t 1 && -z "${NO_COLOR:-}" ]]; then COLOR_ON=1; fi
if (( COLOR_ON )); then
    C_OK=$'\e[32m'; C_SKIP=$'\e[33m'; C_FAIL=$'\e[31m'; C_NUM=$'\e[36m'; C_RESET=$'\e[0m'
else
    C_OK=""; C_SKIP=""; C_FAIL=""; C_NUM=""; C_RESET=""
fi
# Common option --theme N (apps/_theme.sh): the colors above in the theme chosen (--theme, THEME, NGINX_TOOLS_THEME).
if [[ -r "$SCRIPT_DIR/apps/_theme.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_theme.sh"
    theme_appliquer yunohost-check "$@"
fi

OPT_MODE="internal"
OPT_TARGETS=""
OPT_LIST_FILE=""
OPT_SAVE=""
OPT_COMPARE=""
CODE_OBTENU=""
COMPTE_OK=0; COMPTE_SKIP=0; COMPTE_FAIL=0

# t FR EN: the text in the language of the messages.
t() { if [[ "$LANGUE" == en ]]; then printf '%s' "$2"; else printf '%s' "$1"; fi; }

# -v/--verbose (common option): each external command below is shown first on the error output ("+ command arguments").
# shellcheck disable=SC2329  # called by the wrappers defined with eval (below)
trace_commande() {
    if (( VERBOSE )); then printf '+ %s\n' "$*" >&2; fi
    command "$@"
}
for _commande in curl openssl python3; do
    if type -P "$_commande" >/dev/null 2>&1; then eval "$_commande() { trace_commande $_commande \"\$@\"; }"; fi
done
unset _commande

ok()    { echo "  ${C_OK}[OK]${C_RESET}   $1"; COMPTE_OK=$((COMPTE_OK+1)); }
skip()  { echo "  ${C_SKIP}[SKIP]${C_RESET} $1"; COMPTE_SKIP=$((COMPTE_SKIP+1)); }
fail()  { echo "  ${C_FAIL}[FAIL]${C_RESET} $1"; COMPTE_FAIL=$((COMPTE_FAIL+1)); }

afficher_aide() {
    if [[ "$LANGUE" == en ]]; then
        cat <<HELP
Usage: $SCRIPT_NAME.sh [OPTION]...
Functional tests of the YunoHost applications. Default: internal mode, on the server.

Options (alphabetical order):
  --changelog                  show the change log of this program
  --color WHEN                 colors: auto = on a terminal only (default); always = also in a pipe or a file (--color always | less -R); never = none (key COLOR)
  --compare FILE               compare the HTTP codes with those recorded by --save; report the changes
  -c, --config FILE            this configuration file ALONE (replaces the standard files)
  --config-merge               rewrite the configuration file from the NEW default configuration, keeping its values, then exit
  --external                   external mode: reach the applications by their public name (with --targets)
  -h, --help                   show this help
  --internal                   internal mode: reach the applications on 127.0.0.1 with their domain name (default)
  --lang LANG                  language of the messages: fr or en (key LANGUAGE)
  --list FILE                  write the list of the applications (TSV: name, id, domain, path), then exit
  --menu                       interactive menu of the common operations (dialog if installed; terminal required)
  --report-err                 error report to copy and paste at the end
  --save FILE                  record the HTTP code of each target (reference for --compare, overwritten)
  --targets FILE               TSV list (domain, path) for --external (written by --list)
  --theme N                    color theme: 0 terminal colors (default), 1 dark background, 2 light background, 3 dark background high contrast, 4 light background high contrast (key THEME)
  --timeout N                  time limit of each request in seconds (default: $TIMEOUT; key TIMEOUT)
  -v, --verbose                show each external command run (key VERBOSE)
  --version                    show the version of the program

Configuration read: /etc/default/app-default.conf (LANGUAGE, VERBOSE), then ${CONF_SYSTEME}, then ${CONF_UTILISATEUR} (the last one wins; the command line wins over them).
  TIMEOUT          time limit of each request (seconds)
  EXPECT_CODES     HTTP codes considered alive (space-separated list)
  CERT_ALERT_DAYS  failure if the certificate expires in less than N days (external mode)

Exit codes: 0 everything is OK; 1 at least one failure; 2 usage or unreadable file.
HELP
        return 0
    fi
    cat <<AIDE
Usage : $SCRIPT_NAME.sh [OPTION]...
Tests fonctionnels des applications YunoHost. Par défaut : mode interne, sur le serveur.

Options (par ordre alphabétique) :
  --changelog                  affiche le journal des modifications de ce programme / show the change log of this program
  --color WHEN                 couleurs : auto = sur un terminal seulement (défaut) ; always = aussi dans un tube ou un fichier (--color always | less -R) ; never = aucune (clé COLOR)
  --compare FICHIER            compare les codes HTTP à ceux enregistrés par --save ; signale les changements
  -c, --config FICHIER         ce fichier de configuration SEUL (remplace les fichiers standard)
  --config-merge               réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut, en gardant ses valeurs, puis quitte
  --external                   mode externe : joint les applications par leur nom public (avec --targets)
  -h, --help                   affiche cette aide
  --internal                   mode interne : joint les applications sur 127.0.0.1 avec leur nom de domaine (défaut)
  --lang LANG                  langue des messages : fr ou en (clé LANGUAGE)
  --list FICHIER               écrit la liste des applications (TSV : nom, id, domaine, chemin) puis quitte
  --menu                       menu interactif des opérations courantes (dialog si installé ; terminal requis)
  --report-err                 rapport d'erreurs à copier-coller à la fin
  --save FICHIER               enregistre le code HTTP de chaque cible (base de comparaison, écrasée)
  --targets FICHIER            liste TSV (domaine, chemin) pour --external (produite par --list)
  --theme N                    thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (clé THEME)
  --timeout N                  délai par requête en secondes (défaut : $TIMEOUT ; clé TIMEOUT)
  -v, --verbose                affiche chaque commande externe lancée (clé VERBOSE)
  --version                    affiche la version du programme

Configuration lue : /etc/default/app-default.conf (LANGUAGE, VERBOSE), puis ${CONF_SYSTEME}, puis ${CONF_UTILISATEUR} (le dernier l'emporte ; la ligne de commande l'emporte sur eux).
  TIMEOUT          délai par requête (secondes)
  EXPECT_CODES     codes HTTP considérés comme vivants (liste séparée par des espaces)
  CERT_ALERT_DAYS  échec si le certificat expire dans moins de N jours (mode externe)

Codes de sortie : 0 tout est OK ; 1 au moins un échec ; 2 usage ou fichier illisible.
AIDE
}

afficher_changelog() {
    # Only the section of this program, with the version numbers in color; no color when the output is redirected.
    if [[ ! -r "$CHANGELOG_FILE" ]]; then echo "CHANGELOG.md $(t "introuvable" "not found") : $CHANGELOG_FILE" >&2; return 2; fi
    awk -v nom="$SCRIPT_NAME.sh" '
        /^## / { dans = ($0 == "## " nom); next }
        dans { print }' "$CHANGELOG_FILE" | if (( COLOR_ON )); then
            sed -E $'s/^(### )([0-9][0-9.]*)/\\1\e[1;36m\\2\e[0m/' 2>/dev/null || true
        else
            cat
        fi
    return 0
}

# --- List of the applications (--list): done by apps/_yunohost.py, which reads only id, domain and path ---
lister_applications() {
    local sortie="$1"
    if ! command -v python3 >/dev/null 2>&1; then printf '%s\n' "$(t "ERREUR: python3 absent." "ERROR: python3 missing.")" >&2; return 2; fi
    if ! python3 "$SCRIPT_DIR/apps/_yunohost.py" > "$sortie.tmp" 2>/dev/null; then
        rm -f -- "$sortie.tmp"; printf '%s\n' "$(t "ERREUR: lecture des applications impossible." "ERROR: the applications cannot be read.")" >&2; return 2
    fi
    mv -- "$sortie.tmp" "$sortie"
    echo "$(t "Liste écrite" "List written") : $sortie ($(wc -l < "$sortie") application(s))."
    return 0
}

verifier_cible() {     # $1 domain, $2 path, $3 mode (internal|external)
    local domaine="$1" chemin="${2:-/}" mode="$3" url code cert_fin jours
    [[ "$chemin" == /* ]] || chemin="/$chemin"
    url="https://$domaine$chemin"
    local -a opts=(-sS -o /dev/null -w '%{http_code}' --max-time "$TIMEOUT" -H "User-Agent: yunohost-check/$SCRIPT_VERSION")
    if [[ "$mode" == internal ]]; then
        opts+=(--resolve "$domaine:443:127.0.0.1")
    fi
    code=$(curl "${opts[@]}" "$url" 2>/dev/null) || code="000"
    CODE_OBTENU="$code"
    if [[ "$code" == "000" ]]; then
        fail "$url : $(t "aucune réponse HTTPS (délai ou connexion refusée)." "no HTTPS answer (time limit reached or connection refused).")"
        return 0
    fi
    if [[ "$code" =~ ^5 ]]; then
        fail "$url : $(t "erreur serveur HTTP" "server error HTTP") $code."
    elif [[ " $EXPECT_CODES " == *" $code "* ]]; then
        ok "$url : HTTP $code"
    else
        skip "$url : HTTP $code ($(t "code non attendu : voir EXPECT_CODES" "unexpected code: see EXPECT_CODES"))."
    fi
    if [[ "$mode" == external ]]; then
        if ! command -v openssl >/dev/null 2>&1; then
            skip "$domaine : $(t "certificat non vérifié (openssl absent)." "certificate not checked (openssl missing).")"
            return 0
        fi
        cert_fin=$(echo | timeout --foreground "$TIMEOUT" openssl s_client -servername "$domaine" -connect "$domaine:443" 2>/dev/null \
                   | openssl x509 -noout -enddate 2>/dev/null | sed 's/^notAfter=//')
        if [[ -z "$cert_fin" ]]; then
            fail "$domaine : $(t "certificat illisible." "unreadable certificate.")"
            return 0
        fi
        jours=$(( ( $(date -d "$cert_fin" +%s 2>/dev/null || echo 0) - $(date +%s) ) / 86400 ))
        if (( jours < CERT_ALERT_DAYS )); then
            fail "$domaine : $(t "certificat expire dans" "certificate expires in") ${C_NUM}${jours}${C_RESET} $(t "jour(s) (seuil" "day(s) (threshold"): $CERT_ALERT_DAYS)."
        else
            ok "$domaine : $(t "certificat valable encore" "certificate still valid for") ${C_NUM}${jours}${C_RESET} $(t "jour(s)." "day(s).")"
        fi
    fi
    return 0
}

enregistrer_ou_comparer() {    # $1 domain, $2 path: --save writes the code; --compare reports a change from the file
    local domaine="$1" chemin="$2" ancien=""
    if [[ -n "$OPT_SAVE" ]]; then
        printf '%s\t%s\t%s\n' "$domaine" "$chemin" "$CODE_OBTENU" >> "$OPT_SAVE" || fail "$(t "écriture impossible" "cannot write") : $OPT_SAVE"
    fi
    if [[ -n "$OPT_COMPARE" ]]; then
        ancien=$(awk -F'\t' -v d="$domaine" -v c="$chemin" '$1==d && $2==c {v=$3} END {print v}' "$OPT_COMPARE")
        if [[ -z "$ancien" ]]; then
            skip "$domaine$chemin : $(t "aucune référence dans" "no reference in") $OPT_COMPARE."
        elif [[ "$ancien" != "$CODE_OBTENU" ]]; then
            if [[ "$CODE_OBTENU" =~ ^5 || "$CODE_OBTENU" == "000" ]]; then
                fail "$domaine$chemin : $(t "régression, HTTP $ancien avant, $CODE_OBTENU maintenant." "regression, HTTP $ancien before, $CODE_OBTENU now.")"
            else
                skip "$domaine$chemin : $(t "changement, HTTP $ancien avant, $CODE_OBTENU maintenant." "change, HTTP $ancien before, $CODE_OBTENU now.")"
            fi
        fi
    fi
}

executer_tests() {    # $1 mode, $2 TSV file (or empty: internal mode, list read on the server)
    local mode="$1" fichier="$2" tmp ligne domaine chemin nom
    local -a lignes=()
    if [[ -n "$fichier" ]]; then
        [[ -r "$fichier" ]] || { echo "$(t "ERREUR: fichier illisible" "ERROR: unreadable file") : $fichier" >&2; return 2; }
        mapfile -t lignes < "$fichier"
    else
        tmp=$(mktemp) || return 2
        if ! python3 "$SCRIPT_DIR/apps/_yunohost.py" > "$tmp" 2>/dev/null; then
            rm -f -- "$tmp"; printf '%s\n' "$(t "ERREUR: lecture des applications impossible (YunoHost absent ?)." "ERROR: the applications cannot be read (YunoHost missing?).")" >&2; return 2
        fi
        mapfile -t lignes < "$tmp"; rm -f -- "$tmp"
    fi
    if (( ${#lignes[@]} == 0 )); then
        printf '%s\n' "$(t "Aucune application à tester." "No application to test.")"
        return 0
    fi
    for ligne in "${lignes[@]}"; do
        # Two formats accepted: "name id domain path" (output of --list) or "domain path".
        local -a champs=()
        IFS=$'\t' read -r -a champs <<< "$ligne"
        if (( ${#champs[@]} == 2 )); then
            nom="${champs[0]}"; domaine="${champs[0]}"; chemin="${champs[1]}"
        else
            nom="${champs[0]:-}"; domaine="${champs[2]:-}"; chemin="${champs[3]:-}"
        fi
        if [[ -z "$domaine" ]]; then
            skip "${nom:-?} : $(t "pas de domaine lisible, non testé." "no readable domain, not tested.")"
            continue
        fi
        echo "== ${nom}"
        verifier_cible "$domaine" "${chemin:-/}" "$mode"
        enregistrer_ou_comparer "$domaine" "${chemin:-/}"
    done
    return 0
}

# shellcheck disable=SC2329  # called by the trap INT (below)
interruption() {
    local rep=""
    echo
    printf '%s' "$(t "Interrompre les tests ? [o/N] " "Stop the tests? [y/N] ")" >&2
    # 0.8: line editor of the Ctrl+C questions (apps/_i18n.sh): ^H and ^? erase. Without that library, Ctrl+C stops the tests at once.
    if declare -F lire_ligne_editee >/dev/null; then lire_ligne_editee rep 2>/dev/null || rep="n"; else rep="o"; fi
    [[ "$rep" =~ ^[oOyY]$ ]] && { t "Interrompu." "Stopped."; echo; exit 130; }
    t "Reprise." "Resumed."; echo
}
trap interruption INT

if [[ -r "$SCRIPT_DIR/apps/_rapport.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_rapport.sh"
fi
if declare -F rapport_si_demande >/dev/null; then
    rapport_si_demande "$SCRIPT_DIR/$SCRIPT_NAME.sh" "$SCRIPT_VERSION" "$SCRIPT_DIR" "$@"      # --report-err (apps/_rapport.sh)
fi

# --- Options ---
# 0.2: -c/--config FILE (that file ALONE) is known before the configuration is read. --config-merge: same rule as the other programs
# (apps/_i18n.sh -> apps/_config.py): rewrites the configuration from the new default one, keeping its values, then exits.
# 0.4: --lang is read here too (the messages of the configuration step are already in that language).
LANGUE_CLI=""; LANGUE_CONFIG=""
pre=("$@")
for ((i = 0; i < ${#pre[@]}; i++)); do
    case "${pre[i]}" in
        --lang) LANGUE_CLI="${pre[i+1]:-}" ;;
        --lang=*) LANGUE_CLI="${pre[i]#--lang=}" ;;
        -c|--config)
            if (( i + 1 >= ${#pre[@]} )); then
                case "${LANGUE_CLI:-${NGINX_TOOLS_LANG:-${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}}}" in en*|EN*) echo "option -c: file expected" ;; *) echo "option -c : fichier attendu" ;; esac >&2
                exit 2
            fi
            CONFIG_EXPLICITE="${pre[i+1]}" ;;
        --config=*) CONFIG_EXPLICITE="${pre[i]#--config=}" ;;
    esac
done
if [[ -n "$CONFIG_EXPLICITE" && ! -r "$CONFIG_EXPLICITE" ]]; then
    case "${LANGUE_CLI:-${NGINX_TOOLS_LANG:-${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}}}" in             # 0.4: one language (the language is not known yet)
        en*|EN*) echo "configuration file not found or unreadable: $CONFIG_EXPLICITE" ;;
        *) echo "fichier de configuration introuvable ou illisible : $CONFIG_EXPLICITE" ;;
    esac >&2
    exit 2
fi
if [[ -r "$SCRIPT_DIR/apps/_i18n.sh" ]]; then
    # shellcheck source=/dev/null  # shared library shipped next to the program
    . "$SCRIPT_DIR/apps/_i18n.sh"
    config_fusion_si_demande yunohost-check "$@"
fi
lire_config
# Language: --lang, then NGINX_TOOLS_LANG (given by the program that starts this one), then LANG / LANGUAGE (configuration), then LC_ALL / LC_MESSAGES / LANG (French by default).
case "${LANGUE_CLI:-${NGINX_TOOLS_LANG:-${LANGUE_CONFIG:-${LC_ALL:-${LC_MESSAGES:-${LANG:-fr}}}}}}" in
    en*|EN*) LANGUE="en" ;;
    *) LANGUE="fr" ;;
esac
# Common option --menu (apps/_menu.sh): the common operations, run again with the options received. Entries: OPTIONS|FR|EN|CONFIRMATION.
# shellcheck disable=SC2034  # read by apps/_menu.sh
MENU_ENTREES=("--internal|Tests internes (sur le serveur)|Internal tests (on the server)|0"
              "--list $HOME/yunohost-apps.tsv|Écrire la liste des applications (~/yunohost-apps.tsv)|Write the list of the applications (~/yunohost-apps.tsv)|0")
if [[ -r "$SCRIPT_DIR/apps/_menu.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_menu.sh"
    NGINX_TOOLS_I18N_LANGUE="$LANGUE" menu_si_demande "$SCRIPT_DIR/$SCRIPT_NAME.sh" "$@"
fi
while [[ $# -gt 0 ]]; do
    # An option without its value is refused: "shift 2" with one argument left removes nothing, and the loop never ended.
    case "$1" in
        -c|--color|--compare|--config|--lang|--list|--save|--targets|--theme|--timeout)
            if [[ -z "${2:-}" || "$2" == --* ]]; then
                echo "$(t "ERREUR: valeur manquante après" "ERROR: missing value after") $1 ($(t "voir" "see") --help)" >&2
                exit 2
            fi ;;
    esac
    case "$1" in
        --changelog) afficher_changelog; exit $? ;;
        -c|--config) shift 2 ;;
        --config=*) shift ;;
        --external) OPT_MODE="external"; shift ;;
        --help|-h) echo "$SCRIPT_NAME.sh v$SCRIPT_VERSION"; afficher_aide; exit 0 ;;
        --internal) OPT_MODE="internal"; shift ;;
        --lang) shift 2 ;;                          # read before
        --lang=*) shift ;;
        --list) OPT_LIST_FILE="${2:-}"; shift 2 ;;
        --menu) shift ;;                            # read before (apps/_menu.sh)
        --compare) OPT_COMPARE="${2:-}"; shift 2 ;;
        --report-err) shift ;;                      # read before (apps/_rapport.sh)
        --color) shift 2 ;;                         # read before (apps/_color.sh)
        --color=*) shift ;;
        --theme) shift 2 ;;                         # read before (apps/_theme.sh)
        --theme=*) shift ;;
        --save) OPT_SAVE="${2:-}"; shift 2 ;;
        --targets) OPT_TARGETS="${2:-}"; shift 2 ;;
        --timeout) TIMEOUT="${2:-15}"; shift 2 ;;
        -v|--verbose) VERBOSE=1; shift ;;
        --version) echo "$SCRIPT_NAME.sh version $SCRIPT_VERSION"; exit 0 ;;
        *) echo "$(t "Option inconnue" "Unknown option") : $1 ($(t "voir" "see") --help)" >&2; exit 2 ;;
    esac
done
# Missing software (rule of 2026-12-09, apps/_requis.sh): checked at startup, installed after a question (root, terminal);
# without a terminal or without root, one line with the command, at most once a day. The program goes on in every case.
if [[ -r "$SCRIPT_DIR/apps/_requis.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_requis.sh"
    requis_verifier "$SCRIPT_NAME.sh" "curl:curl:vérification des sites|check of the sites" "openssl:openssl:certificats TLS|TLS certificates"
fi
TIMEOUT="${TIMEOUT//[!0-9]/}"; TIMEOUT="${TIMEOUT:-15}"

echo "$SCRIPT_NAME.sh v$SCRIPT_VERSION"
if (( ${#CONF_LUES[@]} )); then
    echo "$(t "Configuration lue : " "Configuration read: ")${CONF_LUES[*]} $(t "(le dernier l'emporte)" "(the last one wins)")"
else
    printf '%s\n' "$(t "Configuration lue : aucune (valeurs par défaut)" "Configuration read: none (default values)")"
fi

if [[ -n "$OPT_LIST_FILE" ]]; then
    lister_applications "$OPT_LIST_FILE" || exit 2
    exit 0
fi

if ! command -v curl >/dev/null 2>&1; then
    printf '%s\n' "$(t "ERREUR: curl absent (apt-get install curl)." "ERROR: curl missing (apt-get install curl).")" >&2
    exit 2
fi

if [[ "$OPT_MODE" == external && -z "$OPT_TARGETS" ]]; then
    printf '%s\n' "$(t "ERREUR: --external demande --targets FICHIER (produit par --list sur le serveur)." "ERROR: --external needs --targets FILE (written by --list on the server).")" >&2
    exit 2
fi

if [[ -n "$OPT_SAVE" ]]; then : > "$OPT_SAVE" || { echo "$(t "ERREUR: fichier non écrivable" "ERROR: file not writable") : $OPT_SAVE" >&2; exit 2; }; fi
if [[ -n "$OPT_COMPARE" && ! -r "$OPT_COMPARE" ]]; then echo "$(t "ERREUR: fichier de référence illisible" "ERROR: unreadable reference file") : $OPT_COMPARE" >&2; exit 2; fi
executer_tests "$OPT_MODE" "$OPT_TARGETS" || exit 2
echo
echo "$(t "Bilan" "Summary") : ${C_OK}OK=$COMPTE_OK${C_RESET} ${C_SKIP}SKIP=$COMPTE_SKIP${C_RESET} ${C_FAIL}FAIL=$COMPTE_FAIL${C_RESET}"
(( COMPTE_FAIL == 0 )) || exit 1
exit 0
