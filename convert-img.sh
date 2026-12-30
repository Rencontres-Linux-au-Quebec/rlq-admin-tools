#!/usr/bin/env bash
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux Inc.
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
# convert-img.sh - image conversion. Sources read today: the .heic pictures of a folder and of its sub-folders, to JPEG or PNG.
#
# The originals are never changed nor deleted. The EXIF data, the ICC color profile and the date of the file are kept.
# Conversion: ImageMagick (6 or 7), with the HEVC decoder of libheif. Both are checked at startup (apps/_requis.sh).
#
# Configuration (/etc/default/convert-img.conf, then ~/.convert-img.conf if it exists; the last one wins, the command line has priority):
#   FORCE=no           yes: replace the images that already exist
#   FORMAT=jpg         jpg or png
#   JOBS=0             pictures converted at the same time (0: one per processor)
#   LANGUAGE=auto      en, fr or auto
#   OUTPUT_FOLDER=     folder of the images (empty: next to the originals)
#   QUALITY=95         JPEG quality, 1 to 100
#   VERBOSE=no         yes: print each command launched
# ========================================================================================================================

set -uo pipefail

readonly SCRIPT_VERSION="1.3.20261230.174250"
readonly SCRIPT_NAME="convert-img"
SCRIPT_FILE="$SCRIPT_NAME.sh"
SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
readonly SCRIPT_FILE SCRIPT_DIR
readonly CHANGELOG_FILE="$SCRIPT_DIR/CHANGELOG.md"

# Default values (the configuration files, then the command line, replace them).
FORCE=0
FORMAT="jpg"
JOBS=0
OUTPUT_FOLDER=""
QUALITY=95
VERBOSE=0

UI_LANGUAGE="fr"
DRY_RUN=0
IM=""                    # ImageMagick command: magick (7) or convert (6)
RESULTS=""               # temporary file: one word per picture (ok, skipped, error, planned)

if [[ -t 1 && -z "${NO_COLOR:-}" ]]; then
    C_RED=$'\x1b[1;31m'; C_GREEN=$'\x1b[1;32m'; C_YELLOW=$'\x1b[1;33m'; C_CYAN=$'\x1b[1;36m'; C_RESET=$'\x1b[0m'
else
    C_RED=""; C_GREEN=""; C_YELLOW=""; C_CYAN=""; C_RESET=""
fi
# Common option --theme N (apps/_theme.sh): the colors above in the theme chosen (--theme, THEME, NGINX_TOOLS_THEME).
if [[ -r "$SCRIPT_DIR/apps/_theme.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_theme.sh"
    theme_appliquer convert-img "$@"
fi

# First line of EVERY run, even with --help: the name and version (--version displays it itself).
case " $* " in *" --version "*) ;; *) echo "$SCRIPT_FILE v$SCRIPT_VERSION" ;; esac

# Shared libraries (apps/): the reading of the configuration is required, the others are optional.
if [[ ! -r "$SCRIPT_DIR/apps/_i18n.sh" ]]; then
    case " $* ${LC_ALL:-${LC_MESSAGES:-${LANG:-fr}}}" in
        *" --lang en"*|*" --lang=en"*) echo "ERROR: apps/_i18n.sh is missing next to $SCRIPT_FILE (run it from the rlq-admin-tools folder)." >&2 ;;
        *" --lang fr"*|*" --lang=fr"*|*" fr"*) echo "ERREUR : apps/_i18n.sh est absent à côté de $SCRIPT_FILE (le lancer depuis le dossier rlq-admin-tools)." >&2 ;;
        *) echo "ERROR: apps/_i18n.sh is missing next to $SCRIPT_FILE (run it from the rlq-admin-tools folder)." >&2 ;;
    esac
    exit 2
fi
# shellcheck source=/dev/null  # library shipped next to the program
. "$SCRIPT_DIR/apps/_i18n.sh"
config_fusion_si_demande convert-img "$@"      # --config-merge (apps/_i18n.sh -> apps/_config.py), then exits
if [[ -r "$SCRIPT_DIR/apps/_rapport.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_rapport.sh"
fi

# t FRENCH ENGLISH: the text in the language chosen for this run.
t() {
    if [[ "$UI_LANGUAGE" == "en" ]]; then printf '%s' "$2"; else printf '%s' "$1"; fi
}

stop() { printf '%s %s\n' "${C_RED}$(t "ERREUR :" "ERROR:")${C_RESET}" "$1" >&2; exit 2; }

# choose_language ARGUMENTS...: --lang LANG, then NGINX_TOOLS_LANG, then LANGUAGE of the configuration (en, fr, auto), then the locale.
# Same rule as apps/_i18n.py: a French locale, or none, gives French; any other one gives English.
choose_language() {
    local value="" i
    local -a args=("$@")
    for ((i = 0; i < ${#args[@]}; i++)); do
        case "${args[i]}" in
            --lang) value="${args[i+1]:-}" ;;
            --lang=*) value="${args[i]#--lang=}" ;;
        esac
    done
    [[ -n "$value" ]] || value="${NGINX_TOOLS_LANG:-}"
    if [[ -z "$value" || "$value" == auto ]]; then value="${CFG[LANGUAGE]:-auto}"; fi
    if [[ "$value" == auto ]]; then value="${LC_ALL:-${LC_MESSAGES:-${LANG:-fr}}}"; fi
    case "$value" in fr*|FR*) UI_LANGUAGE="fr" ;; *) UI_LANGUAGE="en" ;; esac
    export NGINX_TOOLS_I18N_LANGUE="$UI_LANGUAGE"
}

# Help: options in color, sorted alphabetically (the names of the options are in English).
show_help() {
    opt() { printf '  %s%-24s%s %s\n' "$C_CYAN" "$1" "$C_RESET" "$2"; }
    printf '%s\n' "$(t "Usage : convert-img.sh [OPTION]... [CHEMIN]..." "Usage: convert-img.sh [OPTION]... [PATH]...")"
    printf '%s\n' "$(t "Convertit en JPEG ou en PNG les photos .heic d'un dossier et de ses sous-dossiers. Les originaux ne sont jamais modifiés." \
        "Converts the .heic pictures of a folder and of its sub-folders to JPEG or PNG. The originals are never changed.")"
    printf '%s\n' "$(t "CHEMIN : dossier ou fichier .heic (défaut : le dossier courant)." "PATH: folder or .heic file (default: the current folder).")"
    echo
    printf '%s\n' "$(t "Options (par ordre alphabétique) :" "Options (sorted alphabetically):")"
    opt "--changelog" "$(t "affiche le journal des modifications de ce programme" "show the change log of this program")"
    opt "-c, --config FILE" "$(t "ce fichier de configuration SEUL (défaut : /etc/default/convert-img.conf, puis ~/.convert-img.conf)" \
        "this configuration file ONLY (default: /etc/default/convert-img.conf, then ~/.convert-img.conf)")"
    opt "--config-merge" "$(t "réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut en gardant ses valeurs, puis quitte" \
        "rewrite the configuration file from the NEW default configuration, keeping its values, then exit")"
    opt "--dry-run" "$(t "montre ce qui serait converti, n'écrit rien" "show what would be converted, write nothing")"
    opt "--force" "$(t "remplace les images déjà présentes (clé FORCE)" "replace the images that already exist (key FORCE)")"
    opt "--format FORMAT" "$(t "jpg ou png (actuel : $FORMAT ; clé FORMAT)" "jpg or png (current: $FORMAT; key FORMAT)")"
    opt "-h, --help" "$(t "affiche cette aide et quitte" "show this help and exit")"
    opt "--jobs N" "$(t "photos converties en même temps, 0 = une par processeur (actuel : $JOBS ; clé JOBS)" \
        "pictures converted at the same time, 0 = one per processor (current: $JOBS; key JOBS)")"
    opt "--lang LANG" "$(t "langue des messages : fr ou en (clé LANGUAGE)" "language of the messages: fr or en (key LANGUAGE)")"
    opt "--menu" "$(t "menu interactif des opérations courantes (terminal requis)" "interactive menu of the common operations (terminal required)")"
    opt "--output-dir FOLDER" "$(t "écrit les images dans ce dossier, avec les mêmes sous-dossiers (clé OUTPUT_FOLDER ; défaut : à côté des originaux)" \
        "write the images in this folder, with the same sub-folders (key OUTPUT_FOLDER; default: next to the originals)")"
    opt "--quality N" "$(t "qualité du JPEG, de 1 à 100 (actuelle : $QUALITY ; clé QUALITY)" "JPEG quality, 1 to 100 (current: $QUALITY; key QUALITY)")"
    opt "--report-err" "$(t "rapport d'erreurs à copier-coller à la fin" "error report to copy and paste at the end")"
    opt "--theme N" "$(t "thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (clé THEME)" \
        "color theme: 0 terminal colors (default), 1 dark background, 2 light background, 3 dark background high contrast, 4 light background high contrast (key THEME)")"
    opt "-v, --verbose" "$(t "affiche chaque commande de conversion lancée (clé VERBOSE)" "show each conversion command run (key VERBOSE)")"
    opt "--version" "$(t "affiche la version et quitte" "show the version and exit")"
    echo
    printf '%s\n' "$(t "Configuration : /etc/default/convert-img.conf (créé au premier lancement en root), puis ~/.convert-img.conf ; la ligne de commande est prioritaire." \
        "Configuration: /etc/default/convert-img.conf (created by the first run as root), then ~/.convert-img.conf; the command line has priority.")"
    printf '%s\n' "$(t "Codes de sortie : 0 tout est converti ou déjà présent ; 1 au moins une erreur ; 2 erreur d'usage ou logiciel manquant." \
        "Exit codes: 0 everything is converted or already there; 1 at least one error; 2 usage error or missing software.")"
}

show_changelog() {
    if [[ ! -r "$CHANGELOG_FILE" ]]; then
        echo "CHANGELOG.md: $(t "fichier introuvable" "file not found")" >&2
        return 1
    fi
    awk -v key="$SCRIPT_FILE" '/^## /{inside = ($0 == "## " key); if (inside) print; next} inside' "$CHANGELOG_FILE" 2>/dev/null \
        | sed -E "s/^(### )([0-9]+[.][0-9]+[.][0-9]{8}[.][0-9]{6})/\1${C_CYAN}\2${C_RESET}/" 2>/dev/null || true
}

# show_configuration: the file(s) really read, then the important settings of this run on one line.
show_configuration() {
    local file read_files="" key
    if [[ -n "${CFG_EXPLICITE:-}" ]]; then
        read_files="$CFG_EXPLICITE ($(t "par -c/--config : aucun autre fichier n'est lu" "given by -c/--config: no other file is read"))"
    elif (( ${#CFG_FICHIERS[@]} == 0 )); then
        read_files="$(t "aucun fichier (valeurs par défaut)" "no file (default values)")"
    else
        for file in "${CFG_FICHIERS[@]}"; do read_files+="${read_files:+, $(t "puis" "then") }$file"; done
        read_files+=" ($(t "le dernier l'emporte" "the last one wins"))"
    fi
    printf '%s\n' "$(t "Configuration lue : " "Configuration read: ")$read_files"
    key="$FORMAT"
    [[ "$FORMAT" == jpg ]] && key+=", QUALITY=$QUALITY"
    printf '  FORMAT=%s, JOBS=%s, FORCE=%s, OUTPUT_FOLDER=%s\n' "$key" "$JOBS" \
        "$( (( FORCE )) && echo yes || echo no)" "${OUTPUT_FOLDER:-$(t "(à côté des originaux)" "(next to the originals)")}"
    if (( ${#CFG_PROBLEMES[@]} > 0 )); then
        for key in "${CFG_PROBLEMES[@]}"; do echo "  [ATTN] $(t "valeur ignorée : " "value ignored: ")$key" >&2; done
    fi
    return 0
}

# ------------------------------------------------------------------------------------------------------------------------
# Software
# ------------------------------------------------------------------------------------------------------------------------

# hevc_decoder_missing: true (0) when libheif is here without a HEVC decoder. libheif loads it from a folder of plugins (Ubuntu 24.04,
# Debian 13), or is linked with it (older versions). Library not found: false, the message of the conversion will tell.
hevc_decoder_missing() {
    local lib folder
    lib="$(PATH="$PATH:/usr/sbin:/sbin" ldconfig -p 2>/dev/null | awk '/libheif\.so\.1 /{print $NF; exit}')"
    [[ -n "$lib" ]] || return 1
    if ldd "$lib" 2>/dev/null | grep -qE 'libde265|libavcodec'; then return 1; fi
    folder="$(dirname "$lib")/libheif"
    if compgen -G "$folder/plugins/*de265*" >/dev/null || compgen -G "$folder/*de265*" >/dev/null || compgen -G "$folder/plugins/*ffmpeg*" >/dev/null; then return 1; fi
    return 0
}

# check_software: one question installs what is missing (root, terminal); otherwise one line with the command (apps/_requis.sh).
# "libheif-hevc-decoder" is not a command: it is never found in the PATH, so its package is asked for.
check_software() {
    local magick=0 decoder=0
    if command -v magick >/dev/null 2>&1; then magick=1; fi                   # ImageMagick 7; "convert": ImageMagick 6
    if hevc_decoder_missing; then decoder=1
    elif (( ! magick )) && ! command -v convert >/dev/null 2>&1 && apt-cache show libheif-plugin-libde265 >/dev/null 2>&1; then decoder=1      # nothing installed yet
    fi
    if [[ -r "$SCRIPT_DIR/apps/_requis.sh" ]]; then
        # shellcheck source=/dev/null  # library shipped next to the program
        . "$SCRIPT_DIR/apps/_requis.sh"
        if (( magick && decoder )); then
            requis_verifier "$SCRIPT_FILE" "libheif-hevc-decoder:libheif-plugin-libde265:lecture des photos d'iPhone|reading of the iPhone pictures"
        elif (( decoder )); then
            requis_verifier "$SCRIPT_FILE" "convert:imagemagick:conversion des images|conversion of the images" "libheif-hevc-decoder:libheif-plugin-libde265:lecture des photos d'iPhone|reading of the iPhone pictures"
        elif (( ! magick )); then
            requis_verifier "$SCRIPT_FILE" "convert:imagemagick:conversion des images|conversion of the images"
        fi
    fi
    if command -v magick >/dev/null 2>&1; then IM="magick"
    elif command -v convert >/dev/null 2>&1; then IM="convert"
    else stop "$(t "ImageMagick est absent : sudo apt-get install imagemagick" "ImageMagick is missing: sudo apt-get install imagemagick")"
    fi
    if ! grep -qE '^ *HEIC\*? .* r' <<< "$("$IM" -list format 2>/dev/null)"; then
        stop "$(t "cette version d'ImageMagick ne lit pas les fichiers HEIC." "this version of ImageMagick cannot read HEIC files.")"
    fi
}

# ------------------------------------------------------------------------------------------------------------------------
# Conversion
# ------------------------------------------------------------------------------------------------------------------------

# report STATUS COLOR LABEL TEXT: one line on the screen, one word in $RESULTS for the summary.
report() {
    printf '%s\n' "$1" >> "$RESULTS"
    printf '%s%s%s %s\n' "$2" "$3" "$C_RESET" "$4"
}

# fix_exif_header FILE: ImageMagick 6 can write the EXIF block of a HEIC source without its "Exif\0\0" signature: the date, the camera
# and the GPS position are then unreadable. The signature is put back and the length of the block corrected.
fix_exif_header() {
    local file="$1" hex at len
    hex="$(head -c 28 -- "$file" | od -An -v -tx1 | tr -d ' \n')"
    if [[ "$hex" =~ ^ffd8ffe00010.{28}ffe1(....)(4d4d002a|49492a00) ]]; then at=22        # after the JFIF block
    elif [[ "$hex" =~ ^ffd8ffe1(....)(4d4d002a|49492a00) ]]; then at=4
    else return 0
    fi
    len=$(( 16#${BASH_REMATCH[1]} + 6 ))
    (( len <= 65535 )) || return 0
    {
        head -c "$at" -- "$file" &&
        printf '%b' "$(printf '\\x%02x\\x%02x' $(( len >> 8 )) $(( len & 255 )))Exif\\x00\\x00" &&
        tail -c +$(( at + 3 )) -- "$file"
    } > "$file.fix" && mv -f -- "$file.fix" "$file"
}

# convert_one SOURCE TARGET: runs in a background subshell. The image is written in a temporary file, then renamed.
convert_one() {
    local source="$1" target="$2" folder error magic
    local -a cmd
    TMP_FILE=""                                 # not local: read by the EXIT trap
    trap 'if [[ -n "$TMP_FILE" ]]; then rm -f -- "$TMP_FILE" "$TMP_FILE.fix"; fi' EXIT
    trap 'exit 143' TERM
    failed() { report error "$C_RED" "[FAIL]" "$source: $1"; exit 1; }

    folder="$(dirname -- "$target")"
    if ! mkdir -p -- "$folder" 2>/dev/null || ! TMP_FILE="$(mktemp -- "$folder/.$SCRIPT_NAME.XXXXXXXX" 2>/dev/null)"; then
        TMP_FILE=""
        failed "$(t "impossible d'écrire dans $folder" "cannot write in $folder")"
    fi

    # Some ".heic" files are JPEG or PNG files with the wrong extension.
    magic="$(head -c 4 -- "$source" 2>/dev/null | od -An -tx1 | tr -d ' \n')"
    # Standard input and output: ImageMagick never interprets the name of a file ("%", "[", "*", ":").
    case "$magic" in
        ffd8ff*) cmd=("$IM" jpeg:- -auto-orient) ;;
        89504e47) cmd=("$IM" png:-) ;;
        # The decoder has already turned the picture: the EXIF orientation is reset, so that nothing turns it a second time.
        *) cmd=("$IM" heic:- -orient TopLeft) ;;
    esac
    if [[ "$FORMAT" == jpg ]]; then cmd+=(-quality "$QUALITY" -sampling-factor 4:4:4 jpeg:-); else cmd+=(png:-); fi
    if [[ "$FORMAT$magic" == jpgffd8ff* || "$FORMAT$magic" == png89504e47 ]]; then cmd=(cat); fi      # already in the format: same content

    if (( VERBOSE )); then printf '+ %s < %q > %q\n' "${cmd[*]}" "$source" "$target" >&2; fi
    if ! error="$("${cmd[@]}" 2>&1 >"$TMP_FILE" <"$source")"; then
        if (( VERBOSE )); then printf '%s\n' "$error" >&2; fi      # text of ImageMagick, in English only
        if [[ "$error" == *"Unsupported codec"* ]]; then
            echo codec >> "$RESULTS"
            failed "$(t "décodeur HEVC absent" "HEVC decoder missing")"
        fi
        failed "$(t "photo illisible ou endommagée (détail : --verbose)" "unreadable or damaged picture (details: --verbose)")"
    fi
    if [[ "$FORMAT" == jpg ]] && ! fix_exif_header "$TMP_FILE"; then
        failed "$(t "impossible d'écrire les données EXIF" "cannot write the EXIF data")"
    fi
    [[ -s "$TMP_FILE" ]] || failed "$(t "résultat vide" "empty result")"
    touch -r "$source" -- "$TMP_FILE" 2>/dev/null
    chmod --reference="$source" -- "$TMP_FILE" 2>/dev/null
    if (( EUID == 0 )); then chown --reference="$source" -- "$TMP_FILE" 2>/dev/null; fi
    error="$(mv -f -- "$TMP_FILE" "$target" 2>&1)" || failed "$error"
    TMP_FILE=""
    report ok "$C_GREEN" "[OK]" "$target"
}

# clean_up: stops the conversions in progress (each one removes its temporary file) and removes the list of results.
# shellcheck disable=SC2329  # called by the trap EXIT
clean_up() {
    local pid
    for pid in $(jobs -p); do kill "$pid" 2>/dev/null; done
    wait 2>/dev/null
    rm -f -- "$RESULTS"
}

# shellcheck disable=SC2329  # called by the trap INT
interruption() {
    local answer=""
    echo >&2
    printf '%s' "$(t "Interrompre la conversion ? [o/N] " "Stop the conversion? [y/N] ")" >&2
    lire_ligne_editee answer 2>/dev/null || answer="o"          # line editor of apps/_i18n.sh; no terminal: stop
    case "${answer,,}" in o|oui|y|yes) exit 130 ;; esac
    t "Reprise." "Resumed." >&2; echo >&2
}

# list_sources PATH: the .heic files of a folder (or the file itself), separated by NUL, in a stable order.
list_sources() {
    if [[ -d "$1" ]]; then find "$1" -type f -iname '*.heic' -print0 | LC_ALL=C sort -z
    elif [[ "${1,,}" == *.heic ]]; then printf '%s\0' "$1"
    fi
}

convert_all() {
    local path root source name target n planned=0
    local -A seen=() taken=()
    RESULTS="$(mktemp)" || exit 2
    trap clean_up EXIT
    trap interruption INT
    trap 'exit 143' TERM
    if [[ -n "$OUTPUT_FOLDER" ]]; then OUTPUT_FOLDER="$(realpath -m -- "$OUTPUT_FOLDER")"; fi

    for path in "$@"; do
        if ! root="$(realpath -e -- "$path" 2>/dev/null)"; then
            report error "$C_RED" "[FAIL]" "$path: $(t "introuvable" "not found")"
            continue
        fi
        if [[ -f "$root" && "${root,,}" != *.heic ]]; then
            report error "$C_RED" "[FAIL]" "$path: $(t "n'est pas un fichier .heic" "is not a .heic file")"
            continue
        fi
        while IFS= read -r -d '' source; do
            [[ -z "${seen[$source]:-}" ]] || continue
            seen[$source]=1
            name="$source"
            if [[ -n "$OUTPUT_FOLDER" ]]; then
                if [[ -d "$root" ]]; then name="$OUTPUT_FOLDER/${source#"${root%/}/"}"; else name="$OUTPUT_FOLDER/${source##*/}"; fi
            fi
            # Two sources (a.heic and a.HEIC) never share the same image.
            target="${name%.*}.$FORMAT"; n=1
            while [[ -n "${taken[$target]:-}" ]]; do
                if (( n == 1 )); then target="$name.$FORMAT"; else target="$name.$n.$FORMAT"; fi
                n=$(( n + 1 ))
            done
            taken[$target]=1

            if [[ -d "$target" ]]; then
                report error "$C_RED" "[FAIL]" "$target: $(t "est un dossier" "is a folder")"
            elif [[ -e "$target" ]] && (( ! FORCE )); then
                report skipped "$C_YELLOW" "[SKIP]" "$target: $(t "existe déjà" "already exists")"
            elif (( DRY_RUN )); then
                report planned "$C_CYAN" "[PLAN]" "$source -> $target"
            else
                while (( $(jobs -rp | wc -l) >= JOBS )); do wait -n 2>/dev/null; done
                convert_one "$source" "$target" &
            fi
        done < <(list_sources "$root")
    done
    # In a loop: Ctrl+C (then "no") interrupts wait.
    while (( $(jobs -rp | wc -l) > 0 )); do wait 2>/dev/null; done

    count() { grep -cx "$1" "$RESULTS"; }
    echo
    printf '%s ' "$(t "Bilan :" "Summary:")"
    if (( DRY_RUN )); then planned="$(count planned)"; printf '%s, ' "$(t "$planned à convertir" "$planned to convert")"; fi
    printf '%s, %s, %s\n' "$(count ok) $(t "converties" "converted")" "$(count skipped) $(t "ignorées" "skipped")" "$(count error) $(t "erreurs" "errors")"
    if (( $(count codec) > 0 )); then
        printf '[ATTN] %s\n' "$(t "le décodeur HEVC de libheif manque : sudo apt-get install libheif-plugin-libde265" \
            "the HEVC decoder of libheif is missing: sudo apt-get install libheif-plugin-libde265")" >&2
    fi
    (( $(count error) == 0 ))
}

# ------------------------------------------------------------------------------------------------------------------------
# Main
# ------------------------------------------------------------------------------------------------------------------------

config_lire "$SCRIPT_NAME" "$@"
choose_language "$@"
if [[ -n "${CFG_EXPLICITE:-}" && ! -r "$CFG_EXPLICITE" ]]; then
    stop "$(t "fichier de configuration introuvable ou illisible : " "configuration file not found or unreadable: ")$CFG_EXPLICITE"
fi
config_defaut FORCE FORCE --force booleen
config_defaut FORMAT FORMAT --format
config_defaut JOBS JOBS --jobs nombre
config_defaut OUTPUT_FOLDER OUTPUT_FOLDER --output-dir
config_defaut QUALITY QUALITY --quality nombre
config_defaut VERBOSE VERBOSE --verbose booleen

# --report-err: error report at the end of the run (apps/_rapport.sh).
if declare -F rapport_si_demande >/dev/null; then
    rapport_si_demande "$SCRIPT_DIR/$SCRIPT_FILE" "$SCRIPT_VERSION" "$SCRIPT_DIR" "$@"
fi

# --menu (apps/_menu.sh): the common operations, run again with the options received. Entries: OPTIONS|FR|EN|CONFIRMATION.
# shellcheck disable=SC2034  # read by apps/_menu.sh
MENU_ENTREES=("--dry-run|Montrer les photos à convertir, sans rien écrire|Show the pictures to convert, write nothing|0"
              "--format jpg|Convertir en JPEG|Convert to JPEG|1"
              "--format png|Convertir en PNG|Convert to PNG|1")
if [[ -r "$SCRIPT_DIR/apps/_menu.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_menu.sh"
    menu_si_demande "$SCRIPT_DIR/$SCRIPT_FILE" "$@"
fi

DO_CHANGELOG=0; DO_HELP=0
PATHS=()
# need_value OPTION COUNT: stops when the value of the option is missing.
need_value() { (( $2 >= 2 )) || stop "$(t "valeur attendue après $1" "value expected after $1")"; }
while [[ $# -gt 0 ]]; do
    case "$1" in
        --changelog) DO_CHANGELOG=1; shift ;;
        -c|--config) need_value "$1" $#; shift 2 ;;      # read before (apps/_i18n.sh)
        --config=*) shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --force) FORCE=1; shift ;;
        --format) need_value "$1" $#; FORMAT="$2"; shift 2 ;;
        --format=*) FORMAT="${1#*=}"; shift ;;
        -h|--help) DO_HELP=1; shift ;;
        --jobs) need_value "$1" $#; JOBS="$2"; shift 2 ;;
        --jobs=*) JOBS="${1#*=}"; shift ;;
        --lang) need_value "$1" $#; shift 2 ;;           # read before (choose_language)
        --lang=*) shift ;;
        --menu) shift ;;                                 # read before (apps/_menu.sh)
        --output-dir) need_value "$1" $#; OUTPUT_FOLDER="$2"; shift 2 ;;
        --output-dir=*) OUTPUT_FOLDER="${1#*=}"; shift ;;
        --quality) need_value "$1" $#; QUALITY="$2"; shift 2 ;;
        --quality=*) QUALITY="${1#*=}"; shift ;;
        --report-err) shift ;;                           # read before (apps/_rapport.sh)
        --theme) need_value "$1" $#; shift 2 ;;          # read before (apps/_theme.sh)
        --theme=*) shift ;;
        -v|--verbose) VERBOSE=1; shift ;;
        --version) echo "$SCRIPT_FILE version $SCRIPT_VERSION"; exit 0 ;;
        --) shift; PATHS+=("$@"); break ;;
        -*) stop "$(t "option inconnue : $1 (voir --help)" "unknown option: $1 (see --help)")" ;;
        *) PATHS+=("$1"); shift ;;
    esac
done

if (( DO_HELP )); then show_help; exit 0; fi
if (( DO_CHANGELOG )); then show_changelog; exit $?; fi

FORMAT="${FORMAT,,}"
if [[ "$FORMAT" == jpeg ]]; then FORMAT="jpg"; fi
[[ "$FORMAT" == jpg || "$FORMAT" == png ]] || stop "$(t "format jpg ou png attendu : $FORMAT" "format jpg or png expected: $FORMAT")"
[[ "$QUALITY" =~ ^([1-9][0-9]?|100)$ ]] || stop "$(t "qualité de 1 à 100 attendue : $QUALITY" "quality from 1 to 100 expected: $QUALITY")"
[[ "$JOBS" =~ ^(0|[1-9][0-9]{0,2})$ ]] || stop "$(t "nombre de 0 à 999 attendu pour --jobs : $JOBS" "number from 0 to 999 expected for --jobs: $JOBS")"
if (( JOBS == 0 )); then JOBS="$(nproc 2>/dev/null || echo 2)"; fi
# shellcheck disable=SC2088  # "~/" written in the configuration file is text, replaced here
if [[ "$OUTPUT_FOLDER" == "~/"* ]]; then OUTPUT_FOLDER="${HOME:-/root}/${OUTPUT_FOLDER:2}"; fi
if (( JOBS > 1 )); then export MAGICK_THREAD_LIMIT=1; fi      # several pictures at once: one thread each

show_configuration
check_software
if (( ${#PATHS[@]} == 0 )); then PATHS=(.); fi
convert_all "${PATHS[@]}" || exit 1
exit 0
