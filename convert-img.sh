#!/usr/bin/env bash
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux Inc.
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
# convert-img.sh - image conversion: .heic, .jpg, .png, .webp, .avif, .jxl, .tiff, .gif, .bmp and RAW files (.cr3, .rw2...), or the images of a folder and of its sub-folders,
# to JPEG, PNG, WebP, HEIC, AVIF, JPEG XL or TIFF.
# Also: another size (--resize), a maximum weight (--max-mb), names that start with the date of the picture (--date-name, --rename),
# four images in one (--combine), the background removed (--remove-background), and the usual options of ImageMagick and GraphicsMagick (-resize, -gravity, -extent...), given as they are.
#
# The originals are never changed nor deleted (--rename changes their name only). The EXIF data, the ICC color profile and the date of the file are kept.
# Conversion: ImageMagick (6 or 7), then GraphicsMagick when it fails (very large images), or the order of --engine; with the HEVC
# decoder of libheif. They are checked at startup (apps/_requis.sh), with the package manager of the system: apt-get (Debian, Ubuntu),
# dnf (Fedora, RHEL), zypper (openSUSE) or pacman (Arch).
#
# Configuration (/etc/default/convert-img.conf, then ~/.convert-img.conf if it exists; the last one wins, the command line has priority):
#   AVIF_DEPTH=8       bits for each color in the AVIF files: 8, 10 or 12
#   BG_METHOD=auto     --remove-background: ai (rembg), color (plain background) or auto
#   BG_MODEL=u2net     model of rembg
#   COLOR=auto         auto, always or never
#   DATE_NAME=no       yes: the names of the new images start with the date of the picture, in lower case
#   ENGINE=auto        order of the programs: imagemagick, graphicsmagick (auto: this order)
#   FORCE=no           yes: replace the images that already exist
#   FORMAT=auto        jpg, png, webp, heic, avif, jxl, tiff, or auto (.heic and RAW to jpg, .gif and .bmp to png, the others keep their format)
#   FROM=auto          types read in a folder: heic, jpg, png, webp, avif, jxl, tiff, gif, bmp, raw, cr3, rw2..., all, or auto
#   JOBS=0             pictures converted at the same time (0: one per processor)
#   LANGUAGE=auto      en, fr or auto
#   MAX_MB=0           largest weight of an image, in MB (0: no limit)
#   OUTPUT_FOLDER=     folder of the images (empty: next to the originals)
#   QUALITY=95         JPEG, WebP, HEIC, AVIF and JPEG XL quality, 1 to 100
#   VERBOSE=no         yes: print each command launched
# ========================================================================================================================

set -uo pipefail

readonly SCRIPT_VERSION="1.14.20270101.094559"
readonly SCRIPT_NAME="convert-img"
SCRIPT_FILE="$SCRIPT_NAME.sh"
SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
readonly SCRIPT_FILE SCRIPT_DIR
readonly CHANGELOG_FILE="$SCRIPT_DIR/CHANGELOG.md"

# Default values (the configuration files, then the command line, replace them).
AVIF_DEPTH="8"
BG_METHOD="auto"
BG_MODEL="u2net"
DATE_NAME=0
ENGINE="auto"
FORCE=0
FORMAT="auto"
FROM="auto"
JOBS=0
MAX_MB=0
OUTPUT_FOLDER=""
QUALITY=95
VERBOSE=0

UI_LANGUAGE="fr"
DRY_RUN=0
RENAME=0
RESIZE=""
SUFFIX=""                # --suffix: text before the extension, instead of the size
COMBINE=""               # --combine: name of the image made of four others
REMOVE_BG=0
REMBG=""                 # path of rembg; empty: not there
EFFECT="none"            # --effect: none, frame, shadow or 3d (frame and shadow)
IM_ARGS=()               # options of ImageMagick given on the command line, in their order
IM_SIZE=""               # size asked by them (-resize, then -extent), for the name
EVERY_TYPE=0             # 1: --resize, --max-mb, --date-name or --rename on the command line; FROM=auto then reads every type
ONLY_TARGET=""           # name of the image given on the command line (SOURCE TARGET)
readonly SIZE_IN_NAME='[.]([0-9]+x[0-9]*|x[0-9]+|[0-9]+%|[0-9]+p|[0-9.]+mb)[.][^.]+$'       # image made by --resize or --max-mb
readonly RAW_TYPES="arw cr2 cr3 crw dng nef nrw orf pef raf rw2 srw"      # Sony, Canon, Adobe, Nikon, Olympus, Pentax, Fujifilm, Panasonic (Lumix), Samsung
IM=""                    # ImageMagick command: magick (7) or convert (6); empty: not there
ENGINE_LIST=()           # programs to try, in this order: im, gm (only the ones that are there)
TILE_WIDTH=0; TILE_HEIGHT=0; MARGIN=0; FRAME=0; BACKGROUND="white"; WHOLE=""      # --combine: see combine_load
WORK=""                  # temporary folder of --combine
RESULTS=""               # temporary file: one word per picture (ok, skipped, error, planned)

# Common option --color WHEN (apps/_color.sh): COLOR_ON=1 when the colors are written (--color, NO_COLOR, COLOR, then the terminal).
COLOR_ON=0
if [[ -r "$SCRIPT_DIR/apps/_color.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_color.sh"
    color_decide convert-img "$@"
elif [[ -t 1 && -z "${NO_COLOR:-}" ]]; then COLOR_ON=1; fi
if (( COLOR_ON )); then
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
# Options of ImageMagick accepted. Left out: the ones that read or write other files (-write, -draw, -annotate, -composite...).
IM_WITH_VALUE=(-background -blur -border -bordercolor -brightness-contrast -colors -colorspace -crop -density -depth -extent -filter -frame -fuzz -gamma
    -gravity -interlace -level -mattecolor -modulate -quality -raise -resize -rotate -sharpen -shave -splice -thumbnail -transparent -type -unsharp)
IM_ALONE=(-auto-level -auto-orient -despeckle -enhance -equalize -flip -flop -monochrome -negate -normalize -strip -transpose -transverse -trim)
# The ones that GraphicsMagick does not have.
IM_ONLY=(-auto-level -brightness-contrast -splice -transpose -transverse)

show_help() {
    opt() { printf '  %s%-24s%s %s\n' "$C_CYAN" "$1" "$C_RESET" "$2"; }
    printf '%s\n' "$(t "Usage : convert-img.sh [OPTION]... [CHEMIN]..." "Usage: convert-img.sh [OPTION]... [PATH]...")"
    printf '%s\n' "$(t "        convert-img.sh --combine NOUVELLE_IMAGE [OPTION]... HAUT_GAUCHE HAUT_DROITE BAS_GAUCHE BAS_DROITE" \
        "       convert-img.sh --combine NEW_IMAGE [OPTION]... TOP_LEFT TOP_RIGHT BOTTOM_LEFT BOTTOM_RIGHT")"
    printf '%s\n' "$(t "Convertit des images .heic, .jpg, .png, .webp, .avif, .jxl, .tiff, .gif, .bmp et RAW (.cr3, .rw2...) en JPEG, PNG, WebP, HEIC, AVIF, JPEG XL ou TIFF, les redimensionne ou les renomme selon leur date." \
        "Converts .heic, .jpg, .png, .webp, .avif, .jxl, .tiff, .gif, .bmp and RAW (.cr3, .rw2...) images to JPEG, PNG, WebP, HEIC, AVIF, JPEG XL or TIFF, changes their size or renames them after their date.")"
    printf '%s\n' "$(t "Les originaux ne sont jamais modifiés (--rename change seulement leur nom)." "The originals are never changed (--rename changes their name only).")"
    printf '%s\n' "$(t "CHEMIN : dossier (avec ses sous-dossiers) ou image ; défaut : le dossier courant. Aussi : IMAGE NOUVELLE_IMAGE." \
        "PATH: folder (with its sub-folders) or image; default: the current folder. Also: IMAGE NEW_IMAGE.")"
    echo
    printf '%s\n' "$(t "Options (par ordre alphabétique) :" "Options (sorted alphabetically):")"
    opt "--avif-depth BITS" "$(t "bits par couleur des fichiers AVIF : 8 (lu partout), 10 (dégradés plus fins, HDR) ou 12 (archivage) ; utile si la source a plus de 8 bits : RAW, PNG ou TIFF de 16 bits (actuel : $AVIF_DEPTH ; clé AVIF_DEPTH)" \
        "bits for each color in the AVIF files: 8 (read everywhere), 10 (finer gradients, HDR) or 12 (archives); useful when the source has more than 8 bits: RAW, 16-bit PNG or TIFF (current: $AVIF_DEPTH; key AVIF_DEPTH)")"
    opt "--bg-method METHOD" "$(t "avec --remove-background : ai (rembg, pour une vraie photo), color (fond de couleur unie) ou auto = color si le fond est uni, sinon ai (actuel : $BG_METHOD ; clé BG_METHOD)" \
        "with --remove-background: ai (rembg, for a real photo), color (plain background) or auto = color when the background is plain, otherwise ai (current: $BG_METHOD; key BG_METHOD)")"
    opt "--bg-model MODEL" "$(t "modèle de rembg : u2net, u2netp (léger), u2net_human_seg (personnes), isnet-general-use, birefnet-general (lent, plus précis)... (actuel : $BG_MODEL ; clé BG_MODEL)" \
        "model of rembg: u2net, u2netp (light), u2net_human_seg (people), isnet-general-use, birefnet-general (slow, more precise)... (current: $BG_MODEL; key BG_MODEL)")"
    opt "--changelog" "$(t "affiche le journal des modifications de ce programme" "show the change log of this program")"
    opt "--color WHEN" "$(t "couleurs : auto = sur un terminal seulement (défaut) ; always = aussi dans un tube ou un fichier (--color always | less -R) ; never = aucune (clé COLOR)" \
        "colors: auto = on a terminal only (default); always = also in a pipe or a file (--color always | less -R); never = none (key COLOR)")"
    opt "--combine NEW_IMAGE" "$(t "réunit QUATRE images en une seule : haut-gauche, haut-droite, bas-gauche, bas-droite (voir --effect et --resize)" \
        "puts FOUR images in a single one: top left, top right, bottom left, bottom right (see --effect and --resize)")"
    opt "-c, --config FILE" "$(t "ce fichier de configuration SEUL (défaut : /etc/default/convert-img.conf, puis ~/.convert-img.conf)" \
        "this configuration file ONLY (default: /etc/default/convert-img.conf, then ~/.convert-img.conf)")"
    opt "--config-merge" "$(t "réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut en gardant ses valeurs, puis quitte" \
        "rewrite the configuration file from the NEW default configuration, keeping its values, then exit")"
    opt "--date-name" "$(t "nouvelles images nommées d'après la date de la photo, en minuscules : IMG_2111.JPG -> 20260602_192728.img_2111.jpg (clé DATE_NAME)" \
        "new images named after the date of the picture, in lower case: IMG_2111.JPG -> 20260602_192728.img_2111.jpg (key DATE_NAME)")"
    opt "--dry-run" "$(t "montre ce qui serait converti, n'écrit rien" "show what would be converted, write nothing")"
    opt "--effect EFFECT" "$(t "avec --combine, autour de chaque image : 3d (cadre en relief et ombre), frame (cadre), shadow (ombre) ou none (défaut)" \
        "with --combine, around each image: 3d (raised frame and shadow), frame, shadow or none (default)")"
    opt "--engine ORDER" "$(t "programme de conversion : imagemagick, graphicsmagick, ou les deux dans l'ordre d'essai (graphicsmagick,imagemagick) ; auto = imagemagick, puis graphicsmagick s'il échoue (actuel : $ENGINE ; clé ENGINE)" \
        "conversion program: imagemagick, graphicsmagick, or both in the order to try (graphicsmagick,imagemagick); auto = imagemagick, then graphicsmagick when it fails (current: $ENGINE; key ENGINE)")"
    opt "--force" "$(t "remplace les images déjà présentes (clé FORCE)" "replace the images that already exist (key FORCE)")"
    opt "--format FORMAT" "$(t "jpg, png, webp, heic, avif, jxl, tiff ou auto = .heic et RAW en jpg, .gif et .bmp en png, les autres gardent leur format (actuel : $FORMAT ; clé FORMAT)" \
        "jpg, png, webp, heic, avif, jxl, tiff or auto = .heic and RAW to jpg, .gif and .bmp to png, the others keep their format (current: $FORMAT; key FORMAT)")"
    opt "--from TYPES" "$(t "types lus dans un dossier : heic, jpg, png, webp, avif, jxl, tiff, gif, bmp, raw (ou un seul : cr3, rw2, cr2, nef, arw, dng...), séparés par des virgules, ou all ; auto = heic et raw, ou tous avec --date-name, --max-mb, --rename et --resize (actuel : $FROM ; clé FROM)" \
        "types read in a folder: heic, jpg, png, webp, avif, jxl, tiff, gif, bmp, raw (or a single one: cr3, rw2, cr2, nef, arw, dng...), separated by commas, or all; auto = heic and raw, or every type with --date-name, --max-mb, --rename and --resize (current: $FROM; key FROM)")"
    opt "-h, --help" "$(t "affiche cette aide et quitte" "show this help and exit")"
    opt "--jobs N" "$(t "photos converties en même temps, 0 = une par processeur (actuel : $JOBS ; clé JOBS)" \
        "pictures converted at the same time, 0 = one per processor (current: $JOBS; key JOBS)")"
    opt "--lang LANG" "$(t "langue des messages : fr ou en (clé LANGUAGE)" "language of the messages: fr or en (key LANGUAGE)")"
    opt "--max-mb N" "$(t "poids maximal de chaque image en Mo, ex. 100 ou 0.5 : une autre image est créée, photo.100mb.jpg, de qualité puis de taille réduites ; 0 = sans limite (actuel : $MAX_MB ; clé MAX_MB)" \
        "largest weight of each image in MB, e.g. 100 or 0.5: another image is made, photo.100mb.jpg, with a lower quality, then a smaller size; 0 = no limit (current: $MAX_MB; key MAX_MB)")"
    opt "--menu" "$(t "menu interactif des opérations courantes (terminal requis)" "interactive menu of the common operations (terminal required)")"
    opt "--output-dir FOLDER" "$(t "écrit les images dans ce dossier, avec les mêmes sous-dossiers (clé OUTPUT_FOLDER ; défaut : à côté des originaux)" \
        "write the images in this folder, with the same sub-folders (key OUTPUT_FOLDER; default: next to the originals)")"
    opt "--quality N" "$(t "qualité du JPEG, du WebP, du HEIC, de l'AVIF et du JPEG XL, de 1 à 100 (actuelle : $QUALITY ; clé QUALITY)" "JPEG, WebP, HEIC, AVIF and JPEG XL quality, 1 to 100 (current: $QUALITY; key QUALITY)")"
    opt "--remove-background" "$(t "enlève le fond : photo.nobg.png, transparent ; en jpg, fond blanc ou celui de -background (voir --bg-method)" \
        "removes the background: photo.nobg.png, transparent; in jpg, white background or the one of -background (see --bg-method)")"
    opt "--rename" "$(t "renomme les ORIGINAUX qui ne commencent pas par une date, sans les convertir : IMG_2111.JPG devient 20260602_192728.img_2111.jpg" \
        "renames the ORIGINALS that do not start with a date, without any conversion: IMG_2111.JPG becomes 20260602_192728.img_2111.jpg")"
    opt "--report-err" "$(t "rapport d'erreurs à copier-coller à la fin" "error report to copy and paste at the end")"
    opt "--resize SIZE" "$(t "1200x (largeur) ou x627 (hauteur) gardent les proportions ; 1200x627 donne exactement cette taille, proportions changées ; 50% ; ajouté au nom : photo.1200x.png" \
        "1200x (width) or x627 (height) keep the proportions; 1200x627 gives exactly this size, proportions changed; 50%; added to the name: photo.1200x.png")"
    opt "--suffix TEXT" "$(t "texte mis avant l'extension, à la place de la taille : --suffix 2160p donne photo.2160p.webp" \
        "text put before the extension, instead of the size: --suffix 2160p gives photo.2160p.webp")"
    opt "--theme N" "$(t "thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (clé THEME)" \
        "color theme: 0 terminal colors (default), 1 dark background, 2 light background, 3 dark background high contrast, 4 light background high contrast (key THEME)")"
    opt "-v, --verbose" "$(t "affiche chaque commande de conversion lancée (clé VERBOSE)" "show each conversion command run (key VERBOSE)")"
    opt "--version" "$(t "affiche la version et quitte" "show the version and exit")"
    echo
    printf '%s\n' "$(t "Options d'ImageMagick et de GraphicsMagick, avec UN tiret et leur sens d'origine, dans l'ordre donné :" \
        "Options of ImageMagick and GraphicsMagick, with ONE dash and their original meaning, in the order given:")"
    printf '%s\n' "${IM_WITH_VALUE[*]} ${IM_ALONE[*]}" | fold -s -w 110 | sed 's/^/  /'
    printf '%s\n' "$(t "  Exemple : convert-img.sh photo.jpg -resize 3840x2160^ -gravity center -extent 3840x2160 -quality 91 photo.2160p.webp" \
        "  Example: convert-img.sh photo.jpg -resize 3840x2160^ -gravity center -extent 3840x2160 -quality 91 photo.2160p.webp")"
    printf '%s\n' "$(t "  -resize 1200x627 garde les proportions (sens d'ImageMagick) ; --resize 1200x627 donne exactement cette taille." \
        "  -resize 1200x627 keeps the proportions (meaning of ImageMagick); --resize 1200x627 gives exactly this size.")"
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
    printf '  ENGINE=%s, FORMAT=%s, FROM=%s, QUALITY=%s, JOBS=%s, FORCE=%s, DATE_NAME=%s, MAX_MB=%s, OUTPUT_FOLDER=%s\n' "$ENGINE" "$FORMAT" "$FROM" "$QUALITY" "$JOBS" \
        "$( (( FORCE )) && echo yes || echo no)" "$( (( DATE_NAME )) && echo yes || echo no)" "$MAX_MB" "${OUTPUT_FOLDER:-$(t "(à côté des originaux)" "(next to the originals)")}"
    if (( ${#CFG_PROBLEMES[@]} > 0 )); then
        for key in "${CFG_PROBLEMES[@]}"; do echo "  [ATTN] $(t "valeur ignorée : " "value ignored: ")$key" >&2; done
    fi
    return 0
}

# ------------------------------------------------------------------------------------------------------------------------
# Software
# ------------------------------------------------------------------------------------------------------------------------

if [[ -r "$SCRIPT_DIR/apps/_requis.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_requis.sh"
else
    requis_verifier() { return 0; }
    requis_gestionnaire() { return 0; }
    requis_commande() { return 0; }
fi

# install_hint PACKAGE NAME: the command that installs a Debian package on this system; package manager not known: the name of the software.
install_hint() {
    local command
    command="$(requis_commande "$1")"
    if [[ -n "$command" ]]; then echo "sudo $command"; else t "installer $2 avec les outils de la distribution" "install $2 with the tools of the distribution"; fi
}

# hevc_hint: how to get the HEVC decoder. Fedora and openSUSE do not ship it (patents): it comes from another repository, which the user
# chooses to add; this program never does it.
hevc_hint() {
    case "$(requis_gestionnaire)" in
        dnf) t "activer le dépôt RPM Fusion Free (https://rpmfusion.org/Configuration), puis : sudo dnf install libheif-freeworld" \
                "enable the RPM Fusion Free repository (https://rpmfusion.org/Configuration), then: sudo dnf install libheif-freeworld" ;;
        zypper) t "sudo zypper install libheif-ffmpeg, avec les bibliothèques FFmpeg d'un dépôt qui a HEVC (VideoLAN ou Packman)" \
                "sudo zypper install libheif-ffmpeg, with the FFmpeg libraries of a repository that has HEVC (VideoLAN or Packman)" ;;
        *) install_hint libheif-plugin-libde265 "libde265" ;;
    esac
}

# policy_file: the limits of ImageMagick on this system (version 7, then 6).
policy_file() {
    local file
    for file in /etc/ImageMagick-7/policy.xml /etc/ImageMagick-6/policy.xml; do
        if [[ -e "$file" ]]; then echo "$file"; return 0; fi
    done
    echo "policy.xml"
}

# formats_missing: true (0) when ImageMagick 7 is there without the packages that read HEIC, JPEG or WebP (separate on Fedora and on Arch).
formats_missing() {
    local formats name
    case "$(requis_gestionnaire)" in dnf|pacman) ;; *) return 1 ;; esac
    formats="$(magick -list format 2>/dev/null)"
    [[ -n "$formats" ]] || return 1
    for name in HEIC JPEG WEBP; do
        if ! grep -qE "^ *$name\*? .* r" <<< "$formats"; then return 0; fi
    done
    return 1
}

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

# hevc_encoder_package: true (0) when the HEVC encoder of libheif is a separate package of this system (Ubuntu 24.04, Debian 13) and is not there.
hevc_encoder_package() {
    local lib folder
    [[ "$(requis_gestionnaire)" == apt-get ]] || return 1
    lib="$(PATH="$PATH:/usr/sbin:/sbin" ldconfig -p 2>/dev/null | awk '/libheif\.so\.1 /{print $NF; exit}')"
    folder="$(dirname "${lib:-/usr/lib/x}")/libheif"
    if compgen -G "$folder/plugins/*x265*" >/dev/null || compgen -G "$folder/*x265*" >/dev/null; then return 1; fi
    apt-cache show libheif-plugin-x265 >/dev/null 2>&1
}

# heic_hint: how to write HEIC files: the program heif-enc, and an HEVC encoder.
heic_hint() {
    local text=""
    if ! command -v heif-enc >/dev/null 2>&1; then text="$(install_hint libheif-examples heif-enc)"; fi
    if hevc_encoder_package; then text+="${text:+ ; }$(install_hint libheif-plugin-x265 x265)"
    elif [[ "$(requis_gestionnaire)" =~ ^(dnf|zypper)$ ]]; then text+="${text:+ ; }$(hevc_hint)"
    fi
    echo "${text:-heif-enc --list-encoders}"
}

# heic_wanted: true (0) when this run writes HEIC files.
heic_wanted() { [[ "$FORMAT" == heic || "$(extension_kind "$ONLY_TARGET")" == heic ]] && (( ! RENAME )); }

# avif_wanted: true (0) when this run writes AVIF files.
avif_wanted() { [[ "$FORMAT" == avif || "$(extension_kind "$ONLY_TARGET")" == avif ]] && (( ! RENAME )); }

# jxl_wanted: true (0) when this run writes JPEG XL files.
jxl_wanted() { [[ "$FORMAT" == jxl || "$(extension_kind "$ONLY_TARGET")" == jxl ]] && (( ! RENAME )); }

# jxl_named: true (0) when JPEG XL files are asked for by name, to be read: --from jxl, or a path in .jxl.
jxl_named() {
    local path
    if (( RENAME )); then return 1; fi
    if [[ ",$FROM," == *,jxl,* ]]; then return 0; fi
    for path in "${PATHS[@]}"; do if [[ "$(extension_kind "$path")" == jxl ]]; then return 0; fi; done
    return 1
}

# choose_engines: ENGINE_LIST, from ENGINE and from what is installed.
choose_engines() {
    local name option order="$ENGINE"
    if [[ "$order" == auto ]]; then order="imagemagick,graphicsmagick"; fi
    for name in ${order//,/ }; do
        if [[ "$name" == imagemagick && -n "$IM" ]]; then ENGINE_LIST+=(im)
        elif [[ "$name" == graphicsmagick ]] && command -v gm >/dev/null 2>&1; then
            for option in ${IM_ARGS[@]+"${IM_ARGS[@]}"}; do
                if [[ " ${IM_ONLY[*]} " == *" $option "* ]]; then
                    if [[ "$ENGINE" == graphicsmagick ]]; then stop "$(t "GraphicsMagick n'a pas l'option $option" "GraphicsMagick does not have the option $option")"; fi
                    continue 2
                fi
            done
            ENGINE_LIST+=(gm)
        fi
    done
    if (( ${#ENGINE_LIST[@]} == 0 )); then
        if [[ "$ENGINE" == graphicsmagick ]]; then stop "$(t "GraphicsMagick est absent : $(install_hint graphicsmagick GraphicsMagick)" "GraphicsMagick is missing: $(install_hint graphicsmagick GraphicsMagick)")"; fi
        stop "$(t "ImageMagick est absent : $(install_hint imagemagick ImageMagick)" "ImageMagick is missing: $(install_hint imagemagick ImageMagick)")"
    fi
}

# check_software: one question installs what is missing (root, terminal); otherwise one line with the command (apps/_requis.sh).
# "libheif-hevc-decoder" and "imagemagick-formats" are not commands: never found in the PATH, so their package is asked for.
check_software() {
    local -a needs=()
    if command -v magick >/dev/null 2>&1; then                                # ImageMagick 7; "convert": ImageMagick 6
        if formats_missing; then needs+=("imagemagick-formats:imagemagick:formats HEIC, JPEG et WebP|HEIC, JPEG and WebP formats"); fi
    elif ! command -v convert >/dev/null 2>&1; then
        needs+=("magick:imagemagick:conversion des images|conversion of the images")
    fi
    if hevc_decoder_missing || { (( ${#needs[@]} )) && apt-cache show libheif-plugin-libde265 >/dev/null 2>&1; }; then       # or: nothing installed yet
        needs+=("libheif-hevc-decoder:libheif-plugin-libde265:lecture des photos d'iPhone|reading of the iPhone pictures")
    fi
    if heic_wanted; then
        needs+=("heif-enc:libheif-examples:écriture des fichiers HEIC|writing of the HEIC files")
        if hevc_encoder_package; then needs+=("libheif-hevc-encoder:libheif-plugin-x265:écriture des fichiers HEIC|writing of the HEIC files"); fi
    fi
    if avif_wanted && ! command -v heif-enc >/dev/null 2>&1; then needs+=("avifenc:libavif-bin:écriture des fichiers AVIF|writing of the AVIF files"); fi
    if jxl_wanted; then needs+=("cjxl:libjxl-tools:écriture des fichiers JPEG XL|writing of the JPEG XL files")
    elif jxl_named; then needs+=("djxl:libjxl-tools:lecture des fichiers JPEG XL|reading of the JPEG XL files"); fi
    requis_verifier "$SCRIPT_FILE" "gm:graphicsmagick:très grandes images|very large images" \
        "python3:python3:dates des photos|dates of the pictures" ${needs[@]+"${needs[@]}"}
    if command -v magick >/dev/null 2>&1; then IM="magick"
    elif command -v convert >/dev/null 2>&1; then IM="convert"
    fi
    choose_engines
    if heic_wanted && ! command -v heif-enc >/dev/null 2>&1; then
        stop "$(t "heif-enc est absent, il écrit les fichiers HEIC : $(heic_hint)" "heif-enc is missing, it writes the HEIC files: $(heic_hint)")"
    fi
    if avif_wanted && ! command -v avifenc >/dev/null 2>&1 && ! command -v heif-enc >/dev/null 2>&1; then
        stop "$(t "avifenc est absent, il écrit les fichiers AVIF : $(install_hint libavif-bin avifenc)" "avifenc is missing, it writes the AVIF files: $(install_hint libavif-bin avifenc)")"
    fi
    if jxl_wanted && ! command -v cjxl >/dev/null 2>&1; then
        stop "$(t "cjxl est absent, il écrit les fichiers JPEG XL : $(install_hint libjxl-tools cjxl)" "cjxl is missing, it writes the JPEG XL files: $(install_hint libjxl-tools cjxl)")"
    fi
    # The two checks below are about ImageMagick alone; GraphicsMagick tells by itself what it cannot do.
    if [[ "${ENGINE_LIST[*]}" != im ]]; then return 0; fi
    local formats
    formats="$("$IM" -list format 2>/dev/null)"
    if ! grep -qE '^ *HEIC\*? .* r' <<< "$formats"; then
        echo "[ATTN] $(t "cette version d'ImageMagick ne lit pas les fichiers HEIC : $(install_hint imagemagick ImageMagick)" "this version of ImageMagick cannot read HEIC files: $(install_hint imagemagick ImageMagick)")" >&2
    fi
    if [[ "$FORMAT" == webp || "$ONLY_TARGET$COMBINE" == *.webp ]] && ! grep -qE '^ *WEBP\*? .* rw' <<< "$formats"; then
        stop "$(t "cette version d'ImageMagick n'écrit pas le format WebP." "this version of ImageMagick cannot write WebP files.")"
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

# image_kind FILE: heic, jpg, png, webp, avif, jxl, tiff, gif, bmp or raw, from the content (some ".heic" files are JPEG files with the wrong extension), otherwise from the extension.
image_kind() {
    local hex
    hex="$(head -c 12 -- "$1" 2>/dev/null | od -An -v -tx1 | tr -d ' \n')"
    case "$hex" in
        ffd8ff*) echo jpg ;;
        89504e47*) echo png ;;
        52494646????????57454250) echo webp ;;
        ????????6674797063727820*) echo raw ;;                 # Canon .cr3: same container as HEIC, brand "crx "
        ????????6674797061766966*|????????6674797061766973*) echo avif ;;      # brands "avif" and "avis"
        ????????66747970*) if [[ "$(extension_kind "$1")" == avif ]]; then echo avif; else echo heic; fi ;;      # brand "mif1": both
        ff0a*|0000000c4a584c20*) echo jxl ;;                   # without and with a container
        474946383[79]61*) echo gif ;;
        49492a00*|4d4d002a*) if [[ "$(extension_kind "$1")" == raw ]]; then echo raw; else echo tiff; fi ;;      # .cr2, .nef, .arw, .dng... are TIFF files too
        *) extension_kind "$1" ;;
    esac
}

# extension_kind NAME: heic, jpg, png, webp, avif, jxl, tiff, gif, bmp or raw; nothing for any other extension.
extension_kind() {
    case "${1,,}" in
        *.heic) echo heic ;;
        *.jpg|*.jpeg) echo jpg ;;
        *.png) echo png ;;
        *.webp) echo webp ;;
        *.avif) echo avif ;;
        *.jxl) echo jxl ;;
        *.tif|*.tiff) echo tiff ;;
        *.gif) echo gif ;;
        *.bmp) echo bmp ;;
        *.*) local extension="${1##*.}"; if [[ " $RAW_TYPES " == *" ${extension,,} "* ]]; then echo raw; fi ;;
    esac
}

# coder KIND: name of the format for ImageMagick.
coder() { case "$1" in jpg) echo jpeg ;; raw) echo dng ;; *) echo "$1" ;; esac; }          # dng: LibRaw, for every RAW type

# from_stdin KIND: the picture read from the standard input; the first one only, of an animated GIF or of a TIFF of several pages.
from_stdin() { case "$1" in gif|tiff) echo "$1:-[0]" ;; *) echo "$(coder "$1"):-" ;; esac; }

# raw_exif FILE: the useful EXIF data of a RAW file (camera, lens, settings, dates, GPS position), in a JPEG image of one pixel: "-profile" takes
# them from it. ImageMagick itself keeps none of them. Not copied: the orientation (the picture is turned), the previews and the private notes of the manufacturer. Nothing found: no output.
raw_exif() {
    python3 -I - "$1" 2>/dev/null <<'PY'
import base64
import re
import struct
import sys

PIXEL = base64.b64decode(
    "/9sAQwAQCwwODAoQDg0OEhEQExgoGhgWFhgxIyUdKDozPTw5Mzg3QEhcTkBEV0U3OFBtUVdfYmdoZz5NcXlwZHhcZWdj/8AACwgAAQABAQERAP/EABQAAQAA"
    "AAAAAAAAAAAAAAAAAAf/xAAUEAEAAAAAAAAAAAAAAAAAAAAA/9oACAEBAAA/AEB//9k=")
SIZES = {1: 1, 2: 1, 3: 2, 4: 4, 5: 8, 6: 1, 7: 1, 8: 2, 9: 4, 10: 8, 11: 4, 12: 8}
MAIN = {0x010F, 0x0110, 0x0132, 0x013B, 0x8298}                     # maker, model, date, artist, copyright
DETAIL = {0x829A, 0x829D, 0x8822, 0x8827, 0x8830, 0x8831, 0x8832, 0x9000, 0x9003, 0x9004, 0x9010, 0x9011, 0x9012, 0x9201, 0x9202, 0x9203, 0x9204, 0x9205, 0x9206,
          0x9207, 0x9208, 0x9209, 0x920A, 0x9290, 0x9291, 0x9292, 0xA402, 0xA403, 0xA404, 0xA405, 0xA406, 0xA431, 0xA432, 0xA433, 0xA434, 0xA435}
with open(sys.argv[1], "rb") as f:
    data = f.read()


def directory(at, offset, order):
    """{tag: (type, number of values, bytes)} of a directory; at: start of its TIFF block."""
    tags = {}
    if offset <= 0 or at + offset + 2 > len(data):
        return tags
    for i in range(min(struct.unpack_from(order + "H", data, at + offset)[0], 400)):
        entry = at + offset + 2 + 12 * i
        if entry + 12 > len(data):
            break
        tag, kind, count = struct.unpack_from(order + "HHI", data, entry)
        length = SIZES.get(kind, 0) * count
        start = entry + 8 if length <= 4 else at + struct.unpack_from(order + "I", data, entry + 8)[0]
        if 0 < length <= 4096 and start + length <= len(data):
            tags[tag] = (kind, count, data[start:start + length])
    return tags


def number(entry, order):
    return struct.unpack(order + "I", entry[2])[0] if entry and len(entry[2]) == 4 else 0


def first(at, order):
    return directory(at, struct.unpack_from(order + "I", data, at + 4)[0], order)


main, detail, gps, order = {}, {}, {}, "<"
if data[4:12] == b"ftypcrx ":                                       # Canon .cr3: one TIFF block for each group
    for name in (b"CMT1", b"CMT2", b"CMT4"):
        found = re.search(name + rb"(?=II\*\0|MM\0\*)", data)
        if found:
            order = "<" if data[found.end():found.end() + 2] == b"II" else ">"
            tags = first(found.end(), order)
            if name == b"CMT1":
                main = tags
            elif name == b"CMT2":
                detail = tags
            else:
                gps = tags
else:                                                               # TIFF, or nearly (.rw2: "IIU", .orf: "IIRO"); .raf: the block of its preview; .jxl
    at = 0
    if data[:2] not in (b"II", b"MM"):
        found = re.search(rb"Exif\0\0(?:\0\0)?(?=II\*\0|MM\0\*)", data)
        if not found:
            sys.exit(0)
        at = found.end()
    order = "<" if data[at:at + 2] == b"II" else ">"
    main = first(at, order)
    detail = directory(at, number(main.get(0x8769), order), order)
    gps = directory(at, number(main.get(0x8825), order), order)

main = {k: v for k, v in main.items() if k in MAIN}
detail = {k: v for k, v in detail.items() if k in DETAIL}
gps = {k: v for k, v in gps.items() if k <= 0x1F}
if not main and not detail:
    sys.exit(0)


def write(tags, base):
    """A directory placed at `base`, followed by its long values."""
    body, extra, position = b"", b"", base + 2 + 12 * len(tags) + 4
    for tag in sorted(tags):
        kind, count, value = tags[tag]
        body += struct.pack(order + "HHI", tag, kind, count)
        if len(value) <= 4:
            body += value.ljust(4, b"\0")
        else:
            body += struct.pack(order + "I", position + len(extra))
            extra += value + b"\0" * (len(value) % 2)
    return struct.pack(order + "H", len(tags)) + body + struct.pack(order + "I", 0) + extra


main[0x0112] = (3, 1, struct.pack(order + "H", 1))
pointers = [(0x8769, detail)] + ([(0x8825, gps)] if len(gps) > 1 else [])
for tag, _tags in pointers:
    main[tag] = (4, 1, b"\0" * 4)
position, blocks = 8 + len(write(main, 8)), b""
for tag, tags in pointers:
    main[tag] = (4, 1, struct.pack(order + "I", position + len(blocks)))
    blocks += write(tags, position + len(blocks))
block = b"Exif\0\0" + (b"II*\0" if order == "<" else b"MM\0*") + struct.pack(order + "I", 8) + write(main, 8) + blocks
if len(block) < 65000:
    sys.stdout.buffer.write(b"\xff\xd8\xff\xe1" + struct.pack(">H", len(block) + 2) + block + PIXEL)
PY
}

# exif_dates FILE: the EXIF dates of an image (shot, digitized, changed), read in the file itself: for HEIC, PNG and WebP, ImageMagick
# would have to decode the whole picture (with the HEVC decoder for HEIC).
exif_dates() {
    python3 -I - "$1" 2>/dev/null <<'PY'
import re
import struct
import sys

with open(sys.argv[1], "rb") as f:
    data = f.read()
# "Exif" (JPEG, HEIC, some WebP), the eXIf block of PNG, the EXIF block of WebP (its length is between the name and the data); a HEIC made
# from a PNG has only a zero length before the data
found = re.search(rb"(?:Exif\0\0|eXIf|EXIF.{4})(?=MM\0\*|II\*\0)", data, re.DOTALL)
if not found and data[:4] in (b"II*\0", b"MM\0*"):             # a TIFF file is itself a block of this kind
    found = re.match(b"", data)
if not found and data[4:8] in (b"ftyp", b"JXL "):
    found = re.search(rb"\0{4}(?=MM\0\*|II\*\0)", data)
if not found:
    sys.exit(0)
at = found.end()
order = ">" if data[at:at + 2] == b"MM" else "<"


def directory(offset):
    """Tags of an EXIF directory: {tag: (number of values, position of the entry's value)}."""
    count = struct.unpack_from(order + "H", data, at + offset)[0]
    entries = (at + offset + 2 + 12 * i for i in range(count))
    return {struct.unpack_from(order + "H", data, e)[0]: (struct.unpack_from(order + "I", data, e + 4)[0], struct.unpack_from(order + "I", data, e + 8)[0])
            for e in entries}


first = directory(struct.unpack_from(order + "I", data, at + 4)[0])
detail = directory(first[0x8769][1]) if 0x8769 in first else {}
for tags, tag in ((detail, 0x9003), (detail, 0x9004), (first, 0x0132)):
    if tag in tags:
        length, position = tags[tag]
        print(data[at + position:at + position + min(length, 20)].split(b"\0")[0].decode("ascii", "replace"))
PY
}

# read_date FILE: PHOTO_DATE=YYYYMMDD_HHMMSS, from the EXIF data (date of the shot first), otherwise from the date of the file (DATE_OF_FILE=1).
read_date() {
    local line
    PHOTO_DATE=""; DATE_OF_FILE=0
    while IFS= read -r line; do
        if [[ "$line" =~ ^((19|20)[0-9]{2}):(0[1-9]|1[0-2]):(0[1-9]|[12][0-9]|3[01])\ ([0-2][0-9]):([0-5][0-9]):([0-5][0-9]) ]]; then
            PHOTO_DATE="${BASH_REMATCH[1]}${BASH_REMATCH[3]}${BASH_REMATCH[4]}_${BASH_REMATCH[5]}${BASH_REMATCH[6]}${BASH_REMATCH[7]}"
            return 0
        fi
    done < <(if [[ "$(image_kind "$1")" == raw ]]; then exif_dates <(raw_exif "$1"); else exif_dates "$1"; fi)
    DATE_OF_FILE=1
    PHOTO_DATE="$(date -r "$1" +%Y%m%d_%H%M%S)"
}

# starts_with_date NAME: 20260602..., 2026-06-02..., 2026_06_02...
starts_with_date() { [[ "$1" =~ ^(19|20)[0-9]{2}[-_.]?(0[1-9]|1[0-2])[-_.]?(0[1-9]|[12][0-9]|3[01])([^0-9]|$|[0-9]{6}) ]]; }

# background_color: the value of the last -background given on the command line, otherwise white.
background_color() {
    local i color="white"
    for (( i = 0; i + 1 < ${#IM_ARGS[@]}; i++ )); do
        if [[ "${IM_ARGS[i]}" == -background ]]; then color="${IM_ARGS[i+1]}"; fi
    done
    echo "$color"
}

# engine_command ENGINE KIND FORMAT QUALITY SCALE: ENGINE_CMD, the command of ImageMagick (im) or of GraphicsMagick (gm).
# Standard input and output: no program interprets the name of a file ("%", "[", "*", ":").
engine_command() {
    local engine="$1" kind="$2" format="$3" quality="$4" scale="$5"
    if [[ "$engine" == gm ]]; then ENGINE_CMD=(gm convert "$(from_stdin "$kind")"); else ENGINE_CMD=("$IM" "$(from_stdin "$kind")"); fi
    # The decoder of HEIC and AVIF has already turned the picture: its EXIF orientation is reset, so that nothing turns it a second time.
    if [[ "$kind" =~ ^(heic|avif)$ ]]; then ENGINE_CMD+=(-orient TopLeft); else ENGINE_CMD+=(-auto-orient); fi
    if [[ -n "$RESIZE" ]]; then ENGINE_CMD+=(-resize "$(resize_geometry)"); fi
    if (( ${#IM_ARGS[@]} > 0 )); then
        ENGINE_CMD+=("${IM_ARGS[@]}")
        if [[ "$engine" == im ]]; then ENGINE_CMD+=(+repage); fi
    fi
    if (( scale < 100 )); then ENGINE_CMD+=(-resize "$scale%"); fi
    case "$format" in
        jpg)    # JPEG has no transparency
            if [[ "$engine" == im ]]; then ENGINE_CMD+=(-background "$(background_color)" -alpha remove -alpha off -quality "$quality" -sampling-factor 4:4:4 jpeg:-)
            else
                if [[ "$kind" =~ ^(png|webp|miff|avif|tiff|gif|bmp)$ ]]; then ENGINE_CMD+=(-background "$(background_color)" -flatten); fi
                ENGINE_CMD+=(-quality "$quality" -sampling-factor 1x1 jpeg:-)
            fi ;;
        webp) ENGINE_CMD+=(-quality "$quality" webp:-) ;;
        tiff) if [[ " ${IM_ARGS[*]} " != *" -compress "* ]]; then ENGINE_CMD+=(-compress Zip); fi      # no loss
            ENGINE_CMD+=(tiff:-) ;;
        png8) ENGINE_CMD+=(-depth 8 png:-) ;;                  # for heif-enc and avifenc: 16 bits would give a 10-bit file, which few programs read
        png16)                                                 # AVIF of 10 or 12 bits; heif-enc needs the 16 bits even when the source has 8
            if [[ "$engine" == im ]]; then ENGINE_CMD+=(-define png:bit-depth=16); fi
            ENGINE_CMD+=(-depth 16 png:-) ;;
        miff) ENGINE_CMD+=(miff:-) ;;       # between two steps: unlike PNG, ImageMagick 6 reads the EXIF data back from it
        *) ENGINE_CMD+=(png:-) ;;
    esac
}

# run_engines SOURCE OUTPUT KIND FORMAT QUALITY SCALE: tries the programs of ENGINE_LIST until one works. USED_ENGINE: the one that did;
# ENGINE_ERROR: the messages of the ones that failed. Code 1 when none worked.
run_engines() {
    local engine error code
    ENGINE_ERROR=""; USED_ENGINE=""
    for engine in "${ENGINE_LIST[@]}"; do
        engine_command "$engine" "$3" "$4" "$5" "$6"
        if (( VERBOSE )); then printf '+ %s < %q > %q\n' "${ENGINE_CMD[*]}" "$1" "$2" >&2; fi
        error="$("${ENGINE_CMD[@]}" 2>&1 >"$2" <"$1")"; code=$?
        if (( code == 0 )) && [[ -s "$2" ]]; then
            USED_ENGINE="$engine"
            if [[ "$engine" == gm ]]; then exif_upright "$2"; fi
            return 0
        fi
        if (( code > 128 )); then error+=" killed by signal $(( code - 128 ))"; fi
        if (( VERBOSE )); then printf '%s\n' "$error" >&2; fi         # text of the program, in English only
        ENGINE_ERROR+="$error"$'\n'
    done
    return 1
}

# develop SOURCE KIND FOLDER: FOLDER/raw.miff, the picture of a file that ImageMagick does not always read, upright, with its EXIF data. Code 1: ENGINE_ERROR.
# RAW: white balance of the camera, standard brightness; ImageMagick with LibRaw, otherwise dcraw_emu, the program of LibRaw itself. JPEG XL: djxl.
develop() {
    local folder="$3" step
    local -a cmd=() profile=()
    ENGINE_ERROR=""
    raw_exif "$1" > "$folder/exif.jpg"
    if [[ -s "$folder/exif.jpg" ]]; then profile=(-profile "$folder/exif.jpg"); fi
    if [[ "$2" == jxl ]]; then
        command -v djxl >/dev/null 2>&1 || return 1
        develop_step djxl "$1" "$folder/source.png" && [[ -s "$folder/source.png" ]] || return 1
        if [[ -n "$IM" ]]; then cmd=("$IM"); else cmd=(gm convert); fi
        # djxl has already turned the picture.
        develop_step "${cmd[@]}" "$folder/source.png" ${profile[@]+"${profile[@]}"} -orient TopLeft "$folder/raw.miff" && [[ -s "$folder/raw.miff" ]]
        return
    fi
    for step in im emu; do
        if [[ "$step" == im ]]; then
            [[ -n "$IM" ]] || continue
            cmd=("$IM" -define dng:use-camera-wb=true dng:- -auto-orient ${profile[@]+"${profile[@]}"} "$folder/raw.miff")
        else
            command -v dcraw_emu >/dev/null 2>&1 || continue
            ln -sf -- "$(realpath -- "$1")" "$folder/source"               # it writes source.tiff next to it, never next to the original
            develop_step dcraw_emu -w -T -6 "$folder/source" && [[ -s "$folder/source.tiff" ]] || continue
            if [[ -n "$IM" ]]; then cmd=("$IM"); else cmd=(gm convert); fi
            cmd+=("$folder/source.tiff" ${profile[@]+"${profile[@]}"} "$folder/raw.miff")
        fi
        if develop_step "${cmd[@]}" < "$1" && [[ -s "$folder/raw.miff" ]]; then rm -f -- "$folder/source.tiff"; return 0; fi
    done
    return 1
}

# develop_step COMMAND...: one command of develop; its messages are added to ENGINE_ERROR.
develop_step() {
    local error code
    if (( VERBOSE )); then printf '+ %s\n' "$*" >&2; fi
    error="$("$@" 2>&1 >/dev/null)"; code=$?
    if (( VERBOSE )) && [[ -n "$error" ]]; then printf '%s\n' "$error" >&2; fi
    ENGINE_ERROR+="$error"$'\n'
    return "$code"
}

# develop_failure KIND: the reason of a failure of develop, for the user.
develop_failure() {
    if [[ "$1" == jxl ]]; then
        if command -v djxl >/dev/null 2>&1; then t "JPEG XL illisible ou endommagé (détail : --verbose)" "unreadable or damaged JPEG XL file (details: --verbose)"
        else echo jxl >> "$RESULTS"; t "djxl est absent, il lit les fichiers JPEG XL" "djxl is missing, it reads the JPEG XL files"
        fi
        return 0
    fi
    if [[ -z "${ENGINE_ERROR//[[:space:]]/}" || "$ENGINE_ERROR" == *"no decode delegate"* || "$ENGINE_ERROR" == *ufraw* ]]; then
        echo raw >> "$RESULTS"
        t "aucun programme ne lit les fichiers RAW ici" "no program reads the RAW files here"
    elif [[ "$ENGINE_ERROR" =~ (resources\ exhausted|exceeds\ limit|limit\ exceeded|emory\ allocation|nsufficient\ memory) ]]; then engine_failure
    else t "RAW endommagé, ou appareil trop récent pour la version de LibRaw (détail : --verbose)" "damaged RAW file, or camera too recent for the version of LibRaw (details: --verbose)"
    fi
}

# unchanged SCALE: true (0) when the picture itself stays as it is: no new size, no option of ImageMagick.
unchanged() { [[ -z "$RESIZE" && "$1" == 100 ]] && (( ${#IM_ARGS[@]} == 0 )); }

# write_jxl PICTURE OUTPUT KIND QUALITY SCALE: cjxl. A JPEG is packed again without any loss (djxl gives back the same file), from quality 95 up.
write_jxl() {
    local error="" option code=1
    local -a cmd=()
    rm -f -- "$CUT/new.jxl"
    if [[ "$3" == jpg ]] && (( $4 >= 95 )) && unchanged "$5"; then cmd=(cjxl "$1" "$CUT/new.jxl"); LOSSLESS=1
    else
        LOSSLESS=0
        run_engines "$1" "$CUT/new.png" "$3" png "$4" "$5" || return 1
        cmd=(cjxl "$CUT/new.png" "$CUT/new.jxl" -q "$4")
    fi
    for option in --compress_boxes=0 ""; do                                  # EXIF data that other programs can find; unknown to the old versions
        if (( VERBOSE )); then printf '+ %s\n' "${cmd[*]} $option" >&2; fi
        error="$("${cmd[@]}" ${option:+"$option"} 2>&1)"; code=$?
        if (( code == 0 )) && [[ -s "$CUT/new.jxl" ]] && cat -- "$CUT/new.jxl" > "$2"; then return 0; fi
        if (( VERBOSE )); then printf '%s\n' "$error" >&2; fi
    done
    ENGINE_ERROR="jxl encoder: $error"
    return 1
}

# write_image PICTURE OUTPUT KIND FORMAT QUALITY SCALE: run_engines, then another program for HEIC (heif-enc), for AVIF (avifenc, otherwise
# heif-enc) and for JPEG XL (cjxl): ImageMagick often reads these formats only.
write_image() {
    local error code level png="png8"
    local -a cmd=(heif-enc -q "$5")
    if [[ "$4" == jxl ]]; then write_jxl "$1" "$2" "$3" "$5" "$6"; return; fi
    if [[ ! "$4" =~ ^(heic|avif)$ ]]; then run_engines "$@"; return; fi
    if [[ "$4" == avif && "$AVIF_DEPTH" != 8 ]]; then png="png16"; fi
    run_engines "$1" "$CUT/new.png" "$3" "$png" "$5" "$6" || return 1
    if [[ "$4" == avif ]] && command -v avifenc >/dev/null 2>&1; then
        if [[ "$(avifenc --help 2>&1)" == *--qcolor* ]]; then cmd=(avifenc -q "$5" --qalpha "$5")
        else                                                                 # before version 1.0: 0 (no loss) to 63
            level=$(( (100 - $5) * 63 / 100 ))
            cmd=(avifenc --min "$level" --max "$level" --minalpha "$level" --maxalpha "$level")
        fi
        cmd+=(-d "$AVIF_DEPTH" "$CUT/new.png" "$2")
    else
        if [[ "$4" == avif ]]; then cmd+=(-A -b "$AVIF_DEPTH"); fi
        cmd+=(-o "$2" "$CUT/new.png")
    fi
    if (( VERBOSE )); then printf '+ %s\n' "${cmd[*]}" >&2; fi
    error="$("${cmd[@]}" 2>&1)"; code=$?
    if (( code == 0 )) && [[ -s "$2" ]]; then return 0; fi
    if (( VERBOSE )); then printf '%s\n' "$error" >&2; fi
    ENGINE_ERROR="$4 encoder: $error"
    return 1
}

# engine_failure: the reason of a failure (ENGINE_ERROR), for the user; a word in $RESULTS for the advice of the summary.
engine_failure() {
    # libheif: first text before version 1.18, second one after. "no decode delegate": ImageMagick; GraphicsMagick writes "No", and never reads HEIC.
    if [[ "$ENGINE_ERROR" == "avif encoder: "* ]]; then
        echo avif_encoder >> "$RESULTS"
        t "impossible d'écrire le fichier AVIF (détail : --verbose)" "cannot write the AVIF file (details: --verbose)"
    elif [[ "$ENGINE_ERROR" == "jxl encoder: "* ]]; then t "impossible d'écrire le fichier JPEG XL (détail : --verbose)" "cannot write the JPEG XL file (details: --verbose)"
    elif [[ "$ENGINE_ERROR" == "heic encoder: "* ]]; then
        echo encoder >> "$RESULTS"
        t "impossible d'écrire le fichier HEIC (détail : --verbose)" "cannot write the HEIC file (details: --verbose)"
    elif [[ "$ENGINE_ERROR" == *"Unsupported codec"* || "$ENGINE_ERROR" == *"No decoding plugin installed"* ]]; then
        if [[ "${kind:-}" == avif ]]; then echo avif_codec >> "$RESULTS"; t "décodeur AV1 absent" "AV1 decoder missing"; return 0; fi
        echo codec >> "$RESULTS"
        t "décodeur HEVC absent" "HEVC decoder missing"
    elif [[ "$ENGINE_ERROR" == *"no decode delegate"* ]]; then
        echo delegate >> "$RESULTS"
        t "format non lu par cette installation d'ImageMagick" "format not read by this installation of ImageMagick"
    elif [[ "$ENGINE_ERROR" =~ (resources\ exhausted|exceeds\ limit|limit\ exceeded|emory\ allocation|nsufficient\ memory|killed\ by\ signal\ 9) ]]; then
        echo too_large >> "$RESULTS"
        t "image trop grande pour la mémoire permise (détail : --verbose)" "image too large for the memory allowed (details: --verbose)"
    else
        t "photo illisible ou endommagée (détail : --verbose)" "unreadable or damaged picture (details: --verbose)"
    fi
}

# exif_upright FILE: EXIF orientation set to 1 (upright) in an image made by GraphicsMagick: it turns the picture, but can leave the
# old value in the EXIF data, and the picture would be turned a second time when shown.
exif_upright() {
    python3 -I - "$1" 2>/dev/null <<'PY'
import re
import struct
import sys
import zlib

with open(sys.argv[1], "r+b") as f:
    data = bytearray(f.read())
    found = re.search(rb"(?:Exif\0\0|eXIf|EXIF.{4})(?=MM\0\*|II\*\0)", data, re.DOTALL)
    if not found:
        sys.exit(0)
    at = found.end()
    order = ">" if data[at:at + 2] == b"MM" else "<"
    first = at + struct.unpack_from(order + "I", data, at + 4)[0]
    for i in range(struct.unpack_from(order + "H", data, first)[0]):
        entry = first + 2 + 12 * i
        if struct.unpack_from(order + "HHI", data, entry) == (0x0112, 3, 1) and struct.unpack_from(order + "H", data, entry + 8)[0] != 1:
            struct.pack_into(order + "H", data, entry + 8, 1)
            if found.group().startswith(b"eXIf"):               # PNG: the checksum of the block follows it
                start = found.start()
                length = struct.unpack_from(">I", data, start - 4)[0]
                struct.pack_into(">I", data, start + 4 + length, zlib.crc32(data[start:start + 4 + length]))
            f.seek(0)
            f.write(data)
            break
PY
    return 0
}

# picture_size FILE KIND: "WIDTH HEIGHT" of a picture as it is seen (turned by its EXIF orientation), from the first program that can tell.
picture_size() {
    local engine size width height turn
    for engine in "${ENGINE_LIST[@]}"; do
        if [[ "$engine" == im ]]; then
            size="$("$IM" "$(from_stdin "$2")" -auto-orient -format '%w %h\n' info:- < "$1" 2>/dev/null | head -n 1)"
        else
            read -r width height turn <<< "$(gm identify -define heif:ignore-transformations=false -format '%w %h %[EXIF:Orientation]\n' "$(from_stdin "$2")" < "$1" 2>/dev/null | head -n 1)"
            size="$width $height"
            if [[ ! "$2" =~ ^(heic|avif)$ && "$turn" =~ ^[5-8]$ ]]; then size="$height $width"; fi
        fi
        if [[ "$size" =~ ^[0-9]+\ [0-9]+$ ]]; then echo "$size"; return 0; fi
    done
    return 1
}

# find_rembg: REMBG, the program that finds the subject of a photo (https://github.com/danielgatis/rembg), also where pipx puts it.
find_rembg() {
    REMBG="$(command -v rembg 2>/dev/null)"
    if [[ -z "$REMBG" && -x "${HOME:-/root}/.local/bin/rembg" ]]; then REMBG="${HOME:-/root}/.local/bin/rembg"; fi
    [[ -n "$REMBG" ]]
}

# check_rembg: rembg is not a package of the distributions: in a terminal, one question installs it with pipx; otherwise the command is shown.
check_rembg() {
    local answer=""
    if [[ "$BG_METHOD" == color ]] || find_rembg; then return 0; fi
    requis_verifier "$SCRIPT_FILE" "pipx:pipx:installation de rembg (fond des photos)|installation of rembg (background of the photos)"
    if [[ -t 0 && -t 2 && "${NGINX_TOOLS_INSTALL:-}" != no ]] && (( ! DRY_RUN )) && command -v pipx >/dev/null 2>&1; then
        printf '%s' "$(t "rembg est absent : il trouve le sujet d'une vraie photo. L'installer avec pipx (gros téléchargement) ? [o/N] " \
            "rembg is missing: it finds the subject of a real photo. Install it with pipx (large download)? [y/N] ")" >&2
        lire_ligne_editee answer 2>/dev/null || answer=""
        case "${answer,,}" in o|oui|y|yes) pipx install "rembg[cpu,cli]" >&2; find_rembg ;; esac
    fi
    if [[ -z "$REMBG" && "$BG_METHOD" == ai ]]; then
        stop "$(t "rembg est absent : pipx install \"rembg[cpu,cli]\" (Python 3.11 ou plus récent)" "rembg is missing: pipx install \"rembg[cpu,cli]\" (Python 3.11 or later)")"
    fi
    return 0
}

# border_color FILE ENGINE: "plain #rrggbb" or "photo #rrggbb": the usual color of the four sides, and whether nearly all of them have it.
border_color() {
    local -a tool=("$IM")
    if [[ "$2" == gm ]]; then tool=(gm convert); fi
    "${tool[@]}" miff:- -resize '64x64!' -depth 8 rgb:- < "$1" 2>/dev/null | python3 -I -c '
import statistics
import sys

data = sys.stdin.buffer.read()
if len(data) != 64 * 64 * 3:
    sys.exit(1)
side = [data[3 * (64 * y + x):3 * (64 * y + x) + 3] for y in range(64) for x in range(64) if x in (0, 63) or y in (0, 63)]
usual = [int(statistics.median(p[i] for p in side)) for i in range(3)]
near = sum(all(abs(p[i] - usual[i]) <= 20 for i in range(3)) for p in side)
print("plain" if near >= 0.95 * len(side) else "photo", "#%02x%02x%02x" % tuple(usual))'
}

# cut_out SOURCE KIND: $CUT/cut.miff, the picture at its full size with a transparent background. CUT_METHOD: what was used; CUT_ERROR: the
# reason when the code is 1. The subject is looked for in a small copy (rembg refuses the very large images), then the mask is enlarged.
cut_out() {
    local RESIZE="" engine border color size matte="matte"
    local -a IM_ARGS=() cmd=()
    if ! run_engines "$1" "$CUT/base.miff" "$2" miff "$QUALITY" 100; then CUT_ERROR="$(engine_failure)"; return 1; fi
    engine="$USED_ENGINE"
    read -r border color <<< "$(border_color "$CUT/base.miff" "$engine")"
    CUT_METHOD="$BG_METHOD"
    if [[ "$CUT_METHOD" == auto ]]; then if [[ "$border" == plain ]]; then CUT_METHOD="color"; else CUT_METHOD="ai"; fi; fi
    : > "$CUT/log"

    if [[ "$CUT_METHOD" == color ]]; then
        # From the sides only: the same color inside the subject is kept.
        if [[ "$engine" == gm ]]; then cmd=(gm convert "$CUT/base.miff" -matte)
        else
            cmd=("$IM" "$CUT/base.miff" -alpha set -compose Copy)
            if [[ "$IM" == magick ]]; then matte="alpha"; fi            # name of the operation in ImageMagick 7
        fi
        cmd+=(-bordercolor "${color:-white}" -border 1x1 -fuzz '10%' -fill none -draw "$matte 0,0 floodfill" -shave 1x1)
        if [[ "$engine" == im ]]; then cmd+=(+repage); fi
        if cut_step "${cmd[@]}" "$CUT/cut.miff" && [[ -s "$CUT/cut.miff" ]]; then return 0; fi
        CUT_ERROR="$(t "impossible d'enlever le fond (détail : --verbose)" "cannot remove the background (details: --verbose)")"
        return 1
    fi

    if [[ -z "$REMBG" ]]; then
        echo rembg >> "$RESULTS"
        CUT_ERROR="$(t "le fond n'est pas d'une couleur unie : rembg est nécessaire" "the background is not plain: rembg is needed")"
        return 1
    fi
    IM_ARGS=(-resize '2048x2048>')
    if ! run_engines "$CUT/base.miff" "$CUT/small.png" miff png "$QUALITY" 100; then CUT_ERROR="$(engine_failure)"; return 1; fi
    # One at a time: rembg uses all the processors by itself, and downloads its model at the first run.
    if ! cut_step env -u OMP_NUM_THREADS flock "$RESULTS" "$REMBG" i -m "$BG_MODEL" -om "$CUT/small.png" "$CUT/mask.png" || [[ ! -s "$CUT/mask.png" ]]; then
        CUT_ERROR="$(t "rembg a échoué (détail : --verbose)" "rembg failed (details: --verbose)")"
        return 1
    fi
    size="$(picture_size "$CUT/base.miff" miff)"; size="${size/ /x}!"
    if [[ "$engine" == gm ]]; then
        cut_step gm convert "$CUT/mask.png" -resize "$size" "$CUT/large.png" \
            && cut_step gm composite -compose CopyOpacity "$CUT/large.png" "$CUT/base.miff" "$CUT/cut.miff"
    else
        cut_step "$IM" "$CUT/base.miff" '(' "$CUT/mask.png" -resize "$size" ')' -alpha off -compose CopyOpacity -composite "$CUT/cut.miff"
    fi
    if [[ ! -s "$CUT/cut.miff" ]]; then
        CUT_ERROR="$(t "impossible d'enlever le fond (détail : --verbose)" "cannot remove the background (details: --verbose)")"
        return 1
    fi
}

# cut_step COMMAND...: one command of cut_out; the command and its messages are shown with --verbose.
cut_step() {
    local code
    if (( VERBOSE )); then printf '+ %s\n' "$*" >&2; fi
    "$@" >"$CUT/log" 2>&1; code=$?
    if (( VERBOSE )); then cat -- "$CUT/log" >&2; fi
    return "$code"
}

# convert_one SOURCE TARGET KIND FORMAT NOTE: runs in a background subshell. The image is written in a temporary file, then renamed.
convert_one() {
    local source="$1" target="$2" kind="$3" format="$4" note="$5" folder error weight limit=0 quality="$QUALITY" scale=100 try=0 copied size picture="$1"
    USED_ENGINE=""; LOSSLESS=0
    TMP_FILE=""                                 # not local: read by the EXIT trap
    CUT=""                                      # folder of --remove-background
    trap 'if [[ -n "$TMP_FILE" ]]; then rm -f -- "$TMP_FILE" "$TMP_FILE.fix"; fi; if [[ -n "$CUT" ]]; then rm -rf -- "$CUT"; fi' EXIT
    trap 'exit 143' TERM
    failed() { report error "$C_RED" "[FAIL]" "$source: $1"; exit 1; }

    folder="$(dirname -- "$target")"
    if ! mkdir -p -- "$folder" 2>/dev/null || ! TMP_FILE="$(mktemp -- "$folder/.$SCRIPT_NAME.XXXXXXXX" 2>/dev/null)"; then
        TMP_FILE=""
        failed "$(t "impossible d'écrire dans $folder" "cannot write in $folder")"
    fi
    if [[ "$MAX_MB" != 0 ]]; then limit="$(max_bytes)"; fi
    if (( REMOVE_BG )) || [[ "$kind" =~ ^(raw|jxl)$ || "$format" =~ ^(heic|avif|jxl)$ ]]; then
        CUT="$(mktemp -d)" || failed "$(t "impossible d'écrire dans le dossier temporaire" "cannot write in the temporary folder")"
    fi
    if [[ "$kind" == jxl && "$format" == jpg && "$MAX_MB" == 0 ]] && (( QUALITY >= 95 && ! REMOVE_BG )) && unchanged 100 && LC_ALL=C grep -qaF jbrd -- "$source" \
        && command -v djxl >/dev/null 2>&1 && develop_step djxl "$source" "$CUT/new.jpg" && [[ -s "$CUT/new.jpg" ]]; then
        picture="$CUT/new.jpg"; kind="jpg"; LOSSLESS=1                       # made from a JPEG without any loss: the same JPEG again
    fi
    # JPEG XL to JPEG XL without any change: only copied, below.
    if [[ "$kind" == raw ]] || { [[ "$kind" == jxl ]] && ! { [[ "$format" == jxl && "$MAX_MB" == 0 ]] && (( ! REMOVE_BG )) && unchanged 100; }; }; then
        develop "$source" "$kind" "$CUT" || failed "$(develop_failure "$kind")"
        picture="$CUT/raw.miff"; kind="miff"
    fi
    if (( REMOVE_BG )); then
        CUT_ERROR=""
        cut_out "$picture" "$kind" || failed "$CUT_ERROR"
        picture="$CUT/cut.miff"; kind="miff"
        note+="${note:+, }$(t "fond enlevé : $CUT_METHOD" "background removed: $CUT_METHOD")"
    fi

    while :; do
        # Already in the format, same size: same content, without any loss.
        copied=0
        if [[ "$kind" == "$format" && -z "$RESIZE" && ${#IM_ARGS[@]} -eq 0 ]] && (( try == 0 )); then
            copied=1
            if (( VERBOSE )); then printf '+ cat < %q > %q\n' "$source" "$target" >&2; fi
            error="$(cat 2>&1 >"$TMP_FILE" <"$picture")" || failed "$error"
        elif write_image "$picture" "$TMP_FILE" "$kind" "$format" "$quality" "$scale"; then
            if [[ -n "$USED_ENGINE" ]]; then ENGINE_LIST=("$USED_ENGINE"); fi      # --max-mb: the next tries with the program that works
        else failed "$(engine_failure)"
        fi
        if [[ "$format" == jpg ]] && ! fix_exif_header "$TMP_FILE"; then
            failed "$(t "impossible d'écrire les données EXIF" "cannot write the EXIF data")"
        fi
        [[ -s "$TMP_FILE" ]] || failed "$(t "résultat vide" "empty result")"

        # --max-mb: a lower quality first (not for PNG and TIFF, which have none; down to 60), then a smaller size.
        weight="$(stat -c %s -- "$TMP_FILE")"
        (( limit > 0 && weight > limit )) || break
        try=$(( try + 1 ))
        (( try <= 20 )) || failed "$(t "impossible de descendre sous $MAX_MB Mo" "cannot go below $MAX_MB MB")"
        if (( copied )) && [[ ! "$format" =~ ^(png|tiff)$ ]]; then :                       # first real conversion, at the quality asked
        elif [[ ! "$format" =~ ^(png|tiff)$ ]] && (( quality > 60 )); then quality=$(( quality - 10 < 60 ? 60 : quality - 10 ))
        else scale="$(awk -v s="$scale" -v l="$limit" -v w="$weight" 'BEGIN { n = int(s * sqrt(l / w) * 0.97); if (n >= s) n = s - 1; print (n < 1 ? 1 : n) }')"
        fi
    done

    if [[ -n "$RESIZE$IM_SIZE$COMBINE" ]] || (( scale < 100 )); then
        if [[ "$format" =~ ^(heic|avif|jxl)$ && -s "$CUT/new.png" ]]; then size="$(picture_size "$CUT/new.png" png)"; else size="$(picture_size "$TMP_FILE" "$format")"; fi
        note+="${note:+, }${size/ /x}"
    fi
    if [[ "$USED_ENGINE" == gm && "$ENGINE" != graphicsmagick* ]]; then note+="${note:+, }GraphicsMagick"; fi
    if [[ "$USED_ENGINE" == im && "$ENGINE" == graphicsmagick* ]]; then note+="${note:+, }ImageMagick"; fi
    if [[ "$format" == avif && "$AVIF_DEPTH" != 8 ]] && (( ! copied )); then note+="${note:+, }$AVIF_DEPTH bits"; fi
    if (( LOSSLESS )); then note+="${note:+, }$(t "sans perte" "no loss")"; fi
    if (( quality != QUALITY )); then note+="${note:+, }$(t "qualité $quality" "quality $quality")"; fi
    touch -r "$source" -- "$TMP_FILE" 2>/dev/null
    chmod --reference="$source" -- "$TMP_FILE" 2>/dev/null
    if (( EUID == 0 )); then chown --reference="$source" -- "$TMP_FILE" 2>/dev/null; fi
    error="$(mv -f -- "$TMP_FILE" "$target" 2>&1)" || failed "$error"
    TMP_FILE=""
    report ok "$C_GREEN" "[OK]" "$target${note:+ ($note)}"
}

# resize_geometry: --resize for ImageMagick. WIDTHxHEIGHT gives exactly this size ("!"); any other form, or a flag of ImageMagick, is kept.
resize_geometry() { if [[ "$RESIZE" =~ ^[0-9]+x[0-9]+$ ]]; then echo "$RESIZE!"; else echo "$RESIZE"; fi; }

# --combine works in three steps: combine_load (the size of each image, with any program), then combine_im or combine_gm (the effect around
# each image, and the four tiles in one). Settings: TILE_WIDTH, TILE_HEIGHT, MARGIN, FRAME, BACKGROUND, WHOLE (exact size of the whole).

# combine_load SOURCE KIND NUMBER: $WORK/NUMBER.png, the image whole and in its proportions, at the size it has in its tile. Runs in a
# background subshell: the settings changed here are its own.
combine_load() {
    local source="$1" kind="$2"
    if [[ "$kind" =~ ^(raw|jxl)$ ]]; then source="$WORK/raw$3/raw.miff"; kind="miff"; fi              # developed by combine_images
    RESIZE=""; IM_ARGS=(-resize "$(( TILE_WIDTH - 2 * (MARGIN + FRAME) ))x$(( TILE_HEIGHT - 2 * (MARGIN + FRAME) ))")
    if ! run_engines "$source" "$WORK/$3.png" "$kind" png "$QUALITY" 100; then
        engine_failure > "$WORK/$3.error"
        rm -f -- "$WORK/$3.png"
    fi
}

# step COMMAND...: one command of the assembly; shown with --verbose; its messages are added to $WORK/log.
step() {
    if (( VERBOSE )); then printf '+ %s\n' "$*" >&2; fi
    "$@" 2>>"$WORK/log"
}

# bevel: geometry of the raised frame, for both programs.
bevel() { echo "${FRAME}x${FRAME}+$(( FRAME * 2 / 5 ))+$(( FRAME * 2 / 5 ))"; }

# combine_im: the assembly with ImageMagick, in $WORK/all.png.
combine_im() {
    local i
    local -a cmd
    for i in 1 2 3 4; do
        cmd=("$IM" "$WORK/$i.png")
        if (( FRAME > 0 )); then cmd+=(-mattecolor '#c8c8c8' -frame "$(bevel)"); fi
        if [[ "$EFFECT" == shadow || "$EFFECT" == 3d ]]; then
            cmd+=('(' +clone -background black -shadow "60x$(( MARGIN / 4 + 1 ))+$(( MARGIN / 3 ))+$(( MARGIN / 3 ))" ')' +swap)
            cmd+=(-background "$BACKGROUND" -layers merge +repage)
        fi
        cmd+=(-background "$BACKGROUND" -gravity center -extent "${TILE_WIDTH}x${TILE_HEIGHT}" +repage "$WORK/tile$i.png")
        step "${cmd[@]}" || return 1
    done
    # The EXIF data of the first picture (date, GPS position) are not the ones of the whole: only the color profile is kept.
    cmd=("$IM" '(' "$WORK/tile1.png" "$WORK/tile2.png" +append ')' '(' "$WORK/tile3.png" "$WORK/tile4.png" +append ')' -append)
    if [[ -n "$WHOLE" ]]; then cmd+=(-gravity NorthWest -crop "$WHOLE+0+0" +repage); fi          # odd size: one pixel too many
    step "${cmd[@]}" +profile '!icc,*' "$WORK/all.png"
}

# shadow_color: the color of the background under a black shadow at 60%, as #rrggbb.
shadow_color() {
    local red=255 green=255 blue=255
    read -r red green blue <<< "$(gm convert -size 1x1 "xc:$BACKGROUND" -depth 8 rgb:- 2>/dev/null | od -An -v -tu1 | head -n 1)"
    printf '#%02x%02x%02x' $(( ${red:-255} * 2 / 5 )) $(( ${green:-255} * 2 / 5 )) $(( ${blue:-255} * 2 / 5 ))
}

# combine_gm: the assembly with GraphicsMagick, in $WORK/all.png. It has no group of operations and no shadow for one image: a canvas is
# painted with the background and four blurred rectangles (the shadows), then each image is put on it.
combine_gm() {
    local i row size width height left top offset=$(( MARGIN / 3 )) color=""
    local -a lefts=() tops=() shadows=()
    for i in 1 2 3 4; do
        if (( FRAME > 0 )); then
            step gm convert "$WORK/$i.png" -mattecolor '#c8c8c8' -frame "$(bevel)" "$WORK/framed$i.miff" || return 1
        else
            step gm convert "$WORK/$i.png" "$WORK/framed$i.miff" || return 1
        fi
        size="$(gm identify -format '%w %h\n' "$WORK/framed$i.miff" 2>>"$WORK/log" | head -n 1)"
        [[ "$size" =~ ^([0-9]+)\ ([0-9]+)$ ]] || return 1
        width="${BASH_REMATCH[1]}"; height="${BASH_REMATCH[2]}"
        left=$(( (i - 1) % 2 * TILE_WIDTH + (TILE_WIDTH - width) / 2 ))
        row=$(( i > 2 ))
        top=$(( row * TILE_HEIGHT + (TILE_HEIGHT - height) / 2 ))
        lefts+=("$left"); tops+=("$top")
        shadows+=(-draw "rectangle $(( left + offset )),$(( top + offset )) $(( left + width + offset - 1 )),$(( top + height + offset - 1 ))")
    done
    local -a cmd=(gm convert -size "${WHOLE:-$(( 2 * TILE_WIDTH ))x$(( 2 * TILE_HEIGHT ))}" "xc:$BACKGROUND")
    if [[ "$EFFECT" == shadow || "$EFFECT" == 3d ]]; then
        color="$(shadow_color)"
        cmd+=(-fill "$color" "${shadows[@]}" -blur "0x$(( MARGIN / 4 + 1 ))")
    fi
    step "${cmd[@]}" "$WORK/canvas.miff" || return 1
    for i in 0 1 2 3; do
        step gm composite -geometry "+${lefts[i]}+${tops[i]}" "$WORK/framed$(( i + 1 )).miff" "$WORK/canvas.miff" "$WORK/next.miff" || return 1
        mv -f -- "$WORK/next.miff" "$WORK/canvas.miff" || return 1
    done
    # The canvas has no color profile: the one of the first picture is given back, if it has one.
    cmd=(gm convert "$WORK/canvas.miff")
    if gm convert "$WORK/1.png" "icc:$WORK/profile.icc" 2>/dev/null && [[ -s "$WORK/profile.icc" ]]; then cmd+=(-profile "$WORK/profile.icc"); fi
    step "${cmd[@]}" "$WORK/all.png"
}

# combine_images TOP_LEFT TOP_RIGHT BOTTOM_LEFT BOTTOM_RIGHT: one image of four tiles. With --resize WIDTHxHEIGHT, the tiles are computed for this
# exact size (nothing is distorted); otherwise a tile has the size of the first image, and --resize applies to the whole.
combine_images() {
    local i width height smallest target engine done_by=""
    local -a kinds=()
    target="$(realpath -m -- "$COMBINE")"
    for i in 1 2 3 4; do
        if [[ ! -f "${!i}" ]]; then report error "$C_RED" "[FAIL]" "${!i}: $(t "introuvable" "not found")"; return 0; fi
        kinds+=("$(image_kind "${!i}")")
        if [[ -z "${kinds[i-1]}" ]]; then
            report error "$C_RED" "[FAIL]" "${!i}: $(t "type d'image non pris en charge (heic, jpg, png, webp, avif, jxl, tiff, gif, bmp, RAW)" "type of image not supported (heic, jpg, png, webp, avif, jxl, tiff, gif, bmp, RAW)")"
            return 0
        fi
        if [[ "${!i}" -ef "$target" ]]; then
            report error "$C_RED" "[FAIL]" "$target: $(t "la nouvelle image remplacerait l'original" "the new image would replace the original")"; return 0
        fi
    done
    if [[ -e "$target" ]] && (( ! FORCE )); then report skipped "$C_YELLOW" "[SKIP]" "$target: $(t "existe déjà" "already exists")"; return 0; fi
    if (( DRY_RUN )); then report planned "$C_CYAN" "[PLAN]" "$1 | $2 / $3 | $4 -> $target"; return 0; fi

    WORK="$(mktemp -d)" || exit 2
    for i in 1 2 3 4; do
        [[ "${kinds[i-1]}" =~ ^(raw|jxl)$ ]] || continue
        mkdir "$WORK/raw$i"
        if ! develop "${!i}" "${kinds[i-1]}" "$WORK/raw$i"; then report error "$C_RED" "[FAIL]" "${!i}: $(develop_failure "${kinds[i-1]}")"; return 0; fi
    done
    if [[ "$RESIZE" =~ ^([0-9]+)x([0-9]+)$ ]]; then
        width=$(( (BASH_REMATCH[1] + 1) / 2 )); height=$(( (BASH_REMATCH[2] + 1) / 2 ))
    else
        if [[ "${kinds[0]}" =~ ^(raw|jxl)$ ]]; then read -r width height <<< "$(picture_size "$WORK/raw1/raw.miff" miff)"
        else read -r width height <<< "$(picture_size "$1" "${kinds[0]}")"; fi
        if [[ ! "$width $height" =~ ^[0-9]+\ [0-9]+$ ]]; then
            report error "$C_RED" "[FAIL]" "$1: $(t "photo illisible ou endommagée (détail : --verbose)" "unreadable or damaged picture (details: --verbose)")"; return 0
        fi
    fi
    MARGIN=0; FRAME=0; BACKGROUND="white"; WHOLE=""
    smallest=$(( width < height ? width : height ))
    if [[ "$EFFECT" != none ]]; then MARGIN=$(( smallest * 4 / 100 + 1 )); fi
    if [[ "$EFFECT" == frame || "$EFFECT" == 3d ]]; then FRAME=$(( smallest * 2 / 100 + 3 )); fi
    if [[ "$RESIZE" =~ ^[0-9]+x[0-9]+$ ]]; then WHOLE="$RESIZE"; else width=$(( width + 2 * (MARGIN + FRAME) )); height=$(( height + 2 * (MARGIN + FRAME) )); fi
    TILE_WIDTH="$width"; TILE_HEIGHT="$height"
    if (( width <= 2 * (MARGIN + FRAME) + 1 || height <= 2 * (MARGIN + FRAME) + 1 )); then
        report error "$C_RED" "[FAIL]" "$target: $(t "taille trop petite pour quatre images" "size too small for four images")"; return 0
    fi
    BACKGROUND="$(background_color)"

    for i in 1 2 3 4; do
        while (( $(jobs -rp | wc -l) >= JOBS )); do wait -n 2>/dev/null; done
        combine_load "${!i}" "${kinds[i-1]}" "$i" &
    done
    while (( $(jobs -rp | wc -l) > 0 )); do wait 2>/dev/null; done
    for i in 1 2 3 4; do
        if [[ ! -s "$WORK/$i.png" ]]; then
            report error "$C_RED" "[FAIL]" "${!i}: $(cat "$WORK/$i.error" 2>/dev/null)"; return 0
        fi
    done
    for engine in "${ENGINE_LIST[@]}"; do
        if [[ "$engine" == im ]]; then combine_im; else combine_gm; fi && [[ -s "$WORK/all.png" ]] && done_by="$engine"
        if [[ -n "$done_by" ]]; then break; fi
        if (( VERBOSE )); then cat -- "$WORK/log" >&2 2>/dev/null; fi
        rm -f -- "$WORK/all.png" "$WORK/log"
    done
    if [[ -z "$done_by" ]]; then
        report error "$C_RED" "[FAIL]" "$target: $(t "assemblage impossible, essayer une taille plus petite : --resize 4000x3000" "cannot put the images together, try a smaller size: --resize 4000x3000")"
        return 0
    fi
    ENGINE_LIST=("$done_by")
    chmod --reference="$1" -- "$WORK/all.png" 2>/dev/null
    if (( EUID == 0 )); then chown --reference="$1" -- "$WORK/all.png" 2>/dev/null; fi
    ( convert_one "$WORK/all.png" "$target" png "$(extension_kind "$target")" "" )
    return 0
}

# max_bytes: MAX_MB in bytes (1 MB = 1,000,000 bytes, the strictest meaning: the image also fits when a site counts in MiB).
max_bytes() { awk -v m="$MAX_MB" 'BEGIN { printf "%d", m * 1000000 }'; }

# rename_one SOURCE TARGET NOTE: a new name in the same folder; an existing file is never replaced, even with --force.
rename_one() {
    mv -n -- "$1" "$2" 2>/dev/null
    if [[ -e "$1" ]]; then report error "$C_RED" "[FAIL]" "$1: $(t "impossible de renommer" "cannot rename")"; return 0; fi
    report ok "$C_GREEN" "[OK]" "$1 -> ${2##*/}${3:+ ($3)}"
}

# clean_up: stops the conversions in progress (each one removes its temporary file) and removes the list of results.
# shellcheck disable=SC2329  # called by the trap EXIT
clean_up() {
    local pid
    for pid in $(jobs -p); do kill "$pid" 2>/dev/null; done
    wait 2>/dev/null
    rm -f -- "$RESULTS"
    if [[ -n "$WORK" ]]; then rm -rf -- "$WORK"; fi
}

# shellcheck disable=SC2329  # called by the trap INT
interruption() {
    local answer=""
    echo >&2
    printf '%s' "$(t "Interrompre ? [o/N] " "Stop? [y/N] ")" >&2
    lire_ligne_editee answer 2>/dev/null || answer="o"          # line editor of apps/_i18n.sh; no terminal: stop
    case "${answer,,}" in o|oui|y|yes) exit 130 ;; esac
    t "Reprise." "Resumed." >&2; echo >&2
}

# already_made NAME: the name has the size, the weight or the text that this program puts before the extension.
already_made() {
    [[ "$1" =~ $SIZE_IN_NAME || "$1" == *.edited.* || "$1" == *.nobg.* ]] || [[ -n "$SUFFIX" && "${1%.*}" == *".$SUFFIX" ]]
}

# types_read: the types read in a folder, separated by spaces (FROM; auto: heic and raw, or every type when something else than a conversion is asked).
types_read() {
    local types="${FROM//,/ }"
    if [[ "$types" == auto ]]; then if (( EVERY_TYPE )); then types="all"; elif [[ "$FORMAT" == heic ]]; then types="raw"; else types="heic raw"; fi; fi
    if [[ " $types " == *" all "* ]]; then types="heic jpg png webp avif jxl tiff gif bmp raw"; fi
    echo "$types"
}

# list_sources PATH: the images of a folder (or the file itself), separated by NUL, in a stable order. The output folder is left out.
list_sources() {
    local type types
    local -a names=()
    if [[ ! -d "$1" ]]; then printf '%s\0' "$1"; return 0; fi
    types=" $(types_read) "; types="${types/ raw / $RAW_TYPES }"
    for type in $types; do
        names+=(-o -iname "*.$type")
        if [[ "$type" == jpg ]]; then names+=(-o -iname "*.jpeg"); elif [[ "$type" == tiff ]]; then names+=(-o -iname "*.tif"); fi
    done
    find "$1" -type f \( "${names[@]:1}" \) -print0 | LC_ALL=C sort -z \
        | while IFS= read -r -d '' type; do
            if [[ -n "$OUTPUT_FOLDER" && "$OUTPUT_FOLDER" != "$1" && "$type" == "$OUTPUT_FOLDER"/* ]]; then continue; fi
            printf '%s\0' "$type"
        done
}

# choose_target SOURCE NAME: NAME is the source, in the output folder if there is one. Sets KIND, OUT_FORMAT, TARGET and NOTE;
# code 1 when there is nothing to do. TAKEN: the images already planned, so that two sources never share one image.
choose_target() {
    local source="$1" name="$2" base stem extension tag="" n=1 same_format=0
    KIND="$(image_kind "$source")"; NOTE=""; OUT_FORMAT="$FORMAT"
    base="${name##*/}"; stem="${base%.*}"; extension="${base##*.}"
    if [[ -n "$ONLY_TARGET" ]]; then
        TARGET="$ONLY_TARGET"; OUT_FORMAT="$(extension_kind "$ONLY_TARGET")"
        return 0
    fi
    if (( RENAME )); then OUT_FORMAT="$KIND"
    elif [[ "$FORMAT" == auto ]]; then OUT_FORMAT="$KIND"; if [[ "$KIND" =~ ^(heic|raw)$ ]]; then OUT_FORMAT="jpg"; elif [[ "$KIND" =~ ^(gif|bmp)$ ]]; then OUT_FORMAT="png"; fi
        if (( REMOVE_BG )) && [[ "$OUT_FORMAT" == jpg ]]; then OUT_FORMAT="png"; fi            # JPEG has no transparency
    fi
    if (( RENAME )) || [[ "$(extension_kind "$base")" == "$OUT_FORMAT" ]]; then same_format=1; else extension="$OUT_FORMAT"; fi
    if (( RENAME || DATE_NAME )) && ! starts_with_date "$base"; then
        read_date "$source"
        if (( DATE_OF_FILE )); then NOTE="$(t "sans date EXIF : date du fichier" "no EXIF date: date of the file")"; fi
        stem="$PHOTO_DATE.${stem,,}"; extension="${extension,,}"
    elif (( RENAME )); then return 1
    fi
    if [[ -n "$SUFFIX" ]]; then tag=".$SUFFIX"
    elif [[ -n "$IM_SIZE$RESIZE" ]]; then tag="${IM_SIZE:-$RESIZE}"; tag=".${tag//[!0-9x%]/}"
    elif (( ${#IM_ARGS[@]} > 0 && same_format && ! REMOVE_BG )); then tag=".edited"
    fi
    if (( REMOVE_BG )) && [[ -z "$SUFFIX" ]]; then tag=".nobg$tag"; fi
    # --max-mb: always another image, unless the source is already light enough and nothing else is asked.
    if [[ "$MAX_MB" != 0 ]] && ! { [[ -z "$tag" ]] && (( same_format && $(stat -c %s -- "$source") <= $(max_bytes) )); }; then tag+=".${MAX_MB}mb"; fi
    TARGET="${name%/*}/$stem$tag.$extension"
    if [[ "$TARGET" == "$source" ]]; then return 1; fi
    while [[ -n "${TAKEN[$TARGET]:-}" ]]; do
        # a.heic and a.HEIC: a.jpg and a.heic.jpg, then a.heic.2.jpg
        if (( n == 1 )) && [[ "$stem" == "${base%.*}" ]]; then TARGET="${name%/*}/$base$tag.$extension"
        else TARGET="${name%/*}/$stem.$(( n + 1 ))$tag.$extension"
        fi
        n=$(( n + 1 ))
    done
    return 0
}

# convert_all PATH...: each image of the paths, converted (in the background) or renamed.
convert_all() {
    local path root source name found=0
    local -A seen=()
    declare -gA TAKEN=()
    if [[ -n "$OUTPUT_FOLDER" ]]; then OUTPUT_FOLDER="$(realpath -m -- "$OUTPUT_FOLDER")"; fi

    for path in "$@"; do
        if ! root="$(realpath -e -- "$path" 2>/dev/null)"; then
            report error "$C_RED" "[FAIL]" "$path: $(t "introuvable" "not found")"
            continue
        fi
        if [[ -f "$root" && -z "$(extension_kind "$root")" ]]; then
            report error "$C_RED" "[FAIL]" "$path: $(t "type d'image non pris en charge (heic, jpg, png, webp, avif, jxl, tiff, gif, bmp, RAW)" "type of image not supported (heic, jpg, png, webp, avif, jxl, tiff, gif, bmp, RAW)")"
            continue
        fi
        while IFS= read -r -d '' source; do
            [[ -z "${seen[$source]:-}" ]] || continue
            seen[$source]=1; found=1
            # A second run, or *.png, must not make a smaller image of a smaller image. One file alone: it was chosen.
            if [[ -n "$RESIZE$IM_SIZE$SUFFIX" || "$MAX_MB" != 0 || ${#IM_ARGS[@]} -gt 0 || "$REMOVE_BG" == 1 ]] && already_made "${source##*/}" && ! [[ -f "$root" && $# -eq 1 ]]; then
                report skipped "$C_YELLOW" "[SKIP]" "$source: $(t "déjà faite par ce programme (d'après son nom)" "already made by this program (from its name)")"
                continue
            fi
            name="$source"
            if [[ -n "$OUTPUT_FOLDER" ]]; then
                if [[ -d "$root" ]]; then name="$OUTPUT_FOLDER/${source#"${root%/}/"}"; else name="$OUTPUT_FOLDER/${source##*/}"; fi
            fi
            if ! choose_target "$source" "$name"; then
                if (( RENAME )); then report skipped "$C_YELLOW" "[SKIP]" "$source: $(t "commence déjà par une date" "already starts with a date")"
                elif [[ "$MAX_MB" != 0 ]]; then report skipped "$C_YELLOW" "[SKIP]" "$source: $(t "pèse déjà moins de $MAX_MB Mo" "already lighter than $MAX_MB MB")"
                else report skipped "$C_YELLOW" "[SKIP]" "$source: $(t "rien à faire" "nothing to do")"
                fi
                continue
            fi
            TAKEN[$TARGET]=1

            if [[ "$TARGET" -ef "$source" ]]; then
                report error "$C_RED" "[FAIL]" "$source: $(t "la nouvelle image remplacerait l'original" "the new image would replace the original")"
            elif [[ -d "$TARGET" ]]; then
                report error "$C_RED" "[FAIL]" "$TARGET: $(t "est un dossier" "is a folder")"
            elif [[ -e "$TARGET" ]] && (( ! FORCE || RENAME )); then
                report skipped "$C_YELLOW" "[SKIP]" "$TARGET: $(t "existe déjà" "already exists")"
            elif (( DRY_RUN )); then
                report planned "$C_CYAN" "[PLAN]" "$source -> $TARGET${NOTE:+ ($NOTE)}"
            elif (( RENAME )); then
                rename_one "$source" "$TARGET" "$NOTE"
            else
                while (( $(jobs -rp | wc -l) >= JOBS )); do wait -n 2>/dev/null; done
                convert_one "$source" "$TARGET" "$KIND" "$OUT_FORMAT" "$NOTE" &
            fi
        done < <(list_sources "$root")
        if (( ! found )); then
            echo "[ATTN] $path: $(t "aucune image de type" "no image of type") $(types_read) ($(t "autres types : --from png,jpg ou --from all" "other types: --from png,jpg or --from all"))" >&2
        fi
        found=0
    done
}

# run PATH...: the whole work, then the summary. Code 1 when there is at least one error.
run() {
    local done_word planned=0
    RESULTS="$(mktemp)" || exit 2
    trap clean_up EXIT
    trap interruption INT
    trap 'exit 143' TERM
    if [[ -n "$COMBINE" ]]; then combine_images "$@"; else convert_all "$@"; fi
    # In a loop: Ctrl+C (then "no") interrupts wait.
    while (( $(jobs -rp | wc -l) > 0 )); do wait 2>/dev/null; done

    count() { grep -cx "$1" "$RESULTS"; }
    echo
    done_word="$(t "converties" "converted")"
    if (( RENAME )); then done_word="$(t "renommées" "renamed")"; fi
    printf '%s ' "$(t "Bilan :" "Summary:")"
    if (( DRY_RUN )); then planned="$(count planned)"; printf '%s, ' "$(t "$planned à traiter" "$planned to do")"; fi
    printf '%s, %s, %s\n' "$(count ok) $done_word" "$(count skipped) $(t "ignorées" "skipped")" "$(count error) $(t "erreurs" "errors")"
    if (( $(count codec) > 0 )); then
        printf '[ATTN] %s\n' "$(t "le décodeur HEVC de libheif manque : $(hevc_hint)" "the HEVC decoder of libheif is missing: $(hevc_hint)")" >&2
    fi
    if (( $(count jxl) > 0 )); then
        printf '[ATTN] %s\n' "$(t "pour lire les fichiers JPEG XL : $(install_hint libjxl-tools djxl)" "to read the JPEG XL files: $(install_hint libjxl-tools djxl)")" >&2
    fi
    if (( $(count avif_codec) > 0 )); then
        printf '[ATTN] %s\n' "$(t "le décodeur AV1 de libheif manque : $(install_hint libheif-plugin-aomdec libaom)" "the AV1 decoder of libheif is missing: $(install_hint libheif-plugin-aomdec libaom)")" >&2
    fi
    if (( $(count avif_encoder) > 0 )) && ! command -v avifenc >/dev/null 2>&1; then
        printf '[ATTN] %s\n' "$(t "pour écrire des fichiers AVIF : $(install_hint libavif-bin avifenc)" "to write AVIF files: $(install_hint libavif-bin avifenc)")" >&2
    fi
    if (( $(count encoder) > 0 )); then
        printf '[ATTN] %s\n' "$(t "pour écrire des fichiers HEIC, il faut heif-enc et un encodeur HEVC : $(heic_hint)" "to write HEIC files, heif-enc and an HEVC encoder are needed: $(heic_hint)")" >&2
    fi
    if (( $(count raw) > 0 )); then
        printf '[ATTN] %s\n' "$(t "pour lire les fichiers RAW : $(install_hint libraw-bin LibRaw)" "to read the RAW files: $(install_hint libraw-bin LibRaw)")" >&2
    fi
    if (( $(count delegate) > 0 )); then
        printf '[ATTN] %s\n' "$(t "il manque des formats à ImageMagick : $(install_hint imagemagick ImageMagick)" \
            "ImageMagick lacks some formats: $(install_hint imagemagick ImageMagick)")" >&2
    fi
    if (( $(count too_large) > 0 )); then
        if [[ " ${ENGINE_LIST[*]} " == *" gm "* ]]; then
            printf '[ATTN] %s\n' "$(t "image trop grande : essayer --jobs 1 (une seule image à la fois en mémoire)" "image too large: try --jobs 1 (a single image at a time in memory)")" >&2
        else
            printf '[ATTN] %s\n' "$(t "limites d'ImageMagick ($(policy_file)) : $(install_hint graphicsmagick GraphicsMagick) ; il est ensuite essayé automatiquement" \
                "limits of ImageMagick ($(policy_file)): $(install_hint graphicsmagick GraphicsMagick); it is then tried automatically")" >&2
        fi
    fi
    if (( $(count rembg) > 0 )); then
        printf '[ATTN] %s\n' "$(t "pour enlever le fond d'une vraie photo : pipx install \"rembg[cpu,cli]\" (Python 3.11 ou plus récent)" \
            "to remove the background of a real photo: pipx install \"rembg[cpu,cli]\" (Python 3.11 or later)")" >&2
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
config_defaut AVIF_DEPTH AVIF_DEPTH --avif-depth nombre
config_defaut BG_METHOD BG_METHOD --bg-method
config_defaut BG_MODEL BG_MODEL --bg-model
config_defaut DATE_NAME DATE_NAME --date-name booleen
config_defaut ENGINE ENGINE --engine
config_defaut FORCE FORCE --force booleen
config_defaut FORMAT FORMAT --format
config_defaut FROM FROM --from
config_defaut JOBS JOBS --jobs nombre
config_defaut MAX_MB MAX_MB --max-mb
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
              "--format jpg|Convertir les photos .heic en JPEG|Convert the .heic pictures to JPEG|1"
              "--format png|Convertir les photos .heic en PNG|Convert the .heic pictures to PNG|1"
              "--from raw --format webp|Convertir les photos RAW (.cr3, .rw2...) en WebP|Convert the RAW pictures (.cr3, .rw2...) to WebP|1"
              "--from raw --format heic|Convertir les photos RAW (.cr3, .rw2...) en HEIC|Convert the RAW pictures (.cr3, .rw2...) to HEIC|1"
              "--from jpg,png --format avif|Convertir les JPEG et les PNG en AVIF, plus légers pour le web|Convert the JPEG and PNG files to AVIF, lighter for the web|1"
              "--from jpg --format jxl|Convertir les JPEG en JPEG XL, sans perte, pour l'archivage|Convert the JPEG files to JPEG XL, no loss, for archives|1"
              "--from png --format webp|Convertir les PNG en WebP|Convert the PNG files to WebP|1"
              "--from png,jpg --resize 1200x|Redimensionner les images à 1200 de large|Resize the images to a width of 1200|1"
              "--remove-background|Enlever le fond des images|Remove the background of the images|1"
              "--rename --dry-run|Montrer les noms avec la date, sans renommer|Show the names with the date, rename nothing|0"
              "--rename|Renommer les images selon leur date|Rename the images after their date|1")
if [[ -r "$SCRIPT_DIR/apps/_menu.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_menu.sh"
    menu_si_demande "$SCRIPT_DIR/$SCRIPT_FILE" "$@"
fi

DO_CHANGELOG=0; DO_HELP=0; RENAME_CONFLICT=0
PATHS=()
# need_value OPTION COUNT: stops when the value of the option is missing.
need_value() { (( $2 >= 2 )) || stop "$(t "valeur attendue après $1" "value expected after $1")"; }
while [[ $# -gt 0 ]]; do
    case "$1" in
        --avif-depth) need_value "$1" $#; AVIF_DEPTH="$2"; shift 2 ;;
        --avif-depth=*) AVIF_DEPTH="${1#*=}"; shift ;;
        --bg-method) need_value "$1" $#; BG_METHOD="$2"; shift 2 ;;
        --bg-method=*) BG_METHOD="${1#*=}"; shift ;;
        --bg-model) need_value "$1" $#; BG_MODEL="$2"; shift 2 ;;
        --bg-model=*) BG_MODEL="${1#*=}"; shift ;;
        --changelog) DO_CHANGELOG=1; shift ;;
        --color) shift 2 ;;                              # read before (apps/_color.sh)
        --color=*) shift ;;
        --combine) need_value "$1" $#; COMBINE="$2"; shift 2 ;;
        --combine=*) COMBINE="${1#*=}"; shift ;;
        -c|--config) need_value "$1" $#; shift 2 ;;      # read before (apps/_i18n.sh)
        --config=*) shift ;;
        --date-name) DATE_NAME=1; EVERY_TYPE=1; shift ;;
        --dry-run) DRY_RUN=1; shift ;;
        --effect) need_value "$1" $#; EFFECT="${2,,}"; shift 2 ;;
        --effect=*) EFFECT="${1#*=}"; EFFECT="${EFFECT,,}"; shift ;;
        --engine) need_value "$1" $#; ENGINE="$2"; shift 2 ;;
        --engine=*) ENGINE="${1#*=}"; shift ;;
        --force) FORCE=1; shift ;;
        --format) need_value "$1" $#; FORMAT="$2"; RENAME_CONFLICT=1; shift 2 ;;
        --format=*) FORMAT="${1#*=}"; RENAME_CONFLICT=1; shift ;;
        --from) need_value "$1" $#; FROM="$2"; shift 2 ;;
        --from=*) FROM="${1#*=}"; shift ;;
        -h|--help) DO_HELP=1; shift ;;
        --jobs) need_value "$1" $#; JOBS="$2"; shift 2 ;;
        --jobs=*) JOBS="${1#*=}"; shift ;;
        --lang) need_value "$1" $#; shift 2 ;;           # read before (choose_language)
        --lang=*) shift ;;
        --max-mb) need_value "$1" $#; MAX_MB="$2"; RENAME_CONFLICT=1; EVERY_TYPE=1; shift 2 ;;
        --max-mb=*) MAX_MB="${1#*=}"; RENAME_CONFLICT=1; EVERY_TYPE=1; shift ;;
        --menu) shift ;;                                 # read before (apps/_menu.sh)
        --output-dir) need_value "$1" $#; OUTPUT_FOLDER="$2"; RENAME_CONFLICT=1; shift 2 ;;
        --output-dir=*) OUTPUT_FOLDER="${1#*=}"; RENAME_CONFLICT=1; shift ;;
        --quality) need_value "$1" $#; QUALITY="$2"; shift 2 ;;
        --quality=*) QUALITY="${1#*=}"; shift ;;
        --remove-background) REMOVE_BG=1; EVERY_TYPE=1; RENAME_CONFLICT=1; shift ;;
        --rename) RENAME=1; EVERY_TYPE=1; shift ;;
        --report-err) shift ;;                           # read before (apps/_rapport.sh)
        --resize) need_value "$1" $#; RESIZE="${2,,}"; EVERY_TYPE=1; shift 2 ;;
        --resize=*) RESIZE="${1#*=}"; RESIZE="${RESIZE,,}"; EVERY_TYPE=1; shift ;;
        --suffix) need_value "$1" $#; SUFFIX="$2"; EVERY_TYPE=1; shift 2 ;;
        --suffix=*) SUFFIX="${1#*=}"; EVERY_TYPE=1; shift ;;
        --theme) need_value "$1" $#; shift 2 ;;          # read before (apps/_theme.sh)
        --theme=*) shift ;;
        -v|--verbose) VERBOSE=1; shift ;;
        --version) echo "$SCRIPT_FILE version $SCRIPT_VERSION"; exit 0 ;;
        -quality) need_value "$1" $#; QUALITY="$2"; shift 2 ;;
        +repage) shift ;;                                # always done
        --) shift; PATHS+=("$@"); break ;;
        -*) if [[ " ${IM_WITH_VALUE[*]} " == *" $1 "* ]]; then
                need_value "$1" $#
                if [[ "$2" == @* ]]; then stop "$(t "valeur refusée pour $1 : $2" "value refused for $1: $2")"; fi       # "@file": another file would be read
                IM_ARGS+=("$1" "$2"); EVERY_TYPE=1; RENAME_CONFLICT=1
                case "$1" in
                    -extent) IM_SIZE="${2%%[+]*}" ;;
                    -resize|-thumbnail) [[ " ${IM_ARGS[*]} " == *" -extent "* ]] || IM_SIZE="$2" ;;
                esac
                shift 2; continue
            elif [[ " ${IM_ALONE[*]} " == *" $1 "* ]]; then IM_ARGS+=("$1"); EVERY_TYPE=1; RENAME_CONFLICT=1; shift; continue
            fi
            stop "$(t "option inconnue : $1 (voir --help)" "unknown option: $1 (see --help)")" ;;
        *) PATHS+=("$1"); shift ;;
    esac
done

if (( DO_HELP )); then show_help; exit 0; fi
if (( DO_CHANGELOG )); then show_changelog; exit $?; fi

FORMAT="${FORMAT,,}"
case "$FORMAT" in jpeg) FORMAT="jpg" ;; tif) FORMAT="tiff" ;; esac
[[ "$FORMAT" =~ ^(auto|jpg|png|webp|heic|avif|jxl|tiff)$ ]] || stop "$(t "format jpg, png, webp, heic, avif, jxl, tiff ou auto attendu : $FORMAT" "format jpg, png, webp, heic, avif, jxl, tiff or auto expected: $FORMAT")"
ENGINE=",${ENGINE,,},"; ENGINE="${ENGINE// /}"; ENGINE="${ENGINE//,im,/,imagemagick,}"; ENGINE="${ENGINE//,gm,/,graphicsmagick,}"; ENGINE="${ENGINE#,}"; ENGINE="${ENGINE%,}"
[[ "$ENGINE" =~ ^(auto|imagemagick|graphicsmagick|imagemagick,graphicsmagick|graphicsmagick,imagemagick)$ ]] \
    || stop "$(t "valeur attendue pour --engine : auto, imagemagick, graphicsmagick, ou les deux séparés par une virgule (reçu : $ENGINE)" \
        "value expected for --engine: auto, imagemagick, graphicsmagick, or both separated by a comma (received: $ENGINE)")"
FROM="${FROM,,}"; FROM="${FROM//jpeg/jpg}"; FROM=",${FROM// /},"; FROM="${FROM//,tif,/,tiff,}"; FROM="${FROM#,}"; FROM="${FROM%,}"
from_types="all|heic|jpg|png|webp|avif|jxl|tiff|gif|bmp|raw|${RAW_TYPES// /|}"
[[ "$FROM" == auto || "$FROM" =~ ^($from_types)(,($from_types))*$ ]] \
    || stop "$(t "types attendus pour --from : heic, jpg, png, webp, avif, jxl, tiff, gif, bmp, raw, ${RAW_TYPES// /, }, all ou auto (reçu : $FROM)" "types expected for --from: heic, jpg, png, webp, avif, jxl, tiff, gif, bmp, raw, ${RAW_TYPES// /, }, all or auto (received: $FROM)")"
[[ "$MAX_MB" =~ ^[0-9]{1,6}([.][0-9]{1,3})?$ ]] || stop "$(t "nombre de Mo attendu pour --max-mb, ex. 100 ou 0.5 : $MAX_MB" "number of MB expected for --max-mb, e.g. 100 or 0.5: $MAX_MB")"
if [[ "$MAX_MB" =~ ^[0.]+$ ]]; then MAX_MB=0; fi
[[ "$RESIZE" =~ ^([1-9][0-9]{0,4}x([1-9][0-9]{0,4})?|x[1-9][0-9]{0,4}|[1-9][0-9]{0,2}%|)[!^\<\>]?$ ]] \
    || stop "$(t "taille attendue pour --resize : 1200x627, 1200x, x627 ou 50% (reçu : $RESIZE)" "size expected for --resize: 1200x627, 1200x, x627 or 50% (received: $RESIZE)")"
[[ "$AVIF_DEPTH" =~ ^(8|10|12)$ ]] || stop "$(t "8, 10 ou 12 bits attendus pour --avif-depth : $AVIF_DEPTH" "8, 10 or 12 bits expected for --avif-depth: $AVIF_DEPTH")"
[[ "${BG_METHOD,,}" =~ ^(auto|ai|color)$ ]] || stop "$(t "méthode auto, ai ou color attendue pour --bg-method : $BG_METHOD" "method auto, ai or color expected for --bg-method: $BG_METHOD")"
BG_METHOD="${BG_METHOD,,}"
# Only the models that run on this computer (rembg also has names that send the picture to a paid service).
[[ "$BG_MODEL" =~ ^(u2net|u2netp|u2net_human_seg|silueta|isnet-general-use|isnet-anime|birefnet-[a-z0-9-]+|bria-rmbg)$ ]] \
    || stop "$(t "modèle inconnu pour --bg-model : $BG_MODEL" "unknown model for --bg-model: $BG_MODEL")"
if (( REMOVE_BG )) && [[ -n "$COMBINE" ]]; then
    stop "$(t "--remove-background et --combine ne vont pas ensemble : enlever les fonds d'abord" "--remove-background and --combine do not go together: remove the backgrounds first")"
fi
[[ "$EFFECT" =~ ^(none|frame|shadow|3d)$ ]] || stop "$(t "effet 3d, frame, shadow ou none attendu : $EFFECT" "effect 3d, frame, shadow or none expected: $EFFECT")"
[[ -z "$SUFFIX" || "$SUFFIX" =~ ^[A-Za-z0-9_@%+-][A-Za-z0-9._@%+-]*$ ]] \
    || stop "$(t "texte attendu pour --suffix : lettres, chiffres, point, tiret (reçu : $SUFFIX)" "text expected for --suffix: letters, digits, dot, dash (received: $SUFFIX)")"
if [[ -z "$COMBINE" && "$EFFECT" != none ]]; then stop "$(t "--effect s'utilise avec --combine" "--effect goes with --combine")"; fi
if [[ -n "$COMBINE" ]]; then
    [[ "$(extension_kind "$COMBINE")" =~ ^(jpg|png|webp)$ ]] || stop "$(t "nom en .jpg, .png ou .webp attendu pour --combine : $COMBINE" "name in .jpg, .png or .webp expected for --combine: $COMBINE")"
    (( ${#PATHS[@]} == 4 )) || stop "$(t "--combine demande quatre images (reçu : ${#PATHS[@]}) : haut-gauche, haut-droite, bas-gauche, bas-droite" \
        "--combine needs four images (received: ${#PATHS[@]}): top left, top right, bottom left, bottom right")"
    if (( RENAME )); then stop "$(t "--combine et --rename ne vont pas ensemble" "--combine and --rename do not go together")"; fi
fi
if (( RENAME )) && [[ -n "$RESIZE$SUFFIX" || "$RENAME_CONFLICT" == 1 ]]; then
    stop "$(t "--rename change seulement le nom des originaux : ne pas l'utiliser avec --format, --max-mb, --output-dir, --remove-background, --resize, --suffix ni les options d'ImageMagick (voir --date-name)" \
        "--rename changes the name of the originals only: do not use it with --format, --max-mb, --output-dir, --remove-background, --resize, --suffix nor the options of ImageMagick (see --date-name)")"
fi
if (( RENAME )); then OUTPUT_FOLDER=""; MAX_MB=0; fi       # settings of the configuration file: they are about new images
[[ "$QUALITY" =~ ^([1-9][0-9]?|100)$ ]] || stop "$(t "qualité de 1 à 100 attendue : $QUALITY" "quality from 1 to 100 expected: $QUALITY")"
[[ "$JOBS" =~ ^(0|[1-9][0-9]{0,2})$ ]] || stop "$(t "nombre de 0 à 999 attendu pour --jobs : $JOBS" "number from 0 to 999 expected for --jobs: $JOBS")"
if (( JOBS == 0 )); then JOBS="$(nproc 2>/dev/null || echo 2)"; fi
# shellcheck disable=SC2088  # "~/" written in the configuration file is text, replaced here
if [[ "$OUTPUT_FOLDER" == "~/"* ]]; then OUTPUT_FOLDER="${HOME:-/root}/${OUTPUT_FOLDER:2}"; fi
if (( JOBS > 1 )); then export MAGICK_THREAD_LIMIT=1 OMP_NUM_THREADS=1; fi      # several pictures at once: one thread each

if (( ${#PATHS[@]} == 0 )); then PATHS=(.); fi
# SOURCE TARGET: two names, a file, then an image that does not exist yet, or whose name is the one of the source with something more
# (photo.png photo.1200x627.png: the second run says that it exists).
is_target() {
    local stem="${1##*/}"
    [[ -f "$1" && "$(extension_kind "$2")" =~ ^(jpg|png|webp|heic|avif|jxl|tiff)$ ]] || return 1
    [[ ! -e "$2" ]] || { [[ -f "$2" && ! "$1" -ef "$2" && "${2##*/}" == "${stem%.*}".* ]]; }
}
if (( ${#PATHS[@]} == 2 && ! RENAME )) && is_target "${PATHS[@]}"; then
    ONLY_TARGET="$(realpath -m -- "${PATHS[1]}")"
    PATHS=("${PATHS[0]}")
fi
show_configuration
check_software
if (( REMOVE_BG )); then check_rembg; fi
run "${PATHS[@]}" || exit 1
exit 0
