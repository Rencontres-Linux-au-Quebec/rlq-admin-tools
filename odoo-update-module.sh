#!/usr/bin/env bash
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux Inc.
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
#
# odoo-update-module.sh - updates Odoo modules (by default those of Rencontres Linux Quebec: rlq_*) then restarts Odoo through systemd.
#
# Sequence: (1) detection of the systemd service, its account, its folder, the database and the Odoo configuration; (2) modules
# found in the addons_path; (3) optional backup of the database (--backup); (4) waiting for a QUIET site (at most --wait-sec seconds, or the delays by profile,
# 15 minutes by default: fewer than --busy-visitors active visitors in the nginx logs); (5) copy of the previous modules (.tar.gz); (6) service
# STOPPED (no second Odoo on the database, no port conflict); (7) archive extracted (--zip); (8) update through "odoo -d BASE -u MODULES
# (2.17: the modules of the patterns not yet installed in the database are installed in the same command: -i MODULES; --no-install: never)
# --stop-after-init --no-http --workers=0 --max-cron-threads=0" under the service's account, with a maximum delay (--timeout) that kills the process
# if it does not finish - Ctrl+C answers at once; (9) update log checked (ERROR / CRITICAL); (10) service STARTED by
# systemd, state and port checked; (11) cache warm-up; (12) Odoo log checked since the start. After an error (8 to 12): ROLLBACK
# (previous modules put back, new update, restart; question on a terminal, automatic otherwise; --no-rollback to prevent it). The site
# never stays stopped; the exit code then says 1. An Odoo started by hand on the same database is refused (--force to override).
#
# Usage : odoo-update-module.sh [OPTION]...   (sans option : mettre à jour les modules rlq_* de la base du service, puis redémarrer)
#
# Options (par ordre alphabétique) :
#   --addons-dir DIR             dossier où décompresser l'archive .zip des modules (souvent un dossier d'addons) ; défaut : ADDONS_DIR, sinon le dossier de
#                                addons_path qui contient déjà ces modules
#   --anonymize                  anonymise ce qui est affiché (adresses IP, courriels, identifiants, jetons) par des pseudonymes stables ; clé ANONYMIZE
#   --backup                     sauvegarder la base avant (odoo-backup.sh --db BASE) ; échec = abandon, rien n'est arrêté
#   --busy-visitors N            sans effet depuis 1.39 : tout utilisateur connecté actif retarde la mise à jour ; conservé pour compatibilité (BUSY_VISITORS)
#   --changelog                  affiche le journal des modifications
#   --check-activity             état du site maintenant (visiteurs, écritures HTTP, base PostgreSQL) sans rien changer : 0 = calme, 3 = occupé
#   --check-order                vérifier l'ordre de démarrage et d'arrêt des services (Odoo, PostgreSQL, nginx, app-log-live, préchauffage) ; lecture seule, rien n'est modifié
#   --color WHEN                 couleurs : auto = sur un terminal seulement (défaut) ; always = aussi dans un tube ou un fichier (--color always | less -R) ; never = aucune (clé COLOR)
#   -c, --config FILE            ce fichier de configuration SEUL (défaut : /etc/default/odoo-update-module.conf, puis
#                                ~/.odoo-update-module.conf s'il existe ; la ligne de commande est prioritaire)
#   --config-merge               réécrit le fichier de configuration d'après la NOUVELLE configuration par défaut en gardant ses valeurs (copie FICHIER.bak-AAAAMMJJ-HHMMSS), puis quitte
#   --db NAME                    base à mettre à jour (défaut : « -d » de la commande du service, sinon db_name d'Odoo)
#   --dry-run                    montrer ce qui serait fait (service, base, modules, commandes), sans rien arrêter ni écrire
#   --fix-order                  corriger l'ordre d'arrêt (unité odoo-wait-low-activity.service et drop-in d'Odoo) puis le revérifier ; confirmation demandée (--yes : sans question)
#   --force                      continuer malgré un Odoo lancé à la main (il est alors ignoré, pas arrêté)
#   --force-busy                 conservée pour compatibilité : les lectures seules ne bloquent jamais la mise à jour, les écritures la bloquent toujours (même avec cette option) ; FORCE_BUSY
#   -h, --help                   affiche cette aide et quitte
#   --i18n-overwrite             remplacer les traductions déjà chargées dans la base par celles des fichiers .po des modules (option --i18n-overwrite d'Odoo) ;
#   --install-service            installer le service systemd d'arrêt propre (odoo-wait-low-activity.service) : attente d'un site calme, puis arrêt d'Odoo, de PostgreSQL et de nginx, dans cet ordre ; --dry-run affiche l'unité sans l'écrire ; confirmation demandée (--yes : sans question)
#                                sans elle, une traduction déjà chargée est gardée même si le module la corrige
#   --lang LANG                  langue d'affichage : en ou fr (défaut : LANGUAGE du fichier de configuration, sinon LC_ALL / LC_MESSAGES / LANG)
#   --menu   menu interactif des opérations courantes (dialog si installé ; terminal requis)
#   --module PATTERN             module à mettre à jour ; motif accepté (« rlq_* »), option répétable (défaut : MODULES, soit rlq_*)
#   --no-install                 ne jamais installer un module des motifs qui n'est pas encore installé dans la base (clé INSTALL_MISSING=non) ; sinon il est
#                                installé (odoo -i) dans la même commande que la mise à jour des autres (odoo -u), sans question
#   --no-rollback                jamais de retour arrière automatique (clé ROLLBACK=non) ; sinon, après des erreurs (mise à jour, démarrage, journal du service),
#                                les modules sont remis dans leur version d'avant (copie prise avant la décompression), mis à jour de nouveau, et Odoo redémarré
#   --no-warmup                  ne pas préchauffer le cache d'Odoo après le redémarrage (clé WARMUP=non) ; sinon odoo-warmup.py charge les pages publiques,
#                                les derniers événements et sondages, les écrans d'administration (réglages : /etc/default/odoo-warmup.conf)
#   --odoo-conf FILE             configuration d'Odoo (défaut : ODOO_CONF, sinon config.conf du dossier du service, sinon emplacements connus)
#   --remove-missing             comme --update-list, puis RETIRE de la base les modules non installés dont le code n'est plus sur le disque (leur
#                                icône répond 404 dans le menu Applications) ; confirmation [o/N] sur un terminal, --yes sinon ; un module installé n'est jamais retiré
#   --report-err                 afficher à la fin un rapport d'erreurs à copier-coller (programme, version, serveur,
#                                échecs, avertissements) ; désactive couleurs et questions interactives
#   --restart-only               redémarrer Odoo SANS mettre à jour de modules : attente d'un site calme, arrêt, démarrage, première réponse,
#                                préchauffage, contrôle du journal, durées (changement de odoo.conf ou de run.sh, TMPDIR...)
#   --restart-postgresql         comme --restart-only, et redémarre aussi PostgreSQL entre l'arrêt et le démarrage d'Odoo (réglage qui l'exige,
#                                p. ex. shared_preload_libraries) ; attend qu'il accepte les connexions avant de relancer Odoo
#   --service NAME               service systemd d'Odoo (défaut : SERVICE, sinon détection automatique : erplibre* ou odoo*)
#   --stop-only                  arrêter Odoo proprement SANS le redémarrer (après l'attente d'un site calme) : utile juste avant d'arrêter le conteneur ou le serveur ; aucun module n'est touché
#   --stop-postgresql            comme --stop-only, et arrête aussi PostgreSQL après Odoo (service PG_SERVICE) ; rien n'est redémarré : pour un arrêt propre avant l'arrêt du conteneur ou du serveur
#   --theme N                    thème de couleurs : 0 couleurs du terminal (défaut), 1 fond sombre, 2 fond clair, 3 fond sombre contrasté, 4 fond clair contrasté (THEME dans la configuration)
#   --timeout SECONDS            durée maximale de la mise à jour (défaut : TIMEOUT, soit 1800)
#   --uninstall-service          désactiver et supprimer le service d'arrêt propre (odoo-wait-low-activity.service) écrit par --install-service ; confirmation demandée (--yes : sans question)
#   --update-list                mettre à jour la liste des applications d'Odoo (comme Applications > Mettre à jour la liste des applications), SANS
#                                arrêter Odoo : « odoo shell » sous le compte du service ; affiche les modules non installés dont le code n'est plus sur le disque
#   --user NAME                  compte sous lequel la mise à jour s'exécute (défaut : User= du service)
#   -v, --verbose                afficher chaque commande externe exécutée (systemctl, runuser, odoo, ss)
#   --version                    affiche la version et quitte
#   --visitor-window MIN         fenêtre de comptage des visiteurs actifs, en minutes (défaut : VISITOR_WINDOW, soit 5)
#   --wait-sec N                 attente maximale d'un site calme, en secondes (WAIT_SEC) : avec --check-activity, attend au plus N s que le site se calme ; à la mise à jour ou au redémarrage, remplace les délais selon le profil ; 0 = un seul contrôle
#   --yes                        confirme --remove-missing sans question (sans terminal : obligatoire) ; prend les valeurs par défaut des autres questions sans attendre
#   --zip FILE...                archive .zip des modules à décompresser avant la mise à jour (fichier, ou dossier : la plus récente) ; plusieurs archives :
#                                --zip a.zip b.zip, --zip *.zip ou --zip a.zip --zip b.zip, décompressées dans l'ordre ; un module ne peut être que dans
#                                une seule ; défaut : ZIP, sinon la plus
#                                récente « MODULE*.zip » du dossier courant ; « non » : ne rien décompresser ; s'il y a des versions plus anciennes des
#                                mêmes modules dans le dossier, propose de les effacer après une mise à jour réussie (question [o/N], jamais avec --yes)
#
# Configuration (/etc/default/odoo-update-module.conf, créée au premier lancement, PUIS ~/.odoo-update-module.conf s'il existe ; lue sans être
# exécutée ; la ligne de commande l'emporte sur les fichiers) :
#   ADDONS_DIR=                   dossier de décompression de l'archive .zip (vide : celui de addons_path qui contient déjà les modules)
#   BACKUP=non                    sauvegarder avant (oui / non)
#   BUSY_VISITORS=3               sans effet depuis 1.39 (tout utilisateur connecté actif retarde la mise à jour) ; conservé pour compatibilité
#   VISITOR_WINDOW=5              fenêtre de comptage des visiteurs actifs, en minutes
#   COMMAND=                      commande d'Odoo (vide : ./odoo_bin.sh du dossier du service, sinon odoo-bin)
#   DATABASE=                     base (vide : « -d » du service, sinon db_name d'Odoo)
#   LANGUAGE=auto                 langue d'affichage : en, fr ou auto (suivre LC_ALL / LANG)
#   MODULES=rlq_*                 modules à mettre à jour, séparés par des espaces (motifs acceptés)
#   INSTALL_MISSING=oui           installer les modules des motifs qui ne sont pas encore installés dans la base (oui / non ; non = comme --no-install)
#   MODULES_BACKUP_DIR=/var/backups/odoo-update-module   copies des modules AVANT la mise à jour (.tar.gz, les 10 dernières gardées) : base du retour arrière
#   ODOO_CONF=                    configuration d'Odoo (vide : config.conf du dossier du service, sinon emplacements connus)
#   ODOO_DIR=                     dossier d'Odoo (vide : WorkingDirectory= du service)
#   ROLLBACK=oui                  retour arrière des modules après des erreurs (oui / non) ; question sur un terminal, automatique sinon
#   RUN_USER=                     compte de la mise à jour (vide : User= du service)
#   SERVICE=                      service systemd d'Odoo (vide : détection automatique parmi erplibre* et odoo*, sinon erplibre_erplibre.service)
#   ZIP=                          archive(s) .zip des modules (fichier ou dossier, plusieurs séparés par des espaces ; vide : « MODULE*.zip » le plus récent du dossier courant ; non : aucune)
#   WARMUP=oui                    préchauffer le cache d'Odoo après le redémarrage (odoo-warmup.py) ; non = comme --no-warmup
#   TIMEOUT=1800                  durée maximale de la mise à jour, en secondes
#   WAIT=90                       attente maximale du démarrage (service actif, puis port à l'écoute), en secondes
#   PG_SERVICE=postgresql         service systemd de PostgreSQL redémarré par --restart-postgresql
#   NGINX_SERVICE=nginx.service    service systemd du site web : démarré avant Odoo et arrêté après lui (--install-service)
#   WAIT_SEC=                     attente maximale d'un site calme, en secondes (vide : délais selon le profil ci-dessous ; 0 = un seul contrôle)
#   SHUTDOWN_WAIT_SEC=180         attente maximale d'un site calme avant l'arrêt du système, en secondes (service de --install-service ; avertissement au-delà de 1500)
#   WAIT_CONNECTED=60             attente maximale, en minutes, si un utilisateur connecté est actif
#   WAIT_CONNECTED_LOW=3          idem si l'activité est faible (moins de LOW_REQUESTS requêtes)
#   WAIT_ANONYMOUS=30             attente maximale, en minutes, si seuls des visiteurs non connectés sont actifs
#   WAIT_ANONYMOUS_LOW=2          idem si l'activité est faible
#   LIGHT_WRITES=                 écritures HTTP légères en plus (expression régulière des adresses, sans le « / » du début) : comme les visiteurs, elles n'annulent pas la mise à jour
#   LIGHT_WRITES_WAIT=oui         une écriture légère (discussion, présence) retarde la mise à jour ; si elle continue, la mise à jour est annulée (oui / non ; non : simple note)
#   READ_REQUESTS=                requêtes POST en lecture seule en plus (expression régulière des adresses, sans le « / » du début) : ignorées, elles ne retardent ni n'annulent la mise à jour
#   LOW_REQUESTS=10               activité faible : moins de N requêtes (hors robots) dans la fenêtre VISITOR_WINDOW
#   CONNECTED_WINDOW=15           un utilisateur connecté compte s'il a été actif dans les N dernières minutes (session encore valide ignorée)
#   FORCE_BUSY=non                mettre à jour quand même si le site reste occupé (défaut : non : la mise à jour est annulée)
#   WRITE_GRACE=60                une écriture de l'administration d'Odoo (call_kw) terminée depuis plus de N secondes ne bloque plus, sauf si un formulaire
#                                est de nouveau en cours de modification (onchange après elle) ; 0 = toute écriture des 5 dernières minutes bloque (comme avant)
#
# ========================================================================================================================

set -euo pipefail
for _d in /usr/local/sbin /usr/sbin /sbin; do [[ -n "${NGINX_TOOLS_TESTS:-}" ]] && break; case ":$PATH:" in *":$_d:"*) ;; *) PATH="$PATH:$_d" ;; esac; done
export PATH

readonly SCRIPT_VERSION="2.30.20261230.183256"
SCRIPT_NAME="$(basename "${BASH_SOURCE[0]}" .sh)"; readonly SCRIPT_NAME
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; readonly SCRIPT_DIR
SCRIPT_PATH="$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")"; readonly SCRIPT_PATH
CHANGELOG_FILE="$SCRIPT_DIR/CHANGELOG.md"
readonly CHANGELOG_FILE

# Section of this program in CHANGELOG.md (from its "## <file name>" heading to the next "## " heading).
changelog_section() {
    awk -v cle="${BASH_SOURCE[0]##*/}" '/^## /{dans=($0 == "## " cle); if (dans) print; next} dans' "$CHANGELOG_FILE"
}
# Display language (en or fr): --lang, ODOO_UPDATE_MODULE_LANG, LANGUAGE of the configuration file, LC_ALL / LANG - apps/_i18n.sh translates the output.
if [[ -r "$SCRIPT_DIR/apps/_i18n.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_i18n.sh"
    i18n_relancer "$SCRIPT_NAME" ODOO_UPDATE_MODULE_LANG "$0" "$@"
    config_fusion_si_demande odoo-update-module "$@"      # --config-merge (apps/_i18n.sh -> apps/_config.py): rewrites the configuration from the new default one, then exits
fi
declare -F tty_ligne >/dev/null || tty_ligne() { :; }   # 1.x: apps/_i18n.sh absent: no terminal preparation
declare -F appliquer_effacements >/dev/null || appliquer_effacements() { printf '%s' "$1"; }   # without apps/_i18n.sh: answer kept as typed
# 1.11: without apps/_i18n.sh, plain execution (no Ctrl+C question).
declare -F pad_cols >/dev/null || pad_cols() { printf '%-*s' "$2" "$1"; }     # 1.13 : sans apps/_i18n.sh, remplissage en octets (comme avant)
declare -F run_interruptible >/dev/null || run_interruptible() { "$@"; }
declare -F ctrl_c_child >/dev/null || ctrl_c_child() { "$@"; }
# Common library: Odoo configuration (ports, db_name...).
if [[ -r "$SCRIPT_DIR/apps/_odoo_conf.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_odoo_conf.sh"
fi

# Common option --color WHEN (apps/_color.sh): COLOR_ON=1 when the colors are written (--color, NO_COLOR, COLOR, then the terminal).
COLOR_ON=0
if [[ -r "$SCRIPT_DIR/apps/_color.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_color.sh"
    color_decide odoo-update-module "$@"
elif [[ -t 1 && -z "${NO_COLOR:-}" ]]; then COLOR_ON=1; fi
if (( COLOR_ON )); then
    C_RED=$'\x1b[1;31m'; C_YELLOW=$'\x1b[1;33m'; C_GREEN=$'\x1b[1;32m'; C_RESET=$'\x1b[0m'
    C_CYAN=$'\x1b[1;36m'; C_BOLD=$'\x1b[1m'; C_DIM=$'\x1b[90m'
else C_RED=""; C_YELLOW=""; C_GREEN=""; C_RESET=""; C_CYAN=""; C_BOLD=""; C_DIM=""; fi
# Common option --theme N (apps/_theme.sh): the colors above in the theme chosen (--theme, THEME, NGINX_TOOLS_THEME).
if [[ -r "$SCRIPT_DIR/apps/_theme.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_theme.sh"
    theme_appliquer odoo-update-module "$@"
fi

# --- Options -----------------------------------------------------------------------------------------------------------
SERVICE=""; SERVICE_DETECTE=0; SERVICE_FOURNI=0; MODULES_MOTIFS="rlq_*"; ONLY_DB=""; ODOO_CONF_OPT=""; ODOO_DIR=""; RUN_USER=""; COMMAND=""
DO_INSTALL=1; TIMEOUT=1800; WAIT=90; DO_BACKUP=0; DO_DRY_RUN=0; DO_FORCE=0; DO_WARMUP=1; DO_I18N_OVERWRITE=0; VERBOSE=0; CLI_MODULES=0; ADDONS_DIR=""; ZIP_ARG=""; ZIP_ARGS=(); CLI_ZIP=0
NGINX_SERVICE=nginx.service; LIGHT_WRITES=""; LIGHT_WRITES_WAIT=1; WRITE_GRACE=60; READ_REQUESTS=""; STOP_ONLY=0; STOP_PG=0; INSTALL_SERVICE=0; REMOVE_SERVICE=0; CHECK_ORDER=0; FIX_ORDER=0; SHUTDOWN_WAIT_SEC=180; WAIT_SEC=""; WAIT_CONNECTED=60; WAIT_CONNECTED_LOW=3; WAIT_ANONYMOUS=30; WAIT_ANONYMOUS_LOW=2; LOW_REQUESTS=10; CONNECTED_WINDOW=15; BUSY_VISITORS=3; VISITOR_WINDOW=5; CLI_BUSY=0; CLI_WINDOW=0; DO_ROLLBACK=1; FORCE_BUSY=0; CHECK_ACTIVITY=0; UPDATE_LIST=0; REMOVE_MISSING=0; DO_YES=0; RESTART_ONLY=0; RESTART_PG=0; PG_SERVICE="postgresql"                                          # 1.11: quiet site before stopping Odoo; rollback of the modules after errors
NGINX_LOG_DIR="${ODOO_UPDATE_MODULE_NGINX_DIR:-/var/log/nginx}"
MODULES_BACKUP_DIR="${ODOO_UPDATE_MODULE_BACKUP_DIR:-/var/backups/odoo-update-module}"
LOG_DIR="${ODOO_UPDATE_MODULE_LOG_DIR:-/var/log/odoo-update-module}"
# --report-err: error report to copy and paste at the end of the run - apps/_rapport.sh
if [[ -r "$SCRIPT_DIR/apps/_rapport.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_rapport.sh"
    rapport_si_demande "$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")" "$SCRIPT_VERSION" "$SCRIPT_DIR" "$@"
fi
# First line of EVERY run, even with --help: the name and version of the program (--version displays it itself).
case " $* " in *" --version "*) ;; *) echo "odoo-update-module.sh v$SCRIPT_VERSION" ;; esac
# Configuration (/etc/default/odoo-update-module.conf, then ~/.odoo-update-module.conf; -c/--config: this file ONLY): default values of the options, the command line wins.
if declare -F config_lire >/dev/null; then
    config_lire "$SCRIPT_NAME" "$@"
    config_defaut ADDONS_DIR ADDONS_DIR --addons-dir texte
    config_defaut DO_BACKUP BACKUP --backup booleen
    config_defaut BUSY_VISITORS BUSY_VISITORS --busy-visitors nombre
    config_defaut LIGHT_WRITES LIGHT_WRITES LIGHT_WRITES texte
    config_defaut LIGHT_WRITES_WAIT LIGHT_WRITES_WAIT LIGHT_WRITES_WAIT booleen
    config_defaut WRITE_GRACE WRITE_GRACE WRITE_GRACE nombre
    config_defaut READ_REQUESTS READ_REQUESTS READ_REQUESTS texte
    config_defaut VISITOR_WINDOW VISITOR_WINDOW --visitor-window nombre
    config_defaut MODULES_BACKUP_DIR MODULES_BACKUP_DIR MODULES_BACKUP_DIR texte
    config_defaut DO_ROLLBACK ROLLBACK --no-rollback booleen
    config_defaut WAIT_SEC WAIT_SEC --wait-sec nombre
    config_defaut SHUTDOWN_WAIT_SEC SHUTDOWN_WAIT_SEC SHUTDOWN_WAIT_SEC nombre
    config_defaut WAIT_CONNECTED WAIT_CONNECTED WAIT_CONNECTED nombre
    config_defaut WAIT_CONNECTED_LOW WAIT_CONNECTED_LOW WAIT_CONNECTED_LOW nombre
    config_defaut WAIT_ANONYMOUS WAIT_ANONYMOUS WAIT_ANONYMOUS nombre
    config_defaut WAIT_ANONYMOUS_LOW WAIT_ANONYMOUS_LOW WAIT_ANONYMOUS_LOW nombre
    config_defaut LOW_REQUESTS LOW_REQUESTS LOW_REQUESTS nombre
    config_defaut CONNECTED_WINDOW CONNECTED_WINDOW CONNECTED_WINDOW nombre
    config_defaut FORCE_BUSY FORCE_BUSY --force-busy booleen
    config_defaut COMMAND COMMAND COMMAND texte
    config_defaut ONLY_DB DATABASE --db texte
    config_defaut MODULES_MOTIFS MODULES --module texte
    config_defaut DO_INSTALL INSTALL_MISSING --no-install booleen      # 2.17
    config_defaut ODOO_CONF_OPT ODOO_CONF --odoo-conf texte
    config_defaut ODOO_DIR ODOO_DIR ODOO_DIR texte
    config_defaut RUN_USER RUN_USER --user texte
    config_defaut SERVICE SERVICE --service texte
    config_defaut TIMEOUT TIMEOUT --timeout nombre
    config_defaut WAIT WAIT WAIT nombre
    config_defaut PG_SERVICE PG_SERVICE PG_SERVICE texte
    config_defaut NGINX_SERVICE NGINX_SERVICE NGINX_SERVICE texte     # 2.12: web server, kept up until Odoo has stopped
    config_defaut DO_WARMUP WARMUP --no-warmup booleen
    config_defaut VERBOSE VERBOSE --verbose booleen
    config_defaut ZIP_ARG ZIP --zip texte
    case " $* " in *" --version "*|*" --help "*|*" -h "*|*" --changelog "*) ;; *) config_afficher ;; esac
fi

# Menu --menu (2.x) : apps/_menu.sh (dialog si installé, sinon texte). Entrées : TAG|FR|EN|CONFIRMATION.
# shellcheck source=/dev/null  # bibliothèque livrée à côté du programme
[[ -r "$SCRIPT_DIR/apps/_menu.sh" ]] && . "$SCRIPT_DIR/apps/_menu.sh"
# shellcheck disable=SC2034  # lues par apps/_menu.sh (chargé plus haut)
MENU_ENTREES=(
    "--dry-run|Montrer la mise à jour sans la faire|Show the update without doing it|0"
    "--check-activity|État du site maintenant|Site activity now|0"
    "--update-list|Mettre à jour la liste des applications|Update the list of applications|1"
    "--remove-missing|Retirer les modules sans code sur le disque|Remove the modules without code on the disk|1"
    "--restart-only|Redémarrer Odoo sans mettre à jour de modules|Restart Odoo without updating modules|1"
    "--restart-postgresql|Redémarrer PostgreSQL et Odoo|Restart PostgreSQL and Odoo|1"
    "|Mettre à jour le ou les modules (configuration)|Update the modules (configuration)|1"
)
declare -F menu_si_demande >/dev/null && menu_si_demande "$SCRIPT_DIR/$(basename "${BASH_SOURCE[0]}")" "$@"

# An option without its value is refused here, with a message (apps/_options.sh).
if [[ -r "$SCRIPT_DIR/apps/_options.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_options.sh"
    options_values_check --addons-dir --busy-visitors -c --color --config --db --lang --module --odoo-conf --service --theme --timeout --user \
        --visitor-window --wait-sec --zip :: "$@"
fi
# shellcheck disable=SC2034  # FORCE_BUSY: kept for compatibility, no effect (see CHANGELOG 1.17)
while [[ $# -gt 0 ]]; do
    case "$1" in
        --addons-dir) ADDONS_DIR="${2:-}"; shift 2 ;;
        --backup) DO_BACKUP=1; shift ;;
        --busy-visitors) BUSY_VISITORS="${2:-}"; CLI_BUSY=1; shift 2 ;;
        --check-activity) CHECK_ACTIVITY=1; shift ;;
        --force-busy) FORCE_BUSY=1; shift ;;
        --menu) shift ;;     # --menu (apps/_menu.sh) : traité avant la boucle
        --changelog)
            if [[ ! -r "$CHANGELOG_FILE" ]]; then
                echo "Changelog introuvable : $CHANGELOG_FILE" >&2
                exit 1
            fi
            if (( COLOR_ON )); then
                # Numeros de version en cyan gras ; SIGPIPE (ex. "| head") laisse terminer proprement par defaut.
                changelog_section | sed -E $'s/([0-9]+\\.[0-9]+\\.[0-9]{8}\\.[0-9]{6})/\\x1b[1;36m\\1\\x1b[0m/' || true  # lecteur ferme plus tot (| head) : SIGPIPE attendu
            else
                changelog_section || true  # lecteur ferme plus tot (| head) : SIGPIPE attendu
            fi
            exit 0
            ;;
        -c|--config) shift 2 ;;                # lus avant (apps/_i18n.sh : config_lire)
        --config=*|--lang=*) shift ;;
        --db) ONLY_DB="${2:-}"; shift 2 ;;
        --dry-run) DO_DRY_RUN=1; shift ;;
        --force) DO_FORCE=1; shift ;;
        --i18n-overwrite) DO_I18N_OVERWRITE=1; shift ;;   # 1.30: passed to odoo -u (translations of the modules replace those of the database)
        -h|--help) sed -n '/^# Usage :/,/^# =/p' "$SCRIPT_PATH" | sed '$d; s/^# \{0,1\}//'; exit 0 ;;
        --lang) shift 2 ;;                     # lu avant (apps/_i18n.sh)
        --module)
            if (( CLI_MODULES == 0 )); then MODULES_MOTIFS=""; CLI_MODULES=1; fi
            MODULES_MOTIFS+="${MODULES_MOTIFS:+ }${2:-}"; shift 2 ;;
        --no-install) DO_INSTALL=0; shift ;;            # 2.17: modules not installed in the database are left as they are
        --no-rollback) DO_ROLLBACK=0; shift ;;
        --no-warmup) DO_WARMUP=0; shift ;;
        --odoo-conf) ODOO_CONF_OPT="${2:-}"; shift 2 ;;
        --restart-only) RESTART_ONLY=1; shift ;;
        --restart-postgresql) RESTART_ONLY=1; RESTART_PG=1; shift ;;
        --stop-only) STOP_ONLY=1; RESTART_ONLY=1; shift ;;
        --stop-postgresql) STOP_ONLY=1; STOP_PG=1; RESTART_ONLY=1; shift ;;
        --check-order) CHECK_ORDER=1; shift ;;      # 2.15: read only, see verifier_ordre
        --fix-order) FIX_ORDER=1; shift ;;      # 2.15: rewrites the stop order when verifier_ordre finds it wrong
        --install-service) INSTALL_SERVICE=1; shift ;;      # 2.13: --install-service is the only name for this option
        --uninstall-service|--remove-service) REMOVE_SERVICE=1; shift ;;      # 2.8: --remove-service is a former name, still accepted
        --report-err) shift ;;                 # handled before (apps/_rapport.sh); accepted here with --help, --version...
        --color) shift 2 ;;                         # read before (apps/_color.sh)
        --color=*) shift ;;
        --theme) shift 2 ;;                         # read before (apps/_theme.sh)
        --theme=*) shift ;;
        --service) SERVICE="${2:-}"; shift 2 ;;
        --timeout) TIMEOUT="${2:-}"; shift 2 ;;
        --update-list) UPDATE_LIST=1; shift ;;                  # 1.41: list of the applications updated, Odoo not stopped
        --remove-missing) UPDATE_LIST=1; REMOVE_MISSING=1; shift ;;   # 1.42: + removal of the modules without code on the disk (not installed)
        --yes) DO_YES=1; shift ;;                               # 1.42: confirmation of --remove-missing without a terminal
        --user) RUN_USER="${2:-}"; shift 2 ;;
        -v|--verbose) VERBOSE=1; shift ;;
        --version) echo "odoo-update-module.sh version $SCRIPT_VERSION"; exit 0 ;;
        --visitor-window) VISITOR_WINDOW="${2:-}"; CLI_WINDOW=1; shift 2 ;;
        --wait-sec) WAIT_SEC="${2:-}"; shift 2 ;;
        --zip) if (( CLI_ZIP == 0 )); then ZIP_ARG=""; CLI_ZIP=1; fi          # 1.37: repeatable; the first --zip replaces the ZIP of the configuration
               ZIP_ARGS+=("${2:-}"); shift 2
               # 2.18: "--zip *.zip": the shell gives several names; every following argument that is not an option is one more archive
               while (( $# > 0 )) && [[ "$1" != -* ]]; do ZIP_ARGS+=("$1"); shift; done ;;
        *) echo "Argument inconnu: $1 (voir --help)" >&2; exit 1 ;;
    esac
done
# Missing software (rule of 2026-12-09, apps/_requis.sh): checked at startup, installed after a question (root, terminal);
# without a terminal or without root, one line with the command, at most once a day. The program goes on in every case.
if [[ -r "$SCRIPT_DIR/apps/_requis.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$SCRIPT_DIR/apps/_requis.sh"
    if (( DO_YES )); then export NGINX_TOOLS_INSTALL=no; fi     # 2.9: --yes: missing software is not installed without a question (default N)
    requis_verifier "$SCRIPT_NAME.sh" "curl:curl:vérification du site après la mise à jour|check of the site after the update"
fi

# --- Outils -------------------------------------------------------------------------------------------------------------
# Presentation: little text, color to guide the eye - green = success, yellow = warning, red = failure, cyan = step, gray = secondary detail.
ok()   { echo "  ${C_GREEN}✔${C_RESET} $*"; }
attn() { echo "  ${C_YELLOW}⚠ [ATTN]${C_RESET} ${C_YELLOW}$*${C_RESET}"; }
ko()   { echo "  ${C_RED}✖ [FAIL]${C_RESET} ${C_RED}$*${C_RESET}"; }
sim()  { echo "  ${C_DIM}(simulation)${C_RESET} $*"; }
detail() { echo "    ${C_DIM}$*${C_RESET}"; }
# 1.40: detail line of the activity report (wait for a quiet site, --check-activity): e-mail addresses, times and numbers stand out of the
# dim text (request of the administrator, 2026-11-20). An IP address, a path (-125/, /2026) or a version keeps the dim colour of the line.
# No colour when the output is redirected (C_RESET empty) or when perl is missing: the plain line is printed.
detail_vif() {
    if [[ -z "$C_RESET" ]] || ! command -v perl >/dev/null 2>&1; then detail "$*"; return; fi
    local ligne
    ligne=$(printf '%s' "$*" | CE="$C_CYAN" CT="$C_GREEN" CN="$C_YELLOW" CD="$C_DIM" CR="$C_RESET" perl -CSD -pe '
        s{([\w.+-]+@[\w-]+(?:\.[\w-]+)+)|(?<![\w:.])(\d{1,2}:\d{2}(?::\d{2})?)(?![\w:.])|(?<![\w.:@/+-])(\d+(?:,\d+)?)(?![\w.:@/%+-]|\.\d)}{
            defined $1 ? "$ENV{CR}$ENV{CE}$1$ENV{CR}$ENV{CD}" : defined $2 ? "$ENV{CR}$ENV{CT}$2$ENV{CR}$ENV{CD}" : "$ENV{CR}$ENV{CN}$3$ENV{CR}$ENV{CD}"
        }ge') || ligne="$*"
    detail "$ligne"
}
en_retrait() { local l; while IFS= read -r l; do printf '        %s%s%s\n' "$1" "$l" "$C_RESET"; done; }       # lines read on the input, indented, in the given color
champ() { printf '  %s%s%s %s\n' "$C_DIM" "$(pad_cols "$1" 13)" "$C_RESET" "$2"; }         # field "Base :" "value"; 1.13: width in columns (accented label)
ETAPE=0; ETAPES=0
etape() { ETAPE=$((ETAPE + 1)); echo; echo "${C_CYAN}▶ [${ETAPE}/${ETAPES}] $*${C_RESET}"; }
exec 3>&2
trace() {       # --verbose: the exact external command, before its execution (on the error output)
    if [[ "$VERBOSE" == "1" ]]; then printf '+ %s\n' "$*" >&3; fi
    return 0
}
sc() { trace systemctl "$@"; systemctl "$@"; }

# Automatic detection of the Odoo service (--service or SERVICE take precedence): units "erplibre*" or "odoo*"
# (in production: erplibre or odoo), excluding auxiliary units (warmup, backup, update, mail, retry...). Active one preferred.
# 2.18: odoo-wait-low-activity.service (the clean stop unit written by --install-service) is excluded too ("wait"). 2026-12-14:
# "plusieurs services Odoo possibles (erplibre.service odoo-wait-low-activity.service)". Two real Odoo services stay an error (never a guess).
deviner_service() {
    local liste candidats actifs
    trace systemctl list-units --type=service --all --no-legend --plain
    liste="$(systemctl list-units --type=service --all --no-legend --plain 2>/dev/null || true)"
    candidats="$(awk '{ n=$1; sub(/^[^A-Za-z0-9]+/, "", n) } n ~ /^(erplibre|odoo)[A-Za-z0-9@_.:-]*\.service$/ && n !~ /(warmup|backup|update|mail|retry|run|monitor|watch|survey|log|check|wait)/ { print n, $3 }' <<< "$liste" | sort -u)"
    actifs="$(awk '$2 == "active" { print $1 }' <<< "$candidats")"
    if [[ -n "$actifs" ]]; then candidats="$actifs"; else candidats="$(awk '{ print $1 }' <<< "$candidats")"; fi
    if [[ -z "$candidats" ]]; then SERVICE="erplibre_erplibre.service"; return 0; fi
    if (( $(wc -l <<< "$candidats") > 1 )); then
        echo "ERREUR: plusieurs services Odoo possibles ($(tr '\n' ' ' <<< "$candidats")) : précisez --service ou SERVICE dans la configuration." >&2
        exit 1
    fi
    SERVICE="$candidats"; SERVICE_DETECTE=1
}
if [[ -n "$SERVICE" ]]; then SERVICE_FOURNI=1; else deviner_service; fi     # 2.5: a service given by --service or the configuration is never guessed

[[ "$TIMEOUT" =~ ^[0-9]+$ && "$TIMEOUT" -ge 1 ]] || { echo "ERREUR: --timeout attend un nombre de secondes (reçu : « $TIMEOUT »)." >&2; exit 1; }
[[ "$WAIT" =~ ^[0-9]+$ ]] || { echo "ERREUR: WAIT attend un nombre de secondes (reçu : « $WAIT »)." >&2; exit 1; }
[[ -z "$WAIT_SEC" || "$WAIT_SEC" =~ ^[0-9]+$ ]] || { echo "ERREUR: --wait-sec attend un nombre de secondes (reçu : « $WAIT_SEC »)." >&2; exit 1; }
(( ! (STOP_ONLY && RESTART_PG) )) || { echo "ERREUR: --stop-only et --restart-postgresql sont incompatibles." >&2; exit 1; }
[[ "$SERVICE" =~ ^[A-Za-z0-9@_.:-]+$ ]] || { echo "ERREUR: nom de service invalide : « $SERVICE »." >&2; exit 1; }
[[ "$SERVICE" == *.* ]] || SERVICE="$SERVICE.service"

# Lock (flock): only one update at a time (timer, cron and manual launch may cross).
prendre_verrou() {
    local dir="${NGINX_TOOLS_LOCK_DIR:-/run/lock}" ok
    command -v flock >/dev/null 2>&1 || return 0
    [[ -d "$dir" && -w "$dir" ]] || dir="${TMPDIR:-/tmp}"
    exec 9>>"$dir/odoo-update-module.lock" || return 0
    flock -n 9 && ok=1 || ok=0
    if (( ! ok )); then
        echo "ERREUR: une autre exécution de odoo-update-module est en cours (verrou $dir/odoo-update-module.lock) — abandon." >&2
        exit 75
    fi
}

# --- Detection: service, account, folder, database, configuration, modules ------------------------------------------------
propriete() { systemctl show -p "$1" --value -- "$SERVICE" 2>/dev/null || true; }   # owner of the service (empty if absent)

detecter_service() {
    local charge exec_start argv
    charge=$(propriete LoadState)
    if [[ "$charge" == "not-found" || -z "$charge" ]]; then
        if (( SERVICE_FOURNI )); then
            ko "service « $SERVICE » introuvable (systemctl) : voir --service ou SERVICE dans la configuration"
        else                                                    # 2.5: nothing guessed: this server has no Odoo service
            ko "Odoo n'est pas installé sur ce serveur : aucun service systemd erplibre* ou odoo* trouvé. Ce programme ne s'exécute que sur un serveur Odoo (utiliser --service NOM si le service porte un autre nom)."
        fi
        exit 1
    fi
    [[ -n "$RUN_USER" ]] || RUN_USER=$(propriete User)
    [[ -n "$ODOO_DIR" ]] || ODOO_DIR=$(propriete WorkingDirectory)
    exec_start=$(propriete ExecStart)
    argv=$(sed -n 's/.*argv\[\]=\([^;]*\);.*/\1/p' <<< "$exec_start" | head -1)
    [[ -n "$ODOO_DIR" && "$ODOO_DIR" != "!"* ]] || ODOO_DIR=""
    if [[ -z "$ODOO_DIR" && -n "$argv" ]]; then ODOO_DIR=$(dirname "${argv%% *}"); fi
    if [[ -z "$ONLY_DB" && "$argv" =~ (^|[[:space:]])(-d|--database)[[:space:]=]+([^[:space:]]+) ]]; then
        BASE_DU_SERVICE="${BASH_REMATCH[3]}"
    fi
}

trouver_conf() {
    if [[ -n "$ODOO_CONF_OPT" ]]; then
        [[ -r "$ODOO_CONF_OPT" ]] || { ko "configuration d'Odoo illisible : $ODOO_CONF_OPT"; exit 1; }
        ODOO_CONF_UTILISEE="$ODOO_CONF_OPT"; return 0
    fi
    if [[ -n "$ODOO_DIR" && -r "$ODOO_DIR/config.conf" ]]; then ODOO_CONF_UTILISEE="$ODOO_DIR/config.conf"; return 0; fi
    if declare -F odoo_conf_trouver >/dev/null; then ODOO_CONF_UTILISEE=$(odoo_conf_trouver) || ODOO_CONF_UTILISEE=""; fi
    [[ -n "$ODOO_CONF_UTILISEE" ]] || { ko "configuration d'Odoo introuvable (voir --odoo-conf ou ODOO_CONF)"; exit 1; }
}

# base_des_processus (1.46): name of the database read from the PostgreSQL process list ("postgres: 18/main: USER BASE [local] idle"), used when neither
# the service nor the configuration names it (db_name False). Only when exactly one user database is served; otherwise empty (the program asks for --db).
base_des_processus() {
    local bases
    bases=$(ps -eo args= 2>/dev/null | sed -n 's/^postgres: [^:]*: [^ ]* \([A-Za-z0-9_.-]*\) \[local\].*$/\1/p' | grep -v -x -e postgres -e template0 -e template1 | sort -u || true)
    if [[ -n "$bases" && "$(grep -c . <<< "$bases")" -eq 1 ]]; then echo "$bases"; fi
    return 0
}

trouver_base() {
    local v
    DB="$ONLY_DB"
    [[ -n "$DB" ]] || DB="${BASE_DU_SERVICE:-}"
    if [[ -z "$DB" ]]; then
        v=$(odoo_conf_valeur "$ODOO_CONF_UTILISEE" db_name 2>/dev/null || true)
        if [[ -n "$v" && "$v" != "False" && "$v" != *","* ]]; then DB="$v"; fi
    fi
    if [[ -z "$DB" ]]; then
        DB=$(base_des_processus)
        if [[ -n "$DB" ]]; then detail "base lue dans les processus PostgreSQL : $DB"; fi
    fi
    # shellcheck disable=SC2009  # ps (not pgrep) is deliberate: the test suite simulates the postgres processes through a mocked ps
    # 2.27: grep without -q reads ALL the output of ps. With "grep -q", grep stopped at the first postgres line and closed the pipe; ps, still
    # writing, got SIGPIPE, and "set -o pipefail" made the test false: "PostgreSQL ne tourne pas" while it was running.
    [[ -n "$DB" ]] || { if ps -eo args= 2>/dev/null | grep '^postgres: ' >/dev/null; then ko "base introuvable : ni --db, ni « -d » dans la commande du service, ni db_name dans la configuration d'Odoo"; else ko "Odoo et PostgreSQL ne tournent pas : la base ne peut pas être lue dans les processus PostgreSQL. Indiquer --db NOM, ou db_name dans la configuration d'Odoo"; fi; exit 1; }
    [[ "$DB" =~ ^[A-Za-z0-9_.-]+$ ]] || { ko "nom de base invalide : « $DB »"; exit 1; }
}

# .zip archive of the modules: --zip / ZIP (file, or folder: the most recent), otherwise the most recent "PATTERN*.zip" of the CURRENT folder; none: nothing to extract.
# A zip found without having asked for it is only a convenience; a zip REQUESTED and not found is an error.
ZIP_FICHIERS=(); ZIP_MODULES=(); ZIP_VERSIONS=(); ZIP_SERVEUR=(); ZIP_SOURCES=(); DESTINATION=""; MODULES_SERVEUR=()
# zip_inspecter FILE: "module<TAB>manifest version<TAB>1 when the manifest has a post_load hook (server-wide module), else 0" per module of the
# archive; code 3 if a path leaves the destination folder
zip_inspecter() {
    python3 - "$1" <<'PYEOF'
import ast, posixpath, sys, zipfile
try:
    z = zipfile.ZipFile(sys.argv[1])
    modules = {}
    for n in z.namelist():
        p = posixpath.normpath(n)
        if n.startswith("/") or p == ".." or p.startswith("../"):
            sys.exit(3)
        parts = p.split("/")
        if len(parts) == 2 and parts[1] == "__manifest__.py":
            try:
                manifeste = ast.literal_eval(z.read(n).decode("utf-8", "replace"))
                version, serveur = str(manifeste.get("version", "?")), "1" if manifeste.get("post_load") else "0"
            except (ValueError, SyntaxError, AttributeError):
                version, serveur = "?", "0"
            modules[parts[0]] = version + chr(9) + serveur
except (OSError, zipfile.BadZipFile):
    sys.exit(4)
import re
for nom in modules:                                    # 2.23: the name goes into SQL (pg_query): Odoo module names only
    if not re.fullmatch(r"[a-z][a-z0-9_]*", nom):
        sys.exit(5)
for nom in sorted(modules):
    print(nom + "\t" + modules[nom])
PYEOF
}

# 1.37: several archives (--zip repeated, or ZIP with several names separated by spaces, unless ZIP is one existing file or folder).
# Each archive is inspected and its modules are added; a module that is in two archives is an error (which one is meant?).
trouver_zip() {
    local source motif f cand="" dossier
    local -a MOTIFS=() SOURCES=() PROPRES=() CHOISIES=()
    read -ra MOTIFS <<< "$MODULES_MOTIFS"                      # without expanding the "*" by the shell in the current folder
    if (( ${#ZIP_ARGS[@]} > 0 )); then SOURCES=("${ZIP_ARGS[@]}")
    elif [[ -n "$ZIP_ARG" && ( -f "$ZIP_ARG" || -d "$ZIP_ARG" ) ]]; then SOURCES=("$ZIP_ARG")
    elif [[ -n "$ZIP_ARG" ]]; then read -ra SOURCES <<< "$ZIP_ARG"
    fi
    local -a trouves=()
    for source in "${SOURCES[@]}"; do
        [[ -n "$source" ]] || continue
        if [[ ! -e "$source" && "$source" == *[*?[]* ]]; then          # 2.18: a pattern not expanded by the shell ('*.zip', ZIP=*.zip)
            trouves=()
            while IFS= read -r -d '' f; do trouves+=("$f"); done < <(compgen -G "$source" | sort | tr '\n' '\0')
            if (( ${#trouves[@]} == 0 )); then ko "aucune archive ne correspond à « $source » / no archive matches"; exit 1; fi
            PROPRES+=("${trouves[@]}")
        else
            PROPRES+=("$source")
        fi
    done
    SOURCES=(${PROPRES[@]+"${PROPRES[@]}"})
    if (( ${#SOURCES[@]} == 0 )); then SOURCES=(""); fi        # nothing requested: the most recent MODULE*.zip of the current folder
    for source in "${SOURCES[@]}"; do
        case "${source,,}" in
            non|no|none|off)
                if (( ${#SOURCES[@]} > 1 )); then ko "« non » ne se combine pas avec une autre archive (--zip ou ZIP)"; exit 1; fi
                return 0 ;;
        esac
        cand=""
        if [[ -n "$source" && -f "$source" ]]; then cand="$source"
        else
            dossier="${source:-$PWD}"
            if [[ -n "$source" && ! -d "$source" ]]; then ko "archive introuvable : « $source » (--zip ou ZIP)"; exit 1; fi
            for motif in "${MOTIFS[@]}"; do
                # shellcheck disable=SC2012,SC2086,SC2231  # simple file names; pattern expansion intended
                f=$(ls -1t "$dossier"/$motif*.zip 2>/dev/null | head -n 1 || true)
                if [[ -n "$f" && ( -z "$cand" || "$f" -nt "$cand" ) ]]; then cand="$f"; fi
            done
            if [[ -z "$cand" ]]; then
                [[ -z "$source" ]] || { ko "aucune archive « ${MODULES_MOTIFS// /, }*.zip » dans $source"; exit 1; }
                return 0
            fi
        fi
        CHOISIES+=("$cand")
    done
    # 2.28: several versions of a module requested together (--zip *.zip): on a terminal the most recent one is used, the older ones are set aside
    # (their deletion is offered later). Without a terminal, ajouter_zip refuses them as before: nobody can confirm which one is meant.
    if (( ${#CHOISIES[@]} > 1 )) && peut_demander; then
        while IFS=$'\t' read -r _ f _; do [[ -n "$f" ]] && ZIP_ECARTEES+=("$f"); done < <(comparer_archives lot "${CHOISIES[@]}")
    fi
    for cand in "${CHOISIES[@]}"; do
        for f in ${ZIP_ECARTEES[@]+"${ZIP_ECARTEES[@]}"}; do
            if [[ "$f" == "$cand" ]]; then attn "version plus ancienne non utilisée : $cand"; continue 2; fi
        done
        ajouter_zip "$cand"
    done
}

# 2.28: older versions of the modules, in .zip archives. comparer_archives reads archives without extracting them and prints "TYPE<TAB>file<TAB>modules
# and versions" per line. An archive is OLDER only when it holds nothing but module folders and EVERY one of its modules has a strictly lower manifest
# version in the reference: an archive that is the only one to hold a module, holds other files, has the same version, an unreadable version or is a
# symbolic link is never listed.
#   lot FILE...                   reference: the highest version of each module among FILE... ; type A: older archive
#   dossier FILE... -- OTHER...   reference: FILE... (archives of this update) ; looks in their folders and at OTHER... ; A: older, R: more recent
comparer_archives() {
    python3 - "$@" <<'PYEOF'
import ast, glob, os, re, sys, zipfile


def lire(chemin):
    """{module: version as a tuple of numbers} of an archive that holds only module folders with a numeric version, otherwise None."""
    try:
        with zipfile.ZipFile(chemin) as z:
            noms = z.namelist()
            racines = {n.split("/")[0] for n in noms}
            modules = {}
            for r in racines:
                version = str(ast.literal_eval(z.read(r + "/__manifest__.py").decode("utf-8", "replace")).get("version", ""))
                if not re.fullmatch(r"[0-9]+(\.[0-9]+)*", version):
                    return None
                modules[r] = tuple(int(x) for x in version.split("."))
            return modules or None
    except (OSError, KeyError, ValueError, SyntaxError, AttributeError, RuntimeError, NotImplementedError, zipfile.BadZipFile):
        return None


def texte(modules):
    return ", ".join(f"{m} {'.'.join(map(str, v))}" for m, v in sorted(modules.items()))


mode, reste = sys.argv[1], sys.argv[2:]
coupe = reste.index("--") if "--" in reste else len(reste)
choisies, autres = reste[:coupe], reste[coupe + 1:]
reference = {}
for f in choisies:
    for m, v in (lire(f) or {}).items():
        reference[m] = max(v, reference.get(m, v))
if mode == "lot":
    candidates = choisies
else:
    vues = {os.path.realpath(f) for f in choisies}
    candidates = []
    for f in autres + [x for d in dict.fromkeys(os.path.dirname(c) for c in choisies) for x in sorted(glob.glob(os.path.join(glob.escape(d), "*.zip")))]:
        f = os.path.abspath(f)
        if os.path.realpath(f) not in vues:
            vues.add(os.path.realpath(f))
            candidates.append(f)
for f in candidates:
    if os.path.islink(f) or not os.path.isfile(f) or re.search(r"[\x00-\x1f\x7f]", f):
        continue
    modules = lire(f)
    if not modules or not set(modules) <= set(reference):
        continue
    if all(v < reference[m] for m, v in modules.items()):
        print("A", f, texte(modules), sep="\t")
    elif mode == "dossier" and any(v > reference[m] for m, v in modules.items()):
        print("R", f, texte(modules), sep="\t")
PYEOF
}

# proposer_anciennes_archives: lists the older archives and asks whether to delete them; the deletion itself waits for the success of the update
# (supprimer_anciennes_archives). Never deleted without an explicit yes: no terminal, --yes, --dry-run or no answer within 60 s = everything is kept.
ZIP_ECARTEES=(); ZIP_A_EFFACER=()
proposer_anciennes_archives() {
    local type f texte reponse
    local -a anciennes=()
    (( ${#ZIP_FICHIERS[@]} > 0 )) || return 0
    while IFS=$'\t' read -r type f texte; do
        case "$type" in
            R) attn "archive plus récente dans le même dossier, non utilisée : $(basename "$f") ($texte)" ;;
            A) if (( ${#anciennes[@]} == 0 )); then echo; echo "  ${C_BOLD}Versions plus anciennes des modules de cette mise à jour :${C_RESET}"; fi
               anciennes+=("$f"); echo "    ${C_YELLOW}$f${C_RESET} ${C_DIM}($texte)${C_RESET}" ;;
        esac
    done < <(comparer_archives dossier "${ZIP_FICHIERS[@]}" -- ${ZIP_ECARTEES[@]+"${ZIP_ECARTEES[@]}"})
    (( ${#anciennes[@]} > 0 )) || return 0
    if (( DO_DRY_RUN )); then sim "question : effacer ces archives plus anciennes ? (rien n'est effacé)"; return 0; fi
    if ! peut_demander || (( DO_YES )); then detail "archives conservées : leur suppression demande une confirmation sur un terminal, sans --yes"; return 0; fi
    reponse=$(question_reponse "  Effacer ces ${#anciennes[@]} archives plus anciennes une fois la mise à jour réussie ? [o/N] " "n" 60)
    case "${reponse,,}" in
        o|oui|y|yes) ZIP_A_EFFACER=("${anciennes[@]}"); detail "elles seront effacées à la fin, seulement si la mise à jour réussit" ;;
        *) detail "archives conservées" ;;
    esac
}

# supprimer_anciennes_archives: deletes the confirmed archives. They are compared again first: a file replaced since the question is kept.
supprimer_anciennes_archives() {
    local f type g encore
    (( ${#ZIP_A_EFFACER[@]} > 0 )) || return 0
    encore=$(comparer_archives dossier "${ZIP_FICHIERS[@]}" -- "${ZIP_A_EFFACER[@]}")
    for f in "${ZIP_A_EFFACER[@]}"; do
        while IFS=$'\t' read -r type g _; do
            [[ "$type" == "A" && "$g" == "$f" ]] || continue
            trace rm -f -- "$f"
            if rm -f -- "$f"; then ok "archive plus ancienne effacée : $f"; else attn "archive impossible à effacer : $f"; fi
            continue 2
        done <<< "$encore"
        attn "archive changée ou absente depuis la question, non effacée : $f"
    done
}

# ajouter_zip FILE: inspects one archive and adds its modules (ZIP_MODULES, ZIP_VERSIONS, ZIP_SERVEUR, ZIP_SOURCES) and the archive (ZIP_FICHIERS).
ajouter_zip() {
    local fichier="$1" sortie ligne code=0 reste nom deja i
    fichier=$(cd "$(dirname "$fichier")" && pwd)/$(basename "$fichier")
    for deja in "${ZIP_FICHIERS[@]}"; do
        [[ "$deja" == "$fichier" ]] && { ko "archive indiquée deux fois : $fichier"; exit 1; }
    done
    sortie=$(zip_inspecter "$fichier") || code=$?
    if (( code == 3 )); then ko "archive refusée : $fichier contient un chemin qui sort du dossier de destination (/ ou ..)"; exit 1; fi
    if (( code == 5 )); then ko "archive refusée : $fichier contient un module au nom invalide (lettres minuscules, chiffres et _, commence par une lettre)"; exit 1; fi
    if (( code != 0 )); then ko "archive illisible (zip invalide ?) : $fichier"; exit 1; fi
    [[ -n "$sortie" ]] || { ko "archive sans module : aucun dossier avec __manifest__.py à la racine de $fichier"; exit 1; }
    while IFS= read -r ligne; do
        nom="${ligne%%$'\t'*}"; reste="${ligne#*$'\t'}"
        for i in "${!ZIP_MODULES[@]}"; do
            if [[ "${ZIP_MODULES[$i]}" == "$nom" ]]; then
                ko "module $nom présent dans deux archives (${ZIP_SOURCES[$i]} et $fichier) : une seule doit le contenir"; exit 1
            fi
        done
        ZIP_MODULES+=("$nom")
        ZIP_VERSIONS+=("${reste%%$'\t'*}"); ZIP_SERVEUR+=("${reste##*$'\t'}"); ZIP_SOURCES+=("$fichier")
    done <<< "$sortie"
    ZIP_FICHIERS+=("$fichier")
}

# Extraction folder: --addons-dir / ADDONS_DIR; otherwise the addons_path folder which already contains one of these modules; otherwise error (never guessed at random).
trouver_destination() {
    local liste chemin m
    local -a dossiers=()
    (( ${#ZIP_FICHIERS[@]} > 0 )) || return 0
    if [[ -n "$ADDONS_DIR" ]]; then
        [[ "$ADDONS_DIR" == /* ]] || ADDONS_DIR="${ODOO_DIR:-.}/$ADDONS_DIR"
        [[ -d "$ADDONS_DIR" ]] || { ko "dossier de décompression introuvable : $ADDONS_DIR (--addons-dir ou ADDONS_DIR)"; exit 1; }
        DESTINATION=$(cd "$ADDONS_DIR" && pwd); return 0
    fi
    liste=$(odoo_conf_valeur "$ODOO_CONF_UTILISEE" addons_path 2>/dev/null || true)
    IFS=',' read -ra dossiers <<< "$liste"
    for chemin in ${dossiers[@]+"${dossiers[@]}"}; do
        chemin="${chemin#"${chemin%%[![:space:]]*}"}"; chemin="${chemin%"${chemin##*[![:space:]]}"}"
        [[ -n "$chemin" ]] || continue
        [[ "$chemin" == /* ]] || chemin="$ODOO_DIR/$chemin"
        for m in "${ZIP_MODULES[@]}"; do
            if [[ -d "$chemin/$m" ]]; then DESTINATION=$(cd "$chemin" && pwd); return 0; fi
        done
    done
    ko "dossier de décompression introuvable : aucun dossier de addons_path ne contient déjà ${ZIP_MODULES[*]} — préciser --addons-dir (ou ADDONS_DIR)"
    exit 1
}

decompresser() {
    local i f n
    for f in "${ZIP_FICHIERS[@]}"; do                           # 1.37: one archive after the other, in the order given
    etape "Décompression de $(basename "$f")"
    n=0
    for i in "${!ZIP_MODULES[@]}"; do
        [[ "${ZIP_SOURCES[$i]}" == "$f" ]] || continue
        n=$((n + 1)); champ "${ZIP_MODULES[$i]}" "${C_CYAN}${ZIP_VERSIONS[$i]}${C_RESET} ${C_DIM}(manifeste de l'archive)${C_RESET}"
    done
    if (( DO_DRY_RUN )); then sim "décompression de $f vers $DESTINATION (propriétaire : celui du dossier)"; continue; fi
    trace python3 - "$f" "$DESTINATION"
    if python3 - "$f" "$DESTINATION" <<'PYEOF'
import os, sys, zipfile
z = zipfile.ZipFile(sys.argv[1]); dest = os.path.realpath(sys.argv[2])
st = os.stat(dest)
for info in z.infolist():
    cible = os.path.realpath(os.path.join(dest, info.filename))
    if not (cible == dest or cible.startswith(dest + os.sep)):
        sys.exit(3)
z.extractall(dest)
if os.geteuid() == 0:                                   # les fichiers appartiennent à celui du dossier (le compte d'Odoo), pas à root
    for info in z.infolist():
        p = os.path.join(dest, info.filename)
        try:
            os.chown(p, st.st_uid, st.st_gid)
        except OSError:
            pass
PYEOF
    then ok "$(basename "$f") décompressé dans ${C_BOLD}$DESTINATION${C_RESET} ($n modules, fichiers existants remplacés)"
    else ko "décompression de $f dans $DESTINATION impossible (droits ? espace disque ?)"; return 1; fi
    done
}

# Versions of the installed modules, before / after (read-only in PostgreSQL, apps/_odoo_db.py --modules): the updated modules + the 10 most recently modified.
VERS_AVANT=""
versions_lire() { python3 "$SCRIPT_DIR/apps/_odoo_db.py" --modules "$DB" 2>/dev/null || true; }
afficher_versions() {
    local apres swm
    apres=$(versions_lire)
    if [[ -z "$apres" || -z "$VERS_AVANT" ]]; then detail "versions des modules illisibles (PostgreSQL : root requis ?)"; return 0; fi
    swm=$(odoo_conf_valeur "$ODOO_CONF_UTILISEE" server_wide_modules 2>/dev/null || true)
    # 2.22: every module of the archives (--zip), the modules to install and the server-wide ones are listed with their status
    AVANT="$VERS_AVANT" APRES="$apres" BASE="$DB" CB="$C_BOLD" CC="$C_CYAN" CD="$C_DIM" CG="$C_GREEN" CY="$C_YELLOW" CR="$C_RESET" \
        RUN="${ZIP_MODULES[*]} ${MODULES_TROUVES[*]} ${MODULES_A_INSTALLER[*]} ${MODULES_SERVEUR[*]}" SERVEUR="${MODULES_SERVEUR[*]}" SWM="$swm" python3 - <<'PYEOF'
import datetime, os
e = os.environ
def lire(texte):
    res = {}
    for l in texte.splitlines():
        c = l.split("\t")
        if len(c) >= 4:
            res[c[0]] = {"etat": c[1], "version": c[2], "maj": c[3]}
    return res
avant, apres = lire(e["AVANT"]), lire(e["APRES"])
def locale(t):
    try:
        return datetime.datetime.strptime(t[:16], "%Y-%m-%d %H:%M").replace(tzinfo=datetime.timezone.utc).astimezone().strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return t
run = list(dict.fromkeys(e["RUN"].split()))            # the modules of this run, once each
serveur = set(e["SERVEUR"].split())
swm = set(e["SWM"].replace(" ", "").split(","))
installes = {n: m for n, m in apres.items() if m["etat"] in ("installed", "to upgrade", "to remove")}
recents = sorted((n for n, m in installes.items() if m["maj"] and n not in run), key=lambda n: (installes[n]["maj"], n), reverse=True)[:10]
def statut(n, dans_run):
    """Color, version text, status word and date of one module."""
    m = apres.get(n)
    if m and n in installes:
        a, b = avant.get(n, {}).get("version"), m["version"] or "?"
        if a is None:
            return e["CC"], b, "(nouveau)", locale(m["maj"])
        if a != b:
            return e["CG"], f"{a or '?'} → {b}", "(mis à jour)", locale(m["maj"])
        return e["CD"], b, ("(inchangé)" if dans_run else ""), locale(m["maj"])
    if n in serveur:                                      # server-wide: never in the database, the code is taken at the restart
        if n in swm:
            return e["CD"], "server-wide", "(activé : dans server_wide_modules)", ""
        return e["CY"], "server-wide", "(NON ACTIVÉ : absent de server_wide_modules)", ""
    etat = m["etat"] if m else "absent de la base"
    return e["CY"], "-", f"(non installé : {etat})", ""
def afficher(liste, largeur):
    for n in liste:
        couleur, texte, mot, date = statut(n, n in run)
        print(f"      {e['CB']}{n.ljust(largeur)}{e['CR']}  {texte.ljust(34)} {couleur}{mot}{e['CR']}  {e['CD']}{date}{e['CR']}")
va, vb = avant.get("base", {}).get("version", "?"), apres.get("base", {}).get("version", "?")
print(f"  {e['CD']}Versions des modules (base {e['BASE']}) : Odoo {e['CR']}{e['CC']}{vb}{e['CR']}" + (f"{e['CD']} (avant : {va}){e['CR']}" if va != vb else ""))
largeur = max((len(n) for n in run + recents), default=0)
if run:
    print(f"    {e['CD']}Modules de cette mise à jour (archives --zip, modules installés, server-wide) :{e['CR']}")
    afficher(sorted(run), largeur)
if recents:
    print(f"    {e['CD']}Autres modules récemment modifiés :{e['CR']}")
    afficher(recents, largeur)
PYEOF
}

# Modules: patterns ("rlq_*") expanded in the addons_path of the Odoo configuration; only the folders that have a __manifest__.py count.
trouver_modules() {
    local liste chemin motif d nom
    local -a dossiers=() MOTIFS=()
    read -ra MOTIFS <<< "$MODULES_MOTIFS"                      # without expanding the "*" by the shell in the current folder
    MODULES_TROUVES=()
    liste=$(odoo_conf_valeur "$ODOO_CONF_UTILISEE" addons_path 2>/dev/null || true)
    IFS=',' read -ra dossiers <<< "$liste"
    for motif in "${MOTIFS[@]}"; do
        [[ "$motif" =~ ^[a-z0-9_*?]+$ ]] || { ko "motif de module invalide : « $motif » (lettres minuscules, chiffres, _ * ?)"; exit 1; }
        for chemin in ${dossiers[@]+"${dossiers[@]}"}; do
            chemin="${chemin#"${chemin%%[![:space:]]*}"}"; chemin="${chemin%"${chemin##*[![:space:]]}"}"
            [[ -n "$chemin" ]] || continue
            [[ "$chemin" == /* ]] || chemin="$ODOO_DIR/$chemin"
            # shellcheck disable=SC2231  # pattern expansion intended
            for d in $chemin/$motif; do
                [[ -f "$d/__manifest__.py" ]] || continue
                nom=$(basename "$d")
                case " ${MODULES_TROUVES[*]-} " in *" $nom "*) ;; *) MODULES_TROUVES+=("$nom") ;; esac
            done
        done
    done
    local i etat
    for i in ${ZIP_MODULES[@]+"${!ZIP_MODULES[@]}"}; do          # the modules of the archive are updated too (even if they are not yet on disk)
        nom="${ZIP_MODULES[$i]}"
        # 1.36: a server-wide module (post_load in its manifest, e.g. rlq_preload_statics) NOT installed in the database: never in -u (Odoo
        # would do nothing with it), its code is still extracted and taken at the restart; installed: updated like the others
        if [[ "${ZIP_SERVEUR[$i]:-0}" == "1" ]]; then
            # database unreadable (not root...): treated like before 1.36 (in -u), never left out on a guess
            if etat=$(pg_query "SELECT state FROM ir_module_module WHERE name = '${nom//\'/\'\'}'") && [[ "$etat" != "installed" && "$etat" != "to upgrade" ]]; then
                local -a garder=(); local x
                for x in ${MODULES_TROUVES[@]+"${MODULES_TROUVES[@]}"}; do [[ "$x" != "$nom" ]] && garder+=("$x"); done
                MODULES_TROUVES=(${garder[@]+"${garder[@]}"})
                MODULES_SERVEUR+=("$nom")
                continue
            fi
        fi
        case " ${MODULES_TROUVES[*]-} " in *" $nom "*) ;; *) MODULES_TROUVES+=("$nom") ;; esac
    done
    if (( ${#MODULES_TROUVES[@]} == 0 && ${#MODULES_SERVEUR[@]} > 0 )); then
        return 0                                               # 1.36: server-wide modules only: extraction and restart, nothing in the database
    fi
    if (( ${#MODULES_TROUVES[@]} == 0 )); then
        ko "aucun module trouvé pour « $MODULES_MOTIFS » dans addons_path de $ODOO_CONF_UTILISEE"
        exit 1
    fi
}

commande_odoo() {
    if [[ -n "$COMMAND" ]]; then CMD_ODOO="$COMMAND"
    elif [[ -n "$ODOO_DIR" && -x "$ODOO_DIR/odoo_bin.sh" ]]; then CMD_ODOO="./odoo_bin.sh"
    elif command -v odoo-bin >/dev/null 2>&1; then CMD_ODOO="odoo-bin"
    else ko "commande d'Odoo introuvable : ./odoo_bin.sh absent de « ${ODOO_DIR:-?} » et odoo-bin absent du PATH (voir COMMAND)"; exit 1; fi
}

# Odoo started by hand (outside systemd): even an Odoo that does not stop, same ports, same database.
odoo_a_la_main() {
    pgrep -af 'odoo[-_]bin' 2>/dev/null | grep -v "odoo-update-module" || true
}

# Called AFTER the service stop (otherwise the service's own Odoo would be seen); refusal: the service is put back in the state we found it.
verifier_odoo_a_la_main() {
    local autres
    if (( DO_DRY_RUN )); then sim "vérification qu'aucun Odoo ne tourne hors systemd (après l'arrêt du service)"; return 0; fi
    autres=$(odoo_a_la_main)
    [[ -n "$autres" ]] || return 0
    ko "un Odoo tourne HORS systemd (lancé à la main ?) — même base, mêmes ports :"
    cut -c1-200 <<< "$autres" | en_retrait "$C_YELLOW"
    if (( DO_FORCE )); then attn "--force : on continue ; ce processus n'est ni arrêté ni contrôlé"; return 0; fi
    echo "  Arrêtez-le (Ctrl+C dans son terminal, ou kill PID), puis relancez ; --force pour passer outre." >&2
    if (( ${ETAIT_ACTIF:-0} )); then sc start "$SERVICE" || true; attn "service $SERVICE redémarré : il était actif avant"; fi
    exit 1
}

# --- Steps --------------------------------------------------------------------------------------------------------------
sauvegarder() {
    local prog="$SCRIPT_DIR/odoo-backup.sh"
    [[ -x "$prog" || -r "$prog" ]] || { ko "odoo-backup.sh introuvable à côté de ce programme"; return 1; }
    etape "Sauvegarde de la base $DB"
    if (( DO_DRY_RUN )); then sim "bash $prog --db $DB"; return 0; fi
    trace bash "$prog" --db "$DB"
    if ctrl_c_child bash "$prog" --db "$DB"; then ok "sauvegarde de $DB terminée"; else ko "sauvegarde de $DB en échec — rien n'a été arrêté"; return 1; fi
}

# 1.33: duration of each phase of the restart, and the time the site was unavailable (from the stop to the first HTTP answer of Odoo)
T_ARRET=""; T_MAJ=""; T_DEMARRAGE=""; T_REPONSE=""; T_PRECHAUFFAGE=""; T_DEBUT_COUPURE=""; T_COUPURE=""
duree_lisible() {   # duree_lisible SECONDS: « 42 s », « 1 min 05 s »
    local s="${1:-0}"
    if (( s >= 60 )); then printf '%d min %02d s' $((s / 60)) $((s % 60)); else printf '%d s' "$s"; fi
}

arreter() {
    local debut=$SECONDS
    etape "Arrêt du service"
    if (( DO_DRY_RUN )); then sim "systemctl stop $SERVICE"; return 0; fi
    T_DEBUT_COUPURE=$SECONDS; T_COUPURE=""; T_REPONSE=""
    sc stop "$SERVICE" || true
    T_ARRET=$((SECONDS - debut))
    if [[ "$(sc is-active "$SERVICE" 2>/dev/null || true)" == "active" ]]; then
        ko "le service $SERVICE est toujours actif après « systemctl stop »"
        return 1
    fi
    ok "service $SERVICE arrêté (en $(duree_lisible "$T_ARRET"))"
}

preparer_journal() {
    local dir="$LOG_DIR"
    if (( DO_DRY_RUN )); then JOURNAL="$dir/update-$DB-AAAAMMJJ-HHMMSS.log"; return 0; fi
    if ! mkdir -p "$dir" 2>/dev/null || [[ ! -w "$dir" ]]; then dir="${TMPDIR:-/tmp}"; fi
    JOURNAL="$dir/update-$DB-$(date +%Y%m%d-%H%M%S).log"
    DOSSIER_JOURNAUX="$dir"
}
purger_journaux() {   # keeps the 10 most recent AND everything less than LOG_KEEP_DAYS days old (common file, default 180; 0 = erase nothing)
    local f jours="${NGINX_TOOLS_LOG_KEEP_DAYS:-180}"
    [[ "$jours" =~ ^[0-9]+$ ]] || jours=180
    (( jours == 0 )) && return 0
    # shellcheck disable=SC2012  # names produced by this program: no strange character
    ls -1t "$DOSSIER_JOURNAUX"/update-*.log 2>/dev/null | tail -n +11 | while IFS= read -r f; do
        [[ -n "$(find "$f" -mtime "-$jours" 2>/dev/null)" ]] || rm -f -- "$f"
    done
}

# 1.36: what to say about the server-wide modules of the archive (not installed in the database: never updated by -u)
annoncer_serveur() {
    local nom swm
    (( ${#MODULES_SERVEUR[@]} > 0 )) || return 0
    swm=$(odoo_conf_valeur "$ODOO_CONF_UTILISEE" server_wide_modules 2>/dev/null || true)
    for nom in "${MODULES_SERVEUR[@]}"; do
        if [[ ",${swm// /}," == *",$nom,"* ]]; then
            detail "$nom : module server-wide (jamais installé dans une base), déjà dans server_wide_modules : sa nouvelle version est prise au redémarrage"
        elif [[ "$nom" == rlq_preload_statics ]]; then
            attn "$nom : module server-wide (jamais installé dans une base), pas encore dans server_wide_modules : $SCRIPT_DIR/nginx-hardening.sh --update --odoo-preload-statics l'active, puis redémarrer Odoo"
        else
            attn "$nom : module server-wide (jamais installé dans une base), pas dans server_wide_modules de $ODOO_CONF_UTILISEE : l'y ajouter pour l'activer"
        fi
    done
}

# 2.17: the state of each module of MODULES_TROUVES in the database splits them: installed (or to upgrade...) -> MODULES_A_JOUR (odoo -u);
# uninstalled, or not yet in the list of the applications -> MODULES_A_INSTALLER (odoo -i, which updates the list itself); "uninstallable",
# a manifest with installable False, or a server-wide module (post_load) -> neither. Database unreadable: everything in -u, as before 2.17.
# 2026-12-14: rlq_web_dialog_size_fix stayed "uninstalled" for 3 weeks (auto_install only plays when Odoo installs something), the loop it
# fixes came back. MODULES_TROUVES itself is not changed (copy of the modules, rollback, final summary).
MODULES_A_JOUR=(); MODULES_A_INSTALLER=()
manifeste_infos() {          # NAME -> "installable post_load" of its __manifest__.py in addons_path (e.g. "1 0"), nothing if not found
    local liste chemin
    local -a dossiers=()
    liste=$(odoo_conf_valeur "$ODOO_CONF_UTILISEE" addons_path 2>/dev/null || true)
    IFS=',' read -ra dossiers <<< "$liste"
    for chemin in ${dossiers[@]+"${dossiers[@]}"}; do
        chemin="${chemin#"${chemin%%[![:space:]]*}"}"; chemin="${chemin%"${chemin##*[![:space:]]}"}"
        [[ -n "$chemin" ]] || continue
        [[ "$chemin" == /* ]] || chemin="$ODOO_DIR/$chemin"
        if [[ -f "$chemin/$1/__manifest__.py" ]]; then
            python3 -c 'import ast, sys
try:
    m = ast.literal_eval(open(sys.argv[1], encoding="utf-8").read())
except Exception:
    m = {}
print("1" if m.get("installable", True) else "0", "1" if m.get("post_load") else "0")' "$chemin/$1/__manifest__.py" 2>/dev/null || echo "1 0"
            return 0
        fi
    done
}

classer_modules() {
    local liste etats nom etat infos
    local -A etat_de=()
    MODULES_A_JOUR=(); MODULES_A_INSTALLER=()
    (( ${#MODULES_TROUVES[@]} > 0 )) || return 0
    liste=$(printf "'%s'," "${MODULES_TROUVES[@]}"); liste="${liste%,}"      # names of folders with a manifest: [a-z0-9_] (see trouver_modules)
    if ! etats=$(pg_query "SELECT name || '|' || state FROM ir_module_module WHERE name IN ($liste)"); then
        attn "état des modules illisible dans la base $DB : mise à jour seulement (-u), aucun module installé / module states unreadable: update only"
        MODULES_A_JOUR=("${MODULES_TROUVES[@]}")
        return 0
    fi
    if [[ -n "$etats" ]] && grep -qv '|' <<< "$etats"; then             # an answer that is not "name|state": unreadable, never a guess
        attn "réponse inattendue de la base $DB pour l'état des modules : mise à jour seulement (-u), aucun module installé / unexpected answer: update only"
        MODULES_A_JOUR=("${MODULES_TROUVES[@]}")
        return 0
    fi
    while IFS='|' read -r nom etat; do [[ -n "$nom" ]] && etat_de[$nom]="$etat"; done <<< "$etats"
    for nom in "${MODULES_TROUVES[@]}"; do
        etat="${etat_de[$nom]:-absent}"
        case "$etat" in
            uninstalled|absent)
                infos=$(manifeste_infos "$nom")
                if [[ "$infos" == "0 "* ]]; then detail "$nom : « installable: False » dans son manifeste, laissé tel quel"
                elif [[ "$infos" == *" 1" ]]; then detail "$nom : module server-wide (post_load), jamais installé dans une base"
                elif (( DO_INSTALL )); then MODULES_A_INSTALLER+=("$nom")
                else detail "$nom : pas installé dans la base, laissé tel quel (--no-install / INSTALL_MISSING=non)"; fi ;;
            uninstallable)
                attn "$nom : « uninstallable » dans la base (dépendance absente du disque ?) : ni installé ni mis à jour" ;;
            *)  MODULES_A_JOUR+=("$nom") ;;
        esac
    done
    if (( ${#MODULES_A_INSTALLER[@]} > 0 )); then verifier_dependances; fi
}

# 2.19: before "odoo -i", every dependency (and the dependencies of a dependency that is not yet in the database) must be available: known
# by the database (any state but "uninstallable") or present with an installable manifest in addons_path. A module with a missing dependency
# is left out, with the name of the missing module, instead of making Odoo stop the whole command. 2026-12-14 on the DEV: rlq_event_webapp_plan
# needs event_webapp_plan, absent from the disk: "Vous essayez d'installer le module ... Mais ce dernier n'est pas disponible", code 255.
verifier_dependances() {
    local connus dossiers resultat ligne nom manque
    local -a garder=()
    connus=$(pg_query "SELECT name FROM ir_module_module WHERE state <> 'uninstallable'" 2>/dev/null) || connus=""
    dossiers=$(odoo_conf_valeur "$ODOO_CONF_UTILISEE" addons_path 2>/dev/null || true)
    resultat=$(ODOO_DIR_DEP="${ODOO_DIR:-.}" CONNUS="$connus" DOSSIERS="$dossiers" python3 - "${MODULES_A_INSTALLER[@]}" <<'PYEOF'
import ast, os, sys
connus = set(l.strip() for l in os.environ.get("CONNUS", "").splitlines() if l.strip())
dossiers = []
for d in os.environ.get("DOSSIERS", "").split(","):
    d = d.strip()
    if d:
        dossiers.append(d if os.path.isabs(d) else os.path.join(os.environ["ODOO_DIR_DEP"], d))
def manifeste(nom):
    for d in dossiers:
        f = os.path.join(d, nom, "__manifest__.py")
        if os.path.isfile(f):
            try:
                return ast.literal_eval(open(f, encoding="utf-8").read())
            except Exception:
                return {}
    return None
memo = {}
def manquant(nom, pile=()):
    # first missing module in the dependency tree of nom, "" if all available
    if nom in memo:
        return memo[nom]
    if nom in pile:
        return ""
    m = manifeste(nom)
    if m is None or not m.get("installable", True):
        res = "" if nom in connus else nom
    else:
        res = ""
        for dep in m.get("depends", []) or []:
            if dep in connus and manifeste(dep) is None:
                continue
            res = manquant(dep, pile + (nom,))
            if res:
                break
    memo[nom] = res
    return res
for nom in sys.argv[1:]:
    print(nom + "|" + manquant(nom))
PYEOF
) || { attn "dépendances des modules à installer non vérifiées (python3) : installation tentée quand même"; return 0; }
    while IFS='|' read -r nom manque; do
        [[ -n "$nom" ]] || continue
        if [[ -z "$manque" ]]; then garder+=("$nom")
        elif [[ "$manque" == "$nom" ]]; then attn "$nom : manifeste introuvable ou « installable: False » : pas installé"
        else attn "$nom : pas installé, il dépend de « $manque », absent de ce serveur (ajoutez son archive avec --zip) / not installed, needs $manque"; fi
    done <<< "$resultat"
    MODULES_A_INSTALLER=(${garder[@]+"${garder[@]}"})
}

mettre_a_jour() {
    # 2.19: the odoo commands themselves are in lancer_odoo
    etape "Mise à jour des modules dans la base $DB"
    annoncer_serveur
    if (( ${#MODULES_TROUVES[@]} == 0 )); then
        ok "aucun module à mettre à jour dans la base : modules server-wide seulement (${MODULES_SERVEUR[*]}), code remplacé, pris au redémarrage"
        return 0
    fi
    classer_modules
    if (( ${#MODULES_A_JOUR[@]} + ${#MODULES_A_INSTALLER[@]} == 0 )); then
        ok "aucun module installé ni à installer dans la base : rien à faire dans Odoo"
        return 0
    fi
    INSTALL_ECHOUE=0
    if (( ${#MODULES_A_JOUR[@]} > 0 )); then
        lancer_odoo -u "$JOURNAL" "${MODULES_A_JOUR[@]}" || return 1
    fi
    if (( ${#MODULES_A_INSTALLER[@]} > 0 )); then                      # 2.19: own command: a failed installation no longer blocks the updates
        champ "À installer :" "${C_BOLD}${C_CYAN}${MODULES_A_INSTALLER[*]}${C_RESET} ${C_DIM}(pas encore installés dans la base : odoo -i ; --no-install pour l'éviter)${C_RESET}"
        if ! lancer_odoo -i "${JOURNAL%.log}-installation.log" "${MODULES_A_INSTALLER[@]}"; then
            INSTALL_ECHOUE=1
            attn "installation échouée : les modules mis à jour restent en service ; aucun retour arrière pour une installation / installation failed, updates kept"
        fi
    fi
    return 0
}

# 2.19: one "odoo -u LIST" or "odoo -i LIST" command (was one command for both in 2.17-2.18). OPTION JOURNAL MODULE...
INSTALL_ECHOUE=0
lancer_odoo() {
    local option="$1" journal="$2" liste code=0 secondes debut quoi
    shift 2
    liste=$(IFS=,; echo "$*")
    if [[ "$option" == "-i" ]]; then quoi="installés"; else quoi="mis à jour"; fi
    local -a odoo=("$CMD_ODOO" -c "$ODOO_CONF_UTILISEE" -d "$DB" "$option" "$liste")
    odoo+=(--stop-after-init --no-http --workers=0 --max-cron-threads=0
                   --limit-time-real="$TIMEOUT" --limit-time-cpu="$TIMEOUT" --limit-memory-hard=0 --log-level=info)
    # 2.20: Odoo accepts --i18n-overwrite only with -u (or --i18n-import); a new module has no loaded translation to replace
    if (( DO_I18N_OVERWRITE )) && [[ "$option" == "-u" ]]; then odoo+=(--i18n-overwrite); fi       # 1.30: a corrected translation of a module replaces the one already loaded
    # shellcheck disable=SC2016  # the apostrophes are intended: bash -c receives the script as is
    local -a lancer=(timeout --kill-after=30 "$TIMEOUT" bash -c 'cd "$1" && shift && exec "$@"' _ "${ODOO_DIR:-.}" "${odoo[@]}")
    if [[ -n "$RUN_USER" && "$(id -un)" != "$RUN_USER" ]]; then
        local maison
        maison=$(getent passwd "$RUN_USER" | cut -d: -f6 || true)      # runuser -u garde HOME=/root : data_dir d'Odoo irait au mauvais endroit
        # shellcheck disable=SC2016  # idem
        lancer=(timeout --kill-after=30 "$TIMEOUT" runuser -u "$RUN_USER" -- env "HOME=${maison:-/nonexistent}" bash -c 'cd "$1" && shift && exec "$@"' _ "${ODOO_DIR:-.}" "${odoo[@]}")
    fi
    if (( DO_I18N_OVERWRITE )) && [[ "$option" == "-u" ]]; then detail "traductions déjà chargées remplacées par celles des modules (--i18n-overwrite)"; fi
    if (( DO_DRY_RUN )); then sim "$(printf '%q ' "${lancer[@]}")> $journal"; return 0; fi
    echo "  ${C_DIM}$# modules $quoi, compte ${RUN_USER:-$(id -un)}, délai maximal ${TIMEOUT} s - en cours…${C_RESET}"
    detail "journal : $journal"
    trace "${lancer[@]}"
    debut=$SECONDS
    run_interruptible "${lancer[@]}" > "$journal" 2>&1 < /dev/null || code=$?        # 1.11: Ctrl+C answered at once (not after up to TIMEOUT s)
    secondes=$((SECONDS - debut))
    if (( code == 124 || code == 137 )); then
        ko "la mise à jour ne s'est pas terminée en ${TIMEOUT} s : processus tué (code $code)"
        return 1
    elif (( code != 0 )); then
        if [[ "$option" == "-i" ]]; then ko "l'installation des modules s'est terminée avec le code $code (voir $journal)"
        else ko "la mise à jour d'Odoo s'est terminée avec le code $code (voir $journal)"; fi
        # 2.21: the last 10 lines of the failed log are always shown, under a titled line (the journal is kept in any case)
        detail "10 dernières lignes du journal / last 10 lines of the log :"
        tail -n 10 "$journal" | en_retrait "$C_DIM"
        return 1
    fi
    ok "Odoo s'est arrêté de lui-même après ${secondes} s (code 0)"
    controler_journal "$journal"
}

controler_journal() {
    local j="${1:-$JOURNAL}"                          # 2.19: the log of the command (update or installation)
    local erreurs critiques
    erreurs=$(grep -cE ' (ERROR|CRITICAL) ' "$j" || true)
    critiques=$(grep -cE ' CRITICAL ' "$j" || true)
    if (( erreurs > 0 )); then
        ko "${erreurs} lignes ERROR/CRITICAL dans le journal de la mise à jour (${critiques} CRITICAL) — premières :"
        grep -E ' (ERROR|CRITICAL) ' "$j" | head -n 10 | cut -c1-300 | en_retrait "$C_RED"
        return 1
    fi
    ok "journal de la mise à jour sans ERROR ni CRITICAL ${C_DIM}($(grep -c . "$j") lignes)${C_RESET}"
}

port_ecoute() {   # port_ecoute PORT: 0 if a program listens on this port
    ss -ltn "sport = :$1" 2>/dev/null | grep ":$1\b" >/dev/null        # 2.27: not grep -q (SIGPIPE of ss under pipefail)
}

demarrer() {
    local port="${ODOO_CONF_HTTP_PORT:-8069}" debut=$SECONDS
    etape "Redémarrage du service"
    if (( DO_DRY_RUN )); then sim "systemctl start $SERVICE (puis vérification : service actif, port $port à l'écoute, ${WAIT} s au plus)"; return 0; fi
    if ! sc start "$SERVICE"; then ko "« systemctl start $SERVICE » a échoué (journalctl -u $SERVICE -n 50)"; return 1; fi
    while (( SECONDS - debut <= WAIT )); do
        if [[ "$(sc is-active "$SERVICE" 2>/dev/null || true)" == "active" ]] && port_ecoute "$port"; then
            T_DEMARRAGE=$((SECONDS - debut))
            ok "service $SERVICE actif, port $port à l'écoute (après $(duree_lisible "$T_DEMARRAGE"))"
            premiere_reponse "$port" "$debut"
            return 0
        fi
        sleep 2
    done
    if [[ "$(sc is-active "$SERVICE" 2>/dev/null || true)" != "active" ]]; then ko "le service $SERVICE n'est pas actif après ${WAIT} s (journalctl -u $SERVICE -n 50)"
    else ko "le service $SERVICE est actif mais rien n'écoute sur le port $port après ${WAIT} s"; fi
    return 1
}

# premiere_reponse PORT START (1.33): the port listens before Odoo answers (registry loaded at the first request): waits for the first HTTP answer
# of /web/login (any code below 500), WAIT seconds at most from START; T_REPONSE and T_COUPURE (unavailability since the stop) are set.
premiere_reponse() {
    local port="$1" debut="$2" code coupure=""
    command -v curl >/dev/null 2>&1 || { detail "curl absent : première réponse d'Odoo non mesurée"; return 0; }
    while (( SECONDS - debut <= WAIT )); do
        code=$(curl -s -o /dev/null -w '%{http_code}' --max-time 30 "http://127.0.0.1:$port/web/login" 2>/dev/null || true)
        if [[ "$code" =~ ^[1-4][0-9][0-9]$ ]]; then
            T_REPONSE=$((SECONDS - debut))
            if [[ -n "$T_DEBUT_COUPURE" ]]; then T_COUPURE=$((SECONDS - T_DEBUT_COUPURE)); coupure=" ; site indisponible $(duree_lisible "$T_COUPURE") en tout, depuis l'arrêt"; fi
            ok "Odoo répond (HTTP $code sur /web/login) $(duree_lisible "$T_REPONSE") après le démarrage$coupure"
            return 0
        fi
        sleep 1
    done
    attn "Odoo écoute sur le port $port mais n'a pas répondu à /web/login en ${WAIT} s"
}

# resume_durees (1.33): one line with the duration of each phase, at the end of the update (also after a failure).
resume_durees() {
    local parties=() texte
    [[ -n "$T_ARRET" ]] && parties+=("arrêt $(duree_lisible "$T_ARRET")")
    [[ -n "${T_PG:-}" ]] && parties+=("PostgreSQL $(duree_lisible "$T_PG")")
    [[ -n "$T_MAJ" ]] && parties+=("mise à jour des modules $(duree_lisible "$T_MAJ")")
    [[ -n "$T_DEMARRAGE" ]] && parties+=("démarrage $(duree_lisible "$T_DEMARRAGE")")
    [[ -n "$T_REPONSE" ]] && parties+=("première réponse $(duree_lisible "$T_REPONSE") après le démarrage")
    [[ -n "$T_PRECHAUFFAGE" ]] && parties+=("préchauffage $(duree_lisible "$T_PRECHAUFFAGE")")
    (( ${#parties[@]} )) || return 0
    texte=$(printf '%s · ' "${parties[@]}"); texte="${texte% · }"
    champ "Durées :" "$texte"
    if [[ -n "$T_COUPURE" ]]; then champ "Site coupé :" "${C_BOLD}$(duree_lisible "$T_COUPURE")${C_RESET} ${C_DIM}(de l'arrêt d'Odoo à sa première réponse)${C_RESET}"; fi
    return 0
}

# 2.26: epoch (seconds) of a systemd timestamp property (ActiveEnterTimestamp, ExecMainStartTimestamp...), 0 when empty or unknown.
epoque_systemd() {
    local valeur
    valeur="$(systemctl show -p "$1" --value -- "$2" 2>/dev/null || true)"
    if [[ -z "$valeur" || "$valeur" == "n/a" ]]; then echo 0; return 0; fi
    date -d "$valeur" +%s 2>/dev/null || echo 0
}

# 2.26: the warm-up unit odoo-warmup-NAME.service runs after every start of the Odoo unit (Requires=), so one warm-up is enough.
# The unit is used (returns 0) when it is enabled, when its TimeoutStartSec (drop-in or unit file) holds its wait plus its delay,
# and when it finished with success after the start of Odoo. When it did not run since that start, it is started here, once, and
# waited for. Any other case returns 1: this script then warms up by itself, as before.
unite_prechauffage_ok() {
    local unite="odoo-warmup-${SERVICE%.service}.service" texte timeout_s wait_s delay_s etat debut unite_debut resultat fin
    etat="$(systemctl is-enabled -- "$unite" 2>/dev/null || true)"
    if [[ "$etat" != "enabled" ]]; then
        detail "unité de préchauffage non activée : préchauffage par ce programme"
        return 1
    fi
    texte="$(systemctl cat -- "$unite" 2>/dev/null || true)"
    timeout_s="$(sed -n 's/^TimeoutStartSec=\([0-9][0-9]*\)$/\1/p' <<< "$texte" | tail -n 1)"
    wait_s="$(sed -n 's/.*--wait \([0-9][0-9]*\).*/\1/p' <<< "$texte" | tail -n 1)"
    delay_s="$(sed -n 's/^WARMUP_DELAY=\([0-9][0-9]*\)$/\1/p' "${NGINX_TOOLS_ETC_DEFAULT:-/etc/default}/odoo-warmup-${SERVICE%.service}" 2>/dev/null | tail -n 1)"
    delay_s="${delay_s:-120}"
    if [[ -z "$timeout_s" || -z "$wait_s" ]]; then
        detail "unité de préchauffage illisible : préchauffage par ce programme"
        return 1
    fi
    if (( timeout_s < wait_s + delay_s )); then
        detail "délai de démarrage de l'unité trop court pour son attente : préchauffage par ce programme"
        return 1
    fi
    debut="$(epoque_systemd ActiveEnterTimestamp "$SERVICE")"
    unite_debut="$(epoque_systemd ExecMainStartTimestamp "$unite")"
    fin=$(( SECONDS + timeout_s + 60 ))
    while [[ "$(systemctl show -p ActiveState --value -- "$unite" 2>/dev/null || true)" =~ ^(activating|active|reloading)$ ]]; do
        if (( SECONDS >= fin )); then
            detail "préchauffage de l'unité trop long : préchauffage par ce programme"
            return 1
        fi
        sleep 2
    done
    if (( unite_debut < debut )); then
        detail "unité non lancée depuis le démarrage d'Odoo : lancée une fois par ce programme"
        systemctl start -- "$unite" >/dev/null 2>&1 || true
        unite_debut="$(epoque_systemd ExecMainStartTimestamp "$unite")"
    fi
    resultat="$(systemctl show -p Result --value -- "$unite" 2>/dev/null || true)"
    if (( unite_debut >= debut )) && [[ "$resultat" == "success" ]]; then
        ok "cache préchauffé par l'unité systemd, une seule fois"
        return 0
    fi
    detail "préchauffage de l'unité sans succès : préchauffage par ce programme"
    return 1
}

# Cache warm-up (odoo-warmup.py) after the restart: public pages, latest events and polls, administration screens. Never a failure of the update:
# a warm-up problem is a warning. Its detailed output goes to a file; here, a summary.
prechauffer() {
    local prog="$SCRIPT_DIR/odoo-warmup.py" port="${ODOO_CONF_HTTP_PORT:-8069}" log code=0 resume lignes
    etape "Préchauffage du cache"
    if [[ -z "$JOURNAL" ]]; then          # 1.35: --restart-only does not prepare the update log: its own file, never "-prechauffage.log" in the current folder
        preparer_journal
        JOURNAL="${JOURNAL/\/update-//restart-}"
    fi
    log="${JOURNAL%.log}-prechauffage.log"
    if (( DO_DRY_RUN )); then sim "python3 $prog --url http://127.0.0.1:$port --db $DB --wait 60 --lang fr > $log"; return 0; fi
    if unite_prechauffage_ok; then return 0; fi
    if [[ ! -r "$prog" ]] || ! command -v python3 >/dev/null 2>&1; then
        attn "odoo-warmup.py (ou python3) introuvable : cache non préchauffé — les premiers visiteurs attendront la construction des pages"
        return 0
    fi
    trace python3 "$prog" --url "http://127.0.0.1:$port" --db "$DB" --wait 60 --lang fr
    echo "  ${C_DIM}pages publiques, derniers événements et sondages, administration — en cours…${C_RESET}"
    NGINX_TOOLS_CONFIG_VUE=1 timeout --foreground --kill-after=10 600 python3 "$prog" --url "http://127.0.0.1:$port" --db "$DB" --wait 60 --lang fr > "$log" 2>&1 < /dev/null || code=$?
    resume=$(grep -E -e '^Pr.chauffage termin' -- "$log" | tail -n 1 || true)
    if [[ -z "$resume" ]]; then
        attn "préchauffage interrompu (code $code) : voir $log"
        tail -n 5 -- "$log" | en_retrait "$C_DIM"
        return 0
    fi
    lignes=$(grep -cE -e '^  \[(OK|.CHEC)' -- "$log" || true)
    if grep -q -e '.CHEC ' -- "$log"; then
        attn "préchauffage terminé avec des échecs (${lignes} appels) :"
        grep -E -e '^  \[.CHEC' -- "$log" | head -n 5 | cut -c1-160 | en_retrait "$C_YELLOW"
    else
        ok "cache préchauffé en ${resume#* en }"
    fi
    if grep -q -e 'administration non pr.chauff.e' -- "$log"; then
        detail "administration non préchauffée : LOGIN et KEY_FILE à définir dans /etc/default/odoo-warmup.conf (derniers événements et sondages, écrans d'administration)"
    fi
    detail "détail : $log"
    return 0
}


# --- 1.11: quiet site, copy of the modules, check after the start, rollback -----------------------------------------------
# ACTIVITY_PY (1.29): Python source shared by nginx_writes, active_visitors and who_waits (run with exec): request_kind(method, url) says what a
# request of the nginx log is: "background" (polls of the bus and websocket of a tab left open: nobody is working), "read" (read-only POST),
# "light" (chat, presence, visitor tracking...), "write" (a real write: always blocks the update) or "view" (GET, HEAD: a page or a file).
# More addresses: LIGHT_WRITES and READ_REQUESTS (configuration, read here from ACTIVITY_LIGHT and ACTIVITY_READ): regular expressions without
# the first "/"; an invalid expression is ignored (said on standard error): the requests stay writes, never a reason to update blind.
# shellcheck disable=SC2016  # Python source, nothing to expand
ACTIVITY_PY='
import os, re, sys


def extra_expression(name, value):
    if value:
        try:
            re.compile(value)
        except re.error as e:
            print(f"{name}: invalid expression, ignored ({e})", file=sys.stderr)      # never shown: the callers drop standard error
            return ""
    return value


_extra_read = extra_expression("READ_REQUESTS", os.environ.get("ACTIVITY_READ", ""))
_extra_light = extra_expression("LIGHT_WRITES", os.environ.get("ACTIVITY_LIGHT", ""))
# 1.29: a tab left open (discussion, any screen of Odoo) keeps asking the bus: that is not somebody working.
BACKGROUND = re.compile(r"^/(websocket|bus/\w+|longpolling/\w+)(\?|$)")
# Read-only requests sent with POST by Odoo (lists, views, reads, messages already in place): they are not writes.
# 1.29: website_mail/is_follower (asked by every page of the website, robots included), web/login and xmlrpc db / common (sign-in and probes of
# scanners: no data of the site is written), html_editor/get_ice_servers, and more read methods of call_kw. A method that is not in the list
# stays a write.
READ_POST = re.compile(r"^/(web/action/load|web/action/load_breadcrumbs|event/init_barcode_interface|web/dataset/call_kw/ir\.config_parameter/get_\w+|web/session/get_session_info|web/webclient/\w+|mail/data|mail/thread/data|mail/thread/messages|im_livechat/init|"
                       r"mail/(inbox|starred|history)/messages|discuss/channel/(messages|info|members)|"
                       r"website/snippet/filters|hr_attendance/attendance_user_data|"
                       r"website_mail/is_follower|web/login|xmlrpc/(2/)?(db|common)|html_editor/get_ice_servers|"
                       r"web/dataset/call_kw/[^ ?]*/(read|search|search_read|read_group|web_read|web_search_read|has_group|fields_get|name_get|display_name|onchange|get_views|check_access_rights|"
                       r"has_access|check_access_rule|name_search|web_name_search|search_count|search_fetch|web_read_group|read_progress_bar|get_view|default_get|"
                       r"search_panel_select_range|search_panel_select_multi_range|get_formview_id|get_formview_action)"
                       + (r"|" + _extra_read if _extra_read else "") + r")(\?|$)")
# 1.26: LIGHT writes: chat (live chat, discussion), presence, visitor tracking, user settings. Stopping Odoo for about a minute loses nothing
# of them (a message sent during the stop gets an error in the browser and is sent again); they do not block the update.
# 1.29: html_editor/bus_broadcast (somebody types in a collaborative editor: the text stays in the browser, the save itself is a real write).
LIGHT_POST = re.compile(r"^/(im_livechat/\S*|discuss/\S*|mail/message/(post|reaction|update_content)|mail/link_preview\S*|mail/thread/(subscribe|unsubscribe)|"
                        r"mail/(read|set|unstar)\S*|website/track\S*|website/update_visitor_timezone|html_editor/bus_broadcast|"
                        r"web/dataset/call_kw/res\.users\.settings/\S*|web/dataset/call_kw/(discuss\.channel|mail\.message|mail\.notification|bus\.presence|mail\.push\.device)/\S*"
                        + (r"|" + _extra_light if _extra_light else "") + r")(\?|$)")


# 1.32: requests of the administration of Odoo (only a logged-in user can send them), a form being edited (onchange) and a write of the
# administration (call_kw: the form keeps its values in the browser, the write is over when nginx logs it).
BACKEND = re.compile(r"^/(web/dataset/|web/action/|odoo(/|\?|$))")
ONCHANGE = re.compile(r"^/web/dataset/call_kw/[^ ?]*/onchange(\?|$)")
CALL_KW = re.compile(r"^/web/dataset/call_kw/")


def request_kind(method, url):
    if method in ("PUT", "PATCH", "DELETE"):          # never a read
        return "light" if LIGHT_POST.match(url) else "write"
    if BACKGROUND.match(url):
        return "background"
    if method != "POST":
        return "view"
    if READ_POST.match(url):
        return "read"
    return "light" if LIGHT_POST.match(url) else "write"


def counted_visitors(seen, connected):
    """1.29: the addresses that count as active visitors. seen: ip -> set of kinds of its requests; connected: addresses of the users logged in to
    Odoo, or None when the database could not be read (then every address with a request other than background counts: never cut short blind)."""
    out = set()
    for ip, kinds in seen.items():
        if "write" in kinds or ((connected is None or ip in connected) and kinds - {"background"}):
            out.add(ip)
    return out


def connected_addresses(rows):
    """Addresses of the rows "ip|login|name|country|epoch" of connected_devices; None when the rows are "?" (database unreadable)."""
    if rows.strip() == "?":
        return None
    return {r.split("|")[0] for r in rows.splitlines() if r.count("|") >= 4 and r.split("|")[1]}
'

# connected_devices (1.29, query of who_waits 1.27): rows "ip|login|name|country|epoch" of the Odoo users active in the last
# max(CONNECTED_WINDOW, VISITOR_WINDOW) minutes (res_device_log, revoked sessions left out); "?" when the database cannot be read.
connected_devices() {
    local minutes=$(( CONNECTED_WINDOW > VISITOR_WINDOW ? CONNECTED_WINDOW : VISITOR_WINDOW ))
    command -v psql >/dev/null 2>&1 || [[ -n "${ODOO_UPDATE_MODULE_PG_AS:-}" ]] || { echo "?"; return 0; }
    pg_query "SELECT COALESCE(d.ip_address, ''), COALESCE(u.login, ''), COALESCE(p.name, ''), COALESCE(d.country, ''), floor(extract(epoch FROM max(d.last_activity))) FROM res_device_log d JOIN res_users u ON u.id = d.user_id LEFT JOIN res_partner p ON p.id = u.partner_id WHERE d.last_activity > (now() AT TIME ZONE 'UTC') - interval '${minutes} minutes' AND NOT COALESCE(d.revoked, false) GROUP BY 1, 2, 3, 4 ORDER BY 5 DESC LIMIT 50" || echo "?"
}

# active_visitors SECONDS [DEVICES]: number of active visitors of the last SECONDS seconds (nginx access logs, end of each file only; robots, tools
# and this server excluded); "?" if no log is readable. 1.29: an address counts only when it belongs to a user logged in to Odoo (DEVICES: rows of
# connected_devices) who made a request other than the polls of the bus, or when it made a real write. Visitors not logged in who only read
# (robots without a robot name, waves of anonymous visits) no longer make the site busy. DEVICES "?" (database unreadable): every address counts.
active_visitors() {
    ACTIVITY_PY="$ACTIVITY_PY" ACTIVITY_LIGHT="${LIGHT_WRITES:-}" ACTIVITY_READ="${READ_REQUESTS:-}" WHO_DEVICES="${2-?}" python3 - "$NGINX_LOG_DIR" "${1:-300}" <<'PYEOF'
import datetime, glob, os, re, sys
exec(os.environ["ACTIVITY_PY"])
LINE = re.compile(r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)[^"]*"\s+\d{3}\s+\S+\s+"[^"]*"\s+"([^"]*)"')
ROBOT = re.compile(r"bot|crawl|spider|slurp|curl|wget|python|go-http|monitor|uptime|preview", re.I)
now = datetime.datetime.fromtimestamp(float(os.environ["ODOO_UPDATE_MODULE_NOW"]), datetime.timezone.utc) if os.environ.get("ODOO_UPDATE_MODULE_NOW") else datetime.datetime.now(datetime.timezone.utc)
seen, readable = {}, False
for path in glob.glob(os.path.join(sys.argv[1], "*access*.log")):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 2_000_000))
            data = f.read().decode("utf-8", "replace")
        readable = True
    except OSError:
        continue
    for line in data.splitlines():
        m = LINE.match(line)
        if not m or ROBOT.search(m.group(5)) or m.group(1) in ("127.0.0.1", "::1"):
            continue
        try:
            t = datetime.datetime.strptime(m.group(2), "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            continue
        if (now - t).total_seconds() <= float(sys.argv[2]):
            seen.setdefault(m.group(1), set()).add(request_kind(m.group(3), m.group(4)))
conn = connected_addresses(os.environ.get("WHO_DEVICES", "?"))
counted = counted_visitors(seen, conn)
# 1.39: two numbers: all the counted visitors, then those logged in to Odoo (only they delay the update on their own: a write older than WRITE_GRACE does not)
print(len(counted), len([a for a in counted if conn is None or a in conn])) if readable else print("? ?")
PYEOF
}

# 1.15 - activity guard. The site is BUSY while one of these is true: active visitors (active_visitors); write requests in the nginx logs
# (POST, PUT, PATCH, DELETE, except the known read-only requests) during the last ACTIVITY_WINDOW seconds (nginx_writes); open PostgreSQL sessions;
# locks of writing on ir_cron; writes in the activity tables (counters of pg_stat_user_tables, sampled twice, ACTIVITY_SAMPLE s apart).
# A value that cannot be read counts as BUSY: the update never goes ahead blind (ODOO_UPDATE_MODULE_PG_AS: test hook, command used in place of sudo).
ACTIVITY_WINDOW="${ODOO_UPDATE_MODULE_WINDOW:-300}"       # seconds of nginx history checked for writes (5 min)
ACTIVITY_SAMPLE="${ODOO_UPDATE_MODULE_SAMPLE:-10}"        # seconds between the two samples of the PostgreSQL counters
ACTIVITY_TABLES="survey_user_input survey_user_input_line event_registration event_track mail_mail mail_message crm_lead website_visitor website_track ir_attachment document_page document_page_history"

postgres_as() {       # psql as the postgres user: runuser under root, "sudo -n" otherwise (no password question, see sudoers)
    if [[ -n "${ODOO_UPDATE_MODULE_PG_AS:-}" ]]; then "$ODOO_UPDATE_MODULE_PG_AS" "$@"; return; fi
    if (( EUID == 0 )); then runuser -u postgres -- "$@"; else sudo -n -u postgres -- "$@"; fi
}

pg_query() {          # one value of the database $DB; fails (non-zero) when it cannot be read
    # 2.23: the session is read-only too (SET before the query; a write would fail, whatever the query)
    postgres_as psql -X -A -t -q -d "$DB" -c "SET default_transaction_read_only = on" -c "$1" 2>/dev/null
}

db_activity() {       # prints "sessions locks writes" (numbers), or "?" when the database cannot be read
    command -v psql >/dev/null 2>&1 || [[ -n "${ODOO_UPDATE_MODULE_PG_AS:-}" ]] || { echo "?"; return 0; }
    local liste="'${ACTIVITY_TABLES// /','}'" s l a b
    s=$(pg_query "SELECT count(*) FROM pg_stat_activity WHERE datname = current_database() AND pid <> pg_backend_pid() AND backend_type = 'client backend' AND state IS NOT NULL AND state <> 'idle'") || { echo "?"; return 0; }
    l=$(pg_query "SELECT count(*) FROM pg_locks k JOIN pg_class c ON c.oid = k.relation WHERE c.relname = 'ir_cron' AND k.pid <> pg_backend_pid() AND k.mode IN ('RowExclusiveLock','RowShareLock','ExclusiveLock','AccessExclusiveLock')") || { echo "?"; return 0; }
    a=$(pg_query "SELECT COALESCE(sum(n_tup_ins + n_tup_upd + n_tup_del), 0) FROM pg_stat_user_tables WHERE relname IN ($liste)") || { echo "?"; return 0; }
    sleep "$ACTIVITY_SAMPLE"
    b=$(pg_query "SELECT COALESCE(sum(n_tup_ins + n_tup_upd + n_tup_del), 0) FROM pg_stat_user_tables WHERE relname IN ($liste)") || { echo "?"; return 0; }
    echo "${s:-?} ${l:-?} $(( ${b:-0} - ${a:-0} ))"
}

# nginx_writes: first line "WRITES LIGHT READS EDITS DONE" (numbers) of the last ACTIVITY_WINDOW seconds, then up to 3 "W time method address",
# 3 "L ...", 3 "D ..." (read-only POST, ignored), 3 "E time address model" (1.32: form being edited, onchange after the last write of that
# address) and 3 "F ..." (1.32: writes of the administration over for more than WRITE_GRACE seconds: a note); "?" if unreadable
nginx_writes() {
    ACTIVITY_PY="$ACTIVITY_PY" ACTIVITY_LIGHT="${LIGHT_WRITES:-}" ACTIVITY_READ="${READ_REQUESTS:-}" ACTIVITY_GRACE="${WRITE_GRACE:-0}" python3 - "$NGINX_LOG_DIR" "$ACTIVITY_WINDOW" <<'PYEOF'
import datetime, glob, os, re, sys
exec(os.environ["ACTIVITY_PY"])
LINE = re.compile(r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)[^"]*"\s+(\d{3})')
now = datetime.datetime.fromtimestamp(float(os.environ["ODOO_UPDATE_MODULE_NOW"]), datetime.timezone.utc) if os.environ.get("ODOO_UPDATE_MODULE_NOW") else datetime.datetime.now(datetime.timezone.utc)
limit = float(sys.argv[2])
grace = float(os.environ.get("ACTIVITY_GRACE") or 0)
found, light, reads, done, readable = [], [], [], [], False
last_write, last_change = {}, {}                   # 1.32: ip -> time of its last write; ip -> (time, model) of its last onchange
for path in glob.glob(os.path.join(sys.argv[1], "*access*.log")):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 4_000_000))
            data = f.read().decode("utf-8", "replace")
        readable = True
    except OSError:
        continue
    for line in data.splitlines():
        m = LINE.match(line)
        if not m or m.group(3) not in ("POST", "PUT", "PATCH", "DELETE"):
            continue
        try:
            t = datetime.datetime.strptime(m.group(2), "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            continue
        if 0 <= (now - t).total_seconds() <= limit:
            # 1.29: only POST can be a read; PUT, PATCH and DELETE are always writes; the polls of the bus are not counted at all
            kind = request_kind(m.group(3), m.group(4))
            item = (t, m.group(3), m.group(4), m.group(1))
            if kind == "write":
                last_write[m.group(1)] = max(last_write.get(m.group(1), t), t)
                # 1.32: a write of the administration (call_kw) over for more than WRITE_GRACE seconds no longer blocks
                (done if grace > 0 and CALL_KW.match(m.group(4)) and (now - t).total_seconds() > grace else found).append(item)
            elif kind != "background":
                {"read": reads, "light": light}.get(kind, []).append(item)
            if ONCHANGE.match(m.group(4)) and (m.group(1) not in last_change or last_change[m.group(1)][0] <= t):
                last_change[m.group(1)] = (t, m.group(4).split("/")[4])
if not readable:
    print("?")
    sys.exit(0)
# 1.32: a form being edited: onchange after the last write of the same address (values not saved yet)
edits = sorted((t, "onchange", model, ip) for ip, (t, model) in last_change.items() if ip not in last_write or t > last_write[ip])
found.sort()
light.sort()
reads.sort()
done.sort()
print(len(found), len(light), len(reads), len(edits), len(done))
for tag, items in (("W", found), ("L", light), ("D", reads), ("E", edits), ("F", done)):
    for t, method, url, ip in items[-3:]:
        print(tag + " " + t.astimezone().strftime("%H:%M:%S") + " " + method + " " + url[:80] + " (" + ip + ")")     # 1.27: with the address
PYEOF
}

# who_waits (1.27): who the update waits for, "I|text" lines (8 at most): each address active in the nginx logs of the last VISITOR_WINDOW minutes
# (robots and this server left out), its country (cache of the suite apps/_cache_ip.py, otherwise geoiplookup, otherwise the country Odoo noted),
# the Odoo user of that address (res_device_log: last activity in the window) and the number of requests; then the Odoo users active in the last
# CONNECTED_WINDOW minutes from an address not seen in nginx. Reads only; nothing printed when nobody is found.
who_waits() {
    local devices="${1-}"
    [[ -n "$devices" ]] || devices=$(connected_devices)
    local liste type ip pays qui n derniere ecritures total=0
    liste=$(ACTIVITY_PY="$ACTIVITY_PY" ACTIVITY_LIGHT="${LIGHT_WRITES:-}" ACTIVITY_READ="${READ_REQUESTS:-}" WHO_DEVICES="$devices" python3 - "$NGINX_LOG_DIR" "$(( VISITOR_WINDOW * 60 ))" "$SCRIPT_DIR" "${NGINX_TOOLS_I18N_LANGUE:-fr}" <<'PYEOF' 2>/dev/null || true
import datetime, glob, importlib.util, os, re, shutil, subprocess, sys
exec(os.environ["ACTIVITY_PY"])
LINE = re.compile(r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"(\S+)\s+(\S+)[^"]*"\s+\d{3}\s+\S+\s+"[^"]*"\s+"([^"]*)"')
ROBOT = re.compile(r"bot|crawl|spider|slurp|curl|wget|python|go-http|monitor|uptime|preview", re.I)
now = datetime.datetime.fromtimestamp(float(os.environ["ODOO_UPDATE_MODULE_NOW"]), datetime.timezone.utc) if os.environ.get("ODOO_UPDATE_MODULE_NOW") else datetime.datetime.now(datetime.timezone.utc)
window, apps, lang = float(sys.argv[2]), os.path.join(sys.argv[3], "apps"), sys.argv[4]


def module(name):
    try:
        spec = importlib.util.spec_from_file_location(name, os.path.join(apps, name + ".py"))
        m = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(m)
        return m
    except Exception:
        return None


countries, cache = module("_countries"), module("_cache_ip")
cache = cache.ouvrir() if cache else None
seen, kinds, backend = {}, {}, set()               # ip -> [requests, last time, writes]; ip -> kinds of its requests (1.29); addresses of the administration (1.32)
for path in glob.glob(os.path.join(sys.argv[1], "*access*.log")):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 2_000_000))
            data = f.read().decode("utf-8", "replace")
    except OSError:
        continue
    for line in data.splitlines():
        m = LINE.match(line)
        if not m or ROBOT.search(m.group(5)) or m.group(1) in ("127.0.0.1", "::1"):
            continue
        try:
            t = datetime.datetime.strptime(m.group(2), "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            continue
        if 0 <= (now - t).total_seconds() <= window:
            kind = request_kind(m.group(3), m.group(4))
            kinds.setdefault(m.group(1), set()).add(kind)
            if BACKEND.match(m.group(4)):                  # 1.32: only a logged-in user reaches the administration
                backend.add(m.group(1))
            if kind == "background":                   # 1.29: the polls of the bus are not requests of somebody working
                continue
            e = seen.setdefault(m.group(1), [0, t, 0])
            e[0] += 1
            e[1] = max(e[1], t)
            e[2] += kind in ("write", "light")         # 1.29: the read-only POST are no longer counted as writes
users = {}                                         # ip -> [(login, name, country name of Odoo, last epoch)]
for row in (os.environ.get("WHO_DEVICES") or "").splitlines():
    parts = row.split("|")
    if len(parts) >= 5 and parts[1]:
        users.setdefault(parts[0], []).append((parts[1], parts[2], parts[3], float(parts[4] or 0)))


def country(ip):
    code = None
    if cache is not None:
        try:
            code = cache.pays(ip)
        except Exception:
            code = None
    if not code and shutil.which("geoiplookup") and not os.environ.get("NGINX_TOOLS_TESTS"):
        try:
            out = subprocess.run(["geoiplookup", ip], capture_output=True, text=True, timeout=5).stdout
            g = re.search(r":\s*([A-Z]{2}),", out)
            code = g.group(1) if g else None
        except (OSError, subprocess.SubprocessError):
            code = None
    if code and countries:
        return countries.label(code, lang[:2])
    return next((u[2] for u in users.get(ip, []) if u[2]), "")


def who(ip):
    return ", ".join(f"{login} ({name})" if name and name != login else login for login, name, _c, _t in (users.get(ip) or [])[:2])


waited = counted_visitors(kinds, connected_addresses(os.environ.get("WHO_DEVICES") or ""))      # 1.29: only the visitors the update waits for
for ip, (n, last, writes) in sorted(seen.items(), key=lambda kv: -kv[1][1].timestamp()):
    if ip not in waited and not writes:
        continue
    print("|".join(("V", ip, country(ip), who(ip), str(n), last.astimezone().strftime("%H:%M:%S"), str(writes), "1" if ip in backend else "0")))
for ip, found in users.items():
    if ip not in seen:
        last = found[0][3]
        print("|".join(("U", ip, country(ip) if ip else "", who(ip), datetime.datetime.fromtimestamp(last).strftime("%H:%M:%S") if last else "?")))
PYEOF
)
    [[ -n "$liste" ]] || return 0
    printf 'I|%s\n' "en attente de :"
    while IFS='|' read -r type ip pays qui n derniere ecritures admin; do
        total=$(( total + 1 ))
        (( total <= 8 )) || continue
        [[ -n "$pays" ]] || pays="pays inconnu"
        if [[ "$type" == "V" ]]; then
            # 1.32: an address of the administration of Odoo is a logged-in user whose account res_device_log did not give (other address noted)
            if [[ -z "$qui" && "${admin:-0}" == 1 ]]; then qui="utilisateur connecté (compte non identifié)"; fi
            [[ -n "$qui" ]] || qui="visiteur non connecté"
            if (( ${ecritures:-0} > 0 )); then
                printf 'I|  %s\n' "$ip $pays · $qui · $n requêtes, dernière à $derniere, $ecritures POST"
            else
                printf 'I|  %s\n' "$ip $pays · $qui · $n requêtes, dernière à $derniere"
            fi
        else
            printf 'I|  %s\n' "${ip:-?} $pays · $qui · connecté à Odoo, dernière activité à $n (aucune requête récente : ne retarde pas la mise à jour)"
        fi
    done <<< "$liste"
    (( total <= 8 )) || printf 'I|  %s\n' "et $(( total - 8 )) autres"
}

# Reasons why the site is busy, one per line: "W|text" = a write, or a value that cannot be read (always blocks the update);
# "R|text" = active visitors only (reads: the update goes ahead once the wait is over). No "W|" nor "R|" line = calm. Reads only, changes nothing.
# 1.29: "N|text" = a note (read-only POST requests ignored): never a reason, shown by site_reasons_who only when the site is busy.
site_reasons() {
    local visiteurs w_sortie w_nombre dbv s l d
    local connectes
    read -r visiteurs connectes <<< "$(active_visitors "$(( VISITOR_WINDOW * 60 ))" "${1-?}" 2>/dev/null || echo "? ?")"
    if [[ "$visiteurs" == "?" ]]; then
        printf 'W|%s\n' "journaux d'accès de nginx illisibles dans $NGINX_LOG_DIR"
    elif (( connectes >= 1 )); then       # 1.39 (option A): any user logged in to Odoo active in the window delays the update, and is never cut
        printf 'W|%s\n' "$visiteurs visiteurs actifs (connectés à Odoo ou en écriture) dans les $VISITOR_WINDOW dernières minutes : leur session n'est pas coupée"
    fi
    w_sortie=$(nginx_writes 2>/dev/null || echo "?")
    w_nombre=$(head -n 1 <<< "$w_sortie")
    if [[ "$w_nombre" == "?" ]]; then
        printf 'W|%s\n' "journaux d'accès de nginx illisibles : écritures HTTP inconnues"
    else
        local w_legeres=0 w_lues=0 w_saisies=0 w_finies=0
        read -r w_nombre w_legeres w_lues w_saisies w_finies <<< "$w_nombre"
        if (( w_nombre > 0 )); then
            printf 'W|%s\n' "$w_nombre écritures HTTP (POST…) dans les $(( ACTIVITY_WINDOW / 60 )) dernières minutes, la plus récente : $(grep '^W ' <<< "$w_sortie" | tail -n 1 | cut -c3-)"
        fi
        if (( ${w_saisies:-0} > 0 )); then    # 1.32: a form is being edited (onchange after the last save): its values are not saved yet
            printf 'W|%s\n' "$w_saisies formulaire(s) en cours de modification (onchange sans enregistrement après), le plus récent : $(grep '^E ' <<< "$w_sortie" | tail -n 1 | cut -c3-)"
        fi
        if (( ${w_finies:-0} > 0 )); then     # 1.32: saves of the administration over for more than WRITE_GRACE s: a note, never a reason
            printf 'N|%s\n' "$w_finies écritures terminées depuis plus de ${WRITE_GRACE} s (enregistrées, aucun formulaire ouvert après), la plus récente : $(grep '^F ' <<< "$w_sortie" | tail -n 1 | cut -c3-)"
        fi
        if (( ${w_legeres:-0} > 0 )); then    # 1.26: chat, presence, visitor tracking: like visitors, they do not cancel the update
            # 1.39: LIGHT_WRITES_WAIT=yes (default): a chat message or a presence write delays the update; if it goes on, the update is cancelled (never cut)
            printf '%s|%s\n' "$( (( LIGHT_WRITES_WAIT )) && echo W || echo N)" "$w_legeres écritures légères (discussion, présence, suivi des visiteurs), la plus récente : $(grep '^L ' <<< "$w_sortie" | tail -n 1 | cut -c3-)"
        fi
        if (( ${w_lues:-0} > 0 )); then       # 1.29: read-only POST (sign-in, access checks, probes): a note, never a reason
            printf 'N|%s\n' "$w_lues requêtes POST en lecture seule ignorées (connexion, vérifications, sondes : aucune donnée modifiée), la plus récente : $(grep '^D ' <<< "$w_sortie" | tail -n 1 | cut -c3-)"
        fi
    fi
    dbv=$(db_activity)
    read -r s l d <<< "$dbv"
    if [[ "$dbv" == "?" ]]; then
        printf 'W|%s\n' "base PostgreSQL illisible (psql ou « sudo -n -u postgres » refusé) : activité inconnue"
    else
        if (( s > 0 )); then printf 'W|%s\n' "$s sessions PostgreSQL en cours sur la base $DB"; fi
        if (( l > 0 )); then printf 'W|%s\n' "$l verrou(x) d'écriture sur ir_cron (tâche planifiée en cours)"; fi
        if (( d > 0 )); then printf 'W|%s\n' "$d écritures dans les tables d'activité pendant ${ACTIVITY_SAMPLE} s"; fi
    fi
    return 0
}

# site_reasons_who (1.27): site_reasons, then who_waits when the site is busy ("I|" lines: who the update waits for).
site_reasons_who() {
    local raisons notes devices
    devices=$(connected_devices)                           # 1.29: read once, for the count of the visitors and for who_waits
    raisons=$(site_reasons "$devices")
    notes=$(grep '^N|' <<< "$raisons" || true)             # 1.29: the notes do not make the site busy
    raisons=$(grep -v '^N|' <<< "$raisons" || true)
    [[ -n "$raisons" ]] || return 0
    printf '%s\n' "$raisons"
    who_waits "$devices"
    if [[ -n "$notes" ]]; then printf 'I|%s\n' "${notes#N|}"; fi
}

# requetes_recentes: number of requests of the last VISITOR_WINDOW minutes in the nginx logs (robots and this server excluded); "?" if unreadable.
requetes_recentes() {
    python3 - "$NGINX_LOG_DIR" "$(( VISITOR_WINDOW * 60 ))" <<'PYEOF'
import datetime, glob, os, re, sys
LINE = re.compile(r'^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"[^"]*"\s+\d{3}\s+\S+\s+"[^"]*"\s+"([^"]*)"')
ROBOT = re.compile(r"bot|crawl|spider|slurp|curl|wget|python|go-http|monitor|uptime|preview", re.I)
now = datetime.datetime.fromtimestamp(float(os.environ["ODOO_UPDATE_MODULE_NOW"]), datetime.timezone.utc) if os.environ.get("ODOO_UPDATE_MODULE_NOW") else datetime.datetime.now(datetime.timezone.utc)
limite = float(sys.argv[2])
total, lisible = 0, False
for path in glob.glob(os.path.join(sys.argv[1], "*access*.log")):
    try:
        with open(path, "rb") as f:
            f.seek(0, 2)
            f.seek(max(0, f.tell() - 2_000_000))
            data = f.read().decode("utf-8", "replace")
        lisible = True
    except OSError:
        continue
    for line in data.splitlines():
        m = LINE.match(line)
        if not m or ROBOT.search(m.group(3)) or m.group(1) in ("127.0.0.1", "::1"):
            continue
        try:
            t = datetime.datetime.strptime(m.group(2), "%d/%b/%Y:%H:%M:%S %z")
        except ValueError:
            continue
        if 0 <= (now - t).total_seconds() <= limite:
            total += 1
print(total if lisible else "?")
PYEOF
}

# visiteurs_connectes: number of logged-in users active in the last CONNECTED_WINDOW minutes (15 by default; the session may still be valid after
# that: a logged-in user is only counted while active) (Odoo table website_visitor: partner_id set and last_connection_datetime recent); "?" when the database cannot be read (then the longer, logged-in delays apply: users are never cut short).
visiteurs_connectes() {
    [[ "$CONNECTED_WINDOW" =~ ^[0-9]+$ ]] || { echo "?"; return 0; }
    command -v psql >/dev/null 2>&1 || [[ -n "${ODOO_UPDATE_MODULE_PG_AS:-}" ]] || { echo "?"; return 0; }
    pg_query "SELECT count(*) FROM website_visitor WHERE partner_id IS NOT NULL AND last_connection_datetime > (now() AT TIME ZONE 'UTC') - interval '${CONNECTED_WINDOW} minutes'" || echo "?"
}

# attente_profil_minutes: sets ATTENTE_MAX (minutes) and ATTENTE_PROFIL from the profile of the site now.
attente_profil_minutes() {
    local connectes requetes
    connectes=$(visiteurs_connectes 2>/dev/null || echo "?")
    requetes=$(requetes_recentes 2>/dev/null || echo "?")
    if [[ "$connectes" == "?" || "$connectes" -gt 0 ]]; then
        if [[ "$requetes" != "?" && "$requetes" -lt "$LOW_REQUESTS" ]]; then
            ATTENTE_MAX="$WAIT_CONNECTED_LOW"; ATTENTE_PROFIL="utilisateur connecté, activité faible"
        else
            ATTENTE_MAX="$WAIT_CONNECTED"; ATTENTE_PROFIL="utilisateur connecté actif"
        fi
    else
        if [[ "$requetes" != "?" && "$requetes" -lt "$LOW_REQUESTS" ]]; then
            ATTENTE_MAX="$WAIT_ANONYMOUS_LOW"; ATTENTE_PROFIL="visiteurs non connectés, activité faible"
        else
            ATTENTE_MAX="$WAIT_ANONYMOUS"; ATTENTE_PROFIL="visiteurs non connectés"
        fi
    fi
}

# attente_maximale (1.47): ATTENTE_SEC (seconds, used by the checks) and ATTENTE_MAX (minutes, for the messages). A fixed WAIT_SEC wins over the profile.
attente_maximale() {
    attente_profil_minutes
    ATTENTE_SEC=$(( ATTENTE_MAX * 60 ))
    if [[ -n "$WAIT_SEC" ]]; then
        ATTENTE_SEC="$WAIT_SEC"
        ATTENTE_MAX=$(awk -v s="$WAIT_SEC" 'BEGIN { printf "%g", s / 60 }')
        ATTENTE_PROFIL="délai fixe (WAIT_SEC)"
    fi
}

# peut_demander: true when a person can answer (terminal on input and output); otherwise the configured values are used silently.
peut_demander() { [[ -t 0 && -t 1 ]]; }

# question_reponse TEXTE DEFAUT SECONDES: asks on the terminal (on stderr); prints the answer, or DEFAUT when empty or when nothing comes within SECONDES.
question_reponse() {
    local reponse=""
    # 2.9: with --yes no question waits: the default is taken at once (the prompt is shown with it, on stderr)
    if (( ${DO_YES:-0} )); then printf '%s%s (--yes)\n' "$1" "$2" >&2; echo "$2"; return 0; fi
    # 1.25: readline (read -e): ^H AND ^? erase; before, a terminal that sends ^H showed "3^H^H" and the answer kept the ^H. The prompt and the echo
    # go to standard error (this function runs inside $(...)).
    if ! { tty_ligne; IFS= read -e -r -t "$3" -p "$1" reponse; }; then echo >&2; reponse=""; fi
    reponse=$(appliquer_effacements "$reponse")
    echo "${reponse:-$2}"
}

# lire_nombre TEXTE VARIABLE DEFAUT MINIMUM: asks for a whole number and stores it in VARIABLE (Enter, no answer, or a refused value = DEFAUT).
lire_nombre() {
    local reponse
    reponse=$(question_reponse "$1" "$3" 10)
    if [[ "$reponse" =~ ^[0-9]+$ ]] && (( reponse >= $4 )); then
        printf -v "$2" '%s' "$reponse"
    else
        attn "valeur refusée : « $reponse » ; valeur par défaut conservée ($3)"
        printf -v "$2" '%s' "$3"
    fi
}

# demander_attentes: asks the two maxima (logged-in users, anonymous visitors), unless WAIT_SEC fixes one delay or the value came from the command line.
demander_attentes() {
    [[ -z "$WAIT_SEC" ]] || return 0
    lire_nombre "  Attente maximale si un utilisateur connecté est actif (minutes) ? [$WAIT_CONNECTED] " WAIT_CONNECTED "$WAIT_CONNECTED" 0
    lire_nombre "  Attente maximale si seuls des visiteurs non connectés sont actifs (minutes) ? [$WAIT_ANONYMOUS] " WAIT_ANONYMOUS "$WAIT_ANONYMOUS" 0
}

# demander_parametres_demarrage: questions at the start (threshold, window, maximal waits), before any check. A value given on the command line is not asked again.
demander_parametres_demarrage() {
    if ! peut_demander || (( DO_YES )); then      # 2.9: --yes: no question, the default values
        detail "paramètres (pas de terminal ou --yes : valeurs par défaut) : seuil $BUSY_VISITORS visiteurs, fenêtre $VISITOR_WINDOW min, attente connecté $WAIT_CONNECTED min, attente anonyme $WAIT_ANONYMOUS min"
        return 0
    fi
    echo
    detail "Paramètres du site (Entrée = valeur entre crochets ; sans réponse en 10 s, elle est gardée) :"
    (( CLI_BUSY ))   || lire_nombre "  Seuil : site occupé à partir de combien de visiteurs actifs ? [$BUSY_VISITORS] " BUSY_VISITORS "$BUSY_VISITORS" 1
    (( CLI_WINDOW )) || lire_nombre "  Pendant combien de minutes compte-t-on les visiteurs ? [$VISITOR_WINDOW] " VISITOR_WINDOW "$VISITOR_WINDOW" 1
    demander_attentes
    detail "paramètres retenus : seuil $BUSY_VISITORS visiteurs, fenêtre $VISITOR_WINDOW min, attente connecté $WAIT_CONNECTED min, attente anonyme $WAIT_ANONYMOUS min"
}

# changer_parametres: asked every ASK_EVERY seconds during the wait; no answer within 10 s = the settings are kept and the checks go on.
changer_parametres() {
    local reponse
    reponse=$(question_reponse "  Changer les paramètres (seuil, fenêtre, attentes) ? [o/N] " "n" 10)
    case "${reponse,,}" in
        o|oui|y|yes)
            lire_nombre "  Seuil de visiteurs actifs ? [$BUSY_VISITORS] " BUSY_VISITORS "$BUSY_VISITORS" 1
            lire_nombre "  Fenêtre de comptage, en minutes ? [$VISITOR_WINDOW] " VISITOR_WINDOW "$VISITOR_WINDOW" 1
            demander_attentes
            detail "nouveaux paramètres : seuil $BUSY_VISITORS visiteurs, fenêtre $VISITOR_WINDOW min, attente connecté $WAIT_CONNECTED min, attente anonyme $WAIT_ANONYMOUS min"
            ;;
    esac
}

# wait_for_quiet_site: waits while the site is busy, at most the maximal delay of its profile (attente_maximale), checked every POLL seconds.
# RULE: a WRITE (HTTP, database, lock, session, or a value that cannot be read) NEVER lets the update go ahead: at the end of the wait the update
# is cancelled and nothing is stopped. Only reads (visitors above the threshold, no write) allow the update once the wait is over. Every ASK_EVERY
# seconds (300 by default), asks whether to change the settings (10 s to answer; otherwise the settings are kept).
wait_for_quiet_site() {
    local debut=$SECONDS poll="${ODOO_UPDATE_MODULE_QUIET_POLL:-30}" ask_every="${ODOO_UPDATE_MODULE_ASK_EVERY:-300}"
    local prochaine=$(( SECONDS + ask_every )) raisons ecritures resume r stamp precedentes=""
    attente_maximale
    etape "Attente d'un site calme (occupé dès un utilisateur connecté actif, ou dès une écriture HTTP, une session ou un verrou PostgreSQL, ou une écriture en base)"
    detail "attente maximale : ${ATTENTE_MAX} min (${ATTENTE_PROFIL})"
    while :; do
        raisons=$(site_reasons_who)
        if [[ -z "$raisons" ]]; then ok "site calme : aucune écriture HTTP ni en base, aucun utilisateur connecté actif"; return 0; fi
        ecritures=$(grep '^W|' <<< "$raisons" || true)
        resume=$(grep -v '^I|' <<< "$raisons" | cut -d'|' -f2- | paste -sd ';' -)
        attente_maximale
        if (( DO_DRY_RUN )); then sim "maintenant occupé : $resume (attente maximale ${ATTENTE_MAX} min, ${ATTENTE_PROFIL})"; return 0; fi
        if (( SECONDS - debut >= ATTENTE_SEC )); then
            if [[ -z "$ecritures" ]]; then
                attn "fin de l'attente (${ATTENTE_MAX} min, ${ATTENTE_PROFIL}) : seulement des lectures (visiteurs), mise à jour permise ($resume)"
                return 0
            fi
            ko "site toujours en écriture après ${ATTENTE_MAX} min (${ATTENTE_PROFIL}) : mise à jour ANNULÉE, rien n'a été arrêté ($resume). Relancer plus tard. --force-busy ne passe jamais outre une écriture."
            exit 3
        fi
        stamp=$(date +%H:%M:%S)
        if [[ "$raisons" == "${precedentes:-}" ]]; then          # 1.32: same state as the previous check: one line only
            echo "  ${C_YELLOW}[$stamp] site occupé :${C_RESET} ${C_DIM}inchangé depuis le contrôle précédent${C_RESET}"
        else
        precedentes="$raisons"
        echo "  ${C_YELLOW}[$stamp] site occupé :${C_RESET}"
        while IFS= read -r r; do if [[ "$r" == I\|* ]]; then detail_vif "${r#I|}"; else detail_vif "· ${r#*|}"; fi; done <<< "$raisons"
        detail_vif "· attente maximale : ${ATTENTE_MAX} min (${ATTENTE_PROFIL})"
        fi
        if (( SECONDS >= prochaine )); then
            prochaine=$(( SECONDS + ask_every ))
            if peut_demander; then changer_parametres; fi
        fi
        sleep "$poll"
    done
}

rapport_activite() {     # --check-activity: state of the site now, changes nothing. Exit 0 = calm, 3 = busy. 1.47: --wait-sec N waits at most N seconds for a calm site
    local raisons debut=$SECONDS poll="${ODOO_UPDATE_MODULE_QUIET_POLL:-30}" reste
    raisons=$(site_reasons_who)
    if [[ -n "$WAIT_SEC" ]]; then
        while [[ -n "$raisons" ]] && (( SECONDS - debut < WAIT_SEC )); do
            reste=$(( WAIT_SEC - (SECONDS - debut) ))
            sleep $(( reste < poll ? reste : poll ))
            raisons=$(site_reasons_who)
        done
        if (( WAIT_SEC > 0 )); then detail "attente de $(( SECONDS - debut )) s sur ${WAIT_SEC} s au plus"; fi
    fi
    if [[ -z "$raisons" ]]; then ok "site calme (base $DB) : aucune écriture HTTP ni en base, aucun utilisateur connecté actif"; return 0; fi
    echo "  ${C_YELLOW}site occupé (base $DB) :${C_RESET}"
    while IFS= read -r r; do if [[ "$r" == I\|* ]]; then detail_vif "${r#I|}"; else detail_vif "· ${r#*|}"; fi; done <<< "$raisons"     # 1.27: without the tag
    return 3
}

# Folder of each module (before extraction): first addons_path folder which contains it.
declare -A MODULE_DIRS=()
find_module_dirs() {
    local liste chemin nom
    local -a dossiers=()
    liste=$(odoo_conf_valeur "$ODOO_CONF_UTILISEE" addons_path 2>/dev/null || true)
    IFS=',' read -ra dossiers <<< "$liste"
    for nom in ${MODULES_TROUVES[@]+"${MODULES_TROUVES[@]}"} ${MODULES_SERVEUR[@]+"${MODULES_SERVEUR[@]}"}; do      # 1.36: the server-wide ones are copied too (rollback)
        for chemin in ${dossiers[@]+"${dossiers[@]}"}; do
            chemin="${chemin#"${chemin%%[![:space:]]*}"}"; chemin="${chemin%"${chemin##*[![:space:]]}"}"
            [[ -n "$chemin" ]] || continue
            [[ "$chemin" == /* ]] || chemin="$ODOO_DIR/$chemin"
            if [[ -f "$chemin/$nom/__manifest__.py" ]]; then MODULE_DIRS[$nom]=$(cd "$chemin/$nom" && pwd); break; fi
        done
    done
}

MODULES_BACKUP=""; CODE_REPLACED=0
backup_modules() {
    local stamp nom f
    local -a chemins=()
    etape "Copie des modules avant la mise à jour (base du retour arrière)"
    for nom in ${MODULES_TROUVES[@]+"${MODULES_TROUVES[@]}"} ${MODULES_SERVEUR[@]+"${MODULES_SERVEUR[@]}"}; do [[ -n "${MODULE_DIRS[$nom]:-}" ]] && chemins+=("${MODULE_DIRS[$nom]}"); done
    if (( ${#chemins[@]} == 0 )); then detail "aucun module déjà présent sur le disque : rien à copier (nouveaux modules)"; return 0; fi
    stamp=$(date +%Y%m%d-%H%M%S)
    if (( DO_DRY_RUN )); then sim "tar -czPf $MODULES_BACKUP_DIR/modules-$DB-$stamp.tar.gz ${chemins[*]}"; return 0; fi
    if ! mkdir -p "$MODULES_BACKUP_DIR" 2>/dev/null || [[ ! -w "$MODULES_BACKUP_DIR" ]]; then
        ko "dossier des copies inaccessible : $MODULES_BACKUP_DIR (MODULES_BACKUP_DIR) — rien n'a été arrêté"
        return 1
    fi
    chmod 700 "$MODULES_BACKUP_DIR" 2>/dev/null || true
    MODULES_BACKUP="$MODULES_BACKUP_DIR/modules-$DB-$stamp.tar.gz"
    trace tar -czPf "$MODULES_BACKUP" "${chemins[@]}"
    if ! tar -czPf "$MODULES_BACKUP" "${chemins[@]}" 2>/dev/null; then
        rm -f -- "$MODULES_BACKUP"; MODULES_BACKUP=""
        ko "copie des modules impossible (espace disque ?) — rien n'a été arrêté"
        return 1
    fi
    printf '%s\n' "${chemins[@]}" > "${MODULES_BACKUP%.tar.gz}.list"
    ok "${#chemins[@]} modules copiés : ${C_BOLD}$MODULES_BACKUP${C_RESET} ${C_DIM}($(du -h "$MODULES_BACKUP" | cut -f1))${C_RESET}"
    # shellcheck disable=SC2012  # noms produits par ce programme
    ls -1t "$MODULES_BACKUP_DIR"/modules-*.tar.gz 2>/dev/null | tail -n +11 | while IFS= read -r f; do rm -f -- "$f" "${f%.tar.gz}.list"; done
}

restore_modules() {
    local d
    [[ -n "$MODULES_BACKUP" && -r "$MODULES_BACKUP" ]] || { ko "aucune copie des modules : retour arrière impossible"; return 1; }
    while IFS= read -r d; do
        [[ -n "$d" && "$d" == /* && "$d" != "/" ]] || continue
        trace rm -rf -- "$d"
        rm -rf -- "$d"
    done < "${MODULES_BACKUP%.tar.gz}.list"
    trace tar -xzPf "$MODULES_BACKUP"
    if tar -xzPf "$MODULES_BACKUP" 2>/dev/null; then ok "modules remis dans leur version d'avant (copie $(basename "$MODULES_BACKUP"))"
    else ko "restauration de $MODULES_BACKUP impossible"; return 1; fi
}

# Odoo errors since startup: service journal (systemd) and the "logfile" of the Odoo configuration (UTC hours).
DEMARRAGE_EPOCH=0
check_after_start() {
    local erreurs="" fichier depuis_utc n
    etape "Contrôle du journal d'Odoo depuis le démarrage"
    if (( DO_DRY_RUN )); then sim "journalctl -u $SERVICE --since @DÉMARRAGE : lignes ERROR / CRITICAL (et le fichier logfile d'Odoo)"; return 0; fi
    if (( ! DO_WARMUP )); then sleep "${ODOO_UPDATE_MODULE_SETTLE:-15}"; fi        # without warm-up: a few seconds of real requests
    if command -v journalctl >/dev/null 2>&1; then
        erreurs=$(journalctl -u "$SERVICE" --since "@$DEMARRAGE_EPOCH" -o cat --no-pager 2>/dev/null | grep -E ' (ERROR|CRITICAL) ' || true)
    fi
    fichier=$(odoo_conf_valeur "$ODOO_CONF_UTILISEE" logfile 2>/dev/null || true)
    [[ -n "$fichier" && "$fichier" != /* ]] && fichier="$ODOO_DIR/$fichier"
    if [[ -n "$fichier" && "${fichier,,}" != */false && -r "$fichier" ]]; then
        depuis_utc=$(date -u -d "@$DEMARRAGE_EPOCH" '+%Y-%m-%d %H:%M:%S')
        erreurs+=$'\n'$(tail -n 20000 "$fichier" | awk -v d="$depuis_utc" 'substr($0, 1, 19) >= d && / (ERROR|CRITICAL) /' || true)
    fi
    erreurs=$(grep -v '^$' <<< "$erreurs" || true)
    if [[ -z "$erreurs" ]]; then ok "aucune erreur (ERROR / CRITICAL) dans le journal d'Odoo depuis le démarrage"; return 0; fi
    n=$(grep -c . <<< "$erreurs")
    ko "${n} lignes ERROR/CRITICAL dans le journal d'Odoo depuis le démarrage — premières :"
    head -n 8 <<< "$erreurs" | cut -c1-300 | en_retrait "$C_RED"
    return 1
}

# redemarrer_postgresql (1.34, --restart-postgresql): Odoo is already stopped; restarts PG_SERVICE, then waits until PostgreSQL accepts the
# connections (pg_isready, else a query through postgres_as), WAIT seconds at most. T_PG is its duration.
T_PG=""
redemarrer_postgresql() {
    local debut=$SECONDS
    etape "Redémarrage de PostgreSQL"
    if (( DO_DRY_RUN )); then sim "systemctl restart $PG_SERVICE (puis attente : PostgreSQL accepte les connexions, ${WAIT} s au plus)"; return 0; fi
    if ! sc restart "$PG_SERVICE"; then ko "« systemctl restart $PG_SERVICE » a échoué (journalctl -u $PG_SERVICE -n 50)"; return 1; fi
    while (( SECONDS - debut <= WAIT )); do
        if { command -v pg_isready >/dev/null 2>&1 && pg_isready -q 2>/dev/null; } || postgres_as psql -XAtqc "SELECT 1" >/dev/null 2>&1; then
            T_PG=$((SECONDS - debut))
            ok "PostgreSQL redémarré et prêt (en $(duree_lisible "$T_PG"))"
            return 0
        fi
        sleep 1
    done
    ko "PostgreSQL n'accepte pas les connexions ${WAIT} s après « systemctl restart $PG_SERVICE » (journalctl -u $PG_SERVICE -n 50)"
    return 1
}

# redemarrer_seulement (1.34, --restart-only / --restart-postgresql): the same guards as an update (quiet site, timings, warm-up, check of the
# journal of Odoo) without touching the modules: nothing is changed, so there is no copy of the modules and no rollback. Odoo is always started
# again, even when PostgreSQL failed.
arreter_postgresql() {     # 2.2 (--stop-postgresql): stops PG_SERVICE after Odoo, verified; nothing is started again
    local debut=$SECONDS
    etape "Arrêt de PostgreSQL"
    if (( DO_DRY_RUN )); then sim "systemctl stop $PG_SERVICE"; return 0; fi
    sc stop "$PG_SERVICE" || true
    T_ARRET_PG=$((SECONDS - debut))
    if [[ "$(sc is-active "$PG_SERVICE" 2>/dev/null || true)" == "active" ]]; then
        ko "le service $PG_SERVICE est toujours actif après « systemctl stop »"
        return 1
    fi
    ok "service $PG_SERVICE arrêté (en $(duree_lisible "$T_ARRET_PG"))"
}

NOM_SERVICE_ARRET="odoo-wait-low-activity.service"
installer_service_arret() {     # 2.3 (--install-service): writes and enables the unit that stops Odoo, then PostgreSQL, before a shutdown
    local fichier="${ODOO_UPDATE_MODULE_UNITS:-/etc/systemd/system}/$NOM_SERVICE_ARRET" pg_unite="$PG_SERVICE" contenu actuel="" actuel_dropin="" reponse
    [[ "$pg_unite" == *.service ]] || pg_unite="$pg_unite.service"
    local nginx_unite="$NGINX_SERVICE" dropin_dir dropin contenu_dropin
    ETAPE=0; ETAPES=1                                       # 2.15: the step counter reads [1/1], not [1/0]
    [[ "$nginx_unite" == *.service ]] || nginx_unite="$nginx_unite.service"
    dropin_dir="${ODOO_UPDATE_MODULE_UNITS:-/etc/systemd/system}/$SERVICE.d"
    dropin="$dropin_dir/odoo-wait-low-activity.conf"
    contenu_dropin="[Unit]
After=$nginx_unite"
    if (( SHUTDOWN_WAIT_SEC > 1500 )); then attn "SHUTDOWN_WAIT_SEC=$SHUTDOWN_WAIT_SEC : plus de 1500 secondes (25 minutes). L'hyperviseur peut arrêter le conteneur avant la fin de l'attente ; réduire la valeur si l'arrêt propre doit être garanti."; fi
    # 2.7: ExecStop only waits for a quiet site. It must not stop $SERVICE or PostgreSQL itself: they come after this unit
    # in the shutdown order, so a "systemctl stop" from here waits for this unit and blocks until TimeoutStopSec (deadlock).
    # systemd then stops Odoo and PostgreSQL in their normal dependency order.
    contenu="[Unit]
Description=Wait for a quiet site before Odoo ($SERVICE) and PostgreSQL ($pg_unite) stop at system shutdown
DefaultDependencies=no
Wants=$SERVICE $pg_unite
After=$SERVICE $pg_unite $nginx_unite
Before=shutdown.target reboot.target halt.target
Conflicts=shutdown.target reboot.target halt.target

[Service]
Type=oneshot
RemainAfterExit=yes
ExecStart=/bin/true
ExecStop=$SCRIPT_PATH --service $SERVICE --check-activity --wait-sec $SHUTDOWN_WAIT_SEC --yes
TimeoutStopSec=$(( SHUTDOWN_WAIT_SEC + 180 ))

[Install]
WantedBy=multi-user.target"
    if [[ -e ${ODOO_UPDATE_MODULE_UNITS:-/etc/systemd/system}/odoo-update-module-stop.service ]]; then attn "ancienne unité odoo-update-module-stop.service présente : la retirer (systemctl disable --now odoo-update-module-stop.service ; supprimer /etc/systemd/system/odoo-update-module-stop.service ; systemctl daemon-reload) pour ne pas avoir deux unités d'attente"; fi     # 2.11: renamed unit
    etape "Service d'attente d'activité faible : $NOM_SERVICE_ARRET"
    detail "unité à écrire dans $fichier :"
    while IFS= read -r ligne; do printf '      %s\n' "$ligne"; done <<< "$contenu"
    detail "ordre d'arrêt pour $SERVICE, drop-in $dropin :"
    while IFS= read -r ligne; do printf '      %s\n' "$ligne"; done <<< "$contenu_dropin"
    if (( DO_DRY_RUN )); then sim "écrire $fichier et $dropin, systemctl daemon-reload, systemctl enable --now $NOM_SERVICE_ARRET"; return 0; fi
    if [[ -r "$fichier" ]]; then actuel=$(cat "$fichier"); fi
    if [[ -r "$dropin" ]]; then actuel_dropin=$(cat "$dropin"); fi     # 2.15: the drop-in is compared on its own: an up-to-date unit can lack it
    if [[ "$actuel" == "$contenu" && "$actuel_dropin" == "$contenu_dropin" ]]; then
        ok "unité et ordre d'arrêt déjà installés et à jour : $fichier"
    else
        if [[ -n "$actuel" && "$actuel" != "$contenu" ]]; then attn "$fichier existe et sera remplacé"; fi
        if [[ -n "$actuel_dropin" && "$actuel_dropin" != "$contenu_dropin" ]]; then attn "$dropin existe et sera remplacé"; fi
        if (( DO_YES )); then reponse="o"
        elif peut_demander; then reponse=$(question_reponse "  Écrire $fichier et l'activer ? [o/N] " "n" 60)
        else ko "confirmation requise : lancer dans un terminal, ou ajouter --yes"; return 1; fi
        case "${reponse,,}" in
            o|oui|y|yes) ;;
            *) ko "installation annulée, rien n'a été écrit"; return 1 ;;
        esac
        if [[ "$actuel" != "$contenu" ]]; then
            if ! { mkdir -p "${fichier%/*}" && printf '%s\n' "$contenu" > "$fichier"; }; then ko "écriture impossible : $fichier"; return 1; fi
            chmod 644 "$fichier"
            ok "unité écrite : $fichier"
        fi
        if [[ "$actuel_dropin" != "$contenu_dropin" ]]; then
            # 2.12: Odoo stops before nginx
            if ! { mkdir -p "$dropin_dir" && printf '%s\n' "$contenu_dropin" > "$dropin"; }; then ko "écriture impossible : $dropin"; return 1; fi
            ok "ordre d'arrêt écrit : $dropin (nginx reste démarré jusqu'à l'arrêt de $SERVICE)"
        fi
    fi
    sc daemon-reload || { ko "systemctl daemon-reload a échoué"; return 1; }
    if command -v systemd-analyze >/dev/null 2>&1; then systemd-analyze verify "$fichier" >/dev/null 2>&1 || attn "systemd-analyze signale un problème avec $fichier (voir systemd-analyze verify)"; fi
    sc enable --now "$NOM_SERVICE_ARRET" || { ko "activation impossible : $NOM_SERVICE_ARRET"; return 1; }
    if [[ "$(sc is-enabled "$NOM_SERVICE_ARRET" 2>/dev/null || true)" == "enabled" ]]; then ok "$NOM_SERVICE_ARRET activé : Odoo puis PostgreSQL seront arrêtés proprement à l'arrêt du système"; return 0; fi
    ko "$NOM_SERVICE_ARRET n'est pas activé après l'installation"; return 1
}

supprimer_service_arret() {     # 2.4 (--uninstall-service): disables and removes the unit written by --install-service
    local fichier="${ODOO_UPDATE_MODULE_UNITS:-/etc/systemd/system}/$NOM_SERVICE_ARRET" reponse
    etape "Suppression du service d'arrêt propre : $NOM_SERVICE_ARRET"
    if [[ ! -e "$fichier" ]]; then ok "aucune unité à supprimer : $fichier n'existe pas"; return 0; fi
    detail "unité à supprimer : $fichier"
    if (( DO_DRY_RUN )); then sim "systemctl disable --now $NOM_SERVICE_ARRET, supprimer $fichier et son drop-in, systemctl daemon-reload"; return 0; fi
    if (( DO_YES )); then reponse="o"
    elif peut_demander; then reponse=$(question_reponse "  Désactiver et supprimer $fichier ? [o/N] " "n" 60)
    else ko "confirmation requise : lancer dans un terminal, ou ajouter --yes"; return 1; fi
    case "${reponse,,}" in
        o|oui|y|yes) ;;
        *) ko "suppression annulée, rien n'a été modifié"; return 1 ;;
    esac
    sc disable --now "$NOM_SERVICE_ARRET" >/dev/null 2>&1 || attn "$NOM_SERVICE_ARRET n'a pas pu être désactivé (déjà absent ?)"
    unlink -- "$fichier" 2>/dev/null || { ko "suppression impossible : $fichier"; return 1; }
    local dropin="${ODOO_UPDATE_MODULE_UNITS:-/etc/systemd/system}/$SERVICE.d/odoo-wait-low-activity.conf"     # 2.12: the order drop-in
    unlink -- "$dropin" 2>/dev/null || true
    rmdir -- "${dropin%/*}" 2>/dev/null || true
    sc daemon-reload || { ko "systemctl daemon-reload a échoué"; return 1; }
    ok "unité supprimée : $fichier"
    return 0
}

ORDRE_A_CORRIGER=0; ORDRE_AUTRES=0
ordre_attendu() {     # 2.15: $1 must be ordered After $2 (systemd then stops $1 before $2). $3: "--fix-order", or the command that fixes it.
    # $4 = "facultatif" when the unit may not be installed. Counts the failures in ORDRE_A_CORRIGER / ORDRE_AUTRES; always returns 0 (set -e).
    local unite="$1" cible="$2" correctif="$3" facultatif="${4:-}" apres=""
    if [[ "$(systemctl show -p LoadState --value -- "$unite" 2>/dev/null || true)" != "loaded" ]]; then
        if [[ -n "$facultatif" ]]; then detail "$unite : non installée (facultatif, rien à vérifier)"; return 0; fi
        ko "$unite : unité absente de systemd (corriger : $correctif)"
        if [[ "$correctif" == "--fix-order" ]]; then ORDRE_A_CORRIGER=1; else ORDRE_AUTRES=$((ORDRE_AUTRES + 1)); fi
        return 0
    fi
    apres=$(systemctl show -p After --value -- "$unite" 2>/dev/null || true)
    if tr ' ' '\n' <<< "$apres" | grep -qxF -- "$cible"; then
        ok "$unite : démarre après $cible, donc s'arrête avant lui"
        return 0
    fi
    ko "$unite : ne démarre pas après $cible, l'arrêt peut se faire dans le mauvais ordre (corriger : $correctif)"
    if [[ "$correctif" == "--fix-order" ]]; then ORDRE_A_CORRIGER=1; else ORDRE_AUTRES=$((ORDRE_AUTRES + 1)); fi
    return 0
}

verifier_ordre() {    # 2.15 (--check-order): reads the systemd order of the services, changes nothing; returns 0 when every required link is right
    local nginx_unite="${NGINX_SERVICE%.service}.service" pg_unite="${PG_SERVICE%.service}.service" warm
    warm="odoo-warmup-${SERVICE%.service}.service"
    ORDRE_A_CORRIGER=0; ORDRE_AUTRES=0
    # Stop order wanted: wait unit, then Odoo (erplibre), then PostgreSQL; nginx stops after Odoo; app-log-live stops after nginx.
    ordre_attendu "$NOM_SERVICE_ARRET" "$SERVICE" --fix-order
    ordre_attendu "$NOM_SERVICE_ARRET" "$pg_unite" --fix-order
    ordre_attendu "$NOM_SERVICE_ARRET" "$nginx_unite" --fix-order
    ordre_attendu "$SERVICE" "$nginx_unite" --fix-order
    ordre_attendu "$nginx_unite" "app-log-live.service" "app-log-live.py --install-service"
    ordre_attendu "$warm" "$SERVICE" "odoo-warmup.py --install-service --service $SERVICE" facultatif
    if (( ORDRE_A_CORRIGER + ORDRE_AUTRES == 0 )); then
        ok "ordre de démarrage et d'arrêt correct"
        return 0
    fi
    return 1
}

redemarrer_seulement() {
    local echecs=0
    ETAIT_ACTIF=0
    if [[ "$(sc is-active "$SERVICE" 2>/dev/null || true)" == "active" ]]; then ETAIT_ACTIF=1; fi
    arreter || exit 1
    if (( STOP_ONLY )); then                                  # 2.1 --stop-only: stopped, not started again
        if (( STOP_PG )); then arreter_postgresql || exit 1; fi  # 2.2 --stop-postgresql: PostgreSQL stopped after Odoo
        echo
        if (( DO_DRY_RUN )); then echo "${C_BOLD}Simulation terminée.${C_RESET}"; exit 0; fi
        if (( STOP_PG )); then
            echo "${C_GREEN}✔ ${C_BOLD}arrêt terminé${C_RESET} (Odoo et PostgreSQL restent arrêtés ; relancer avec systemctl start $SERVICE puis $PG_SERVICE)"
        else
            echo "${C_GREEN}✔ ${C_BOLD}arrêt terminé${C_RESET} (Odoo reste arrêté ; relancer avec systemctl start $SERVICE)"
        fi
        resume_durees
        exit 0
    fi
    if (( RESTART_PG )); then redemarrer_postgresql || echecs=$((echecs + 1)); fi
    if demarrer; then
        DEMARRAGE_EPOCH=$(date +%s)
        if (( DO_WARMUP )); then T_PRECH_DEBUT=$SECONDS; prechauffer; (( DO_DRY_RUN )) || T_PRECHAUFFAGE=$((SECONDS - T_PRECH_DEBUT)); fi
        check_after_start || echecs=$((echecs + 1))
    else
        echecs=$((echecs + 1))
    fi
    echo
    if (( DO_DRY_RUN )); then echo "${C_BOLD}Simulation terminée.${C_RESET}"; exit 0; fi
    if (( echecs > 0 )); then ko "redémarrage terminé avec ${echecs} échecs"; resume_durees; exit 1; fi
    if (( RESTART_PG )); then echo "${C_GREEN}✔ ${C_BOLD}redémarrage terminé${C_RESET} (PostgreSQL et Odoo)"; else echo "${C_GREEN}✔ ${C_BOLD}redémarrage terminé${C_RESET}"; fi
    resume_durees
    exit 0
}

# Rollback: stop, previous modules put back in place, new update (the database follows the previous code), restart, check. Question on a terminal
# (Enter = yes), automatic otherwise (cron, systemd); never with --no-rollback (ROLLBACK=no) nor if this program did not replace the code (no archive).
rollback() {
    local rep=""
    if (( DO_DRY_RUN )); then sim "en cas d'erreur : retour arrière des modules (copie d'avant, nouvelle mise à jour, redémarrage)"; return 1; fi
    if (( ! DO_ROLLBACK )); then attn "retour arrière désactivé (--no-rollback / ROLLBACK=non) : copie d'avant disponible : ${MODULES_BACKUP:-aucune}"; return 1; fi
    if (( ! CODE_REPLACED )); then attn "pas de retour arrière : ce programme n'a pas remplacé le code des modules (pas d'archive .zip) ; copie : ${MODULES_BACKUP:-aucune}"; return 1; fi
    if [[ -z "$MODULES_BACKUP" ]]; then attn "pas de retour arrière : aucune copie des modules d'avant (nouveaux modules seulement)"; return 1; fi
    echo
    if [[ -t 0 && -t 1 ]] && (( ! DO_YES )); then        # 2.9: with --yes the default (O, rollback) is kept without asking
        tty_ligne; read -e -r -p "  Retour arrière vers les versions d'avant (copie $(basename "$MODULES_BACKUP")) ? [O/n] " rep || rep=""
        case "${rep,,}" in n|non|no) attn "pas de retour arrière : copie d'avant disponible : $MODULES_BACKUP (tar -xzPf, puis mise à jour)"; return 1 ;; esac
    fi
    ETAPE=0; ETAPES=5; if (( DO_WARMUP )); then ETAPES=6; fi
    echo "${C_BOLD}${C_YELLOW}Retour arrière des modules${C_RESET}"
    arreter || return 1
    etape "Remise en place des modules d'avant"
    restore_modules || { demarrer || true; return 1; }
    JOURNAL="${JOURNAL%.log}-retour-arriere.log"
    DO_INSTALL=0                                    # 2.19: the rollback only updates the modules installed before, it never installs one
    mettre_a_jour || { demarrer || true; ko "la mise à jour avec les modules d'avant a échoué aussi : voir $JOURNAL"; return 1; }
    demarrer || return 1
    DEMARRAGE_EPOCH=$(date +%s)
    if (( DO_WARMUP )); then T_PRECH_DEBUT=$SECONDS; prechauffer; (( DO_DRY_RUN )) || T_PRECHAUFFAGE=$((SECONDS - T_PRECH_DEBUT)); fi
    check_after_start || { ko "erreurs aussi après le retour arrière"; return 1; }
    ok "${C_BOLD}retour arrière réussi${C_RESET} : modules d'avant en service"
    return 0
}

# odoo_shell JOURNAL SCRIPT [VAR=VALUE]... (1.42): runs the Python SCRIPT in "odoo shell" (no HTTP, no worker nor cron), under the account of the service,
# with TIMEOUT; the output goes to JOURNAL; the code of the command is returned. The script travels in a variable of the environment and the inner bash
# gives it as a here-string: run_interruptible runs the command in the background, where bash would give it /dev/null; no temporary file.
odoo_shell() {
    local journal="$1" script="$2" code=0; shift 2
    local -a odoo=("$CMD_ODOO" shell -c "$ODOO_CONF_UTILISEE" -d "$DB" --no-http --workers=0 --max-cron-threads=0 --log-level=warn)
    # shellcheck disable=SC2016  # the apostrophes are intended: bash -c receives the script as is
    local enveloppe='cd "$1" && shift && exec "$@" <<< "$RLQ_UPDATE_LIST_PY"'
    local -a lancer=(timeout --kill-after=30 "$TIMEOUT" env "RLQ_UPDATE_LIST_PY=$script" "$@" bash -c "$enveloppe" _ "${ODOO_DIR:-.}" "${odoo[@]}")
    if [[ -n "$RUN_USER" && "$(id -un)" != "$RUN_USER" ]]; then
        local maison
        maison=$(getent passwd "$RUN_USER" | cut -d: -f6 || true)      # runuser -u garde HOME=/root : data_dir d'Odoo irait au mauvais endroit
        lancer=(timeout --kill-after=30 "$TIMEOUT" runuser -u "$RUN_USER" -- env "HOME=${maison:-/nonexistent}" "RLQ_UPDATE_LIST_PY=$script" "$@"
                bash -c "$enveloppe" _ "${ODOO_DIR:-.}" "${odoo[@]}")
    fi
    trace "${lancer[@]}"
    run_interruptible "${lancer[@]}" > "$journal" 2>&1 < /dev/null || code=$?
    return "$code"
}

# odoo_shell_echec CODE JOURNAL TEXTE: [FAIL] of a run of odoo_shell (timeout or error), with the end of the log.
odoo_shell_echec() {
    if (( $1 == 124 || $1 == 137 )); then ko "$3 ne s'est pas terminée en ${TIMEOUT} s : processus tué (code $1)"; return 0; fi
    ko "$3 a échoué (code $1, voir $2)"
    tail -n 15 "$2" | en_retrait "$C_DIM"
}

# mettre_a_jour_liste (1.41, --update-list; 1.42, --remove-missing): what the button Apps > "Update Apps List" does (ir.module.module.update_list),
# through "odoo shell" under the account of the service, WITHOUT stopping Odoo (a second process, --no-http, no worker, no cron; it only writes the
# table ir_module_module and commits). Then the modules that are NOT installed and whose code is not on the disk (get_module_path: none in the
# addons_path) are listed: their icon answers 404 when the Apps menu is opened (2026-11-22, odoo18: about 45, in state "uninstalled": update_list
# never marks a module that disappeared from the disk, so they stayed in Apps; only 10 others were "uninstallable"). With --remove-missing, after a
# confirmation, these records are removed (ir.module.module and their identifiers base.module_NAME in ir.model.data): an installed module never is
# (Odoo refuses it too), and a module that comes back on the disk is added again by the next update of the list. Exit code: 0 done, 1 failure.
mettre_a_jour_liste() {
    local code=0 journal sortie ajour ajoutes absents n reponse retires
    local script='from odoo.modules.module import get_module_path
r = env["ir.module.module"].update_list()
env.cr.commit()
print("RLQ_UPDATE_LIST\t%s\t%s" % (r[0], r[1]))
absents = env["ir.module.module"].search([("state", "in", ("uninstalled", "uninstallable"))]).filtered(lambda m: not get_module_path(m.name, display_warning=False))
print("RLQ_MISSING\t%s" % " ".join(sorted(absents.mapped("name"))))'
    local retrait='import os
from odoo.modules.module import get_module_path
noms = set(os.environ.get("RLQ_REMOVE", "").split())
cibles = env["ir.module.module"].search([("name", "in", sorted(noms)), ("state", "in", ("uninstalled", "uninstallable"))]).filtered(lambda m: not get_module_path(m.name, display_warning=False))
env["ir.model.data"].search([("model", "=", "ir.module.module"), ("res_id", "in", cibles.ids)]).unlink()
retires = sorted(cibles.mapped("name"))
cibles.unlink()
env.cr.commit()
print("RLQ_REMOVED\t%d\t%s" % (len(retires), " ".join(retires)))'
    etape "Mise à jour de la liste des applications dans la base $DB"
    detail "Odoo n'est pas arrêté : « odoo shell » à part (sans HTTP, sans worker ni cron), qui écrit seulement la table ir_module_module"
    if (( DO_DRY_RUN )); then
        sim "$CMD_ODOO shell -c $ODOO_CONF_UTILISEE -d $DB --no-http (update_list(), commit), compte ${RUN_USER:-$(id -un)}"
        (( REMOVE_MISSING )) && sim "retrait des modules non installés sans code sur le disque (après confirmation)"
        return 0
    fi
    preparer_journal
    journal="${JOURNAL%.log}-update-list.log"
    odoo_shell "$journal" "$script" || code=$?
    sortie=$(grep -E '^RLQ_UPDATE_LIST' "$journal" | tail -n 1 || true)
    if (( code != 0 )) || [[ -z "$sortie" ]]; then odoo_shell_echec "$code" "$journal" "la mise à jour de la liste des applications"; return 1; fi
    IFS=$'\t' read -r _ ajour ajoutes <<< "$sortie"
    ok "liste des applications mise à jour : ${C_BOLD}${ajour}${C_RESET} modules mis à jour, ${C_BOLD}${ajoutes}${C_RESET} ajoutés ${C_DIM}(journal : $journal)${C_RESET}"
    absents=$(grep -E '^RLQ_MISSING' "$journal" | tail -n 1 | cut -f2- || true)
    n=$(wc -w <<< "$absents")
    if (( n == 0 )); then ok "aucun module sans code sur le disque"; return 0; fi
    attn "$n modules non installés sans code sur le disque : leur icône répond 404 dans le menu Applications"
    fold -s -w 110 <<< "$absents" | en_retrait "$C_DIM"
    if (( ! REMOVE_MISSING )); then
        detail "pour les retirer de la base (un module installé ne l'est jamais) : odoo-update-module.sh --remove-missing"
        return 0
    fi
    etape "Retrait de la base des $n modules sans code sur le disque"
    if (( ! DO_YES )); then
        if ! peut_demander; then ko "retrait non fait : confirmation requise (--yes sans terminal)"; return 1; fi
        reponse=$(question_reponse "  Retirer ces $n modules de la base $DB ? [o/N] " "n" 60)
        case "${reponse,,}" in o|oui|y|yes) ;; *) attn "retrait annulé : rien n'a été retiré"; return 0 ;; esac
    fi
    code=0
    odoo_shell "${journal%.log}-remove.log" "$retrait" "RLQ_REMOVE=$absents" || code=$?
    retires=$(grep -E '^RLQ_REMOVED' "${journal%.log}-remove.log" | tail -n 1 || true)
    if (( code != 0 )) || [[ -z "$retires" ]]; then odoo_shell_echec "$code" "${journal%.log}-remove.log" "le retrait des modules"; return 1; fi
    ok "${C_BOLD}$(cut -f2 <<< "$retires")${C_RESET} modules retirés de la base ${C_DIM}(journal : ${journal%.log}-remove.log)${C_RESET} : le menu Applications ne demande plus leur icône"
    return 0
}

# Ctrl+C confirmed during processing: the service is restarted if it was active (the site never stays stopped).
interrupted_cleanup() {
    if (( ${ETAIT_ACTIF:-0} )) && [[ "$(sc is-active "$SERVICE" 2>/dev/null || true)" != "active" ]]; then
        echo "  Interruption : redémarrage du service $SERVICE (il était actif)…" >&2
        sc start "$SERVICE" >/dev/null 2>&1 || true
    fi
}
# shellcheck disable=SC2034  # lue par apps/_i18n.sh (_ctrl_c_arret)
CTRL_C_NETTOYAGE=interrupted_cleanup

# --- Principal ----------------------------------------------------------------------------------------------------------------
BASE_DU_SERVICE=""; ODOO_CONF_UTILISEE=""; DB=""; CMD_ODOO=""; JOURNAL=""; DOSSIER_JOURNAUX=""
declare -a MODULES_TROUVES=()
if (( ! DO_DRY_RUN )) && [[ "$EUID" -ne 0 && -z "${NGINX_TOOLS_TESTS:-}" ]]; then
    echo "ERREUR: root requis (systemctl stop/start, mise à jour sous le compte du service) — ou --dry-run pour simuler." >&2
    exit 1
fi
if (( ! DO_DRY_RUN )); then prendre_verrou; fi
titre="Mise à jour des modules Odoo"
if (( STOP_PG )); then titre="Arrêt d'Odoo et de PostgreSQL (sans démarrage ni mise à jour de modules)"
elif (( STOP_ONLY )); then titre="Arrêt d'Odoo (sans démarrage ni mise à jour de modules)"
elif (( RESTART_PG )); then titre="Redémarrage d'Odoo et de PostgreSQL (sans mise à jour de modules)"
elif (( RESTART_ONLY )); then titre="Redémarrage d'Odoo (sans mise à jour de modules)"
elif (( REMOVE_MISSING )); then titre="Mise à jour de la liste des applications d'Odoo et retrait des modules sans code"
elif (( UPDATE_LIST )); then titre="Mise à jour de la liste des applications d'Odoo"; fi
echo "${C_BOLD}${titre}${C_RESET}  ${C_DIM}$(date "+%Y-%m-%d %H:%M:%S $(zone_locale 2>/dev/null || date +%Z)")${C_RESET}"
(( ! (INSTALL_SERVICE && REMOVE_SERVICE) )) || { echo "ERREUR: --install-service et --uninstall-service sont incompatibles." >&2; exit 1; }
if (( REMOVE_SERVICE )); then echo "${C_BOLD}Suppression du service d'arrêt propre${C_RESET}"; supprimer_service_arret; exit $?; fi     # 2.4
detecter_service
(( ! ((CHECK_ORDER || FIX_ORDER) && (INSTALL_SERVICE || REMOVE_SERVICE)) )) || { echo "ERREUR: --check-order et --fix-order ne se combinent pas avec --install-service ni --uninstall-service." >&2; exit 1; }
if (( CHECK_ORDER || FIX_ORDER )); then                     # 2.15: --check-order (read only) ; --fix-order rewrites the stop order when it is wrong
    echo "${C_BOLD}Ordre de démarrage et d'arrêt des services${C_RESET}"
    rc=0; verifier_ordre || rc=$?
    if (( FIX_ORDER && ORDRE_A_CORRIGER )); then
        echo; echo "${C_BOLD}Correction de l'ordre d'arrêt${C_RESET}"
        installer_service_arret || exit 1
        echo; echo "${C_BOLD}Nouvelle vérification${C_RESET}"
        rc=0; verifier_ordre || rc=$?
    fi
    exit $rc
fi
if (( INSTALL_SERVICE )); then titre="Installation du service d'arrêt propre"; echo "${C_BOLD}${titre}${C_RESET}"; installer_service_arret || exit 1; echo; echo "${C_BOLD}Vérification de l'ordre des services${C_RESET}"; verifier_ordre || attn "ordre incorrect : voir ci-dessus (--check-order ; --fix-order pour corriger ce programme)"; exit 0; fi     # 2.3, 2.15: the order check after the install is advisory
trouver_conf
if declare -F odoo_conf_charger >/dev/null; then odoo_conf_charger "$ODOO_CONF_UTILISEE" 2>/dev/null || true; fi
trouver_base
if (( UPDATE_LIST )); then                                       # 1.41: --update-list: no archive, no module, Odoo not stopped
    commande_odoo
    champ "Service :" "${C_BOLD}$SERVICE${C_RESET}$( (( SERVICE_DETECTE )) && printf ' (détecté)' )"
    champ "Base :" "${C_BOLD}${C_YELLOW}$DB${C_RESET}"
    champ "Compte :" "${C_DIM}${RUN_USER:-$(id -un)}${C_RESET}"
    champ "Config Odoo :" "${C_DIM}$ODOO_CONF_UTILISEE${C_RESET}"
    if (( DO_DRY_RUN )); then echo "  ${C_YELLOW}Mode simulation : rien n'est arrêté, écrit ni démarré.${C_RESET}"; fi
    ETAPES=1; (( REMOVE_MISSING )) && ETAPES=2
    if (( REMOVE_MISSING && DO_BACKUP )); then ETAPES=3; sauvegarder || exit 1; fi      # 1.42: --backup: the database is backed up before the removal
    mettre_a_jour_liste; exit $?
fi
if (( ! RESTART_ONLY )); then                                   # 1.34: --restart-only: no archive, no module, no update command
    trouver_zip
    trouver_destination
    trouver_modules
    commande_odoo
fi
echo
champ "Service :" "${C_BOLD}$SERVICE${C_RESET}$( (( SERVICE_DETECTE )) && printf ' (détecté)' )"
champ "Base :" "${C_BOLD}${C_YELLOW}$DB${C_RESET}"
if (( STOP_ONLY )); then champ "Modules :" "${C_DIM}aucun (arrêt seulement)${C_RESET}"; elif (( RESTART_ONLY )); then champ "Modules :" "${C_DIM}aucun (redémarrage seulement)${C_RESET}"; else champ "Modules :" "${C_CYAN}${MODULES_TROUVES[*]-}${C_RESET}"; fi
if (( ${#MODULES_SERVEUR[@]} > 0 )); then champ "Server-wide :" "${C_CYAN}${MODULES_SERVEUR[*]}${C_RESET} ${C_DIM}(jamais installés dans la base : code remplacé, pris au redémarrage)${C_RESET}"; fi
if (( STOP_PG )); then champ "PostgreSQL :" "${C_BOLD}$PG_SERVICE${C_RESET} ${C_DIM}(arrêté à la fin, sans redémarrage)${C_RESET}"; fi
if (( RESTART_PG )); then champ "PostgreSQL :" "${C_BOLD}$PG_SERVICE${C_RESET} ${C_DIM}(redémarré entre l'arrêt et le démarrage d'Odoo)${C_RESET}"; fi
for f in "${ZIP_FICHIERS[@]}"; do champ "Archive :" "${C_BOLD}$f${C_RESET} ${C_DIM}→ $DESTINATION${C_RESET}"
    for i in "${!ZIP_MODULES[@]}"; do [[ "${ZIP_SOURCES[$i]}" == "$f" ]] || continue
        champ "  ${ZIP_MODULES[$i]}" "version ${C_BOLD}${C_CYAN}${ZIP_VERSIONS[$i]}${C_RESET} ${C_DIM}(manifeste de l'archive)${C_RESET}"; done
done
champ "Compte :" "${C_DIM}${RUN_USER:-$(id -un)}${C_RESET}"
champ "Dossier :" "${C_DIM}${ODOO_DIR:-?}${C_RESET}"
champ "Config Odoo :" "${C_DIM}$ODOO_CONF_UTILISEE${C_RESET}"
if (( DO_DRY_RUN )); then echo "  ${C_YELLOW}Mode simulation : rien n'est arrêté, écrit ni démarré.${C_RESET}"; fi
ETAPES=5; if (( DO_WARMUP )); then ETAPES=6; fi; if (( DO_BACKUP )); then ETAPES=$((ETAPES + 1)); fi
if (( ${#ZIP_FICHIERS[@]} > 0 )); then ETAPES=$((ETAPES + ${#ZIP_FICHIERS[@]})); fi      # 1.38: one step per archive (decompresser runs one etape per archive)
ETAPES=$((ETAPES + 1))
if (( RESTART_ONLY )); then                                    # 1.34: quiet site, stop, (PostgreSQL), start, (warm-up), check of the journal
    ETAPES=4; if (( RESTART_PG )); then ETAPES=5; fi; if (( DO_WARMUP )); then ETAPES=$((ETAPES + 1)); fi; if (( DO_BACKUP )); then ETAPES=$((ETAPES + 1)); fi
    if (( STOP_ONLY )); then ETAPES=2; fi                     # 2.1: quiet site, stop
    if (( STOP_PG )); then ETAPES=3; fi                       # 2.2: PostgreSQL stop
fi

if (( CHECK_ACTIVITY )); then rapport_activite; exit $?; fi
proposer_anciennes_archives                                   # 2.28: older versions of the modules (.zip): question, deletion after the success
demander_parametres_demarrage                                 # 1.17: questions at the start (threshold, window, wait), defaults after 10 s
echecs=0
find_module_dirs
if (( DO_BACKUP )); then sauvegarder || exit 1; fi
wait_for_quiet_site                                           # 1.11: Odoo stops when the site is quiet (at most WAIT_SEC seconds, or the delays by profile)
if (( RESTART_ONLY )); then redemarrer_seulement; fi          # 1.34: never returns
backup_modules || exit 1                                      # 1.11: copy of the previous modules: base of the rollback
VERS_AVANT=$(versions_lire)                                   # versions before the update (read-only)
ZIP_ECHEC=0; ETAIT_ACTIF=0
if [[ "$(sc is-active "$SERVICE" 2>/dev/null || true)" == "active" ]]; then ETAIT_ACTIF=1; fi
arreter || exit 1
verifier_odoo_a_la_main
if (( ${#ZIP_FICHIERS[@]} > 0 )); then
    CODE_REPLACED=1                                          # even an interrupted extraction may have replaced files
    decompresser || { echecs=$((echecs + 1)); ZIP_ECHEC=1; }
fi
preparer_journal
if (( ZIP_ECHEC )); then
    ko "mise à jour des modules annulée : l'archive n'a pas été décompressée"
    if [[ -n "$MODULES_BACKUP" ]]; then restore_modules || true; fi           # half-replaced files: put back as before (the database did not change)
    if (( ETAIT_ACTIF )); then sc start "$SERVICE" >/dev/null 2>&1 || true; fi
    if (( ${#ZIP_A_EFFACER[@]} > 0 )); then detail "archives plus anciennes conservées : la mise à jour a échoué"; fi
    exit 1
fi
T_MAJ_DEBUT=$SECONDS
mettre_a_jour || echecs=$((echecs + 1))
if (( INSTALL_ECHOUE )); then echecs=$((echecs + 1)); fi                   # 2.19: counted, but never a reason for a rollback (see below)
(( DO_DRY_RUN )) || T_MAJ=$((SECONDS - T_MAJ_DEBUT))
if (( DO_DRY_RUN )); then sim "versions des modules installés avant / après la mise à jour (PostgreSQL, lecture seule)"; else afficher_versions; fi
(( DO_DRY_RUN )) || purger_journaux
if demarrer; then
    DEMARRAGE_EPOCH=$(date +%s)
    if (( DO_WARMUP )); then T_PRECH_DEBUT=$SECONDS; prechauffer; (( DO_DRY_RUN )) || T_PRECHAUFFAGE=$((SECONDS - T_PRECH_DEBUT)); fi
    check_after_start || echecs=$((echecs + 1))
else
    echecs=$((echecs + 1))
fi
if (( echecs > 0 )); then
    echo
    ko "mise à jour terminée avec ${echecs} échecs"
    if (( ${#ZIP_A_EFFACER[@]} > 0 )); then detail "archives plus anciennes conservées : la mise à jour a échoué"; fi
    resume_durees
    if (( INSTALL_ECHOUE && echecs == 1 )); then                            # 2.19: only the installation failed: the updates are fine
        attn "seule l'installation de nouveaux modules a échoué (journal : ${JOURNAL%.log}-installation.log) : pas de retour arrière, les modules mis à jour sont en service"
        exit 1
    fi
    if rollback; then
        echo
        ko "mise à jour ANNULÉE : les modules d'avant sont en service (journal de l'échec : $JOURNAL)"
    fi
    exit 1
fi
if (( DO_DRY_RUN )); then rollback || true; fi
echo
supprimer_anciennes_archives
if (( DO_DRY_RUN )); then echo "${C_BOLD}Simulation terminée.${C_RESET}"; else echo "${C_GREEN}✔ ${C_BOLD}mise à jour terminée${C_RESET} : ${C_CYAN}${MODULES_TROUVES[*]-}${MODULES_SERVEUR[*]+ ${MODULES_SERVEUR[*]}}${C_RESET}"; resume_durees; fi
