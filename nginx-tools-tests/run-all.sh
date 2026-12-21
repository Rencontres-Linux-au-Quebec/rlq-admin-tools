#!/usr/bin/env bash
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# Ce fichier fait partie de la configuration nginx de Rencontres Linux Quebec. Logiciel libre : vous pouvez le
# redistribuer et/ou le modifier selon les termes de la GNU Affero General Public License publiee par la Free
# Software Foundation, soit la version 3 de la licence, soit (a votre choix) toute version ulterieure.
# Texte complet : https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
#
# run-all.sh - single launcher of the validation, to run BEFORE each deployment. One command, one verdict:
#   0) presence des programmes et du dossier apps/ (installation incomplete signalee, avec la commande a lancer) ;
#   1) syntaxe de tous les programmes (bash -n, python3 -m py_compile) ;
#   2) ShellCheck sur tous les scripts Bash (0 signalement attendu : les exceptions voulues sont documentees par des
#      directives dans le code) ;
#   3) ruff sur le Python, s'il est installe (equivalent de ShellCheck pour Python) ;
#   4) the test suite (unittest, included in Python), ONCE PER AVAILABLE AWK (mawk, gawk, BusyBox) - gawk and
#      mawk do not interpret awk programs the same way ("awk -v" bug of nginx-log-audit.sh 1.24, invisible
#      sous mawk) ;
#   5) configuration deployee (/etc/nginx, /etc/fail2ban) comparee a la version testee (nginx-tools-tests/nginx-odoo/), pour
#      information : les differences sont signalees sans entrer dans le verdict (serveurs Odoo seulement) ;
#   6) controles du serveur REEL, en lecture seule, propres a son environnement (BigBlueButton : apps/_bbb.py ; Odoo :
#      app-health-check.py --target local), pour information : ils n'entrent pas dans le verdict.
# L'ENVIRONNEMENT (Odoo ou BigBlueButton) est detecte au depart (apps/_profile.py, ou --app NOM) : chaque module de test porte
# a label ENVIRONNEMENT = "commun" | "odoo" | "bbb" and only the common modules and those of THIS environment
# tournent. Serveur non reconnu (poste de developpement) ou --all-environments : tous les modules.
# Outils cherches dans le PATH, puis dans nginx-tools-tests/tools/ (executables statiques deposes la, ex. shellcheck, gawk, ruff).
# Ce qui n'a PAS pu etre verifie (outil absent, tests exigeant root ou un terminal) est dit explicitement dans le verdict.
# A la fin, STATISTIQUES (stats_runner.py) : duree totale et par passe, CPU, memoire, disque, programmes lances, et par programme le nombre de tests
# unitaires, fonctionnels, interactifs et de conformite (nature MESUREE pendant chaque test), desactives et en echec, et les tests les plus lents.
#
#
# Usage : nginx-tools-tests/run-all.sh [-v|--verbose] [--version] [--changelog]
#   Code de sortie : 0 = tout ce qui a ete execute a reussi ; 1 = au moins un echec.

set -euo pipefail

# shellcheck disable=SC2154  # "ec" is set INSIDE the trap text (ec=$?), at run time (false positive).
trap 'ec=$?; echo "*** ARRÊT INATTENDU DE run-all.sh (code $ec) À LA LIGNE $LINENO : $BASH_COMMAND" >&2' ERR
# Ctrl+C: apps/_i18n.sh asks for confirmation ("Interrompre le programme ? [o/N]"); if yes, run_all_nettoyer stops the test pass (its own process group) before exiting.
JOB_PIDS=()                                      # 1.217: every pass running (several at the same time)
# shellcheck disable=SC2317,SC2329  # called indirectly: CTRL_C_NETTOYAGE (apps/_i18n.sh) and the TERM trap
run_all_nettoyer() {
    local p
    for p in ${JOB_PIDS[@]+"${JOB_PIDS[@]}"}; do kill -TERM -- "-$p" 2>/dev/null || true; done
    echo >&2; echo "Interrompu (Ctrl+C) : arrêt de run-all.sh." >&2
}
# shellcheck disable=SC2034  # lue par apps/_i18n.sh
CTRL_C_NETTOYAGE=run_all_nettoyer
trap 'run_all_nettoyer; exit 143' TERM

readonly SCRIPT_VERSION="1.225.20261221.004028"
RUN_ALL_DEBUT=$(date +%s)
TESTS_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"; readonly TESTS_DIR
PROG_DIR="${TEST_SCRIPTS_DIR:-$(dirname "$TESTS_DIR")}"; readonly PROG_DIR
# Journal : section de ce programme dans CHANGELOG.md (a la racine du depot).
CHANGELOG_FILE="$TESTS_DIR/../CHANGELOG.md"
readonly CHANGELOG_FILE

# Section of this program in CHANGELOG.md (from its "## <file name>" heading to the next "## " heading).
changelog_section() {
    awk -v cle="${BASH_SOURCE[0]##*/}" '/^## /{dans=($0 == "## " cle); if (dans) print; next} dans' "$CHANGELOG_FILE"
}
VERBOSE=0; APP_FORCE=""; TOUS_ENVIRONNEMENTS=0; LISTE_SEULE=0; INSTALLER_MANQUANTS=0; JOBS=""; ISOLER=1; RAPIDE=0

# Display language (en or fr): --lang, RUN_ALL_LANG, LANGUAGE of the configuration file, LC_ALL / LANG - apps/_i18n.sh translates the output (nothing changes in French).
if [[ -r "$PROG_DIR/apps/_i18n.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped with the programs
    . "$PROG_DIR/apps/_i18n.sh"
    i18n_relancer run-all RUN_ALL_LANG "$0" "$@"
    # The programs launched by the suite (and whose output is parsed) stay in French: only the output of run-all.sh is translated.
    [[ -n "${NGINX_TOOLS_I18N:-}" ]] && export NGINX_TOOLS_LANG=fr
    # Configuration file (/etc/default/run-all.conf THEN ~/.run-all.conf; -c/--config FILE: this file ONLY): default values of the options.
    # shellcheck disable=SC2034  # lue par apps/_i18n.sh (config_creer_defaut)
    CFG_DOSSIER_DOC="$TESTS_DIR/doc"; config_lire run-all "$@"        # first start: creates the configuration file (template: doc/run-all.conf.example)
    export NGINX_TOOLS_CONFIG_CREER=0                                  # the tested programs themselves never create a file in the real /etc/default
    config_defaut TOUS_ENVIRONNEMENTS ALL_ENVIRONMENTS --all-environments booleen
    config_defaut APP_FORCE APP --app texte
    config_defaut INSTALLER_MANQUANTS INSTALL_MISSING --install-missing booleen
    config_defaut ISOLER ISOLATION --no-isolation booleen              # 1.216: each pass in sandbox.sh
    config_defaut RAPIDE QUICK --quick booleen                         # 1.217: mawk pass only
    config_defaut JOBS JOBS --jobs nombre
    config_defaut VERBOSE VERBOSE --verbose booleen
fi

# --report-err: error report to copy and paste at the end of the run (program, version, server, failures...) - apps/_rapport.sh
if [[ -r "$PROG_DIR/apps/_rapport.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$PROG_DIR/apps/_rapport.sh"
    rapport_si_demande "$TESTS_DIR/run-all.sh" "$SCRIPT_VERSION" "$PROG_DIR" "$@"
fi
# First line of EVERY run, even with --help: the name and version of the program (--version displays it itself).
case " $* " in *" --version "*) ;; *) echo "run-all.sh v$SCRIPT_VERSION" ;; esac
if declare -F config_afficher >/dev/null; then
    case " $* " in *" --version "*|*" --changelog "*) ;; *) config_afficher ;; esac
fi

while [[ $# -gt 0 ]]; do
    case "$1" in
        -v|--verbose) VERBOSE=1; shift ;;
        --all-environments) TOUS_ENVIRONNEMENTS=1; shift ;;
        --app) APP_FORCE="${2:-}"; [[ -n "$APP_FORCE" ]] || { echo "--app attend un nom (odoo, bbb…)" >&2; exit 1; }; shift 2 ;;
        -c|--config) shift 2 ;;                # lus avant (apps/_i18n.sh : config_lire)
        --config=*|--lang=*) shift ;;
        --lang) shift 2 ;;
        --install-missing) INSTALLER_MANQUANTS=1; shift ;;
        --jobs) JOBS="${2:-}"; [[ "$JOBS" =~ ^[0-9]+$ ]] || { echo "--jobs attend un nombre (0 = automatique)" >&2; exit 1; }; shift 2 ;;
        --jobs=*) JOBS="${1#--jobs=}"; [[ "$JOBS" =~ ^[0-9]+$ ]] || { echo "--jobs attend un nombre (0 = automatique)" >&2; exit 1; }; shift ;;
        --list) LISTE_SEULE=1; shift ;;
        --quick) RAPIDE=1; shift ;;
        --no-isolation) ISOLER=0; shift ;;
        --version) echo "run-all.sh version $SCRIPT_VERSION"; exit 0 ;;
        --changelog)
            if [[ ! -r "$CHANGELOG_FILE" ]]; then echo "Changelog introuvable : $CHANGELOG_FILE" >&2; exit 1; fi
            if [[ -t 1 ]]; then
                changelog_section | sed -E $'s/([0-9]+\\.[0-9]+\\.[0-9]{8}\\.[0-9]{6})/\\x1b[1;36m\\1\\x1b[0m/' || true  # lecteur ferme plus tot : SIGPIPE attendu
            else
                changelog_section || true  # lecteur ferme plus tot (| head) : SIGPIPE attendu, pas une erreur
            fi
            exit 0 ;;
        -h|--help)
            cat <<'AIDE'
Usage : nginx-tools-tests/run-all.sh [OPTION]...
Suite de validation : présence des programmes, syntaxe, ShellCheck, ruff, tests (un passage par awk), configuration.

Options (par ordre alphabétique) :
  --all-environments           exécuter les tests de TOUS les environnements (Odoo et BigBlueButton), quel que soit le serveur
  --app NAME                   environnement à tester : odoo, bbb… (profil apps/NAME.conf ; défaut : détecté sur ce serveur)
  --changelog                  affiche le journal des modifications
  -c, --config FILE            fichier de configuration à lire SEUL (défaut : /etc/default/run-all.conf puis ~/.run-all.conf)
  -h, --help                   affiche cette aide et quitte
  --install-missing            installer les logiciels de validation absents (ShellCheck par apt-get, ruff par apt-get ou pip) ; il faut être root
  --jobs N                     nombre de tests exécutés en même temps (défaut 0 = automatique : nombre de processeurs, au plus 8 ;
                               1 = un seul processus par lot, sans parallélisme)
  --lang LANG                  langue d'affichage : en ou fr (défaut : selon LC_ALL / LC_MESSAGES / LANG)
  --list                       affiche l'environnement détecté et les modules de test retenus, sans rien exécuter
  --no-isolation               tests SANS bac à sable (par défaut, en root : sandbox.sh, système en lecture seule, données
                               du serveur cachées, processus et réseau privés)
  --quick                      passe mawk seulement : sans les passes gawk et BusyBox (vérification courante avant un
                               commit ; validation complète avant un déploiement : sans --quick)
  --report-err                 afficher à la fin un rapport d'erreurs à copier-coller (programme, version, serveur,
                               échecs, avertissements) ; désactive couleurs et questions interactives
  -v, --verbose                détail de chaque vérification
  --version                    affiche la version et quitte
AIDE
            exit 0
            ;;
        --report-err) shift ;;                 # handled before (apps/_rapport.sh); accepted here with --help, --version...
        *) echo "Argument inconnu : $1" >&2; exit 1 ;;
    esac
done

if [[ -t 1 ]]; then
    C_RED=$'\x1b[1;31m'; C_YELLOW=$'\x1b[1;33m'; C_GREEN=$'\x1b[1;32m'; C_CYAN=$'\x1b[1;36m'; C_RESET=$'\x1b[0m'
else
    C_RED=""; C_YELLOW=""; C_GREEN=""; C_CYAN=""; C_RESET=""
fi
[[ -d "$TESTS_DIR/tools" ]] && export PATH="$TESTS_DIR/tools:$PATH"

# --install-missing: ShellCheck and ruff missing are installed (apt-get, otherwise pip for ruff); without this option, steps 2 and 3 are only skipped.
installer_manquants() {
    local cmd="$1" paquet="$2" pip_paquet="${3:-}"
    command -v "$cmd" >/dev/null 2>&1 && return 0
    if (( EUID != 0 )); then echo "  $cmd absent : --install-missing demande les droits root (sudo)." >&2; return 0; fi
    if command -v apt-get >/dev/null 2>&1 && DEBIAN_FRONTEND=noninteractive apt-get install -y "$paquet" >/dev/null 2>&1 && command -v "$cmd" >/dev/null 2>&1; then
        echo "  $cmd installé (paquet $paquet)."
    elif [[ -n "$pip_paquet" ]] && command -v pip3 >/dev/null 2>&1 && pip3 install --break-system-packages "$pip_paquet" >/dev/null 2>&1; then
        echo "  $cmd installé (pip $pip_paquet)."
    else
        echo "  Installation de $cmd en échec : apt-get install $paquet${pip_paquet:+ (ou pip3 install $pip_paquet)} et lire l'erreur." >&2
    fi
    return 0
}
if (( INSTALLER_MANQUANTS )); then
    installer_manquants shellcheck shellcheck
    installer_manquants ruff ruff ruff
fi

ECHECS=0
NON_VERIFIE=()
ok()   { echo "  ${C_GREEN}[OK]${C_RESET}    $1"; }
ko()   { echo "  ${C_RED}[ÉCHEC]${C_RESET} $1"; ECHECS=$((ECHECS + 1)); }
skip() { echo "  ${C_YELLOW}[IGNORÉ]${C_RESET} $1"; NON_VERIFIE+=("$1"); }
titre() { echo; echo "${C_CYAN}=== $1 ===${C_RESET}"; }
detail() { if [[ "$VERBOSE" == "1" ]]; then sed 's/^/      /'; else cat >/dev/null; fi; }

cd "$PROG_DIR"

# --- Environnement de CE serveur : Odoo ou BigBlueButton (profil apps/<nom>.conf, detecte ou force par --app) -------------
# ENV_APP vide = serveur non reconnu (poste de developpement, aucune ou plusieurs applications) : tous les modules tournent.
ENV_APP=""; ENV_LABEL=""; ENV_ORIGINE=""
if [[ -n "$APP_FORCE" ]]; then
    ENV_APP="$APP_FORCE"; ENV_LABEL="$APP_FORCE"; ENV_ORIGINE="forcé (--app)"
    if [[ ! -f "$PROG_DIR/apps/$APP_FORCE.conf" ]]; then
        profils=()
        for f in "$PROG_DIR"/apps/*.conf; do [[ -f "$f" ]] && profils+=("$(basename "$f" .conf)"); done
        echo "ERREUR : profil d'application inconnu : $APP_FORCE (profils : ${profils[*]:-aucun})" >&2
        exit 1
    fi
    ENV_LABEL=$(sed -n 's/^APP_LABEL="\(.*\)"/\1/p' "$PROG_DIR/apps/$APP_FORCE.conf" | head -1)
elif [[ -r "$PROG_DIR/apps/_profile.py" ]] && command -v python3 >/dev/null 2>&1; then
    detecte=$(cd "$PROG_DIR/apps" && python3 -c "import _profile; p = _profile.charger_profil_app('.', None); print(p['APP_NAME'] + '|' + p['APP_LABEL'])" 2>/dev/null) || detecte=""
    if [[ -n "$detecte" ]]; then ENV_APP=${detecte%%|*}; ENV_LABEL=${detecte#*|}; ENV_ORIGINE="détecté automatiquement"; fi
fi
if (( TOUS_ENVIRONNEMENTS )); then ENV_ORIGINE="${ENV_ORIGINE:+$ENV_ORIGINE ; }tous les environnements demandés (--all-environments)"; fi

# Software the TESTS need (rule of 2026-12-09, apps/_requis.sh, as for the programs): checked at startup, installed after one
# question (root, terminal); without a terminal or without root, one line with the command, at most once a day. The tests
# then run with what is installed: a test never skips a package that run-all.sh can install itself.
# 1.213: the same single question also covers the software of the programs that step 6 runs on THIS server (Odoo:
# app-health-check.py, which runs nginx-hardening.sh --check, which runs nginx-link-page.sh --check). Their entries are read in
# their own requirement call, so the list follows the programs. Step 6 then runs them with NGINX_TOOLS_INSTALL=no: no question
# in the middle of its output (qrencode was asked there, at the end of the run).
requis_des_programmes() {     # requis_des_programmes FILE...: the "COMMAND:PACKAGE:reason" entries of the requirement call of each program
    local p
    for p in "$@"; do
        [[ -r "$PROG_DIR/$p" ]] || continue
        grep -E 'requis_verifier "|"--program"' "$PROG_DIR/$p" | grep -oE '"[A-Za-z0-9._+-]+:[a-z0-9.+-]+:[^"]*"' | tr -d '"'
    done | sort -u -t: -k1,1
}
PROGRAMMES_ETAPE6=()
case "$ENV_APP" in
    odoo) PROGRAMMES_ETAPE6=(app-health-check.py nginx-hardening.sh nginx-link-page.sh) ;;
esac
REQUIS_ETAPE6=()
if (( ${#PROGRAMMES_ETAPE6[@]} > 0 )); then mapfile -t REQUIS_ETAPE6 < <(requis_des_programmes "${PROGRAMMES_ETAPE6[@]}"); fi
if [[ -r "$PROG_DIR/apps/_requis.sh" ]] && (( ! LISTE_SEULE )); then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$PROG_DIR/apps/_requis.sh"
    requis_verifier "run-all.sh" \
        "mawk:mawk:tests awk (mawk)|awk tests (mawk)" \
        "gawk:gawk:tests awk (gawk)|awk tests (gawk)" \
        "busybox:busybox:tests awk (BusyBox)|awk tests (BusyBox)" \
        "age:age:tests de odoo-backup (chiffrement)|odoo-backup tests (encryption)" \
        "age-keygen:age:tests de odoo-backup (clés)|odoo-backup tests (keys)" \
        "rsync:rsync:tests de odoo-backup (copie distante)|odoo-backup tests (remote copy)" \
        ${REQUIS_ETAPE6[@]+"${REQUIS_ETAPE6[@]}"}
fi

# Test modules: the ENVIRONNEMENT = "..." label of each one (commun, odoo, bbb) decides whether it runs on this server.
MODULES=(); MODULES_ECARTES=(); ECARTES_ENV=""
for f in "$TESTS_DIR"/test_*.py; do
    m=$(basename "$f" .py)
    etiquette=$(sed -n 's/^ENVIRONNEMENT = "\([a-z0-9_-]*\)".*/\1/p' "$f" | head -1)
    etiquette=${etiquette:-commun}
    if [[ "$etiquette" == "commun" || -z "$ENV_APP" || "$etiquette" == "$ENV_APP" ]] || (( TOUS_ENVIRONNEMENTS )); then
        MODULES+=("$m")
    else
        MODULES_ECARTES+=("$m"); ECARTES_ENV="$etiquette"
    fi
done
if (( LISTE_SEULE )); then
    echo "Environnement : ${ENV_LABEL:-non reconnu (tous les modules sont retenus)}${ENV_APP:+ ($ENV_APP)}${ENV_ORIGINE:+ — $ENV_ORIGINE}"
    echo "Modules retenus (${#MODULES[@]}) : ${MODULES[*]}"
    echo "Modules écartés (${#MODULES_ECARTES[@]}) : ${MODULES_ECARTES[*]:-aucun}"
    exit 0
fi
mapfile -t BASH_PROGS < <(ls ./*.sh ./apps/*.sh 2>/dev/null; echo "$TESTS_DIR/run-all.sh")
mapfile -t PY_PROGS < <(ls ./*.py ./apps/*.py 2>/dev/null)
echo "Programmes : $PROG_DIR"
echo "Environnement : ${ENV_LABEL:-non reconnu}${ENV_APP:+ ($ENV_APP)}${ENV_ORIGINE:+ — $ENV_ORIGINE}"
if (( ${#MODULES_ECARTES[@]} > 0 )); then
    echo "  Tests propres à un autre environnement (${ECARTES_ENV}) non exécutés ici : ${MODULES_ECARTES[*]} — --all-environments pour tout exécuter"
fi

titre "0) Programmes présents dans $PROG_DIR"
# Installation incomplete (programmes absents) : le dire clairement ici, plutot que des sections vides et des dizaines
# de tests desactives un par un. Cas typique : nginx-tools.zip extrait (dossier nginx-tools/) sans l'etape de copie.
MANQUANTS=0
for attendu in nginx-hardening.sh nginx-log-audit.sh sync-crowdsec-blocklist.sh odoo-backup.sh odoo-update-module.sh app-health-check.py app-log-check.py \
               web-monitor.py zip-versions.py sqli-investigate.py app-log-live.py odoo-mail-retry.py odoo-chat-post.py odoo-warmup.py host-perf-audit.py apps/_profile.sh apps/_profile.py apps/_rapport.sh apps/_rapport.py apps/_bbb.py \
               apps/_reseau.py apps/_odoo_db.py apps/_listes.py apps/_listes.sh apps/_cache_ip.py apps/_courriel.py apps/_email_check.py apps/_odoo_users.py apps/_sysperf.py apps/_i18n.py apps/_i18n.sh apps/_valeurs.sh apps/_requis.py apps/_requis.sh apps/_config.py apps/_traduire.py apps/config-entete.txt apps/odoo.conf apps/bbb.conf; do
    if [[ -f "$attendu" ]]; then
        [[ "$VERBOSE" == "1" ]] && ok "$attendu"
    else
        ko "$attendu absent"; MANQUANTS=$((MANQUANTS + 1))
    fi
done
if (( MANQUANTS == 0 )); then
    ok "tous les programmes et le dossier apps/ sont présents"
else
    if [[ -f nginx-tools/nginx-log-audit.sh ]]; then
        echo "      ${C_YELLOW}L'archive a été extraite dans $PROG_DIR/nginx-tools/ sans être copiée à sa place :${C_RESET}"
        echo "      cd $PROG_DIR && cp -r nginx-tools/* . && rm -rf nginx-tools"
    else
        echo "      ${C_YELLOW}Déployer l'archive : cd $PROG_DIR && unzip -o nginx-tools.<version>.zip && cp -r nginx-tools/* . && rm -rf nginx-tools${C_RESET}"
    fi
fi
# Old copy of THIS suite in tests/ (before 1.56: name shared with the tests of other programs, which
# overwrote each other): reported with the list of our files found there, never deleted here - the folder
# may contain the tests of other programs, sometimes under the same names (README.md, helpers.py...).
if [[ "$(basename "$TESTS_DIR")" != "tests" && -f tests/test_web_monitor.py && -f tests/run-all.sh ]]; then
    ancienne=$(sed -n 's/^readonly SCRIPT_VERSION="\(.*\)"/\1/p' tests/run-all.sh | head -1)
    communs=()
    for f in "$TESTS_DIR"/*; do
        if [[ "$(basename "$f")" != __pycache__ && -e "tests/$(basename "$f")" ]]; then communs+=("$(basename "$f")"); fi
    done
    echo "  ${C_YELLOW}[ATTN]${C_RESET}  ancienne copie de cette suite dans $PROG_DIR/tests/ (run-all.sh ${ancienne:-?}) : la suite est"
    echo "          maintenant dans $(basename "$TESTS_DIR")/ — à retirer de tests/ (${#communs[@]} noms en commun : ${communs[*]:0:8}…)"
fi

# RESIDUAL files of old versions: an archive extracted over an old folder removes nothing from it. These files (personal address lists,
# generated on each server) are no longer shipped; their presence makes tests fail (test_locks, test_multi_app, test_listes)
# for a reason that is not a defect of the code. Reported with the exact command, never deleted here.
RESIDUELS=()
for f in "$PROG_DIR/apps/team-ips.list" "$TESTS_DIR/nginx-odoo/snippets/team-ips-geo.conf" "$TESTS_DIR/nginx-odoo/snippets/team-ips-allow.conf" \
         "$PROG_DIR/nginx-odoo/snippets/team-ips-geo.conf" "$PROG_DIR/nginx-odoo/snippets/team-ips-allow.conf"; do
    [[ -f "$f" ]] && RESIDUELS+=("$f")
done
# 1.182: old catalogue lang/PROGRAM.en.po of a program that moved to English code (its lang/PROGRAM.fr.po declares Source-Language en): cp -r does not
# erase it, and it skews the translations (French text in the English display) and test_i18n.
# General rule: a catalogue in the program's SOURCE language (declared by the Source-Language header of its French catalogue) is residual.
for f in "$PROG_DIR"/lang/*.po; do
    lg=${f%.po}; lg=${lg##*.}; base=${f%."$lg".po}
    [[ -f "$f" && "$lg" != fr && -f "$base.fr.po" ]] && grep -q "^\"Source-Language: $lg" "$base.fr.po" && RESIDUELS+=("$f")
done
# 1.186: the test suite NEVER modifies the programs' folder (it only proposed, but that was outside its folder): residual files
# are reported, with the command to remove them, and the tests continue (old lang/PROG.en.po are no longer read: apps/_i18n.py 1.15).
if (( ${#RESIDUELS[@]} > 0 )); then
    echo "  ${C_YELLOW}[ATTN]${C_RESET}  fichiers résiduels d'une ancienne version (plus livrés, lus par aucun programme) :"
    printf '          %s\n' "${RESIDUELS[@]}"
    echo "          Ils peuvent être retirés sans risque : rm -f ${RESIDUELS[*]}"
    echo "          (un lang/PROG.en.po date de l'époque où PROG était écrit en français ; PROG est écrit en anglais et lit lang/PROG.fr.po ; aucun autre programme ne le lit)"
fi

# 1.206 (computed before step 1 since 1.207: ShellCheck and the reruns of failed tests also use it): the tests mostly WAIT (pauses, delays, pseudo-terminals: 3000 s of CPU for 5400 s of tests): several chunks of tests run at the
# same time (stats_runner.py --jobs). 0 or empty = automatic: number of processors, at most 8.
if [[ -z "$JOBS" || "$JOBS" == "0" ]]; then
    JOBS=$(nproc 2>/dev/null || echo 2); [[ "$JOBS" =~ ^[0-9]+$ ]] || JOBS=2
    (( JOBS > 8 )) && JOBS=8
    (( JOBS < 1 )) && JOBS=1
fi
# 1.207: at most JOBS background jobs at the same time (ShellCheck, reruns of failed tests); "wait -n" frees one place.
# 1.217: the passes running in the background (JOB_PIDS) are neither counted nor waited for here: "wait -n" on all the jobs could
# take the exit code of a pass, which passe_bilan then never sees.
attendre_place() {
    local -a autres=()
    local p
    while :; do
        autres=()
        for p in $(jobs -rp); do
            case " ${JOB_PIDS[*]-} " in *" $p "*) ;; *) autres+=("$p") ;; esac
        done
        (( ${#autres[@]} >= JOBS )) || break
        wait -n "${autres[@]}" 2>/dev/null || true
    done
}

titre "1) Syntaxe"
for f in "${BASH_PROGS[@]}"; do
    if out=$(bash -n "$f" 2>&1); then ok "bash -n $(basename "$f")"; else ko "bash -n $(basename "$f") : $out"; fi
done
for f in "${PY_PROGS[@]}"; do
    if out=$(python3 -m py_compile "$f" 2>&1); then ok "py_compile $(basename "$f")"; else ko "py_compile $(basename "$f") : $out"; fi
done

titre "2) ShellCheck"
if command -v shellcheck >/dev/null 2>&1; then
    # 1.207: one ShellCheck per script, JOBS at the same time, the largest scripts first (nginx-hardening.sh alone takes about 20 s);
    # the results are displayed in the usual order once all are done.
    SC_DIR=$(mktemp -d)
    while IFS=' ' read -r _taille i; do
        attendre_place
        ( rc=0; shellcheck -f gcc "${BASH_PROGS[$i]}" > "$SC_DIR/$i" 2>&1 || rc=$?; echo "$rc" > "$SC_DIR/$i.rc" ) &
    done < <(for i in "${!BASH_PROGS[@]}"; do printf '%s %s\n' "$(stat -c %s "${BASH_PROGS[$i]}" 2>/dev/null || echo 0)" "$i"; done | sort -rn)
    wait
    for i in "${!BASH_PROGS[@]}"; do
        f="${BASH_PROGS[$i]}"; out=$(cat "$SC_DIR/$i" 2>/dev/null) || out=""
        sc_rc=$(cat "$SC_DIR/$i.rc" 2>/dev/null) || sc_rc=""
        # 1.225: ShellCheck answers 0 (nothing found) or 1 (findings). Any other code (137: killed by the kernel for lack of memory while
        # several ran at the same time) left an empty output that was counted "0 signalement". Now the script is checked again alone, and a
        # second failure is an ÉCHEC, never an [OK].
        if [[ "$sc_rc" != 0 && "$sc_rc" != 1 ]]; then
            sc_rc=0; out=$(shellcheck -f gcc "$f" 2>&1) || sc_rc=$?
            if [[ "$sc_rc" != 0 && "$sc_rc" != 1 ]]; then
                ko "shellcheck $(basename "$f") : interrompu (code $sc_rc), le script n'est pas vérifié"; continue
            fi
        fi
        if [[ -z "$out" ]]; then ok "shellcheck $(basename "$f") : 0 signalement"
        else ko "shellcheck $(basename "$f") : $(printf '%s\n' "$out" | grep -c .) signalements"; printf '%s\n' "$out" | sed 's/^/      /'; fi
    done
    rm -rf "$SC_DIR"
else
    skip "ShellCheck non installé (relancer avec --install-missing, ou apt install shellcheck, ou exécutable statique dans nginx-tools-tests/tools/)"
fi

titre "3) ruff (analyse du Python)"
if command -v ruff >/dev/null 2>&1; then
    # E9/F: syntax errors and real defects (undefined names, unused imports or variables...) - not the style.
    if out=$(ruff check --select E9,F --target-version py38 --no-cache --output-format concise "${PY_PROGS[@]}" "$TESTS_DIR"/*.py 2>&1); then ok "ruff : aucun défaut"
    else ko "ruff : défauts trouvés"; printf '%s\n' "$out" | sed 's/^/      /'; fi
else
    skip "ruff non installé (relancer avec --install-missing, ou pipx install ruff, ou exécutable statique dans nginx-tools-tests/tools/)"
fi

# 1.224: last-instable.log holds the unstable tests of THIS run only (it was appended to at each run and grew without end).
: > "$TESTS_DIR/last-instable.log" 2>/dev/null || true
titre "4) Suite de tests (une fois par awk disponible) — ${#MODULES[@]} modules : commun${ENV_APP:+ + $ENV_APP}"
TMP_AVANT=$(find "${TMPDIR:-/tmp}" -maxdepth 1 -name 'test-rlq-*' 2>/dev/null | sort) || true
# Sentinel: the suite must NEVER create or modify a REAL configuration file (/etc/default, ~). Fingerprint before/after:
# on a server these files legitimately exist - only a change DURING the suite is a fault.
# Legacy personal names (rule before 1.191: personal files ended with .cfg; the programs rename them .conf): a test must never rename a real one.
ANCIENS_NOMS=("${HOME:-/root}/.app-health-check.cfg" "${HOME:-/root}/.odoo-backup.cfg" "${HOME:-/root}/.app-default.cfg")    # legacy names
# 1.207: also the configuration file of EVERY program (one per template doc/en/PROGRAM.conf.example), in /etc/default and in HOME:
# test_test_rules and test_nginx_hardening_ipv6 created /etc/default/nginx-hardening.conf and /etc/default/app-default.conf unseen.
CONFIGS_PROGRAMMES=()
for _modele in "$PROG_DIR"/doc/en/*.conf.example; do
    [[ -f "$_modele" ]] || continue
    _nom=$(basename "$_modele" .conf.example)
    CONFIGS_PROGRAMMES+=("/etc/default/$_nom.conf" "${HOME:-/root}/.$_nom.conf")
done
empreinte_configs() {
    local f
    for f in /etc/default/app-health-check.conf /etc/default/odoo-backup.conf /etc/default/nginx-hardening.conf \
             /etc/default/sanity-check-odoo.conf "${HOME:-/root}/.app-health-check.conf" "${HOME:-/root}/.odoo-backup.conf" \
             ${ANCIENS_NOMS[@]+"${ANCIENS_NOMS[@]}"} \
             /var/lib/nginx-tools/bbb-state.json /var/lib/nginx-tools/bbb-state.json.before \
             /etc/default/nginx-tools-mail.conf /etc/default/nginx-tools-mail.pass /etc/msmtprc \
             /etc/default/nginx-tools-white-list.conf /etc/default/nginx-tools-ip-location.conf /var/lib/nginx-tools/ip-cache.sqlite \
             /var/lib/nginx-tools/odoo-users.tsv /etc/default/app-default.conf "${CONFIGS_PROGRAMMES[@]}"; do
        # 1.190: file unreadable without root (mode 600): size and modification date (stat), which also change if a test writes it
        if [[ -r "$f" ]]; then sha256sum "$f"; elif [[ -e "$f" ]]; then echo "illisible $(stat -c '%s %Y' "$f" 2>/dev/null)  $f"; else echo "absent  $f"; fi
    done
}
CONFIGS_AVANT=$(empreinte_configs)
# 1.221: a copy of the readable TEXT configuration files, to show at the end WHICH lines changed (not the databases, nor the password
# files: those only by their fingerprint). Kept in a folder of root only, removed at the end.
COPIES_CONFIGS=$(mktemp -d); chmod 700 "$COPIES_CONFIGS"
while read -r _somme _f; do
    case "$_f" in *.pass|*.sqlite|*.json|*.json.before|*/msmtprc) continue ;; esac
    if [[ "$_somme" =~ ^[0-9a-f]{64}$ && -r "$_f" ]]; then cp -p -- "$_f" "$COPIES_CONFIGS/$(printf '%s' "$_f" | tr '/' '_')" 2>/dev/null || true; fi
done <<< "$CONFIGS_AVANT"
MARQUE_SYSTEME=$(mktemp)                                         # 1.190: any file of /etc or /var/backups modified AFTER this point is examined at the end
# 1.212: names of test folders (test-rlq-XXXXXXXX) already written in system files BEFORE the suite (old runs). A file modified during
# the suite is blamed on the tests only if it holds a NEW name: the real results table per IP, updated by the server itself during the
# suite (nginx-log-audit.sh timer), still holds rows of old runs and was reported every time.
traces_tests() { grep -rasho 'test-rlq-[A-Za-z0-9_]*' "$@" 2>/dev/null | sort -u; }
TRACES_AVANT=$(traces_tests /etc /var/backups /var/lib/nginx-tools) || true
AWKS=()
for a in mawk gawk original-awk; do command -v "$a" >/dev/null 2>&1 && AWKS+=("$(command -v "$a")"); done
BB_WRAP=""
if command -v busybox >/dev/null 2>&1 && busybox awk 'BEGIN{}' 2>/dev/null; then
    BB_WRAP="$(mktemp -d)/awk-busybox"; printf '#!/bin/sh\nexec busybox awk "$@"\n' > "$BB_WRAP"; chmod +x "$BB_WRAP"; AWKS+=("$BB_WRAP")
fi
[[ ${#AWKS[@]} -eq 0 ]] && AWKS+=("$(command -v awk)")
echo "  Tests en parallèle : $JOBS (--jobs ; durées mémorisées pour répartir les lots : ${XDG_CACHE_HOME:-${HOME:-/tmp}/.cache}/rlq-admin-tools/test-durations.json)"
HISTORIQUE_DUREES="${XDG_CACHE_HOME:-${HOME:-/tmp}/.cache}/rlq-admin-tools/test-durations.json"
# 1.206: the passes with the OTHER awks only rerun the modules that really EXECUTED awk during the first pass: an awk wrapper
# writes the module announced by stats_runner.py (RLQ_TEST_MODULE). A call without this variable ("?": environment built from
# scratch) = all the modules again, as before.
SONDE_AWK_DIR=$(mktemp -d); SONDE_AWK_LOG="$SONDE_AWK_DIR/awk-calls.log"; : > "$SONDE_AWK_LOG"
STATS_DIR=$(mktemp -d); STATS_FICHIERS=()                    # 1.188: statistics of each pass (stats_runner.py), displayed at the end
# 1.216: each pass (and each rerun of a failed test) runs in sandbox.sh: the whole system read only, the data and configuration of
# the server hidden (/etc/nginx, /etc/fail2ban, /etc/default, /var/log, /var/lib, /opt, /home, /root...), /tmp private, processes and
# network private. A test can then neither read nor write anything of the real server, whatever its code. Root and unshare needed.
ISOLE=()
if (( ISOLER == 0 )); then
    echo "  ${C_YELLOW}[ATTN]${C_RESET}  tests NON isolés (--no-isolation) : un test peut lire la configuration réelle du serveur"
elif [[ ! -r "$TESTS_DIR/sandbox.sh" ]]; then
    echo "  ${C_YELLOW}[ATTN]${C_RESET}  tests NON isolés : $TESTS_DIR/sandbox.sh absent"
elif (( EUID != 0 )); then
    echo "  ${C_YELLOW}[ATTN]${C_RESET}  tests NON isolés : il faut root pour le bac à sable (sandbox.sh) ; sans root, rien ne peut être écrit hors de /tmp, mais la configuration du serveur reste lisible"
else
    mkdir -p "$(dirname "$HISTORIQUE_DUREES")" 2>/dev/null || true
    ISOLE=(bash "$TESTS_DIR/sandbox.sh" --ro "$PROG_DIR" --rw "$STATS_DIR" --rw "$SONDE_AWK_DIR" --rw "$(dirname "$HISTORIQUE_DUREES")")
    case "$TESTS_DIR/" in "$PROG_DIR"/*) ;; *) ISOLE+=(--ro "$TESTS_DIR") ;; esac
    if [[ -n "$BB_WRAP" ]]; then ISOLE+=(--ro "$(dirname "$BB_WRAP")"); fi
    if [[ -n "${NGINX_ODOO_DIR:-}" && -d "${NGINX_ODOO_DIR}" ]]; then ISOLE+=(--ro "$NGINX_ODOO_DIR"); fi
    if bash "$TESTS_DIR/sandbox.sh" --check "${ISOLE[@]:2}"; then
        ISOLE+=(--)
        echo "  ${C_GREEN}[OK]${C_RESET}    tests isolés (sandbox.sh) : système en lecture seule, données du serveur cachées, /tmp, processus et réseau privés"
    else
        ISOLE=()
        ko "bac à sable indisponible sur ce serveur (unshare refusé) : tests NON isolés ; sans bac à sable : --no-isolation"
    fi
fi
# 1.217: the passes as functions, so that the gawk and BusyBox passes can run AT THE SAME TIME as the mawk pass.
# modules_de_sonde LOG: MODULES_PASSE and N_MODULES_SONDE from a probe log ("module|module.Class" per call of awk); false when the
# log is empty or has "?" (awk called outside a known module): the pass then takes every module.
modules_de_sonde() {
    local log="$1" m classe
    MODULES_PASSE=(); N_MODULES_SONDE=0
    if [[ ! -s "$log" ]] || grep -q '^?' "$log"; then MODULES_PASSE=("${MODULES[@]}"); return 1; fi
    # 1.207: only the test CLASSES that executed awk; the whole module when awk ran outside a test (setUpModule, setUpClass).
    for m in "${MODULES[@]}"; do
        grep -qF "$m|" "$log" || continue
        N_MODULES_SONDE=$((N_MODULES_SONDE + 1))
        if grep -qxF "$m|" "$log"; then MODULES_PASSE+=("$m"); continue; fi
        while IFS= read -r classe; do MODULES_PASSE+=("$classe"); done \
            < <(grep -F "$m|" "$log" | while IFS="|" read -r mod cl; do if [[ "$mod" == "$m" && -n "$cl" ]]; then printf "%s\n" "$cl"; fi; done | sort -u)
    done
    return 0
}

# passe_lancer AWK NAME JOBS MODULE...: starts a pass in the background (with PASSE_NICE set: at a lower priority, nice -n PASSE_NICE), in ITS OWN session (setsid: the terminal's
# Ctrl+C does not reach it, run-all's confirmation decides). Sets PASSE_PID and PASSE_SORTIE.
passe_lancer() {
    local awk_passe="$1" nom="$2" jobs="$3"
    shift 3
    local -a lanceur=(python3 -W ignore -m unittest)
    if [[ -r "$TESTS_DIR/stats_runner.py" ]]; then
        STATS_FICHIERS+=("$STATS_DIR/passe-${#STATS_FICHIERS[@]}-$nom.json")
        lanceur=(python3 -W ignore "$TESTS_DIR/stats_runner.py" --run "${STATS_FICHIERS[-1]}" --jobs "$jobs" --history "$HISTORIQUE_DUREES")
    fi
    PASSE_SORTIE=$(mktemp)
    local -a priorite=()
    if [[ -n "${PASSE_NICE:-}" ]] && command -v nice >/dev/null 2>&1; then priorite=(nice -n "$PASSE_NICE"); fi
    (cd "$TESTS_DIR" && TEST_AWK="$awk_passe" TEST_SCRIPTS_DIR="$PROG_DIR" exec setsid ${ISOLE[@]+"${ISOLE[@]}"} ${priorite[@]+"${priorite[@]}"} "${lanceur[@]}" "$@" -v >"$PASSE_SORTIE" 2>&1) &
    PASSE_PID=$!
    JOB_PIDS+=("$PASSE_PID")
}

# passe_bilan PID OUTPUT AWK NAME FIRST: waits for the pass, prints its result, reruns each failed test alone (confirmed or UNSTABLE).
passe_bilan() {
    local pid="$1" sortie_passe="$2" a="$3" nom="$4" premiere="$5" rc=0 res bilan id i ligne RERUN_DIR p
    local -a confirmes=() instables=() ids_echec=()
    while :; do
        wait "$pid" && rc=0 || rc=$?
        kill -0 "$pid" 2>/dev/null || break                  # "wait" interrupted by the Ctrl+C question: the pass is still running, we wait for it again
    done
    res=$(cat "$sortie_passe"); rm -f "$sortie_passe"
    bilan=$(printf '%s\n' "$res" | grep -E '^(Ran|OK|FAILED)' | tr '\n' ' ')
    if [[ $rc -eq 0 ]]; then ok "tests sous $nom : $bilan"; printf '%s\n' "$res" | detail
    else
        # Each failing test is rerun ALONE: confirmed failure (blocking), or UNSTABLE test - it passes only alone
        # (dependency on order or timing): reported, with its complete message kept in last-instable.log.
        # 1.207: the reruns go JOBS at the same time (they were one after the other: several minutes when many tests failed).
        mapfile -t ids_echec < <(printf '%s\n' "$res" | sed -nE 's/^(FAIL|ERROR): ([A-Za-z0-9_]+) \(([A-Za-z0-9_.]+)\).*/\2 \3/p' \
                 | awk '{ id = $2; if (id !~ ("\\." $1 "$")) id = id "." $1; print id }' | sort -u)
        # 1.220: the reruns "alone" wait for the passes still running beside (ATTENDRE_AVANT_RELANCES): under their load, a test that
        # measures a delay failed again and was counted as a real failure. kill -0, not wait: their exit code stays for passe_bilan.
        for p in ${ATTENDRE_AVANT_RELANCES[@]+"${ATTENDRE_AVANT_RELANCES[@]}"}; do
            while kill -0 "$p" 2>/dev/null; do sleep 2; done
        done
        RERUN_DIR=$(mktemp -d)
        for i in "${!ids_echec[@]}"; do
            [[ -z "${ids_echec[$i]}" ]] && continue
            attendre_place
            ( if cd "$TESTS_DIR" && TEST_AWK="$a" TEST_SCRIPTS_DIR="$PROG_DIR" ${ISOLE[@]+"${ISOLE[@]}"} python3 -W ignore -m unittest "${ids_echec[$i]}" >/dev/null 2>&1; then
                  : > "$RERUN_DIR/$i.ok"
              fi ) &
        done
        wait_reruns
        for i in "${!ids_echec[@]}"; do
            id="${ids_echec[$i]}"; [[ -z "$id" ]] && continue
            if [[ -e "$RERUN_DIR/$i.ok" ]]; then instables+=("$id"); else confirmes+=("$id"); fi
        done
        rm -rf "$RERUN_DIR"
        if (( ${#confirmes[@]} > 0 || ${#instables[@]} == 0 )); then
            ko "tests sous $nom : $bilan"
            # 1.190: sed reads ALL the input (no "head"): otherwise grep receives SIGPIPE and "set -o pipefail" + the ERR trap stopped run-all.sh
            printf '%s\n' "$res" | grep -E '^(FAIL|ERROR):|AssertionError|Error:' | sed -n '1,40s/^/      /p'
        else
            ok "tests sous $nom : tous réussis une fois relancés seuls"
        fi
        if (( ${#instables[@]} > 0 )); then
            {
                echo "=== $(date '+%Y-%m-%d %H:%M:%S') - run-all.sh v$SCRIPT_VERSION - awk : $nom - $(hostname)"
                for id in "${instables[@]}"; do
                    # 1.224: the block of the test stops at the next block, at the next line of the verbose output ("test_x (module...")
                    # or at "Ran N tests" (no {10,}: mawk has no interval). Before, "vu" was never reset and the detail can come inline: the whole output of the pass
                    # was copied (3200 lines on odoo-dev on 2026-12-17 for one unstable test).
                    printf '%s\n' "$res" | awk -v t="${id##*.}" '
                        /^(FAIL|ERROR): / { garde = (index($0, t) > 0); tirets = 0; if (garde) print; next }
                        !garde { next }
                        /^==========+$/ || /^Ran [0-9]+ test/ { garde = 0; next }
                        /^----------+$/ { if (++tirets > 1) { garde = 0; next } }
                        tirets && /^[A-Za-z_][A-Za-z0-9_]* \([A-Za-z0-9_.]+\)/ { garde = 0; next }
                        { print }'
                done
            } >> "$TESTS_DIR/last-instable.log"
            for id in "${instables[@]}"; do
                echo "  ${C_YELLOW}[INSTABLE]${C_RESET} $id : a échoué dans la suite, réussi seul — détail : $TESTS_DIR/last-instable.log"
            done
        fi
    fi
    # Disabled tests: the real REASON, given by each test (-v: "... skipped 'reason'"), once per reason.
    if [[ "$premiere" == 1 ]]; then
        # 1.223: the tests skipped only because the suite runs as root are run again at the end as the user nobody (passe_sans_root):
        # their reason is not counted as "not checked" here.
        local filtre='^$'
        if sans_root_possible; then
            filtre="$RAISONS_ROOT"
            mapfile -t SANS_ROOT_IDS < <(printf '%s\n' "$res" | awk -v re="$RAISONS_ROOT" '
                /^[A-Za-z0-9_]+ \([A-Za-z0-9_.]+\)/ { n = $1; match($0, /\([A-Za-z0-9_.]+\)/); cur = substr($0, RSTART + 1, RLENGTH - 2) }
                /\.\.\. skipped \047/ { r = $0; sub(/.*\.\.\. skipped \047/, "", r); sub(/\047$/, "", r)
                                       if (r ~ re && cur != "") { id = cur; if (id !~ ("\\." n "$")) id = id "." n; print id } }' | sort -u)
        fi
        while IFS= read -r ligne; do
            [[ -z "$ligne" ]] && continue
            skip "$ligne"
        done < <(printf '%s\n' "$res" | grep -oE "skipped '[^']*'" | sed -E "s/^skipped '(.*)'$/\1/" | grep -vE "$filtre" | sort | uniq -c \
                 | sed -E 's/^ *([0-9]+) (.*)$/\1 tests désactivés : \2/')
    fi
}

# 1.223: tests that only run without root ("lancé en root", "sans root", "root lit tout"): run at the end as the user nobody (uid 65534,
# no group, no capability), in the sandbox when there is one. sans_root_possible: root, setpriv and the nobody account are here.
RAISONS_ROOT='sans root|root lit tout|lancé en root|root renomme'
SANS_ROOT_IDS=()
sans_root_possible() { (( EUID == 0 )) && command -v setpriv >/dev/null 2>&1 && id -u nobody >/dev/null 2>&1; }
passe_sans_root() {
    local res rc=0 bilan ligne
    (( ${#SANS_ROOT_IDS[@]} > 0 )) || return 0
    echo "  ${C_CYAN}[INFO]${C_RESET}  passe sans root : ${#SANS_ROOT_IDS[@]} tests ignorés en root, lancés sous l'utilisateur nobody"
    res=$(cd "$TESTS_DIR" && TEST_AWK="${AWKS[0]}" TEST_SCRIPTS_DIR="$PROG_DIR" ${ISOLE[@]+"${ISOLE[@]}"} \
          setpriv --reuid=65534 --regid=65534 --clear-groups env HOME=/tmp USER=nobody LOGNAME=nobody \
          python3 -W ignore -m unittest -v "${SANS_ROOT_IDS[@]}" 2>&1) || rc=$?
    bilan=$(printf '%s\n' "$res" | grep -E '^(Ran|OK|FAILED)' | tr '\n' ' ')
    if (( rc == 0 )); then
        ok "tests sans root (utilisateur nobody) : $bilan"
    else
        ko "tests sans root (utilisateur nobody) : $bilan"
        printf '%s\n' "$res" | grep -E '^(FAIL|ERROR):|AssertionError|Error:' | sed -n '1,20s/^/      /p'
    fi
    while IFS= read -r ligne; do
        [[ -z "$ligne" ]] && continue
        skip "$ligne"
    done < <(printf '%s\n' "$res" | grep -oE "skipped '[^']*'" | sed -E "s/^skipped '(.*)'$/\1/" | sort | uniq -c \
             | sed -E 's/^ *([0-9]+) (.*)$/\1 tests désactivés (sans root) : \2/')
}
# wait_reruns: waits for the reruns only (the passes still running in the background are not waited for here).
wait_reruns() {
    local p
    for p in $(jobs -rp); do
        case " ${JOB_PIDS[*]} " in *" $p "*) continue ;; esac
        wait "$p" 2>/dev/null || true
    done
}

# 1.217: --quick: the mawk pass only (checks before a commit); the full validation keeps every awk.
if (( RAPIDE == 1 && ${#AWKS[@]} > 1 )); then
    echo "  ${C_YELLOW}[ATTN]${C_RESET}  --quick : passes $(for a in "${AWKS[@]:1}"; do n=$(basename "$a"); printf '%s ' "${n#awk-}"; done)sautées (validation complète : sans --quick)"
    AWKS=("${AWKS[0]}")
fi

# 1.217: the list of the modules that call awk is kept from one run to the next (probe of the first pass). With it, the other passes
# start AT ONCE, beside the first one (half of JOBS each, at least 1); the modules found by the probe of this run and missing from
# the kept list are tested afterwards, in a short complementary pass. Without the list (first run), the passes go one after the other.
CACHE_SONDE="$(dirname "$HISTORIQUE_DUREES")/awk-modules.log"
EN_MEME_TEMPS=0
if (( ${#AWKS[@]} > 1 )) && [[ -r "$TESTS_DIR/stats_runner.py" && -s "$CACHE_SONDE" ]] && ! grep -q '^?' "$CACHE_SONDE" && (( $(nproc 2>/dev/null || echo 1) >= 4 )); then
    EN_MEME_TEMPS=1
fi
JOBS_ANNEXE=$(( JOBS / 2 )); (( JOBS_ANNEXE < 1 )) && JOBS_ANNEXE=1

# First pass (mawk): the probe wrapper records which modules call awk.
nom0=$(basename "${AWKS[0]}"); nom0=${nom0#awk-}
awk0="${AWKS[0]}"
if (( ${#AWKS[@]} > 1 )); then
    # Wrapper named like the real awk (the tests display basename/realpath of TEST_AWK).
    awk0="$SONDE_AWK_DIR/$(basename "${AWKS[0]}")"
    # shellcheck disable=SC2016  # $@ and ${RLQ_TEST_MODULE} are expanded by the wrapper, not here
    # 1.207: "module|module.Class" (RLQ_TEST_CLASS of stats_runner.py 1.3; empty outside a test: the whole module)
    printf '#!/bin/sh\nprintf "%%s|%%s\\n" "${RLQ_TEST_MODULE:-?}" "${RLQ_TEST_CLASS-}" >> "%s"\nexec "%s" "$@"\n' "$SONDE_AWK_LOG" "${AWKS[0]}" > "$awk0"
    chmod +x "$awk0"
fi
passe_lancer "$awk0" "$nom0" "$JOBS" "${MODULES[@]}"
PID0=$PASSE_PID; SORTIE0=$PASSE_SORTIE

# Other passes beside it, from the kept list.
PIDS_ANNEXES=(); SORTIES_ANNEXES=(); AWKS_ANNEXES=(); NOMS_ANNEXES=()
if (( EN_MEME_TEMPS == 1 )); then
    modules_de_sonde "$CACHE_SONDE" || true
    MODULES_GARDES=("${MODULES_PASSE[@]}")
    echo "  ${C_CYAN}[INFO]${C_RESET}  en même temps que $nom0 : passes $(for a in "${AWKS[@]:1}"; do n=$(basename "$a"); printf '%s ' "${n#awk-}"; done)($JOBS_ANNEXE tests en parallèle chacune, priorité basse, $N_MODULES_SONDE modules sur ${#MODULES[@]} ; liste de la dernière exécution : $CACHE_SONDE)"
    # 1.218: at a lower priority (nice 10): the first pass, with the tests that measure delays (app-log-live.py), keeps the processors;
    # the other passes use the time it leaves free (its tests wait a lot). At the same priority, two of its delay tests failed on odoo-dev.
    PASSE_NICE=10
    for a in "${AWKS[@]:1}"; do
        n=$(basename "$a"); n=${n#awk-}
        passe_lancer "$a" "$n" "$JOBS_ANNEXE" "${MODULES_GARDES[@]}"
        PIDS_ANNEXES+=("$PASSE_PID"); SORTIES_ANNEXES+=("$PASSE_SORTIE"); AWKS_ANNEXES+=("$a"); NOMS_ANNEXES+=("$n")
    done
    PASSE_NICE=""
fi

ATTENDRE_AVANT_RELANCES=(${PIDS_ANNEXES[@]+"${PIDS_ANNEXES[@]}"})
passe_bilan "$PID0" "$SORTIE0" "${AWKS[0]}" "$nom0" 1
ATTENDRE_AVANT_RELANCES=()
if (( ${#AWKS[@]} > 1 )) && [[ -s "$SONDE_AWK_LOG" ]]; then
    if sort -u "$SONDE_AWK_LOG" > "$CACHE_SONDE.tmp" 2>/dev/null; then mv -f "$CACHE_SONDE.tmp" "$CACHE_SONDE" 2>/dev/null || true; fi
fi

if (( EN_MEME_TEMPS == 1 )); then
    for i in "${!PIDS_ANNEXES[@]}"; do
        passe_bilan "${PIDS_ANNEXES[$i]}" "${SORTIES_ANNEXES[$i]}" "${AWKS_ANNEXES[$i]}" "${NOMS_ANNEXES[$i]}" 0
    done
    # Modules or classes found by the probe of THIS run and missing from the kept list: tested now, under each other awk.
    COMPLEMENT=()
    if modules_de_sonde "$SONDE_AWK_LOG"; then
        for m in "${MODULES_PASSE[@]}"; do
            case " ${MODULES_GARDES[*]} " in *" $m "*) ;; *) COMPLEMENT+=("$m") ;; esac
        done
    else
        COMPLEMENT=("${MODULES[@]}")
    fi
    if (( ${#COMPLEMENT[@]} > 0 )); then
        echo "  ${C_CYAN}[INFO]${C_RESET}  passe complémentaire : ${#COMPLEMENT[@]} modules ou classes qui appellent awk depuis la dernière exécution"
        for i in "${!AWKS_ANNEXES[@]}"; do
            passe_lancer "${AWKS_ANNEXES[$i]}" "${NOMS_ANNEXES[$i]}" "$JOBS" "${COMPLEMENT[@]}"
            passe_bilan "$PASSE_PID" "$PASSE_SORTIE" "${AWKS_ANNEXES[$i]}" "${NOMS_ANNEXES[$i]}" 0
        done
    fi
else
    for a in "${AWKS[@]:1}"; do
        n=$(basename "$a"); n=${n#awk-}
        if modules_de_sonde "$SONDE_AWK_LOG"; then
            echo "  ${C_CYAN}[INFO]${C_RESET}  passe $n : $N_MODULES_SONDE modules sur ${#MODULES[@]}, ${#MODULES_PASSE[@]} modules ou classes de tests (seuls ceux qui ont exécuté awk pendant la première passe)"
        else
            echo "  ${C_CYAN}[INFO]${C_RESET}  passe $n : tous les modules (awk appelé hors d'un module connu pendant la première passe)"
        fi
        if (( ${#MODULES_PASSE[@]} == 0 )); then ok "tests sous $n : aucun module n'exécute awk"; continue; fi
        passe_lancer "$a" "$n" "$JOBS" "${MODULES_PASSE[@]}"
        passe_bilan "$PASSE_PID" "$PASSE_SORTIE" "$a" "$n" 0
    done
fi
passe_sans_root
[[ -n "$BB_WRAP" ]] && rm -rf "$(dirname "$BB_WRAP")"
rm -rf "$SONDE_AWK_DIR"
# Filet de securite : repertoires temporaires des tests restes dans /tmp (test interrompu, processus tue...). Seuls
# those CREATED DURING THIS PASS are deleted - never those of another running pass or of another user.
TMP_APRES=$(find "${TMPDIR:-/tmp}" -maxdepth 1 -name 'test-rlq-*' 2>/dev/null | sort) || true
RESTES=$(comm -13 <(printf '%s\n' "$TMP_AVANT") <(printf '%s\n' "$TMP_APRES") | grep . || true)
CONFIGS_APRES=$(empreinte_configs)
# 1.190: SYSTEM files modified during the suite. A test must NEVER write outside its folder: a file that names a test folder
# (/tmp/test-rlq-...) comes from a test = failure; the others (a service of the machine may have written during that time) = for information.
ECRITS_PAR_TESTS=(); ECRITS_AUTRES=()
while IFS= read -r f; do
    [[ -z "$f" ]] && continue
    # 1.208: a reminder or refusal of apps/_requis.py written during the suite comes from a test that ran a program without NGINX_TOOLS_INSTALL=no
    nouvelles=$(comm -13 <(printf '%s\n' "$TRACES_AVANT") <(traces_tests "$f") | grep . || true)
    if [[ -n "$nouvelles" || "$f" == /var/lib/nginx-tools/requis-* ]]; then ECRITS_PAR_TESTS+=("$f"); else ECRITS_AUTRES+=("$f"); fi
done < <(find /etc /var/backups /var/lib/nginx-tools -xdev -type f -newer "$MARQUE_SYSTEME" 2>/dev/null | sort)      # 1.207: also the results table per IP
rm -f "$MARQUE_SYSTEME"
# 1.212: rows left by old test runs in the REAL results table per IP (before 1.207, the tests wrote it as root): their reason or report
# names a test folder. They are deleted, so that a cached verdict of a test is never reused for a real address.
TABLE_REELLE=/var/lib/nginx-tools/resultats-ip.sqlite
if [[ "$EUID" -eq 0 && -f "$TABLE_REELLE" ]] && command -v python3 >/dev/null 2>&1; then
    n_lignes_test=$(python3 -I - "$TABLE_REELLE" <<'PYEOF' 2>/dev/null || true
import sqlite3, sys
try:
    con = sqlite3.connect(sys.argv[1], timeout=10)
    n = con.execute("DELETE FROM resultats WHERE raison LIKE '%test-rlq-%' OR rapport LIKE '%test-rlq-%'").rowcount
    con.commit()
    print(n)
except sqlite3.Error:
    print(0)
PYEOF
)
    if [[ "${n_lignes_test:-0}" =~ ^[0-9]+$ ]] && (( n_lignes_test > 0 )); then
        echo "  ${C_YELLOW}[NETTOYÉ]${C_RESET} $n_lignes_test lignes d'anciens tests retirées de $TABLE_REELLE (elles nommaient un dossier de test)"
    fi
fi
if (( ${#ECRITS_PAR_TESTS[@]} > 0 )); then
    ko "la suite de tests a ÉCRIT ${#ECRITS_PAR_TESTS[@]} fichiers du système (ils nomment un dossier de test) — à supprimer :"
    printf '      %s\n' "${ECRITS_PAR_TESTS[@]}"
fi
if (( ${#ECRITS_AUTRES[@]} > 0 )); then
    echo "  [INFO]  ${#ECRITS_AUTRES[@]} fichiers de /etc ou /var/backups modifiés pendant la suite, sans lien avec un test (un service de la machine) : ${ECRITS_AUTRES[*]:0:5}"
fi
if [[ "$CONFIGS_AVANT" != "$CONFIGS_APRES" ]]; then
    # 1.221: in sandbox.sh, /etc/default, /var/lib and /root are hidden and the system is read only: a test CANNOT write these files, so the
    # change came from outside the suite (a timer, a cron job, another terminal): a warning, not a failure. Without the sandbox: a failure, as before.
    if (( ${#ISOLE[@]} > 0 )); then
        echo "  ${C_YELLOW}[ATTN]${C_RESET}  fichier de configuration réel modifié PENDANT la suite, hors des tests (le bac à sable les empêche d'écrire dans /etc/default, /var/lib et /root) :"
    else
        ko "la suite de tests a MODIFIÉ un fichier de configuration réel (elle doit tout rediriger vers un dossier temporaire) :"
    fi
    while read -r _f; do
        [[ -n "$_f" ]] || continue
        printf '      %s (modifié le %s)\n' "$_f" "$(date -d "@$(stat -c %Y -- "$_f" 2>/dev/null || echo 0)" '+%Y-%m-%d %H:%M:%S' 2>/dev/null)"
        _copie="$COPIES_CONFIGS/$(printf '%s' "$_f" | tr '/' '_')"
        if [[ -r "$_copie" && -r "$_f" ]]; then
            # the changed lines, at most 10; the value of a key that looks secret (PASSWORD, PASSWD, SECRET, TOKEN, API_KEY) is masked;
            # 1.222: not PASS alone (SETUP_LAST_RESULT_PASS of nginx-hardening.conf is a count, it was masked)
            while IFS= read -r _l; do
                case "$_l" in
                    "<"*) echo "        avant : ${_l:2}" ;;
                    ">"*) echo "        après : ${_l:2}" ;;
                esac
            done < <(diff -- "$_copie" "$_f" | grep '^[<>]' | head -n 10 | sed -E 's/^([<>] *[A-Za-z0-9_]*(PASSWORD|PASSWD|SECRET|TOKEN|API_?KEY)[A-Za-z0-9_]*=).*/\1*****/I' || true)
        fi
    done < <(diff <(printf '%s\n' "$CONFIGS_AVANT") <(printf '%s\n' "$CONFIGS_APRES") | sed -nE 's/^> +illisible [0-9]+ [0-9]+ +(.*)$/\1/p; t; s/^> +[^ ]+ +(.*)$/\1/p' | sort -u)
    echo "      Qui l'a écrit : un minuteur ou une tâche cron du serveur (systemctl list-timers ; grep -r PROGRAMME /etc/cron*), ou un programme lancé dans un autre terminal pendant la suite."
fi
rm -rf "${COPIES_CONFIGS:?}"
if [[ -n "$RESTES" ]]; then
    n_restes=$(printf '%s\n' "$RESTES" | grep -c .)
    while IFS= read -r r; do rm -rf "${r:?}"; done <<< "$RESTES"
    echo "  ${C_YELLOW}[NETTOYÉ]${C_RESET} $n_restes répertoires temporaires de test laissés dans /tmp — supprimés"
fi
for requis in mawk gawk; do
    command -v "$requis" >/dev/null 2>&1 || skip "$requis absent : les différences d'interprétation awk ne sont pas couvertes (apt install $requis)"
done

titre "5) Configuration déployée comparée à la version testée (nginx-tools-tests/nginx-odoo/)"
# Derive de deploiement : fichiers de /etc/nginx et /etc/fail2ban differents de la configuration testee. Signale
# seulement (une difference peut etre voulue, ex. liste d'IP de l'equipe) : n'entre pas dans le verdict.
REF="${NGINX_ODOO_DIR:-$TESTS_DIR/nginx-odoo}"                   # 1.188: private configuration, outside the Git repository (local copy)
if [[ -n "$ENV_APP" && "$ENV_APP" != "odoo" ]]; then
    echo "  [INFO]  sans objet pour $ENV_LABEL : cette configuration nginx est celle des serveurs Odoo"
elif [[ ! -d /etc/nginx ]]; then
    echo "  [INFO]  pas de /etc/nginx sur cette machine — comparaison sans objet"
elif [[ ! -d "$REF" ]]; then
    echo "  [INFO]  $REF absent — comparaison impossible"
else
    n_id=0; n_abs=0; n_diff=0
    while IFS='|' read -r src dst; do
        [[ -f "$src" ]] || continue
        if [[ ! -e "$dst" ]]; then n_abs=$((n_abs + 1)); continue; fi
        if cmp -s "$src" "$dst"; then n_id=$((n_id + 1))
        else n_diff=$((n_diff + 1)); echo "  ${C_YELLOW}[ATTN]${C_RESET}  différent de la version testée : $dst"; fi
    done < <(
        cd "$REF" && find conf.d snippets sites-available -type f -name '*.conf' 2>/dev/null | sed "s#.*#$REF/&|/etc/nginx/&#"
        for f in "$REF"/fail2ban/*.filter.conf; do [[ -f "$f" ]] && echo "$f|/etc/fail2ban/filter.d/$(basename "$f" .filter.conf).conf"; done
        [[ -f "$REF/fail2ban/nginx-catchall.jail.conf" ]] && echo "$REF/fail2ban/nginx-catchall.jail.conf|/etc/fail2ban/jail.d/nginx-catchall.conf"
        [[ -f "$REF/maintenance/index.html" ]] && echo "$REF/maintenance/index.html|/var/www/maintenance/index.html"
    )
    echo "  [INFO]  $n_id fichiers identiques, $n_diff différents, $n_abs absents de ce serveur (normal pour ceux d'un autre environnement)"
    (( n_diff > 0 )) && echo "          Voir une différence : diff <fichier testé> <fichier déployé> ; déployer : voir nginx-tools-tests/nginx-odoo/README.md"
fi

titre "6) Contrôles du serveur réel, en lecture seule (${ENV_LABEL:-environnement non reconnu})"
# Checks SPECIFIC to the environment, done on THIS server (steps 1 to 4 test the code with simulated commands).
# For information: the state of a server is not a defect of the code, so nothing here enters the verdict.
controle_reel() {          # controle_reel LABEL COMMAND...: [OK]/[ATTN]/[FAIL] lines of the output, in a summary
    local libelle="$1" sortie n_fail n_attn ligne marque couleur; shift
    sortie=$(NGINX_TOOLS_INSTALL=no timeout --foreground 300 "$@" 2>&1 </dev/null) || true     # 1.213: software asked at startup
    n_fail=$(printf '%s\n' "$sortie" | grep -cE '^\s*(\x1b\[[0-9;]*m)?\[(FAIL|ÉCHEC)\]' || true)
    n_attn=$(printf '%s\n' "$sortie" | grep -cE '^\s*(\x1b\[[0-9;]*m)?\[ATTN\]' || true)
    echo "  ${C_CYAN}[INFO]${C_RESET}  $libelle : $n_fail échecs, $n_attn avertissements sur ce serveur"
    # 1.219: the output of the program is read here, not on a terminal, so it has no colours: [FAIL] / [ÉCHEC] in red and [ATTN]
    # in yellow, as in the other steps (C_RED and C_YELLOW are empty when the output of run-all.sh is redirected).
    printf '%s\n' "$sortie" | grep -E '^\s*(\x1b\[[0-9;]*m)?\[(FAIL|ÉCHEC|ATTN)\]' | sed -e 's/\x1b\[[0-9;]*m//g' | sed -n '1,8s/^[[:space:]]*/          /p' \
        | while IFS= read -r ligne; do
              case "$ligne" in
                  *"[FAIL]"*) marque="[FAIL]"; couleur="$C_RED" ;;
                  *"[ÉCHEC]"*) marque="[ÉCHEC]"; couleur="$C_RED" ;;
                  *"[ATTN]"*) marque="[ATTN]"; couleur="$C_YELLOW" ;;
                  *) printf '%s\n' "$ligne"; continue ;;
              esac
              printf '%s\n' "${ligne/"$marque"/${couleur}${marque}${C_RESET}}"
          done
}
case "$ENV_APP" in
    bbb)
        if [[ -r apps/_bbb.py ]]; then
            controle_reel "BigBlueButton : versions, nos règles chargées, API, client HTML5, HSTS (apps/_bbb.py --summary)" \
                python3 apps/_bbb.py --summary
        else
            echo "  [INFO]  apps/_bbb.py absent : contrôles de BigBlueButton impossibles"
        fi ;;
    odoo)
        if [[ -r app-health-check.py ]]; then
            controle_reel "Odoo : nginx et application (app-health-check.py --target local)" \
                python3 app-health-check.py --target local --app odoo
        else
            echo "  [INFO]  app-health-check.py absent : contrôles d'Odoo impossibles"
        fi ;;
    *) echo "  [INFO]  environnement non reconnu : aucun contrôle de serveur réel (--app NOM pour en choisir un)" ;;
esac

# 1.188: statistics (duration, resources, number of tests per program and per kind) - the table is written IN THE DISPLAY LANGUAGE by
# stats_runner.py (widths computed after translation: columns aligned in French as in English)
if (( ${#STATS_FICHIERS[@]} > 0 )); then
    python3 "$TESTS_DIR/stats_runner.py" --total "$(( $(date +%s) - RUN_ALL_DEBUT ))" --report "${STATS_FICHIERS[@]}" || true
fi
[[ -n "${STATS_DIR:-}" ]] && rm -rf "$STATS_DIR"
echo
echo "=============================================================="
SUITE_VERSION=$(cat "$TESTS_DIR/../doc/nginx-tools.version" 2>/dev/null || echo "non disponible")
RUN_DATE=$(date '+%Y-%m-%d %H:%M')
echo "  Version : run-all.sh v$SCRIPT_VERSION, suite $SUITE_VERSION, lancé le $RUN_DATE"
if (( ECHECS > 0 )); then
    echo "${C_RED} VERDICT : $ECHECS ÉCHEC(S) — ne pas déployer.${C_RESET}"
elif (( ${#NON_VERIFIE[@]} > 0 )); then
    echo "${C_YELLOW} VERDICT : tout ce qui a été exécuté réussit — mais ${#NON_VERIFIE[@]} points NON vérifiés (voir [IGNORÉ]).${C_RESET}"
else
    echo "${C_GREEN} VERDICT : TOUT PASSE — validation complète.${C_RESET}"
fi
echo "=============================================================="
# explicit "exit": a final "(( ECHECS == 0 ))" false triggered the ERR trap (false "UNEXPECTED STOP").
if (( ECHECS > 0 )); then exit 1; fi
exit 0
