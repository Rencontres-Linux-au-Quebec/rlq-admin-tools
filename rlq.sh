#!/bin/bash
# rlq.sh - everyday commands of the Rencontres Linux Québec admin tools (repository rlq-admin-tools).
# Options (all start with --): --applicable (the programs that can run on this machine), --changelog, --config-merge (--config-merge of every program that has it; --config-merge-all
# is accepted too), --fetch (update
# to origin/main), --first-setup (every step of a new BigBlueButton server), --force, --help, --install (PATH and aliases for every user), --install-completions (bash and zsh completion files, root), --lang (en or fr), --list (the administration programs and their
# versions), --menu (dialog menu, also the default on a terminal), --move-old-config (old versions of the files of /etc/default to old-cfg), --status, --version.
# Options: --help, --version. Environment (tests only): RLQ_ADMIN_DIR, RLQ_PROFILE_FILE, RLQ_DIALOG,
# RLQ_BASH_COMPLETION_DIR, RLQ_ZSH_COMPLETION_DIR.
#
# Configuration: only LANGUAGE (en, fr or auto), read from /etc/default/app-default.conf, then ~/.app-default.conf
# (the last one read wins). --lang overrides it. The messages are shown in one language only.
# The script reads nothing else than the repository it lives in.
# The aliases are written by "install" to /etc/profile.d/rlq-admin-tools.sh (login shells of every user).

SCRIPT_VERSION="1.28.20261229.213714"
SCRIPT_NAME="rlq.sh"
REPO_DIR="${RLQ_ADMIN_DIR:-/opt/rlq-admin-tools}"
PROFILE_FILE="${RLQ_PROFILE_FILE:-/etc/profile.d/rlq-admin-tools.sh}"
if [[ -r "$REPO_DIR/apps/_i18n.sh" ]]; then
    # shellcheck source=/dev/null  # shared library shipped next to the program (tty_ligne: erase key of the questions)
    . "$REPO_DIR/apps/_i18n.sh"
fi
declare -F tty_ligne >/dev/null || tty_ligne() { :; }   # apps/_i18n.sh absent: no terminal preparation

usage() {
    local texte
    texte="$(usage_texte)"
    if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then
        printf '%s\n' "$texte" | sed -E 's/^(  )(--?[a-z][^ ]*)/\1'"$(printf '\033')"'[1;36m\2'"$(printf '\033')"'[0m/'
    else
        printf '%s\n' "$texte"
    fi
}

usage_texte() {
    cat <<EOF
Usage: $SCRIPT_NAME [OPTION]
Without option on a terminal: the menu (--menu). Without terminal: this help.

Options:
  --applicable        the programs of the repository that can run here (installed software only, nothing is started)
  --changelog         show the change log of this script
  --config-merge      rlq.sh has no configuration of its own: --config-merge of every program of the repository that
                      has it (root for /etc/default; each program keeps a copy in /etc/default/old-cfg before it
                      writes, and writes nothing when it refuses). No file is created for a
                      program that cannot run here (--applicable). --config-merge-all is accepted too.
  --fetch             update $REPO_DIR to origin/main (checkout main, fetch, reset --hard, chmod a+rx *.py)
  --first-setup       a new BigBlueButton server, after the git clone: shows the steps (configuration, hardening,
                      bans, timers), then runs those that remain, one question for each (root, on a terminal;
                      otherwise shows the commands only). A step already done is skipped: it can be run again.
  --force             with --fetch: also when the repository holds local changes (they are lost)
  --help              this help (also -h)
  --install           add $REPO_DIR to the PATH of every user and the aliases rlq_fetch, rlq_status, rlq_version (root)
  --install-completions  copy the bash completion files to /etc/bash_completion.d and the zsh ones to the zsh
                      site-functions folder (root; files made by completions/make-completions.py)
  --lang LANG         the language of the messages: en or fr (default: LANGUAGE of app-default.conf, else the locale)
  --list              the administration programs of the repository and their versions (admin-menu.sh --list)
  --menu              the dialog menu of the everyday commands (also the default on a terminal)
  --move-old-config   move the old versions of the configuration files of /etc/default (*.conf.bak-DATE...) to
                      /etc/default/old-cfg (root; nothing is deleted; --config-merge does it too)
  --status            show the branch, the last commit and the local changes
  --version           the version of this script and the commit of the repository

Aliases after "--install" (new login shell, or "source $PROFILE_FILE"):
  rlq_fetch    $SCRIPT_NAME --fetch
  rlq_status   $SCRIPT_NAME --status
  rlq_version  $SCRIPT_NAME --version

The words without -- (fetch, install, list, menu, status, version, changelog) still work for now, with a warning.

Configuration: LANGUAGE (en, fr or auto) in /etc/default/app-default.conf or ~/.app-default.conf. --lang overrides it.
EOF
}

die() {
    echo "ERROR: $*" >&2
    exit 2
}

# Language of the messages: one language only. The order of choice: --lang on the command line,
# LANGUAGE of /etc/default/app-default.conf, then LANGUAGE of ~/.app-default.conf (the last one read wins),
# then NGINX_TOOLS_LANG, then LC_ALL, LC_MESSAGES and LANG. "auto", or no value, follows the environment.
LANGUE=en

# lire_langue_fichier FICHIER: the value of LANGUAGE or LANG in the file, the last line wins (nothing when the file or the key is absent).
lire_langue_fichier() {
    [ -r "$1" ] || return 0
    sed -n -e 's/^[[:space:]]*LANG[[:space:]]*=[[:space:]]*//p' -e 's/^[[:space:]]*LANGUAGE[[:space:]]*=[[:space:]]*//p' "$1" | sed 's/#.*//' | tail -n 1 | tr -d "\"' \t\r"
}

# choisir_langue [OPTION]: sets LANGUE to fr or en.
choisir_langue() {
    local fichier lue valeur="" environnement
    case "${1:-}" in
        fr|en) LANGUE="$1"; return 0 ;;
    esac
    for fichier in /etc/default/app-default.conf "${HOME:-/root}/.app-default.conf"; do
        lue="$(lire_langue_fichier "$fichier")"
        if [ -n "$lue" ]; then valeur="$lue"; fi
    done
    case "${NGINX_TOOLS_LANG:-$valeur}" in                     # NGINX_TOOLS_LANG: given by the program that starts this one, like --lang
        fr|fr[_.@-]*) LANGUE=fr; return 0 ;;
        en|en[_.@-]*|C|C.*|POSIX) LANGUE=en; return 0 ;;
    esac
    environnement="${LC_ALL:-${LC_MESSAGES:-${LANG:-}}}"
    case "$environnement" in
        fr*) LANGUE=fr ;;
        *) LANGUE=en ;;
    esac
}

# t FR EN: the text in the chosen language only (no newline).
t() {
    if [ "$LANGUE" = fr ]; then printf '%s' "$1"; else printf '%s' "$2"; fi
}

# tl FR EN: the same, as a line of its own.
tl() {
    t "$1" "$2"; echo
}

# fetch: the update of the repository, refused (exit 5) when local changes exist, unless --force.
cmd_fetch() {
    local force="$1"
    umask 022
    cd "$REPO_DIR" || die "$REPO_DIR not found (clone it first: host-perf-audit.py --repo-init)"
    git rev-parse --git-dir >/dev/null 2>&1 || die "$REPO_DIR is not a git clone"
    if [ "$force" != "yes" ] && [ -n "$(git -c core.fileMode=false status --porcelain --untracked-files=no)" ]; then
        echo "REFUSED: local changes in $REPO_DIR (commit, stash or copy them, or use --force):" >&2
        git -c core.fileMode=false status --short --untracked-files=no >&2
        exit 5
    fi
    if ! { git checkout main && git fetch origin && git reset --hard origin/main; }; then die "git update failed"; fi
    chmod a+rx ./*.py 2>/dev/null
    echo "OK: $REPO_DIR at $(git rev-parse --short HEAD)"
}

# install-completions: the completion files of completions/bash and completions/zsh, copied to the system folders (root only).
cmd_install_completions() {
    [ "$(id -u)" -eq 0 ] || die "$(t "--install-completions needs root (it writes the completion folders)" "--install-completions needs root (it writes the completion folders)")"
    local src="$REPO_DIR/completions" bash_dir zsh_dir n=0 f
    bash_dir="${RLQ_BASH_COMPLETION_DIR:-/etc/bash_completion.d}"
    zsh_dir="${RLQ_ZSH_COMPLETION_DIR:-/usr/local/share/zsh/site-functions}"
    [ -d "$src/bash" ] && [ -d "$src/zsh" ] || die "$(t "$src introuvable (mettre le dépôt à jour : rlq.sh --fetch)" "$src not found (update the repository: rlq.sh --fetch)")"
    mkdir -p "$bash_dir" "$zsh_dir" || die "$(t "impossible de créer $bash_dir ou $zsh_dir" "cannot create $bash_dir or $zsh_dir")"
    for f in "$src"/bash/*; do
        [ -f "$f" ] || continue
        install -m 644 "$f" "$bash_dir/$(basename "$f")" || die "cannot write $bash_dir/$(basename "$f")"
        n=$((n + 1))
    done
    for f in "$src"/zsh/_*; do
        [ -f "$f" ] || continue
        install -m 644 "$f" "$zsh_dir/$(basename "$f")" || die "cannot write $zsh_dir/$(basename "$f")"
        n=$((n + 1))
    done
    [ "$n" -gt 0 ] || die "$(t "aucun fichier de complétion dans $src" "no completion file in $src")"
    printf '%s\n' "$(t "OK : $n fichiers de complétion installés dans $bash_dir et $zsh_dir" "OK: $n completion files installed in $bash_dir and $zsh_dir")"
}

# install: PATH and aliases for every login shell (root only).
cmd_install() {
    [ "$(id -u)" -eq 0 ] || die "--install needs root (it writes $PROFILE_FILE)"
    local tmp
    tmp="$(mktemp "${PROFILE_FILE}.XXXXXX")" || die "cannot write $PROFILE_FILE"
    cat > "$tmp" <<EOF
# rlq-admin-tools: written by $REPO_DIR/$SCRIPT_NAME --install (do not edit by hand, rerun --install instead)
case ":\$PATH:" in
    *:$REPO_DIR:*) ;;
    *) PATH="\$PATH:$REPO_DIR" ;;
esac
export PATH
alias rlq_fetch='$REPO_DIR/$SCRIPT_NAME --fetch'
alias rlq_status='$REPO_DIR/$SCRIPT_NAME --status'
alias rlq_version='$REPO_DIR/$SCRIPT_NAME --version'
EOF
    if ! chmod 644 "$tmp" || ! mv -f "$tmp" "$PROFILE_FILE"; then rm -f "$tmp"; die "cannot write $PROFILE_FILE"; fi
    echo "OK: $PROFILE_FILE written (PATH with $REPO_DIR, aliases rlq_fetch, rlq_status, rlq_version)"
}

cmd_status() {
    cd "$REPO_DIR" || die "$REPO_DIR not found"
    git log -1 --oneline
    git status --short --branch
}

cmd_version() {
    echo "$SCRIPT_NAME $SCRIPT_VERSION"
    if [ -d "$REPO_DIR/.git" ]; then
        echo "repository: $(git -C "$REPO_DIR" log -1 --format='%h %s')"
    fi
}

# menu: dialog menu for the volunteers. Each choice runs a command, then the menu comes back.
DIALOG_BIN="${RLQ_DIALOG:-dialog}"

pause() {
    echo
    { tty_ligne; read -e -r -p "$(t "Entrée pour revenir au menu " "Press Enter to return to the menu ")" _; } </dev/tty || true
}

# run_in_repo PROGRAM ARGS...: runs a program of the repository when it exists, otherwise says so.
run_in_repo() {
    local program="$1"; shift
    if [ -x "$REPO_DIR/$program" ] || [ -f "$REPO_DIR/$program" ]; then
        (cd "$REPO_DIR" && "$@") || true
    else
        echo "$program not found in $REPO_DIR (update the tools first: rlq_fetch)"
    fi
}

# applicable: the programs that can run on this machine. Only the presence of the software is checked (nothing is started).
# Each entry: PROGRAM|PLATFORM[,PLATFORM...]. The program is applicable when at least one of its platforms is installed.
# A program whose platforms are all absent is listed with the reason; a program without an entry is unclassified.
APPLICABLE_TABLE=(
    "nginx-hardening.sh|nginx"
    "nginx-log-audit.sh|nginx"
    "nginx-link-page.sh|nginx"
    "odoo-backup.sh|odoo"
    "odoo-sql-maint.sh|odoo"
    "odoo-update-module.sh|odoo"
    "odoo-warmup.py|odoo"
    "odoo-mail-retry.py|odoo"
    "odoo-chat-post.py|odoo"
    "odoo-docs.py|odoo"
    "db-anonymize.py|odoo"
    "yunohost-check.sh|yunohost"
    "app-log-live.py|odoo,bbb"
    "attack-daily-report.py|linux"
    "admin-menu.sh|linux"
    "collect-all-advise.sh|proxmox"
    "collect-daily-to-send.sh|proxmox"
    "sqli-investigate.py|nginx"
    "web-monitor.py|nginx"
    "zip-versions.py|odoo"
    "app-health-check.py|odoo,bbb"
    "app-log-check.py|odoo,bbb"
    "linux-scores.py|proxmox"
    "pve-security-audit.py|proxmox"
    "pve-watch.py|proxmox"
    "pve-ban-sync.py|proxmox"
    "pve-config-sync.py|proxmox"
    "pve-dashboard.py|proxmox"
    "glances-events.py|proxmox"
    "host-perf-audit.py|proxmox"
    "system-hardening.sh|linux"
    "sync-crowdsec-blocklist.sh|linux"
)

# platform_present PLATFORM: 0 when the software of that platform is installed here. 1.16: the folders are looked for under
# RLQ_PLATFORM_ROOT (empty: /), so that the test suite can check the "absent" case on a server that has Odoo or BigBlueButton.
platform_present() {
    local r="${RLQ_PLATFORM_ROOT:-}"
    case "$1" in
        linux) [ "$(uname -s 2>/dev/null)" = "Linux" ] ;;
        nginx) command -v nginx >/dev/null 2>&1 ;;
        odoo) command -v odoo >/dev/null 2>&1 || command -v odoo-bin >/dev/null 2>&1 || compgen -G "$r/etc/odoo*" >/dev/null || [ -d "$r/opt/odoo" ] ;;
        proxmox) command -v pveversion >/dev/null 2>&1 || [ -d "$r/etc/pve" ] ;;
        yunohost) command -v yunohost >/dev/null 2>&1 || [ -d "$r/etc/yunohost" ] ;;
        bbb) command -v bbb-conf >/dev/null 2>&1 || [ -d "$r/etc/bigbluebutton" ] || [ -f "$r/usr/share/bbb-web/WEB-INF/classes/bigbluebutton.properties" ] ;;
        *) return 1 ;;
    esac
}

# platform_label PLATFORM: the name of the platform (the same in every language).
platform_label() {
    case "$1" in
        linux) echo "Linux" ;;
        nginx) echo "nginx" ;;
        odoo) echo "Odoo" ;;
        proxmox) echo "Proxmox" ;;
        yunohost) echo "YunoHost" ;;
        bbb) echo "BigBlueButton" ;;
        *) echo "$1" ;;
    esac
}

# plateformes_applicables LISTE: 0 when at least one platform of the comma-separated list is installed.
plateformes_applicables() {
    local plateforme
    local IFS=,
    for plateforme in $1; do
        platform_present "$plateforme" && return 0
    done
    return 1
}

# libelles_plateformes LISTE: the names of the platforms of the list, joined with " / ".
libelles_plateformes() {
    local plateforme resultat=""
    local IFS=,
    for plateforme in $1; do
        resultat+="${resultat:+ / }$(platform_label "$plateforme")"
    done
    echo "$resultat"
}

cmd_applicable() {
    local entry program plateforme label vert="" rouge="" fin="" connus=" " ici n_ok=0 n_non=0 n_hors=0 entrees=()
    cd "$REPO_DIR" || die "$REPO_DIR not found (clone it first)"
    if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then vert=$'\e[1;32m'; rouge=$'\e[1;31m'; fin=$'\e[0m'; fi
    ici="$(uname -s 2>/dev/null || echo unknown)"
    # 1.27: the three lists in alphabetical order (C locale, like --config-merge)
    while IFS= read -r entry; do entrees+=("$entry"); done < <(printf '%s\n' "${APPLICABLE_TABLE[@]}" | LC_ALL=C sort)
    echo "--applicable : $REPO_DIR ($ici)"
    tl "Peut tourner ici :" "Can run here :"
    for entry in "${entrees[@]}"; do
        program="${entry%%|*}"; plateforme="${entry#*|}"
        [ -f "./$program" ] || continue
        connus+="$program "
        label="$(libelles_plateformes "$plateforme")"
        if plateformes_applicables "$plateforme"; then
            n_ok=$((n_ok + 1))
            echo "  ${vert}[OK]${fin}     $program : $(t "$label présent" "$label installed")"
        else
            n_hors=$((n_hors + 1))
        fi
    done
    tl "Ne peut pas tourner ici :" "Cannot run here :"
    for entry in "${entrees[@]}"; do
        program="${entry%%|*}"; plateforme="${entry#*|}"
        [ -f "./$program" ] || continue
        label="$(libelles_plateformes "$plateforme")"
        if ! plateformes_applicables "$plateforme"; then
            echo "  ${rouge}[ATTN]${fin}   $program : $(t "$label absent" "$label not installed")"
        fi
    done
    tl "Non classés (aucune plateforme déclarée, à vérifier à la main) :" "Unclassified (no platform declared, check them by hand) :"
    while IFS= read -r program; do
        [ -f "$program" ] || continue
        [ "$program" = "$SCRIPT_NAME" ] && continue
        [[ "$connus" == *" $program "* ]] && continue
        n_non=$((n_non + 1))
        echo "  $program"
    done < <(printf '%s\n' *.sh *.py | LC_ALL=C sort)
    tl "Résumé : $n_ok pouvant tourner, $n_hors hors plateforme, $n_non non classé(s)" "Summary: $n_ok can run, $n_hors off platform, $n_non unclassified"
}

cmd_changelog() {
    local file="$REPO_DIR/CHANGELOG.md"
    [ -f "$file" ] || die "$file not found"
    awk '/^## rlq\.sh$/ {on=1; print; next} /^## / {on=0} on' "$file"
}

cmd_list() {
    if [ -x "$REPO_DIR/admin-menu.sh" ]; then
        (cd "$REPO_DIR" && ./admin-menu.sh --list) || true
    else
        echo "admin-menu.sh not found in $REPO_DIR (update the tools first: rlq_fetch)"
    fi
}

# config-merge-all: runs --config-merge of each program of the repository that handles it (the list is found in the sources).
# Exit 0 when every program merged, 1 when one refused (its problems are shown) or failed.
lancer_config_merge() {       # lancer_config_merge PROGRAMME: its exit code, its output on the standard output
    case "$1" in
        *.py) python3 "./$1" --config-merge ;;
        *) bash "./$1" --config-merge ;;
    esac
}

# move-old-config: the old versions left in /etc/default by the programs go to /etc/default/old-cfg (apps/_config.py --move-old).
cmd_move_old_config() {
    local folder="${NGINX_TOOLS_ETC_DEFAULT:-/etc/default}"
    [ -f "$REPO_DIR/apps/_config.py" ] || die "$(t "$REPO_DIR/apps/_config.py introuvable (mettre le dépôt à jour : rlq.sh --fetch)" "$REPO_DIR/apps/_config.py not found (update the repository: rlq.sh --fetch)")"
    [ -w "$folder" ] || die "$(t "--move-old-config demande les droits root (il écrit dans $folder)" "--move-old-config needs root (it writes in $folder)")"
    python3 "$REPO_DIR/apps/_config.py" --move-old --lang "$LANGUE"
}

# config_a_creer PROGRAMME: prints the missing platforms and returns 1 when PROGRAMME has no configuration file yet and cannot run on this
# machine (APPLICABLE_TABLE, same rule as --applicable): --config-merge then creates nothing. Otherwise 0: an existing file is always merged,
# and so is the one of a program without an entry in the table.
config_a_creer() {
    local entry base="${1%.*}" f
    for f in "${NGINX_TOOLS_ETC_DEFAULT:-/etc/default}/$base.conf" "${HOME:-/root}/.$base.conf" "${HOME:-/root}/.$base.cfg"; do
        [ -e "$f" ] && return 0
    done
    for entry in "${APPLICABLE_TABLE[@]}"; do
        [ "${entry%%|*}" = "$1" ] || continue
        plateformes_applicables "${entry#*|}" && return 0
        libelles_plateformes "${entry#*|}"
        return 1
    done
    return 0
}

cmd_config_merge_all() {
    local f name rc out absentes n_hors=0 n_ok=0 n_same=0 n_refus=0 n_erreur=0 vert="" rouge="" jaune="" fin=""
    cd "$REPO_DIR" || die "$REPO_DIR not found (clone it first)"
    if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then vert=$'\e[1;32m'; rouge=$'\e[1;31m'; jaune=$'\e[1;33m'; fin=$'\e[0m'; fi
    echo "--config-merge : $REPO_DIR"
    if [ -f apps/_config.py ] && [ -w "${NGINX_TOOLS_ETC_DEFAULT:-/etc/default}" ]; then cmd_move_old_config || true; fi
    # 1.12: every program of the repository (.sh, .py, and the programs without extension whose first line is a shell or Python
    # interpreter), in alphabetical order (C locale). A program without --config-merge is listed too: nothing is silently left out.
    local programmes=() name
    while IFS= read -r name; do programmes+=("$name"); done < <(
        for f in ./*; do
            [ -f "$f" ] || continue
            name="${f#./}"
            [ "$name" = "$SCRIPT_NAME" ] && continue
            case "$name" in
                *.sh|*.py) ;;
                *) head -n 1 "$f" 2>/dev/null | grep -q -E '^#!.*(bash|sh|python3)' || continue ;;
            esac
            echo "$name"
        done | LC_ALL=C sort
    )
    for name in "${programmes[@]}"; do
        if ! grep -q -E 'config-merge|config_fusion_si_demande|fusionner_cli' "$name"; then
            echo "[--]     $name : $(t "pas de --config-merge (aucune configuration à fusionner)" "no --config-merge (no configuration to merge)")"
            continue
        fi
        if ! absentes="$(config_a_creer "$name")"; then       # 1.26
            n_hors=$((n_hors + 1))
            echo "[--]     $name : $(t "$absentes absent, aucune configuration créée" "$absentes not installed, no configuration created")"
            continue
        fi
        rc=0
        out="$(lancer_config_merge "$name" 2>&1)" || rc=$?
        if [ "$rc" -eq 0 ] && [[ "$out" == *"déjà à jour, rien n'est écrit"* || "$out" == *"already up to date, nothing written"* ]]; then
            n_same=$((n_same + 1))
            echo "${vert}[OK]${fin}     $name : $(t "déjà à jour, aucune copie" "already up to date, no copy")"
        elif [ "$rc" -eq 0 ]; then
            n_ok=$((n_ok + 1))
            echo "${vert}[OK]${fin}     $name : $(t "configuration fusionnée" "configuration merged")"
        elif [ "$rc" -eq 1 ]; then
            n_refus=$((n_refus + 1))
            echo "${rouge}[REFUS]${fin}  $name : $(t "fusion refusée, rien n'est écrit" "merge refused, nothing written")"
            printf '%s\n' "$out" | sed 's/^/    /' >&2
        else
            n_erreur=$((n_erreur + 1))
            echo "${rouge}[ERREUR]${fin} $name : $(t "code" "exit code") $rc"
            printf '%s\n' "$out" | sed 's/^/    /' >&2
        fi
    done
    tl "Résumé : $n_ok fusionnée(s), $n_same déjà à jour, $n_hors hors plateforme, ${jaune}$n_refus refusée(s)${fin}, ${rouge}$n_erreur erreur(s)${fin}" "Summary: $n_ok merged, $n_same already up to date, $n_hors off platform, ${jaune}$n_refus refused${fin}, ${rouge}$n_erreur error(s)${fin}"
    [ $((n_refus + n_erreur)) -eq 0 ]
}

# --- 1.28: first-setup: a new BigBlueButton server, from the git clone to a working suite -------------------------------------------------------
# Each step: ID|FRENCH|ENGLISH. The order matters: the trusted address first, so that no ban reaches the administrator; the ufw hook after the first
# download of the list it restores. A step already done is skipped, so the option can be run again at any time.
FIRST_SETUP_STEPS=(
    "path|PATH et alias pour tous les comptes|PATH and aliases for every account"
    "completions|Complétion des commandes (touche Tab)|Completion of the commands (Tab key)"
    "config|Fichiers de configuration de /etc/default|Configuration files of /etc/default"
    "white-list|Votre adresse dans la liste blanche (jamais bannie)|Your address in the white list (never banned)"
    "system|Système : mises à jour de sécurité, auditd, AIDE, fail2ban, avis quotidien|System: security updates, auditd, AIDE, fail2ban, daily notice"
    "nginx|nginx : règles de sécurité, bannissement des sondes, journaux 6 mois, courriel|nginx: security rules, ban of the probes, logs 6 months, e-mail"
    "crowdsec|Liste d'attaquants de CrowdSec : premier téléchargement, puis chaque heure|CrowdSec list of attackers: first download, then every hour"
    "ufw-hook|Liste de CrowdSec remise à chaque démarrage d'ufw|CrowdSec list restored each time ufw starts"
    "ban-expiry|Levée quotidienne des bannissements échus|Daily lift of the expired bans"
    "monitor|Surveillance toutes les heures, et visites de BigBlueButton gardées 180 jours|Monitoring every hour, and visits of BigBlueButton kept 180 days"
)

# first_setup_commands ID: the commands of a step, one per line (program of the repository, then its options). Fixed texts only: nothing typed gets here.
first_setup_commands() {
    case "$1" in
        path) echo "rlq.sh --install" ;;
        completions) echo "rlq.sh --install-completions" ;;
        config) echo "rlq.sh --config-merge" ;;
        system) echo "system-hardening.sh --update" ;;
        nginx) echo "nginx-hardening.sh --update" ;;
        crowdsec) printf '%s\n' "sync-crowdsec-blocklist.sh" "sync-crowdsec-blocklist.sh --install-cron" ;;
        ufw-hook) echo "sync-crowdsec-blocklist.sh --ufw-hook" ;;
        ban-expiry) echo "nginx-log-audit.sh --unban-expired --yes --no-prompt" ;;
        monitor) echo "web-monitor.py --install-timer --interval-hours 1" ;;
    esac
}

# first_setup_done ID: 0 when the result of the step is on this machine (a file is checked, never the exit code of a program).
first_setup_done() {
    local r="${RLQ_PLATFORM_ROOT:-}"
    case "$1" in
        path) [ -f "$PROFILE_FILE" ] ;;
        completions) [ -e "${RLQ_BASH_COMPLETION_DIR:-/etc/bash_completion.d}/web-monitor.py" ] ;;
        config) [ -f "$r/etc/default/web-monitor.conf" ] ;;      # --config-merge creates it on every nginx server
        white-list) grep -qE '^[[:space:]]*[^#[:space:]]' "$r/etc/default/nginx-tools-white-list.conf" 2>/dev/null ;;
        system) [ -f "$r/etc/systemd/system/system-hardening-notify.timer" ] ;;
        nginx) [ -f "$r/etc/bigbluebutton/nginx/zz-nginx-hardening-security.nginx" ] ;;
        crowdsec) [ -f "$r/etc/cron.d/sync-crowdsec-blocklist" ] ;;
        ufw-hook) grep -qF "BEGIN sync-crowdsec-blocklist" "$r/etc/ufw/after.init" 2>/dev/null ;;
        ban-expiry) [ -f "$r/etc/cron.d/nginx-log-audit-expiry" ] ;;
        monitor) [ -f "$r/etc/systemd/system/web-monitor.timer" ] ;;
        *) return 1 ;;
    esac
}

# first_setup_label ENTRY: the text of a step in the chosen language.
first_setup_label() {
    local texts="${1#*|}"
    t "${texts%%|*}" "${texts#*|}"
}

# first_setup_white_list: asks for the address of the administrator (the one of this ssh session is proposed) and adds it to the white list.
first_setup_white_list() {
    local file="${RLQ_PLATFORM_ROOT:-}/etc/default/nginx-tools-white-list.conf" found address name model
    found="${SSH_CONNECTION:-}"; found="${found%% *}"
    # sudo removes SSH_CONNECTION: the address is then the one of this terminal
    [ -n "$found" ] || found="$(who -m --ips 2>/dev/null | awk '{print $NF}' | tr -d '()')"
    python3 -c 'import ipaddress,sys; ipaddress.ip_address(sys.argv[1])' "$found" 2>/dev/null || found=""
    { tty_ligne; read -e -r -p "  $(t "Votre adresse IP" "Your IP address")${found:+ [$found]} : " address; } </dev/tty || address=""
    address="${address:-$found}"
    if ! python3 -c 'import ipaddress,sys; ipaddress.ip_network(sys.argv[1])' "$address" 2>/dev/null; then
        tl "  Adresse absente ou invalide : rien n'est écrit. À faire à la main dans $file, une adresse par ligne." \
           "  Address missing or invalid: nothing written. To do by hand in $file, one address per line."
        return 0
    fi
    { tty_ligne; read -e -r -p "  $(t "Nom de ce lieu ou de cette personne" "Name of this place or person") : " name; } </dev/tty || name=""
    name="$(printf '%s' "$name" | tr -d '#[]\000-\037\177')"
    mkdir -p "${file%/*}" || return 1
    if [ ! -f "$file" ]; then
        model="$REPO_DIR/doc/$LANGUE/nginx-tools-white-list.conf.example"
        if [ -f "$model" ]; then cat "$model" > "$file" || return 1; fi
    fi
    printf '%-18s  # %s\n' "$address" "${name:-admin}" >> "$file" || return 1
    chmod 644 "$file"
    echo "  $file : $address"
}

# first_setup_after: what no program can do from here.
first_setup_after() {
    echo
    tl "À faire ensuite, à la main :" "To do next, by hand:"
    tl "  Sur ce serveur :" "  On this server:"
    echo "    bbb-conf --check"
    echo "    sudo $REPO_DIR/web-monitor.py --dry-run"
    tl "    une réunion d'essai (micro, caméra, partage d'écran), et un redémarrage si le système le demande" \
       "    a test meeting (microphone, camera, screen sharing), and a reboot if the system asks for it"
    tl "  Sur l'hôte Proxmox, si ce serveur est une de ses machines (NNN : son numéro) :" "  On the Proxmox host, if this server is one of its guests (NNN: its number):"
    echo "    sudo $REPO_DIR/pve-config-sync.py --guests NNN"
    tl "    ajouter la machine aux sauvegardes, et le compte de collecte (doc/fr/40-bbb-first-setup.md)" \
       "    add the guest to the backups, and the collect account (doc/en/40-bbb-first-setup.md)"
    tl "  Après chaque bbb-install.sh :" "  After each bbb-install.sh:"
    echo "    sudo $REPO_DIR/nginx-hardening.sh --update"
}

# first-setup: shows the steps, then runs those that remain, one question for each. Without root or without a terminal: the list only.
cmd_first_setup() {
    local entry id label n=0 rc line vert="" jaune="" rouge="" fin="" rep stopped=no todo=0 left=0 words=() lines=()
    platform_present bbb || die "$(t "--first-setup est prévu pour un serveur BigBlueButton, absent ici : installer d'abord BigBlueButton (bbb-install.sh), puis relancer" "--first-setup is for a BigBlueButton server, not found here: install BigBlueButton first (bbb-install.sh), then run this again")"
    cd "$REPO_DIR" || die "$REPO_DIR not found (clone it first)"
    if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then vert=$'\e[1;32m'; jaune=$'\e[1;33m'; rouge=$'\e[1;31m'; fin=$'\e[0m'; fi
    tl "Première installation de la suite sur ce serveur BigBlueButton :" "First setup of the suite on this BigBlueButton server:"
    for entry in "${FIRST_SETUP_STEPS[@]}"; do
        n=$((n + 1)); id="${entry%%|*}"; label="$(first_setup_label "$entry")"
        if first_setup_done "$id"; then
            echo "  ${vert}[OK]${fin}    $n. $label"
        else
            todo=$((todo + 1))
            echo "  ${jaune}[TODO]${fin}  $n. $label"
            while IFS= read -r line; do echo "              sudo $REPO_DIR/$line"; done < <(first_setup_commands "$id")
        fi
    done
    if [ "$todo" -eq 0 ]; then tl "Tout est en place." "Everything is in place."; first_setup_after; return 0; fi
    if [ "$(id -u)" -ne 0 ] || [ ! -t 1 ] || ! { : </dev/tty; } 2>/dev/null; then
        tl "Rien n'est lancé : relancer en root dans un terminal, ou lancer ces commandes dans cet ordre." "Nothing is run: run this again as root on a terminal, or run these commands in this order."
        return 0
    fi
    n=0
    for entry in "${FIRST_SETUP_STEPS[@]}"; do
        n=$((n + 1)); id="${entry%%|*}"; label="$(first_setup_label "$entry")"
        first_setup_done "$id" && continue
        echo
        { tty_ligne; read -e -r -p "$n. $label : $(t "faire cette étape ? [O/n/q]" "do this step? [Y/n/q]") " rep; } </dev/tty || rep=q
        case "$rep" in
            [nN]*) tl "  passée" "  skipped"; continue ;;
            [qQ]*) stopped=yes; break ;;
        esac
        rc=0
        if [ "$id" = white-list ]; then
            first_setup_white_list || rc=$?
        else
            mapfile -t lines < <(first_setup_commands "$id")
            for line in "${lines[@]}"; do
                read -r -a words <<< "$line"
                echo "+ $REPO_DIR/$line"
                case "${words[0]}" in
                    *.py) NGINX_TOOLS_LANG="$LANGUE" python3 "$REPO_DIR/${words[0]}" "${words[@]:1}" </dev/tty || rc=$? ;;
                    *) NGINX_TOOLS_LANG="$LANGUE" bash "$REPO_DIR/${words[0]}" "${words[@]:1}" </dev/tty || rc=$? ;;
                esac
            done
        fi
        if first_setup_done "$id"; then
            if [ "$rc" -eq 0 ]; then echo "${vert}[OK]${fin} $label"
            else echo "${jaune}[ATTN]${fin} $label : $(t "en place, mais une commande a fini avec le code $rc (lire ses messages ci-dessus)" "in place, but a command ended with code $rc (read its messages above)")"; fi
        elif [ "$id" != white-list ] || [ "$rc" -ne 0 ]; then
            echo "${rouge}[FAIL]${fin} $label : $(t "résultat absent (code $rc, lire les messages ci-dessus)" "result missing (code $rc, read the messages above)")"
        fi
    done
    echo
    tl "Bilan :" "Result:"
    n=0
    for entry in "${FIRST_SETUP_STEPS[@]}"; do
        n=$((n + 1)); label="$(first_setup_label "$entry")"
        if first_setup_done "${entry%%|*}"; then echo "  ${vert}[OK]${fin}    $n. $label"; else left=$((left + 1)); echo "  ${jaune}[TODO]${fin}  $n. $label"; fi
    done
    if [ "$stopped" = yes ]; then tl "Arrêté à votre demande : relancer --first-setup pour continuer." "Stopped as you asked: run --first-setup again to go on."; fi
    first_setup_after
    [ "$left" -eq 0 ]
}

cmd_menu() {
    if ! command -v "$DIALOG_BIN" >/dev/null 2>&1; then
        t "dialog est absent. L'installer en root : apt-get install -y dialog" "dialog is missing. Install it as root: apt-get install -y dialog" >&2; echo >&2
        exit 2
    fi
    [ -r /dev/tty ] && [ -w /dev/tty ] || { usage; exit 2; }
    local choice rc tmp
    tmp="$(mktemp)" || die "no temporary file"
    trap 'rm -f "$tmp"' RETURN
    while true; do
        rc=0
        "$DIALOG_BIN" --output-fd 3 --title "$(t "Rencontres Linux Québec - outils" "Rencontres Linux Québec - tools")" \
            --menu "$(t "Choisir une action" "Choose an action")" 22 74 12 \
            fetch    "$(t "Mettre à jour les outils (rlq_fetch)" "Update the tools (rlq_fetch)")" \
            admin    "$(t "Menu d'administration (admin-menu.sh)" "Administration menu (admin-menu.sh)")" \
            security "$(t "Audit de sécurité Proxmox" "Proxmox security audit")" \
            hourly   "$(t "Rapport d'attaques horaire (attack-daily-report --hourly)" "Hourly attack report (attack-daily-report --hourly)")" \
            perf     "$(t "Mesure de performance Proxmox" "Proxmox performance check")" \
            list     "$(t "Programmes et versions" "Programs and versions")" \
            status   "$(t "État du dépôt" "Repository status")" \
            version  "$(t "Versions des outils" "Tool versions")" \
            changelog "$(t "Journal des changements" "Change log")" \
            install  "$(t "Alias et PATH pour tous (root)" "PATH and aliases for all (root)")" \
            help     "$(t "Aide" "Help")" \
            quit     "$(t "Quitter" "Quit")" 3>"$tmp" || rc=$?
        [ "$rc" -eq 0 ] || break
        choice="$(cat "$tmp")"
        clear 2>/dev/null || true
        case "$choice" in
            fetch)
                rc=0
                (cmd_fetch no) || rc=$?
                if [ "$rc" -ne 0 ]; then
                    if [ "$rc" -eq 5 ]; then
                        if "$DIALOG_BIN" --yesno "$(t "Modifications locales dans $REPO_DIR : elles seront perdues.\nForcer la mise à jour ?" "Local changes in $REPO_DIR will be lost.\nForce the update?")" 9 70; then
                            cmd_fetch yes || true
                        fi
                    fi
                fi
                pause ;;
            admin) run_in_repo admin-menu.sh ./admin-menu.sh; pause ;;
            security) run_in_repo pve-security-audit.py ./pve-security-audit.py --menu; pause ;;
            hourly) run_in_repo attack-daily-report.py ./attack-daily-report.py --hourly; pause ;;
            perf) run_in_repo host-perf-audit.py ./host-perf-audit.py --menu; pause ;;
            list) cmd_list; pause ;;
            status) cmd_status || true; pause ;;
            version) cmd_version; pause ;;
            changelog) cmd_changelog | less 2>/dev/null || cmd_changelog; pause ;;
            install)
                if [ "$(id -u)" -eq 0 ]; then (cmd_install) || true
                else tl "Lancer en root : sudo $REPO_DIR/$SCRIPT_NAME install" "Run as root: sudo $REPO_DIR/$SCRIPT_NAME install"; fi
                pause ;;
            help) usage; pause ;;
            quit) break ;;
        esac
    done
}

command_name=""
force="no"
langue_option=""
while [ $# -gt 0 ]; do
    arg="$1"; shift
    case "$arg" in
        --applicable) command_name="applicable" ;;
        --changelog) command_name="changelog" ;;
        --config-merge|--config-merge-all) command_name="config-merge-all" ;;
        --fetch) command_name="fetch" ;;
        --first-setup) command_name="first-setup" ;;
        --force) force="yes" ;;
        --help|-h) usage; exit 0 ;;
        --install) command_name="install" ;;
        --install-completions) command_name="install-completions" ;;
        --lang) [ $# -gt 0 ] || die "--lang needs a value: en or fr"; langue_option="$1"; shift ;;
        --lang=*) langue_option="${arg#--lang=}" ;;
        --list) command_name="list" ;;
        --menu) command_name="menu" ;;
        --move-old-config) command_name="move-old-config" ;;
        --status) command_name="status" ;;
        --version) command_name="version" ;;
        fetch|install|list|menu|status|version|changelog)          # words without --: still accepted, with a warning
            echo "WARNING: '$arg' without -- is deprecated, use --$arg" >&2
            command_name="$arg" ;;
        *) echo "ERROR: unknown argument: $arg" >&2; usage >&2; exit 2 ;;
    esac
done

case "$langue_option" in
    ""|fr|en) ;;
    *) die "--lang expects en or fr (got: $langue_option)" ;;
esac
choisir_langue "$langue_option"

if [ -z "$command_name" ]; then
    if [ -t 0 ] && [ -t 1 ]; then command_name="menu"; else usage; exit 0; fi
fi

case "$command_name" in
    menu) cmd_menu ;;
    move-old-config) cmd_move_old_config ;;
    fetch) cmd_fetch "$force" ;;
    first-setup) cmd_first_setup ;;
    install) cmd_install ;;
    install-completions) cmd_install_completions ;;
    list) cmd_list ;;
    status) cmd_status ;;
    version) cmd_version ;;
    changelog) cmd_changelog ;;
    applicable) cmd_applicable ;;
    config-merge-all) cmd_config_merge_all ;;
esac
