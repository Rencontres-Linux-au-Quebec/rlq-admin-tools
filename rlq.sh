#!/bin/bash
# rlq.sh - everyday commands of the Rencontres Linux Québec admin tools (repository rlq-admin-tools).
# Options (all start with --): --applicable (the programs that can run on this machine), --changelog, --config-merge (--config-merge of every program that has it; --config-merge-all
# is accepted too), --fetch (update
# to origin/main), --first-setup (every step of a new server, or the check of one: any Linux, with more steps for BigBlueButton, Odoo, Proxmox and YunoHost; --check: the check only), --force, --help, --install (PATH and aliases for every user), --install-completions (bash and zsh completion files, root), --lang (en or fr), --list (the administration programs and their
# versions), --menu (dialog menu, also the default on a terminal), --move-old-config (old versions of the files of /etc/default to old-cfg), --status, --version.
# Options: --help, --version. Environment (tests only): RLQ_ADMIN_DIR, RLQ_PROFILE_FILE, RLQ_ZSHRC_FILE, RLQ_DIALOG,
# RLQ_BASH_COMPLETION_DIR, RLQ_ZSH_COMPLETION_DIR.
#
# Configuration: only LANGUAGE (en, fr or auto), read from /etc/default/app-default.conf, then ~/.app-default.conf
# (the last one read wins). --lang overrides it. The messages are shown in one language only.
# The script reads nothing else than the repository it lives in.
# The aliases are written by "install" to /etc/profile.d/rlq-admin-tools.sh (login shells of every user).

SCRIPT_VERSION="1.49.20270102.142042"
SCRIPT_NAME="rlq.sh"
REPO_DIR="${RLQ_ADMIN_DIR:-/opt/rlq-admin-tools}"
PROFILE_FILE="${RLQ_PROFILE_FILE:-/etc/profile.d/rlq-admin-tools.sh}"
ZSHRC_FILE="${RLQ_ZSHRC_FILE:-/etc/zsh/zshrc}"          # 1.31: zsh never reads /etc/profile.d
if [[ -z "${RLQ_ZSHRC_FILE:-}" && ! -d /etc/zsh && -f /etc/zshrc ]]; then ZSHRC_FILE=/etc/zshrc; fi      # 1.39: Fedora, RHEL, openSUSE
if [[ -r "$REPO_DIR/apps/_i18n.sh" ]]; then
    # shellcheck source=/dev/null  # shared library shipped next to the program (tty_ligne: erase key of the questions)
    . "$REPO_DIR/apps/_i18n.sh"
fi
declare -F tty_ligne >/dev/null || tty_ligne() { :; }   # apps/_i18n.sh absent: no terminal preparation
if [[ -r "$REPO_DIR/apps/_requis.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program (package manager of the distribution)
    . "$REPO_DIR/apps/_requis.sh"
else
    requis_gestionnaire() { command -v apt-get >/dev/null 2>&1 && echo apt-get; return 0; }
    requis_commande() { echo "apt-get install $*"; }
fi
# Common option --color WHEN (apps/_color.sh): COLOR_ON=1 when the colors are written (--color, NO_COLOR, COLOR, then the terminal).
COLOR_ON=0
if [[ -r "$REPO_DIR/apps/_color.sh" ]]; then
    # shellcheck source=/dev/null  # library shipped next to the program
    . "$REPO_DIR/apps/_color.sh"
    color_decide rlq "$@"
elif [[ -t 1 && -z "${NO_COLOR:-}" ]]; then COLOR_ON=1; fi

usage() {
    local texte
    texte="$(usage_texte)"
    if [ "$COLOR_ON" = 1 ]; then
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
  --check             with --first-setup: the check only, nothing is asked, nothing is changed
  --color WHEN        colors: auto = on a terminal only (default); always = also in a pipe or a file
                      (--color always | less -R); never = none (key COLOR of app-default.conf)
  --config-merge      rlq.sh has no configuration of its own: --config-merge of every program of the repository that
                      has it (root for /etc/default; each program keeps a copy in /etc/default/old-cfg before it
                      writes, and writes nothing when it refuses). No file is created for a
                      program that cannot run here (--applicable). --config-merge-all is accepted too.
  --fetch             update $REPO_DIR to origin/main (checkout main, fetch, reset --hard, chmod a+rx *.py), and
                      the completion files already installed (root)
  --first-setup       a new server, after the git clone, or the check of a server already set up. Any Linux; detects
                      BigBlueButton, Odoo, Proxmox and YunoHost, which have more steps. Shows the state of
                      each step (update from GitHub, configuration, hardening, bans, timers, backups), then runs those that
                      remain, one question for each (root, on a terminal; otherwise the
                      state and the commands only). Exit code 1 when something remains.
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

Aliases after "--install" (new session, bash or zsh; or now: source $PROFILE_FILE):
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

# commit_info (1.47): "(DATE) PR #N: TITLE" of a commit, in local time: commit_info COMMIT GIT-COMMAND...; nothing when the commit is not in the repository.
# 1.49: the number and the title of the pull request: a title begins with the program and its version. GitHub writes them in the merge commit ("Merge pull
# request #N from BRANCH", then the title), or in a squashed one ("TITLE (#N)"). Any other commit: its own title.
commit_info() {
    local commit="$1" date title body number=""; shift
    { IFS= read -r date; IFS= read -r title; IFS= read -r body; } < <("$@" log -1 --date=format-local:'%Y-%m-%d %H:%M:%S' --format='%cd%n%s%n%b' "$commit" -- 2>/dev/null)
    [ -n "$date" ] || return 0
    if [[ "$title" =~ ^Merge\ pull\ request\ \#([0-9]+)\ from\  ]]; then number="${BASH_REMATCH[1]}"; title="$body"
    elif [[ "$title" =~ ^(.*)\ \(\#([0-9]+)\)$ ]]; then number="${BASH_REMATCH[2]}"; title="${BASH_REMATCH[1]}"; fi
    printf '%s' "($date)${number:+ PR #$number}"
    if [ -n "$title" ]; then printf '%s' "${number:+$(t " :" ":")} ${title//[[:cntrl:]]/}"; fi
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
    echo "OK: $REPO_DIR at $(git rev-parse --short HEAD) $(commit_info HEAD git)"
    completions_refresh
    units_notice
}

# 1.33: units_to_write: one line per service installed here that is not the one of the programs of today (apps/_units.py): SERVICE|DIFFERENCE|COMMAND.
units_to_write() {
    [ -f "$REPO_DIR/apps/_units.py" ] && command -v python3 >/dev/null 2>&1 || return 0
    python3 -I "$REPO_DIR/apps/_units.py" "${RLQ_PLATFORM_ROOT:-}/etc/systemd/system" 2>/dev/null || true
}

# units_notice: after --fetch, the services that keep the settings of an older version, with their commands. Nothing is written.
units_notice() {
    local rows unit diff command
    rows="$(units_to_write)"
    [ -n "$rows" ] || return 0
    echo
    tl "[ATTN] Services installés avec d'anciens réglages : la mise à jour des programmes ne les réécrit pas. À lancer :" \
       "[ATTN] Services installed with old settings: the update of the programs does not write them again. To run:"
    while IFS='|' read -r unit diff command; do
        echo "  $unit   ($diff)"
        echo "      sudo $REPO_DIR/$command"
    done <<< "$rows"
}

# completions_installed, completions_stale (1.42): the files of --install-completions are there; one of them is missing or is not the one of the repository.
completions_installed() { [ -e "${RLQ_BASH_COMPLETION_DIR:-/etc/bash_completion.d}/rlq.sh" ]; }

completions_stale() {
    local f zsh_dir="${RLQ_ZSH_COMPLETION_DIR:-/usr/local/share/zsh/site-functions}"
    for f in "$REPO_DIR"/completions/bash/*; do
        [ ! -f "$f" ] || cmp -s "$f" "${RLQ_BASH_COMPLETION_DIR:-/etc/bash_completion.d}/${f##*/}" || return 0
    done
    for f in "$REPO_DIR"/completions/zsh/_*; do
        [ ! -f "$f" ] || cmp -s "$f" "$zsh_dir/${f##*/}" || return 0
    done
    return 1
}

# completions_refresh (1.42): after --fetch, the installed files follow the programs. Never installed: nothing is written, --first-setup offers it.
completions_refresh() {
    completions_installed && completions_stale || return 0
    if [ "$(id -u)" -eq 0 ]; then
        (cmd_install_completions) || true
        tl "Complétion (touche Tab) : ouvrir une nouvelle session pour les nouvelles options." "Completion (Tab key): open a new session for the new options."
    else
        tl "[ATTN] Complétion (touche Tab) d'une autre version. À lancer : sudo $REPO_DIR/$SCRIPT_NAME --install-completions" \
           "[ATTN] Completion (Tab key) of another version. To run: sudo $REPO_DIR/$SCRIPT_NAME --install-completions"
    fi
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
    install_zsh
}

# 1.31: zsh_missing: 0 when zsh is installed here and its common file does not read PROFILE_FILE yet.
zsh_missing() {
    [ -d "${ZSHRC_FILE%/*}" ] && ! grep -qF "BEGIN rlq-admin-tools" "$ZSHRC_FILE" 2>/dev/null
}

# 1.31: a block at the end of /etc/zsh/zshrc, read by every interactive zsh, login or not. The rest of the file is kept as it is.
install_zsh() {
    zsh_missing || return 0
    printf '%s\n' "" "# BEGIN rlq-admin-tools (written by $REPO_DIR/$SCRIPT_NAME --install: zsh does not read /etc/profile.d)" \
        "if [ -r $PROFILE_FILE ]; then . $PROFILE_FILE; fi" "# END rlq-admin-tools" >> "$ZSHRC_FILE" || die "cannot write $ZSHRC_FILE"
    echo "OK: $ZSHRC_FILE: block added for zsh (new session, or: source $PROFILE_FILE)"
}

cmd_status() {
    cd "$REPO_DIR" || die "$REPO_DIR not found"
    echo "$(git rev-parse --short HEAD) $(commit_info HEAD git)"
    git status --short --branch
}

cmd_version() {
    echo "$SCRIPT_NAME $SCRIPT_VERSION"
    if [ -d "$REPO_DIR/.git" ]; then
        echo "repository: $(git -C "$REPO_DIR" rev-parse --short HEAD) $(commit_info HEAD git -C "$REPO_DIR")"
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
    "app-log-live.py|odoo,bbb,proxmox,yunohost"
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
    "pve-nightly-update.py|proxmox"
    "glances-events.py|proxmox"
    "honeypot-sensor.py|linux"
    "host-perf-audit.py|proxmox"
    "convert-img.sh|linux"
    "system-hardening.sh|linux"
    "sync-crowdsec-blocklist.sh|linux"
)

# platform_present PLATFORM: 0 when the software of that platform is installed here. 1.16: the folders are looked for under
# RLQ_PLATFORM_ROOT (empty: /), so that the test suite can check the "absent" case on a server that has Odoo or BigBlueButton.
platform_present() {
    local r="${RLQ_PLATFORM_ROOT:-}"
    case "$1" in
        linux) [ "$(uname -s 2>/dev/null)" = "Linux" ] ;;
        plain) platform_present linux && ! plateformes_applicables "bbb,odoo,proxmox,yunohost" ;;      # 1.37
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
    if [ "$COLOR_ON" = 1 ]; then vert=$'\e[1;32m'; rouge=$'\e[1;31m'; fin=$'\e[0m'; fi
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
    awk '/^## rlq\.sh$/ {on=1; print; next} /^## / {on=0} on' "$file" | if [ "$COLOR_ON" = 1 ]; then
        sed -E $'s/^(### )([0-9][0-9.]*)/\\1\e[1;36m\\2\e[0m/' 2>/dev/null || true
    else
        cat 2>/dev/null || true
    fi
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
    if [ "$COLOR_ON" = 1 ]; then vert=$'\e[1;32m'; rouge=$'\e[1;31m'; jaune=$'\e[1;33m'; fin=$'\e[0m'; fi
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

# --- 1.28 / 1.29: first-setup: from the git clone to a working suite, and the check of a server already set up ----------------------------------
# Each step: ID|PLATFORMS|KIND|FRENCH|ENGLISH. PLATFORMS: those of platform_present that need it, separated by commas. KIND: need, or option (asked with
# "no" as the default answer, never counted as missing). 1.37: linux = every machine, plain = a Linux without any of the four applications. The order matters: the trusted address first, so that no ban reaches the administrator; the ufw
# hook after the first download of the list it restores. A step already done is skipped, so the option can be run again at any time.
# 1.42: update first: the other steps are then those of the programs of today.
FIRST_SETUP_STEPS=(
    "update|linux|need|Programmes de la suite à jour (GitHub)|Programs of the suite up to date (GitHub)"
    "path|linux|need|PATH et alias pour tous les comptes|PATH and aliases for every account"
    "completions|linux|need|Complétion des commandes (touche Tab)|Completion of the commands (Tab key)"
    "config|linux|need|Fichiers de configuration de /etc/default|Configuration files of /etc/default"
    "white-list|linux|need|Votre adresse dans la liste blanche (jamais bannie)|Your address in the white list (never banned)"
    "system|linux|need|Système : mises à jour de sécurité, auditd, AIDE, fail2ban, avis quotidien|System: security updates, auditd, AIDE, fail2ban, daily notice"
    "nginx|bbb,odoo,yunohost|need|nginx : règles de sécurité, bannissement des sondes, journaux 6 mois, courriel|nginx: security rules, ban of the probes, logs 6 months, e-mail"
    "crowdsec|bbb,odoo,proxmox,yunohost|need|Liste d'attaquants de CrowdSec : premier téléchargement, puis mise à jour automatique|CrowdSec list of attackers: first download, then automatic update"
    "crowdsec|plain|option|Liste d'attaquants de CrowdSec : premier téléchargement, puis mise à jour automatique|CrowdSec list of attackers: first download, then automatic update"
    "ufw-hook|bbb|need|Liste de CrowdSec remise à chaque démarrage d'ufw|CrowdSec list restored each time ufw starts"
    "ban-expiry|bbb,odoo,yunohost|need|Levée quotidienne des bannissements échus|Daily lift of the expired bans"
    "monitor|bbb,odoo,yunohost|need|Surveillance toutes les heures (web-monitor.py)|Monitoring every hour (web-monitor.py)"
    "app-log|bbb,odoo,proxmox,yunohost|need|Journal en direct des applications (app-log-live, service)|Live log of the applications (app-log-live, service)"
    "odoo-backup|odoo|need|Sauvegarde quotidienne d'Odoo (base et fichiers)|Daily backup of Odoo (database and files)"
    "odoo-warmup|odoo|need|Préchauffage d'Odoo après chaque démarrage|Warm-up of Odoo after each start"
    "pve-watch|proxmox|need|Surveillance de l'hôte et de ses machines toutes les 15 minutes|Watch of the host and its guests every 15 minutes"
    "collect|proxmox|need|Collecte quotidienne des journaux et des rapports (un seul fichier)|Daily collection of the logs and reports (a single file)"
    "backup-job|proxmox|need|Tâche de sauvegarde des machines dans Proxmox|Backup job of the guests in Proxmox"
    "units|linux|need|Services installés avec les réglages des programmes d'aujourd'hui|Services installed with the settings of the programs of today"
    "attack-hourly|bbb,odoo,yunohost,plain|option|Rapport d'attaques toutes les heures|Attack report every hour"
    "host-health|proxmox|option|Santé des disques et des machines toutes les heures (host-perf-audit.py)|Health of the disks and guests every hour (host-perf-audit.py)"
    "ban-sync|proxmox|option|Liste d'adresses bannies partagée (rapport seulement, tant que APPLY=yes n'est pas réglé)|Shared list of banned addresses (report only, until APPLY=yes is set)"
    "glances|proxmox|option|Événements de l'hôte Proxmox (glances-events, service)|Events of the Proxmox host (glances-events, service)"
    "pve-config|proxmox|option|Contrôle de la configuration des machines (pve-config-sync, minuterie)|Check of the configuration of the guests (pve-config-sync, timer)"
    "pve-nightly|proxmox|option|Mise à jour nocturne de Proxmox (pve-nightly-update, minuterie : mises à jour automatiques)|Nightly update of Proxmox (pve-nightly-update, timer: automatic updates)"
    "collect-advise|proxmox|option|Analyse de la collecte des machines (collect-all-advise, minuterie)|Analysis of the collection from the guests (collect-all-advise, timer)"
    "pve-cert|proxmox|option|Certificat Tailscale de Proxmox, renouvelé chaque jour (pve-watch-cert, minuterie)|Tailscale certificate of Proxmox, renewed every day (pve-watch-cert, timer)"
    "attack-daily|bbb,odoo,yunohost,plain|option|Rapport d'attaques chaque jour (attack-daily-report, minuterie)|Attack report every day (attack-daily-report, timer)"
    "odoo-wait|odoo|option|Arrêt propre d'Odoo avant un arrêt du serveur (odoo-wait-low-activity, service)|Clean stop of Odoo before a shutdown of the server (odoo-wait-low-activity, service)"
)

# first_setup_commands ID: the commands of a step, one per line (program of the repository, then its options). Nothing typed gets here.
first_setup_commands() {
    case "$1" in
        update) echo "rlq.sh --fetch" ;;
        path) echo "rlq.sh --install" ;;
        completions) echo "rlq.sh --install-completions" ;;
        config) echo "rlq.sh --config-merge" ;;
        system) echo "system-hardening.sh --update" ;;
        nginx) echo "nginx-hardening.sh --update" ;;
        crowdsec) printf '%s\n' "sync-crowdsec-blocklist.sh" "sync-crowdsec-blocklist.sh --install-cron" ;;
        ufw-hook) echo "sync-crowdsec-blocklist.sh --ufw-hook" ;;
        ban-expiry) echo "nginx-log-audit.sh --unban-expired --yes --no-prompt" ;;
        monitor) echo "web-monitor.py --install-timer --interval-hours 1" ;;
        odoo-backup) echo "odoo-backup.sh --install-timer" ;;
        odoo-warmup) echo "odoo-warmup.py --install-service" ;;
        pve-watch) echo "pve-watch.py --install-timer" ;;
        collect) printf '%s\n' "collect-daily-to-send.sh --setup" "collect-daily-to-send.sh --install-timer" ;;
        app-log) echo "app-log-live.py --install-service" ;;
        odoo-wait) echo "odoo-update-module.sh --install-service" ;;
        glances) echo "glances-events.py --install-service" ;;
        pve-config) echo "pve-config-sync.py --install-timer" ;;
        pve-nightly) echo "pve-nightly-update.py --install-timer" ;;
        collect-advise) echo "collect-all-advise.sh --install-timer" ;;
        attack-daily) echo "attack-daily-report.py --enable-daily" ;;
        pve-cert) echo "pve-watch.py --tailscale-setup" ;;
        units) units_to_write | cut -d'|' -f3- ;;           # 1.33: options of apps/_units.py, values read in the installed services (root only)
        attack-hourly) echo "attack-daily-report.py --enable-hourly" ;;
        host-health) echo "host-perf-audit.py --install-timer" ;;
        ban-sync) echo "pve-ban-sync.py --install-timer" ;;
    esac
}

# first_setup_state ID: sets FS_STATE and FS_REASON. The machine is read, never the exit code of a program; nothing is changed.
#   ok       in place                          todo     missing: the commands of the step
#   again    in place, but to run again        look     in place, but something to read or to do by hand (FS_REASON says what)
#   root     cannot be read by this account     unknown  cannot be checked now (FS_REASON says why): never asked, never counted
#   na       the program of the step does not support this Linux (FS_REASON says why): never asked, never counted
first_setup_state() {
    local r="${RLQ_PLATFORM_ROOT:-}" f
    FS_STATE=todo; FS_REASON=""
    case "$1" in
        update) first_setup_repository ;;
        path)
            if [ -f "$PROFILE_FILE" ]; then
                FS_STATE=ok
                if zsh_missing; then FS_STATE=again; FS_REASON="$(t "zsh est installé, mais $ZSHRC_FILE ne lit pas $PROFILE_FILE" "zsh is installed, but $ZSHRC_FILE does not read $PROFILE_FILE")"; fi
            fi ;;
        completions)
            if completions_installed; then
                FS_STATE=ok
                if completions_stale; then FS_STATE=again; FS_REASON="$(t "fichiers installés d'une autre version : des options manquent à la touche Tab" "installed files of another version: options are missing with the Tab key")"; fi
            fi ;;
        config) [ -f "$r/etc/default/system-hardening.conf" ] && FS_STATE=ok ;;      # --config-merge creates it on every Linux server
        white-list) grep -qE '^[[:space:]]*[^#[:space:]]' "$r/etc/default/nginx-tools-white-list.conf" 2>/dev/null && FS_STATE=ok ;;
        system)
            if ! hardening_supported; then
                FS_STATE=na; FS_REASON="$(t "system-hardening.sh ne modifie que Debian 12 et plus, Ubuntu 20.04 et plus, Proxmox VE 9, Fedora 42 et plus, RHEL et dérivés 9 et plus ; vérification seulement : sudo $REPO_DIR/system-hardening.sh --check" "system-hardening.sh only changes Debian 12 and later, Ubuntu 20.04 and later, Proxmox VE 9, Fedora 42 and later, RHEL and derivatives 9 and later; check only: sudo $REPO_DIR/system-hardening.sh --check")"
                return 0
            fi
            first_setup_updates system-hardening
            if [ "$FS_STATE" = ok ] && [ -f "$r/etc/systemd/system/system-hardening-notify.timer" ]; then first_setup_unit system-hardening-notify.timer; fi
            if [ "$FS_STATE" = ok ] && [ -e "$r/lib/systemd/system/fail2ban.service" ]; then first_setup_unit_active fail2ban.service look; fi ;;
        nginx) first_setup_updates nginx-hardening ;;
        crowdsec)
            if [ -f "$r/etc/cron.d/sync-crowdsec-blocklist" ]; then FS_STATE=ok
            elif [ -z "$(requis_gestionnaire)" ]; then
                FS_STATE=na; FS_REASON="$(t "sync-crowdsec-blocklist.sh installe ses paquets avec apt-get, dnf, zypper ou pacman, absents ici" "sync-crowdsec-blocklist.sh installs its packages with apt-get, dnf, zypper or pacman, missing here")"
            fi ;;
        ufw-hook)
            f="$r/etc/ufw/after.init"
            if [ -e "$f" ] && [ ! -r "$f" ]; then FS_STATE=root
            elif grep -qF "BEGIN sync-crowdsec-blocklist" "$f" 2>/dev/null; then FS_STATE=ok; fi ;;
        ban-expiry) [ -f "$r/etc/cron.d/nginx-log-audit-expiry" ] && FS_STATE=ok ;;
        monitor) first_setup_unit web-monitor.timer ;;
        odoo-backup)
            first_setup_unit odoo-backup.timer
            f="$r/etc/default/odoo-backup.conf"
            if [ "$FS_STATE" = ok ] && [ -r "$f" ] && ! grep -qE "^[[:space:]]*REMOTE[[:space:]]*=[[:space:]]*[\"']?[^\"'#[:space:]]" "$f"; then
                FS_STATE=look; FS_REASON="$(t "aucune copie hors du serveur : régler REMOTE dans $f" "no copy outside the server: set REMOTE in $f")"
            fi ;;
        odoo-warmup)
            f="$(compgen -G "$r/etc/systemd/system/odoo-warmup-*.service" | head -n 1)"
            if [ -n "$f" ]; then FS_STATE=ok; first_setup_unit_failed "${f##*/}"; fi ;;
        pve-watch) first_setup_unit pve-watch.timer ;;
        collect) first_setup_unit collect-daily-to-send.timer ;;
        backup-job)
            f="$r/etc/pve/jobs.cfg"
            if grep -q '^vzdump:' "$f" 2>/dev/null; then FS_STATE=ok
            elif [ -d "$r/etc/pve" ] && [ ! -r "$r/etc/pve/." ] || { [ -e "$f" ] && [ ! -r "$f" ]; }; then FS_STATE=root
            elif [ -z "$r" ] && [ "$(id -u)" -ne 0 ]; then FS_STATE=root
            else FS_STATE=look; FS_REASON="$(t "aucune tâche : la créer dans l'interface de Proxmox (Centre de données, Sauvegarde)" "no job: create it in the Proxmox interface (Datacenter, Backup)")"; fi ;;
        units)
            FS_REASON="$(units_to_write | cut -d'|' -f1,2 | tr '|' ' ' | paste -sd';' | sed 's/;/ ; /g')"
            if [ -n "$FS_REASON" ]; then FS_STATE=again; else FS_STATE=ok; fi ;;
        app-log) first_setup_unit_service app-log-live.service ;;
        odoo-wait) first_setup_unit_service odoo-wait-low-activity.service ;;
        glances) first_setup_unit_service glances-events.service ;;
        pve-config) first_setup_unit pve-config-sync.timer ;;
        pve-nightly) first_setup_unit pve-nightly-update.timer ;;
        collect-advise) first_setup_unit collect-all-advise.timer ;;
        attack-daily) first_setup_unit attack-daily-report-daily.timer ;;
        pve-cert)
            if command -v tailscale >/dev/null 2>&1; then first_setup_unit pve-watch-cert.timer
            else FS_STATE=na; FS_REASON="$(t "Tailscale n'est pas installé : pve-watch.py --tailscale-setup ne sert qu'à un serveur joint par Tailscale" "Tailscale is not installed: pve-watch.py --tailscale-setup is only for a server reached through Tailscale")"; fi ;;
        attack-hourly) first_setup_unit attack-daily-report-hourly.timer ;;
        host-health) first_setup_unit host-perf-audit-health.timer ;;
        ban-sync) first_setup_unit pve-ban-sync.timer ;;
    esac
    return 0
}

# first_setup_repository (1.42): is the last commit of main on GitHub in this repository? git ls-remote only: nothing is downloaded nor written. GitHub is
# asked once (FS_REMOTE), the state is read again after --fetch. A repository with commits of its own on top of main is up to date.
FS_REMOTE=""
FS_REMOTE_INFO=""

# remote_commit_info (1.47): commit_info of the commit FS_REMOTE. ls-remote gives no date: when the commit is not here yet, it is read alone (no file, no
# history) in a temporary repository, removed at once; $REPO_DIR is never written. Nothing when GitHub does not give it: the hash is then shown alone.
remote_commit_info() {
    local tmp url info
    info="$(commit_info "$FS_REMOTE" "$@")"
    if [ -z "$info" ] && url="$("$@" remote get-url origin 2>/dev/null)" && tmp="$(mktemp -d)"; then
        if git init -q --bare "$tmp" 2>/dev/null && GIT_TERMINAL_PROMPT=0 GIT_SSH_COMMAND="${GIT_SSH_COMMAND:-ssh -o BatchMode=yes -o ConnectTimeout=10}" \
            timeout --foreground 20 git -C "$tmp" fetch -q --depth 1 --filter=tree:0 "$url" refs/heads/main >/dev/null 2>&1 </dev/null; then
            info="$(commit_info "$FS_REMOTE" git -C "$tmp")"
        fi
        rm -rf -- "$tmp"
    fi
    printf '%s' "$info"
}

first_setup_repository() {
    local git=(git -c "safe.directory=$REPO_DIR" -c core.fileMode=false -C "$REPO_DIR") head here there below=$'\n'"              "      # below: one commit per line, under the first one
    head="$("${git[@]}" rev-parse HEAD 2>/dev/null)"
    if [ ! -e "$REPO_DIR/.git" ] || [ -z "$head" ]; then
        FS_STATE=unknown; FS_REASON="$(t "$REPO_DIR n'est pas un dépôt git lisible" "$REPO_DIR is not a readable git repository")"
        return 0
    fi
    if [ -z "$FS_REMOTE" ]; then
        FS_REMOTE="$(GIT_TERMINAL_PROMPT=0 GIT_SSH_COMMAND="${GIT_SSH_COMMAND:-ssh -o BatchMode=yes -o ConnectTimeout=10}" \
            timeout --foreground 20 "${git[@]}" ls-remote origin refs/heads/main 2>/dev/null </dev/null | cut -f1)"
        [ -n "$FS_REMOTE" ] || FS_REMOTE=none
    fi
    if [ "$FS_REMOTE" = none ]; then
        FS_STATE=unknown; FS_REASON="$(t "GitHub ne répond pas (réseau ou droits) : git -C $REPO_DIR ls-remote origin main" "no answer from GitHub (network or rights): git -C $REPO_DIR ls-remote origin main")"
    elif "${git[@]}" merge-base --is-ancestor "$FS_REMOTE" "$head" 2>/dev/null; then
        FS_STATE=ok; FS_REASON="${head:0:7} $(commit_info "$head" "${git[@]}")"
    else
        [ -n "$FS_REMOTE_INFO" ] || FS_REMOTE_INFO="$(remote_commit_info "${git[@]}")"
        here="${head:0:7} $(commit_info "$head" "${git[@]}")"; there="${FS_REMOTE:0:7}${FS_REMOTE_INFO:+ $FS_REMOTE_INFO}"
        FS_STATE=again; FS_REASON="$(t "ici : $here" "here: $here")$below$(t "sur GitHub : $there" "on GitHub: $there")"
        if [ -n "$(GIT_OPTIONAL_LOCKS=0 "${git[@]}" status --porcelain --untracked-files=no 2>/dev/null)" ]; then
            FS_STATE=look; FS_REASON+="$below$(t "modifications locales à enregistrer ou à copier avant rlq.sh --fetch (rlq.sh --status les montre)" "local changes to commit or copy before rlq.sh --fetch (rlq.sh --status shows them)")"
        fi
    fi
}

# hardening_supported (1.37): 0 when system-hardening.sh --update accepts this system (same rule as its SUPPORTED). Without os-release: 0, the program decides.
hardening_supported() {
    local file="${RLQ_PLATFORM_ROOT:-}/etc/os-release" id major
    [ -r "$file" ] || return 0
    id="$(sed -n 's/^ID=//p' "$file" | tr -d "\"'" | head -n 1)"
    major="$(sed -n 's/^VERSION_ID=//p' "$file" | tr -d "\"'" | head -n 1)"; major="${major%%.*}"
    case "$major" in ""|*[!0-9]*) return 1 ;; esac
    case "$id" in
        debian) [ "$major" -ge 12 ] ;;
        ubuntu) [ "$major" -ge 20 ] ;;
        fedora) [ "$major" -ge 42 ] ;;
        rhel|rocky|almalinux|centos|ol) [ "$major" -ge 9 ] ;;
        *) return 1 ;;
    esac
}

# first_setup_unit NAME.timer: installed, started, and its last run not failed.
first_setup_unit() {
    [ -f "${RLQ_PLATFORM_ROOT:-}/etc/systemd/system/$1" ] || { FS_STATE=todo; return 0; }
    FS_STATE=ok
    first_setup_unit_active "$1" again
    if [ "$FS_STATE" = ok ]; then first_setup_unit_failed "${1%.timer}.service"; fi
}

# first_setup_unit_service NAME.service (1.45): a service of the suite, with no timer: written, and active unless it is stopped; its last run not failed.
first_setup_unit_service() {
    [ -f "${RLQ_PLATFORM_ROOT:-}/etc/systemd/system/$1" ] || { FS_STATE=todo; return 0; }
    FS_STATE=ok
    first_setup_unit_active "$1" again
    if [ "$FS_STATE" = ok ]; then first_setup_unit_failed "$1"; fi
}

first_setup_unit_active() {       # NAME STATE: STATE when systemd says that the unit is stopped
    command -v systemctl >/dev/null 2>&1 || return 0
    systemctl is-active --quiet "$1" && return 0
    FS_STATE="$2"; FS_REASON="$(t "$1 est arrêté : systemctl status $1" "$1 is stopped: systemctl status $1")"
}

first_setup_unit_failed() {       # NAME.service: look when its last run failed
    command -v systemctl >/dev/null 2>&1 || return 0
    systemctl is-failed --quiet "$1" || return 0
    FS_STATE=look; FS_REASON="$(t "dernier passage en échec, ou alerte trouvée : journalctl -u $1 -n 50 --no-pager" "last run failed, or found an alert: journalctl -u $1 -n 50 --no-pager")"
}

# first_setup_updates PROGRAM: what --update of nginx-hardening.sh or system-hardening.sh left (apps/_updates.py): never run, older version, settings
# changed since (1.30: or files of nginx), interrupted, or finished with failures.
first_setup_updates() {
    local answer kind value
    answer="$(python3 -I - "$REPO_DIR" "$1" 2>/dev/null <<'PYTHON'
import importlib.util, sys
spec = importlib.util.spec_from_file_location("_updates", sys.argv[1] + "/apps/_updates.py")
m = importlib.util.module_from_spec(spec)
spec.loader.exec_module(m)
found = [x for x in m.pending(sys.argv[1], nginx=True) if x[0] == m.TAGS[sys.argv[2]]]
if found:
    print(found[0][1] + "|" + str(found[0][2]))
else:
    print("ok|%s" % ((m.read(sys.argv[2]) or {}).get("failures") or 0))
PYTHON
)"
    kind="${answer%%|*}"; value="${answer#*|}"
    FS_STATE=again
    case "$kind" in
        ok) FS_STATE=ok
            if [ "$value" != 0 ]; then FS_STATE=look; FS_REASON="$(t "le dernier --update a signalé $value échec(s) : $1.sh --check les montre" "the last --update reported $value failure(s): $1.sh --check shows them")"; fi ;;
        never) FS_STATE=todo ;;
        version) FS_REASON="$(t "programme plus récent que le dernier --update ($value)" "program newer than the last --update ($value)")" ;;
        settings) FS_REASON="$(t "réglages changés depuis le dernier --update ($value)" "settings changed since the last --update ($value)")" ;;
        nginx) FS_REASON="$(t "fichiers de nginx changés depuis le dernier --update ($value)" "nginx files changed since the last --update ($value)")" ;;
        interrupted) FS_REASON="$(t "--update interrompu le $value" "--update interrupted on $value")" ;;
        *) FS_REASON="$(t "état du dernier --update illisible" "state of the last --update unreadable")" ;;
    esac
}

# first_setup_label ENTRY: the text of a step in the chosen language.
first_setup_label() {
    local texts="${1#*|*|*|}"
    t "${texts%%|*}" "${texts#*|}"
}

# public_ip (1.38): the public address of this machine or of its router, asked to ifconfig.me (IPv4 first). Nothing when there is no answer.
public_ip() {
    local answer=""
    if command -v curl >/dev/null 2>&1; then
        answer="$(curl -4 -fsS --max-time 5 https://ifconfig.me/ip 2>/dev/null)" || answer="$(curl -fsS --max-time 5 https://ifconfig.me/ip 2>/dev/null)" || answer=""
    else
        answer="$(python3 -I -c 'import urllib.request as u; print(u.urlopen("https://ifconfig.me/ip", timeout=5).read(100).decode())' 2>/dev/null)" || answer=""
    fi
    answer="$(printf '%s' "$answer" | tr -d '[:space:]')"
    if address_is_public "$answer"; then printf '%s\n' "$answer"; fi
}
address_is_public() { python3 -I -c 'import ipaddress,sys; sys.exit(not ipaddress.ip_address(sys.argv[1]).is_global)' "$1" 2>/dev/null; }

# first_setup_white_list: asks for the address of the administrator and adds it to the white list. Proposed: the address of this ssh session; 1.38: without
# ssh, or when it comes from the local network or a VPN, the public address too (public_ip). Several addresses are separated by spaces.
first_setup_white_list() {
    local file="${RLQ_PLATFORM_ROOT:-}/etc/default/nginx-tools-white-list.conf" found public address name model addresses=()
    found="${SSH_CONNECTION:-}"; found="${found%% *}"
    # sudo removes SSH_CONNECTION: the address is then the one of this terminal
    [ -n "$found" ] || found="$(who -m --ips 2>/dev/null | awk '{print $NF}' | tr -d '()')"
    python3 -c 'import ipaddress,sys; sys.exit(ipaddress.ip_address(sys.argv[1]).is_loopback)' "$found" 2>/dev/null || found=""
    if ! address_is_public "$found"; then
        tl "  Recherche de votre adresse publique (ifconfig.me)..." "  Looking for your public address (ifconfig.me)..."
        public="$(public_ip)"
        if [ -n "$public" ]; then found="$public${found:+ $found}"
        else tl "  Adresse publique introuvable (pas de réponse d'ifconfig.me)." "  Public address not found (no answer from ifconfig.me)."; fi
    fi
    { tty_ligne; read -e -r -p "  $(t "Votre adresse IP" "Your IP address")${found:+ [$found]} : " address; } </dev/tty || address=""
    read -r -a addresses <<< "${address:-$found}"
    if ! python3 -c 'import ipaddress,sys; [ipaddress.ip_network(a) for a in sys.argv[1:]] or sys.exit(1)' "${addresses[@]}" 2>/dev/null; then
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
    for address in "${addresses[@]}"; do printf '%-18s  # %s\n' "$address" "${name:-admin}" >> "$file" || return 1; done
    chmod 644 "$file"
    echo "  $file : ${addresses[*]}"
}

# first_setup_after PLATFORM...: what no program can do from here.
first_setup_after() {
    local platform
    echo
    tl "À faire ensuite, à la main :" "To do next, by hand:"
    for platform in "$@"; do
        case "$platform" in
            linux)
                echo "  sudo $REPO_DIR/system-hardening.sh --check"
                tl "  après l'installation de BigBlueButton, d'Odoo, de YunoHost ou de Proxmox : relancer rlq.sh --first-setup, qui ajoute leurs étapes" \
                   "  after the installation of BigBlueButton, Odoo, YunoHost or Proxmox: run rlq.sh --first-setup again, it adds their steps" ;;
            bbb)
                echo "  bbb-conf --check"
                tl "  une réunion d'essai (micro, caméra, partage d'écran)" "  a test meeting (microphone, camera, screen sharing)"
                # 1.32: nginx-hardening.sh 2.186 has the access log put back by apply-config.sh: --update only when something is missing
                if grep -qF "# >>> nginx-hardening.sh" "${RLQ_PLATFORM_ROOT:-}/etc/bigbluebutton/bbb-conf/apply-config.sh" 2>/dev/null; then
                    echo "  sudo $REPO_DIR/$SCRIPT_NAME --first-setup --check   $(t "(après chaque bbb-install.sh : dit s'il reste quelque chose à refaire)" "(after each bbb-install.sh: says if something is to be run again)")"
                else
                    echo "  sudo $REPO_DIR/nginx-hardening.sh --update   $(t "(après chaque bbb-install.sh)" "(after each bbb-install.sh)")"
                fi ;;
            odoo)
                echo "  sudo $REPO_DIR/app-health-check.py"
                echo "  sudo $REPO_DIR/odoo-backup.sh --test-restore   $(t "(une sauvegarde jamais restaurée n'est pas une sauvegarde prouvée)" "(a backup never restored is not a proven backup)")" ;;
            yunohost)
                echo "  sudo yunohost diagnosis run"
                echo "  sudo $REPO_DIR/yunohost-check.sh" ;;
            proxmox)
                echo "  sudo $REPO_DIR/pve-security-audit.py"
                tl "  cette même commande (rlq.sh --first-setup) dans chaque machine, une à la fois, le développement en premier" \
                   "  this same command (rlq.sh --first-setup) in each guest, one at a time, development first" ;;
        esac
    done
    case " $* " in *" proxmox "*) ;; *)
        tl "  sur l'hôte Proxmox, si ce serveur est une de ses machines : tâche de sauvegarde et compte de collecte (doc/fr/40-first-setup.md)" \
           "  on the Proxmox host, if this server is one of its guests: backup job and collect account (doc/en/40-first-setup.md)" ;;
    esac
}

# first_setup_show ENTRY NUMBER: the line of a step, its reason and its commands. Adds to n_todo when something remains.
first_setup_show() {
    local id="${1%%|*}" kind="${1#*|*|}" label line
    kind="${kind%%|*}"; label="$(first_setup_label "$1")"
    first_setup_state "$id"
    if [ "$kind" = option ] && [ "$FS_STATE" = todo ]; then
        echo "  [--]    $2. $label $(t "(facultatif)" "(optional)")"
        while IFS= read -r line; do echo "              sudo $REPO_DIR/$line"; done < <(first_setup_commands "$id")
        return 0
    fi
    case "$FS_STATE" in
        ok) if [ "$id" = update ]; then label="$label : $FS_REASON"; fi      # 1.47: which version is installed
            echo "  ${vert}[OK]${fin}    $2. $label"; return 0 ;;
        na) echo "  [--]    $2. $label $(t "(non offert sur ce système)" "(not available on this system)")"; echo "              $FS_REASON"; return 0 ;;
        unknown) echo "  [?]     $2. $label : $FS_REASON"; return 0 ;;
        root) echo "  [?]     $2. $label : $(t "root requis pour vérifier" "root required to check")"; return 0 ;;
        todo) echo "  ${rouge}[TODO]${fin}  $2. $label" ;;
        *) echo "  ${jaune}[ATTN]${fin}  $2. $label"; [ -z "$FS_REASON" ] || echo "              $FS_REASON" ;;
    esac
    n_todo=$((n_todo + 1))
    [ "$FS_STATE" = look ] && return 0
    if [ "$id" = white-list ]; then echo "              /etc/default/nginx-tools-white-list.conf"; fi
    while IFS= read -r line; do echo "              sudo $REPO_DIR/$line"; done < <(first_setup_commands "$id")
}

# first_setup_run ID: runs the commands of a step on the terminal; returns the last error code.
first_setup_run() {
    local rc=0 line words=() lines=()
    if [ "$1" = white-list ]; then first_setup_white_list; return; fi
    mapfile -t lines < <(first_setup_commands "$1")
    for line in "${lines[@]}"; do
        case "$line" in
            *[\'\"\\]*)                                          # 1.33: a value with a space or a quote (folder of an installed service): never cut into words here
                tl "[ATTN] à lancer vous-même : sudo $REPO_DIR/$line" "[ATTN] to run yourself: sudo $REPO_DIR/$line"; rc=1; continue ;;
        esac
        read -r -a words <<< "$line"
        echo "+ $REPO_DIR/$line"
        case "${words[0]}" in
            *.py) NGINX_TOOLS_LANG="$LANGUE" python3 "$REPO_DIR/${words[0]}" "${words[@]:1}" </dev/tty || rc=$? ;;
            *) NGINX_TOOLS_LANG="$LANGUE" bash "$REPO_DIR/${words[0]}" "${words[@]:1}" </dev/tty || rc=$? ;;
        esac
    done
    return "$rc"
}

# first-setup [yes]: shows the state of every step of this platform, then runs those that remain, one question for each. With --check, without root or
# without a terminal: the list only. Exit code: 0 when everything is in place, 1 when something remains.
cmd_first_setup() {
    local check_only="${1:-no}" entry id kind platform names="" n rc vert="" jaune="" rouge="" fin="" rep stopped=no asked=0 ran=0 n_todo=0 platforms=() steps=()
    for platform in proxmox yunohost bbb odoo; do
        platform_present "$platform" && { platforms+=("$platform"); names+="${names:+, }$(platform_label "$platform")"; }
    done
    platform_present linux || die "$(t "--first-setup demande Linux" "--first-setup needs Linux")"
    # 1.37: any Linux; without one of the four applications, the common steps only
    if [ "${#platforms[@]}" -eq 0 ]; then
        platforms=(linux)
        names="$(t "Linux, sans BigBlueButton, Odoo, Proxmox ni YunoHost (étapes communes seulement)" "Linux, without BigBlueButton, Odoo, Proxmox or YunoHost (common steps only)")"
    fi
    cd "$REPO_DIR" || die "$REPO_DIR not found (clone it first)"
    if [ "$COLOR_ON" = 1 ]; then vert=$'\e[1;32m'; jaune=$'\e[1;33m'; rouge=$'\e[1;31m'; fin=$'\e[0m'; fi
    for entry in "${FIRST_SETUP_STEPS[@]}"; do
        id="${entry#*|}"
        if plateformes_applicables "${id%%|*}"; then steps+=("$entry"); fi
    done
    tl "Détecté : $names" "Detected: $names"
    n=0
    for entry in "${steps[@]}"; do n=$((n + 1)); first_setup_show "$entry" "$n"; done
    if [ "$n_todo" -eq 0 ]; then tl "Tout est en place." "Everything is in place."; else tl "$n_todo point(s) à régler." "$n_todo item(s) to settle."; fi
    if [ "$check_only" = yes ] || [ "$(id -u)" -ne 0 ] || [ ! -t 1 ] || ! { : </dev/tty; } 2>/dev/null; then
        tl "Rien n'est modifié. Pour faire ce qui manque : sudo $REPO_DIR/$SCRIPT_NAME --first-setup, dans un terminal." \
           "Nothing is changed. To do what is missing: sudo $REPO_DIR/$SCRIPT_NAME --first-setup, on a terminal."
        [ "$n_todo" -eq 0 ]
        return
    fi
    n=0
    for entry in "${steps[@]}"; do
        n=$((n + 1)); id="${entry%%|*}"; kind="${entry#*|*|}"; kind="${kind%%|*}"
        first_setup_state "$id"
        case "$FS_STATE" in todo|again) ;; *) continue ;; esac
        asked=$((asked + 1))
        echo
        if [ "$kind" = option ]; then
            { tty_ligne; read -e -r -p "$n. $(first_setup_label "$entry") : $(t "faire cette étape facultative ? [o/N/q]" "do this optional step? [y/N/q]") " rep; } </dev/tty || rep=q
            rep="${rep:-n}"
        else
            { tty_ligne; read -e -r -p "$n. $(first_setup_label "$entry") : $(t "faire cette étape ? [O/n/q]" "do this step? [Y/n/q]") " rep; } </dev/tty || rep=q
        fi
        case "$rep" in
            [nN]*) tl "  passée" "  skipped"; continue ;;
            [qQ]*) stopped=yes; break ;;
        esac
        rc=0; ran=$((ran + 1))
        first_setup_run "$id" || rc=$?
        first_setup_state "$id"
        case "$FS_STATE" in
            ok|look)
                if [ "$rc" -eq 0 ] && [ "$FS_STATE" = ok ]; then echo "${vert}[OK]${fin} $(first_setup_label "$entry")"
                elif [ "$FS_STATE" = look ]; then echo "${jaune}[ATTN]${fin} $(first_setup_label "$entry") : $FS_REASON"
                else echo "${jaune}[ATTN]${fin} $(first_setup_label "$entry") : $(t "en place, mais une commande a fini avec le code $rc (lire ses messages ci-dessus)" "in place, but a command ended with code $rc (read its messages above)")"; fi ;;
            *) if [ "$id" != white-list ] || [ "$rc" -ne 0 ]; then
                   echo "${rouge}[FAIL]${fin} $(first_setup_label "$entry") : $(t "résultat absent (code $rc, lire les messages ci-dessus)" "result missing (code $rc, read the messages above)")"
               fi ;;
        esac
        if [ "$id" = update ] && [ "$FS_STATE" = ok ]; then      # 1.42: this process still holds the steps of the old version
            echo
            tl "Reprise avec les programmes mis à jour." "Going on with the updated programs."
            exec bash "$REPO_DIR/$SCRIPT_NAME" --first-setup --lang "$LANGUE" ${couleur_option:+--color "$couleur_option"}
        fi
    done
    # 1.41: the list again only when a step was run; otherwise it is the one shown above
    if [ "$ran" -gt 0 ]; then
        echo
        tl "Bilan :" "Result:"
        n=0; n_todo=0
        for entry in "${steps[@]}"; do n=$((n + 1)); first_setup_show "$entry" "$n"; done
    elif [ "$asked" -eq 0 ] && [ "$n_todo" -gt 0 ]; then
        tl "Aucune étape à lancer : ce qui reste est à faire à la main (voir [ATTN] ci-dessus)." "No step to run: what remains is to be done by hand (see [ATTN] above)."
    fi
    if [ "$stopped" = yes ]; then tl "Arrêté à votre demande : relancer --first-setup pour continuer." "Stopped as you asked: run --first-setup again to go on."; fi
    first_setup_after "${platforms[@]}"
    [ "$n_todo" -eq 0 ]
}

cmd_menu() {
    if ! command -v "$DIALOG_BIN" >/dev/null 2>&1; then
        t "dialog est absent. L'installer en root : $(requis_commande dialog)" "dialog is missing. Install it as root: $(requis_commande dialog)" >&2; echo >&2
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
            changelog) cmd_changelog | less -R 2>/dev/null || cmd_changelog; pause ;;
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
check_only="no"
force="no"
langue_option=""
couleur_option=""
while [ $# -gt 0 ]; do
    arg="$1"; shift
    case "$arg" in
        --applicable) command_name="applicable" ;;
        --changelog) command_name="changelog" ;;
        --check) check_only="yes" ;;
        --color) couleur_option="${1:-}"; shift ;;      # read before (apps/_color.sh); 1.42: kept for --first-setup, which starts again after --fetch
        --color=*) couleur_option="${arg#--color=}" ;;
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

if [ "$check_only" = "yes" ] && [ "$command_name" != "first-setup" ]; then die "$(t "--check va avec --first-setup" "--check goes with --first-setup")"; fi

if [ -z "$command_name" ]; then
    if [ -t 0 ] && [ -t 1 ]; then command_name="menu"; else usage; exit 0; fi
fi

case "$command_name" in
    menu) cmd_menu ;;
    move-old-config) cmd_move_old_config ;;
    fetch) cmd_fetch "$force" ;;
    first-setup) cmd_first_setup "$check_only" ;;
    install) cmd_install ;;
    install-completions) cmd_install_completions ;;
    list) cmd_list ;;
    status) cmd_status ;;
    version) cmd_version ;;
    changelog) cmd_changelog ;;
    applicable) cmd_applicable ;;
    config-merge-all) cmd_config_merge_all ;;
esac
