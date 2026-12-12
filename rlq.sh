#!/bin/bash
# rlq.sh - everyday commands of the Rencontres Linux Québec admin tools (repository rlq-admin-tools).
# Options (all start with --): --applicable (the programs that can run on this machine), --changelog, --config-merge (--config-merge of every program that has it; --config-merge-all
# is accepted too), --fetch (update
# to origin/main), --force, --help, --install (PATH and aliases for every user), --list (the administration programs and their
# versions), --menu (dialog menu, also the default on a terminal), --status, --version.
# Options: --help, --version. Environment (tests only): RLQ_ADMIN_DIR, RLQ_PROFILE_FILE, RLQ_DIALOG.
#
# Configuration: none. The script reads nothing else than the repository it lives in.
# The aliases are written by "install" to /etc/profile.d/rlq-admin-tools.sh (login shells of every user).

SCRIPT_VERSION="1.10.20261212.135000"
SCRIPT_NAME="rlq.sh"
REPO_DIR="${RLQ_ADMIN_DIR:-/opt/rlq-admin-tools}"
PROFILE_FILE="${RLQ_PROFILE_FILE:-/etc/profile.d/rlq-admin-tools.sh}"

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
                      has it (root for /etc/default; each program keeps a copy FICHIER.bak-... before it writes, and
                      writes nothing when it refuses). --config-merge-all is accepted too.
  --fetch             update $REPO_DIR to origin/main (checkout main, fetch, reset --hard, chmod a+rx *.py)
  --force             with --fetch: also when the repository holds local changes (they are lost)
  --help              this help (also -h)
  --install           add $REPO_DIR to the PATH of every user and the aliases rlq_fetch, rlq_status, rlq_version (root)
  --list              the administration programs of the repository and their versions (admin-menu.sh --list)
  --menu              the dialog menu of the everyday commands (also the default on a terminal)
  --status            show the branch, the last commit and the local changes
  --version           the version of this script and the commit of the repository

Aliases after "--install" (new login shell, or "source $PROFILE_FILE"):
  rlq_fetch    $SCRIPT_NAME --fetch
  rlq_status   $SCRIPT_NAME --status
  rlq_version  $SCRIPT_NAME --version

The words without -- (fetch, install, list, menu, status, version, changelog) still work for now, with a warning.
EOF
}

die() {
    echo "ERROR: $*" >&2
    exit 2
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
    read -r -p "Entrée pour revenir au menu / Press Enter to return to the menu " _ </dev/tty || true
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
    "odoo-update-module.sh|odoo"
    "odoo-warmup.py|odoo"
    "odoo-mail-retry.py|odoo"
    "odoo-chat-post.py|odoo"
    "odoo-docs.py|odoo"
    "yunohost-check.sh|yunohost"
    "app-log-live.py|odoo,bbb"
    "admin-menu.sh|linux"
    "collect-all-advise.sh|proxmox"
    "sqli-investigate.py|nginx"
    "web-monitor.py|nginx"
    "zip-versions.py|odoo"
    "app-health-check.py|odoo"
    "app-log-check.py|odoo"
    "linux-scores.py|proxmox"
    "pve-security-audit.py|proxmox"
    "pve-watch.py|proxmox"
    "pve-config-sync.py|proxmox"
    "host-perf-audit.py|proxmox"
    "system-hardening.sh|linux"
    "sync-crowdsec-blocklist.sh|linux"
)

# platform_present PLATFORM: 0 when the software of that platform is installed here.
platform_present() {
    case "$1" in
        linux) [ "$(uname -s 2>/dev/null)" = "Linux" ] ;;
        nginx) command -v nginx >/dev/null 2>&1 ;;
        odoo) command -v odoo >/dev/null 2>&1 || command -v odoo-bin >/dev/null 2>&1 || compgen -G '/etc/odoo*' >/dev/null || [ -d /opt/odoo ] ;;
        proxmox) command -v pveversion >/dev/null 2>&1 || [ -d /etc/pve ] ;;
        yunohost) command -v yunohost >/dev/null 2>&1 || [ -d /etc/yunohost ] ;;
        bbb) command -v bbb-conf >/dev/null 2>&1 || [ -d /etc/bigbluebutton ] || [ -f /usr/share/bbb-web/WEB-INF/classes/bigbluebutton.properties ] ;;
        *) return 1 ;;
    esac
}

# platform_label PLATFORM: the name of the platform, bilingual.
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
    local entry program plateforme label vert="" rouge="" fin="" connus=" " ici n_ok=0 n_non=0 n_hors=0
    cd "$REPO_DIR" || die "$REPO_DIR not found (clone it first)"
    if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then vert=$'\e[1;32m'; rouge=$'\e[1;31m'; fin=$'\e[0m'; fi
    ici="$(uname -s 2>/dev/null || echo unknown)"
    echo "--applicable : $REPO_DIR ($ici)"
    echo "Peut tourner ici / can run here :"
    for entry in "${APPLICABLE_TABLE[@]}"; do
        program="${entry%%|*}"; plateforme="${entry#*|}"
        [ -f "./$program" ] || continue
        connus+="$program "
        label="$(libelles_plateformes "$plateforme")"
        if plateformes_applicables "$plateforme"; then
            n_ok=$((n_ok + 1))
            echo "  ${vert}[OK]${fin}     $program : $label présent / $label installed"
        else
            n_hors=$((n_hors + 1))
        fi
    done
    echo "Ne peut pas tourner ici / cannot run here :"
    for entry in "${APPLICABLE_TABLE[@]}"; do
        program="${entry%%|*}"; plateforme="${entry#*|}"
        [ -f "./$program" ] || continue
        label="$(libelles_plateformes "$plateforme")"
        if ! plateformes_applicables "$plateforme"; then
            echo "  ${rouge}[ATTN]${fin}   $program : $label absent / $label not installed"
        fi
    done
    echo "Non classés / unclassified (no platform declared, check them by hand) :"
    for program in ./*.sh ./*.py; do
        [ -f "$program" ] || continue
        program="${program#./}"
        [ "$program" = "$SCRIPT_NAME" ] && continue
        [[ "$connus" == *" $program "* ]] && continue
        n_non=$((n_non + 1))
        echo "  $program"
    done
    echo "Résumé / Summary : $n_ok pouvant tourner / can run, $n_hors hors plateforme / off platform, $n_non non classé(s) / unclassified"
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

cmd_config_merge_all() {
    local f name rc out n_ok=0 n_refus=0 n_erreur=0 vert="" rouge="" jaune="" fin=""
    cd "$REPO_DIR" || die "$REPO_DIR not found (clone it first)"
    if [ -t 1 ] && [ -z "${NO_COLOR:-}" ]; then vert=$'\e[1;32m'; rouge=$'\e[1;31m'; jaune=$'\e[1;33m'; fin=$'\e[0m'; fi
    echo "--config-merge : $REPO_DIR"
    for f in ./*.sh ./*.py; do
        [ -f "$f" ] || continue
        name="${f#./}"
        [ "$name" = "$SCRIPT_NAME" ] && continue
        grep -q -E 'config-merge\)|config_fusion_si_demande|fusionner_cli' "$f" || continue
        rc=0
        out="$(lancer_config_merge "$name" 2>&1)" || rc=$?
        if [ "$rc" -eq 0 ]; then
            n_ok=$((n_ok + 1))
            echo "${vert}[OK]${fin}     $name : configuration fusionnée / configuration merged"
        elif [ "$rc" -eq 1 ]; then
            n_refus=$((n_refus + 1))
            echo "${rouge}[REFUS]${fin}  $name : fusion refusée, rien n'est écrit / merge refused, nothing written"
            printf '%s\n' "$out" | sed 's/^/    /' >&2
        else
            n_erreur=$((n_erreur + 1))
            echo "${rouge}[ERREUR]${fin} $name : code $rc / exit code $rc"
            printf '%s\n' "$out" | sed 's/^/    /' >&2
        fi
    done
    echo "Résumé / Summary : $n_ok fusionnée(s) / merged, ${jaune}$n_refus refusée(s) / refused${fin}, ${rouge}$n_erreur erreur(s) / error(s)${fin}"
    [ $((n_refus + n_erreur)) -eq 0 ]
}

cmd_menu() {
    if ! command -v "$DIALOG_BIN" >/dev/null 2>&1; then
        echo "dialog is missing. Install it as root: apt-get install -y dialog" >&2
        echo "dialog est absent. L'installer en root : apt-get install -y dialog" >&2
        exit 2
    fi
    [ -r /dev/tty ] && [ -w /dev/tty ] || { usage; exit 2; }
    local choice rc tmp
    tmp="$(mktemp)" || die "no temporary file"
    trap 'rm -f "$tmp"' RETURN
    while true; do
        rc=0
        "$DIALOG_BIN" --output-fd 3 --title "Rencontres Linux Québec - outils / tools" \
            --menu "Choisir une action / Choose an action" 22 74 11 \
            fetch    "Mettre à jour les outils / Update the tools (rlq_fetch)" \
            admin    "Menu d'administration / Administration menu (admin-menu.sh)" \
            security "Audit de sécurité Proxmox / Proxmox security audit" \
            perf     "Mesure de performance Proxmox / Proxmox performance check" \
            list     "Programmes et versions / Programs and versions" \
            status   "État du dépôt / Repository status" \
            version  "Versions des outils / Tool versions" \
            changelog "Journal des changements / Change log" \
            install  "Alias et PATH pour tous (root) / PATH and aliases for all (root)" \
            help     "Aide / Help" \
            quit     "Quitter / Quit" 3>"$tmp" || rc=$?
        [ "$rc" -eq 0 ] || break
        choice="$(cat "$tmp")"
        clear 2>/dev/null || true
        case "$choice" in
            fetch)
                rc=0
                (cmd_fetch no) || rc=$?
                if [ "$rc" -ne 0 ]; then
                    if [ "$rc" -eq 5 ]; then
                        if "$DIALOG_BIN" --yesno "Modifications locales dans $REPO_DIR : elles seront perdues.\nForcer la mise à jour ? / Local changes will be lost. Force the update?" 9 70; then
                            cmd_fetch yes || true
                        fi
                    fi
                fi
                pause ;;
            admin) run_in_repo admin-menu.sh ./admin-menu.sh; pause ;;
            security) run_in_repo pve-security-audit.py ./pve-security-audit.py --menu; pause ;;
            perf) run_in_repo host-perf-audit.py ./host-perf-audit.py --menu; pause ;;
            list) cmd_list; pause ;;
            status) cmd_status || true; pause ;;
            version) cmd_version; pause ;;
            changelog) cmd_changelog | less 2>/dev/null || cmd_changelog; pause ;;
            install)
                if [ "$(id -u)" -eq 0 ]; then (cmd_install) || true
                else echo "Lancer en root / run as root: sudo $REPO_DIR/$SCRIPT_NAME install"; fi
                pause ;;
            help) usage; pause ;;
            quit) break ;;
        esac
    done
}

command_name=""
force="no"
for arg in "$@"; do
    case "$arg" in
        --applicable) command_name="applicable" ;;
        --changelog) command_name="changelog" ;;
        --config-merge|--config-merge-all) command_name="config-merge-all" ;;
        --fetch) command_name="fetch" ;;
        --force) force="yes" ;;
        --help|-h) usage; exit 0 ;;
        --install) command_name="install" ;;
        --list) command_name="list" ;;
        --menu) command_name="menu" ;;
        --status) command_name="status" ;;
        --version) command_name="version" ;;
        fetch|install|list|menu|status|version|changelog)          # words without --: still accepted, with a warning
            echo "WARNING: '$arg' without -- is deprecated, use --$arg" >&2
            command_name="$arg" ;;
        *) echo "ERROR: unknown argument: $arg" >&2; usage >&2; exit 2 ;;
    esac
done

if [ -z "$command_name" ]; then
    if [ -t 0 ] && [ -t 1 ]; then command_name="menu"; else usage; exit 0; fi
fi

case "$command_name" in
    menu) cmd_menu ;;
    fetch) cmd_fetch "$force" ;;
    install) cmd_install ;;
    list) cmd_list ;;
    status) cmd_status ;;
    version) cmd_version ;;
    changelog) cmd_changelog ;;
    applicable) cmd_applicable ;;
    config-merge-all) cmd_config_merge_all ;;
esac
