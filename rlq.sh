#!/bin/bash
# rlq.sh - everyday commands of the Rencontres Linux Québec admin tools (repository rlq-admin-tools).
# Commands: fetch (update to origin/main), install (PATH and aliases for every user), status, version.
# Options: --help, --version. Environment (tests only): RLQ_ADMIN_DIR, RLQ_PROFILE_FILE.
#
# Configuration: none. The script reads nothing else than the repository it lives in.
# The aliases are written by "install" to /etc/profile.d/rlq-admin-tools.sh (login shells of every user).

SCRIPT_VERSION="1.0.20261209.132034"
SCRIPT_NAME="rlq.sh"
REPO_DIR="${RLQ_ADMIN_DIR:-/opt/rlq-admin-tools}"
PROFILE_FILE="${RLQ_PROFILE_FILE:-/etc/profile.d/rlq-admin-tools.sh}"

usage() {
    cat <<EOF
Usage: $SCRIPT_NAME COMMAND [--force]

Commands:
  fetch      update $REPO_DIR to origin/main (checkout main, fetch, reset --hard, chmod a+rx *.py)
  install    add $REPO_DIR to the PATH of every user and the aliases rlq_fetch, rlq_status, rlq_version (root)
  status     show the branch, the last commit and the local changes
  version    show the version of this script and the commit of the repository

Options:
  --force    fetch: also when the repository holds local changes (they are lost)
  --help     this help
  --version  the version of this script

Aliases after "install" (new login shell, or "source $PROFILE_FILE"):
  rlq_fetch    $SCRIPT_NAME fetch
  rlq_status   $SCRIPT_NAME status
  rlq_version  $SCRIPT_NAME version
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
    git checkout main && git fetch origin && git reset --hard origin/main || die "git update failed"
    chmod a+rx ./*.py 2>/dev/null
    echo "OK: $REPO_DIR at $(git rev-parse --short HEAD)"
}

# install: PATH and aliases for every login shell (root only).
cmd_install() {
    [ "$(id -u)" -eq 0 ] || die "install needs root (it writes $PROFILE_FILE)"
    local tmp
    tmp="$(mktemp "${PROFILE_FILE}.XXXXXX")" || die "cannot write $PROFILE_FILE"
    cat > "$tmp" <<EOF
# rlq-admin-tools: written by $REPO_DIR/$SCRIPT_NAME install (do not edit by hand, rerun install instead)
case ":\$PATH:" in
    *:$REPO_DIR:*) ;;
    *) PATH="\$PATH:$REPO_DIR" ;;
esac
export PATH
alias rlq_fetch='$REPO_DIR/$SCRIPT_NAME fetch'
alias rlq_status='$REPO_DIR/$SCRIPT_NAME status'
alias rlq_version='$REPO_DIR/$SCRIPT_NAME version'
EOF
    chmod 644 "$tmp" && mv -f "$tmp" "$PROFILE_FILE" || { rm -f "$tmp"; die "cannot write $PROFILE_FILE"; }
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

command_name=""
force="no"
for arg in "$@"; do
    case "$arg" in
        --force) force="yes" ;;
        --help|-h) usage; exit 0 ;;
        --version) echo "$SCRIPT_NAME $SCRIPT_VERSION"; exit 0 ;;
        fetch|install|status|version) command_name="$arg" ;;
        *) echo "ERROR: unknown argument: $arg" >&2; usage >&2; exit 2 ;;
    esac
done

case "$command_name" in
    fetch) cmd_fetch "$force" ;;
    install) cmd_install ;;
    status) cmd_status ;;
    version) cmd_version ;;
    *) usage; exit 2 ;;
esac
