#!/usr/bin/env bash
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
#
# sandbox.sh - runs ONE command of the test suite (a pass of run-all.sh) in an isolated view of the machine, so that a test
# can neither read nor write anything of the real server:
#   - private mount namespace: the whole file system is READ-ONLY, and the folders that hold the data or the configuration of
#     the server (/etc/nginx, /etc/fail2ban, /etc/default, /var/log, /var/lib, /opt, /home, /root...) are replaced by EMPTY
#     folders; /tmp and /var/tmp are new empty tmpfs (the test folders test-rlq-* live there and vanish with the namespace);
#   - private PID namespace and /proc: ps sees only the processes of the tests, never PostgreSQL, Odoo or fail2ban of the server;
#   - private network namespace: the loopback interface only (no real service, no Internet, no socket of the server);
#   - the capabilities that could undo it (sys_admin: mount, net_admin, sys_module...) are removed before the command starts.
# Only the folders given with --ro (read only: the programs) and --rw (results of run-all.sh) are seen from the real system.
# Lighter than a chroot: no copy of the system, the installed interpreters and tools are used as they are, read only.
# Needs root and unshare (util-linux). run-all.sh uses it for each pass when it can (--no-isolation: without it).
#
# Usage: sandbox.sh [--check] [--ro DIR]... [--rw DIR]... -- COMMAND [ARGUMENT]...
#   --check   exit 0 when the isolation works on this machine (nothing is run), 1 otherwise
#   --ro DIR  folder of the real system seen READ ONLY inside (repeatable)
#   --rw DIR  folder of the real system seen READ-WRITE inside (repeatable)
#
# ========================================================================================================================

readonly SCRIPT_VERSION="1.0.20261215.134303"

# Folders replaced by an empty tmpfs: everything a program of the suite could read or write on a real server.
MASQUES=(/tmp /var/tmp /run /var/log /var/lib /var/backups /var/cache /var/mail /var/spool /var/www /opt /srv /home /root /mnt /media
         /etc/nginx /etc/fail2ban /etc/default /etc/letsencrypt /etc/odoo /etc/postgresql /etc/ssh /etc/iptables /etc/nftables.d
         /etc/crowdsec /etc/audit /etc/aide /etc/sudoers.d /etc/cron.d /etc/cron.daily /etc/systemd /etc/logrotate.d /etc/yunohost
         /etc/bigbluebutton /etc/pve /etc/apt /etc/msmtprc.d)
# Single files hidden behind /dev/null.
FICHIERS_MASQUES=(/etc/msmtprc /etc/nftables.conf /etc/sudoers /etc/shadow /etc/gshadow /etc/crontab)
# Capabilities removed before the command: mounting again, changing the network, loading a module, rebooting, setting the clock...
CAPS_RETIREES="-sys_admin,-net_admin,-sys_module,-sys_boot,-sys_time,-sys_rawio,-mknod,-sys_ptrace"

erreur() { printf 'sandbox.sh : %s\n' "$*" >&2; }

# lo_up: the loopback interface of the new network namespace is down at the start (ip, otherwise an ioctl from Python).
lo_up() {
    if command -v ip >/dev/null 2>&1; then ip link set lo up 2>/dev/null && return 0; fi
    python3 -I -c '
import fcntl, socket, struct
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
ifr = fcntl.ioctl(s, 0x8913, struct.pack("16sh22x", b"lo", 0))                    # SIOCGIFFLAGS
flags = struct.unpack("16sh22x", ifr)[1]
fcntl.ioctl(s, 0x8914, struct.pack("16sh22x", b"lo", flags | 1))                 # SIOCSIFFLAGS: IFF_UP
' 2>/dev/null
}

# interieur MODE_CHECK [--ro DIR | --rw DIR]... -- COMMAND...: runs as PID 1 of the new namespaces.
interieur() {
    local check="$1"; shift
    local -a garde_chemin=() garde_mode=() commande=()
    while [[ $# -gt 0 ]]; do
        case "$1" in
            --ro|--rw) garde_mode+=("${1#--}"); garde_chemin+=("$(cd "$2" && pwd -P)") || return 1; shift 2 ;;
            --) shift; commande=("$@"); break ;;
            *) erreur "argument inconnu / unknown argument: $1"; return 2 ;;
        esac
    done
    lo_up || erreur "interface lo non activée / lo not up (tests sur 127.0.0.1 impossibles / no 127.0.0.1)"

    # 1) Folders to keep, bound first under a private tmpfs (/dev/shm of this namespace only): the masks below hide their path.
    local etape=/dev/shm i m
    mount -t tmpfs -o mode=1777,nosuid,nodev tmpfs /dev/shm || { erreur "montage de /dev/shm impossible / cannot mount /dev/shm"; return 1; }
    mkdir -m 700 "$etape/.garde"
    for i in "${!garde_chemin[@]}"; do
        mkdir "$etape/.garde/$i"
        mount --rbind "${garde_chemin[$i]}" "$etape/.garde/$i" || { erreur "liaison impossible / cannot bind: ${garde_chemin[$i]}"; return 1; }
    done

    # 2) Every mount point READ ONLY (except /proc, new, and /dev: devices and the folders kept above).
    while IFS= read -r m; do
        m=$(printf '%b' "$m")                                      # \040 (space) and other escapes of mountinfo
        case "$m" in /proc|/proc/*|/dev|/dev/*) continue ;; esac
        mount -o remount,bind,ro "$m" 2>/dev/null || true
    done < <(awk '{ print $5 }' /proc/self/mountinfo)
    if touch /etc/.rlq-sandbox-test 2>/dev/null; then
        unlink /etc/.rlq-sandbox-test 2>/dev/null
        erreur "le système est resté accessible en écriture / the system stayed writable"; return 1
    fi

    # 3) Data and configuration of the server: empty folders and empty files.
    for m in "${MASQUES[@]}"; do
        [[ -d "$m" && ! -L "$m" ]] || continue
        case "$m" in /tmp|/var/tmp) mount -t tmpfs -o mode=1777,nosuid,nodev tmpfs "$m" ;; *) mount -t tmpfs -o mode=755,nosuid,nodev tmpfs "$m" ;; esac \
            || { erreur "masque impossible / cannot hide: $m"; return 1; }
    done
    for m in "${FICHIERS_MASQUES[@]}"; do
        [[ -f "$m" && ! -L "$m" ]] || continue
        mount --bind /dev/null "$m" || { erreur "masque impossible / cannot hide: $m"; return 1; }
    done

    # 4) The kept folders back at their own path, read only or read-write.
    for i in "${!garde_chemin[@]}"; do
        mkdir -p "${garde_chemin[$i]}" 2>/dev/null || true
        mount --rbind "$etape/.garde/$i" "${garde_chemin[$i]}" || { erreur "liaison impossible / cannot bind: ${garde_chemin[$i]}"; return 1; }
        mount -o "remount,bind,${garde_mode[$i]}" "${garde_chemin[$i]}" || { erreur "mode ${garde_mode[$i]} impossible: ${garde_chemin[$i]}"; return 1; }
        umount -l "$etape/.garde/$i" && rmdir "$etape/.garde/$i"
    done
    rmdir "$etape/.garde"

    if [[ "$check" == 1 ]]; then
        # The check: a masked folder is empty, the root is read only, ps sees only this namespace.
        local -a pids=(/proc/[0-9]*)
        [[ -z "$(ls -A /var/log 2>/dev/null)" ]] && ! touch /usr/.rlq-sandbox-test 2>/dev/null && (( ${#pids[@]} < 10 ))
        return
    fi
    (( ${#commande[@]} > 0 )) || { erreur "commande attendue après -- / command expected after --"; return 2; }

    # 5) The command, as a child: this shell stays PID 1 and reaps the orphaned processes of the tests (no zombie left).
    local enfant rc
    if command -v setpriv >/dev/null 2>&1 && setpriv --bounding-set "$CAPS_RETIREES" true 2>/dev/null; then
        setpriv --bounding-set "$CAPS_RETIREES" -- "${commande[@]}" &
    else
        erreur "setpriv absent : capacités gardées / setpriv missing: capabilities kept"
        "${commande[@]}" &
    fi
    enfant=$!
    trap 'kill -TERM "$enfant" 2>/dev/null' TERM INT HUP
    while :; do
        wait "$enfant" && rc=0 || rc=$?
        kill -0 "$enfant" 2>/dev/null || break                     # wait interrupted by a signal: the command is still running
    done
    return "$rc"
}

case "${1:-}" in
    --version) echo "sandbox.sh version $SCRIPT_VERSION"; exit 0 ;;
    -h|--help) sed -n '/^# Usage:/,/^# =/p' "${BASH_SOURCE[0]}" | sed -e 's/^# \{0,1\}//' -e '/^=/d'; exit 0 ;;
    --interieur) shift; interieur "$@"; exit $? ;;
esac

CHECK=0
if [[ "${1:-}" == --check ]]; then CHECK=1; shift; fi
if [[ "${EUID}" -ne 0 ]]; then erreur "il faut root / root is needed"; exit 1; fi
command -v unshare >/dev/null 2>&1 || { erreur "unshare absent (paquet util-linux) / unshare missing"; exit 1; }
if (( CHECK == 1 )); then
    unshare --mount --pid --net --fork --mount-proc --kill-child --propagation private -- bash "${BASH_SOURCE[0]}" --interieur 1 "$@" >/dev/null 2>&1
    exit $?
fi
exec unshare --mount --pid --net --fork --mount-proc --kill-child --propagation private -- bash "${BASH_SOURCE[0]}" --interieur 0 "$@"
