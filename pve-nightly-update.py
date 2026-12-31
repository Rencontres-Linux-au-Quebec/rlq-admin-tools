#!/usr/bin/env python3
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux Inc.
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
#
# pve-nightly-update.py - NIGHTLY UPDATES of the LXC containers and VMs of a PROXMOX HOST, one after the other, after their backups.
#   * Before: backup recent and finished, disk space, listening ports (ss), running services, Docker containers; a server used by somebody (Odoo,
#     BigBlueButton) waits, and the next one is done in the meantime.
#   * Update: apt-get upgrade --with-new-pkgs (no package removed, configuration files kept), in a systemd unit of the guest.
#   * Reboot only when needed (REBOOT), and only when nobody is connected (SSH, terminal of the host, BigBlueButton, Odoo); otherwise it is delayed.
#     What cannot be read counts as used.
#   * After: everything that ran before must run again. Otherwise the run stops there (the next servers are not touched), with an e-mail and an alert in
#     pve-dashboard.py (/var/lib/pve-nightly-update/state.json) until --verify or --accept.
#   * The Proxmox host itself is never updated nor rebooted.
# Configuration (common rule): /etc/default/pve-nightly-update.conf THEN ~/.pve-nightly-update.conf (the last one wins; important keys: WINDOW, GUESTS, EXCLUDE,
# REBOOT, NOT_BEFORE, BACKUP_MAX_AGE, MAIL_TO); -c/--config: that file ALONE; the command line takes priority.
#
# Usage:
#   pve-nightly-update.py                         state of each server, nothing changed
#   pve-nightly-update.py --apply --guests 104    update one server now, after a question
#   pve-nightly-update.py --install-timer         every night, in WINDOW (03:00-05:00)
#   pve-nightly-update.py --verify                look again at the problems of the last run
#   pve-nightly-update.py --history 7             updates of the last 7 days
import argparse
import datetime
import email.message
import fcntl
import fnmatch
import importlib.util
import json
import os
import re
import shutil
import signal
import socket
import subprocess
import sys
import time

__version__ = "1.0.20261231.144951"

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
SCRIPT_NAME = os.path.splitext(os.path.basename(__file__))[0]
CHANGELOG_FILE = os.path.join(SCRIPT_DIR, "CHANGELOG.md")
STATE_DIR = os.environ.get("PVE_NIGHTLY_UPDATE_STATE_DIR", "/var/lib/pve-nightly-update")      # the variables: tests only
SPEED = float(os.environ.get("PVE_NIGHTLY_UPDATE_SPEED", "1"))      # tests: the waits are divided by it
POLL_UPGRADE, POLL_SETTLE, POLL_QUEUE = 10 / SPEED, 10 / SPEED, 60 / SPEED      # seconds between two looks
UPGRADE_MAX = 3600                # seconds for the packages of one guest
UPDATE_MARGIN, REBOOT_MARGIN = 20 * 60, 10 * 60      # seconds left in the window to start an update, or a reboot
MANUAL_HOURS = 2                  # --apply by hand: wait at most this long for the servers in use
HISTORY_KEEP_DAYS, REPORTS_KEEP_DAYS = 183, 60
UNIT = "pve-nightly-update"
BUSY_UNITS = "odoo-backup.service rlq-aide-check.service dailyaidecheck.service apt-daily-upgrade.service"


def _start():
    try:
        spec = importlib.util.spec_from_file_location("_i18n", os.path.join(SCRIPT_DIR, "apps", "_i18n.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.demarrer(SCRIPT_DIR, SCRIPT_NAME, "PVE_NIGHTLY_UPDATE_LANG", ("_pve",))
    except Exception:
        return None


I18N = _start()
if I18N:
    print, input = I18N.print, I18N.input          # noqa: A001 - every displayed text goes through the translator


def _load_color():
    """Common option --color (apps/_color.py): when the colors are written; None when the module is missing (script copied alone)."""
    try:
        spec = importlib.util.spec_from_file_location("_color", os.path.join(SCRIPT_DIR, "apps", "_color.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    except Exception:
        return None


COLOR_MODULE = _load_color()


def colors_wanted(stream=None):
    """--color, NO_COLOR, COLOR of the configuration, then the terminal (rules in apps/_color.py)."""
    stream = stream or sys.stdout
    if COLOR_MODULE is not None:
        return COLOR_MODULE.enabled("pve-nightly-update", stream)
    return stream.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"


colors_wanted()              # the choice is given to the programs started (NGINX_TOOLS_COLOR_OUT)


def eprint(*args):
    print(*args, file=sys.stderr, flush=True)


def load_module(name):
    path = os.path.join(SCRIPT_DIR, "apps", name + ".py")
    if not os.path.isfile(path):
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


PVE = load_module("_pve")
TR = I18N.tr if I18N else (lambda text: text)
SCHEMA_CONFIG = {"BACKUP_MAX_AGE": ("backup_max_age", float), "BUSY_UNITS": ("busy_units", str), "EXCLUDE": ("exclude", str), "GUESTS": ("guests", str),
                 "IGNORE_PORTS": ("ignore_ports", str), "IGNORE_SERVICES": ("ignore_services", str), "MAIL": ("mail", str), "MAIL_TO": ("mail_to", str),
                 "MIN_FREE": ("min_free", int), "NOT_BEFORE": ("not_before", str), "REBOOT": ("reboot", str), "SETTLE": ("settle", int),
                 "SSH_IGNORE": ("ssh_ignore", str), "VERBOSE": ("verbose", bool), "WINDOW": ("window", str)}
COLOR = colors_wanted()


def color(code, text):
    return f"\x1b[{code}m{text}\x1b[0m" if COLOR else str(text)


def tag(level):
    return {"ok": color("32", "[OK]  "), "warn": color("33", "[WARN]"), "bad": color("31", "[FAIL]"), "info": "[i]   "}[level]


def clean(text, width=300):
    """One line without control characters: the text comes from the guests, it must never drive the terminal of the host."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f]+", " ", str(text)).strip()[:width]


def words(text):
    return [w for w in re.split(r"[\s,;]+", text or "") if w]


# ---------------------------------------------------------------------------------------------------------------- what is read in a guest
# Each script starts with ": NAME;" (does nothing: names the script in the traces and for the tests). Read-only, except UPGRADE.
STATE_SCRIPT = r''': STATE;
command -v ss >/dev/null 2>&1 && ss -H -l -n -t -u -p >/dev/null 2>&1 && { echo @@ports; ss -H -l -n -t -u -p; }
echo @@range; cat /proc/sys/net/ipv4/ip_local_port_range 2>/dev/null
echo @@services; systemctl list-units --type=service --state=running --plain --no-legend 2>/dev/null | awk '{print $1}'
echo @@sockets; systemctl list-units --type=socket --state=active --plain --no-legend 2>/dev/null | awk '{print $1}'
echo @@failed; systemctl list-units --state=failed --plain --no-legend 2>/dev/null | awk '{print $1}'
echo @@docker; command -v docker >/dev/null 2>&1 && docker ps --format '{{.Names}}' 2>/dev/null
echo @@boot; cat /proc/sys/kernel/random/boot_id; uname -r
echo @@end'''

# Disk, interrupted packages, reboot required: the mark of the distribution, or programs that still run replaced files (Docker containers left out).
HEALTH_SCRIPT = r''': HEALTH;
echo @@disk; for d in / /boot /var /var/cache/apt /opt; do [ -d "$d" ] && df -Pm "$d" 2>/dev/null | awk 'NR == 2 {print $6, $4, $5}'; done | sort -u
echo @@dpkg; dpkg --audit 2>/dev/null | head -5
echo @@reboot; [ -f /run/reboot-required ] || [ -f /var/run/reboot-required ] && echo required
for m in /proc/[0-9]*/maps; do p=${m%/maps}
  grep -qE '^[^ ]+ r-xp .* /(usr/)?(s?bin|lib|lib32|lib64|libx32)/.*\(deleted\)$' "$m" 2>/dev/null || continue
  grep -qE 'docker|containerd' "$p/cgroup" 2>/dev/null && continue
  printf 'old %s\n' "$(cat "$p/comm" 2>/dev/null)"; done | sort -u | head -20
echo @@pending; command -v apt-get >/dev/null 2>&1 && apt-get -s -o Debug::NoLocking=1 --with-new-pkgs upgrade 2>/dev/null | awk '/^Inst / {print $2}'
echo @@backup; for t in odoo-backup; do s=/var/lib/systemd/timers/stamp-$t.timer; [ -f "$s" ] && ! systemctl is-failed --quiet $t.service 2>/dev/null && stat -c %Y "$s"; done
echo @@end'''

# Who uses the guest now. An answer that cannot be read is "unknown", and unknown counts as busy: never a reboot blind.
ACTIVITY_SCRIPT = r''': ACTIVITY;
echo @@units; for u in $BUSY_UNITS; do case "$(systemctl is-active "$u" 2>/dev/null)" in active|activating|reloading) echo "$u";; esac; done
echo @@ssh; ps -eo args= 2>/dev/null | sed -nE 's/^sshd(-session)?: ([^ @]+)@([^ ]+).*$/\2 \3/p'
ps -eo args= 2>/dev/null | sed -nE 's/^.*tailscaled be-child ssh .*--local-user=([^ ]+).*$/\1 tailscale-ssh/p'
echo @@sshread; ps -eo args= >/dev/null 2>&1 && echo yes
echo @@bbb; if [ -d /etc/bigbluebutton ] && systemctl is-active --quiet bbb-web 2>/dev/null; then
  if command -v setpriv >/dev/null 2>&1; then as="setpriv --reuid=postgres --regid=postgres --init-groups --"; else as="runuser -u postgres --"; fi
  n=$(cd / && $as psql -X -d bbb_graphql -tA -c 'SELECT count(*) FROM "user" u JOIN "meeting" m ON m."meetingId" = u."meetingId" WHERE u."currentlyInMeeting" AND u."bot" IS NOT TRUE AND m."endedAt" IS NULL' 2>/dev/null | tail -1)
  case "$n" in ''|*[!0-9]*) echo unknown;; *) echo "$n";; esac; fi
echo @@odoo; if systemctl list-units --type=service --state=running --plain --no-legend 2>/dev/null | awk '{print $1}' | grep -v -E '^odoo-(backup|warmup|wait)' | grep -qE '^(odoo|erplibre|openerp)([-@0-9][^ ]*)?\.service$'; then
  T=/opt/rlq-admin-tools/odoo-update-module.sh
  if [ -x "$T" ]; then o=$(timeout 100 "$T" --check-activity --wait-sec 0 --lang en --color never 2>&1); c=$?; echo "code $c"; printf '%s\n' "$o" | grep '·' | head -5; else echo "code absent"; fi; fi
echo @@end'''

# The upgrade runs in its own systemd unit: it goes on when the QEMU guest agent is itself upgraded, and its result is read in a file.
# systemd replaces ${NAME} and $$ in the command of a unit: neither is used here. "upgrade --with-new-pkgs" installs new packages (kernels) but never removes one; changed configuration files are kept.
UPGRADE_JOB = r'''export DEBIAN_FRONTEND=noninteractive NEEDRESTART_MODE=l LC_ALL=C
o="-o DPkg::Lock::Timeout=600 -o Dpkg::Options::=--force-confdef -o Dpkg::Options::=--force-confold"
{ apt-get -q $o update; u=$?; n=$(apt-get -s $o --with-new-pkgs upgrade | grep -c "^Inst "); apt-get -y -q $o --with-new-pkgs upgrade; rc=$?; } > "$F.log" 2>&1
[ "$rc" = 0 ] && [ "$u" != 0 ] && rc="update:$u"
echo "$rc $n" > "$F.tmp"; mv "$F.tmp" "$F.rc"'''
UPGRADE_START = r''': START;
umask 077; mkdir -p /var/log/pve-nightly-update; F=/var/log/pve-nightly-update/$STAMP
find /var/log/pve-nightly-update -type f -mtime +180 -delete 2>/dev/null
systemd-run --quiet --collect --unit="pve-nightly-update-$STAMP" --setenv=F="$F" sh -c "$JOB" && echo @@started'''
UPGRADE_RESULT = r''': RESULT;
F=/var/log/pve-nightly-update/$STAMP; if [ -f "$F.rc" ]; then echo "@@rc $(cat "$F.rc")"; tail -n 5 "$F.log"
elif systemctl is-active --quiet "pve-nightly-update-$STAMP" 2>/dev/null; then echo @@running; else echo @@gone; tail -n 5 "$F.log" 2>/dev/null; fi'''

# Started on demand and stopped by themselves, or run by a timer: their absence after a reboot is normal.
ON_DEMAND = ("systemd-hostnamed", "systemd-timedated", "systemd-localed", "systemd-machined", "packagekit", "polkit", "udisks2", "upower", "fwupd*", "colord", "accounts-daemon",
             "user@*", "user-runtime-dir@*", "run-*", "session-*", "ssh@*", "sshd@*", "apt-daily*", "certbot", "man-db", "logrotate", "e2scrub*", "fstrim", "phpsessionclean",
             "pve-nightly-update-*", "odoo-backup", "rlq-aide-check", "dailyaidecheck", "nginx-log-audit*", "web-monitor", "system-hardening*", "needrestart*", "motd-news",
             "apport*", "snapd*", "ua-timer", "esm-cache", "update-notifier*", "systemd-tmpfiles*")


def sections(text):
    """{name: [lines]} of an output cut by "@@name" lines."""
    res, name = {}, None
    for line in (text or "").splitlines():
        if line.startswith("@@"):
            name = line[2:].strip()
            res.setdefault(name, [])
        elif name is not None and line.strip():
            res[name].append(line.rstrip())
    return res


def ask(vmid, g, script, timeout=60, **variables):
    """Sections of a script run in the guest; None when the guest does not answer or when the answer is not complete."""
    head = "".join(f"export {k}={PVE.shell_quote(v)}; " for k, v in sorted(variables.items()))
    code, out = PVE.exec_in(vmid, g["kind"], head + script, timeout)
    found = sections(out)
    return found if code is not None and "end" in found else None


def parse_ports(lines, port_range=(32768, 60999)):
    """{"tcp/443": {"scope": "public" | "local", "process": name}} of « ss -H -l -n -t -u -p ». A port of the dynamic range changes at each start: it is known by
    its program ("udp/dynamic tailscaled")."""
    res = {}
    for line in lines:
        c = line.split()
        if len(c) < 5 or c[0] not in ("tcp", "udp"):
            continue
        address, _sep, port = c[4].rpartition(":")
        if not port.isdigit():
            continue
        m = re.search(r'users:\(\("([^"]+)"', line)
        process = clean(m.group(1), 40) if m else "?"
        address = address.strip("[]").split("%")[0]
        scope = "local" if address.startswith("127.") or address == "::1" else "public"
        key = f"{c[0]}/{port}" if not port_range[0] <= int(port) <= port_range[1] else f"{c[0]}/dynamic {process}"
        if key not in res or scope == "public":
            res[key] = {"scope": scope, "process": process}
    return res


def snapshot(vmid, g):
    """What runs in the guest now: listening ports, running services, failed services, Docker containers. None: it cannot be read (no answer, or no ss)."""
    s = ask(vmid, g, STATE_SCRIPT)
    if s is None or "ports" not in s or not s.get("services"):
        return None
    limits = (s.get("range") or [""])[0].split()
    port_range = (int(limits[0]), int(limits[1])) if len(limits) == 2 and all(x.isdigit() for x in limits) else (32768, 60999)
    boot = s.get("boot") or []
    return {"ports": parse_ports(s["ports"], port_range), "services": sorted({clean(x, 120) for x in s["services"]}), "sockets": sorted({clean(x, 120) for x in s.get("sockets", [])}),
            "failed": sorted({clean(x, 120) for x in s.get("failed", [])}), "docker": sorted({clean(x, 120) for x in s.get("docker", [])}),
            "boot": boot[0].strip() if boot else "", "kernel": clean(boot[1], 80) if len(boot) > 1 else ""}


def ignored_port(key, rules):
    """Port left out by IGNORE_PORTS: "udp/16384-32768 tcp/9999"."""
    proto, _sep, port = key.partition("/")
    if not port.isdigit():
        return False
    for rule in rules:
        m = re.fullmatch(r"(tcp|udp)/(\d+)(?:-(\d+))?", rule)
        if m and m.group(1) == proto and int(m.group(2)) <= int(port) <= int(m.group(3) or m.group(2)):
            return True
    return False


def ignored_service(name, patterns):
    return any(fnmatch.fnmatchcase(name, p) or fnmatch.fnmatchcase(name, p + ".service") for p in patterns)


def compare(before, after, ignore_ports=(), ignore_services=()):
    """[(kind, name, detail)] of what ran before and does not run any more: kind "port", "scope" (open to this server only), "service", "docker" or "failed"."""
    res = []
    for key, old in sorted(before["ports"].items()):
        if ignored_port(key, ignore_ports):
            continue
        new = after["ports"].get(key)
        if new is None:
            res.append(("port", key, old["process"]))
        elif old["scope"] == "public" and new["scope"] == "local":
            res.append(("scope", key, old["process"]))
    patterns = ON_DEMAND + tuple(ignore_services)
    for name in before["services"]:
        # a service started by its socket (ssh on Ubuntu 24.04) waits for the next connection
        if name not in after["services"] and not ignored_service(name, patterns) and name.replace(".service", ".socket") not in after["sockets"]:
            res.append(("service", name, ""))
    res += [("docker", name, "") for name in before["docker"] if name not in after["docker"]]
    known = {r[1] for r in res}
    res += [("failed", name, "") for name in after["failed"] if name not in before["failed"] and name not in known and not ignored_service(name, ignore_services)]
    return res


def difference_text(item):
    kind, name, detail = item
    return {"port": TR("port {name} closed ({detail})"), "scope": TR("port {name} open to the server itself only ({detail})"), "service": TR("service {name} not running"),
            "docker": TR("Docker container {name} not running"), "failed": TR("service {name} in failure"), "answer": TR("the server does not answer")}[kind].format(name=clean(name, 120), detail=clean(detail, 40))


def differences_text(items):
    return ", ".join(difference_text(i) for i in items[:8]) + (TR(" and {n} more").format(n=len(items) - 8) if len(items) > 8 else "")


# ---------------------------------------------------------------------------------------------------------------- backups, users
def backup_date(volid):
    """Date (epoch) of a backup from its name (same rule as pve-watch.py): vzdump-lxc-105-2026_12_04-01_00_02.tar.zst, or ct/105/2026-12-04T05:00:02Z."""
    m = re.search(r"(\d{4})_(\d\d)_(\d\d)-(\d\d)_(\d\d)_(\d\d)", volid) or re.search(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)Z", volid)
    if not m:
        return None
    t = datetime.datetime(*map(int, m.groups()))
    return (t.replace(tzinfo=datetime.timezone.utc) if volid.rstrip().endswith("Z") else t).timestamp()


def last_backups():
    """{vmid: epoch} of the last backup that Proxmox knows; None when the storages cannot be read."""
    code, out = PVE.run(["pvesm", "status", "--content", "backup"], 60)
    if code != 0:
        return None
    last = {}
    for line in out.splitlines()[1:]:
        c = line.split()
        if len(c) > 2 and c[2] == "active":
            _code, text = PVE.run(["pvesm", "list", c[0], "--content", "backup"], 120)
            for row in text.splitlines()[1:]:
                f = row.split()
                when = backup_date(f[0]) if len(f) >= 5 and f[-1].isdigit() else None
                if when:
                    last[f[-1]] = max(last.get(f[-1], 0), when)
    return last


def backup_running(vmid):
    """Why the backups are not over: a vzdump task on the host (one job at a time: the disks are shared), or this guest locked. "" when nothing runs."""
    g = PVE.guests().get(vmid) or {"conf": ""}
    lock = re.search(r"^lock:\s*(\S+)", g["conf"], re.M)
    if lock:
        return TR("locked by Proxmox ({lock})").format(lock=clean(lock.group(1), 30))
    tasks = PVE.pvesh_json(f"/nodes/{socket.gethostname().split('.')[0]}/tasks", "--source", "active", "--typefilter", "vzdump")
    return TR("a Proxmox backup is running") if tasks else ""


def host_sessions(vmid):
    """Terminals opened from the host in this guest: pct enter, console of the web interface, qm terminal."""
    code, out = PVE.run(["ps", "-eo", "args="], 20)
    if code != 0:
        return 0
    pattern = re.compile(rf"(?:\S*/)?lxc-attach (?:.* )?-n {vmid}(?: --[\w-]+)*(?: --)?$|(?:\S*/)?lxc-console (?:.* )?-n {vmid}\b|.*\bqm terminal {vmid}\b")
    return sum(1 for line in out.splitlines() if pattern.match(line.strip()))


def activity(vmid, g, args):
    """(users of the applications, sessions, tasks): lists of reasons not to disturb the guest now. What cannot be read is a reason too."""
    s = ask(vmid, g, ACTIVITY_SCRIPT, 150, BUSY_UNITS=" ".join(words(args.busy_units)))
    if s is None:
        return [TR("its activity cannot be read")], [], []
    users, sessions = [], []
    bbb = (s.get("bbb") or [""])[0].strip()
    if bbb == "unknown":
        users.append(TR("BigBlueButton: the meetings cannot be read"))
    elif bbb.isdigit() and int(bbb):
        users.append(TR("BigBlueButton: {n} participants in a meeting").format(n=int(bbb)))
    odoo = s.get("odoo") or []
    code = odoo[0].split()[-1] if odoo else "0"
    if code == "3":
        detail = "; ".join(clean(x.replace("·", ""), 120) for x in odoo[1:3])
        users.append(TR("Odoo is being used") + (f" ({detail})" if detail else ""))
    elif code != "0":
        users.append(TR("Odoo: the activity cannot be read (odoo-update-module.sh --check-activity: {code})").format(code=clean(code, 20)))
    ignored = set(words(args.ssh_ignore))
    accounts = [clean(x.split()[0], 40) for x in s.get("ssh", []) if x.split()[0] not in ignored]
    if not s.get("sshread"):
        sessions.append(TR("the SSH sessions cannot be read"))
    if accounts:
        sessions.append(TR("SSH sessions: {names}").format(names=", ".join(sorted(set(accounts)))))
    opened = host_sessions(vmid)
    if opened:
        sessions.append(TR("terminals opened from the host: {n}").format(n=opened))
    return users, sessions, [TR("{unit} is running").format(unit=clean(x, 80)) for x in s.get("units", [])]


def health(vmid, g):
    """{"disk": [(folder, MB free, use)], "dpkg", "reboot": why or "", "pending": [packages], "backup": epoch}; None: no answer."""
    s = ask(vmid, g, HEALTH_SCRIPT, 180)
    if s is None:
        return None
    disk = [(c[0], int(c[1]), c[2]) for c in (line.split() for line in s.get("disk", [])) if len(c) == 3 and c[1].isdigit()]
    lines = s.get("reboot", [])
    old = [clean(x[4:], 30) for x in lines if x.startswith("old ")]
    why = TR("asked by the system") if "required" in lines else TR("programs still use replaced files: {names}").format(names=", ".join(old[:5])) if old else ""
    stamps = [int(x) for x in s.get("backup", []) if x.strip().isdigit()]
    return {"disk": disk, "dpkg": clean(" ".join(s.get("dpkg", [])), 150), "reboot": why, "pending": [clean(x, 80) for x in s.get("pending", [])], "backup": max(stamps, default=0)}


# ---------------------------------------------------------------------------------------------------------------- window
def parse_window(text):
    """(start, end) in minutes of "03:00-05:00"; None when it is wrong."""
    m = re.fullmatch(r"\s*(\d\d?):(\d\d)\s*-\s*(\d\d?):(\d\d)\s*", text or "")
    if not m:
        return None
    a, b, c, d = map(int, m.groups())
    return (a * 60 + b, c * 60 + d) if a < 24 and c < 24 and b < 60 and d < 60 and (a, b) != (c, d) else None


def window_end(window, now):
    """End (datetime) of the window that contains now, None outside. A window may cross midnight."""
    midnight = now.replace(hour=0, minute=0, second=0, microsecond=0)
    for day in (0, -1):
        start = midnight + datetime.timedelta(days=day, minutes=window[0])
        end = midnight + datetime.timedelta(days=day + (1 if window[1] <= window[0] else 0), minutes=window[1])
        if start <= now < end:
            return end
    return None


def parse_not_before(text):
    """{vmid: minutes} of "105=04:20 430=04:40"; ValueError when it is wrong."""
    res = {}
    for item in words(text):
        m = re.fullmatch(r"(\d+)=(\d\d?):(\d\d)", item)
        if not m or int(m.group(2)) > 23 or int(m.group(3)) > 59:
            raise ValueError(item)
        res[m.group(1)] = int(m.group(2)) * 60 + int(m.group(3))
    return res


# ---------------------------------------------------------------------------------------------------------------- state, history, e-mail
def load_state():
    try:
        with open(os.path.join(STATE_DIR, "state.json"), encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def save_state(state):
    """Written at each step, so that pve-dashboard.py sees a run that was cut. An error here stops the run: nothing is updated without a trace."""
    state["version"] = __version__
    os.makedirs(STATE_DIR, mode=0o750, exist_ok=True)
    path = os.path.join(STATE_DIR, "state.json")
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        json.dump(state, f)
    os.chmod(path + ".tmp", 0o640)
    os.replace(path + ".tmp", path)


def record(vmid, name, event, text):
    """One line in history.tsv, kept 6 months."""
    path = os.path.join(STATE_DIR, "history.tsv")
    now = datetime.datetime.now()
    limit = (now - datetime.timedelta(days=HISTORY_KEEP_DAYS)).strftime("%Y-%m-%d")
    os.makedirs(STATE_DIR, mode=0o750, exist_ok=True)
    kept = []
    if os.path.exists(path):
        with open(path, encoding="utf-8", errors="replace") as f:
            kept = [line for line in f if line[:10] >= limit]
    kept.append("\t".join([now.strftime("%Y-%m-%d %H:%M"), vmid, clean(name, 40), event, clean(text, 600)]) + "\n")
    with open(path + ".tmp", "w", encoding="utf-8") as f:
        f.writelines(kept)
    os.chmod(path + ".tmp", 0o640)
    os.replace(path + ".tmp", path)


def show_history(days):
    path = os.path.join(STATE_DIR, "history.tsv")
    limit = (datetime.datetime.now() - datetime.timedelta(days=days)).strftime("%Y-%m-%d")
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            rows = [line.rstrip("\n").split("\t") for line in f if line[:10] >= limit]
    except OSError:
        rows = []
    print(TR("Updates of the last {days} days ({path}):").format(days=days, path=path))
    for r in rows:
        if len(r) >= 5:
            print(f"  {r[0]}  {tag(r[3] if r[3] in ('ok', 'warn', 'bad') else 'info')} {r[1]:>5} {r[2]}: {r[4]}")
    if not rows:
        print("  " + TR("nothing recorded"))
    return 0


def send_mail(subject, body, to):
    """The mail server of the host (sendmail of Postfix), as pve-watch.py: root is forwarded by Proxmox to the address of root@pam."""
    target = os.environ.get("PVE_NIGHTLY_UPDATE_MAIL_FILE")
    if target:                                            # tests: the mail goes to a file
        with open(target, "a", encoding="utf-8") as f:
            f.write(f"To: {to}\nSubject: {subject}\n\n{body}\n")
        return True, target
    program = shutil.which("sendmail") or ("/usr/sbin/sendmail" if os.path.exists("/usr/sbin/sendmail") else "")
    if not program:
        return False, TR("no sendmail on the host")
    message = email.message.EmailMessage()
    message["To"], message["Subject"] = to, subject
    message.set_content(body)
    try:
        subprocess.run([program, "-t", "-i"], input=message.as_bytes(), timeout=60, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        return True, to
    except (OSError, subprocess.SubprocessError) as problem:
        return False, clean(problem)


# ---------------------------------------------------------------------------------------------------------------- the run
class Job:
    """One guest during a run. phase: "update", then "reboot" when one is needed, then "done"."""
    def __init__(self, vmid, g):
        self.vmid, self.g, self.phase = vmid, g, "update"
        self.level, self.text, self.waiting = "warn", "", ""
        self.before = None
        self.missing, self.packages, self.rebooted, self.why, self.note = [], 0, False, "", ""

    @property
    def title(self):
        return f"{self.vmid} ({clean(self.g['name'], 40)})"


class Run:
    def __init__(self, args, targets, info, state, deadline):
        self.args, self.state, self.deadline = args, state, deadline
        self.jobs = [Job(v, info[v]) for v in targets]
        self.stopped, self.lines = "", []
        self.not_before = parse_not_before(args.not_before)
        self.ignore = (words(args.ignore_ports), words(args.ignore_services))
        self.backups = None

    def say(self, level, text):
        text = clean(text, 1000)
        self.lines.append((level, f"{time.strftime('%H:%M')} {text}"))
        print(f"  {time.strftime('%H:%M:%S')} {tag(level)} {text}", flush=True)

    def left(self):
        return (self.deadline - datetime.datetime.now()).total_seconds()

    def finish(self, job, level, text):
        """Result of a guest: history first, then the state read by pve-dashboard.py."""
        if job.note and level != "bad":
            level, text = "warn", text + "; " + job.note
        job.phase, job.level, job.text = "done", level, text
        self.say(level, f"{job.title}: {text}")
        record(job.vmid, job.g["name"], level, text)
        guests = self.state.setdefault("guests", {})
        if level != "bad" and job.before is None and guests.get(job.vmid, {}).get("level") == "bad":
            return                                   # not looked at this time: the problem of the last run stays on the dashboard
        entry = {"name": clean(job.g["name"], 40), "level": level, "text": clean(text, 600), "time": int(time.time()), "packages": job.packages, "rebooted": job.rebooted}
        if level == "bad":
            entry["missing"], entry["before"] = job.missing, job.before
        guests[job.vmid] = entry
        save_state(self.state)

    def wait(self, job, why):
        """The guest cannot be done now: it goes back to the queue. Said once per reason."""
        if why != job.waiting:
            self.say("info", TR("{guest}: waiting: {why}").format(guest=job.title, why=why))
        job.waiting = why
        return False

    # ---- first phase
    def update(self, job):
        """True when something was done (or decided), False when the guest has to wait."""
        vmid, g, args = job.vmid, job.g, self.args
        if vmid in self.not_before:
            start = self.not_before[vmid]
            now = datetime.datetime.now()
            minute = now.hour * 60 + now.minute
            if args.scheduled and minute < start and start - minute < 720:
                return self.wait(job, TR("not before {time}").format(time=f"{start // 60:02d}:{start % 60:02d}"))
        running = backup_running(vmid)
        if running:
            return self.wait(job, running)
        old = self.state.get("guests", {}).get(vmid, {})
        if old.get("level") == "bad" and old.get("before"):         # the services lost the last time would be missing from the new reference
            now = snapshot(vmid, g)
            missing = compare(old["before"], now, *self.ignore) if now else [("answer", "", "")]
            if missing:
                job.missing, job.before = missing, old["before"]
                self.finish(job, "bad", TR("not updated: the problem of the last update is still there: {list} (if it is normal: --accept)").format(list=differences_text(missing)))
                return True
        users, _sessions, tasks = activity(vmid, g, args)
        if users or tasks:
            return self.wait(job, "; ".join(users + tasks))
        state = health(vmid, g)
        if state is None:
            self.finish(job, "warn", TR("not updated: the server does not answer"))
            return True
        low = [f"{d} {free} MB" for d, free, _use in state["disk"] if free < (min(args.min_free, 300) if d == "/boot" else args.min_free)]
        if low or not state["disk"]:
            self.finish(job, "warn", TR("not updated: not enough free disk space: {list}").format(list=", ".join(low) or "?"))
            return True
        if args.backup_max_age > 0:
            self.backups = last_backups()
            last = max((self.backups or {}).get(vmid, 0), state["backup"])
            if time.time() - last > args.backup_max_age * 3600:
                self.finish(job, "warn", TR("not updated: no backup during the last {hours} hours (BACKUP_MAX_AGE)").format(hours=f"{args.backup_max_age:g}"))
                return True
        job.before = snapshot(vmid, g)
        if job.before is None:
            self.finish(job, "warn", TR("not updated: its ports and services cannot be read (ss, systemctl)"))
            return True
        self.say("info", TR("{guest}: before the update: {ports} ports, {services} services, {docker} Docker containers").format(
            guest=job.title, ports=len(job.before["ports"]), services=len(job.before["services"]), docker=len(job.before["docker"])))
        self.save_snapshot(job, "before", job.before)
        problem = self.upgrade(job)
        job.missing = self.settle(job, 300)
        if problem or job.missing:
            text = problem or TR("{n} packages updated").format(n=job.packages)
            if job.missing:
                text += TR("; not back after the update: {list}").format(list=differences_text(job.missing))
            self.fail(job, text)
            return True
        after = health(vmid, g)
        job.why = (after or {}).get("reboot", "")
        wanted = args.reboot == "always" or args.reboot == "needed" and job.why
        if after is None:
            self.fail(job, TR("the server does not answer after the update"))
        elif wanted:
            job.phase, job.waiting = "reboot", ""
            self.say("ok", TR("{guest}: {n} packages updated, a reboot is needed").format(guest=job.title, n=job.packages) + (f" ({job.why})" if job.why else ""))
        elif job.why:
            self.finish(job, "warn", TR("{n} packages updated; to reboot by hand (REBOOT=never): {why}").format(n=job.packages, why=job.why))
        else:
            self.finish(job, "ok", TR("{n} packages updated, every service is there, no reboot needed").format(n=job.packages) if job.packages else TR("already up to date"))
        return True

    def upgrade(self, job):
        """Runs the upgrade in the guest and waits for its end. "" or the problem."""
        stamp = time.strftime("%Y%m%d-%H%M%S")
        head = f"export STAMP={stamp} JOB={PVE.shell_quote(UPGRADE_JOB)}; "
        self.say("info", TR("{guest}: update in progress").format(guest=job.title))
        _code, out = PVE.exec_in(job.vmid, job.g["kind"], head + UPGRADE_START, 60)
        if "@@started" not in (out or ""):
            return TR("the update did not start: {reason}").format(reason=clean(out or "?", 200))
        limit, silent = time.monotonic() + UPGRADE_MAX, 0
        log = f"/var/log/pve-nightly-update/{stamp}.log"
        while time.monotonic() < limit:
            time.sleep(POLL_UPGRADE)
            _code, out = PVE.exec_in(job.vmid, job.g["kind"], f"export STAMP={stamp}; " + UPGRADE_RESULT, 30)
            m = re.search(r"^@@rc (\S+) (\d+)", out or "", re.M)
            if m:
                refresh_failed = m.group(1).startswith("update:")        # a repository does not answer: the other packages are updated all the same
                job.packages = int(m.group(2)) if m.group(1) == "0" or refresh_failed else 0
                if refresh_failed:
                    job.note = TR("a package repository could not be read, log in the server: {log}").format(log=log)
                if m.group(1) == "0" or refresh_failed:
                    return ""
                tail = " / ".join(clean(x, 150) for x in out.splitlines()[-2:] if not x.startswith("@@"))
                return TR("the update failed (code {code}), log in the server: {log}: {tail}").format(code=m.group(1), log=log, tail=tail)
            silent = silent + 1 if "@@gone" in (out or "") else 0
            if silent >= 3:
                return TR("the update was cut, log in the server: {log}").format(log=log)
        return TR("the update is not over after {minutes} minutes, log in the server: {log}").format(minutes=UPGRADE_MAX // 60, log=log)

    def settle(self, job, limit):
        """What is still missing once everything is back, or at the end of the wait."""
        end, missing, answered = time.monotonic() + limit / SPEED, [], False
        while True:
            now = snapshot(job.vmid, job.g)
            if now is not None:
                answered, missing = True, compare(job.before, now, *self.ignore)
                if not missing:
                    break
            if time.monotonic() >= end:
                break
            time.sleep(POLL_SETTLE)
        if now is not None:
            self.save_snapshot(job, "after", now)
        return missing if answered else [("answer", "", "")]

    # ---- second phase
    def restart(self, job):
        vmid, g, args = job.vmid, job.g, self.args
        users, sessions, tasks = activity(vmid, g, args)
        running = backup_running(vmid)
        reasons = users + sessions + tasks + ([running] if running else [])
        if reasons:
            return self.wait(job, TR("reboot delayed: {why}").format(why="; ".join(reasons)))
        now = snapshot(vmid, g)
        boot = (now or job.before)["boot"]
        command = ["pct" if g["kind"] == "lxc" else "qm", "reboot", vmid, "--timeout", "600"]
        self.say("info", TR("{guest}: reboot: {command}").format(guest=job.title, command=" ".join(command)))
        self.state["running"]["reboot"] = vmid
        save_state(self.state)
        code, out = PVE.run(command, 660)
        if code != 0:
            self.fail(job, TR("the reboot failed: {reason}").format(reason=clean(out or "?", 200)))
            return True
        start = time.monotonic()
        back = None
        while (time.monotonic() - start) * SPEED < args.settle:
            time.sleep(POLL_SETTLE)
            back = snapshot(vmid, g) if PVE.statuses().get(vmid) == "running" else None
            if back and back["boot"] and back["boot"] != boot:
                break
            back = None
        self.state["running"].pop("reboot", None)
        if back is None:
            self.fail(job, TR("the server is not back {seconds} s after its reboot").format(seconds=args.settle))
            return True
        job.rebooted = True
        job.missing = self.settle(job, max(60, args.settle - (time.monotonic() - start) * SPEED))
        seconds = int(time.monotonic() - start)
        if job.missing:
            self.fail(job, TR("rebooted, but not everything is back after {seconds} s: {list}").format(seconds=seconds, list=differences_text(job.missing)))
        else:
            self.finish(job, "ok", TR("{n} packages updated, rebooted, every service is back after {seconds} s").format(n=job.packages, seconds=seconds))
        return True

    def fail(self, job, text):
        """A problem on one server stops the run: the same update must not break the next ones."""
        self.finish(job, "bad", text)
        self.stopped = job.title

    def save_snapshot(self, job, moment, data):
        """before/after of each guest, to read them the next day: reports/DATE-VMID-before.json."""
        folder = os.path.join(STATE_DIR, "reports")
        os.makedirs(folder, mode=0o750, exist_ok=True)
        with open(os.path.join(folder, f"{time.strftime('%Y-%m-%d')}-{job.vmid}-{moment}.json"), "w", encoding="utf-8") as f:
            json.dump(data, f, indent=1)
        limit = time.time() - REPORTS_KEEP_DAYS * 86400
        for name in os.listdir(folder):
            path = os.path.join(folder, name)
            if os.path.isfile(path) and os.path.getmtime(path) < limit:
                os.remove(path)

    def go(self):
        """One guest at a time: the delayed reboots first, then the next guest that can be updated. A guest that is used waits without blocking the others."""
        while not self.stopped:
            todo = [j for j in self.jobs if j.phase == "reboot" and self.left() > REBOOT_MARGIN] + [j for j in self.jobs if j.phase == "update" and self.left() > UPDATE_MARGIN]
            if not todo:
                break
            for job in todo:
                if self.restart(job) if job.phase == "reboot" else self.update(job):
                    break
            else:
                time.sleep(min(POLL_QUEUE, max(1, self.left())))
        for job in self.jobs:
            if job.phase == "done":
                continue
            why = TR("run stopped by the problem of {guest}").format(guest=self.stopped) if self.stopped else job.waiting or TR("no time left before the end of the window")
            if job.phase == "reboot":
                self.finish(job, "warn", TR("{n} packages updated, but not rebooted: {why}").format(n=job.packages, why=why))
            else:
                self.finish(job, "warn", TR("not updated: {why}").format(why=why))


def choose(args, info):
    """([vmid], [(vmid, problem)]): the guests to do, in the order of GUESTS (by number for "all"), and those that cannot be reached. Never the host."""
    rows = PVE.select(args.guests, args.exclude, info, PVE.statuses())
    named = (args.guests or "all").strip().lower() not in ("all", "tous")
    # a stopped guest is nothing to say with "all": it is stopped on purpose, or pve-watch.py reports it
    return [v for v, p in rows if not p], [(v, p) for v, p in rows if p and (named or not p.startswith("not running"))]


def report_mail(args, host, run, unreachable):
    levels = [j.level for j in run.jobs]
    bad = levels.count("bad")
    if args.mail == "never" or args.mail == "problems" and not bad:
        return
    subject = "[pve-nightly-update] " + (TR("{host}: PROBLEM after the update of {guests}").format(host=host, guests=", ".join(j.title for j in run.jobs if j.level == "bad")) if bad
                                         else TR("{host}: updates done").format(host=host))
    mark = {"ok": "[OK]", "warn": "[WARN]", "bad": "[FAIL]"}
    body = [f"{mark[j.level]} {j.title}: {j.text}" for j in sorted(run.jobs, key=lambda j: ("bad", "warn", "ok").index(j.level))]
    body += [f"[WARN] {v}: {TR(p)}" for v, p in unreachable]
    if bad:
        ids = ",".join(j.vmid for j in run.jobs if j.level == "bad")
        body += ["", TR("Once it is repaired, on the host: {command}").format(command=f"pve-nightly-update.py --verify --guests {ids}")]
    body += ["", TR("Course of the run:")] + [text for _level, text in run.lines]
    body += ["", f"pve-nightly-update.py v{__version__} - {host}"]
    ok, where = send_mail(subject, "\n".join(body), args.mail_to or "root")
    print("  " + (TR("E-mail sent to {to}").format(to=where) if ok else TR("E-mail not sent: {reason}").format(reason=where)))
    if not ok:
        record("0", host, "warn", TR("E-mail not sent: {reason}").format(reason=where))


def apply(args, info):
    now = datetime.datetime.now()
    host = socket.gethostname().split(".")[0]
    deadline = now + datetime.timedelta(hours=MANUAL_HOURS)
    if args.scheduled:
        deadline = window_end(parse_window(args.window), now)
        if deadline is None:                 # timer caught up when the host starts (Persistent=true): never in the middle of the day
            print(TR("Outside of the window {window}: nothing is done.").format(window=args.window))
            return 0
    targets, unreachable = choose(args, info)
    for vmid, problem in unreachable:
        print(f"  {tag('warn')} {vmid}: {TR(problem)}")
    if not targets:
        print(TR("No running container or VM to update."))
        return 1 if unreachable else 0
    names = ", ".join(f"{v} ({clean(info[v]['name'], 40)})" for v in targets)
    print(TR("To update, one after the other: {names}").format(names=names))
    print(TR("End at {time} at the latest; reboot: {reboot}").format(time=deadline.strftime("%H:%M"), reboot=args.reboot))
    if not args.yes:
        if not sys.stdin.isatty():
            eprint("ERROR: --apply without a terminal needs --yes.")
            return 2
        if input(TR("Update these servers now, with a reboot when needed? [y/N] ")).strip().lower() not in ("y", "yes", "o", "oui"):
            print(TR("Nothing changed."))
            return 0
    state = load_state()
    state["running"] = {"pid": os.getpid(), "since": int(time.time())}
    state["scheduled"] = bool(args.scheduled or state.get("scheduled"))
    save_state(state)
    run = Run(args, targets, info, state, deadline)
    for vmid, problem in unreachable:
        if state.setdefault("guests", {}).get(vmid, {}).get("level") != "bad":
            state["guests"].setdefault(vmid, {}).update(name=clean(info.get(vmid, {}).get("name", "?"), 40), level="warn", time=int(time.time()),
                                                        text=TR("not updated: {why}").format(why=TR(problem)))
    try:
        run.go()
    finally:
        state["running"] = None
        state["time"] = int(time.time())
        save_state(state)
        if any(j.phase == "done" for j in run.jobs):
            report_mail(args, host, run, unreachable)
    levels = [j.level for j in run.jobs]
    print(TR("Result: {ok} done, {warn} postponed, {bad} with a problem").format(ok=levels.count("ok"), warn=levels.count("warn"), bad=levels.count("bad")))
    return 2 if "bad" in levels else 1 if "warn" in levels or unreachable else 0


def verify(args, info):
    """--verify: the problems of the last run, looked at again; an alert disappears from the dashboard once everything is back."""
    state = load_state()
    guests = state.get("guests", {})
    chosen = {v for v, _p in PVE.select(args.guests, args.exclude, info, {})}
    left = 0
    todo = [v for v in PVE.sort_ids(guests) if v in chosen and guests[v].get("level") == "bad"]
    for vmid in todo:
        entry, g = guests[vmid], info[vmid]
        now = snapshot(vmid, g) if PVE.statuses().get(vmid) == "running" else None
        missing = compare(entry["before"], now, words(args.ignore_ports), words(args.ignore_services)) if now and entry.get("before") else None
        if now is None:
            left += 1
            print(f"  {tag('bad')} {vmid} ({entry['name']}): " + TR("the server does not answer"))
        elif missing:
            left += 1
            entry.update(missing=missing, text=TR("still not back: {list}").format(list=differences_text(missing)))
            print(f"  {tag('bad')} {vmid} ({entry['name']}): {entry['text']}")
        elif missing is None or not entry.get("missing"):           # the update itself failed: the ports alone do not prove that it is repaired
            state_now = health(vmid, g)
            if state_now is None or state_now["dpkg"]:
                left += 1
                print(f"  {tag('bad')} {vmid} ({entry['name']}): " + TR("packages not completely installed: dpkg --configure -a (in this server)"))
                continue
            solve(vmid, entry)
        else:
            solve(vmid, entry)
    if not todo:
        print(TR("No problem to verify."))
    else:
        save_state(state)
    return 2 if left else 0


def solve(vmid, entry):
    entry.update(level="ok", text=TR("solved: every service is back"), time=int(time.time()))
    entry.pop("missing", None)
    entry.pop("before", None)
    record(vmid, entry["name"], "ok", entry["text"])
    print(f"  {tag('ok')} {vmid} ({entry['name']}): {entry['text']}")


def accept(args):
    """--accept --guests IDS: what is missing is wanted (service removed on purpose): forgotten."""
    ids = words(args.guests)
    if not ids or not all(v.isdigit() for v in ids):
        eprint("ERROR: --accept needs --guests with the numbers of the guests.")
        return 2
    state = load_state()
    for vmid in ids:
        entry = state.get("guests", {}).get(vmid)
        if not entry or entry.get("level") != "bad":
            print(f"  {vmid}: " + TR("no problem recorded"))
            continue
        old = entry["text"]
        entry.update(level="ok", text=TR("accepted by the administrator"), time=int(time.time()))
        entry.pop("missing", None)
        entry.pop("before", None)
        record(vmid, entry["name"], "ok", TR("accepted by the administrator") + f": {old}")
        print(f"  {tag('ok')} {vmid} ({entry['name']}): " + TR("accepted by the administrator"))
    save_state(state)
    return 0


def check(args, info):
    """Default action: what a run would find now. Nothing is changed."""
    targets, unreachable = choose(args, info)
    state = load_state()
    backups = last_backups()
    worst = 0
    for vmid, problem in unreachable:
        worst = 1
        print(f"\n{tag('warn')} {vmid}: {TR(problem)}")
    for vmid in targets:
        g = info[vmid]
        print("\n" + color("1", f"{vmid} {clean(g['name'], 40)}"), flush=True)
        now, h = snapshot(vmid, g), health(vmid, g)
        if now is None or h is None:
            worst = 1
            print(f"  {tag('warn')} " + TR("its ports and services cannot be read (ss, systemctl)"))
            continue
        ports = [f"{k}{'' if p['scope'] == 'public' else '*'} {p['process'] if 'dynamic' not in k else ''}".strip() for k, p in
                 sorted(now["ports"].items(), key=lambda x: (x[0].split("/")[0], int(re.sub(r"\D", "", x[0].split("/")[1]) or 0)))]
        print("  " + TR("Open ports (* = this server only): {list}").format(list=", ".join(ports)))
        print("  " + TR("Services running: {services}; Docker containers: {docker}").format(services=len(now["services"]), docker=len(now["docker"])))
        if args.verbose:
            print("    " + ", ".join(now["services"] + now["docker"]))
        if now["failed"]:
            print(f"  {tag('warn')} " + TR("Already in failure: {list}").format(list=", ".join(now["failed"])))
        low = [d for d, free, _use in h["disk"] if free < (min(args.min_free, 300) if d == "/boot" else args.min_free)]
        print(f"  {tag('warn' if low else 'ok')} " + TR("Free disk space: {list}").format(list=", ".join(f"{d} {free} MB ({use})" for d, free, use in h["disk"])))
        last = max((backups or {}).get(vmid, 0), h["backup"])
        fresh = args.backup_max_age <= 0 or time.time() - last <= args.backup_max_age * 3600
        print(f"  {tag('ok' if fresh else 'warn')} " + (TR("Last backup: {date}").format(date=time.strftime("%Y-%m-%d %H:%M", time.localtime(last))) if last else TR("Last backup: none found")))
        running = backup_running(vmid)
        users, sessions, tasks = activity(vmid, g, args)
        busy = users + sessions + tasks + ([running] if running else [])
        print(f"  {tag('warn' if busy else 'ok')} " + (TR("In use: {list}").format(list="; ".join(busy)) if busy else TR("Nobody connected (SSH, BigBlueButton, Odoo)")))
        print("  " + TR("Packages to update (lists of the last apt-get update): {n}").format(n=len(h["pending"])) + (f" ({', '.join(h['pending'][:6])}...)" if h["pending"] else ""))
        print("  " + (TR("Reboot needed: {why}").format(why=h["reboot"]) if h["reboot"] else TR("Reboot needed: no")))
        entry = state.get("guests", {}).get(vmid)
        if entry:
            print(f"  {tag(entry.get('level', 'warn'))} " + TR("Last run ({date}): {text}").format(date=time.strftime("%Y-%m-%d %H:%M", time.localtime(entry.get("time", 0))), text=clean(entry.get("text", ""), 600)))
        worst = max(worst, 1 if low or not fresh or busy else 0)
    print("\n" + TR("Nothing was changed. To update now: --apply; every night: --install-timer"))
    return worst


# ---------------------------------------------------------------------------------------------------------------- timer, entry point
def install_timer(window="03:00-05:00"):
    if os.geteuid() != 0 and "PVE_TOOLS_SYSTEMD_DIR" not in os.environ:
        eprint("ERROR: --install-timer needs root.")
        return 2
    start = parse_window(window)[0]
    ok, where = PVE.install_timer(UNIT, "Nightly updates of the LXC containers and VMs, one after the other, with a check of the services",
                                  f"{sys.executable} {os.path.realpath(__file__)} --apply --scheduled --yes", f"*-*-* {start // 60:02d}:{start % 60:02d}:00", "pve-nightly-update.py", success="1 2")
    if not ok:
        eprint(f"ERROR: timer not installed: {where}")
        return 1
    print(TR("Timer installed and active: {path}, every night, window {window}").format(path=where, window=window))
    print(TR("Next run: {command}").format(command=f"systemctl list-timers {UNIT}.timer") + "; " + TR("journal: {command}").format(command=f"journalctl -u {UNIT}.service"))
    return 0


def uninstall_timer():
    if os.geteuid() != 0 and "PVE_TOOLS_SYSTEMD_DIR" not in os.environ:
        eprint("ERROR: --uninstall-timer needs root.")
        return 2
    PVE.uninstall_timer(UNIT)
    try:
        state = load_state()
        if state:                                   # the dashboard no longer waits for a run every night
            state["scheduled"] = False
            save_state(state)
    except OSError:
        pass
    print(TR("Timer removed: {unit}").format(unit=f"{UNIT}.timer"))
    return 0


def changelog_section(path, key):
    """This program's section of CHANGELOG.md: from its '## <key>' heading up to the next '## ' heading."""
    with open(path, encoding="utf-8") as fh:
        lines = fh.read().splitlines()
    section, inside = [], False
    for line in lines:
        if line.startswith("## "):
            if inside:
                break
            inside = line[3:].strip() == key
            if inside:
                section.append(line)
        elif inside:
            section.append(line)
    return "\n".join(section) + "\n" if section else f"No changelog entry for {key} in {path}\n"


def show_changelog():
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    try:
        text = changelog_section(CHANGELOG_FILE, "pve-nightly-update.py")
    except OSError:
        print(f"Changelog not found: {CHANGELOG_FILE}", file=sys.stderr)
        return 1
    if colors_wanted():
        text = re.sub(r"(\d+\.\d+\.\d{8}\.\d{6})", "\x1b[1;36m\\1\x1b[0m", text)
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    return 0


class SortedHelp(argparse.HelpFormatter):
    """Help options in ALPHABETICAL order (long name, without dashes)."""
    @staticmethod
    def _key(action):
        names = action.option_strings or [action.dest]
        return names[-1].lstrip("-").lower()

    def add_usage(self, usage, actions, groups, prefix=None):
        return super().add_usage(usage, actions if groups else sorted(actions, key=self._key), groups, prefix)

    def add_arguments(self, actions):
        return super().add_arguments(sorted(actions, key=self._key))


class LocalizedArgumentParser(argparse.ArgumentParser):
    """Fallback parser (apps/_i18n.py missing): options in alphabetical order, English messages."""
    def __init__(self, *args, **kwargs):
        kwargs.setdefault("formatter_class", SortedHelp)
        super().__init__(*args, **kwargs)



def apply_common_options(args, program, trace=False):
    """Common options --theme (apps/_theme.py) and, with trace, -v/--verbose (apps/_verbose.py). A missing module changes nothing."""
    import importlib.util

    def shared(name):
        spec = importlib.util.spec_from_file_location(name, os.path.join(SCRIPT_DIR, "apps", name + ".py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module
    try:
        shared("_theme").install(getattr(args, "theme", None), program, getattr(args, "config", None))
    except (OSError, ImportError):
        pass
    if trace and getattr(args, "verbose", False):
        try:
            shared("_verbose").enable()
        except (OSError, ImportError):
            pass


# Entries of --menu (apps/_menu.py): options to run again, label, label (translated by lang/PROGRAM.fr.po), confirmation
MENU_ENTRIES = [
    ([], 'State of the servers, without any change', 'State of the servers, without any change', False),
    (['--history'], 'History of the updates', 'History of the updates', False),
    (['--verify'], 'Look again at the problems of the last run', 'Look again at the problems of the last run', False),
    (['--apply'], 'Update the servers now', 'Update the servers now', True),
    (['--install-timer'], 'Install the nightly timer', 'Install the nightly timer', True),
]


def main():
    parser = (I18N.parser if I18N else LocalizedArgumentParser)(
        description="Updates the running LXC containers and VMs of the Proxmox host at night, one after the other, after their backups: ports, services and disk are checked before, "
                    "the reboot waits until nobody is connected (SSH, BigBlueButton, Odoo), then everything that ran before must be back; otherwise an e-mail and an alert in "
                    "pve-dashboard.py. Without --apply: report only, nothing is changed. The host itself is never updated.")
    parser.add_argument("--accept", action="store_true", help="With --guests: what is missing in these guests is wanted (service removed on purpose); the alert is removed, then exit")
    parser.add_argument("--apply", action="store_true", help="Update the servers now, after a question; without it, report only")
    parser.add_argument("--backup-max-age", type=float, default=30, metavar="HOURS",
                        help="No update of a guest without a backup of the last HOURS hours, by Proxmox or by odoo-backup.sh (default: 30; 0: no check); key BACKUP_MAX_AGE")
    parser.add_argument("--busy-units", default=BUSY_UNITS, metavar="UNITS", help="Services that must be finished in the guest before an update or a reboot (default: backup of Odoo, AIDE, apt); key BUSY_UNITS")
    parser.add_argument("--changelog", action="store_true", help="Show the change log")
    parser.add_argument("--color", choices=("auto", "always", "never"), default=None, metavar="WHEN",
                        help="Colors: auto = on a terminal only (default); always = in a pipe or a file as well (--color always | less -R); never = none (COLOR in the configuration file or in app-default.conf)")
    parser.add_argument("-c", "--config", metavar="FILE",
                        help="Configuration file to read ALONE (otherwise: /etc/default/pve-nightly-update.conf, then the personal file .pve-nightly-update.conf; keys BACKUP_MAX_AGE, "
                             "BUSY_UNITS, COLOR, EXCLUDE, GUESTS, IGNORE_PORTS, IGNORE_SERVICES, LANGUAGE, MAIL, MAIL_TO, MIN_FREE, NOT_BEFORE, REBOOT, SETTLE, SSH_IGNORE, THEME, VERBOSE, WINDOW)")
    parser.add_argument("--exclude", default=None, metavar="IDS", help="Guests never updated, by number: 120,430; key EXCLUDE")
    parser.add_argument("--guests", default=None, metavar="IDS",
                        help="The containers and VMs, by number, in the order of the updates (104,102,105) or « all » (default: every running guest, by number); key GUESTS")
    parser.add_argument("--history", nargs="?", type=int, const=30, default=None, metavar="DAYS", help="Show the updates of the last DAYS days (default: 30), then exit")
    parser.add_argument("--ignore-ports", default="udp/16384-32768", metavar="PORTS",
                        help="Ports left out of the comparison: tcp/9999 udp/16384-32768 (default: udp/16384-32768, sound and video of BigBlueButton); key IGNORE_PORTS")
    parser.add_argument("--ignore-services", default=None, metavar="NAMES", help="Services left out of the comparison (* allowed), besides those that stop by themselves; key IGNORE_SERVICES")
    parser.add_argument("--install-timer", action="store_true", help="Install a systemd timer that updates the servers every night at the start of WINDOW, then exit (root)")
    parser.add_argument("--lang", choices=I18N.disponibles if I18N else ["en"], metavar="LANG", help="Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)")
    parser.add_argument("--mail", choices=("problems", "always", "never"), default="problems", metavar="WHEN", help="E-mail at the end of a run: problems (default), always or never; key MAIL")
    parser.add_argument("--mail-to", default=None, metavar="ADDRESS", help="Recipient of the e-mail (default: root, forwarded by Proxmox to the address of root@pam); key MAIL_TO")
    parser.add_argument("--min-free", type=int, default=2048, metavar="MB", help="No update when a disk of the guest has less free space (default: 2048; /boot: 300 at most); key MIN_FREE")
    parser.add_argument("--not-before", default=None, metavar="ID=HH:MM", help="With --scheduled: guests not updated before a given time, after their own backup: 105=04:20; key NOT_BEFORE")
    parser.add_argument("--reboot", choices=("needed", "always", "never"), default="needed", metavar="WHEN",
                        help="Reboot after the update: needed = when the system asks for it or when programs still use replaced files (default), always, or never; key REBOOT")
    parser.add_argument("--report-err", action="store_true", help="Print at the end an error report to copy and paste (program, version, server, failures, warnings)")
    parser.add_argument("--scheduled", action="store_true", help="With --apply: only inside WINDOW, and no new update nor reboot at its end (what the timer runs)")
    parser.add_argument("--settle", type=int, default=900, metavar="SECONDS", help="After a reboot, time left to the services to come back (60 to 3600, default: 900); key SETTLE")
    parser.add_argument("--ssh-ignore", default=None, metavar="NAMES", help="Accounts whose SSH sessions do not delay a reboot (account of a robot); key SSH_IGNORE")
    parser.add_argument("--uninstall-timer", action="store_true", help="Remove the timer of --install-timer, then exit")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show each command run, and the names of the services")
    parser.add_argument("--verify", action="store_true", help="Look again at the problems of the last run; the alert disappears when every service is back. Then exit")
    parser.add_argument("--version", action="version", version=f"pve-nightly-update.py version {__version__}")
    parser.add_argument("--window", default="03:00-05:00", metavar="HH:MM-HH:MM", help="Hours of the nightly updates, local time (default: 03:00-05:00); after a change: --install-timer again; key WINDOW")
    parser.add_argument("--yes", action="store_true", help="With --apply: no question (scheduled tasks)")
    if "--version" not in sys.argv[1:]:
        print(f"pve-nightly-update.py v{__version__}")
    defaults, problems = I18N.defauts(parser, SCHEMA_CONFIG) if I18N else ({}, [])
    parser.add_argument("--config-merge", action="store_true",
                        help="Rewrite the configuration file from the NEW default configuration (example of the current language), keeping the values set in the file "
                             "read until now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c: that file only). Then exit")
    parser.add_argument("--theme", type=int, choices=(0, 1, 2, 3, 4), default=None, metavar="N",
                        help="Color theme: 0 = the colors of the terminal (default); 1 = dark background; 2 = light background; 3 = dark background, high contrast; 4 = light background, high contrast (THEME in the configuration file or in app-default.conf)")
    parser.add_argument("--menu", action="store_true", help="interactive menu of the common operations (dialog if installed; terminal required)")
    args = parser.parse_args()
    apply_common_options(args, "pve-nightly-update")            # common options --theme and -v/--verbose
    if args.menu:                                                            # common option --menu (apps/_menu.py)
        import importlib.util as _ilu
        _spec = _ilu.spec_from_file_location("_menu", os.path.join(SCRIPT_DIR, "apps", "_menu.py"))
        _menu = _ilu.module_from_spec(_spec)
        _spec.loader.exec_module(_menu)
        _menu.menu(os.path.abspath(__file__), sys.argv[1:], MENU_ENTRIES,
                   traduire=I18N.tr if I18N else None, langue=I18N.langue if I18N else "en",
                   configuration=_menu.configuration_de(SCRIPT_DIR, "pve-nightly-update", sys.argv[1:]),
                   nom=f"pve-nightly-update.py v{__version__}")
    if args.config and not os.path.isfile(args.config):
        parser.error(f"configuration file not found: {args.config}")
    if I18N:
        I18N.afficher_configuration(defaults, problems)
    if args.config_merge:                     # --config-merge (apps/_config.py fusionner, same rule for every program)
        sys.path.insert(0, os.path.join(SCRIPT_DIR, "apps"))
        import _config
        langue = getattr(I18N, "langue", None) or "fr"
        sys.exit(_config.fusionner_cli(SCRIPT_NAME, args.config, langue))
    if args.changelog:
        return show_changelog()
    if PVE is None:
        eprint("ERROR: component apps/_pve.py missing: copy the whole rlq-admin-tools folder (apps/ included).")
        return 2
    PVE.VERBOSE = args.verbose
    # a wrong value of the configuration file is refused too: argparse only checks the command line
    if parse_window(args.window) is None:
        parser.error("--window: HH:MM-HH:MM expected (WINDOW)")
    if args.reboot not in ("needed", "always", "never") or args.mail not in ("problems", "always", "never") or not 60 <= args.settle <= 3600 or args.min_free < 0:
        parser.error("wrong value: --reboot needed|always|never, --mail problems|always|never, --settle 60 to 3600, --min-free 0 or more")
    try:
        parse_not_before(args.not_before)
    except ValueError as wrong:
        parser.error(f"--not-before: ID=HH:MM expected (NOT_BEFORE): {wrong}")
    if args.install_timer:
        return install_timer(args.window)
    if args.uninstall_timer:
        return uninstall_timer()
    if args.history is not None:
        return show_history(max(1, args.history))
    if os.geteuid() != 0 and "PVE_TOOLS_PVE_DIR" not in os.environ:
        eprint("ERROR: this program needs root on the Proxmox host (pct exec, qm guest exec).")
        return 2
    info = PVE.guests()
    if not info:
        eprint(f"ERROR: no guest found in {PVE.PVE_DIR}: run this program on the Proxmox host, as root.")
        return 2
    if not (args.apply or args.verify or args.accept):
        return check(args, info)
    os.makedirs(STATE_DIR, mode=0o750, exist_ok=True)
    with open(os.path.join(STATE_DIR, "lock"), "w", encoding="utf-8") as lock:          # one run at a time, by hand or by the timer
        try:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except OSError:
            eprint("ERROR: another run of pve-nightly-update.py is in progress.")
            return 3
        return accept(args) if args.accept else verify(args, info) if args.verify else apply(args, info)


def protected_main():
    try:
        return main()
    except KeyboardInterrupt:
        print("\nInterrupted (Ctrl-C).", file=sys.stderr)
        return 130
    except OSError as problem:
        if isinstance(problem, BrokenPipeError):
            raise
        eprint(f"ERROR: {problem}")
        return 3


def launch_with_report(function):
    """--report-err: paste-ready error report at the end of the run (apps/_rapport.py, if next to this file)."""
    arguments = sys.argv[1:]
    if "--report-err" in arguments and not {"-h", "--help", "--version", "--changelog"} & set(arguments):
        try:
            spec = importlib.util.spec_from_file_location("_rapport", os.path.join(SCRIPT_DIR, "apps", "_rapport.py"))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        except Exception as e:
            print(f"--report-err unavailable ({e}), normal run.", file=sys.stderr)
            return function()
        return module.lancer(function, os.path.basename(__file__), __version__, SCRIPT_DIR)
    return function()


if __name__ == "__main__":
    try:
        sys.exit(launch_with_report(protected_main))
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(0)
