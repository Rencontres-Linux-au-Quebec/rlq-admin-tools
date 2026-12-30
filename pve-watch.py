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
# pve-watch.py - OVERVIEW OF A PROXMOX VE SERVER: the host and every LXC container and VM in one table, then the problems found, worst first.
#   * Host: ZFS pools, failed services, storages almost full, failed Proxmox tasks (backups, migrations...), age of the last backup of each guest,
#     external metric server; host-perf-audit.py --health (SMART counters, kernel messages) when it is next to this program.
#   * Guests: stopped although started at boot, memory and disk almost full, restarted recently; INSIDE each running guest (pct exec, QEMU guest
#     agent, read-only): failed services, firewall inactive, fail2ban stopped, restart required, pending updates (security ones apart), full file
#     systems, version of the suite in /opt/rlq-admin-tools, alerts of the programs of the suite (alert-history*.tsv of web-monitor.py and app-log-live.py).
#   * Common files of /etc/default not up to date in the guests (pve-config-sync.py --check).
#   * --notify: when a problem is NEW (reminder after 24 hours, one message when all is back to normal): system journal, e-mail and an Odoo discussion
#     thread (odoo-chat-post.py). Every change of state is kept in /var/lib/pve-watch/alert-history.tsv (--alert-history).
#   * Certificate of the web interface (port 8006): expiry (CERT_WARN days), name, ACME never obtained, port 80 closed to Let's Encrypt.
#   * --acme-setup: opens the port 80 of the host in the firewall of Proxmox for the ACME validation (HTTP), then orders the certificate.
#   * --tailscale-setup: for a host reached through Tailscale only: certificate of its name in *.ts.net, no port opened, renewed every day by a timer.
#   * Mail of the host: messages refused by the other server during the last 24 hours, with the reason; --postfix-ipv4 makes Postfix send over IPv4 only
#     (Gmail refuses the IPv6 mail of a server without a PTR record).
#   * --metrics-setup: sends the metrics of Proxmox (host, guests, storages) to an InfluxDB server, for the graphs of Grafana (METRICS_* keys).
# Configuration (common rule): /etc/default/pve-watch.conf THEN ~/.pve-watch.conf (the last one wins; keys ACME_DOMAIN, BACKUP_EXCLUDE, BACKUP_MAX_AGE, CERT_WARN, CHAT_THREAD, DISK_WARN,
# EXCLUDE, LANGUAGE, MAIL_TO, MEM_WARN, METRICS_*, NO_CONFIG_CHECK, NO_HOST_HEALTH, NO_INSIDE, STORAGE_WARN, TASKS_HOURS, VERBOSE); -c/--config: that file
# ALONE; the command line takes priority.
#
#
# Usage:
#   pve-watch.py                       the table and the problems (about 5 seconds per running guest)
#   pve-watch.py --no-inside           the host and what Proxmox knows of the guests only (a few seconds)
#   pve-watch.py --notify              alerts (journal, e-mail, Odoo) when something is new: what the timer runs
#   pve-watch.py --install-timer       every 15 minutes
#   pve-watch.py --alert-history 7     the problems that appeared or disappeared during the last 7 days
#   pve-watch.py --acme-setup          the certificate of Let's Encrypt for the web interface of Proxmox (port 80 opened, after a question)
#   pve-watch.py --metrics-setup       the metrics of Proxmox sent to InfluxDB (graphs in Grafana)
#   pve-watch.py --json                the same overview for another program
#   pve-watch.py --tailscale-setup     the certificate of the Tailscale name for the port 8006, without any open port
#   --exclude, --guests, --lang, --verbose, --report-err, --version, --changelog
import argparse
import datetime
import importlib.util
import json
import os
import re
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time
import traceback

__version__ = "1.15.20261230.132811"
NOTIFY_ERROR = 3                  # exit code of --notify when the program itself failed; 0 nothing, 1 to watch, 2 problems

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
SCRIPT_NAME = os.path.splitext(os.path.basename(__file__))[0]
CHANGELOG_FILE = os.path.join(SCRIPT_DIR, "CHANGELOG.md")
STATE_DIR = os.environ.get("PVE_WATCH_STATE_DIR", "/var/lib/pve-watch")
PROC = os.environ.get("PVE_WATCH_PROC", "/proc")                # the variable: tests only
TASKS_INDEX = os.environ.get("PVE_WATCH_TASKS_INDEX", "/var/log/pve/tasks/index")
ALERT_HISTORY = "alert-history.tsv"
GUEST_ALERTS = os.environ.get("PVE_WATCH_GUEST_ALERTS", "/var/lib/web-monitor/alert-history*.tsv")      # in each guest; the variable: tests only
HISTORY_KEEP_DAYS = 183
UNIT = "pve-watch"
REMINDER_SECONDS = 86400
APP_ALERTS = "app-alerts:"                                  # 1.14: findings of the alerts of a guest: app-alerts:VMID:KIND|KIND
ACME_COMMENT = "ACME validation (pve-watch.py)"        # comment of the firewall rule, to find it again
ACME_RENEW_DAYS = 30                                        # Proxmox renews by itself from this age (pve-daily-update)
CERT_UNIT = "pve-watch-cert"                                # timer of --tailscale-setup: pve-watch.py --tailscale-renew, every day
FIREWALL_WAIT = float(os.environ.get("PVE_WATCH_FIREWALL_WAIT", "30"))       # seconds; pve-firewall applies a new rule within 10 s; the variable: tests only
LXC_NORMAL_FAILURES = {"run-rpc_pipefs.mount", "sys-kernel-config.mount", "sys-kernel-debug.mount", "sys-kernel-tracing.mount", "sys-fs-fuse-connections.mount",
                       "dev-hugepages.mount", "dev-mqueue.mount", "proc-sys-fs-binfmt_misc.mount", "systemd-udev-load-credentials.service", "systemd-udev-trigger.service",
                       "systemd-udevd.service", "systemd-modules-load.service", "systemd-sysctl.service", "systemd-remount-fs.service", "systemd-binfmt.service",
                       "systemd-journald-audit.socket", "apparmor.service", "systemd-networkd-wait-online.service", "chrony.service", "chronyd.service", "ntp.service",
                       "ntpsec.service", "systemd-timesyncd.service", "openntpd.service"}       # same list as host-perf-audit.py: normal in a container
DISK_USAGE = "".join(("d", "u -xh --max-depth=2 "))      # the command, written so that the catalogue test does not read its name as a French word
VERBOSE = False

# What is looked at INSIDE a guest, read-only. Each part starts with "@@name".
INSIDE_SCRIPT = r'''
echo @@failed; systemctl --failed --plain --no-legend 2>/dev/null | awk '{print $1}'
echo @@firewall
ipt=$(iptables -S INPUT 2>/dev/null | grep -cE -- '^-P INPUT (DROP|REJECT)$|^-A INPUT( (! )?-i [^ ]+)?( -p (tcp|all))?( -m comment --comment ("[^"]*"|[^ ]+))?( -m conntrack --ctstate [A-Z,]*NEW[A-Z,]*)? -j (DROP|REJECT|YNH_INPUT|ufw-before-input)( |$)')
nft=$(nft list ruleset 2>/dev/null | awk '/^table /{v6=($2 == "ip6")} !v6 && /hook input .*policy (drop|reject)/{n++} END{print n+0}')
ufw=$(ufw status 2>/dev/null | head -1 | awk '{print $2}'); echo "ipt=${ipt:-0} nft=${nft:-0} ufw=${ufw:-none}"
echo @@fail2ban; if [ -e /etc/fail2ban ]; then systemctl is-active fail2ban 2>/dev/null || echo inactive; else echo absent; fi
echo @@reboot; [ -f /var/run/reboot-required ] && echo yes
echo @@updates; if command -v apt-get >/dev/null; then u=$(apt-get -s -o Debug::NoLocking=1 upgrade 2>/dev/null | grep '^Inst'); \
  echo "all=$(printf '%s' "$u" | grep -c '^Inst') security=$(printf '%s' "$u" | grep -ci 'security')"; fi
echo @@df; df -P -x tmpfs -x devtmpfs -x overlay -x squashfs 2>/dev/null | awk 'NR>1 && $2>0 {print $5, $4, $6}'
echo @@memory; awk '/^MemTotal:/ {t = $2} /^MemAvailable:/ {a = $2} END {if (t && a) print t, a}' "${PVE_WATCH_MEMINFO:-/proc/meminfo}" 2>/dev/null
echo @@suite; [ -x /opt/rlq-admin-tools/nginx-hardening.sh ] && /opt/rlq-admin-tools/nginx-hardening.sh --version 2>/dev/null | head -1
echo @@units; python3 -I /opt/rlq-admin-tools/apps/_units.py 2>/dev/null
echo @@alerts; cat $ALERTS 2>/dev/null | awk -F'\t' -v s="$SINCE" '$1 >= s' | sort | tail -200
echo @@end
'''


def _start():
    try:
        spec = importlib.util.spec_from_file_location("_i18n", os.path.join(SCRIPT_DIR, "apps", "_i18n.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.demarrer(SCRIPT_DIR, SCRIPT_NAME, "PVE_WATCH_LANG", ("_pve",))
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
        return COLOR_MODULE.enabled("pve-watch", stream)
    return stream.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"


colors_wanted()              # the choice is given to the programs started (NGINX_TOOLS_COLOR_OUT)
T = I18N.tr if I18N else (lambda text: text)       # column titles: translated BEFORE padding
LANG = (getattr(I18N, "langue", None) or "en") if I18N else "en"    # language passed to host-perf-audit.py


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
UNITS = load_module("_units")
SCHEMA_CONFIG = {"ACME_DOMAIN": ("acme_domain", str), "CERT_WARN": ("cert_warn", float), "BACKUP_EXCLUDE": ("backup_exclude", str), "BACKUP_MAX_AGE": ("backup_max_age", float), "CHAT_THREAD": ("chat_thread", str), "DISK_WARN": ("disk_warn", float),
                 "EXCLUDE": ("exclude", str), "GUESTS": ("guests", str), "MAIL_TO": ("mail_to", str), "MEM_WARN": ("mem_warn", float),
                 "METRICS_BUCKET": ("metrics_bucket", str), "METRICS_ID": ("metrics_id", str), "METRICS_ORG": ("metrics_org", str), "METRICS_PORT": ("metrics_port", int),
                 "METRICS_PROTO": ("metrics_proto", str), "METRICS_SERVER": ("metrics_server", str), "METRICS_TOKEN": ("metrics_token", str),
                 "NO_CONFIG_CHECK": ("no_config_check", bool), "NO_HOST_HEALTH": ("no_host_health", bool), "NO_INSIDE": ("no_inside", bool),
                 "STORAGE_WARN": ("storage_warn", float), "TASKS_HOURS": ("tasks_hours", float), "VERBOSE": ("verbose", bool)}
COLOR = colors_wanted()
ORDER = {"bad": 0, "warn": 1, "info": 2, "ok": 3}


def color(code, text):
    return f"\x1b[{code}m{text}\x1b[0m" if COLOR else str(text)


def tag(level):
    """[OK] green, [WARN] yellow, [FAIL] red (terminal only)."""
    return {"ok": color("32", "[OK]  "), "warn": color("33", "[WARN]"), "bad": color("31", "[FAIL]"), "info": "[i]   "}[level]


STATES = {"running": "[state] running", "stopped": "[state] stopped", "paused": "[state] paused", "suspended": "[state] suspended"}


def label(key):
    """A short word translated by the catalogue under a prefixed key ("[fw] yes", "[state] running"), so that a bare word such as « yes » is never
    replaced inside other texts (« --yes »); without translation, the prefix is dropped."""
    text = T(key)
    return re.sub(r"^\[\w+\] ", "", text)


def state_label(status):
    return label(STATES[status]) if status in STATES else status


def run(cmd, timeout=60, data=None):
    return PVE.run(cmd, timeout=timeout, data=data) if PVE else (None, "")


def pct(part, whole):
    return 100.0 * part / whole if whole else 0.0


def gib(n):
    return f"{n / 1073741824:.0f}" if n >= 10 * 1073741824 else f"{n / 1073741824:.1f}"


def ago(seconds):
    s = int(seconds)
    return f"{s // 86400} " + label("[unit] d") if s >= 86400 else f"{s // 3600} h" if s >= 3600 else f"{s // 60} min"


class Findings:
    """The problems found: (level, key, scope, text, commands). The key names the problem without its numbers, so that an alert is new only when
    a NEW problem appears (a disk going from 91 % to 92 % is the same problem)."""
    def __init__(self):
        self.items = []

    def add(self, level, key, scope, text, commands=()):
        self.items.append((level, key, scope, text, list(commands)))

    def sorted(self):
        return sorted(self.items, key=lambda i: (ORDER[i[0]], 0 if i[2] == "host" else 1, int(i[2]) if str(i[2]).isdigit() else 0))

    def alerts(self):
        return [i for i in self.items if i[0] in ("bad", "warn")]

    def worst(self, scope):
        levels = [i[0] for i in self.items if i[2] == scope and i[0] in ("bad", "warn")]
        return min(levels, key=lambda l: ORDER[l]) if levels else "ok"


# ---------------------------------------------------------------------------------------------------------------- the host
def check_host(f, args, resources, info):
    node = socket.gethostname().split(".")[0]
    row = {"node": node}
    for r in resources or []:
        if r.get("type") == "node" and r.get("node", "").split(".")[0] == node:
            # 1.11: without the ZFS cache, given back when a program needs memory
            row.update(cpu=r.get("cpu", 0) * 100, mem=max(0, r.get("mem", 0) - PVE.zfs_cache(PROC)), maxmem=r.get("maxmem", 0), uptime=r.get("uptime", 0))
            if pct(row["mem"], row["maxmem"]) >= args.mem_warn:
                f.add("warn", "host-mem", "host", f"memory of the host {pct(row['mem'], row['maxmem']):.0f} % used ({gib(row['mem'])} of {gib(row['maxmem'])} GiB)",
                      ["free -g", "arc_summary -s arc 2>/dev/null | head -20"])
    storages = []
    for r in resources or []:
        if r.get("type") != "storage" or r.get("node", "").split(".")[0] != node:
            continue
        name, used = r.get("storage", "?"), pct(r.get("disk", 0), r.get("maxdisk", 0))
        storages.append((name, used))
        if r.get("status") not in (None, "available"):
            f.add("bad", f"storage-down:{name}", "host", f"storage {name}: state {r.get('status')}", [f"pvesm status --storage {name}"])
        elif used >= max(args.storage_warn, 95):
            f.add("bad", f"storage-full:{name}", "host", f"storage {name}: used {used:.0f} %", [f"pvesm status --storage {name}"])
        elif used >= args.storage_warn:
            f.add("warn", f"storage-full:{name}", "host", f"storage {name}: used {used:.0f} %", [f"pvesm status --storage {name}"])
    row["storages"] = storages
    code, out = run(["zpool", "status", "-x"], 60)
    if code is not None and out.strip() and "all pools are healthy" not in out and "no pools available" not in out:
        pools = re.findall(r"^\s*pool:\s*(\S+)", out, re.M)
        f.add("bad", "zfs-pools", "host", "ZFS: pool not healthy: " + (", ".join(pools) or out.strip().splitlines()[0][:120]), ["zpool status -v"])
    code, out = run(["systemctl", "--failed", "--plain", "--no-legend"], 30)
    failed = [l.split()[0] for l in (out or "").splitlines() if l.split()]
    if code == 0 and failed:
        f.add("warn", "host-failed:" + ",".join(sorted(failed)), "host", f"failed services on the host: {', '.join(failed[:6])}",
              [f"systemctl status {u} --no-pager -n 15" for u in failed[:3]])
    old = UNITS.stale() if UNITS else []                    # 1.13: services that --install-timer must write again (apps/_units.py)
    if old:
        f.add("warn", "units:host:" + ",".join(r[0] for r in old), "host", f"services installed on the host with old settings: {', '.join(r[0] for r in old)}",
              [os.path.join(SCRIPT_DIR, r[2]) for r in old])
    check_tasks(f, args)
    check_backups(f, args, info)
    check_mail(f)
    row["certificate"] = check_certificate(f, args, node)
    servers = PVE.pvesh_json("/cluster/metrics/server") if PVE else None
    row["metrics"] = [s.get("id") for s in servers or [] if not s.get("disable")]
    if servers is not None and not row["metrics"]:
        f.add("info", "no-metrics", "host", "no external metric server: no graphs of the history of the host and the guests (pve-watch.py --metrics-setup, InfluxDB + Grafana)")
    return row


def check_tasks(f, args):
    """Proxmox tasks that ended on an error during the last TASKS_HOURS hours (index of /var/log/pve/tasks)."""
    since = time.time() - args.tasks_hours * 3600
    failed = {}
    for path in (TASKS_INDEX, TASKS_INDEX + ".1"):
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                lines = fh.read().splitlines()
        except OSError:
            continue
        for line in lines:
            m = re.match(r"(UPID:[^:]*:[0-9A-F]+:[0-9A-F]+:([0-9A-F]+):([^:]*):([^:]*):[^:]*:)\s+[0-9A-F]+\s+(.*)$", line)
            if not m or int(m.group(2), 16) < since:
                continue
            status = m.group(5).strip()
            if status == "OK" or status.startswith("WARNINGS"):
                continue
            failed.setdefault((m.group(3), m.group(4)), []).append((int(m.group(2), 16), status, m.group(1)))
    for (kind, ident), runs in sorted(failed.items()):
        when, status, upid = max(runs)
        level = "bad" if kind in ("vzdump", "vzrestore", "qmigrate", "vzmigrate") else "warn"
        f.add(level, f"task:{kind}:{ident}", ident if ident.isdigit() else "host",
              f"Proxmox task {kind}" + (f" of {ident}" if ident else "") + f" failed ({len(runs)} times, last {datetime.datetime.fromtimestamp(when).strftime('%Y-%m-%d %H:%M')}): {status[:120]}",
              [f"pvenode task log {upid} | tail -20"])


def backup_date(volid):
    """Date (epoch) of a backup from its name: vzdump-lxc-105-2026_12_04-01_00_02.tar.zst or ct/105/2026-12-04T05:00:02Z (Proxmox Backup Server)."""
    m = re.search(r"(\d{4})_(\d\d)_(\d\d)-(\d\d)_(\d\d)_(\d\d)", volid) or re.search(r"(\d{4})-(\d\d)-(\d\d)T(\d\d):(\d\d):(\d\d)Z", volid)
    if not m:
        return None
    t = datetime.datetime(*map(int, m.groups()))
    if volid.rstrip().endswith("Z"):
        t = t.replace(tzinfo=datetime.timezone.utc)
    return t.timestamp()


def check_backups(f, args, info):
    """Age of the last backup of each guest, read from the storages that hold backups (pvesm list). BACKUP_EXCLUDE: guests saved another way."""
    if args.backup_max_age <= 0:
        return
    code, out = run(["pvesm", "status", "--content", "backup"], 60)
    if code != 0:
        return
    stores = [l.split()[0] for l in out.splitlines()[1:] if l.split() and l.split()[2:3] == ["active"]]
    last = {}
    for store in stores:
        code, out = run(["pvesm", "list", store, "--content", "backup"], 120)
        for line in (out or "").splitlines()[1:]:
            c = line.split()
            if len(c) >= 5 and c[-1].isdigit():
                when = backup_date(c[0])
                if when:
                    last[c[-1]] = max(last.get(c[-1], 0), when)
    excluded = {v for v in re.split(r"[\s,;]+", args.backup_exclude or "") if v}
    for vmid, g in info.items():
        if g["template"] or vmid in excluded:
            continue
        if vmid not in last:
            f.add("warn", f"backup-none:{vmid}", vmid, f"{vmid} ({g['name']}): no backup on the storages of Proxmox"
                  + " (saved another way, such as odoo-backup.sh? add it to BACKUP_EXCLUDE)", ["cat /etc/pve/jobs.cfg"])
        elif time.time() - last[vmid] > args.backup_max_age * 3600:
            f.add("warn", f"backup-old:{vmid}", vmid, f"{vmid} ({g['name']}): last backup {ago(time.time() - last[vmid])} ago "
                  f"(more than {args.backup_max_age:g} h)", ["cat /etc/pve/jobs.cfg", f"vzdump {vmid} --mode snapshot   # one backup now"])


# ------------------------------------------------------------------------------------------------------------------ mail of the host (Postfix)
def postfix_protocols():
    """Value of inet_protocols of Postfix (all, ipv4...), "" when Postfix is not installed."""
    code, out = run(["postconf", "-h", "inet_protocols"], 15)
    return out.strip() if code == 0 else ""


def check_mail(f):
    """Messages that another mail server refused during the last 24 hours: the alerts of the host may be among them."""
    protocols = postfix_protocols()
    if not protocols:
        return
    _code, out = run(["journalctl", "--no-pager", "-o", "cat", "--since", "24 hours ago", "-u", "postfix*"], 60)
    refused = [l for l in (out or "").splitlines() if "status=bounced" in l and re.search(r"relay=[^,]*\[", l)]       # another server, not a local delivery
    if not refused:
        return
    ipv6 = [l for l in refused if re.search(r"relay=[^,]*\[[0-9a-fA-F]*:", l) and re.search(r"IPv6|PTR", l)]
    spf = next((m for m in (re.search(r"SPF \[([A-Za-z0-9.-]+)\] with ip: \[([0-9a-fA-F.:]+)\]", l) for l in reversed(refused)) if m), None)
    reason = re.search(r"said: (.*)$", refused[-1])
    text = f"mail of the host: {len(refused)} messages refused by the other server during the last 24 hours: {reason.group(1)[:160] if reason else refused[-1][-160:]}"
    commands = ["journalctl -u 'postfix*' --since -24h | grep status=bounced"]
    if ipv6 and protocols != "ipv4":
        commands.insert(0, "pve-watch.py --postfix-ipv4")
    f.add("warn", "mail-refused", "host", text, commands)
    if spf:
        kind = "ip6" if ":" in spf.group(2) else "ip4"
        f.add("warn", "mail-spf", "host", f"mail of the host: no valid SPF record; add this TXT record to the DNS for {spf.group(1)}: v=spf1 {kind}:{spf.group(2)} -all")


def postfix_ipv4(args):
    """--postfix-ipv4: inet_protocols=ipv4, then a restart of Postfix; the previous value comes back when Postfix does not start."""
    before = postfix_protocols()
    if not before:
        eprint("ERROR: Postfix is not installed on this host (postconf not found).")
        return 2
    if before == "ipv4":
        print(f"  {tag('ok')} nothing to do: Postfix already uses IPv4 only")
        return 0
    if not (run(["ip", "-4", "route", "show", "default"], 15)[1] or "").strip():
        eprint("ERROR: this host has no IPv4 route to the Internet: nothing done.")
        return 2
    todo = [["postconf", "-e", "inet_protocols=ipv4"], ["systemctl", "restart", "postfix"]]
    print(f"\nPOSTFIX OVER IPv4 ONLY (now: inet_protocols={before})")
    print("  What will be done:")
    for cmd in todo:
        print("    $ " + shlex.join(cmd))
    if not args.yes:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            print("  Not done: no terminal to confirm it (add --yes).")
            return 2
        try:
            answer = input("  Go on? [y/N]: ").strip().lower()
        except EOFError:
            answer = ""
        if answer not in ("o", "oui", "y", "yes"):
            print("  Not done.")
            return 2
    for cmd in todo + [["systemctl", "is-active", "postfix"]]:
        code, out = run(cmd, 120)
        if code != 0:
            run(["postconf", "-e", f"inet_protocols={before}"], 15)
            run(["systemctl", "restart", "postfix"], 120)
            eprint(f"ERROR: failed: {shlex.join(cmd)}: {(out or '').strip()[:300]}. Previous value put back.")
            return 1
    print(f"  {tag('ok')} done: Postfix sends over IPv4 only")
    print(f"  To go back: postconf -e 'inet_protocols={before}' && systemctl restart postfix")
    return 0


# ------------------------------------------------------------------------------------------------ certificate of the web interface (ACME)
def certificate(node):
    """The certificate served on the port 8006: (information, custom). custom: ordered or uploaded (pveproxy-ssl.pem), otherwise the one signed by Proxmox itself.
    (None, False) when pvesh does not answer."""
    certs = {c.get("filename"): c for c in (PVE.pvesh_json(f"/nodes/{node}/certificates/info") if PVE else None) or []}
    custom = certs.get("pveproxy-ssl.pem")
    return custom or certs.get("pve-ssl.pem"), bool(custom)


def acme_config(node):
    """(account, {domain: plugin}) of the ACME configuration of the node; plugin "standalone": validation by HTTP on the port 80."""
    conf = (PVE.pvesh_json(f"/nodes/{node}/config") if PVE else None) or {}
    account, domains = "", {}
    for part in str(conf.get("acme") or "").split(","):
        key, _, value = part.partition("=")
        if key == "account":
            account = value
        elif key == "domains":
            domains.update((d.strip().lower(), "standalone") for d in value.split(";") if d.strip())
    for key, value in conf.items():
        if re.fullmatch(r"acmedomain\d+", key):
            parts = [p.partition("=") for p in str(value).split(",")]
            fields = {k if eq else "domain": v if eq else k for k, eq, v in parts}
            if fields.get("domain"):
                domains[fields["domain"].lower()] = fields.get("plugin") or "standalone"
    return account, domains


def names_missing(cert, domains):
    """The domains that the certificate does not cover (a name *.example.com covers one level)."""
    names = {str(n).lower() for n in cert.get("san") or []}
    return sorted(d for d in domains if d not in names and "*." + d.partition(".")[2] not in names)


def port_in(ports, port):
    """True when the list of ports of a rule (« 80 », « 80,443 », « 70:90 ») holds this one."""
    for part in str(ports).split(","):
        low, _, high = part.strip().partition(":")
        if low.isdigit() and int(low) <= port <= int(high if high.isdigit() else low):
            return True
    return str(ports).strip().lower() in ("http", "www") and port == 80


def port80_open(node):
    """True / False: does the firewall of Proxmox let everyone reach the port 80 of the host? None: unknown (pvesh does not answer).
    Read from its configuration, the same for its two versions (iptables and nftables); the first rule that applies to everyone decides."""
    cluster, host = PVE.pvesh_json("/cluster/firewall/options"), PVE.pvesh_json(f"/nodes/{node}/firewall/options")
    if cluster is None or host is None:
        return None
    if str(cluster.get("enable", 0)) != "1" or str(host.get("enable", 1)) == "0":
        return True
    own, common = PVE.pvesh_json(f"/nodes/{node}/firewall/rules"), PVE.pvesh_json("/cluster/firewall/rules")
    if own is None or common is None:
        return None
    m = re.search(r"\bdev (\S+)", run(["ip", "-o", "route", "show", "default"], 15)[1] or "")
    public = m.group(1) if m else None
    rules = []
    for rule in own + common:
        if str(rule.get("enable", 1)) == "0" or (rule.get("iface") and rule["iface"] != public):
            continue
        rules += PVE.pvesh_json(f"/cluster/firewall/groups/{rule.get('action')}") or [] if rule.get("type") == "group" else [rule]
    for rule in rules:
        if rule.get("type") != "in" or str(rule.get("enable", 1)) == "0" or rule.get("source") or rule.get("sport"):
            continue                                        # a rule for some addresses only does not decide for Let's Encrypt
        macro, proto = str(rule.get("macro") or "").lower(), str(rule.get("proto") or "").lower()
        if macro and macro not in ("http", "web") or proto not in ("", "tcp", "6") or rule.get("dport") and not port_in(rule["dport"], 80):
            continue
        return str(rule.get("action", "")).upper() == "ACCEPT"
    return str(cluster.get("policy_in", "DROP")).upper() == "ACCEPT"


def tailscale_name():
    """(name of this host in the Tailscale network, certificates allowed): ("", False) when Tailscale is absent or stopped."""
    code, out = run(["tailscale", "status", "--json"], 20)
    try:
        status = json.loads(out) if code == 0 else {}
    except ValueError:
        status = {}
    name = str((status.get("Self") or {}).get("DNSName") or "").rstrip(".").lower()
    if status.get("BackendState") != "Running" or not re.fullmatch(r"([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+ts\.net", name):
        return "", False
    return name, name in [str(d).lower() for d in status.get("CertDomains") or []]


def tailscale_install(name):
    """Asks tailscaled for the certificate of this name (it renews its own copy when needed) and gives it to Proxmox when it changed.
    Returns (ok, changed, message). The private key only goes through a temporary folder of root, mode 700."""
    with tempfile.TemporaryDirectory(prefix="pve-watch-cert-") as folder:
        crt, key = os.path.join(folder, "cert.pem"), os.path.join(folder, "key.pem")
        code, out = run(["tailscale", "cert", "--cert-file", crt, "--key-file", key, name], 300)
        if code != 0:
            return False, False, "tailscale cert: " + ((out or "").strip()[-300:] or "no answer")
        try:
            with open(crt, encoding="ascii") as fh:
                fresh = "".join(fh.read().split())
        except (OSError, ValueError) as problem:
            return False, False, f"tailscale cert: {problem}"
        try:
            with open(os.path.join(PVE.PVE_DIR, "local", "pveproxy-ssl.pem"), encoding="ascii") as fh:
                if "".join(fh.read().split()) == fresh:
                    return True, False, ""
        except (OSError, ValueError):
            pass
        code, out = run(["pvenode", "cert", "set", crt, key, "--force", "1", "--restart", "1"], 120)
        return code == 0, code == 0, "" if code == 0 else "pvenode cert set: " + (out or "").strip()[-300:]


def tailscale_renew():
    """What the daily timer runs. Never replaces a certificate that --tailscale-setup did not install."""
    node = socket.gethostname().split(".")[0]
    name, _allowed = tailscale_name()
    if not name:
        eprint("ERROR: Tailscale is absent or stopped on this host.")
        return 1
    cert, custom = certificate(node)
    if not cert:
        eprint("ERROR: pvesh does not answer: run this option on the Proxmox host, as root.")
        return 1
    if not custom or names_missing(cert, [name]):
        print(f"  Another certificate is in place: nothing changed. To use the one of {name}: pve-watch.py --tailscale-setup")
        return 0
    ok, changed, problem = tailscale_install(name)
    if not ok:
        eprint(f"ERROR: certificate of {name} not renewed: {problem}")
        return 1
    print(f"  {tag('ok')} certificate of {name}: " + ("renewed" if changed else "still the current one"))
    return 0


def tailscale_setup(args):
    """Certificate of the Tailscale name of the host, given to the web interface (port 8006): no port opened, clients still seen with their own address."""
    node = socket.gethostname().split(".")[0]
    cert, _custom = certificate(node)
    if not cert:
        eprint("ERROR: pvesh does not answer: run this option on the Proxmox host, as root.")
        return 2
    name, allowed = tailscale_name()
    if not name:
        eprint("ERROR: Tailscale is absent or stopped on this host.")
        return 2
    if not allowed:
        eprint("ERROR: certificates are not enabled in your Tailscale network. In the admin console (login.tailscale.com/admin/dns): enable MagicDNS, then HTTPS Certificates.")
        return 2
    conf = PVE.pvesh_json(f"/nodes/{node}/config")
    rules = PVE.pvesh_json(f"/nodes/{node}/firewall/rules")
    if conf is None or rules is None:
        eprint("ERROR: the configuration of Proxmox cannot be read (pvesh): nothing done.")
        return 2
    _account, domains = acme_config(node)
    cleaning = []
    if domains:                                             # otherwise Proxmox would replace this certificate by the ACME one at its next renewal
        cleaning.append(["pvenode", "config", "set", "--delete", ",".join(sorted(k for k in conf if re.fullmatch(r"acme(domain\d+)?", k)))])
    for pos in sorted((int(x["pos"]) for x in rules if x.get("comment") == ACME_COMMENT and str(x.get("pos", "")).isdigit()), reverse=True):
        cleaning.append(["pvesh", "delete", f"/nodes/{node}/firewall/rules/{pos}"])
    print(f"\nCERTIFICATE OF THE WEB INTERFACE OF PROXMOX ({node})")
    print(f"  Tailscale name: {name}")
    print("  What will be done:")
    print(f"    $ tailscale cert {name}")
    print("    $ pvenode cert set cert.pem key.pem --force 1 --restart 1")
    for cmd in cleaning:
        print("    $ " + shlex.join(cmd))
    print(f"    {CERT_UNIT}.timer: renewal checked every day (pve-watch.py --tailscale-renew)")
    print("  No port is opened. The name of this host is published in the public registers of certificates (this gives no access).")
    if not args.yes:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            print("  Not done: no terminal to confirm it (add --yes).")
            return 2
        try:
            answer = input("  Go on? [y/N]: ").strip().lower()
        except EOFError:
            answer = ""
        if answer not in ("o", "oui", "y", "yes"):
            print("  Not done.")
            return 2
    print("  Order of the certificate (up to a few minutes)...", flush=True)
    ok, _changed, problem = tailscale_install(name)
    if not ok:
        eprint(f"ERROR: certificate of {name} not installed: {problem}")
        return 1
    cert, custom = certificate(node)
    if not cert or not custom or names_missing(cert, [name]):
        eprint("ERROR: the order ended without an error, but the new certificate is not in place: pvenode cert info")
        return 1
    for cmd in cleaning:                                    # after the success only: a failure leaves the previous setup as it was
        code, out = run(cmd, 60)
        if code != 0:
            eprint(f"ERROR: failed: {shlex.join(cmd)}: {(out or '').strip()[:300]}")
            return 1
        print(f"  {tag('ok')} done ({shlex.join(cmd)})")
    ok, where = PVE.install_timer(CERT_UNIT, "Renewal of the Tailscale certificate of the web interface of Proxmox",
                                  f"{sys.executable} {os.path.realpath(__file__)} --tailscale-renew", "*-*-* 04:20:00", "pve-watch.py")
    until = datetime.datetime.fromtimestamp(float(cert.get("notafter") or 0)).strftime("%Y-%m-%d")
    print(f"  {tag('ok')} certificate in place until {until}: {', '.join(cert.get('san') or [])}")
    if not ok:
        eprint(f"ERROR: timer not installed: {where}")
        return 1
    print(f"  Address to open: https://{name}:8006")
    print(f"  To go back: pvenode cert delete --restart 1; systemctl disable --now {CERT_UNIT}.timer")
    return 0


def check_certificate(f, args, node):
    """Expiry and names of the certificate of the web interface, and what would keep Proxmox from renewing it. Returns its row for the table."""
    if args.cert_warn <= 0:
        return None
    cert, custom = certificate(node)
    if not cert:
        return None
    _account, domains = acme_config(node)
    vpn = tailscale_name()[0]
    look, setup = "pvenode cert info", "pve-watch.py --tailscale-setup" if vpn else "pve-watch.py --acme-setup"      # with a VPN, no advice to open a port
    days = (float(cert.get("notafter") or 0) - time.time()) / 86400
    until = datetime.datetime.fromtimestamp(float(cert.get("notafter") or 0)).strftime("%Y-%m-%d")
    fix = [look, setup] if custom else [look, "pvecm updatecerts --force"]
    if days <= 0:
        f.add("bad", "cert-expired", "host", f"certificate of Proxmox: expired since {until}", fix)
    elif days <= args.cert_warn:
        f.add("bad" if days <= 7 else "warn", "cert-expires", "host", f"certificate of Proxmox: expires on {until} ({days:.0f} days left): it was not renewed", fix)
    if domains and not custom:
        f.add("warn", "cert-missing", "host", f"certificate of Proxmox: never obtained from the ACME server for {', '.join(sorted(domains))} (browsers show a warning)", [setup])
    elif domains and names_missing(cert, domains):
        f.add("warn", "cert-names", "host", f"certificate of Proxmox: does not cover {', '.join(names_missing(cert, domains))}", [look, setup])
    elif not domains and not custom:
        f.add("info", "cert-self-signed", "host", f"certificate of Proxmox: signed by Proxmox itself, browsers show a warning (certificate: {setup})")
    if "standalone" in domains.values() and port80_open(node) is False:
        f.add("warn", "cert-port80", "host", "certificate of Proxmox: port 80 closed by the firewall of the host: Let's Encrypt cannot validate the name", [setup])
    if custom and vpn and not domains:
        if names_missing(cert, [vpn]):
            f.add("info", "cert-tailscale", "host", f"certificate of Proxmox: does not cover the Tailscale name {vpn} (certificate: {setup})")
        elif not os.path.isfile(os.path.join(PVE.SYSTEMD_DIR, CERT_UNIT + ".timer")):
            f.add("warn", "cert-timer", "host", f"certificate of Proxmox: {vpn}: nothing renews it, timer {CERT_UNIT}.timer missing", [setup])
    return {"custom": custom, "expires": until, "days": int(days), "names": cert.get("san") or []}


def wait_for_firewall():
    """pve-firewall applies a new rule within about 10 seconds: waits until the port 80 is seen in the rules of the kernel, FIREWALL_WAIT at most."""
    end = time.time() + FIREWALL_WAIT
    while time.time() < end:
        if any(re.search(r"dport (80|\{[^}]*\b80\b[^}]*\}).*(RETURN|ACCEPT|accept)", run(c, 30)[1] or "")
               for c in (["iptables", "-S", "PVEFW-HOST-IN"], ["nft", "list", "table", "inet", "proxmox-firewall"])):
            return True
        time.sleep(2)
    return False


def acme_setup(args):
    """Certificate of Let's Encrypt for the web interface of Proxmox, validated by HTTP: port 80 of the host opened, then « pvenode acme cert order »."""
    node = socket.gethostname().split(".")[0]
    cert, custom = certificate(node)
    if not cert:
        eprint("ERROR: pvesh does not answer: run this option on the Proxmox host, as root.")
        return 2
    account, domains = acme_config(node)
    wanted = [d for d in re.split(r"[\s,;]+", (args.acme_domain or "").lower()) if d] or sorted(domains) or [socket.getfqdn().lower()]
    for name in wanted:
        if not re.fullmatch(r"([a-z0-9]([a-z0-9-]*[a-z0-9])?\.)+[a-z][a-z0-9-]*[a-z0-9]", name) or name.endswith((".local", ".lan", ".localdomain", ".internal", ".home", ".arpa")):
            eprint(f"ERROR: not a public domain name: {name}. Give it with --acme-domain NAME.")
            return 2
    accounts = [a.get("name") for a in PVE.pvesh_json("/cluster/acme/account") or []]
    if not accounts:
        eprint("ERROR: no ACME account in Proxmox. Create it first (it asks you to accept the terms of Let's Encrypt): pvenode acme account register default ADDRESS@DOMAIN")
        return 2
    chosen = account or "default"
    if chosen not in accounts:
        if len(accounts) > 1:
            eprint(f"ERROR: ACME account {chosen} not found among {', '.join(accounts)}: pvenode config set --acme account=NAME")
            return 2
        chosen = accounts[0]
    new = [d for d in wanted if d not in domains]
    everything = dict(domains, **{d: "standalone" for d in new})
    http = "standalone" in everything.values()
    opened = port80_open(node) if http else True
    if opened is None:
        eprint("ERROR: the firewall of Proxmox cannot be read (pvesh): nothing done.")
        return 2
    days = (float(cert.get("notafter") or 0) - time.time()) / 86400
    order = not custom or days <= ACME_RENEW_DAYS or bool(names_missing(cert, everything))
    set_account = bool(new) or chosen != (account or "default")
    print(f"\nCERTIFICATE OF THE WEB INTERFACE OF PROXMOX ({node})")
    print(f"  names: {', '.join(sorted(everything))}; ACME account: {chosen}")
    if http and order:
        code, out = run(["ss", "-Hltn", "sport = :80"], 15)
        if code == 0 and out.strip():
            eprint("ERROR: a program already listens on the port 80 of the host: Proxmox cannot answer Let's Encrypt. Which one: ss -ltnp 'sport = :80'")
            return 2
        local = set(re.findall(r"\binet6? ([0-9a-f.:]+)/", run(["ip", "-o", "addr"], 15)[1] or ""))
        for name in sorted(d for d, plugin in everything.items() if plugin == "standalone"):
            found = sorted({line.split()[0] for line in (run(["getent", "ahosts", name], 30)[1] or "").splitlines() if line.split()})
            public = [a for a in found if not a.startswith("127.") and a != "::1"]             # /etc/hosts may answer 127.0.1.1
            if not found:
                eprint(f"ERROR: {name}: no address found in the DNS: Let's Encrypt cannot reach this host.")
                return 2
            strange = [a for a in public if a not in local]
            if strange:
                print(f"  {tag('warn')} {name}: address {', '.join(strange)} not found on this host (normal behind a router: its port 80 must lead here)")
    if opened and not order and not set_account:
        print(f"  {tag('ok')} nothing to do: valid for {days:.0f} days, renewed by Proxmox during the last {ACME_RENEW_DAYS}")
        return 0
    todo = []
    if not opened:
        todo.append(["pvesh", "create", f"/nodes/{node}/firewall/rules", "--type", "in", "--action", "ACCEPT", "--proto", "tcp", "--dport", "80", "--enable", "1",
                     "--comment", ACME_COMMENT])            # Proxmox puts a new rule first
    if set_account:
        old = [d for d, plugin in domains.items() if plugin == "standalone" and not is_numbered(node, d)]
        todo.append(["pvenode", "config", "set", "--acme", f"account={chosen}" + (",domains=" + ";".join(sorted(old + new)) if old + new else "")])
    if order:
        todo.append(["pvenode", "acme", "cert", "order"] + (["--force", "1"] if custom else []))
    print("  What will be done:")
    for cmd in todo:
        print("    $ " + shlex.join(cmd))
    if not opened:
        if tailscale_name()[0]:
            print(f"  {tag('warn')} Tailscale runs on this host: pve-watch.py --tailscale-setup gives a certificate without opening any port")
        print("  The port 80 stays open: Proxmox needs it to renew the certificate. Nothing listens on it outside the validation.")
    if not args.yes:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            print("  Not done: no terminal to confirm it (add --yes).")
            return 2
        try:
            answer = input("  Go on? [y/N]: ").strip().lower()
        except EOFError:
            answer = ""
        if answer not in ("o", "oui", "y", "yes"):
            print("  Not done.")
            return 2
    for cmd in todo:
        ordering = cmd[:4] == ["pvenode", "acme", "cert", "order"]
        if ordering and not opened and not wait_for_firewall():
            print(f"  {tag('warn')} rule not seen yet in the rules of the kernel: the order may fail")
        if ordering:
            print("  Order of the certificate (up to a few minutes)...", flush=True)
        code, out = run(cmd, 900)
        if code != 0:
            eprint(f"ERROR: failed: {shlex.join(cmd)}")
            for line in (out or "").strip().splitlines()[-12:]:
                eprint("    " + line[:300])
            if ordering:
                eprint("  Before another try: Let's Encrypt refuses new orders after 5 failures in an hour. Check that the firewall of the hosting provider lets the port 80 in.")
            return 1
        print(f"  {tag('ok')} done ({shlex.join(cmd)})")
    if order:
        cert, custom = certificate(node)
        missing = names_missing(cert, everything) if cert else sorted(everything)
        if not custom or missing:
            eprint("ERROR: the order ended without an error, but the new certificate is not in place: pvenode cert info")
            return 1
        until = datetime.datetime.fromtimestamp(float(cert.get("notafter") or 0)).strftime("%Y-%m-%d")
        print(f"  {tag('ok')} certificate in place until {until}: {', '.join(cert.get('san') or [])}")
    return 0


def is_numbered(node, domain):
    """True when the domain comes from an acmedomainN key of the node (not from the key acme, the only one rewritten by --acme-setup)."""
    conf = PVE.pvesh_json(f"/nodes/{node}/config") or {}
    return any(re.fullmatch(r"acmedomain\d+", k) and domain in re.split(r"[,=]", str(v).lower()) for k, v in conf.items())


def host_health(f):
    """host-perf-audit.py --health (SMART counters, pools, kernel messages, backups) when it is next to this program: its [FAIL] / [WARN] lines."""
    path = os.path.join(SCRIPT_DIR, "host-perf-audit.py")
    if not os.path.isfile(path):
        return None
    env = dict(os.environ, NO_COLOR="1", TERM="dumb", NGINX_TOOLS_CONFIG_VUE="1", HOST_PERF_AUDIT_LANG=LANG)
    try:
        r = subprocess.run([sys.executable, path, "--health", "--no-guests", "--no-collect", "--lang", LANG], stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           stdin=subprocess.DEVNULL, universal_newlines=True, errors="replace", timeout=600, env=env)
    except (OSError, subprocess.SubprocessError) as problem:
        f.add("warn", "host-health-error", "host", f"host-perf-audit.py --health did not run: {problem}")
        return None
    for line in r.stdout.splitlines():
        m = re.match(r"\s*\[(FAIL|WARN)\]\s+(.*)$", line)
        if m:
            text = m.group(2).strip().replace("\u2014", "-").replace("\u2013", "-")      # long dashes of the output of host-perf-audit.py: never shown
            f.add("bad" if m.group(1) == "FAIL" else "warn", "hpa:" + re.sub(r"\d+(\.\d+)?", "N", text)[:80], "host", text, ["host-perf-audit.py --health"])
    return r.returncode


def config_check(f):
    """pve-config-sync.py --check: the common files of /etc/default that a guest lacks. 1.8: --mark leaves the result in each guest (UPD-CFG of app-log-live.py)."""
    path = os.path.join(SCRIPT_DIR, "pve-config-sync.py")
    if not os.path.isfile(path):
        return
    env = dict(os.environ, NO_COLOR="1", TERM="dumb", NGINX_TOOLS_CONFIG_VUE="1")
    try:
        r = subprocess.run([sys.executable, path, "--check", "--mark", "--lang", "en"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, stdin=subprocess.DEVNULL,
                           universal_newlines=True, errors="replace", timeout=900, env=env)
    except (OSError, subprocess.SubprocessError):
        return
    if r.returncode != 1:
        return
    guests, current = set(), None
    for line in r.stdout.splitlines():
        m = re.match(r"\s{2}(\d+) \(", line)
        if m:
            current = m.group(1)
        elif current and re.search(r"\[(ADD|MERGE|FAIL)", line):
            guests.add(current)
    if guests:
        ids = sorted(guests, key=int)
        f.add("warn", "config-sync:" + ",".join(ids), "host", f"common files of /etc/default missing or incomplete in {', '.join(ids)}",
              ["pve-config-sync.py --diff --guests " + ",".join(ids), "pve-config-sync.py --guests " + ",".join(ids) + "   # merge (asks first)"])


# ---------------------------------------------------------------------------------------------------------------- the guests
def check_guest(f, args, vmid, g, res, state, problem, inside, suite_version, seen):
    """One row of the table, and the findings of this guest."""
    who = f"{vmid} ({g['name']})"
    row = {"vmid": vmid, "name": g["name"], "kind": g["kind"], "status": state.get(vmid, res.get("status", "?")), "onboot": g["onboot"]}
    if res:
        row.update(cpu=res.get("cpu", 0) * 100, mem=res.get("mem", 0), maxmem=res.get("maxmem", 0), disk=res.get("disk", 0), maxdisk=res.get("maxdisk", 0),
                   uptime=res.get("uptime", 0), lock=res.get("lock", ""))
    prefix = f"pct exec {vmid} --" if g["kind"] == "lxc" else f"qm guest exec {vmid} --"
    if row["status"] != "running":
        if g["onboot"]:
            f.add("bad", f"stopped:{vmid}", vmid, f"{who}: state {state_label(row['status'])} although it starts with the host (onboot=1)",
                  [f"{'pct' if g['kind'] == 'lxc' else 'qm'} start {vmid}", f"journalctl -u pve-container@{vmid} -n 30 --no-pager" if g["kind"] == "lxc" else f"qm status {vmid} --verbose"])
        return row
    if row.get("lock"):
        f.add("info", f"lock:{vmid}", vmid, f"{who}: locked ({row['lock']})")
    if row.get("uptime") and row["uptime"] < 3600:
        f.add("info", f"restarted:{vmid}", vmid, f"{who}: restarted, up for {ago(row['uptime'])}")
    def check_memory(measured):
        if not row.get("maxmem") or pct(row["mem"], row["maxmem"]) < args.mem_warn:
            return
        used = f"{who}: memory {pct(row['mem'], row['maxmem']):.0f} % used ({gib(row['mem'])}/{gib(row['maxmem'])} GiB)"
        if measured:
            f.add("warn", f"mem:{vmid}", vmid, used, [f"{prefix} sh -c 'ps -eo rss,comm --sort=-rss | head -8'"])
        else:
            f.add("info", f"mem-cache:{vmid}", vmid, used + ", cache included: not measured inside")
    # 1.11: Proxmox counts the cache of a VM of Linux as used: its memory is asked inside, further down
    ask_memory = g["kind"] == "vm" and not g["ostype"].startswith("w")
    if not ask_memory or problem or not inside:
        check_memory(not ask_memory)
    if g["kind"] == "lxc" and row.get("maxdisk"):
        used = pct(row["disk"], row["maxdisk"])
        if used >= args.disk_warn:
            f.add("bad" if used >= 97 else "warn", f"rootfs:{vmid}", vmid, f"{who}: its disk is {used:.0f} % full", [f"pct df {vmid}"])
    if problem:
        f.add("info", f"unreachable:{vmid}", vmid, f"{who}: inside not looked at: {problem}")
        return row
    if not inside:
        return row
    since = datetime.datetime.fromtimestamp(time.time() - 86400).strftime("%Y-%m-%d %H:%M")
    code, out = PVE.exec_in(vmid, g["kind"], f"SINCE='{since}'; ALERTS={GUEST_ALERTS}; " + INSIDE_SCRIPT, 120)
    if "@@end" not in (out or ""):
        f.add("warn", f"inside-none:{vmid}", vmid, f"{who}: no answer from inside" + (" (qemu-guest-agent running in the VM?)" if g["kind"] == "vm" else ""),
              [f"{prefix} true"])
        if ask_memory:
            check_memory(False)
        return row
    parts = {}
    for block in out.split("@@")[1:]:
        title, _nl, body = block.partition("\n")
        parts[title.strip()] = [l for l in body.splitlines() if l.strip()]
    if ask_memory:
        m = re.fullmatch(r"(\d{1,15}) (\d{1,15})", (parts.get("memory") or [""])[0].strip())
        if m:
            total, available = int(m.group(1)) * 1024, int(m.group(2)) * 1024
            row.update(mem=max(0, total - available), maxmem=total)
        check_memory(bool(m))
    failed = [u for u in (l.split()[0].lstrip("●*") for l in parts.get("failed", [])) if u and not (g["kind"] == "lxc" and u in LXC_NORMAL_FAILURES)]
    if failed:
        f.add("warn", "failed:" + vmid + ":" + ",".join(sorted(failed)), vmid, f"{who}: failed services: {', '.join(failed[:6])}",
              [f"{prefix} systemctl status {u} --no-pager -n 15" for u in failed[:3]])
    fw = dict(re.findall(r"(\w+)=(\S+)", " ".join(parts.get("firewall", []))))
    active = fw.get("ufw") == "active" or fw.get("ipt", "0") not in ("0", "") or fw.get("nft", "0") not in ("0", "")
    row["firewall"] = active
    if not active:
        f.add("bad", f"firewall:{vmid}", vmid, f"{who}: no active firewall (nothing drops the IPv4 input by default in iptables or nftables, ufw inactive): every port is open",
              [f"{prefix} iptables -S INPUT", f"{prefix} nft list ruleset", "system-hardening.sh (in the guest) installs and checks the firewall"])
    f2b = (parts.get("fail2ban") or ["?"])[0].strip()
    if f2b not in ("active", "absent"):
        f.add("warn", f"fail2ban:{vmid}", vmid, f"{who}: fail2ban is {f2b}", [f"{prefix} systemctl status fail2ban --no-pager -n 15"])
    if parts.get("reboot"):
        row["reboot"] = True
        f.add("info", f"reboot:{vmid}", vmid, f"{who}: a restart is required (new kernel or libraries) - at a quiet hour")
    up = dict(re.findall(r"(\w+)=(\d+)", " ".join(parts.get("updates", []))))
    row["updates"] = int(up.get("all", 0))
    if int(up.get("security", 0)):
        f.add("warn", f"security:{vmid}", vmid, f"{who}: security updates pending: {up['security']} ({up.get('all', '?')} updates in all)",
              [f"{prefix} sh -c 'apt-get -s upgrade | grep ^Inst | grep -i security | head -20'"])
    for line in parts.get("df", []):
        c = line.split()
        if len(c) >= 3 and c[0].rstrip("%").isdigit() and int(c[0].rstrip("%")) >= args.disk_warn:
            used = int(c[0].rstrip("%"))
            f.add("bad" if used >= 97 else "warn", f"df:{vmid}:{c[2]}", vmid, f"{who}: file system {c[2]} {used} % full ({int(c[1]) // 1024} MiB free)",
                  [f"{prefix} sh -c '" + DISK_USAGE + f"{c[2]} 2>/dev/null | sort -h | tail -15'"])
    version = (parts.get("suite") or [""])[0]
    row["suite"] = (re.search(r"\d+\.\d+\.\d{8}\.\d{6}", version) or [""])[0]
    if suite_version and row["suite"] and row["suite"] != suite_version:
        f.add("info", f"suite:{vmid}", vmid, f"{who}: the suite in /opt/rlq-admin-tools is not the one of the host ({row['suite']} instead of {suite_version})",
              [suite_command(vmid, g["kind"], row["suite"], suite_version)])
    # the names only, checked; the command is written here: the text of a guest is never shown as a command to copy as root
    old = sorted({l.split("|")[0] for l in parts.get("units", []) if re.fullmatch(r"[\w@.-]{1,80}\.service", l.split("|")[0])})
    if old:
        f.add("warn", f"units:{vmid}:" + ",".join(old), vmid, f"{who}: services installed with old settings: {', '.join(old[:6])}",
              [f"{prefix} /opt/rlq-admin-tools/rlq.sh --first-setup --check"])
    alerts = [l.split("\t") for l in parts.get("alerts", [])]
    row["alerts"] = len(alerts)
    last_seen = seen.get(vmid, "")
    new = [a for a in alerts if a[0] > last_seen]
    if alerts:
        seen[vmid] = max(a[0] for a in alerts)
    if new:
        latest = new[-1]
        f.add("warn", APP_ALERTS + f"{vmid}:" + "|".join(sorted({alert_kind(a) for a in new})), vmid, f"{who}: new alerts of the programs of the suite: {len(new)}, the latest at {latest[0]}: "
              + " - ".join(x for x in latest[1:3] if x and x != "-")[:160], [f"{prefix} /opt/rlq-admin-tools/web-monitor.py --alert-history 1"])
    return row


def alert_kind(alert):
    """1.14: the kind of an alert of a guest: its title without numbers; a health with a real problem is another kind than one with something to watch."""
    title = re.sub(r"[\d:.,|]+", "N", alert[1] if len(alert) > 1 else "").strip()[:80]
    return title + (" (problem)" if "\u2716" in "".join(alert[2:3]) else "")


def suite_command(vmid, kind, guest_version, host_version):
    """1.12: the command that updates the suite in ONE guest, with git (nothing is copied from the host: a change is tried in development
    before production). A guest newer than the host: the host is the one to update."""
    def number(version):
        return [int(x) for x in version.split(".")]
    if number(guest_version) > number(host_version):
        return "/opt/rlq-admin-tools/rlq.sh --fetch"
    prefix = f"pct exec {vmid} --" if kind == "lxc" else f"qm guest exec {vmid} --timeout 120 --"
    return f"{prefix} /opt/rlq-admin-tools/rlq.sh --fetch"


def suite_version_here():
    path = os.path.join(SCRIPT_DIR, "nginx-hardening.sh")
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            m = re.search(r'SCRIPT_VERSION="(\d+\.\d+\.\d{8}\.\d{6})"', fh.read(200000))
        return m.group(1) if m else ""
    except OSError:
        return ""


# ---------------------------------------------------------------------------------------------------------------- state, history, alerts
def load_state():
    try:
        with open(os.path.join(STATE_DIR, "state.json"), encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return {}


def save_state(state):
    try:
        os.makedirs(STATE_DIR, mode=0o750, exist_ok=True)
        path = os.path.join(STATE_DIR, "state.json")
        with open(path + ".tmp", "w", encoding="utf-8") as fh:
            json.dump(state, fh)
        os.replace(path + ".tmp", path)
    except OSError as problem:
        eprint(f"WARNING: state not kept ({STATE_DIR}): {problem}")


def record_history(entries):
    """Appends (date time, event, level, scope, text) to alert-history.tsv; lines older than 6 months dropped. Never an error."""
    path = os.path.join(STATE_DIR, ALERT_HISTORY)
    clean = lambda t: re.sub(r"[\t\r\n]+", " ", str(t)).strip()[:300]
    limit = (datetime.datetime.now() - datetime.timedelta(days=HISTORY_KEEP_DAYS)).strftime("%Y-%m-%d")
    try:
        os.makedirs(STATE_DIR, mode=0o750, exist_ok=True)
        kept = []
        if os.path.exists(path):
            with open(path, encoding="utf-8", errors="replace") as fh:
                kept = [l for l in fh if l[:10] >= limit]
        kept += ["\t".join(clean(x) for x in e) + "\n" for e in entries]
        with open(path + ".tmp", "w", encoding="utf-8") as fh:
            fh.writelines(kept)
        os.chmod(path + ".tmp", 0o640)
        os.replace(path + ".tmp", path)
    except OSError as problem:
        eprint(f"WARNING: alert history not written ({path}): {problem}")


def show_history(days):
    path = os.path.join(STATE_DIR, ALERT_HISTORY)
    limit = (datetime.datetime.now() - datetime.timedelta(days=days)).strftime("%Y-%m-%d")
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            rows = [l.rstrip("\n").split("\t") for l in fh if l[:10] >= limit]
    except OSError:
        rows = []
    print(f"\nPROBLEMS THAT APPEARED OR DISAPPEARED DURING THE LAST {days} DAYS ({path})")
    if not rows:
        print("  none")
        return 0
    for r in rows:
        r += [""] * (5 - len(r))
        mark = {"new": tag(r[2] if r[2] in ORDER else "warn"), "gone": tag("ok")}.get(r[1], "[i]   ")
        print(f"  {r[0]}  {mark} {('host' if r[3] == 'host' else r[3]):>5}  " + ("(solved) " if r[1] == "gone" else "") + r[4])
    return 0


def send_mail(subject, body, to):
    target = os.environ.get("PVE_WATCH_MAIL_FILE")
    if target:                                            # tests: the mail goes to a file
        with open(target, "a", encoding="utf-8") as fh:
            fh.write(f"To: {to}\nSubject: {subject}\n\n{body}\n")
        return f"written to {target}"
    sendmail = shutil.which("sendmail") or ("/usr/sbin/sendmail" if os.path.exists("/usr/sbin/sendmail") else "")
    if not sendmail:
        return "not sent: no sendmail on the host (system journal only: journalctl -t pve-watch)"
    try:
        subprocess.run([sendmail, "-t"], input=f"To: {to}\nSubject: {subject}\nContent-Type: text/plain; charset=UTF-8\n\n{body}\n", universal_newlines=True,
                       timeout=30, check=True)
        return f"sent to {to}" + (" (Proxmox forwards the mail of root to the address of root@pam)" if to == "root" else "")
    except (OSError, subprocess.SubprocessError) as problem:
        return f"not sent ({problem})"


def post_chat(thread, body):
    """odoo-chat-post.py --post THREAD --message - when it is next to this program and configured on this host."""
    path = os.path.join(SCRIPT_DIR, "odoo-chat-post.py")
    etc = os.environ.get("NGINX_TOOLS_ETC_DEFAULT", "/etc/default")
    if not thread or not os.path.isfile(path):
        return None
    if not (os.path.isfile(os.path.join(etc, "odoo-chat-post.conf")) or os.path.isfile(os.path.expanduser("~/.odoo-chat-post.conf"))):
        return "Odoo: not sent (odoo-chat-post.py is not configured on this host: URL, DB, LOGIN, API_KEY in /etc/default/odoo-chat-post.conf)"
    try:
        r = subprocess.run([sys.executable, path, "--post", thread, "--message", "-"], input=body, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                           universal_newlines=True, timeout=120, env=dict(os.environ, NO_COLOR="1", NGINX_TOOLS_CONFIG_VUE="1"))
        return f"Odoo: posted in {thread}" if r.returncode == 0 else f"Odoo: not posted (exit code {r.returncode}): {r.stdout.strip()[-200:]}"
    except (OSError, subprocess.SubprocessError) as problem:
        return f"Odoo: not posted ({problem})"


def notify(f, state, host, args, history_entries):
    keys = sorted(i[1] for i in f.alerts())
    last = state.setdefault("notified", {})
    now = time.time()
    # 1.14: the alerts of the guests come back at each run (probes of robots, health to watch): the same kind, for the same guest, is sent once in 24 hours
    lasting, known = [k for k in keys if not k.startswith(APP_ALERTS)], [k for k in last.get("keys", []) if not k.startswith(APP_ALERTS)]
    sent = {k: t for k, t in (state.get("kinds_sent") or {}).items() if 0 <= now - t < REMINDER_SECONDS}
    kinds = {k: [k.split(":", 2)[1] + ":" + kind for kind in k.split(":", 2)[2].split("|")] for k in keys if k.startswith(APP_ALERTS)}
    new = [k for k in lasting if k not in known] + [k for k, found in kinds.items() if any(x not in sent for x in found)]
    due = bool(new) or bool(lasting) and now - last.get("when", 0) > REMINDER_SECONDS
    cleared = not keys and known
    state["kinds_sent"] = sent
    if not (due or cleared):
        if lasting:                                          # solved, then back: new again
            last["keys"] = [k for k in known if k in lasting]
        print("  Alert: not sent (nothing new since the last one; reminder after 24 hours)" if keys else "  Alert: nothing to send")
        return
    bad = sum(1 for i in f.alerts() if i[0] == "bad")
    subject = f"[pve-watch] {host}: {bad} problems, {len(keys) - bad} to watch" if keys else f"[pve-watch] {host}: back to normal"
    lines = [f"{'[FAIL]' if l == 'bad' else '[WARN]'} {'NEW ' if k in new else ''}{t}" for l, k, _s, t, _c in f.sorted() if l in ("bad", "warn")]
    body = "\n".join(lines) or "Every problem of the last alert is solved."
    body += f"\n\npve-watch.py v{__version__} on {host} - details: pve-watch.py; history: pve-watch.py --alert-history"
    tr = I18N.tr if I18N else (lambda t: t)
    subject, body = tr(subject), "\n".join(tr(l) for l in body.splitlines())
    if shutil.which("logger"):
        run(["logger", "-t", "pve-watch", "-p", "user.warning"], data=subject + "\n" + body[:6000])
    print(f"  Alert: {send_mail(subject, body, args.mail_to or 'root')}")
    chat = post_chat(args.chat_thread, subject + "\n" + body)
    if chat:
        print(f"  {chat}")
    history_entries.append((datetime.datetime.now().strftime("%Y-%m-%d %H:%M"), "sent", "info", "host", subject + (f" - {chat}" if chat else "")))
    state["notified"] = {"keys": lasting, "when": now}
    sent.update({x: now for found in kinds.values() for x in found})


# ---------------------------------------------------------------------------------------------------------------- display
def print_table(host_row, rows):
    print(f"\nOVERVIEW OF THE PROXMOX HOST {host_row['node']} - {time.strftime('%Y-%m-%d %H:%M')}")
    if host_row.get("maxmem"):
        print(f"  host: CPU {host_row['cpu']:.0f} % · memory {gib(host_row['mem'])}/{gib(host_row['maxmem'])} GiB · {pct(host_row['mem'], host_row['maxmem']):.0f} %"
              f" · up {ago(host_row['uptime'])}")
    if host_row.get("storages"):
        print("  storages: " + ", ".join(f"{n} {u:.0f} %" for n, u in host_row["storages"]))
    if host_row.get("certificate"):
        print(f"  certificate of the web interface: until {host_row['certificate']['expires']} ({host_row['certificate']['days']} days left)")
    if host_row.get("metrics") is not None:
        print("  graphs (metric server): " + ", ".join(host_row["metrics"]) if host_row["metrics"] else "  graphs (metric server): none")
    heads = (T("ID"), T("NAME"), T("TYPE"), T("STATE"), T("CPU"), T("MEMORY"), T("DISK"), T("UP"), T("FIREWALL"), T("UPDATES"), T("ALERTS 24h"), T("VERDICT"))
    rows_cells = []
    for r in rows:
        running = r["status"] == "running"
        rows_cells.append((r["vmid"], r["name"][:18], r["kind"], state_label(r["status"]),
                           f"{r.get('cpu', 0):.0f} %" if running else "-",
                           f"{gib(r['mem'])}/{gib(r['maxmem'])} G" if running and r.get("maxmem") else "-",
                           f"{pct(r['disk'], r['maxdisk']):.0f} %" if running and r.get("maxdisk") and r["kind"] == "lxc" else "-",
                           ago(r["uptime"]) if running and r.get("uptime") else "-",
                           label("[fw] yes") if r.get("firewall") else label("[fw] NO") if "firewall" in r else "?",
                           str(r["updates"]) if "updates" in r else "?", str(r["alerts"]) if "alerts" in r else "?"))
    # every column as wide as its title or its widest cell (titles change with the language): the columns stay aligned
    widths = [max([len(h)] + [len(str(c[k])) for c in rows_cells]) for k, h in enumerate(heads[:-1])]
    print("  " + " ".join(h.ljust(w) for h, w in zip(heads, widths)) + " " + heads[-1])
    for r, cells in zip(rows, rows_cells):
        numbers = {0, 4, 6, 9, 10}                         # ID, CPU, DISK, UPDATES, ALERTS: right-aligned
        line = " ".join(str(c).rjust(w) if k in numbers else str(c).ljust(w) for k, (c, w) in enumerate(zip(cells, widths)))
        print("  " + line + " " + tag(r["verdict"]))


def print_findings(f):
    print("\nPROBLEMS FOUND, worst first")
    if not f.items:
        print(f"  {tag('ok')} nothing to report")
        return
    for level, _key, _scope, text, commands in f.sorted():
        print(f"  {tag(level)} {text}")
        for c in commands[:3]:
            print(f"         $ {c}")


# ---------------------------------------------------------------------------------------------------------------- metrics (InfluxDB, Grafana)
def metrics_setup(args):
    """Configures the external metric server of Proxmox (Datacenter -> Metric Server) towards InfluxDB 2 (http v2 API): host, guests and storages
    every 10 seconds, kept by InfluxDB and drawn by Grafana."""
    missing = [k for k, v in (("METRICS_SERVER", args.metrics_server), ("METRICS_TOKEN", args.metrics_token)) if not v]
    if missing:
        eprint(f"ERROR: --metrics-setup needs {', '.join(missing)} in /etc/default/pve-watch.conf (mode 600: the token gives write access to InfluxDB); "
               "also METRICS_ORG, METRICS_BUCKET, METRICS_PORT, METRICS_PROTO if they differ from the defaults.")
        return 2
    ident = args.metrics_id or "pve-watch-influxdb"
    servers = PVE.pvesh_json("/cluster/metrics/server")
    if servers is None:
        eprint("ERROR: pvesh does not answer: run this option on the Proxmox host, as root.")
        return 2
    exists = any(s.get("id") == ident for s in servers)
    opts = ["--server", args.metrics_server, "--port", str(args.metrics_port), "--influxdbproto", args.metrics_proto, "--organization", args.metrics_org,
            "--bucket", args.metrics_bucket, "--token", args.metrics_token]
    print(f"\nMETRIC SERVER {ident}: InfluxDB {args.metrics_proto}://{args.metrics_server}:{args.metrics_port}, organization {args.metrics_org}, bucket {args.metrics_bucket}"
          + (" (already there: updated)" if exists else " (new)"))
    for s in servers:
        if s.get("id") != ident:
            print(f"  other metric server already there: {s.get('id')} ({s.get('type')} {s.get('server')}:{s.get('port')})")
    if not args.yes:
        if not (sys.stdin.isatty() and sys.stdout.isatty()):
            print("  Not done: no terminal to confirm it (add --yes).")
            return 2
        try:
            answer = input("  Send the metrics of Proxmox to this server? [y/N]: ").strip().lower()
        except EOFError:
            answer = ""
        if answer not in ("o", "oui", "y", "yes"):
            print("  Not done.")
            return 2
    cmd = ["pvesh", "set" if exists else "create", f"/cluster/metrics/server/{ident}"] + ([] if exists else ["--type", "influxdb"]) + opts
    code, out = run(cmd, 120)
    shown = " ".join(c if prev != "--token" else "********" for prev, c in zip([""] + cmd, cmd))
    if code != 0:
        eprint(f"ERROR: {shown}: {(out or '').strip()[:300]}")
        return 1
    print(f"  {tag('ok')} done ({shown})")
    print("  In Grafana: data source InfluxDB (query language Flux, same organization and bucket, a READ token), then a dashboard « Proxmox VE » for InfluxDB 2 "
          "(grafana.com/grafana/dashboards). The first points arrive within a minute.")
    return 0


# ---------------------------------------------------------------------------------------------------------------- the run
def watch(args):
    if PVE is None:
        eprint("ERROR: component apps/_pve.py missing: copy the whole rlq-admin-tools folder (apps/ included).")
        return NOTIFY_ERROR if args.notify else 2
    info, state_map = PVE.guests(), PVE.statuses()
    if not info:
        eprint(f"Note: no guest found in {PVE.PVE_DIR} (not a Proxmox host?): only the host is looked at.")
    resources = PVE.pvesh_json("/cluster/resources") or []
    by_id = {str(r.get("vmid")): r for r in resources if r.get("type") in ("lxc", "qemu")}
    f = Findings()
    if not args.json:
        print("Looking at the host...", flush=True)
    host_row = check_host(f, args, resources, info)
    if not args.no_host_health:
        host_health(f)
    if not args.no_config_check:
        config_check(f)
    state = load_state()
    seen = state.setdefault("alerts_seen", {})
    suite = suite_version_here()
    excluded = {v for v in re.split(r"[\s,;]+", args.exclude or "") if v}
    targets = dict(PVE.select(args.guests, "", info, state_map))
    rows = []
    for vmid in PVE.sort_ids(targets):
        if vmid in excluded or vmid not in info:
            continue
        g = info[vmid]
        if not args.json and not args.no_inside and state_map.get(vmid) == "running":
            print(f"  ... {vmid} ({g['name']})", flush=True)
        row = check_guest(f, args, vmid, g, by_id.get(vmid, {}), state_map, targets[vmid], not args.no_inside, suite, seen)
        rows.append(row)
    for r in rows:
        r["verdict"] = f.worst(r["vmid"])
    # changes of state since the last run: kept in the alert history
    now = datetime.datetime.now().strftime("%Y-%m-%d %H:%M")
    before = {k: v for k, v in state.get("open", {}).items()}
    current = {i[1]: [i[0], i[2], i[3]] for i in f.alerts()}
    entries = [(now, "new", v[0], v[1], v[2]) for k, v in current.items() if k not in before]
    entries += [(now, "gone", v[0], v[1], v[2]) for k, v in before.items() if k not in current]
    state["open"] = current
    tr = I18N.tr if I18N else (lambda text: text)            # 1.9: the last result, shown by pve-dashboard.py between two runs
    state["last"] = {"time": int(time.time()), "findings": [[i[0], i[1], str(i[2]), tr(i[3]), i[4][:1]] for i in f.sorted() if i[0] in ("bad", "warn")][:200]}
    bad = sum(1 for i in f.alerts() if i[0] == "bad")
    if args.json:
        print(json.dumps({"host": host_row, "guests": rows, "findings": [dict(zip(("level", "key", "scope", "text", "commands"), i)) for i in f.sorted()],
                          "version": __version__}, indent=1, default=str))
    else:
        print_table(host_row, rows)
        print_findings(f)
        print()
        print(f"  Verdict: {bad} problems, {len(f.alerts()) - bad} to watch" if f.alerts() else "  Verdict: nothing to report")
        if entries:
            print(f"  Since the last run: {sum(1 for e in entries if e[1] == 'new')} new, {sum(1 for e in entries if e[1] == 'gone')} solved (pve-watch.py --alert-history)")
    if args.notify:
        notify(f, state, host_row["node"], args, entries)
    if entries:
        record_history(entries)
    save_state(state)
    return 2 if bad else 1 if f.alerts() else 0


# ---------------------------------------------------------------------------------------------------------------- timer, changelog, entry point
def install_timer():
    if os.geteuid() != 0 and "PVE_TOOLS_SYSTEMD_DIR" not in os.environ:
        eprint("ERROR: --install-timer needs root.")
        return 2
    ok, where = PVE.install_timer(UNIT, "Overview of the Proxmox host and its guests (alert only when something is new)",
                                  f"{sys.executable} {os.path.realpath(__file__)} --notify", "*:0/15", "pve-watch.py", success="1 2")
    if not ok:
        eprint(f"ERROR: timer not installed: {where}")
        return 1
    print(f"Timer installed and active: {where} (every 15 minutes): pve-watch.py --notify")
    print(f"Next run: systemctl list-timers {UNIT}.timer; journal: journalctl -u {UNIT}.service; history: pve-watch.py --alert-history")
    return 0


def uninstall_timer():
    if os.geteuid() != 0 and "PVE_TOOLS_SYSTEMD_DIR" not in os.environ:
        eprint("ERROR: --uninstall-timer needs root.")
        return 2
    PVE.uninstall_timer(UNIT)
    print(f"Timer removed: {UNIT}.timer")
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
        text = changelog_section(CHANGELOG_FILE, "pve-watch.py")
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
    ([], 'Health report of the host and the guests', 'Health report of the host and the guests', False),
    (['--alert-history'], 'History of the alerts', 'History of the alerts', False),
    (['--acme-setup'], "Certificate of the web interface (Let's Encrypt)", "Certificate of the web interface (Let's Encrypt)", True),
    (['--postfix-ipv4'], 'Mail of the host over IPv4 only (Postfix)', 'Mail of the host over IPv4 only (Postfix)', True),
    (['--tailscale-setup'], 'Certificate of the web interface (Tailscale)', 'Certificate of the web interface (Tailscale)', True),
    (['--notify'], 'Report and notifications', 'Report and notifications', True),
]


def main():
    global VERBOSE
    parser = (I18N.parser if I18N else LocalizedArgumentParser)(
        description="Overview of a Proxmox VE server: the host and every container and VM in one table, then the problems found (pools, storages, failed tasks, "
                    "backups, services, firewall, updates, full disks, alerts of the programs of the suite), with alerts when something new appears.")
    parser.add_argument("--acme-domain", default=None, metavar="NAME",
                        help="With --acme-setup: public name of the host (default: the names already set in Proxmox, otherwise the full name of the host); key ACME_DOMAIN")
    parser.add_argument("--acme-setup", action="store_true",
                        help="Get the certificate of Let's Encrypt for the web interface of Proxmox: opens the port 80 of the host in the firewall of Proxmox "
                             "(needed at each renewal too), then orders the certificate; shows the commands and asks first. Then exit")
    parser.add_argument("--alert-history", nargs="?", type=int, const=7, default=None, metavar="DAYS",
                        help="Show the problems that appeared or disappeared during the last DAYS days (default: 7), then exit")
    parser.add_argument("--backup-exclude", default=None, metavar="IDS", help="Guests saved another way (odoo-backup.sh...): no alert on their Proxmox backups; key BACKUP_EXCLUDE")
    parser.add_argument("--backup-max-age", type=float, default=36, metavar="HOURS", help="Alert when the last backup of a guest is older (default: 36; 0: no check); key BACKUP_MAX_AGE")
    parser.add_argument("--cert-warn", type=float, default=20, metavar="DAYS",
                        help="Alert when the certificate of the web interface expires within DAYS days (default: 20, Proxmox renews it from 30; 0: no check); key CERT_WARN")
    parser.add_argument("--changelog", action="store_true", help="Show the change log")
    parser.add_argument("--color", choices=("auto", "always", "never"), default=None, metavar="WHEN",
                        help="Colors: auto = on a terminal only (default); always = in a pipe or a file as well (--color always | less -R); never = none (COLOR in the configuration file or in app-default.conf)")
    parser.add_argument("--chat-thread", default="Odoo-Erreurs/Linux", metavar="CHANNEL/THREAD",
                        help="With --notify: Odoo discussion thread of the alerts, through odoo-chat-post.py (default: Odoo-Erreurs/Linux; empty: none); key CHAT_THREAD")
    parser.add_argument("-c", "--config", metavar="FILE",
                        help="Configuration file to read ALONE (otherwise: /etc/default/pve-watch.conf, then the personal file .pve-watch.conf; keys ACME_DOMAIN, BACKUP_EXCLUDE, "
                             "BACKUP_MAX_AGE, CERT_WARN, CHAT_THREAD, DISK_WARN, EXCLUDE, GUESTS, LANGUAGE, MAIL_TO, MEM_WARN, METRICS_*, NO_CONFIG_CHECK, NO_HOST_HEALTH, NO_INSIDE, "
                             "STORAGE_WARN, TASKS_HOURS, VERBOSE)")
    parser.add_argument("--disk-warn", type=float, default=90, metavar="PERCENT", help="A disk of a guest is almost full from this use (default: 90; 97: problem); key DISK_WARN")
    parser.add_argument("--exclude", default=None, metavar="IDS", help="Guests left out of the overview, by number; key EXCLUDE")
    parser.add_argument("--guests", default=None, metavar="IDS", help="Only these containers and VMs, by number (101,105,433) or « all » (default); key GUESTS")
    parser.add_argument("--install-timer", action="store_true", help="Install a systemd timer that runs --notify every 15 minutes, then exit (root)")
    parser.add_argument("--json", action="store_true", help="Print the overview as JSON (for another program) instead of the table")
    parser.add_argument("--lang", choices=I18N.disponibles if I18N else ["en"], metavar="LANG", help="Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)")
    parser.add_argument("--mail-to", default=None, metavar="ADDRESS", help="With --notify: recipient of the e-mail (default: root, forwarded by Proxmox to the address of root@pam); key MAIL_TO")
    parser.add_argument("--mem-warn", type=float, default=90, metavar="PERCENT", help="Memory of the host or of a guest almost full from this use (default: 90); key MEM_WARN")
    parser.add_argument("--metrics-bucket", default="proxmox", metavar="NAME", help="With --metrics-setup: InfluxDB bucket (default: proxmox); key METRICS_BUCKET")
    parser.add_argument("--metrics-id", default=None, metavar="ID", help="With --metrics-setup: name of the metric server in Proxmox (default: pve-watch-influxdb); key METRICS_ID")
    parser.add_argument("--metrics-org", default="proxmox", metavar="NAME", help="With --metrics-setup: InfluxDB organization (default: proxmox); key METRICS_ORG")
    parser.add_argument("--metrics-port", type=int, default=8086, metavar="PORT", help="With --metrics-setup: port of InfluxDB (default: 8086); key METRICS_PORT")
    parser.add_argument("--metrics-proto", default="http", choices=("http", "https"), metavar="PROTO", help="With --metrics-setup: http or https (default: http); key METRICS_PROTO")
    parser.add_argument("--metrics-server", default=None, metavar="HOST", help="With --metrics-setup: address of InfluxDB (an LXC container of the host, for example); key METRICS_SERVER")
    parser.add_argument("--metrics-setup", action="store_true",
                        help="Send the metrics of Proxmox (host, guests, storages) to InfluxDB, for the graphs of Grafana: creates or updates the metric server "
                             "(the token is read from METRICS_TOKEN of the configuration, never from the command line), then exit")
    parser.add_argument("--no-config-check", action="store_true", help="Do not check the common files of /etc/default in the guests (pve-config-sync.py --check); key NO_CONFIG_CHECK")
    parser.add_argument("--no-host-health", action="store_true", help="Do not run host-perf-audit.py --health (SMART counters, kernel messages); key NO_HOST_HEALTH")
    parser.add_argument("--no-inside", action="store_true", help="Do not look inside the guests (only what Proxmox knows of them); key NO_INSIDE")
    parser.add_argument("--notify", action="store_true",
                        help="Send the problems when something is new (system journal, e-mail, Odoo thread); reminder after 24 hours; one message when all is back to normal")
    parser.add_argument("--postfix-ipv4", action="store_true",
                        help="Make Postfix, the mail server of the host, send over IPv4 only (inet_protocols=ipv4, then a restart), when Gmail refuses its IPv6 mail; "
                             "shows the commands and asks first. Then exit")
    parser.add_argument("--report-err", action="store_true", help="Print at the end an error report to copy and paste (program, version, server, failures, warnings)")
    parser.add_argument("--storage-warn", type=float, default=85, metavar="PERCENT", help="A storage of Proxmox is almost full from this use (default: 85; 95: problem); key STORAGE_WARN")
    parser.add_argument("--tailscale-renew", action="store_true",
                        help="Renew the certificate installed by --tailscale-setup when needed (what its daily timer runs), then exit")
    parser.add_argument("--tailscale-setup", action="store_true",
                        help="For a host reached through Tailscale: give the web interface (port 8006) the certificate of its Tailscale name, without opening any port, "
                             "and install a daily renewal timer; removes the setup of --acme-setup; shows the commands and asks first. Then exit")
    parser.add_argument("--tasks-hours", type=float, default=24, metavar="HOURS", help="Failed Proxmox tasks of the last HOURS hours (default: 24); key TASKS_HOURS")
    parser.add_argument("--uninstall-timer", action="store_true", help="Remove the timer of --install-timer, then exit")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show each command run")
    parser.add_argument("--version", action="version", version=f"pve-watch.py version {__version__}")
    parser.add_argument("--yes", action="store_true", help="With --acme-setup, --metrics-setup, --postfix-ipv4 or --tailscale-setup: without a question")
    if "--version" not in sys.argv[1:]:
        print(f"pve-watch.py v{__version__}", file=sys.stderr if "--json" in sys.argv[1:] else sys.stdout)
    defaults, problems = I18N.defauts(parser, SCHEMA_CONFIG) if I18N else ({}, [])
    defaults.pop("metrics_token", None)           # never displayed
    parser.add_argument("--config-merge", action="store_true",
                        help="Rewrite the configuration file from the NEW default configuration (example of the current language), keeping the values set in the file "
                             "read until now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c: that file only). Then exit")
    parser.add_argument("--theme", type=int, choices=(0, 1, 2, 3, 4), default=None, metavar="N",
                        help="Color theme: 0 = the colors of the terminal (default); 1 = dark background; 2 = light background; 3 = dark background, high contrast; 4 = light background, high contrast (THEME in the configuration file or in app-default.conf)")
    parser.add_argument("--menu", action="store_true", help="interactive menu of the common operations (dialog if installed; terminal required)")
    args = parser.parse_args()
    apply_common_options(args, "pve-watch")            # common options --theme and -v/--verbose
    if args.menu:                                                            # common option --menu (apps/_menu.py)
        import importlib.util as _ilu
        _spec = _ilu.spec_from_file_location("_menu", os.path.join(SCRIPT_DIR, "apps", "_menu.py"))
        _menu = _ilu.module_from_spec(_spec)
        _spec.loader.exec_module(_menu)
        _menu.menu(os.path.abspath(__file__), sys.argv[1:], MENU_ENTRIES,
                   traduire=I18N.tr if I18N else None, langue=I18N.langue if I18N else "en",
                   configuration=_menu.configuration_de(SCRIPT_DIR, "pve-watch", sys.argv[1:]),
                   nom=f"pve-watch.py v{__version__}")
    if args.config and not os.path.isfile(args.config):
        parser.error(f"configuration file not found: {args.config}")
    if I18N and not args.json:
        I18N.afficher_configuration(defaults, problems)
    if args.config_merge:                     # --config-merge (apps/_config.py fusionner, same rule for every program)
        sys.path.insert(0, os.path.join(SCRIPT_DIR, "apps"))
        import _config
        langue = getattr(I18N, "langue", None) or "fr"
        sys.exit(_config.fusionner_cli(SCRIPT_NAME, args.config, langue))
    if args.changelog:
        return show_changelog()
    VERBOSE = args.verbose
    if PVE is not None:
        PVE.VERBOSE = VERBOSE
    if args.alert_history is not None:
        return show_history(max(1, args.alert_history))
    if args.install_timer:
        return install_timer()
    if args.uninstall_timer:
        return uninstall_timer()
    if os.geteuid() != 0 and "PVE_TOOLS_PVE_DIR" not in os.environ:
        eprint("ERROR: this program needs root on the Proxmox host (pvesh, pct exec, qm guest exec).")
        return 2
    if args.acme_setup or args.tailscale_renew or args.tailscale_setup:
        if PVE is None:
            eprint("ERROR: component apps/_pve.py missing: copy the whole rlq-admin-tools folder (apps/ included).")
            return 2
        return tailscale_renew() if args.tailscale_renew else tailscale_setup(args) if args.tailscale_setup else acme_setup(args)
    if args.postfix_ipv4:
        return postfix_ipv4(args)
    if args.metrics_setup:
        return metrics_setup(args)
    return watch(args)


def protected_main():
    """With --notify, an error of the program itself ends with NOTIFY_ERROR: its service accepts 1 and 2 (problems found), and must fail for the rest."""
    notify_run = "--notify" in sys.argv[1:]
    try:
        return main()
    except KeyboardInterrupt:
        print("\nInterrupted (Ctrl-C).", file=sys.stderr)
        return 130
    except BrokenPipeError:
        raise
    except SystemExit as e:
        if not notify_run or e.code in (None, 0):
            raise
        if isinstance(e.code, str):
            eprint(e.code)
        return NOTIFY_ERROR
    except Exception:
        if not notify_run:
            raise
        traceback.print_exc()
        return NOTIFY_ERROR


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
