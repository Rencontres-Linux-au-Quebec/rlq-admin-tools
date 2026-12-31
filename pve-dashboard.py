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
# pve-dashboard.py - LIVE DASHBOARD of a PROXMOX HOST: the host and every LXC container and VM on one screen, refreshed every minute.
#   * One process that stays open. CPU, memory and disk of the guests: the figures that Proxmox measures already (one read of /etc/pve/.rrd; pvesh when
#     it is not usable). Health, attacks, bans, errors, updates to run: the small file that the service app-log-live writes every minute in each server
#     (app-log-live.py --install-service), read directly for a container, by the QEMU guest agent for a VM (else by ssh, with the account of
#     collect-all-advise.sh: SSH_USER and VM_HOST_<VMID>), with the use of the disk of the VM, which Proxmox does not measure,
#     and its memory: Proxmox counts the cache of a VM as used, although the VM gives it back when needed.
#   * The slow checks (backups, certificates, updates...) are those of the last run of pve-watch.py (--install-timer: every 15 minutes).
#   * Problems of the nightly updates (pve-nightly-update.py): service that did not come back, update or reboot delayed, run that was cut.
#   * A server whose file is more than 3 minutes old is marked "no news", never OK.
#   * READ-ONLY: nothing is written, in the guests or on the host.
# Configuration (common rule): /etc/default/pve-dashboard.conf THEN ~/.pve-dashboard.conf (the last one wins; keys EXCLUDE, GUESTS, INTERVAL, LANGUAGE,
# THEME, VERBOSE); -c/--config: that file ALONE; the command line takes priority.
#
# Usage:
#   pve-dashboard.py                  the live screen (q: quit, r: refresh, arrows and Enter: app-log-live.py of a container, d: every problem, ?: help)
#   pve-dashboard.py --interval 30    refreshed every 30 seconds
#   pve-dashboard.py --once           one screen, then exit (also without a terminal)
#   pve-dashboard.py --json           the same data for another program
#   --exclude, --guests, --lang, --verbose, --report-err, --version, --changelog
import argparse
import concurrent.futures
import importlib.util
import json
import os
import re
import select
import shutil
import signal
import socket
import stat
import subprocess
import sys
import termios
import textwrap
import threading
import time
import tty

__version__ = "1.6.20261231.144951"

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
SCRIPT_NAME = os.path.splitext(os.path.basename(__file__))[0]
CHANGELOG_FILE = os.path.join(SCRIPT_DIR, "CHANGELOG.md")
PROC = os.environ.get("PVE_DASHBOARD_PROC", "/proc")                                        # the variables: tests only
WATCH_STATE = os.environ.get("PVE_DASHBOARD_WATCH_STATE", "/var/lib/pve-watch/state.json")
NIGHTLY_STATE = os.environ.get("PVE_DASHBOARD_NIGHTLY_STATE", "/var/lib/pve-nightly-update/state.json")
NIGHTLY_OLD, NIGHTLY_LONG = 30 * 3600, 4 * 3600      # seconds: no run since the last night; a run that lasts too long was cut
STATE_FILE = "var/lib/app-log-live/dashboard.json"                                          # in each server, written by the service app-log-live
STATE_MAX = 65536          # bytes
OLD_AFTER = 180            # seconds: older, the server gives no news
WATCH_OLD = 45 * 60        # seconds: older, the last run of pve-watch.py is reported
AGENT_TIMEOUT = 20         # seconds, for a VM
MEM_WARN, DISK_WARN, DISK_BAD = 90, 90, 97
LIVE = "/opt/rlq-admin-tools/app-log-live.py"
FRESHER_HERE = ("mem:", "rootfs:", "stopped:", "restarted:")                                # of pve-watch.py: measured again at each refresh
VERBOSE = False


def _start():
    try:
        spec = importlib.util.spec_from_file_location("_i18n", os.path.join(SCRIPT_DIR, "apps", "_i18n.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.demarrer(SCRIPT_DIR, SCRIPT_NAME, "PVE_DASHBOARD_LANG", ("_pve",))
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
        return COLOR_MODULE.enabled("pve-dashboard", stream)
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
UPDATES = load_module("_updates")
UNITS = load_module("_units")
TR = I18N.tr if I18N else (lambda text: text)
SCHEMA_CONFIG = {"EXCLUDE": ("exclude", str), "GUESTS": ("guests", str), "INTERVAL": ("interval", int), "VERBOSE": ("verbose", bool)}
COLOR = colors_wanted()
ORDER = {"bad": 0, "news": 1, "warn": 2, "ok": 3, "off": 4}
CODES = {"bad": "31", "news": "35", "warn": "33", "ok": "32", "off": "90"}


def color(code, text):
    return f"\x1b[{code}m{text}\x1b[0m" if COLOR else str(text)


def label(text):
    """A short word translated apart: "[unit] d" gives "d", or its translation; the mark keeps it from being replaced inside other sentences."""
    return TR(text).split("] ", 1)[-1]


def verdict_label(level):
    return {"bad": TR("PROBLEM"), "news": TR("NO NEWS"), "warn": TR("TO WATCH"), "ok": TR("OK"), "off": label("[state] stopped")}[level]


def clean(text, width=300):
    """One line without control characters: the text comes from the guests, it must never drive the terminal of the host."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f]+", " ", str(text)).strip()[:width]


def pct(part, whole):
    return 100.0 * part / whole if whole else 0.0


def size(n):
    return f"{n / 1073741824:.0f}G" if n >= 10 * 1073741824 else f"{n / 1073741824:.1f}G"


def number(value):
    try:
        return max(0, int(value))
    except (TypeError, ValueError, OverflowError):
        return 0


# ---------------------------------------------------------------------------------------------------------------- figures of Proxmox
def parse_rrd(text, now):
    """{vmid: figures} of /etc/pve/.rrd, the last values of pvestatd: KEY/VMID:uptime:name:status:template:time:cpus:cpu:maxmem:mem:maxdisk:disk...
    ("pve-vm-9.0/" since Proxmox VE 9, "pve2.3-vm/" before). A value older than 2 minutes or a line of another form is left out."""
    res = {}
    for line in text.replace("\0", "").splitlines():
        m = re.match(r"(pve[\w.]*-vm(?:-[\d.]+)?)/(\d+):(.*)$", line)
        c = m.group(3).split(":") if m else []
        if len(c) < 11 or (m.group(2) in res and not m.group(1).startswith("pve-vm-")):
            continue
        try:
            values = [0.0 if c[i] in ("U", "") else float(c[i]) for i in (0, 4, 6, 7, 8, 9, 10)]
        except ValueError:
            continue
        if now - values[1] > 120:
            continue
        res[m.group(2)] = dict(zip(("uptime", "cpu", "maxmem", "mem", "maxdisk", "disk"), values[:1] + values[2:]), running=values[0] > 0)
    return res


def figures(vmids, now):
    """{vmid: figures} for these guests: one read of a file of /etc/pve, else « pvesh get /cluster/resources » (about a second of processor)."""
    try:
        with open(os.path.join(PVE.PVE_DIR, ".rrd"), encoding="utf-8", errors="replace") as f:
            found = parse_rrd(f.read(), now)
    except OSError:
        found = {}
    if vmids and not all(v in found for v in vmids):
        for r in PVE.pvesh_json("/cluster/resources", "--type", "vm", timeout=30) or []:
            v = str(r.get("vmid"))
            if v not in found:
                found[v] = {k: float(r.get(k) or 0) for k in ("uptime", "cpu", "maxmem", "mem", "maxdisk", "disk")}
                found[v]["running"] = r.get("status") == "running"
    return found


class Host:
    """The host itself, from /proc: processor since the last call, memory, load, disk of the system."""
    def __init__(self):
        self.last = None

    def read(self):
        row = {"cpu": 0.0, "mem": 0, "maxmem": 0, "zfs": 0, "load": "?", "disk": 0.0, "uptime": 0}
        try:
            with open(os.path.join(PROC, "stat"), encoding="utf-8") as f:
                v = [int(x) for x in f.readline().split()[1:9]]
            now = (sum(v), v[3] + v[4])
            if self.last and now[0] > self.last[0]:
                row["cpu"] = 1 - (now[1] - self.last[1]) / (now[0] - self.last[0])
            else:
                row["cpu"] = None
            self.last = now
            with open(os.path.join(PROC, "meminfo"), encoding="utf-8") as f:
                mem = {l.split(":")[0]: int(l.split()[1]) * 1024 for l in f if len(l.split()) > 1}
            row["maxmem"], row["mem"] = mem["MemTotal"], mem["MemTotal"] - mem["MemAvailable"]
            row["zfs"] = min(PVE.zfs_cache(PROC), row["mem"])          # 1.3: given back when needed, as the other caches
            row["mem"] -= row["zfs"]
            with open(os.path.join(PROC, "loadavg"), encoding="utf-8") as f:
                row["load"] = " ".join(f.read().split()[:3])
            with open(os.path.join(PROC, "uptime"), encoding="utf-8") as f:
                row["uptime"] = float(f.read().split()[0])
            s = os.statvfs("/")
            row["disk"] = pct(s.f_blocks - s.f_bfree, s.f_blocks - s.f_bfree + s.f_bavail)
        except (OSError, ValueError, KeyError, IndexError):
            pass
        return row


# ---------------------------------------------------------------------------------------------------------------- state written in each server
def read_beneath(root, path):
    """Text of root/path, None when absent. The content of a container is not trusted: each folder is opened without following a link (a link would
    lead to a file of the HOST), only a regular file is read, STATE_MAX bytes at most."""
    fd = os.open(root, os.O_RDONLY | os.O_DIRECTORY)
    try:
        parts = path.split("/")
        for i, name in enumerate(parts):
            last = i == len(parts) - 1
            new = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | (0 if last else os.O_DIRECTORY), dir_fd=fd)
            os.close(fd)
            fd = new
        s = os.fstat(fd)
        if not stat.S_ISREG(s.st_mode) or s.st_size > STATE_MAX:
            raise ValueError("not a small regular file")
        return os.read(fd, STATE_MAX).decode("utf-8", "replace")
    except FileNotFoundError:
        return None
    finally:
        os.close(fd)


def container_root(vmid, known):
    """/proc/PID/root of a running container: its first process, asked once to lxc-info and kept while that process lives."""
    pid = known.get(vmid)
    if not pid or not os.path.isdir(os.path.join(PROC, pid, "root")):
        code, out = PVE.run(["lxc-info", "-n", vmid, "-p", "-H"], timeout=10)
        pid = out.strip() if code == 0 else ""
        if not pid.isdigit():
            known.pop(vmid, None)
            return None
        known[vmid] = pid
    return os.path.join(PROC, pid, "root")


def ssh_access():
    """{vmid: ssh command} of the VMs that collect-all-advise.sh reaches with the collect account: SSH_USER, VM_HOST_<VMID> and VM_PORT_<VMID> of its
    configuration. Only for a VM whose guest agent does not answer."""
    module = load_module("_config")
    if module is None:
        return {}
    cfg = {}
    for path in (os.path.join(os.environ.get("NGINX_TOOLS_ETC_DEFAULT", "/etc/default"), "collect-all-advise.conf"), os.path.expanduser("~/.collect-all-advise.conf")):
        cfg.update(module.lire_fichier(path))
    user, res = cfg.get("SSH_USER") or "root", {}
    for key, host in cfg.items():
        m = re.fullmatch(r"VM_HOST_(\d+)", key)
        port = cfg.get(f"VM_PORT_{m.group(1)}", "") if m else ""
        if m and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.:_-]*", host) and re.fullmatch(r"[a-z_][a-z0-9_-]*", user) and re.fullmatch(r"\d{0,5}", port):
            res[m.group(1)] = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8"] + (["-p", port] if port else []) + [f"{user}@{host}"]
    return res


VM_SCRIPT = ("df -P / 2>/dev/null | awk 'NR == 2 {print \"@@DISK\", $3, $4}'; "
             "awk '/^MemTotal:/ {t = $2} /^MemAvailable:/ {a = $2} END {if (t && a) print \"@@MEM\", t, a}' /proc/meminfo 2>/dev/null; "
             f"f=/{STATE_FILE}; [ -f $f ] && head -c {STATE_MAX} $f; exit 0")


def read_machine(vmid, g, ssh):
    """(output, problem) of VM_SCRIPT in a VM: by the QEMU guest agent, else by ssh with the collect account."""
    if g["agent"]:
        code, text = PVE.exec_in(vmid, "vm", VM_SCRIPT, AGENT_TIMEOUT)
        if code == 0:
            return text, ""
    why = TR("no answer from the QEMU guest agent") if g["agent"] else TR("QEMU guest agent not enabled")
    if vmid not in ssh:
        return "", why + TR("; no ssh access either: VM_HOST_{vmid}=ADDRESS in /etc/default/collect-all-advise.conf").format(vmid=vmid)
    code, text = PVE.run(ssh[vmid] + ["sudo -n sh -c " + PVE.shell_quote(VM_SCRIPT)], timeout=AGENT_TIMEOUT)
    return (text, "") if code == 0 else ("", why + TR("; ssh of the collect account refused or without answer: {target}").format(target=ssh[vmid][-1]))


def server_state(vmid, g, known, ssh):
    """(state, problem, disk): the content of dashboard.json, {} when the server has none; why it could not be read; what a VM measures itself:
    disk, maxdisk, mem, maxmem (memory without the cache, as "available" of the command free)."""
    disk = {}
    try:
        if g["kind"] == "lxc":
            root = container_root(vmid, known)
            if not root:
                return {}, TR("its first process was not found (lxc-info)"), disk
            text = read_beneath(root, STATE_FILE)
        else:
            text, problem = read_machine(vmid, g, ssh)
            if problem:
                return {}, problem, disk
            m = re.match(r"@@DISK (\d{1,15}) (\d{1,15})\n?", text)
            if m:
                used, free = int(m.group(1)) * 1024, int(m.group(2)) * 1024
                disk, text = {"disk": used, "maxdisk": used + free}, text[m.end():]
            m = re.match(r"@@MEM (\d{1,15}) (\d{1,15})\n?", text)
            if m:
                total, available = int(m.group(1)) * 1024, int(m.group(2)) * 1024
                disk.update(mem=max(0, total - available), maxmem=total, mem_measured=True)
                text = text[m.end():]
        data = json.loads(text) if text and text.strip() else {}
        return (data, "", disk) if isinstance(data, dict) else ({}, TR("state unreadable"), disk)
    except (OSError, ValueError):
        return {}, TR("state unreadable"), disk


def watch_findings(now):
    """([(level, key, scope, text)], note) of the last run of pve-watch.py."""
    try:
        with open(WATCH_STATE, encoding="utf-8") as f:
            last = json.load(f).get("last") or {}
    except (OSError, ValueError, AttributeError):
        last = {}
    if not last:
        return [], TR("no result of pve-watch.py (backups, certificates, updates): pve-watch.py --install-timer")
    age = now - number(last.get("time"))
    note = TR("the last run of pve-watch.py is {minutes} minutes old: systemctl status pve-watch.timer").format(minutes=int(age // 60)) if age > WATCH_OLD else ""
    return [(i[0], i[1], str(i[2]), re.sub(r"^\d+ \([^)]*\) ?: ", "", clean(i[3]))) for i in last.get("findings", []) if i[0] in ("bad", "warn") and not i[1].startswith(FRESHER_HERE)], note


def nightly_findings(now):
    """({vmid: (level, text, command)}, [(level, text, command)] of the host) of the last run of pve-nightly-update.py; nothing when it is not used."""
    try:
        with open(NIGHTLY_STATE, encoding="utf-8") as f:
            data = json.load(f)
        guests, running = data.get("guests") or {}, data.get("running")
        found = {}
        for vmid, entry in guests.items():
            if entry.get("level") in ("bad", "warn"):
                command = f"pve-nightly-update.py --verify --guests {vmid}" if entry["level"] == "bad" and str(vmid).isdigit() else ""
                found[str(vmid)] = (entry["level"], TR("nightly update of {date}: {text}").format(
                    date=time.strftime("%Y-%m-%d %H:%M", time.localtime(number(entry.get("time")))), text=clean(entry.get("text", ""), 600)), command)
        host = []
        if running and now - number(running.get("since")) > NIGHTLY_LONG:
            host.append(("bad", TR("the nightly update was cut before its end"), "journalctl -u pve-nightly-update.service"))
        elif not running and data.get("scheduled") and now - number(data.get("time")) > NIGHTLY_OLD:
            host.append(("warn", TR("no nightly update since {date}").format(date=time.strftime("%Y-%m-%d %H:%M", time.localtime(number(data.get("time"))))),
                         "systemctl status pve-nightly-update.timer"))
        return found, host
    except (OSError, ValueError, AttributeError, KeyError, TypeError):
        return {}, []


# ---------------------------------------------------------------------------------------------------------------- one refresh
def update_command(tag, vmid, kind):
    """The command of UPD-SYS, UPD-NGX, UPD-CFG or UPD-SVC for this server, written HERE: the text of a guest is never shown as a command to copy as root."""
    if tag.endswith("-CFG"):
        return f"pve-config-sync.py --guests {vmid}"
    program = {"-SYS": "system-hardening.sh --update", "-NGX": "nginx-hardening.sh --update", "-SVC": "rlq.sh --first-setup --check"}.get(tag[-4:])
    if not program:
        return ""
    command = f"/opt/rlq-admin-tools/{program}"
    return f"pct exec {vmid} -- {command}" if kind == "lxc" else TR("in the VM: {command}").format(command=command)


def server_row(vmid, g, numbers, data, problem, now):
    """One server: its cells and its problems [(level, text)]."""
    row = {"vmid": vmid, "name": clean(g["name"], 40), "kind": g["kind"], "running": numbers.get("running", False), "problems": [], "hour": {}, "updates": [], "age": None,
           "activity": None, "users": None}
    row.update({k: numbers.get(k, 0) for k in ("cpu", "mem", "maxmem", "disk", "maxdisk", "uptime")})
    if not row["running"]:
        if g.get("onboot"):
            row["problems"].append(("bad", TR("stopped although it starts with the host")))
        row["verdict"] = "bad" if g.get("onboot") else "off"
        return row
    # a VM of Linux that could not be asked: the figure of Proxmox includes its cache, so it is only a maximum and never a problem
    row["mem_max"] = g["kind"] != "lxc" and not str(g.get("ostype", "")).startswith("w") and not numbers.get("mem_measured")
    if not row["mem_max"] and pct(row["mem"], row["maxmem"]) >= MEM_WARN:
        row["problems"].append(("warn", TR("memory {used} % used").format(used=f"{pct(row['mem'], row['maxmem']):.0f}")))
    if g["kind"] != "lxc" and row["disk"] == 0:              # Proxmox does not measure the disk of a VM: only its size
        row["maxdisk"] = 0
    disk = pct(row["disk"], row["maxdisk"])
    if disk >= DISK_WARN:
        row["problems"].append(("bad" if disk >= DISK_BAD else "warn", TR("disk {used} % full").format(used=f"{disk:.0f}")))
    if problem:
        row["problems"].append(("news", problem))
    elif not data:
        row["service"] = False
    else:
        row["age"] = max(0, int(now - number(data.get("time"))))
        if row["age"] > OLD_AFTER:
            row["problems"].append(("news", TR("no news for {minutes} minutes: systemctl status app-log-live (in this server)").format(minutes=row["age"] // 60)))
        else:
            hour = data.get("hour") if isinstance(data.get("hour"), dict) else {}
            row["hour"] = {k: number(hour.get(k)) for k in ("e5", "e4", "attacks", "sqli", "banned", "odoo_err", "slow")}
            row["activity"] = min(100, number(data.get("activity"))) if data.get("activity") is not None else None
            row["users"] = number(data.get("users")) if data.get("users") is not None else None
            for item in data.get("problems") if isinstance(data.get("problems"), list) else []:
                if isinstance(item, list) and len(item) >= 2:
                    row["problems"].append(("bad" if item[0] == 2 else "warn", clean(item[1])))
            for item in data.get("updates") if isinstance(data.get("updates"), list) else []:
                if isinstance(item, list) and len(item) >= 3:
                    row["updates"].append(clean(item[0], 12))
                    row["problems"].append(("warn", clean(f"{item[0]}: {item[1]}"), update_command(str(item[0]), vmid, g["kind"])))
            if row["hour"]["e5"]:
                row["problems"].append(("bad" if row["hour"]["e5"] >= 20 else "warn", TR("HTTP 5xx errors during the last hour: {n}").format(n=row["hour"]["e5"])))
            if row["hour"]["sqli"]:
                row["problems"].append(("warn", TR("SQL injection attempts during the last hour: {n}").format(n=row["hour"]["sqli"])))
    return row


class Collector:
    """Reads everything; keeps only what makes the next refresh lighter (first process of each container, last counters of the processor)."""
    def __init__(self, args):
        self.args, self.pids, self.host = args, {}, Host()

    def refresh(self):
        now = time.time()
        info = PVE.guests()
        excluded = {v for v in re.split(r"[\s,;]+", self.args.exclude or "") if v}
        asked = (self.args.guests or "all").strip().lower()
        chosen = None if asked in ("all", "tous") else {v for v in re.split(r"[\s,;]+", asked) if v}
        ids = [v for v in PVE.sort_ids(info) if not info[v]["template"] and v not in excluded and (chosen is None or v in chosen)]
        numbers = figures(ids, now)
        ssh = ssh_access()
        def ask(v):
            g = info[v]
            if not numbers.get(v, {}).get("running") or g["kind"] == "vm" and g["ostype"].startswith("w"):
                return {}, "", {}
            return server_state(v, g, self.pids, ssh)
        states = {v: ask(v) for v in ids if info[v]["kind"] == "lxc"}
        machines = [v for v in ids if info[v]["kind"] != "lxc"]
        if machines:                                          # a VM that does not answer never delays the others
            with concurrent.futures.ThreadPoolExecutor(max_workers=min(8, len(machines))) as pool:
                states.update(zip(machines, pool.map(ask, machines)))
        rows = [server_row(v, info[v], dict(numbers.get(v, {}), **states[v][2]), *states[v][:2], now) for v in ids]
        found, note = watch_findings(now)
        by_id = {r["vmid"]: r for r in rows}
        host = self.host.read()
        host.update(name=socket.gethostname().split(".")[0], problems=[], updates=[], note=note)
        if host["maxmem"] and pct(host["mem"], host["maxmem"]) >= MEM_WARN:
            host["problems"].append(("warn", TR("memory {used} % used").format(used=f"{pct(host['mem'], host['maxmem']):.0f}")))
        if host["disk"] >= DISK_WARN:
            host["problems"].append(("bad" if host["disk"] >= DISK_BAD else "warn", TR("disk {used} % full").format(used=f"{host['disk']:.0f}")))
        for tag, _why, value, command in UPDATES.pending(SCRIPT_DIR) if UPDATES else []:
            name = {"UPD-SYS": TR("UPD-SYS"), "UPD-NGX": TR("UPD-NGX"), "UPD-CFG": TR("UPD-CFG")}[tag]
            host["updates"].append(name)
            host["problems"].append(("warn", f"{name}: {value}", command))
        for unit, diff, command in UNITS.stale() if UNITS else []:      # 1.4: services installed with the settings of an older version
            if TR("UPD-SVC") not in host["updates"]:
                host["updates"].append(TR("UPD-SVC"))
            host["problems"].append(("warn", f"{TR('UPD-SVC')}: {unit} ({diff})", os.path.join(SCRIPT_DIR, command)))
        known = any(u == TR("UPD-CFG") or u == "UPD-CFG" or u == "MAJ-CFG" for r in rows for u in r["updates"])
        for level, key, scope, text in found:
            if key.startswith("config-sync:") and known:      # the same thing, said server by server with its files
                continue
            target = by_id.get(scope) if scope != "host" else host
            if target is not None:
                target["problems"].append((level, text))
        nightly, nightly_host = nightly_findings(now)           # 1.6
        host["problems"] += nightly_host
        for vmid, problem in nightly.items():
            if vmid in by_id:
                by_id[vmid]["problems"].append(problem)
        for r in rows + [host]:
            r["problems"].sort(key=lambda p: ORDER[p[0]])
            if r.get("verdict") != "off" or any(p[0] == "bad" for p in r["problems"]):      # stopped, and it did not come back after its update
                r["verdict"] = r["problems"][0][0] if r["problems"] else "ok"
        return {"time": now, "seconds": time.time() - now, "host": host, "servers": sorted(rows, key=lambda r: (ORDER[r["verdict"]], int(r["vmid"])))}


# ---------------------------------------------------------------------------------------------------------------- the screen
def ago(seconds):
    s = int(seconds)
    return f"{s // 86400} " + label("[unit] d") if s >= 86400 else f"{s // 3600} h" if s >= 3600 else f"{s // 60} min" if s >= 60 else f"{s} s"


def cells(r):
    """[(text, SGR or None)] of one server, in the order of heads()."""
    def percent(value, warn, bad):
        return f"{value:.0f} %", "31" if value >= bad else "33" if value >= warn else None
    if not r["running"]:
        return [(r["vmid"], None), (r["name"], None), (verdict_label(r["verdict"]), CODES[r["verdict"]])] + [("-", "90")] * 11
    h, news = r["hour"], bool(r["hour"])
    def count(key, warn, bad):
        n = h.get(key, 0)
        return (str(n), "31" if n >= bad else "33" if n >= warn else None) if news else ("?", "90")
    disk = percent(pct(r["disk"], r["maxdisk"]), DISK_WARN, DISK_BAD) if r["maxdisk"] else ("-", "90")
    return [(r["vmid"], None), (r["name"], None), (verdict_label(r["verdict"]), CODES[r["verdict"]]), percent(r["cpu"] * 100, 70, 90),
            (("\u2264" if r["mem_max"] else "") + f"{size(r['mem'])}/{size(r['maxmem'])}", "33" if not r["mem_max"] and pct(r["mem"], r["maxmem"]) >= MEM_WARN else None), disk,
            (f"{r['activity']} %", None) if r["activity"] is not None else ("-", "90"), (str(r["users"]), None) if r["users"] is not None else ("-", "90"),
            count("e5", 1, 20), count("odoo_err", 1, 20), count("attacks", 50, 500), count("banned", 10, 50),
            (" ".join(r["updates"]) or "-", "33" if r["updates"] else "90") if news else ("?", "90"),
            (ago(r["age"]), "35" if r["age"] > OLD_AFTER else None) if r["age"] is not None else (TR("no service"), "90")]


def heads():
    return [TR("ID"), TR("NAME"), TR("STATE"), TR("CPU"), TR("MEMORY"), TR("DISK"), TR("ACTIVITY"), TR("USERS"), TR("5xx/h"), TR("ERRORS/h"), TR("ATTACKS/h"), TR("BANS/h"), TR("UPDATES"),
            TR("NEWS")]


def cut(text, width):
    return text if len(text) <= width else text[:max(0, width - 3)] + "..."


def problem_groups(data):
    """[(level, [(vmid, name)], text, command)]: the worst first; the same problem of several servers once, with all of them."""
    found, order = {}, []
    for r in [data["host"]] + data["servers"]:
        for p in r["problems"]:
            command = p[2] if len(p) > 2 else ""
            shared = re.sub(r"--guests \d+", "--guests @", command)
            key = (p[0], p[1], shared)
            if key not in found:
                found[key] = []
                order.append(key)
            if (r.get("vmid", ""), r["name"]) not in found[key]:
                found[key].append((r.get("vmid", ""), r["name"]))
    order.sort(key=lambda k: ORDER[k[0]])
    for servers in found.values():
        servers.sort(key=lambda s: int(s[0] or 0))
    return [(level, found[(level, text, shared)], text, shared.replace("--guests @", "--guests " + ",".join(v for v, _n in found[(level, text, shared)])))
            for level, text, shared in order]


def problem_lines(data, columns):
    """The problems in columns, state, number and server first, then the text on as many lines as it needs, and the command to copy on its own line."""
    groups = problem_groups(data)
    if not groups:
        return []
    rows = []
    for level, servers, text, command in groups:
        many = len(servers) > 1
        rows.append((level, "" if many else servers[0][0], TR("{n} servers").format(n=len(servers)) if many else servers[0][1],
                     text + (" (" + ", ".join(f"{v} {n}".strip() for v, n in servers) + ")" if many else ""), command))
    titles = (TR("STATE"), TR("ID"), TR("SERVER"), TR("PROBLEM FOUND"))
    w = [max([len(titles[0])] + [len(verdict_label(x[0])) for x in rows]), max([len(titles[1])] + [len(x[1]) for x in rows]),
         min(30, max([len(titles[2])] + [len(x[2]) for x in rows]))]
    start = 2 + sum(w) + 6
    room = max(30, min(columns, 170) - start)
    out = [color("1;36", "  " + titles[0].ljust(w[0]) + "  " + titles[1].rjust(w[1]) + "  " + titles[2].ljust(w[2]) + "  " + titles[3])]
    before = None
    for level, vmid, name, text, command in rows:
        if before is not None and before != level:
            out.append("")                                     # a blank line between the levels
        before = level
        first = "  " + color(CODES[level], verdict_label(level).ljust(w[0])) + "  " + vmid.rjust(w[1]) + "  " + cut(name, w[2]).ljust(w[2]) + "  "
        for n, part in enumerate(textwrap.wrap(text, room) or [""]):
            out.append((first if n == 0 else " " * start) + part)
        if command:
            out.append(" " * start + color("36", "$ " + command))
    return out


def screen(data, columns, lines, selected=None, message="", interval=60):
    """The lines of the screen. lines None: no limit (--once)."""
    host = data["host"]
    out = [color("1", TR("DASHBOARD OF {name}").format(name=host["name"])) + "  " + time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(data["time"]))
           + "  " + color(CODES[host["verdict"]], verdict_label(host["verdict"]))]
    cpu = f"{host['cpu'] * 100:.0f} %" if host["cpu"] is not None else "..."
    out.append(cut(TR("host: CPU {cpu}, load {load}, memory {mem}, system disk {disk} %, up {up}").format(
        cpu=cpu, load=host["load"], mem=f"{size(host['mem'])}/{size(host['maxmem'])}"
        + (TR(" (+ ZFS cache {size})").format(size=size(host["zfs"])) if host["zfs"] else ""), disk=f"{host['disk']:.0f}", up=ago(host["uptime"])), columns)
        + ("  " + color("33", " ".join(host["updates"])) if host["updates"] else ""))
    out.append("")
    table = [cells(r) for r in data["servers"]]
    titles = heads()
    widths = [max([len(t)] + [len(row[i][0]) for row in table]) for i, t in enumerate(titles)]
    left = {1, 2, 12}
    keep, used = [], 2                                         # a narrow terminal loses the last columns, never the first three
    for i, width in enumerate(widths):
        if used + width + 2 > columns and i > 2:
            break
        keep.append(i)
        used += width + 2
    pad = lambda i, text: text.ljust(widths[i]) if i in left else text.rjust(widths[i])
    out.append(color("1;36", "  " + "  ".join(pad(i, titles[i]) for i in keep)))
    for n, row in enumerate(table):
        line = "  ".join(color(row[i][1], pad(i, row[i][0])) if row[i][1] else pad(i, row[i][0]) for i in keep)
        out.append((color("1;7", ">") if n == selected else " ") + " " + line)
    foot = [""] + ([color("33", cut(host["note"], columns))] if host["note"] else []) + ([color("1", cut(message, columns))] if message else [])
    if lines is not None:
        foot.append(color("90", cut(TR("q quit   r refresh   arrows + Enter: app-log-live.py of the server   d every problem   (every {n} s, last read in {s} s)").format(
            n=interval, s=f"{data['seconds']:.1f}"), columns)))
    problems = problem_lines(data, columns)
    out += ["", color("1", TR("PROBLEMS, worst first: {n}").format(n=len(problem_groups(data)))), ""]
    room = len(problems) if lines is None else max(1, lines - len(out) - len(foot) - 1)
    out += problems[:room]
    if len(problems) > room:
        out.append("  " + TR("... and {n} more lines (d: every problem)").format(n=len(problems) - room))
    if not problems:
        out.append("  " + color("32", TR("nothing to report")))
    return out + foot


class Terminal:
    """Alternate screen, keys read one by one; always put back as it was, whatever happens."""
    def __enter__(self):
        self.saved = termios.tcgetattr(sys.stdin)
        self.start()
        return self

    def start(self):
        tty.setcbreak(sys.stdin)
        sys.stdout.write("\x1b[?1049h\x1b[?25l")
        sys.stdout.flush()

    def stop(self):
        termios.tcsetattr(sys.stdin, termios.TCSADRAIN, self.saved)
        sys.stdout.write("\x1b[?25h\x1b[?1049l")
        sys.stdout.flush()

    def __exit__(self, *_error):
        self.stop()

    def key(self, timeout):
        if not select.select([sys.stdin], [], [], timeout)[0]:
            return ""
        text = os.read(sys.stdin.fileno(), 32).decode("utf-8", "replace")
        return {"\x1b[A": "up", "\x1b[B": "down", "\x1bOA": "up", "\x1bOB": "down", "k": "up", "j": "down", "\r": "enter", "\n": "enter"}.get(text, text[:1])

    @staticmethod
    def draw(lines):
        height = shutil.get_terminal_size().lines
        sys.stdout.write("\x1b[H" + "\n".join(l + "\x1b[K" for l in lines[:height]) + "\x1b[J")
        sys.stdout.flush()


def open_server(terminal, row):
    """app-log-live.py of a container, in this terminal; a message for a VM (the guest agent gives no terminal)."""
    if not row["running"]:
        return TR("{name} is not running").format(name=row["name"])
    if row["kind"] != "lxc":
        return TR("{name} is a VM: open it with ssh, then run {command}").format(name=row["name"], command=LIVE)
    terminal.stop()
    try:
        code = subprocess.call(["pct", "exec", row["vmid"], "--", "python3", LIVE])
    except OSError:
        code = 127
    finally:
        terminal.start()
    return "" if code in (0, 130) else TR("app-log-live.py of {name} ended with code {code}").format(name=row["name"], code=code)


def live(args):
    collector, box, wake, stop = Collector(args), {"data": None, "n": 0, "error": ""}, threading.Event(), threading.Event()

    def loop():
        while not stop.is_set():
            wake.clear()
            try:
                box["data"], box["error"] = collector.refresh(), ""
            except Exception as problem:                       # noqa: BLE001 - the screen stays, with the reason
                box["error"] = TR("refresh failed: {reason}").format(reason=clean(problem))
            box["n"] += 1
            wake.wait(args.interval if box["n"] > 1 else 2)    # the second one at once: the processor of the host needs two measures
    threading.Thread(target=loop, daemon=True).start()
    chosen, everything, message, seen = None, False, "", None
    with Terminal() as terminal:
        terminal.draw([TR("Reading the servers...")])
        while True:
            data, height = box["data"], shutil.get_terminal_size()
            now = time.time()
            stale = bool(data) and now - data["time"] > max(OLD_AFTER, 3 * args.interval)
            state = (box["n"], chosen, everything, message, height, stale)
            if data and state != seen:
                ids = [r["vmid"] for r in data["servers"]]
                selected = ids.index(chosen) if chosen in ids else None
                warning = TR("THESE FIGURES ARE OLD: the servers have not been read since the time above") if stale else box["error"] or message
                if everything:
                    lines = screen(dict(data, servers=[]), height.columns, None)[:1] + [""] + problem_lines(data, height.columns) + ["", color("90", TR("d: back"))]
                else:
                    lines = screen(data, height.columns, height.lines, selected, warning, args.interval)
                terminal.draw(lines)
                seen = state
            key = terminal.key(1.0)
            if key == "q":
                stop.set()
                return 0
            if key == "r":
                message = ""
                wake.set()
            elif key == "d":
                everything = not everything
            elif key in ("up", "down") and data and data["servers"]:
                ids = [r["vmid"] for r in data["servers"]]
                at = ids.index(chosen) if chosen in ids else (-1 if key == "down" else 0)
                chosen, message = ids[(at + (1 if key == "down" else -1)) % len(ids)], ""
            elif key == "enter" and data and chosen:
                row = next((r for r in data["servers"] if r["vmid"] == chosen), None)
                if row:
                    message, seen = open_server(terminal, row), None


def once(args):
    collector = Collector(args)
    collector.host.read()
    time.sleep(0.2)
    data = collector.refresh()
    if args.json:
        sys.stdout.write(json.dumps(dict(data, version=__version__), indent=1, ensure_ascii=False) + "\n")
    else:
        sys.stdout.write("\n".join(screen(data, shutil.get_terminal_size((160, 40)).columns, None)) + "\n")
    return {"bad": 2, "news": 1, "warn": 1}.get(min([data["host"]["verdict"]] + [r["verdict"] for r in data["servers"]], key=lambda v: ORDER[v]), 0)


# ---------------------------------------------------------------------------------------------------------------- changelog, entry point
def changelog_section(path, key):
    """This program's section of CHANGELOG.md: from its '## <key>' heading up to the next '## ' heading."""
    with open(path, encoding="utf-8") as f:
        lines = f.read().splitlines()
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
        text = changelog_section(CHANGELOG_FILE, "pve-dashboard.py")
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
    ([], 'Live dashboard', 'Live dashboard', False),
    (['--once'], 'Show the dashboard once', 'Show the dashboard once', False),
]


def main():
    global VERBOSE
    parser = (I18N.parser if I18N else LocalizedArgumentParser)(
        description="Live dashboard of the Proxmox host and of its LXC containers and VMs: figures of Proxmox, health, errors, attacks and bans of the last hour, updates "
                    "to run, refreshed every minute. Read-only.")
    parser.add_argument("--changelog", action="store_true", help="Show the change log")
    parser.add_argument("--color", choices=("auto", "always", "never"), default=None, metavar="WHEN",
                        help="Colors: auto = on a terminal only (default); always = in a pipe or a file as well (--color always | less -R); never = none (COLOR in the configuration file or in app-default.conf)")
    parser.add_argument("-c", "--config", metavar="FILE",
                        help="Configuration file to read ALONE (otherwise: /etc/default/pve-dashboard.conf, then the personal file .pve-dashboard.conf; "
                             "keys COLOR, EXCLUDE, GUESTS, INTERVAL, LANGUAGE, THEME, VERBOSE)")
    parser.add_argument("--exclude", default=None, metavar="IDS", help="Guests not shown, by number: 120,430; key EXCLUDE")
    parser.add_argument("--guests", default=None, metavar="IDS", help="The containers and VMs, by number (101,105,433) or « all » (default: all, templates left out); key GUESTS")
    parser.add_argument("--interval", type=int, default=60, metavar="SECONDS", help="Seconds between two refreshes (10 to 3600, default: 60); key INTERVAL")
    parser.add_argument("--json", action="store_true", help="Print the data once as JSON (for another program), then exit")
    parser.add_argument("--lang", choices=I18N.disponibles if I18N else ["en"], metavar="LANG", help="Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)")
    parser.add_argument("--once", action="store_true", help="Show the dashboard once, then exit (always so without a terminal); exit code 2 with a problem, 1 with something to watch")
    parser.add_argument("--report-err", action="store_true", help="Print at the end an error report to copy and paste (program, version, server, failures, warnings)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show each command run (with --once)")
    parser.add_argument("--version", action="version", version=f"pve-dashboard.py version {__version__}")
    if "--version" not in sys.argv[1:] and "--json" not in sys.argv[1:]:
        print(f"pve-dashboard.py v{__version__}")
    defaults, problems = I18N.defauts(parser, SCHEMA_CONFIG) if I18N else ({}, [])
    parser.add_argument("--config-merge", action="store_true",
                        help="Rewrite the configuration file from the NEW default configuration (example of the current language), keeping the values set in the file "
                             "read until now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c: that file only). Then exit")
    parser.add_argument("--theme", type=int, choices=(0, 1, 2, 3, 4), default=None, metavar="N",
                        help="Color theme: 0 = the colors of the terminal (default); 1 = dark background; 2 = light background; 3 = dark background, high contrast; 4 = light background, high contrast (THEME in the configuration file or in app-default.conf)")
    parser.add_argument("--menu", action="store_true", help="interactive menu of the common operations (dialog if installed; terminal required)")
    args = parser.parse_args()
    apply_common_options(args, "pve-dashboard")            # common options --theme and -v/--verbose
    if args.menu:                                                            # common option --menu (apps/_menu.py)
        import importlib.util as _ilu
        _spec = _ilu.spec_from_file_location("_menu", os.path.join(SCRIPT_DIR, "apps", "_menu.py"))
        _menu = _ilu.module_from_spec(_spec)
        _spec.loader.exec_module(_menu)
        _menu.menu(os.path.abspath(__file__), sys.argv[1:], MENU_ENTRIES,
                   traduire=I18N.tr if I18N else None, langue=I18N.langue if I18N else "en",
                   configuration=_menu.configuration_de(SCRIPT_DIR, "pve-dashboard", sys.argv[1:]),
                   nom=f"pve-dashboard.py v{__version__}")
    if args.config and not os.path.isfile(args.config):
        parser.error(f"configuration file not found: {args.config}")
    if I18N:
        if not args.json:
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
    if PVE is None:
        eprint("ERROR: component apps/_pve.py missing: copy the whole rlq-admin-tools folder (apps/ included).")
        return 2
    if not 10 <= args.interval <= 3600:
        eprint("ERROR: --interval is between 10 and 3600 seconds.")
        return 2
    if os.geteuid() != 0 and "PVE_TOOLS_PVE_DIR" not in os.environ:
        eprint("ERROR: this program needs root on the Proxmox host (state of the containers, QEMU guest agent).")
        return 2
    if not PVE.guests():
        eprint(f"ERROR: no guest found in {PVE.PVE_DIR}: run this program on the Proxmox host, as root.")
        return 2
    if args.once or args.json or not (sys.stdin.isatty() and sys.stdout.isatty()):
        return once(args)
    PVE.VERBOSE = False                                       # the live screen shows no command
    return live(args)


def protected_main():
    try:
        return main()
    except KeyboardInterrupt:
        print("\nInterrupted (Ctrl-C).", file=sys.stderr)
        return 130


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
