#!/usr/bin/env python3
# ========================================================================================================================
# Copyright (C) 2026 Services-Conseils Linux Inc.
# Copyright (C) 2026 Rencontres Linux au Quebec contributors
#
# This program is free software: you can redistribute it and/or modify it under the terms of the GNU Affero General Public
# License as published by the Free Software Foundation, either version 3 of the License, or (at your option) any later version.
# Full text: https://www.gnu.org/licenses/agpl-3.0.html
# ========================================================================================================================
"""Administration access in real time, for app-log-live.py (1.307):

- SSH logins and logouts of this machine (journal of sshd), with the network of the address: Tailscale VPN, local network,
  this machine, or Internet outside the VPN;
- on a Proxmox host: logins to the web interface (port 8006: access log of pveproxy, refused logins of pvedaemon), the
  consoles opened from it on a container, a VM or the host (tasks vncproxy, termproxy, vncshell, spiceproxy), and the consoles
  opened from a shell of the host (pct enter, pct console, lxc-attach, qm terminal: processes, polled every few seconds).

Events are put in a queue as (epoch, level, text); level is "ok", "watch" (outside the VPN, refused login) or "info".
Sources are English; the caller gives its translation function."""
import ipaddress
import os
import queue
import re
import subprocess
import threading
import time

VPN_NETS = [ipaddress.ip_network(n) for n in ("100.64.0.0/10", "fd7a:115c:a1e0::/48")]      # Tailscale
ISO_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})(?:[.,]\d+)?([+-]\d{2}:?\d{2}|Z)?\s")
SSH_ACCEPT_RE = re.compile(r"sshd(?:-session)?\[\d+\]: Accepted (\S+) for (\S+) from (\S+) port \d+")
SSH_CLOSE_RE = re.compile(r"sshd(?:-session)?\[\d+\]: Disconnected from user (\S+) (\S+) port \d+")
PVE_FAIL_RE = re.compile(r"pve(?:daemon|proxy)\[\d+\]: authentication failure; rhost=(\S+) user=(\S+)")
PVE_OK_RE = re.compile(r"pve(?:daemon|proxy)\[\d+\]: <(\S+)> successful auth for user '([^']+)'")
PVE_TASK_RE = re.compile(r"pve(?:daemon|proxy)\[\d+\]: <(\S+)> starting task UPID:[^:]*:[0-9A-Fa-f]+:[0-9A-Fa-f]+:[0-9A-Fa-f]+:(\w+):([^:]*):([^:]*):")
CONSOLE_TASKS = {"vncproxy": "console (noVNC)", "termproxy": "console (xterm.js)", "vncshell": "shell of the host (noVNC)", "spiceproxy": "console (SPICE)"}
ACCESS_RE = re.compile(r'^(?:::ffff:)?(\S+) - (\S+) \[(\d{2})/(\d{2})/(\d{4}):(\d{2}):(\d{2}):(\d{2})[^\]]*\] "POST /api2/json/access/ticket[^"]*" (\d{3})')
CONSOLE_PROC_RE = re.compile(r"^(?:/usr/s?bin/)?(?:pct (enter|console) (\d+)|lxc-attach (?:-n |--name[= ])?(\d+)|lxc-console (?:-n )?(\d+)|qm terminal (\d+))\b")
PVE_ACCESS_LOG = os.environ.get("ADMIN_ACCESS_PVE_LOG", "/var/log/pveproxy/access.log")
PVE_ETC = os.environ.get("ADMIN_ACCESS_PVE_ETC", "/etc/pve")                 # the tests give their own folders


def is_proxmox_host():
    """True on a Proxmox VE host (the cluster file system of Proxmox, or its manager)."""
    forced = os.environ.get("ADMIN_ACCESS_PVE")
    if forced in ("0", "1"):
        return forced == "1"
    return os.path.isdir(PVE_ETC) or os.path.exists("/usr/bin/pveversion")


def own_addresses():
    """Addresses of this machine (hostname -I), compared as text."""
    try:
        out = subprocess.run(["hostname", "-I"], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        out = ""
    return set(out.split())


def network(ip, own=()):
    """vpn, self (this machine), local (private network) or internet."""
    try:
        address = ipaddress.ip_address(ip.removeprefix("::ffff:"))
    except ValueError:
        return "internet"
    if any(address in net for net in VPN_NETS if net.version == address.version):
        return "vpn"
    if str(address) in own or address.is_loopback:
        return "self"
    return "local" if address.is_private or address.is_link_local else "internet"


def network_name(kind, tr):
    return {"vpn": tr("Tailscale VPN"), "self": tr("this machine"), "local": tr("local network"), "internet": tr("Internet, outside the VPN")}[kind]


def journal_epoch(line):
    """Epoch of a journal line in short-iso format; None if the line has no time."""
    m = ISO_RE.match(line)
    if not m:
        return None
    zone = (m.group(2) or "").replace("Z", "+00:00")
    if zone and ":" not in zone:
        zone = zone[:3] + ":" + zone[3:]
    try:
        import datetime
        stamp = datetime.datetime.fromisoformat(m.group(1) + zone)
        return stamp.timestamp() if stamp.tzinfo else time.mktime(stamp.timetuple())
    except ValueError:
        return None


def who(ip, label):
    """"1.2.3.4" or "1.2.3.4 = Martial (Bell)" when the white list or the places file names the address."""
    name = label(ip) if label else ""
    return f"{ip} = {name}" if name else ip


def level_of(kind, ip, label):
    """watch: outside the VPN and not named by the white list (a team address outside the VPN is no surprise)."""
    return "watch" if kind == "internet" and not (label and label(ip)) else "ok"


def parse_journal(line, tr, own=(), pve_logins=True, label=None):
    """(epoch, level, text) for a line of sshd, pvedaemon or pveproxy that is an administration access; None otherwise.
    pve_logins: also the successful logins of the journal (when the access log of pveproxy, which has the address, is not written).
    label(ip): name of the address in the white list or the places file ("" if none)."""
    epoch = journal_epoch(line)
    if epoch is None:
        return None
    m = SSH_ACCEPT_RE.search(line)
    if m:
        method, user, ip = m.groups()
        kind = network(ip, own)
        how = tr("key") if method == "publickey" else tr("password") if method in ("password", "keyboard-interactive/pam") else method
        return epoch, level_of(kind, ip, label), tr("SSH login: {user} from {ip} ({how}, {net})").format(
            user=user, ip=who(ip, label), how=how, net=network_name(kind, tr))
    m = SSH_CLOSE_RE.search(line)
    if m:
        user, ip = m.groups()
        return epoch, "info", tr("SSH logout: {user} from {ip}").format(user=user, ip=who(ip, label))
    m = PVE_FAIL_RE.search(line)
    if m:
        ip, user = m.group(1).removeprefix("::ffff:"), m.group(2)
        kind = network(ip, own)
        return epoch, "watch", tr("Proxmox web login REFUSED: {user} from {ip} ({net})").format(user=user, ip=who(ip, label), net=network_name(kind, tr))
    m = PVE_OK_RE.search(line)
    if m and pve_logins:
        return epoch, "ok", tr("Proxmox web login: {user}").format(user=m.group(2))
    m = PVE_TASK_RE.search(line)
    if m and m.group(2) in CONSOLE_TASKS:
        user, task, vmid = m.group(1), m.group(2), m.group(3)
        what = tr(CONSOLE_TASKS[task])
        if vmid and vmid.isdigit():
            return epoch, "info", tr("Proxmox {what} opened on {guest} {vmid} by {user} (web interface)").format(
                what=what, guest=guest_kind(vmid, tr), vmid=vmid, user=user)
        return epoch, "info", tr("Proxmox {what} opened by {user} (web interface)").format(what=what, user=user)
    return None


def parse_access(line, tr, own=(), label=None):
    """(epoch, level, text) for a login to the web interface of Proxmox (POST /api2/json/access/ticket) in the access log of pveproxy."""
    m = ACCESS_RE.match(line)
    if not m:
        return None
    ip, _user, day, month, year, hour, minute, second, status = m.groups()
    epoch = time.mktime((int(year), int(month), int(day), int(hour), int(minute), int(second), 0, 0, -1))
    kind = network(ip, own)
    if status == "200":
        return epoch, level_of(kind, ip, label), tr("Proxmox web login from {ip} ({net})").format(ip=who(ip, label), net=network_name(kind, tr))
    return epoch, "watch", tr("Proxmox web login REFUSED from {ip} ({net}, HTTP {status})").format(ip=who(ip, label), net=network_name(kind, tr), status=status)


def guest_kind(vmid, tr):
    """"container" or "VM" from the configuration files of Proxmox; "guest" when unknown."""
    if os.path.exists(f"{PVE_ETC}/lxc/{vmid}.conf"):
        return tr("container")
    if os.path.exists(f"{PVE_ETC}/qemu-server/{vmid}.conf"):
        return tr("VM")
    return tr("guest")


def console_processes():
    """{pid: (vmid, command, user)} of the consoles opened from a shell of the host (pct enter, lxc-attach, qm terminal...)."""
    try:
        out = subprocess.run(["ps", "-eo", "pid=,user=,args="], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return {}
    found = {}
    for line in out.splitlines():
        parts = line.split(None, 2)
        if len(parts) < 3:
            continue
        m = CONSOLE_PROC_RE.match(parts[2])
        if m:
            vmid = next(g for g in m.groups()[1:] if g)
            command = parts[2].split()[0].rsplit("/", 1)[-1] + (" " + m.group(1) if m.group(1) else "")
            found[parts[0]] = (vmid, command, parts[1])
    return found


class AdminWatcher:
    """Follows the administration access of this machine in background threads; events in self.events (queue of (epoch, level, text)).
    history_hours: the events of the last hours are given first (0: only the new ones)."""

    def __init__(self, tr, history_hours=24, poll=5.0, label=None):
        self.tr, self.history_hours, self.poll, self.label = tr, history_hours, poll, label
        self.events = queue.Queue(maxsize=2000)
        self.own = own_addresses()
        self.procs, self.stopping = [], threading.Event()
        self.pve = is_proxmox_host()
        try:
            fresh = time.time() - os.path.getmtime(PVE_ACCESS_LOG) < 2 * 86400
        except OSError:
            fresh = False
        self.access_log = self.pve and fresh        # the access log has the address; the journal only the account (used when the log is not written)

    def put(self, event):
        if event:
            try:
                self.events.put_nowait(event)
            except queue.Full:
                pass

    def start(self):
        self.started = time.time()
        identifiers = ["sshd", "sshd-session"] + (["pvedaemon", "pveproxy"] if self.pve else [])
        cmd = ["journalctl", "-f", "-q", "--no-pager", "-o", "short-iso"] + (["--since", f"-{self.history_hours}h"] if self.history_hours else ["-n", "0"]) \
            + [f"SYSLOG_IDENTIFIER={i}" for i in identifiers]
        self._follow(cmd, lambda line: parse_journal(line, self.tr, self.own, pve_logins=not self.access_log, label=self.label))
        if self.access_log:
            self._follow(["tail", "-n", "2000" if self.history_hours else "0", "-F", PVE_ACCESS_LOG], lambda line: self._access(line))
        if self.pve:
            threading.Thread(target=self._consoles, daemon=True).start()
        return self

    def _access(self, line):
        event = parse_access(line, self.tr, self.own, self.label)
        if event and self.history_hours and event[0] < time.time() - self.history_hours * 3600:
            return None
        return event

    def _follow(self, cmd, parse):
        try:
            proc = subprocess.Popen(cmd, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, stdin=subprocess.DEVNULL, text=True, errors="replace",
                                    start_new_session=True)
        except OSError:
            return
        self.procs.append(proc)

        def reader():
            for line in proc.stdout:
                if self.stopping.is_set():
                    break
                self.put(parse(line.rstrip("\n")))
        threading.Thread(target=reader, daemon=True).start()

    def _consoles(self):
        seen = console_processes()                   # already open at the start: not reported as new
        opened = {pid: time.time() for pid in seen}
        while not self.stopping.wait(self.poll):
            now = console_processes()
            for pid, (vmid, command, user) in now.items():
                if pid not in seen:
                    opened[pid] = time.time()
                    self.put((time.time(), "info", self.tr("Console opened on {guest} {vmid} from the host: {command} (account {user})").format(
                        guest=guest_kind(vmid, self.tr), vmid=vmid, command=command, user=user)))
            for pid, (vmid, command, user) in seen.items():
                if pid not in now:
                    minutes = (time.time() - opened.pop(pid, time.time())) / 60
                    self.put((time.time(), "info", self.tr("Console closed on {guest} {vmid}: {command} (account {user}, {minutes:.0f} min)").format(
                        guest=guest_kind(vmid, self.tr), vmid=vmid, command=command, user=user, minutes=minutes)))
            seen = now

    def drain(self):
        """The waiting events, in time order."""
        out = []
        while True:
            try:
                out.append(self.events.get_nowait())
            except queue.Empty:
                break
        return sorted(out, key=lambda e: e[0])

    def stop(self):
        self.stopping.set()
        for proc in self.procs:
            try:
                proc.terminate()
            except OSError:
                pass

