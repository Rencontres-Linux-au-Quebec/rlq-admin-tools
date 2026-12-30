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
import json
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
CONSOLE_TASKS = {"vncproxy": "noVNC", "termproxy": "xterm.js", "vncshell": "shell noVNC", "spiceproxy": "SPICE"}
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


class TailscaleNames:
    """1.315: DNS names of the devices of the Tailscale network, read from "tailscale status --json" and kept in memory: read again after REFRESH
    seconds, or after RETRY seconds for an address not known yet (a new device). Only a name to display: it gives no trust to the address."""
    REFRESH, RETRY = 600, 60

    def __init__(self):
        self.names, self.read_at, self.lock = {}, None, threading.Lock()

    def __call__(self, ip):
        if network(ip) != "vpn":
            return ""
        key = str(ipaddress.ip_address(ip.removeprefix("::ffff:")))
        with self.lock:
            age = None if self.read_at is None else time.monotonic() - self.read_at
            if age is None or age > self.REFRESH or (key not in self.names and age > self.RETRY):
                self.names = self.read() or self.names                 # tailscale stopped: the names already known stay
                self.read_at = time.monotonic()
            return self.names.get(key, "")

    @staticmethod
    def read():
        """{address: name}; {} without Tailscale. The short name, as in "tailscale status"; the full one for a device of another network."""
        try:
            out = subprocess.run(["tailscale", "status", "--json"], capture_output=True, text=True, timeout=5, stdin=subprocess.DEVNULL).stdout
            status = json.loads(out)
            suffix = "." + str(status.get("MagicDNSSuffix") or "").strip(".")
            found = {}
            for device in [status.get("Self") or {}, *(status.get("Peer") or {}).values()]:
                name = str(device.get("DNSName") or "").rstrip(".")
                if len(suffix) > 1 and name.endswith(suffix):
                    name = name[:-len(suffix)]
                name = re.sub(r"[^A-Za-z0-9.-]", "", name or str(device.get("HostName") or ""))[:80]     # chosen by the device: plain characters only
                for address in device.get("TailscaleIPs") or []:
                    if name:
                        found[str(ipaddress.ip_address(address))] = name
            return found
        except (OSError, subprocess.TimeoutExpired, ValueError, AttributeError, TypeError):
            return {}


def name_of(ip, label, names=None):
    """Name of the address in the white list or the places file ("Martial (Bell)"), then its Tailscale name when the first one does not hold it."""
    known = (label(ip) if label else "") or ""
    device = (names(ip) if names else "") or ""
    if device and device.lower() in known.lower():
        device = ""
    return " - ".join(x for x in (known, device) if x)


STILL_OPEN = 300                                    # seconds: a console open longer is shown before it closes (1.325)
COLUMNS = (22, 12, 16, 13, 21)                    # widths: action, account, address or guest, method, network; the name comes last (free width)


def columns(*fields):
    """The fields of one event, aligned: action, account, address (or container, VM), method, network, name. A longer field moves only its own line."""
    padded = [str(f or "").ljust(COLUMNS[i]) if i < len(COLUMNS) else str(f or "") for i, f in enumerate(fields)]
    return "  ".join(padded).rstrip()


def heading(tr):
    """Titles of the columns (Proxmox host mode)."""
    return columns(tr("ACTION"), tr("ACCOUNT"), tr("ADDRESS / GUEST"), tr("METHOD"), tr("NETWORK"), tr("NAME / DETAIL"))


def level_of(kind, ip, label):
    """watch: outside the VPN and not named by the white list (a team address outside the VPN is no surprise)."""
    return "watch" if kind == "internet" and not (label and label(ip)) else "ok"


def parse_journal(line, tr, own=(), pve_logins=True, label=None, names=None):
    """(epoch, level, text) for a line of sshd, pvedaemon or pveproxy that is an administration access; None otherwise.
    pve_logins: also the successful logins of the journal (when the access log of pveproxy, which has the address, is not written).
    label(ip): name of the address in the white list or the places file ("" if none); names(ip): its Tailscale name."""
    epoch = journal_epoch(line)
    if epoch is None:
        return None
    m = SSH_ACCEPT_RE.search(line)
    if m:
        method, user, ip = m.groups()
        kind = network(ip, own)
        how = tr("key") if method == "publickey" else tr("password") if method in ("password", "keyboard-interactive/pam") else method
        return epoch, level_of(kind, ip, label), columns(tr("SSH login"), user, ip, how, network_name(kind, tr), name_of(ip, label, names))
    m = SSH_CLOSE_RE.search(line)
    if m:
        user, ip = m.groups()
        return epoch, "info", columns(tr("SSH logout"), user, ip, "", network_name(network(ip, own), tr), name_of(ip, label, names))
    m = PVE_FAIL_RE.search(line)
    if m:
        ip, user = m.group(1).removeprefix("::ffff:"), m.group(2)
        return epoch, "watch", columns(tr("Web login REFUSED"), user, ip, "", network_name(network(ip, own), tr), name_of(ip, label, names))
    m = PVE_OK_RE.search(line)
    if m and pve_logins:
        return epoch, "ok", columns(tr("Web login"), m.group(2))
    m = PVE_TASK_RE.search(line)
    if m and m.group(2) in CONSOLE_TASKS:
        user, task, vmid = m.group(1), m.group(2), m.group(3)
        target = f"{guest_kind(vmid, tr)} {vmid}" if vmid and vmid.isdigit() else tr("host")
        return epoch, "info", columns(tr("Console opened"), user, target, tr(CONSOLE_TASKS[task]), tr("web interface"))
    return None


def parse_access(line, tr, own=(), label=None, names=None):
    """(epoch, level, text) for a login to the web interface of Proxmox (POST /api2/json/access/ticket) in the access log of pveproxy."""
    m = ACCESS_RE.match(line)
    if not m:
        return None
    ip, user, day, month, year, hour, minute, second, status = m.groups()
    epoch = time.mktime((int(year), int(month), int(day), int(hour), int(minute), int(second), 0, 0, -1))
    kind = network(ip, own)
    if status == "200":
        return epoch, level_of(kind, ip, label), columns(tr("Web login"), "" if user == "-" else user, ip, "", network_name(kind, tr), name_of(ip, label, names))
    return epoch, "watch", columns(tr("Web login REFUSED"), "" if user == "-" else user, ip, f"HTTP {status}", network_name(kind, tr), name_of(ip, label, names))


def guest_kind(vmid, tr):
    """"container" or "VM" from the configuration files of Proxmox; "guest" when unknown."""
    if os.path.exists(f"{PVE_ETC}/lxc/{vmid}.conf"):
        return tr("container")
    if os.path.exists(f"{PVE_ETC}/qemu-server/{vmid}.conf"):
        return tr("VM")
    return tr("guest")


def console_processes():
    """{pid: (vmid, command, user, age in seconds)} of the consoles opened from a shell of the host (pct enter, lxc-attach, qm terminal...)."""
    try:
        out = subprocess.run(["ps", "-eo", "pid=,user=,etimes=,args="], capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.TimeoutExpired):
        return {}
    found = {}
    for line in out.splitlines():
        parts = line.split(None, 3)
        if len(parts) < 4 or not parts[2].isdigit():
            continue
        m = CONSOLE_PROC_RE.match(parts[3])
        if m:
            vmid = next(g for g in m.groups()[1:] if g)
            command = parts[3].split()[0].rsplit("/", 1)[-1] + (" " + m.group(1) if m.group(1) else "")
            found[parts[0]] = (vmid, command, parts[1], int(parts[2]))
    return found


def clock(epoch, now):
    """HH:MM:SS, with the date before it when it is not the day of `now`."""
    then = time.localtime(epoch)
    return time.strftime("%H:%M:%S" if then[:3] == time.localtime(now)[:3] else "%Y-%m-%d %H:%M:%S", then)


def duration_text(seconds, tr):
    """5 s, 3 min, 2 h 05."""
    seconds = max(0, round(seconds))
    if seconds < 60:
        return tr("{seconds} s").format(seconds=seconds)
    minutes = round(seconds / 60)
    if minutes < 60:
        return tr("{minutes:.0f} min").format(minutes=minutes)
    return tr("{hours} h {minutes:02d}").format(hours=minutes // 60, minutes=minutes % 60)


class AdminWatcher:
    """Follows the administration access of this machine in background threads; events in self.events (queue of (epoch, level, text)).
    history_hours: the events of the last hours are given first (0: only the new ones)."""

    def __init__(self, tr, history_hours=24, poll=5.0, label=None, names=None):
        self.tr, self.history_hours, self.poll, self.label = tr, history_hours, poll, label
        self.names = names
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
        self._follow(cmd, lambda line: parse_journal(line, self.tr, self.own, pve_logins=not self.access_log, label=self.label, names=self.names))
        if self.access_log:
            self._follow(["tail", "-n", "2000" if self.history_hours else "0", "-F", PVE_ACCESS_LOG], lambda line: self._access(line))
        if self.pve:
            threading.Thread(target=self._consoles, daemon=True).start()
        return self

    def _access(self, line):
        event = parse_access(line, self.tr, self.own, self.label, self.names)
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
        sessions = {}
        self.console_step(sessions, console_processes(), time.time())
        while not self.stopping.wait(self.poll):
            self.console_step(sessions, console_processes(), time.time())

    def console_step(self, sessions, processes, now):
        """1.325: one line per console, written when it closes, with its opening, its closing and its duration. A console still open after
        STILL_OPEN seconds is also shown once while it is open. sessions: {pid: [opening, vmid, command, user, already shown]}, updated here."""
        for pid, (vmid, command, user, age) in processes.items():
            session = sessions.setdefault(pid, [now - age, vmid, command, user, False])
            if not session[4] and now - session[0] >= STILL_OPEN:
                session[4] = True
                self.put((now, "info", self.console_line(self.tr("Console still open"), session, self.tr("since {start}").format(start=clock(session[0], now)))))
        for pid in [p for p in sessions if p not in processes]:
            session = sessions.pop(pid)
            detail = self.tr("from {start} to {end} ({duration})").format(start=clock(session[0], now), end=clock(now, now), duration=duration_text(now - session[0], self.tr))
            self.put((now, "info", self.console_line(self.tr("Console"), session, detail)))

    def console_line(self, action, session, detail):
        _start, vmid, command, user, _shown = session
        return columns(action, user, f"{guest_kind(vmid, self.tr)} {vmid}", command, self.tr("shell of the host"), detail)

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

