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
import datetime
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
SSH_ACCEPT_RE = re.compile(r"sshd(?:-session)?\[\d+\]: Accepted (\S+) for (\S+) from (\S+) port (\d+)")
SSH_CLOSE_RE = re.compile(r"sshd(?:-session)?\[\d+\]: Disconnected from user (\S+) (\S+) port (\d+)")
PVE_FAIL_RE = re.compile(r"pve(?:daemon|proxy)\[\d+\]: authentication failure; rhost=(\S+) user=(\S+)")
PVE_OK_RE = re.compile(r"pve(?:daemon|proxy)\[\d+\]: <(\S+)> successful auth for user '([^']+)'")
PVE_TASK_RE = re.compile(r"pve(?:daemon|proxy)\[\d+\]: <(\S+)> starting task UPID:[^:]*:[0-9A-Fa-f]+:[0-9A-Fa-f]+:[0-9A-Fa-f]+:(\w+):([^:]*):([^:]*):")
CONSOLE_TASKS = {"vncproxy": "noVNC", "termproxy": "xterm.js", "vncshell": "shell noVNC", "spiceproxy": "SPICE"}
ACCESS_RE = re.compile(r'^(?:::ffff:)?(\S+) - \S+ \[(\d{2})/(\d{2})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?: ([+-]\d{4}))?[^\]]*\] "POST /api2/(extjs|json)/access/ticket[^"]*" (\d{3})')
VISIT_RE = re.compile(r"^\S+ - \S+ \[(\d{2})/(\d{2})/(\d{4}):(\d{2}):(\d{2}):(\d{2})(?: ([+-]\d{4}))?")
CONSOLE_PROC_RE = re.compile(r"^(?:/usr/s?bin/)?(?:pct (enter|console) (\d+)|lxc-attach (?:-n |--name[= ])?(\d+)|lxc-console (?:-n )?(\d+)|qm terminal (\d+))\b")
MAX_AGE = 10 * 365 * 86400             # 1.332: no process is older; ps gives 4123168608 s (130 years) for one started during its own reading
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


PAIR_GAP = 5                                        # seconds between the two traces of one web login, journal and access log (1.328)
PAIR_WAIT = 30                                      # seconds: a trace waits that long for the other one (the journal of 24 hours can be slow to read)
RENEWAL = 20 * 60                                   # seconds: the web page renews its session every 15 minutes
STILL_OPEN = 300                                    # seconds: a console open longer is shown before it closes (1.325)
SSH_PAIR_WAIT = float(os.environ.get("ADMIN_ACCESS_SSH_WAIT", "30"))   # seconds: an SSH login waits that long for its logout; a shorter session is one line (1.340; 0 in the tests)
SSH_FORGET = 86400                                  # seconds: a logout never read is forgotten after a day (1.340)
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


def parse_journal(line, tr, own=(), label=None, names=None):
    """(epoch, level, text) for a line of sshd, pvedaemon or pveproxy that is an administration access; None otherwise.
    The accepted logins to the web interface are not given here: see web_success() and AdminWatcher (1.328).
    label(ip): name of the address in the white list or the places file ("" if none); names(ip): its Tailscale name."""
    epoch = journal_epoch(line)
    if epoch is None:
        return None
    m = SSH_ACCEPT_RE.search(line)
    if m:
        method, user, ip = m.groups()[:3]
        kind = network(ip, own)
        how = tr("key") if method == "publickey" else tr("password") if method in ("password", "keyboard-interactive/pam") else method
        return epoch, level_of(kind, ip, label), columns(tr("SSH login"), user, ip, how, network_name(kind, tr), name_of(ip, label, names))
    m = SSH_CLOSE_RE.search(line)
    if m:
        user, ip = m.groups()[:2]
        return epoch, "info", columns(tr("SSH logout"), user, ip, "", network_name(network(ip, own), tr), name_of(ip, label, names))
    m = PVE_FAIL_RE.search(line)
    if m:
        ip, user = m.group(1).removeprefix("::ffff:"), m.group(2)
        return epoch, "watch", columns(tr("Web login REFUSED"), user, ip, "", network_name(network(ip, own), tr), name_of(ip, label, names))
    m = PVE_TASK_RE.search(line)
    if m and m.group(2) in CONSOLE_TASKS:
        user, task, vmid = m.group(1), m.group(2), m.group(3)
        target = f"{guest_kind(vmid, tr)} {vmid}" if vmid and vmid.isdigit() else tr("host")
        return epoch, "info", columns(tr("Console opened"), user, target, tr(CONSOLE_TASKS[task]), tr("web interface"))
    return None


def web_success(line):
    """(epoch, account) for an accepted login to the web interface in the journal of pvedaemon, which has no address; None otherwise."""
    m = PVE_OK_RE.search(line)
    epoch = journal_epoch(line) if m else None
    return None if epoch is None else (epoch, m.group(2))


def web_refusal(line):
    """(epoch, address) for a refused login to the web interface in the journal; None otherwise."""
    m = PVE_FAIL_RE.search(line)
    epoch = journal_epoch(line) if m else None
    return None if epoch is None else (epoch, m.group(1).removeprefix("::ffff:"))


def access_epoch(day, month, year, hour, minute, second, zone=None):
    """Epoch of a time of the access log, with the time zone written after it ("-0500"); without one, the time zone of this program."""
    if zone:
        minutes = int(zone[1:3]) * 60 + int(zone[3:])
        offset = datetime.timedelta(minutes=-minutes if zone[0] == "-" else minutes)
        return datetime.datetime(int(year), int(month), int(day), int(hour), int(minute), int(second), tzinfo=datetime.timezone(offset)).timestamp()
    return time.mktime((int(year), int(month), int(day), int(hour), int(minute), int(second), 0, 0, -1))


def access_post(line):
    """(epoch, address, form, HTTP code) for a ticket request in the access log of pveproxy; None otherwise. form: "extjs" is the login page, "json" an
    API client or the renewal of the session by the page (every 15 minutes). The log never has the account, and the login page may answer 200 to a
    refused login: the journal tells both."""
    m = ACCESS_RE.match(line)
    if not m:
        return None
    ip, day, month, year, hour, minute, second, zone, form, status = m.groups()
    return access_epoch(day, month, year, hour, minute, second, zone), ip, form, status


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
            age = int(parts[2])
            # 1.332: a process started just after ps read the uptime has a negative age, which ps shows as a huge positive number: it has just started
            found[parts[0]] = (vmid, command, parts[1], age if age <= MAX_AGE else 0)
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
        self.lock = threading.Lock()
        self.accepted, self.posts, self.refusals, self.tickets = [], [], [], {}
        self.ssh_open = {}                                               # 1.340: (user, address, port) -> SSH login waiting for its logout
        self.log_state, self.last_visit = "ok", None                     # 1.328: "ok", "missing" or "denied" (no right to read it)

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
        if self.pve:
            size = self._read_access_history()       # before the journal: its logins find their address at once
        self._follow(cmd, self._journal)
        threading.Thread(target=self._ssh_loop, daemon=True).start()
        if self.pve:                                 # 1.328: always followed, even empty, old or not created yet
            self._follow(["tail", "-c", f"+{size + 1}", "-F", PVE_ACCESS_LOG], self._access)
            threading.Thread(target=self._consoles, daemon=True).start()
        return self

    def _read_access_history(self):
        """Reads the access log and the one before the last rotation: the logins of the last hours, the date of the last visit and the state of the log.
        Returns the size already read of the current log."""
        size = 0
        for path in (PVE_ACCESS_LOG + ".1", PVE_ACCESS_LOG):
            current, last, count = path == PVE_ACCESS_LOG, None, 0
            try:
                with open(path, "rb") as f:
                    for raw in f:
                        if not raw.endswith(b"\n"):
                            break                    # line being written: left to tail
                        count += len(raw)
                        last = raw
                        if b"/access/ticket" in raw:
                            self._access(raw.decode("utf-8", "replace").rstrip("\n"))
            except FileNotFoundError:
                self.log_state = "missing" if current else self.log_state
            except OSError:
                self.log_state = "denied" if current else self.log_state
            m = VISIT_RE.match(last.decode("utf-8", "replace")) if last else None
            if m:
                self.last_visit = access_epoch(*m.groups())
            if current:
                size = count
        return size

    def _journal(self, line):
        """A line of the journal. An accepted web login waits for its address (access log); a refused one is given at once."""
        success = web_success(line)
        if success:
            with self.lock:
                self.accepted.append((*success, time.monotonic()))
            self._pair()
            return None
        refusal = web_refusal(line)
        if refusal:
            with self.lock:
                self.refusals = [*self.refusals[-499:], refusal]
                self.tickets.pop(refusal[1], None)
            self._pair()
        if SSH_ACCEPT_RE.search(line) or SSH_CLOSE_RE.search(line):
            return self._ssh(line)
        return parse_journal(line, self.tr, self.own, label=self.label, names=self.names)

    def ssh_line(self, action, user, ip, method, detail=""):
        """(level, text) of an SSH login or logout line: the network of the address, and the name of its device; detail goes last."""
        kind = network(ip, self.own)
        how = self.tr("key") if method == "publickey" else self.tr("password") if method in ("password", "keyboard-interactive/pam") else method
        tail = " - ".join(x for x in (name_of(ip, self.label, self.names), detail) if x)
        return level_of(kind, ip, self.label), columns(action, user, ip, how, network_name(kind, self.tr), tail)

    def _ssh(self, line):
        """1.340: one line per SSH session. A login waits SSH_PAIR_WAIT seconds for its logout (same user, address and port). A session that ends
        within that wait is one line, with its opening, its closing and its duration. A longer one is shown when the wait ends, and its logout follows
        with the duration. Times are those of the journal; the wait is measured on the clock of this program."""
        epoch = journal_epoch(line)
        if epoch is None:
            return None
        accept = SSH_ACCEPT_RE.search(line)
        if accept:
            method, user, ip, port = accept.groups()
            with self.lock:
                self.ssh_open[(user, ip, port)] = {"epoch": epoch, "args": (user, ip, method), "seen": time.monotonic(), "shown": False}
            return None
        close = SSH_CLOSE_RE.search(line)
        user, ip, port = close.groups()
        with self.lock:
            session = self.ssh_open.pop((user, ip, port), None)
        if session is None:                          # a logout whose login is not in the journal: as before
            return parse_journal(line, self.tr, self.own, label=self.label, names=self.names)
        duration = self.tr("from {start} to {end} ({duration})").format(
            start=clock(session["epoch"], epoch), end=clock(epoch, epoch), duration=duration_text(epoch - session["epoch"], self.tr))
        if not session["shown"] and epoch - session["epoch"] <= SSH_PAIR_WAIT:
            level, text = self.ssh_line(self.tr("SSH session"), *session["args"], duration)
            self.put((session["epoch"], level, text))
            return None
        if not session["shown"]:
            self.put((session["epoch"], *self.ssh_line(self.tr("SSH login"), *session["args"])))
        self.put((epoch, "info", columns(self.tr("SSH logout"), user, ip, "", network_name(network(ip, self.own), self.tr),
                                         " - ".join(x for x in (name_of(ip, self.label, self.names), duration) if x))))
        return None

    def _ssh_loop(self):
        while not self.stopping.wait(2.0):
            self._ssh_sweep()

    def _ssh_sweep(self, flush=False):
        """Shows the SSH logins still waiting after SSH_PAIR_WAIT seconds (all of them with flush: end of the program); forgets the sessions
        whose logout was never read."""
        now = time.monotonic()
        with self.lock:
            for key, session in list(self.ssh_open.items()):
                if not session["shown"] and (flush or now - session["seen"] > SSH_PAIR_WAIT):
                    session["shown"] = True
                    self.put((session["epoch"], *self.ssh_line(self.tr("SSH login"), *session["args"])))
                elif session["shown"] and now - session["seen"] > SSH_FORGET:
                    del self.ssh_open[key]

    def _access(self, line):
        """A line of the access log: a ticket request waits for its account (journal)."""
        post = access_post(line)
        if post is None:
            return
        epoch, ip, form, status = post
        with self.lock:
            renewal = form == "json" and status == "200" and 0 <= epoch - self.tickets.get(ip, 0) <= RENEWAL
            if status == "200":
                self.tickets[ip] = epoch
            if epoch >= time.time() - (self.history_hours * 3600 if self.history_hours else PAIR_WAIT):
                self.posts.append((epoch, ip, renewal, status, time.monotonic()))
        self._pair()

    def _pair(self, flush=False):
        """1.328: one event per login to the web interface, from its two traces: the journal has the account and the result, the access log has the address.
        A trace left alone for PAIR_WAIT seconds (or flush) is given as it is."""
        with self.lock:
            now, waiting = time.monotonic(), []
            for post in self.posts:
                epoch, ip, renewal, status, seen = post
                if any(ip == address and abs(epoch - when) <= PAIR_GAP for when, address in self.refusals):
                    continue                         # refused: already given by the journal, with the account
                near = [a for a in self.accepted if abs(a[0] - epoch) <= PAIR_GAP] if status == "200" else []
                if near:
                    match = min(near, key=lambda a: abs(a[0] - epoch))
                    self.accepted.remove(match)
                    self._web_event(epoch, match[1], ip, renewal, status)
                elif flush or now - seen > PAIR_WAIT:
                    self._web_event(epoch, "", ip, renewal, status)
                else:
                    waiting.append(post)
            self.posts, waiting = waiting, []
            for epoch, user, seen in self.accepted:
                if flush or now - seen > PAIR_WAIT:
                    lost = self._log_stopped(epoch)
                    self.put((epoch, "watch" if lost else "ok", columns(self.tr("Web login"), user, "", "", "",
                                                                       self.tr("address unknown: access.log is no longer written") if lost else "")))
                else:
                    waiting.append((epoch, user, seen))
            self.accepted = waiting

    def _web_event(self, epoch, user, ip, renewal, status):
        kind = network(ip, self.own)
        tail = (network_name(kind, self.tr), name_of(ip, self.label, self.names))
        if status != "200":
            self.put((epoch, "watch", columns(self.tr("Web login REFUSED"), user, ip, f"HTTP {status}", *tail)))
        elif renewal:
            self.put((epoch, "info", columns(self.tr("Session renewed"), user, ip, "", *tail)))
        else:
            self.put((epoch, level_of(kind, ip, self.label), columns(self.tr("Web login"), user, ip, "", *tail)))

    @staticmethod
    def _log_stopped(epoch):
        """True when the access log was not written since this login: a real failure of the log, not an interface that nobody opens."""
        dates = []
        for path in (PVE_ACCESS_LOG, PVE_ACCESS_LOG + ".1"):
            try:
                dates.append(os.path.getmtime(path))
            except FileNotFoundError:
                continue
            except OSError:
                return False                         # no right to look: nothing is known
        return not dates or max(dates) < epoch - PAIR_GAP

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

    def drain(self, flush=False):
        """The waiting events, in time order. flush: also the web logins still waiting for their other trace (end of the program)."""
        self._pair(flush)
        self._ssh_sweep(flush)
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

