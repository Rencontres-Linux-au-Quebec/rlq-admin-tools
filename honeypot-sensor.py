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
# honeypot-sensor.py - WHO CONNECTS TO PORTS WHERE NOBODY HAS ANY BUSINESS (SSH, databases, Odoo, remote desktop), and the report.
#   * For a virtual machine used for nothing else, isolated from the other servers. It opens the ports of the services chosen in the configuration,
#     by default those of our servers, writes the address, the port and the first bytes
#     received, and closes. No service is imitated and nothing received is interpreted: the less code a stranger reaches, the better.
#   * One fixed banner is sent on the ports where the server speaks first (SSH, FTP, SMTP...): without it, most robots say nothing.
#   * The service of --install-service runs without root, under an account of its own, with one right only: opening the ports under 1024.
#   * Limits for the connections, the lines per address and the size of a day: nobody can fill the memory or the disk from outside.
#   * It bans nobody. --list gives the addresses to the other servers, where the score of nginx-log-audit.sh and the white list decide.
# Configuration (common rule): /etc/default/honeypot-sensor.conf THEN ~/.honeypot-sensor.conf (the last one wins; keys DAYS, KEEP_DAYS, LANGUAGE, LISTEN,
# LISTEN_SSH and the like (yes, no or port numbers: one key per service, --services shows them), PORTS, THEME, VERBOSE); -c/--config: that file ALONE; the command line takes priority.
#
# Usage:
#   honeypot-sensor.py --install-service    listen from now on, and at each start of the machine (root)
#   honeypot-sensor.py                      report of the last day
#   honeypot-sensor.py --days 7 --list      addresses of the last 7 days, for another program
#   --json, --keep-days, --listen, --ports, --lang, --verbose, --report-err, --version, --changelog
import argparse
import asyncio
import importlib.util
import ipaddress
import json
import os
import re
import shlex
import signal
import socket
import subprocess
import sys
import time

__version__ = "1.1.20270102.142110"

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
SCRIPT_NAME = os.path.splitext(os.path.basename(__file__))[0]
CHANGELOG_FILE = os.path.join(SCRIPT_DIR, "CHANGELOG.md")
STATE_DIR = os.environ.get("HONEYPOT_SENSOR_STATE_DIR", "/var/lib/honeypot-sensor")          # the variables: tests only
SYSTEMD_DIR = os.environ.get("HONEYPOT_SENSOR_SYSTEMD_DIR", "/etc/systemd/system")
UNIT = "honeypot-sensor.service"
# KEY (LISTEN_KEY in the configuration): name shown, usual ports, open by default. The open ones are those of our servers; the others are examples.
SERVICES = {
    # --- used on our servers
    "FTP": ("FTP", "21", True), "HTTP": ("HTTP", "80", True), "HTTPS": ("HTTPS", "443", True), "IMAPS": ("IMAPS (YunoHost)", "993", True),
    "MYSQL": ("MySQL, MariaDB", "3306", True), "ODOO": ("Odoo", "8069,8072", True), "POSTGRESQL": ("PostgreSQL", "5432", True),
    "PROXMOX": ("Proxmox VE", "8006", True), "REDIS": ("Redis (BBB, Odoo)", "6379", True), "SMTP": ("SMTP (YunoHost)", "25,587", True), "SSH": ("SSH", "22", True),
    "TURN": ("STUN, TURN (BBB)", "3478", True), "XMPP": ("XMPP (YunoHost)", "5222,5269", True),
    # --- Linux and Unix
    "CUPS": ("CUPS", "631", False), "DOCKER": ("Docker", "2375", False), "GIT": ("Git", "9418", False), "KUBERNETES": ("Kubernetes", "6443", False),
    "LDAP": ("LDAP", "389,636", False), "NFS": ("NFS", "2049", False), "RPCBIND": ("rpcbind", "111", False), "RSYNC": ("rsync", "873", False),
    "SSH_ALT": ("SSH (other port)", "2222", False), "TELNET": ("Telnet", "23", False), "VNC": ("VNC", "5900", False), "WEBMIN": ("Webmin", "10000", False),
    "X11": ("X11", "6000", False),
    # --- Windows
    "KERBEROS": ("Kerberos", "88", False), "MSRPC": ("MSRPC", "135", False), "MSSQL": ("SQL Server", "1433", False), "NETBIOS": ("NetBIOS", "139", False),
    "RDP": ("RDP", "3389", False), "SMB": ("SMB", "445", False), "WINRM": ("WinRM", "5985,5986", False),
    # --- databases
    "CASSANDRA": ("Cassandra", "9042", False), "COUCHDB": ("CouchDB", "5984", False), "DB2": ("IBM Db2", "50000", False),
    "ELASTICSEARCH": ("Elasticsearch", "9200", False), "FIREBIRD": ("Firebird", "3050", False), "INFLUXDB": ("InfluxDB", "8086", False),
    "MEMCACHED": ("Memcached", "11211", False), "MONGODB": ("MongoDB", "27017", False), "ORACLE": ("Oracle", "1521", False),
    # --- mail, web, network, objects
    "ADB": ("Android ADB", "5555", False), "CPANEL": ("cPanel", "2083,2087", False), "GRAFANA": ("Grafana", "3000", False),
    "HTTP_ALT": ("HTTP (other ports)", "8000,8080,8888", False), "HTTPS_ALT": ("HTTPS (other port)", "8443", False), "IMAP": ("IMAP", "143", False),
    "MIKROTIK": ("MikroTik", "8291", False), "MODBUS": ("Modbus", "502", False), "MQTT": ("MQTT", "1883", False), "POP3": ("POP3", "110", False),
    "PPTP": ("PPTP", "1723", False), "RABBITMQ": ("RabbitMQ", "5672", False), "SIP": ("SIP", "5060", False),
}
# The server speaks first: without a banner, most robots say nothing. On the ports of the other services, the client does.
BANNERS = {"FTP": b"220 FTP server ready.\r\n", "IMAP": b"* OK IMAP4 ready\r\n", "POP3": b"+OK POP3 ready\r\n", "SMTP": b"220 mail.localdomain ESMTP\r\n",
           "SSH": b"SSH-2.0-OpenSSH_10.0p2 Debian-7\r\n", "SSH_ALT": b"SSH-2.0-OpenSSH_10.0p2 Debian-7\r\n", "TELNET": b"login: ", "VNC": b"RFB 003.008\n"}
MAX_PORTS = 128
READ_BYTES = 1024
KEPT_BYTES = 200           # of what was received
READ_SECONDS = 10
MAX_CONNECTIONS = 500      # at the same time; beyond, closed at once, and written
MAX_PER_ADDRESS = 10
LINES_PER_HOUR = 60        # per address; then one total per hour and per port
MAX_ADDRESSES = 50000      # kept in memory
MAX_DAY_BYTES = 200 * 1000 * 1000
MAX_LISTED = 50
VERBOSE = False


def _start():
    try:
        spec = importlib.util.spec_from_file_location("_i18n", os.path.join(SCRIPT_DIR, "apps", "_i18n.py"))
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module.demarrer(SCRIPT_DIR, SCRIPT_NAME, "HONEYPOT_SENSOR_LANG", ())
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
        return COLOR_MODULE.enabled("honeypot-sensor", stream)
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


TR = I18N.tr if I18N else (lambda text: text)
SCHEMA_CONFIG = {"DAYS": ("days", int), "KEEP_DAYS": ("keep_days", int), "LISTEN": ("listen", str), "PORTS": ("ports", str), "VERBOSE": ("verbose", bool)}
COLOR = colors_wanted()


def color(code, text):
    return f"\x1b[{code}m{text}\x1b[0m" if COLOR else str(text)


def clean(text, width=60):
    """One line without control characters."""
    return re.sub(r"[\x00-\x1f\x7f-\x9f]+", " ", str(text)).strip()[:width]


def out(text=""):
    sys.stdout.write(text + "\n")


# ---------------------------------------------------------------------------------------------------------------- settings
def parse_ports(text):
    """Sorted port numbers of "22,3306,5432"; ValueError for anything else."""
    ports = sorted({int(p) for p in re.split(r"[\s,]+", str(text).strip()) if p})
    if not ports or ports[0] < 1 or ports[-1] > 65535 or len(ports) > MAX_PORTS:
        raise ValueError(text)
    return ports


def parse_listen(text):
    """Addresses of "203.0.113.5,2001:db8::5"; ValueError for a name or anything else."""
    found = [str(ipaddress.ip_address(a)) for a in re.split(r"[\s,]+", str(text).strip()) if a]
    if not found:
        raise ValueError(text)
    return list(dict.fromkeys(found))


def choose_services(config):
    """({KEY: [ports]} of the services to open, [problems]). LISTEN_KEY: yes (usual ports), no, or other port numbers; LISTEN_OTHER: ports without a name."""
    chosen, problems = {}, []
    for key, (_name, usual, default) in SERVICES.items():
        value = str(config.get("LISTEN_" + key, "")).strip().lower()
        answer = {"": default, "yes": True, "true": True, "on": True, "1": True, "oui": True, "no": False, "false": False, "off": False, "0": False, "non": False}.get(value)
        try:
            ports = parse_ports(value) if answer is None else parse_ports(usual) if answer else []
        except ValueError:
            problems.append(f"LISTEN_{key}={value}")
            ports = parse_ports(usual) if default else []
        if ports:
            chosen[key] = ports
    other = str(config.get("LISTEN_OTHER", "")).strip()
    if other:
        try:
            chosen["OTHER"] = parse_ports(other)
        except ValueError:
            problems.append(f"LISTEN_OTHER={other}")
    known = {"LISTEN_" + k for k in SERVICES} | {"LISTEN_OTHER"}
    problems += [f"{k}={v}" for k, v in config.items() if k.startswith("LISTEN_") and k not in known]
    return chosen, problems


def port_keys(chosen):
    """{port: KEY}: the services of the configuration, then the usual ports of the others."""
    res = {port: key for key, ports in chosen.items() for port in ports if key != "OTHER"}
    for key, (_name, usual, _default) in SERVICES.items():
        for port in parse_ports(usual):
            res.setdefault(port, key)
    return res


def show_services(chosen, listened):
    """--services: every known service, its ports, and whether it is open."""
    for key, (name, usual, _default) in SERVICES.items():
        ports = chosen.get(key) or parse_ports(usual)
        opened = bool(set(ports) & set(listened))
        text = f"  {TR('open') if opened else '-':<8}  LISTEN_{key:<14}  {name:<20}  {', '.join(str(p) for p in ports)}"
        out(color("32", text) if opened else text)
    out("  " + TR("Ports opened: {ports}").format(ports=", ".join(str(p) for p in listened)))


# ---------------------------------------------------------------------------------------------------------------- the history
def iso(t):
    return time.strftime("%Y-%m-%dT%H:%M:%S%z", time.localtime(t))


def printable(data):
    r"""The first bytes received, in plain ASCII: a control character becomes \xNN, so nothing sent by a stranger can act on a terminal or cut a line."""
    return "".join(chr(b) if 32 <= b < 127 and b != 92 else f"\\x{b:02x}" for b in data[:KEPT_BYTES])


def day_files():
    try:
        return sorted(n for n in os.listdir(STATE_DIR) if re.fullmatch(r"hits-\d{4}-\d\d-\d\d\.jsonl", n))
    except FileNotFoundError:
        return []


def purge(keep_days, now):
    oldest = time.strftime("hits-%Y-%m-%d.jsonl", time.localtime(now - keep_days * 86400))
    for name in day_files():
        if name < oldest:
            try:
                os.unlink(os.path.join(STATE_DIR, name))
            except OSError:
                pass


class History:
    """One JSON line per connection, in the file of the day and on the standard output (journal of systemd, hence rsyslog). An address that insists has
    its first lines only, then a total per hour and per port; the file of a day has a maximum size: nobody can fill the disk from outside."""
    def __init__(self, keep_days):
        self.keep_days, self.hour, self.day, self.seen, self.repeats, self.full = keep_days, None, None, {}, {}, False

    def write(self, record, now):
        line = json.dumps(record, ensure_ascii=True)
        path = os.path.join(STATE_DIR, time.strftime("hits-%Y-%m-%d.jsonl", time.localtime(now)))
        try:
            if os.path.exists(path) and os.path.getsize(path) > MAX_DAY_BYTES:
                if not self.full:
                    eprint(TR("WARNING: {path} reached its maximum size, nothing more is written today").format(path=path))
                self.full = True
                return
            self.full = False
            with open(path, "a", encoding="ascii") as f:
                f.write(line + "\n")
        except OSError as problem:
            eprint(TR("ERROR: history not written: {problem}").format(problem=problem))
        out(line)
        sys.stdout.flush()

    def turn(self, now):
        """Each hour: the totals of the addresses that insisted. Each day: the old files."""
        hour = int(now // 3600)
        if hour != self.hour or len(self.seen) > MAX_ADDRESSES:
            self.flush()
            self.hour = hour
        day = time.localtime(now).tm_yday
        if day != self.day:
            self.day = day
            purge(self.keep_days, now)

    def flush(self):
        for (ip, port), (n, last) in self.repeats.items():
            self.write({"time": iso(last), "ip": ip, "port": port, "hits": n}, last)
        self.seen, self.repeats = {}, {}

    def hit(self, ip, port, data, now):
        self.turn(now)
        self.seen[ip] = self.seen.get(ip, 0) + 1
        if self.seen[ip] > LINES_PER_HOUR:
            self.repeats[(ip, port)] = (self.repeats.get((ip, port), (0, 0))[0] + 1, now)
            return
        record = {"time": iso(now), "ip": ip, "port": port, "hits": 1}
        if data:
            record["data"] = printable(data)
        self.write(record, now)


# ---------------------------------------------------------------------------------------------------------------- the sensor
class Sensor:
    """Accepts, sends one fixed banner on the ports where the server speaks first, reads a few bytes, writes, closes. Nothing received is ever
    interpreted or answered. A connection is written only once established (TCP handshake complete): its source address cannot be forged."""
    def __init__(self, history, banners):
        self.history, self.banners, self.active = history, banners, {}

    async def handle(self, reader, writer):
        now, peer, local = time.time(), writer.get_extra_info("peername"), writer.get_extra_info("sockname")
        if not peer or not local:                                 # gone before it was read
            writer.transport.abort()
            return
        address = ipaddress.ip_address(peer[0].split("%")[0])
        ip, port, data = str(getattr(address, "ipv4_mapped", None) or address), local[1], b""
        self.active[ip] = self.active.get(ip, 0) + 1
        try:
            if self.active[ip] <= MAX_PER_ADDRESS and sum(self.active.values()) <= MAX_CONNECTIONS:
                if port in self.banners:
                    writer.write(self.banners[port])
                data = await asyncio.wait_for(reader.read(READ_BYTES), READ_SECONDS)
        except (OSError, asyncio.TimeoutError):
            pass
        finally:
            self.active[ip] -= 1
            if not self.active[ip]:
                del self.active[ip]
            writer.transport.abort()
            self.history.hit(ip, port, data, now)


async def serve(listen, ports, history, banners):
    """Opens every port it can, then waits for SIGTERM. A port already taken is said, and the others work."""
    sensor, servers, opened, stop = Sensor(history, banners), [], [], asyncio.Event()
    for address in listen:
        for port in ports:
            try:
                servers.append(await asyncio.start_server(sensor.handle, address, port, limit=READ_BYTES))
                opened.append(port)
            except OSError as problem:
                eprint(TR("WARNING: port {port} of {address} not opened: {problem}").format(port=port, address=address, problem=problem.strerror or problem))
    if not servers:
        eprint(TR("ERROR: no port could be opened"))
        return 1
    loop = asyncio.get_running_loop()
    for number in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(number, stop.set)
    eprint(TR("Listening on {addresses}, ports {ports}").format(addresses=", ".join(listen), ports=", ".join(str(p) for p in sorted(set(opened)))))
    while not stop.is_set():
        try:
            await asyncio.wait_for(stop.wait(), 60)
        except asyncio.TimeoutError:
            history.turn(time.time())
    for server in servers:
        server.close()
    tasks = [t for t in asyncio.all_tasks() if t is not asyncio.current_task()]
    for task in tasks:                                            # the open connections are written too
        task.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)
    history.flush()
    return 0


def record(args):
    if os.geteuid() == 0 and "HONEYPOT_SENSOR_STATE_DIR" not in os.environ:
        eprint(TR("ERROR: the sensor never runs as root: use --install-service, its service has its own account"))
        return 2
    if not os.access(STATE_DIR, os.W_OK):
        eprint(TR("ERROR: folder not writable: {path}").format(path=STATE_DIR))
        return 2
    return asyncio.run(serve(args.listen, args.ports, History(args.keep_days), {p: BANNERS[k] for p, k in args.names.items() if k in BANNERS}))


# ---------------------------------------------------------------------------------------------------------------- the report
def white_list():
    """Function ADDRESS -> reason when it must never be taken for an attacker: address that is not public (Tailscale and the local network included),
    or white list common to the programs (apps/_listes.py)."""
    common = None
    try:
        common = load_module("_listes").charger()
    except Exception:                                             # noqa: BLE001 - module missing or list unreadable: said in the report
        eprint(TR("WARNING: common white list not read: the list can contain your own addresses"))

    def reason(ip):
        if not ipaddress.ip_address(ip).is_global:
            return TR("not public")
        return TR("white list") if common is not None and common.blanche_de(ip) else ""
    return reason


def gather(days, now):
    since, rows, ports, last_error = now - days * 86400, {}, {}, 0
    first = time.strftime("hits-%Y-%m-%d.jsonl", time.localtime(since))
    for name in day_files():
        if name < first:
            continue
        with open(os.path.join(STATE_DIR, name), encoding="ascii", errors="replace") as f:
            for line in f:
                try:
                    r = json.loads(line)
                    ip, port, hits = str(ipaddress.ip_address(r["ip"])), int(r["port"]), int(r["hits"])
                    at = time.mktime(time.strptime(r["time"][:19], "%Y-%m-%dT%H:%M:%S"))
                except (ValueError, KeyError, TypeError, OverflowError):
                    last_error += 1                               # line cut by a power failure
                    continue
                if at < since:
                    continue
                row = rows.setdefault(ip, {"ip": ip, "hits": 0, "ports": set(), "first": at, "last": at, "data": ""})
                row["hits"] += hits
                row["ports"].add(port)
                row["first"], row["last"] = min(row["first"], at), max(row["last"], at)
                row["data"] = row["data"] or clean(r.get("data", ""), KEPT_BYTES * 4)
                p = ports.setdefault(port, {"port": port, "hits": 0, "addresses": set()})
                p["hits"] += hits
                p["addresses"].add(ip)
    reason = white_list()
    addresses = [dict(r, ports=sorted(r["ports"]), first=iso(r["first"]), last=iso(r["last"]), excluded=reason(r["ip"])) for r in rows.values()]
    addresses.sort(key=lambda r: (-len(r["ports"]), -r["hits"], r["ip"]))
    return {"host": socket.gethostname().split(".")[0], "since": iso(since), "until": iso(now), "running": service_active(), "hits": sum(r["hits"] for r in addresses),
            "ports": sorted((dict(p, addresses=len(p["addresses"])) for p in ports.values()), key=lambda p: (-p["hits"], p["port"])), "addresses": addresses,
            "unreadable_lines": last_error}


def service_active():
    try:
        return subprocess.run(["systemctl", "is-active", "--quiet", UNIT], capture_output=True, timeout=20).returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        return False


def report(data, names):
    out(color("1", TR("HONEYPOT SENSOR on {host}, from {a} to {b}").format(host=data["host"], a=data["since"][:16].replace("T", " "), b=data["until"][:16].replace("T", " "))))
    if not data["running"]:
        out(color("33", "[ATTN] " + TR("the sensor is stopped: systemctl status {unit}, or sudo honeypot-sensor.py --install-service").format(unit=UNIT)))
    attackers = [r for r in data["addresses"] if not r["excluded"]]
    out(TR("{hits} connections, {n} addresses, {m} of them on several ports").format(hits=data["hits"], n=len(data["addresses"]), m=sum(len(r["ports"]) > 1 for r in attackers)))
    if not data["addresses"]:
        return
    out("\n" + color("1", TR("Per port")))
    for p in data["ports"]:
        out(f"  {p['port']:>5}  {SERVICES[names[p['port']]][0] if p['port'] in names else '-':<20}  " + TR("{hits} connections, {n} addresses").format(hits=p["hits"], n=p["addresses"]))
    out("\n" + color("1", TR("Addresses, those seen on the most ports first")))
    width = max(len(r["ip"]) for r in data["addresses"][:MAX_LISTED])
    for r in data["addresses"][:MAX_LISTED]:
        text = f"{r['ip']:<{width}}  {r['hits']:>7}  {r['first'][:16].replace('T', ' ')}  {r['last'][:16].replace('T', ' ')}  {','.join(str(p) for p in r['ports'])}"
        if r["excluded"]:
            out("  " + color("2", text + f"  [{r['excluded']}]"))
            continue
        out("  " + (color("1;31", text) if len(r["ports"]) > 1 else text) + (f"  {clean(r['data'], 60)}" if r["data"] else ""))
    if len(data["addresses"]) > MAX_LISTED:
        out("  " + TR("... and {n} more (--json or --list: every address)").format(n=len(data["addresses"]) - MAX_LISTED))
    out(TR("Nothing is banned here: a ban goes through the score of nginx-log-audit.sh on each server."))


def print_list(data):
    """For another program: one address per line, without the addresses of the white list."""
    out("# honeypot-sensor.py " + __version__ + " " + data["host"] + " " + data["since"] + " " + data["until"])
    out("# address\thits\tports\tfirst\tlast")
    for r in data["addresses"]:
        if not r["excluded"]:
            out("\t".join((r["ip"], str(r["hits"]), ",".join(str(p) for p in r["ports"]), r["first"], r["last"])))


# ---------------------------------------------------------------------------------------------------------------- the service
def unit_text(options=()):
    """An account that exists only while the service runs, one right (ports under 1024), no writing outside /var/lib/honeypot-sensor."""
    command = " ".join([sys.executable, os.path.realpath(__file__), "--record", *options])
    return f"""[Unit]
Description=Honeypot sensor: writes who connects to ports where nobody has any business (honeypot-sensor.py)
Wants=network-online.target
After=network-online.target

[Service]
ExecStart={command}
Restart=always
RestartSec=30
DynamicUser=yes
StateDirectory=honeypot-sensor
StateDirectoryMode=0750
UMask=0027
SyslogIdentifier=honeypot-sensor
AmbientCapabilities=CAP_NET_BIND_SERVICE
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
ProtectClock=yes
ProtectControlGroups=yes
ProtectHostname=yes
ProtectKernelLogs=yes
ProtectKernelModules=yes
ProtectKernelTunables=yes
ProtectProc=invisible
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictNamespaces=yes
RestrictRealtime=yes
RestrictSUIDSGID=yes
LockPersonality=yes
MemoryDenyWriteExecute=yes
SystemCallArchitectures=native
SystemCallFilter=@system-service
SystemCallErrorNumber=EPERM
MemoryMax=256M
TasksMax=32
LimitNOFILE=2048

[Install]
WantedBy=multi-user.target
"""


def readable_by_all(path):
    """True when an account without any right can read the program: every folder open, the file readable, and not in a home (hidden from the service)."""
    path = os.path.realpath(path)
    if path.startswith(("/home/", "/root/", "/run/user/")) or not os.stat(path).st_mode & 0o004:
        return False
    while path != "/":
        path = os.path.dirname(path)
        if not os.stat(path).st_mode & 0o001:
            return False
    return True


def taken_ports(listen, ports):
    """[(address, port, reason)] that cannot be opened now."""
    res = []
    for address in listen:
        for port in ports:
            with socket.socket(socket.AF_INET6 if ":" in address else socket.AF_INET, socket.SOCK_STREAM) as s:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
                if ":" in address:
                    s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
                try:
                    s.bind((address, port))
                    s.listen(1)                                   # two sockets with SO_REUSEADDR can share a bind, never a listen
                except OSError as problem:
                    res.append((address, port, problem.strerror or str(problem)))
    return res


def service(remove, args):
    testing = "HONEYPOT_SENSOR_SYSTEMD_DIR" in os.environ
    if os.geteuid() != 0 and not testing:
        eprint(TR("ERROR: --install-service and --uninstall-service need root."))
        return 2

    def systemctl(*arguments):
        if VERBOSE:
            eprint("+ systemctl " + " ".join(arguments))
        try:
            r = subprocess.run(["systemctl", *arguments], capture_output=True, text=True, timeout=60)
        except (OSError, subprocess.TimeoutExpired) as problem:
            eprint(f"  systemctl {' '.join(arguments)}: {problem}")
            return False
        if r.returncode:
            eprint(f"  systemctl {' '.join(arguments)}: {(r.stderr or r.stdout).strip()}")
        return r.returncode == 0
    path = os.path.join(SYSTEMD_DIR, UNIT)
    if remove:
        if os.path.exists(path):
            systemctl("disable", "--now", UNIT)
            os.unlink(path)
            systemctl("daemon-reload")
        print(TR("Service removed: {unit}. The history stays in {folder}").format(unit=UNIT, folder=STATE_DIR))
        return 0
    if not testing and not readable_by_all(__file__):
        eprint(TR("ERROR: the account of the service cannot read {path}: install the suite in /opt/rlq-admin-tools").format(path=os.path.realpath(__file__)))
        return 2
    if os.path.exists(path):
        systemctl("stop", UNIT)                                   # its own ports are free for the check below
    taken = taken_ports(args.listen, args.ports)
    for address, port, problem in taken:
        eprint(color("33", "[ATTN] ") + TR("port {port} of {address} cannot be opened: {problem}").format(port=port, address=address, problem=problem))
    if any(port == 22 for _a, port, _p in taken):
        eprint(TR("Port 22: the real sshd must listen on the administration address only (ListenAddress), and LISTEN must be the public address of this machine."))
    if len(taken) == len(args.listen) * len(args.ports):
        eprint(TR("ERROR: no port could be opened"))
        return 1
    options = []
    if args.config:
        options += ["-c", os.path.abspath(args.config)]
    for name in ("--listen", "--ports"):                          # given on the command line: kept in the service; otherwise the configuration file decides
        if any(a == name or a.startswith(name + "=") for a in sys.argv[1:]):
            options += [name, ",".join(str(x) for x in getattr(args, name[2:]))]
    with open(path, "w", encoding="utf-8") as f:
        f.write(unit_text(shlex.quote(o) for o in options))
    os.chmod(path, 0o644)
    if not (systemctl("daemon-reload") and systemctl("enable", UNIT) and systemctl("restart", UNIT)):
        eprint(TR("ERROR: service written but not started: systemctl status {unit}").format(unit=UNIT))
        return 1
    print(TR("Service installed and started: {unit}. Report: honeypot-sensor.py").format(unit=UNIT))
    return 0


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
        text = changelog_section(CHANGELOG_FILE, "honeypot-sensor.py")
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
    ([], 'Report of the last day', 'Report of the last day', False),
    (['--days', '7'], 'Report of the last 7 days', 'Report of the last 7 days', False),
    (['--services'], 'Services and ports', 'Services and ports', False),
    (['--list'], 'List of the addresses, for another program', 'List of the addresses, for another program', False),
    (['--install-service'], 'Listen from now on (service)', 'Listen from now on (service)', True),
]


def main():
    global VERBOSE
    parser = (I18N.parser if I18N else LocalizedArgumentParser)(
        description="Writes who connects to ports where nobody has any business (SSH, databases, Odoo, remote desktop) on a virtual machine used for nothing else, "
                    "and gives the report and the list of these addresses. It bans nobody.")
    parser.add_argument("--changelog", action="store_true", help="Show the change log")
    parser.add_argument("--color", choices=("auto", "always", "never"), default=None, metavar="WHEN",
                        help="Colors: auto = on a terminal only (default); always = in a pipe or a file as well (--color always | less -R); never = none (COLOR in the configuration file or in app-default.conf)")
    parser.add_argument("-c", "--config", metavar="FILE",
                        help="Configuration file to read ALONE (otherwise: /etc/default/honeypot-sensor.conf, then the personal file .honeypot-sensor.conf; "
                             "keys COLOR, DAYS, KEEP_DAYS, LANGUAGE, LISTEN, LISTEN_..., PORTS, THEME, VERBOSE)")
    parser.add_argument("--days", type=int, default=1, metavar="N", help="Period of the report in days, 1 to 366 (default: 1); key DAYS")
    parser.add_argument("--install-service", action="store_true", help="Install and start the service that listens (--record), at each start of the machine too (root)")
    parser.add_argument("--json", action="store_true", help="Print the report as JSON with every address (for another program), then exit")
    parser.add_argument("--keep-days", type=int, default=90, metavar="N", help="Days of history kept by --record (1 to 3660, default: 90); key KEEP_DAYS")
    parser.add_argument("--lang", choices=I18N.disponibles if I18N else ["en"], metavar="LANG", help="Display language: en or fr (default: from LC_ALL / LC_MESSAGES / LANG)")
    parser.add_argument("--list", action="store_true", help="Print one address per line (address, hits, ports, first and last time), without those of the white list, then exit")
    parser.add_argument("--listen", type=parse_listen, default="0.0.0.0", metavar="ADDRESSES",
                        help="Addresses to listen on, separated by commas (default: 0.0.0.0, every IPv4 address; better: the public address of the machine); key LISTEN")
    parser.add_argument("--ports", type=parse_ports, default=None, metavar="PORTS",
                        help="Open these ports ONLY, separated by commas, instead of the services chosen by the LISTEN_... keys; key PORTS")
    parser.add_argument("--record", action="store_true", help="Listen and write the connections until it is stopped (what the service runs; never as root)")
    parser.add_argument("--report-err", action="store_true", help="Print at the end an error report to copy and paste (program, version, server, failures, warnings)")
    parser.add_argument("--services", action="store_true", help="Show every known service, its key, its ports, and whether it is open, then exit")
    parser.add_argument("--uninstall-service", action="store_true", help="Stop and remove the service; the history is kept (root)")
    parser.add_argument("-v", "--verbose", action="store_true", help="Show each command run")
    parser.add_argument("--version", action="version", version=f"honeypot-sensor.py version {__version__}")
    if "--version" not in sys.argv[1:] and not {"--json", "--list"} & set(sys.argv[1:]):
        print(f"honeypot-sensor.py v{__version__}")
    defaults, problems = I18N.defauts(parser, SCHEMA_CONFIG) if I18N else ({}, [])
    parser.add_argument("--config-merge", action="store_true",
                        help="Rewrite the configuration file from the NEW default configuration (example of the current language), keeping the values set in the file "
                             "read until now; the old file is copied first to FILE.bak-YYYYMMDD-HHMMSS (with -c: that file only). Then exit")
    parser.add_argument("--theme", type=int, choices=(0, 1, 2, 3, 4), default=None, metavar="N",
                        help="Color theme: 0 = the colors of the terminal (default); 1 = dark background; 2 = light background; 3 = dark background, high contrast; 4 = light background, high contrast (THEME in the configuration file or in app-default.conf)")
    parser.add_argument("--menu", action="store_true", help="interactive menu of the common operations (dialog if installed; terminal required)")
    args = parser.parse_args()
    apply_common_options(args, "honeypot-sensor")            # common options --theme and -v/--verbose
    if args.menu:                                                            # common option --menu (apps/_menu.py)
        import importlib.util as _ilu
        _spec = _ilu.spec_from_file_location("_menu", os.path.join(SCRIPT_DIR, "apps", "_menu.py"))
        _menu = _ilu.module_from_spec(_spec)
        _spec.loader.exec_module(_menu)
        _menu.menu(os.path.abspath(__file__), sys.argv[1:], MENU_ENTRIES,
                   traduire=I18N.tr if I18N else None, langue=I18N.langue if I18N else "en",
                   configuration=_menu.configuration_de(SCRIPT_DIR, "honeypot-sensor", sys.argv[1:]),
                   nom=f"honeypot-sensor.py v{__version__}")
    if args.config and not os.path.isfile(args.config):
        parser.error(f"configuration file not found: {args.config}")
    chosen, wrong = choose_services(I18N.config if I18N else {})
    problems = list(problems) + wrong
    args.names = port_keys(chosen)
    if args.ports is None:
        args.ports = sorted({p for ports in chosen.values() for p in ports})
    if I18N:
        if not (args.json or args.list):
            I18N.afficher_configuration(defaults, problems)
    if args.config_merge:                     # --config-merge (apps/_config.py fusionner, same rule for every program)
        sys.path.insert(0, os.path.join(SCRIPT_DIR, "apps"))
        import _config
        langue = getattr(I18N, "langue", None) or "fr"
        sys.exit(_config.fusionner_cli(SCRIPT_NAME, args.config, langue))
    if args.changelog:
        return show_changelog()
    VERBOSE = args.verbose
    for name, value, low, high in (("--days", args.days, 1, 366), ("--keep-days", args.keep_days, 1, 3660)):
        if not low <= value <= high:
            eprint(TR("ERROR: {name} is between {low} and {high}").format(name=name, low=low, high=high))
            return 2
    if args.services:
        show_services(chosen, args.ports)
        return 0
    if args.install_service and not args.ports:
        eprint(TR("ERROR: every service is off in the configuration, there is nothing to open"))
        return 2
    if args.install_service or args.uninstall_service:
        return service(args.uninstall_service, args)
    if args.record:
        return record(args)
    try:
        data = gather(args.days, time.time())
    except PermissionError as problem:
        eprint(TR("ERROR: history unreadable, root is needed: {path}").format(path=problem.filename))
        return 2
    if args.json:
        out(json.dumps(dict(data, version=__version__), indent=1, ensure_ascii=False))
    elif args.list:
        print_list(data)
    else:
        report(data, args.names)
    return 0 if data["running"] or args.list else 1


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
