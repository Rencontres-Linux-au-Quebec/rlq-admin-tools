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
# _log_summary.py - component of collect-all-advise.sh (--html-odoo, --html-report): reads the archives of one collection (raw logs of
# the host, of the LXC containers and of the virtual machines, SQL evidence) and writes ONE self-contained HTML page: were there attacks,
# did one succeed, is there enough data to tell, and what to collect next time.
#   * The archives are read in one pass: no log is unpacked on the disk (only the two SQLite caches of nginx-log-audit.sh, in a private
#     temporary folder removed at the end). Their content comes from the guests: it is data, always escaped, never executed.
#   * The attack families are those of attack-daily-report.py, the password and the encryption those of pve-security-audit.py --html-odoo: both
#     programs are loaded from the same suite, nothing is copied.
#   * With --odoo-lxc N the page is encrypted (AES-256-GCM, PBKDF2-SHA256) with the password of pve-security-audit.py --html-odoo-password
#     (same file) and copied into the container of Odoo, where the module rlq_update_report shows it: menu RLQ > Log summary.
# Exit codes: 0 page written, 1 page not written, 2 usage error.

import argparse
import base64
import collections
import datetime as dt
import gzip
import hashlib
import html
import importlib.util
import io
import ipaddress
import json
import lzma
import os
import re
import secrets
import shutil
import socket
import sqlite3
import subprocess
import sys
import tarfile
import tempfile
import urllib.parse

SUITE = os.path.dirname(os.path.dirname(os.path.realpath(__file__)))
PROGRAM = "collect-all-advise"
HTML_DIR = "/var/lib/collect-all-advise-report"
HEAVY_REQUESTS = 3000          # requests of ONE address in ONE day: a scraper, or a browser that loops
LOGIN_TRIES = 10               # login forms sent by one address in one day: password guessing
RETENTION_DAYS = 180           # six months of logs wanted by the administrator
MAX_SQLITE = 300 * 1024 * 1024
FALLBACK_SPREAD = 64          # bytes: answers to at least FALLBACK_PATHS different paths this close in size are one fallback page
FALLBACK_PATHS = 3
ENGLISH = False
TEAM = {}                     # network of the white list (nginx-tools-white-list.conf of the archives) -> comment


class SummaryError(Exception):
    """Message for the administrator: the page was not written."""


def t(french, english):
    return english if ENGLISH else french


def load_program(name):
    """Another program of the suite, as a module."""
    spec = importlib.util.spec_from_file_location(re.sub(r"\W", "_", name), os.path.join(SUITE, name))
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


ATTACK = load_program("attack-daily-report.py")               # attack families and formats of the logs
PVE = load_program("pve-security-audit.py")                   # password, encryption and unlocking script of the pages

# IP - user [time] "request" status ... (combined), and the shorter format of the catch-all (no user). The request may be empty or binary.
LINE_RE = re.compile(r'^(?P<ip>[0-9A-Fa-f:.]+) -(?: \S+)? \[(?P<ts>[^\]]+)\] "(?P<request>(?:[^"\\]|\\.)*)" (?P<status>\d{3})(?: (?P<size>\d+|-))?(?: |$)')
ADMIN_RE = re.compile(r"^(?:/[a-z]{2}(?:_[A-Za-z]{2})?)?/(?:xmlrpc|jsonrpc|web/database)(?:/|\?|$)")
LOGIN_RE = re.compile(r"^(?:/[a-z]{2}(?:_[A-Za-z]{2})?)?/(?:web/login|yunohost/(?:portalapi|api)/login)(?:/|\?|$)")
SSH_ACCEPT_RE = re.compile(r"sshd(?:-session)?\[\d+\]: Accepted (\S+) for (\S+) from (\S+)")
SSH_FAIL_RE = re.compile(r"sshd(?:-session)?\[\d+\]: (?:Failed (?:password|publickey)|Invalid user).* from (\S+)")
ISO_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})[T ](\d{2}:\d{2}:\d{2})")
SYSLOG_RE = re.compile(r"^([A-Z][a-z]{2}) +(\d{1,2}) (\d{2}:\d{2}:\d{2}) ")
# Other attacks in a URL: script, path traversal, template or command injection, Log4Shell, metadata of a cloud server.
PAYLOAD_RE = re.compile(r"<(?:script|svg|img|iframe)\b|\bon(?:error|load)\s*=|javascript:|\.\./|\.\.\\|/etc/passwd|\$\{jndi|\{\{.*\}\}|php://|169\.254\."
                        r"|[;|`]\s*(?:cat|wget|curl|id|whoami|nslookup|ping)\b", re.I)
# Addresses that browsers and search engines ask for on their own: refused by nginx, but no sign of an attack.
ORDINARY_RE = re.compile(r"/\.well-known/|/sitemap|/robots\.txt|/favicon", re.I)
PG_USER_RE = re.compile(r"\] (\S+?)@")
ROTATION_RE = re.compile(r"(?:\.\d+)?(?:\.(?:gz|xz))?$")
LEFTOVER_RE = re.compile(r"/\.fail2ban_(?:file|part)")

# Sources of evidence: key, path (inside a machine), roles that should have it, essential or not, French and English name, what it proves.
SOURCES = [
    ("access", re.compile(r"var/log/nginx/.*access.*\.log"), ("odoo", "yuno", "bbb"), True, "Accès nginx", "nginx access",
     "qui a demandé quoi, et la réponse", "who asked for what, and the answer"),
    ("blocked", re.compile(r"var/log/nginx/blocked-probes"), ("odoo", "yuno"), False, "Sondes refusées par nginx", "Probes refused by nginx",
     "attaques arrêtées avant l'application", "attacks stopped before the application"),
    ("app", re.compile(r"var/log/odoo/|snapshot/journal-app\.txt|var/log/bigbluebutton/"), ("odoo", "bbb"), True, "Journal complet de l'application",
     "Complete application log", "connexions, erreurs et actions dans Odoo ou BigBlueButton", "logins, errors and actions in Odoo or BigBlueButton"),
    ("postgres", re.compile(r"var/log/postgresql/"), ("odoo",), True, "PostgreSQL", "PostgreSQL", "requêtes SQL en erreur, connexions refusées",
     "SQL queries in error, refused connections"),
    ("fail2ban", re.compile(r"(?:var/)?log/fail2ban\.log"), ("odoo", "yuno", "bbb", "host"), True, "fail2ban", "fail2ban",
     "adresses bannies, et quand", "banned addresses, and when"),
    ("bans", re.compile(r"nginx-log-audit/bans\.tsv"), ("odoo", "yuno", "bbb"), True, "Historique des bannissements", "Ban history",
     "raison de chaque bannissement et de chaque levée", "reason of each ban and each lift"),
    ("ssh", re.compile(r"(?:var/)?log/auth\.log|snapshot/journal-ssh\.txt"), ("odoo", "yuno", "bbb", "other", "host"), True, "Connexions SSH", "SSH logins",
     "une intrusion par SSH, réussie ou non", "an intrusion over SSH, successful or not"),
    ("sudo", re.compile(r"(?:var/)?log/auth\.log|snapshot/journal-sudo\.txt"), ("odoo", "yuno", "bbb", "other", "host"), True, "Commandes sudo",
     "sudo commands", "ce qui a été fait en root", "what was done as root"),
    ("firewall", re.compile(r"snapshot/firewall\.txt"), ("odoo", "yuno", "bbb", "other", "host"), True, "Règles du pare-feu", "Firewall rules",
     "le pare-feu était-il actif, quelles adresses bloquait-il", "was the firewall active, which addresses did it block"),
    ("crowdsec", re.compile(r"sync-crowdsec-blocklist/blocked-daily\.tsv"), ("odoo", "yuno"), False, "Paquets bloqués (CrowdSec)",
     "Blocked packets (CrowdSec)", "ce que le pare-feu a arrêté", "what the firewall stopped"),
    ("ports", re.compile(r"snapshot/listening\.txt"), ("odoo", "yuno", "bbb", "other", "host"), False, "Ports et processus", "Ports and processes",
     "un service ou une porte dérobée inattendus", "an unexpected service or backdoor"),
    ("accounts", re.compile(r"snapshot/accounts\.txt"), ("odoo", "yuno", "bbb", "other", "host"), False, "Comptes et clés SSH", "Accounts and SSH keys",
     "un compte ou une clé ajoutés", "an account or a key that was added"),
    ("packages", re.compile(r"(?:var/)?log/(?:dpkg|apt/history)\.log"), ("odoo", "yuno", "bbb", "other", "host"), False, "Paquets installés",
     "Installed packages", "un logiciel ajouté, une mise à jour manquante", "an added program, a missing update"),
    ("audit", re.compile(r"(?:var/)?log/(?:audit/audit\.log|aide/)"), ("bbb", "other", "host"), False, "auditd et AIDE", "auditd and AIDE",
     "fichiers du système modifiés", "changed system files"),
    ("pve", re.compile(r"^log/(?:pveproxy/access\.log|pve/tasks/)"), ("host",), True, "Interface web et tâches de Proxmox", "Proxmox web interface and tasks",
     "qui s'est connecté à Proxmox, et ce qui a été lancé", "who logged in to Proxmox, and what was run"),
]
# 1.47: what our programs put in place to tie an attack to its effect, checked on each Odoo machine. Key, French and English name, how to get it.
SETTINGS = [
    ("nginx_rid", "nginx : identifiant de requête (rid=)", "nginx: request identifier (rid=)",
     "nginx-hardening.sh --update (configuration nginx 1.41)", "nginx-hardening.sh --update (nginx configuration 1.41)"),
    ("odoo_rid", "Odoo : identifiant de requête dans son journal", "Odoo: request identifier in its log",
     "module rlq_request_id (rlq-odoo-addons)", "module rlq_request_id (rlq-odoo-addons)"),
    ("odoo_login", "Odoo : adresse de chaque connexion", "Odoo: address of each login",
     "proxy_mode = True et log_level info dans la configuration d'Odoo (nginx-hardening.sh le vérifie)",
     "proxy_mode = True and log_level info in the configuration of Odoo (nginx-hardening.sh checks it)"),
    ("pg_conn", "PostgreSQL : connexions et adresse du client", "PostgreSQL: connections and client address",
     "nginx-hardening.sh --update (2.177)", "nginx-hardening.sh --update (2.177)"),
]
ODOO_LOGIN_RE = re.compile(r"Login (successful|failed) for db:(\S+) login:(\S+) from ([0-9A-Fa-f:.]+)")
ODOO_STAMP_RE = re.compile(r"(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}:\d{2}),\d+ \d+ ")
RID_RE = re.compile(r" rid=[0-9a-f]{32}(?:\s|$)")


class Machine:
    def __init__(self, key, kind):
        self.key, self.kind = key, kind                       # kind: host, lxc, vm
        self.vmid, _, self.name = key.partition("-") if kind != "host" else ("", "", key)
        name = self.name.lower()
        self.role = "host" if kind == "host" else next((role for role in ("odoo", "yuno", "bbb") if role in name), "other")
        self.received = False
        self.reason = ""
        self.files = {}                                       # source -> [count, bytes, oldest mtime, newest mtime]
        self.c = collections.Counter()
        self.ips = collections.defaultdict(collections.Counter)      # kind of event -> addresses
        self.days = collections.defaultdict(collections.Counter)     # day -> kind of event
        self.load = collections.Counter()                     # (address, day) -> requests
        self.paths = collections.defaultdict(collections.Counter)    # address -> paths (heavy addresses are sorted out at the end)
        self.agents = {}
        self.refused = collections.Counter()                  # (address, day) -> 429
        self.logins = collections.Counter()
        self.login_status = collections.Counter()
        self.admin = collections.Counter()
        self.probe_ok, self.sqli_ok, self.proxy_ok, self.payload_ok = [], [], [], []
        self.payload_seen = {}                                # address -> first request, for the first three addresses
        self.pg = collections.Counter()
        self.tools = collections.Counter()
        self.ssh_ok = collections.Counter()
        self.ssh = {}                                         # auth.log and journal hold the same events: source -> (accepted, failed)
        self.firewall = None                                  # True: at least one rule, False: none, None: not collected
        self.sqli_verdict = {}
        self.own = set()
        self.whois, self.verdicts = {}, {}
        self.leftovers = 0
        self.flags = set()                                    # SETTINGS seen in the logs of this machine
        self.odoo_ok = collections.Counter()                  # (login, address) -> successful logins to Odoo
        self.odoo_fail = collections.Counter()                # (address, day) -> refused logins to Odoo
        self.errors4 = collections.Counter()                  # (address, day) -> 4xx answers
        self.probe_sizes = []                                 # size of each answer of probe_ok, -1 when unknown
        self.history = {}                                     # nginx access log, without its rotation suffix -> [oldest, newest] mtime

    def label(self):
        return {"host": t("Hôte", "Host") + " " + self.name, "lxc": "LXC %s %s" % (self.vmid, self.name),
                "vm": "VM %s %s" % (self.vmid, self.name)}[self.kind]


class Collection:
    def __init__(self, start, end):
        self.start, self.end = start, end
        self.machines = {}
        self.archives = []
        self.warnings = []
        self.offsite = ""                                     # USER@HOST of the append-only copy of this run, "" when none

    def machine(self, key, kind):
        return self.machines.setdefault((kind, key), Machine(key, kind))

    def within(self, stamp):
        return self.start <= stamp <= self.end


def text_lines(stream, name):
    """Lines of a log of an archive, plain, .gz or .xz."""
    if name.endswith(".gz"):
        stream = gzip.GzipFile(fileobj=stream)
    elif name.endswith(".xz"):
        stream = lzma.LZMAFile(stream)
    return io.TextIOWrapper(stream, encoding="utf-8", errors="replace", newline="\n")


def clip(text, size=160):
    text = "".join(c if c.isprintable() else "?" for c in text)
    return text if len(text) <= size else text[:size - 3] + "..."


def read_access(col, m, lines, kind):
    """kind: access, blocked (refused by the rules of nginx) or catchall (raw IP address or unknown name: scanners)."""
    for line in lines:
        match = LINE_RE.match(line)
        if not match:
            m.c["unreadable"] += 1
            continue
        stamp = ATTACK.nginx_local(match["ts"])
        if stamp is None or not col.within(stamp):
            continue
        ip, status, day = match["ip"], match["status"], stamp.date().isoformat()
        if ip in ATTACK.LOOPBACK_IPS or ip in m.own:
            m.c["local"] += 1
            continue
        if kind == "catchall":
            m.c["scan"] += 1
            m.ips["scan"][ip] += 1
            m.days[day]["scan"] += 1
            continue
        parts = match["request"].split(" ")
        method, url = (parts[0], parts[1]) if len(parts) > 1 else ("", "")
        path = url.split("?", 1)[0]
        m.c["requests"] += 1
        m.ips["requests"][ip] += 1
        m.days[day]["requests"] += 1
        m.load[ip, day] += 1
        if status.startswith("4"):
            m.errors4[ip, day] += 1
        m.paths[ip][path[:200]] += 1
        fields = line.split('"')
        m.agents[ip] = fields[5] if len(fields) > 5 else ""
        if "nginx_rid" not in m.flags and RID_RE.search(line):
            m.flags.add("nginx_rid")
        if status == "429":
            m.c["limited"] += 1
            m.refused[ip, day] += 1
        if status.startswith("5"):
            m.c["5xx"] += 1
            m.days[day]["5xx"] += 1
        answered = status.startswith("2")
        sample = (stamp.strftime("%Y-%m-%d %H:%M:%S"), ip, status, clip(method + " " + url))
        blocked = kind == "blocked" or ATTACK.blocked_by_nginx(line, status)
        decoded = urllib.parse.unquote_plus(url)
        if any(rx.search(decoded) for _, rx in ATTACK.FAMILIES):
            event = "sqli"
            upstream = ATTACK.UPSTREAM_RE.search(line.rstrip("\n"))
            redirected = upstream is not None and upstream[1] in ("", "-") and status.startswith("3")
            m.c["sqli_blocked" if blocked else "sqli_redirected" if redirected else "sqli_app"] += 1
            if answered:
                m.c["sqli_2xx"] += 1
                m.sqli_ok.append(sample)
        elif PAYLOAD_RE.search(urllib.parse.unquote_plus(decoded)):
            event = "payload"
            if answered:
                m.payload_ok.append(sample)
            elif len(m.payload_seen) < 3:
                m.payload_seen.setdefault(ip, sample)
        elif ATTACK.PROBE_RE.search(decoded) or (kind == "blocked" and not ORDINARY_RE.search(path)):
            event = "probe"
            if answered:
                m.probe_ok.append(sample)
                m.probe_sizes.append(int(match["size"]) if (match["size"] or "-").isdigit() else -1)
        elif method == "CONNECT" or url.startswith(("http://", "https://")):
            event = "proxy"
            if answered and method == "CONNECT":
                m.proxy_ok.append(sample)
        elif not method.isalpha() or status == "400":
            event = "malformed"
        else:
            event = ""
        if event:
            m.c[event] += 1
            m.ips[event][ip] += 1
            m.days[day][event] += 1
        if ADMIN_RE.match(path):
            m.admin[ip, path[:80], status] += 1
        if method == "POST" and LOGIN_RE.match(path):
            m.logins[ip, day] += 1
            m.login_status[status] += 1


def line_stamp(line, col):
    """Local time at the start of a line: ISO (journalctl -o short-iso, fail2ban, PostgreSQL) or syslog without a year."""
    match = ISO_RE.match(line)
    if match:
        return dt.datetime.fromisoformat(match[1] + "T" + match[2])
    match = SYSLOG_RE.match(line)
    if match:
        day = ATTACK.syslog_date(match[1], match[2], col.end.date())
        return dt.datetime.fromisoformat("%sT%s" % (day, match[3])) if day else None
    return None


def read_ssh(col, m, lines, source):
    accepted, failed = m.ssh.setdefault(source, (collections.Counter(), collections.Counter()))
    for line in lines:
        stamp = line_stamp(line, col) if "sshd" in line else None
        if stamp is None or not col.within(stamp):
            continue
        good, bad = SSH_ACCEPT_RE.search(line), SSH_FAIL_RE.search(line)
        if good:
            accepted[good[2], good[3], good[1]] += 1
        elif bad:
            failed[bad[1]] += 1


def settle_ssh(m):
    """auth.log and the journal of the snapshot describe the same logins: only the more complete of the two is counted."""
    if m.ssh:
        m.ssh_ok, failed = max(m.ssh.values(), key=lambda pair: sum(pair[0].values()) + sum(pair[1].values()))
        m.ips["ssh_failed"] = failed
        m.c["ssh_failed"] = sum(failed.values())


def read_firewall_rules(_col, m, lines):
    m.firewall = any(re.match(r"-A \S+ .*-j (?:DROP|REJECT)|:INPUT (?:DROP|REJECT)|\s.*\b(?:drop|reject)\b|Status: active", line) for line in lines)


def read_fail2ban(col, m, lines):
    for line in lines:
        match = ATTACK.F2B_RE.match(line)
        if match and match[3] == "Ban":
            stamp = line_stamp(line, col)
            if stamp and col.within(stamp):
                m.c["f2b_bans"] += 1
                m.ips["f2b"][match[4]] += 1


def read_postgres(col, m, lines):
    for line in lines:
        if "pg_conn" not in m.flags and "connection received: host=" in line:
            m.flags.add("pg_conn")
        match = ATTACK.PG_RE.match(line)
        stamp = line_stamp(line, col) if match else None
        if stamp and col.within(stamp):
            account = PG_USER_RE.search(line)
            m.pg[ATTACK.pg_signature(match[2], match[3]), account[1] if account else "?"] += 1


def read_odoo(col, m, lines, utc):
    """Log of Odoo: logins (with the address when proxy_mode is on) and the lines of rlq_request_id. The files of /var/log/odoo are in UTC (Odoo
    sets TZ=UTC); the journal of the snapshot is in local time."""
    for line in lines:
        if "odoo_rid" not in m.flags and "rlq_request_id: rid=" in line:
            m.flags.add("odoo_rid")
        match = ODOO_LOGIN_RE.search(line)
        if not match:
            continue
        stamp = ODOO_STAMP_RE.search(line) if utc else None
        if stamp:
            moment = dt.datetime.fromisoformat("%sT%s+00:00" % (stamp[1], stamp[2])).astimezone().replace(tzinfo=None)
        else:
            moment = line_stamp(line, col)
        if moment is None or not col.within(moment):
            continue
        ip = match[4]
        m.flags.add("odoo_login" if ip not in ("127.0.0.1", "::1") else "odoo_login_local")
        if match[1] == "successful":
            m.odoo_ok[match[3], ip] += 1
        else:
            m.odoo_fail[ip, moment.date().isoformat()] += 1


def read_alerts(col, m, lines):
    for line in lines:
        cells = line.rstrip("\n").split("\t")
        try:
            stamp = dt.datetime.strptime(cells[0], "%Y-%m-%d %H:%M")
        except ValueError:
            continue
        if col.within(stamp) and len(cells) > 1 and ("the tool itself failed" in cells[1] or "synchronization failing" in cells[1]):
            m.tools[cells[1].split(":")[0].strip()] += 1


def read_crowdsec(col, m, lines):
    for line in lines:
        cells = line.rstrip("\n").split("\t")
        try:
            stamp, packets = dt.datetime.strptime(cells[0], "%Y-%m-%d %H:%M"), int(cells[1])
        except (ValueError, IndexError):
            continue
        if col.within(stamp):
            m.c["fw_blocked"] += packets


def read_sqlite(m, folder):
    """Owner of each address (ip-cache.sqlite) and verdict of nginx-log-audit.sh (resultats-ip.sqlite), from copies of the databases."""
    for name, query, target in (("ip-cache.sqlite", "SELECT ip, organisation, pays, ptr FROM ip", m.whois),
                                ("resultats-ip.sqlite", "SELECT ip, verdict, banni, date_enquete FROM resultats", m.verdicts)):
        path = os.path.join(folder, name)
        if not os.path.isfile(path):
            continue
        try:
            db = sqlite3.connect(path)
            try:
                db.execute("PRAGMA trusted_schema=OFF")
                target.update((row[0], row[1:]) for row in db.execute(query))
            finally:
                db.close()
        except sqlite3.Error:
            pass


def read_archive(col, path, kind):
    """kind: lxc or vm ("VMID-NAME/..."), host ("log/...", "snapshot/..."), evidence ("VMID-NAME/verdict.txt")."""
    start_ts = col.start.timestamp()
    work = tempfile.mkdtemp(prefix="log-summary-")             # mode 700
    copied = set()
    try:
        own_addresses(col, path, kind)
        with tarfile.open(path, "r:*") as archive:
            for member in archive:
                name = member.name[2:] if member.name.startswith("./") else member.name
                if not member.isfile():
                    continue
                if kind == "host":
                    m, inside = col.machine(col.host, "host"), name
                else:
                    top, _, inside = name.partition("/")
                    if not re.match(r"^\d+-[A-Za-z0-9._-]+$", top) or not inside:
                        continue
                    m = col.machine(top, "lxc" if kind == "evidence" else kind)
                stream = archive.extractfile(member)
                if kind == "evidence":
                    if inside == "verdict.txt":
                        pairs = (line.strip().split("=", 1) for line in text_lines(stream, inside) if "=" in line and not line.startswith("#"))
                        m.sqli_verdict = dict(pairs)
                    continue
                m.received = True
                for key, rx, *_ in SOURCES:
                    if rx.search(inside) and member.size:
                        entry = m.files.setdefault(key, [0, 0, member.mtime, member.mtime])
                        entry[0] += 1
                        entry[1] += member.size
                        entry[2], entry[3] = min(entry[2], member.mtime), max(entry[3], member.mtime)
                if "access" in m.files and SOURCES[0][1].search(inside) and member.size:
                    span = m.history.setdefault(ROTATION_RE.sub("", inside), [member.mtime, member.mtime])
                    span[:] = [min(span[0], member.mtime), max(span[1], member.mtime)]
                if inside.endswith("nginx-tools-white-list.conf") and member.size < 1048576:
                    read_team(text_lines(stream, inside))
                    continue
                if LEFTOVER_RE.search(inside):
                    m.leftovers += member.size
                    continue
                base = os.path.basename(inside)
                if re.match(r"(?:ip-cache|resultats-ip)\.sqlite(?:-wal)?$", base) and member.size <= MAX_SQLITE:
                    folder = os.path.join(work, m.key)
                    os.makedirs(folder, exist_ok=True)
                    with open(os.path.join(folder, base), "wb") as out:
                        shutil.copyfileobj(stream, out)
                    copied.add((m, folder))
                    continue
                if member.mtime < start_ts:                     # last written before the window: nothing to read
                    continue
                reader = reader_of(inside)
                if reader is None:
                    continue
                try:
                    reader(col, m, text_lines(stream, inside))
                except (OSError, EOFError, ValueError, lzma.LZMAError) as err:
                    col.warnings.append("%s: %s (%s)" % (m.label(), inside, err))
        for m, folder in copied:
            read_sqlite(m, folder)
    except (OSError, EOFError, tarfile.TarError, lzma.LZMAError) as err:
        raise SummaryError(t("archive illisible : %s (%s)", "archive not readable: %s (%s)") % (path, err))
    finally:
        shutil.rmtree(work, ignore_errors=True)
    col.archives.append(path)


def own_addresses(col, path, kind):
    """First pass: the public address of each machine (written by our programs), whose requests are its own checks, not attacks."""
    if kind not in ("lxc", "vm"):
        return
    with tarfile.open(path, "r:*") as archive:
        for member in archive:
            name = member.name[2:] if member.name.startswith("./") else member.name
            top, _, inside = name.partition("/")
            if member.isfile() and member.size < 200 and re.match(r"^\d+-[A-Za-z0-9._-]+$", top) and os.path.basename(inside) in ("public-ip", "ip-externe.txt"):
                text = archive.extractfile(member).read().decode("ascii", "replace").strip()
                try:
                    col.machine(top, kind).own.add(str(ipaddress.ip_address(text)))
                except ValueError:
                    pass


def reader_of(inside):
    base = os.path.basename(inside)
    if "var/log/nginx/" in inside or inside.startswith("log/nginx/"):
        if "catchall" in base:
            return lambda col, m, lines: read_access(col, m, lines, "catchall")
        if base.startswith("blocked-probes"):
            return lambda col, m, lines: read_access(col, m, lines, "blocked")
        return (lambda col, m, lines: read_access(col, m, lines, "access")) if "access" in base else None
    if base.startswith("auth.log"):
        return lambda col, m, lines: read_ssh(col, m, lines, "auth.log")
    if inside.endswith("snapshot/journal-ssh.txt"):
        return lambda col, m, lines: read_ssh(col, m, lines, "journal")
    if inside.endswith("snapshot/firewall.txt"):
        return read_firewall_rules
    if base.startswith("fail2ban.log"):
        return read_fail2ban
    if "/postgresql/" in inside:
        return read_postgres
    if "var/log/odoo/" in inside:
        return lambda col, m, lines: read_odoo(col, m, lines, True)
    if inside.endswith("snapshot/journal-app.txt"):
        return lambda col, m, lines: read_odoo(col, m, lines, False)
    if base in ("alert-history.tsv",):
        return read_alerts
    if base == "blocked-daily.tsv":
        return read_crowdsec
    return None


# --- findings ----------------------------------------------------------------------------------------------------------

LEVELS = ("critical", "risk", "watch", "info", "ok")


def number(value):
    return f"{value:,}".replace(",", " " if not ENGLISH else ",")


def plural(value, french, english):
    """French: singular for 0 and 1; English: singular for 1 only. "(s)" is replaced."""
    text = t(french, english)
    many = value != 1 if ENGLISH else value > 1
    return "%s %s" % (number(value), text.replace("(s)", "s" if many else ""))


def read_team(lines):
    """Addresses of the team: ADDRESS[/MASK] [# comment] per line. Their traffic is never called an attack."""
    for line in lines:
        text, _, comment = line.partition("#")
        for word in text.split()[:1]:
            try:
                TEAM[ipaddress.ip_network(word, strict=False)] = comment.strip()
            except ValueError:
                pass


def team(ip):
    """Comment of the white list for this address, "" when it is not in the list."""
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return ""
    return next((comment or t("équipe", "team") for network, comment in TEAM.items() if address in network), "")


def fallback_split(m):
    """(fallback, served): answers 2xx to sensitive files. Two cases are no file sent:
      * the sensitive name is only in the parameters ("/?url=/app/.env"): the answer is the page of the path, the home page for instance;
      * an application that answers every unknown path with the same page (Greenlight, a single-page application) gives answers of nearly
        the same size to many different paths: groups of sizes no more than FALLBACK_SPREAD bytes apart, over FALLBACK_PATHS paths or more."""
    fallback = []
    for sample, size in zip(m.probe_ok, m.probe_sizes):
        target = sample[3].split(" ", 1)[-1]
        if not ATTACK.PROBE_RE.search(urllib.parse.unquote_plus(target.split("?", 1)[0])):
            fallback.append(sample)
    rest = sorted(((size, sample) for sample, size in zip(m.probe_ok, m.probe_sizes) if size >= 0 and sample not in fallback), key=lambda x: x[0])
    group = []
    for size, sample in rest + [(float("inf"), None)]:
        if group and size - group[-1][0] > FALLBACK_SPREAD:
            if len({g[1][3].split("?")[0] for g in group}) >= FALLBACK_PATHS:
                fallback.extend(g[1] for g in group)
            group = []
        group.append((size, sample))
    inside = set(map(id, fallback))
    return fallback, [sample for sample in m.probe_ok if id(sample) not in inside]


def who(m, ip):
    member = team(ip)
    if member:
        return "%s (%s)" % (ip, t("équipe : ", "team: ") + member)
    owner = m.whois.get(ip)
    details = [str(value) for value in (owner or ())[:2] if value] or ([str(owner[2])] if owner and owner[2] else [])
    if owner and any(ATTACK.CDN_RE.search(str(value)) for value in owner if value):
        details.append(t("CDN : ne pas bannir", "CDN: do not ban"))
    return "%s (%s)" % (ip, ", ".join(details)) if details else ip


def top(m, event, limit=3):
    return ", ".join("%s = %s" % (who(m, ip), number(count)) for ip, count in m.ips[event].most_common(limit))


def findings(m):
    """(level, title, text, samples) of one machine, the most serious first."""
    c, out = m.c, []
    verdict = m.sqli_verdict.get("VERDICT", "")
    if verdict == "REEL":
        out.append(("critical", t("Injection SQL : indices de réussite", "SQL injection: signs of success"),
                    t("Le contrôle de la base a trouvé des traces (critères 1, 2, 3 : %s, %s, %s). Examiner l'archive des preuves SQL sans attendre.",
                      "The check of the database found traces (criteria 1, 2, 3: %s, %s, %s). Look at the SQL evidence archive now.")
                    % tuple(m.sqli_verdict.get("CRITERE%d" % i, "?") for i in (1, 2, 3)), []))
    if m.firewall is False:
        out.append(("risk", t("Pare-feu inactif", "Firewall off"), t("Aucune règle de blocage au moment de la collecte.", "No blocking rule at the time of the collection."), []))
    fallback, served = fallback_split(m)
    if served:
        out.append(("critical", t("Fichier sensible servi", "Sensitive file served"),
                    plural(len(served), "requête(s) vers un fichier sensible avec une réponse 2xx : vérifier ce qui a été envoyé.",
                           "request(s) for a sensitive file answered 2xx: check what was sent."), served[:8]))
    if m.proxy_ok:
        out.append(("critical", t("Serveur utilisé comme relais", "Server used as a proxy"),
                    plural(len(m.proxy_ok), "demande(s) CONNECT acceptée(s).", "CONNECT request(s) accepted."), m.proxy_ok[:8]))
    if c["sqli"]:
        text = t("%s depuis %s. Arrêtées par nginx : %s ; redirigées par nginx : %s ; reçues par l'application : %s, dont %s avec une réponse 200. ",
                 "%s from %s. Stopped by nginx: %s; redirected by nginx: %s; received by the application: %s, of which %s answered 200. ") % (
                     plural(c["sqli"], "requête(s) d'injection SQL", "SQL injection request(s)"), plural(len(m.ips["sqli"]), "adresse(s)", "address(es)"),
                     number(c["sqli_blocked"]), number(c["sqli_redirected"]), number(c["sqli_app"]), number(c["sqli_2xx"]))
        if verdict == "AUCUN":
            text += t("Contrôle de la base : aucune trace de réussite (compte, vue, action serveur, erreur SQL). ",
                      "Check of the database: no trace of success (account, view, server action, SQL error). ")
            if m.sqli_verdict.get("CRITERE3_STABLE", "0") != "0":
                text += t("Les réponses 200 ont la taille habituelle de la page : le paramètre a été ignoré. ",
                          "The 200 answers have the usual size of the page: the parameter was ignored. ")
        elif verdict != "REEL":
            text += t("Contrôle de la base non fait : la réussite ne peut pas être exclue. ", "Database not checked: a success cannot be ruled out. ")
        waiting = [ip for ip in m.ips["sqli"] if m.verdicts.get(ip, ("", 0))[0] == "BANNIR" and not m.verdicts[ip][1]]
        if waiting:
            text += t("À bannir selon nginx-log-audit.sh, et pas encore bannie(s) : %s. ", "To ban according to nginx-log-audit.sh, not banned yet: %s. ") % ", ".join(waiting[:5])
        out.append(("watch", t("Injection SQL", "SQL injection"), text + t("Sources : ", "Sources: ") + top(m, "sqli") + ".", m.sqli_ok[:3]))
    elif verdict == "NON_VERIFIE":
        out.append(("info", t("Base non contrôlée", "Database not checked"),
                    t("odoo-sql-maint.sh a échoué : aucune requête d'injection dans nginx, mais la base n'a pas été vérifiée.",
                      "odoo-sql-maint.sh failed: no injection request in nginx, but the database was not checked."), []))
    if c["payload"]:
        out.append(("watch", t("Autres attaques dans l'adresse (script, chemin, commande)", "Other attacks in the URL (script, path, command)"),
                    t("%s depuis %s, dont %s avec une réponse 2xx. Principales : %s.", "%s from %s, of which %s answered 2xx. Main ones: %s.") % (
                        plural(c["payload"], "requête(s)", "request(s)"), plural(len(m.ips["payload"]), "adresse(s)", "address(es)"),
                        number(len(m.payload_ok)), top(m, "payload")), m.payload_ok[:5] or list(m.payload_seen.values())[:2]))
    if c["probe"] and not served:
        text = t("%s (.env, .git, WordPress, scripts PHP) depuis %s, aucun fichier envoyé. Principales : %s.",
                 "%s (.env, .git, WordPress, PHP scripts) from %s, no file sent. Main ones: %s.") % (
                     plural(c["probe"], "tentative(s)", "attempt(s)"), plural(len(m.ips["probe"]), "adresse(s)", "address(es)"), top(m, "probe"))
        if fallback:
            sizes = sorted({size for sample, size in zip(m.probe_ok, m.probe_sizes) if size >= 0 and sample in fallback})
            text += " " + t("%s avec une réponse 200 ont reçu une page ordinaire de l'application (page d'accueil, ou page de repli servie pour "
                            "toute adresse inconnue : %s octets), pas le fichier demandé.",
                            "%s answered 200 got an ordinary page of the application (home page, or fallback page served for any unknown "
                            "path: %s bytes), not the file asked for.") % (plural(len(fallback), "requête(s)", "request(s)"),
                                                                          "-".join(number(v) for v in (sizes[0], sizes[-1]) if sizes) or "?")
        out.append(("watch", t("Recherche de fichiers sensibles", "Search for sensitive files"), text, fallback[:3]))
    for (ip, day), count in m.load.most_common():
        if count < HEAVY_REQUESTS:
            break
        path, hits = m.paths[ip].most_common(1)[0]
        refused = m.refused[ip, day]
        if team(ip):
            continue                                          # the team itself, for instance a BigBlueButton meeting (rtt-check)
        if hits >= 0.9 * sum(m.paths[ip].values()):
            out.append(("info", t("Boucle d'un navigateur, pas une attaque", "Looping browser, not an attack"),
                        t("%s : %s le %s, presque toutes vers %s (%s refusées en 429). Le client répète la même requête : corriger la page, ne pas bannir.",
                          "%s: %s on %s, nearly all to %s (%s refused with 429). The client repeats the same request: fix the page, do not ban.")
                        % (who(m, ip), plural(count, "requête(s)", "request(s)"), day, clip(path, 90), number(refused)), []))
        elif m.errors4[ip, day] - refused >= 0.5 * count:     # 429 is the limit of nginx, not a missing path
            out.append(("watch", t("Balayage de vulnérabilités", "Vulnerability scan"),
                        t("%s : %s le %s, dont %s réponses 4xx : un outil essaie des milliers d'adresses connues.",
                          "%s: %s on %s, of which %s answered 4xx: a tool tries thousands of known paths.")
                        % (who(m, ip), plural(count, "requête(s)", "request(s)"), day, number(m.errors4[ip, day])), []))
        else:
            out.append(("watch", t("Aspiration du site", "Site scraping"),
                        t("%s : %s le %s (%s refusées en 429), surtout %s.", "%s: %s on %s (%s refused with 429), mostly %s.")
                        % (who(m, ip), plural(count, "requête(s)", "request(s)"), day, number(refused), clip(path, 90)), []))
    hostile = {ip for event in ("sqli", "probe", "payload", "ssh_failed") for ip in m.ips[event]} | \
              {ip for (ip, day), count in m.load.items() if count >= HEAVY_REQUESTS and m.errors4[ip, day] - m.refused[ip, day] >= 0.5 * count}
    intruders = [(login, ip, n) for (login, ip), n in m.odoo_ok.most_common() if ip in hostile and not team(ip)]
    if intruders:
        out.append(("critical", t("Connexion à Odoo depuis une adresse hostile", "Login to Odoo from a hostile address"),
                    "; ".join(t("%s depuis %s = %d", "%s from %s = %d") % (clip(login, 60), who(m, ip), n) for login, ip, n in intruders[:8])
                    + t(". Cette adresse a aussi attaqué le site : vérifier ce compte (mot de passe, sessions, actions).",
                        ". This address also attacked the site: check this account (password, sessions, actions)."), []))
    refused = [(ip, day, n) for (ip, day), n in m.odoo_fail.most_common() if n >= LOGIN_TRIES and not team(ip)]
    if refused:
        out.append(("watch", t("Mots de passe refusés par Odoo", "Passwords refused by Odoo"),
                    "; ".join(t("%s : %s le %s", "%s: %s on %s") % (who(m, ip), plural(n, "refus", "refusal(s)"), day) for ip, day, n in refused[:5]) + ".", []))
    if m.odoo_ok:
        out.append(("info", t("Connexions à Odoo", "Logins to Odoo"),
                    t("%s, %s, %s.", "%s, %s, %s.") % (plural(sum(m.odoo_ok.values()), "connexion(s) réussie(s)", "successful login(s)"),
                                                     plural(len({login for login, _ in m.odoo_ok}), "compte(s)", "account(s)"),
                                                     plural(len({ip for _, ip in m.odoo_ok}), "adresse(s)", "address(es)")), []))
    guessing = [(ip, day, count) for (ip, day), count in m.logins.most_common() if count >= LOGIN_TRIES]
    if guessing:
        out.append(("watch", t("Essais de mots de passe", "Password guessing"),
                    "; ".join(t("%s : %s formulaires de connexion le %s", "%s: %s login forms on %s") % (who(m, ip), number(n), day) for ip, day, n in guessing[:5]) + ".", []))
    remote = [(key, n) for key, n in m.admin.most_common() if key[2][0] in "25"]
    if m.admin:
        total = sum(m.admin.values())
        out.append(("watch" if remote else "info", t("Interfaces d'administration d'Odoo", "Administration interfaces of Odoo"),
                    t("%s vers /xmlrpc, /jsonrpc ou /web/database ; %s avec une réponse 2xx ou 5xx.", "%s to /xmlrpc, /jsonrpc or /web/database; %s answered 2xx or 5xx.")
                    % (plural(total, "requête(s)", "request(s)"), number(sum(n for _, n in remote))),
                    [("", ip, status, path + " = %d" % n) for (ip, path, status), n in (remote or m.admin.most_common())[:5]]))
    if c["ssh_failed"]:
        out.append(("watch", t("Essais de connexion SSH", "SSH login attempts"),
                    t("%s depuis %s. Principales : %s.", "%s from %s. Main ones: %s.") % (plural(c["ssh_failed"], "échec(s)", "failure(s)"),
                                                      plural(len(m.ips["ssh_failed"]), "adresse(s)", "address(es)"), top(m, "ssh_failed")), []))
    if m.ssh_ok:
        out.append(("info", t("Connexions SSH réussies", "Successful SSH logins"),
                    t("À reconnaître une par une : ", "To recognise one by one: ")
                    + ", ".join("%s@%s, %s = %d" % (clip(user, 40), clip(who(m, ip), 90), how, n) for (user, ip, how), n in m.ssh_ok.most_common(8)) + ".", []))
    if c["scan"] or c["proxy"] or c["malformed"]:
        out.append(("info", t("Bruit de fond d'Internet", "Background noise of the Internet"),
                    t("%s vers l'adresse IP brute ou un nom inconnu (connexion fermée), %s de relais (proxy), %s.",
                      "%s to the raw IP address or an unknown name (connection closed), %s, %s.")
                    % (plural(c["scan"], "requête(s)", "request(s)"), plural(c["proxy"], "demande(s)", "proxy request(s)"),
                       plural(c["malformed"], "requête(s) mal formée(s)", "malformed request(s)")), []))
    if c["5xx"]:
        out.append(("info", t("Erreurs du serveur", "Server errors"), plural(c["5xx"], "réponse(s) 5xx dans la période.", "5xx answer(s) in the period."), []))
    refused = sum(n for (sig, _), n in m.pg.items() if "authentication failed" in sig and "Peer" not in sig)   # Peer: local socket, not the network
    if refused:
        out.append(("watch", t("Connexions PostgreSQL refusées", "Refused PostgreSQL connections"),
                    plural(refused, "mot(s) de passe refusé(s) : vérifier le compte et la provenance.", "password(s) refused: check the account and the origin."), []))
    wrong = [(sig, account, n) for (sig, account), n in m.pg.most_common() if "column" in sig and "does not exist" in sig or "syntax error" in sig]
    if wrong:
        out.append(("info", t("Requêtes SQL en erreur", "SQL queries in error"),
                    "; ".join(t("%s (compte %s) = %s", "%s (account %s) = %s") % (clip(sig, 90), clip(account, 30), number(n)) for sig, account, n in wrong[:3]) + ". "
                    + (t("Le compte postgres est celui des outils d'administration, pas celui d'Odoo : un de nos programmes est à corriger, ce n'est pas une attaque.",
                         "The account postgres is used by the administration tools, not by Odoo: one of our programs needs a fix, this is no attack.")
                       if all(account == "postgres" for _, account, _ in wrong)
                       else t("Voir STATEMENT dans le journal de PostgreSQL pour connaître la requête.", "See STATEMENT in the PostgreSQL log for the query.")), []))
    if m.tools:
        out.append(("info", t("Outils de surveillance en panne", "Monitoring tools failing"),
                    ", ".join("%s = %d" % (clip(name, 60), n) for name, n in m.tools.most_common(5))
                    + t(" dans la période : pendant ces pannes, la surveillance est incomplète.", " in the period: the monitoring is incomplete while they fail."), []))
    if m.leftovers > 10 * 1024 * 1024:
        out.append(("info", t("Fichiers temporaires oubliés", "Forgotten temporary files"),
                    t("%s Mo de fichiers .fail2ban_* dans le dossier d'état de nginx-log-audit.sh, laissés par une exécution interrompue.",
                      "%s MB of .fail2ban_* files in the state folder of nginx-log-audit.sh, left by an interrupted run.") % number(m.leftovers // 1048576), []))
    out.sort(key=lambda item: LEVELS.index(item[0]))
    return out


def coverage(col, m):
    """source -> "yes", "partial" (does not go back to the start of the window), "no", or "" (not expected for this role)."""
    result = {}
    for key, _, roles, *_ in SOURCES:
        if key in m.files:
            snapshot_only = key in ("firewall", "ports", "accounts")
            newest = m.files[key][3]
            stale = not snapshot_only and key in ("access", "app") and newest < col.end.timestamp() - 2 * 86400
            result[key] = "partial" if stale else "yes"
        else:
            result[key] = "no" if m.role in roles else ""
    return result


# --- page --------------------------------------------------------------------------------------------------------------

STYLE = """:root{--bg:#fff;--fg:#1f2328;--box:#f6f8fa;--line:#d0d7de;--critical:#b42318;--watch:#8a5a00;--info:#0b5cad;--ok:#1a7f37;--soft:#59636e}
@media (prefers-color-scheme:dark){:root{--bg:#14171a;--fg:#e2e5e9;--box:#1d2126;--line:#3a4048;--critical:#ff8a80;--watch:#e6b450;--info:#82b7ff;--ok:#6fd08c;--soft:#9aa4af}}
body{margin:0 auto;max-width:1100px;padding:16px;background:var(--bg);color:var(--fg);font:15px/1.5 system-ui,sans-serif}
h1{font-size:1.4rem;margin:0 0 4px}h2{font-size:1.15rem;margin:32px 0 8px}h3{font-size:1rem;margin:20px 0 6px}p{margin:6px 0}.soft{color:var(--soft)}
.verdict{margin:12px 0;padding:12px 16px;border:2px solid;border-radius:8px}.verdict p{color:var(--fg)}.verdict strong{font-size:1.1rem}
.critical,.risk{color:var(--critical)}.watch{color:var(--watch)}.info{color:var(--info)}.ok{color:var(--ok)}.no{color:var(--critical);font-weight:700}
.tw{overflow-x:auto}table{border-collapse:collapse;min-width:100%}th,td{padding:6px 10px;border-bottom:1px solid var(--line);text-align:left;vertical-align:top}
td.n,th.n{text-align:right;font-variant-numeric:tabular-nums}ul{margin:6px 0;padding-left:20px}li{margin:6px 0}li,p{overflow-wrap:anywhere}
pre{margin:6px 0;padding:8px 10px;overflow-x:auto;background:var(--box);border:1px solid var(--line);border-radius:6px;font:12.5px/1.45 ui-monospace,monospace}
.lock{max-width:24rem;margin:12vh auto;text-align:center}.lock label{display:block;margin:16px 0 4px}
.lock input,.lock button{box-sizing:border-box;width:100%;padding:10px;font:inherit;border:1px solid var(--line);border-radius:6px;background:var(--box);color:var(--fg)}
.lock button{margin-top:8px;cursor:pointer;font-weight:600}.lock button:disabled{opacity:.6}#error{min-height:1.5em;color:var(--critical)}"""

esc = html.escape


def table(head, rows, numeric=()):
    cells = "".join('<th scope="col"%s>%s</th>' % (' class="n"' if i in numeric else "", esc(h)) for i, h in enumerate(head))
    body = "".join("<tr>%s</tr>" % "".join("<td%s>%s</td>" % (' class="n"' if i in numeric else "", cell) for i, cell in enumerate(row)) for row in rows)
    return '<div class="tw"><table><thead><tr>%s</tr></thead><tbody>%s</tbody></table></div>' % (cells, body)


def sort_key(m):
    return ({"host": 0, "lxc": 1, "vm": 2}[m.kind], int(m.vmid) if m.vmid.isdigit() else 0)


def conclusion(col, machines, results):
    """(level, title, text) of the whole collection."""
    critical = [m.label() for m in machines if any(f[0] == "critical" for f in results[m])]
    attacked = [m.label() for m in machines if any(f[0] == "watch" for f in results[m])]
    lacking = [m.label() for m in machines if not m.received or any(
        state == "no" and source[3] for source, state in zip(SOURCES, coverage(col, m).values()))]
    if critical:
        level, title = "critical", t("Attaques, avec des signes de réussite à vérifier", "Attacks, with signs of success to check")
        text = ", ".join(critical) + "."
    elif attacked:
        level, title = "watch", t("Oui, des attaques. Aucun signe de réussite dans les données reçues", "Yes, attacks. No sign of success in the data received")
        text = t("Machines visées : ", "Machines targeted: ") + ", ".join(attacked) + "."
    else:
        level, title, text = "ok", t("Aucune attaque notable dans les données reçues", "No notable attack in the data received"), ""
    if not any(m.kind == "vm" for m in machines):
        lacking.append(t("toutes les machines virtuelles", "all the virtual machines"))
    if lacking:
        text += " " + t("Données insuffisantes pour l'affirmer : il manque des sources essentielles pour %s (voir plus bas).",
                        "Not enough data to be certain: essential sources are missing for %s (see below).") % ", ".join(lacking)
    else:
        text += " " + t("Toutes les sources essentielles ont été reçues.", "All the essential sources were received.")
    return level, title, text.strip()


def render(col, version, generated):
    machines = sorted(col.machines.values(), key=sort_key)
    for m in machines:
        settle_ssh(m)
    results = {m: findings(m) for m in machines}
    level, title, text = conclusion(col, machines, results)
    heading = t("Sommaire des journaux", "Log summary")
    window = "%s -> %s" % (col.start.strftime("%Y-%m-%d %H:%M"), col.end.strftime("%Y-%m-%d %H:%M"))
    out = ["<h1>%s - %s</h1>" % (esc(heading), esc(col.host)),
           '<p class="soft">%s</p>' % esc(t("Période : %s (heure locale). Généré le %s par %s %s.", "Period: %s (local time). Generated on %s by %s %s.")
                                          % (window, generated.strftime("%Y-%m-%d %H:%M"), PROGRAM, version)),
           '<div class="verdict %s"><strong>%s</strong><p>%s</p></div>' % (level, esc(title), esc(text))]

    out.append("<h2>%s</h2>" % esc(t("Vue d'ensemble", "Overview")))
    seen = [m for m in machines if m.received]
    out.append(table([t("Machine", "Machine"), t("Requêtes", "Requests"), t("Adresses", "Addresses"), t("Injections SQL", "SQL injections"),
                      t("Fichiers sensibles", "Sensitive files"), t("Scanners", "Scanners"), t("Freinées (429)", "Slowed (429)"), "5xx",
                      t("Bloqués au pare-feu", "Blocked by the firewall")],
                     [[esc(m.label())] + [number(v) for v in (m.c["requests"], len(m.ips["requests"]), m.c["sqli"], m.c["probe"], m.c["scan"], m.c["limited"], m.c["5xx"])]
                      + [number(m.c["fw_blocked"]) if "crowdsec" in m.files else "-"] for m in seen if m.kind != "host" or m.c["requests"]], range(1, 9)))
    out.append('<p class="soft">%s</p>' % esc(t("Les requêtes locales et celles des adresses publiques des serveurs eux-mêmes ne sont pas comptées. Le pare-feu compte des paquets, pas des requêtes.",
                                                "Local requests and those of the public addresses of the servers themselves are not counted. The firewall counts packets, not requests.")))

    out.append("<h2>%s</h2>" % esc(t("Constats par machine", "Findings by machine")))
    names = {"critical": t("À traiter", "Act now"), "risk": t("Risque", "Risk"), "watch": t("Attaque", "Attack"), "info": t("Information", "Information")}
    for m in machines:
        out.append("<h3>%s</h3>" % esc(m.label()))
        if not m.received:
            out.append('<p class="no">%s</p>' % esc(t("Aucun journal reçu.", "No log received.") + (" " + m.reason if m.reason else "")))
        if not results[m]:
            if m.received:
                out.append("<p>%s</p>" % esc(t("Rien de notable dans les journaux reçus.", "Nothing notable in the logs received.")))
            continue
        out.append("<ul>")
        for lvl, name, body, samples in results[m]:
            out.append('<li><strong class="%s">%s : %s.</strong> %s' % (lvl, esc(names[lvl]), esc(name), esc(body)))
            if samples:
                out.append("<pre>%s</pre>" % esc("\n".join("  ".join(str(cell) for cell in row if cell) for row in samples)))
            out.append("</li>")
        out.append("</ul>")

    days = sorted({day for m in seen for day in m.days})
    for m in seen:
        if not any(m.days[d][k] for d in days for k in ("sqli", "probe", "scan")):
            continue
        out.append("<h3>%s</h3>" % esc(t("Par jour : %s", "By day: %s") % m.label()))
        out.append(table([t("Jour", "Day"), t("Requêtes", "Requests"), t("Injections SQL", "SQL injections"), t("Fichiers sensibles", "Sensitive files"),
                          t("Scanners", "Scanners"), "5xx"],
                         [[d] + [number(m.days[d][k]) for k in ("requests", "sqli", "probe", "scan", "5xx")] for d in days], range(1, 6)))

    out.append("<h2>%s</h2>" % esc(t("A-t-on gardé assez d'information ?", "Was enough information kept?")))
    states = {m: coverage(col, m) for m in machines}
    marks = {"yes": '<span class="ok">%s</span>' % t("oui", "yes"), "partial": '<span class="watch">%s</span>' % t("arrêté", "stopped"),
             "no": '<span class="no">%s</span>' % t("non", "no"), "": '<span class="soft">-</span>'}
    out.append(table([t("Source", "Source"), t("Ce qu'elle prouve", "What it proves")] + [m.label() for m in machines],
                     [["%s%s" % (esc(t(s[4], s[5])), " *" if s[3] else ""), esc(t(s[6], s[7]))] + [marks[states[m][s[0]]] for m in machines] for s in SOURCES]))
    out.append('<p class="soft">%s</p>' % esc(t("* essentielle. « arrêté » : rien d'écrit depuis plus de deux jours. « - » : sans objet pour cette machine.",
                                                "* essential. \"stopped\": nothing written for more than two days. \"-\": not applicable to this machine.")))
    if not any(m.kind == "vm" for m in machines):
        out.append('<p class="no">%s</p>' % esc(t("Aucune machine virtuelle dans cette collecte : rien ne peut être dit de BigBlueButton.",
                                                  "No virtual machine in this collection: nothing can be said about BigBlueButton.")))
    short = []
    for m in seen:
        live = [(col.end.timestamp() - oldest) / 86400 for oldest, newest in m.history.values() if newest >= col.end.timestamp() - 2 * 86400]
        if live and max(live) < RETENTION_DAYS:
            short.append("%s = %d" % (m.label(), max(live)))
    if short:
        out.append("<p>%s</p>" % esc(t("Historique nginx reçu, en jours : %s (objectif : %d).", "nginx history received, in days: %s (goal: %d).") % (", ".join(short), RETENTION_DAYS)))

    out.append("<h2>%s</h2>" % esc(t("À collecter la prochaine fois", "To collect next time")))
    out.append("<ul>")
    if not any(m.kind == "vm" for m in machines):
        out.append("<li><strong>%s</strong> %s</li>" % (esc(t("Journaux des VM.", "Logs of the VMs.")), esc(t(
            "collect-all-advise.sh les copie maintenant (--vm-logs, actif par défaut) ; il faut un accès SSH par clé depuis l'hôte.",
            "collect-all-advise.sh now copies them (--vm-logs, on by default); it needs SSH access with a key from the host."))))
    for source in sorted(SOURCES, key=lambda s: not s[3]):
        missing = [m.label() for m in machines if m.received and states[m][source[0]] == "no"]
        if missing:
            out.append("<li><strong>%s%s</strong>%s <span class=\"soft\">(%s)</span></li>" % (
                esc(t(source[4], source[5])), " *" if source[3] else "", esc(t(" : ", ": ") + t(source[6], source[7]) + "."), esc(", ".join(missing))))
    for key, fr, en, how_fr, how_en in SETTINGS:
        missing = [m.label() for m in machines if m.received and m.role == "odoo" and key not in m.flags
                   and (key != "odoo_login" or "odoo_login_local" in m.flags)]       # no login in the period proves nothing
        if missing:
            out.append("<li><strong>%s.</strong> %s <span class=\"soft\">(%s)</span></li>" % (esc(t(fr, en)), esc(t(how_fr, how_en) + "."), esc(", ".join(missing))))
    if not col.offsite:
        out.append("<li><strong>%s</strong> %s</li>" % (esc(t("Copie des archives hors de l'hôte, en ajout seulement.", "Copy of the archives away from the host, append-only.")),
                                                    esc(t("collect-all-advise.sh --offsite-setup, puis OFFSITE_COPY=yes : un intrus devenu root ici ne peut plus effacer les journaux.",
                                                          "collect-all-advise.sh --offsite-setup, then OFFSITE_COPY=yes: an intruder who became root here can no longer erase the logs."))))
    out.append("</ul>")

    out.append("<h2>%s</h2>" % esc(t("Limites", "Limits")))
    limits = [t("Le contenu des réponses et des formulaires n'est jamais écrit (mots de passe, données personnelles) : seuls la taille (rl=) et le type (ct=) "
                "du corps le sont. Une attaque dans le corps d'un POST ne se voit donc qu'à ses effets.",
                "The content of the answers and of the forms is never written (passwords, personal data): only the size (rl=) and the type (ct=) of the "
                "body are. An attack in the body of a POST is therefore only seen by its effects."),
              t("« Aucun signe de réussite » décrit les données reçues, ce n'est pas une preuve d'absence.",
                "\"No sign of success\" describes the data received, it is no proof of absence.")] + [clip(w, 300) for w in col.warnings[:20]]
    out.append("<ul>%s</ul>" % "".join("<li>%s</li>" % esc(item) for item in limits))
    out.append('<p class="soft">%s</p>' % esc(t("Fichiers lus : ", "Files read: ") + ", ".join(os.path.basename(p) for p in col.archives)))
    verdict = {"critical": "critical", "watch": "attack", "ok": "ok"}[level]
    return page_html(heading, col.host, "\n".join(out), {"machines": len(machines), "verdict": verdict}, version, generated), verdict


def page_head(heading, host, meta, version, generated, policy=""):
    meta = dict(meta, generated=generated.isoformat(timespec="seconds"), host=host, version=version)
    return ["<!DOCTYPE html>", '<html lang="%s">' % t("fr", "en"), "<head>", '<meta charset="utf-8">',
            '<meta name="rlq-update-report" content="%s">' % esc(json.dumps(meta, sort_keys=True), quote=True), *([policy] if policy else []),
            '<meta name="viewport" content="width=device-width, initial-scale=1">', "<title>%s - %s</title>" % (esc(heading), esc(host)),
            "<style>%s</style>" % STYLE, "</head>"]


def page_html(heading, host, body, meta, version, generated):
    return "\n".join(page_head(heading, host, meta, version, generated) + ["<body>", body, "</body>", "</html>", ""])


# --- password, encryption and copy into the container of Odoo ------------------------------------------------------------

def saved_password(path):
    """The password shared with pve-security-audit.py, with its rules (mode 600, 12 characters of four kinds)."""
    try:
        return PVE.read_html_password(path)
    except PVE.CommandError as err:
        raise SummaryError(err)


def cipher_class():
    try:
        return PVE.aes_gcm()
    except PVE.CommandError as err:
        raise SummaryError(err)


def protect(page, password, host, version, generated):
    """The page encrypted on the Proxmox host: in clear, only the date, the host and the version."""
    cipher = cipher_class()
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, PVE.HTML_KDF_ITERATIONS, dklen=32)
    content = cipher(key).encrypt(nonce, page.encode("utf-8", errors="replace"), None)
    data = {name: base64.b64encode(value).decode("ascii") for name, value in (("salt", salt), ("nonce", nonce), ("content", content))}
    data["iterations"] = PVE.HTML_KDF_ITERATIONS
    digest = base64.b64encode(hashlib.sha256(PVE.HTML_UNLOCK_SCRIPT.encode("utf-8")).digest()).decode("ascii")
    policy = '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; script-src \'sha256-%s\'">' % digest
    heading = t("Sommaire des journaux", "Log summary")
    return "\n".join(page_head(heading, host, {"protected": True}, version, generated, policy) + [
        "<body>", '<div class="lock">', "<h1>%s - %s</h1>" % (esc(heading), esc(host)),
        "<p>%s</p>" % esc(t("Généré le %s par %s %s", "Generated on %s by %s %s") % (generated.strftime("%Y-%m-%d %H:%M"), PROGRAM, version)),
        "<p>%s</p>" % esc(t("Ce rapport est protégé par le même mot de passe que l'audit de sécurité.", "This report is protected by the same password as the security audit.")),
        '<label for="password">%s</label>' % esc(t("Mot de passe", "Password")), '<input type="password" id="password" autocomplete="off">',
        '<button type="button" id="open">%s</button>' % esc(t("Ouvrir", "Open")),
        '<p id="error" role="alert" data-wrong="%s" data-https="%s"></p>' % (
            esc(t("Mot de passe incorrect.", "Wrong password.")),
            esc(t("Le navigateur ne peut déchiffrer cette page qu'en HTTPS.", "The browser can decrypt this page over HTTPS only."))),
        "</div>", '<script type="application/json" id="data">%s</script>' % json.dumps(data), "<script>%s</script>" % PVE.HTML_UNLOCK_SCRIPT, "</body>", "</html>", ""])


# $1 folder, $2 group wanted ("" = found: account of the running Odoo, then group of the existing folder, then the group "odoo")
PREPARE = r'''d=$1; g=$2
if [ -L "$d" ]; then echo ERR=link; exit 3; fi
if [ -z "$g" ]; then
  u=$(ps -eo user:64=,args= 2>/dev/null | awk '$1 != "root" && $0 ~ /python[0-9.]* .*odoo(-bin)?( |$)/ {print $1}' | sort | uniq -c | sort -rn | awk 'NR == 1 {print $2}')
  [ -n "$u" ] && g=$(id -gn "$u" 2>/dev/null)
  [ -z "$g" ] && [ -d "$d" ] && g=$(stat -c %G "$d" 2>/dev/null | grep -vxE 'root|UNKNOWN')
  [ -z "$g" ] && g=odoo
fi
if ! getent group "$g" >/dev/null 2>&1; then echo ERR=group; exit 3; fi
mkdir -p -m 750 "$d" && chown "root:$g" "$d" && chmod 750 "$d" || { echo ERR=folder; exit 3; }
rm -f "$d"/.collect-all-advise-*.tmp
echo "GROUP=$g"'''
# $1 folder, $2 temporary name, $3 final name, $4 group, $5 size in bytes, $6 reports kept, $7 host name of the report
FINISH = r'''cd "$1" || { echo ERR=folder; exit 3; }
if [ "$(wc -c < "$2" | tr -d ' ')" != "$5" ]; then rm -f "$2"; echo ERR=size; exit 3; fi
chown "root:$4" "$2" && chmod 640 "$2" && mv -f "$2" "$3" || { rm -f "$2"; echo ERR=folder; exit 3; }
n=0
for f in $(ls -1 | grep -E "^collect-all-advise-$7-[0-9]{8}-[0-9]{6}\.html$" | sort -r); do
  n=$((n + 1)); if [ "$n" -gt "$6" ]; then rm -f "$f"; fi
done
[ "$n" -gt "$6" ] && n=$6
echo "KEPT=$n"'''


def container_step(vmid, script, *arguments):
    done = subprocess.run(["pct", "exec", vmid, "--", "/bin/sh", "-c", script, "sh", *[str(a) for a in arguments]],
                          stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
    values = dict(line.split("=", 1) for line in done.stdout.splitlines() if "=" in line)
    if done.returncode or "ERR" in values:
        raise SummaryError({"link": t("%s est un lien symbolique", "%s is a symbolic link") % HTML_DIR,
                            "group": t("groupe du compte d'Odoo introuvable ; l'indiquer dans ODOO_HTML_GROUP", "group of the account of Odoo not found; give it in ODOO_HTML_GROUP"),
                            "folder": t("écriture impossible dans %s", "cannot write in %s") % HTML_DIR,
                            "size": t("copie incomplète", "incomplete copy")}.get(values.get("ERR"), (done.stderr.strip().splitlines() or ["pct exec: %d" % done.returncode])[-1]))
    return values


def publish(page, vmid, group, keep, host, generated):
    """The page in HTML_DIR of the container: hidden temporary file, size checked, then renamed; the latest pages of this host are kept."""
    short = re.sub(r"[^A-Za-z0-9-]", "-", host.split(".")[0]).strip("-")[:63] or "server"
    name = "%s-%s-%s.html" % (PROGRAM, short, generated.strftime("%Y%m%d-%H%M%S"))
    hidden, data = ".%s.tmp" % name, page.encode("utf-8", errors="replace")
    try:
        group = container_step(vmid, PREPARE, HTML_DIR, group).get("GROUP", "")
        with tempfile.NamedTemporaryFile(prefix=PROGRAM + "-") as handle:
            handle.write(data)
            handle.flush()
            done = subprocess.run(["pct", "push", vmid, handle.name, "%s/%s" % (HTML_DIR, hidden), "--perms", "0600"],
                                  stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=120)
        if done.returncode:
            raise SummaryError((done.stderr.strip().splitlines() or ["pct push: %d" % done.returncode])[-1])
        kept = container_step(vmid, FINISH, HTML_DIR, hidden, name, group, len(data), keep, short).get("KEPT", "?")
    except (OSError, subprocess.SubprocessError) as err:
        raise SummaryError("pct: %s" % err)
    return "%s/%s" % (HTML_DIR, name), group, kept


def add_expected(col, text):
    """KIND:VMID:NAME[:REASON], a running guest: shown as "no log received" when the archives do not hold it."""
    kind, vmid, name, *reason = text.split(":", 3)
    if kind in ("lxc", "vm") and vmid.isdigit():
        col.machine("%s-%s" % (vmid, name), kind).reason = reason[0] if reason else ""


def main():
    global ENGLISH
    parser = argparse.ArgumentParser(prog="_log_summary.py", description="HTML summary of the archives of collect-all-advise.sh")
    parser.add_argument("--evidence", action="append", default=[], metavar="FILE", help="archive *.sqli-evidence.tar.xz")
    parser.add_argument("--expect", action="append", default=[], metavar="KIND:VMID:NAME[:REASON]", help="running guest of the host")
    parser.add_argument("--from", dest="start", metavar="DATE", help='start of the period, local time "YYYY-MM-DD HH:MM:SS"')
    parser.add_argument("--group", default="", help="group of the container that may read the pages (default: found)")
    parser.add_argument("--host-logs", action="append", default=[], metavar="FILE", help="archive *.logs.tar.xz of the Proxmox host")
    parser.add_argument("--host-name", default=socket.gethostname(), metavar="NAME")
    parser.add_argument("--keep", type=int, default=60, metavar="N", help="pages kept per host in the container")
    parser.add_argument("--lang", choices=("fr", "en"), default="fr")
    parser.add_argument("--lxc-logs", action="append", default=[], metavar="FILE", help="archive *.lxc-logs.tar.xz")
    parser.add_argument("--no-protect", action="store_true", help="page in clear in the container")
    parser.add_argument("--offsite", default="", metavar="USER@HOST", help="the archives of this run were copied there, append-only")
    parser.add_argument("--odoo-lxc", default="", metavar="N", help="container of Odoo that receives the page")
    parser.add_argument("--output", default="", metavar="FILE", help="write the page in clear in this file (mode 600)")
    parser.add_argument("--password-file", default=PVE.HTML_PASSWORD_FILE, metavar="FILE")
    parser.add_argument("--program-version", default="", metavar="VERSION")
    parser.add_argument("--set-password", action="store_true", help="set or change the password, then exit")
    parser.add_argument("--to", dest="end", metavar="DATE")
    parser.add_argument("--vm-logs", action="append", default=[], metavar="FILE", help="archive *.vm-logs.tar.xz")
    args = parser.parse_args()
    ENGLISH = args.lang == "en"
    ATTACK.LANG = PVE.LANG = args.lang
    try:
        if args.set_password:
            if not sys.stdin.isatty():
                raise SummaryError(t("--html-odoo-password : terminal requis", "--html-odoo-password: terminal required"))
            if not PVE.set_html_password(args.password_file):
                raise SummaryError(t("mot de passe non enregistré", "password not saved"))
            return 0
        if not args.output and not args.odoo_lxc:
            parser.error("--output or --odoo-lxc expected")
        if args.odoo_lxc and not args.odoo_lxc.isdigit():
            parser.error("--odoo-lxc: number expected")
        try:
            end = dt.datetime.fromisoformat(args.end) if args.end else dt.datetime.now()
            start = dt.datetime.fromisoformat(args.start) if args.start else end - dt.timedelta(days=2)
        except ValueError:
            parser.error("--from, --to: YYYY-MM-DD HH:MM:SS expected")
        password = ""
        if args.odoo_lxc and not args.no_protect:               # checked before the long reading
            password = saved_password(args.password_file)
            cipher_class()
        col = Collection(start, end)
        col.host = args.host_name
        col.offsite = args.offsite
        col.machine(args.host_name, "host")
        for text in args.expect:
            add_expected(col, text)
        for kind, paths in (("host", args.host_logs), ("lxc", args.lxc_logs), ("vm", args.vm_logs), ("evidence", args.evidence)):
            for path in paths:
                read_archive(col, path, kind)
        generated = dt.datetime.now().astimezone()
        page, verdict = render(col, args.program_version, generated)
        if args.output:
            descriptor = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(descriptor, "w", encoding="utf-8", errors="replace") as handle:
                handle.write(page)
            print("[OK] " + t("rapport HTML", "HTML report") + " : %s (%s)" % (args.output, verdict))
        if args.odoo_lxc:
            if password:
                page = protect(page, password, args.host_name, args.program_version, generated)
            where, group, kept = publish(page, args.odoo_lxc, args.group, args.keep, args.host_name, generated)
            print("[OK] " + t("rapport HTML pour Odoo : conteneur %s, %s (groupe %s, %s rapport(s) conservé(s)) ; menu RLQ > Sommaire des logs",
                              "HTML report for Odoo: container %s, %s (group %s, %s report(s) kept); menu RLQ > Log summary") % (args.odoo_lxc, where, group, kept))
    except (SummaryError, OSError) as err:
        print("[ATTN] --html-odoo : %s" % err, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
