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
# linux-scores.py - daily health score (100 % to 0 %) of every Linux server (Proxmox host, LXC, VM), from the logs collected by
# collect-all-advise.sh. Run it AFTER the collection: it reads the archives of the collection (default: /var/lib/collect-all-advise).
#   * Reads the archives *.logs.tar.xz (the logs of the Proxmox host) and *.lxc-logs.tar.xz (the logs of each LXC container), or a
#     folder extracted from them (one sub-folder per host). Per host: the Linux logs (syslog, auth.log, kern.log, messages), the
#     fail2ban log, the nginx access logs, the Odoo application logs (app-log-live-YYYY-MM-DD.log, as in app-log-live.py) and the
#     PostgreSQL logs. Days are the local days written in the logs. A line present in several archives is counted once.
#   * Each day starts at 100 % and loses points (each cause capped, see the report method):
#       nginx : HTTP 5xx answers, attack requests (SQL injection families of sqli-investigate.py), 444 probes;
#       fail2ban : bans; Linux : failed SSH logins, system errors (out of memory, I/O errors, segfaults, failed units);
#       Odoo (logic of app-log-live.py) : HTTP 5xx answers of Odoo, slow requests (SQL time + Python time >= 5 s, as --slow of
#       app-log-live), ERROR / CRITICAL / tracebacks; PostgreSQL : ERROR lines. A day without any log of a host is "n/d", never 100.
#   * Lynis (lynis audit system) runs on every host of HOSTS by default: local, LXC (pct exec) or VM (ssh with sudo -n). Lynis is
#     installed on the host when it is missing (--no-install refuses). The hardening index is a static state, shown beside the scores.
#   * Writes, only in --output (default /var/lib/linux-scores): scores.tsv, linux-scores.html (one self-contained file with links),
#     lynis/HOST.dat. Never bans, never restarts a service, never changes the configuration of a server.
# Configuration (common rule): /etc/default/linux-scores.conf THEN ~/.linux-scores.conf (the last one wins; keys DAYS, HOSTS, HTML,
# INPUT, LANGUAGE, OUTPUT, YEAR); -c/--config: that file ALONE; the command line takes priority.
#
# Usage:
#   linux-scores.py                                      after collect-all-advise.sh: archives of /var/lib/collect-all-advise
#   linux-scores.py --input DIR --days 14                a folder of collected logs, the last 14 days
#   linux-scores.py --no-lynis                           without the Lynis audit (the stored reports are read)
#   linux-scores.py --config-merge                       rewrite the configuration file from the new default, keeping the values
#   --changelog, --config FILE, --config-merge, --days N, --html FILE, --input PATH, --lang fr|en, --no-color, --no-install,
#   --no-lynis, --output DIR, --version, --year YYYY

import argparse
import collections
import datetime as dt
import gzip
import lzma
import html
import importlib.util
import os
import re
import shlex
import shutil
import signal
import subprocess
import sys
import tarfile
import time
import urllib.parse

__version__ = "0.3.20261129.215500"

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
SCRIPT_NAME = os.path.splitext(os.path.basename(__file__))[0]
CHANGELOG_FILE = os.path.join(SCRIPT_DIR, "CHANGELOG.md")
DEFAULT_INPUT = "/var/lib/collect-all-advise"
DEFAULT_OUTPUT = "/var/lib/linux-scores"
LYNIS_REPORT = "/var/lib/linux-scores/lynis-report.dat"          # on each host, not used when the output is local only
LYNIS_LOG = "/var/log/lynis.log"
LYNIS_TIMEOUT_S = 1200
ARCHIVE_MAX_AGE_H = 36              # older collection: a warning (run collect-all-advise.sh first)
ODOO_SLOW_S = 5.0                   # same default as app-log-live.py --slow
TRUE_WORDS = ("1", "true", "yes", "oui", "on", "vrai")
ANSI_RE = re.compile(r"\x1b\[[0-9;]*m")

MONTHS = {"Jan": 1, "Feb": 2, "Mar": 3, "Apr": 4, "May": 5, "Jun": 6, "Jul": 7, "Aug": 8, "Sep": 9, "Oct": 10, "Nov": 11, "Dec": 12}
ATTACK_FAMILIES = [                 # the families of sqli-investigate.py, searched in the DECODED URL
    ("union", re.compile(r"union(?:\s|/\*.*?\*/)+(?:all(?:\s)+)?select", re.I | re.S)),
    ("error", re.compile(r"\b(?:extractvalue|updatexml)\s*\(|\bconcat\s*\(\s*0x|\belt\s*\(\s*\d+\s*=", re.I)),
    ("order-by", re.compile(r"order\s+by\s+\d+", re.I)),
    ("boolean", re.compile(r"['\")]\s*(?:and|or)\s|\b(?:and|or)\s+\(?\s*\d+\s*=\s*\d+|\b(?:and|or)\s*\(\s*'[^']*'\s*=", re.I)),
    ("time", re.compile(r"\b(?:sleep|benchmark|pg_sleep)\s*\(", re.I)),
    ("schema", re.compile(r"information_schema|load_file\s*\(|into\s+(?:out|dump)file", re.I)),
]
ACCESS_RE = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<url>\S*)[^"]*" (?P<status>\d{3})')
F2B_DATE_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}) \d{2}:\d{2}:\d{2}")
F2B_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}) \d{2}:\d{2}:\d{2}[,.]\d+\s.*?\[([^\]]+)\]\s+(Ban|Unban)\s+(\S+)")
SYSLOG_RE = re.compile(r"^([A-Z][a-z]{2})\s+(\d{1,2}) \d{2}:\d{2}:\d{2} ")
SSH_FAIL_RE = re.compile(r"Failed password|Invalid user|authentication failure", re.I)
SYS_ERR_RE = re.compile(r"out of memory|killed process|i/o error|buffer i/o error|ext4-fs error|\bbug:|soft lockup|hung task|"
                        r"segfault|kernel panic|failed with result|failed to start", re.I)
SYSTEM_NAME_RE = re.compile(r"^(syslog|auth\.log|kern\.log|messages)(\.|$)")
ODOO_NAME_RE = re.compile(r"^app-log-live-(?:[a-z0-9]+-)?\d{4}-\d{2}-\d{2}\.log(?:\.gz|\.xz)?$")   # not the -print-* files
ODOO_HTTP_RE = re.compile(r"HTTP/\d\.\d (\d{3})\s+\S+\s+(\d+)\s+([\d.]+)\s+([\d.]+)")           # code, size, SQL s, Python s
ODOO_ERROR_RE = re.compile(r"\s(?:ERROR|CRITICAL)\s|Traceback \(most recent call last\)")
PG_ERROR_RE = re.compile(r" ERROR: ")
DATE_START_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})[ T]")
LYNIS_INDEX_RE = re.compile(r"^hardening_index=(\d+)")
COLORS = {"bold": "\x1b[1m", "cyan": "\x1b[36m", "green": "\x1b[32m", "yellow": "\x1b[33m", "red": "\x1b[31m", "off": "\x1b[0m"}
SCHEMA = {                          # configuration key: (argparse destination, type)
    "DAYS": ("days", int),
    "HOSTS": ("hosts", str),
    "HTML": ("html", str),
    "INPUT": ("input", str),
    "LANGUAGE": ("lang", str),
    "OUTPUT": ("output", str),
    "YEAR": ("year", int),
}
LANGUAGE = "fr"
COLOR = False
NOTES = []                          # warnings collected while reading (shown at the end)


def say(fr, en):
    """Every message the user reads, in the chosen language (French by default; the code, options and changelog are in English)."""
    return en if LANGUAGE == "en" else fr


def paint(text, *styles):
    if not COLOR:
        return text
    return "".join(COLORS[s] for s in styles) + text + COLORS["off"]


def status_tag(kind):
    """[OK], [ATTN], [FAIL], [trace]: the tags of the repository (no special character)."""
    label, style = {"ok": ("[OK]", "green"), "attn": ("[ATTN]", "yellow"), "fail": ("[FAIL]", "red"), "trace": ("[trace]", "cyan")}[kind]
    return paint(label, style, "bold")


def eprint(*args):
    print(*args, file=sys.stderr, flush=True)


def load_module(name):
    """Shared module of apps/ (None if absent)."""
    path = os.path.join(SCRIPT_DIR, "apps", name + ".py")
    if not os.path.isfile(path):
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def parse_targets(text):
    """HOSTS="name=target,name=target": target is local, pct:VMID or ssh:USER@HOST."""
    targets = []
    for item in [part.strip() for part in (text or "").split(",") if part.strip()]:
        if "=" not in item:
            raise ValueError(say(f"HOSTS : entrée sans '=' : {item}", f"HOSTS: entry without '=': {item}"))
        name, target = (part.strip() for part in item.split("=", 1))
        if target != "local" and not re.match(r"^(pct:\d+|ssh:\S+@\S+)$", target):
            raise ValueError(say(f"HOSTS : cible inconnue pour {name} : {target}", f"HOSTS: unknown target for {name}: {target}"))
        targets.append((name, target))
    return targets


def slug(text):
    return re.sub(r"[^\w.-]", "_", text)


# --- classification of the log files (same rule for the folders and for the archives) ---------------------------------------

def classify(rel):
    """Kind of log of a path relative to the host ("var/log/nginx/x-access.log.1"), or None: nginx, f2b, system, odoo, pg."""
    path = "/" + rel.replace(os.sep, "/").lstrip("/")
    name = os.path.basename(path)
    if "/log/" not in path:
        return None
    if "access.log" in name and "/nginx/" in path:
        return "nginx"
    if name.startswith("fail2ban.log"):
        return "f2b"
    if SYSTEM_NAME_RE.match(name):
        return "system"
    if ODOO_NAME_RE.match(name):
        return "odoo"
    if "/postgresql/" in path and name.startswith("postgresql") and ".log" in name:
        return "pg"
    return None


def read_lines(opener_source, label):
    """Lines of a file object (plain or gzip, text mode is decided by the caller); an unreadable file gives a note."""
    try:
        for raw in opener_source:
            yield raw.rstrip("\n") if isinstance(raw, str) else raw.decode("utf-8", "replace").rstrip("\n")
    except (OSError, EOFError, tarfile.TarError) as error:
        NOTES.append(f"{label}: {error}")


def file_lines(path):
    opener = gzip.open if path.endswith(".gz") else lzma.open if path.endswith(".xz") else open
    try:
        with opener(path, "rt", encoding="utf-8", errors="replace") as handle:
            for line in handle:
                yield line.rstrip("\n")
    except OSError as error:
        NOTES.append(f"{path}: {error}")


def new_day():
    return collections.Counter({"requests": 0, "http5xx": 0, "probes444": 0, "attacks": 0, "bans": 0, "ssh_fail": 0, "sys_err": 0,
                                "odoo_5xx": 0, "odoo_slow": 0, "odoo_errors": 0, "pg_errors": 0})


class HostState:
    """Counts of one host, per local day, and the details shown in the report."""

    def __init__(self, name):
        self.name = name
        self.days = collections.defaultdict(new_day)
        self.details = collections.defaultdict(lambda: {"families": collections.Counter(), "attack_ips": collections.Counter(),
                                                        "banned": [], "errors": [], "odoo_samples": [], "slow": 0})
        self.files = collections.Counter()
        self.seen = {}                  # (kind, line) -> file: the same line in two files (two archives, default and vhost logs) counts once

    def take(self, kind, line, file_key):
        key = hash((kind, line))
        if key in self.seen and self.seen[key] != file_key:
            return False
        self.seen.setdefault(key, file_key)
        return True

    def feed(self, kind, line, file_key, year):
        """One line of a log of this host (kind given by classify)."""
        if not line or not self.take(kind, line, file_key):
            return
        if kind == "nginx":
            self._nginx(line)
        elif kind == "f2b":
            self._f2b(line)
        elif kind == "system":
            self._system(line, year)
        elif kind == "odoo":
            self._odoo(ANSI_RE.sub("", line))
        elif kind == "pg":
            self._pg(line)

    def _nginx(self, line):
        match = ACCESS_RE.match(line)
        if not match:
            return
        day_part = match.group("ts").split(":", 1)[0].split("/")          # "29/Nov/2026", English month names read by hand
        if len(day_part) != 3 or day_part[1] not in MONTHS:
            return
        try:
            day = dt.date(int(day_part[2]), MONTHS[day_part[1]], int(day_part[0])).isoformat()
        except ValueError:
            return
        counter = self.days[day]
        status = int(match.group("status"))
        counter["requests"] += 1
        if 500 <= status <= 599:
            counter["http5xx"] += 1
        if status == 444:
            counter["probes444"] += 1
        decoded = urllib.parse.unquote_plus(match.group("url"))
        families = [name for name, pattern in ATTACK_FAMILIES if pattern.search(decoded)]
        if families:
            counter["attacks"] += 1
            self.details[day]["attack_ips"][match.group("ip")] += 1
            self.details[day]["families"].update(families)

    def _f2b(self, line):
        stamp = F2B_DATE_RE.match(line)
        if not stamp:
            return
        day = stamp.group(1)
        self.days[day]                              # a day with a fail2ban log counts, even without a ban
        match = F2B_RE.match(line)
        if match and match.group(3) == "Ban":
            self.days[day]["bans"] += 1
            if len(self.details[day]["banned"]) < 200:
                self.details[day]["banned"].append(f"{match.group(2)} {match.group(4)}")

    def _system(self, line, year):
        match = SYSLOG_RE.match(line)
        if not match or match.group(1) not in MONTHS:
            return
        try:
            day = dt.date(year, MONTHS[match.group(1)], int(match.group(2))).isoformat()
        except ValueError:
            return
        self.days[day]                              # a day with a system log counts, even without an event
        if SSH_FAIL_RE.search(line):
            self.days[day]["ssh_fail"] += 1
        if SYS_ERR_RE.search(line):
            self.days[day]["sys_err"] += 1
            if len(self.details[day]["errors"]) < 10:
                self.details[day]["errors"].append(line[:300])

    def _odoo(self, line):
        """app-log-live logic: a request line "HTTP/1.1 CODE - SIZE SQL-s PYTHON-s", an ERROR / CRITICAL line, a traceback."""
        stamp = DATE_START_RE.match(line)
        if not stamp:
            return
        day = stamp.group(1)
        self.days[day]
        match = ODOO_HTTP_RE.search(line)
        if match:
            code = int(match.group(1))
            if 500 <= code <= 599:
                self.days[day]["odoo_5xx"] += 1
                self._sample(day, line)
            if float(match.group(3)) + float(match.group(4)) >= ODOO_SLOW_S:
                self.days[day]["odoo_slow"] += 1
                self.details[day]["slow"] += 1
        elif ODOO_ERROR_RE.search(line):
            self.days[day]["odoo_errors"] += 1
            self._sample(day, line)

    def _pg(self, line):
        stamp = DATE_START_RE.match(line)
        if stamp and PG_ERROR_RE.search(line):
            self.days[stamp.group(1)]["pg_errors"] += 1
            self._sample(stamp.group(1), line, pg=True)

    def _sample(self, day, line, pg=False):
        samples = self.details[day]["odoo_samples"]
        if len(samples) < 10:
            samples.append(("PostgreSQL: " if pg else "Odoo: ") + line[:300])


def penalties(counter):
    """Points lost per cause (each capped; the total is capped at 100 points)."""
    lost = {}
    if counter["requests"] >= 20:
        lost["nginx_5xx"] = min(25.0, 250.0 * counter["http5xx"] / counter["requests"])
    lost["attacks"] = min(30.0, 3.0 * counter["attacks"])
    lost["bans"] = min(15.0, 3.0 * counter["bans"])
    lost["ssh_fail"] = min(15.0, counter["ssh_fail"] / 20.0)
    lost["sys_err"] = min(20.0, 5.0 * counter["sys_err"])
    lost["probes_444"] = min(10.0, counter["probes444"] / 100.0)
    lost["odoo_5xx"] = min(20.0, 4.0 * counter["odoo_5xx"])
    lost["odoo_slow"] = min(10.0, 1.0 * counter["odoo_slow"])
    lost["odoo_errors"] = min(15.0, counter["odoo_errors"] / 5.0)
    lost["pg_errors"] = min(10.0, counter["pg_errors"] / 10.0)
    return lost


def score_of(counter):
    return max(0, round(100 - sum(penalties(counter).values())))


def parse_lynis(text):
    """hardening index, warnings and suggestions of a Lynis report.dat."""
    result = {"index": None, "warnings": [], "suggestions": []}
    for line in text.splitlines():
        match = LYNIS_INDEX_RE.match(line)
        if match:
            result["index"] = int(match.group(1))
        elif line.startswith("warning[]="):
            result["warnings"].append(line.split("=", 1)[1].split("|", 1)[0])
        elif line.startswith("suggestion[]="):
            result["suggestions"].append(line.split("=", 1)[1].split("|", 1)[0])
    return result


# --- reading the collection -----------------------------------------------------------------------------------------------

def collection_archives(path):
    """Archives of the collection: *.logs.tar.xz (Proxmox host) and *.lxc-logs.tar.xz (containers), newest first."""
    if os.path.isfile(path):
        return [path]
    found = []
    for name in os.listdir(path):
        if name.endswith(".logs.tar.xz") or name.endswith(".lxc-logs.tar.xz"):
            found.append(os.path.join(path, name))
    return sorted(found, key=os.path.getmtime, reverse=True)


def host_of_archive(path):
    """collect-all-advise.HOST.DATE.logs.tar.xz -> HOST (the Proxmox host logs); containers come from the members."""
    name = os.path.basename(path)
    if name.endswith(".lxc-logs.tar.xz"):
        return None
    parts = name.split(".")
    return parts[1] if len(parts) > 2 else name


def ingest_archives(archives, hosts, year, warnings):
    for file_index, archive in enumerate(archives):
        host_name = host_of_archive(archive)
        try:
            with tarfile.open(archive, "r:xz") as tar:
                for member in tar:
                    if not member.isfile():
                        continue
                    name = member.name[2:] if member.name.startswith("./") else member.name    # tar -tJf shows "./"
                    parts = name.split("/", 1)
                    if host_name is None:                             # lxc-logs: "102-yuno/var/log/..."
                        if len(parts) < 2:
                            continue
                        host, rel = parts[0], parts[1]
                    else:                                             # logs: "log/..." (the Proxmox host)
                        host, rel = host_name, name
                    kind = classify(rel)
                    if kind is None:
                        continue
                    state = hosts.setdefault(host, HostState(host))
                    state.files[kind] += 1
                    stream = tar.extractfile(member)
                    if stream is None:
                        continue
                    if member.name.endswith(".gz"):                   # rotated logs are compressed inside the archive too (gzip, or xz since 1.25)
                        stream = gzip.GzipFile(fileobj=stream)
                    elif member.name.endswith(".xz"):
                        stream = lzma.LZMAFile(stream)
                    lines = (raw.decode("utf-8", "replace").rstrip("\n") for raw in stream)
                    file_key = (file_index, member.name)
                    for line in read_lines(lines, f"{archive}:{member.name}"):
                        state.feed(kind, line, file_key, year)
        except (tarfile.TarError, OSError, EOFError) as error:
            warnings.append(say(f"archive illisible : {archive} ({error})", f"unreadable archive: {archive} ({error})"))


def ingest_folders(root, hosts, year, warnings):
    """Folder mode: each sub-folder is a host; the root is a host itself when it holds a log folder."""
    candidates = {}
    if os.path.isdir(os.path.join(root, "log")) or os.path.isdir(os.path.join(root, "var")):
        candidates[os.path.basename(os.path.normpath(root))] = root
    for entry in sorted(os.listdir(root)):
        path = os.path.join(root, entry)
        if os.path.isdir(path) and entry not in ("log", "var"):
            candidates[entry] = path
    for host, folder in candidates.items():
        state = hosts.setdefault(host, HostState(host))
        for dirpath, _dirs, files in os.walk(folder):
            for name in sorted(files):
                full = os.path.join(dirpath, name)
                rel = os.path.relpath(full, folder)
                kind = classify(rel)
                if kind is None:
                    continue
                state.files[kind] += 1
                for line in file_lines(full):
                    state.feed(kind, line, full, year)
    if not candidates:
        warnings.append(say(f"aucun dossier d'hôte dans {root}", f"no host folder in {root}"))


# --- Lynis ----------------------------------------------------------------------------------------------------------------

def remote_command(target, command):
    """(return code, stdout) of a shell command on a target: local, LXC (pct exec) or VM (ssh with sudo -n)."""
    if target == "local":
        argv = ["sh", "-c", command] if os.geteuid() == 0 else ["sudo", "-n", "sh", "-c", command]
    elif target.startswith("pct:"):
        argv = ["pct", "exec", target[4:], "--", "sh", "-c", command]
    else:
        argv = ["ssh", "-o", "BatchMode=yes", target[4:], "sudo", "-n", "sh", "-c", shlex.quote(command)]
    try:
        completed = subprocess.run(argv, capture_output=True, text=True, timeout=LYNIS_TIMEOUT_S, check=False)
    except (OSError, subprocess.TimeoutExpired) as error:
        return 127, str(error)
    return completed.returncode, completed.stdout


def run_lynis(name, target, install, output_dir):
    """Lynis on one host: installed when missing (unless install is False); the report is stored in the output folder."""
    code, _out = remote_command(target, "command -v lynis >/dev/null 2>&1")
    if code != 0:
        if not install:
            print(f"  {status_tag('fail')} {name}: " + say("lynis absent (--no-install l'interdit)", "lynis missing (--no-install forbids it)"))
            return None
        code, out = remote_command(target, "DEBIAN_FRONTEND=noninteractive apt-get install -y lynis >/dev/null 2>&1 && echo INSTALLED")
        if "INSTALLED" not in out:
            print(f"  {status_tag('fail')} {name}: " + say("installation de lynis impossible", "lynis installation failed"))
            return None
        print(f"  {status_tag('attn')} {name}: " + say("lynis installé", "lynis installed"))
    audit = (f"lynis audit system --quick --no-colors --logfile {LYNIS_LOG} --report-file {LYNIS_REPORT} >/dev/null 2>&1; "
             f"cat {LYNIS_REPORT}")
    code, out = remote_command(target, audit)
    parsed = parse_lynis(out) if code == 0 else None
    if not parsed or parsed["index"] is None:
        print(f"  {status_tag('fail')} {name}: " + say("rapport Lynis absent ou illisible", "Lynis report missing or unreadable"))
        return None
    folder = os.path.join(output_dir, "lynis")
    os.makedirs(folder, exist_ok=True)
    with open(os.path.join(folder, slug(name) + ".dat"), "w", encoding="utf-8") as handle:
        handle.write(out)
    print(f"  {status_tag('ok')} {name}: " + say(
        f"indice de durcissement {parsed['index']}, {len(parsed['warnings'])} avertissement(s), {len(parsed['suggestions'])} suggestion(s)",
        f"hardening index {parsed['index']}, {len(parsed['warnings'])} warning(s), {len(parsed['suggestions'])} suggestion(s)"))
    return parsed


# --- report ---------------------------------------------------------------------------------------------------------------

def band(score):
    if score is None:
        return "nd"
    if score >= 80:
        return "good"
    return "warn" if score >= 50 else "bad"


def write_tsv(path, rows):
    with open(path, "w", encoding="utf-8") as handle:
        handle.write("host\tdate\tscore\trequests\tnginx_5xx\tattacks\tbans\tssh_fail\tsys_err\tprobes_444\t"
                     "odoo_5xx\todoo_slow\todoo_errors\tpg_errors\n")
        for row in rows:
            handle.write("\t".join(str(value) for value in row) + "\n")


def build_html(hosts, lynis, period, generated, year_used):
    """One self-contained HTML file: summary, a section per host with its days, the details of the days with penalties, links."""
    def cell(score):
        if score is None:
            return '<span class="nd">n/d</span>'
        return f'<span class="{band(score)}">{score} %</span>'

    def anchor(*parts):
        return re.sub(r"[^a-z0-9]+", "-", "-".join(parts).lower()).strip("-")

    out = [f"""<!DOCTYPE html>
<html lang="fr"><head><meta charset="utf-8">
<title>linux-scores - {html.escape(period[0] if period else 'n/d')} / {html.escape(period[-1] if period else 'n/d')}</title>
<style>
body{{font-family:system-ui,sans-serif;margin:24px;color:#1d1d1f;background:#fafafa}}
h1{{font-size:1.5em}} h2{{font-size:1.2em;margin-top:32px;border-bottom:2px solid #ddd;padding-bottom:4px}}
table{{border-collapse:collapse;margin:8px 0 16px;background:#fff}} th,td{{border:1px solid #ddd;padding:4px 8px;text-align:right;font-size:0.9em}}
th{{background:#f0f0f0}} td.l,th.l{{text-align:left}}
.good{{color:#0a7d33;font-weight:600}} .warn{{color:#a86b00;font-weight:600}} .bad{{color:#b00020;font-weight:700}}
.nd{{color:#888}} .small{{font-size:0.85em;color:#555}} nav a{{margin-right:12px}} pre{{white-space:pre-wrap;font-size:0.8em}}
</style></head><body>
<h1>linux-scores - rapport de santé des serveurs</h1>
<p class="small">Généré le {html.escape(generated)} (heure locale). Période : {html.escape(period[0] if period else 'n/d')}
au {html.escape(period[-1] if period else 'n/d')}. Année des lignes syslog : {year_used}. Pointage : 100 % au départ, moins les
pénalités décrites en bas de page ; "n/d" = aucun journal pour ce jour.</p>
<nav class="small">Sommaire : """]
    out.append(" ".join(f'<a href="#{anchor("h", name)}">{html.escape(name)}</a>' for name in hosts))
    out.append("</nav>")

    out.append("<h2>Résumé du dernier jour</h2><table><tr><th class='l'>Hôte</th><th>Pointage</th><th>Indice Lynis</th>"
               "<th>Avertissements Lynis</th><th>Jours sans données</th></tr>")
    for name, state in hosts.items():
        last = next((d for d in reversed(period) if state.days.get(d)), None)
        lynis_info = lynis.get(name)
        missing = sum(1 for d in period if not state.days.get(d))
        index = lynis_info["index"] if lynis_info and lynis_info["index"] is not None else "n/d"
        warnings_count = len(lynis_info["warnings"]) if lynis_info else "n/d"
        score = score_of(state.days[last]) if last else None
        out.append(f"<tr><td class='l'><a href='#{anchor('h', name)}'>{html.escape(name)}</a></td><td>{cell(score)}</td>"
                   f"<td>{index}</td><td>{warnings_count}</td><td>{missing}</td></tr>")
    out.append("</table>")

    for name, state in hosts.items():
        out.append(f"<h2 id='{anchor('h', name)}'>{html.escape(name)}</h2>")
        out.append("<p class='small'>Journaux lus (fichiers) : " + ", ".join(
            f"{kind} {count}" for kind, count in sorted(state.files.items())) + "</p>")
        out.append("<table><tr><th class='l'>Jour</th><th>Pointage</th><th>Requêtes</th><th>5xx nginx</th><th>Attaques</th>"
                   "<th>Bannissements</th><th>Échecs SSH</th><th>Erreurs système</th><th>Sondes 444</th>"
                   "<th>Odoo 5xx</th><th>Odoo lentes</th><th>Odoo erreurs</th><th>PostgreSQL erreurs</th></tr>")
        for day in period:
            counter = state.days.get(day)
            row_id = anchor("d", name, day)
            if not counter:
                out.append(f"<tr id='{row_id}'><td class='l'>{day}</td><td>{cell(None)}</td><td colspan='11'></td></tr>")
                continue
            out.append(f"<tr id='{row_id}'><td class='l'><a href='#{row_id}'>{day}</a></td><td>{cell(score_of(counter))}</td>"
                       f"<td>{counter['requests']}</td><td>{counter['http5xx']}</td><td>{counter['attacks']}</td>"
                       f"<td>{counter['bans']}</td><td>{counter['ssh_fail']}</td><td>{counter['sys_err']}</td>"
                       f"<td>{counter['probes444']}</td><td>{counter['odoo_5xx']}</td><td>{counter['odoo_slow']}</td>"
                       f"<td>{counter['odoo_errors']}</td><td>{counter['pg_errors']}</td></tr>")
        out.append("</table>")

        for day in reversed([d for d in period if state.days.get(d) and score_of(state.days[d]) < 100]):
            detail = state.details.get(day, {})
            causes = ", ".join(f"{key} -{value:.1f}" for key, value in penalties(state.days[day]).items() if value > 0)
            out.append(f"<h3 id='{anchor('d', name, day)}-detail'><a href='#{anchor('d', name, day)}'>{day}</a> : {html.escape(causes)}</h3>")
            if detail.get("families"):
                out.append("<p class='small'>Familles d'attaque : " + html.escape(", ".join(
                    f"{k} ({v})" for k, v in detail["families"].most_common())) + "</p>")
            if detail.get("attack_ips"):
                links = [f"<a href='https://rdap.org/ip/{urllib.parse.quote(ip)}' rel='noopener'>{html.escape(ip)}</a> ({n})"
                         for ip, n in detail["attack_ips"].most_common(10)]
                out.append("<p class='small'>Adresses attaquantes (RDAP) : " + ", ".join(links) + "</p>")
            if detail.get("banned"):
                out.append("<p class='small'>Bannissements : " + html.escape("; ".join(detail["banned"][:50])) + "</p>")
            if detail.get("slow"):
                out.append(f"<p class='small'>Requêtes Odoo lentes (SQL + Python >= {ODOO_SLOW_S:g} s) : {detail['slow']}</p>")
            if detail.get("odoo_samples"):
                out.append("<pre>" + html.escape("\n".join(detail["odoo_samples"])) + "</pre>")
            if detail.get("errors"):
                out.append("<pre>" + html.escape("\n".join(detail["errors"])) + "</pre>")
        lynis_info = lynis.get(name)
        if lynis_info and lynis_info["suggestions"]:
            out.append("<h3>Suggestions Lynis</h3><ul class='small'>" + "".join(
                f"<li>{html.escape(s)}</li>" for s in lynis_info["suggestions"][:40]) + "</ul>")

    out.append("""<h2>Méthode</h2>
<p class="small">Pénalités par jour, chacune plafonnée (le total ramené à 0 au minimum) : 5xx nginx (25 points au plus, seulement à partir de
20 requêtes) ; requêtes d'injection (3 points chacune, 30 au plus) ; bannissements fail2ban (3 chacun, 15 au plus) ; échecs SSH
(1 point par 20, 15 au plus) ; erreurs système (5 chacune, 20 au plus) ; sondes 444 (1 point par 100, 10 au plus) ;
5xx Odoo (4 points chacune, 20 au plus) ; requêtes Odoo lentes, SQL + Python >= 5 s (1 point chacune, 10 au plus) ;
erreurs ERROR / CRITICAL d'Odoo (1 point par 5, 15 au plus) ; erreurs PostgreSQL (1 point par 10, 10 au plus).
Une requête d'injection est une requête dont l'URL décodée contient une famille connue (union, error, order-by, boolean, time, schema).
Un pointage élevé ne prouve pas l'absence d'injection : seul le côté PostgreSQL peut le montrer (sqli-investigate, odoo-sql-maint).</p>
</body></html>""")
    return "".join(out)


# --- command line ---------------------------------------------------------------------------------------------------------

def show_changelog():
    signal.signal(signal.SIGPIPE, signal.SIG_DFL)
    try:
        with open(CHANGELOG_FILE, encoding="utf-8") as f:
            lines = f.read().splitlines()
    except OSError:
        eprint(f"Changelog not found: {CHANGELOG_FILE}")
        return 1
    section, inside = [], False
    for line in lines:
        if line.startswith("## "):
            if inside:
                break
            inside = line[3:].strip() == SCRIPT_NAME + ".py"
            if inside:
                section.append(line)
        elif inside:
            section.append(line)
    text = "\n".join(section) + "\n" if section else f"No entry for {SCRIPT_NAME}.py in {CHANGELOG_FILE}\n"
    if sys.stdout.isatty():
        text = re.sub(r"(\d+\.\d+\.\d{8}\.\d{6})", "\x1b[1;36m\\1\x1b[0m", text)
    try:
        sys.stdout.write(text)
        sys.stdout.flush()
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
    return 0


class SortedHelp(argparse.HelpFormatter):
    """Options in ALPHABETICAL ORDER (long name, without the dashes)."""
    @staticmethod
    def _key(action):
        names = action.option_strings or [action.dest]
        return names[-1].lstrip("-").lower()

    def add_usage(self, usage, actions, groups, prefix=None):
        return super().add_usage(usage, actions if groups else sorted(actions, key=self._key), groups, prefix)

    def add_arguments(self, actions):
        return super().add_arguments(sorted(actions, key=self._key))


def build_parser():
    parser = argparse.ArgumentParser(prog=SCRIPT_NAME + ".py", formatter_class=SortedHelp,
                                     description="Daily health score (100 % to 0 %) of the Linux servers, from the logs collected "
                                                 "by collect-all-advise.sh, with the Lynis hardening index.")
    parser.add_argument("--changelog", action="store_true", help="Display the changelog of this program")
    parser.add_argument("-c", "--config", default=None, metavar="FILE", help="Read this configuration file ALONE")
    parser.add_argument("--config-merge", action="store_true",
                        help="Rewrite the configuration file from the new default configuration, keeping the values already set; "
                             "the old file is first copied to FILE.bak-YYYYMMDD-HHMMSS. Then exit")
    parser.add_argument("--days", type=int, default=None, metavar="N", help="Only the last N days of the logs (default: all)")
    parser.add_argument("--html", default=None, metavar="FILE", help=f"HTML report (default: {DEFAULT_OUTPUT}/linux-scores.html)")
    parser.add_argument("--input", default=None, metavar="PATH",
                        help=f"Archives of the collection, or a folder of extracted logs (default: {DEFAULT_INPUT})")
    parser.add_argument("--lang", choices=["fr", "en"], default=None, help="Language of the messages (fr or en)")
    parser.add_argument("--no-color", action="store_true", help="No colours in the terminal output")
    parser.add_argument("--no-install", action="store_true", help="Never install Lynis on a host where it is missing")
    parser.add_argument("--no-lynis", action="store_true", help="No Lynis audit: the reports stored in the output folder are read")
    parser.add_argument("--output", default=None, metavar="DIR", help=f"Folder of the results (default: {DEFAULT_OUTPUT})")
    parser.add_argument("--version", action="version", version=f"{SCRIPT_NAME}.py version {__version__}")
    parser.add_argument("--year", type=int, default=None, metavar="YYYY",
                        help="Year of the syslog lines, which carry none (default: YEAR of the configuration, else this year)")
    return parser


def main(argv=None):
    global LANGUAGE, COLOR
    parser = build_parser()
    args = parser.parse_args(sys.argv[1:] if argv is None else argv)
    if args.changelog:
        return show_changelog()

    config_module = load_module("_config")
    if config_module is None:
        eprint(say("[FAIL] apps/_config.py absent : configuration impossible.", "[FAIL] apps/_config.py missing: no configuration."))
        return 1
    if args.config_merge:
        return config_module.fusionner_cli(SCRIPT_NAME, args.config, args.lang or "fr")
    try:
        config, files_read = config_module.lire(SCRIPT_NAME, args.config)
    except (OSError, FileNotFoundError) as error:
        eprint(f"[FAIL] {error}")
        return 1
    defaults, problems = config_module.defauts_options(config, SCHEMA)
    for key, value in defaults.items():
        if getattr(args, key, None) is None:                        # the command line takes priority
            setattr(args, key, value)
    LANGUAGE = "en" if str(args.lang or "fr").lower().startswith("en") else "fr"
    COLOR = sys.stdout.isatty() and not args.no_color

    print(paint(f"linux-scores.py {__version__}", "bold"))
    print(say("Configuration lue : ", "Configuration read: ") + (", ".join(files_read) if files_read else
          say("aucun fichier (valeurs par défaut et ligne de commande)", "no file (default values and command line)")))
    for problem in problems:
        print(f"  {status_tag('attn')} " + say(f"valeur ignorée : {problem}", f"value ignored: {problem}"))

    input_path = args.input or DEFAULT_INPUT
    output_dir = args.output or DEFAULT_OUTPUT
    html_path = args.html or os.path.join(output_dir, "linux-scores.html")
    year = args.year or dt.datetime.now().year
    try:
        targets = parse_targets(config.get("HOSTS", ""))
    except ValueError as error:
        eprint(f"[FAIL] {error}")
        return 1

    try:
        os.makedirs(output_dir, mode=0o755, exist_ok=True)
    except OSError as error:
        eprint(say(f"[FAIL] Dossier de résultats impossible ({output_dir}) : {error}. Utilisez --output DIR.",
                   f"[FAIL] Results folder not writable ({output_dir}): {error}. Use --output DIR."))
        return 1
    print(say("Résultats : ", "Results: ") + output_dir)

    lynis_results = {}
    if not args.no_lynis and targets:
        print(say("Audit Lynis :", "Lynis audit:"))
        for name, target in targets:
            lynis_results[name] = run_lynis(name, target, not args.no_install, output_dir)
    else:
        for name, _target in targets:
            path = os.path.join(output_dir, "lynis", slug(name) + ".dat")
            if os.path.isfile(path):
                with open(path, encoding="utf-8", errors="replace") as handle:
                    lynis_results[name] = parse_lynis(handle.read())

    if not os.path.exists(input_path):
        eprint(say(f"[FAIL] Collecte introuvable : {input_path}. Lancez collect-all-advise.sh d'abord, ou donnez --input.",
                   f"[FAIL] Collection not found: {input_path}. Run collect-all-advise.sh first, or give --input."))
        return 1
    archives = collection_archives(input_path)
    if archives:
        newest_age_h = (time.time() - os.path.getmtime(archives[0])) / 3600.0
        if newest_age_h > ARCHIVE_MAX_AGE_H:
            print(f"  {status_tag('attn')} " + say(
                f"la collecte la plus récente date de {newest_age_h:.0f} h : lancez collect-all-advise.sh avant ce programme",
                f"the newest collection is {newest_age_h:.0f} h old: run collect-all-advise.sh before this program"))

    hosts = {}
    if os.path.isdir(input_path) and not archives:
        ingest_folders(input_path, hosts, year, NOTES)
    else:
        ingest_archives(archives, hosts, year, NOTES)
    if not hosts:
        eprint(say("[FAIL] Aucun journal lisible dans la collecte.", "[FAIL] No readable log in the collection."))
        return 1
    for name, state in sorted(hosts.items()):
        print(f"  {status_tag('trace')} {name}: " + say(f"{len(state.days)} jour(s) avec données",
                                                       f"{len(state.days)} day(s) with data"))

    period = sorted({day for state in hosts.values() for day in state.days})
    if args.days and period:
        last = dt.date.fromisoformat(period[-1])
        period = [d for d in period if dt.date.fromisoformat(d) > last - dt.timedelta(days=args.days)]

    rows = []
    for name, state in sorted(hosts.items()):
        for day in period:
            counter = state.days.get(day)
            if counter is None:
                continue
            rows.append((name, day, score_of(counter), counter["requests"], counter["http5xx"], counter["attacks"], counter["bans"],
                         counter["ssh_fail"], counter["sys_err"], counter["probes444"], counter["odoo_5xx"], counter["odoo_slow"],
                         counter["odoo_errors"], counter["pg_errors"]))
    tsv_path = os.path.join(output_dir, "scores.tsv")
    write_tsv(tsv_path, rows)
    generated = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    report = build_html(hosts, lynis_results, period, generated, year)
    os.makedirs(os.path.dirname(os.path.abspath(html_path)), exist_ok=True)
    with open(html_path, "w", encoding="utf-8") as handle:
        handle.write(report)
    os.chmod(html_path, 0o644)
    print(say("Rapport HTML : ", "HTML report: ") + html_path)
    print(say("Pointages (TSV) : ", "Scores (TSV): ") + tsv_path)
    for note in NOTES[:20]:
        print(f"  {status_tag('attn')} {note}")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit(130)
