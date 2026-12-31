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
#   * Stops of Odoo (0.4): read in the app-log-live logs (systemd "Stopping" / "Started" lines of the Odoo service, and the
#     refused connections of nginx to Odoo, cut 5 minutes apart as in app-log-live.py). Each stop is shown with its length in seconds; the nginx 5xx, Odoo 5xx, slow requests, Odoo
#     errors and PostgreSQL errors written during a stop (and OUTAGE_MARGIN seconds after it) are not counted in the score: they are
#     the effect of the stop (an update, a restart), shown apart in the report.
#   * Lynis (lynis audit system) runs on every host of HOSTS by default: local, LXC (pct exec) or VM (ssh with sudo -n). Lynis is
#     installed on the host when it is missing (--no-install refuses). The hardening index is a static state, shown beside the scores.
#   * Writes, only in --output (default /var/lib/linux-scores): scores.tsv, linux-scores.html (one self-contained file with links),
#     lynis/HOST.dat. Never bans, never restarts a service, never changes the configuration of a server.
# Configuration (common rule): /etc/default/linux-scores.conf THEN ~/.linux-scores.conf (the last one wins; keys DAYS, HOSTS, HTML,
# INPUT, LANGUAGE, OUTAGE_MARGIN, OUTPUT, YEAR); -c/--config: that file ALONE; the command line takes priority.
#
# Usage:
#   linux-scores.py                                      after collect-all-advise.sh: archives of /var/lib/collect-all-advise
#   linux-scores.py --input DIR --days 14                a folder of collected logs, the last 14 days
#   linux-scores.py --no-lynis                           without the Lynis audit (the stored reports are read)
#   linux-scores.py --config-merge                       rewrite the configuration file from the new default, keeping the values
#   --changelog, --config FILE, --config-merge, --days N, --html FILE, --input PATH, --lang fr|en, --no-color, --no-install,
#   --no-lynis, --outage-margin SECONDS, --output DIR, --version, --year YYYY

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
import signal
import subprocess
import sys
import tarfile
import time
import urllib.parse

__version__ = "0.12.20261230.220434"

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
OUTAGE_MARGIN_S = 120               # 0.4: errors of the first seconds after a stop of Odoo are not counted either (cold start)
OUTAGE_MERGE_S = 120                # 0.4: two stops less than this apart are one stop (an update restarts Odoo several times)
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
ODOO_NAME_RE = re.compile(r"^app-log-live-(?:[a-z0-9]+-)?(\d{4}-\d{2}-\d{2})\.log(?:\.gz|\.xz)?$")   # not the -print-* files
# request line: "HTTP/1.1 CODE SIZE QUERIES SQL-s PYTHON-s" (before 2026-11-09) or "H1.1 CODE SIZE QUERIES SQL-s PYTHON-s" (since)
ODOO_HTTP_RE = re.compile(r"(?:HTTP/|\bH)\d(?:\.\d)? (\d{3})\s+\S+\s+(\d+)\s+([\d.]+)\s+([\d.]+)(?:\s|$)")
ODOO_ERROR_RE = re.compile(r"\s(?:ERROR|CRITICAL)\s|Traceback \(most recent call last\)")
# 0.4: lines of app-log-live since 2026-11-09 carry only the time, the day is the one of the file name: "03:11:26.13 odoo  ERR  ..."
CLOCK_LINE_RE = re.compile(r"^(\d{2}):(\d{2}):(\d{2})(?:\.\d+)?\s+(\S+?):?\s+(\S+)")
CLOCK_ERROR_LEVELS = ("ERR", "ERROR", "CRIT", "CRITICAL")
PG_ERROR_RE = re.compile(r" ERROR: ")
DATE_START_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})[ T]")
DATE_TIME_RE = re.compile(r"^(\d{4})-(\d{2})-(\d{2})[ T](\d{2}):(\d{2}):(\d{2})")
NGINX_TIME_RE = re.compile(r"^(\d{2})/([A-Z][a-z]{2})/(\d{4}):(\d{2}):(\d{2}):(\d{2})")
SERVICE_EVENT_RE = re.compile(r"systemd: (Stopping|Started) \S+\.service")
WERKZEUG_RUNNING_RE = re.compile(r"HTTP service \(werkzeug\) running")
# nginx could not reach Odoo (same rule as app-log-live.py): each refused connection, cut into interruptions 5 minutes apart (1.187)
UPSTREAM_ERROR_RE = re.compile(r"while connecting to upstream|upstream timed out|no live upstreams|upstream prematurely closed|"
                               r"while reading response header from upstream")
INTERRUPTION_GAP_S = 300
# 0.5: daily counters of the attacks that are not SQL injections (PROD 2026-12-01), counted per address too (no penalty in the score):
#   form_views: DISPLAYS of the password reset / sign-up forms (GET), form_posts: their SENDINGS (POST: an e-mail or an account each),
#   secret_files: requests for secret files (.env, .git/, credentials, id_rsa, AWS / cloud keys...), facets: combinations of filters
#   of a listing (/event?tags=[7,+3], /blog/tag/a,b), rate_limited: requests refused by the rate limits of nginx (429).
ACCOUNT_FORM_RE = re.compile(r"^/(?:[a-z]{2}(?:_[A-Z]{2})?/)?web/(?:reset_password|signup)(?:[?]|$)")
SECRET_FILE_RE = re.compile(r"(?:^|/)(?:\.env\b|\.git/|\.aws/|\.ssh/|id_[rd]sa\b|credentials\b|secrets?\b|wp-config|phpinfo|"
                            r"(?:aws|gcp|s3|firebase|terraform|app|user)[-_.]?(?:co|cr|config|credentials)|config/(?:env|runtime-env)\.js|"
                            r"appsettings[^/]*\.json|launchSettings\.json|local\.xml|\.(?:bak|old|sql|swp)$)", re.I)
FACET_RE = re.compile(r"/blog/tag/[^/?]+(?:,|%2C)|[?&]tags=(?:\[|%5B)[^&]*(?:,|%2C)", re.I)
ATTACK_COUNTERS = ("form_views", "form_posts", "secret_files", "facets", "rate_limited")
EXCLUDABLE = ("http5xx", "odoo_5xx", "odoo_slow", "odoo_errors", "pg_errors")    # 0.4: not counted during a stop of Odoo
LYNIS_INDEX_RE = re.compile(r"^hardening_index=(\d+)")
COLORS = {"bold": "\x1b[1m", "cyan": "\x1b[36m", "green": "\x1b[32m", "yellow": "\x1b[33m", "red": "\x1b[31m", "off": "\x1b[0m"}
SCHEMA = {                          # configuration key: (argparse destination, type)
    "DAYS": ("days", int),
    "HOSTS": ("hosts", str),
    "HTML": ("html", str),
    "INPUT": ("input", str),
    "LANGUAGE": ("lang", str),
    "OUTAGE_MARGIN": ("outage_margin", int),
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
        return COLOR_MODULE.enabled("linux-scores", stream)
    return stream.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"


colors_wanted()              # the choice is given to the programs started (NGINX_TOOLS_COLOR_OUT)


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


def file_day(rel):
    """0.4: the day of an app-log-live file, from its name (app-log-live-odoo18-2026-11-27.log -> 2026-11-27), or None."""
    match = ODOO_NAME_RE.match(os.path.basename(rel))
    return match.group(1) if match else None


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
                                "odoo_5xx": 0, "odoo_slow": 0, "odoo_errors": 0, "pg_errors": 0,
                                "odoo_stops": 0, "odoo_down_s": 0, "not_counted": 0,
                                "form_views": 0, "form_posts": 0, "secret_files": 0, "facets": 0, "rate_limited": 0})


def local_dt(text_date, hour, minute, second):
    """Naive local date and time (every log of a host writes its local time), or None."""
    try:
        return dt.datetime.fromisoformat(f"{text_date}T{int(hour):02d}:{int(minute):02d}:{int(second):02d}")
    except ValueError:
        return None


def merge_outages(intervals, gap_s=OUTAGE_MERGE_S):
    """[(start, end)] -> the stops of Odoo, merged when they overlap or are less than gap_s apart, sorted."""
    merged = []
    for start, end in sorted(intervals):
        if merged and (start - merged[-1][1]).total_seconds() <= gap_s:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(start, end) for start, end in merged]


class HostState:
    """Counts of one host, per local day, and the details shown in the report."""

    def __init__(self, name):
        self.name = name
        self.days = collections.defaultdict(new_day)
        self.details = collections.defaultdict(lambda: {"families": collections.Counter(), "attack_ips": collections.Counter(),
                                                        "banned": [], "errors": [], "odoo_samples": [], "slow": 0,
                                                        "outages": [], "not_counted": collections.Counter(), "not_counted_samples": [],
                                                        "by_ip": collections.defaultdict(collections.Counter)})
        self.files = collections.Counter()
        self.seen = {}                  # (kind, line) -> file: the same line in two files (two archives, default and vhost logs) counts once
        self.events = []                # 0.4: (day, key, local time or None, sample or None, PostgreSQL?): counted after the stops are known
        self.service = []               # 0.4: (local time, "stop" | "start") of the Odoo service (systemd lines of app-log-live)
        self.refused = []               # 0.4: local times when nginx could not reach Odoo (app-log-live lines of the nginx error log)
        self.outages = []               # 0.4: the merged stops of Odoo (finish)

    def take(self, kind, line, file_key):
        key = hash((kind, line))
        if key in self.seen and self.seen[key] != file_key:
            return False
        self.seen.setdefault(key, file_key)
        return True

    def feed(self, kind, line, file_key, year, file_date=None):
        """One line of a log of this host (kind given by classify; file_date: the day of an app-log-live file, from its name)."""
        if not line or not self.take(kind, line, file_key):
            return
        if kind == "nginx":
            self._nginx(line)
        elif kind == "f2b":
            self._f2b(line)
        elif kind == "system":
            self._system(line, year)
        elif kind == "odoo":
            self._odoo(ANSI_RE.sub("", line), file_date)
        elif kind == "pg":
            self._pg(line)

    def _event(self, day, key, when, sample=None, pg=False):
        self.days[day]
        self.events.append((day, key, when, sample, pg))

    def _nginx(self, line):
        match = ACCESS_RE.match(line)
        if not match:
            return
        clock = NGINX_TIME_RE.match(match.group("ts"))                 # "29/Nov/2026:01:35:45 -0500", English month names read by hand
        if not clock or clock.group(2) not in MONTHS:
            return
        try:
            when = dt.datetime(int(clock.group(3)), MONTHS[clock.group(2)], int(clock.group(1)),
                               int(clock.group(4)), int(clock.group(5)), int(clock.group(6)))
        except ValueError:
            return
        day = when.date().isoformat()
        counter = self.days[day]
        status = int(match.group("status"))
        counter["requests"] += 1
        if 500 <= status <= 599:
            self._event(day, "http5xx", when)
        if status == 444:
            counter["probes444"] += 1
        url, method, address = match.group("url"), match.group("method"), match.group("ip")
        path = url.split("?", 1)[0]
        found = []
        if ACCOUNT_FORM_RE.match(url):
            found.append("form_posts" if method == "POST" else "form_views")
        if SECRET_FILE_RE.search(path):
            found.append("secret_files")
        if method == "GET" and FACET_RE.search(url):
            found.append("facets")
        if status == 429:
            found.append("rate_limited")
        for key in found:
            counter[key] += 1
            self.details[day]["by_ip"][key][address] += 1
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

    def _odoo(self, line, file_date=None):
        """app-log-live logic: a request line "HTTP/1.1 CODE - SIZE SQL-s PYTHON-s" (or "H1.1 ..."), an ERROR / CRITICAL line, a
        traceback; 0.4: the start and stop lines of the Odoo service and the refused connections of nginx (stops of Odoo). The
        summary lines of app-log-live (« interruption de ... à ... ») are not read: before its 1.187 they joined several restarts."""
        stamp = DATE_TIME_RE.match(line)
        clock = None if stamp else CLOCK_LINE_RE.match(line)
        if stamp:                                                       # before 2026-11-09: "2026-10-13 00:00:16.88 odoo18 odoo INFO ..."
            when = local_dt(f"{stamp.group(1)}-{stamp.group(2)}-{stamp.group(3)}", stamp.group(4), stamp.group(5), stamp.group(6))
            error = ODOO_ERROR_RE.search(line)
        elif clock and file_date:                                       # since 2026-11-09: "03:11:26.13 odoo  ERR ..." (day of the file)
            when = local_dt(file_date, clock.group(1), clock.group(2), clock.group(3))
            error = clock.group(4) == "odoo" and clock.group(5) in CLOCK_ERROR_LEVELS
        else:
            return
        if when is None:
            return
        day = when.date().isoformat()
        self.days[day]
        event = SERVICE_EVENT_RE.search(line)
        if event:
            self.service.append((when, "stop" if event.group(1) == "Stopping" else "start"))
            return
        if UPSTREAM_ERROR_RE.search(line):
            self.refused.append(when)
            return
        if WERKZEUG_RUNNING_RE.search(line):                            # Odoo answers again (also when no "Started" line was logged)
            self.service.append((when, "running"))
        match = ODOO_HTTP_RE.search(line)
        if match:
            code = int(match.group(1))
            if 500 <= code <= 599:
                self._event(day, "odoo_5xx", when, "Odoo: " + line[:300])
            if float(match.group(3)) + float(match.group(4)) >= ODOO_SLOW_S:
                self._event(day, "odoo_slow", when)
        elif error:
            self._event(day, "odoo_errors", when, "Odoo: " + line[:300])

    def _pg(self, line):
        stamp = DATE_TIME_RE.match(line)
        if stamp and PG_ERROR_RE.search(line):
            day = f"{stamp.group(1)}-{stamp.group(2)}-{stamp.group(3)}"
            self._event(day, "pg_errors", local_dt(day, stamp.group(4), stamp.group(5), stamp.group(6)), "PostgreSQL: " + line[:300], True)

    def _sample(self, day, line):
        samples = self.details[day]["odoo_samples"]
        if len(samples) < 10:
            samples.append(line)

    def finish(self, margin_s=OUTAGE_MARGIN_S):
        """0.4: the stops of Odoo (service stopped until it starts again, interruptions seen by nginx), merged; then the counts: an
        nginx 5xx, Odoo 5xx, slow request, Odoo error or PostgreSQL error written during a stop or margin_s seconds after it is not
        counted in the score (it is the effect of the stop: an update, a restart), only shown apart."""
        intervals = []
        for when in sorted(self.refused):
            if intervals and (when - intervals[-1][1]).total_seconds() <= INTERRUPTION_GAP_S:
                intervals[-1][1] = when
            else:
                intervals.append([when, when])
        intervals = [tuple(pair) for pair in intervals]
        stopped_at = None
        starts = []
        for when, what in sorted(self.service):
            if what == "stop":
                stopped_at = stopped_at or when
            else:
                if what == "start":
                    starts.append(when)
                if stopped_at is not None:
                    intervals.append((stopped_at, when))
                    stopped_at = None
        if stopped_at is not None:                                      # still stopped at the end of the logs: a stop of 0 s, shown
            intervals.append((stopped_at, stopped_at))
        self.outages = merge_outages(intervals)
        for start, end in self.outages:
            day = start.date().isoformat()
            counter = self.days[day]
            counter["odoo_stops"] += 1
            counter["odoo_down_s"] += int((end - start).total_seconds())
            self.details[day]["outages"].append((start, end, sum(1 for s in starts if start <= s <= end)))
        self.refused = []
        margin = dt.timedelta(seconds=max(0, margin_s))
        for day, key, when, sample, _pg in self.events:
            stopped = when is not None and any(start <= when <= end + margin for start, end in self.outages)
            if stopped:
                self.days[day]["not_counted"] += 1
                self.details[day]["not_counted"][key] += 1
                if sample and len(self.details[day]["not_counted_samples"]) < 5:
                    self.details[day]["not_counted_samples"].append(sample)
                continue
            self.days[day][key] += 1
            if key == "odoo_slow":
                self.details[day]["slow"] += 1
            if sample:
                self._sample(day, sample)
        self.events = []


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
                    file_date = file_day(rel) if kind == "odoo" else None
                    for line in read_lines(lines, f"{archive}:{member.name}"):
                        state.feed(kind, line, file_key, year, file_date)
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
                file_date = file_day(rel) if kind == "odoo" else None
                for line in file_lines(full):
                    state.feed(kind, line, full, year, file_date)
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


# The target can be another distribution than this computer: its package manager is looked for there (same package name everywhere; EPEL on RHEL).
LYNIS_INSTALL = ("export DEBIAN_FRONTEND=noninteractive; . /etc/os-release 2>/dev/null; case \" $ID $ID_LIKE \" in "
                 "*\" debian \"*|*\" ubuntu \"*) apt-get install -y lynis ;; "
                 "*\" fedora \"*|*\" rhel \"*) dnf install -y lynis ;; "
                 "*suse*) zypper --non-interactive install lynis ;; "
                 "*\" arch \"*) pacman -S --needed --noconfirm lynis ;; "
                 "*) apt-get install -y lynis ;; esac >/dev/null 2>&1 && echo INSTALLED")


def run_lynis(name, target, install, output_dir):
    """Lynis on one host: installed when missing (unless install is False); the report is stored in the output folder."""
    code, _out = remote_command(target, "command -v lynis >/dev/null 2>&1")
    if code != 0:
        if not install:
            print(f"  {status_tag('fail')} {name}: " + say("lynis absent (--no-install l'interdit)", "lynis missing (--no-install forbids it)"))
            return None
        code, out = remote_command(target, LYNIS_INSTALL)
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
                     "odoo_5xx\todoo_slow\todoo_errors\tpg_errors\todoo_stops\todoo_down_s\tnot_counted\t"
                     "form_views\tform_posts\tsecret_files\tfacets\trate_limited\n")
        for row in rows:
            handle.write("\t".join(str(value) for value in row) + "\n")


def attack_day(counter):
    """0.5: a day worth a detail for the attacks that are not SQL injections: sendings of account forms, secret files, many filter
    combinations."""
    return counter["form_posts"] > 0 or counter["secret_files"] >= 20 or counter["facets"] >= 100


def build_html(hosts, lynis, period, generated, year_used, margin_s=OUTAGE_MARGIN_S):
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
               "<th>Avertissements Lynis</th><th>Jours sans données</th><th>Arrêts d'Odoo (période)</th>"
               "<th>Durée des arrêts (s)</th></tr>")
    for name, state in hosts.items():
        last = next((d for d in reversed(period) if state.days.get(d)), None)
        lynis_info = lynis.get(name)
        missing = sum(1 for d in period if not state.days.get(d))
        index = lynis_info["index"] if lynis_info and lynis_info["index"] is not None else "n/d"
        warnings_count = len(lynis_info["warnings"]) if lynis_info else "n/d"
        score = score_of(state.days[last]) if last else None
        stops = sum(state.days[d]["odoo_stops"] for d in period if state.days.get(d))
        down = sum(state.days[d]["odoo_down_s"] for d in period if state.days.get(d))
        out.append(f"<tr><td class='l'><a href='#{anchor('h', name)}'>{html.escape(name)}</a></td><td>{cell(score)}</td>"
                   f"<td>{index}</td><td>{warnings_count}</td><td>{missing}</td><td>{stops}</td><td>{down}</td></tr>")
    out.append("</table>")

    for name, state in hosts.items():
        out.append(f"<h2 id='{anchor('h', name)}'>{html.escape(name)}</h2>")
        out.append("<p class='small'>Journaux lus (fichiers) : " + ", ".join(
            f"{kind} {count}" for kind, count in sorted(state.files.items())) + "</p>")
        out.append("<table><tr><th class='l'>Jour</th><th>Pointage</th><th>Requêtes</th><th>5xx nginx</th><th>Attaques</th>"
                   "<th>Bannissements</th><th>Échecs SSH</th><th>Erreurs système</th><th>Sondes 444</th>"
                   "<th>Odoo 5xx</th><th>Odoo lentes</th><th>Odoo erreurs</th><th>PostgreSQL erreurs</th>"
                   "<th>Arrêts d'Odoo</th><th>Arrêt (s)</th><th>Non comptées (arrêt)</th>"
                   "<th>Formulaires de compte affichés</th><th>Formulaires de compte envoyés</th><th>Fichiers secrets</th>"
                   "<th>Combinaisons de filtres</th><th>Refusées 429</th></tr>")
        for day in period:
            counter = state.days.get(day)
            row_id = anchor("d", name, day)
            if not counter:
                out.append(f"<tr id='{row_id}'><td class='l'>{day}</td><td>{cell(None)}</td><td colspan='19'></td></tr>")
                continue
            out.append(f"<tr id='{row_id}'><td class='l'><a href='#{row_id}'>{day}</a></td><td>{cell(score_of(counter))}</td>"
                       f"<td>{counter['requests']}</td><td>{counter['http5xx']}</td><td>{counter['attacks']}</td>"
                       f"<td>{counter['bans']}</td><td>{counter['ssh_fail']}</td><td>{counter['sys_err']}</td>"
                       f"<td>{counter['probes444']}</td><td>{counter['odoo_5xx']}</td><td>{counter['odoo_slow']}</td>"
                       f"<td>{counter['odoo_errors']}</td><td>{counter['pg_errors']}</td><td>{counter['odoo_stops']}</td>"
                       f"<td>{counter['odoo_down_s']}</td><td>{counter['not_counted']}</td>"
                       + "".join(("<td class='warn'>" if counter[k] and k in ("form_posts", "secret_files") else "<td>") + f"{counter[k]}</td>"
                                 for k in ATTACK_COUNTERS) + "</tr>")
        out.append("</table>")

        for day in reversed([d for d in period if state.days.get(d) and (score_of(state.days[d]) < 100 or state.days[d]["odoo_stops"]
                                                                          or state.days[d]["not_counted"] or attack_day(state.days[d]))]):
            detail = state.details.get(day, {})
            causes = ", ".join(f"{key} -{value:.1f}" for key, value in penalties(state.days[day]).items() if value > 0)
            out.append(f"<h3 id='{anchor('d', name, day)}-detail'><a href='#{anchor('d', name, day)}'>{day}</a> : {html.escape(causes)}</h3>")
            for start, end, starts in detail.get("outages", ()):
                seconds = int((end - start).total_seconds())
                end_text = f"{end:%H:%M:%S}" if end.date() == start.date() else f"{end:%Y-%m-%d %H:%M:%S}"
                out.append(f"<p class='small'>Arrêt d'Odoo : de {start:%H:%M:%S} à {end_text}, <b>{seconds} s</b>"
                           + (f", {starts} démarrage(s) du service" if starts else "") + "</p>")
            if detail.get("not_counted"):
                labels = {"http5xx": "5xx nginx", "odoo_5xx": "5xx Odoo", "odoo_slow": "Odoo lentes", "odoo_errors": "erreurs Odoo",
                          "pg_errors": "erreurs PostgreSQL"}
                out.append(f"<p class='small'>Non comptées dans le pointage (pendant un arrêt d'Odoo ou {margin_s} s après) : " + html.escape(
                    ", ".join(f"{labels.get(k, k)} {v}" for k, v in detail["not_counted"].most_common())) + "</p>")
                if detail.get("not_counted_samples"):
                    out.append("<pre>" + html.escape("\n".join(detail["not_counted_samples"])) + "</pre>")
            labels_attack = {"form_views": "Formulaires de compte affichés (GET : lecture de la page, pas une attaque des comptes)",
                             "form_posts": "Formulaires de compte ENVOYÉS (POST : un courriel ou un compte chacun)",
                             "secret_files": "Fichiers secrets demandés (.env, .git/, clés, id_rsa...)",
                             "facets": "Combinaisons de filtres (/event?tags=[..], /blog/tag/a,b)",
                             "rate_limited": "Requêtes refusées par les limites de débit de nginx (429)"}
            for key in ATTACK_COUNTERS:
                by_ip = detail.get("by_ip", {}).get(key)
                if not by_ip:
                    continue
                links = [f"<a href='https://rdap.org/ip/{urllib.parse.quote(ip)}' rel='noopener'>{html.escape(ip)}</a> ({n})"
                         for ip, n in by_ip.most_common(5)]
                out.append(f"<p class='small'>{labels_attack[key]} : {sum(by_ip.values())} requête(s) de {len(by_ip)} adresse(s)"
                           + (" (réseau distribué : peu de requêtes par adresse)" if len(by_ip) >= 20 and sum(by_ip.values()) < 3 * len(by_ip) else "")
                           + " — " + ", ".join(links) + "</p>")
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

    out.append(f"""<h2>Méthode</h2>
<p class="small">Pénalités par jour, chacune plafonnée (le total ramené à 0 au minimum) : 5xx nginx (25 points au plus, seulement à partir de
20 requêtes) ; requêtes d'injection (3 points chacune, 30 au plus) ; bannissements fail2ban (3 chacun, 15 au plus) ; échecs SSH
(1 point par 20, 15 au plus) ; erreurs système (5 chacune, 20 au plus) ; sondes 444 (1 point par 100, 10 au plus) ;
5xx Odoo (4 points chacune, 20 au plus) ; requêtes Odoo lentes, SQL + Python >= 5 s (1 point chacune, 10 au plus) ;
erreurs ERROR / CRITICAL d'Odoo (1 point par 5, 15 au plus) ; erreurs PostgreSQL (1 point par 10, 10 au plus).
Une requête d'injection est une requête dont l'URL décodée contient une famille connue (union, error, order-by, boolean, time, schema).
Un pointage élevé ne prouve pas l'absence d'injection : seul le côté PostgreSQL peut le montrer (sqli-investigate, odoo-sql-maint.sh).</p>
<p class="small">Arrêts d'Odoo : lus dans les journaux d'app-log-live (lignes systemd « Stopping » puis « Started » du service d'Odoo, et
connexions refusées par Odoo vues par nginx, regroupées comme dans app-log-live : moins de 5 minutes d'écart) ; deux arrêts à moins de {OUTAGE_MERGE_S} s d'écart n'en font qu'un (une mise à jour redémarre Odoo
plusieurs fois). Les 5xx nginx, 5xx Odoo, requêtes lentes, erreurs d'Odoo et erreurs PostgreSQL écrites pendant un arrêt, ou dans les
{margin_s} s qui suivent, ne sont pas comptées dans le pointage : elles sont l'effet de l'arrêt (mise à jour, redémarrage) et sont
montrées à part (colonne « Non comptées (arrêt) »). Un arrêt n'enlève aucun point par lui-même.</p>
<p class="small">Compteurs des autres attaques (0.5, sans effet sur le pointage) : formulaires « mot de passe oublié » et d'inscription
AFFICHÉS (GET : lecture de la page) et ENVOYÉS (POST : un courriel ou un compte chacun ; jail fail2ban odoo-account-forms), fichiers
secrets demandés (.env, .git/, clés...), combinaisons de filtres d'une liste (/event?tags=[7,+3], /blog/tag/a,b ; jail
odoo-facet-sweep, limites nginx odoo_facets et odoo_facets_all) et requêtes refusées en 429 ; le détail du jour donne les adresses les
plus actives et signale un réseau distribué (beaucoup d'adresses, peu de requêtes chacune).</p>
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
    if colors_wanted():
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


def lancer_avec_rapport(function):
    """--report-err (report on the error output, apps/_rapport.py): paste-ready error report at the end of the run."""
    arguments = sys.argv[1:]
    if "--report-err" in arguments and not {"-h", "--help", "--version", "--changelog"} & set(arguments):
        try:
            spec = importlib.util.spec_from_file_location("_rapport", os.path.join(SCRIPT_DIR, "apps", "_rapport.py"))
            module = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(module)
        except Exception as e:
            print(f"--report-err indisponible / unavailable ({e}) : normal run.", file=sys.stderr)
            return function()
        return module.lancer(function, os.path.basename(__file__), __version__, SCRIPT_DIR)
    return function()


# Entries of --menu (apps/_menu.py): options to run again, French label, English label, confirmation
MENU_ENTRIES = [
    ([], "Scores de santé des serveurs", "Health scores of the servers", False),
    (["--days", "30"], "Scores des 30 derniers jours", "Scores of the last 30 days", False),
    (["--no-lynis"], "Scores sans audit Lynis", "Scores without a Lynis audit", False),
]


def build_parser():
    parser = argparse.ArgumentParser(prog=SCRIPT_NAME + ".py", formatter_class=SortedHelp,
                                     description="Daily health score (100 % to 0 %) of the Linux servers, from the logs collected "
                                                 "by collect-all-advise.sh, with the Lynis hardening index.")
    parser.add_argument("--changelog", action="store_true", help="Display the changelog of this program")
    parser.add_argument("--color", choices=("auto", "always", "never"), default=None, metavar="WHEN",
                        help="couleurs : auto (terminal seulement), always (aussi dans un tube : --color always | less -R), never / colors: auto (terminal only), always (in a pipe too: --color always | less -R), never (COLOR)")
    parser.add_argument("-c", "--config", default=None, metavar="FILE", help="Read this configuration file ALONE")
    parser.add_argument("--config-merge", action="store_true",
                        help="Rewrite the configuration file from the new default configuration, keeping the values already set; "
                             "the old file is first copied to FILE.bak-YYYYMMDD-HHMMSS. Then exit")
    parser.add_argument("--days", type=int, default=None, metavar="N", help="Only the last N days of the logs (default: all)")
    parser.add_argument("--html", default=None, metavar="FILE", help=f"HTML report (default: {DEFAULT_OUTPUT}/linux-scores.html)")
    parser.add_argument("--input", default=None, metavar="PATH",
                        help=f"Archives of the collection, or a folder of extracted logs (default: {DEFAULT_INPUT})")
    parser.add_argument("--lang", choices=["fr", "en"], default=None, metavar="LANG", help="Language of the messages (fr or en)")
    parser.add_argument("--menu", action="store_true",
                        help="menu interactif des opérations courantes (dialog si installé ; terminal requis) / "
                             "interactive menu of the common operations (dialog if installed; terminal required)")
    parser.add_argument("--no-color", action="store_true", help="No colours in the terminal output (same as --color never)")
    parser.add_argument("--no-install", action="store_true", help="Never install Lynis on a host where it is missing")
    parser.add_argument("--no-lynis", action="store_true", help="No Lynis audit: the reports stored in the output folder are read")
    parser.add_argument("--outage-margin", type=int, default=None, metavar="SECONDS",
                        help=f"Errors written during a stop of Odoo and this many seconds after it are not counted in the score "
                             f"(default: OUTAGE_MARGIN of the configuration, else {OUTAGE_MARGIN_S})")
    parser.add_argument("--output", default=None, metavar="DIR", help=f"Folder of the results (default: {DEFAULT_OUTPUT})")
    parser.add_argument("--report-err", action="store_true",
                        help="rapport d'erreurs à copier-coller à la fin / error report to copy and paste at the end")
    parser.add_argument("--theme", type=int, choices=(0, 1, 2, 3, 4), default=None, metavar="N",
                        help="color theme 0 to 4: 0 = terminal colors (default), 1 and 2 dark and light background, 3 and 4 high contrast (THEME)")
    parser.add_argument("-v", "--verbose", action="store_true",
                        help="show each external command run and each web request")
    parser.add_argument("--version", action="version", version=f"{SCRIPT_NAME}.py version {__version__}")
    parser.add_argument("--year", type=int, default=None, metavar="YYYY",
                        help="Year of the syslog lines, which carry none (default: YEAR of the configuration, else this year)")
    return parser


def main(argv=None):
    global LANGUAGE, COLOR
    if not {"--version", "--changelog"} & set(sys.argv[1:] if argv is None else argv):   # first line of every run: name and version
        print(f"{SCRIPT_NAME}.py v{__version__}", file=sys.stderr)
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
    language = args.lang
    if not language or str(language).lower() == "auto":              # neither --lang nor a file: LC_ALL, LC_MESSAGES, LANG, like the other programs
        i18n = load_module("_i18n")
        language = i18n.langue([], "LINUX_SCORES_LANG") if i18n is not None else "fr"
    LANGUAGE = "en" if str(language).lower().startswith("en") else "fr"
    COLOR = colors_wanted() and not args.no_color
    theme = load_module("_theme")                                       # common option --theme (apps/_theme.py)
    if theme is not None:
        theme.install(args.theme, SCRIPT_NAME, args.config)
    if args.verbose:                                                    # common option -v/--verbose (apps/_verbose.py)
        verbose = load_module("_verbose")
        if verbose is not None:
            verbose.enable()
    if args.menu:                                                       # common option --menu (apps/_menu.py)
        menu = load_module("_menu")
        if menu is None:
            eprint(say("[FAIL] apps/_menu.py absent.", "[FAIL] apps/_menu.py missing."))
            return 1
        menu.menu(os.path.abspath(__file__), sys.argv[1:] if argv is None else argv, MENU_ENTRIES, langue=LANGUAGE,
                  configuration=menu.configuration_de(SCRIPT_DIR, SCRIPT_NAME, sys.argv[1:] if argv is None else argv),
                  nom=f"{SCRIPT_NAME}.py v{__version__}")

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
    margin = OUTAGE_MARGIN_S if args.outage_margin is None else max(0, args.outage_margin)
    for name, state in sorted(hosts.items()):
        state.finish(margin)
        print(f"  {status_tag('trace')} {name}: " + say(f"{len(state.days)} jour(s) avec données",
                                                       f"{len(state.days)} day(s) with data"))
        if state.outages:
            down = sum(int((end - start).total_seconds()) for start, end in state.outages)
            ignored = sum(c["not_counted"] for c in state.days.values())
            print(f"  {status_tag('attn')} {name}: " + say(
                f"{len(state.outages)} arrêt(s) d'Odoo, {down} s en tout ; {ignored} erreur(s) pendant les arrêts (+{margin} s) non comptées",
                f"{len(state.outages)} stop(s) of Odoo, {down} s in all; {ignored} error(s) during the stops (+{margin} s) not counted"))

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
                         counter["odoo_errors"], counter["pg_errors"], counter["odoo_stops"], counter["odoo_down_s"],
                         counter["not_counted"], counter["form_views"], counter["form_posts"], counter["secret_files"],
                         counter["facets"], counter["rate_limited"]))
    tsv_path = os.path.join(output_dir, "scores.tsv")
    write_tsv(tsv_path, rows)
    generated = dt.datetime.now().strftime("%Y-%m-%d %H:%M")
    report = build_html(hosts, lynis_results, period, generated, year, margin)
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
        sys.exit(lancer_avec_rapport(main))
    except KeyboardInterrupt:
        sys.exit(130)
