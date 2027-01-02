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
# attack-daily-report.py - READ-ONLY daily report of the attacks on this server, over the last N days (30 by default).
#   * Detects the installed components: nginx, PostgreSQL, SSH, fail2ban, and the applications described by the profiles
#     apps/*.conf (Odoo, BigBlueButton, YunoHost), or the ones given by --app.
#   * 0.8: the path of the requests, left to right: received (before the firewall), blocked by the firewall (CrowdSec, from the
#     daily record of sync-crowdsec-blocklist.sh), HTTP requests that reached nginx, SQL injections and other attacks blocked by nginx
#     itself (nginx answered without the application: us=- in the access log), requests that reached the application. Abnormal
#     values are in color (text in a terminal, HTML). --advise also RUNS the read-only commands it recommends and shows their output.
#   * Counts for each day: HTTP requests, SQL injection attempts (decoded URL: UNION, ERROR, ORDER BY, BOOLEAN, TIME, SCHEMA),
#     probes of sensitive files, IP addresses banned by fail2ban, bans and lifts of nginx-log-audit.sh, refusals of its gate,
#     failed SSH logins, PostgreSQL errors, and the alerts of web-monitor.py.
#   * Formats: text table (--format text), CSV, JSON, or a self-contained HTML page whose columns and details are shown or hidden.
#   * Never bans, unbans, restarts a service or changes a file. The output contains IP addresses: write it to a private place.
#
# Configuration (common rule): /etc/default/app-default.conf, then /etc/default/attack-daily-report.conf, then
# ~/.attack-daily-report.conf (the last one wins). Keys: ACCESS_LOG, ADVISE_RUN, ADVISE_RUN_TIMEOUT, AUTH_LOG, CROWDSEC_STATE_DIR,
# DAYS, FAIL2BAN_LOG, FORMAT, HTML_DIR, HTML_ODOO, LANGUAGE, NGINX_LOG_AUDIT_STATE_DIR, ODOO_HTML_GROUP, ODOO_HTML_KEEP,
# ODOO_HTML_PASSWORD_FILE, ODOO_HTML_PROTECT, OUTPUT,
# POSTGRES_LOG, WEB_MONITOR_STATE_DIR. -c/--config: that file ALONE. The command line wins.
#
# Usage:
#   attack-daily-report.py                          text table, 30 days, applications detected automatically
#   attack-daily-report.py --format html --output /var/lib/attack-daily-report/report.html
#   attack-daily-report.py --days 7 --format json --app odoo,bbb
#   attack-daily-report.py --details                text table with the addresses of each day
#   attack-daily-report.py --advise --days 60       text table, then recommendations, with the output of their read-only commands
#   attack-daily-report.py --advise --no-advise-run recommendations without running their commands
#   attack-daily-report.py --advise --html-odoo     also writes the HTML page for Odoo in /var/lib/attack-daily-report (Settings > RLQ >
#                                                   Attack report, module rlq_attack_report of rlq-odoo-addons)
#   attack-daily-report.py --html-odoo-password    sets or changes the password asked to open the pages in Odoo (daily and hourly)

import argparse
import base64
import collections
import csv
import datetime as dt
import fnmatch
import glob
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
import shlex
import shutil
import signal
import socket
import subprocess
import sys
import urllib.parse

__version__ = "0.36.20270102.130802"

SCRIPT_DIR = os.path.dirname(os.path.realpath(__file__))
SCRIPT_NAME = os.path.splitext(os.path.basename(__file__))[0]
CHANGELOG_FILE = os.path.join(SCRIPT_DIR, "CHANGELOG.md")
APPS_DIR = os.path.join(SCRIPT_DIR, "apps")
ETC_DEFAULT = os.environ.get("NGINX_TOOLS_ETC_DEFAULT", "/etc/default")      # variable: tests only
COMMON_CONF = os.path.join(ETC_DEFAULT, "app-default.conf")
SYSTEM_CONF = os.path.join(ETC_DEFAULT, SCRIPT_NAME + ".conf")
USER_CONF = "~/." + SCRIPT_NAME + ".conf"
FORMATS = ("text", "csv", "json", "html")
DEFAULT_DAYS = 30
MAX_DAYS = 366
DETAIL_TEXT = 5          # addresses shown per day and column with --details (text)
DETAIL_FILE = 50         # addresses kept per day and column in JSON and HTML
# 0.12: measures read from the nginx access logs, the only ones counted per hour (the others are per day, from files)
NGINX_KEYS = ("requests", "nginx_sqli", "nginx_blocked", "app", "sqli", "sqli_app", "probes")
# 0.13: the hourly timer is installed and removed by the program itself (--enable-hourly, --disable-hourly)
HOURLY_UNIT = "attack-daily-report-hourly"
HOURLY_DIR = "/var/lib/attack-daily-report/hourly"
SYSTEMD_DIR = os.environ.get("NGINX_TOOLS_SYSTEMD_DIR", "/etc/systemd/system")   # variable: tests only


def hourly_units(program):
    """0.13: the two systemd units written by --enable-hourly. program: absolute path of this script (ExecStart)."""
    service = f"""[Unit]
Description=Rapport horaire des attaques (attack-daily-report.py --hourly)
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
Nice=10
ExecStart={program} --hourly --format html --output "{HOURLY_DIR}"
"""
    timer = """[Unit]
Description=Rapport horaire des attaques : chaque heure (un fichier par jour, mis a jour)

[Timer]
OnCalendar=hourly
RandomizedDelaySec=60
Persistent=true

[Install]
WantedBy=timers.target
"""
    return service, timer


DAILY_UNIT = "attack-daily-report-daily"


def odoo_present():
    """0.36: True when an Odoo configuration file is found (apps/_odoo_conf.py). Without Odoo, no page is written for it."""
    try:
        module = load_shared("_odoo_conf")
        return module is not None and module.trouver() is not None
    except Exception:                                   # noqa: BLE001 - no detection: no Odoo page
        return False


def daily_units(program, odoo=False):
    """0.16: the two systemd units written by --enable-daily. 0.36: the service logs its output in the journal (errors included) and the
    HTML page for Odoo (--html-odoo, 0.24: the month to date, one file per month, rewritten at each run) is asked only when Odoo is
    installed here (odoo=True); the text report of the day goes to the journal. The timer runs it every day at 23:59 local time."""
    options = "--format text --html-odoo" if odoo else "--format text"
    service = f"""[Unit]
Description=Rapport quotidien des attaques (attack-daily-report.py{' --html-odoo' if odoo else ''}) : fin de journee
Wants=network-online.target
After=network-online.target

[Service]
Type=oneshot
Nice=10
ExecStart={program} {options}
StandardOutput=journal
StandardError=journal
"""
    timer = """[Unit]
Description=Rapport quotidien des attaques : chaque jour a 23:59

[Timer]
OnCalendar=*-*-* 23:59:00
Persistent=true

[Install]
WantedBy=timers.target
"""
    return service, timer


def run_systemctl(*arguments):
    """0.13: runs systemctl; returns (returncode, text of its output)."""
    done = subprocess.run(["systemctl", *arguments], capture_output=True, text=True, errors="replace")
    return done.returncode, (done.stdout + done.stderr).strip()


def daily_timer(enable, program, runner=run_systemctl):
    """0.16: --enable-daily writes the two units and starts the timer (23:59 every day, local time of the machine);
    --disable-daily stops the timer and removes the units. The pages go to HTML_DIR like --html-odoo.
    Returns (ok, message)."""
    service_path = os.path.join(SYSTEMD_DIR, DAILY_UNIT + ".service")
    timer_path = os.path.join(SYSTEMD_DIR, DAILY_UNIT + ".timer")
    timer = DAILY_UNIT + ".timer"
    if enable:
        service, unit_timer = daily_units(program, odoo_present())
        try:
            for path, text in ((service_path, service), (timer_path, unit_timer)):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
                os.chmod(path, 0o644)
        except OSError as err:
            return False, tr(f"ERREUR : ecriture impossible ({err})", f"ERROR: cannot write ({err})")
        code, text = runner("daemon-reload")
        code2, text2 = runner("enable", "--now", timer)
        if code or code2:
            return False, tr(f"ERREUR : systemctl a echoue : {text or text2}", f"ERROR: systemctl failed: {text or text2}")
        if not odoo_present():                           # 0.36: no Odoo here, no page for it
            return True, tr(f"Rapport quotidien active : {timer} (chaque jour a 23:59, heure locale de la machine) ; "
                            "le rapport texte va dans le journal (journalctl -u " + DAILY_UNIT + ")",
                            f"Daily report enabled: {timer} (every day at 23:59, local time of the machine); the text report "
                            "goes to the journal (journalctl -u " + DAILY_UNIT + ")")
        return True, tr(f"Rapport quotidien active : {timer} (chaque jour a 23:59, heure locale de la machine) ; "
                        "une page par jour est ecrite dans HTML_DIR pour Odoo (Parametres > RLQ > Rapport d'attaques)",
                        f"Daily report enabled: {timer} (every day at 23:59, local time of the machine); one page a day is "
                        "written in HTML_DIR for Odoo (Settings > RLQ > Attack report)")
    runner("disable", "--now", timer)                    # not enabled yet: nothing to stop, the removal goes on
    for path in (service_path, timer_path):
        if os.path.exists(path):
            try:
                os.remove(path)
            except OSError as err:
                return False, tr(f"ERREUR : suppression impossible de {path} ({err})", f"ERROR: cannot remove {path} ({err})")
    runner("daemon-reload")
    return True, tr(f"Rapport quotidien desactive : {timer} arrete et supprime ; les pages deja ecrites sont conservees dans {DEFAULTS['HTML_DIR']}",
                    f"Daily report disabled: {timer} stopped and removed; the pages already written are kept in {DEFAULTS['HTML_DIR']}")


def hourly_timer(enable, program, runner=run_systemctl, group=None):
    """0.13: --enable-hourly writes the two units, creates the output folder and starts the timer; --disable-hourly stops the
    timer and removes the units. Returns (ok, message). The report itself (--hourly) is not run by this function.
    0.14: group = (name, gid) of the account of Odoo; the folder gets that group, so Odoo can read
    the hourly reports (Settings > RLQ > Attack report (hourly)). Without group, the folder stays root only."""
    service_path = os.path.join(SYSTEMD_DIR, HOURLY_UNIT + ".service")
    timer_path = os.path.join(SYSTEMD_DIR, HOURLY_UNIT + ".timer")
    timer = HOURLY_UNIT + ".timer"
    if enable:
        service, unit_timer = hourly_units(program)
        try:
            os.makedirs(HOURLY_DIR, exist_ok=True)
            if group:
                os.chown(HOURLY_DIR, 0, group[1])
            os.chmod(HOURLY_DIR, 0o750)
            for path, text in ((service_path, service), (timer_path, unit_timer)):
                with open(path, "w", encoding="utf-8") as f:
                    f.write(text)
                os.chmod(path, 0o644)
        except OSError as err:
            return False, tr(f"ERREUR : ecriture impossible ({err})", f"ERROR: cannot write ({err})")
        code, text = runner("daemon-reload")
        code2, text2 = runner("enable", "--now", timer)
        if code or code2:
            return False, tr(f"ERREUR : systemctl a echoue : {text or text2}", f"ERROR: systemctl failed: {text or text2}")
        if group:
            return True, tr(f"Rapport horaire active : {timer} ; fichiers dans {HOURLY_DIR} (un par jour, mis a jour chaque heure ; groupe {group[0]} : lisibles par Odoo)",
                            f"Hourly report enabled: {timer}; files in {HOURLY_DIR} (one per day, rewritten every hour; group {group[0]}: readable by Odoo)")
        return True, tr(f"Rapport horaire active : {timer} ; fichiers dans {HOURLY_DIR} (un par jour, mis a jour chaque heure ; groupe d'Odoo introuvable : "
                        "indiquer ODOO_HTML_GROUP pour que Odoo les lise)",
                        f"Hourly report enabled: {timer}; files in {HOURLY_DIR} (one per day, rewritten every hour; Odoo group not found: set ODOO_HTML_GROUP so "
                        "that Odoo can read them)")
    runner("disable", "--now", timer)                    # not enabled yet: nothing to stop, the removal goes on
    removed = []
    for path in (service_path, timer_path):
        if os.path.exists(path):
            try:
                os.remove(path)
                removed.append(path)
            except OSError as err:
                return False, tr(f"ERREUR : suppression impossible de {path} ({err})", f"ERROR: cannot remove {path} ({err})")
    runner("daemon-reload")
    return True, tr(f"Rapport horaire desactive : {timer} arrete et supprime ; les rapports deja ecrits sont conserves dans {HOURLY_DIR}",
                    f"Hourly report disabled: {timer} stopped and removed; the reports already written are kept in {HOURLY_DIR}")
# Debian and Ubuntu, then Fedora, RHEL and openSUSE (distribution package, then the packages of postgresql.org); the first one with files is the default.
PG_LOG_GLOBS = ("/var/log/postgresql/*.log*", "/var/lib/pgsql/data/log/*.log*", "/var/lib/pgsql/*/data/log/*.log*")
DEFAULTS = {
    "ACCESS_LOG": "/var/log/nginx/*access.log*",
    "ADVISE_RUN": "yes",
    "ADVISE_RUN_TIMEOUT": "60",
    "CROWDSEC_STATE_DIR": "/var/lib/sync-crowdsec-blocklist",
    "HTML_DIR": "/var/lib/attack-daily-report",
    "HTML_ODOO": "no",
    "ODOO_HTML_GROUP": "",
    "ODOO_HTML_KEEP": "60",
    "ODOO_HTML_PASSWORD_FILE": "/etc/attack-daily-report/html-odoo.password",
    "ODOO_HTML_PROTECT": "auto",
    "AUTH_LOG": "/var/log/auth.log* /var/log/secure*",
    "DAYS": str(DEFAULT_DAYS),
    "FAIL2BAN_LOG": "/var/log/fail2ban.log*",
    "FORMAT": "text",
    "POSTGRES_LOG": next((g for g in PG_LOG_GLOBS if glob.glob(g)), PG_LOG_GLOBS[0]),
    "REPORT_RELATIVE": "no",
    "WEB_MONITOR_STATE_DIR": "/var/lib/web-monitor",
    "NGINX_LOG_AUDIT_STATE_DIR": "~/.local/state/nginx-log-audit",
}

# 0.11: values known to be approximate, marked "*" ("to check") in every output. INCERTAIN[day] is a set of source names; a name
# covers its measures too ("odoo" covers "odoo.requests", "odoo.app", ...). FILE_SOURCES are the sources read per day from files:
# with --report-relative the first day starts in the middle of the day, so their value for that day is partial.
INCERTAIN = collections.defaultdict(set)
FILE_SOURCES = ("fail2ban", "audit_bans", "audit_lifts", "gate_refusals", "alerts", "ssh_failed", "pg_errors", "pg_auth",
                "pg_syntax", "fw_blocked", "received")


def doubt(days, sources):
    """0.11: marks the values of these sources as approximate ("*") for these days."""
    for day in days:
        INCERTAIN[day].update(sources)


def approximate(day, source):
    return any(source == name or source.startswith(name + ".") for name in INCERTAIN.get(day, ()))


# Attack families, searched in the DECODED URL (sqli-investigate.py uses the same families).
FAMILIES = [
    ("union", re.compile(r"union(?:\s|/\*.*?\*/)+(?:all(?:\s)+)?select", re.I | re.S)),
    ("error", re.compile(r"\b(?:extractvalue|updatexml)\s*\(|\bconcat\s*\(\s*0x|\belt\s*\(\s*\d+\s*=", re.I)),
    ("order-by", re.compile(r"order\s+by\s+\d+", re.I)),
    ("boolean", re.compile(r"['\")]\s*(?:and|or)\s|\b(?:and|or)\s+\(?\s*\d+\s*=\s*\d+|\b(?:and|or)\s*\(\s*'[^']*'\s*=", re.I)),
    ("time", re.compile(r"\b(?:sleep|benchmark|pg_sleep)\s*\(", re.I)),
    ("schema", re.compile(r"information_schema|load_file\s*\(|into\s+(?:out|dump)file", re.I)),
]
LOOPBACK_IPS = ("127.0.0.1", "::1")   # 0.22: local checks are not attacks: not counted as probes
PROBE_RE = re.compile(r"/\.(?:env|git|svn|aws|htaccess|ds_store)\b|wp-(?:login|admin|content|includes)|phpmyadmin"
                      r"|/\.\./|/cgi-bin/|/xmlrpc\.php|\.php(?:\?|$)|/actuator/", re.I)
# Combined nginx format: ip - user [time] "method url protocol" status ...
ACCESS_RE = re.compile(r'^(?P<ip>\S+) \S+ \S+ \[(?P<ts>[^\]]+)\] "(?P<method>[A-Z]+) (?P<url>\S*)[^"]*" (?P<status>\d{3}) ')
# 0.8: $upstream_status of the log formats of nginx-hardening.sh (us=200, us=- when nginx answered itself, without the application)
UPSTREAM_RE = re.compile(r' us="?([^"\s]*)"?(?=\s|$)')       # 0.30: rid= and ct= may follow (nginx configuration 1.41)
# Without us= in the line: only the answers that nginx alone gives are counted as blocked by nginx (444: connection closed, 429: rate limit)
NGINX_ONLY_STATUSES = ("444", "429")
NGINX_TS_RE = re.compile(r"(\d{2})/(\w{3})/(\d{4}):(\d{2}):(\d{2}):(\d{2}) ([+-])(\d{2})(\d{2})")
F2B_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}) \d{2}:\d{2}:\d{2}[,.]\d+\s.*?\[([^\]]+)\]\s+(Ban|Unban)\s+(\S+)")
SSH_RE = re.compile(r"^(\w{3}) +(\d{1,2}) \d{2}:\d{2}:\d{2} \S+ sshd(?:-session)?\[\d+\]: "
                    r"(Failed password|Invalid user|Failed publickey)")
SSH_JOURNAL_RE = re.compile(r"^(\d{4}-\d{2}-\d{2})T\S+ \S+ sshd(?:-session)?\[\d+\]: "
                            r"(?:Failed password|Invalid user|Failed publickey)")
SSH_IP_RE = re.compile(r" from (\S+)")
PG_RE = re.compile(r"^(\d{4}-\d{2}-\d{2}) [\d:.]+ .*?\b(FATAL|ERROR):\s+(.*)$")
PG_ADMIN_RE = re.compile(r"^\S+ \S+ \S+ \[\d+\] postgres@")       # log_line_prefix of Debian: '%m [%p] %q%u@%d '
MONTHS = {name: index + 1 for index, name in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"])}
ALERT_KINDS = ("alert", "attack", "odoo", "nginx", "postgresql", "problem", "health")
TRUE_WORDS = ("1", "true", "yes", "oui", "on", "vrai")

# Metrics per scope (application or "nginx"/"other"): (identifier, with distinct-IP column). 0.8: in the order of the path of a
# request (nginx, blocked by nginx, application), then the attacks.
APP_METRICS = [("requests", True), ("nginx_sqli", False), ("nginx_blocked", False), ("app", False),
               ("sqli", True), ("sqli_app", False), ("probes", True)]
# Labels: identifier -> (French, English). The identifier is the column name in CSV and JSON, and the header of the text table.
LABELS = {
    "received": ("reçues avant le pare-feu (paquets bloqués + requêtes nginx)", "received before the firewall (blocked packets + nginx requests)"),
    "fw_blocked": ("paquets bloqués par le pare-feu (liste CrowdSec)", "packets blocked by the firewall (CrowdSec list)"),
    "requests": ("requêtes HTTP reçues par nginx", "HTTP requests received by nginx"),
    "nginx_sqli": ("injections SQL bloquées par nginx", "SQL injections blocked by nginx"),
    "nginx_blocked": ("autres requêtes bloquées par nginx (4xx sans l'application)", "other requests blocked by nginx (4xx without the application)"),
    "app": ("requêtes rendues à l'application", "requests that reached the application"),
    "sqli_app": ("injections SQL rendues à l'application", "SQL injections that reached the application"),
    "sqli": ("injections SQL", "SQL injections"),
    "probes": ("sondes de fichiers sensibles", "sensitive file probes"),
    "fail2ban": ("bannissements fail2ban", "fail2ban bans"),
    "audit_bans": ("bannissements (nginx-log-audit)", "bans (nginx-log-audit)"),
    "audit_lifts": ("levées de bannissement (nginx-log-audit)", "ban lifts (nginx-log-audit)"),
    "gate_refusals": ("refus de la porte (nginx-log-audit)", "gate refusals (nginx-log-audit)"),
    "alerts": ("alertes web-monitor", "web-monitor alerts"),
    "ssh_failed": ("échecs de connexion SSH", "failed SSH logins"),
    "pg_errors": ("erreurs PostgreSQL", "PostgreSQL errors"),
    "pg_auth": ("échecs d'authentification PostgreSQL", "PostgreSQL authentication failures"),
    "pg_syntax": ("erreurs de syntaxe SQL PostgreSQL", "PostgreSQL SQL syntax errors"),
}

# 0.21: detailed description of each column (tooltip of the column title in the HTML report): identifier -> (French, English).
DESCRIPTIONS = {
    "received": ("Tout ce qui arrive avant tout filtre : paquets bloqués par le pare-feu plus requêtes reçues par nginx.",
                 "Everything received before any filter: packets blocked by the firewall plus requests received by nginx."),
    "fw_blocked": ("Paquets refusés par le pare-feu, à partir de la liste CrowdSec des adresses signalées.",
                   "Packets refused by the firewall, from the CrowdSec list of reported addresses."),
    "requests": ("Requêtes HTTP reçues par nginx pour le site, avant tout blocage.",
                 "HTTP requests received by nginx for the site, before any block."),
    "nginx_sqli": ("Requêtes contenant une injection SQL, refusées par nginx avant d'atteindre l'application.",
                   "Requests containing a SQL injection, refused by nginx before reaching the application."),
    "nginx_blocked": ("Requêtes refusées par nginx (codes 4xx) qui n'atteignent pas l'application, hors injections SQL.",
                      "Requests refused by nginx (4xx codes) that never reach the application, excluding SQL injections."),
    "app": ("Requêtes transmises à l'application Odoo, c'est-à-dire traitées par le serveur d'application.",
            "Requests passed to the Odoo application, that is, handled by the application server."),
    "sqli_app": ("Injections SQL qui ont atteint l'application : nginx ne les a pas bloquées, à surveiller.",
                 "SQL injections that reached the application: nginx did not block them, to watch."),
    "sqli": ("Toutes les tentatives d'injection SQL trouvées dans les journaux, bloquées ou non.",
             "All SQL injection attempts found in the logs, blocked or not."),
    "probes": ("Requêtes qui cherchent des fichiers sensibles (.env, .git, sauvegardes, etc.).",
               "Requests looking for sensitive files (.env, .git, backups, etc.)."),
    "fail2ban": ("Bannissements faits par fail2ban ce jour-là, détectés automatiquement dans les journaux.",
                 "Bans made by fail2ban that day, detected automatically from the logs."),
    "audit_bans": ("Bannissements décidés par nginx-log-audit ce jour-là (score et liste blanche vérifiés).",
                   "Bans decided by nginx-log-audit that day (score and allowlist checked)."),
    "audit_lifts": ("Bannissements levés ce jour-là par nginx-log-audit.",
                    "Bans lifted that day by nginx-log-audit."),
    "gate_refusals": ("Bannissements proposés puis refusés par la porte de sécurité (liste blanche, CDN, score).",
                      "Bans proposed then refused by the safety gate (allowlist, CDN, score)."),
    "alerts": ("Alertes émises par web-monitor (site qui ne répond pas, anomalie).",
               "Alerts raised by web-monitor (site not answering, anomaly)."),
    "ssh_failed": ("Tentatives de connexion SSH refusées (mot de passe ou clé invalide).",
                   "Failed SSH login attempts (wrong password or key)."),
    "pg_errors": ("Erreurs journalisées par PostgreSQL ce jour-là, tous niveaux retenus.",
                  "Errors logged by PostgreSQL that day, all retained levels."),
    "pg_auth": ("Échecs d'authentification PostgreSQL (mauvais mot de passe ou utilisateur inconnu).",
                "PostgreSQL authentication failures (wrong password or unknown user)."),
    "pg_syntax": ("Erreurs de syntaxe SQL renvoyées par PostgreSQL, souvent liées à une tentative d'injection.",
                  "SQL syntax errors returned by PostgreSQL, often linked to an injection attempt."),
}
IPS_EXPLANATION = ("Nombre d'adresses IP distinctes à l'origine de ces événements (la colonne IP est masquée par défaut).",
                   "Number of distinct IP addresses behind these events (the IP column is hidden by default).")

DOC_URL = "https://github.com/Rencontres-Linux-au-Quebec/rlq-admin-tools/blob/main/doc/fr/33-attack-daily-report.md"   # 0.22
LANG = "en"
VERBOSE = False


def tr(french, english):
    """Bilingual text: the language chosen with --lang, LANGUAGE in the configuration, or the environment."""
    return french if LANG == "fr" else english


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
        return COLOR_MODULE.enabled("attack-daily-report", stream)
    return stream.isatty() and not os.environ.get("NO_COLOR") and os.environ.get("TERM") != "dumb"


colors_wanted()              # the choice is given to the programs started (NGINX_TOOLS_COLOR_OUT)


def eprint(*args):
    print(*args, file=sys.stderr, flush=True)


def trace(text):
    if VERBOSE:
        eprint("  [verbose] " + text)


def detect_language(argv, values=None):
    """--lang on the command line, then LANGUAGE in the configuration, then the environment (fr* -> French)."""
    for i, item in enumerate(argv):
        if item == "--lang" and i + 1 < len(argv) and argv[i + 1] in ("en", "fr"):
            return argv[i + 1]
        if item.startswith("--lang=") and item[7:] in ("en", "fr"):
            return item[7:]
    suite = os.environ.get("NGINX_TOOLS_LANG", "")                 # language given by the program that starts this one: like --lang
    if suite in ("en", "fr"):
        return suite
    if values and values.get("LANGUAGE") in ("en", "fr"):
        return values["LANGUAGE"]
    env = os.environ.get("LC_ALL") or os.environ.get("LC_MESSAGES") or os.environ.get("LANG") or ""
    return "fr" if env.lower().startswith("fr") else "en"


def yes_no(value, default=False):
    if value is None or value == "":
        return default
    return str(value).strip().lower() in TRUE_WORDS


def read_key_values(path, values):
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            m = re.match(r'^\s*([A-Z][A-Z0-9_]*)\s*=\s*(?:"([^"]*)"|\'([^\']*)\'|([^#\s]*))', line)
            if m:
                values[m.group(1)] = next(g for g in (m.group(2), m.group(3), m.group(4)) if g is not None)


def read_config(explicit=None):
    """(values, files read): explicit (-c/--config) = that file ALONE, which must exist; otherwise the common file, the program
    file, then the user file (the last one read wins). apps/_config.py does the reading when present (config.lire)."""
    if explicit and not os.path.isfile(explicit):
        raise FileNotFoundError(f"configuration file not found: {explicit}")
    config = load_shared("_config")
    if config is not None:
        return config.lire(SCRIPT_NAME, explicit)
    values, files = {}, []
    for path in ([explicit] if explicit else [COMMON_CONF, SYSTEM_CONF, os.path.expanduser("~/.app-default.conf"), os.path.expanduser(USER_CONF)]):
        try:
            read_key_values(path, values)
        except OSError:
            continue
        files.append(path)
    return values, files


def setting(key, values, cli=None):
    """Value of a key: command line first, then the configuration file, then the environment, then the default."""
    if cli not in (None, ""):
        return cli
    if values.get(key) not in (None, ""):
        return values[key]
    return os.environ.get(key) or DEFAULTS.get(key, "")


def load_profile(path):
    profile = {}
    with open(path, encoding="utf-8") as f:
        for line in f:
            m = re.match(r'^\s*([A-Z_][A-Z0-9_]*)=(?:"([^"]*)"|(\S*))', line)
            if m:
                profile[m.group(1)] = m.group(2) if m.group(2) is not None else m.group(3)
    return profile


def unit_exists(unit):
    if not shutil.which("systemctl"):
        return False
    try:
        r = subprocess.run(["systemctl", "list-unit-files", unit, "--no-legend"], capture_output=True, text=True, timeout=20)
    except (OSError, subprocess.TimeoutExpired):
        return False
    return any(line.split()[:1] == [unit] for line in r.stdout.splitlines())


def detect_applications(forced, warnings):
    """[{name, label, profile}] : the applications named by --app, or the profiles of apps/*.conf whose files or units exist."""
    found, known = [], []
    for path in sorted(glob.glob(os.path.join(APPS_DIR, "*.conf"))):
        try:
            profile = load_profile(path)
        except OSError:
            continue
        name = profile.get("APP_NAME", "")
        if not name:
            continue
        known.append(name)
        if forced:
            present = name in forced
        else:
            present = any(os.path.exists(p) for p in profile.get("DETECT_FILES", "").split()) or \
                any(unit_exists(u) for u in profile.get("DETECT_UNITS", "").split())
        trace(f"application {name}: {'detected' if present else 'absent'}")
        if present:
            found.append({"name": name, "label": profile.get("APP_LABEL", name), "profile": profile})
    for name in forced or []:
        if name not in known:
            warnings.append(tr(f"application inconnue : {name} (profils : {' '.join(known) or 'aucun'})",
                               f"unknown application: {name} (profiles: {' '.join(known) or 'none'})"))
    return found


def pg_hba_files():
    """Access file of PostgreSQL: /etc/postgresql on Debian and Ubuntu, the data folder elsewhere."""
    places = ("/etc/postgresql/*/main/pg_hba.conf", "/var/lib/pgsql/data/pg_hba.conf", "/var/lib/pgsql/*/data/pg_hba.conf", "/var/lib/postgres/data/pg_hba.conf")
    return next((p for p in places if glob.glob(p)), places[0])


def install_command(package):
    """Command of this distribution that installs a package (apps/_requis.py), or its name when it is not known."""
    requis = load_shared("_requis")
    return (requis.commande(package) if requis else "") or package


def ssh_service():
    """Name of the SSH service: ssh on Debian and Ubuntu, sshd elsewhere."""
    requis = load_shared("_requis")
    return "sshd" if requis and requis.gestionnaire() not in ("apt-get", None) else "ssh"


def detect_components():
    """Services present on this server: nginx, postgresql, ssh, fail2ban."""
    components = []
    if shutil.which("nginx") or os.path.isdir("/etc/nginx"):
        components.append("nginx")
    if glob.glob("/var/log/postgresql/*.log*") or os.path.isdir("/etc/postgresql") or os.path.isdir("/var/lib/pgsql") or shutil.which("psql"):
        components.append("postgresql")
    if os.path.exists("/etc/ssh/sshd_config") or os.path.exists("/usr/sbin/sshd"):
        components.append("ssh")
    if os.path.isdir("/etc/fail2ban") or shutil.which("fail2ban-client"):
        components.append("fail2ban")
    trace("components: " + (" ".join(components) or "none"))
    return components


def open_text(path):
    if path.endswith(".gz"):
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    if path.endswith(".xz"):
        return lzma.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, encoding="utf-8", errors="replace")


def matching_files(patterns, since_ts, warnings, what, warn=True):
    """Files of the patterns modified since the start of the period (rotations included, compressed or not)."""
    found = set()
    for pattern in patterns:
        for path in glob.glob(os.path.expanduser(pattern)):
            try:
                if os.path.isfile(path) and os.path.getmtime(path) >= since_ts:
                    found.add(path)
            except OSError:
                pass
    if not found and warn:
        warnings.append(tr(f"aucun fichier recent pour {what} ({' '.join(patterns)})",
                           f"no recent file for {what} ({' '.join(patterns)})"))
    return sorted(found)


def add(agg, day, source, label, count=1):
    agg.setdefault(day, {}).setdefault(source, collections.Counter())[label] += count


def nginx_local(ts):
    """Naive local time of an nginx timestamp (dd/Mon/yyyy:hh:mm:ss +zzzz); month names are read without the locale."""
    m = NGINX_TS_RE.match(ts)
    if not m or m.group(2) not in MONTHS:
        return None
    sign = 1 if m.group(7) == "+" else -1
    zone = dt.timezone(sign * dt.timedelta(hours=int(m.group(8)), minutes=int(m.group(9))))
    stamp = dt.datetime(int(m.group(3)), MONTHS[m.group(2)], int(m.group(1)), int(m.group(4)), int(m.group(5)),
                        int(m.group(6)), tzinfo=zone)
    return stamp.astimezone().replace(tzinfo=None)


def scope_of_file(name, applications):
    """Application whose ACCESS_LOGS pattern names this file: the most specific pattern wins (no '*' before a '*')."""
    matches = []
    for app in applications:
        for pattern in app["profile"].get("ACCESS_LOGS", "").split():
            if fnmatch.fnmatch(name, pattern):
                matches.append((pattern.count("*"), app["name"]))
    return sorted(matches)[0][1] if matches else None


def blocked_by_nginx(line, status):
    """0.8: True when nginx answered the request itself with an error, without the application: us=- (no upstream) and a status of
    400 or more, 499 excepted (the client closed the connection). Without us= in the line (log format of another origin), only 444
    and 429, that nginx alone gives, count as blocked."""
    m = UPSTREAM_RE.search(line.rstrip("\n"))
    if m is None:
        return status in NGINX_ONLY_STATUSES
    return m.group(1) in ("-", "") and status >= "400" and status != "499"


def read_firewall(agg, state_dir, valid, warnings):
    """0.8: packets blocked by the CrowdSec ipsets, per day, from blocked-daily.tsv of sync-crowdsec-blocklist.sh 1.45 (one line per
    synchronisation: date, packets, addresses). Returns the first day of the record, or None when CrowdSec is absent or the record
    does not exist yet (the columns are then left out, or shown as "-" before that day)."""
    if not state_dir or not os.path.isdir(state_dir):
        return None
    path = os.path.join(state_dir, "blocked-daily.tsv")
    if not os.path.isfile(path):
        warnings.append(tr(f"pare-feu : {path} absent (sync-crowdsec-blocklist.sh 1.45 ou plus recent l'ecrit a chaque "
                           "synchronisation) : colonnes received et fw_blocked sans valeur",
                           f"firewall: {path} missing (sync-crowdsec-blocklist.sh 1.45 or later writes it at every "
                           "synchronisation): columns received and fw_blocked without value"))
        return "9999-12-31"
    first = None
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            for line in f:
                cols = line.rstrip("\n").split("\t")
                if len(cols) < 2 or not re.match(r"\d{4}-\d{2}-\d{2}", cols[0]) or not cols[1].isdigit():
                    continue
                day = cols[0][:10]
                first = day if first is None or day < first else first
                if day in valid and int(cols[1]):
                    add(agg, day, "fw_blocked", "packets", int(cols[1]))
    except OSError as err:
        warnings.append(tr(f"lecture impossible : {path} ({err})", f"cannot read: {path} ({err})"))
        return "9999-12-31"
    return first or "9999-12-31"


def read_access(agg, patterns, valid, since_ts, applications, default_scope, warnings, cutoff=None, hourly=False):
    for path in matching_files(patterns, since_ts, warnings, tr("les journaux d'acces nginx", "the nginx access logs")):
        scope = scope_of_file(os.path.basename(path), applications) or default_scope
        trace(f"access log {path} -> {scope}")
        try:
            with open_text(path) as f:
                for line in f:
                    m = ACCESS_RE.match(line)
                    if not m:
                        continue
                    stamp = nginx_local(m.group("ts"))
                    if stamp is None:
                        continue
                    key = stamp.strftime("%Y-%m-%d %H") if hourly else stamp.date().isoformat()   # 0.12: hour rows with --hourly
                    if key not in valid:
                        continue
                    if cutoff is not None and stamp < cutoff:          # 0.11: --report-relative, exact to the minute
                        continue
                    day, ip = key, m.group("ip")
                    url = urllib.parse.unquote_plus(m.group("url"))
                    status = m.group("status")
                    add(agg, day, f"{scope}.requests", ip)
                    blocked = blocked_by_nginx(line, status)
                    if not blocked:
                        add(agg, day, f"{scope}.app", ip)
                    families = [name for name, rx in FAMILIES if rx.search(url)]
                    if families:
                        add(agg, day, f"{scope}.sqli", ip)
                        add(agg, day, f"{scope}.nginx_sqli" if blocked else f"{scope}.sqli_app", ip)
                        add(agg, day, f"{scope}.sqli_status", status)
                        if status.startswith("2"):             # answered: to check (--advise)
                            add(agg, day, f"{scope}.sqli_2xx", ip)
                        for name in families:
                            add(agg, day, f"{scope}.sqli_family", name)
                        if families == ["boolean"]:          # 0.11: only the weakest pattern matched: to check
                            doubt([day], [f"{scope}.sqli", f"{scope}.sqli_app", f"{scope}.nginx_sqli"])
                    else:
                        if blocked:
                            add(agg, day, f"{scope}.nginx_blocked", ip)
                        if PROBE_RE.search(url) and ip not in LOOPBACK_IPS:
                            add(agg, day, f"{scope}.probes", ip)
        except PermissionError:
            warnings.append(tr(f"lecture refusée : {path} (droits root ou groupe adm ?)",
                               f"read denied: {path} (root or adm group needed?)"))
            doubt(valid, [scope])                            # 0.11: the figures of this log are incomplete
        except (OSError, EOFError, ValueError, lzma.LZMAError) as err:
            warnings.append(tr(f"lecture impossible : {path} ({err})", f"cannot read: {path} ({err})"))
            doubt(valid, [scope])


def read_fail2ban(agg, patterns, valid, since_ts, warnings, events=None):
    """Bans of fail2ban per day; 0.27: with events, every Ban and Unban is also kept with its time and jail
    (events: list of (local time, ip, "ban" or "lift", origin), used by --advise for the allowlisted addresses)."""
    for path in matching_files(patterns, since_ts, warnings, "fail2ban"):
        try:
            with open_text(path) as f:
                for line in f:
                    m = F2B_RE.match(line)
                    if not m or m.group(1) not in valid:
                        continue
                    if events is not None:
                        events.append((line[:19], m.group(4), "ban" if m.group(3) == "Ban" else "lift",
                                       f"fail2ban {m.group(2)}"))
                    if m.group(3) != "Ban":
                        continue
                    add(agg, m.group(1), "fail2ban", m.group(4))
                    add(agg, m.group(1), "fail2ban_jail", m.group(2))
        except PermissionError:
            warnings.append(tr(f"lecture refusée : {path}", f"read denied: {path}"))
        except (OSError, EOFError, ValueError, lzma.LZMAError) as err:
            warnings.append(tr(f"lecture impossible : {path} ({err})", f"cannot read: {path} ({err})"))


def read_tsv(path, warnings, what):
    """Rows of a tab-separated state file written by the suite; a missing file is reported once, and gives no rows."""
    if not os.path.isfile(path):
        warnings.append(tr(f"fichier d'etat absent : {path} ({what})", f"state file not found: {path} ({what})"))
        return []
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return [line.rstrip("\n").split("\t") for line in f if line.strip()]
    except OSError as err:
        warnings.append(tr(f"lecture impossible : {path} ({err})", f"cannot read: {path} ({err})"))
        return []


def read_state(agg, audit_dir, alert_file, valid, warnings, events=None):
    """Bans and lifts of nginx-log-audit.sh, refusals of its gate (when nginx is present), alerts of web-monitor.py (local time).
    0.27: with events, each ban and lift of bans.tsv is also kept with its time (see read_fail2ban)."""
    if audit_dir:
        for cols in read_tsv(os.path.join(audit_dir, "bans.tsv"), warnings, "nginx-log-audit"):
            if len(cols) < 3 or cols[0][:10] not in valid:
                continue
            day, action = cols[0][:10], cols[1]
            if action.startswith("bann"):
                add(agg, day, "audit_bans", cols[2])
                add(agg, day, "audit_origin", cols[4] if len(cols) > 4 and cols[4] not in ("", "-") else "-")
                if events is not None:
                    events.append((cols[0][:19], cols[2], "ban", "nginx-log-audit"))
            elif action.startswith("lev"):
                add(agg, day, "audit_lifts", cols[2])
                if events is not None:
                    events.append((cols[0][:19], cols[2], "lift", "nginx-log-audit"))
        for cols in read_tsv(os.path.join(audit_dir, "gate-refusals.tsv"), warnings, "nginx-log-audit gate"):
            if len(cols) >= 3 and cols[0][:10] in valid:
                add(agg, cols[0][:10], "gate_refusals", cols[2])
    if alert_file is None:
        return
    for cols in read_tsv(alert_file, warnings, "web-monitor"):
        if len(cols) >= 2 and cols[0][:10] in valid:
            kind = cols[3] if len(cols) > 3 and cols[3] in ALERT_KINDS else "alert"
            add(agg, cols[0][:10], "alerts", kind)


def syslog_date(month, day, today):
    """Syslog lines carry no year: the current year, or the previous one when the date would be in the future."""
    if month not in MONTHS:
        return None
    for year in (today.year, today.year - 1):
        try:
            stamp = dt.date(year, MONTHS[month], int(day))
        except ValueError:
            return None
        if stamp <= today:
            return stamp
    return None


def read_ssh_journal(agg, valid, since_ts, warnings):
    """SSH failures from systemd-journald (Debian 13 and recent systems keep no auth.log by default)."""
    since = dt.date.fromtimestamp(since_ts).isoformat()
    try:
        done = subprocess.run(["journalctl", "--no-pager", "-o", "short-iso", "--since", since,
                               "-u", "ssh", "-u", "sshd"], capture_output=True, text=True, timeout=300)
    except (OSError, subprocess.SubprocessError) as err:
        warnings.append(tr(f"journald illisible pour SSH ({err})", f"journald unreadable for SSH ({err})"))
        return None
    if done.returncode != 0:
        first = (done.stderr.strip().splitlines() or ["?"])[0]
        warnings.append(tr(f"journalctl refuse la lecture SSH ({first}) : droits root ou groupe systemd-journal ?",
                           f"journalctl refused the SSH read ({first}): root or systemd-journal group?"))
        return None
    for line in done.stdout.splitlines():
        m = SSH_JOURNAL_RE.match(line)
        if not m or m.group(1) not in valid:
            continue
        ip = SSH_IP_RE.search(line)
        add(agg, m.group(1), "ssh_failed", ip.group(1) if ip else "-")
    return "journald"


def read_ssh(agg, patterns, valid, since_ts, today, warnings):
    """Source of the SSH logins that could be read: "files", "journald", or None."""
    files = matching_files(patterns, since_ts, warnings, "SSH", warn=False)
    if not files and shutil.which("journalctl"):
        return read_ssh_journal(agg, valid, since_ts, warnings)
    if not files:
        matching_files(patterns, since_ts, warnings, "SSH")
        return None
    read_any = None
    for path in files:
        try:
            with open_text(path) as f:
                for line in f:
                    m = SSH_RE.match(line)
                    if not m:
                        continue
                    stamp = syslog_date(m.group(1), m.group(2), today)
                    ip = SSH_IP_RE.search(line)
                    if stamp is None or stamp.isoformat() not in valid:
                        continue
                    add(agg, stamp.isoformat(), "ssh_failed", ip.group(1) if ip else "-")
            read_any = "files"
        except PermissionError:
            warnings.append(tr(f"lecture refusée : {path} (droits root ?)", f"read denied: {path} (root needed?)"))
        except (OSError, EOFError, ValueError, lzma.LZMAError) as err:
            warnings.append(tr(f"lecture impossible : {path} ({err})", f"cannot read: {path} ({err})"))
    return read_any


def pg_signature(level, message):
    """Message of a PostgreSQL error without its values (quoted texts and numbers), so that the same error is counted once."""
    text = re.sub(r'"[^"]*"', '"..."', message)
    text = re.sub(r"'[^']*'", "'...'", text)
    text = re.sub(r"\d+", "N", text)
    return f"{level}: {text.strip()}"[:140]


def read_postgres(agg, patterns, valid, since_ts, warnings):
    for path in matching_files(patterns, since_ts, warnings, "PostgreSQL"):
        try:
            with open_text(path) as f:
                for line in f:
                    m = PG_RE.match(line)
                    if not m or m.group(1) not in valid:
                        continue
                    day, level, message = m.group(1), m.group(2), m.group(3)
                    add(agg, day, "pg_errors", level)
                    add(agg, day, "pg_message", pg_signature(level, message))
                    if "authentication failed" in message:
                        add(agg, day, "pg_auth", level)
                    # 0.33: "postgres@base" is an administrator or one of our tools, never the application: its mistakes are not an injection
                    if "syntax error at or near" in message and not PG_ADMIN_RE.match(line):
                        add(agg, day, "pg_syntax", level)
        except PermissionError:
            warnings.append(tr(f"lecture refusée : {path} (droits root ?)", f"read denied: {path} (root needed?)"))
        except (OSError, EOFError, ValueError, lzma.LZMAError) as err:
            warnings.append(tr(f"lecture impossible : {path} ({err})", f"cannot read: {path} ({err})"))


def build_columns(scopes, components, alerts_present, firewall=False):
    """Columns of the report: {id, source, kind ('events', 'ips' or 'received'), label}. The id names the column in CSV and JSON.
    0.8: the distinct-address columns end with "_ip" (was "_ips"); with the firewall record, received and fw_blocked come first."""
    columns = []

    def column(source, kind, key):
        french, english = LABELS[key]
        suffix = (" - IP distinctes", " - distinct IPs") if kind == "ips" else ("", "")
        columns.append({"id": source + ("_ip" if kind == "ips" else ""), "source": source, "kind": kind,
                        "label": (french + suffix[0], english + suffix[1]), "key": key})

    if firewall:
        column("received", "received", "received")
        column("fw_blocked", "events", "fw_blocked")
    for scope in scopes:
        for key, with_ips in APP_METRICS:
            source = f"{scope}.{key}"
            column(source, "events", key)
            if with_ips:
                column(source, "ips", key)
    if "fail2ban" in components:
        column("fail2ban", "events", "fail2ban")
        column("fail2ban", "ips", "fail2ban")
    if "nginx" in components:
        column("audit_bans", "events", "audit_bans")
        column("audit_bans", "ips", "audit_bans")
        column("audit_lifts", "events", "audit_lifts")
        column("gate_refusals", "events", "gate_refusals")
    if alerts_present:
        column("alerts", "events", "alerts")
    if "ssh" in components:
        column("ssh_failed", "events", "ssh_failed")
        column("ssh_failed", "ips", "ssh_failed")
    if "postgresql" in components:
        column("pg_errors", "events", "pg_errors")
        column("pg_auth", "events", "pg_auth")
        column("pg_syntax", "events", "pg_syntax")
    return columns


def value_of(column, counter):
    return len(counter) if column["kind"] == "ips" else sum(counter.values())


def day_value(column, counters, day, columns, fw_since):
    """Value of a column for one day; None ("-") for the firewall columns before the first day of the firewall record. received =
    packets blocked by the firewall + requests received by nginx (every scope)."""
    if column["source"] in ("fw_blocked", "received") and (fw_since is None or day < fw_since):
        return None
    if column["kind"] == "received":
        total = sum(counters.get("fw_blocked", collections.Counter()).values())
        for other in columns:
            if other["key"] == "requests" and other["kind"] == "events":
                total += sum(counters.get(other["source"], collections.Counter()).values())
        return total
    return value_of(column, counters.get(column["source"], collections.Counter()))


# 0.8: abnormal values, in color in the text table (terminal) and the HTML page, and as "flags" in JSON.
# "bad": any value above 0 is a problem (an injection that reached the application, a malformed SQL query, a refused PostgreSQL login);
# "high": a day far above the usual level of its column (at least OUTLIER_MIN and OUTLIER_FACTOR times the median of the days).
BAD_KEYS = ("sqli_app", "pg_syntax", "pg_auth")
OUTLIER_FACTOR = 3
OUTLIER_MIN = 10


def anomaly_flags(columns, rows):
    """{column id: {date: 'bad' or 'high'}} for the days whose value is abnormal."""
    flags = {}
    for column in columns:
        if column["kind"] == "received":
            continue
        values = sorted(row["values"][column["id"]] for row in rows if row["values"][column["id"]] is not None)
        if not values:
            continue
        median = values[len(values) // 2]
        limit = max(OUTLIER_MIN, OUTLIER_FACTOR * max(median, 1))
        for row in rows:
            value = row["values"][column["id"]]
            if not value:
                continue
            if column["key"] in BAD_KEYS:
                flags.setdefault(column["id"], {})[row["date"]] = "bad"
            elif value >= limit:
                flags.setdefault(column["id"], {})[row["date"]] = "high"
    return flags


def top_details(counters, limit):
    """{source: [[label, count], ...]} of the most frequent labels (addresses, families, kinds)."""
    return {source: [[label, count] for label, count in counter.most_common(limit)] for source, counter in counters.items() if counter}


def build_report(agg, days, columns, meta):
    rows = []
    totals = {}
    fw_since = meta.get("firewall_since")
    for day in days:
        counters = agg.get(day, {})
        for source, counter in counters.items():
            totals.setdefault(source, collections.Counter()).update(counter)
        rows.append({"date": day,
                     "values": {c["id"]: day_value(c, counters, day, columns, fw_since) for c in columns},
                     "details": top_details(counters, DETAIL_FILE)})
    for row in rows:                                   # 0.11: the values to check ("*") of each day
        row["uncertain"] = [c["id"] for c in columns if approximate(row["date"], c["source"])]
    total_values = {}
    for c in columns:
        if c["source"] in ("fw_blocked", "received"):
            known = [row["values"][c["id"]] for row in rows if row["values"][c["id"]] is not None]
            total_values[c["id"]] = sum(known) if known else None     # the days with a firewall record only
        else:
            total_values[c["id"]] = value_of(c, totals.get(c["source"], collections.Counter()))
    flags = anomaly_flags(columns, rows)
    for row in rows:
        row["flags"] = {cid: by_day[row["date"]] for cid, by_day in flags.items() if row["date"] in by_day}
    report = dict(meta)
    report.update({"columns": columns, "rows": rows, "totals": total_values,
                   "total_details": top_details(totals, DETAIL_FILE), "days": days,
                   "uncertain_totals": [c["id"] for c in columns if any(c["id"] in row["uncertain"] for row in rows)]})
    return report


# --advise: recommendations deduced from the figures of THIS server. The program checks what it can itself (answers to the
# SQL injections, banned addresses that name a CDN, recurring PostgreSQL errors, SSH password logins) and gives the exact
# commands for the rest. It never bans, unbans or changes a configuration.
CDN_RE = re.compile(r"cloudflare|akamai|fastly|incapsula|imperva|bunnycdn|b-cdn", re.I)
BOT_RE = re.compile(r"googlebot|google\.com$|search\.msn\.com$|bingbot|yandex|applebot|duckduckgo|baidu|qwant|ahrefs|semrush|"
                    r"facebook|meta|petalsearch|seznam", re.I)
RESIDENTIAL_RE = re.compile(r"(?:^|[.-])(?:dsl|adsl|vdsl|cable|fibre|fiber|ftth|dyn|dynamic|pool|res|home|client|ppp)[.-]"
                            r"|bell\.ca$|videotron|cogeco|rogers|telus|sympatico|ebox|distributel|fizz|comcast|verizon|orange", re.I)
HEAVY_REQUESTS = 3000      # requests of ONE address in ONE day: a robot or a scraper (rate limit rather than ban)
LOOKUP_LIMIT = 30          # reverse DNS lookups at most (banned and busiest addresses)
LOOKUP_SECONDS = 8         # total time given to these lookups
LEVELS = ("critical", "warning", "info")


def level_label(level):
    return {"critical": tr("CRITIQUE", "CRITICAL"), "warning": tr("ATTENTION", "WARNING"), "info": "INFO"}[level]


def reverse_names(addresses, resolver=None, seconds=LOOKUP_SECONDS):
    """{address: name} for at most LOOKUP_LIMIT addresses, in parallel and within `seconds`; "" when there is no answer."""
    import concurrent.futures
    resolver = resolver or (lambda ip: socket.gethostbyaddr(ip)[0])
    names = {}
    wanted = list(dict.fromkeys(addresses))[:LOOKUP_LIMIT]
    if not wanted:
        return names
    pool = concurrent.futures.ThreadPoolExecutor(max_workers=8)
    futures = {pool.submit(resolver, ip): ip for ip in wanted}
    done, _late = concurrent.futures.wait(futures, timeout=seconds)
    for future in done:
        try:
            names[futures[future]] = future.result() or ""
        except Exception:  # noqa: BLE001 - no PTR record, unreachable resolver: no name
            names[futures[future]] = ""
    pool.shutdown(wait=False)
    return names


def ssh_password_auth(root="/etc/ssh"):
    """'yes' or 'no' for PasswordAuthentication (first value read wins, drop-ins first as with Include), None if unreadable."""
    paths = sorted(glob.glob(os.path.join(root, "sshd_config.d", "*.conf"))) + [os.path.join(root, "sshd_config")]
    readable = False
    for path in paths:
        try:
            with open(path, encoding="utf-8", errors="replace") as f:
                readable = True
                for line in f:
                    words = line.split()
                    if not words or words[0].startswith("#"):
                        continue
                    if words[0].lower() == "match":           # options of a Match block apply to some logins only
                        break
                    if words[0].lower() == "passwordauthentication" and len(words) > 1:
                        return words[1].lower()
        except OSError:
            continue
    return "yes" if readable else None


def waves(day_counts):
    """Runs of consecutive days with events: [(start, end, total)], the biggest first."""
    runs, current = [], None
    for day, count in day_counts:
        if count:
            if current is None:
                current = [day, day, 0]
            current[1], current[2] = day, current[2] + count
        elif current is not None:
            runs.append(tuple(current))
            current = None
    if current is not None:
        runs.append(tuple(current))
    return sorted(runs, key=lambda run: -run[2])


def wave_text(run):
    start, end, total = run
    return f"{start} ({total})" if start == end else f"{start} -> {end} ({total})"


def top_text(counter, limit=5):
    return ", ".join(f"{label} ({n})" for label, n in counter.most_common(limit))


def safe_ip(ip):
    """0.8: an address read in a log goes into a command only when it is a real IP address (nothing else can reach the shell)."""
    try:
        return str(ipaddress.ip_address(ip))
    except ValueError:
        return None


def run_quiet(args, seconds=5):
    """(return code, standard output) of a read-only command, or None when it cannot run (missing, timeout, error)."""
    try:
        done = subprocess.run(args, capture_output=True, text=True, timeout=seconds, check=False)
    except (OSError, subprocess.SubprocessError):
        return None
    return done.returncode, done.stdout


def current_bans(ips, components, runner=None):
    """0.27: where each address is blocked NOW, read-only: manual firewall rule (iptables/ip6tables DROP, ufw deny),
    fail2ban jails, CrowdSec ipsets. Returns {ip: {"banned": [where], "unknown": [what could not be read]}}.
    An address is "not banned" only when nothing is in "unknown": otherwise its state is uncertain."""
    runner = runner or run_quiet
    states = {ip: {"banned": [], "unknown": [], "not_ignored": None} for ip in ips}
    if not ips:
        return states
    if os.geteuid() != 0 and runner is run_quiet:
        for state in states.values():
            state["unknown"].append(tr("root requis", "root needed"))
        return states
    jails, ignored = None, {}
    if "fail2ban" in components:
        status = runner(["fail2ban-client", "status"])
        if status and status[0] == 0:
            m = re.search(r"Jail list:\s*(.*)", status[1])
            jails = {}
            for jail in [j.strip() for j in (m.group(1) if m else "").split(",") if j.strip()]:
                listed = runner(["fail2ban-client", "status", jail])
                found = re.search(r"Banned IP list:\s*(.*)", listed[1]) if listed and listed[0] == 0 else None
                jails[jail] = set(found.group(1).split()) if found else None
                ignored[jail] = ignore_networks(runner(["fail2ban-client", "get", jail, "ignoreip"]))
    ufw = runner(["ufw", "status"]) if shutil.which("ufw") else None
    for ip, state in states.items():
        table = "ip6tables" if ":" in ip else "iptables"
        if shutil.which(table) or runner is not run_quiet:
            rule = runner([table, "-C", "INPUT", "-s", ip, "-j", "DROP"])
            if rule is None:
                state["unknown"].append(tr("pare-feu", "firewall"))
            elif rule[0] == 0:
                state["banned"].append(tr(f"pare-feu ({table} DROP)", f"firewall ({table} DROP)"))
        if ufw and ufw[0] == 0 and re.search(r"\bDENY\b.*(?<![\d.:])" + re.escape(ip) + r"(?![\d.:/])", ufw[1]):
            state["banned"].append(tr("pare-feu (ufw deny)", "firewall (ufw deny)"))
        if "fail2ban" in components:
            if jails is None:
                state["unknown"].append("fail2ban")
            else:
                for jail, listed in sorted(jails.items()):
                    if listed is None:
                        state["unknown"].append(f"fail2ban {jail}")
                    elif ip in listed:
                        state["banned"].append(f"fail2ban {jail}")
                # 0.28: the jails whose ignoreip does not cover the address (None: ignoreip could not be read)
                if jails and all(ignored.get(j) is not None for j in jails):
                    state["not_ignored"] = [j for j in sorted(jails) if not ip_in_networks(ip, ignored[j])]
        if shutil.which("ipset") or runner is not run_quiet:
            for name in ("crowdsec-blocklist-v4", "crowdsec-blocklist-v6"):
                test = runner(["ipset", "test", name, ip])
                if test is not None and test[0] == 0:
                    state["banned"].append(tr(f"liste CrowdSec ({name})", f"CrowdSec list ({name})"))
    return states


def ignore_networks(result):
    """0.28: networks of "fail2ban-client get JAIL ignoreip", or None when the command failed (names and text are skipped)."""
    if not result or result[0] != 0:
        return None
    networks = []
    for word in re.findall(r"[0-9A-Fa-f:.]+(?:/\d+)?", result[1]):
        try:
            networks.append(ipaddress.ip_network(word, strict=False))
        except ValueError:
            pass
    return networks


def ip_in_networks(ip, networks):
    try:
        address = ipaddress.ip_address(ip)
    except ValueError:
        return False
    return any(address.version == n.version and address in n for n in networks)


def ssh_maxretry(context):
    """0.29: (maxretry of the sshd jail, True when read from fail2ban); 5, the fail2ban default, when it cannot be read."""
    if context.get("ssh_maxretry") is not None:
        return int(context["ssh_maxretry"]), True
    runner = context.get("ban_runner")
    if runner is None and os.geteuid() != 0:
        return 5, False
    result = (runner or run_quiet)(["fail2ban-client", "get", "sshd", "maxretry"])
    if result and result[0] == 0 and result[1].strip().isdigit():
        return int(result[1].strip()), True
    return 5, False


def ban_story(ip, events):
    """0.27: (number of bans, last ban (time, origin), lift after it (time, origin) or None) of an address in the period."""
    mine = sorted((e for e in events if e[1] == ip), key=lambda e: e[0])
    bans = [e for e in mine if e[2] == "ban"]
    if not bans:
        return 0, None, None
    last = bans[-1]
    lift = next((e for e in mine if e[2] == "lift" and e[0] >= last[0]), None)
    return len(bans), (last[0][:16], last[3]), (lift[0][:16], lift[3]) if lift else None


def build_advice(agg, days, scopes, components, context, resolver=None):
    """Recommendations, the most serious first: [{level, title, facts: [...], commands: [...]}]."""
    advice = []

    def counter(source):
        total = collections.Counter()
        for day in days:
            total.update(agg.get(day, {}).get(source, collections.Counter()))
        return total

    def per_day(source):
        return [(day, sum(agg.get(day, {}).get(source, collections.Counter()).values())) for day in days]

    def note(level, title, facts, commands=()):
        advice.append({"level": level, "title": title, "facts": [f for f in facts if f], "commands": list(commands)})

    end = dt.date.fromisoformat(days[-1])
    audit_dir = context.get("audit_dir") or ""
    # 0.8: the commands read the logs of the configuration (ACCESS_LOG, POSTGRES_LOG), not fixed paths
    # (globs left unquoted for the shell; a value with ; | > ... makes read_only() refuse to run the command)
    access_logs = " ".join((context.get("access_log") or DEFAULTS["ACCESS_LOG"]).split())
    pg_logs = " ".join((context.get("postgres_log") or DEFAULTS["POSTGRES_LOG"]).split())
    listes = context.get("listes")

    def allowlisted(ip):
        try:
            return listes.blanche_de(ip).libelle or "?" if listes and listes.blanche_de(ip) else ""
        except Exception:  # noqa: BLE001 - not an address, broken entry: not listed
            return ""

    # 1. Protection missing
    if "fail2ban" not in components and ({"nginx", "ssh"} & set(components)):
        note("critical", tr("fail2ban absent", "fail2ban missing"),
             [tr("ce serveur est exposé (nginx ou SSH) sans fail2ban : aucune attaque n'est bannie automatiquement",
                 "this server is exposed (nginx or SSH) without fail2ban: no attack is banned automatically")],
             [install_command("fail2ban"), "nginx-hardening.sh --update"])

    # 2. SQL injections: waves, and the attempts that got a 2xx answer
    sqli_days = collections.defaultdict(int)
    for scope in scopes:
        attempts = counter(f"{scope}.sqli")
        if not attempts:
            continue
        for day, n in per_day(f"{scope}.sqli"):
            sqli_days[day] += n
        answered = counter(f"{scope}.sqli_2xx")
        runs = waves(per_day(f"{scope}.sqli"))
        facts = [tr(f"{sum(attempts.values())} tentatives d'injection SQL de {len(attempts)} adresse(s), en {len(runs)} vague(s) : "
                    f"{', '.join(wave_text(r) for r in runs[:5])}",
                    f"{sum(attempts.values())} SQL injection attempts from {len(attempts)} address(es), in {len(runs)} wave(s): "
                    f"{', '.join(wave_text(r) for r in runs[:5])}")]
        commands = ["sqli-investigate.py --top 20"]
        if answered:
            facts.append(tr(f"{sum(answered.values())} de ces requêtes ont reçu une réponse 2xx : {top_text(answered)}. "
                            "Une reponse 2xx n'est pas une preuve d'injection, mais seule la base peut l'exclure.",
                            f"{sum(answered.values())} of these requests got a 2xx answer: {top_text(answered)}. "
                            "A 2xx answer is not a proof of injection, but only the database can rule it out."))
            first_ip = next((safe_ip(ip) for ip, _n in answered.most_common() if safe_ip(ip)), None)
            if first_ip:
                commands.append(f"zgrep -hF '{first_ip} ' {access_logs} | awk '$9 ~ /^2/' | tail -n 20")
            commands.append(f"zgrep -hA1 'ERROR:' {pg_logs} | grep 'STATEMENT' | tail -n 40")
        else:
            facts.append(tr(f"aucune n'a reçu de réponse 2xx (statuts : {top_text(counter(f'{scope}.sqli_status'))})",
                            f"none got a 2xx answer (statuses: {top_text(counter(f'{scope}.sqli_status'))})"))
        blocked, reached = sum(counter(f"{scope}.nginx_sqli").values()), sum(counter(f"{scope}.sqli_app").values())
        if blocked or reached:          # 0.8: where the attempts stopped (us= of the access log)
            facts.append(tr(f"{blocked} bloquee(s) par nginx, {reached} rendue(s) a l'application (colonnes {scope}.nginx_sqli, "
                            f"{scope}.sqli_app)",
                            f"{blocked} blocked by nginx, {reached} reached the application (columns {scope}.nginx_sqli, {scope}.sqli_app)"))
        note("critical" if answered else "warning",
             tr(f"Injections SQL sur {scope}", f"SQL injections on {scope}"), facts, commands)

    # 3. PostgreSQL: recurring errors, syntax errors the same days as injections, authentication failures
    if "postgresql" in components:
        errors = per_day("pg_errors")
        total = sum(n for _d, n in errors)
        active = [d for d, n in errors if n]
        if total:
            span = (end - dt.date.fromisoformat(active[0])).days + 1
            if total >= 50 and len(active) >= max(3, span // 2):
                messages = counter("pg_message")
                note("warning", tr("Erreurs PostgreSQL recurrentes", "Recurring PostgreSQL errors"),
                     [tr(f"{total} erreurs en {len(active)} jours depuis le {active[0]} (moyenne {total // len(active)} par jour)",
                         f"{total} errors over {len(active)} days since {active[0]} (average {total // len(active)} a day)"),
                      tr("messages les plus frequents :", "most frequent messages:")]
                     + [f"  {n} x {label}" for label, n in messages.most_common(3)]
                     + [tr("la ligne STATEMENT sous chaque erreur donne la requete fautive "
                           "(log_min_error_statement = error dans postgresql.conf)",
                           "the STATEMENT line under each error gives the failing query "
                           "(log_min_error_statement = error in postgresql.conf)")],
                     [f"zgrep -hoE '(ERROR|FATAL): .*' {pg_logs} | sort | uniq -c | sort -rn | head -20",
                      f"zgrep -hA1 'ERROR:' {pg_logs} | grep -o 'STATEMENT: .*' | cut -c1-160 | sort | uniq -c "
                      "| sort -rn | head -20"])
        syntax_days = [d for d, n in per_day("pg_syntax") if n and sqli_days.get(d)]
        if syntax_days:
            note("critical", tr("Erreurs de syntaxe SQL les jours d'injection", "SQL syntax errors on injection days"),
                 [tr(f"PostgreSQL a rejeté des requêtes mal formées les mêmes jours que des tentatives d'injection : "
                     f"{', '.join(syntax_days[:8])}. Une injection a peut-etre atteint la base.",
                     f"PostgreSQL rejected malformed queries on the same days as injection attempts: "
                     f"{', '.join(syntax_days[:8])}. An injection may have reached the database.")],
                 [f"zgrep -hA1 'syntax error' {pg_logs} | tail -n 40", "sqli-investigate.py --top 20"])
        auth = counter("pg_auth")
        if auth:
            note("warning", tr("Echecs d'authentification PostgreSQL", "PostgreSQL authentication failures"),
                 [tr(f"{sum(auth.values())} échec(s) : vérifier que PostgreSQL n'écoute que localement",
                     f"{sum(auth.values())} failure(s): check that PostgreSQL listens locally only")],
                 [f"zgrep -h 'authentication failed' {pg_logs} | tail -n 20",
                  "ss -ltnp | grep 5432", f"grep -v '^#' {pg_hba_files()} | grep -v '^$'"])

    # 4. Alerts of web-monitor.py
    alerts = per_day("alerts")
    active = [d for d, n in alerts if n]
    if active:
        since = (end - dt.date.fromisoformat(active[0])).days + 1
        recent = sum(n for _d, n in alerts[-7:])
        note("warning", tr("Alertes de web-monitor.py", "web-monitor.py alerts"),
             [tr(f"{sum(n for _d, n in alerts)} alertes depuis le {active[0]}, dont {recent} ces 7 derniers jours ; "
                 f"types : {top_text(counter('alerts'))}",
                 f"{sum(n for _d, n in alerts)} alerts since {active[0]}, {recent} of them in the last 7 days; "
                 f"kinds: {top_text(counter('alerts'))}")],
             [f"web-monitor.py --alert-history --days {min(since, MAX_DAYS)}"])

    # 5. Bans: addresses that name a CDN, bans in a loop, busiest addresses (rate limit rather than ban)
    banned = counter("audit_bans") + counter("fail2ban")
    heavy = collections.Counter()
    for scope in scopes:
        for day in days:
            for ip, n in agg.get(day, {}).get(f"{scope}.requests", collections.Counter()).items():
                if n >= HEAVY_REQUESTS and n > heavy[ip]:
                    heavy[ip] = n
    names = {}
    if (banned or heavy) and context.get("lookup", True):
        names = reverse_names([ip for ip, _n in banned.most_common()][:LOOKUP_LIMIT - 10] + [ip for ip, _n in heavy.most_common(10)],
                              resolver)
    protected = [ip for ip in banned if allowlisted(ip)]
    if protected:
        # 0.27: for each address, when it was last banned (and by what), whether it was lifted since, and where it is
        # blocked NOW; the advice is critical only while one of them is still banned, or when its state cannot be read
        events = context.get("ban_events") or []
        states = context.get("ban_states")
        if states is None:
            states = current_bans(protected[:10], components, runner=context.get("ban_runner"))
        facts, still, exposed = [], [], []        # 0.28: exposed: not banned, but not (known to be) ignored by every jail
        for ip in protected[:10]:
            count, last, lift = ban_story(ip, events)
            state = states.get(ip, {"banned": [], "unknown": [tr("non vérifié", "not checked")]})
            if last:
                when = tr(f"{count} bannissement(s), le dernier le {last[0]} ({last[1]})",
                          f"{count} ban(s), the last one on {last[0]} ({last[1]})")
                when += tr(f", levé le {lift[0]} ({lift[1]})", f", lifted on {lift[0]} ({lift[1]})") if lift else ""
            else:
                when = tr("date du bannissement inconnue", "ban date unknown")
            if state["banned"]:
                now = tr("BANNIE en ce moment : ", "BANNED right now: ") + ", ".join(state["banned"])
                still.append(ip)
            elif state["unknown"]:
                now = tr("état actuel incertain (non lu : ", "current state uncertain (not read: ") + ", ".join(state["unknown"]) + ")"
                still.append(ip)
            else:
                now = tr("pas bannie en ce moment", "not banned right now")
                missing = state.get("not_ignored")
                if missing == []:
                    now += tr(" ; ignorée par toutes les jails de fail2ban (ignoreip)",
                              "; ignored by every fail2ban jail (ignoreip)")
                else:
                    exposed.append(ip)
                    if missing:
                        now += tr(f" ; ABSENTE de l'ignoreip de : {', '.join(missing)}",
                                  f"; MISSING from the ignoreip of: {', '.join(missing)}")
            facts.append(f"  {ip} ({allowlisted(ip)}) : {when} ; {now}")
        if still:
            note("critical", tr("Adresses de la liste blanche bannies", "Allowlisted addresses banned"),
                 [tr("ces adresses de la liste blanche ont été bannies : elles ne doivent jamais l'être",
                     "these allowlisted addresses were banned: they must never be")] + facts,
                 ["nginx-log-audit.sh --ban-history"]
                 + [f"nginx-log-audit.sh --investigate {ip}" for ip in map(safe_ip, still[:3]) if ip]
                 + [f"nginx-log-audit.sh --unban {ip}" for ip in map(safe_ip, still[:3]) if ip])
        elif exposed:
            note("warning", tr("Adresses de la liste blanche bannies pendant la période (levées depuis)",
                               "Allowlisted addresses banned during the period (lifted since)"),
                 [tr("ces adresses de la liste blanche ont été bannies, mais aucune ne l'est en ce moment : "
                     "chercher pourquoi la liste blanche ne les a pas protégées",
                     "these allowlisted addresses were banned, but none is right now: "
                     "find out why the allowlist did not protect them")] + facts,
                 ["nginx-log-audit.sh --ban-history", "nginx-hardening.sh --check"]
                 + [f"nginx-log-audit.sh --investigate {ip}" for ip in map(safe_ip, exposed[:3]) if ip])
        else:
            # 0.28: lifted, and every jail now ignores them: the cause is fixed, the bans are history
            note("info", tr("Adresses de la liste blanche bannies pendant la période (protégées depuis)",
                            "Allowlisted addresses banned during the period (protected since)"),
                 [tr("ces adresses de la liste blanche ont été bannies pendant la période ; aucune ne l'est en ce moment "
                     "et toutes les jails de fail2ban les ignorent maintenant : rien à faire",
                     "these allowlisted addresses were banned during the period; none is right now "
                     "and every fail2ban jail now ignores them: nothing to do")] + facts,
                 ["nginx-log-audit.sh --ban-history"])
    if banned:
        checked = [ip for ip in banned if ip in names]
        cdn = [ip for ip in checked if CDN_RE.search(names[ip])]
        if cdn:
            note("critical", tr("Adresses de CDN bannies", "CDN addresses banned"),
                 [tr("ces adresses bannies désignent un CDN : derrière un CDN, nginx voit le nœud, pas le visiteur, "
                     "et le bannir coupe des visiteurs legitimes",
                     "these banned addresses name a CDN: behind a CDN, nginx sees the node, not the visitor, "
                     "and banning it cuts off legitimate visitors")]
                 + [f"  {ip} {names[ip]}" for ip in cdn[:10]],
                 ["nginx-log-audit.sh --ban-history"] + [f"nginx-log-audit.sh --unban {ip}" for ip in map(safe_ip, cdn[:3]) if ip])
        elif checked:
            unknown = sum(1 for ip in checked if not names[ip])
            note("info", tr("Bannissements sans CDN", "Bans without CDN"),
                 [tr(f"{len(checked)} adresse(s) bannie(s) vérifiée(s) sur {len(banned)} : aucune ne désigne un CDN"
                     + (f" ({unknown} sans nom DNS)" if unknown else ""),
                     f"{len(checked)} banned address(es) checked out of {len(banned)}: none names a CDN"
                     + (f" ({unknown} without DNS name)" if unknown else ""))],
                 ["nginx-log-audit.sh --ban-history"])
        loop = collections.Counter()
        for day in days:
            for ip in set(agg.get(day, {}).get("audit_bans", {})) | set(agg.get(day, {}).get("fail2ban", {})):
                loop[ip] += 1
        loop = collections.Counter({ip: n for ip, n in loop.items() if n >= 3})
        if loop:
            note("warning", tr("Bannissements en boucle", "Bans in a loop"),
                 [tr(f"{len(loop)} adresse(s) bannie(s) au moins 3 jours differents : {top_text(loop)} (jours)",
                     f"{len(loop)} address(es) banned on at least 3 different days: {top_text(loop)} (days)"),
                  tr("bannies puis revenues : vérifier chacune avant un bannissement long, une limite de débit si ce sont "
                     "des robots legitimes (la prison sshd allonge deja ses bannissements : nginx-hardening.sh, etape 9d)",
                     "banned then back: check each one before a long ban, a rate limit if they are legitimate robots "
                     "(the sshd jail already lengthens its bans: nginx-hardening.sh, step 9d)")],
                 ["nginx-log-audit.sh --ban-history"]
                 + [f"nginx-log-audit.sh --investigate {ip}" for ip in [safe_ip(loop.most_common(1)[0][0])] if ip]
                 + ["fail2ban-client status"])
    refusals = counter("gate_refusals")
    if refusals:
        path = os.path.join(audit_dir, "gate-refusals.tsv") if audit_dir else "gate-refusals.tsv"
        note("warning", tr("Bannissements refusés par la porte", "Bans refused by the gate"),
             [tr(f"{sum(refusals.values())} refus (score, liste blanche ou CDN) : {top_text(refusals)}",
                 f"{sum(refusals.values())} refusals (score, allowlist or CDN): {top_text(refusals)}"),
              tr("si des robots legitimes sont vises, une limite de debit vaut mieux qu'un bannissement",
                 "if legitimate robots are targeted, a rate limit is better than a ban")],
             [f"tail -n 30 {shlex.quote(path)}", "web-monitor.py --alert-history --days 14"])
    if heavy:
        robots = [ip for ip in heavy if BOT_RE.search(names.get(ip, ""))]
        homes = [ip for ip in heavy if RESIDENTIAL_RE.search(names.get(ip, "")) and not allowlisted(ip)]

        def heavy_label(ip):
            if allowlisted(ip):
                return tr(f"[liste blanche : {allowlisted(ip)}]", f"[allowlist: {allowlisted(ip)}]")
            if ip in robots:
                return tr("[robot d'indexation]", "[search robot]")
            if ip in homes:
                return tr("[acces residentiel]", "[home connection]")
            return ""

        note("warning", tr("Adresses à fort débit", "High-rate addresses"),
             [tr(f"{len(heavy)} adresse(s) à au moins {HEAVY_REQUESTS} requêtes en un jour (maximum par jour) :",
                 f"{len(heavy)} address(es) with at least {HEAVY_REQUESTS} requests in one day (daily maximum):")]
             + [f"  {ip} ({n}) {names.get(ip, '')} {heavy_label(ip)}".rstrip().replace("  [", " [")
                for ip, n in heavy.most_common(5)]
             + [tr(f"{len(homes)} accès résidentiel(s) : sans doute un membre ou vous-meme (developpement, tests) ; "
                   "verifier avant d'agir, et l'ajouter a la liste blanche si c'est le cas",
                   f"{len(homes)} home connection(s): probably a member or yourself (development, tests); "
                   "check before acting, and add it to the allowlist if so") if homes else ""]
             + [tr(f"{len(robots)} sont des robots d'indexation connus : les limiter, ne pas les bannir",
                   f"{len(robots)} are known search robots: limit them, do not ban them") if robots else ""],
             ["limit_req_zone $binary_remote_addr zone=perip:10m rate=10r/s;   # " + tr("nginx, bloc http", "nginx, http block"),
              "limit_req zone=perip burst=40 nodelay;                          # "
              + tr("nginx, bloc server ou location", "nginx, server or location block")])

    # 6. SSH
    if "ssh" in components:
        failed = counter("ssh_failed")
        if not context.get("ssh_read", True):
            note("warning", tr("Aucune donnée SSH", "No SSH data"),
                 [tr("ni fichier d'authentification recent ni journald lisible : les attaques SSH ne sont pas vues",
                     "neither a recent authentication file nor a readable journald: SSH attacks are not seen")],
                 ["journalctl -u ssh -u sshd --since '7 days ago' | grep -c 'Failed'"])
        elif failed:
            password = context.get("ssh_password", "yes")
            facts = [tr(f"{sum(failed.values())} échecs de connexion SSH de {len(failed)} adresse(s) : {top_text(failed)}",
                        f"{sum(failed.values())} failed SSH logins from {len(failed)} address(es): {top_text(failed)}")]
            commands = []
            if password == "yes":
                facts.append(tr("connexion par mot de passe permise (PasswordAuthentication)",
                                "password logins allowed (PasswordAuthentication)"))
                commands += ["echo 'PasswordAuthentication no' > /etc/ssh/sshd_config.d/10-no-password.conf",
                             f"sshd -t && systemctl reload {ssh_service()}"]
            if "fail2ban" in components and "sshd" not in counter("fail2ban_jail"):
                # 0.29: no ban is expected while no address reaches maxretry: the journald reminder and the check are
                # given only when an address had at least maxretry failures in one day and the jail banned nobody
                maxretry, read = ssh_maxretry(context)
                worst = max((n for day in days for n in agg.get(day, {}).get("ssh_failed", collections.Counter()).values()),
                            default=0)
                source = tr("lu dans fail2ban", "read from fail2ban") if read else tr("valeur par défaut", "default value")
                if worst < maxretry:
                    facts.append(tr(f"aucun bannissement par la prison sshd : aucune adresse n'a atteint maxretry "
                                    f"({maxretry}, {source}) en un jour (au plus {worst}) ; c'est normal",
                                    f"no ban by the sshd jail: no address reached maxretry ({maxretry}, {source}) "
                                    f"in one day (at most {worst}); this is expected"))
                else:
                    facts.append(tr(f"aucun bannissement par la prison sshd alors qu'une adresse a eu {worst} échecs en un jour "
                                    f"(maxretry {maxretry}, {source})",
                                    f"no ban by the sshd jail although one address had {worst} failures in one day "
                                    f"(maxretry {maxretry}, {source})"))
                    if context.get("ssh_source") == "journald":
                        facts.append(tr("sshd n'ecrit que dans journald : la prison sshd doit le lire "
                                        "(fail2ban-client status sshd doit montrer « Journal matches », pas « File list »)",
                                        "sshd writes to journald only: the sshd jail must read it "
                                        "(fail2ban-client status sshd must show \"Journal matches\", not \"File list\")"))
                    commands.append("fail2ban-client status sshd")
            note("warning" if password == "yes" else "info",
                 tr("Attaques SSH", "SSH attacks"), facts, commands)

    # 7. Development server reachable from the Internet (name of the host)
    host_words = re.split(r"[-._]", context.get("host", "").lower())
    if {"dev", "test", "staging", "preprod"} & set(host_words):
        visitors = set()
        for scope in scopes:
            visitors |= set(counter(f"{scope}.requests"))
        if len(visitors) > 50:
            note("warning", tr("Serveur de développement exposé", "Development server exposed"),
                 [tr(f"{len(visitors)} adresses differentes l'ont visite : le reserver au reseau local ou au VPN (Tailscale)",
                     f"{len(visitors)} different addresses visited it: keep it to the local network or the VPN (Tailscale)")])

    if not advice:
        note("info", tr("Aucun problème détecté", "No problem found"),
             [tr("aucune regle de recommandation ne s'applique sur la periode", "no recommendation rule applies over the period")])
    advice.sort(key=lambda item: LEVELS.index(item["level"]))
    return advice


# 0.8: --advise RUNS the commands it recommends when they only read (allowlist below), and shows their output under each command,
# so that the report holds what is needed to decide. A command that changes something (install, reload, unban, write a file) is
# never run: it stays a suggestion. --no-advise-run or ADVISE_RUN=no: nothing is run.
RUN_LINES = 40            # lines of output kept per command
RUN_WIDTH = 240           # characters kept per line
RUN_BUDGET = 600          # seconds for all the commands of one report
READ_ONLY_TOOLS = {"zgrep", "grep", "awk", "sort", "uniq", "head", "tail", "cut", "wc", "ss", "journalctl",
                   "sqli-investigate.py", "web-monitor.py", "nginx-log-audit.sh", "fail2ban-client"}
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[A-Za-z]")
OLDEST_FIRST = ("--alert-history", "--ban-history")      # 0.32: these lists end with the most recent line: when too long, their END is kept


def read_only(command):
    """True when every part of the pipeline is a reading command of READ_ONLY_TOOLS, with no redirection, separator or substitution."""
    if "`" in command or "$(" in command:
        return False
    try:
        lexer = shlex.shlex(command, posix=True, punctuation_chars=True)
        lexer.whitespace_split = True
        tokens = list(lexer)
    except ValueError:
        return False
    segments, current = [], []
    for token in tokens:
        if token == "|":
            segments.append(current)
            current = []
        elif token and set(token) <= set(";&|<>()"):
            return False                                   # ; && || > >> < & ( ): never run
        else:
            current.append(token)
    segments.append(current)
    for words in segments:
        if not words or words[0] not in READ_ONLY_TOOLS:
            return False
        tool, rest = words[0], words[1:]
        if tool == "web-monitor.py" and (rest[:1] != ["--alert-history"] or any(w.startswith("--") and w not in ("--alert-history", "--days")
                                                                              for w in rest)):
            return False
        if tool == "nginx-log-audit.sh" and (not {"--ban-history", "--investigate"} & set(rest)
                                             or any(w.startswith("-") and w not in ("--ban-history", "--investigate", "--no-prompt")
                                                    for w in rest)):
            return False
        if tool == "fail2ban-client" and rest[:1] not in (["status"], ["get"]):
            return False
        if tool == "journalctl" and any(re.match(r"--(?:vacuum|rotate|flush|relinquish|sync)", w) for w in rest):
            return False
        if tool == "sort" and any(w == "-o" or w.startswith("--output") for w in rest):
            return False
        if tool == "tail" and any(w in ("-f", "-F", "--follow") for w in rest):
            return False
        if tool == "awk" and any(re.search(r"system\s*\(|getline|print[^;]*[>|]|printf[^;]*[>|]", w) for w in rest):
            return False
    return True


def run_advice_commands(advice, timeout, budget=RUN_BUDGET, runner=None):
    """Runs the read-only commands of the advice (each once, even when two recommendations name it) and stores their output in
    item["runs"][command] = {"code", "lines", "truncated", "note"}. runner(command, timeout) -> (code, text): tests only."""
    import time
    env = dict(os.environ, PATH=SCRIPT_DIR + os.pathsep + os.environ.get("PATH", "/usr/bin:/bin") + os.pathsep + "/usr/sbin:/sbin",
               NO_COLOR="1", LC_ALL=os.environ.get("LC_ALL", "C.UTF-8"))

    def default_runner(command, seconds):
        executed = command
        if command.startswith("nginx-log-audit.sh") and "--no-prompt" not in command:
            executed = command.replace("nginx-log-audit.sh", "nginx-log-audit.sh --no-prompt", 1)
        tool = executed.split(" ", 1)[0]
        path = os.path.join(SCRIPT_DIR, tool)
        if tool.endswith((".py", ".sh")) and os.path.isfile(path):      # a program of the suite: its interpreter, executable bit or not
            executed = ("python3 " if tool.endswith(".py") else "bash ") + shlex.quote(path) + executed[len(tool):]
        done = subprocess.run(["bash", "-c", executed], capture_output=True, text=True, errors="replace", timeout=seconds,
                              stdin=subprocess.DEVNULL, env=env)
        return done.returncode, done.stdout + done.stderr

    runner = runner or default_runner
    start, cache = time.monotonic(), {}
    for item in advice:
        item["runs"] = {}
        for command in item["commands"]:
            if not read_only(command):
                continue
            if command not in cache:
                left = budget - (time.monotonic() - start)
                if left <= 1:
                    cache[command] = {"code": None, "lines": [], "truncated": False,
                                      "note": tr("non lancee : temps total ecoule", "not run: total time used up")}
                else:
                    try:
                        code, text = runner(command, min(timeout, left))
                        lines = [ANSI_RE.sub("", line)[:RUN_WIDTH] for line in text.splitlines() if line.strip()]
                        end_kept = any(option in command.split() for option in OLDEST_FIRST)
                        cache[command] = {"code": code, "lines": lines[-RUN_LINES:] if end_kept else lines[:RUN_LINES], "note": "",
                                          "truncated": len(lines) > RUN_LINES, "older_left_out": max(0, len(lines) - RUN_LINES) if end_kept else 0}
                    except subprocess.TimeoutExpired:
                        cache[command] = {"code": None, "lines": [], "truncated": False,
                                          "note": tr(f"arretee apres {int(min(timeout, left))} s", f"stopped after {int(min(timeout, left))} s")}
                    except OSError as err:
                        cache[command] = {"code": None, "lines": [], "truncated": False, "note": str(err)}
            item["runs"][command] = cache[command]


def run_text(run):
    """Lines shown under a command that was run."""
    out = [f"      | {line}" for line in run["lines"]]
    older = run.get("older_left_out", 0)
    if older:
        out.insert(0, tr(f"      | ... ({older} lignes plus anciennes non affichees)", f"      | ... ({older} older lines not shown)"))
    elif run["truncated"]:
        out.append(tr(f"      | ... (sortie coupee a {RUN_LINES} lignes)", f"      | ... (output cut at {RUN_LINES} lines)"))
    if run["note"]:
        out.append(f"      [ATTN] {run['note']}")
    elif not run["lines"]:
        out.append(tr("      | (aucune sortie)", "      | (no output)"))
    if run["code"] not in (None, 0) and not (run["code"] == 1 and not run["lines"]):   # grep without a match: code 1, not an error
        out.append(tr(f"      [ATTN] code de sortie {run['code']}", f"      [ATTN] exit code {run['code']}"))
    return out


def html_run(item, command):
    run = (item.get("runs") or {}).get(command)
    if not run:
        return ""
    return "<pre class=\"run\">" + html.escape("\n".join(line[8:] if line.startswith("      | ") else line.strip() for line in run_text(run))) + "</pre>"


def render_advice_text(advice):
    title = tr(f"RECOMMANDATIONS ({len(advice)})", f"RECOMMENDATIONS ({len(advice)})")
    out = ["", title, "-" * len(title)]
    for item in advice:
        out.append(f"[{level_label(item['level'])}] {item['title']}")
        out += [f"    {fact}" for fact in item["facts"]]
        for command in item["commands"]:
            out.append(f"    $ {command}")
            run = (item.get("runs") or {}).get(command)
            if run:
                out += run_text(run)
        out.append("")
    return "\n".join(out)


def label_of(column):
    return column["label"][0] if LANG == "fr" else column["label"][1]


ANSI = {"bad": "\x1b[1;31m", "high": "\x1b[1;33m"}
ANSI_RESET = "\x1b[0m"


def html_meta(report):
    """0.10: <meta name="rlq-attack-report"> (JSON): what the module rlq_attack_report shows above the page (server, date of generation,
    period, abnormal values, version), read from the first kilobytes of the file."""
    rows = report["rows"]
    unit = tr("heures", "hours") if (report.get("window") or {}).get("mode") == "hourly" else tr("jours", "days")
    data = {"host": report["host"], "generated": report["generated"], "days": len(rows),
            "period": (f"{rows[0]['date']} -> {rows[-1]['date']} ({len(rows)} {unit})" if rows else ""),
            "abnormal": sum(len(row.get("flags", {})) for row in rows), "version": __version__}
    return f'<meta name="rlq-attack-report" content="{html.escape(json.dumps(data, sort_keys=True), quote=True)}">'


def human_time(iso):
    """0.9: date and time of generation as read by a person (0.24: to the minute): 2026-12-14 15:46 (local time of the server)."""
    try:
        moment = dt.datetime.fromisoformat(iso)
    except (TypeError, ValueError):
        return str(iso)
    if moment.tzinfo is not None:
        moment = moment.astimezone()                 # local zone of the server, with its name (EST, EDT...)
    return moment.strftime("%Y-%m-%d %H:%M")          # 0.24: the date in full, to the minute: 2026-12-17 08:00


def cell(value):
    """Text of a value: "-" when unknown (firewall columns before the first day of its record)."""
    return "-" if value is None else str(value)


def starred(value, flagged):
    """0.11: the text of a value, followed by "*" when it is to check (never after an unknown value)."""
    return cell(value) + ("*" if flagged and value is not None else "")


def csv_value(value, flagged):
    return "" if value is None else f"{value}{'*' if flagged else ''}"


def html_value(value, flagged):
    return cell(value) + ("<sup>*</sup>" if flagged and value is not None else "")


def period_text(report):
    """0.11: the period in words: calendar days (local time), or the period counted back from the minute of the run."""
    window = report.get("window") or {}
    if window.get("mode") == "hourly":
        return tr(f"Période horaire : depuis {window['since']} (heure locale), jusqu'à l'heure en cours",
                  f"Hourly period: since {window['since']} (local time), up to the current hour")
    if window.get("mode") == "relative":
        return tr(f"Période glissante : depuis le {window['since']} (heure locale), jusqu'à maintenant ({len(report['days'])} jours)",
                  f"Rolling period: since {window['since']} (local time), up to now ({len(report['days'])} days)")
    start, end, n = report["days"][0], report["days"][-1], len(report["days"])
    return tr(f"Période : {start} -> {end} ({n} jours civils, heure locale)",
              f"Period: {start} to {end} ({n} calendar days, local time)")


def render_text(report, with_details, color=False):
    out = []
    title = tr(f"Rapport quotidien des attaques - {report['host']}", f"Daily attack report - {report['host']}")
    out += [title, "=" * len(title)]
    out.append(period_text(report) + " - " + tr("généré le ", "generated on ") + human_time(report["generated"]))
    out.append(tr("Applications : ", "Applications: ") + (", ".join(a["label"] for a in report["applications"]) or tr("aucune", "none")))
    out.append(tr("Composants : ", "Components: ") + (", ".join(report["components"]) or tr("aucun", "none")))
    for warning in report["warnings"]:
        out.append("[ATTN] " + warning)
    out.append("")
    headers = ["date"] + [c["id"] for c in report["columns"]]
    table = [[row["date"]] + [starred(row["values"][c["id"]], c["id"] in row["uncertain"]) for c in report["columns"]]
             for row in report["rows"]]
    table.append([tr("TOTAL", "TOTAL")] + [starred(report["totals"][c["id"]], c["id"] in report["uncertain_totals"])
                                           for c in report["columns"]])
    widths = [max(len(headers[i]), *(len(line[i]) for line in table)) for i in range(len(headers))]
    header_line = "  ".join(h.rjust(widths[i]) if i else h.ljust(widths[i]) for i, h in enumerate(headers))
    rule_line = "  ".join("-" * w for w in widths)
    out += [header_line, rule_line]
    ids = [c["id"] for c in report["columns"]]

    def painted(text, index, row_index):
        """0.8: abnormal value in color (terminal only); the padding is computed on the plain text."""
        if not color or not index or row_index >= len(report["rows"]):
            return text
        flag = report["rows"][row_index].get("flags", {}).get(ids[index - 1])
        return ANSI[flag] + text + ANSI_RESET if flag else text

    for index, line in enumerate(table):
        if index == len(table) - 1:
            out.append("  ".join("-" * w for w in widths))
        out.append("  ".join(painted(v.rjust(widths[i]) if i else v.ljust(widths[i]), i, index) for i, v in enumerate(line)))
        if with_details and index < len(report["rows"]):
            details = report["rows"][index]["details"]
            for source in detail_sources(details, report["columns"]):
                items = details.get(source) or []
                if items:
                    out.append(f"      {source}: " + ", ".join(f"{label} ({n})" for label, n in items[:DETAIL_TEXT]))
    out += [rule_line, header_line]                    # header repeated under the total: long tables stay readable
    width = max([len(c["id"]) for c in report["columns"]] or [0])
    out += ["", tr("Legende des colonnes :", "Column legend:")]
    out += [f"  {c['id']:<{width}}  {label_of(c)}" for c in report["columns"]]
    out.append(tr(f"  Documentation complète : {DOC_URL}", f"  Full documentation: {DOC_URL}"))
    if report["uncertain_totals"] or any(row["uncertain"] for row in report["rows"]):
        out.append(tr("  * valeur à valider : chiffre approximatif (voir la documentation, section \"Valeurs à valider\")",
                      "  * value to check: approximate figure (see the documentation, section \"Values to check\")"))
    if any(row.get("flags") for row in report["rows"]):
        out.append(tr(f"  Valeurs anormales{' (en couleur)' if color else ''} : {flag_text('bad')} ; {flag_text('high')}.",
                      f"  Abnormal values{' (in color)' if color else ''}: {flag_text('bad')}; {flag_text('high')}."))
        if not color:
            out.append("  " + abnormal_list(report))
    if report.get("firewall_since") not in (None, "9999-12-31") and report["firewall_since"] > report["days"][0]:
        out.append(tr(f"  received et fw_blocked : '-' avant le {report['firewall_since']} (debut du journal du pare-feu)",
                      f"  received and fw_blocked: '-' before {report['firewall_since']} (start of the firewall record)"))
    if report.get("advice") is not None:
        out.append(render_advice_text(report["advice"]))
    return "\n".join(out) + "\n"


def flag_text(flag):
    if flag == "bad":
        return tr(f"rouge = {', '.join(BAD_KEYS)} au-dessus de 0", f"red = {', '.join(BAD_KEYS)} above 0")
    return tr(f"jaune = au moins {OUTLIER_FACTOR} fois la mediane de la colonne (et {OUTLIER_MIN} ou plus)",
              f"yellow = at least {OUTLIER_FACTOR} times the median of the column (and {OUTLIER_MIN} or more)")


def abnormal_list(report):
    """Without colors (output redirected): the abnormal values listed, so that the problems stay visible."""
    items = [f"{row['date']} {cid}={row['values'][cid]} [{flag}]" for row in report["rows"] for cid, flag in row.get("flags", {}).items()]
    shown = ", ".join(items[:15]) + (" ..." if len(items) > 15 else "")
    return tr("valeurs anormales : ", "abnormal values: ") + shown


def render_csv(report):
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(["date"] + [c["id"] for c in report["columns"]])
    for row in report["rows"]:
        writer.writerow([row["date"]] + [csv_value(row["values"][c["id"]], c["id"] in row["uncertain"]) for c in report["columns"]])
    writer.writerow(["total"] + [csv_value(report["totals"][c["id"]], c["id"] in report["uncertain_totals"])
                                 for c in report["columns"]])
    return buffer.getvalue()


def render_json(report):
    payload = {
        "schema": 2, "program": SCRIPT_NAME, "version": __version__, "host": report["host"], "generated": report["generated"],
        "period": {"start": report["days"][0], "end": report["days"][-1], "days": len(report["days"]),
                   "mode": (report.get("window") or {}).get("mode", "calendar"),
                   "since": (report.get("window") or {}).get("since")},
        "applications": [{"name": a["name"], "label": a["label"]} for a in report["applications"]],
        "components": report["components"], "warnings": report["warnings"],
        "columns": [{"id": c["id"], "source": c["source"], "kind": c["kind"], "label_fr": c["label"][0], "label_en": c["label"][1]}
                    for c in report["columns"]],
        "days": [{"date": r["date"], "values": r["values"], "flags": r.get("flags", {}), "uncertain": r["uncertain"],
                  "details": {k: v for k, v in r["details"].items()}}
                 for r in report["rows"]],
        "firewall_since": None if report.get("firewall_since") == "9999-12-31" else report.get("firewall_since"),
        "totals": report["totals"], "total_details": report["total_details"], "uncertain_totals": report["uncertain_totals"],
    }
    if report.get("advice") is not None:
        payload["advice"] = report["advice"]
    return json.dumps(payload, ensure_ascii=False, indent=2) + "\n"


HTML_STYLE = """
body{font-family:system-ui,sans-serif;margin:1.5em;color:#1d1d1f;background:#fbfbfd}
h1{font-size:1.35em}table{border-collapse:collapse;width:100%;font-size:0.9em;background:#fff}
th,td{border:1px solid #d2d2d7;padding:0.3em 0.5em;text-align:right;vertical-align:top}
th:first-child,td:first-child{text-align:left;white-space:nowrap}
th{background:#f0f0f5;position:sticky;top:0}tr.total td{font-weight:bold;background:#f0f0f5}
.controls{margin:0.8em 0;display:flex;flex-wrap:wrap;gap:0.6em 1.2em}.controls label{white-space:nowrap}
.warn{color:#8a4b00}details summary{cursor:pointer;color:#0a58ca}
details ul{margin:0.2em 0 0.4em 1em;padding:0;text-align:left;list-style:none}
.muted{color:#6e6e73;font-size:0.85em}
@media (prefers-color-scheme:dark){body{background:#1c1c1e;color:#f5f5f7}table{background:#2c2c2e}
th{background:#3a3a3c}th,td{border-color:#48484a}tr.total td{background:#3a3a3c}.warn{color:#ffd60a}
details summary{color:#64d2ff}}
details.advice{margin:0.4em 0;padding:0.3em 0.6em;border-left:4px solid #8e8e93;background:#fff}
details.advice.critical{border-color:#d70015}details.advice.warning{border-color:#c93400}details.advice.info{border-color:#248a3d}
td.bad{background:#ffd7d5;color:#8b0000;font-weight:bold}td.high{background:#fff1c2;color:#6b4a00;font-weight:bold}
@media (prefers-color-scheme:dark){td.bad{background:#5c1a1a;color:#ffb4ab}td.high{background:#4d3b00;color:#ffe08a}}
pre.run{margin:0.2em 0 0.6em 1em;padding:0.4em;background:#f0f0f5;font-size:0.85em;white-space:pre-wrap;text-align:left}
@media (prefers-color-scheme:dark){pre.run{background:#3a3a3c}}
"""
HTML_SCRIPT = """
(function () {
  var boxes = document.querySelectorAll('input.col-toggle');
  function apply() {
    boxes.forEach(function (box) {
      var shown = box.checked;
      document.querySelectorAll('table [data-col="' + box.dataset.col + '"]').forEach(function (cell) {
        cell.style.display = shown ? '' : 'none';
      });
    });
  }
  boxes.forEach(function (box) { box.addEventListener('change', apply); });
  var all = document.getElementById('toggle-details');
  if (all) {
    all.addEventListener('change', function () {
      document.querySelectorAll('details.det').forEach(function (d) { d.open = all.checked; });
    });
  }
  apply();
})();
"""


def detail_sources(details, columns):
    """Sources with details, columns first (in column order), then the detail-only sources (families, jails, origins)."""
    order = []
    for column in columns:
        if column["source"] not in order:
            order.append(column["source"])
    return order + [source for source in details if source not in order]


def html_list(details, columns):
    parts = []
    for source in detail_sources(details, columns):
        items = details.get(source) or []
        if not items:
            continue
        shown = "".join(f"<li>{html.escape(str(label))} ({n})</li>" for label, n in items)
        parts.append(f"<li><strong>{html.escape(source)}</strong><ul>{shown}</ul></li>")
    return "".join(parts)


def column_description(column):
    """0.21: tooltip of a column title: what the column counts, and for the IP columns what distinct addresses mean."""
    french, english = DESCRIPTIONS.get(column.get("key"), ("", ""))
    if column["kind"] == "ips":
        french, english = f"{french} {IPS_EXPLANATION[0]}".strip(), f"{english} {IPS_EXPLANATION[1]}".strip()
    return french if LANG == "fr" else english


def html_items(items):
    return "".join(f"<li>{html.escape(str(label))} ({n})</li>" for label, n in items)


def html_column_details(details, source):
    """0.21: the addresses of one column, under "details" in that column (not in the first column)."""
    items = details.get(source) or []
    if not items:
        return ""
    return (f"<details class=\"det\"><summary>{html.escape(tr('détails', 'details'))}</summary>"
            f"<ul>{html_items(items)}</ul></details>")


def html_note(details, columns):
    """0.21: the detail-only sources (families, jails, origins) that are not a column, under "details" of the first cell."""
    sources = {c["source"] for c in columns}
    others = {k: v for k, v in details.items() if k not in sources}
    rest = html_list(others, columns)
    if not rest:
        return ""
    return f"<details class=\"det\"><summary>{html.escape(tr('détails', 'details'))}</summary><ul>{rest}</ul></details>"


def render_html(report):
    columns = report["columns"]
    title = tr(f"Rapport quotidien des attaques - {report['host']}", f"Daily attack report - {report['host']}")
    lines = [f"<!DOCTYPE html>\n<html lang=\"{LANG}\"><head><meta charset=\"utf-8\">",
             f"<title>{html.escape(title)}</title>{html_meta(report)}<style>{HTML_STYLE}</style></head><body>",
             f"<h1>{html.escape(title)}</h1>",
             f"<p class=\"muted\">{html.escape(period_text(report))} &middot; "
             f"{html.escape(tr('généré le', 'generated on'))} {html.escape(human_time(report['generated']))}</p>",
             f"<p>{html.escape(tr('Applications', 'Applications'))} : "
             f"{html.escape(', '.join(a['label'] for a in report['applications']) or tr('aucune', 'none'))} &middot; "
             f"{html.escape(tr('Composants', 'Components'))} : {html.escape(', '.join(report['components']) or tr('aucun', 'none'))}</p>"]
    for warning in report["warnings"]:
        lines.append(f"<p class=\"warn\">[ATTN] {html.escape(warning)}</p>")
    lines.append("<div class=\"controls\"><label><input type=\"checkbox\" id=\"toggle-details\"> "
                 + html.escape(tr("Afficher tous les détails", "Show all details")) + "</label>"
                 )
    for index, column in enumerate(columns):
        checked = "" if column["kind"] == "ips" else " checked"
        lines.append(f"<label><input type=\"checkbox\" class=\"col-toggle\" data-col=\"{index}\"{checked}> "
                     f"{html.escape(column['id'])}</label>")
    lines.append("</div>")
    header_cells = []
    for i, c in enumerate(columns):
        hidden = ' style="display:none"' if c["kind"] == "ips" else ""
        header_cells.append(f'<th data-col="{i}"{hidden}>'
                            f'<span title="{html.escape(column_description(c), quote=True)}">{html.escape(c["id"])}</span></th>')
    header = "".join(header_cells)
    lines.append(f"<table><thead><tr><th>{html.escape(tr('Date', 'Date'))}</th>{header}</tr></thead><tbody>")
    for row in report["rows"]:
        cells = []
        for i, c in enumerate(columns):
            hidden = ' style="display:none"' if c["kind"] == "ips" else ""
            flag = row.get("flags", {}).get(c["id"])
            css = f' class="{flag}"' if flag else ""
            cells.append(f"<td data-col=\"{i}\"{css}{hidden}>{html_value(row['values'][c['id']], c['id'] in row['uncertain'])}"
                         f"{html_column_details(row['details'], c['source'])}</td>")
        note = html_note(row["details"], columns)
        lines.append(f"<tr><td>{row['date']}{note}</td>{''.join(cells)}</tr>")
    total_cell_list = []
    for i, c in enumerate(columns):
        hidden = ' style="display:none"' if c["kind"] == "ips" else ""
        total_cell_list.append(f'<td data-col="{i}"{hidden}>'
                               f'{html_value(report["totals"][c["id"]], c["id"] in report["uncertain_totals"])}'
                               f'{html_column_details(report["total_details"], c["source"])}</td>')
    total_cells = "".join(total_cell_list)
    total_note = html_note(report["total_details"], columns)
    lines.append(f"<tr class=\"total\"><td>{html.escape(tr('TOTAL', 'TOTAL'))}{total_note}</td>{total_cells}</tr>")
    lines.append("</tbody></table>")
    lines.append("<h2>" + html.escape(tr("Legende", "Legend")) + "</h2><ul>")
    lines += [f"<li><code>{html.escape(c['id'])}</code> : {html.escape(label_of(c))}</li>" for c in columns]
    if any(row.get("flags") for row in report["rows"]):
        lines.append(f'<li><span class="muted">{html.escape(flag_text("bad"))} ; {html.escape(flag_text("high"))}</span></li>')
    if report["uncertain_totals"] or any(row["uncertain"] for row in report["rows"]):
        lines.append('<li><span class="muted"><sup>*</sup> ' + html.escape(tr(
            'valeur à valider : chiffre approximatif (voir la documentation, section "Valeurs à valider")',
            'value to check: approximate figure (see the documentation, section "Values to check")')) + '</span></li>')
    lines.append("</ul>")
    if report.get("advice") is not None:
        lines.append("<h2>" + html.escape(tr("Recommandations", "Recommendations")) + "</h2>")
        for item in report["advice"]:
            facts = "".join(f"<li>{html.escape(fact)}</li>" for fact in item["facts"])
            commands = "".join(f"<li><code>{html.escape(command)}</code>{html_run(item, command)}</li>" for command in item["commands"])
            lines.append(f'<details class="advice {item["level"]}" open><summary><strong>[{html.escape(level_label(item["level"]))}]'
                         f'</strong> {html.escape(item["title"])}</summary><ul>{facts}{commands}</ul></details>')
    lines.append("<script>" + HTML_SCRIPT + "</script></body></html>\n")
    return "\n".join(lines)


def render(report, fmt, with_details, color=False):
    if fmt == "csv":
        return render_csv(report)
    if fmt == "json":
        return render_json(report)
    if fmt == "html":
        return render_html(report)
    return render_text(report, with_details, color)


def host_label(host):
    """0.24: the name of the server in the file names (letters, digits, dots and dashes)."""
    return re.sub(r"[^A-Za-z0-9.-]", "-", host).strip("-.")[:63] or "server"


def output_file(path, report, hourly):
    """0.24: --output may name a folder: the file is then NetworkAttacks-HOST-AAAAMMJJ.html (hourly: one file per day, rewritten at
    each run) or NetworkAttacks-HOST-AAAAMM.html (daily: one file per month). The same name is rewritten, no new file is added."""
    if not path or not (os.path.isdir(path) or path.endswith(os.sep)):
        return path
    stamp = dt.datetime.fromisoformat(report["generated"]).strftime("%Y%m%d" if hourly else "%Y%m")
    return os.path.join(path, HTML_NAME.format(host=host_label(report["host"]), stamp=stamp))


def write_output(text, path):
    if not path:
        sys.stdout.write(text)
        sys.stdout.flush()
        return
    folder = os.path.dirname(os.path.abspath(path))
    os.makedirs(folder, mode=0o700, exist_ok=True)
    # 0.16.x: a report of the hourly folder is read by Odoo: mode 640, with the group of the folder (set by --enable-hourly).
    # Any other report keeps mode 600: it holds addresses, owner only.
    shared = os.path.realpath(folder) == os.path.realpath(HOURLY_DIR)
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640 if shared else 0o600)
    if shared:
        try:
            os.fchown(fd, 0, os.stat(folder).st_gid)
            os.fchmod(fd, 0o640)                      # the umask may have removed the group read bit
        except OSError:
            pass                                      # not root: the file keeps the group of its creator
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    eprint(tr(f"Rapport ecrit : {path}", f"Report written: {path}"))


def build(args, values, files, warnings):
    days = args.days
    INCERTAIN.clear()
    hourly = bool(getattr(args, "hourly", False))        # 0.12: one row per hour over the last 24 hours, the latest one last
    relative = bool(getattr(args, "report_relative", False)) or yes_no(setting("REPORT_RELATIVE", values), False)
    now = dt.datetime.now()                              # naive local time, like the nginx lines (nginx_local)
    today = now.date()
    if hourly:
        relative = False
        last = now.replace(minute=0, second=0, microsecond=0)
        cutoff = dt.datetime.combine(last.date(), dt.time.min)      # 0.24: the day to date, from midnight
        start = cutoff.date()
        hours = int((last - cutoff).total_seconds() // 3600) + 1
        valid = {(cutoff + dt.timedelta(hours=i)).strftime("%Y-%m-%d %H") for i in range(hours)}
    elif relative:                                         # 0.11: the last N days counted back from this minute
        cutoff = now - dt.timedelta(days=days)
        start = cutoff.date()
        doubt([start.isoformat()], FILE_SOURCES)         # the first day starts in mid-day: file sources are partial there
    else:                                                # calendar days, local time (default)
        cutoff = None
        start = today - dt.timedelta(days=days - 1)
    if not hourly:
        valid = {(start + dt.timedelta(days=i)).isoformat() for i in range((today - start).days + 1)}
    since_ts = dt.datetime.combine(start, dt.time.min).timestamp() - 86400
    forced = [n.strip() for n in (args.app or values.get("APP") or "").split(",") if n.strip()]
    applications = detect_applications(forced, warnings)
    components = detect_components()
    if len(applications) == 1:
        default_scope = applications[0]["name"]
    elif applications:
        default_scope = "other"
    else:
        default_scope = "nginx"
    scopes = [a["name"] for a in applications]
    if not applications and "nginx" in components:
        scopes = ["nginx"]
    elif len(applications) > 1:
        scopes.append("other")
    audit_dir = os.path.expanduser(setting("NGINX_LOG_AUDIT_STATE_DIR", values))
    alert_file = os.path.join(os.path.expanduser(setting("WEB_MONITOR_STATE_DIR", values)), "alert-history.tsv")
    alert_file = alert_file if os.path.isfile(alert_file) else None
    if alert_file and not hourly:                        # 0.11: the alerts include repeated health-check false alarms (status 303)
        doubt(valid, ["alerts"])
    agg = {}
    if "nginx" in components or applications:
        read_access(agg, setting("ACCESS_LOG", values).split(), valid, since_ts, applications, default_scope, warnings,
                    cutoff=cutoff, hourly=hourly)
    ssh_source = "files"
    fw_since = None
    ban_events = []                                      # 0.27: times of the bans and lifts, for the allowlisted addresses
    if not hourly:                                       # 0.12: the file sources are per day only: not read with --hourly
        if "fail2ban" in components:
            read_fail2ban(agg, setting("FAIL2BAN_LOG", values).split(), valid, since_ts, warnings, events=ban_events)
        read_state(agg, audit_dir if "nginx" in components else None, alert_file, valid, warnings, events=ban_events)
        if "ssh" in components:
            ssh_source = read_ssh(agg, setting("AUTH_LOG", values).split(), valid, since_ts, today, warnings)
        if "postgresql" in components:
            read_postgres(agg, setting("POSTGRES_LOG", values).split(), valid, since_ts, warnings)
        fw_since = read_firewall(agg, os.path.expanduser(setting("CROWDSEC_STATE_DIR", values)), valid, warnings)
    columns = build_columns(scopes, components, alert_file is not None and not hourly, firewall=fw_since is not None)
    columns = [c for c in columns if c["source"].split(".")[0] in scopes or "." not in c["source"]]
    if hourly:
        columns = [c for c in columns if "." in c["source"] and c["source"].split(".", 1)[1] in NGINX_KEYS]
    meta = {"host": socket.gethostname(), "generated": dt.datetime.now().astimezone().isoformat(timespec="seconds"),
            "applications": [{"name": a["name"], "label": a["label"]} for a in applications],
            "components": components, "warnings": warnings, "firewall_since": fw_since,
            "window": {"mode": "hourly" if hourly else ("relative" if relative else "calendar"),
                       "since": cutoff.strftime("%Y-%m-%d %H:%M") if cutoff else None}}
    report = build_report(agg, sorted(valid), columns, meta)
    if getattr(args, "advise", False):
        lists = load_shared("_listes")
        try:
            listes = lists.charger(dossier_apps=os.path.join(SCRIPT_DIR, "apps")) if lists else None
        except Exception:  # noqa: BLE001 - a broken list file must not stop the report
            listes = None
        context = {"audit_dir": audit_dir, "ssh_read": ssh_source is not None, "ssh_source": ssh_source, "host": meta["host"],
                   "access_log": setting("ACCESS_LOG", values), "postgres_log": setting("POSTGRES_LOG", values),
                   "ssh_password": ssh_password_auth() if "ssh" in components else None, "listes": listes,
                   "ban_events": ban_events}
        report["advice"] = build_advice(agg, sorted(valid), scopes, components, context)
        if getattr(args, "advise_run", True):
            try:
                timeout = max(5, int(setting("ADVISE_RUN_TIMEOUT", values)))
            except ValueError:
                timeout = int(DEFAULTS["ADVISE_RUN_TIMEOUT"])
            eprint(tr("--advise : lancement des commandes de verification en lecture seule...",
                      "--advise: running the read-only check commands..."))
            run_advice_commands(report["advice"], timeout)
    return report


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


def load_shared(name):
    """Component of apps/ (None if absent)."""
    path = os.path.join(APPS_DIR, name + ".py")
    if not os.path.isfile(path):
        return None
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def apply_common_options(args):
    """Common options --theme (apps/_theme.py) and -v/--verbose. A missing module changes nothing."""
    try:
        theme = load_shared("_theme")
        if theme is not None:
            theme.install(getattr(args, "theme", None), SCRIPT_NAME, getattr(args, "config", None))
    except (OSError, ImportError):
        pass


# Entries of --menu (apps/_menu.py): options to run again, label (English), label (French), confirmation
MENU_ENTRIES = [
    ([], "Text report, 30 days", "Rapport texte, 30 jours", False),
    (["--advise"], "Text report with recommendations, 30 days", "Rapport texte avec recommandations, 30 jours", False),
    (["--format", "html"], "HTML report, 30 days", "Rapport HTML, 30 jours", False),
    (["--html-odoo-password"], "Password of the pages in Odoo", "Mot de passe des pages dans Odoo", False),   # 0.26
    (["--format", "csv"], "CSV report, 30 days", "Rapport CSV, 30 jours", False),
    (["--format", "json", "--days", "7"], "JSON report, 7 days", "Rapport JSON, 7 jours", False),
]


def build_parser(argv):
    global LANG
    explicit = next((argv[i + 1] if a in ("-c", "--config") else a.split("=", 1)[1] for i, a in enumerate(argv)
                     if a.startswith("--config=") or (a in ("-c", "--config") and i + 1 < len(argv))), None)
    try:                                                           # 0.31: --help too follows the language of the configuration files
        values = read_config(explicit)[0]
    except (OSError, ValueError):                                  # a wrong -c is reported by main()
        values = {}
    LANG = detect_language(argv, values)
    parser = argparse.ArgumentParser(
        add_help=False,
        prog=SCRIPT_NAME + ".py",
        description=tr("Rapport quotidien, en lecture seule, des attaques sur le serveur : injections SQL, sondes, bannissements, "
                       "echecs SSH, erreurs PostgreSQL, alertes.",
                       "Read-only daily report of the attacks on the server: SQL injections, probes, bans, failed SSH logins, "
                       "PostgreSQL errors, alerts."))
    parser.add_argument("--advise", action="store_true",
                        help=tr("Ajoute des recommandations selon les problemes trouves (verifications et commandes a lancer)",
                                "Add recommendations from the problems found (checks and commands to run)"))
    parser.add_argument("--app", metavar="NAME[,NAME]", help=tr("applications a traiter (odoo, bbb, yunohost) au lieu de la detection",
                                                               "applications to report (odoo, bbb, yunohost) instead of detecting them"))
    parser.add_argument("--changelog", action="store_true", help=tr("Affiche le journal de ce programme", "Show the changelog of this program"))
    parser.add_argument("--color", choices=("auto", "always", "never"), default=None, metavar="WHEN",
                        help=tr("Couleurs : auto = sur un terminal seulement (défaut) ; always = aussi dans un tube ou un fichier (--color always | less -R) ; never = aucune (COLOR dans le fichier de configuration ou dans app-default.conf)",
                                "Colors: auto = on a terminal only (default); always = in a pipe or a file as well (--color always | less -R); never = none (COLOR in the configuration file or in app-default.conf)"))
    parser.add_argument("-c", "--config", metavar="FILE", help=tr("ce fichier de configuration SEULEMENT", "this configuration file ONLY"))
    parser.add_argument("--config-merge", action="store_true",
                        help=tr("Fusionne le fichier de configuration avec le modele, puis quitte",
                                "Merge the configuration file with the new default model, then exit"))
    parser.add_argument("--days", type=int, metavar="N", default=None,
                        help=tr(f"Nombre de jours (1 a {MAX_DAYS}, defaut : {DEFAULT_DAYS})", f"Number of days (1 to {MAX_DAYS}, default: {DEFAULT_DAYS})"))
    parser.add_argument("--details", action="store_true",
                        help=tr("Texte : adresses de chaque jour sous la ligne", "Text: addresses of each day under its line"))
    # 0.25: the timers are --enable-X and --disable-X (verb first, like --enable-ipv6 of nginx-hardening.sh). The former names
    # (--daily-enable, --hourly-disable...) still work: they are hidden from the help.
    parser.add_argument("--disable-daily", dest="disable_daily", action="store_true",
                        help=tr("Arrete et supprime la minuterie du rapport quotidien (23:59), root requis",
                                "Stop and remove the daily report timer (23:59), root needed"))
    parser.add_argument("--disable-hourly", dest="disable_hourly", action="store_true",
                        help=tr("Arrete et supprime le rapport horaire automatique (minuterie systemd), root requis",
                                "Stop and remove the automatic hourly report (systemd timer), root needed"))
    parser.add_argument("--enable-daily", dest="enable_daily", action="store_true",
                        help=tr("Installe la minuterie du rapport quotidien : une page HTML pour Odoo chaque jour a 23:59, root requis",
                                "Install the daily report timer: one HTML page for Odoo every day at 23:59, root needed"))
    parser.add_argument("--enable-hourly", dest="enable_hourly", action="store_true",
                        help=tr("Installe la minuterie systemd du rapport horaire (une fois par heure), root requis",
                                "Install the systemd timer of the hourly report (once an hour), root needed"))
    for former, current in (("--daily-disable", "disable_daily"), ("--daily-enable", "enable_daily"),
                            ("--hourly-disable", "disable_hourly"), ("--hourly-enable", "enable_hourly")):
        parser.add_argument(former, dest=current, action="store_true", help=argparse.SUPPRESS)
    parser.add_argument("--format", choices=FORMATS, default=None,
                        help=tr("Format : text, csv, json ou html (defaut : text)", "Format: text, csv, json or html (default: text)"))
    parser.add_argument("-h", "--help", action="help", help=tr("Affiche cette aide et quitte", "Show this help and exit"))
    parser.add_argument("--hourly", action="store_true",
                        help=tr("Une ligne par heure depuis minuit (journaux nginx seulement ; --days "
                                "et --advise ne s'appliquent pas)",
                                "One row per hour since midnight (nginx logs only; --days and --advise do not apply)"))
    parser.add_argument("--html-odoo", action="store_true",
                        help=tr("Ecrit aussi la page HTML pour Odoo (HTML_DIR) : Parametres > RLQ > Rapport d'attaques (HTML_ODOO=yes)",
                                "Also write the HTML page for Odoo (HTML_DIR): Settings > RLQ > Attack report (HTML_ODOO=yes)"))
    parser.add_argument("--html-odoo-password", action="store_true",
                        help=tr("Cree ou change le mot de passe demande pour ouvrir les pages dans Odoo, chiffre les pages encore en clair, puis quitte "
                                "(root, terminal ; ODOO_HTML_PASSWORD_FILE)",
                                "Set or change the password asked to open the pages in Odoo, encrypt the pages still in clear, then exit "
                                "(root, terminal; ODOO_HTML_PASSWORD_FILE)"))
    parser.add_argument("--lang", choices=("en", "fr"), default=None, help=tr("Langue des messages : en ou fr", "Message language: en or fr"))
    parser.add_argument("--menu", action="store_true", help=tr("Menu des operations courantes (dialog si installe)",
                                                               "Menu of the common operations (dialog if installed)"))
    parser.add_argument("--no-advise-run", action="store_true",
                        help=tr("Avec --advise : affiche les commandes sans les lancer (ADVISE_RUN=no)",
                                "With --advise: show the commands without running them (ADVISE_RUN=no)"))
    parser.add_argument("--output", metavar="FILE", default=None,
                        help=tr("Ecrit le rapport dans ce fichier (mode 600) au lieu de l'afficher",
                                "Write the report to this file (mode 600) instead of printing it"))
    parser.add_argument("--report-err", action="store_true",
                        help=tr("Affiche un rapport d'erreurs à copier-coller à la fin de l'exécution", "Show an error report to copy and paste at the end of the run"))
    parser.add_argument("--report-relative", action="store_true",
                        help=tr("Période glissante : les N derniers jours comptés depuis cette minute, au lieu des jours civils",
                                "Rolling period: the last N days counted back from this minute, instead of calendar days"))
    parser.add_argument("--theme", type=int, choices=(0, 1, 2, 3, 4), default=None, metavar="N",
                        help=tr("Theme de couleurs : 0 a 4", "Color theme: 0 to 4"))
    parser.add_argument("-v", "--verbose", action="store_true", help=tr("Affiche chaque etape sur l'erreur standard", "Show each step on the standard error"))
    parser.add_argument("--version", action="version", version=f"{SCRIPT_NAME}.py version {__version__}")
    return parser


# 0.10: the page for Odoo is a file of HTML_DIR, read by the module rlq_attack_report (rlq-odoo-addons): no login, no API key. The folder
# belongs to root with the group of the account of Odoo (mode 750, files 640): Odoo reads the reports, it cannot change them.
HTML_NAME = "NetworkAttacks-{host}-{stamp}.html"   # 0.24: NetworkAttacks-odoo18-202612.html (daily, one per month); hourly: AAAAMMJJ
HTML_NAME_RE = re.compile(r"^NetworkAttacks-[A-Za-z0-9][A-Za-z0-9.-]{0,62}-\d{6}\.html$")


def odoo_group(values):
    """Group that may read the reports: ODOO_HTML_GROUP, otherwise the group of the account that runs Odoo (User= of its systemd unit,
    found from its configuration file), otherwise the group of that configuration file. Returns (name, gid) or (None, None)."""
    import grp
    import pwd
    wanted = values.get("ODOO_HTML_GROUP") or ""
    if wanted:
        try:
            return wanted, grp.getgrnam(wanted).gr_gid
        except KeyError:
            return None, None
    try:
        sys.path.insert(0, os.path.join(SCRIPT_DIR, "apps"))
        import _odoo_conf
        conf = _odoo_conf.trouver()
        units = _odoo_conf.unites(conf) if conf else []
    except Exception:                              # noqa: BLE001 - no Odoo here: no group
        conf, units = None, []
    for unit in units:
        try:
            user = subprocess.run(["systemctl", "show", "-p", "User", "--value", unit], capture_output=True, text=True,
                                  timeout=10).stdout.strip()
            if user and user != "root":
                gid = pwd.getpwnam(user).pw_gid
                return grp.getgrgid(gid).gr_name, gid
        except (OSError, KeyError, subprocess.SubprocessError):
            continue
    if conf:
        try:
            gid = os.stat(conf).st_gid
            if gid:
                return grp.getgrgid(gid).gr_name, gid
        except (OSError, KeyError):
            pass
    return None, None


def publish_html_dir(page, report, values):
    """0.10: writes the HTML page in HTML_DIR (default /var/lib/attack-daily-report) for the module rlq_attack_report, then keeps the
    ODOO_HTML_KEEP latest files of this server. Returns (ok, message)."""
    folder = os.path.expanduser(values.get("HTML_DIR") or DEFAULTS["HTML_DIR"])
    host = re.sub(r"[^A-Za-z0-9.-]", "-", report["host"]).strip("-.")[:63] or "server"
    try:
        keep = min(max(int(values.get("ODOO_HTML_KEEP") or DEFAULTS["ODOO_HTML_KEEP"]), 1), 1000)
    except ValueError:
        keep = int(DEFAULTS["ODOO_HTML_KEEP"])
    if os.geteuid() != 0:
        return False, tr(f"--html-odoo : root requis pour ecrire dans {folder} avec le groupe d'Odoo",
                         f"--html-odoo: root required to write in {folder} with the group of Odoo")
    name, gid = odoo_group(values)
    if gid is None:
        return False, tr("--html-odoo : compte d'Odoo introuvable ; indiquer son groupe dans ODOO_HTML_GROUP",
                         "--html-odoo: account of Odoo not found; give its group in ODOO_HTML_GROUP")
    stamp = dt.datetime.fromisoformat(report["generated"]).strftime("%Y%m")       # 0.24: one file per month
    target = os.path.join(folder, HTML_NAME.format(host=host, stamp=stamp))
    try:
        os.makedirs(folder, mode=0o750, exist_ok=True)
        os.chown(folder, 0, gid)
        os.chmod(folder, 0o750)
        temporary = target + ".tmp"
        with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o640), "w", encoding="utf-8") as f:
            f.write(page)
        os.chown(temporary, 0, gid)
        os.chmod(temporary, 0o640)
        os.replace(temporary, target)               # Odoo never sees a half-written page
        mine = sorted(n for n in os.listdir(folder) if HTML_NAME_RE.match(n) and n.startswith(f"NetworkAttacks-{host}-"))
        for old in mine[:-keep]:
            os.unlink(os.path.join(folder, old))
    except OSError as err:
        return False, tr(f"--html-odoo : ecriture impossible dans {folder} ({err})", f"--html-odoo: cannot write in {folder} ({err})")
    return True, tr(f"--html-odoo : {target} (groupe {name}, {min(len(mine), keep)} rapport(s) de {host} conserve(s)) : "
                    "Parametres > RLQ > Rapport d'attaques",
                    f"--html-odoo: {target} (group {name}, {min(len(mine), keep)} report(s) of {host} kept): Settings > RLQ > Attack report")


# 0.26: the pages for Odoo are encrypted as those of pve-security-audit.py --html-odoo: its password functions, its cipher and its unlocking
# script are used, nothing is copied. The password file belongs to root: Odoo (not root) reads neither the password nor the report in clear.
UNLOCKED_LINE = "document.documentElement.innerHTML = new TextDecoder().decode(clear);"


def protection():
    """0.26: pve-security-audit.py of the same suite, as a module; ValueError when it is missing."""
    path = os.path.join(SCRIPT_DIR, "pve-security-audit.py")
    if not os.path.isfile(path):
        raise ValueError(tr(f"{path} absent : necessaire pour chiffrer les pages", f"{path} missing: needed to encrypt the pages"))
    spec = importlib.util.spec_from_file_location("pve_security_audit", path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    module.LANG, module.SCRIPT_NAME = LANG, SCRIPT_NAME
    return module


def html_password(values, pve=None):
    """0.26: password of the pages for Odoo, None for pages in clear. ODOO_HTML_PROTECT: auto = encrypted as soon as the password file exists,
    yes = never in clear, no = always in clear. ValueError when the password cannot be used (the page is then not written)."""
    mode = str(setting("ODOO_HTML_PROTECT", values)).strip().lower()
    path = os.path.expanduser(setting("ODOO_HTML_PASSWORD_FILE", values))
    if mode != "auto" and not yes_no(mode, True):
        return None
    if mode == "auto" and not os.path.lexists(path):
        eprint(tr("[ATTN] page ecrite en clair : creer un mot de passe avec --html-odoo-password",
                  "[ATTN] page written in clear: create a password with --html-odoo-password"))
        return None
    pve = pve or protection()
    try:
        return pve.read_html_password(path)
    except (pve.CommandError, OSError) as err:
        raise ValueError(str(err)) from err


def protect_page(page, password, pve=None):
    """0.26: the page encrypted (AES-256-GCM, key derived by PBKDF2-SHA256), in a page that asks for the password. In clear: the server,
    the date, the period and the version. The choice of the columns is started after the decryption: a script set by innerHTML never runs."""
    pve = pve or protection()
    found = re.search(r'<meta name="rlq-attack-report" content="([^"]*)">', page)
    info = json.loads(html.unescape(found.group(1))) if found else {}
    meta = {key: info[key] for key in ("host", "generated", "period", "days", "version") if key in info}
    meta["protected"] = True
    if UNLOCKED_LINE not in pve.HTML_UNLOCK_SCRIPT:
        raise ValueError("pve-security-audit.py: unlocking script not recognized")
    script = pve.HTML_UNLOCK_SCRIPT.replace(UNLOCKED_LINE, UNLOCKED_LINE + HTML_SCRIPT)
    digest = base64.b64encode(hashlib.sha256(script.encode("utf-8")).digest()).decode("ascii")
    salt, nonce = os.urandom(16), os.urandom(12)
    key = hashlib.pbkdf2_hmac("sha256", password.encode("utf-8"), salt, pve.HTML_KDF_ITERATIONS, dklen=32)
    try:
        content = pve.aes_gcm()(key).encrypt(nonce, page.encode("utf-8", errors="replace"), None)
    except pve.CommandError as err:
        raise ValueError(str(err)) from err
    data = {name: base64.b64encode(value).decode("ascii") for name, value in (("salt", salt), ("nonce", nonce), ("content", content))}
    data["iterations"] = pve.HTML_KDF_ITERATIONS
    title = html.escape(tr("Rapport des attaques", "Attack report") + " - " + str(meta.get("host", "")))
    about = " - ".join(str(meta[key]) for key in ("period", "version") if meta.get(key))
    if meta.get("generated"):
        about = tr("généré le", "generated on") + " " + human_time(meta["generated"]) + (" - " + about if about else "")
    return "\n".join([
        "<!DOCTYPE html>", f'<html lang="{LANG}"><head><meta charset="utf-8">',
        f'<meta name="rlq-attack-report" content="{html.escape(json.dumps(meta, sort_keys=True), quote=True)}">',
        '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; '
        f'script-src \'sha256-{digest}\'">',
        f"<title>{title}</title><style>{pve.HTML_STYLE}</style></head><body>", f'<div class="lock"><h1>{title}</h1>',
        f"<p>{html.escape(about)}</p>",
        f"<p>{html.escape(tr('Ce rapport est protégé par un mot de passe.', 'This report is protected by a password.'))}</p>",
        f'<label for="password">{html.escape(tr("Mot de passe", "Password"))}</label>',
        '<input type="password" id="password" autocomplete="off">',
        f'<button type="button" id="open">{html.escape(tr("Ouvrir", "Open"))}</button>',
        f'<p id="error" role="alert" data-wrong="{html.escape(tr("Mot de passe incorrect.", "Wrong password."))}" data-https="'
        + html.escape(tr("Le navigateur ne peut déchiffrer cette page qu'en HTTPS.", "The browser can decrypt this page over HTTPS only."))
        + '"></p></div>', f'<script type="application/json" id="data">{json.dumps(data)}</script>', f"<script>{script}</script></body></html>\n"])


def protect_existing(folders, password, pve):
    """0.26: encrypts the pages already written in clear (same owner, group and mode); returns their number. An encrypted page keeps its
    password: the former one is not known here."""
    count = 0
    for folder in folders:
        for name in sorted(os.listdir(folder)) if os.path.isdir(folder) else ():
            path = os.path.join(folder, name)
            if not re.fullmatch(r"NetworkAttacks-.+-\d{6}(\d{2})?\.html", name) or os.path.islink(path) or not os.path.isfile(path):
                continue
            with open(path, encoding="utf-8", errors="replace") as f:
                page = f.read()
                state = os.fstat(f.fileno())
            if "&quot;protected&quot;: true" in page[:4096]:
                continue
            temporary = path + ".tmp"
            with open(os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "w", encoding="utf-8") as f:
                f.write(protect_page(page, password, pve))
            os.chown(temporary, state.st_uid, state.st_gid)
            os.chmod(temporary, state.st_mode & 0o777)
            os.replace(temporary, path)
            count += 1
    return count


def choose_password(values):
    """0.26: --html-odoo-password: asks for the password twice, saves it (mode 600), then encrypts the pages still in clear. Exit code."""
    if os.geteuid() != 0 or not sys.stdin.isatty():
        eprint(tr("ERREUR : --html-odoo-password demande root et un terminal", "ERROR: --html-odoo-password needs root and a terminal"))
        return 2
    path = os.path.expanduser(setting("ODOO_HTML_PASSWORD_FILE", values))
    try:
        pve = protection()
        pve.aes_gcm()                                   # before the question: no password without the means to use it
        if not pve.set_html_password(path):
            return 2
        count = protect_existing((os.path.expanduser(setting("HTML_DIR", values)), HOURLY_DIR), pve.read_html_password(path), pve)
    except Exception as err:                            # noqa: BLE001 - CommandError belongs to the module loaded above
        eprint(f"[FAIL] --html-odoo-password : {err}")
        return 1
    eprint(tr(f"[OK] {count} page(s) en clair chiffree(s)", f"[OK] {count} page(s) in clear encrypted"))
    return 0


def machine_stdout(argv):
    """True when the report goes to the standard output in CSV, JSON or HTML (the first line must then be data)."""
    if "--output" in argv or any(a.startswith("--output=") for a in argv):
        return False
    for i, item in enumerate(argv):
        value = item.split("=", 1)[1] if item.startswith("--format=") else (argv[i + 1] if item == "--format" and i + 1 < len(argv) else "")
        if value in ("csv", "json", "html"):
            return True
    return False


def main(argv=None):
    global LANG, VERBOSE
    argv = sys.argv[1:] if argv is None else argv
    if "--version" not in argv and not machine_stdout(argv):       # first line of every run: name and version
        print(f"{SCRIPT_NAME}.py v{__version__}", flush=True)
    parser = build_parser(argv)
    args = parser.parse_args(argv)
    apply_common_options(args)
    if args.menu:
        menu = load_shared("_menu")
        if menu is not None:
            menu.menu(os.path.abspath(__file__), argv, MENU_ENTRIES, traduire=None, langue=LANG,
                      configuration=menu.configuration_de(SCRIPT_DIR, SCRIPT_NAME, argv),
                      nom=f"{SCRIPT_NAME}.py v{__version__}")
        else:
            eprint("--menu unavailable (apps/_menu.py missing).")
            return 2
    VERBOSE = args.verbose
    if args.config_merge:
        config = load_shared("_config")
        if config is None:
            eprint("--config-merge unavailable (apps/_config.py missing).")
            return 2
        return config.fusionner_cli(SCRIPT_NAME, args.config, LANG)
    if args.changelog:
        return show_changelog()
    try:
        values, files = read_config(args.config)
    except FileNotFoundError as err:
        eprint(f"ERROR: {err}")
        return 2
    LANG = detect_language(argv, values)
    print(tr("Configuration lue : ", "Configuration read: ") + (", ".join(files) or tr("aucun fichier (valeurs par defaut)",
                                                                                        "no file (default values)")), file=sys.stderr)
    if args.html_odoo_password:                          # 0.26
        return choose_password(values)
    fmt = args.format or values.get("FORMAT") or "text"
    if fmt not in FORMATS:
        eprint(tr(f"ERREUR : format inconnu : {fmt}", f"ERROR: unknown format: {fmt}"))
        return 2
    if args.days is None and not values.get("DAYS") and (args.html_odoo or yes_no(setting("HTML_ODOO", values), False)):
        args.days = dt.date.today().day     # 0.24: the daily page is the month to date (one file per month)
    days_value = args.days if args.days is not None else values.get("DAYS") or DEFAULT_DAYS
    try:
        args.days = int(days_value)
    except ValueError:
        eprint(tr(f"ERREUR : --days doit etre un nombre entier : {days_value}", f"ERROR: --days must be an integer: {days_value}"))
        return 2
    if not 1 <= args.days <= MAX_DAYS:
        eprint(tr(f"ERREUR : --days entre 1 et {MAX_DAYS}", f"ERROR: --days between 1 and {MAX_DAYS}"))
        return 2
    if args.enable_daily or args.disable_daily:         # 0.16: installs or removes the daily timer, then stops (no report)
        if os.geteuid() != 0:
            eprint(tr("ERREUR : --enable-daily et --disable-daily demandent root", "ERROR: --enable-daily and --disable-daily need root"))
            return 2
        ok, message = daily_timer(args.enable_daily, os.path.realpath(__file__))
        (print if ok else eprint)(message)
        return 0 if ok else 1
    if args.enable_hourly or args.disable_hourly:       # 0.13: installs or removes the timer, then stops (no report)
        if os.geteuid() != 0:
            eprint(tr("ERREUR : --enable-hourly et --disable-hourly demandent root", "ERROR: --enable-hourly and --disable-hourly need root"))
            return 2
        group = None
        if args.enable_hourly:                           # 0.14: the folder gets the group of Odoo (as --html-odoo does)
            values, _files = read_config(args.config)
            name, gid = odoo_group(values)
            group = (name, gid) if gid is not None else None
        ok, message = hourly_timer(args.enable_hourly, os.path.realpath(__file__), group=group)
        (print if ok else eprint)(message)
        return 0 if ok else 1
    if args.hourly and args.advise:                      # 0.12: the recommendations are written per day
        eprint(tr("ERREUR : --hourly et --advise ne vont pas ensemble", "ERROR: --hourly and --advise cannot be used together"))
        return 2
    warnings = []
    args.advise_run = not args.no_advise_run and yes_no(setting("ADVISE_RUN", values), True)
    report = build(args, values, files, warnings)
    output = args.output or values.get("OUTPUT") or ""
    color = fmt == "text" and not output and colors_wanted()
    text = render(report, fmt, args.details, color)
    output = output_file(output, report, args.hourly)
    # 0.26: a page of the hourly folder is read by Odoo: encrypted like the daily one; nothing is written when it should be and cannot
    hourly_page = fmt == "html" and output and os.path.realpath(os.path.dirname(os.path.abspath(output))) == os.path.realpath(HOURLY_DIR)
    try:
        password = html_password(values) if hourly_page else None
        write_output(protect_page(text, password) if password else text, output)
    except ValueError as err:
        eprint(tr(f"[FAIL] page non ecrite : {err}", f"[FAIL] page not written: {err}"))
        return 1
    if fmt == "csv" and report.get("advice") is not None:      # CSV stays pure data: the advice goes to the standard error
        eprint(render_advice_text(report["advice"]))
    if args.html_odoo or yes_no(setting("HTML_ODOO", values), False):
        page = text if fmt == "html" else render_html(report)
        try:
            password = html_password(values)
            page = protect_page(page, password) if password else page
        except ValueError as err:
            eprint(tr(f"[FAIL] page non ecrite : {err}", f"[FAIL] page not written: {err}"))
            return 1
        ok, message = publish_html_dir(page, report, values)
        eprint(("[OK] " if ok else "[FAIL] ") + message)
        if not ok:
            return 1
    return 0


def protected_main():
    try:
        return main()
    except KeyboardInterrupt:
        eprint("\nInterrupted (Ctrl-C).")
        return 130


def launch_with_report(function):
    """--report-err: paste-ready error report at the end of the run (apps/_rapport.py, if next to this file)."""
    arguments = sys.argv[1:]
    if "--report-err" in arguments and not {"-h", "--help", "--version", "--changelog"} & set(arguments):
        module = load_shared("_rapport")
        if module is None:
            eprint("--report-err unavailable (apps/_rapport.py missing): normal run.")
            return function()
        return module.lancer(function, os.path.basename(__file__), __version__, SCRIPT_DIR)
    return function()


if __name__ == "__main__":
    try:
        sys.exit(launch_with_report(protected_main))
    except BrokenPipeError:
        os.dup2(os.open(os.devnull, os.O_WRONLY), sys.stdout.fileno())
        sys.exit(0)
